//! Deterministic Grit Action resolver.
//!
//! Resolution walks alias/rename mappings, validates pin triple bindings and
//! content digests, enforces the hard hash blocklist, applies advisory
//! fast-forward or staleness policy, surfaces lifecycle warnings and recursively
//! expands composite action dependencies. The same resolver is used by
//! `grit actions plan` and is the API intended for runtime integration.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::actions::diagnostics::{
    Diagnostic, PolicyCheck, PolicyStatus, Severity, sort_diagnostics,
};
use crate::actions::manifest::{ActionManifest, RunsKind};
use crate::actions::pin::{
    ACTION_PIN_FILE, PinEntry, PinFile, latest_compatible, validate_triple_binding,
};
use crate::actions::reference::{ActionId, ActionRef, SemVer, VersionReq};
use crate::actions::registry::{
    ActionAlias, ActionContent, ActionRegistry, ActionRelease, AliasKind,
};

/// Resolver policy knobs. G3's action policy settings will project onto this
/// shape; the default is strict pinning with no fast-forward and no extra
/// blocklisted hashes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvePolicy {
    /// Additional content digests considered revoked by instance policy.
    #[serde(default)]
    pub blocked_digests: BTreeSet<String>,
    /// Action ids or namespace prefixes (for example `actions/checkout` or
    /// `actions/`) allowed to fast-forward floating refs to the latest
    /// compatible release while reporting the new tag and hash.
    #[serde(default)]
    pub fast_forward: BTreeSet<String>,
}

impl ResolvePolicy {
    pub fn is_blocked<R: ActionRegistry + ?Sized>(&self, registry: &R, digest: &str) -> bool {
        registry.is_blocked(digest) || self.blocked_digests.contains(digest)
    }

    pub fn allows_fast_forward(&self, action: &ActionId) -> bool {
        let id = action.to_string();
        self.fast_forward.iter().any(|rule| {
            let rule = rule.trim();
            if rule.is_empty() {
                return false;
            }
            if rule == "*" || id == rule {
                return true;
            }
            if rule.ends_with('/') {
                return id.starts_with(rule);
            }
            id.starts_with(&format!("{rule}/"))
        })
    }
}

/// Follow rename and compatibility aliases to the canonical action id.
pub(crate) fn resolve_alias_chain<R: ActionRegistry + ?Sized>(
    registry: &R,
    start: &ActionId,
    action_ref: &str,
) -> Result<(ActionId, Vec<Diagnostic>), Vec<Diagnostic>> {
    let mut current = start.clone();
    let mut seen = BTreeSet::new();
    seen.insert(current.clone());
    let mut warnings = Vec::new();
    for _ in 0..16 {
        let Some(ActionAlias { from, to, kind }) = registry.alias(&current) else {
            return Ok((current, warnings));
        };
        if from != current {
            return Ok((current, warnings));
        }
        if !seen.insert(to.clone()) {
            return Err(vec![Diagnostic::error(
                "action::alias-cycle",
                Some(action_ref.to_string()),
                format!("action alias cycle involving `{current}` and `{to}`"),
            )]);
        }
        match kind {
            AliasKind::Rename => {
                warnings.push(
                    Diagnostic::warning(
                        Severity::High,
                        "action::renamed",
                        Some(action_ref.to_string()),
                        format!("action `{current}` was renamed to `{to}`"),
                    )
                    .with_help(format!(
                        "update the reference to `{to}` with the desired version"
                    )),
                );
            }
            AliasKind::Compatibility => {
                warnings.push(
                    Diagnostic::warning(
                        Severity::Info,
                        "action::compatibility-alias",
                        Some(action_ref.to_string()),
                        format!("action `{current}` is a compatibility alias for built-in `{to}`"),
                    )
                    .with_help(format!("prefer `{to}` in new workflows")),
                );
            }
        }
        current = to;
    }
    Err(vec![Diagnostic::error(
        "action::alias-cycle",
        Some(action_ref.to_string()),
        format!("action alias chain for `{start}` is too long"),
    )])
}

/// Hard failure returned by the resolver, carrying all diagnostics from the
/// failed resolution (including any nested dependency failures).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolveError {
    pub diagnostics: Vec<Diagnostic>,
}

impl ResolveError {
    pub fn new(diagnostics: Vec<Diagnostic>) -> Self {
        Self { diagnostics }
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    pub fn into_diagnostics(self) -> Vec<Diagnostic> {
        self.diagnostics
    }
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.diagnostics.is_empty() {
            return f.write_str("action resolution failed");
        }
        for (index, diagnostic) in self.diagnostics.iter().enumerate() {
            if index > 0 {
                f.write_str("; ")?;
            }
            write!(f, "{}", diagnostic.render_human())?;
        }
        Ok(())
    }
}

impl std::error::Error for ResolveError {}

impl AsRef<[Diagnostic]> for ResolveError {
    fn as_ref(&self) -> &[Diagnostic] {
        &self.diagnostics
    }
}

/// One invocation of a dependency inside a composite action.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ResolvedDependency {
    pub reference: String,
    pub inputs: BTreeMap<String, serde_json::Value>,
    pub action: Box<ResolvedAction>,
}

/// A fully resolved action ready for planning or execution.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ResolvedAction {
    /// The reference as declared in the workflow or composite manifest.
    pub requested: String,
    /// Canonical action id after rename/compatibility alias resolution.
    pub action: ActionId,
    /// Declared SemVer shorthand.
    pub declared_version: VersionReq,
    /// Resolved exact version.
    pub version: SemVer,
    /// Git tag bound to the resolved version.
    pub tag: String,
    /// Content digest of the resolved action payload.
    pub digest: String,
    pub manifest: ActionManifest,
    pub privileged: bool,
    pub pinned: bool,
    pub policy_checks: Vec<PolicyCheck>,
    /// Warnings for this node, sorted by severity.
    pub diagnostics: Vec<Diagnostic>,
    /// Recursively resolved composite dependencies.
    pub dependencies: Vec<ResolvedDependency>,
}

impl ResolvedAction {
    /// Flatten this node and all dependency nodes (depth-first, deterministic).
    pub fn walk(&self, visit: &mut impl FnMut(&ResolvedAction)) {
        visit(self);
        for dependency in &self.dependencies {
            dependency.action.walk(visit);
        }
    }

    /// Collect all diagnostics from this node and dependency nodes, sorted.
    pub fn all_diagnostics(&self) -> Vec<Diagnostic> {
        let mut diagnostics = Vec::new();
        self.walk(&mut |node| diagnostics.extend(node.diagnostics.clone()));
        sort_diagnostics(&mut diagnostics);
        diagnostics
    }
}

/// Action resolver bound to a content-addressed registry and optional pin file.
pub struct Resolver<'a, R: ActionRegistry + ?Sized> {
    registry: &'a R,
    pins: Option<&'a PinFile>,
    policy: ResolvePolicy,
}

impl<'a, R: ActionRegistry + ?Sized> Resolver<'a, R> {
    pub fn new(registry: &'a R) -> Self {
        Self {
            registry,
            pins: None,
            policy: ResolvePolicy::default(),
        }
    }

    pub fn with_pins(mut self, pins: Option<&'a PinFile>) -> Self {
        self.pins = pins;
        self
    }

    pub fn with_policy(mut self, policy: ResolvePolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn registry(&self) -> &'a R {
        self.registry
    }

    pub fn policy(&self) -> &ResolvePolicy {
        &self.policy
    }

    /// Resolve a raw reference string; parse failures are hard diagnostics.
    pub fn resolve_str(&self, raw: &str) -> Result<ResolvedAction, ResolveError> {
        match ActionRef::parse(raw) {
            Ok(reference) => self.resolve(&reference),
            Err(error) => Err(ResolveError::new(vec![Diagnostic::error(
                "resolve::invalid-ref",
                Some(raw.to_string()),
                error.to_string(),
            )])),
        }
    }

    /// Resolve a direct action reference (a workflow step `uses:`).
    pub fn resolve(&self, reference: &ActionRef) -> Result<ResolvedAction, ResolveError> {
        self.resolve_with_context(reference, true)
    }

    /// Resolve a reference where `direct` controls staleness severity.
    pub fn resolve_with_context(
        &self,
        reference: &ActionRef,
        direct: bool,
    ) -> Result<ResolvedAction, ResolveError> {
        let mut errors = Vec::new();
        let mut stack = Vec::new();
        match self.resolve_inner(reference, direct, &mut stack, &mut errors) {
            Ok(action) => Ok(action),
            Err(()) => {
                sort_diagnostics(&mut errors);
                Err(ResolveError::new(errors))
            }
        }
    }

    fn resolve_inner(
        &self,
        requested: &ActionRef,
        direct: bool,
        stack: &mut Vec<String>,
        errors: &mut Vec<Diagnostic>,
    ) -> Result<ResolvedAction, ()> {
        let key = requested.to_string();
        if let Some(position) = stack.iter().position(|item| item == &key) {
            let mut cycle = stack[position..].to_vec();
            cycle.push(key.clone());
            errors.push(
                Diagnostic::error(
                    "action::dependency-cycle",
                    Some(key),
                    format!("composite action dependency cycle: {}", cycle.join(" -> ")),
                )
                .with_help("remove the recursive `uses:` dependency"),
            );
            return Err(());
        }
        stack.push(key);
        let result = self.resolve_node(requested, direct, stack, errors);
        stack.pop();
        result
    }

    fn resolve_node(
        &self,
        requested: &ActionRef,
        direct: bool,
        stack: &mut Vec<String>,
        errors: &mut Vec<Diagnostic>,
    ) -> Result<ResolvedAction, ()> {
        let requested_text = requested.to_string();
        let (target_action, alias_warnings) =
            match resolve_alias_chain(self.registry, &requested.action, &requested_text) {
                Ok(result) => result,
                Err(mut alias_errors) => {
                    errors.append(&mut alias_errors);
                    return Err(());
                }
            };
        let alias_changed = target_action != requested.action;
        let mut warnings = alias_warnings;

        let mut pinned = false;
        let mut pin_entry: Option<&PinEntry> = None;
        let mut release: ActionRelease;
        let mut content: ActionContent;

        if let Some(pins) = self.pins {
            let Some(entry) = pins.lookup(requested) else {
                errors.push(
                    Diagnostic::error(
                        "pin::missing",
                        Some(requested_text.clone()),
                        format!("no pin entry for `{requested}` in {ACTION_PIN_FILE}"),
                    )
                    .with_help("add the resolved version, Git tag and digest to the pin file"),
                );
                return Err(());
            };
            pinned = true;
            pin_entry = Some(entry);
            if let Ok(declared_action) = ActionId::parse(&entry.action)
                && declared_action != target_action
                && declared_action != requested.action
            {
                errors.push(Diagnostic::error(
                    "pin::action-mismatch",
                    Some(requested_text.clone()),
                    format!(
                        "pin entry records action `{declared_action}`, but reference resolves to `{target_action}`"
                    ),
                ));
                return Err(());
            }
            let version = match SemVer::parse(&entry.version) {
                Ok(version) => version,
                Err(error) => {
                    errors.push(Diagnostic::error(
                        "pin::invalid-version",
                        Some(requested_text.clone()),
                        error.to_string(),
                    ));
                    return Err(());
                }
            };
            let (bound_release, bound_content) = match validate_triple_binding(
                self.registry,
                &target_action,
                &version,
                &entry.tag,
                &entry.digest,
                &requested_text,
            ) {
                Ok(result) => result,
                Err(mut triple_errors) => {
                    errors.append(&mut triple_errors);
                    return Err(());
                }
            };
            if !requested.version.matches(&bound_release.version) {
                errors.push(Diagnostic::error(
                    "pin::version-constraint",
                    Some(requested_text.clone()),
                    format!(
                        "declared version `{}` does not match pinned version {}",
                        requested.version, bound_release.version
                    ),
                ));
                return Err(());
            }
            release = bound_release;
            content = bound_content;
        } else {
            warnings.push(
                Diagnostic::warning(
                    Severity::Medium,
                    "resolve::unpinned",
                    Some(requested_text.clone()),
                    format!("action `{requested}` is not pinned in {ACTION_PIN_FILE}"),
                )
                .with_help(format!(
                    "record the resolved version, Git tag and content digest in {ACTION_PIN_FILE}"
                )),
            );
            let all = self.registry.releases(&target_action);
            let Some(selected) =
                latest_compatible(self.registry, &target_action, &requested.version)
            else {
                if all.is_empty() {
                    errors.push(
                        Diagnostic::error(
                            "resolve::unknown-action",
                            Some(requested_text.clone()),
                            format!(
                                "action `{target_action}` is not present in the action registry"
                            ),
                        )
                        .with_help("check the organisation and repository name"),
                    );
                } else {
                    let versions: Vec<String> = all
                        .iter()
                        .map(|release| release.version.to_string())
                        .collect();
                    errors.push(
                        Diagnostic::error(
                            "resolve::unresolved-version",
                            Some(requested_text.clone()),
                            format!(
                                "no release of `{target_action}` matches `{}`",
                                requested.version
                            ),
                        )
                        .with_help(format!("available versions: {}", versions.join(", "))),
                    );
                }
                return Err(());
            };
            let Some(selected_content) = self.registry.content(&selected.digest) else {
                errors.push(Diagnostic::error(
                    "resolve::content-missing",
                    Some(requested_text.clone()),
                    format!(
                        "content digest `{}` for `{target_action}@{}` is missing from the registry",
                        selected.digest, selected.version
                    ),
                ));
                return Err(());
            };
            if selected_content.compute_digest() != selected.digest {
                errors.push(Diagnostic::error(
                    "resolve::content-digest-mismatch",
                    Some(requested_text.clone()),
                    format!(
                        "content for `{target_action}@{}` does not hash to its release digest `{}`",
                        selected.version, selected.digest
                    ),
                ));
                return Err(());
            }
            if let Err(message) = selected_content.manifest.validate() {
                errors.push(Diagnostic::error(
                    "resolve::invalid-manifest",
                    Some(requested_text.clone()),
                    format!("action manifest is invalid: {message}"),
                ));
                return Err(());
            }
            release = selected;
            content = selected_content;
        }

        // Closure metadata in a pin entry must match the composite manifest's
        // immediate dependencies.
        if let Some(entry) = pin_entry
            && content.manifest.runs.using == RunsKind::Composite
        {
            let actual: BTreeSet<String> = content
                .manifest
                .runs
                .steps
                .iter()
                .filter_map(|step| step.uses.as_deref())
                .map(|uses| uses.trim().to_string())
                .collect();
            let declared: BTreeSet<String> = entry
                .dependencies
                .iter()
                .map(|dependency| dependency.trim().to_string())
                .filter(|dependency| !dependency.is_empty())
                .collect();
            let mut closure_errors = Vec::new();
            for missing in actual.difference(&declared) {
                closure_errors.push(Diagnostic::error(
                    "pin::closure-mismatch",
                    Some(requested_text.clone()),
                    format!(
                        "composite action manifest uses `{missing}`, but the pin entry does not list it in `dependencies`"
                    ),
                ));
            }
            for extra in declared.difference(&actual) {
                closure_errors.push(Diagnostic::error(
                    "pin::closure-mismatch",
                    Some(requested_text.clone()),
                    format!(
                        "pin entry lists dependency `{extra}`, but the composite manifest does not use it"
                    ),
                ));
            }
            if !closure_errors.is_empty() {
                errors.extend(closure_errors);
                return Err(());
            }
        }

        // Hash blocklist is a hard failure for pins and renamed forks alike.
        if self.policy.is_blocked(self.registry, &release.digest) {
            errors.push(
                Diagnostic::error(
                    "action::blocked-hash",
                    Some(requested_text.clone()),
                    format!(
                        "content digest `{}` for `{target_action}@{}` is blocked by policy",
                        release.digest, release.version
                    ),
                )
                .with_help("choose a different action version or replace the action"),
            );
            return Err(());
        }

        let latest = latest_compatible(self.registry, &target_action, &requested.version);
        let mut fast_forwarded_from: Option<ActionRelease> = None;
        let mut stale = false;
        if pinned
            && let Some(latest) = &latest
            && latest.version > release.version
        {
            if self.policy.allows_fast_forward(&target_action) {
                if self.policy.is_blocked(self.registry, &latest.digest) {
                    errors.push(
                        Diagnostic::error(
                            "action::blocked-hash",
                            Some(requested_text.clone()),
                            format!(
                                "fast-forward target content digest `{}` for `{target_action}@{}` is blocked by policy",
                                latest.digest, latest.version
                            ),
                        )
                        .with_help("choose a different action version or replace the action"),
                    );
                    return Err(());
                }
                let Some(latest_content) = self.registry.content(&latest.digest) else {
                    errors.push(Diagnostic::error(
                        "resolve::content-missing",
                        Some(requested_text.clone()),
                        format!(
                            "content digest `{}` for `{target_action}@{}` is missing from the registry",
                            latest.digest, latest.version
                        ),
                    ));
                    return Err(());
                };
                if latest_content.compute_digest() != latest.digest {
                    errors.push(Diagnostic::error(
                        "resolve::content-digest-mismatch",
                        Some(requested_text.clone()),
                        format!(
                            "content for `{target_action}@{}` does not hash to its release digest `{}`",
                            latest.version, latest.digest
                        ),
                    ));
                    return Err(());
                }
                if let Err(message) = latest_content.manifest.validate() {
                    errors.push(Diagnostic::error(
                        "resolve::invalid-manifest",
                        Some(requested_text.clone()),
                        format!("action manifest is invalid: {message}"),
                    ));
                    return Err(());
                }
                let previous = std::mem::replace(&mut release, latest.clone());
                content = latest_content;
                fast_forwarded_from = Some(previous.clone());
                warnings.push(
                    Diagnostic::warning(
                        Severity::Low,
                        "action::fast-forward",
                        Some(requested_text.clone()),
                        format!(
                            "fast-forwarded `{requested}` from {} (tag `{}`, digest `{}`) to compatible version {} (tag `{}`, digest `{}`)",
                            previous.version,
                            previous.tag,
                            previous.digest,
                            release.version,
                            release.tag,
                            release.digest
                        ),
                    )
                    .with_help(format!(
                        "record version {}, tag `{}` and digest `{}` in {ACTION_PIN_FILE}",
                        release.version, release.tag, release.digest
                    )),
                );
                stale = previous.version < release.version;
            } else {
                stale = true;
                let (severity, code) = if direct {
                    (Severity::Medium, "action::stale-direct")
                } else {
                    (Severity::Low, "action::stale-transitive")
                };
                warnings.push(
                    Diagnostic::warning(
                        severity,
                        code,
                        Some(requested_text.clone()),
                        format!(
                            "pinned version {} of `{target_action}` is behind compatible version {} (tag `{}`, digest `{}`)",
                            release.version, latest.version, latest.tag, latest.digest
                        ),
                    )
                    .with_help(format!(
                        "update the pin to version {} or enable fast-forward policy for this action",
                        latest.version
                    )),
                );
            }
        }

        if let Some(deprecated) = &content.manifest.deprecated {
            let message = deprecated
                .message
                .clone()
                .unwrap_or_else(|| format!("action `{target_action}` is deprecated"));
            warnings.push(
                Diagnostic::warning(
                    Severity::Medium,
                    "action::deprecated",
                    Some(requested_text.clone()),
                    message,
                )
                .with_help(deprecated.hint()),
            );
        }
        if content.manifest.archived {
            warnings.push(
                Diagnostic::warning(
                    Severity::Medium,
                    "action::archived",
                    Some(requested_text.clone()),
                    format!("action `{target_action}` is archived"),
                )
                .with_help("replace the action with a maintained alternative"),
            );
        }

        let mut dependencies = Vec::new();
        let mut dependency_failed = false;
        if content.manifest.runs.using == RunsKind::Composite {
            for step in &content.manifest.runs.steps {
                let Some(uses) = &step.uses else {
                    continue;
                };
                let trimmed = uses.trim();
                let dependency_ref = match ActionRef::parse(trimmed) {
                    Ok(reference) => reference,
                    Err(error) => {
                        errors.push(Diagnostic::error(
                            "resolve::invalid-ref",
                            Some(requested_text.clone()),
                            format!("composite step `uses` `{uses}` is invalid: {error}"),
                        ));
                        dependency_failed = true;
                        continue;
                    }
                };
                let mut inputs = BTreeMap::new();
                for (name, value) in &step.with {
                    inputs.insert(name.clone(), serde_json::Value::String(value.clone()));
                }
                match self.resolve_inner(&dependency_ref, false, stack, errors) {
                    Ok(child) => dependencies.push(ResolvedDependency {
                        reference: trimmed.to_string(),
                        inputs,
                        action: Box::new(child),
                    }),
                    Err(()) => dependency_failed = true,
                }
            }
        }
        if dependency_failed {
            return Err(());
        }

        sort_diagnostics(&mut warnings);

        let archived_or_deprecated =
            content.manifest.archived || content.manifest.deprecated.is_some();
        let version_detail = format!(
            "declared {} ({}), resolved {}",
            requested.version,
            requested.version.kind_label(),
            release.version
        );
        let policy_checks = vec![
            PolicyCheck::new(
                "pin",
                if fast_forwarded_from.is_some() {
                    PolicyStatus::FastForward
                } else if pinned {
                    PolicyStatus::Pass
                } else {
                    PolicyStatus::Advisory
                },
                if let Some(previous) = &fast_forwarded_from {
                    format!(
                        "pin has {}, fast-forwarded to {}",
                        previous.version, release.version
                    )
                } else if pinned {
                    format!(
                        "pinned {} tag `{}` digest `{}`",
                        release.version, release.tag, release.digest
                    )
                } else {
                    format!(
                        "unpinned; resolved latest {} from registry",
                        release.version
                    )
                },
            ),
            PolicyCheck::new("version", PolicyStatus::Pass, version_detail),
            PolicyCheck::new(
                "blocklist",
                PolicyStatus::Pass,
                format!("digest `{}` is not blocked", release.digest),
            ),
            PolicyCheck::new(
                "lifecycle",
                if archived_or_deprecated {
                    PolicyStatus::Advisory
                } else {
                    PolicyStatus::Pass
                },
                if content.manifest.archived {
                    "archived".to_string()
                } else if content.manifest.deprecated.is_some() {
                    "deprecated".to_string()
                } else {
                    "active".to_string()
                },
            ),
            PolicyCheck::new(
                "staleness",
                if fast_forwarded_from.is_some() {
                    PolicyStatus::FastForward
                } else if stale {
                    PolicyStatus::Advisory
                } else {
                    PolicyStatus::Pass
                },
                if let Some(previous) = &fast_forwarded_from {
                    format!("fast-forwarded from {}", previous.version)
                } else if stale && let Some(latest) = &latest {
                    format!("latest compatible is {}", latest.version)
                } else {
                    "current".to_string()
                },
            ),
            PolicyCheck::new(
                "rename",
                if alias_changed {
                    PolicyStatus::Advisory
                } else {
                    PolicyStatus::Pass
                },
                if alias_changed {
                    format!("resolved to {}", target_action)
                } else {
                    "canonical action id".to_string()
                },
            ),
            PolicyCheck::new(
                "privileged",
                PolicyStatus::Pass,
                if content.manifest.privileged {
                    "privileged opt-in".to_string()
                } else {
                    "unprivileged (default)".to_string()
                },
            ),
        ];
        Ok(ResolvedAction {
            requested: requested_text,
            action: target_action,
            declared_version: requested.version.clone(),
            version: release.version,
            tag: release.tag,
            digest: release.digest,
            privileged: content.manifest.privileged,
            manifest: content.manifest,
            pinned,
            policy_checks,
            diagnostics: warnings,
            dependencies,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_forward_policy_matches_exact_and_namespace_prefixes() {
        let actions = ActionId::parse("actions/checkout").unwrap();
        let mut policy = ResolvePolicy::default();
        assert!(!policy.allows_fast_forward(&actions));
        policy.fast_forward.insert("actions/".to_string());
        assert!(policy.allows_fast_forward(&actions));
        let custom = ActionId::parse("acme/tool").unwrap();
        assert!(!policy.allows_fast_forward(&custom));
        policy.fast_forward.insert("acme/tool".to_string());
        assert!(policy.allows_fast_forward(&custom));
    }
}
