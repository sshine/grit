//! The Grit Actions pin file (`.grit/actions.pin`).
//!
//! The pin file records, for each declared action reference, the exact SemVer
//! version, Git tag and content digest. Every entry is a triple binding: the
//! three values must agree with the action registry. Composite actions also
//! list their immediate dependencies (`dependencies = [...]`), and each
//! transitive dependency is itself a `[[pin]]` entry, so validation can check
//! the complete closure.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::actions::diagnostics::{Diagnostic, Severity, sort_diagnostics};
use crate::actions::reference::{ActionId, ActionRef, SemVer, VersionReq};
use crate::actions::registry::{
    ActionContent, ActionRegistry, ActionRelease, validate_digest_format,
};
use crate::actions::resolver::{ResolvePolicy, resolve_alias_chain};

/// Canonical repository-relative path of the action pin file.
pub const ACTION_PIN_FILE: &str = ".grit/actions.pin";
/// Current pin file format version.
pub const PIN_FORMAT_VERSION: u32 = 1;

fn default_format_version() -> u32 {
    PIN_FORMAT_VERSION
}

/// Root pin file document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinFile {
    #[serde(default = "default_format_version")]
    pub version: u32,
    #[serde(default, rename = "pin")]
    pub pins: Vec<PinEntry>,
}

impl PinFile {
    pub fn new(pins: Vec<PinEntry>) -> Self {
        Self {
            version: PIN_FORMAT_VERSION,
            pins,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let file: Self =
            toml::from_str(raw).map_err(|error| format!("invalid pin file: {error}"))?;
        if file.version != PIN_FORMAT_VERSION {
            return Err(format!(
                "unsupported action pin file version {}: expected {PIN_FORMAT_VERSION}",
                file.version
            ));
        }
        Ok(file)
    }

    pub fn from_path(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|error| format!("read action pin file `{}`: {error}", path.display()))?;
        Self::parse(&raw)
    }

    pub fn to_toml(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|error| error.to_string())
    }

    pub fn write(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "create action pin directory `{}`: {error}",
                    parent.display()
                )
            })?;
        }
        let rendered = self.to_toml()?;
        std::fs::write(path, rendered)
            .map_err(|error| format!("write action pin file `{}`: {error}", path.display()))
    }

    /// Find the pin entry matching a requested reference by raw text or parsed
    /// reference equality.
    pub fn lookup(&self, requested: &ActionRef) -> Option<&PinEntry> {
        self.pins.iter().find(|entry| {
            entry.reference.trim() == requested.to_string()
                || ActionRef::parse(&entry.reference)
                    .map(|parsed| &parsed == requested)
                    .unwrap_or(false)
        })
    }

    pub fn lookup_text(&self, reference: &str) -> Option<&PinEntry> {
        let trimmed = reference.trim();
        if let Ok(parsed) = ActionRef::parse(trimmed) {
            return self.lookup(&parsed);
        }
        self.pins
            .iter()
            .find(|entry| entry.reference.trim() == trimmed)
    }
}

/// One pin binding a declared reference to version, tag and content digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinEntry {
    #[serde(rename = "ref")]
    pub reference: String,
    pub action: String,
    pub version: String,
    pub tag: String,
    pub digest: String,
    /// Immediate dependency references of a composite action. Each referenced
    /// action also has its own `[[pin]]` entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
}

impl PinEntry {
    pub fn from_release(
        reference: impl Into<String>,
        release: &ActionRelease,
        dependencies: Vec<String>,
    ) -> Self {
        Self {
            reference: reference.into(),
            action: release.action.to_string(),
            version: release.version.to_string(),
            tag: release.tag.clone(),
            digest: release.digest.clone(),
            dependencies,
        }
    }
}

/// Result of checking a version/tag/digest triple-binding against a registry.
pub(crate) fn validate_triple_binding<R: ActionRegistry + ?Sized>(
    registry: &R,
    action: &ActionId,
    version: &SemVer,
    tag: &str,
    digest: &str,
    action_ref: &str,
) -> Result<(ActionRelease, ActionContent), Vec<Diagnostic>> {
    if let Err(message) = validate_digest_format(digest) {
        return Err(vec![Diagnostic::error(
            "pin::invalid-digest",
            Some(action_ref.to_string()),
            message,
        )]);
    }
    let mut errors = Vec::new();
    let releases = registry.releases(action);
    let by_version = releases
        .iter()
        .find(|release| &release.version == version)
        .cloned();
    let by_tag = releases.iter().find(|release| release.tag == tag).cloned();

    let release = match by_version {
        Some(release) => {
            if release.tag != tag {
                errors.push(Diagnostic::error(
                    "pin::tag-mismatch",
                    Some(action_ref.to_string()),
                    format!(
                        "version {version} of `{action}` is bound to Git tag `{}` in the registry, but the pin records `{tag}`",
                        release.tag
                    ),
                ));
            }
            if release.digest != digest {
                errors.push(Diagnostic::error(
                    "pin::digest-mismatch",
                    Some(action_ref.to_string()),
                    format!(
                        "version {version} of `{action}` has content digest `{}` in the registry, but the pin records `{digest}`",
                        release.digest
                    ),
                ));
            }
            Some(release)
        }
        None => {
            errors.push(Diagnostic::error(
                "pin::version-not-found",
                Some(action_ref.to_string()),
                format!("`{action}@{version}` is not present in the action registry"),
            ));
            None
        }
    };

    match &by_tag {
        Some(tag_release) => {
            if tag_release.version != *version {
                errors.push(Diagnostic::error(
                    "pin::tag-mismatch",
                    Some(action_ref.to_string()),
                    format!(
                        "Git tag `{tag}` of `{action}` now resolves to version {}, but the pin records version {version} (retagged action)",
                        tag_release.version
                    ),
                ));
            }
            if tag_release.digest != digest {
                errors.push(Diagnostic::error(
                    "pin::digest-mismatch",
                    Some(action_ref.to_string()),
                    format!(
                        "Git tag `{tag}` of `{action}` resolves to content digest `{}`, but the pin records `{digest}`",
                        tag_release.digest
                    ),
                ));
            }
        }
        None => {
            if release.is_none() {
                errors.push(Diagnostic::error(
                    "pin::tag-not-found",
                    Some(action_ref.to_string()),
                    format!("Git tag `{tag}` of `{action}` is not present in the action registry"),
                ));
            } else {
                errors.push(Diagnostic::error(
                    "pin::tag-not-found",
                    Some(action_ref.to_string()),
                    format!(
                        "Git tag `{tag}` of `{action}` does not exist for version {version} (tag may have moved or been deleted)"
                    ),
                ));
            }
        }
    }

    let content = registry.content(digest);
    if content.is_none()
        && !errors
            .iter()
            .any(|error| error.code == "pin::digest-mismatch")
    {
        errors.push(Diagnostic::error(
            "pin::digest-missing",
            Some(action_ref.to_string()),
            format!(
                "content digest `{digest}` of `{action}` is not present in the action registry"
            ),
        ));
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    let release = release.expect("version release exists when no errors were recorded");
    let content = content.expect("content exists when no errors were recorded");
    let computed = content.compute_digest();
    if computed != release.digest {
        return Err(vec![Diagnostic::error(
            "pin::digest-mismatch",
            Some(action_ref.to_string()),
            format!(
                "content registered for `{action}@{version}` hashes to `{computed}`, but the release digest is `{}`",
                release.digest
            ),
        )]);
    }
    if let Err(message) = content.manifest.validate() {
        return Err(vec![Diagnostic::error(
            "pin::invalid-manifest",
            Some(action_ref.to_string()),
            format!("action manifest is invalid: {message}"),
        )]);
    }
    Ok((release, content))
}

/// Summary of validating a pin file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinValidationReport {
    pub pins_validated: usize,
    pub diagnostics: Vec<Diagnostic>,
}

impl PinValidationReport {
    pub fn has_errors(&self) -> bool {
        self.diagnostics.iter().any(Diagnostic::is_error)
    }

    pub fn error_count(&self) -> usize {
        self.diagnostics.iter().filter(|d| d.is_error()).count()
    }

    pub fn warning_count(&self) -> usize {
        self.diagnostics.iter().filter(|d| !d.is_error()).count()
    }
}

/// Validate every pin entry's triple binding, lifecycle warnings, staleness and
/// composite closure against `registry`.
pub fn validate_pin_file<R: ActionRegistry + ?Sized>(
    registry: &R,
    pins: &PinFile,
    policy: &ResolvePolicy,
) -> PinValidationReport {
    let mut diagnostics = Vec::new();
    if pins.version != PIN_FORMAT_VERSION {
        diagnostics.push(Diagnostic::error(
            "pin::unsupported-version",
            None,
            format!(
                "unsupported action pin file version {}: expected {PIN_FORMAT_VERSION}",
                pins.version
            ),
        ));
        return PinValidationReport {
            pins_validated: 0,
            diagnostics,
        };
    }

    // Duplicate declaration check.
    let mut seen_refs = BTreeSet::new();
    for entry in &pins.pins {
        let key = entry.reference.trim().to_string();
        if !seen_refs.insert(key.clone()) {
            diagnostics.push(Diagnostic::error(
                "pin::duplicate",
                Some(key),
                "duplicate action pin entry",
            ));
        }
    }

    // Which references are transitive (used as a dependency by some pin)?
    let mut transitive_refs = BTreeSet::new();
    for entry in &pins.pins {
        for dependency in &entry.dependencies {
            transitive_refs.insert(dependency.trim().to_string());
        }
    }

    // Immediate manifest dependencies indexed by pin reference text.
    let mut manifest_dependencies: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for entry in &pins.pins {
        let entry_ref = entry.reference.trim().to_string();
        let parsed_ref = match ActionRef::parse(&entry.reference) {
            Ok(parsed) => parsed,
            Err(error) => {
                diagnostics.push(Diagnostic::error(
                    "pin::invalid-ref",
                    Some(entry_ref),
                    error.to_string(),
                ));
                continue;
            }
        };
        let declared_action = match ActionId::parse(&entry.action) {
            Ok(action) => action,
            Err(error) => {
                diagnostics.push(Diagnostic::error(
                    "pin::invalid-action",
                    Some(entry_ref),
                    error.to_string(),
                ));
                continue;
            }
        };
        let (target_action, alias_diagnostics) =
            match resolve_alias_chain(registry, &parsed_ref.action, &entry_ref) {
                Ok(result) => result,
                Err(errors) => {
                    diagnostics.extend(errors);
                    continue;
                }
            };
        diagnostics.extend(alias_diagnostics);
        if declared_action != target_action && declared_action != parsed_ref.action {
            diagnostics.push(Diagnostic::error(
                "pin::action-mismatch",
                Some(entry_ref.clone()),
                format!(
                    "pin entry records action `{declared_action}`, but reference `{}` resolves to `{target_action}`",
                    entry.reference
                ),
            ));
        }
        let version = match SemVer::parse(&entry.version) {
            Ok(version) => version,
            Err(error) => {
                diagnostics.push(Diagnostic::error(
                    "pin::invalid-version",
                    Some(entry_ref),
                    error.to_string(),
                ));
                continue;
            }
        };

        if let Err(error) = validate_digest_format(&entry.digest) {
            diagnostics.push(Diagnostic::error(
                "pin::invalid-digest",
                Some(entry_ref.clone()),
                error,
            ));
        } else if registry.is_blocked(&entry.digest)
            || policy.blocked_digests.contains(&entry.digest)
        {
            diagnostics.push(Diagnostic::error(
                "action::blocked-hash",
                Some(entry_ref.clone()),
                format!("content digest `{}` is blocked by policy", entry.digest),
            ));
        }

        match validate_triple_binding(
            registry,
            &target_action,
            &version,
            &entry.tag,
            &entry.digest,
            &entry_ref,
        ) {
            Ok((release, content)) => {
                if !parsed_ref.version.matches(&release.version) {
                    diagnostics.push(Diagnostic::error(
                        "pin::version-constraint",
                        Some(entry_ref.clone()),
                        format!(
                            "declared version `{}` does not match pinned version {}",
                            parsed_ref.version, release.version
                        ),
                    ));
                }
                let manifest = content.manifest().clone();
                if manifest.archived {
                    diagnostics.push(Diagnostic::warning(
                        Severity::Medium,
                        "action::archived",
                        Some(entry_ref.clone()),
                        format!("action `{target_action}` is archived"),
                    ));
                }
                if let Some(deprecated) = &manifest.deprecated {
                    let message = deprecated
                        .message
                        .clone()
                        .unwrap_or_else(|| format!("action `{target_action}` is deprecated"));
                    diagnostics.push(
                        Diagnostic::warning(
                            Severity::Medium,
                            "action::deprecated",
                            Some(entry_ref.clone()),
                            message,
                        )
                        .with_help(deprecated.hint()),
                    );
                }
                let direct = !transitive_refs.contains(&entry_ref);
                if let Some(latest) =
                    latest_compatible(registry, &target_action, &parsed_ref.version)
                    && latest.version > release.version
                {
                    let (severity, code) = if direct {
                        (Severity::Medium, "action::stale-direct")
                    } else {
                        (Severity::Low, "action::stale-transitive")
                    };
                    diagnostics.push(
                        Diagnostic::warning(
                            severity,
                            code,
                            Some(entry_ref.clone()),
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
                if manifest.runs.using == crate::actions::manifest::RunsKind::Composite {
                    let mut deps = BTreeSet::new();
                    for step in &manifest.runs.steps {
                        if let Some(uses) = &step.uses {
                            deps.insert(uses.trim().to_string());
                        }
                    }
                    manifest_dependencies.insert(entry_ref.clone(), deps);
                }
            }
            Err(errors) => diagnostics.extend(errors),
        }
    }

    // Closure validation: declared dependency lists, missing closure entries
    // and cycles across composite actions.
    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in &pins.pins {
        let entry_ref = entry.reference.trim().to_string();
        let Some(actual_deps) = manifest_dependencies.get(&entry_ref) else {
            continue;
        };
        let declared: BTreeSet<String> = entry
            .dependencies
            .iter()
            .map(|dep| dep.trim().to_string())
            .filter(|dep| !dep.is_empty())
            .collect();
        for missing in actual_deps.difference(&declared) {
            diagnostics.push(Diagnostic::error(
                "pin::closure-mismatch",
                Some(entry_ref.clone()),
                format!(
                    "composite action manifest uses `{missing}`, but the pin entry does not list it in `dependencies`"
                ),
            ));
        }
        for extra in declared.difference(actual_deps) {
            diagnostics.push(Diagnostic::error(
                "pin::closure-mismatch",
                Some(entry_ref.clone()),
                format!(
                    "pin entry lists dependency `{extra}`, but the composite action manifest does not use it"
                ),
            ));
        }
        let mut targets = Vec::new();
        for dependency in actual_deps {
            match find_matching_pin(pins, dependency) {
                Some(target) => {
                    let key = target.reference.trim().to_string();
                    if key != entry_ref {
                        targets.push(key);
                    } else {
                        diagnostics.push(Diagnostic::error(
                            "pin::closure-cycle",
                            Some(entry_ref.clone()),
                            format!("composite action `{entry_ref}` depends on itself"),
                        ));
                    }
                }
                None => {
                    diagnostics.push(
                        Diagnostic::error(
                            "pin::closure-missing",
                            Some(entry_ref.clone()),
                            format!(
                                "composite action dependency `{dependency}` is missing from the pin file"
                            ),
                        )
                        .with_help(format!("add a `[[pin]]` entry for `{dependency}`")),
                    );
                }
            }
        }
        targets.sort();
        targets.dedup();
        edges.insert(entry_ref, targets);
    }
    detect_closure_cycles(&edges, &mut diagnostics);

    sort_diagnostics(&mut diagnostics);
    PinValidationReport {
        pins_validated: pins.pins.len(),
        diagnostics,
    }
}

pub(crate) fn latest_compatible<R: ActionRegistry + ?Sized>(
    registry: &R,
    action: &ActionId,
    requirement: &VersionReq,
) -> Option<ActionRelease> {
    registry
        .releases(action)
        .into_iter()
        .filter(|release| requirement.matches(&release.version))
        .max_by(|a, b| a.version.cmp(&b.version))
}

fn find_matching_pin<'a>(pins: &'a PinFile, dependency: &str) -> Option<&'a PinEntry> {
    if let Ok(parsed) = ActionRef::parse(dependency) {
        return pins.lookup(&parsed);
    }
    pins.pins
        .iter()
        .find(|entry| entry.reference.trim() == dependency.trim())
}

fn detect_closure_cycles(edges: &BTreeMap<String, Vec<String>>, diagnostics: &mut Vec<Diagnostic>) {
    let mut marks: BTreeMap<String, u8> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    for start in edges.keys() {
        if marks.get(start).copied().unwrap_or(0) == 0 {
            visit_cycle(start, edges, &mut marks, &mut stack, diagnostics);
        }
    }
}

fn visit_cycle(
    node: &str,
    edges: &BTreeMap<String, Vec<String>>,
    marks: &mut BTreeMap<String, u8>,
    stack: &mut Vec<String>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    marks.insert(node.to_string(), 1);
    stack.push(node.to_string());
    if let Some(nexts) = edges.get(node) {
        for next in nexts {
            match marks.get(next).copied().unwrap_or(0) {
                1 => {
                    let start = stack.iter().position(|item| item == next).unwrap_or(0);
                    let mut cycle = stack[start..].to_vec();
                    cycle.push(next.clone());
                    diagnostics.push(
                        Diagnostic::error(
                            "pin::closure-cycle",
                            Some(node.to_string()),
                            format!("composite action dependency cycle: {}", cycle.join(" -> ")),
                        )
                        .with_help("remove the cycle from the composite action manifests"),
                    );
                }
                0 => visit_cycle(next, edges, marks, stack, diagnostics),
                _ => {}
            }
        }
    }
    stack.pop();
    marks.insert(node.to_string(), 2);
}
