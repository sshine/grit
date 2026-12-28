//! Permission specs for CI workflows and job-token capability derivation.
//!
//! Grit's canonical authorization vocabulary is **actions** (for example
//! `contents:read`, `release:write` or `runner:exec`). A job token carries
//! Whittle capability strings derived from a workflow's effective permissions.
//! The workflow dialect accepts both GitHub-style permission mappings and
//! explicit Grit action / capability lists.
//!
//! Canonical terminology note: the key `capabilities:` in the YAML dialect is
//! reserved for explicit Whittle capability grants; Grit actions themselves are
//! always called actions and token scopes are called scopes.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_yaml::Value;

/// Every Grit action accepted in CI permission specs.
///
/// This list deliberately mirrors `crate::model::Action` plus the CI-only
/// `runner:exec` and `runner:manage` actions. It is kept local so the CI module
/// does not race with edits to `model.rs`; reconcile with `Action::ALL` when the
/// runner actions are merged into the model.
pub const ALLOWED_ACTIONS: [&str; 13] = [
    "org:read",
    "org:manage",
    "repo:create",
    "repo:manage",
    "contents:read",
    "contents:write",
    "ref:force",
    "ref:delete",
    "release:read",
    "release:write",
    "rule:manage",
    "runner:exec",
    "runner:manage",
];

/// Entry point for checking whether a string names a known Grit action.
pub fn is_known_action(action: &str) -> bool {
    ALLOWED_ACTIONS.contains(&action)
}

/// Whether an action applies to refs and can carry a ref pattern.
pub fn is_ref_scoped_action(action: &str) -> bool {
    matches!(
        action,
        "contents:read"
            | "contents:write"
            | "ref:force"
            | "ref:delete"
            | "release:read"
            | "release:write"
    )
}

/// Repository identity used when rendering same-repository capabilities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoRef {
    pub org: String,
    pub repo: String,
}

impl RepoRef {
    pub fn new(org: impl Into<String>, repo: impl Into<String>) -> Self {
        Self {
            org: org.into(),
            repo: repo.into(),
        }
    }
}

/// The resource a permission grant applies to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantTarget {
    /// The job's own repository, rendered as `grit:repo:<org>/<repo>:...`.
    SameRepo,
    /// An explicit repository, optionally narrowed to one ref pattern.
    Repo {
        org: String,
        repo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ref_pattern: Option<String>,
    },
    /// An organisation-level capability grant.
    Org { org: String },
    /// A complete Whittle capability string passed through unchanged.
    RawCapability(String),
}

/// One grant: an action and the target it applies to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Grant {
    pub action: String,
    pub target: GrantTarget,
}

/// A parsed `permissions:` value.
///
/// An empty spec (`permissions: {}`) grants nothing. An omitted `permissions`
/// key is represented by `None` on the workflow/job and resolves to
/// [`default_permissions`] (`contents:read` on the repository).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionsSpec {
    pub grants: Vec<Grant>,
}

impl PermissionsSpec {
    pub fn empty() -> Self {
        Self { grants: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }
}

impl FromStr for PermissionsSpec {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let parsed: Value = serde_yaml::from_str(value)
            .map_err(|error| format!("invalid permissions YAML: {error}"))?;
        parse_permissions_value(&parsed)
    }
}

/// Default permissions when neither workflow nor job specifies `permissions`.
pub fn default_permissions() -> PermissionsSpec {
    PermissionsSpec {
        grants: vec![Grant {
            action: "contents:read".to_string(),
            target: GrantTarget::SameRepo,
        }],
    }
}

fn all_read_grants() -> Vec<Grant> {
    ["contents:read", "release:read"]
        .into_iter()
        .map(same_repo_grant)
        .collect()
}

fn all_write_grants() -> Vec<Grant> {
    [
        "contents:read",
        "contents:write",
        "release:read",
        "release:write",
    ]
    .into_iter()
    .map(same_repo_grant)
    .collect()
}

fn same_repo_grant(action: &str) -> Grant {
    Grant {
        action: action.to_string(),
        target: GrantTarget::SameRepo,
    }
}

/// Parse a YAML `permissions:` value into a [`PermissionsSpec`].
///
/// Accepted forms:
/// - a mapping with GitHub-style action keys (`contents`, `release`/`releases`,
///   `rule`/`rules`, `runner`, `org`, `repo`, `ref`, `all`) plus an optional
///   reserved `capabilities:` list;
/// - a sequence of action names or capability references;
/// - a single action name, capability reference, `read-all` or `write-all`.
pub fn parse_permissions_value(value: &Value) -> Result<PermissionsSpec, String> {
    let mut grants = Vec::new();
    match value {
        Value::String(text) => {
            let text = text.trim();
            if text.is_empty() {
                return Err("permissions string must not be empty".to_string());
            }
            match text.to_ascii_lowercase().as_str() {
                "read-all" => grants.extend(all_read_grants()),
                "write-all" => grants.extend(all_write_grants()),
                _ => grants.push(parse_grant_element(text)?),
            }
        }
        Value::Sequence(items) => {
            for item in items {
                let text = expect_string(item, "permissions list entry")?;
                grants.push(parse_grant_element(text)?);
            }
        }
        Value::Mapping(map) => {
            for (key, entry) in map {
                let key = key
                    .as_str()
                    .ok_or_else(|| "permission mapping keys must be strings".to_string())?;
                let normalized = key.to_ascii_lowercase();
                match normalized.as_str() {
                    "capabilities" => match entry {
                        Value::String(text) => {
                            grants.push(parse_grant_element(text)?);
                        }
                        Value::Sequence(items) => {
                            for item in items {
                                let text = expect_string(item, "`capabilities` list entry")?;
                                grants.push(parse_grant_element(text)?);
                            }
                        }
                        other => {
                            return Err(format!(
                                "`capabilities` must be a list of capability strings, got {}",
                                yaml_kind(other)
                            ));
                        }
                    },
                    "all" => {
                        let level = expect_string(entry, "`all` permission")?.to_ascii_lowercase();
                        match level.as_str() {
                            "read" => grants.extend(all_read_grants()),
                            "write" => grants.extend(all_write_grants()),
                            "none" => {}
                            other => {
                                return Err(format!(
                                    "`all` permission must be read, write or none, got `{other}`"
                                ));
                            }
                        }
                    }
                    "contents" => {
                        let level =
                            expect_string(entry, "`contents` permission")?.to_ascii_lowercase();
                        match level.as_str() {
                            "read" => grants.push(same_repo_grant("contents:read")),
                            "write" => {
                                grants.push(same_repo_grant("contents:read"));
                                grants.push(same_repo_grant("contents:write"));
                            }
                            "none" => {}
                            other => {
                                return Err(format!(
                                    "`contents` permission must be read, write or none, got `{other}`"
                                ));
                            }
                        }
                    }
                    "release" | "releases" => {
                        let level =
                            expect_string(entry, "`release` permission")?.to_ascii_lowercase();
                        match level.as_str() {
                            "read" => grants.push(same_repo_grant("release:read")),
                            "write" => {
                                grants.push(same_repo_grant("release:read"));
                                grants.push(same_repo_grant("release:write"));
                            }
                            "none" => {}
                            other => {
                                return Err(format!(
                                    "`release` permission must be read, write or none, got `{other}`"
                                ));
                            }
                        }
                    }
                    "rule" | "rules" => {
                        let level = expect_string(entry, "`rule` permission")?.to_ascii_lowercase();
                        match level.as_str() {
                            "manage" => grants.push(same_repo_grant("rule:manage")),
                            "none" => {}
                            other => {
                                return Err(format!(
                                    "`rule` permission must be manage or none, got `{other}`"
                                ));
                            }
                        }
                    }
                    "runner" => {
                        let level =
                            expect_string(entry, "`runner` permission")?.to_ascii_lowercase();
                        match level.as_str() {
                            "exec" => grants.push(same_repo_grant("runner:exec")),
                            "manage" => grants.push(same_repo_grant("runner:manage")),
                            "none" => {}
                            other => {
                                return Err(format!(
                                    "`runner` permission must be exec, manage or none, got `{other}`"
                                ));
                            }
                        }
                    }
                    "org" => {
                        let level = expect_string(entry, "`org` permission")?.to_ascii_lowercase();
                        match level.as_str() {
                            "read" => grants.push(same_repo_grant("org:read")),
                            "manage" => grants.push(same_repo_grant("org:manage")),
                            "none" => {}
                            other => {
                                return Err(format!(
                                    "`org` permission must be read, manage or none, got `{other}`"
                                ));
                            }
                        }
                    }
                    "repo" => {
                        let level = expect_string(entry, "`repo` permission")?.to_ascii_lowercase();
                        match level.as_str() {
                            "create" => grants.push(same_repo_grant("repo:create")),
                            "manage" => grants.push(same_repo_grant("repo:manage")),
                            "none" => {}
                            other => {
                                return Err(format!(
                                    "`repo` permission must be create, manage or none, got `{other}`"
                                ));
                            }
                        }
                    }
                    "ref" => {
                        let level = expect_string(entry, "`ref` permission")?.to_ascii_lowercase();
                        match level.as_str() {
                            "force" => grants.push(same_repo_grant("ref:force")),
                            "delete" => grants.push(same_repo_grant("ref:delete")),
                            "none" => {}
                            other => {
                                return Err(format!(
                                    "`ref` permission must be force, delete or none, got `{other}`"
                                ));
                            }
                        }
                    }
                    _ => {
                        return Err(format!(
                            "unsupported permission key `{key}`; expected contents, release, rule, runner, org, repo, ref, all or capabilities"
                        ));
                    }
                }
            }
        }
        other => {
            return Err(format!(
                "permissions must be a mapping, list or string, got {}",
                yaml_kind(other)
            ));
        }
    }
    grants.sort();
    grants.dedup();
    Ok(PermissionsSpec { grants })
}

/// Parse one grant element: a Grit action name or a capability reference.
pub fn parse_grant_element(text: &str) -> Result<Grant, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("empty permission grant".to_string());
    }
    if is_known_action(text) {
        return Ok(Grant {
            action: text.to_string(),
            target: GrantTarget::SameRepo,
        });
    }
    if text.starts_with("grit:") {
        validate_raw_capability(text)?;
        return Ok(Grant {
            action: raw_capability_action(text),
            target: GrantTarget::RawCapability(text.to_string()),
        });
    }
    if let Some(rest) = text.strip_prefix("repo:") {
        return parse_repo_shorthand(rest);
    }
    if let Some(rest) = text.strip_prefix("org:") {
        return parse_org_shorthand(rest);
    }
    Err(format!("unknown action or capability reference `{text}`"))
}

fn parse_repo_shorthand(rest: &str) -> Result<Grant, String> {
    let (resource, action_and_ref) = rest.split_once(':').ok_or_else(|| {
        format!(
            "malformed repository capability `repo:{rest}`; expected `repo:<org>/<repo>:<action>[@<ref-pattern>]`"
        )
    })?;
    let (org, repo) = resource.split_once('/').ok_or_else(|| {
        format!(
            "malformed repository capability `repo:{rest}`; expected `repo:<org>/<repo>:<action>[@<ref-pattern>]`"
        )
    })?;
    validate_name_segment(org, "organisation")?;
    validate_name_segment(repo, "repository")?;
    let (action, ref_pattern) = match action_and_ref.split_once('@') {
        Some((action, pattern)) => {
            if pattern.trim().is_empty() {
                return Err(format!(
                    "repository capability `repo:{rest}` has an empty ref pattern after `@`"
                ));
            }
            if pattern.chars().any(char::is_whitespace) {
                return Err(format!(
                    "repository capability `repo:{rest}` has whitespace in its ref pattern"
                ));
            }
            (action, Some(pattern.to_string()))
        }
        None => (action_and_ref, None),
    };
    if !is_known_action(action) {
        return Err(format!(
            "unknown action `{action}` in repository capability `repo:{rest}`"
        ));
    }
    if ref_pattern.is_some() && !is_ref_scoped_action(action) {
        return Err(format!(
            "ref pattern is only allowed for ref-scoped actions, not `{action}`"
        ));
    }
    Ok(Grant {
        action: action.to_string(),
        target: GrantTarget::Repo {
            org: org.to_string(),
            repo: repo.to_string(),
            ref_pattern,
        },
    })
}

fn parse_org_shorthand(rest: &str) -> Result<Grant, String> {
    let (org, action) = rest.split_once(':').ok_or_else(|| {
        format!("malformed organisation capability `org:{rest}`; expected `org:<org>:<action>`")
    })?;
    validate_name_segment(org, "organisation")?;
    if action.contains('@') {
        return Err(format!(
            "organisation capability `org:{rest}` does not accept a ref pattern"
        ));
    }
    if !is_known_action(action) {
        return Err(format!(
            "unknown action `{action}` in organisation capability `org:{rest}`"
        ));
    }
    Ok(Grant {
        action: action.to_string(),
        target: GrantTarget::Org {
            org: org.to_string(),
        },
    })
}

fn validate_name_segment(segment: &str, what: &str) -> Result<(), String> {
    if segment.is_empty() {
        return Err(format!("{what} name must not be empty"));
    }
    if segment
        .chars()
        .any(|ch| ch.is_whitespace() || matches!(ch, ':' | '@' | '/' | '?' | '#'))
    {
        return Err(format!(
            "{what} name `{segment}` contains an unsupported character"
        ));
    }
    Ok(())
}

fn validate_raw_capability(raw: &str) -> Result<(), String> {
    let Some(rest) = raw.strip_prefix("grit:") else {
        return Err(format!(
            "malformed capability string `{raw}`; expected prefix `grit:`"
        ));
    };
    if rest.is_empty() || rest.chars().any(char::is_whitespace) {
        return Err(format!(
            "malformed capability string `{raw}`; expected `grit:<resource>:<action>`"
        ));
    }
    if !rest.contains(':') {
        return Err(format!(
            "malformed capability string `{raw}`; expected `grit:<resource>:<action>`"
        ));
    }
    Ok(())
}

fn raw_capability_action(raw: &str) -> String {
    let without_query = raw.split_once('?').map(|(head, _)| head).unwrap_or(raw);
    for action in ALLOWED_ACTIONS {
        if without_query.ends_with(&format!(":{action}")) {
            return action.to_string();
        }
    }
    raw.to_string()
}

impl Grant {
    /// Validate the grant's action and target syntax.
    pub fn validate(&self) -> Result<(), String> {
        match &self.target {
            GrantTarget::RawCapability(raw) => validate_raw_capability(raw),
            GrantTarget::SameRepo => {
                if is_known_action(&self.action) {
                    Ok(())
                } else {
                    Err(format!("unknown action `{}`", self.action))
                }
            }
            GrantTarget::Org { org } => {
                validate_name_segment(org, "organisation")?;
                if is_known_action(&self.action) {
                    Ok(())
                } else {
                    Err(format!("unknown action `{}`", self.action))
                }
            }
            GrantTarget::Repo {
                org,
                repo,
                ref_pattern,
            } => {
                validate_name_segment(org, "organisation")?;
                validate_name_segment(repo, "repository")?;
                if !is_known_action(&self.action) {
                    return Err(format!("unknown action `{}`", self.action));
                }
                if let Some(pattern) = ref_pattern {
                    if pattern.trim().is_empty() || pattern.chars().any(char::is_whitespace) {
                        return Err(
                            "ref pattern must be a non-empty string without whitespace".to_string()
                        );
                    }
                    if !is_ref_scoped_action(&self.action) {
                        return Err(format!(
                            "ref pattern is only allowed for ref-scoped actions, not `{}`",
                            self.action
                        ));
                    }
                }
                Ok(())
            }
        }
    }

    /// Render this grant as one Whittle capability string per applicable ref.
    ///
    /// For a same-repository ref-scoped grant, the default allowed refs are the
    /// triggering ref (when it is a branch or tag) plus the default branch.
    /// Explicit `repo:` grants with a `@ref-pattern` use exactly that pattern;
    /// explicit `repo:` grants without one are unconstrained.
    pub fn to_capability_strings(
        &self,
        repo: &RepoRef,
        default_branch: &str,
        trigger_ref: &str,
        context: &str,
    ) -> Vec<String> {
        let _ = context;
        match &self.target {
            GrantTarget::RawCapability(raw) => vec![raw.clone()],
            GrantTarget::Org { org } => {
                vec![format!("grit:org:{org}:{}", self.action)]
            }
            GrantTarget::Repo {
                org,
                repo,
                ref_pattern,
            } => {
                let base = format!("grit:repo:{org}/{repo}:{}", self.action);
                match ref_pattern {
                    Some(pattern) => vec![format!("{base}?ref={pattern}")],
                    None => vec![base],
                }
            }
            GrantTarget::SameRepo => {
                let base = format!("grit:repo:{}/{}:{}", repo.org, repo.repo, self.action);
                if is_ref_scoped_action(&self.action) {
                    let refs = default_ref_patterns(default_branch, trigger_ref);
                    if refs.is_empty() {
                        vec![base]
                    } else {
                        refs.into_iter()
                            .map(|r| format!("{base}?ref={r}"))
                            .collect()
                    }
                } else {
                    vec![base]
                }
            }
        }
    }

    /// Render a single capability string for this grant.
    ///
    /// When a same-repository ref-scoped grant expands to several ref-scoped
    /// capabilities (triggering ref plus default branch), this returns the
    /// first in deterministic order; use [`Grant::to_capability_strings`] for
    /// the complete set.
    pub fn to_capability_string(
        &self,
        repo: &RepoRef,
        default_branch: &str,
        trigger_ref: &str,
        context: &str,
    ) -> String {
        self.to_capability_strings(repo, default_branch, trigger_ref, context)
            .into_iter()
            .next()
            .unwrap_or_default()
    }
}

fn default_ref_patterns(default_branch: &str, trigger_ref: &str) -> Vec<String> {
    let mut refs = BTreeSet::new();
    if is_full_trigger_ref(trigger_ref) {
        refs.insert(trigger_ref.to_string());
    }
    if !default_branch.is_empty() {
        refs.insert(default_branch.to_string());
    }
    refs.into_iter().collect()
}

fn is_full_trigger_ref(reference: &str) -> bool {
    ["refs/heads/", "refs/tags/"].iter().any(|prefix| {
        reference
            .strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty())
    })
}

/// Input to job-token capability derivation.
#[derive(Clone, Debug)]
pub struct JobCapabilityInput<'a> {
    pub repo_org: &'a str,
    pub repo_name: &'a str,
    /// Full default branch ref, for example `refs/heads/main`.
    pub default_branch: &'a str,
    /// Full triggering ref, for example `refs/heads/feature/x`, or empty.
    pub trigger_ref: &'a str,
    pub trigger_event: &'a str,
    pub effective_permissions: &'a PermissionsSpec,
    /// When true, add the delegation capability so the job can delegate to
    /// sub-agents.
    pub delegable: bool,
}

/// Capability string added to job tokens that may delegate to sub-agents.
pub const DELEGATION_CAPABILITY: &str = "delegation:token:*:delegate";

/// Derive the sorted, deduplicated Whittle capabilities for a job token.
///
/// Returns an empty list when no permissions are granted and `delegable` is
/// false (a job with no forge access). Malformed grants and unknown action
/// names are rejected.
pub fn derive_job_capabilities(input: &JobCapabilityInput<'_>) -> Result<Vec<String>, String> {
    if input.repo_org.is_empty() || input.repo_name.is_empty() {
        return Err("repository organisation and name must not be empty".to_string());
    }
    let repo = RepoRef::new(input.repo_org, input.repo_name);
    let mut capabilities = BTreeSet::new();
    for grant in &input.effective_permissions.grants {
        grant.validate()?;
        for capability in grant.to_capability_strings(
            &repo,
            input.default_branch,
            input.trigger_ref,
            input.trigger_event,
        ) {
            capabilities.insert(capability);
        }
    }
    if input.delegable {
        capabilities.insert(DELEGATION_CAPABILITY.to_string());
    }
    Ok(capabilities.into_iter().collect())
}

fn expect_string<'a>(value: &'a Value, what: &str) -> Result<&'a str, String> {
    value
        .as_str()
        .ok_or_else(|| format!("{what} must be a string, got {}", yaml_kind(value)))
}

fn yaml_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Sequence(_) => "a list",
        Value::Mapping(_) => "a mapping",
        Value::Tagged(_) => "a tagged value",
    }
}

impl fmt::Display for PermissionsSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.grants.is_empty() {
            return f.write_str("(none)");
        }
        let rendered: Vec<String> = self
            .grants
            .iter()
            .map(|grant| match &grant.target {
                GrantTarget::SameRepo => grant.action.clone(),
                GrantTarget::Repo {
                    org,
                    repo,
                    ref_pattern,
                } => match ref_pattern {
                    Some(pattern) => format!("repo:{org}/{repo}:{}@{pattern}", grant.action),
                    None => format!("repo:{org}/{repo}:{}", grant.action),
                },
                GrantTarget::Org { org } => format!("org:{org}:{}", grant.action),
                GrantTarget::RawCapability(raw) => raw.clone(),
            })
            .collect();
        f.write_str(&rendered.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Result<PermissionsSpec, String> {
        yaml.parse()
    }

    fn derive(
        permissions: &PermissionsSpec,
        trigger_ref: &str,
        delegable: bool,
    ) -> Result<Vec<String>, String> {
        derive_job_capabilities(&JobCapabilityInput {
            repo_org: "acme",
            repo_name: "widget",
            default_branch: "refs/heads/main",
            trigger_ref,
            trigger_event: "push",
            effective_permissions: permissions,
            delegable,
        })
    }

    #[test]
    fn mapping_read_write_expansion() {
        let spec = parse("contents: write\nrelease: write\n").unwrap();
        let caps = derive(&spec, "refs/heads/feature/x", false).unwrap();
        assert_eq!(
            caps,
            vec![
                "grit:repo:acme/widget:contents:read?ref=refs/heads/feature/x",
                "grit:repo:acme/widget:contents:read?ref=refs/heads/main",
                "grit:repo:acme/widget:contents:write?ref=refs/heads/feature/x",
                "grit:repo:acme/widget:contents:write?ref=refs/heads/main",
                "grit:repo:acme/widget:release:read?ref=refs/heads/feature/x",
                "grit:repo:acme/widget:release:read?ref=refs/heads/main",
                "grit:repo:acme/widget:release:write?ref=refs/heads/feature/x",
                "grit:repo:acme/widget:release:write?ref=refs/heads/main",
            ]
        );
    }

    #[test]
    fn mapping_aliases_and_none() {
        let spec = parse(
            "releases: read\nrules: manage\nrunner: exec\norg: manage\nrepo: create\nref: force\n",
        )
        .unwrap();
        let mut actions: Vec<&str> = spec.grants.iter().map(|g| g.action.as_str()).collect();
        actions.sort();
        assert_eq!(
            actions,
            vec![
                "org:manage",
                "ref:force",
                "release:read",
                "repo:create",
                "rule:manage",
                "runner:exec",
            ]
        );
        let none = parse("contents: none\nrunner: none\n").unwrap();
        assert!(none.is_empty());
    }

    #[test]
    fn empty_mapping_grants_nothing_and_omitted_defaults_to_read() {
        let empty = parse("{}").unwrap();
        assert!(empty.is_empty());
        assert!(derive(&empty, "refs/heads/main", false).unwrap().is_empty());

        let default = default_permissions();
        assert_eq!(default.grants.len(), 1);
        assert_eq!(default.grants[0].action, "contents:read");
        assert_eq!(
            derive(&default, "refs/heads/main", false).unwrap(),
            vec!["grit:repo:acme/widget:contents:read?ref=refs/heads/main"]
        );
    }

    #[test]
    fn default_refs_include_trigger_and_default_branch() {
        let spec = parse("contents: read").unwrap();
        let caps = derive(&spec, "refs/tags/v1.0.0", false).unwrap();
        assert_eq!(
            caps,
            vec![
                "grit:repo:acme/widget:contents:read?ref=refs/heads/main",
                "grit:repo:acme/widget:contents:read?ref=refs/tags/v1.0.0",
            ]
        );
        let same = derive(&spec, "refs/heads/main", false).unwrap();
        assert_eq!(
            same,
            vec!["grit:repo:acme/widget:contents:read?ref=refs/heads/main"]
        );
        let no_trigger = derive(&spec, "", false).unwrap();
        assert_eq!(
            no_trigger,
            vec!["grit:repo:acme/widget:contents:read?ref=refs/heads/main"]
        );
    }

    #[test]
    fn cross_repo_shorthand_and_org_and_raw_capabilities() {
        let spec = parse(
            "- repo:other/shared:contents:read@refs/heads/*\n\
             - repo:other/shared:release:write\n\
             - org:acme:org:read\n\
             - grit:repo:third/thing:contents:write?ref=refs/heads/release\n",
        )
        .unwrap();
        let caps = derive(&spec, "refs/heads/main", false).unwrap();
        assert_eq!(
            caps,
            vec![
                "grit:org:acme:org:read",
                "grit:repo:other/shared:contents:read?ref=refs/heads/*",
                "grit:repo:other/shared:release:write",
                "grit:repo:third/thing:contents:write?ref=refs/heads/release",
            ]
        );
    }

    #[test]
    fn mapping_capabilities_reserved_key() {
        let spec = parse(
            "contents: read\ncapabilities:\n  - repo:other/shared:release:read@refs/tags/*\n  - org:acme:org:read\n",
        )
        .unwrap();
        let caps = derive(&spec, "refs/heads/main", false).unwrap();
        assert_eq!(
            caps,
            vec![
                "grit:org:acme:org:read",
                "grit:repo:acme/widget:contents:read?ref=refs/heads/main",
                "grit:repo:other/shared:release:read?ref=refs/tags/*",
            ]
        );
    }

    #[test]
    fn non_ref_scoped_actions_have_no_ref_query() {
        let spec = parse("- rule:manage\n- runner:manage\n- repo:manage\n").unwrap();
        let caps = derive(&spec, "refs/heads/main", false).unwrap();
        assert_eq!(
            caps,
            vec![
                "grit:repo:acme/widget:repo:manage",
                "grit:repo:acme/widget:rule:manage",
                "grit:repo:acme/widget:runner:manage",
            ]
        );
    }

    #[test]
    fn read_all_and_write_all() {
        let read = parse("read-all").unwrap();
        assert_eq!(
            read.grants
                .iter()
                .map(|g| g.action.as_str())
                .collect::<Vec<_>>(),
            vec!["contents:read", "release:read"]
        );
        let write = parse("write-all").unwrap();
        assert_eq!(
            write
                .grants
                .iter()
                .map(|g| g.action.as_str())
                .collect::<Vec<_>>(),
            vec![
                "contents:read",
                "contents:write",
                "release:read",
                "release:write"
            ]
        );
    }

    #[test]
    fn delegation_toggle() {
        let empty = PermissionsSpec::empty();
        assert!(derive(&empty, "refs/heads/main", false).unwrap().is_empty());
        assert_eq!(
            derive(&empty, "refs/heads/main", true).unwrap(),
            vec!["delegation:token:*:delegate"]
        );
        let read = parse("contents: read").unwrap();
        let caps = derive(&read, "refs/heads/main", true).unwrap();
        assert_eq!(
            caps,
            vec![
                "delegation:token:*:delegate",
                "grit:repo:acme/widget:contents:read?ref=refs/heads/main",
            ]
        );
    }

    #[test]
    fn grant_to_capability_string_primary() {
        let grant = Grant {
            action: "contents:read".to_string(),
            target: GrantTarget::SameRepo,
        };
        let repo = RepoRef::new("acme", "widget");
        assert_eq!(
            grant.to_capability_string(&repo, "refs/heads/main", "refs/heads/main", "ctx"),
            "grit:repo:acme/widget:contents:read?ref=refs/heads/main"
        );
        let explicit = Grant {
            action: "contents:write".to_string(),
            target: GrantTarget::Repo {
                org: "other".to_string(),
                repo: "shared".to_string(),
                ref_pattern: Some("refs/heads/*".to_string()),
            },
        };
        assert_eq!(
            explicit.to_capability_string(&repo, "refs/heads/main", "refs/heads/main", "ctx"),
            "grit:repo:other/shared:contents:write?ref=refs/heads/*"
        );
    }

    #[test]
    fn malformed_capabilities_are_rejected() {
        for bad in [
            "not-an-action",
            "repo:acme/widget",
            "repo:acme/widget:",
            "repo:acme/widget:bogus:action",
            "repo:acme/widget:contents:read@",
            "repo:acme/widget:contents:read@refs/heads/ma in",
            "repo:acme/widget:rule:manage@refs/heads/main",
            "org:acme",
            "org:acme:",
            "org:acme:bogus",
            "org:acme:org:read@refs/heads/main",
            "grit:",
            "grit:onlyone",
            "grit:repo:acme/widget:contents:read with space",
        ] {
            assert!(
                parse_grant_element(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
        assert!(parse("contents: bogus").is_err());
        assert!(parse("unknown: read").is_err());
        assert!(parse("contents: read\ncapabilities: 42").is_err());
        assert!(parse("[123]").is_err());
        assert!(parse("42").is_err());
    }

    #[test]
    fn manual_invalid_grant_rejected_in_derive() {
        let spec = PermissionsSpec {
            grants: vec![Grant {
                action: "bogus:action".to_string(),
                target: GrantTarget::SameRepo,
            }],
        };
        assert!(derive(&spec, "refs/heads/main", false).is_err());

        let bad_repo_ref = PermissionsSpec {
            grants: vec![Grant {
                action: "rule:manage".to_string(),
                target: GrantTarget::Repo {
                    org: "acme".to_string(),
                    repo: "other".to_string(),
                    ref_pattern: Some("refs/heads/main".to_string()),
                },
            }],
        };
        assert!(derive(&bad_repo_ref, "refs/heads/main", false).is_err());
    }

    #[test]
    fn list_form_and_single_string_form() {
        let list = parse("[contents:read, release:write]").unwrap();
        assert_eq!(list.grants.len(), 2);
        let single = parse("contents:read").unwrap();
        assert_eq!(single.grants.len(), 1);
        assert_eq!(single.grants[0].action, "contents:read");
    }
}
