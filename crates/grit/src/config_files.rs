//! TOML schemas and validation for the reserved `_config` repositories.
//!
//! The configuration repository is the human-editable source of truth for an
//! organisation's settings. SQLite remains a rebuildable projection used by
//! policy checks and the read API.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::model::{Action, SubjectRef, VisibilityPreset};
use crate::rules::{RuleFile, RuleSpec};

pub const ROOT_ORG: &str = "_root";
pub const CONFIG_REPO: &str = "_config";
pub const ROOT_CONFIG_FILE: &str = "config.toml";
pub const ROOT_ORG_TEMPLATE_FILE: &str = "org-template.toml";
pub const ROOT_REPO_DEFAULTS_FILE: &str = "repo-defaults.toml";
pub const ROOT_ORGS_FILE: &str = "orgs.toml";
pub const ORG_FILE: &str = "org.toml";
pub const DEFAULTS_FILE: &str = "defaults.toml";
pub const MAX_REPO_DESCRIPTION_CHARS: usize = 350;

/// Current configuration/RBAC schema version. Increment when adding a
/// migration in `rbac_migrations.rs` and bump it during startup migration.
pub const CURRENT_SCHEMA_VERSION: u32 = 2;

pub const DEFAULT_SITE_TITLE: &str = "grit";
pub const DEFAULT_SITE_SUBTITLE: &str = "git forge";
pub const DEFAULT_SITE_DESCRIPTION: &str =
    "A minimal OIDC-first Git forge built on Enroute. Sign in to see private repositories.";

pub fn repo_file_path(repo_name: &str) -> String {
    format!("repos/{repo_name}.toml")
}

pub fn rule_file_path(repo_name: &str) -> String {
    format!("rules/{repo_name}.toml")
}

pub fn is_hidden_repo_name(repo_name: &str) -> bool {
    repo_name.starts_with('_')
}

pub fn is_reserved_repo_name(repo_name: &str) -> bool {
    repo_name == CONFIG_REPO
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootConfigFile {
    /// Configuration migration schema version; missing in older configs.
    #[serde(default)]
    pub schema_version: u32,
    pub gitops: GitopsSettings,
    pub display: DisplaySettings,
    #[serde(default)]
    pub site: SiteSettings,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SiteSettings {
    pub title: String,
    pub subtitle: String,
    pub description: String,
}

impl Default for SiteSettings {
    fn default() -> Self {
        Self {
            title: DEFAULT_SITE_TITLE.to_string(),
            subtitle: DEFAULT_SITE_SUBTITLE.to_string(),
            description: DEFAULT_SITE_DESCRIPTION.to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitopsSettings {
    pub allow_mutations: bool,
}

/// A component in the right-hand repository sidebar.
///
/// The `[display] repo_sidebar` list in `_root/_config/config.toml` selects
/// which components render and in what order. Omitting a component hides it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoSidebarComponent {
    About,
    Contributors,
    Releases,
    Languages,
    CommandLine,
}

impl RepoSidebarComponent {
    pub const ALL: [Self; 5] = [
        Self::About,
        Self::Contributors,
        Self::Releases,
        Self::Languages,
        Self::CommandLine,
    ];

    pub const DEFAULT_ORDER: [Self; 5] = [
        Self::About,
        Self::Contributors,
        Self::Releases,
        Self::Languages,
        Self::CommandLine,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::About => "about",
            Self::Contributors => "contributors",
            Self::Releases => "releases",
            Self::Languages => "languages",
            Self::CommandLine => "command_line",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::About => "About",
            Self::Contributors => "Contributors",
            Self::Releases => "Releases",
            Self::Languages => "Languages",
            Self::CommandLine => "Command line",
        }
    }
}

impl FromStr for RepoSidebarComponent {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "about" => Ok(Self::About),
            "contributors" => Ok(Self::Contributors),
            "releases" => Ok(Self::Releases),
            "languages" => Ok(Self::Languages),
            "command_line" => Ok(Self::CommandLine),
            other => Err(format!(
                "unknown right-hand bar component `{other}`; allowed values: {}",
                Self::ALL
                    .iter()
                    .map(|component| component.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
}

pub fn default_repo_sidebar() -> Vec<RepoSidebarComponent> {
    RepoSidebarComponent::DEFAULT_ORDER.to_vec()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplaySettings {
    pub hide_underscore_repos: bool,
    #[serde(default = "default_true")]
    pub hide_unauthorized_pages: bool,
    #[serde(default = "default_repo_sidebar")]
    pub repo_sidebar: Vec<RepoSidebarComponent>,
}

fn default_true() -> bool {
    true
}

impl Default for RootConfigFile {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            gitops: GitopsSettings {
                allow_mutations: true,
            },
            display: DisplaySettings {
                hide_underscore_repos: true,
                hide_unauthorized_pages: true,
                repo_sidebar: default_repo_sidebar(),
            },
            site: SiteSettings::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgsFile {
    pub orgs: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgFile {
    pub org: OrgSettings,
    #[serde(default, rename = "binding", skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<BindingSpec>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgSettings {
    #[serde(default)]
    pub description: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoDefaultsFile {
    pub repo: RepoDefaults,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoDefaults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub immutable_releases: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoFile {
    pub repo: RepoSection,
    #[serde(default, rename = "binding", skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<BindingSpec>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoSection {
    /// Human-readable repository description. Always rendered, defaulting to
    /// an empty string so the field is discoverable in configuration files.
    #[serde(default)]
    pub description: String,
    /// Stable Enroute storage key. Preserved across repository renames and
    /// written back when a GitOps-created repository is first reconciled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_key: Option<String>,
    /// Optional base repository in the same organisation whose settings and
    /// bindings are inherited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extends: Option<String>,
    /// Live configuration source repository in the same organisation. When
    /// set, this repository resolves all configuration from the source and
    /// cannot declare other settings, bindings or rules of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived: Option<bool>,
    /// When true, published releases lock their assets, tag, and deletion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub immutable_releases: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingSpec {
    pub subject: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_pattern: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedBinding {
    pub subject: String,
    pub action: Action,
    pub ref_pattern: Option<String>,
}

impl BindingSpec {
    pub fn validate(&self) -> Result<ValidatedBinding, String> {
        let subject = SubjectRef::from_str(&self.subject)
            .map_err(|error| format!("invalid binding subject: {error}"))?
            .to_string();
        let action = Action::from_str(&self.action)
            .map_err(|error| format!("invalid binding action: {error}"))?;
        if !action.is_ref_scoped() && self.ref_pattern.is_some() {
            return Err(format!(
                "action `{action}` is not ref-scoped and cannot have a ref_pattern"
            ));
        }
        Ok(ValidatedBinding {
            subject,
            action,
            ref_pattern: self.ref_pattern.clone(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedRepo {
    pub name: String,
    pub description: String,
    pub storage_key: Option<String>,
    pub visibility: VisibilityPreset,
    pub default_branch: String,
    pub archived: bool,
    pub immutable_releases: bool,
    pub bindings: Vec<ValidatedBinding>,
    pub rules: Vec<RuleSpec>,
    pub hidden: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedOrgConfig {
    pub description: String,
    pub org_bindings: Vec<ValidatedBinding>,
    pub repos: BTreeMap<String, ResolvedRepo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootConfigBundle {
    pub config: RootConfigFile,
    pub org_template: OrgFile,
    pub repo_defaults: RepoDefaultsFile,
    pub orgs: Vec<String>,
}

impl Default for RootConfigBundle {
    fn default() -> Self {
        Self {
            config: RootConfigFile::default(),
            org_template: OrgFile::default(),
            repo_defaults: RepoDefaultsFile {
                repo: RepoDefaults {
                    visibility: Some("internal".to_string()),
                    default_branch: Some("main".to_string()),
                    archived: None,
                    immutable_releases: None,
                },
            },
            orgs: Vec::new(),
        }
    }
}

pub fn parse_root_config(text: &str) -> Result<RootConfigFile, String> {
    toml::from_str(text).map_err(|error| format!("parse {ROOT_CONFIG_FILE}: {error}"))
}

pub fn parse_org_file(text: &str) -> Result<OrgFile, String> {
    toml::from_str(text).map_err(|error| format!("parse {ORG_FILE}: {error}"))
}

pub fn parse_repo_defaults(text: &str) -> Result<RepoDefaultsFile, String> {
    toml::from_str(text).map_err(|error| format!("parse {DEFAULTS_FILE}: {error}"))
}

pub fn parse_repo_file(path: &str, text: &str) -> Result<RepoFile, String> {
    let value: RepoFile = toml::from_str(text).map_err(|error| format!("parse {path}: {error}"))?;
    if value.repo == RepoSection::default() && !text.contains("[repo]") && value.bindings.is_empty()
    {
        return Err(format!("{path}: missing [repo] settings section"));
    }
    Ok(value)
}

pub fn parse_orgs_file(text: &str) -> Result<OrgsFile, String> {
    toml::from_str(text).map_err(|error| format!("parse {ROOT_ORGS_FILE}: {error}"))
}

pub fn render_root_config(config: &RootConfigFile) -> Result<String, String> {
    toml::to_string_pretty(config).map_err(|error| format!("render {ROOT_CONFIG_FILE}: {error}"))
}

pub fn render_org_file(org: &OrgFile) -> Result<String, String> {
    toml::to_string_pretty(org).map_err(|error| format!("render {ORG_FILE}: {error}"))
}

pub fn render_repo_defaults(defaults: &RepoDefaultsFile) -> Result<String, String> {
    toml::to_string_pretty(defaults).map_err(|error| format!("render {DEFAULTS_FILE}: {error}"))
}

pub fn render_repo_file(repo: &RepoFile) -> Result<String, String> {
    if repo.repo.config_from.is_some() && repo.repo.description.is_empty() {
        let mut value = toml::Value::try_from(repo)
            .map_err(|error| format!("render repository config: {error}"))?;
        if let Some(table) = value.get_mut("repo").and_then(toml::Value::as_table_mut) {
            table.remove("description");
        }
        return toml::to_string_pretty(&value)
            .map_err(|error| format!("render repository config: {error}"));
    }
    toml::to_string_pretty(repo).map_err(|error| format!("render repository config: {error}"))
}

/// Copy a source repository's resolved configuration into an independent
/// repository file (and optional rules file) for a new snapshot repository.
///
/// The new repository gets its own name and storage key but no `extends` or
/// `config_from` relationship. Destructuring `ResolvedRepo` here makes new
/// resolved configuration fields fail to compile until snapshot handling is
/// updated.
pub fn snapshot_repo_config(
    storage_key: String,
    source: &ResolvedRepo,
) -> (RepoFile, Option<RuleFile>) {
    let ResolvedRepo {
        name: _,
        description,
        storage_key: _,
        visibility,
        default_branch,
        archived,
        immutable_releases,
        bindings,
        rules,
        hidden: _,
    } = source;
    let repo_file = RepoFile {
        repo: RepoSection {
            description: description.clone(),
            storage_key: Some(storage_key),
            extends: None,
            config_from: None,
            visibility: Some(visibility.as_str().to_string()),
            default_branch: Some(default_branch.clone()),
            archived: Some(*archived),
            immutable_releases: Some(*immutable_releases),
        },
        bindings: bindings
            .iter()
            .map(|binding| BindingSpec {
                subject: binding.subject.clone(),
                action: binding.action.as_str().to_string(),
                ref_pattern: binding.ref_pattern.clone(),
            })
            .collect(),
    };
    let rule_file = if rules.is_empty() {
        None
    } else {
        Some(RuleFile {
            rules: rules.clone(),
        })
    };
    (repo_file, rule_file)
}

/// Where a repository's effective rules come from after following
/// `config_from` edges within an organisation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveRulesSource {
    /// Immediate `config_from` source declared by the repository, if any.
    pub config_from: Option<String>,
    /// Repository whose `rules/<name>.toml` supplies the effective rules.
    pub rule_repo: String,
}

/// Follow `config_from` edges from `repo_name` through the organisation's
/// repository files. Missing or malformed repository definitions and cycles
/// stop the walk defensively; configuration validation reports those cases as
/// diagnostics, so they cannot normally be committed.
pub fn effective_rules_source(
    files: &BTreeMap<String, String>,
    repo_name: &str,
) -> Result<EffectiveRulesSource, String> {
    let mut immediate = None;
    let mut current = repo_name.to_string();
    let mut seen = BTreeSet::new();
    loop {
        if !seen.insert(current.clone()) {
            break;
        }
        let path = repo_file_path(&current);
        let Some(text) = files.get(&path) else {
            break;
        };
        let repo = parse_repo_file(&path, text)?;
        let Some(source) = repo.repo.config_from else {
            break;
        };
        if source == current || seen.contains(&source) {
            break;
        }
        if immediate.is_none() {
            immediate = Some(source.clone());
        }
        current = source;
    }
    Ok(EffectiveRulesSource {
        config_from: immediate,
        rule_repo: current,
    })
}

/// Names of repositories in `files` whose `config_from` points at `source`.
pub fn config_from_referrers(
    files: &BTreeMap<String, String>,
    source: &str,
) -> Result<Vec<String>, String> {
    let mut referrers = Vec::new();
    for (path, text) in files {
        let Some(rest) = path.strip_prefix("repos/") else {
            continue;
        };
        let Some(name) = rest.strip_suffix(".toml") else {
            continue;
        };
        if name == source {
            continue;
        }
        let repo = parse_repo_file(path, text)?;
        if repo.repo.config_from.as_deref() == Some(source) {
            referrers.push(name.to_string());
        }
    }
    referrers.sort();
    Ok(referrers)
}

pub fn render_orgs_file(orgs: &[String]) -> Result<String, String> {
    let mut names = orgs.to_vec();
    names.sort();
    names.dedup();
    toml::to_string_pretty(&OrgsFile { orgs: names })
        .map_err(|error| format!("render {ROOT_ORGS_FILE}: {error}"))
}

pub fn validate_root_files(files: &BTreeMap<String, String>) -> Result<RootConfigBundle, String> {
    let report = crate::config_validate::validate_config_files(
        crate::config_validate::ConfigKind::Root,
        files,
    );
    if !report.is_valid() {
        return Err(report.render_human());
    }
    let config_text = files
        .get(ROOT_CONFIG_FILE)
        .ok_or_else(|| format!("{ROOT_CONFIG_FILE} is required"))?;
    let config = parse_root_config(config_text)?;
    let template_text = files
        .get(ROOT_ORG_TEMPLATE_FILE)
        .ok_or_else(|| format!("{ROOT_ORG_TEMPLATE_FILE} is required"))?;
    let org_template = parse_org_file(template_text)
        .map_err(|error| error.replace(ORG_FILE, ROOT_ORG_TEMPLATE_FILE))?;
    validate_org_file(&org_template)?;
    let defaults_text = files
        .get(ROOT_REPO_DEFAULTS_FILE)
        .ok_or_else(|| format!("{ROOT_REPO_DEFAULTS_FILE} is required"))?;
    let repo_defaults = parse_repo_defaults(defaults_text)
        .map_err(|error| error.replace(DEFAULTS_FILE, ROOT_REPO_DEFAULTS_FILE))?;
    validate_repo_defaults(&repo_defaults)?;
    let orgs_text = files
        .get(ROOT_ORGS_FILE)
        .ok_or_else(|| format!("{ROOT_ORGS_FILE} is required"))?;
    let orgs = parse_orgs_file(orgs_text)?;
    for org in &orgs.orgs {
        validate_org_name(org)?;
        if org == ROOT_ORG {
            return Err(format!(
                "`{ROOT_ORG}` is reserved and cannot be listed in {ROOT_ORGS_FILE}"
            ));
        }
    }
    reject_unknown_root_toml(files)?;
    Ok(RootConfigBundle {
        config,
        org_template,
        repo_defaults,
        orgs: orgs.orgs,
    })
}

fn reject_unknown_root_toml(files: &BTreeMap<String, String>) -> Result<(), String> {
    let allowed = [
        ROOT_CONFIG_FILE,
        ROOT_ORG_TEMPLATE_FILE,
        ROOT_REPO_DEFAULTS_FILE,
        ROOT_ORGS_FILE,
    ];
    for path in files.keys() {
        if path.ends_with(".toml") && !allowed.contains(&path.as_str()) {
            return Err(format!("unexpected configuration file `{path}`"));
        }
    }
    Ok(())
}

pub fn validate_org_name(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.len() <= 100
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if valid {
        Ok(())
    } else {
        Err(format!(
            "invalid organisation name `{name}`: use ASCII letters, digits, `.`, `_` and `-`"
        ))
    }
}

pub fn validate_repo_name(name: &str) -> Result<(), String> {
    validate_org_name(name).map_err(|_| {
        format!("invalid repository name `{name}`: use ASCII letters, digits, `.`, `_` and `-`")
    })
}

pub fn validate_repo_description(description: &str) -> Result<(), String> {
    if description.chars().count() > MAX_REPO_DESCRIPTION_CHARS {
        return Err(format!(
            "repository description must be at most {MAX_REPO_DESCRIPTION_CHARS} characters"
        ));
    }
    Ok(())
}

pub fn normalize_branch(input: &str) -> Result<String, String> {
    let branch = if input.starts_with("refs/heads/") {
        input.to_string()
    } else {
        format!("refs/heads/{input}")
    };
    let tail = branch
        .strip_prefix("refs/heads/")
        .ok_or_else(|| format!("invalid default branch `{input}`"))?;
    if tail.is_empty()
        || tail.contains("..")
        || tail.contains("//")
        || tail.ends_with('/')
        || tail.chars().any(char::is_whitespace)
    {
        return Err(format!("invalid default branch `{input}`"));
    }
    Ok(branch)
}

fn validate_org_file(org: &OrgFile) -> Result<Vec<ValidatedBinding>, String> {
    org.bindings
        .iter()
        .map(BindingSpec::validate)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("{ORG_FILE}: {error}"))
}

fn validate_repo_defaults(defaults: &RepoDefaultsFile) -> Result<(), String> {
    if let Some(visibility) = &defaults.repo.visibility {
        VisibilityPreset::from_str(visibility)
            .map_err(|error| format!("{DEFAULTS_FILE}: {error}"))?;
    }
    if let Some(branch) = &defaults.repo.default_branch {
        normalize_branch(branch).map_err(|error| format!("{DEFAULTS_FILE}: {error}"))?;
    }
    Ok(())
}

fn parse_repo_files(
    files: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, RepoFile>, String> {
    let mut repos = BTreeMap::new();
    for (path, text) in files {
        if let Some(rest) = path.strip_prefix("repos/")
            && let Some(name) = rest.strip_suffix(".toml")
        {
            if name.is_empty() || name.contains('/') {
                return Err(format!("invalid repository configuration path `{path}`"));
            }
            validate_repo_name(name)?;
            let repo = parse_repo_file(path, text)?;
            repos.insert(name.to_string(), repo);
            continue;
        }
        if path.starts_with("rules/") && path.ends_with(".toml") {
            continue;
        }
        if path.ends_with(".toml") && !matches!(path.as_str(), ORG_FILE | DEFAULTS_FILE) {
            return Err(format!("unexpected configuration file `{path}`"));
        }
    }
    Ok(repos)
}

fn parse_rule_files(
    files: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, RuleFile>, String> {
    let mut rules = BTreeMap::new();
    for (path, text) in files {
        let Some(rest) = path.strip_prefix("rules/") else {
            continue;
        };
        let Some(name) = rest.strip_suffix(".toml") else {
            if path.ends_with(".toml") || path.contains('/') {
                return Err(format!("invalid rules configuration path `{path}`"));
            }
            continue;
        };
        if name.is_empty() || name.contains('/') {
            return Err(format!("invalid rules configuration path `{path}`"));
        }
        validate_repo_name(name)?;
        let file = crate::rules::parse_rule_file(path, text)?;
        rules.insert(name.to_string(), file);
    }
    Ok(rules)
}

pub fn validate_org_files(files: &BTreeMap<String, String>) -> Result<ResolvedOrgConfig, String> {
    let report = crate::config_validate::validate_config_files(
        crate::config_validate::ConfigKind::Org,
        files,
    );
    if !report.is_valid() {
        return Err(report.render_human());
    }
    resolve_org_files(files)
}

fn resolve_org_files(files: &BTreeMap<String, String>) -> Result<ResolvedOrgConfig, String> {
    let org_text = files
        .get(ORG_FILE)
        .ok_or_else(|| format!("{ORG_FILE} is required"))?;
    let org_file = parse_org_file(org_text)?;
    let org_bindings = validate_org_file(&org_file)?;
    let defaults_text = files
        .get(DEFAULTS_FILE)
        .ok_or_else(|| format!("{DEFAULTS_FILE} is required"))?;
    let defaults = parse_repo_defaults(defaults_text)?;
    validate_repo_defaults(&defaults)?;
    let repo_files = parse_repo_files(files)?;
    let rule_files = parse_rule_files(files)?;
    if !repo_files.contains_key(CONFIG_REPO) {
        return Err(format!(
            "{} is required to configure the reserved `{CONFIG_REPO}` repository",
            repo_file_path(CONFIG_REPO)
        ));
    }
    for name in rule_files.keys() {
        if !repo_files.contains_key(name) {
            return Err(format!(
                "{}: rules file references undefined repository `{name}`",
                rule_file_path(name)
            ));
        }
    }

    let mut resolved = BTreeMap::new();
    for name in repo_files.keys() {
        let mut stack = BTreeSet::new();
        let repo = resolve_repo(name, &repo_files, &rule_files, &defaults, &mut stack)?;
        resolved.insert(name.clone(), repo);
    }
    Ok(ResolvedOrgConfig {
        description: org_file.org.description,
        org_bindings,
        repos: resolved,
    })
}

fn resolve_repo(
    name: &str,
    repo_files: &BTreeMap<String, RepoFile>,
    rule_files: &BTreeMap<String, RuleFile>,
    defaults: &RepoDefaultsFile,
    stack: &mut BTreeSet<String>,
) -> Result<ResolvedRepo, String> {
    if !stack.insert(name.to_string()) {
        return Err(format!(
            "repository config inheritance cycle includes `{name}`"
        ));
    }
    let file = repo_files
        .get(name)
        .ok_or_else(|| format!("repository `{name}` is not defined"))?;
    if let Some(source_name) = file.repo.config_from.as_deref() {
        if source_name == name {
            return Err(format!(
                "repository `{name}` cannot use itself as config_from"
            ));
        }
        let source = resolve_repo(source_name, repo_files, rule_files, defaults, stack)?;
        stack.remove(name);
        return Ok(ResolvedRepo {
            name: name.to_string(),
            description: source.description,
            storage_key: file.repo.storage_key.clone(),
            visibility: source.visibility,
            default_branch: source.default_branch,
            archived: source.archived,
            immutable_releases: source.immutable_releases,
            bindings: source.bindings,
            rules: source.rules,
            hidden: is_hidden_repo_name(name),
        });
    }
    let own_bindings = file
        .bindings
        .iter()
        .map(BindingSpec::validate)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("{}: {error}", repo_file_path(name)))?;

    let (base_visibility, base_branch, base_archived, base_immutable_releases, mut bindings) =
        if let Some(base_name) = &file.repo.extends {
            if base_name == name {
                return Err(format!("repository `{name}` cannot extend itself"));
            }
            let base = resolve_repo(base_name, repo_files, rule_files, defaults, stack)?;
            (
                Some(base.visibility),
                Some(base.default_branch),
                Some(base.archived),
                Some(base.immutable_releases),
                base.bindings,
            )
        } else {
            (None, None, None, None, Vec::new())
        };
    bindings.extend(own_bindings);
    bindings.sort_by(|a, b| {
        (&a.subject, a.action.as_str(), &a.ref_pattern).cmp(&(
            &b.subject,
            b.action.as_str(),
            &b.ref_pattern,
        ))
    });
    bindings.dedup_by(|a, b| {
        a.subject == b.subject && a.action == b.action && a.ref_pattern == b.ref_pattern
    });

    let visibility = match &file.repo.visibility {
        Some(value) => VisibilityPreset::from_str(value)
            .map_err(|error| format!("{}: {error}", repo_file_path(name)))?,
        None => match base_visibility {
            Some(value) => value,
            None => match &defaults.repo.visibility {
                Some(value) => VisibilityPreset::from_str(value)
                    .map_err(|error| format!("{DEFAULTS_FILE}: {error}"))?,
                None => VisibilityPreset::Private,
            },
        },
    };
    let default_branch =
        match &file.repo.default_branch {
            Some(value) => normalize_branch(value)
                .map_err(|error| format!("{}: {error}", repo_file_path(name)))?,
            None => match base_branch {
                Some(value) => value,
                None => match &defaults.repo.default_branch {
                    Some(value) => normalize_branch(value)
                        .map_err(|error| format!("{DEFAULTS_FILE}: {error}"))?,
                    None => "refs/heads/main".to_string(),
                },
            },
        };
    let archived = file
        .repo
        .archived
        .or(base_archived)
        .or(defaults.repo.archived)
        .unwrap_or(false);
    let immutable_releases = file
        .repo
        .immutable_releases
        .or(base_immutable_releases)
        .or(defaults.repo.immutable_releases)
        .unwrap_or(false);

    let rules = rule_files
        .get(name)
        .map(|rule_file| rule_file.rules.clone())
        .unwrap_or_default();
    for rule in &rules {
        rule.validate_for_repo(name, &default_branch)?;
    }
    stack.remove(name);
    Ok(ResolvedRepo {
        name: name.to_string(),
        description: file.repo.description.clone(),
        storage_key: file.repo.storage_key.clone(),
        visibility,
        default_branch,
        archived,
        immutable_releases,
        bindings,
        rules,
        hidden: is_hidden_repo_name(name),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn org_files() -> BTreeMap<String, String> {
        BTreeMap::from([
            (
                ORG_FILE.to_string(),
                r#"
[org]
description = "Acme"

[[binding]]
subject = "user:alice"
action = "org:manage"
"#
                .to_string(),
            ),
            (
                DEFAULTS_FILE.to_string(),
                r#"
[repo]
visibility = "internal"
default_branch = "main"
"#
                .to_string(),
            ),
            (
                repo_file_path("base").to_string(),
                r#"
[repo]
storage_key = "repo-base"
visibility = "public"

[[binding]]
subject = "group:devs"
action = "contents:read"
"#
                .to_string(),
            ),
            (
                repo_file_path("widget").to_string(),
                r#"
[repo]
storage_key = "repo-widget"
extends = "base"
default_branch = "trunk"
"#
                .to_string(),
            ),
            (
                repo_file_path(CONFIG_REPO).to_string(),
                r#"
[repo]
storage_key = "repo-config"
visibility = "private"
"#
                .to_string(),
            ),
        ])
    }

    #[test]
    fn parses_and_resolves_defaults_and_extends() {
        let files = org_files();
        let resolved = validate_org_files(&files).expect("valid org config");
        assert_eq!(resolved.description, "Acme");
        assert_eq!(resolved.org_bindings.len(), 1);
        let widget = resolved.repos.get("widget").expect("widget");
        assert_eq!(widget.visibility, VisibilityPreset::Public);
        assert_eq!(widget.default_branch, "refs/heads/trunk");
        assert_eq!(widget.storage_key.as_deref(), Some("repo-widget"));
        assert_eq!(widget.bindings.len(), 1);
        let config = resolved.repos.get(CONFIG_REPO).expect("config repo");
        assert_eq!(config.visibility, VisibilityPreset::Private);
        assert!(config.hidden);
        let base = resolved.repos.get("base").expect("base");
        assert!(!base.hidden);
        assert_eq!(base.default_branch, "refs/heads/main");
    }

    #[test]
    fn rejects_missing_settings_sections_and_bad_fields() {
        let mut files = org_files();
        files.insert(repo_file_path("widget"), "".to_string());
        assert!(validate_org_files(&files).is_err());

        let mut files = org_files();
        files.remove(ORG_FILE);
        assert!(validate_org_files(&files).is_err());

        let mut files = org_files();
        files.insert(
            repo_file_path("bad").to_string(),
            "[repo]\nvisibility = \"world\"\n".to_string(),
        );
        assert!(validate_org_files(&files).is_err());
    }

    #[test]
    fn parses_and_projects_rules_files() {
        let mut files = org_files();
        files.insert(
            rule_file_path("widget").to_string(),
            r#"
[[rule]]
name = "protect-default"
enforcement = "active"
default_branch = true
block_force_push = true
restrict_deletions = true
"#
            .to_string(),
        );
        let resolved = validate_org_files(&files).expect("valid org config with rules");
        assert_eq!(resolved.repos["widget"].rules.len(), 1);
        assert_eq!(resolved.repos["widget"].rules[0].name, "protect-default");
        assert!(resolved.repos["base"].rules.is_empty());

        let mut orphan = files.clone();
        orphan.insert(
            rule_file_path("missing").to_string(),
            files[&rule_file_path("widget")].clone(),
        );
        assert!(
            validate_org_files(&orphan)
                .expect_err("orphan rules file")
                .contains("undefined repository")
        );

        let mut bad_default = files.clone();
        bad_default.insert(
            rule_file_path("widget").to_string(),
            r#"
[[rule]]
name = "wrong-name"
enforcement = "active"
default_branch = true
branch_name_patterns = ["^not-trunk$"]
"#
            .to_string(),
        );
        assert!(
            validate_org_files(&bad_default)
                .expect_err("default branch does not match")
                .contains("default branch")
        );
    }

    #[test]
    fn rejects_inheritance_cycles_and_unknown_toml() {
        let mut files = org_files();
        files.insert(
            repo_file_path("one").to_string(),
            "[repo]\nextends = \"two\"\n".to_string(),
        );
        files.insert(
            repo_file_path("two").to_string(),
            "[repo]\nextends = \"one\"\n".to_string(),
        );
        assert!(validate_org_files(&files).is_err());

        let mut files = org_files();
        files.insert("surprise.toml".to_string(), "[x]\ny = 1\n".to_string());
        assert!(validate_org_files(&files).is_err());
    }

    #[test]
    fn repository_files_render_description_by_default() {
        let rendered = render_repo_file(&RepoFile {
            repo: RepoSection::default(),
            bindings: Vec::new(),
        })
        .expect("render repo file");
        assert!(rendered.contains("description = \"\""));
    }

    #[test]
    fn resolves_immutable_releases_from_repo_extends_and_defaults() {
        let files = org_files();
        let resolved = validate_org_files(&files).expect("valid org config");
        assert!(!resolved.repos["base"].immutable_releases);
        assert!(!resolved.repos["widget"].immutable_releases);

        let mut files = org_files();
        files.insert(
            repo_file_path("base").to_string(),
            r#"
[repo]
storage_key = "repo-base"
visibility = "public"
immutable_releases = true
"#
            .to_string(),
        );
        files.insert(
            repo_file_path("overridden").to_string(),
            r#"
[repo]
extends = "base"
immutable_releases = false
"#
            .to_string(),
        );
        let resolved = validate_org_files(&files).expect("valid inherited immutability");
        assert!(resolved.repos["base"].immutable_releases);
        assert!(resolved.repos["widget"].immutable_releases);
        assert!(!resolved.repos["overridden"].immutable_releases);

        let mut files = org_files();
        files.insert(
            DEFAULTS_FILE.to_string(),
            r#"
[repo]
visibility = "internal"
default_branch = "main"
immutable_releases = true
"#
            .to_string(),
        );
        let resolved = validate_org_files(&files).expect("valid default immutability");
        assert!(resolved.repos["base"].immutable_releases);
        assert!(resolved.repos["widget"].immutable_releases);
    }

    #[test]
    fn old_root_config_without_site_section_uses_site_defaults() {
        let parsed = parse_root_config(
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n",
        )
        .expect("old root config");
        assert_eq!(parsed.schema_version, 0);
        assert_eq!(parsed.site, SiteSettings::default());
        assert!(parsed.display.hide_unauthorized_pages);
        assert_eq!(
            parsed.display.repo_sidebar,
            RepoSidebarComponent::DEFAULT_ORDER.to_vec()
        );
        let rendered = render_root_config(&parsed).expect("render root config");
        assert!(rendered.contains("[site]"));
        assert!(rendered.contains("title = \"grit\""));
        assert!(rendered.contains("hide_unauthorized_pages = true"));
        assert!(rendered.contains("repo_sidebar"));
    }

    #[test]
    fn parses_and_renders_repo_sidebar_order() {
        let parsed = parse_root_config(
            r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true
repo_sidebar = ["command_line", "about", "languages"]
"#,
        )
        .expect("custom sidebar order");
        assert_eq!(
            parsed.display.repo_sidebar,
            vec![
                RepoSidebarComponent::CommandLine,
                RepoSidebarComponent::About,
                RepoSidebarComponent::Languages,
            ]
        );
        let rendered = render_root_config(&parsed).expect("render root config");
        let reparsed = parse_root_config(&rendered).expect("reparse root config");
        assert_eq!(reparsed.display.repo_sidebar, parsed.display.repo_sidebar);

        let hidden = parse_root_config(
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\nrepo_sidebar = []\n",
        )
        .expect("empty sidebar order");
        assert!(hidden.display.repo_sidebar.is_empty());
        assert_eq!(
            RepoSidebarComponent::DEFAULT_ORDER
                .iter()
                .map(|component| component.as_str())
                .collect::<Vec<_>>(),
            vec![
                "about",
                "contributors",
                "releases",
                "languages",
                "command_line"
            ]
        );
    }

    #[test]
    fn root_files_roundtrip() {
        let bundle = RootConfigBundle {
            orgs: vec!["acme".to_string(), "grit".to_string()],
            ..RootConfigBundle::default()
        };
        let files = BTreeMap::from([
            (
                ROOT_CONFIG_FILE.to_string(),
                render_root_config(&bundle.config).expect("render config"),
            ),
            (
                ROOT_ORG_TEMPLATE_FILE.to_string(),
                render_org_file(&bundle.org_template).expect("render template"),
            ),
            (
                ROOT_REPO_DEFAULTS_FILE.to_string(),
                render_repo_defaults(&bundle.repo_defaults).expect("render defaults"),
            ),
            (
                ROOT_ORGS_FILE.to_string(),
                render_orgs_file(&bundle.orgs).expect("render orgs"),
            ),
        ]);
        let parsed = validate_root_files(&files).expect("valid root config");
        assert_eq!(parsed.orgs, vec!["acme", "grit"]);
        assert!(parsed.config.display.hide_underscore_repos);
        assert_eq!(
            parsed.config.display.repo_sidebar,
            RepoSidebarComponent::DEFAULT_ORDER.to_vec()
        );
        assert_eq!(parsed.config.site, SiteSettings::default());
        assert_eq!(
            parsed.repo_defaults.repo.visibility.as_deref(),
            Some("internal")
        );
    }

    #[test]
    fn resolves_config_from_source_settings_bindings_rules_and_own_storage_key() {
        let mut files = org_files();
        files.insert(
            repo_file_path("widget").to_string(),
            r#"
[repo]
description = "Template widget"
storage_key = "repo-widget"
extends = "base"
default_branch = "trunk"
immutable_releases = true

[[binding]]
subject = "user:bob"
action = "contents:write"
"#
            .to_string(),
        );
        files.insert(
            rule_file_path("widget").to_string(),
            r#"
[[rule]]
name = "protect-trunk"
enforcement = "active"
default_branch = true
restrict_deletions = true
"#
            .to_string(),
        );
        files.insert(
            repo_file_path("child").to_string(),
            r#"
[repo]
config_from = "widget"
storage_key = "repo-child"
"#
            .to_string(),
        );
        let resolved = validate_org_files(&files).expect("config_from should resolve");
        let source = &resolved.repos["widget"];
        let child = &resolved.repos["child"];
        assert_eq!(child.name, "child");
        assert_eq!(child.description, "Template widget");
        assert_eq!(child.storage_key.as_deref(), Some("repo-child"));
        assert_eq!(child.visibility, source.visibility);
        assert_eq!(child.default_branch, "refs/heads/trunk");
        assert_eq!(child.archived, source.archived);
        assert!(child.immutable_releases);
        assert_eq!(child.bindings, source.bindings);
        assert_eq!(child.rules, source.rules);
        assert_eq!(child.rules.len(), 1);
        assert!(!child.hidden);
    }

    #[test]
    fn resolves_config_from_chains() {
        let mut files = org_files();
        files.insert(
            repo_file_path("first").to_string(),
            r#"
[repo]
config_from = "base"
storage_key = "repo-first"
"#
            .to_string(),
        );
        let resolved = validate_org_files(&files).expect("chain should resolve");
        assert_eq!(resolved.repos["first"].visibility, VisibilityPreset::Public);
        assert_eq!(
            resolved.repos["first"].storage_key.as_deref(),
            Some("repo-first")
        );
    }

    #[test]
    fn effective_rules_source_follows_chains_and_guards_dangling_and_cycles() {
        let mut files = org_files();
        files.insert(
            repo_file_path("base").to_string(),
            "[repo]\ndescription = \"Base\"\nstorage_key = \"repo-base\"\n".to_string(),
        );
        files.insert(
            repo_file_path("middle").to_string(),
            "[repo]\nconfig_from = \"base\"\nstorage_key = \"repo-middle\"\n".to_string(),
        );
        files.insert(
            repo_file_path("child").to_string(),
            "[repo]\nconfig_from = \"middle\"\nstorage_key = \"repo-child\"\n".to_string(),
        );
        assert_eq!(
            effective_rules_source(&files, "child").expect("valid chain"),
            EffectiveRulesSource {
                config_from: Some("middle".to_string()),
                rule_repo: "base".to_string(),
            }
        );
        assert_eq!(
            effective_rules_source(&files, "base").expect("plain repo"),
            EffectiveRulesSource {
                config_from: None,
                rule_repo: "base".to_string(),
            }
        );

        files.insert(
            repo_file_path("dangling").to_string(),
            "[repo]\nconfig_from = \"missing\"\nstorage_key = \"repo-dangling\"\n".to_string(),
        );
        assert_eq!(
            effective_rules_source(&files, "dangling").expect("dangling source"),
            EffectiveRulesSource {
                config_from: Some("missing".to_string()),
                rule_repo: "missing".to_string(),
            }
        );

        files.insert(
            repo_file_path("one").to_string(),
            "[repo]\nconfig_from = \"two\"\nstorage_key = \"repo-one\"\n".to_string(),
        );
        files.insert(
            repo_file_path("two").to_string(),
            "[repo]\nconfig_from = \"one\"\nstorage_key = \"repo-two\"\n".to_string(),
        );
        assert_eq!(
            effective_rules_source(&files, "one").expect("cycle stops"),
            EffectiveRulesSource {
                config_from: Some("two".to_string()),
                rule_repo: "two".to_string(),
            }
        );
    }

    #[test]
    fn config_from_file_renders_without_other_settings() {
        let rendered = render_repo_file(&RepoFile {
            repo: RepoSection {
                config_from: Some("widget".to_string()),
                storage_key: Some("repo-child".to_string()),
                ..RepoSection::default()
            },
            bindings: Vec::new(),
        })
        .expect("render config_from file");
        assert!(rendered.contains("config_from = \"widget\""));
        assert!(rendered.contains("storage_key = \"repo-child\""));
        assert!(!rendered.contains("description"));
        let parsed = parse_repo_file("repos/child.toml", &rendered).expect("parse rendered");
        assert_eq!(parsed.repo.config_from.as_deref(), Some("widget"));
        assert_eq!(parsed.repo.storage_key.as_deref(), Some("repo-child"));
    }

    #[test]
    fn snapshot_repo_config_copies_resolved_config_independently() {
        let mut files = org_files();
        files.insert(
            repo_file_path("widget").to_string(),
            r#"
[repo]
description = "Snapshot source"
storage_key = "repo-widget"
visibility = "public"
default_branch = "trunk"
archived = true
immutable_releases = true

[[binding]]
subject = "user:bob"
action = "contents:write"
"#
            .to_string(),
        );
        files.insert(
            rule_file_path("widget").to_string(),
            r#"
[[rule]]
name = "protect-trunk"
enforcement = "active"
default_branch = true
restrict_deletions = true
"#
            .to_string(),
        );
        let resolved = validate_org_files(&files).expect("source config");
        let source = &resolved.repos["widget"];
        let (repo_file, rule_file) = snapshot_repo_config("repo-copy".to_string(), source);
        assert_eq!(repo_file.repo.description, "Snapshot source");
        assert_eq!(repo_file.repo.storage_key.as_deref(), Some("repo-copy"));
        assert_eq!(repo_file.repo.visibility.as_deref(), Some("public"));
        assert_eq!(
            repo_file.repo.default_branch.as_deref(),
            Some("refs/heads/trunk")
        );
        assert_eq!(repo_file.repo.archived, Some(true));
        assert_eq!(repo_file.repo.immutable_releases, Some(true));
        assert!(repo_file.repo.extends.is_none());
        assert!(repo_file.repo.config_from.is_none());
        assert_eq!(repo_file.bindings.len(), 1);
        let rules = rule_file.expect("rules snapshot");
        assert_eq!(rules.rules.len(), 1);
        assert_eq!(rules.rules[0].name, "protect-trunk");
    }
}
