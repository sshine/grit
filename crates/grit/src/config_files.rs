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
pub const RESERVED_ACTIONS_ORG: &str = "actions";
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
pub const CURRENT_SCHEMA_VERSION: u32 = 3;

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

/// Organisation names that cannot be created or used for user repositories.
pub fn is_reserved_org_name(name: &str) -> bool {
    name == ROOT_ORG || name == RESERVED_ACTIONS_ORG
}

/// Which workflow directory layout a repository uses for CI.
///
/// `Grit` uses only `.grit/workflows/`. `Github` and `Forgejo` prefer
/// `.grit/workflows/` and fall back to that forge's directory. `Either`
/// prefers `.grit/workflows/`, falls back to whichever of `.github/workflows/`
/// and `.forgejo/workflows/` is present, and uses neither when both exist.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowSource {
    #[default]
    Grit,
    Github,
    Forgejo,
    Either,
}

impl WorkflowSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Grit => "grit",
            Self::Github => "github",
            Self::Forgejo => "forgejo",
            Self::Either => "either",
        }
    }
}

impl std::fmt::Display for WorkflowSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WorkflowSource {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "grit" => Ok(Self::Grit),
            "github" => Ok(Self::Github),
            "forgejo" => Ok(Self::Forgejo),
            "either" => Ok(Self::Either),
            other => Err(format!(
                "unknown workflow source `{other}`; allowed values: grit, github, forgejo, either"
            )),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CiSettings {
    /// Default workflow directory selection for repositories without an org or
    /// repository override.
    pub workflows: WorkflowSource,
}

/// Instance-wide repository activity aggregation settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ActivitySettings {
    /// Keep commit activity from commits discarded by force pushes or branch
    /// deletions. Disabled by default, so those events recompute the
    /// repository graph from the branches that currently exist.
    pub retain_force_pushed: bool,
}

/// Which Grit action references may be resolved and executed.
///
/// `Builtins` allows only the curated actions shipped with Grit (the default),
/// `All` also allows custom actions from repositories in this Grit instance,
/// and `Allowlist` allows only namespaces/actions listed in `allow`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionPolicyMode {
    /// Only the curated built-in actions shipped with Grit.
    #[default]
    Builtins,
    /// Any custom action living in a repository on this Grit instance.
    All,
    /// Only namespaces and actions listed in `actions.allow`.
    Allowlist,
}

impl ActionPolicyMode {
    pub const ALL: [Self; 3] = [Self::Builtins, Self::All, Self::Allowlist];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Builtins => "builtins",
            Self::All => "all",
            Self::Allowlist => "allowlist",
        }
    }
}

impl std::fmt::Display for ActionPolicyMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ActionPolicyMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "builtins" => Ok(Self::Builtins),
            "all" => Ok(Self::All),
            "allowlist" => Ok(Self::Allowlist),
            other => Err(format!(
                "unknown Grit Actions policy mode `{other}`; allowed values: builtins, all, allowlist"
            )),
        }
    }
}

/// Whether an action pinned to a floating version may fast-forward to a newer
/// compatible release, or must stay on the exact hash recorded in the pin file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FastForwardPolicy {
    /// Keep the exact pinned version/hash; never fast-forward automatically.
    #[default]
    Strict,
    /// Treat the pin as advisory for matching allowlisted actions and resolve
    /// the latest compatible release, recording the new hash.
    Advisory,
}

impl FastForwardPolicy {
    pub const ALL: [Self; 2] = [Self::Strict, Self::Advisory];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Advisory => "advisory",
        }
    }
}

impl std::fmt::Display for FastForwardPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FastForwardPolicy {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "strict" => Ok(Self::Strict),
            "advisory" => Ok(Self::Advisory),
            other => Err(format!(
                "unknown fast-forward policy `{other}`; allowed values: strict, advisory"
            )),
        }
    }
}

/// Per-action or per-namespace override of the fast-forward policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FastForwardOverride {
    /// Namespace (`org`, `org/*`, `org/repo`) or action (`org/repo/path`)
    /// pattern this override applies to.
    pub action: String,
    pub policy: FastForwardPolicy,
}

/// Grit Actions policy: which actions are allowed and how pinned versions may
/// fast-forward. Root config stores the default in `[actions]`; org
/// `defaults.toml` and repository files may set `[repo.actions]` to override it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ActionPolicySettings {
    pub mode: ActionPolicyMode,
    /// Namespace or action patterns allowed when `mode = "allowlist"`. Entries
    /// are namespaces (`org`, `org/*`, `org/repo`) or action references without
    /// a version suffix (`org/repo/path`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    pub fast_forward: FastForwardPolicy,
    /// Per-action overrides of `fast_forward`, rendered as
    /// `[[actions.fast_forward_override]]` in TOML.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fast_forward_override: Vec<FastForwardOverride>,
}

impl Default for ActionPolicySettings {
    fn default() -> Self {
        Self {
            mode: ActionPolicyMode::Builtins,
            allow: Vec::new(),
            fast_forward: FastForwardPolicy::Strict,
            fast_forward_override: Vec::new(),
        }
    }
}

impl ActionPolicySettings {
    /// Resolve the effective policy when `overrides` is set at a narrower
    /// scope (repository or organisation defaults). A set policy replaces the
    /// broader one as a whole; absent fields already carry defaults in TOML.
    pub fn resolve_with(&self, overrides: Option<&ActionPolicySettings>) -> ActionPolicySettings {
        overrides.cloned().unwrap_or_else(|| self.clone())
    }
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
    #[serde(default)]
    pub ci: CiSettings,
    /// Instance-wide repository activity aggregation settings.
    #[serde(default)]
    pub activity: ActivitySettings,
    /// Instance-wide Grit Actions policy. Missing values keep built-ins only.
    #[serde(default)]
    pub actions: ActionPolicySettings,
    /// Runner definitions available to workflows, rendered as `[[runner]]`.
    #[serde(default, rename = "runner", skip_serializing_if = "Vec::is_empty")]
    pub runner: Vec<RunnerDefinition>,
}

/// One runner definition in `_root/_config/config.toml`.
///
/// A runner definition maps a workflow job's `runs-on` labels to the container
/// image, resources, capacity, environment and generic Kubernetes scheduling
/// fields the Grit CI daemon uses to execute it. The scheduling fields are
/// cluster-agnostic: they name node selectors, affinities, tolerations and pod
/// labels/annotations that an operator or an external pool autoscaler can
/// match without Grit knowing about a particular cluster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerDefinition {
    pub name: String,
    pub labels: Vec<String>,
    pub image: String,
    #[serde(default = "default_pull_policy")]
    pub pull_policy: String,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default = "default_cpu_request")]
    pub cpu_request: String,
    #[serde(default = "default_memory_request")]
    pub memory_request: String,
    #[serde(default = "default_cpu_limit")]
    pub cpu_limit: String,
    #[serde(default = "default_memory_limit")]
    pub memory_limit: String,
    #[serde(default = "default_capacity")]
    pub capacity: u32,
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<RunnerEnv>,
    /// Kubernetes `nodeSelector` applied to the job pod.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub node_selector: BTreeMap<String, String>,
    /// Free-form Kubernetes `affinity` applied to the job pod. Top-level keys
    /// are `nodeAffinity`, `podAffinity` and `podAntiAffinity`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub affinity: BTreeMap<String, serde_json::Value>,
    /// Kubernetes `tolerations` applied to the job pod.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tolerations: Vec<RunnerToleration>,
    /// Extra labels merged onto the job pod template. Generated Grit labels
    /// take precedence over entries with the same key.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pod_labels: BTreeMap<String, String>,
    /// Annotations added to the job pod template.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pod_annotations: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerToleration {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toleration_seconds: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerEnv {
    pub name: String,
    pub value: String,
}

fn default_pull_policy() -> String {
    "Always".to_string()
}

fn default_cpu_request() -> String {
    "500m".to_string()
}

fn default_memory_request() -> String {
    "1Gi".to_string()
}

fn default_cpu_limit() -> String {
    "2".to_string()
}

fn default_memory_limit() -> String {
    "1Gi".to_string()
}

fn default_capacity() -> u32 {
    1
}

fn default_timeout_seconds() -> u64 {
    10800
}

impl Default for RunnerDefinition {
    fn default() -> Self {
        Self {
            name: String::new(),
            labels: Vec::new(),
            image: String::new(),
            pull_policy: default_pull_policy(),
            privileged: false,
            cpu_request: default_cpu_request(),
            memory_request: default_memory_request(),
            cpu_limit: default_cpu_limit(),
            memory_limit: default_memory_limit(),
            capacity: default_capacity(),
            timeout_seconds: default_timeout_seconds(),
            env: Vec::new(),
            node_selector: BTreeMap::new(),
            affinity: BTreeMap::new(),
            tolerations: Vec::new(),
            pod_labels: BTreeMap::new(),
            pod_annotations: BTreeMap::new(),
        }
    }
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
    Clone,
    Contributors,
    Releases,
    Languages,
    Activity,
    CommandLine,
}

impl RepoSidebarComponent {
    pub const ALL: [Self; 7] = [
        Self::About,
        Self::Clone,
        Self::Contributors,
        Self::Releases,
        Self::Languages,
        Self::Activity,
        Self::CommandLine,
    ];

    pub const DEFAULT_ORDER: [Self; 7] = [
        Self::About,
        Self::Clone,
        Self::Contributors,
        Self::Releases,
        Self::Languages,
        Self::Activity,
        Self::CommandLine,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::About => "about",
            Self::Clone => "clone",
            Self::Contributors => "contributors",
            Self::Releases => "releases",
            Self::Languages => "languages",
            Self::Activity => "activity",
            Self::CommandLine => "command_line",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::About => "About",
            Self::Clone => "Clone this repository",
            Self::Contributors => "Contributors",
            Self::Releases => "Releases",
            Self::Languages => "Languages",
            Self::Activity => "Activity",
            Self::CommandLine => "Command line",
        }
    }
}

impl FromStr for RepoSidebarComponent {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "about" => Ok(Self::About),
            "clone" => Ok(Self::Clone),
            "contributors" => Ok(Self::Contributors),
            "releases" => Ok(Self::Releases),
            "languages" => Ok(Self::Languages),
            "activity" => Ok(Self::Activity),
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

/// A navigation tab in the repository header.
///
/// The `[display] repo_tabs` list in `_root/_config/config.toml` selects which
/// tabs render and in what order. Omitting a tab hides it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoTab {
    Code,
    Commits,
    Branches,
    Tags,
    Actions,
    Releases,
    Settings,
}

impl RepoTab {
    pub const ALL: [Self; 7] = [
        Self::Code,
        Self::Commits,
        Self::Branches,
        Self::Tags,
        Self::Actions,
        Self::Releases,
        Self::Settings,
    ];

    pub const DEFAULT_ORDER: [Self; 7] = [
        Self::Code,
        Self::Commits,
        Self::Branches,
        Self::Tags,
        Self::Actions,
        Self::Releases,
        Self::Settings,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Commits => "commits",
            Self::Branches => "branches",
            Self::Tags => "tags",
            Self::Actions => "actions",
            Self::Releases => "releases",
            Self::Settings => "settings",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Code => "Code",
            Self::Commits => "Commits",
            Self::Branches => "Branches",
            Self::Tags => "Tags",
            Self::Actions => "Actions",
            Self::Releases => "Releases",
            Self::Settings => "Settings",
        }
    }
}

impl FromStr for RepoTab {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "code" => Ok(Self::Code),
            "commits" => Ok(Self::Commits),
            "branches" => Ok(Self::Branches),
            "tags" => Ok(Self::Tags),
            "actions" => Ok(Self::Actions),
            "releases" => Ok(Self::Releases),
            "settings" => Ok(Self::Settings),
            other => Err(format!(
                "unknown repository tab `{other}`; allowed values: {}",
                Self::ALL
                    .iter()
                    .map(|tab| tab.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
}

pub fn default_repo_tabs() -> Vec<RepoTab> {
    RepoTab::DEFAULT_ORDER.to_vec()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplaySettings {
    pub hide_underscore_repos: bool,
    #[serde(default = "default_true")]
    pub hide_unauthorized_pages: bool,
    #[serde(default = "default_repo_sidebar")]
    pub repo_sidebar: Vec<RepoSidebarComponent>,
    #[serde(default = "default_repo_tabs")]
    pub repo_tabs: Vec<RepoTab>,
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
                repo_tabs: default_repo_tabs(),
            },
            site: SiteSettings::default(),
            ci: CiSettings::default(),
            activity: ActivitySettings::default(),
            actions: ActionPolicySettings::default(),
            runner: Vec::new(),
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
    /// Org-wide workflow directory selection; repositories may override it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflows: Option<WorkflowSource>,
    /// Org-wide Grit Actions policy override for repositories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actions: Option<ActionPolicySettings>,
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
    /// cross-organisation transfers, and written back when a GitOps-created
    /// repository is first reconciled.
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
    /// Workflow directory selection for this repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflows: Option<WorkflowSource>,
    /// Grit Actions policy override for this repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actions: Option<ActionPolicySettings>,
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
    pub workflows: Option<WorkflowSource>,
    pub actions: Option<ActionPolicySettings>,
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
                    workflows: None,
                    actions: None,
                },
            },
            orgs: Vec::new(),
        }
    }
}

pub fn parse_root_config(text: &str) -> Result<RootConfigFile, String> {
    let config: RootConfigFile =
        toml::from_str(text).map_err(|error| format!("parse {ROOT_CONFIG_FILE}: {error}"))?;
    validate_runner_definitions(&config.runner)
        .map_err(|error| format!("{ROOT_CONFIG_FILE}: {error}"))?;
    validate_action_policy(&config.actions)
        .map_err(|error| format!("{ROOT_CONFIG_FILE}: {error}"))?;
    Ok(config)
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
    validate_runner_definitions(&config.runner)
        .map_err(|error| format!("render {ROOT_CONFIG_FILE}: {error}"))?;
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
        workflows,
        actions,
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
            workflows: *workflows,
            actions: actions.clone(),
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

/// Names of repositories in `files` whose `extends` points at `source`.
pub fn extends_referrers(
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
        if repo.repo.extends.as_deref() == Some(source) {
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
    validate_runner_definitions(&config.runner)
        .map_err(|error| format!("{ROOT_CONFIG_FILE}: {error}"))?;
    validate_action_policy(&config.actions)
        .map_err(|error| format!("{ROOT_CONFIG_FILE}: {error}"))?;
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
        if org == RESERVED_ACTIONS_ORG {
            return Err(format!(
                "`{RESERVED_ACTIONS_ORG}` is reserved for built-in CI actions and cannot be listed in {ROOT_ORGS_FILE}"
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

/// Return every validation error for a list of runner definitions, paired with
/// the index of the offending definition.
pub fn runner_definition_errors(runners: &[RunnerDefinition]) -> Vec<(usize, String)> {
    let mut errors = Vec::new();
    let mut names_seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut labels_seen: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for (index, runner) in runners.iter().enumerate() {
        let name = runner.name.trim();
        let prefix = if name.is_empty() {
            format!("runner[{index}]")
        } else {
            format!("runner[{index}] (`{name}`)")
        };
        if name.is_empty() {
            errors.push((index, format!("{prefix}: name must not be empty")));
        } else if let Err(error) = validate_runner_name(&runner.name) {
            errors.push((index, format!("{prefix}: {error}")));
        } else if let Some(previous) = names_seen.get(name) {
            errors.push((
                index,
                format!("{prefix}: duplicate runner definition name `{name}` (first defined at runner[{previous}])"),
            ));
        } else {
            names_seen.insert(name.to_string(), index);
        }

        if runner.labels.is_empty() {
            errors.push((
                index,
                format!("{prefix}: labels must contain at least one label"),
            ));
        }
        let mut own_labels = BTreeSet::new();
        for (label_index, raw_label) in runner.labels.iter().enumerate() {
            let label = raw_label.trim();
            if label.is_empty() {
                errors.push((
                    index,
                    format!("{prefix}: labels[{label_index}] must not be empty"),
                ));
                continue;
            }
            if !own_labels.insert(label.to_string()) {
                errors.push((
                    index,
                    format!("{prefix}: duplicate label `{label}` within this runner definition"),
                ));
                continue;
            }
            if let Some((other_index, other_name)) = labels_seen.get(label) {
                errors.push((
                    index,
                    format!(
                        "{prefix}: label `{label}` is already used by runner[{other_index}] (`{other_name}`)"
                    ),
                ));
            } else {
                labels_seen.insert(label.to_string(), (index, name.to_string()));
            }
        }

        if runner.image.trim().is_empty() {
            errors.push((index, format!("{prefix}: image must not be empty")));
        }
        if !matches!(
            runner.pull_policy.as_str(),
            "Always" | "IfNotPresent" | "Never"
        ) {
            errors.push((
                index,
                format!(
                    "{prefix}: pull_policy must be one of Always, IfNotPresent or Never, got `{}`",
                    runner.pull_policy
                ),
            ));
        }
        if runner.capacity < 1 {
            errors.push((index, format!("{prefix}: capacity must be at least 1")));
        }
        if runner.timeout_seconds < 1 {
            errors.push((
                index,
                format!("{prefix}: timeout_seconds must be at least 1"),
            ));
        }
        for (field, value) in [
            ("cpu_request", &runner.cpu_request),
            ("memory_request", &runner.memory_request),
            ("cpu_limit", &runner.cpu_limit),
            ("memory_limit", &runner.memory_limit),
        ] {
            if !is_valid_resource_quantity(value) {
                errors.push((
                    index,
                    format!(
                        "{prefix}: {field} must be a non-empty Kubernetes quantity, got `{value}`"
                    ),
                ));
            }
        }

        for (field, map) in [
            ("node_selector", &runner.node_selector),
            ("pod_labels", &runner.pod_labels),
            ("pod_annotations", &runner.pod_annotations),
        ] {
            for key in map.keys() {
                if key.trim().is_empty() {
                    errors.push((index, format!("{prefix}: {field} key must not be empty")));
                }
            }
        }
        for (key, value) in &runner.affinity {
            if !matches!(
                key.as_str(),
                "nodeAffinity" | "podAffinity" | "podAntiAffinity"
            ) {
                errors.push((
                    index,
                    format!(
                        "{prefix}: affinity key `{key}` must be nodeAffinity, podAffinity or podAntiAffinity"
                    ),
                ));
            }
            if !value.is_object() {
                errors.push((index, format!("{prefix}: affinity `{key}` must be a table")));
            }
        }
        for (toleration_index, toleration) in runner.tolerations.iter().enumerate() {
            let operator = toleration.operator.as_deref().unwrap_or("Equal");
            if !matches!(operator, "Equal" | "Exists") {
                errors.push((
                    index,
                    format!(
                        "{prefix}: tolerations[{toleration_index}].operator must be Equal or Exists, got `{operator}`"
                    ),
                ));
            }
            let key_is_empty = toleration
                .key
                .as_deref()
                .is_none_or(|key| key.trim().is_empty());
            if key_is_empty && operator != "Exists" {
                errors.push((
                    index,
                    format!(
                        "{prefix}: tolerations[{toleration_index}].key must not be empty unless operator is Exists"
                    ),
                ));
            }
            if operator == "Exists"
                && toleration
                    .value
                    .as_deref()
                    .is_some_and(|value| !value.is_empty())
            {
                errors.push((
                    index,
                    format!(
                        "{prefix}: tolerations[{toleration_index}].value must be empty when operator is Exists"
                    ),
                ));
            }
            if let Some(effect) = toleration.effect.as_deref()
                && !matches!(effect, "NoSchedule" | "PreferNoSchedule" | "NoExecute")
            {
                errors.push((
                    index,
                    format!(
                        "{prefix}: tolerations[{toleration_index}].effect must be NoSchedule, PreferNoSchedule or NoExecute, got `{effect}`"
                    ),
                ));
            }
        }

        let mut env_names = BTreeSet::new();
        for (env_index, env) in runner.env.iter().enumerate() {
            let env_name = env.name.trim();
            if env_name.is_empty() {
                errors.push((
                    index,
                    format!("{prefix}: env[{env_index}].name must not be empty"),
                ));
                continue;
            }
            if !env_names.insert(env_name.to_string()) {
                errors.push((index, format!("{prefix}: duplicate env var `{env_name}`")));
            }
        }
    }
    errors
}

/// Validate an allowlist or fast-forward override target.
///
/// A target is a namespace (`org`, `org/*`, `org/repo`, `org/repo/*`) or an
/// action reference without a version suffix (`org/repo/path`). A trailing
/// `*` segment matches every action below that namespace.
pub fn validate_action_policy_target(target: &str) -> Result<(), String> {
    if target.is_empty() {
        return Err("action policy target must not be empty".to_string());
    }
    if target.trim() != target {
        return Err(format!(
            "action policy target `{target}` cannot have leading or trailing whitespace"
        ));
    }
    if target.len() > 255 {
        return Err("action policy target must be at most 255 bytes".to_string());
    }
    if target.contains('@') {
        return Err(format!(
            "action policy target `{target}` must not include a version suffix (`@...`)"
        ));
    }
    let segments = target.split('/').collect::<Vec<_>>();
    for (index, segment) in segments.iter().enumerate() {
        if segment.is_empty() {
            return Err(format!(
                "action policy target `{target}` contains an empty path segment"
            ));
        }
        if *segment == "*" {
            if index == 0 || index != segments.len() - 1 {
                return Err(format!(
                    "action policy target `{target}` may only use `*` as the final namespace segment"
                ));
            }
            continue;
        }
        if !segment.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        }) {
            return Err(format!(
                "action policy target `{target}` has an invalid segment `{segment}`; use ASCII letters, digits, `.`, `_` and `-`"
            ));
        }
    }
    Ok(())
}

/// Validate a complete Grit Actions policy.
pub fn validate_action_policy(policy: &ActionPolicySettings) -> Result<(), String> {
    let mut errors = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in &policy.allow {
        if let Err(error) = validate_action_policy_target(entry) {
            errors.push(format!("allow: {error}"));
        } else if !seen.insert(entry.clone()) {
            errors.push(format!("allow: duplicate action policy target `{entry}`"));
        }
    }
    if policy.mode == ActionPolicyMode::Allowlist && policy.allow.is_empty() {
        errors.push(
            "mode = \"allowlist\" requires at least one entry in `allow`; add a namespace/action or choose mode \"builtins\" or \"all\"".to_string(),
        );
    }
    let mut seen_overrides = BTreeSet::new();
    for entry in &policy.fast_forward_override {
        if let Err(error) = validate_action_policy_target(&entry.action) {
            errors.push(format!("fast_forward_override: {error}"));
        } else if !seen_overrides.insert(entry.action.clone()) {
            errors.push(format!(
                "fast_forward_override: duplicate override for `{}`",
                entry.action
            ));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

pub fn validate_runner_definitions(runners: &[RunnerDefinition]) -> Result<(), String> {
    let errors = runner_definition_errors(runners);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors
            .into_iter()
            .map(|(_, message)| message)
            .collect::<Vec<_>>()
            .join("; "))
    }
}

fn validate_runner_name(name: &str) -> Result<(), String> {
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
            "invalid runner definition name `{name}`: use ASCII letters, digits, `.`, `_` and `-`, at most 100 characters"
        ))
    }
}

fn is_valid_resource_quantity(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_digit() || first == '.')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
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
    if let Some(actions) = &defaults.repo.actions {
        validate_action_policy(actions).map_err(|error| format!("{DEFAULTS_FILE}: {error}"))?;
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
            workflows: source.workflows,
            actions: source.actions,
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

    let (
        base_visibility,
        base_branch,
        base_archived,
        base_immutable_releases,
        base_workflows,
        base_actions,
        mut bindings,
    ) = if let Some(base_name) = &file.repo.extends {
        if base_name == name {
            return Err(format!("repository `{name}` cannot extend itself"));
        }
        let base = resolve_repo(base_name, repo_files, rule_files, defaults, stack)?;
        (
            Some(base.visibility),
            Some(base.default_branch),
            Some(base.archived),
            Some(base.immutable_releases),
            base.workflows,
            base.actions,
            base.bindings,
        )
    } else {
        (None, None, None, None, None, None, Vec::new())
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
    let workflows = file
        .repo
        .workflows
        .or(base_workflows)
        .or(defaults.repo.workflows);
    let actions = file
        .repo
        .actions
        .clone()
        .or(base_actions)
        .or_else(|| defaults.repo.actions.clone());
    if let Some(actions) = &actions {
        validate_action_policy(actions)
            .map_err(|error| format!("{}: {error}", repo_file_path(name)))?;
    }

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
        workflows,
        actions,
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
    fn resolves_workflow_source_from_repo_extends_and_defaults() {
        let mut files = org_files();
        files.insert(
            DEFAULTS_FILE.to_string(),
            r#"
[repo]
visibility = "internal"
default_branch = "main"
workflows = "github"
"#
            .to_string(),
        );
        let resolved = validate_org_files(&files).expect("valid default workflow source");
        assert_eq!(
            resolved.repos["base"].workflows,
            Some(WorkflowSource::Github)
        );
        assert_eq!(
            resolved.repos["widget"].workflows,
            Some(WorkflowSource::Github)
        );

        files.insert(
            repo_file_path("base").to_string(),
            r#"
[repo]
storage_key = "repo-base"
visibility = "public"
workflows = "forgejo"
"#
            .to_string(),
        );
        files.insert(
            repo_file_path("widget").to_string(),
            r#"
[repo]
storage_key = "repo-widget"
visibility = "public"
extends = "base"
"#
            .to_string(),
        );
        let resolved = validate_org_files(&files).expect("valid inherited workflow source");
        assert_eq!(
            resolved.repos["base"].workflows,
            Some(WorkflowSource::Forgejo)
        );
        assert_eq!(
            resolved.repos["widget"].workflows,
            Some(WorkflowSource::Forgejo)
        );

        files.insert(
            repo_file_path("widget").to_string(),
            r#"
[repo]
storage_key = "repo-widget"
visibility = "public"
extends = "base"
workflows = "either"
"#
            .to_string(),
        );
        let resolved = validate_org_files(&files).expect("valid overridden workflow source");
        assert_eq!(
            resolved.repos["widget"].workflows,
            Some(WorkflowSource::Either)
        );
    }

    #[test]
    fn activity_retain_force_pushed_defaults_false_and_roundtrips() {
        let parsed = parse_root_config(
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n",
        )
        .expect("old root config");
        assert!(!parsed.activity.retain_force_pushed);

        let enabled = parse_root_config(
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n\n[activity]\nretain_force_pushed = true\n",
        )
        .expect("root config with activity setting");
        assert!(enabled.activity.retain_force_pushed);
        let rendered = render_root_config(&enabled).expect("render root config");
        assert!(rendered.contains("[activity]"));
        assert!(rendered.contains("retain_force_pushed = true"));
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
        assert_eq!(parsed.display.repo_tabs, RepoTab::DEFAULT_ORDER.to_vec());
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
                "clone",
                "contributors",
                "releases",
                "languages",
                "activity",
                "command_line"
            ]
        );
    }

    #[test]
    fn parses_and_renders_repo_tab_order() {
        let parsed = parse_root_config(
            r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true
repo_tabs = ["code", "branches", "commits", "settings"]
"#,
        )
        .expect("custom tab order");
        assert_eq!(
            parsed.display.repo_tabs,
            vec![
                RepoTab::Code,
                RepoTab::Branches,
                RepoTab::Commits,
                RepoTab::Settings,
            ]
        );
        let rendered = render_root_config(&parsed).expect("render root config");
        let reparsed = parse_root_config(&rendered).expect("reparse root config");
        assert_eq!(reparsed.display.repo_tabs, parsed.display.repo_tabs);
        assert_eq!(
            RepoTab::DEFAULT_ORDER
                .iter()
                .map(|tab| tab.as_str())
                .collect::<Vec<_>>(),
            vec![
                "code", "commits", "branches", "tags", "actions", "releases", "settings"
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
        assert_eq!(
            parsed.config.display.repo_tabs,
            RepoTab::DEFAULT_ORDER.to_vec()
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
    fn parses_renders_and_validates_runner_definitions() {
        let parsed = parse_root_config(
            r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true

[[runner]]
name = "nixos"
labels = ["nixos", "linux"]
image = "registry.example/grit-runner:latest"
pull_policy = "IfNotPresent"
privileged = true
cpu_request = "1"
memory_request = "2Gi"
cpu_limit = "4"
memory_limit = "8Gi"
capacity = 3
timeout_seconds = 7200

[[runner.env]]
name = "NIX_CONFIG"
value = "experimental-features = nix-command flakes"
"#,
        )
        .expect("root config with runner definition");
        assert_eq!(parsed.runner.len(), 1);
        let runner = &parsed.runner[0];
        assert_eq!(runner.name, "nixos");
        assert_eq!(runner.labels, vec!["nixos", "linux"]);
        assert_eq!(runner.image, "registry.example/grit-runner:latest");
        assert_eq!(runner.pull_policy, "IfNotPresent");
        assert!(runner.privileged);
        assert_eq!(runner.cpu_request, "1");
        assert_eq!(runner.memory_request, "2Gi");
        assert_eq!(runner.cpu_limit, "4");
        assert_eq!(runner.memory_limit, "8Gi");
        assert_eq!(runner.capacity, 3);
        assert_eq!(runner.timeout_seconds, 7200);
        assert_eq!(
            runner.env,
            vec![RunnerEnv {
                name: "NIX_CONFIG".to_string(),
                value: "experimental-features = nix-command flakes".to_string(),
            }]
        );

        let rendered = render_root_config(&parsed).expect("render root config with runner");
        assert!(rendered.contains("[[runner]]"), "{rendered}");
        assert!(rendered.contains("name = \"nixos\""), "{rendered}");
        assert!(rendered.contains("privileged = true"), "{rendered}");
        assert!(rendered.contains("NIX_CONFIG"), "{rendered}");
        let reparsed = parse_root_config(&rendered).expect("reparse rendered root config");
        assert_eq!(reparsed.runner, parsed.runner);

        let minimal = parse_root_config(
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n\n[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"image:latest\"\n",
        )
        .expect("minimal runner definition");
        assert_eq!(
            minimal.runner[0],
            RunnerDefinition {
                name: "linux".to_string(),
                labels: vec!["linux".to_string()],
                image: "image:latest".to_string(),
                ..RunnerDefinition::default()
            }
        );
        assert_eq!(minimal.runner[0].pull_policy, "Always");
        assert_eq!(minimal.runner[0].cpu_request, "500m");
        assert_eq!(minimal.runner[0].memory_request, "1Gi");
        assert_eq!(minimal.runner[0].cpu_limit, "2");
        assert_eq!(minimal.runner[0].memory_limit, "1Gi");
        assert_eq!(minimal.runner[0].capacity, 1);
        assert_eq!(minimal.runner[0].timeout_seconds, 10800);
        assert!(minimal.runner[0].node_selector.is_empty());
        assert!(minimal.runner[0].affinity.is_empty());
        assert!(minimal.runner[0].tolerations.is_empty());
        assert!(minimal.runner[0].pod_labels.is_empty());
        assert!(minimal.runner[0].pod_annotations.is_empty());
    }

    #[test]
    fn parses_renders_and_validates_runner_worker_pool_fields() {
        let parsed = parse_root_config(
            r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true

[[runner]]
name = "nixos-pool"
labels = ["nixos", "pool"]
image = "registry.example/grit-runner:latest"
capacity = 2
timeout_seconds = 7200

[runner.node_selector]
"kubernetes.io/os" = "linux"
"grit.shine.town/pool" = "nixos"

[[runner.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms]]
matchExpressions = [{ key = "grit.shine.town/pool", operator = "In", values = ["nixos"] }]

[[runner.tolerations]]
key = "dedicated"
operator = "Equal"
value = "nixos"
effect = "NoSchedule"
toleration_seconds = 60

[[runner.tolerations]]
operator = "Exists"

[runner.pod_labels]
"grit.shine.town/pool" = "nixos"

[runner.pod_annotations]
"example.com/pool" = "nixos"
"#,
        )
        .expect("root config with worker-pool runner definition");
        assert_eq!(parsed.runner.len(), 1);
        let runner = &parsed.runner[0];
        assert_eq!(
            runner.node_selector,
            BTreeMap::from([
                ("grit.shine.town/pool".to_string(), "nixos".to_string()),
                ("kubernetes.io/os".to_string(), "linux".to_string()),
            ])
        );
        assert_eq!(
            runner.affinity["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
                [0]["matchExpressions"][0]["values"][0],
            "nixos"
        );
        assert_eq!(
            runner.pod_labels,
            BTreeMap::from([("grit.shine.town/pool".to_string(), "nixos".to_string())])
        );
        assert_eq!(
            runner.pod_annotations,
            BTreeMap::from([("example.com/pool".to_string(), "nixos".to_string())])
        );
        assert_eq!(
            runner.tolerations,
            vec![
                RunnerToleration {
                    key: Some("dedicated".to_string()),
                    operator: Some("Equal".to_string()),
                    value: Some("nixos".to_string()),
                    effect: Some("NoSchedule".to_string()),
                    toleration_seconds: Some(60),
                },
                RunnerToleration {
                    operator: Some("Exists".to_string()),
                    ..RunnerToleration::default()
                },
            ]
        );

        let rendered = render_root_config(&parsed).expect("render worker-pool runner");
        let reparsed = parse_root_config(&rendered).expect("reparse rendered worker-pool runner");
        assert_eq!(reparsed.runner, parsed.runner);
    }

    #[test]
    fn runner_definition_json_defaults_and_omits_empty_scheduling_fields() {
        let legacy = r#"[{"name":"linux","labels":["linux"],"image":"image:latest","pull_policy":"Always","privileged":false,"cpu_request":"500m","memory_request":"1Gi","cpu_limit":"2","memory_limit":"1Gi","capacity":1,"timeout_seconds":10800}]"#;
        let parsed: Vec<RunnerDefinition> =
            serde_json::from_str(legacy).expect("legacy runner_definitions JSON");
        assert_eq!(parsed.len(), 1);
        let runner = &parsed[0];
        assert_eq!(runner.name, "linux");
        assert_eq!(runner.pull_policy, "Always");
        assert!(runner.node_selector.is_empty());
        assert!(runner.affinity.is_empty());
        assert!(runner.tolerations.is_empty());
        assert!(runner.pod_labels.is_empty());
        assert!(runner.pod_annotations.is_empty());

        let rendered = serde_json::to_string(&parsed).expect("serialize runner definitions");
        let unreparsed: Vec<RunnerDefinition> =
            serde_json::from_str(&rendered).expect("reparse runner definitions JSON");
        assert_eq!(unreparsed, parsed);
        let value: serde_json::Value =
            serde_json::from_str(&rendered).expect("runner definitions JSON value");
        assert!(value[0].get("node_selector").is_none());
        assert!(value[0].get("affinity").is_none());
        assert!(value[0].get("tolerations").is_none());
        assert!(value[0].get("pod_labels").is_none());
        assert!(value[0].get("pod_annotations").is_none());
    }

    #[test]
    fn old_root_config_without_runners_renders_without_runner_tables() {
        let parsed = parse_root_config(
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n",
        )
        .expect("old root config without runners");
        assert!(parsed.runner.is_empty());
        let rendered = render_root_config(&parsed).expect("render root config");
        assert!(!rendered.contains("[[runner]]"));
    }

    #[test]
    fn rejects_invalid_runner_definitions_with_clear_errors() {
        let root = |runners: &str| {
            format!(
                "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n\n{runners}"
            )
        };
        let expect_error = |runners: &str, needle: &str| {
            let error = parse_root_config(&root(runners)).expect_err("invalid runner definition");
            assert!(
                error.contains(needle),
                "expected `{needle}` in error: {error}"
            );
        };

        expect_error(
            "[[runner]]\nname = \"\"\nlabels = [\"linux\"]\nimage = \"img\"\n",
            "name must not be empty",
        );
        expect_error(
            "[[runner]]\nname = \"bad name\"\nlabels = [\"linux\"]\nimage = \"img\"\n",
            "invalid runner definition name",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = []\nimage = \"img\"\n",
            "labels must contain at least one label",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\", \" \"]\nimage = \"img\"\n",
            "labels[1] must not be empty",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\", \"linux\"]\nimage = \"img\"\n",
            "duplicate label `linux`",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n\n[[runner]]\nname = \"nixos\"\nlabels = [\"linux\"]\nimage = \"img\"\n",
            "label `linux` is already used by runner[0]",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n\n[[runner]]\nname = \"linux\"\nlabels = [\"other\"]\nimage = \"img\"\n",
            "duplicate runner definition name `linux`",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"\"\n",
            "image must not be empty",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\npull_policy = \"Sometimes\"\n",
            "pull_policy must be one of Always, IfNotPresent or Never",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\ncapacity = 0\n",
            "capacity must be at least 1",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\ntimeout_seconds = 0\n",
            "timeout_seconds must be at least 1",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\ncpu_limit = \"lots\"\n",
            "cpu_limit must be a non-empty Kubernetes quantity",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n\n[[runner.env]]\nname = \"\"\nvalue = \"x\"\n",
            "env[0].name must not be empty",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n\n[[runner.env]]\nname = \"FOO\"\nvalue = \"1\"\n\n[[runner.env]]\nname = \"FOO\"\nvalue = \"2\"\n",
            "duplicate env var `FOO`",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n\n[[runner.tolerations]]\nkey = \"dedicated\"\noperator = \"Maybe\"\n",
            "operator must be Equal or Exists",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n\n[[runner.tolerations]]\nvalue = \"nixos\"\n",
            "key must not be empty unless operator is Exists",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n\n[[runner.tolerations]]\noperator = \"Exists\"\nvalue = \"nixos\"\n",
            "value must be empty when operator is Exists",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n\n[[runner.tolerations]]\nkey = \"dedicated\"\neffect = \"Sometimes\"\n",
            "effect must be NoSchedule, PreferNoSchedule or NoExecute",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n\n[runner.affinity.unsupportedAffinity]\nfoo = \"bar\"\n",
            "affinity key `unsupportedAffinity` must be nodeAffinity, podAffinity or podAntiAffinity",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n\n[runner.affinity]\nnodeAffinity = \"nope\"\n",
            "affinity `nodeAffinity` must be a table",
        );
        expect_error(
            "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n\n[runner.node_selector]\n\"\" = \"linux\"\n",
            "node_selector key must not be empty",
        );
    }

    #[test]
    fn validate_root_files_accepts_and_rejects_runner_definitions() {
        let mut config = RootConfigFile::default();
        config.runner.push(RunnerDefinition {
            name: "nixos".to_string(),
            labels: vec!["nixos".to_string(), "linux".to_string()],
            image: "registry.example/runner:latest".to_string(),
            privileged: true,
            capacity: 2,
            node_selector: BTreeMap::from([("kubernetes.io/os".to_string(), "linux".to_string())]),
            affinity: BTreeMap::from([(
                "nodeAffinity".to_string(),
                serde_json::json!({
                    "requiredDuringSchedulingIgnoredDuringExecution": {
                        "nodeSelectorTerms": [{
                            "matchExpressions": [{
                                "key": "kubernetes.io/os",
                                "operator": "In",
                                "values": ["linux"],
                            }],
                        }],
                    },
                }),
            )]),
            tolerations: vec![RunnerToleration {
                key: Some("dedicated".to_string()),
                operator: Some("Equal".to_string()),
                value: Some("nixos".to_string()),
                effect: Some("NoSchedule".to_string()),
                toleration_seconds: None,
            }],
            pod_labels: BTreeMap::from([("grit.shine.town/pool".to_string(), "nixos".to_string())]),
            pod_annotations: BTreeMap::from([(
                "example.com/pool".to_string(),
                "nixos".to_string(),
            )]),
            env: vec![RunnerEnv {
                name: "NIX_CONFIG".to_string(),
                value: "experimental-features = nix-command flakes".to_string(),
            }],
            ..RunnerDefinition::default()
        });
        let root_defaults = RootConfigBundle::default();
        let files = BTreeMap::from([
            (
                ROOT_CONFIG_FILE.to_string(),
                render_root_config(&config).expect("render root config"),
            ),
            (
                ROOT_ORG_TEMPLATE_FILE.to_string(),
                render_org_file(&root_defaults.org_template).expect("render template"),
            ),
            (
                ROOT_REPO_DEFAULTS_FILE.to_string(),
                render_repo_defaults(&root_defaults.repo_defaults).expect("render defaults"),
            ),
            (
                ROOT_ORGS_FILE.to_string(),
                render_orgs_file(&["acme".to_string()]).expect("render orgs"),
            ),
        ]);
        let parsed = validate_root_files(&files).expect("valid root config with runner");
        assert_eq!(parsed.config.runner, config.runner);

        let mut invalid = files.clone();
        invalid.insert(
            ROOT_CONFIG_FILE.to_string(),
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n\n[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n\n[[runner]]\nname = \"nixos\"\nlabels = [\"linux\"]\nimage = \"img\"\n".to_string(),
        );
        let error = validate_root_files(&invalid).expect_err("duplicate label across runners");
        assert!(error.contains("config::invalid-runner"), "{error}");
        assert!(error.contains("already used by runner[0]"), "{error}");

        let mut wrong_type = files;
        wrong_type.insert(
            ROOT_CONFIG_FILE.to_string(),
            "runner = \"linux\"\n\n[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n".to_string(),
        );
        let error = validate_root_files(&wrong_type).expect_err("runner must be array of tables");
        assert!(error.contains("must be an array of tables"), "{error}");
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

    #[test]
    fn action_policy_defaults_to_builtins_and_strict_fast_forward() {
        let root = parse_root_config(
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n",
        )
        .expect("root config without actions");
        assert_eq!(root.actions, ActionPolicySettings::default());
        assert_eq!(root.actions.mode, ActionPolicyMode::Builtins);
        assert!(root.actions.allow.is_empty());
        assert_eq!(root.actions.fast_forward, FastForwardPolicy::Strict);
        assert!(root.actions.fast_forward_override.is_empty());

        let defaults = parse_repo_defaults("[repo]\nvisibility = \"internal\"\n")
            .expect("defaults without actions");
        assert!(defaults.repo.actions.is_none());
        let repo = parse_repo_file("repos/widget.toml", "[repo]\nvisibility = \"public\"\n")
            .expect("repo without actions");
        assert!(repo.repo.actions.is_none());
    }

    #[test]
    fn action_policy_roundtrips_in_root_org_and_repo_files() {
        let policy = ActionPolicySettings {
            mode: ActionPolicyMode::Allowlist,
            allow: vec![
                "acme/*".to_string(),
                "actions/checkout".to_string(),
                "grit/build".to_string(),
            ],
            fast_forward: FastForwardPolicy::Advisory,
            fast_forward_override: vec![FastForwardOverride {
                action: "acme/actions/deploy".to_string(),
                policy: FastForwardPolicy::Strict,
            }],
        };

        let config = RootConfigFile {
            actions: policy.clone(),
            ..RootConfigFile::default()
        };
        let rendered = render_root_config(&config).expect("render root action policy");
        assert!(rendered.contains("[actions]"), "{rendered}");
        assert!(rendered.contains("mode = \"allowlist\""), "{rendered}");
        assert!(
            rendered.contains("[[actions.fast_forward_override]]"),
            "{rendered}"
        );
        let reparsed = parse_root_config(&rendered).expect("reparse root action policy");
        assert_eq!(reparsed.actions, policy);

        let defaults = RepoDefaultsFile {
            repo: RepoDefaults {
                actions: Some(policy.clone()),
                ..RepoDefaults::default()
            },
        };
        let rendered_defaults =
            render_repo_defaults(&defaults).expect("render defaults action policy");
        assert!(
            rendered_defaults.contains("[repo.actions]"),
            "{rendered_defaults}"
        );
        assert!(
            rendered_defaults.contains("[[repo.actions.fast_forward_override]]"),
            "{rendered_defaults}"
        );
        let reparsed_defaults =
            parse_repo_defaults(&rendered_defaults).expect("reparse defaults action policy");
        assert_eq!(reparsed_defaults.repo.actions, Some(policy.clone()));

        let repo = RepoFile {
            repo: RepoSection {
                actions: Some(policy.clone()),
                ..RepoSection::default()
            },
            bindings: Vec::new(),
        };
        let rendered_repo = render_repo_file(&repo).expect("render repo action policy");
        assert!(rendered_repo.contains("[repo.actions]"), "{rendered_repo}");
        let reparsed_repo =
            parse_repo_file("repos/widget.toml", &rendered_repo).expect("reparse repo policy");
        assert_eq!(reparsed_repo.repo.actions, Some(policy));
    }

    #[test]
    fn action_policy_resolves_through_defaults_extends_config_from_and_snapshot() {
        let defaults_policy = ActionPolicySettings {
            mode: ActionPolicyMode::Allowlist,
            allow: vec!["acme/*".to_string()],
            fast_forward: FastForwardPolicy::Strict,
            fast_forward_override: Vec::new(),
        };
        let base_policy = ActionPolicySettings {
            mode: ActionPolicyMode::All,
            fast_forward: FastForwardPolicy::Advisory,
            ..ActionPolicySettings::default()
        };
        let widget_policy = ActionPolicySettings {
            mode: ActionPolicyMode::Builtins,
            ..ActionPolicySettings::default()
        };

        let mut files = org_files();
        files.insert(
            DEFAULTS_FILE.to_string(),
            "[repo]\nvisibility = \"internal\"\ndefault_branch = \"main\"\n\n[repo.actions]\nmode = \"allowlist\"\nallow = [\"acme/*\"]\nfast_forward = \"strict\"\n".to_string(),
        );
        files.insert(
            repo_file_path("base").to_string(),
            "[repo]\nstorage_key = \"repo-base\"\nvisibility = \"public\"\n\n[repo.actions]\nmode = \"all\"\nfast_forward = \"advisory\"\n".to_string(),
        );
        files.insert(
            repo_file_path("widget").to_string(),
            "[repo]\nstorage_key = \"repo-widget\"\nextends = \"base\"\n\n[repo.actions]\nmode = \"builtins\"\n".to_string(),
        );
        let resolved = validate_org_files(&files).expect("valid action policy inheritance");
        assert_eq!(resolved.repos["base"].actions.as_ref(), Some(&base_policy));
        assert_eq!(
            resolved.repos["widget"].actions.as_ref(),
            Some(&widget_policy)
        );
        // A sibling repository without its own section inherits defaults.
        files.insert(
            repo_file_path("plain").to_string(),
            "[repo]\nstorage_key = \"repo-plain\"\n".to_string(),
        );
        let resolved = validate_org_files(&files).expect("valid default action policy");
        assert_eq!(
            resolved.repos["plain"].actions.as_ref(),
            Some(&defaults_policy)
        );

        // config_from copies the source policy live.
        files.insert(
            repo_file_path("child").to_string(),
            "[repo]\nconfig_from = \"widget\"\nstorage_key = \"repo-child\"\n".to_string(),
        );
        let resolved = validate_org_files(&files).expect("valid config_from action policy");
        assert_eq!(
            resolved.repos["child"].actions.as_ref(),
            Some(&widget_policy)
        );
        let (snapshot, _) = snapshot_repo_config("repo-copy".to_string(), &resolved.repos["child"]);
        assert_eq!(snapshot.repo.actions.as_ref(), Some(&widget_policy));
    }

    #[test]
    fn validates_action_policy_targets_and_duplicates() {
        assert!(validate_action_policy_target("acme").is_ok());
        assert!(validate_action_policy_target("acme/*").is_ok());
        assert!(validate_action_policy_target("acme/actions").is_ok());
        assert!(validate_action_policy_target("acme/actions/deploy").is_ok());
        assert!(validate_action_policy_target("acme/actions/*").is_ok());
        for bad in [
            "",
            "*",
            "acme//deploy",
            "acme/actions@v4",
            "acme actions",
            "acme/a*b",
            "*/deploy",
        ] {
            assert!(
                validate_action_policy_target(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
        let empty_allowlist = ActionPolicySettings {
            mode: ActionPolicyMode::Allowlist,
            allow: Vec::new(),
            ..ActionPolicySettings::default()
        };
        assert!(validate_action_policy(&empty_allowlist).is_err());
        let duplicate = ActionPolicySettings {
            mode: ActionPolicyMode::Allowlist,
            allow: vec!["acme/*".to_string(), "acme/*".to_string()],
            ..ActionPolicySettings::default()
        };
        assert!(validate_action_policy(&duplicate).is_err());
        let duplicate_override = ActionPolicySettings {
            fast_forward_override: vec![
                FastForwardOverride {
                    action: "actions/checkout".to_string(),
                    policy: FastForwardPolicy::Strict,
                },
                FastForwardOverride {
                    action: "actions/checkout".to_string(),
                    policy: FastForwardPolicy::Advisory,
                },
            ],
            ..ActionPolicySettings::default()
        };
        assert!(validate_action_policy(&duplicate_override).is_err());
    }
}
