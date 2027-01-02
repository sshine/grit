use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One action in the forge's authorization model.
///
/// Role presets and visibility presets are bundles of these actions or
/// bindings, not separate authorization concepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum Action {
    #[serde(rename = "org:read")]
    OrgRead,
    #[serde(rename = "org:manage")]
    OrgManage,
    #[serde(rename = "repo:create")]
    RepoCreate,
    #[serde(rename = "repo:manage")]
    RepoManage,
    #[serde(rename = "contents:read")]
    ContentsRead,
    #[serde(rename = "contents:write")]
    ContentsWrite,
    #[serde(rename = "ref:force")]
    RefForce,
    #[serde(rename = "ref:delete")]
    RefDelete,
    #[serde(rename = "release:read")]
    ReleaseRead,
    #[serde(rename = "release:write")]
    ReleaseWrite,
    #[serde(rename = "rule:manage")]
    RuleManage,
    #[serde(rename = "runner:exec")]
    RunnerExec,
    #[serde(rename = "runner:manage")]
    RunnerManage,
}

impl Action {
    pub const ALL: [Action; 13] = [
        Action::OrgRead,
        Action::OrgManage,
        Action::RepoCreate,
        Action::RepoManage,
        Action::ContentsRead,
        Action::ContentsWrite,
        Action::RefForce,
        Action::RefDelete,
        Action::ReleaseRead,
        Action::ReleaseWrite,
        Action::RuleManage,
        Action::RunnerExec,
        Action::RunnerManage,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Action::OrgRead => "org:read",
            Action::OrgManage => "org:manage",
            Action::RepoCreate => "repo:create",
            Action::RepoManage => "repo:manage",
            Action::ContentsRead => "contents:read",
            Action::ContentsWrite => "contents:write",
            Action::RefForce => "ref:force",
            Action::RefDelete => "ref:delete",
            Action::ReleaseRead => "release:read",
            Action::ReleaseWrite => "release:write",
            Action::RuleManage => "rule:manage",
            Action::RunnerExec => "runner:exec",
            Action::RunnerManage => "runner:manage",
        }
    }

    /// Plain-language description of what the action permits, for bindings UI.
    pub const fn human_label(self) -> &'static str {
        match self {
            Action::OrgRead => "Can view the organisation and its repositories",
            Action::OrgManage => "Can edit organisation settings and manage bindings",
            Action::RepoCreate => "Can create repositories in the organisation",
            Action::RepoManage => "Can configure, rename and delete repositories",
            Action::ContentsRead => "Can read branches, tags, commits and files",
            Action::ContentsWrite => "Can push commits, branches and tags",
            Action::RefForce => "Can force-push refs (also needs push access)",
            Action::RefDelete => "Can delete branches and tags",
            Action::ReleaseRead => "Can view releases and release assets",
            Action::ReleaseWrite => "Can create, edit and delete releases and assets",
            Action::RuleManage => "Can manage repository rules",
            Action::RunnerExec => "Can dispatch, rerun and cancel workflow runs",
            Action::RunnerManage => "Can manage runner definitions and runner settings",
        }
    }

    pub const fn is_ref_scoped(self) -> bool {
        matches!(
            self,
            Action::ContentsRead
                | Action::ContentsWrite
                | Action::RefForce
                | Action::RefDelete
                | Action::ReleaseRead
                | Action::ReleaseWrite
        )
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Action {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "org:read" => Ok(Action::OrgRead),
            "org:manage" => Ok(Action::OrgManage),
            "repo:create" => Ok(Action::RepoCreate),
            "repo:manage" => Ok(Action::RepoManage),
            "contents:read" => Ok(Action::ContentsRead),
            "contents:write" => Ok(Action::ContentsWrite),
            "ref:force" => Ok(Action::RefForce),
            "ref:delete" => Ok(Action::RefDelete),
            "release:read" => Ok(Action::ReleaseRead),
            "release:write" => Ok(Action::ReleaseWrite),
            "rule:manage" => Ok(Action::RuleManage),
            "runner:exec" => Ok(Action::RunnerExec),
            "runner:manage" => Ok(Action::RunnerManage),
            other => Err(format!("unknown action `{other}`")),
        }
    }
}

/// A role preset is a named bundle of actions. It carries no rank or admin
/// bypass.
pub fn role_actions(role: &str) -> Option<&'static [Action]> {
    match role {
        "reader" => Some(&[Action::ContentsRead, Action::ReleaseRead]),
        "writer" => Some(&[
            Action::ContentsRead,
            Action::ContentsWrite,
            Action::ReleaseRead,
            Action::ReleaseWrite,
            Action::RunnerExec,
        ]),
        "maintainer" => Some(&[
            Action::ContentsRead,
            Action::ContentsWrite,
            Action::RefForce,
            Action::RefDelete,
            Action::RepoManage,
            Action::ReleaseRead,
            Action::ReleaseWrite,
            Action::RuleManage,
            Action::RunnerExec,
        ]),
        "owner" => Some(&Action::ALL),
        _ => None,
    }
}

/// A named visibility preset that expands into ordinary policy bindings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum VisibilityPreset {
    /// Anyone may read the repository.
    #[serde(rename = "public")]
    Public,
    /// Any authenticated caller may read the repository.
    #[serde(rename = "internal")]
    Internal,
    /// Only callers with an explicit binding may read the repository.
    #[serde(rename = "private")]
    Private,
}

impl VisibilityPreset {
    pub const fn as_str(&self) -> &'static str {
        match self {
            VisibilityPreset::Public => "public",
            VisibilityPreset::Internal => "internal",
            VisibilityPreset::Private => "private",
        }
    }
}

impl fmt::Display for VisibilityPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for VisibilityPreset {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "public" => Ok(VisibilityPreset::Public),
            "internal" => Ok(VisibilityPreset::Internal),
            "private" => Ok(VisibilityPreset::Private),
            other => Err(format!("unknown visibility preset `{other}`")),
        }
    }
}

/// The policy subject grammar. Subjects are evaluated against token claims;
/// the forge does not maintain a second user directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubjectRef {
    Anonymous,
    Authenticated,
    User(String),
    Group(String),
    Org(String),
    Role(String),
    Client(String),
}

impl fmt::Display for SubjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SubjectRef::Anonymous => f.write_str("anonymous"),
            SubjectRef::Authenticated => f.write_str("authenticated"),
            SubjectRef::User(v) => write!(f, "user:{v}"),
            SubjectRef::Group(v) => write!(f, "group:{v}"),
            SubjectRef::Org(v) => write!(f, "org:{v}"),
            SubjectRef::Role(v) => write!(f, "role:{v}"),
            SubjectRef::Client(v) => write!(f, "client:{v}"),
        }
    }
}

impl FromStr for SubjectRef {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "anonymous" {
            return Ok(SubjectRef::Anonymous);
        }
        if value == "authenticated" {
            return Ok(SubjectRef::Authenticated);
        }
        let (kind, id) = value
            .split_once(':')
            .ok_or_else(|| format!("subject `{value}` needs a kind prefix"))?;
        if id.is_empty() {
            return Err(format!("subject `{value}` has an empty id"));
        }
        let id = id.to_string();
        match kind {
            "user" | "sub" => Ok(SubjectRef::User(id)),
            "group" => Ok(SubjectRef::Group(id)),
            "org" => Ok(SubjectRef::Org(id)),
            "role" => Ok(SubjectRef::Role(id)),
            "client" => Ok(SubjectRef::Client(id)),
            other => Err(format!("unknown subject kind `{other}`")),
        }
    }
}

/// A party whose bindings must also allow a request.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Delegator {
    pub sub: String,
    #[serde(default)]
    pub org: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// The validated, forge-local view of an OIDC access token.
///
/// `scopes` are checked as an upper bound; bindings can narrow them, never
/// widen them. `delegator` is the `act` claim and is checked as an additional
/// subject when present.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Identity {
    pub subject: String,
    pub issuer: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub picture_url: Option<String>,
    #[serde(default)]
    pub avatar_key: Option<String>,
    pub org: Option<String>,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
    pub scopes: Vec<String>,
    pub client_id: Option<String>,
    pub jti: Option<String>,
    pub delegator: Option<Delegator>,
    pub expires_at: Option<u64>,
    pub anonymous: bool,
}

impl Identity {
    pub fn anonymous() -> Self {
        Self {
            subject: "anonymous".to_string(),
            issuer: "anonymous".to_string(),
            name: None,
            email: None,
            preferred_username: None,
            picture_url: None,
            avatar_key: None,
            org: None,
            groups: Vec::new(),
            roles: Vec::new(),
            scopes: Vec::new(),
            client_id: None,
            jti: None,
            delegator: None,
            expires_at: None,
            anonymous: true,
        }
    }

    pub fn actor(&self) -> &str {
        if self.anonymous {
            "anonymous"
        } else {
            &self.subject
        }
    }

    /// Human-readable attribution name for commits and releases.
    ///
    /// Prefers the enriched OIDC profile full name, then the username, then the
    /// email address, and only falls back to the opaque OIDC subject when none
    /// of those are available.
    pub fn display_name(&self) -> String {
        [
            self.name.as_deref(),
            self.preferred_username.as_deref(),
            self.email.as_deref(),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| self.subject.clone())
    }

    pub fn commit_identity(&self) -> crate::enroute::CommitIdentity {
        let name = self.display_name();
        let email = self
            .email
            .clone()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| format!("{}@oidc.invalid", self.subject));
        crate::enroute::CommitIdentity {
            name: sanitize_commit_field(&name),
            email: sanitize_commit_field(&email),
        }
    }
}

fn sanitize_commit_field(value: &str) -> String {
    value
        .chars()
        .filter(|character| !matches!(character, '<' | '>' | '\n' | '\r' | '\0'))
        .collect()
}

/// An organisation registry record.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct OrgRecord {
    /// Stable organisation identifier.
    pub id: i64,
    /// Organisation name used in API paths.
    pub name: String,
    /// Description projected from `_config/org.toml`.
    #[serde(default)]
    pub description: String,
}

/// A repository registry record.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RepoRecord {
    /// Stable repository identifier.
    pub id: i64,
    /// Owning organisation identifier.
    pub org_id: i64,
    /// Owning organisation name.
    pub org: String,
    /// Repository name within the organisation.
    pub name: String,
    /// Repository description projected from `repos/<name>.toml`.
    #[serde(default)]
    pub description: String,
    /// Stable Enroute storage key; unchanged when the repository is renamed or
    /// transferred between organisations.
    pub storage_key: String,
    /// Visibility preset that owns the generated `preset:*` bindings.
    #[schemars(with = "VisibilityPreset")]
    pub visibility: String,
    /// Full default branch ref, such as `refs/heads/main`.
    pub default_branch: String,
    /// Whether the repository is hidden from default listings because its name
    /// starts with an underscore.
    #[serde(default)]
    pub hidden: bool,
    /// Whether the repository is archived.
    #[serde(default)]
    pub archived: bool,
    /// Whether published releases are immutable.
    #[serde(default)]
    pub immutable_releases: bool,
    /// Unix timestamp of the latest push observed for this repository.
    #[serde(default)]
    pub last_pushed_at: Option<i64>,
    /// Rules projected from `rules/<name>.toml`.
    #[serde(default)]
    pub rules: Vec<crate::rules::RuleSpec>,
}

impl RepoRecord {
    pub fn path(&self) -> String {
        format!("{}/{}", self.org, self.name)
    }
}

/// One language's code-line count and share in a repository snapshot.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LanguageStat {
    /// Language name reported by clocr.
    pub name: String,
    /// Number of code lines counted for this language.
    pub code: u64,
    /// Percentage of total code lines across the snapshot.
    pub percentage: f64,
}

/// The language distribution of a repository at a revision.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LanguageDistribution {
    /// Languages ordered by code lines descending, then by name.
    pub languages: Vec<LanguageStat>,
}

/// A policy binding attached to an organisation or repository.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BindingRecord {
    /// Stable binding identifier.
    pub id: i64,
    /// Owning organisation identifier.
    pub org_id: i64,
    /// Repository identifier, or `null` for an organisation-wide binding.
    pub repo_id: Option<i64>,
    /// Policy subject in the forge's subject grammar.
    pub subject: String,
    /// Action granted by this binding.
    #[schemars(with = "Action")]
    pub action: String,
    /// Optional glob pattern limiting ref-scoped actions.
    pub ref_pattern: Option<String>,
    /// Binding origin: `manual`, `bootstrap` or `preset:*`.
    pub origin: String,
}

/// The author recorded on a release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReleaseAuthor {
    /// OIDC subject of the author.
    pub subject: String,
    /// Display name captured when the release was created.
    pub name: String,
}

/// A downloadable artefact attached to a release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReleaseAssetRecord {
    /// Stable asset identifier.
    pub id: i64,
    /// Asset file name within the release.
    pub name: String,
    /// Optional display label.
    pub label: String,
    /// MIME type recorded at upload time.
    pub content_type: String,
    /// Asset payload size in bytes.
    pub size: u64,
    /// SHA-256 digest of the asset bytes as lowercase hex.
    pub sha256: String,
    /// Number of downloads recorded by the API.
    pub download_count: u64,
    /// Unix creation timestamp.
    pub created_at: i64,
    /// Unix last-update timestamp.
    pub updated_at: i64,
    /// API download path for this asset.
    pub download_url: String,
    /// Internal file name under the asset directory.
    #[serde(skip)]
    #[schemars(skip)]
    pub storage_name: String,
}

/// A release attached to a Git tag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReleaseRecord {
    /// Stable release identifier.
    pub id: i64,
    /// Tag name without the `refs/tags/` namespace.
    pub tag_name: String,
    /// Release title.
    pub title: String,
    /// Markdown release notes.
    pub body: String,
    /// Whether the release is an unpublished draft.
    pub draft: bool,
    /// Whether the release is marked as a pre-release.
    pub prerelease: bool,
    /// Whether this is the repository's latest published non-prerelease release.
    pub latest: bool,
    /// Author recorded on the release.
    pub author: ReleaseAuthor,
    /// Commit SHA the release tag resolved to when the release was created or retagged.
    pub target_commitish: String,
    /// Unix creation timestamp.
    pub created_at: i64,
    /// Unix publication timestamp, `null` for drafts.
    pub published_at: Option<i64>,
    /// Unix last-update timestamp.
    pub updated_at: i64,
    /// HTML path of the release page.
    pub html_url: String,
    /// Assets attached to the release.
    pub assets: Vec<ReleaseAssetRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEvent {
    pub issuer: String,
    pub subject: String,
    pub client_id: Option<String>,
    pub scopes: String,
    pub jti: Option<String>,
    pub delegator: Option<String>,
    pub resource: String,
    pub action: String,
    pub refname: Option<String>,
    pub decision: bool,
    pub reason: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(subject: &str) -> Identity {
        let mut identity = Identity::anonymous();
        identity.subject = subject.to_string();
        identity.issuer = "https://idp.example".to_string();
        identity.anonymous = false;
        identity
    }

    #[test]
    fn every_action_has_a_distinct_human_label() {
        let mut labels = std::collections::HashSet::new();
        for action in Action::ALL {
            let label = action.human_label();
            assert!(
                label.starts_with("Can "),
                "{} label should start with `Can `: {label}",
                action.as_str()
            );
            assert!(
                labels.insert(label),
                "duplicate label for {}: {label}",
                action.as_str()
            );
        }
        assert_eq!(labels.len(), Action::ALL.len());
    }

    #[test]
    fn commit_identity_prefers_full_name_over_username_and_email() {
        let mut identity = identity("398483154014308154");
        identity.name = Some("Ada Lovelace".to_string());
        identity.preferred_username = Some("ada".to_string());
        identity.email = Some("ada@example.com".to_string());
        let commit = identity.commit_identity();
        assert_eq!(commit.name, "Ada Lovelace");
        assert_eq!(commit.email, "ada@example.com");
    }

    #[test]
    fn commit_identity_falls_back_to_username_then_email_then_subject() {
        let mut with_username = identity("398483154014308154");
        with_username.preferred_username = Some("ada".to_string());
        with_username.email = Some("ada@example.com".to_string());
        assert_eq!(with_username.commit_identity().name, "ada");

        let mut with_email = identity("398483154014308155");
        with_email.email = Some("grace@example.com".to_string());
        assert_eq!(with_email.commit_identity().name, "grace@example.com");

        let with_subject_only = identity("398483154014308156");
        let commit = with_subject_only.commit_identity();
        assert_eq!(commit.name, "398483154014308156");
        assert_eq!(commit.email, "398483154014308156@oidc.invalid");
    }

    #[test]
    fn commit_identity_ignores_blank_profile_fields() {
        let mut identity = identity("398483154014308154");
        identity.name = Some("   ".to_string());
        identity.preferred_username = Some("\t".to_string());
        identity.email = Some("ada@example.com".to_string());
        let commit = identity.commit_identity();
        assert_eq!(commit.name, "ada@example.com");
        assert_eq!(commit.email, "ada@example.com");
    }

    #[test]
    fn commit_identity_sanitizes_identity_fields() {
        let mut identity = identity("398483154014308154");
        identity.name = Some("Ada <Lovelace>\n".to_string());
        identity.email = Some("ada@example.com\r\0".to_string());
        let commit = identity.commit_identity();
        assert_eq!(commit.name, "Ada Lovelace");
        assert_eq!(commit.email, "ada@example.com");
    }
}
