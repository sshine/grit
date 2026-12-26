use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A permission in the forge's resource model.
///
/// Roles and visibility presets are bundles of these actions, not separate
/// authorization concepts.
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
}

impl Action {
    pub const ALL: [Action; 10] = [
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
        ]),
        "maintainer" => Some(&[
            Action::ContentsRead,
            Action::ContentsWrite,
            Action::RefForce,
            Action::RefDelete,
            Action::RepoManage,
            Action::ReleaseRead,
            Action::ReleaseWrite,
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

/// A party whose permissions must also authorize a request.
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

    pub fn commit_identity(&self) -> crate::enroute::CommitIdentity {
        let name = self
            .name
            .clone()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| self.subject.clone());
        let email = self
            .email
            .clone()
            .filter(|value| !value.trim().is_empty())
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
    /// Stable Enroute storage key; unchanged when the repository is renamed.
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
}

impl RepoRecord {
    pub fn path(&self) -> String {
        format!("{}/{}", self.org, self.name)
    }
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
