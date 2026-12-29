#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result, anyhow, bail};
use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use base64::Engine as _;
use ed25519_dalek::pkcs8::EncodePublicKey;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::{Signer as _, SigningKey};
use grit::auth::{AuthError, TokenVerifier};
use grit::ci::local::{IssuedJobToken, JobTokenIssuer, JobTokenRequest};
use grit::enroute::{
    BackendError, BlobView, CommitIdentity, CommitView, CommitsView, CreatedCommit, DiffView,
    ExpectedOld, FileChange, FileChangeView, FileMode, GitBackend, IdentityView, RefUpdate,
    RefUpdateOutcome, RefView, RefsView, TreeEntryView, TreeView,
};
use grit::hook_sig::{self, HookVerifyingKey};
use grit::model::{
    Action, BindingRecord, Delegator, Identity, OrgRecord, RepoRecord, VisibilityPreset,
};
use grit::profile::ProfileClaims;
use grit::proto::enroute::common::v1alpha1::{ObjectId, RepoKey};
use grit::proto::enroute::hook::v1alpha1 as hook;
use grit::server::{AppState, OidcPublicConfig};
use grit::store::Store;
use prost::Message as _;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;

pub const TEST_ISSUER: &str = "https://idp.test";
pub const FAR_FUTURE: u64 = 4_102_444_800;
pub const HOOK_URL: &str = "http://grit.test/api/enroute/hooks";

#[derive(Clone, Debug)]
pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl TestResponse {
    pub fn json(&self) -> Result<Value> {
        serde_json::from_slice(&self.body).with_context(|| {
            format!(
                "response body is not JSON (status {}): {}",
                self.status,
                self.text()
            )
        })
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }
}

async fn send_request(router: &Router, request: Request<Body>) -> Result<TestResponse> {
    let response = router
        .clone()
        .oneshot(request)
        .await
        .map_err(|never| anyhow!("router is infallible: {never:?}"))?;
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok(TestResponse {
        status,
        headers,
        body,
    })
}

pub async fn get(router: &Router, uri: &str, token: Option<&str>) -> Result<TestResponse> {
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = builder.body(Body::empty())?;
    send_request(router, request).await
}

pub async fn get_with_auth_header(
    router: &Router,
    uri: &str,
    authorization: &str,
) -> Result<TestResponse> {
    let request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::AUTHORIZATION, authorization)
        .body(Body::empty())?;
    send_request(router, request).await
}

pub async fn delete(router: &Router, uri: &str, token: Option<&str>) -> Result<TestResponse> {
    let mut builder = Request::builder().method(Method::DELETE).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = builder.body(Body::empty())?;
    send_request(router, request).await
}

pub async fn send_json(
    router: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    value: &Value,
) -> Result<TestResponse> {
    let payload = serde_json::to_vec(value)?;
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = builder.body(Body::from(payload))?;
    send_request(router, request).await
}

pub async fn post_json(
    router: &Router,
    uri: &str,
    token: Option<&str>,
    value: &Value,
) -> Result<TestResponse> {
    send_json(router, Method::POST, uri, token, value).await
}

pub async fn post_form(
    router: &Router,
    uri: &str,
    token: Option<&str>,
    body: &str,
) -> Result<TestResponse> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = builder.body(Body::from(body.to_string()))?;
    send_request(router, request).await
}

pub fn form_body(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

pub async fn put_json(
    router: &Router,
    uri: &str,
    token: Option<&str>,
    value: &Value,
) -> Result<TestResponse> {
    send_json(router, Method::PUT, uri, token, value).await
}

pub async fn patch_json(
    router: &Router,
    uri: &str,
    token: Option<&str>,
    value: &Value,
) -> Result<TestResponse> {
    send_json(router, Method::PATCH, uri, token, value).await
}

pub fn identity(subject: &str, scopes: &[&str]) -> Identity {
    Identity {
        subject: subject.to_string(),
        issuer: TEST_ISSUER.to_string(),
        name: None,
        email: None,
        preferred_username: None,
        picture_url: None,
        avatar_key: None,
        org: Some("acme".to_string()),
        groups: Vec::new(),
        roles: Vec::new(),
        scopes: scopes.iter().map(|scope| (*scope).to_string()).collect(),
        client_id: Some("grit-cli".to_string()),
        jti: None,
        delegator: None,
        expires_at: Some(FAR_FUTURE),
        anonymous: false,
    }
}

pub fn identity_with_jti(subject: &str, scopes: &[&str], jti: &str) -> Identity {
    let mut identity = identity(subject, scopes);
    identity.jti = Some(jti.to_string());
    identity
}

pub struct TestVerifier {
    tokens: Mutex<HashMap<String, Identity>>,
    profiles: Mutex<HashMap<String, ProfileClaims>>,
}

impl TestVerifier {
    pub fn new() -> Self {
        Self {
            tokens: Mutex::new(HashMap::new()),
            profiles: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_defaults() -> Self {
        let verifier = Self::new();
        verifier.insert(
            "alice-read",
            identity_with_jti("alice", &["repo:read"], "jti-alice-1"),
        );
        verifier.insert(
            "alice-owner",
            identity_with_jti(
                "alice",
                &[
                    "repo:read",
                    "repo:write",
                    "repo:maintain",
                    "repo:manage",
                    "repo:create",
                    "org:read",
                    "org:manage",
                ],
                "jti-alice-2",
            ),
        );
        verifier.insert(
            "bob-write",
            identity_with_jti("bob", &["repo:read", "repo:write"], "jti-bob-1"),
        );
        verifier.insert(
            "ci-branch",
            identity_with_jti(
                "ci",
                &["repo:acme/widget:contents:write@refs/heads/feature/*"],
                "jti-ci-1",
            ),
        );
        verifier.insert(
            "maintainer",
            identity_with_jti(
                "maintainer",
                &["repo:read", "repo:write", "repo:maintain"],
                "jti-maint-1",
            ),
        );
        let mut agent = identity_with_jti("agent-7", &["repo:read", "repo:write"], "jti-agent-1");
        agent.delegator = Some(Delegator {
            sub: "alice".to_string(),
            org: Some("acme".to_string()),
            groups: Vec::new(),
            roles: Vec::new(),
        });
        verifier.insert("delegated-agent", agent);

        let mut expired = identity_with_jti("alice", &["repo:read", "repo:write"], "jti-expired-1");
        expired.expires_at = Some(1_000_000_000);
        verifier.insert("expired", expired);
        verifier
    }

    pub fn insert(&self, token: &str, mut identity: Identity) {
        if identity.jti.is_none() {
            identity.jti = Some(format!("jti-{}", identity.subject));
        }
        self.tokens
            .lock()
            .expect("test verifier lock poisoned")
            .insert(token.to_string(), identity);
    }

    pub fn insert_profile(&self, subject: &str, claims: ProfileClaims) {
        self.profiles
            .lock()
            .expect("test verifier lock poisoned")
            .insert(subject.to_string(), claims);
    }
}

/// In-memory job-token issuer for local runner tests: each issued token is
/// registered in the test verifier with a `job:<id>` subject and capability
/// scopes so the regular runner report/status endpoints accept it.
pub struct FakeJobTokenIssuer {
    pub verifier: Arc<TestVerifier>,
    pub whittle_url: Option<String>,
}

#[async_trait]
impl JobTokenIssuer for FakeJobTokenIssuer {
    async fn issue_job_token(&self, request: &JobTokenRequest) -> Result<IssuedJobToken, String> {
        let token = format!("local-job-token-{}", request.subject);
        let jti = format!("local-jti-{}", request.subject);
        let mut identity = Identity::anonymous();
        identity.anonymous = false;
        identity.subject = request.subject.clone();
        identity.issuer = "https://whittle.test".to_string();
        identity.scopes = grit::whittle::capability_scopes(&request.capabilities);
        identity.jti = Some(jti.clone());
        identity.expires_at = Some(FAR_FUTURE);
        self.verifier.insert(&token, identity);
        Ok(IssuedJobToken {
            token,
            jti: Some(jti),
            expires_at: Some(FAR_FUTURE),
        })
    }

    fn whittle_base_url(&self) -> Option<String> {
        self.whittle_url.clone()
    }
}

#[async_trait]
impl TokenVerifier for TestVerifier {
    async fn verify(&self, token: &str) -> Result<Identity, AuthError> {
        if token == "wrong-aud" {
            return Err(AuthError::Invalid(
                "token audience does not include grit".to_string(),
            ));
        }
        self.tokens
            .lock()
            .map_err(|_| AuthError::Unavailable("verifier lock poisoned".to_string()))?
            .get(token)
            .cloned()
            .ok_or_else(|| AuthError::Invalid("unknown token".to_string()))
    }

    fn enriches_profile(&self) -> bool {
        !self
            .profiles
            .lock()
            .expect("test verifier lock poisoned")
            .is_empty()
    }

    async fn fetch_profile(
        &self,
        _token: &str,
        subject: &str,
    ) -> Result<Option<ProfileClaims>, AuthError> {
        Ok(self
            .profiles
            .lock()
            .expect("test verifier lock poisoned")
            .get(subject)
            .cloned())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackendCalls {
    pub created: Vec<(String, String)>,
    pub deleted: Vec<String>,
    pub default_branches: Vec<(String, String)>,
    pub ref_updates: Vec<Vec<RefUpdate>>,
}

pub struct BackendData {
    pub refs: RefsView,
    pub commits: CommitsView,
    pub tree: TreeView,
    pub blob: BlobView,
    pub blob_missing: bool,
    pub diff: DiffView,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredCommit {
    pub id: String,
    pub parent: Option<String>,
    pub message: String,
    pub author: CommitIdentity,
    pub files: BTreeMap<String, Vec<u8>>,
    pub modes: BTreeMap<String, FileMode>,
}

pub struct FakeBackend {
    calls: Mutex<BackendCalls>,
    data: Mutex<BackendData>,
    created_branches: Mutex<BTreeMap<String, String>>,
    commits: Mutex<BTreeMap<String, Vec<StoredCommit>>>,
}

impl FakeBackend {
    pub fn new() -> Self {
        let identity_view = IdentityView {
            name: "Alice".to_string(),
            email: "alice@example.test".to_string(),
            timestamp: Some(1_700_000_000),
            utc_offset_seconds: 0,
        };
        let blob_bytes = b"hello from grit\n".to_vec();
        Self {
            calls: Mutex::new(BackendCalls::default()),
            created_branches: Mutex::new(BTreeMap::new()),
            commits: Mutex::new(BTreeMap::new()),
            data: Mutex::new(BackendData {
                refs: RefsView {
                    default_branch: "refs/heads/main".to_string(),
                    refs: vec![
                        RefView {
                            name: "refs/heads/main".to_string(),
                            object_id: "1".repeat(40),
                            updated_at: Some(1_700_000_000),
                        },
                        RefView {
                            name: "refs/heads/feature/login".to_string(),
                            object_id: "2".repeat(40),
                            updated_at: Some(1_700_000_001),
                        },
                        RefView {
                            name: "refs/tags/v1.0.0".to_string(),
                            object_id: "3".repeat(40),
                            updated_at: Some(1_700_000_002),
                        },
                    ],
                },
                commits: CommitsView {
                    commits: vec![CommitView {
                        id: "c".repeat(40),
                        parent_ids: Vec::new(),
                        tree_id: "d".repeat(40),
                        author: identity_view.clone(),
                        committer: identity_view,
                        summary: "Initial commit".to_string(),
                        body: "Body text".to_string(),
                    }],
                    next_page_token: String::new(),
                },
                tree: TreeView {
                    entries: vec![
                        TreeEntryView {
                            path: "README.md".to_string(),
                            kind: "blob".to_string(),
                            object_id: "e".repeat(40),
                            file_mode: "regular".to_string(),
                            size: 16,
                        },
                        TreeEntryView {
                            path: "index.html".to_string(),
                            kind: "blob".to_string(),
                            object_id: "f".repeat(40),
                            file_mode: "regular".to_string(),
                            size: 26,
                        },
                        TreeEntryView {
                            path: "src".to_string(),
                            kind: "tree".to_string(),
                            object_id: "0".repeat(40),
                            file_mode: "regular".to_string(),
                            size: 0,
                        },
                    ],
                    truncated: false,
                    next_page_token: String::new(),
                },
                blob: BlobView {
                    kind: "blob".to_string(),
                    size: blob_bytes.len() as u64,
                    bytes: blob_bytes,
                },
                blob_missing: false,
                diff: DiffView {
                    changes: vec![FileChangeView {
                        path: "README.md".to_string(),
                        old_path: "README.md".to_string(),
                        old_object_id: Some("1".repeat(40)),
                        new_object_id: Some("e".repeat(40)),
                        old_kind: "blob".to_string(),
                        new_kind: "blob".to_string(),
                        old_mode: "regular".to_string(),
                        new_mode: "regular".to_string(),
                        old_size: Some(0),
                        new_size: Some(16),
                        similarity_percent: 100,
                    }],
                    truncated: false,
                },
            }),
        }
    }

    pub fn calls(&self) -> BackendCalls {
        self.calls
            .lock()
            .expect("fake backend calls lock poisoned")
            .clone()
    }

    pub fn set_blob(&self, bytes: Vec<u8>) {
        let mut data = self.data.lock().expect("fake backend data lock poisoned");
        data.blob_missing = false;
        data.blob.size = bytes.len() as u64;
        data.blob.bytes = bytes;
    }

    pub fn set_blob_missing(&self, missing: bool) {
        let mut data = self.data.lock().expect("fake backend data lock poisoned");
        data.blob_missing = missing;
    }

    pub fn set_refs(&self, refs: Vec<RefView>, default_branch: &str) {
        let mut data = self.data.lock().expect("fake backend data lock poisoned");
        data.refs = RefsView {
            default_branch: default_branch.to_string(),
            refs,
        };
    }

    pub fn set_tree_entries(&self, entries: Vec<TreeEntryView>) {
        let mut data = self.data.lock().expect("fake backend data lock poisoned");
        data.tree.entries = entries;
    }

    pub fn set_commits(&self, commits: Vec<CommitView>) {
        let mut data = self.data.lock().expect("fake backend data lock poisoned");
        data.commits.commits = commits;
    }

    pub fn set_repo_commits(&self, key: &str, commits: Vec<StoredCommit>) {
        self.commits
            .lock()
            .expect("fake backend commits lock poisoned")
            .insert(key.to_string(), commits);
    }

    pub fn commits(&self, key: &str) -> Vec<StoredCommit> {
        self.commits
            .lock()
            .expect("fake backend commits lock poisoned")
            .get(key)
            .cloned()
            .unwrap_or_default()
    }

    pub fn latest_files(&self, key: &str) -> BTreeMap<String, Vec<u8>> {
        self.commits(key)
            .last()
            .map(|commit| commit.files.clone())
            .unwrap_or_default()
    }

    fn stored_commit(&self, key: &str, revision: &str) -> Option<StoredCommit> {
        let commits = self
            .commits
            .lock()
            .expect("fake backend commits lock poisoned");
        let list = commits.get(key)?;
        let rev = revision.split(':').next().unwrap_or(revision);
        let commit = if matches!(rev, "" | "HEAD" | "main" | "refs/heads/main") {
            list.last()
        } else {
            list.iter().find(|commit| commit.id == rev)
        }?;
        Some(commit.clone())
    }
}

#[async_trait]
impl GitBackend for FakeBackend {
    async fn create_repository(&self, key: &str, default_branch: &str) -> Result<(), BackendError> {
        self.calls
            .lock()
            .map_err(|_| BackendError::Invalid("calls lock poisoned".to_string()))?
            .created
            .push((key.to_string(), default_branch.to_string()));
        self.created_branches
            .lock()
            .map_err(|_| BackendError::Invalid("branches lock poisoned".to_string()))?
            .insert(key.to_string(), default_branch.to_string());
        Ok(())
    }

    async fn delete_repository(&self, key: &str) -> Result<(), BackendError> {
        self.calls
            .lock()
            .map_err(|_| BackendError::Invalid("calls lock poisoned".to_string()))?
            .deleted
            .push(key.to_string());
        self.created_branches
            .lock()
            .map_err(|_| BackendError::Invalid("branches lock poisoned".to_string()))?
            .remove(key);
        self.commits
            .lock()
            .map_err(|_| BackendError::Invalid("commits lock poisoned".to_string()))?
            .remove(key);
        Ok(())
    }

    async fn set_default_branch(&self, key: &str, branch: &str) -> Result<(), BackendError> {
        self.calls
            .lock()
            .map_err(|_| BackendError::Invalid("calls lock poisoned".to_string()))?
            .default_branches
            .push((key.to_string(), branch.to_string()));
        Ok(())
    }

    async fn list_refs(&self, key: &str) -> Result<RefsView, BackendError> {
        if let Some(commit) = self.stored_commit(key, "refs/heads/main") {
            let default_branch = self
                .created_branches
                .lock()
                .map_err(|_| BackendError::Invalid("branches lock poisoned".to_string()))?
                .get(key)
                .cloned()
                .unwrap_or_else(|| "refs/heads/main".to_string());
            return Ok(RefsView {
                default_branch,
                refs: vec![RefView {
                    name: "refs/heads/main".to_string(),
                    object_id: commit.id,
                    updated_at: Some(1_700_000_000),
                }],
            });
        }
        if let Some(default_branch) = self
            .created_branches
            .lock()
            .map_err(|_| BackendError::Invalid("branches lock poisoned".to_string()))?
            .get(key)
            .cloned()
        {
            return Ok(RefsView {
                default_branch,
                refs: Vec::new(),
            });
        }
        Ok(self
            .data
            .lock()
            .map_err(|_| BackendError::Invalid("data lock poisoned".to_string()))?
            .refs
            .clone())
    }

    async fn update_refs(
        &self,
        _key: &str,
        updates: Vec<RefUpdate>,
        _atomic: bool,
    ) -> Result<Vec<RefUpdateOutcome>, BackendError> {
        self.calls
            .lock()
            .map_err(|_| BackendError::Invalid("calls lock poisoned".to_string()))?
            .ref_updates
            .push(updates.clone());
        let mut data = self
            .data
            .lock()
            .map_err(|_| BackendError::Invalid("data lock poisoned".to_string()))?;
        let mut outcomes = Vec::with_capacity(updates.len());
        for update in updates {
            let existing = data
                .refs
                .refs
                .iter()
                .position(|reference| reference.name == update.refname);
            let rejection = match (existing, update.new_object_id.as_deref()) {
                (None, None) => Some("not found".to_string()),
                (None, Some(_)) if update.old_object_id.is_some() => {
                    Some("old object does not match".to_string())
                }
                (None, Some(new_object_id)) => {
                    data.refs.refs.push(RefView {
                        name: update.refname.clone(),
                        object_id: new_object_id.to_string(),
                        updated_at: Some(1_700_000_100),
                    });
                    None
                }
                (Some(_), None) => {
                    let index = existing.expect("existing index");
                    if data.refs.refs[index].object_id
                        == update.old_object_id.clone().unwrap_or_default()
                    {
                        data.refs.refs.remove(index);
                        None
                    } else {
                        Some("old object does not match".to_string())
                    }
                }
                (Some(index), Some(new_object_id)) => {
                    if update
                        .old_object_id
                        .as_deref()
                        .is_some_and(|old| old != data.refs.refs[index].object_id)
                    {
                        Some("old object does not match".to_string())
                    } else {
                        data.refs.refs[index].object_id = new_object_id.to_string();
                        data.refs.refs[index].updated_at = Some(1_700_000_100);
                        None
                    }
                }
            };
            outcomes.push(RefUpdateOutcome {
                refname: update.refname,
                rejection,
            });
        }
        Ok(outcomes)
    }

    async fn list_commits(
        &self,
        key: &str,
        revision: &str,
        limit: u32,
        _path: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<CommitsView, BackendError> {
        let page_size = if limit == 0 { 20 } else { limit as usize };
        let offset = page_token
            .and_then(|token| token.parse::<usize>().ok())
            .unwrap_or(0);
        let commits = self.commits(key);
        if !commits.is_empty() {
            let to_view = |commit: &StoredCommit| CommitView {
                id: commit.id.clone(),
                parent_ids: commit.parent.clone().into_iter().collect(),
                tree_id: String::new(),
                author: IdentityView {
                    name: commit.author.name.clone(),
                    email: commit.author.email.clone(),
                    timestamp: None,
                    utc_offset_seconds: 0,
                },
                committer: IdentityView {
                    name: commit.author.name.clone(),
                    email: commit.author.email.clone(),
                    timestamp: None,
                    utc_offset_seconds: 0,
                },
                summary: commit
                    .message
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string(),
                body: commit.message.clone(),
            };
            if let Some(commit) = commits.iter().find(|commit| commit.id == revision) {
                return Ok(CommitsView {
                    commits: vec![to_view(commit)],
                    next_page_token: String::new(),
                });
            }
            let total = commits.len();
            let view = commits
                .iter()
                .rev()
                .skip(offset)
                .take(page_size)
                .map(to_view)
                .collect();
            let next_page_token = if offset + page_size < total {
                (offset + page_size).to_string()
            } else {
                String::new()
            };
            return Ok(CommitsView {
                commits: view,
                next_page_token,
            });
        }
        let data = self
            .data
            .lock()
            .map_err(|_| BackendError::Invalid("data lock poisoned".to_string()))?;
        let start = data
            .commits
            .commits
            .iter()
            .position(|commit| commit.id == revision)
            .unwrap_or(0);
        let total = data.commits.commits.len().saturating_sub(start);
        let page = data
            .commits
            .commits
            .iter()
            .skip(start + offset)
            .take(page_size)
            .cloned()
            .collect();
        let next_page_token = if offset + page_size < total {
            (offset + page_size).to_string()
        } else {
            String::new()
        };
        Ok(CommitsView {
            commits: page,
            next_page_token,
        })
    }

    async fn list_tree(
        &self,
        key: &str,
        revision: &str,
        path: &str,
        _depth: Option<u32>,
    ) -> Result<TreeView, BackendError> {
        if let Some(commit) = self.stored_commit(key, revision) {
            let prefix = if path.is_empty() {
                String::new()
            } else {
                format!("{}/", path.trim_end_matches('/'))
            };
            let modes = commit.modes.clone();
            let entries = commit
                .files
                .into_iter()
                .filter(|(file, _)| file.starts_with(&prefix))
                .map(|(file, bytes)| TreeEntryView {
                    path: file.clone(),
                    kind: "blob".to_string(),
                    object_id: "0".repeat(40),
                    file_mode: file_mode_name(modes.get(&file).copied().unwrap_or_default()),
                    size: bytes.len() as u64,
                })
                .collect();
            return Ok(TreeView {
                entries,
                truncated: false,
                next_page_token: String::new(),
            });
        }
        if self
            .created_branches
            .lock()
            .map_err(|_| BackendError::Invalid("branches lock poisoned".to_string()))?
            .contains_key(key)
        {
            return Ok(TreeView {
                entries: Vec::new(),
                truncated: false,
                next_page_token: String::new(),
            });
        }
        let tree = self
            .data
            .lock()
            .map_err(|_| BackendError::Invalid("data lock poisoned".to_string()))?
            .tree
            .clone();
        let trimmed = path.trim_matches('/');
        if !trimmed.is_empty() {
            if let Some(entry) = tree.entries.iter().find(|entry| entry.path == trimmed) {
                if entry.kind != "tree" {
                    return Err(BackendError::Invalid("path is not a directory".to_string()));
                }
            } else if !tree
                .entries
                .iter()
                .any(|entry| entry.path.starts_with(&format!("{trimmed}/")))
            {
                return Err(BackendError::Invalid("tree not found".to_string()));
            }
        }
        let prefix = if trimmed.is_empty() {
            String::new()
        } else {
            format!("{trimmed}/")
        };
        let entries = tree
            .entries
            .into_iter()
            .filter(|entry| {
                let relative = if prefix.is_empty() {
                    Some(entry.path.as_str())
                } else {
                    entry.path.strip_prefix(&prefix)
                };
                relative.is_some_and(|relative| !relative.is_empty() && !relative.contains('/'))
            })
            .collect();
        Ok(TreeView {
            entries,
            truncated: false,
            next_page_token: String::new(),
        })
    }

    async fn get_blob(&self, key: &str, revision: &str) -> Result<BlobView, BackendError> {
        if revision.ends_with(":too-large") {
            return Err(BackendError::TooLarge(8 * 1024 * 1024 + 1));
        }
        let commits_for_key = self.commits(key);
        if !commits_for_key.is_empty() {
            let (rev, path) = revision
                .split_once(':')
                .ok_or_else(|| BackendError::Invalid("missing blob path".to_string()))?;
            let commit = self
                .stored_commit(key, rev)
                .ok_or_else(|| BackendError::Invalid("blob not found".to_string()))?;
            let bytes = commit
                .files
                .get(path)
                .cloned()
                .ok_or_else(|| BackendError::Invalid("blob not found".to_string()))?;
            return Ok(BlobView {
                kind: "blob".to_string(),
                size: bytes.len() as u64,
                bytes,
            });
        }
        let data = self
            .data
            .lock()
            .map_err(|_| BackendError::Invalid("data lock poisoned".to_string()))?;
        if data.blob_missing {
            return Err(BackendError::Invalid("blob not found".to_string()));
        }
        Ok(data.blob.clone())
    }

    async fn diff_commit(&self, _key: &str, _commit: &str) -> Result<DiffView, BackendError> {
        Ok(self
            .data
            .lock()
            .map_err(|_| BackendError::Invalid("data lock poisoned".to_string()))?
            .diff
            .clone())
    }

    async fn create_commit(
        &self,
        key: &str,
        branch: &str,
        expected_old: Option<ExpectedOld>,
        message: &str,
        author: &CommitIdentity,
        changes: Vec<FileChange>,
    ) -> Result<CreatedCommit, BackendError> {
        if branch != "refs/heads/main" {
            return Err(BackendError::Invalid(format!(
                "unsupported test branch `{branch}`"
            )));
        }
        let mut commits = self
            .commits
            .lock()
            .map_err(|_| BackendError::Invalid("commits lock poisoned".to_string()))?;
        let list = commits.entry(key.to_string()).or_default();
        let tip = list.last().cloned();
        match expected_old {
            Some(ExpectedOld::Absent) if tip.is_some() => {
                return Err(BackendError::Rpc(
                    "FailedPrecondition: branch exists".to_string(),
                ));
            }
            Some(ExpectedOld::Commit(expected))
                if tip.as_ref().map(|commit| commit.id.as_str()) != Some(expected.as_str()) =>
            {
                return Err(BackendError::Rpc(
                    "FailedPrecondition: expected old commit mismatch".to_string(),
                ));
            }
            _ => {}
        }
        let mut files = tip
            .as_ref()
            .map(|commit| commit.files.clone())
            .unwrap_or_default();
        let mut modes = tip
            .as_ref()
            .map(|commit| commit.modes.clone())
            .unwrap_or_default();
        for change in changes {
            match change {
                FileChange::Put {
                    path,
                    content,
                    mode,
                } => {
                    files.insert(path.clone(), content);
                    modes.insert(path, mode);
                }
                FileChange::Delete { path } => {
                    files.remove(&path);
                    modes.remove(&path);
                }
            }
        }
        let hash = format!(
            "{}:{}:{}",
            tip.as_ref().map(|c| c.id.as_str()).unwrap_or("root"),
            list.len(),
            message
        );
        let digest = Sha256::digest(hash.as_bytes());
        let id: String = digest
            .iter()
            .take(20)
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let parent = tip.map(|commit| commit.id);
        list.push(StoredCommit {
            id: id.clone(),
            parent: parent.clone(),
            message: message.to_string(),
            author: author.clone(),
            files,
            modes,
        });
        Ok(CreatedCommit {
            commit_id: id,
            parent_id: parent,
        })
    }
}

fn file_mode_name(mode: FileMode) -> String {
    match mode {
        FileMode::Regular => "regular",
        FileMode::Executable => "executable",
        FileMode::Symlink => "symlink",
    }
    .to_string()
}

#[derive(Clone)]
pub struct HookSigner {
    signing_key: SigningKey,
    keyid: String,
    authority: String,
    path: String,
}

impl HookSigner {
    pub fn new(seed: [u8; 32]) -> Result<(Self, HookVerifyingKey)> {
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying = signing_key.verifying_key();
        let pem = verifying.to_public_key_pem(LineEnding::LF)?;
        let key = HookVerifyingKey::from_pem(&pem)
            .map_err(|error| anyhow!("generated hook key did not parse: {error}"))?;
        Ok((
            Self {
                signing_key,
                keyid: hook_sig::thumbprint(&verifying),
                authority: "grit.test".to_string(),
                path: "/api/enroute/hooks".to_string(),
            },
            key,
        ))
    }

    pub fn sign_headers(&self, body: &[u8]) -> Result<HeaderMap> {
        self.sign_headers_for("POST", &self.authority, &self.path, body)
    }

    pub fn sign_headers_for(
        &self,
        method: &str,
        authority: &str,
        path: &str,
        body: &[u8],
    ) -> Result<HeaderMap> {
        let digest = hook_sig::content_digest(body);
        let created = hook_sig::now_unix_secs();
        let params = format!(
            "(\"@method\" \"@authority\" \"@path\" \"content-digest\");created={created};keyid=\"{}\"",
            self.keyid
        );
        let base = format!(
            "\"@method\": {method}\n\"@authority\": {authority}\n\"@path\": {path}\n\"content-digest\": {digest}\n\"@signature-params\": {params}"
        );
        let signature = self.signing_key.sign(base.as_bytes());
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-protobuf"),
        );
        headers.insert("content-digest", HeaderValue::from_str(&digest)?);
        headers.insert(
            "signature-input",
            HeaderValue::from_str(&format!("sig1={params}"))?,
        );
        headers.insert(
            "signature",
            HeaderValue::from_str(&format!(
                "sig1=:{}:",
                base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())
            ))?,
        );
        Ok(headers)
    }

    pub async fn call(&self, router: &Router, request: &hook::HookRequest) -> Result<HookOutcome> {
        let body = request.encode_to_vec();
        let headers = self.sign_headers(&body)?;
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(self.path.as_str());
        for (name, value) in headers.iter() {
            builder = builder.header(name, value);
        }
        let request = builder.body(Body::from(body))?;
        let response = send_request(router, request).await?;
        if !response.status.is_success() {
            bail!(
                "signed hook call failed with {}: {}",
                response.status,
                response.text()
            );
        }
        let decoded = hook::HookResponse::decode(response.body.as_ref())?;
        Ok(HookOutcome {
            status: response.status,
            headers: response.headers,
            response: decoded,
        })
    }
}

#[derive(Debug)]
pub struct HookOutcome {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub response: hook::HookResponse,
}

pub struct Harness {
    pub router: Router,
    pub state: AppState,
    pub store: Arc<Store>,
    pub backend: Arc<FakeBackend>,
    pub verifier: Arc<TestVerifier>,
    pub signer: HookSigner,
    _asset_dir: tempfile::TempDir,
}

impl Harness {
    pub fn new() -> Result<Self> {
        let store = Store::open_in_memory().context("open in-memory store")?;
        Self::from_store(Arc::new(store))
    }

    pub fn new_with_asset_limit(asset_max_bytes: u64) -> Result<Self> {
        let store = Store::open_in_memory().context("open in-memory store")?;
        Self::from_store_with_asset_limit(Arc::new(store), asset_max_bytes)
    }

    pub fn from_store(store: Arc<Store>) -> Result<Self> {
        Self::from_store_with_asset_limit(store, grit::releases::DEFAULT_ASSET_MAX_BYTES)
    }

    pub fn from_store_with_asset_limit(store: Arc<Store>, asset_max_bytes: u64) -> Result<Self> {
        Self::from_store_with_oidc_issuer(store, asset_max_bytes, TEST_ISSUER.to_string())
    }

    pub fn from_store_with_oidc_issuer(
        store: Arc<Store>,
        asset_max_bytes: u64,
        oidc_issuer: String,
    ) -> Result<Self> {
        Self::from_store_with_options(
            store,
            asset_max_bytes,
            oidc_issuer,
            "http://grit.test".to_string(),
            None,
        )
    }

    pub fn new_with_public_url_and_whittle(
        public_url: String,
        whittle_url: Option<String>,
    ) -> Result<Self> {
        let store = Store::open_in_memory().context("open in-memory store")?;
        Self::from_store_with_options(
            Arc::new(store),
            grit::releases::DEFAULT_ASSET_MAX_BYTES,
            TEST_ISSUER.to_string(),
            public_url,
            whittle_url,
        )
    }

    pub fn new_with_whittle_url(whittle_url: Option<String>) -> Result<Self> {
        let store = Store::open_in_memory().context("open in-memory store")?;
        Self::from_store_with_options(
            Arc::new(store),
            grit::releases::DEFAULT_ASSET_MAX_BYTES,
            TEST_ISSUER.to_string(),
            "http://grit.test".to_string(),
            whittle_url,
        )
    }

    fn from_store_with_options(
        store: Arc<Store>,
        asset_max_bytes: u64,
        oidc_issuer: String,
        public_url: String,
        whittle_url: Option<String>,
    ) -> Result<Self> {
        let verifier = Arc::new(TestVerifier::with_defaults());
        let backend = Arc::new(FakeBackend::new());
        let (signer, key) = HookSigner::new([7u8; 32])?;
        let token_verifier: Arc<dyn TokenVerifier> = verifier.clone();
        let git_backend: Arc<dyn GitBackend> = backend.clone();
        let asset_dir = tempfile::tempdir()?;
        let assets =
            grit::releases::AssetStore::new(asset_dir.path().join("assets"), asset_max_bytes)
                .map_err(|error| anyhow!(error))?;
        let state = AppState::new(
            store.clone(),
            token_verifier,
            git_backend,
            vec![key],
            HOOK_URL,
            public_url,
            OidcPublicConfig {
                issuer: oidc_issuer,
                client_id: "grit-cli".to_string(),
                audience: "grit".to_string(),
            },
            grit::config_files::RootConfigFile::default(),
            assets,
        )
        .map_err(|error| anyhow!(error))?;
        let state = state.with_job_token_issuer(Arc::new(FakeJobTokenIssuer {
            verifier: verifier.clone(),
            whittle_url,
        }));
        let router = state.clone().router();
        Ok(Self {
            router,
            state,
            store,
            backend,
            verifier,
            signer,
            _asset_dir: asset_dir,
        })
    }

    pub async fn call_hook(&self, request: &hook::HookRequest) -> Result<HookOutcome> {
        self.signer.call(&self.router, request).await
    }
}

pub fn repo_key(key: &str) -> RepoKey {
    RepoKey {
        key: key.to_string(),
    }
}

pub fn ref_command(
    refname: &str,
    old_object: Option<&str>,
    new_object: Option<&str>,
    force: bool,
) -> hook::RefCommand {
    hook::RefCommand {
        refname: refname.to_string(),
        old_object_id: old_object.map(|hex| ObjectId {
            hex: hex.to_string(),
        }),
        new_object_id: new_object.map(|hex| ObjectId {
            hex: hex.to_string(),
        }),
        force,
    }
}

pub fn bearer_header(token: &str) -> hook::Header {
    hook::Header {
        name: "authorization".to_string(),
        value: format!("Bearer {token}"),
    }
}

pub async fn authorize(
    harness: &Harness,
    repo_path: &str,
    token: Option<&str>,
    access: hook::Access,
) -> Result<hook::AuthorizeResponse> {
    let headers = token.map(bearer_header).into_iter().collect();
    let request = hook::HookRequest {
        call: Some(hook::hook_request::Call::Authorize(
            hook::AuthorizeRequest {
                repo_path: repo_path.to_string(),
                headers,
                access: access as i32,
            },
        )),
    };
    let outcome = harness.call_hook(&request).await?;
    match outcome.response.answer {
        Some(hook::hook_response::Answer::Authorize(response)) => Ok(response),
        other => bail!("unexpected authorize hook answer: {other:?}"),
    }
}

pub fn granted(response: &hook::AuthorizeResponse) -> Result<&hook::Granted> {
    match &response.outcome {
        Some(hook::authorize_response::Outcome::Granted(granted)) => Ok(granted),
        other => bail!("expected granted authorize outcome, got {other:?}"),
    }
}

pub fn denied(response: &hook::AuthorizeResponse) -> Result<&hook::Denied> {
    match &response.outcome {
        Some(hook::authorize_response::Outcome::Denied(denied)) => Ok(denied),
        other => bail!("expected denied authorize outcome, got {other:?}"),
    }
}

pub async fn authorize_context(
    harness: &Harness,
    repo_path: &str,
    token: Option<&str>,
    access: hook::Access,
) -> Result<Vec<u8>> {
    let response = authorize(harness, repo_path, token, access).await?;
    Ok(granted(&response)?.context.clone())
}

pub async fn pre_receive(
    harness: &Harness,
    key: &str,
    context: Vec<u8>,
    commands: Vec<hook::RefCommand>,
) -> Result<hook::PreReceiveResponse> {
    let request = hook::HookRequest {
        call: Some(hook::hook_request::Call::PreReceive(
            hook::PreReceiveRequest {
                repo: Some(repo_key(key)),
                actor: "test-actor".to_string(),
                commands,
                context,
                push_options: Vec::new(),
            },
        )),
    };
    let outcome = harness.call_hook(&request).await?;
    match outcome.response.answer {
        Some(hook::hook_response::Answer::PreReceive(response)) => Ok(response),
        other => bail!("unexpected pre_receive hook answer: {other:?}"),
    }
}

pub async fn post_receive(
    harness: &Harness,
    key: &str,
    context: Vec<u8>,
    commands: Vec<hook::RefCommand>,
) -> Result<hook::PostReceiveResponse> {
    let request = hook::HookRequest {
        call: Some(hook::hook_request::Call::PostReceive(
            hook::PostReceiveRequest {
                repo: Some(repo_key(key)),
                actor: "test-actor".to_string(),
                commands,
                context,
                push_options: Vec::new(),
            },
        )),
    };
    let outcome = harness.call_hook(&request).await?;
    match outcome.response.answer {
        Some(hook::hook_response::Answer::PostReceive(response)) => Ok(response),
        other => bail!("unexpected post_receive hook answer: {other:?}"),
    }
}

pub async fn visible_refs(
    harness: &Harness,
    key: &str,
    context: Vec<u8>,
    access: hook::Access,
    refnames: &[&str],
) -> Result<hook::VisibleRefsResponse> {
    let request = hook::HookRequest {
        call: Some(hook::hook_request::Call::VisibleRefs(
            hook::VisibleRefsRequest {
                repo: Some(repo_key(key)),
                actor: "test-actor".to_string(),
                access: access as i32,
                refnames: refnames.iter().map(|name| (*name).to_string()).collect(),
                context,
            },
        )),
    };
    let outcome = harness.call_hook(&request).await?;
    match outcome.response.answer {
        Some(hook::hook_response::Answer::VisibleRefs(response)) => Ok(response),
        other => bail!("unexpected visible_refs hook answer: {other:?}"),
    }
}

pub fn make_simple_repo(
    store: &Store,
    repo_name: &str,
    visibility: VisibilityPreset,
) -> Result<(OrgRecord, RepoRecord)> {
    let org = store.ensure_org("acme")?;
    let key = format!("repo-acme-{repo_name}");
    let repo = store.create_repo(&org, repo_name, &key, "refs/heads/main", &visibility)?;
    Ok((org, repo))
}

pub fn add_binding(
    store: &Store,
    org: &OrgRecord,
    repo: Option<&RepoRecord>,
    subject: &str,
    action: Action,
    ref_pattern: Option<&str>,
) -> Result<BindingRecord> {
    Ok(store.add_binding(
        org.id,
        repo.map(|record| record.id),
        subject,
        action,
        ref_pattern,
        "manual",
    )?)
}

pub fn grant_repo_owner(
    store: &Store,
    org: &OrgRecord,
    repo: &RepoRecord,
    subject: &str,
) -> Result<()> {
    for action in [
        Action::ContentsRead,
        Action::ContentsWrite,
        Action::RefForce,
        Action::RefDelete,
        Action::RepoManage,
        Action::ReleaseRead,
        Action::ReleaseWrite,
    ] {
        add_binding(store, org, Some(repo), subject, action, None)?;
    }
    Ok(())
}

pub fn grant_org_repo_admin(store: &Store, org: &OrgRecord, subject: &str) -> Result<()> {
    for action in [
        Action::RepoCreate,
        Action::RepoManage,
        Action::OrgRead,
        Action::OrgManage,
        Action::ReleaseRead,
        Action::ReleaseWrite,
    ] {
        add_binding(store, org, None, subject, action, None)?;
    }
    Ok(())
}
