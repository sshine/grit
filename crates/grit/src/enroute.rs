use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tonic::transport::{Channel, Endpoint};

use crate::proto::enroute::api::v1alpha1 as api;
use crate::proto::enroute::api::v1alpha1::commit_service_client::CommitServiceClient;
use crate::proto::enroute::api::v1alpha1::object_service_client::ObjectServiceClient;
use crate::proto::enroute::api::v1alpha1::ref_service_client::RefServiceClient;
use crate::proto::enroute::api::v1alpha1::repository_service_client::RepositoryServiceClient;
use crate::proto::enroute::common::v1alpha1::{ObjectId, RepoKey};

const MAX_BLOB_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("enroute request failed: {0}")]
    Rpc(String),
    #[error("object too large: {0} bytes")]
    TooLarge(u64),
    #[error("invalid request: {0}")]
    Invalid(String),
}

/// A Git ref and the object it points at.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RefView {
    pub name: String,
    pub object_id: String,
    pub updated_at: Option<i64>,
}

/// Refs visible to the caller and the effective default branch.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RefsView {
    pub default_branch: String,
    pub refs: Vec<RefView>,
}

/// Author or committer identity on a commit.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct IdentityView {
    pub name: String,
    pub email: String,
    pub timestamp: Option<i64>,
    pub utc_offset_seconds: i32,
}

/// A Git commit summary.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CommitView {
    pub id: String,
    pub parent_ids: Vec<String>,
    pub tree_id: String,
    pub author: IdentityView,
    pub committer: IdentityView,
    pub summary: String,
    pub body: String,
}

/// A page of commits.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CommitsView {
    pub commits: Vec<CommitView>,
    pub next_page_token: String,
}

/// A single tree entry.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct TreeEntryView {
    pub path: String,
    pub kind: String,
    pub object_id: String,
    pub file_mode: String,
    pub size: u64,
}

/// A page of tree entries.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct TreeView {
    pub entries: Vec<TreeEntryView>,
    pub truncated: bool,
    pub next_page_token: String,
}

#[derive(Clone, Debug)]
pub struct BlobView {
    pub kind: String,
    pub size: u64,
    pub bytes: Vec<u8>,
}

/// One path change in a commit diff.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct FileChangeView {
    pub path: String,
    pub old_path: String,
    pub old_object_id: Option<String>,
    pub new_object_id: Option<String>,
    pub old_kind: String,
    pub new_kind: String,
    pub old_mode: String,
    pub new_mode: String,
    pub old_size: Option<u64>,
    pub new_size: Option<u64>,
    pub similarity_percent: u32,
}

/// A page of file changes for a commit.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DiffView {
    pub changes: Vec<FileChangeView>,
    pub truncated: bool,
}

/// Author or committer identity used for an API/GitOps commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CommitIdentity {
    pub name: String,
    pub email: String,
}

/// Compare-and-swap expectation for a branch update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpectedOld {
    Commit(String),
    Absent,
}

/// Git file mode for a blob written by an application commit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FileMode {
    /// Regular non-executable file (`100644`).
    #[default]
    Regular,
    /// Executable regular file (`100755`).
    Executable,
    /// Symbolic link (`120000`); the content is the link target.
    Symlink,
}

/// One path change in an application-created commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileChange {
    Put {
        path: String,
        content: Vec<u8>,
        mode: FileMode,
    },
    Delete {
        path: String,
    },
}

/// Result of creating a commit through the Git backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedCommit {
    pub commit_id: String,
    pub parent_id: Option<String>,
}

/// One ref update requested through `RefService.UpdateRefs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefUpdate {
    pub refname: String,
    pub old_object_id: Option<String>,
    pub new_object_id: Option<String>,
}

impl RefUpdate {
    pub fn create(refname: &str, new_object_id: &str) -> Self {
        Self {
            refname: refname.to_string(),
            old_object_id: None,
            new_object_id: Some(new_object_id.to_string()),
        }
    }

    pub fn delete(refname: &str, old_object_id: &str) -> Self {
        Self {
            refname: refname.to_string(),
            old_object_id: Some(old_object_id.to_string()),
            new_object_id: None,
        }
    }
}

/// Outcome of one ref update. `rejection` is `None` when the update landed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefUpdateOutcome {
    pub refname: String,
    pub rejection: Option<String>,
}

#[async_trait]
pub trait GitBackend: Send + Sync {
    async fn create_repository(&self, key: &str, default_branch: &str) -> Result<(), BackendError>;
    async fn delete_repository(&self, key: &str) -> Result<(), BackendError>;
    async fn set_default_branch(&self, key: &str, branch: &str) -> Result<(), BackendError>;
    async fn list_refs(&self, key: &str) -> Result<RefsView, BackendError>;
    async fn update_refs(
        &self,
        key: &str,
        updates: Vec<RefUpdate>,
        atomic: bool,
    ) -> Result<Vec<RefUpdateOutcome>, BackendError>;
    #[allow(clippy::too_many_arguments)]
    async fn list_commits(
        &self,
        key: &str,
        revision: &str,
        limit: u32,
        path: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<CommitsView, BackendError>;
    async fn list_tree(
        &self,
        key: &str,
        revision: &str,
        path: &str,
        depth: Option<u32>,
    ) -> Result<TreeView, BackendError>;
    async fn get_blob(&self, key: &str, revision: &str) -> Result<BlobView, BackendError>;
    async fn diff_commit(&self, key: &str, commit: &str) -> Result<DiffView, BackendError>;
    #[allow(clippy::too_many_arguments)]
    async fn create_commit(
        &self,
        key: &str,
        branch: &str,
        expected_old: Option<ExpectedOld>,
        message: &str,
        author: &CommitIdentity,
        changes: Vec<FileChange>,
    ) -> Result<CreatedCommit, BackendError>;
}

#[derive(Clone)]
pub struct EnrouteBackend {
    repositories: RepositoryServiceClient<Channel>,
    refs: RefServiceClient<Channel>,
    objects: ObjectServiceClient<Channel>,
    commits: CommitServiceClient<Channel>,
}

impl EnrouteBackend {
    pub fn connect_lazy(url: &str) -> Result<Self, BackendError> {
        let endpoint = Endpoint::from_shared(url.to_string())
            .map_err(|error| BackendError::Invalid(error.to_string()))?;
        let channel = endpoint.connect_lazy();
        Ok(Self {
            repositories: RepositoryServiceClient::new(channel.clone()),
            refs: RefServiceClient::new(channel.clone()),
            objects: ObjectServiceClient::new(channel.clone()),
            commits: CommitServiceClient::new(channel),
        })
    }
}

#[async_trait]
impl GitBackend for EnrouteBackend {
    async fn create_repository(&self, key: &str, default_branch: &str) -> Result<(), BackendError> {
        let mut client = self.repositories.clone();
        client
            .create_repository(api::CreateRepositoryRequest {
                default_branch: default_branch.to_string(),
                repo: Some(RepoKey {
                    key: key.to_string(),
                }),
                object_format: 0,
            })
            .await
            .map_err(status_error)?;
        Ok(())
    }

    async fn delete_repository(&self, key: &str) -> Result<(), BackendError> {
        let mut client = self.repositories.clone();
        client
            .delete_repository(api::DeleteRepositoryRequest {
                repo: Some(RepoKey {
                    key: key.to_string(),
                }),
            })
            .await
            .map_err(status_error)?;
        Ok(())
    }

    async fn set_default_branch(&self, key: &str, branch: &str) -> Result<(), BackendError> {
        let mut client = self.repositories.clone();
        client
            .set_default_branch(api::SetDefaultBranchRequest {
                repo: Some(RepoKey {
                    key: key.to_string(),
                }),
                default_branch: branch.to_string(),
            })
            .await
            .map_err(status_error)?;
        Ok(())
    }

    async fn list_refs(&self, key: &str) -> Result<RefsView, BackendError> {
        let mut client = self.refs.clone();
        let response = client
            .list_refs(api::ListRefsRequest {
                repo: Some(RepoKey {
                    key: key.to_string(),
                }),
                prefixes: Vec::new(),
            })
            .await
            .map_err(status_error)?
            .into_inner();
        Ok(RefsView {
            default_branch: response.default_branch,
            refs: response
                .refs
                .into_iter()
                .map(|reference| RefView {
                    name: reference.name,
                    object_id: reference.object_id.map(|id| id.hex).unwrap_or_default(),
                    updated_at: reference.updated_at.map(|time| time.seconds),
                })
                .collect(),
        })
    }

    async fn update_refs(
        &self,
        key: &str,
        updates: Vec<RefUpdate>,
        atomic: bool,
    ) -> Result<Vec<RefUpdateOutcome>, BackendError> {
        let mut client = self.refs.clone();
        let response = client
            .update_refs(api::UpdateRefsRequest {
                repo: Some(RepoKey {
                    key: key.to_string(),
                }),
                updates: updates
                    .into_iter()
                    .map(|update| api::RefUpdate {
                        refname: update.refname,
                        old_object_id: update.old_object_id.map(|hex| ObjectId { hex }),
                        new_object_id: update.new_object_id.map(|hex| ObjectId { hex }),
                    })
                    .collect(),
                atomic,
            })
            .await
            .map_err(status_error)?
            .into_inner();
        Ok(response
            .outcomes
            .into_iter()
            .map(|outcome| RefUpdateOutcome {
                refname: outcome.refname,
                rejection: outcome.rejection.map(|rejection| {
                    let reason =
                        api::ref_update_outcome::rejection::Reason::try_from(rejection.reason)
                            .map(|reason| match reason {
                                api::ref_update_outcome::rejection::Reason::MissingObjects => {
                                    "missing objects"
                                }
                                api::ref_update_outcome::rejection::Reason::FunnyRefname => {
                                    "funny refname"
                                }
                                api::ref_update_outcome::rejection::Reason::NonCommitObject => {
                                    "non-commit object"
                                }
                                api::ref_update_outcome::rejection::Reason::Policy => {
                                    "policy rejection"
                                }
                                api::ref_update_outcome::rejection::Reason::NonFastForward => {
                                    "non-fast-forward"
                                }
                                api::ref_update_outcome::rejection::Reason::AlreadyExists => {
                                    "already exists"
                                }
                                api::ref_update_outcome::rejection::Reason::InvalidRefname => {
                                    "invalid refname"
                                }
                                api::ref_update_outcome::rejection::Reason::AtomicFailure => {
                                    "atomic failure"
                                }
                                api::ref_update_outcome::rejection::Reason::RepeatedRef => {
                                    "repeated ref"
                                }
                                api::ref_update_outcome::rejection::Reason::DeleteCurrent => {
                                    "delete current branch"
                                }
                                api::ref_update_outcome::rejection::Reason::Unspecified => {
                                    "unspecified rejection"
                                }
                            })
                            .unwrap_or("unknown rejection");
                    if rejection.message.is_empty() {
                        reason.to_string()
                    } else {
                        format!("{reason}: {}", rejection.message)
                    }
                }),
            })
            .collect())
    }

    async fn list_commits(
        &self,
        key: &str,
        revision: &str,
        limit: u32,
        path: Option<&str>,
        page_token: Option<&str>,
    ) -> Result<CommitsView, BackendError> {
        let mut client = self.objects.clone();
        let mut stream = client
            .list_commits(api::ListCommitsRequest {
                repo: Some(RepoKey {
                    key: key.to_string(),
                }),
                commit_id: None,
                limit,
                page_token: page_token.unwrap_or_default().to_string(),
                revision: Some(api::Revision {
                    spec: revision.to_string(),
                }),
                path: path.unwrap_or_default().to_string(),
            })
            .await
            .map_err(status_error)?
            .into_inner();
        let mut commits = Vec::new();
        let mut next_page_token = String::new();
        while let Some(page) = stream.message().await.map_err(status_error)? {
            commits.extend(page.commits.into_iter().map(commit_view));
            next_page_token = page.next_page_token;
        }
        Ok(CommitsView {
            commits,
            next_page_token,
        })
    }

    async fn list_tree(
        &self,
        key: &str,
        revision: &str,
        path: &str,
        depth: Option<u32>,
    ) -> Result<TreeView, BackendError> {
        let mut client = self.objects.clone();
        let mut stream = client
            .list_tree(api::ListTreeRequest {
                repo: Some(RepoKey {
                    key: key.to_string(),
                }),
                object_id: None,
                path: path.to_string(),
                depth: depth.unwrap_or(1),
                submodules: false,
                limit: 0,
                page_token: String::new(),
                revision: Some(api::Revision {
                    spec: revision.to_string(),
                }),
            })
            .await
            .map_err(status_error)?
            .into_inner();
        let mut entries = Vec::new();
        let mut truncated = false;
        let mut next_page_token = String::new();
        while let Some(page) = stream.message().await.map_err(status_error)? {
            truncated |= page.truncated;
            entries.extend(page.entries.into_iter().map(|entry| TreeEntryView {
                path: entry.path,
                kind: object_kind(entry.kind),
                object_id: entry.object_id.map(|id| id.hex).unwrap_or_default(),
                file_mode: file_mode(entry.file_mode),
                size: entry.size,
            }));
            next_page_token = page.next_page_token;
        }
        Ok(TreeView {
            entries,
            truncated,
            next_page_token,
        })
    }

    async fn get_blob(&self, key: &str, revision: &str) -> Result<BlobView, BackendError> {
        let mut client = self.objects.clone();
        let mut stream = client
            .get_object(api::GetObjectRequest {
                repo: Some(RepoKey {
                    key: key.to_string(),
                }),
                object_id: None,
                revision: Some(api::Revision {
                    spec: revision.to_string(),
                }),
            })
            .await
            .map_err(status_error)?
            .into_inner();
        let mut kind = String::new();
        let mut size = 0;
        let mut bytes = Vec::new();
        while let Some(message) = stream.message().await.map_err(status_error)? {
            match message.chunk {
                Some(api::get_object_response::Chunk::Header(header)) => {
                    if header.size > MAX_BLOB_BYTES {
                        return Err(BackendError::TooLarge(header.size));
                    }
                    kind = object_kind(header.kind);
                    size = header.size;
                }
                Some(api::get_object_response::Chunk::Data(data)) => {
                    if (bytes.len() as u64) + (data.len() as u64) > MAX_BLOB_BYTES {
                        return Err(BackendError::TooLarge(MAX_BLOB_BYTES));
                    }
                    bytes.extend_from_slice(&data);
                }
                None => {}
            }
        }
        Ok(BlobView { kind, size, bytes })
    }

    async fn diff_commit(&self, key: &str, commit: &str) -> Result<DiffView, BackendError> {
        let mut client = self.objects.clone();
        let mut stream = client
            .diff_commit(api::DiffCommitRequest {
                repo: Some(RepoKey {
                    key: key.to_string(),
                }),
                commit_id: None,
                base_commit_id: None,
                revision: Some(api::Revision {
                    spec: commit.to_string(),
                }),
                base_revision: None,
                paths: Vec::new(),
                renames: None,
            })
            .await
            .map_err(status_error)?
            .into_inner();
        let mut changes = Vec::new();
        let mut truncated = false;
        while let Some(page) = stream.message().await.map_err(status_error)? {
            truncated |= page.truncated;
            changes.extend(page.changes.into_iter().map(|change| FileChangeView {
                path: change.path,
                old_path: change.old_path,
                old_object_id: change.old_object_id.map(|id| id.hex),
                new_object_id: change.new_object_id.map(|id| id.hex),
                old_kind: object_kind(change.old_kind),
                new_kind: object_kind(change.new_kind),
                old_mode: file_mode(change.old_mode),
                new_mode: file_mode(change.new_mode),
                old_size: change.old_size,
                new_size: change.new_size,
                similarity_percent: change.similarity_percent,
            }));
        }
        Ok(DiffView { changes, truncated })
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
        let mut client = self.commits.clone();
        let expected_old_commit = expected_old.map(|expected| api::ExpectedOldCommit {
            expectation: Some(match expected {
                ExpectedOld::Commit(hex) => {
                    api::expected_old_commit::Expectation::CommitId(ObjectId { hex })
                }
                ExpectedOld::Absent => api::expected_old_commit::Expectation::Absent(
                    api::expected_old_commit::Absent {},
                ),
            }),
        });
        let changes = changes
            .into_iter()
            .map(|change| match change {
                FileChange::Put {
                    path,
                    content,
                    mode,
                } => api::PathChange {
                    path,
                    change: Some(api::path_change::Change::Put(api::PutFile {
                        content,
                        mode: match mode {
                            FileMode::Regular => api::FileMode::Regular as i32,
                            FileMode::Executable => api::FileMode::Executable as i32,
                            FileMode::Symlink => api::FileMode::Symlink as i32,
                        },
                    })),
                },
                FileChange::Delete { path } => api::PathChange {
                    path,
                    change: Some(api::path_change::Change::Delete(api::DeleteFile {})),
                },
            })
            .collect();
        let author_identity = api::Identity {
            name: author.name.clone(),
            email: author.email.clone(),
            timestamp: None,
            utc_offset_seconds: 0,
        };
        let response = client
            .create_commit(api::CreateCommitRequest {
                repo: Some(RepoKey {
                    key: key.to_string(),
                }),
                branch: branch.to_string(),
                expected_old_commit,
                message: message.to_string(),
                author: Some(author_identity.clone()),
                committer: Some(author_identity),
                changes,
            })
            .await
            .map_err(status_error)?
            .into_inner();
        Ok(CreatedCommit {
            commit_id: response.commit_id.map(|id| id.hex).unwrap_or_default(),
            parent_id: response.parent_commit_id.map(|id| id.hex),
        })
    }
}

fn status_error(status: tonic::Status) -> BackendError {
    BackendError::Rpc(format!("{:?}: {}", status.code(), status.message()))
}

fn commit_view(commit: api::Commit) -> CommitView {
    CommitView {
        id: commit.commit_id.map(|id| id.hex).unwrap_or_default(),
        parent_ids: commit
            .parent_commit_ids
            .into_iter()
            .map(|id| id.hex)
            .collect(),
        tree_id: commit.tree_id.map(|id| id.hex).unwrap_or_default(),
        author: identity_view(commit.author),
        committer: identity_view(commit.committer),
        summary: commit.summary,
        body: commit.body,
    }
}

fn identity_view(identity: Option<api::Identity>) -> IdentityView {
    let identity = identity.unwrap_or_default();
    IdentityView {
        name: identity.name,
        email: identity.email,
        timestamp: identity.timestamp.map(|timestamp| timestamp.seconds),
        utc_offset_seconds: identity.utc_offset_seconds,
    }
}

fn object_kind(kind: i32) -> String {
    match api::ObjectKind::try_from(kind) {
        Ok(api::ObjectKind::Commit) => "commit",
        Ok(api::ObjectKind::Tree) => "tree",
        Ok(api::ObjectKind::Blob) => "blob",
        Ok(api::ObjectKind::Tag) => "tag",
        _ => "unknown",
    }
    .to_string()
}

fn file_mode(mode: i32) -> String {
    match api::FileMode::try_from(mode) {
        Ok(api::FileMode::Regular) => "regular",
        Ok(api::FileMode::Executable) => "executable",
        Ok(api::FileMode::Symlink) => "symlink",
        _ => "unspecified",
    }
    .to_string()
}
