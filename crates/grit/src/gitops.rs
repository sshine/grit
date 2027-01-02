//! The Git-backed configuration reconciler.
//!
//! Reserved `_config` repositories in Enroute are the source of truth for
//! organisations, repositories, visibility and bindings. SQLite stores the
//! projection used by the fast policy and read paths. Every mutation commits
//! to the appropriate `_config` repository and then projects the new tree.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::Arc;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config_files::{
    self, ActionPolicySettings, BindingSpec, CONFIG_REPO, DEFAULTS_FILE, ORG_FILE, OrgFile,
    ROOT_CONFIG_FILE, ROOT_ORG, ROOT_ORG_TEMPLATE_FILE, ROOT_ORGS_FILE, ROOT_REPO_DEFAULTS_FILE,
    RepoDefaults, RepoDefaultsFile, RepoFile, RepoSection, RootConfigBundle, RootConfigFile,
    is_reserved_repo_name, repo_file_path, rule_file_path,
};
use crate::enroute::{
    BackendError, CommitIdentity, CreatedCommit, ExpectedOld, FileChange, FileMode, GitBackend,
};
use crate::model::{Action, BindingRecord, OrgRecord, RepoRecord, VisibilityPreset};
use crate::rbac_migrations;
use crate::releases::AssetStore;
use crate::store::{BootstrapConfig, Store, StoreError};

const ROOT_CONFIG_MESSAGE: &str = "Apply Helm configuration defaults";
const SYSTEM_AUTHOR: &str = "grit";

fn root_config_missing_settings_fields(files: &BTreeMap<String, String>) -> bool {
    let Some(text) = files.get(ROOT_CONFIG_FILE) else {
        return false;
    };
    let Ok(value) = toml::from_str::<toml::Value>(text) else {
        return false;
    };
    let missing_site = value
        .get("site")
        .and_then(toml::Value::as_table)
        .is_none_or(|site| {
            ["title", "subtitle", "description"]
                .iter()
                .any(|field| !site.contains_key(*field))
        });
    let missing_display = value
        .get("display")
        .and_then(toml::Value::as_table)
        .is_none_or(|display| {
            !display.contains_key("hide_unauthorized_pages")
                || !display.contains_key("repo_sidebar")
                || !display.contains_key("repo_tabs")
        });
    missing_site || missing_display
}

fn root_config_missing_repo_tabs(files: &BTreeMap<String, String>) -> bool {
    let Some(text) = files.get(ROOT_CONFIG_FILE) else {
        return false;
    };
    let Ok(value) = toml::from_str::<toml::Value>(text) else {
        return false;
    };
    !value
        .get("display")
        .and_then(toml::Value::as_table)
        .is_some_and(|display| display.contains_key("repo_tabs"))
}

#[derive(Debug, thiserror::Error)]
pub enum GitOpsError {
    #[error("storage error: {0}")]
    Store(#[from] StoreError),
    #[error("git backend error: {0}")]
    Backend(#[from] BackendError),
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("{0}")]
    Validation(String),
    #[error("configuration conflict: {0}")]
    Conflict(String),
    #[error("not found: {0}")]
    NotFound(String),
}

#[derive(Clone, Debug)]
pub struct ConfigPushPreview {
    pub old_files: BTreeMap<String, String>,
    pub new_files: BTreeMap<String, String>,
    pub changed_paths: Vec<String>,
    pub deleted_paths: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ConfigFileView {
    pub path: String,
    pub content: String,
    pub editable: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ConfigDocView {
    pub org: String,
    pub repo: String,
    pub head: String,
    pub can_edit: bool,
    pub files: Vec<ConfigFileView>,
}

pub struct GitOps {
    pub store: Arc<Store>,
    pub backend: Arc<dyn GitBackend>,
    pub defaults: RootConfigFile,
    pub assets: AssetStore,
    pub cache: crate::cache::CacheStore,
}

impl GitOps {
    pub fn new(
        store: Arc<Store>,
        backend: Arc<dyn GitBackend>,
        defaults: RootConfigFile,
        assets: AssetStore,
        cache: crate::cache::CacheStore,
    ) -> Self {
        Self {
            store,
            backend,
            defaults,
            assets,
            cache,
        }
    }

    pub fn mutations_allowed(&self) -> Result<bool, GitOpsError> {
        Ok(self.store.setting_bool("allow_mutations", true)?)
    }

    pub fn hide_underscore_repos(&self) -> Result<bool, GitOpsError> {
        Ok(self.store.setting_bool("hide_underscore_repos", true)?)
    }

    pub fn hide_unauthorized_pages(&self) -> Result<bool, GitOpsError> {
        Ok(self.store.setting_bool("hide_unauthorized_pages", true)?)
    }

    pub fn retain_force_pushed_activity(&self) -> Result<bool, GitOpsError> {
        Ok(self
            .store
            .setting_bool("activity_retain_force_pushed", false)?)
    }

    pub fn repo_sidebar(&self) -> Result<Vec<config_files::RepoSidebarComponent>, GitOpsError> {
        let default = config_files::default_repo_sidebar();
        let raw = self.store.setting_string("repo_sidebar", "")?;
        if raw.trim().is_empty() {
            return Ok(default);
        }
        Ok(serde_json::from_str(&raw).unwrap_or(default))
    }

    pub fn repo_tabs(&self) -> Result<Vec<config_files::RepoTab>, GitOpsError> {
        let default = config_files::default_repo_tabs();
        let raw = self.store.setting_string("repo_tabs", "")?;
        if raw.trim().is_empty() {
            return Ok(default);
        }
        Ok(serde_json::from_str(&raw).unwrap_or(default))
    }

    /// Instance-wide Grit Actions policy projected from `_root/_config/config.toml`.
    pub fn action_policy(&self) -> Result<ActionPolicySettings, GitOpsError> {
        let raw = self.store.setting_string("action_policy", "")?;
        if raw.trim().is_empty() {
            return Ok(ActionPolicySettings::default());
        }
        Ok(serde_json::from_str(&raw).unwrap_or_default())
    }

    /// Effective per-repository Grit Actions policy projected from `_config`.
    pub fn repo_action_policy(&self, repo_id: i64) -> Result<ActionPolicySettings, GitOpsError> {
        if let Some(policy) = self.store.repo_action_policy(repo_id)? {
            return Ok(policy);
        }
        self.action_policy()
    }

    pub fn site_settings(&self) -> Result<config_files::SiteSettings, GitOpsError> {
        let defaults = config_files::SiteSettings::default();
        Ok(config_files::SiteSettings {
            title: self.store.setting_string("site_title", &defaults.title)?,
            subtitle: self
                .store
                .setting_string("site_subtitle", &defaults.subtitle)?,
            description: self
                .store
                .setting_string("site_description", &defaults.description)?,
        })
    }

    pub async fn initialize(&self, bootstrap: Option<&BootstrapConfig>) -> Result<(), GitOpsError> {
        let mut org_names = BTreeSet::new();
        for org in self.store.list_orgs()? {
            if org.name != ROOT_ORG {
                org_names.insert(org.name);
            }
        }
        if let Some(bootstrap) = bootstrap {
            for org in &bootstrap.orgs {
                if org == config_files::RESERVED_ACTIONS_ORG {
                    return Err(GitOpsError::Config(
                        "the reserved `actions` organisation is for built-in CI actions and cannot be bootstrapped"
                            .to_string(),
                    ));
                }
                self.store.ensure_org(org)?;
                if org != ROOT_ORG {
                    org_names.insert(org.clone());
                }
            }
        }
        self.ensure_root_config(&org_names).await?;
        for org_name in org_names {
            let Some(org) = self.store.find_org(&org_name)? else {
                continue;
            };
            self.ensure_org_config(&org, bootstrap).await?;
        }
        self.migrate_rbac().await?;
        Ok(())
    }

    /// Apply ordered role-preset migrations to `_config` repositories when the
    /// root configuration schema version is behind. The final root commit
    /// advances `schema_version`; org migrations happen first so an interrupted
    /// startup resumes safely on the next run.
    pub async fn migrate_rbac(&self) -> Result<(), GitOpsError> {
        let root_org = self.ensure_root_org().await?;
        let root_repo = self
            .store
            .find_repo(ROOT_ORG, CONFIG_REPO)?
            .ok_or_else(|| GitOpsError::NotFound("root _config repository".to_string()))?;
        let (root_head, root_files) = self.load_files(&root_repo).await?;
        let bundle = config_files::validate_root_files(&root_files).map_err(GitOpsError::Config)?;
        if bundle.config.schema_version >= config_files::CURRENT_SCHEMA_VERSION {
            return Ok(());
        }
        let mut migrated_any = false;
        for org in self.store.list_orgs()? {
            if org.name == ROOT_ORG {
                continue;
            }
            let Some(config_repo) = self.store.find_repo(&org.name, CONFIG_REPO)? else {
                continue;
            };
            let (head, mut files) = self.load_files(&config_repo).await?;
            let Some(head) = head else {
                continue;
            };
            if rbac_migrations::migrate_org_config_files(&mut files).map_err(GitOpsError::Config)? {
                tracing::info!(
                    org = %org.name,
                    "applying RBAC role preset migrations to _config"
                );
                self.commit_tree(
                    &org,
                    &config_repo,
                    Some(&head),
                    &files,
                    false,
                    "Migrate RBAC role bindings",
                    &system_identity(),
                )
                .await?;
                migrated_any = true;
            }
        }
        let mut root_updated = root_files;
        let template_changed = rbac_migrations::migrate_org_config_files(&mut root_updated)
            .map_err(GitOpsError::Config)?;
        let mut root_config = bundle.config;
        root_config.schema_version = config_files::CURRENT_SCHEMA_VERSION;
        root_updated.insert(
            ROOT_CONFIG_FILE.to_string(),
            config_files::render_root_config(&root_config).map_err(GitOpsError::Config)?,
        );
        let message = if template_changed || migrated_any {
            "Migrate RBAC role bindings and schema version"
        } else {
            "Bump RBAC schema version"
        };
        self.commit_tree(
            &root_org,
            &root_repo,
            root_head.as_deref(),
            &root_updated,
            false,
            message,
            &system_identity(),
        )
        .await?;
        Ok(())
    }

    pub async fn ensure_root_org(&self) -> Result<OrgRecord, GitOpsError> {
        Ok(self.store.ensure_org(ROOT_ORG)?)
    }

    pub async fn ensure_root_config(
        &self,
        org_names: &BTreeSet<String>,
    ) -> Result<RepoRecord, GitOpsError> {
        let org = self.ensure_root_org().await?;
        let repo = self
            .ensure_config_repo_record(&org, VisibilityPreset::Internal)
            .await?;
        let (head, files) = self.load_files(&repo).await?;
        if head.is_none() {
            let mut names = org_names.iter().cloned().collect::<Vec<_>>();
            names.sort();
            let default_org = config_files::OrgFile::default();
            let default_repo = RepoDefaultsFile {
                repo: RepoDefaults {
                    visibility: Some("internal".to_string()),
                    default_branch: Some("main".to_string()),
                    archived: None,
                    immutable_releases: None,
                    workflows: None,
                    actions: None,
                },
            };
            let mut initial_config = self.defaults.clone();
            if initial_config.schema_version == 0 {
                initial_config.schema_version = config_files::CURRENT_SCHEMA_VERSION;
            }
            let initial = BTreeMap::from([
                (
                    ROOT_CONFIG_FILE.to_string(),
                    config_files::render_root_config(&initial_config)
                        .map_err(GitOpsError::Config)?,
                ),
                (
                    ROOT_ORG_TEMPLATE_FILE.to_string(),
                    config_files::render_org_file(&default_org).map_err(GitOpsError::Config)?,
                ),
                (
                    ROOT_REPO_DEFAULTS_FILE.to_string(),
                    config_files::render_repo_defaults(&default_repo)
                        .map_err(GitOpsError::Config)?,
                ),
                (
                    ROOT_ORGS_FILE.to_string(),
                    config_files::render_orgs_file(&names).map_err(GitOpsError::Config)?,
                ),
            ]);
            let author = system_identity();
            let changes = initial
                .iter()
                .map(|(path, content)| FileChange::Put {
                    path: path.clone(),
                    content: content.as_bytes().to_vec(),
                    mode: FileMode::Regular,
                })
                .collect();
            self.backend
                .create_commit(
                    &repo.storage_key,
                    &repo.default_branch,
                    Some(ExpectedOld::Absent),
                    "Initialize instance configuration",
                    &author,
                    changes,
                )
                .await?;
            self.apply_root_files(&initial)?;
            self.store.set_org_description(org.id, "")?;
            return Ok(repo);
        }
        if root_config_missing_settings_fields(&files) {
            let adding_repo_tabs = root_config_missing_repo_tabs(&files);
            let mut bundle =
                config_files::validate_root_files(&files).map_err(GitOpsError::Config)?;
            if adding_repo_tabs
                && !bundle.config.display.repo_sidebar.is_empty()
                && !bundle
                    .config
                    .display
                    .repo_sidebar
                    .contains(&config_files::RepoSidebarComponent::Clone)
            {
                let position = bundle
                    .config
                    .display
                    .repo_sidebar
                    .iter()
                    .position(|component| *component == config_files::RepoSidebarComponent::About)
                    .map_or(0, |index| index + 1);
                bundle
                    .config
                    .display
                    .repo_sidebar
                    .insert(position, config_files::RepoSidebarComponent::Clone);
            }
            let mut updated = files;
            updated.insert(
                ROOT_CONFIG_FILE.to_string(),
                config_files::render_root_config(&bundle.config).map_err(GitOpsError::Config)?,
            );
            self.commit_tree(
                &org,
                &repo,
                head.as_deref(),
                &updated,
                false,
                "Add missing root configuration settings",
                &system_identity(),
            )
            .await?;
            return Ok(repo);
        }
        self.apply_root_files(&files)?;
        Ok(repo)
    }

    pub async fn ensure_org_config(
        &self,
        org: &OrgRecord,
        bootstrap: Option<&BootstrapConfig>,
    ) -> Result<RepoRecord, GitOpsError> {
        if org.name == ROOT_ORG {
            let names = self
                .store
                .list_orgs()?
                .into_iter()
                .filter(|org| org.name != ROOT_ORG)
                .map(|org| org.name)
                .collect::<BTreeSet<_>>();
            return self.ensure_root_config(&names).await;
        }
        let repo = self
            .ensure_config_repo_record(org, VisibilityPreset::Internal)
            .await?;
        let (head, _) = self.load_files(&repo).await?;
        if head.is_none() {
            let names = self
                .store
                .list_orgs()?
                .into_iter()
                .filter(|org| org.name != ROOT_ORG)
                .map(|org| org.name)
                .collect::<BTreeSet<_>>();
            self.ensure_root_config(&names).await?;
            let root_repo = self.ensure_root_org_repo().await?;
            let (_, root_files) = self.load_files(&root_repo).await?;
            let root_bundle =
                config_files::validate_root_files(&root_files).map_err(GitOpsError::Config)?;
            let initial = self
                .build_seed_org_files(org, &root_bundle, bootstrap)
                .await?;
            let author = system_identity();
            let changes = initial
                .iter()
                .map(|(path, content)| FileChange::Put {
                    path: path.clone(),
                    content: content.as_bytes().to_vec(),
                    mode: FileMode::Regular,
                })
                .collect();
            self.backend
                .create_commit(
                    &repo.storage_key,
                    &repo.default_branch,
                    Some(ExpectedOld::Absent),
                    "Initialize organisation configuration",
                    &author,
                    changes,
                )
                .await?;
        }
        let (head, mut current_files) = self.load_files(&repo).await?;
        let mut added_description = false;
        for (path, content) in current_files.clone() {
            let Some(rest) = path.strip_prefix("repos/") else {
                continue;
            };
            let Some(name) = rest.strip_suffix(".toml") else {
                continue;
            };
            let Ok(value) = toml::from_str::<toml::Value>(&content) else {
                continue;
            };
            let repo_table = value.get("repo").and_then(toml::Value::as_table);
            if repo_table.is_some_and(|table| table.contains_key("config_from")) {
                continue;
            }
            let has_description = repo_table.is_some_and(|table| table.contains_key("description"));
            if has_description {
                continue;
            }
            if let Ok(mut repo_file) = config_files::parse_repo_file(&path, &content) {
                if repo_file.repo.description.is_empty()
                    && let Ok(Some(record)) = self.store.find_repo(&org.name, name)
                    && !record.description.is_empty()
                {
                    repo_file.repo.description = record.description;
                }
                current_files.insert(
                    path,
                    config_files::render_repo_file(&repo_file).map_err(GitOpsError::Config)?,
                );
                added_description = true;
            }
        }
        if added_description && let Some(head) = head {
            let author = system_identity();
            self.commit_tree(
                org,
                &repo,
                Some(&head),
                &current_files,
                false,
                "Add default repository description field",
                &author,
            )
            .await?;
        }
        self.apply_org_files(org, &current_files).await?;
        Ok(repo)
    }

    async fn ensure_root_org_repo(&self) -> Result<RepoRecord, GitOpsError> {
        let org = self.ensure_root_org().await?;
        self.ensure_config_repo_record(&org, VisibilityPreset::Internal)
            .await
    }

    async fn ensure_config_repo_record(
        &self,
        org: &OrgRecord,
        visibility: VisibilityPreset,
    ) -> Result<RepoRecord, GitOpsError> {
        if let Some(repo) = self.store.find_repo(&org.name, CONFIG_REPO)? {
            return Ok(repo);
        }
        let storage_key = format!("repo-{}", Uuid::new_v4());
        let default_branch = "refs/heads/main".to_string();
        let repo =
            self.store
                .create_repo(org, CONFIG_REPO, &storage_key, &default_branch, &visibility)?;
        if let Err(error) = self
            .backend
            .create_repository(&repo.storage_key, &repo.default_branch)
            .await
        {
            let _ = self.store.delete_repo(org.id, repo.id);
            return Err(GitOpsError::Backend(error));
        }
        Ok(repo)
    }

    async fn build_seed_org_files(
        &self,
        org: &OrgRecord,
        root: &RootConfigBundle,
        bootstrap: Option<&BootstrapConfig>,
    ) -> Result<BTreeMap<String, String>, GitOpsError> {
        let mut org_file = root.org_template.clone();
        org_file.org.description = org.description.clone();
        let mut existing_bindings = self
            .store
            .list_bindings_for_org(org.id)?
            .into_iter()
            .filter(|binding| !binding.origin.starts_with("preset:"))
            .map(binding_spec_from_record)
            .collect::<Vec<_>>();
        let mut bootstrap_org_bindings = Vec::new();
        let mut bootstrap_repo_bindings: BTreeMap<String, Vec<BindingSpec>> = BTreeMap::new();
        if let Some(bootstrap) = bootstrap {
            for binding in &bootstrap.bindings {
                if binding.org != org.name {
                    continue;
                }
                let spec = BindingSpec {
                    subject: binding.subject.clone(),
                    action: binding.action.clone(),
                    ref_pattern: binding.ref_pattern.clone(),
                };
                spec.validate().map_err(GitOpsError::Config)?;
                match &binding.repo {
                    Some(repo_name) => {
                        if repo_name != CONFIG_REPO
                            && self.store.find_repo(&org.name, repo_name)?.is_none()
                        {
                            return Err(GitOpsError::Config(format!(
                                "bootstrap repo `{}/{}` does not exist",
                                org.name, repo_name
                            )));
                        }
                        bootstrap_repo_bindings
                            .entry(repo_name.clone())
                            .or_default()
                            .push(spec);
                    }
                    None => bootstrap_org_bindings.push(spec),
                }
            }
        }
        existing_bindings.extend(bootstrap_org_bindings);
        org_file.bindings = dedup_specs(existing_bindings);

        let mut files = BTreeMap::new();
        files.insert(
            ORG_FILE.to_string(),
            config_files::render_org_file(&org_file).map_err(GitOpsError::Config)?,
        );
        files.insert(
            DEFAULTS_FILE.to_string(),
            config_files::render_repo_defaults(&root.repo_defaults).map_err(GitOpsError::Config)?,
        );

        let mut repos = self.store.list_repos(org.id)?;
        if !repos.iter().any(|repo| repo.name == CONFIG_REPO) {
            let config_repo = self
                .ensure_config_repo_record(org, VisibilityPreset::Internal)
                .await?;
            repos.push(config_repo);
        }
        repos.sort_by(|a, b| a.name.cmp(&b.name));
        for repo in repos {
            let mut bindings = self
                .store
                .list_bindings_for_repo(org.id, repo.id)?
                .into_iter()
                .filter(|binding| {
                    binding.repo_id.is_some() && !binding.origin.starts_with("preset:")
                })
                .map(binding_spec_from_record)
                .collect::<Vec<_>>();
            if let Some(extra) = bootstrap_repo_bindings.remove(&repo.name) {
                bindings.extend(extra);
            }
            let repo_file = RepoFile {
                repo: RepoSection {
                    description: repo.description.clone(),
                    storage_key: Some(repo.storage_key.clone()),
                    extends: None,
                    config_from: None,
                    visibility: Some(repo.visibility.clone()),
                    default_branch: Some(repo.default_branch.clone()),
                    archived: Some(repo.archived),
                    immutable_releases: Some(repo.immutable_releases),
                    workflows: None,
                    actions: None,
                },
                bindings: dedup_specs(bindings),
            };
            files.insert(
                repo_file_path(&repo.name),
                config_files::render_repo_file(&repo_file).map_err(GitOpsError::Config)?,
            );
        }
        for (repo_name, bindings) in bootstrap_repo_bindings {
            let path = repo_file_path(&repo_name);
            let existing = files.get(&path).ok_or_else(|| {
                GitOpsError::Config(format!(
                    "bootstrap repo `{}/{}` does not exist",
                    org.name, repo_name
                ))
            })?;
            let mut repo_file =
                config_files::parse_repo_file(&path, existing).map_err(GitOpsError::Config)?;
            repo_file.bindings =
                dedup_specs(repo_file.bindings.into_iter().chain(bindings).collect());
            files.insert(
                path,
                config_files::render_repo_file(&repo_file).map_err(GitOpsError::Config)?,
            );
        }
        Ok(files)
    }

    pub async fn load_files(
        &self,
        repo: &RepoRecord,
    ) -> Result<(Option<String>, BTreeMap<String, String>), GitOpsError> {
        let refs = self.backend.list_refs(&repo.storage_key).await?;
        if refs.default_branch.is_empty() {
            return Ok((None, BTreeMap::new()));
        }
        let Some(branch) = refs
            .refs
            .iter()
            .find(|reference| reference.name == refs.default_branch)
        else {
            return Ok((None, BTreeMap::new()));
        };
        let files = self.read_tree_files(repo, &branch.object_id).await?;
        Ok((Some(branch.object_id.clone()), files))
    }

    pub async fn read_tree_files(
        &self,
        repo: &RepoRecord,
        revision: &str,
    ) -> Result<BTreeMap<String, String>, GitOpsError> {
        let tree = self
            .backend
            .list_tree(&repo.storage_key, revision, "", Some(0))
            .await?;
        let mut files = BTreeMap::new();
        for entry in tree.entries {
            if entry.kind != "blob" {
                continue;
            }
            let blob = self
                .backend
                .get_blob(&repo.storage_key, &format!("{revision}:{}", entry.path))
                .await?;
            let content = String::from_utf8(blob.bytes).map_err(|_| {
                GitOpsError::Config(format!("configuration file `{}` is not UTF-8", entry.path))
            })?;
            files.insert(entry.path, content);
        }
        Ok(files)
    }

    pub fn validate_files(
        &self,
        org: &OrgRecord,
        files: &BTreeMap<String, String>,
    ) -> Result<(), GitOpsError> {
        let kind = if org.name == ROOT_ORG {
            crate::config_validate::ConfigKind::Root
        } else {
            crate::config_validate::ConfigKind::Org
        };
        let report = crate::config_validate::validate_config_files(kind, files);
        if report.is_valid() {
            Ok(())
        } else {
            Err(GitOpsError::Validation(report.render_human()))
        }
    }

    /// Read a source repository's default-branch tree into file changes for a
    /// new initial commit, copying content without history. File modes that
    /// Enroute supports (regular, executable, symlink) are preserved. Any
    /// failure before the commit is returned without a partial copy.
    pub async fn snapshot_template_content(
        &self,
        source: &RepoRecord,
    ) -> Result<Vec<FileChange>, GitOpsError> {
        let refs = self.backend.list_refs(&source.storage_key).await?;
        let Some(reference) = refs
            .refs
            .iter()
            .find(|reference| reference.name == source.default_branch)
        else {
            let detail = if refs.refs.is_empty() {
                "the repository is empty (no commits)"
            } else {
                "the default branch is missing"
            };
            return Err(GitOpsError::Config(format!(
                "template repository `{}/{}` has no `{}` branch to copy: {detail}",
                source.org, source.name, source.default_branch
            )));
        };
        if reference.object_id.is_empty() {
            return Err(GitOpsError::Config(format!(
                "template repository `{}/{}` branch `{}` has no commit to copy",
                source.org, source.name, source.default_branch
            )));
        }
        let revision = &reference.object_id;
        let tree = self
            .backend
            .list_tree(&source.storage_key, revision, "", Some(0))
            .await?;
        if tree.truncated {
            return Err(GitOpsError::Config(format!(
                "template repository `{}/{}` tree is truncated; refusing a partial content copy",
                source.org, source.name
            )));
        }
        let blobs = tree
            .entries
            .iter()
            .filter(|entry| entry.kind == "blob")
            .collect::<Vec<_>>();
        if blobs.is_empty() {
            return Err(GitOpsError::Config(format!(
                "template repository `{}/{}` branch `{}` has no files to copy",
                source.org, source.name, source.default_branch
            )));
        }
        let mut changes = Vec::with_capacity(blobs.len());
        for entry in blobs {
            let blob = match self
                .backend
                .get_blob(&source.storage_key, &format!("{revision}:{}", entry.path))
                .await
            {
                Ok(blob) => blob,
                Err(BackendError::TooLarge(size)) => {
                    return Err(GitOpsError::Config(format!(
                        "cannot copy template repository `{}/{}`: file `{}` is {size} bytes, exceeding the 8 MiB blob limit; no files were copied",
                        source.org, source.name, entry.path
                    )));
                }
                Err(error) => return Err(GitOpsError::Backend(error)),
            };
            let mode = match entry.file_mode.as_str() {
                "regular" | "unspecified" | "" => FileMode::Regular,
                "executable" => FileMode::Executable,
                "symlink" => FileMode::Symlink,
                other => {
                    return Err(GitOpsError::Config(format!(
                        "cannot copy template repository `{}/{}`: file `{}` has unsupported mode `{other}`",
                        source.org, source.name, entry.path
                    )));
                }
            };
            changes.push(FileChange::Put {
                path: entry.path.clone(),
                content: blob.bytes,
                mode,
            });
        }
        Ok(changes)
    }

    pub async fn preview_push(
        &self,
        org: &OrgRecord,
        repo: &RepoRecord,
        old_revision: Option<&str>,
        new_revision: &str,
    ) -> Result<ConfigPushPreview, GitOpsError> {
        let old_files = match old_revision {
            Some(revision) => self.read_tree_files(repo, revision).await?,
            None => BTreeMap::new(),
        };
        let new_files = self.read_tree_files(repo, new_revision).await?;
        if org.name != ROOT_ORG {
            check_config_from_source_stability(&old_files, &new_files)?;
        }
        self.validate_files(org, &new_files)?;
        if org.name != ROOT_ORG {
            check_storage_key_stability(&old_files, &new_files)?;
        }
        let deleted_paths = old_files
            .keys()
            .filter(|path| !new_files.contains_key(*path))
            .cloned()
            .collect::<Vec<_>>();
        if deleted_paths.iter().any(|path| path.ends_with(".toml")) {
            return Err(GitOpsError::Config(format!(
                "removing configuration file `{}` is only allowed through the API",
                deleted_paths
                    .iter()
                    .find(|path| path.ends_with(".toml"))
                    .cloned()
                    .unwrap_or_default()
            )));
        }
        let mut changed_paths = Vec::new();
        for (path, content) in &new_files {
            if old_files.get(path) != Some(content) {
                changed_paths.push(path.clone());
            }
        }
        changed_paths.extend(deleted_paths.iter().cloned());
        changed_paths.sort();
        changed_paths.dedup();
        Ok(ConfigPushPreview {
            old_files,
            new_files,
            changed_paths,
            deleted_paths,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn commit_tree(
        &self,
        org: &OrgRecord,
        repo: &RepoRecord,
        base: Option<&str>,
        new_files: &BTreeMap<String, String>,
        allow_delete: bool,
        message: &str,
        identity: &CommitIdentity,
    ) -> Result<CreatedCommit, GitOpsError> {
        let (current_head, old_files) = self.load_files(repo).await?;
        if let Some(base) = base
            && current_head.as_deref() != Some(base)
        {
            return Err(GitOpsError::Conflict(
                "configuration changed since it was loaded".to_string(),
            ));
        }
        if base.is_none() && current_head.is_some() {
            return Err(GitOpsError::Conflict(
                "configuration already exists".to_string(),
            ));
        }
        if org.name != ROOT_ORG {
            check_config_from_source_stability(&old_files, new_files)?;
        }
        self.validate_files(org, new_files)?;
        if org.name != ROOT_ORG && !allow_delete {
            check_storage_key_stability(&old_files, new_files)?;
        }
        let deleted = old_files
            .keys()
            .filter(|path| !new_files.contains_key(*path))
            .cloned()
            .collect::<Vec<_>>();
        if !allow_delete && deleted.iter().any(|path| path.ends_with(".toml")) {
            return Err(GitOpsError::Config(format!(
                "removing configuration file `{}` is only allowed through the API",
                deleted
                    .iter()
                    .find(|path| path.ends_with(".toml"))
                    .cloned()
                    .unwrap_or_default()
            )));
        }
        let mut changes = Vec::new();
        for (path, content) in new_files {
            if old_files.get(path) != Some(content) {
                changes.push(FileChange::Put {
                    path: path.clone(),
                    content: content.as_bytes().to_vec(),
                    mode: FileMode::Regular,
                });
            }
        }
        for path in &deleted {
            changes.push(FileChange::Delete { path: path.clone() });
        }
        if changes.is_empty() {
            return Err(GitOpsError::Conflict("no changes to commit".to_string()));
        }
        let expected = match current_head.as_deref() {
            Some(head) => ExpectedOld::Commit(head.to_string()),
            None => ExpectedOld::Absent,
        };
        let created = self
            .backend
            .create_commit(
                &repo.storage_key,
                &repo.default_branch,
                Some(expected),
                message,
                identity,
                changes,
            )
            .await?;
        if org.name == ROOT_ORG {
            self.apply_root_files(new_files)?;
        } else {
            self.apply_org_files(org, new_files).await?;
        }
        Ok(created)
    }

    pub fn apply_root_files(&self, files: &BTreeMap<String, String>) -> Result<(), GitOpsError> {
        let bundle = config_files::validate_root_files(files).map_err(GitOpsError::Config)?;
        self.store
            .set_setting_bool("allow_mutations", bundle.config.gitops.allow_mutations)?;
        self.store.set_setting_bool(
            "hide_underscore_repos",
            bundle.config.display.hide_underscore_repos,
        )?;
        self.store.set_setting_bool(
            "hide_unauthorized_pages",
            bundle.config.display.hide_unauthorized_pages,
        )?;
        let repo_sidebar = serde_json::to_string(&bundle.config.display.repo_sidebar)
            .map_err(|error| GitOpsError::Config(format!("serialize repo_sidebar: {error}")))?;
        self.store
            .set_setting_string("repo_sidebar", &repo_sidebar)?;
        let repo_tabs = serde_json::to_string(&bundle.config.display.repo_tabs)
            .map_err(|error| GitOpsError::Config(format!("serialize repo_tabs: {error}")))?;
        self.store.set_setting_string("repo_tabs", &repo_tabs)?;
        self.store
            .set_setting_string("site_title", &bundle.config.site.title)?;
        self.store
            .set_setting_string("site_subtitle", &bundle.config.site.subtitle)?;
        self.store
            .set_setting_string("site_description", &bundle.config.site.description)?;
        let runner_definitions = serde_json::to_string(&bundle.config.runner).map_err(|error| {
            GitOpsError::Config(format!("serialize runner definitions: {error}"))
        })?;
        self.store
            .set_setting_string("runner_definitions", &runner_definitions)?;
        let workflow_source = bundle.config.ci.workflows.as_str();
        self.store
            .set_setting_string("workflow_source", workflow_source)?;
        self.store.set_default_workflow_source(workflow_source)?;
        self.store.set_setting_bool(
            "activity_retain_force_pushed",
            bundle.config.activity.retain_force_pushed,
        )?;
        let action_policy = serde_json::to_string(&bundle.config.actions)
            .map_err(|error| GitOpsError::Config(format!("serialize action policy: {error}")))?;
        self.store
            .set_setting_string("action_policy", &action_policy)?;
        self.store
            .refresh_default_action_policies(&bundle.config.actions)?;
        for org in &bundle.orgs {
            self.store.ensure_org(org)?;
        }
        Ok(())
    }

    pub async fn apply_org_files(
        &self,
        org: &OrgRecord,
        files: &BTreeMap<String, String>,
    ) -> Result<(), GitOpsError> {
        let resolved = config_files::validate_org_files(files).map_err(GitOpsError::Config)?;
        let root_workflow_source = config_files::WorkflowSource::from_str(
            &self.store.setting_string("workflow_source", "grit")?,
        )
        .unwrap_or_default();
        let root_action_policy = self.action_policy()?;
        self.store
            .set_org_description(org.id, &resolved.description)?;
        let org_bindings = resolved
            .org_bindings
            .into_iter()
            .map(|binding| (binding.subject, binding.action, binding.ref_pattern))
            .collect::<Vec<_>>();
        self.store
            .replace_config_bindings(org.id, None, &org_bindings)?;
        for (name, wanted) in resolved.repos {
            let existing = if name == CONFIG_REPO {
                self.store.find_repo(&org.name, CONFIG_REPO)?
            } else if let Some(storage_key) = &wanted.storage_key {
                self.store
                    .find_repo_by_key(storage_key)?
                    .filter(|repo| repo.org_id == org.id)
            } else {
                self.store.find_repo(&org.name, &name)?
            };
            let existing = match existing {
                Some(repo) => {
                    if repo.name != name {
                        if name == CONFIG_REPO || repo.name == CONFIG_REPO {
                            return Err(GitOpsError::Config(
                                "the reserved `_config` repository cannot be renamed".to_string(),
                            ));
                        }
                        self.store.rename_repo(repo.id, &name)?;
                    }
                    let mut repo = self.store.find_repo_by_id(repo.id)?.ok_or_else(|| {
                        GitOpsError::NotFound(format!("repository id {}", repo.id))
                    })?;
                    if repo.default_branch != wanted.default_branch {
                        self.backend
                            .set_default_branch(&repo.storage_key, &wanted.default_branch)
                            .await?;
                        self.store
                            .set_default_branch(repo.id, &wanted.default_branch)?;
                        repo.default_branch = wanted.default_branch.clone();
                    }
                    if repo.visibility != wanted.visibility.as_str()
                        || !self.store.visibility_preset_current(
                            org.id,
                            repo.id,
                            &wanted.visibility,
                        )?
                    {
                        repo = self
                            .store
                            .set_visibility(org.id, repo.id, &wanted.visibility)?;
                    }
                    if repo.archived != wanted.archived {
                        self.store.set_repo_archived(repo.id, wanted.archived)?;
                        repo.archived = wanted.archived;
                    }
                    if repo.immutable_releases != wanted.immutable_releases {
                        self.store
                            .set_repo_immutable_releases(repo.id, wanted.immutable_releases)?;
                        repo.immutable_releases = wanted.immutable_releases;
                    }
                    if repo.description != wanted.description {
                        self.store
                            .set_repo_description(repo.id, &wanted.description)?;
                        repo.description = wanted.description.clone();
                    }
                    if repo.rules != wanted.rules {
                        self.store.set_repo_rules(repo.id, &wanted.rules)?;
                        repo.rules = wanted.rules.clone();
                    }
                    repo
                }
                None => {
                    if is_reserved_repo_name(&name) {
                        return Err(GitOpsError::Config(
                            "the reserved `_config` repository must already exist".to_string(),
                        ));
                    }
                    let storage_key = wanted
                        .storage_key
                        .clone()
                        .unwrap_or_else(|| format!("repo-{}", Uuid::new_v4()));
                    let repo = self.store.create_repo(
                        org,
                        &name,
                        &storage_key,
                        &wanted.default_branch,
                        &wanted.visibility,
                    )?;
                    if let Err(error) = self
                        .backend
                        .create_repository(&repo.storage_key, &repo.default_branch)
                        .await
                    {
                        let _ = self.store.delete_repo(org.id, repo.id);
                        return Err(GitOpsError::Backend(error));
                    }
                    if wanted.archived {
                        self.store.set_repo_archived(repo.id, true)?;
                    }
                    if wanted.immutable_releases {
                        self.store.set_repo_immutable_releases(repo.id, true)?;
                    }
                    if !wanted.description.is_empty() {
                        self.store
                            .set_repo_description(repo.id, &wanted.description)?;
                    }
                    if !wanted.rules.is_empty() {
                        self.store.set_repo_rules(repo.id, &wanted.rules)?;
                    }
                    self.store
                        .find_repo_by_id(repo.id)?
                        .ok_or_else(|| GitOpsError::NotFound("created repository".to_string()))?
                }
            };
            let bindings = wanted
                .bindings
                .into_iter()
                .map(|binding| (binding.subject, binding.action, binding.ref_pattern))
                .collect::<Vec<_>>();
            self.store
                .replace_config_bindings(org.id, Some(existing.id), &bindings)?;
            let override_source = wanted.workflows.map(config_files::WorkflowSource::as_str);
            let effective_source = wanted.workflows.unwrap_or(root_workflow_source);
            self.store.set_repo_workflow_config(
                existing.id,
                override_source,
                effective_source.as_str(),
            )?;
            let effective_action_policy = root_action_policy.resolve_with(wanted.actions.as_ref());
            self.store.set_repo_action_policy(
                existing.id,
                wanted.actions.as_ref(),
                &effective_action_policy,
            )?;
        }
        Ok(())
    }

    pub async fn rename_org(
        &self,
        org: &OrgRecord,
        new_name: &str,
        identity: &CommitIdentity,
    ) -> Result<OrgRecord, GitOpsError> {
        if org.name == ROOT_ORG || new_name == ROOT_ORG {
            return Err(GitOpsError::Config(
                "the reserved `_root` organisation cannot be renamed or replaced".to_string(),
            ));
        }
        let root_org = self.ensure_root_org().await?;
        let root_repo = self
            .ensure_config_repo_record(&root_org, VisibilityPreset::Internal)
            .await?;
        let (head, mut files) = self.load_files(&root_repo).await?;
        self.validate_files(&root_org, &files)?;
        let mut orgs = config_files::parse_orgs_file(
            files
                .get(ROOT_ORGS_FILE)
                .ok_or_else(|| GitOpsError::Config(format!("{ROOT_ORGS_FILE} is required")))?,
        )
        .map_err(GitOpsError::Config)?
        .orgs;
        if let Some(position) = orgs.iter().position(|name| name == &org.name) {
            orgs[position] = new_name.to_string();
        } else {
            orgs.push(new_name.to_string());
        }
        files.insert(
            ROOT_ORGS_FILE.to_string(),
            config_files::render_orgs_file(&orgs).map_err(GitOpsError::Config)?,
        );
        let expected = match head.as_deref() {
            Some(head) => ExpectedOld::Commit(head.to_string()),
            None => ExpectedOld::Absent,
        };
        let change = FileChange::Put {
            path: ROOT_ORGS_FILE.to_string(),
            content: files[ROOT_ORGS_FILE].as_bytes().to_vec(),
            mode: FileMode::Regular,
        };
        self.backend
            .create_commit(
                &root_repo.storage_key,
                &root_repo.default_branch,
                Some(expected),
                &format!("Rename organisation {} to {}", org.name, new_name),
                identity,
                vec![change],
            )
            .await?;
        let renamed = self.store.rename_org(org.id, new_name)?;
        self.apply_root_files(&files)?;
        Ok(renamed)
    }

    pub async fn delete_org(
        &self,
        org: &OrgRecord,
        identity: &CommitIdentity,
    ) -> Result<(), GitOpsError> {
        if org.name == ROOT_ORG {
            return Err(GitOpsError::Config(
                "the reserved `_root` organisation cannot be deleted".to_string(),
            ));
        }
        let repos = self.store.list_repos(org.id)?;
        if repos.iter().any(|repo| repo.name != CONFIG_REPO) {
            return Err(GitOpsError::Conflict(
                "organisation still contains repositories; delete them first".to_string(),
            ));
        }
        let config_repo = repos.into_iter().find(|repo| repo.name == CONFIG_REPO);
        let names = self
            .store
            .list_orgs()?
            .into_iter()
            .filter(|candidate| candidate.name != ROOT_ORG)
            .map(|candidate| candidate.name)
            .collect::<BTreeSet<_>>();
        let root_repo = self.ensure_root_config(&names).await?;
        let root_org = self.ensure_root_org().await?;
        let (head, mut files) = self.load_files(&root_repo).await?;
        self.validate_files(&root_org, &files)?;
        let mut orgs = config_files::parse_orgs_file(
            files
                .get(ROOT_ORGS_FILE)
                .ok_or_else(|| GitOpsError::Config(format!("{ROOT_ORGS_FILE} is required")))?,
        )
        .map_err(GitOpsError::Config)?
        .orgs;
        orgs.retain(|name| name != &org.name);
        files.insert(
            ROOT_ORGS_FILE.to_string(),
            config_files::render_orgs_file(&orgs).map_err(GitOpsError::Config)?,
        );
        let expected = match head.as_deref() {
            Some(head) => ExpectedOld::Commit(head.to_string()),
            None => ExpectedOld::Absent,
        };
        self.backend
            .create_commit(
                &root_repo.storage_key,
                &root_repo.default_branch,
                Some(expected),
                &format!("Delete organisation {}", org.name),
                identity,
                vec![FileChange::Put {
                    path: ROOT_ORGS_FILE.to_string(),
                    content: files[ROOT_ORGS_FILE].as_bytes().to_vec(),
                    mode: FileMode::Regular,
                }],
            )
            .await?;
        self.apply_root_files(&files)?;
        if let Some(config_repo) = config_repo {
            self.backend
                .delete_repository(&config_repo.storage_key)
                .await?;
        }
        let mut asset_files = Vec::new();
        let mut cache_files = Vec::new();
        for repo in self.store.list_repos(org.id)? {
            asset_files.extend(self.store.list_asset_storage_names_for_repo(repo.id)?);
            cache_files.extend(self.store.cache_storage_names_for_repo(repo.id)?);
        }
        self.store.delete_org(org.id)?;
        self.assets.remove_many(&asset_files);
        self.cache.remove_many(&cache_files);
        Ok(())
    }

    pub async fn delete_repo_storage(
        &self,
        org: &OrgRecord,
        repo: &RepoRecord,
    ) -> Result<(), GitOpsError> {
        if repo.name == CONFIG_REPO {
            return Err(GitOpsError::Config(
                "the reserved `_config` repository cannot be deleted".to_string(),
            ));
        }
        let asset_files = self.store.list_asset_storage_names_for_repo(repo.id)?;
        let cache_files = self.store.cache_storage_names_for_repo(repo.id)?;
        self.backend.delete_repository(&repo.storage_key).await?;
        self.store.delete_repo(org.id, repo.id)?;
        self.assets.remove_many(&asset_files);
        self.cache.remove_many(&cache_files);
        Ok(())
    }

    /// Transfer a repository to another organisation without touching its
    /// Enroute storage. The source and target `_config` repositories are
    /// updated with compare-and-swap commits; the target commit is rolled back
    /// if the source commit fails. The SQLite projection then moves the
    /// repository row and its repository-scoped bindings in one transaction.
    pub async fn transfer_repo(
        &self,
        source_org: &OrgRecord,
        repo: &RepoRecord,
        target_org: &OrgRecord,
        identity: &CommitIdentity,
    ) -> Result<RepoRecord, GitOpsError> {
        if source_org.name == ROOT_ORG || target_org.name == ROOT_ORG {
            return Err(GitOpsError::Config(
                "the reserved `_root` organisation cannot participate in repository transfers"
                    .to_string(),
            ));
        }
        if source_org.name == config_files::RESERVED_ACTIONS_ORG
            || target_org.name == config_files::RESERVED_ACTIONS_ORG
        {
            return Err(GitOpsError::Config(
                "the reserved `actions` organisation cannot participate in repository transfers"
                    .to_string(),
            ));
        }
        if source_org.id == target_org.id {
            return Err(GitOpsError::Config(
                "source and target organisations must differ; use rename to change a repository name within an organisation"
                    .to_string(),
            ));
        }
        if repo.name == CONFIG_REPO || is_reserved_repo_name(&repo.name) {
            return Err(GitOpsError::Config(
                "the reserved `_config` repository cannot be transferred".to_string(),
            ));
        }
        if self
            .store
            .find_repo(&target_org.name, &repo.name)?
            .is_some()
        {
            return Err(GitOpsError::Conflict(format!(
                "repository `{}/{}` already exists",
                target_org.name, repo.name
            )));
        }

        let source_config = self.ensure_org_config(source_org, None).await?;
        let target_config = self.ensure_org_config(target_org, None).await?;
        let (source_head, source_files) = self.load_files(&source_config).await?;
        let (target_head, target_files) = self.load_files(&target_config).await?;
        let source_head = source_head.ok_or_else(|| {
            GitOpsError::Conflict("source organisation has no configuration commit".to_string())
        })?;
        let target_head = target_head.ok_or_else(|| {
            GitOpsError::Conflict("target organisation has no configuration commit".to_string())
        })?;

        let source_resolved =
            config_files::validate_org_files(&source_files).map_err(GitOpsError::Validation)?;
        let target_resolved =
            config_files::validate_org_files(&target_files).map_err(GitOpsError::Validation)?;
        let repo_path = repo_file_path(&repo.name);
        let repo_text = source_files.get(&repo_path).ok_or_else(|| {
            GitOpsError::NotFound(format!(
                "configuration for repository `{}/{}`",
                source_org.name, repo.name
            ))
        })?;
        let source_repo_file =
            config_files::parse_repo_file(&repo_path, repo_text).map_err(GitOpsError::Config)?;
        if let Some(source) = source_repo_file.repo.config_from.as_deref() {
            return Err(GitOpsError::Conflict(format!(
                "repository `{}/{}` follows config_from `{source}`; remove config_from before transferring it to another organisation",
                source_org.name, repo.name
            )));
        }
        if let Some(base) = source_repo_file.repo.extends.as_deref() {
            return Err(GitOpsError::Conflict(format!(
                "repository `{}/{}` extends `{base}`; remove extends before transferring it to another organisation",
                source_org.name, repo.name
            )));
        }
        if !source_resolved.repos.contains_key(&repo.name) {
            return Err(GitOpsError::NotFound(format!(
                "repository `{}/{}` in configuration",
                source_org.name, repo.name
            )));
        }
        let config_from_referrers = config_files::config_from_referrers(&source_files, &repo.name)
            .map_err(GitOpsError::Config)?;
        let extends_referrers = config_files::extends_referrers(&source_files, &repo.name)
            .map_err(GitOpsError::Config)?;
        if !config_from_referrers.is_empty() || !extends_referrers.is_empty() {
            let mut referrers = config_from_referrers
                .into_iter()
                .map(|name| format!("{name} (config_from)"))
                .collect::<Vec<_>>();
            referrers.extend(
                extends_referrers
                    .into_iter()
                    .map(|name| format!("{name} (extends)")),
            );
            return Err(GitOpsError::Conflict(format!(
                "repository `{}/{}` is referenced by {}; cannot transfer it while referenced",
                source_org.name,
                repo.name,
                referrers.join(", ")
            )));
        }
        if target_files.contains_key(&repo_path) || target_resolved.repos.contains_key(&repo.name) {
            return Err(GitOpsError::Conflict(format!(
                "repository `{}/{}` already exists in target configuration",
                target_org.name, repo.name
            )));
        }

        // Snapshot the source's resolved settings so target organisation
        // defaults cannot change visibility, branch, archive state, immutable
        // releases, workflows, action policy or bindings. Inheritance links are
        // organisation-local and were rejected above.
        let mut resolved_source =
            source_resolved
                .repos
                .get(&repo.name)
                .cloned()
                .ok_or_else(|| {
                    GitOpsError::NotFound(format!(
                        "repository `{}/{}` in configuration",
                        source_org.name, repo.name
                    ))
                })?;
        let root_workflow_source = config_files::WorkflowSource::from_str(
            &self.store.setting_string("workflow_source", "grit")?,
        )
        .unwrap_or_default();
        let root_action_policy = self.action_policy()?;
        resolved_source.workflows = Some(resolved_source.workflows.unwrap_or(root_workflow_source));
        resolved_source.actions =
            Some(root_action_policy.resolve_with(resolved_source.actions.as_ref()));
        let (snapshot_repo_file, snapshot_rule_file) =
            config_files::snapshot_repo_config(repo.storage_key.clone(), &resolved_source);

        let source_rules_path = rule_file_path(&repo.name);
        let target_rules_path = rule_file_path(&repo.name);
        let source_rules_text = source_files.get(&source_rules_path).cloned();
        if target_files.contains_key(&target_rules_path) {
            return Err(GitOpsError::Conflict(format!(
                "rules file `{target_rules_path}` already exists in target configuration"
            )));
        }

        let mut source_new_files = source_files.clone();
        source_new_files.remove(&repo_path);
        source_new_files.remove(&source_rules_path);
        let mut target_new_files = target_files.clone();
        target_new_files.insert(
            repo_path.clone(),
            config_files::render_repo_file(&snapshot_repo_file).map_err(GitOpsError::Config)?,
        );
        if let Some(content) = source_rules_text {
            target_new_files.insert(target_rules_path.clone(), content);
        } else if let Some(rule_file) = snapshot_rule_file {
            target_new_files.insert(
                target_rules_path.clone(),
                crate::rules::render_rule_file(&rule_file).map_err(GitOpsError::Config)?,
            );
        }
        config_files::validate_org_files(&source_new_files).map_err(GitOpsError::Validation)?;
        let target_resolved =
            config_files::validate_org_files(&target_new_files).map_err(GitOpsError::Validation)?;
        let target_wanted = target_resolved.repos.get(&repo.name).ok_or_else(|| {
            GitOpsError::Config(format!(
                "transferred repository `{}/{}` is missing from target configuration",
                target_org.name, repo.name
            ))
        })?;
        if target_wanted.storage_key.as_deref() != Some(repo.storage_key.as_str()) {
            return Err(GitOpsError::Config(format!(
                "transferred repository `{}/{}` did not preserve storage_key `{}`",
                target_org.name, repo.name, repo.storage_key
            )));
        }

        let source_message = format!(
            "Transfer repository {}/{} to {}/{}",
            source_org.name, repo.name, target_org.name, repo.name
        );
        let target_message = format!(
            "Transfer repository {}/{} from {}/{}",
            target_org.name, repo.name, source_org.name, repo.name
        );
        let target_created = self
            .create_config_commit_direct(
                &target_config,
                &target_head,
                &target_files,
                &target_new_files,
                &target_message,
                identity,
            )
            .await?;
        let source_created = match self
            .create_config_commit_direct(
                &source_config,
                &source_head,
                &source_files,
                &source_new_files,
                &source_message,
                identity,
            )
            .await
        {
            Ok(created) => created,
            Err(error) => {
                match self
                    .create_config_commit_direct(
                        &target_config,
                        &target_created.commit_id,
                        &target_new_files,
                        &target_files,
                        "Roll back failed repository transfer",
                        &system_identity(),
                    )
                    .await
                {
                    Ok(_) => return Err(error),
                    Err(rollback_error) => {
                        tracing::error!(
                            %error,
                            %rollback_error,
                            source = %source_org.name,
                            target = %target_org.name,
                            repo = %repo.name,
                            "failed to roll back target _config after repository transfer failure"
                        );
                        return Err(GitOpsError::Conflict(format!(
                            "repository transfer failed after updating target configuration: {error}; target rollback also failed: {rollback_error}"
                        )));
                    }
                }
            }
        };

        let moved = match self
            .store
            .transfer_repo(source_org.id, target_org.id, repo.id)
        {
            Ok(moved) => moved,
            Err(error) => {
                let source_rollback = self
                    .create_config_commit_direct(
                        &source_config,
                        &source_created.commit_id,
                        &source_new_files,
                        &source_files,
                        "Roll back failed repository transfer",
                        &system_identity(),
                    )
                    .await;
                let target_rollback = self
                    .create_config_commit_direct(
                        &target_config,
                        &target_created.commit_id,
                        &target_new_files,
                        &target_files,
                        "Roll back failed repository transfer",
                        &system_identity(),
                    )
                    .await;
                match (source_rollback, target_rollback) {
                    (Ok(_), Ok(_)) => return Err(GitOpsError::Store(error)),
                    (source_result, target_result) => {
                        let source_status = source_result
                            .err()
                            .map(|error| error.to_string())
                            .unwrap_or_else(|| "ok".to_string());
                        let target_status = target_result
                            .err()
                            .map(|error| error.to_string())
                            .unwrap_or_else(|| "ok".to_string());
                        tracing::error!(
                            %error,
                            %source_status,
                            %target_status,
                            source = %source_org.name,
                            target = %target_org.name,
                            repo = %repo.name,
                            "failed to roll back _config commits after repository transfer projection failure"
                        );
                        return Err(GitOpsError::Conflict(format!(
                            "repository transfer failed while updating the SQLite projection: {error}; configuration rollback status: source={source_status}, target={target_status}"
                        )));
                    }
                }
            }
        };
        Ok(moved)
    }

    async fn create_config_commit_direct(
        &self,
        config_repo: &RepoRecord,
        base: &str,
        old_files: &BTreeMap<String, String>,
        new_files: &BTreeMap<String, String>,
        message: &str,
        identity: &CommitIdentity,
    ) -> Result<CreatedCommit, GitOpsError> {
        let mut changes = Vec::new();
        for (path, content) in new_files {
            if old_files.get(path) != Some(content) {
                changes.push(FileChange::Put {
                    path: path.clone(),
                    content: content.as_bytes().to_vec(),
                    mode: FileMode::Regular,
                });
            }
        }
        for path in old_files.keys() {
            if !new_files.contains_key(path) {
                changes.push(FileChange::Delete { path: path.clone() });
            }
        }
        if changes.is_empty() {
            return Err(GitOpsError::Conflict("no changes to commit".to_string()));
        }
        let created = self
            .backend
            .create_commit(
                &config_repo.storage_key,
                &config_repo.default_branch,
                Some(ExpectedOld::Commit(base.to_string())),
                message,
                identity,
                changes,
            )
            .await?;
        Ok(created)
    }

    /// Create a new organisation by committing it to `_root/_config/orgs.toml`
    /// and immediately seeding its own `_config` repository with the chosen
    /// description, defaults, and creator bindings.
    pub async fn create_org(
        &self,
        name: &str,
        description: &str,
        visibility: VisibilityPreset,
        default_branch: &str,
        creator_subject: &str,
        identity: &CommitIdentity,
    ) -> Result<OrgRecord, GitOpsError> {
        config_files::validate_org_name(name).map_err(GitOpsError::Config)?;
        if name == ROOT_ORG {
            return Err(GitOpsError::Config(
                "the reserved `_root` organisation cannot be created".to_string(),
            ));
        }
        if name == config_files::RESERVED_ACTIONS_ORG {
            return Err(GitOpsError::Config(
                "the reserved `actions` organisation is for built-in CI actions and cannot be created"
                    .to_string(),
            ));
        }
        let default_branch =
            config_files::normalize_branch(default_branch).map_err(GitOpsError::Config)?;
        if self.store.find_org(name)?.is_some() {
            return Err(GitOpsError::Conflict(format!(
                "organisation `{name}` already exists"
            )));
        }

        let names = self
            .store
            .list_orgs()?
            .into_iter()
            .filter(|org| org.name != ROOT_ORG)
            .map(|org| org.name)
            .collect::<BTreeSet<_>>();
        let root_repo = self.ensure_root_config(&names).await?;
        let root_org = self.ensure_root_org().await?;
        let (head, mut root_files) = self.load_files(&root_repo).await?;
        let root_bundle =
            config_files::validate_root_files(&root_files).map_err(GitOpsError::Config)?;
        if root_bundle.orgs.iter().any(|existing| existing == name)
            || self.store.find_org(name)?.is_some()
        {
            return Err(GitOpsError::Conflict(format!(
                "organisation `{name}` already exists"
            )));
        }
        let mut orgs = root_bundle.orgs.clone();
        orgs.push(name.to_string());
        root_files.insert(
            ROOT_ORGS_FILE.to_string(),
            config_files::render_orgs_file(&orgs).map_err(GitOpsError::Config)?,
        );
        self.commit_tree(
            &root_org,
            &root_repo,
            head.as_deref(),
            &root_files,
            false,
            &format!("Create organisation {name}"),
            identity,
        )
        .await?;

        let org = self
            .store
            .find_org(name)?
            .ok_or_else(|| GitOpsError::NotFound(format!("organisation `{name}`")))?;
        let config_repo = self
            .ensure_config_repo_record(&org, VisibilityPreset::Internal)
            .await?;

        let mut org_file = root_bundle.org_template.clone();
        org_file.org.description = description.to_string();
        let mut bindings = org_file.bindings;
        bindings.push(BindingSpec {
            subject: format!("user:{creator_subject}"),
            action: Action::OrgManage.as_str().to_string(),
            ref_pattern: None,
        });
        bindings.push(BindingSpec {
            subject: format!("user:{creator_subject}"),
            action: Action::RepoCreate.as_str().to_string(),
            ref_pattern: None,
        });
        org_file.bindings = dedup_specs(bindings);

        let defaults_file = RepoDefaultsFile {
            repo: RepoDefaults {
                visibility: Some(visibility.as_str().to_string()),
                default_branch: Some(default_branch),
                archived: root_bundle.repo_defaults.repo.archived,
                immutable_releases: root_bundle.repo_defaults.repo.immutable_releases,
                workflows: root_bundle.repo_defaults.repo.workflows,
                actions: root_bundle.repo_defaults.repo.actions,
            },
        };
        let config_repo_file = RepoFile {
            repo: RepoSection {
                description: config_repo.description.clone(),
                storage_key: Some(config_repo.storage_key.clone()),
                extends: None,
                config_from: None,
                visibility: Some(config_repo.visibility.clone()),
                default_branch: Some(config_repo.default_branch.clone()),
                archived: Some(config_repo.archived),
                immutable_releases: Some(config_repo.immutable_releases),
                workflows: None,
                actions: None,
            },
            bindings: Vec::new(),
        };
        let initial = BTreeMap::from([
            (
                ORG_FILE.to_string(),
                config_files::render_org_file(&org_file).map_err(GitOpsError::Config)?,
            ),
            (
                DEFAULTS_FILE.to_string(),
                config_files::render_repo_defaults(&defaults_file).map_err(GitOpsError::Config)?,
            ),
            (
                repo_file_path(CONFIG_REPO),
                config_files::render_repo_file(&config_repo_file).map_err(GitOpsError::Config)?,
            ),
        ]);
        self.commit_tree(
            &org,
            &config_repo,
            None,
            &initial,
            false,
            "Initialize organisation configuration",
            identity,
        )
        .await?;
        self.store
            .find_org(name)?
            .ok_or_else(|| GitOpsError::NotFound(format!("organisation `{name}`")))
    }

    /// Update an organisation's settings in one `_config` commit, touching
    /// only `org.toml` and `defaults.toml` and preserving other fields.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_org_settings(
        &self,
        org: &OrgRecord,
        repo: &RepoRecord,
        base: Option<&str>,
        description: &str,
        visibility: VisibilityPreset,
        default_branch: &str,
        immutable_releases: bool,
        bindings: &[BindingSpec],
        identity: &CommitIdentity,
    ) -> Result<CreatedCommit, GitOpsError> {
        if org.name == ROOT_ORG {
            return Err(GitOpsError::Config(
                "use root settings for the reserved `_root` organisation".to_string(),
            ));
        }
        let default_branch =
            config_files::normalize_branch(default_branch).map_err(GitOpsError::Config)?;
        let (_, mut files) = self.load_files(repo).await?;
        let org_text = files
            .get(ORG_FILE)
            .ok_or_else(|| GitOpsError::Config(format!("{ORG_FILE} is required")))?;
        let mut org_file = config_files::parse_org_file(org_text).map_err(GitOpsError::Config)?;
        org_file.org.description = description.to_string();
        let mut validated = Vec::with_capacity(bindings.len());
        for binding in bindings {
            let validated_binding = binding.validate().map_err(GitOpsError::Config)?;
            validated.push(BindingSpec {
                subject: validated_binding.subject,
                action: validated_binding.action.to_string(),
                ref_pattern: validated_binding.ref_pattern,
            });
        }
        org_file.bindings = validated;
        files.insert(
            ORG_FILE.to_string(),
            config_files::render_org_file(&org_file).map_err(GitOpsError::Config)?,
        );
        let defaults_text = files
            .get(DEFAULTS_FILE)
            .ok_or_else(|| GitOpsError::Config(format!("{DEFAULTS_FILE} is required")))?;
        let mut defaults =
            config_files::parse_repo_defaults(defaults_text).map_err(GitOpsError::Config)?;
        defaults.repo.visibility = Some(visibility.as_str().to_string());
        defaults.repo.default_branch = Some(default_branch);
        defaults.repo.immutable_releases = Some(immutable_releases);
        files.insert(
            DEFAULTS_FILE.to_string(),
            config_files::render_repo_defaults(&defaults).map_err(GitOpsError::Config)?,
        );
        self.commit_tree(
            org,
            repo,
            base,
            &files,
            false,
            "Update organisation settings",
            identity,
        )
        .await
    }

    /// Update `org.toml` and `defaults.toml` from parsed settings models in
    /// one organisation configuration commit.
    pub async fn update_org_settings_documents(
        &self,
        org: &OrgRecord,
        repo: &RepoRecord,
        base: Option<&str>,
        org_file: &OrgFile,
        defaults: &RepoDefaultsFile,
        identity: &CommitIdentity,
    ) -> Result<CreatedCommit, GitOpsError> {
        if org.name == ROOT_ORG {
            return Err(GitOpsError::Config(
                "use root settings for the reserved `_root` organisation".to_string(),
            ));
        }
        let (_, mut files) = self.load_files(repo).await?;
        files.insert(
            ORG_FILE.to_string(),
            config_files::render_org_file(org_file).map_err(GitOpsError::Config)?,
        );
        files.insert(
            DEFAULTS_FILE.to_string(),
            config_files::render_repo_defaults(defaults).map_err(GitOpsError::Config)?,
        );
        self.commit_tree(
            org,
            repo,
            base,
            &files,
            false,
            "Update organisation settings",
            identity,
        )
        .await
    }

    /// Update one repository's `repos/<name>.toml` file from a parsed
    /// repository configuration model in one organisation configuration commit.
    pub async fn update_repo_settings_document(
        &self,
        org: &OrgRecord,
        config_repo: &RepoRecord,
        repo_name: &str,
        base: Option<&str>,
        repo_file: &RepoFile,
        identity: &CommitIdentity,
    ) -> Result<CreatedCommit, GitOpsError> {
        if org.name == ROOT_ORG {
            return Err(GitOpsError::Config(
                "use root settings for the reserved `_root` organisation".to_string(),
            ));
        }
        if repo_file.repo.config_from.is_some() {
            return Err(GitOpsError::Config(format!(
                "repository `{repo_name}` inherits its configuration from a config_from source and cannot be edited directly"
            )));
        }
        let (_, mut files) = self.load_files(config_repo).await?;
        let path = config_files::repo_file_path(repo_name);
        files.insert(
            path,
            config_files::render_repo_file(repo_file).map_err(GitOpsError::Config)?,
        );
        self.commit_tree(
            org,
            config_repo,
            base,
            &files,
            false,
            "Update repository settings",
            identity,
        )
        .await
    }

    /// Update one repository's `repos/<name>.toml` file in the organisation
    /// `_config` repository.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_repo_settings(
        &self,
        org: &OrgRecord,
        config_repo: &RepoRecord,
        repo_name: &str,
        base: Option<&str>,
        description: &str,
        visibility: VisibilityPreset,
        default_branch: &str,
        archived: bool,
        immutable_releases: bool,
        bindings: &[BindingSpec],
        identity: &CommitIdentity,
    ) -> Result<CreatedCommit, GitOpsError> {
        if org.name == ROOT_ORG {
            return Err(GitOpsError::Config(
                "use root settings for the reserved `_root` organisation".to_string(),
            ));
        }
        let default_branch =
            config_files::normalize_branch(default_branch).map_err(GitOpsError::Config)?;
        let (_, mut files) = self.load_files(config_repo).await?;
        let path = config_files::repo_file_path(repo_name);
        let repo_text = files
            .get(&path)
            .ok_or_else(|| GitOpsError::Config(format!("{path} is required")))?;
        let mut repo_file =
            config_files::parse_repo_file(&path, repo_text).map_err(GitOpsError::Config)?;
        if let Some(source) = repo_file.repo.config_from.as_deref() {
            return Err(GitOpsError::Config(format!(
                "repository `{repo_name}` inherits its configuration from `{source}`; edit `{}` instead",
                config_files::repo_file_path(source)
            )));
        }
        let mut validated = Vec::with_capacity(bindings.len());
        for binding in bindings {
            let validated_binding = binding.validate().map_err(GitOpsError::Config)?;
            validated.push(BindingSpec {
                subject: validated_binding.subject,
                action: validated_binding.action.to_string(),
                ref_pattern: validated_binding.ref_pattern,
            });
        }
        repo_file.repo.description = description.to_string();
        repo_file.repo.visibility = Some(visibility.as_str().to_string());
        repo_file.repo.default_branch = Some(default_branch);
        repo_file.repo.archived = Some(archived);
        repo_file.repo.immutable_releases = Some(immutable_releases);
        repo_file.bindings = validated;
        files.insert(
            path,
            config_files::render_repo_file(&repo_file).map_err(GitOpsError::Config)?,
        );
        self.commit_tree(
            org,
            config_repo,
            base,
            &files,
            false,
            "Update repository settings",
            identity,
        )
        .await
    }

    /// Update `_root/_config/config.toml` in one root configuration commit,
    /// preserving all other root configuration files.
    pub async fn update_root_settings(
        &self,
        repo: &RepoRecord,
        base: Option<&str>,
        config: RootConfigFile,
        identity: &CommitIdentity,
    ) -> Result<CreatedCommit, GitOpsError> {
        let root_org = self.ensure_root_org().await?;
        let (_, mut files) = self.load_files(repo).await?;
        let current = config_files::validate_root_files(&files).map_err(GitOpsError::Config)?;
        let mut config = config;
        config.schema_version = current.config.schema_version;
        files.insert(
            ROOT_CONFIG_FILE.to_string(),
            config_files::render_root_config(&config).map_err(GitOpsError::Config)?,
        );
        self.commit_tree(
            &root_org,
            repo,
            base,
            &files,
            false,
            "Update root configuration settings",
            identity,
        )
        .await
    }

    pub async fn apply_config_push(
        &self,
        repo: &RepoRecord,
        new_revision: &str,
    ) -> Result<(), GitOpsError> {
        let org = self
            .store
            .find_org(&repo.org)?
            .ok_or_else(|| GitOpsError::NotFound(format!("organisation `{}`", repo.org)))?;
        let files = self.read_tree_files(repo, new_revision).await?;
        if org.name == ROOT_ORG {
            self.apply_root_files(&files)
        } else {
            self.apply_org_files(&org, &files).await?;
            self.record_missing_storage_keys(&org, repo, new_revision, &files)
                .await
        }
    }

    async fn record_missing_storage_keys(
        &self,
        org: &OrgRecord,
        config_repo: &RepoRecord,
        base_revision: &str,
        files: &BTreeMap<String, String>,
    ) -> Result<(), GitOpsError> {
        let mut updated = files.clone();
        let mut changed = false;
        for (path, content) in files {
            let Some(rest) = path.strip_prefix("repos/") else {
                continue;
            };
            let Some(name) = rest.strip_suffix(".toml") else {
                continue;
            };
            let mut repo_file =
                config_files::parse_repo_file(path, content).map_err(GitOpsError::Config)?;
            if repo_file.repo.storage_key.is_some() {
                continue;
            }
            if let Some(repo) = self.store.find_repo(&org.name, name)? {
                repo_file.repo.storage_key = Some(repo.storage_key);
                updated.insert(
                    path.clone(),
                    config_files::render_repo_file(&repo_file).map_err(GitOpsError::Config)?,
                );
                changed = true;
            }
        }
        if !changed {
            return Ok(());
        }
        self.commit_tree(
            org,
            config_repo,
            Some(base_revision),
            &updated,
            false,
            "Record storage keys for new repositories",
            &system_identity(),
        )
        .await
        .map(|_| ())
    }

    pub async fn apply_defaults_file(
        &self,
        text: &str,
        identity: &CommitIdentity,
    ) -> Result<(), GitOpsError> {
        let mut defaults: RootConfigFile = toml::from_str(text)
            .map_err(|error| GitOpsError::Config(format!("parse defaults: {error}")))?;
        let defaults_value: toml::Value = toml::from_str(text)
            .map_err(|error| GitOpsError::Config(format!("parse defaults: {error}")))?;
        let org = self.ensure_root_org().await?;
        let names = self
            .store
            .list_orgs()?
            .into_iter()
            .filter(|org| org.name != ROOT_ORG)
            .map(|org| org.name)
            .collect::<BTreeSet<_>>();
        let repo = self.ensure_root_config(&names).await?;
        let (_, files) = self.load_files(&repo).await?;
        let current = config_files::validate_root_files(&files).map_err(GitOpsError::Config)?;
        let hide_unauthorized_explicit = defaults_value
            .get("display")
            .and_then(|display| display.get("hide_unauthorized_pages"))
            .is_some();
        if !hide_unauthorized_explicit {
            defaults.display.hide_unauthorized_pages =
                current.config.display.hide_unauthorized_pages;
        }
        let repo_sidebar_explicit = defaults_value
            .get("display")
            .and_then(|display| display.get("repo_sidebar"))
            .is_some();
        if !repo_sidebar_explicit {
            defaults.display.repo_sidebar = current.config.display.repo_sidebar.clone();
        }
        let repo_tabs_explicit = defaults_value
            .get("display")
            .and_then(|display| display.get("repo_tabs"))
            .is_some();
        if !repo_tabs_explicit {
            defaults.display.repo_tabs = current.config.display.repo_tabs.clone();
        }
        let runner_explicit = defaults_value.get("runner").is_some();
        if !runner_explicit {
            defaults.runner = current.config.runner.clone();
        }
        let ci_explicit = defaults_value.get("ci").is_some();
        if !ci_explicit {
            defaults.ci = current.config.ci.clone();
        }
        let activity_explicit = defaults_value.get("activity").is_some();
        if !activity_explicit {
            defaults.activity = current.config.activity.clone();
        }
        let actions_explicit = defaults_value.get("actions").is_some();
        if !actions_explicit {
            defaults.actions = current.config.actions.clone();
        }
        let mut updated = BTreeMap::from([
            (
                ROOT_CONFIG_FILE.to_string(),
                config_files::render_root_config(&RootConfigFile {
                    schema_version: current.config.schema_version,
                    gitops: defaults.gitops,
                    display: defaults.display,
                    site: current.config.site,
                    ci: defaults.ci,
                    activity: defaults.activity,
                    actions: defaults.actions,
                    runner: defaults.runner,
                })
                .map_err(GitOpsError::Config)?,
            ),
            (
                ROOT_ORG_TEMPLATE_FILE.to_string(),
                config_files::render_org_file(&current.org_template)
                    .map_err(GitOpsError::Config)?,
            ),
            (
                ROOT_REPO_DEFAULTS_FILE.to_string(),
                config_files::render_repo_defaults(&current.repo_defaults)
                    .map_err(GitOpsError::Config)?,
            ),
            (
                ROOT_ORGS_FILE.to_string(),
                config_files::render_orgs_file(&current.orgs).map_err(GitOpsError::Config)?,
            ),
        ]);
        // Preserve non-TOML documentation files if present.
        for (path, content) in &files {
            if !path.ends_with(".toml") {
                updated.insert(path.clone(), content.clone());
            }
        }
        let head = self.head_commit(&repo).await?;
        match self
            .commit_tree(
                &org,
                &repo,
                head.as_deref(),
                &updated,
                false,
                ROOT_CONFIG_MESSAGE,
                identity,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(GitOpsError::Conflict(message)) if message == "no changes to commit" => Ok(()),
            Err(error) => Err(error),
        }
    }

    async fn head_commit(&self, repo: &RepoRecord) -> Result<Option<String>, GitOpsError> {
        let (head, _) = self.load_files(repo).await?;
        Ok(head)
    }
}

fn system_identity() -> CommitIdentity {
    CommitIdentity {
        name: SYSTEM_AUTHOR.to_string(),
        email: "grit@localhost".to_string(),
    }
}

pub fn helm_identity() -> CommitIdentity {
    CommitIdentity {
        name: "helm".to_string(),
        email: "helm@localhost".to_string(),
    }
}

fn binding_spec_from_record(binding: BindingRecord) -> BindingSpec {
    BindingSpec {
        subject: binding.subject,
        action: binding.action,
        ref_pattern: binding.ref_pattern,
    }
}

fn dedup_specs(mut specs: Vec<BindingSpec>) -> Vec<BindingSpec> {
    specs.sort_by(|a, b| {
        (&a.subject, &a.action, &a.ref_pattern).cmp(&(&b.subject, &b.action, &b.ref_pattern))
    });
    specs.dedup_by(|a, b| {
        a.subject == b.subject && a.action == b.action && a.ref_pattern == b.ref_pattern
    });
    specs
}

fn check_config_from_source_stability(
    old_files: &BTreeMap<String, String>,
    new_files: &BTreeMap<String, String>,
) -> Result<(), GitOpsError> {
    for (path, content) in old_files {
        let Some(rest) = path.strip_prefix("repos/") else {
            continue;
        };
        let Some(name) = rest.strip_suffix(".toml") else {
            continue;
        };
        let repo: RepoFile = toml::from_str(content)
            .map_err(|error| GitOpsError::Config(format!("parse {path}: {error}")))?;
        let Some(source) = repo.repo.config_from.as_deref() else {
            continue;
        };
        let source_path = repo_file_path(source);
        if old_files.contains_key(&source_path) && !new_files.contains_key(&source_path) {
            return Err(GitOpsError::Config(format!(
                "repository `{source}` cannot be removed or renamed while `{name}` uses it as config_from"
            )));
        }
    }
    Ok(())
}

fn check_storage_key_stability(
    old_files: &BTreeMap<String, String>,
    new_files: &BTreeMap<String, String>,
) -> Result<(), GitOpsError> {
    let old_repos = parse_repo_files_lenient(old_files)?;
    let new_repos = parse_repo_files_lenient(new_files)?;
    for (name, old_key) in &old_repos {
        let Some(old_key) = old_key else {
            continue;
        };
        if let Some(new_key) = new_repos.get(name)
            && new_key.as_deref() != Some(old_key.as_str())
            && new_key.as_deref() != Some("")
        {
            return Err(GitOpsError::Config(format!(
                "storage_key for repository `{name}` cannot be changed"
            )));
        }
        // A repository may be renamed by moving its file while preserving storage_key.
        if !new_repos.contains_key(name) {
            let preserved = new_repos
                .values()
                .any(|key| key.as_deref() == Some(old_key.as_str()));
            if !preserved {
                return Err(GitOpsError::Config(format!(
                    "repository `{name}` cannot be removed without its storage_key"
                )));
            }
        }
    }
    Ok(())
}

fn parse_repo_files_lenient(
    files: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, Option<String>>, GitOpsError> {
    let mut repos = BTreeMap::new();
    for (path, content) in files {
        let Some(rest) = path.strip_prefix("repos/") else {
            continue;
        };
        let Some(name) = rest.strip_suffix(".toml") else {
            continue;
        };
        let value: RepoFile = toml::from_str(content)
            .map_err(|error| GitOpsError::Config(format!("parse {path}: {error}")))?;
        repos.insert(name.to_string(), value.repo.storage_key);
    }
    Ok(repos)
}

pub fn actions_for_binding(record: &BindingRecord) -> Option<Action> {
    record.action.parse().ok()
}
