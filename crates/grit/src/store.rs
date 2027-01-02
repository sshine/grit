use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;

use crate::config_files::ActionPolicySettings;
use crate::model::{
    Action, AuditEvent, BindingRecord, LanguageStat, OrgRecord, ReleaseAssetRecord, ReleaseAuthor,
    ReleaseRecord, RepoRecord, SubjectRef, VisibilityPreset,
};
use crate::policy::visibility_bindings;
use crate::rules::RuleSpec;
use std::str::FromStr;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid: {0}")]
    Invalid(String),
}

pub struct Store {
    connection: Mutex<Connection>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileSummary {
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub preferred_username: Option<String>,
    pub avatar_key: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ProfileRecord {
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub preferred_username: Option<String>,
    pub picture_url: Option<String>,
    pub avatar_bytes: Option<Vec<u8>>,
    pub avatar_content_type: Option<String>,
    pub avatar_key: Option<String>,
    pub fetched_at: i64,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| StoreError::Invalid(format!("create database dir: {error}")))?;
        }
        let connection = Connection::open(path)?;
        let _ = connection.pragma_update(None, "journal_mode", "WAL");
        let _ = connection.pragma_update(None, "busy_timeout", 5000);
        let store = Self {
            connection: Mutex::new(connection),
        };
        store.init()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let connection = Connection::open_in_memory()?;
        let store = Self {
            connection: Mutex::new(connection),
        };
        store.init()?;
        Ok(store)
    }

    fn init(&self) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute_batch(
            "
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS orgs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS repos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                org_id INTEGER NOT NULL REFERENCES orgs(id),
                name TEXT NOT NULL,
                storage_key TEXT NOT NULL UNIQUE,
                visibility_preset TEXT NOT NULL DEFAULT 'private',
                default_branch TEXT NOT NULL DEFAULT 'refs/heads/main',
                description TEXT NOT NULL DEFAULT '',
                archived INTEGER NOT NULL DEFAULT 0,
                immutable_releases INTEGER NOT NULL DEFAULT 0,
                rules_json TEXT NOT NULL DEFAULT '[]',
                workflow_source TEXT NOT NULL DEFAULT 'grit',
                workflow_source_override TEXT,
                workflow_count INTEGER,
                action_policy TEXT,
                action_policy_override TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(org_id, name)
            );
            CREATE TABLE IF NOT EXISTS repo_redirects (
                org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (org_id, name)
            );
            CREATE INDEX IF NOT EXISTS repo_redirects_repo_id
                ON repo_redirects(repo_id);
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS repo_languages (
                repo_id INTEGER PRIMARY KEY REFERENCES repos(id) ON DELETE CASCADE,
                commit_id TEXT NOT NULL,
                languages_json TEXT NOT NULL,
                computed_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS bindings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                org_id INTEGER NOT NULL REFERENCES orgs(id),
                repo_id INTEGER REFERENCES repos(id) ON DELETE CASCADE,
                subject TEXT NOT NULL,
                action TEXT NOT NULL,
                ref_pattern TEXT,
                origin TEXT NOT NULL DEFAULT 'manual',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE UNIQUE INDEX IF NOT EXISTS bindings_unique
                ON bindings(org_id, COALESCE(repo_id, 0), subject, action, COALESCE(ref_pattern, ''), origin);
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                issuer TEXT NOT NULL,
                subject TEXT NOT NULL,
                client_id TEXT,
                scopes TEXT NOT NULL,
                jti TEXT,
                delegator TEXT,
                resource TEXT NOT NULL,
                action TEXT NOT NULL,
                refname TEXT,
                decision INTEGER NOT NULL,
                reason TEXT
            );
            CREATE TABLE IF NOT EXISTS oidc_profiles (
                issuer TEXT NOT NULL,
                subject TEXT NOT NULL,
                display_name TEXT,
                email TEXT,
                preferred_username TEXT,
                picture_url TEXT,
                avatar_bytes BLOB,
                avatar_content_type TEXT,
                avatar_key TEXT,
                fetched_at INTEGER NOT NULL,
                PRIMARY KEY (issuer, subject)
            );
            CREATE INDEX IF NOT EXISTS oidc_profiles_avatar_key
                ON oidc_profiles(avatar_key);
            CREATE TABLE IF NOT EXISTS releases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
                tag_name TEXT NOT NULL,
                title TEXT NOT NULL DEFAULT '',
                body TEXT NOT NULL DEFAULT '',
                draft INTEGER NOT NULL DEFAULT 0,
                prerelease INTEGER NOT NULL DEFAULT 0,
                target_commitish TEXT NOT NULL DEFAULT '',
                author_subject TEXT NOT NULL,
                author_name TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                published_at INTEGER,
                updated_at INTEGER NOT NULL,
                UNIQUE(repo_id, tag_name)
            );
            CREATE INDEX IF NOT EXISTS releases_repo_id
                ON releases(repo_id);
            CREATE TABLE IF NOT EXISTS release_assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                label TEXT NOT NULL DEFAULT '',
                content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                storage_name TEXT NOT NULL UNIQUE,
                download_count INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                UNIQUE(release_id, name)
            );
            CREATE INDEX IF NOT EXISTS release_assets_release_id
                ON release_assets(release_id);
            CREATE TABLE IF NOT EXISTS workflow_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
                run_number INTEGER NOT NULL,
                workflow_path TEXT NOT NULL,
                workflow_name TEXT NOT NULL,
                title TEXT NOT NULL DEFAULT '',
                event TEXT NOT NULL,
                ref_name TEXT NOT NULL,
                ref_short TEXT NOT NULL,
                commit_sha TEXT NOT NULL,
                actor_subject TEXT NOT NULL,
                actor_name TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                started_at INTEGER,
                finished_at INTEGER,
                cancel_requested INTEGER NOT NULL DEFAULT 0,
                trace_id TEXT NOT NULL,
                UNIQUE(repo_id, run_number)
            );
            CREATE INDEX IF NOT EXISTS workflow_runs_repo_id
                ON workflow_runs(repo_id);
            CREATE TABLE IF NOT EXISTS workflow_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL REFERENCES workflow_runs(id) ON DELETE CASCADE,
                job_key TEXT NOT NULL,
                name TEXT NOT NULL,
                status TEXT NOT NULL,
                runs_on_json TEXT NOT NULL,
                needs_json TEXT NOT NULL,
                spec_json TEXT NOT NULL,
                capabilities_json TEXT NOT NULL,
                matrix_json TEXT,
                runner_id TEXT,
                k8s_job_name TEXT,
                token_jti TEXT,
                queued_at INTEGER NOT NULL,
                started_at INTEGER,
                finished_at INTEGER,
                exit_code INTEGER,
                cancel_requested INTEGER NOT NULL DEFAULT 0,
                UNIQUE(run_id, job_key)
            );
            CREATE INDEX IF NOT EXISTS workflow_jobs_run_id
                ON workflow_jobs(run_id);
            CREATE INDEX IF NOT EXISTS workflow_jobs_status
                ON workflow_jobs(status);
            CREATE TABLE IF NOT EXISTS workflow_steps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id INTEGER NOT NULL REFERENCES workflow_jobs(id) ON DELETE CASCADE,
                step_index INTEGER NOT NULL,
                name TEXT NOT NULL,
                status TEXT NOT NULL,
                started_at INTEGER,
                finished_at INTEGER,
                exit_code INTEGER,
                UNIQUE(job_id, step_index)
            );
            CREATE TABLE IF NOT EXISTS workflow_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id INTEGER NOT NULL REFERENCES workflow_jobs(id) ON DELETE CASCADE,
                step_index INTEGER,
                stream TEXT NOT NULL,
                line TEXT NOT NULL,
                ts INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS workflow_logs_job_id
                ON workflow_logs(job_id);
            CREATE TABLE IF NOT EXISTS cache_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
                scope TEXT NOT NULL,
                key TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                storage_name TEXT NOT NULL UNIQUE,
                created_at INTEGER NOT NULL,
                accessed_at INTEGER NOT NULL,
                accessed_count INTEGER NOT NULL DEFAULT 0,
                UNIQUE(repo_id, scope, key)
            );
            CREATE INDEX IF NOT EXISTS cache_entries_repo_scope
                ON cache_entries(repo_id, scope);
            CREATE TABLE IF NOT EXISTS workflow_artifacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL REFERENCES workflow_runs(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                storage_name TEXT NOT NULL UNIQUE,
                created_at INTEGER NOT NULL,
                UNIQUE(run_id, name)
            );
            CREATE INDEX IF NOT EXISTS workflow_artifacts_run
                ON workflow_artifacts(run_id);
            CREATE TABLE IF NOT EXISTS repo_commits (
                repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
                commit_id TEXT NOT NULL,
                committed_at INTEGER NOT NULL,
                author_name TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (repo_id, commit_id)
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS repo_commits_repo_time
                ON repo_commits(repo_id, committed_at);
            CREATE TABLE IF NOT EXISTS repo_activity_daily (
                repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
                day INTEGER NOT NULL,
                commits INTEGER NOT NULL,
                PRIMARY KEY (repo_id, day)
            ) WITHOUT ROWID;
            ",
        )?;
        ensure_column(
            &connection,
            "orgs",
            "description",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        ensure_column(
            &connection,
            "repos",
            "archived",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            &connection,
            "repos",
            "description",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        ensure_column(
            &connection,
            "repos",
            "immutable_releases",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(
            &connection,
            "repos",
            "rules_json",
            "TEXT NOT NULL DEFAULT '[]'",
        )?;
        ensure_column(
            &connection,
            "repos",
            "workflow_source",
            "TEXT NOT NULL DEFAULT 'grit'",
        )?;
        ensure_column(&connection, "repos", "workflow_source_override", "TEXT")?;
        ensure_column(&connection, "repos", "workflow_count", "INTEGER")?;
        ensure_column(&connection, "repos", "action_policy", "TEXT")?;
        ensure_column(&connection, "repos", "action_policy_override", "TEXT")?;
        ensure_column(&connection, "repos", "last_pushed_at", "INTEGER")?;
        ensure_column(&connection, "repos", "activity_synced_at", "INTEGER")?;
        ensure_column(
            &connection,
            "repos",
            "activity_contributors_synced_at",
            "INTEGER",
        )?;
        ensure_column(
            &connection,
            "repo_commits",
            "author_name",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        Ok(())
    }

    pub fn setting_bool(&self, key: &str, default: bool) -> Result<bool, StoreError> {
        let connection = self.lock()?;
        let value: Option<String> = connection
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(match value.as_deref() {
            Some("true") => true,
            Some("false") => false,
            _ => default,
        })
    }

    pub fn set_setting_bool(&self, key: &str, value: bool) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "INSERT INTO settings(key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, if value { "true" } else { "false" }],
        )?;
        Ok(())
    }

    pub fn setting_string(&self, key: &str, default: &str) -> Result<String, StoreError> {
        let connection = self.lock()?;
        let value: Option<String> = connection
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value.unwrap_or_else(|| default.to_string()))
    }

    pub fn set_setting_string(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "INSERT INTO settings(key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn find_profile(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<ProfileRecord>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT display_name, email, preferred_username, picture_url,
                        avatar_bytes, avatar_content_type, avatar_key, fetched_at
                 FROM oidc_profiles WHERE issuer = ?1 AND subject = ?2",
                params![issuer, subject],
                |row| {
                    Ok(ProfileRecord {
                        display_name: row.get(0)?,
                        email: row.get(1)?,
                        preferred_username: row.get(2)?,
                        picture_url: row.get(3)?,
                        avatar_bytes: row.get(4)?,
                        avatar_content_type: row.get(5)?,
                        avatar_key: row.get(6)?,
                        fetched_at: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Look up the newest cached OIDC profile metadata for a subject, across
    /// issuers, for display in bindings and other app-wide subject lists.
    pub fn find_profile_summary_by_subject(
        &self,
        subject: &str,
    ) -> Result<Option<ProfileSummary>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT display_name, email, preferred_username, avatar_key
                 FROM oidc_profiles
                 WHERE subject = ?1
                 ORDER BY fetched_at DESC LIMIT 1",
                params![subject],
                |row| {
                    Ok(ProfileSummary {
                        display_name: normalize_profile_text(row.get(0)?),
                        email: normalize_profile_text(row.get(1)?),
                        preferred_username: normalize_profile_text(row.get(2)?),
                        avatar_key: normalize_profile_text(row.get(3)?),
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn find_profile_by_email(&self, email: &str) -> Result<Option<ProfileRecord>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT display_name, email, preferred_username, picture_url,
                        avatar_bytes, avatar_content_type, avatar_key, fetched_at
                 FROM oidc_profiles
                 WHERE lower(email) = lower(?1)
                   AND display_name IS NOT NULL
                   AND trim(display_name) != ''
                 ORDER BY fetched_at DESC LIMIT 1",
                params![email],
                |row| {
                    Ok(ProfileRecord {
                        display_name: row.get(0)?,
                        email: row.get(1)?,
                        preferred_username: row.get(2)?,
                        picture_url: row.get(3)?,
                        avatar_bytes: row.get(4)?,
                        avatar_content_type: row.get(5)?,
                        avatar_key: row.get(6)?,
                        fetched_at: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn upsert_profile(
        &self,
        issuer: &str,
        subject: &str,
        profile: &ProfileRecord,
    ) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "INSERT INTO oidc_profiles(
                issuer, subject, display_name, email, preferred_username, picture_url,
                avatar_bytes, avatar_content_type, avatar_key, fetched_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(issuer, subject) DO UPDATE SET
                display_name = excluded.display_name,
                email = excluded.email,
                preferred_username = excluded.preferred_username,
                picture_url = excluded.picture_url,
                avatar_bytes = excluded.avatar_bytes,
                avatar_content_type = excluded.avatar_content_type,
                avatar_key = excluded.avatar_key,
                fetched_at = excluded.fetched_at",
            params![
                issuer,
                subject,
                profile.display_name.as_deref(),
                profile.email.as_deref(),
                profile.preferred_username.as_deref(),
                profile.picture_url.as_deref(),
                profile.avatar_bytes.as_deref(),
                profile.avatar_content_type.as_deref(),
                profile.avatar_key.as_deref(),
                profile.fetched_at,
            ],
        )?;
        Ok(())
    }

    pub fn find_profile_avatar(
        &self,
        avatar_key: &str,
    ) -> Result<Option<(Vec<u8>, String)>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT avatar_bytes, avatar_content_type
                 FROM oidc_profiles WHERE avatar_key = ?1 LIMIT 1",
                params![avatar_key],
                |row| {
                    let bytes: Option<Vec<u8>> = row.get(0)?;
                    let content_type: Option<String> = row.get(1)?;
                    match (bytes, content_type) {
                        (Some(bytes), Some(content_type)) => Ok(Some((bytes, content_type))),
                        _ => Ok(None),
                    }
                },
            )
            .optional()
            .map(Option::flatten)
            .map_err(StoreError::from)
    }

    pub(crate) fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        self.connection
            .lock()
            .map_err(|_| StoreError::Invalid("database lock poisoned".to_string()))
    }

    pub fn ensure_org(&self, name: &str) -> Result<OrgRecord, StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "INSERT OR IGNORE INTO orgs(name) VALUES (?1)",
            params![name],
        )?;
        let record = connection.query_row(
            "SELECT id, name, description FROM orgs WHERE name = ?1",
            params![name],
            map_org,
        )?;
        Ok(record)
    }

    pub fn find_org(&self, name: &str) -> Result<Option<OrgRecord>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT id, name, description FROM orgs WHERE name = ?1",
                params![name],
                map_org,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn list_orgs(&self) -> Result<Vec<OrgRecord>, StoreError> {
        let connection = self.lock()?;
        let mut statement =
            connection.prepare("SELECT id, name, description FROM orgs ORDER BY name")?;
        let rows = statement.query_map([], map_org)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn set_org_description(&self, org_id: i64, description: &str) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "UPDATE orgs SET description = ?1 WHERE id = ?2",
            params![description, org_id],
        )?;
        Ok(())
    }

    pub fn delete_org(&self, org_id: i64) -> Result<bool, StoreError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "DELETE FROM repo_redirects
             WHERE org_id = ?1 OR repo_id IN (SELECT id FROM repos WHERE org_id = ?1)",
            params![org_id],
        )?;
        transaction.execute("DELETE FROM bindings WHERE org_id = ?1", params![org_id])?;
        transaction.execute("DELETE FROM repos WHERE org_id = ?1", params![org_id])?;
        let deleted = transaction.execute("DELETE FROM orgs WHERE id = ?1", params![org_id])?;
        transaction.commit()?;
        Ok(deleted > 0)
    }

    pub fn rename_org(&self, org_id: i64, new_name: &str) -> Result<OrgRecord, StoreError> {
        let connection = self.lock()?;
        match connection.execute(
            "UPDATE orgs SET name = ?1 WHERE id = ?2",
            params![new_name, org_id],
        ) {
            Ok(0) => {
                return Err(StoreError::NotFound(format!("organisation id {org_id}")));
            }
            Ok(_) => {}
            Err(error) => {
                return Err(match error {
                    rusqlite::Error::SqliteFailure(_, Some(message))
                        if message.contains("UNIQUE") =>
                    {
                        StoreError::Conflict(format!("organisation `{new_name}` already exists"))
                    }
                    other => StoreError::Db(other),
                });
            }
        }
        let record = connection.query_row(
            "SELECT id, name, description FROM orgs WHERE id = ?1",
            params![org_id],
            map_org,
        )?;
        Ok(record)
    }

    pub fn create_repo(
        &self,
        org: &OrgRecord,
        name: &str,
        storage_key: &str,
        default_branch: &str,
        visibility: &VisibilityPreset,
    ) -> Result<RepoRecord, StoreError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        let inserted = transaction.execute(
            "INSERT INTO repos(org_id, name, storage_key, visibility_preset, default_branch)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                org.id,
                name,
                storage_key,
                visibility.as_str(),
                default_branch
            ],
        );
        if let Err(error) = inserted {
            return Err(match error {
                rusqlite::Error::SqliteFailure(_, Some(message)) if message.contains("UNIQUE") => {
                    StoreError::Conflict(format!(
                        "repository `{}/{}` already exists",
                        org.name, name
                    ))
                }
                other => StoreError::Db(other),
            });
        }
        let repo_id = transaction.last_insert_rowid();
        transaction.execute(
            "DELETE FROM repo_redirects WHERE org_id = ?1 AND name = ?2",
            params![org.id, name],
        )?;
        apply_preset_bindings(&transaction, org.id, repo_id, visibility)?;
        transaction.commit()?;
        let record = RepoRecord {
            id: repo_id,
            org_id: org.id,
            org: org.name.clone(),
            name: name.to_string(),
            description: String::new(),
            storage_key: storage_key.to_string(),
            visibility: visibility.as_str().to_string(),
            default_branch: default_branch.to_string(),
            hidden: name.starts_with('_'),
            archived: false,
            immutable_releases: false,
            last_pushed_at: None,
            rules: Vec::new(),
        };
        Ok(record)
    }

    pub fn find_repo(
        &self,
        org_name: &str,
        repo_name: &str,
    ) -> Result<Option<RepoRecord>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT r.id, r.org_id, o.name, r.name, r.storage_key, r.visibility_preset, r.default_branch, r.archived, r.description, r.immutable_releases, r.rules_json, r.last_pushed_at
                 FROM repos r JOIN orgs o ON o.id = r.org_id
                 WHERE o.name = ?1 AND r.name = ?2",
                params![org_name, repo_name],
                map_repo,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn find_repo_by_key(&self, storage_key: &str) -> Result<Option<RepoRecord>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT r.id, r.org_id, o.name, r.name, r.storage_key, r.visibility_preset, r.default_branch, r.archived, r.description, r.immutable_releases, r.rules_json, r.last_pushed_at
                 FROM repos r JOIN orgs o ON o.id = r.org_id
                 WHERE r.storage_key = ?1",
                params![storage_key],
                map_repo,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn find_repo_by_id(&self, repo_id: i64) -> Result<Option<RepoRecord>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT r.id, r.org_id, o.name, r.name, r.storage_key, r.visibility_preset, r.default_branch, r.archived, r.description, r.immutable_releases, r.rules_json, r.last_pushed_at
                 FROM repos r JOIN orgs o ON o.id = r.org_id
                 WHERE r.id = ?1",
                params![repo_id],
                map_repo,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Find the repository currently living at `org_name/repo_name` through a
    /// repository-transfer redirect (the old path recorded when a repository
    /// moved out of an organisation). A live repository at the same path takes
    /// precedence because callers check `find_repo` first; creating a repository
    /// also removes the redirect explicitly.
    pub fn find_repo_redirect(
        &self,
        org_name: &str,
        repo_name: &str,
    ) -> Result<Option<RepoRecord>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT r.id, r.org_id, o.name, r.name, r.storage_key, r.visibility_preset, r.default_branch, r.archived, r.description, r.immutable_releases, r.rules_json, r.last_pushed_at
                 FROM repo_redirects d
                 JOIN orgs source_org ON source_org.id = d.org_id
                 JOIN repos r ON r.id = d.repo_id
                 JOIN orgs o ON o.id = r.org_id
                 WHERE source_org.name = ?1 AND d.name = ?2",
                params![org_name, repo_name],
                map_repo,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn list_repos(&self, org_id: i64) -> Result<Vec<RepoRecord>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT r.id, r.org_id, o.name, r.name, r.storage_key, r.visibility_preset, r.default_branch, r.archived, r.description, r.immutable_releases, r.rules_json, r.last_pushed_at
             FROM repos r JOIN orgs o ON o.id = r.org_id
             WHERE r.org_id = ?1 ORDER BY r.name",
        )?;
        let rows = statement.query_map(params![org_id], map_repo)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn rename_repo(&self, repo_id: i64, name: &str) -> Result<RepoRecord, StoreError> {
        let connection = self.lock()?;
        match connection.execute(
            "UPDATE repos SET name = ?1 WHERE id = ?2",
            params![name, repo_id],
        ) {
            Ok(_) => {}
            Err(error) => {
                return Err(match error {
                    rusqlite::Error::SqliteFailure(_, Some(message))
                        if message.contains("UNIQUE") =>
                    {
                        StoreError::Conflict(format!(
                            "repository `{name}` already exists in this org"
                        ))
                    }
                    other => StoreError::Db(other),
                });
            }
        }
        connection.execute(
            "DELETE FROM repo_redirects
             WHERE name = ?1
               AND org_id = (SELECT org_id FROM repos WHERE id = ?2)",
            params![name, repo_id],
        )?;
        drop(connection);
        self.find_repo_by_id(repo_id)?
            .ok_or_else(|| StoreError::NotFound(format!("repository id {repo_id}")))
    }

    /// Move a repository and its repository-scoped bindings to another
    /// organisation while keeping the repository id, storage key and all
    /// repository-owned rows (history, releases, rules, caches) intact.
    /// Organisation-scoped bindings stay with their organisations.
    pub fn transfer_repo(
        &self,
        source_org_id: i64,
        target_org_id: i64,
        repo_id: i64,
    ) -> Result<RepoRecord, StoreError> {
        if source_org_id == target_org_id {
            return Err(StoreError::Invalid(
                "source and target organisations must differ".to_string(),
            ));
        }
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        let current: Option<(i64, String)> = transaction
            .query_row(
                "SELECT org_id, name FROM repos WHERE id = ?1",
                params![repo_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((current_org_id, name)) = current else {
            return Err(StoreError::NotFound(format!("repository id {repo_id}")));
        };
        if current_org_id != source_org_id {
            return Err(StoreError::NotFound(format!(
                "repository id {repo_id} in organisation id {source_org_id}"
            )));
        }
        let conflict: Option<i64> = transaction
            .query_row(
                "SELECT id FROM repos WHERE org_id = ?1 AND name = ?2",
                params![target_org_id, name],
                |row| row.get(0),
            )
            .optional()?;
        if conflict.is_some() {
            return Err(StoreError::Conflict(format!(
                "repository `{name}` already exists in the target organisation"
            )));
        }
        match transaction.execute(
            "UPDATE repos SET org_id = ?1 WHERE id = ?2 AND org_id = ?3",
            params![target_org_id, repo_id, source_org_id],
        ) {
            Ok(0) => {
                return Err(StoreError::NotFound(format!(
                    "repository id {repo_id} in organisation id {source_org_id}"
                )));
            }
            Ok(_) => {}
            Err(error) => {
                return Err(match error {
                    rusqlite::Error::SqliteFailure(_, Some(message))
                        if message.contains("UNIQUE") =>
                    {
                        StoreError::Conflict(format!(
                            "repository `{name}` already exists in the target organisation"
                        ))
                    }
                    other => StoreError::Db(other),
                });
            }
        }
        if let Err(error) = transaction.execute(
            "UPDATE bindings SET org_id = ?1 WHERE org_id = ?2 AND repo_id = ?3",
            params![target_org_id, source_org_id, repo_id],
        ) {
            return Err(match error {
                rusqlite::Error::SqliteFailure(_, Some(message)) if message.contains("UNIQUE") => {
                    StoreError::Conflict(format!(
                        "repository `{name}` has a binding that conflicts in the target organisation"
                    ))
                }
                other => StoreError::Db(other),
            });
        }
        // The repository now occupies the target path, which may have been an
        // old redirect from an earlier transfer. Its former path redirects to
        // its new current location until a new repository reuses that path.
        transaction.execute(
            "DELETE FROM repo_redirects WHERE org_id = ?1 AND name = ?2",
            params![target_org_id, name],
        )?;
        transaction.execute(
            "INSERT INTO repo_redirects(org_id, name, repo_id)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(org_id, name) DO UPDATE SET repo_id = excluded.repo_id",
            params![source_org_id, name, repo_id],
        )?;
        transaction.commit()?;
        drop(connection);
        self.find_repo_by_id(repo_id)?
            .ok_or_else(|| StoreError::NotFound(format!("repository id {repo_id}")))
    }

    pub fn set_default_branch(&self, repo_id: i64, default_branch: &str) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "UPDATE repos SET default_branch = ?1 WHERE id = ?2",
            params![default_branch, repo_id],
        )?;
        Ok(())
    }

    pub fn set_repo_archived(&self, repo_id: i64, archived: bool) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "UPDATE repos SET archived = ?1 WHERE id = ?2",
            params![i64::from(archived), repo_id],
        )?;
        Ok(())
    }

    pub fn set_repo_description(&self, repo_id: i64, description: &str) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "UPDATE repos SET description = ?1 WHERE id = ?2",
            params![description, repo_id],
        )?;
        Ok(())
    }

    pub fn repo_workflow_source(&self, repo_id: i64) -> Result<String, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT workflow_source FROM repos WHERE id = ?1",
                params![repo_id],
                |row| row.get(0),
            )
            .map_err(StoreError::from)
    }

    pub fn repo_workflow_count(&self, repo_id: i64) -> Result<Option<i64>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT workflow_count FROM repos WHERE id = ?1",
                params![repo_id],
                |row| row.get(0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(StoreError::from)
    }

    pub fn set_repo_workflow_count(
        &self,
        repo_id: i64,
        count: Option<i64>,
    ) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "UPDATE repos SET workflow_count = ?1 WHERE id = ?2",
            params![count, repo_id],
        )?;
        Ok(())
    }

    /// Store the repository's workflow source override and effective source.
    /// Changing the effective source invalidates the cached workflow count.
    pub fn set_repo_workflow_config(
        &self,
        repo_id: i64,
        override_source: Option<&str>,
        effective_source: &str,
    ) -> Result<(), StoreError> {
        let connection = self.lock()?;
        let previous: Option<(String, Option<String>)> = connection
            .query_row(
                "SELECT workflow_source, workflow_source_override FROM repos WHERE id = ?1",
                params![repo_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let source_changed = previous
            .as_ref()
            .is_none_or(|(source, _)| source != effective_source);
        let override_changed = previous.as_ref().and_then(|(_, existing)| existing.clone())
            != override_source.map(str::to_string);
        connection.execute(
            "UPDATE repos SET workflow_source = ?1, workflow_source_override = ?2, \
             workflow_count = CASE WHEN ?3 THEN NULL ELSE workflow_count END WHERE id = ?4",
            params![
                effective_source,
                override_source,
                i64::from(source_changed || override_changed),
                repo_id
            ],
        )?;
        Ok(())
    }

    /// Apply a root-config workflow source default to repositories without an
    /// organisation or repository override, invalidating counts when it changes.
    pub fn set_default_workflow_source(&self, source: &str) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "UPDATE repos SET workflow_count = CASE WHEN workflow_source = ?1 THEN workflow_count ELSE NULL END, \
             workflow_source = ?1 WHERE workflow_source_override IS NULL",
            params![source],
        )?;
        Ok(())
    }

    pub fn repo_action_policy(
        &self,
        repo_id: i64,
    ) -> Result<Option<ActionPolicySettings>, StoreError> {
        let connection = self.lock()?;
        let raw: Option<String> = connection
            .query_row(
                "SELECT action_policy FROM repos WHERE id = ?1",
                params![repo_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        Ok(raw.and_then(|raw| serde_json::from_str(&raw).ok()))
    }

    /// Store a repository's projected action policy and the narrower-scope
    /// override (if any) that produced it.
    pub fn set_repo_action_policy(
        &self,
        repo_id: i64,
        override_policy: Option<&ActionPolicySettings>,
        effective: &ActionPolicySettings,
    ) -> Result<(), StoreError> {
        let effective = serde_json::to_string(effective)
            .map_err(|error| StoreError::Invalid(format!("encode action policy: {error}")))?;
        let override_json = override_policy
            .map(serde_json::to_string)
            .transpose()
            .map_err(|error| StoreError::Invalid(format!("encode action policy: {error}")))?;
        let connection = self.lock()?;
        connection.execute(
            "UPDATE repos SET action_policy = ?1, action_policy_override = ?2 WHERE id = ?3",
            params![effective, override_json, repo_id],
        )?;
        Ok(())
    }

    /// Recompute effective action policies after a root policy change,
    /// preserving every organisation/repository override.
    pub fn refresh_default_action_policies(
        &self,
        root: &ActionPolicySettings,
    ) -> Result<(), StoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare("SELECT id, action_policy_override FROM repos")?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (repo_id, override_json) in rows {
            let override_policy = override_json
                .as_deref()
                .and_then(|raw| serde_json::from_str::<ActionPolicySettings>(raw).ok());
            let effective = root.resolve_with(override_policy.as_ref());
            let encoded = serde_json::to_string(&effective)
                .map_err(|error| StoreError::Invalid(format!("encode action policy: {error}")))?;
            connection.execute(
                "UPDATE repos SET action_policy = ?1 WHERE id = ?2",
                params![encoded, repo_id],
            )?;
        }
        Ok(())
    }

    pub fn set_repo_immutable_releases(
        &self,
        repo_id: i64,
        immutable_releases: bool,
    ) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "UPDATE repos SET immutable_releases = ?1 WHERE id = ?2",
            params![i64::from(immutable_releases), repo_id],
        )?;
        Ok(())
    }

    pub fn set_repo_rules(&self, repo_id: i64, rules: &[RuleSpec]) -> Result<(), StoreError> {
        let encoded = serde_json::to_string(rules)
            .map_err(|error| StoreError::Invalid(format!("encode rules: {error}")))?;
        let connection = self.lock()?;
        connection.execute(
            "UPDATE repos SET rules_json = ?1 WHERE id = ?2",
            params![encoded, repo_id],
        )?;
        Ok(())
    }

    /// Replace the configuration-managed bindings for an org or repository
    /// scope. Preset bindings remain owned by the visibility preset.
    pub fn replace_config_bindings(
        &self,
        org_id: i64,
        repo_id: Option<i64>,
        bindings: &[(String, Action, Option<String>)],
    ) -> Result<(), StoreError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        match repo_id {
            Some(repo_id) => {
                transaction.execute(
                    "DELETE FROM bindings
                     WHERE org_id = ?1 AND repo_id = ?2 AND origin NOT LIKE 'preset:%'",
                    params![org_id, repo_id],
                )?;
            }
            None => {
                transaction.execute(
                    "DELETE FROM bindings
                     WHERE org_id = ?1 AND repo_id IS NULL AND origin NOT LIKE 'preset:%'",
                    params![org_id],
                )?;
            }
        }
        for (subject, action, ref_pattern) in bindings {
            if action.is_ref_scoped() {
                // Validated by the caller.
            } else if ref_pattern.is_some() {
                return Err(StoreError::Invalid(format!(
                    "action `{action}` is not ref-scoped"
                )));
            }
            transaction.execute(
                "INSERT OR IGNORE INTO bindings(org_id, repo_id, subject, action, ref_pattern, origin)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'config')",
                params![org_id, repo_id, subject, action.as_str(), ref_pattern],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn visibility_preset_current(
        &self,
        org_id: i64,
        repo_id: i64,
        preset: &VisibilityPreset,
    ) -> Result<bool, StoreError> {
        let connection = self.lock()?;
        let preset_count: i64 = connection.query_row(
            "SELECT COUNT(*) FROM bindings
             WHERE org_id = ?1 AND repo_id = ?2 AND origin LIKE 'preset:%'",
            params![org_id, repo_id],
            |row| row.get(0),
        )?;
        let wanted = visibility_bindings(preset);
        if preset_count as usize != wanted.len() {
            return Ok(false);
        }
        let origin = format!("preset:{}", preset.as_str());
        let mut statement = connection.prepare(
            "SELECT subject, action, ref_pattern FROM bindings
             WHERE org_id = ?1 AND repo_id = ?2 AND origin = ?3",
        )?;
        let existing = statement
            .query_map(params![org_id, repo_id, origin], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(wanted.iter().all(|(subject, action)| {
            existing
                .iter()
                .any(|(existing_subject, existing_action, pattern)| {
                    existing_subject == subject
                        && existing_action == action.as_str()
                        && pattern.is_none()
                })
        }))
    }

    pub fn set_visibility(
        &self,
        org_id: i64,
        repo_id: i64,
        preset: &VisibilityPreset,
    ) -> Result<RepoRecord, StoreError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "UPDATE repos SET visibility_preset = ?1 WHERE id = ?2 AND org_id = ?3",
            params![preset.as_str(), repo_id, org_id],
        )?;
        transaction.execute(
            "DELETE FROM bindings WHERE org_id = ?1 AND repo_id = ?2 AND origin LIKE 'preset:%'",
            params![org_id, repo_id],
        )?;
        apply_preset_bindings(&transaction, org_id, repo_id, preset)?;
        transaction.commit()?;
        drop(connection);
        self.find_repo_by_id(repo_id)?
            .ok_or_else(|| StoreError::NotFound(format!("repository id {repo_id}")))
    }

    /// Return the latest cached language distribution for `repo_id`, together
    /// with the commit id it was computed for.
    pub fn latest_repo_languages(
        &self,
        repo_id: i64,
    ) -> Result<Option<(String, Vec<LanguageStat>)>, StoreError> {
        let connection = self.lock()?;
        let cached: Option<(String, String)> = connection
            .query_row(
                "SELECT commit_id, languages_json FROM repo_languages WHERE repo_id = ?1",
                params![repo_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match cached {
            Some((commit_id, json)) => serde_json::from_str(&json)
                .map(|languages| Some((commit_id, languages)))
                .map_err(|error| StoreError::Invalid(format!("decode cached languages: {error}"))),
            None => Ok(None),
        }
    }

    /// Replace the cached language distribution for `repo_id`.
    pub fn set_repo_languages(
        &self,
        repo_id: i64,
        commit_id: &str,
        languages: &[LanguageStat],
    ) -> Result<(), StoreError> {
        let json = serde_json::to_string(languages)
            .map_err(|error| StoreError::Invalid(format!("encode languages: {error}")))?;
        let connection = self.lock()?;
        connection.execute(
            "INSERT INTO repo_languages(repo_id, commit_id, languages_json, computed_at)
             VALUES (?1, ?2, ?3, unixepoch())
             ON CONFLICT(repo_id) DO UPDATE SET
                commit_id = excluded.commit_id,
                languages_json = excluded.languages_json,
                computed_at = excluded.computed_at",
            params![repo_id, commit_id, json],
        )?;
        Ok(())
    }

    pub fn repo_activity_synced_at(&self, repo_id: i64) -> Result<Option<i64>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT activity_synced_at FROM repos WHERE id = ?1",
                params![repo_id],
                |row| row.get(0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(StoreError::from)
    }

    pub fn repo_activity_contributors_synced_at(
        &self,
        repo_id: i64,
    ) -> Result<Option<i64>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT activity_contributors_synced_at FROM repos WHERE id = ?1",
                params![repo_id],
                |row| row.get(0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(StoreError::from)
    }

    pub fn repo_commit_ids(&self, repo_id: i64) -> Result<HashSet<String>, StoreError> {
        let connection = self.lock()?;
        let mut statement =
            connection.prepare("SELECT commit_id FROM repo_commits WHERE repo_id = ?1")?;
        let rows = statement.query_map(params![repo_id], |row| row.get(0))?;
        rows.collect::<Result<HashSet<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn set_repo_last_pushed(&self, repo_id: i64, timestamp: i64) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "UPDATE repos SET last_pushed_at = CASE
                WHEN last_pushed_at IS NULL OR last_pushed_at < ?1 THEN ?1
                ELSE last_pushed_at END
             WHERE id = ?2",
            params![timestamp, repo_id],
        )?;
        Ok(())
    }

    fn write_activity_rows(
        transaction: &rusqlite::Transaction<'_>,
        repo_id: i64,
        commits: &[(String, i64, String)],
        replace: bool,
    ) -> Result<(), StoreError> {
        if replace {
            transaction.execute(
                "DELETE FROM repo_commits WHERE repo_id = ?1",
                params![repo_id],
            )?;
            transaction.execute(
                "DELETE FROM repo_activity_daily WHERE repo_id = ?1",
                params![repo_id],
            )?;
        }
        let mut daily = BTreeMap::<i64, i64>::new();
        {
            let mut insert_commit = transaction.prepare(
                "INSERT OR IGNORE INTO repo_commits(repo_id, commit_id, committed_at, author_name)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (commit_id, committed_at, author_name) in commits {
                let inserted = insert_commit.execute(params![
                    repo_id,
                    commit_id,
                    committed_at,
                    author_name
                ])?;
                if inserted > 0 {
                    *daily.entry(committed_at.div_euclid(86_400)).or_default() += 1;
                }
            }
        }
        {
            let mut insert_day = if replace {
                transaction.prepare(
                    "INSERT INTO repo_activity_daily(repo_id, day, commits) VALUES (?1, ?2, ?3)
                     ON CONFLICT(repo_id, day) DO UPDATE SET commits = excluded.commits",
                )?
            } else {
                transaction.prepare(
                    "INSERT INTO repo_activity_daily(repo_id, day, commits) VALUES (?1, ?2, ?3)
                     ON CONFLICT(repo_id, day) DO UPDATE SET commits = commits + excluded.commits",
                )?
            };
            for (day, count) in daily {
                insert_day.execute(params![repo_id, day, count])?;
            }
        }
        Ok(())
    }

    pub fn replace_repo_activity(
        &self,
        repo_id: i64,
        commits: &[(String, i64, String)],
        last_pushed_at: Option<i64>,
        synced_at: i64,
    ) -> Result<(), StoreError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        Self::write_activity_rows(&transaction, repo_id, commits, true)?;
        transaction.execute(
            "UPDATE repos SET activity_synced_at = ?1,
                activity_contributors_synced_at = ?1,
                last_pushed_at = CASE
                    WHEN ?2 IS NULL THEN last_pushed_at
                    WHEN last_pushed_at IS NULL OR last_pushed_at < ?2 THEN ?2
                    ELSE last_pushed_at END
             WHERE id = ?3",
            params![synced_at, last_pushed_at, repo_id],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn insert_repo_activity(
        &self,
        repo_id: i64,
        commits: &[(String, i64, String)],
        last_pushed_at: Option<i64>,
        synced_at: i64,
    ) -> Result<(), StoreError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        Self::write_activity_rows(&transaction, repo_id, commits, false)?;
        transaction.execute(
            "UPDATE repos SET activity_synced_at = ?1,
                activity_contributors_synced_at = ?1,
                last_pushed_at = CASE
                    WHEN ?2 IS NULL THEN last_pushed_at
                    WHEN last_pushed_at IS NULL OR last_pushed_at < ?2 THEN ?2
                    ELSE last_pushed_at END
             WHERE id = ?3",
            params![synced_at, last_pushed_at, repo_id],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn activity_contributors(&self, repo_ids: &[i64]) -> Result<usize, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT DISTINCT author_name FROM repo_commits
             WHERE repo_id = ?1 AND author_name <> ''",
        )?;
        let mut contributors = HashSet::new();
        for repo_id in repo_ids {
            let rows = statement.query_map(params![repo_id], |row| row.get::<_, String>(0))?;
            for row in rows {
                contributors.insert(row?);
            }
        }
        Ok(contributors.len())
    }

    pub fn activity_oldest_commit(&self, repo_ids: &[i64]) -> Result<Option<i64>, StoreError> {
        let connection = self.lock()?;
        let mut statement =
            connection.prepare("SELECT MIN(committed_at) FROM repo_commits WHERE repo_id = ?1")?;
        let mut oldest: Option<i64> = None;
        for repo_id in repo_ids {
            let found: Option<i64> = statement
                .query_row(params![repo_id], |row| row.get(0))
                .optional()?
                .flatten();
            if let Some(found) = found {
                oldest = Some(oldest.map_or(found, |current| current.min(found)));
            }
        }
        Ok(oldest)
    }

    pub fn activity_timestamps_between(
        &self,
        repo_ids: &[i64],
        start: i64,
        end: i64,
    ) -> Result<Vec<i64>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT committed_at FROM repo_commits
             WHERE repo_id = ?1 AND committed_at >= ?2 AND committed_at <= ?3",
        )?;
        let mut timestamps = Vec::new();
        for repo_id in repo_ids {
            let rows = statement.query_map(params![repo_id, start, end], |row| row.get(0))?;
            for row in rows {
                timestamps.push(row?);
            }
        }
        Ok(timestamps)
    }

    pub fn activity_daily_between(
        &self,
        repo_ids: &[i64],
        start_day: i64,
        end_day: i64,
    ) -> Result<Vec<(i64, i64)>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT day, commits FROM repo_activity_daily
             WHERE repo_id = ?1 AND day >= ?2 AND day <= ?3",
        )?;
        let mut rows_out = Vec::new();
        for repo_id in repo_ids {
            let rows = statement.query_map(params![repo_id, start_day, end_day], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
            for row in rows {
                rows_out.push(row?);
            }
        }
        Ok(rows_out)
    }

    pub fn delete_repo(&self, org_id: i64, repo_id: i64) -> Result<Option<RepoRecord>, StoreError> {
        let Some(repo) = self.find_repo_by_id(repo_id)? else {
            return Ok(None);
        };
        if repo.org_id != org_id {
            return Ok(None);
        }
        let connection = self.lock()?;
        connection.execute(
            "DELETE FROM repo_redirects WHERE org_id = ?1 AND name = ?2",
            params![repo.org_id, repo.name],
        )?;
        connection.execute(
            "DELETE FROM repos WHERE id = ?1 AND org_id = ?2",
            params![repo_id, org_id],
        )?;
        Ok(Some(repo))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_release(
        &self,
        repo_id: i64,
        tag_name: &str,
        title: &str,
        body: &str,
        draft: bool,
        prerelease: bool,
        target_commitish: &str,
        author_subject: &str,
        author_name: &str,
        now: i64,
    ) -> Result<ReleaseRecord, StoreError> {
        let connection = self.lock()?;
        let published_at = if draft { None } else { Some(now) };
        match connection.execute(
            "INSERT INTO releases(
                repo_id, tag_name, title, body, draft, prerelease, target_commitish,
                author_subject, author_name, created_at, published_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?10)",
            params![
                repo_id,
                tag_name,
                title,
                body,
                i64::from(draft),
                i64::from(prerelease),
                target_commitish,
                author_subject,
                author_name,
                now,
                published_at
            ],
        ) {
            Ok(_) => {}
            Err(error) => {
                return Err(match error {
                    rusqlite::Error::SqliteFailure(_, Some(message))
                        if message.contains("UNIQUE") =>
                    {
                        StoreError::Conflict(format!(
                            "a release for tag `{tag_name}` already exists"
                        ))
                    }
                    other => StoreError::Db(other),
                });
            }
        }
        let id = connection.last_insert_rowid();
        let raw = connection.query_row(
            "SELECT id, tag_name, title, body, draft, prerelease, target_commitish,
                    author_subject, author_name, created_at, published_at, updated_at
             FROM releases WHERE id = ?1",
            params![id],
            raw_release,
        )?;
        load_release(&connection, raw)
    }

    pub fn find_release_by_id(
        &self,
        repo_id: i64,
        release_id: i64,
    ) -> Result<Option<ReleaseRecord>, StoreError> {
        let connection = self.lock()?;
        let raw = connection
            .query_row(
                "SELECT id, tag_name, title, body, draft, prerelease, target_commitish,
                        author_subject, author_name, created_at, published_at, updated_at
                 FROM releases WHERE repo_id = ?1 AND id = ?2",
                params![repo_id, release_id],
                raw_release,
            )
            .optional()?;
        match raw {
            Some(raw) => Ok(Some(load_release(&connection, raw)?)),
            None => Ok(None),
        }
    }

    pub fn find_release_by_tag(
        &self,
        repo_id: i64,
        tag_name: &str,
    ) -> Result<Option<ReleaseRecord>, StoreError> {
        let connection = self.lock()?;
        let raw = connection
            .query_row(
                "SELECT id, tag_name, title, body, draft, prerelease, target_commitish,
                        author_subject, author_name, created_at, published_at, updated_at
                 FROM releases WHERE repo_id = ?1 AND tag_name = ?2",
                params![repo_id, tag_name],
                raw_release,
            )
            .optional()?;
        match raw {
            Some(raw) => Ok(Some(load_release(&connection, raw)?)),
            None => Ok(None),
        }
    }

    pub fn list_releases(&self, repo_id: i64) -> Result<Vec<ReleaseRecord>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, tag_name, title, body, draft, prerelease, target_commitish,
                    author_subject, author_name, created_at, published_at, updated_at
             FROM releases WHERE repo_id = ?1
             ORDER BY COALESCE(published_at, created_at) DESC, id DESC",
        )?;
        let rows = statement.query_map(params![repo_id], raw_release)?;
        let raws = rows.collect::<Result<Vec<_>, _>>()?;
        raws.into_iter()
            .map(|raw| load_release(&connection, raw))
            .collect()
    }

    pub fn update_release(
        &self,
        repo_id: i64,
        release_id: i64,
        update: ReleaseUpdate,
    ) -> Result<ReleaseRecord, StoreError> {
        let connection = self.lock()?;
        let current = connection
            .query_row(
                "SELECT id, tag_name, title, body, draft, prerelease, target_commitish,
                        author_subject, author_name, created_at, published_at, updated_at
                 FROM releases WHERE repo_id = ?1 AND id = ?2",
                params![repo_id, release_id],
                raw_release,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("release {release_id}")))?;
        let tag_name = update.tag_name.unwrap_or(current.tag_name);
        let title = update.title.unwrap_or(current.title);
        let body = update.body.unwrap_or(current.body);
        let draft = update.draft.unwrap_or(current.draft);
        let prerelease = update.prerelease.unwrap_or(current.prerelease);
        let target_commitish = update.target_commitish.unwrap_or(current.target_commitish);
        let published_at = if draft {
            None
        } else if current.published_at.is_some() {
            current.published_at
        } else {
            Some(update.updated_at)
        };
        match connection.execute(
            "UPDATE releases
             SET tag_name = ?1, title = ?2, body = ?3, draft = ?4, prerelease = ?5,
                 target_commitish = ?6, published_at = ?7, updated_at = ?8
             WHERE repo_id = ?9 AND id = ?10",
            params![
                tag_name,
                title,
                body,
                i64::from(draft),
                i64::from(prerelease),
                target_commitish,
                published_at,
                update.updated_at,
                repo_id,
                release_id
            ],
        ) {
            Ok(_) => {}
            Err(error) => {
                return Err(match error {
                    rusqlite::Error::SqliteFailure(_, Some(message))
                        if message.contains("UNIQUE") =>
                    {
                        StoreError::Conflict(format!(
                            "a release for tag `{tag_name}` already exists"
                        ))
                    }
                    other => StoreError::Db(other),
                });
            }
        }
        let raw = connection.query_row(
            "SELECT id, tag_name, title, body, draft, prerelease, target_commitish,
                    author_subject, author_name, created_at, published_at, updated_at
             FROM releases WHERE repo_id = ?1 AND id = ?2",
            params![repo_id, release_id],
            raw_release,
        )?;
        load_release(&connection, raw)
    }

    pub fn delete_release(
        &self,
        repo_id: i64,
        release_id: i64,
    ) -> Result<Option<ReleaseRecord>, StoreError> {
        let connection = self.lock()?;
        let raw = connection
            .query_row(
                "SELECT id, tag_name, title, body, draft, prerelease, target_commitish,
                        author_subject, author_name, created_at, published_at, updated_at
                 FROM releases WHERE repo_id = ?1 AND id = ?2",
                params![repo_id, release_id],
                raw_release,
            )
            .optional()?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        let release = load_release(&connection, raw)?;
        connection.execute(
            "DELETE FROM releases WHERE repo_id = ?1 AND id = ?2",
            params![repo_id, release_id],
        )?;
        Ok(Some(release))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_asset(
        &self,
        release_id: i64,
        name: &str,
        label: &str,
        content_type: &str,
        size: u64,
        sha256: &str,
        storage_name: &str,
        now: i64,
    ) -> Result<ReleaseAssetRecord, StoreError> {
        let connection = self.lock()?;
        match connection.execute(
            "INSERT INTO release_assets(
                release_id, name, label, content_type, size, sha256, storage_name,
                download_count, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?8)",
            params![
                release_id,
                name,
                label,
                content_type,
                size as i64,
                sha256,
                storage_name,
                now
            ],
        ) {
            Ok(_) => {}
            Err(error) => {
                return Err(match error {
                    rusqlite::Error::SqliteFailure(_, Some(message))
                        if message.contains("UNIQUE") =>
                    {
                        StoreError::Conflict(format!(
                            "an asset named `{name}` already exists on this release"
                        ))
                    }
                    other => StoreError::Db(other),
                });
            }
        }
        let id = connection.last_insert_rowid();
        let raw = connection.query_row(
            "SELECT id, name, label, content_type, size, sha256, download_count,
                    created_at, updated_at, storage_name
             FROM release_assets WHERE id = ?1",
            params![id],
            raw_asset,
        )?;
        Ok(map_asset(raw))
    }

    pub fn list_assets_for_release(
        &self,
        release_id: i64,
    ) -> Result<Vec<ReleaseAssetRecord>, StoreError> {
        let connection = self.lock()?;
        load_assets(&connection, release_id)
    }

    pub fn find_asset(
        &self,
        release_id: i64,
        asset_id: i64,
    ) -> Result<Option<ReleaseAssetRecord>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT id, name, label, content_type, size, sha256, download_count,
                        created_at, updated_at, storage_name
                 FROM release_assets WHERE release_id = ?1 AND id = ?2",
                params![release_id, asset_id],
                raw_asset,
            )
            .optional()
            .map(|raw| raw.map(map_asset))
            .map_err(StoreError::from)
    }

    pub fn find_asset_by_name(
        &self,
        release_id: i64,
        name: &str,
    ) -> Result<Option<ReleaseAssetRecord>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT id, name, label, content_type, size, sha256, download_count,
                        created_at, updated_at, storage_name
                 FROM release_assets WHERE release_id = ?1 AND name = ?2",
                params![release_id, name],
                raw_asset,
            )
            .optional()
            .map(|raw| raw.map(map_asset))
            .map_err(StoreError::from)
    }

    pub fn delete_asset(
        &self,
        release_id: i64,
        asset_id: i64,
    ) -> Result<Option<ReleaseAssetRecord>, StoreError> {
        let connection = self.lock()?;
        let asset = connection
            .query_row(
                "SELECT id, name, label, content_type, size, sha256, download_count,
                        created_at, updated_at, storage_name
                 FROM release_assets WHERE release_id = ?1 AND id = ?2",
                params![release_id, asset_id],
                raw_asset,
            )
            .optional()?
            .map(map_asset);
        if asset.is_some() {
            connection.execute(
                "DELETE FROM release_assets WHERE release_id = ?1 AND id = ?2",
                params![release_id, asset_id],
            )?;
        }
        Ok(asset)
    }

    pub fn increment_asset_download(
        &self,
        release_id: i64,
        asset_id: i64,
    ) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "UPDATE release_assets SET download_count = download_count + 1
             WHERE release_id = ?1 AND id = ?2",
            params![release_id, asset_id],
        )?;
        Ok(())
    }

    pub fn list_asset_storage_names_for_repo(
        &self,
        repo_id: i64,
    ) -> Result<Vec<String>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT release_assets.storage_name
             FROM release_assets
             JOIN releases ON releases.id = release_assets.release_id
             WHERE releases.repo_id = ?1",
        )?;
        let rows = statement.query_map(params![repo_id], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn list_bindings_for_repo(
        &self,
        org_id: i64,
        repo_id: i64,
    ) -> Result<Vec<BindingRecord>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, org_id, repo_id, subject, action, ref_pattern, origin
             FROM bindings WHERE org_id = ?1 AND (repo_id IS NULL OR repo_id = ?2)
             ORDER BY repo_id IS NOT NULL, id",
        )?;
        let rows = statement.query_map(params![org_id, repo_id], map_binding)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn list_bindings_for_org(&self, org_id: i64) -> Result<Vec<BindingRecord>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT id, org_id, repo_id, subject, action, ref_pattern, origin
             FROM bindings WHERE org_id = ?1 AND repo_id IS NULL ORDER BY id",
        )?;
        let rows = statement.query_map(params![org_id], map_binding)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn add_binding(
        &self,
        org_id: i64,
        repo_id: Option<i64>,
        subject: &str,
        action: Action,
        ref_pattern: Option<&str>,
        origin: &str,
    ) -> Result<BindingRecord, StoreError> {
        let subject = SubjectRef::from_str(subject)
            .map_err(StoreError::Invalid)?
            .to_string();
        if !action.is_ref_scoped() && ref_pattern.is_some() {
            return Err(StoreError::Invalid(format!(
                "action `{action}` is not ref-scoped"
            )));
        }
        let connection = self.lock()?;
        match connection.execute(
            "INSERT INTO bindings(org_id, repo_id, subject, action, ref_pattern, origin)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                org_id,
                repo_id,
                subject,
                action.as_str(),
                ref_pattern,
                origin
            ],
        ) {
            Ok(_) => {}
            Err(error) => {
                return Err(match error {
                    rusqlite::Error::SqliteFailure(_, Some(message))
                        if message.contains("UNIQUE") =>
                    {
                        StoreError::Conflict("binding already exists".to_string())
                    }
                    other => StoreError::Db(other),
                });
            }
        }
        let id = connection.last_insert_rowid();
        Ok(BindingRecord {
            id,
            org_id,
            repo_id,
            subject,
            action: action.as_str().to_string(),
            ref_pattern: ref_pattern.map(str::to_string),
            origin: origin.to_string(),
        })
    }

    pub fn delete_binding(
        &self,
        org_id: i64,
        repo_id: Option<i64>,
        binding_id: i64,
    ) -> Result<bool, StoreError> {
        let connection = self.lock()?;
        let deleted = match repo_id {
            Some(repo_id) => connection.execute(
                "DELETE FROM bindings WHERE id = ?1 AND org_id = ?2 AND repo_id = ?3",
                params![binding_id, org_id, repo_id],
            )?,
            None => connection.execute(
                "DELETE FROM bindings WHERE id = ?1 AND org_id = ?2 AND repo_id IS NULL",
                params![binding_id, org_id],
            )?,
        };
        Ok(deleted > 0)
    }

    pub fn audit(&self, event: &AuditEvent) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "INSERT INTO audit_events(issuer, subject, client_id, scopes, jti, delegator,
                                      resource, action, refname, decision, reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                event.issuer,
                event.subject,
                event.client_id,
                event.scopes,
                event.jti,
                event.delegator,
                event.resource,
                event.action,
                event.refname,
                i64::from(event.decision),
                event.reason,
            ],
        )?;
        Ok(())
    }

    pub fn apply_bootstrap(&self, config: &BootstrapConfig) -> Result<(), StoreError> {
        for org_name in &config.orgs {
            self.ensure_org(org_name)?;
        }
        for binding in &config.bindings {
            let org = self.find_org(&binding.org)?.ok_or_else(|| {
                StoreError::Invalid(format!("bootstrap org `{}` does not exist", binding.org))
            })?;
            let repo_id = match &binding.repo {
                Some(repo_name) => {
                    let repo = self.find_repo(&binding.org, repo_name)?.ok_or_else(|| {
                        StoreError::Invalid(format!(
                            "bootstrap repo `{}/{}` does not exist",
                            binding.org, repo_name
                        ))
                    })?;
                    Some(repo.id)
                }
                None => None,
            };
            let action = Action::from_str(&binding.action).map_err(StoreError::Invalid)?;
            let subject = SubjectRef::from_str(&binding.subject)
                .map_err(StoreError::Invalid)?
                .to_string();
            let connection = self.lock()?;
            connection.execute(
                "INSERT OR IGNORE INTO bindings(org_id, repo_id, subject, action, ref_pattern, origin)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'bootstrap')",
                params![
                    org.id,
                    repo_id,
                    subject,
                    action.as_str(),
                    binding.ref_pattern
                ],
            )?;
        }
        Ok(())
    }
}

fn normalize_profile_text(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

fn apply_preset_bindings(
    transaction: &rusqlite::Transaction<'_>,
    org_id: i64,
    repo_id: i64,
    preset: &VisibilityPreset,
) -> Result<(), StoreError> {
    let origin = format!("preset:{}", preset.as_str());
    for (subject, action) in visibility_bindings(preset) {
        transaction.execute(
            "INSERT OR IGNORE INTO bindings(org_id, repo_id, subject, action, ref_pattern, origin)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5)",
            params![org_id, repo_id, subject, action.as_str(), origin],
        )?;
    }
    Ok(())
}

fn map_org(row: &rusqlite::Row<'_>) -> Result<OrgRecord, rusqlite::Error> {
    Ok(OrgRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        description: row.get(2)?,
    })
}

fn map_repo(row: &rusqlite::Row<'_>) -> Result<RepoRecord, rusqlite::Error> {
    let name: String = row.get(3)?;
    Ok(RepoRecord {
        id: row.get(0)?,
        org_id: row.get(1)?,
        org: row.get(2)?,
        hidden: name.starts_with('_'),
        name,
        storage_key: row.get(4)?,
        visibility: row.get(5)?,
        default_branch: row.get(6)?,
        archived: row.get::<_, i64>(7)? != 0,
        description: row.get(8)?,
        immutable_releases: row.get::<_, i64>(9)? != 0,
        rules: {
            let raw: String = row.get(10)?;
            serde_json::from_str(&raw).unwrap_or_default()
        },
        last_pushed_at: row.get(11)?,
    })
}

fn ensure_column(
    connection: &Connection,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<(), StoreError> {
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let columns = statement.query_map([], |row| row.get::<_, String>(1))?;
    for existing in columns {
        if existing? == column {
            return Ok(());
        }
    }
    connection.execute(
        &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
        [],
    )?;
    Ok(())
}

fn map_binding(row: &rusqlite::Row<'_>) -> Result<BindingRecord, rusqlite::Error> {
    Ok(BindingRecord {
        id: row.get(0)?,
        org_id: row.get(1)?,
        repo_id: row.get(2)?,
        subject: row.get(3)?,
        action: row.get(4)?,
        ref_pattern: row.get(5)?,
        origin: row.get(6)?,
    })
}

#[derive(Clone, Debug, Default)]
pub struct ReleaseUpdate {
    pub tag_name: Option<String>,
    pub title: Option<String>,
    pub body: Option<String>,
    pub draft: Option<bool>,
    pub prerelease: Option<bool>,
    pub target_commitish: Option<String>,
    pub updated_at: i64,
}

struct RawRelease {
    id: i64,
    tag_name: String,
    title: String,
    body: String,
    draft: bool,
    prerelease: bool,
    target_commitish: String,
    author_subject: String,
    author_name: String,
    created_at: i64,
    published_at: Option<i64>,
    updated_at: i64,
}

struct RawAsset {
    id: i64,
    name: String,
    label: String,
    content_type: String,
    size: u64,
    sha256: String,
    download_count: u64,
    created_at: i64,
    updated_at: i64,
    storage_name: String,
}

fn raw_release(row: &rusqlite::Row<'_>) -> Result<RawRelease, rusqlite::Error> {
    Ok(RawRelease {
        id: row.get(0)?,
        tag_name: row.get(1)?,
        title: row.get(2)?,
        body: row.get(3)?,
        draft: row.get::<_, i64>(4)? != 0,
        prerelease: row.get::<_, i64>(5)? != 0,
        target_commitish: row.get(6)?,
        author_subject: row.get(7)?,
        author_name: row.get(8)?,
        created_at: row.get(9)?,
        published_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

fn raw_asset(row: &rusqlite::Row<'_>) -> Result<RawAsset, rusqlite::Error> {
    Ok(RawAsset {
        id: row.get(0)?,
        name: row.get(1)?,
        label: row.get(2)?,
        content_type: row.get(3)?,
        size: row.get::<_, i64>(4)? as u64,
        sha256: row.get(5)?,
        download_count: row.get::<_, i64>(6)? as u64,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
        storage_name: row.get(9)?,
    })
}

fn map_asset(raw: RawAsset) -> ReleaseAssetRecord {
    ReleaseAssetRecord {
        id: raw.id,
        name: raw.name,
        label: raw.label,
        content_type: raw.content_type,
        size: raw.size,
        sha256: raw.sha256,
        download_count: raw.download_count,
        created_at: raw.created_at,
        updated_at: raw.updated_at,
        download_url: String::new(),
        storage_name: raw.storage_name,
    }
}

fn load_assets(
    connection: &Connection,
    release_id: i64,
) -> Result<Vec<ReleaseAssetRecord>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT id, name, label, content_type, size, sha256, download_count,
                created_at, updated_at, storage_name
         FROM release_assets WHERE release_id = ?1 ORDER BY id",
    )?;
    let rows = statement.query_map(params![release_id], raw_asset)?;
    rows.collect::<Result<Vec<_>, _>>()
        .map(|assets| assets.into_iter().map(map_asset).collect())
        .map_err(StoreError::from)
}

fn load_release(connection: &Connection, raw: RawRelease) -> Result<ReleaseRecord, StoreError> {
    let assets = load_assets(connection, raw.id)?;
    Ok(ReleaseRecord {
        id: raw.id,
        tag_name: raw.tag_name,
        title: raw.title,
        body: raw.body,
        draft: raw.draft,
        prerelease: raw.prerelease,
        latest: false,
        author: ReleaseAuthor {
            subject: raw.author_subject,
            name: raw.author_name,
        },
        target_commitish: raw.target_commitish,
        created_at: raw.created_at,
        published_at: raw.published_at,
        updated_at: raw.updated_at,
        html_url: String::new(),
        assets,
    })
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct BootstrapConfig {
    #[serde(default)]
    pub orgs: Vec<String>,
    #[serde(default)]
    pub bindings: Vec<BootstrapBinding>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BootstrapBinding {
    pub org: String,
    #[serde(default)]
    pub repo: Option<String>,
    pub subject: String,
    pub action: String,
    #[serde(default)]
    pub ref_pattern: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::VisibilityPreset;

    fn profile(fetched_at: i64, email: Option<&str>) -> ProfileRecord {
        ProfileRecord {
            display_name: Some("Ada Lovelace".to_string()),
            email: email.map(str::to_string),
            preferred_username: Some("ada".to_string()),
            picture_url: None,
            avatar_bytes: None,
            avatar_content_type: None,
            avatar_key: Some("avatar-key".to_string()),
            fetched_at,
        }
    }

    #[test]
    fn finds_cached_profile_summary_by_subject() {
        let store = Store::open_in_memory().expect("store");
        store
            .upsert_profile(
                "https://idp.example",
                "398483154014308154",
                &profile(100, Some("ada@example.com")),
            )
            .expect("seed profile");
        let summary = store
            .find_profile_summary_by_subject("398483154014308154")
            .expect("find summary")
            .expect("summary exists");
        assert_eq!(
            summary,
            ProfileSummary {
                display_name: Some("Ada Lovelace".to_string()),
                email: Some("ada@example.com".to_string()),
                preferred_username: Some("ada".to_string()),
                avatar_key: Some("avatar-key".to_string()),
            }
        );
    }

    #[test]
    fn profile_summary_returns_none_for_unknown_subject() {
        let store = Store::open_in_memory().expect("store");
        assert_eq!(
            store
                .find_profile_summary_by_subject("unknown")
                .expect("find summary"),
            None
        );
    }

    #[test]
    fn profile_summary_normalizes_blank_email_to_none() {
        let store = Store::open_in_memory().expect("store");
        store
            .upsert_profile(
                "https://idp.example",
                "398483154014308154",
                &profile(100, Some("   ")),
            )
            .expect("seed profile");
        let summary = store
            .find_profile_summary_by_subject("398483154014308154")
            .expect("find summary")
            .expect("summary exists");
        assert_eq!(summary.email, None);
        assert_eq!(summary.display_name.as_deref(), Some("Ada Lovelace"));
    }

    #[test]
    fn profile_summary_picks_most_recently_fetched_row_across_issuers() {
        let store = Store::open_in_memory().expect("store");
        let mut older = profile(100, Some("older@example.com"));
        older.display_name = Some("Older Name".to_string());
        store
            .upsert_profile("https://old.example", "398483154014308154", &older)
            .expect("seed older profile");
        let mut newer = profile(200, Some("newer@example.com"));
        newer.display_name = Some("Newer Name".to_string());
        store
            .upsert_profile("https://new.example", "398483154014308154", &newer)
            .expect("seed newer profile");
        let summary = store
            .find_profile_summary_by_subject("398483154014308154")
            .expect("find summary")
            .expect("summary exists");
        assert_eq!(summary.display_name.as_deref(), Some("Newer Name"));
        assert_eq!(summary.email.as_deref(), Some("newer@example.com"));
    }

    #[test]
    fn migrates_repo_immutable_releases_column_and_updates_record() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("grit.db");
        {
            let connection = Connection::open(&path).expect("open legacy db");
            connection
                .execute_batch(
                    "
                    CREATE TABLE repos (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        org_id INTEGER NOT NULL,
                        name TEXT NOT NULL,
                        storage_key TEXT NOT NULL UNIQUE,
                        visibility_preset TEXT NOT NULL DEFAULT 'private',
                        default_branch TEXT NOT NULL DEFAULT 'refs/heads/main',
                        description TEXT NOT NULL DEFAULT '',
                        archived INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        UNIQUE(org_id, name)
                    );
                    ",
                )
                .expect("create legacy repos table");
        }
        let store = Store::open(&path).expect("open migrated store");
        let org = store.ensure_org("acme").expect("ensure org");
        let repo = store
            .create_repo(
                &org,
                "widget",
                "repo-acme-widget",
                "refs/heads/main",
                &VisibilityPreset::Private,
            )
            .expect("create repo");
        assert!(!repo.immutable_releases);
        store
            .set_repo_immutable_releases(repo.id, true)
            .expect("set immutable releases");
        let updated = store
            .find_repo("acme", "widget")
            .expect("find repo")
            .expect("repo exists");
        assert!(updated.immutable_releases);
        store
            .set_repo_immutable_releases(repo.id, false)
            .expect("clear immutable releases");
        let updated = store
            .find_repo_by_id(repo.id)
            .expect("find repo by id")
            .expect("repo exists");
        assert!(!updated.immutable_releases);
    }

    #[test]
    fn transfers_repo_and_repo_bindings_but_keeps_org_bindings() {
        let store = Store::open_in_memory().expect("store");
        let acme = store.ensure_org("acme").expect("ensure acme");
        let beta = store.ensure_org("beta").expect("ensure beta");
        let repo = store
            .create_repo(
                &acme,
                "widget",
                "repo-acme-widget",
                "refs/heads/main",
                &VisibilityPreset::Public,
            )
            .expect("create repo");
        let source_org_binding = store
            .add_binding(
                acme.id,
                None,
                "user:alice",
                Action::OrgManage,
                None,
                "manual",
            )
            .expect("source org binding");
        let repo_binding = store
            .add_binding(
                acme.id,
                Some(repo.id),
                "user:bob",
                Action::ContentsWrite,
                None,
                "manual",
            )
            .expect("repo binding");
        let target_org_binding = store
            .add_binding(
                beta.id,
                None,
                "user:carol",
                Action::RepoCreate,
                None,
                "manual",
            )
            .expect("target org binding");

        let moved = store
            .transfer_repo(acme.id, beta.id, repo.id)
            .expect("transfer repo");
        assert_eq!(moved.id, repo.id);
        assert_eq!(moved.org_id, beta.id);
        assert_eq!(moved.org, "beta");
        assert_eq!(moved.name, "widget");
        assert_eq!(moved.storage_key, "repo-acme-widget");
        assert!(
            store
                .find_repo("acme", "widget")
                .expect("find source")
                .is_none()
        );
        assert_eq!(
            store
                .find_repo("beta", "widget")
                .expect("find target")
                .expect("target repo exists")
                .id,
            repo.id
        );
        assert!(
            store
                .visibility_preset_current(beta.id, repo.id, &VisibilityPreset::Public)
                .expect("preset")
        );

        let source_bindings = store
            .list_bindings_for_repo(acme.id, repo.id)
            .expect("source bindings");
        assert!(
            source_bindings
                .iter()
                .any(|binding| binding.id == source_org_binding.id && binding.repo_id.is_none())
        );
        assert!(
            source_bindings
                .iter()
                .all(|binding| binding.repo_id.is_none())
        );

        let target_bindings = store
            .list_bindings_for_repo(beta.id, repo.id)
            .expect("target bindings");
        assert!(
            target_bindings
                .iter()
                .any(|binding| binding.id == repo_binding.id && binding.repo_id == Some(repo.id))
        );
        assert!(target_bindings.iter().any(|binding| {
            binding.origin == "preset:public" && binding.repo_id == Some(repo.id)
        }));
        assert!(
            store
                .list_bindings_for_org(beta.id)
                .expect("beta org bindings")
                .iter()
                .any(|binding| binding.id == target_org_binding.id)
        );

        let conflicting = store
            .create_repo(
                &beta,
                "gadget",
                "repo-beta-gadget",
                "refs/heads/main",
                &VisibilityPreset::Private,
            )
            .expect("create target repo");
        let source_gadget = store
            .create_repo(
                &acme,
                "gadget",
                "repo-acme-gadget",
                "refs/heads/main",
                &VisibilityPreset::Private,
            )
            .expect("create source gadget");
        let error = store
            .transfer_repo(acme.id, beta.id, source_gadget.id)
            .expect_err("name conflict must be rejected");
        assert!(matches!(error, StoreError::Conflict(_)), "{error:?}");
        assert_eq!(
            store
                .find_repo("acme", "gadget")
                .expect("find source gadget")
                .expect("source gadget exists")
                .id,
            source_gadget.id
        );
        assert_eq!(conflicting.name, "gadget");
    }

    #[test]
    fn transfer_redirects_old_path_until_name_reused_or_repo_deleted() {
        let store = Store::open_in_memory().expect("store");
        let acme = store.ensure_org("acme").expect("ensure acme");
        let beta = store.ensure_org("beta").expect("ensure beta");
        let repo = store
            .create_repo(
                &acme,
                "widget",
                "repo-acme-widget",
                "refs/heads/main",
                &VisibilityPreset::Public,
            )
            .expect("create repo");
        assert!(
            store
                .find_repo_redirect("acme", "widget")
                .expect("find redirect")
                .is_none()
        );

        let moved = store
            .transfer_repo(acme.id, beta.id, repo.id)
            .expect("transfer to beta");
        assert_eq!(
            store
                .find_repo_redirect("acme", "widget")
                .expect("find redirect")
                .expect("redirect exists")
                .id,
            moved.id
        );
        assert_eq!(
            store
                .find_repo("beta", "widget")
                .expect("find target")
                .expect("target repo exists")
                .id,
            repo.id
        );
        assert!(
            store
                .find_repo_redirect("beta", "widget")
                .expect("find target redirect")
                .is_none()
        );

        // Creating a repository at the old path overwrites the redirect.
        let replacement = store
            .create_repo(
                &acme,
                "widget",
                "repo-acme-widget-two",
                "refs/heads/main",
                &VisibilityPreset::Private,
            )
            .expect("create replacement");
        assert!(
            store
                .find_repo_redirect("acme", "widget")
                .expect("find replaced redirect")
                .is_none()
        );
        store
            .delete_repo(acme.id, replacement.id)
            .expect("delete replacement");
        assert!(
            store
                .find_repo_redirect("acme", "widget")
                .expect("find post-delete redirect")
                .is_none()
        );

        // Moving back to the old path clears the redirect at the destination
        // path and records the beta path instead.
        let moved_back = store
            .transfer_repo(beta.id, acme.id, repo.id)
            .expect("transfer back to acme");
        assert_eq!(moved_back.org, "acme");
        assert!(
            store
                .find_repo_redirect("acme", "widget")
                .expect("find destination redirect")
                .is_none()
        );
        assert_eq!(
            store
                .find_repo_redirect("beta", "widget")
                .expect("find beta redirect")
                .expect("beta redirect exists")
                .id,
            repo.id
        );

        // Deleting the target removes redirects pointing at it.
        store
            .delete_repo(acme.id, repo.id)
            .expect("delete original");
        assert!(
            store
                .find_repo_redirect("beta", "widget")
                .expect("find deleted redirect")
                .is_none()
        );
    }
}
