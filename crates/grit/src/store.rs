use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;

use crate::model::{
    Action, AuditEvent, BindingRecord, OrgRecord, RepoRecord, SubjectRef, VisibilityPreset,
};
use crate::policy::visibility_bindings;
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
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(org_id, name)
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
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

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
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
                "SELECT r.id, r.org_id, o.name, r.name, r.storage_key, r.visibility_preset, r.default_branch, r.archived, r.description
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
                "SELECT r.id, r.org_id, o.name, r.name, r.storage_key, r.visibility_preset, r.default_branch, r.archived, r.description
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
                "SELECT r.id, r.org_id, o.name, r.name, r.storage_key, r.visibility_preset, r.default_branch, r.archived, r.description
                 FROM repos r JOIN orgs o ON o.id = r.org_id
                 WHERE r.id = ?1",
                params![repo_id],
                map_repo,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn list_repos(&self, org_id: i64) -> Result<Vec<RepoRecord>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT r.id, r.org_id, o.name, r.name, r.storage_key, r.visibility_preset, r.default_branch, r.archived, r.description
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

    pub fn delete_repo(&self, org_id: i64, repo_id: i64) -> Result<Option<RepoRecord>, StoreError> {
        let Some(repo) = self.find_repo_by_id(repo_id)? else {
            return Ok(None);
        };
        if repo.org_id != org_id {
            return Ok(None);
        }
        let connection = self.lock()?;
        connection.execute(
            "DELETE FROM repos WHERE id = ?1 AND org_id = ?2",
            params![repo_id, org_id],
        )?;
        Ok(Some(repo))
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
