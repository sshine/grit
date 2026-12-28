//! SQLite persistence for services, schemas, token lineage and revocations.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension as _, params};
use serde::{Deserialize, Serialize};

use crate::schema::Schema;
use crate::token::{Act, Claims};
use crate::util;

/// SQLite-backed store shared between the library and HTTP server.
pub struct Store {
    connection: Mutex<Connection>,
}

/// Errors produced by the store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("stored JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("store lock poisoned")]
    Poisoned,
}

/// A registered service and its hashed client secret.
#[derive(Debug, Clone)]
pub struct ServiceRecord {
    pub name: String,
    pub namespace: String,
    pub secret_hash: String,
}

impl ServiceRecord {
    /// Whether the presented secret matches this service's stored hash.
    pub fn verify_secret(&self, presented: &str) -> bool {
        util::verify_secret_hash(&self.secret_hash, presented)
    }
}

/// One row of the token lineage table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRecord {
    pub jti: String,
    pub parent_jti: Option<String>,
    pub root_jti: String,
    pub subject: String,
    pub audience: Vec<String>,
    pub capabilities: Vec<String>,
    pub scope: String,
    pub issued_by: String,
    pub depth: u32,
    pub issued_at: u64,
    pub expires_at: u64,
    pub revoked_at: Option<u64>,
    pub trace_id: Option<String>,
    pub act: Option<Act>,
}

impl TokenRecord {
    pub fn from_claims(claims: &Claims) -> Self {
        Self {
            jti: claims.jti.clone(),
            parent_jti: claims.parent_jti.clone(),
            root_jti: claims.root_jti.clone(),
            subject: claims.sub.clone(),
            audience: claims.aud.0.clone(),
            capabilities: claims.capabilities.clone(),
            scope: claims.scope.clone(),
            issued_by: claims.issued_by.clone(),
            depth: claims.depth,
            issued_at: claims.iat,
            expires_at: claims.exp,
            revoked_at: None,
            trace_id: claims.trace_id.clone(),
            act: claims.act.clone(),
        }
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }
}

/// A revocation entry returned by the revocation feed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevocationRecord {
    pub jti: String,
    pub root_jti: String,
    pub revoked_at: u64,
}

impl Store {
    /// Open a file-backed store, creating the database if absent.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let connection = Connection::open(path)?;
        let store = Self {
            connection: Mutex::new(connection),
        };
        store.init()?;
        Ok(store)
    }

    /// Open a fresh in-memory store (useful for tests).
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let connection = Connection::open_in_memory()?;
        let store = Self {
            connection: Mutex::new(connection),
        };
        store.init()?;
        Ok(store)
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.connection.lock().map_err(|_| StoreError::Poisoned)
    }

    fn init(&self) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS services (
                 name TEXT PRIMARY KEY,
                 namespace TEXT NOT NULL UNIQUE,
                 secret_hash TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS schemas (
                 namespace TEXT PRIMARY KEY,
                 schema_json TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS tokens (
                 jti TEXT PRIMARY KEY,
                 parent_jti TEXT REFERENCES tokens(jti),
                 root_jti TEXT NOT NULL,
                 subject TEXT NOT NULL,
                 audience_json TEXT NOT NULL,
                 capabilities_json TEXT NOT NULL,
                 scope TEXT NOT NULL,
                 issued_by TEXT NOT NULL,
                 depth INTEGER NOT NULL,
                 issued_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 revoked_at INTEGER,
                 trace_id TEXT,
                 act_json TEXT
             );
             CREATE INDEX IF NOT EXISTS tokens_parent_jti ON tokens(parent_jti);
             CREATE INDEX IF NOT EXISTS tokens_revoked_at ON tokens(revoked_at);",
        )?;
        Ok(())
    }

    /// Create a new service, rejecting duplicate names or namespaces.
    pub fn create_service(
        &self,
        name: &str,
        namespace: &str,
        secret_hash: &str,
    ) -> Result<ServiceRecord, StoreError> {
        let connection = self.lock()?;
        if let Some(existing) = find_service_by_name(&connection, name)? {
            return Err(StoreError::Conflict(format!(
                "service `{}` already exists",
                existing.name
            )));
        }
        if namespace_in_use(&connection, namespace, None)? {
            return Err(StoreError::Conflict(format!(
                "namespace `{namespace}` is already registered"
            )));
        }
        connection.execute(
            "INSERT INTO services (name, namespace, secret_hash, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![name, namespace, secret_hash, util::unix_now() as i64],
        )?;
        Ok(ServiceRecord {
            name: name.to_string(),
            namespace: namespace.to_string(),
            secret_hash: secret_hash.to_string(),
        })
    }

    /// Insert or update a service (used for bootstrap and admin creation).
    pub fn upsert_service(
        &self,
        name: &str,
        namespace: &str,
        secret_hash: &str,
    ) -> Result<ServiceRecord, StoreError> {
        let connection = self.lock()?;
        if namespace_in_use(&connection, namespace, Some(name))? {
            return Err(StoreError::Conflict(format!(
                "namespace `{namespace}` is already registered"
            )));
        }
        connection.execute(
            "INSERT INTO services (name, namespace, secret_hash, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET
                 namespace = excluded.namespace,
                 secret_hash = excluded.secret_hash",
            params![name, namespace, secret_hash, util::unix_now() as i64],
        )?;
        Ok(ServiceRecord {
            name: name.to_string(),
            namespace: namespace.to_string(),
            secret_hash: secret_hash.to_string(),
        })
    }

    /// Look up a service by name.
    pub fn find_service(&self, name: &str) -> Result<Option<ServiceRecord>, StoreError> {
        let connection = self.lock()?;
        find_service_by_name(&connection, name)
    }

    /// List all registered services.
    pub fn list_services(&self) -> Result<Vec<ServiceRecord>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare("SELECT name, namespace, secret_hash FROM services ORDER BY name")?;
        let rows = statement.query_map([], |row| {
            Ok(ServiceRecord {
                name: row.get(0)?,
                namespace: row.get(1)?,
                secret_hash: row.get(2)?,
            })
        })?;
        let mut services = Vec::new();
        for row in rows {
            services.push(row?);
        }
        Ok(services)
    }

    /// Delete a service and its namespace schema. Returns whether it existed.
    pub fn delete_service(&self, name: &str) -> Result<bool, StoreError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        let namespace: Option<String> = transaction
            .query_row(
                "SELECT namespace FROM services WHERE name = ?1",
                params![name],
                |row| row.get(0),
            )
            .optional()?;
        let Some(namespace) = namespace else {
            transaction.commit()?;
            return Ok(false);
        };
        transaction.execute("DELETE FROM services WHERE name = ?1", params![name])?;
        transaction.execute(
            "DELETE FROM schemas WHERE namespace = ?1",
            params![namespace],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    /// Store or replace the schema for a namespace.
    pub fn put_schema(&self, schema: &Schema) -> Result<(), StoreError> {
        let connection = self.lock()?;
        let json = serde_json::to_string(schema)?;
        connection.execute(
            "INSERT INTO schemas (namespace, schema_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(namespace) DO UPDATE SET
                 schema_json = excluded.schema_json,
                 updated_at = excluded.updated_at",
            params![schema.namespace, json, util::unix_now() as i64],
        )?;
        Ok(())
    }

    /// Fetch the schema registered for a namespace.
    pub fn get_schema(&self, namespace: &str) -> Result<Option<Schema>, StoreError> {
        let connection = self.lock()?;
        let json: Option<String> = connection
            .query_row(
                "SELECT schema_json FROM schemas WHERE namespace = ?1",
                params![namespace],
                |row| row.get(0),
            )
            .optional()?;
        match json {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    /// Persist a newly minted token.
    pub fn insert_token(&self, record: &TokenRecord) -> Result<(), StoreError> {
        let connection = self.lock()?;
        let audience_json = serde_json::to_string(&record.audience)?;
        let capabilities_json = serde_json::to_string(&record.capabilities)?;
        let act_json = match &record.act {
            Some(act) => Some(serde_json::to_string(act)?),
            None => None,
        };
        connection.execute(
            "INSERT INTO tokens (
                 jti, parent_jti, root_jti, subject, audience_json,
                 capabilities_json, scope, issued_by, depth, issued_at,
                 expires_at, revoked_at, trace_id, act_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                record.jti,
                record.parent_jti,
                record.root_jti,
                record.subject,
                audience_json,
                capabilities_json,
                record.scope,
                record.issued_by,
                record.depth,
                record.issued_at as i64,
                record.expires_at as i64,
                record.revoked_at.map(|value| value as i64),
                record.trace_id,
                act_json,
            ],
        )?;
        Ok(())
    }

    /// Fetch a token lineage row by jti.
    pub fn find_token(&self, jti: &str) -> Result<Option<TokenRecord>, StoreError> {
        let connection = self.lock()?;
        let row = connection
            .query_row(
                "SELECT jti, parent_jti, root_jti, subject, audience_json,
                        capabilities_json, scope, issued_by, depth, issued_at,
                        expires_at, revoked_at, trace_id, act_json
                 FROM tokens WHERE jti = ?1",
                params![jti],
                token_from_row,
            )
            .optional()?;
        row.transpose()
    }

    /// Revoke a token and all of its descendants. Returns the number of tokens
    /// newly transitioned to revoked.
    pub fn revoke_cascade(&self, jti: &str, now: u64) -> Result<usize, StoreError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        let changed = transaction.execute(
            "WITH RECURSIVE descendants(jti) AS (
                 SELECT jti FROM tokens WHERE jti = ?1
                 UNION
                 SELECT tokens.jti FROM tokens
                 JOIN descendants ON tokens.parent_jti = descendants.jti
             )
             UPDATE tokens SET revoked_at = ?2
             WHERE jti IN (SELECT jti FROM descendants) AND revoked_at IS NULL",
            params![jti, now as i64],
        )?;
        transaction.commit()?;
        Ok(changed)
    }

    /// List revocations at or after `since` (inclusive).
    pub fn revocations_since(&self, since: u64) -> Result<Vec<RevocationRecord>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT jti, root_jti, revoked_at FROM tokens
             WHERE revoked_at IS NOT NULL AND revoked_at >= ?1
             ORDER BY revoked_at, jti",
        )?;
        let rows = statement.query_map(params![since as i64], |row| {
            let revoked_at: i64 = row.get(2)?;
            Ok(RevocationRecord {
                jti: row.get(0)?,
                root_jti: row.get(1)?,
                revoked_at: revoked_at.max(0) as u64,
            })
        })?;
        let mut revocations = Vec::new();
        for row in rows {
            revocations.push(row?);
        }
        Ok(revocations)
    }

    /// Count tokens that are neither revoked nor expired.
    pub fn count_active_tokens(&self, now: u64) -> Result<u64, StoreError> {
        let connection = self.lock()?;
        let count: i64 = connection.query_row(
            "SELECT COUNT(*) FROM tokens
             WHERE revoked_at IS NULL AND expires_at > ?1",
            params![now as i64],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as u64)
    }
}

fn find_service_by_name(
    connection: &Connection,
    name: &str,
) -> Result<Option<ServiceRecord>, StoreError> {
    let service = connection
        .query_row(
            "SELECT name, namespace, secret_hash FROM services WHERE name = ?1",
            params![name],
            |row| {
                Ok(ServiceRecord {
                    name: row.get(0)?,
                    namespace: row.get(1)?,
                    secret_hash: row.get(2)?,
                })
            },
        )
        .optional()?;
    Ok(service)
}

fn namespace_in_use(
    connection: &Connection,
    namespace: &str,
    exclude_name: Option<&str>,
) -> Result<bool, StoreError> {
    let existing: Option<String> = connection
        .query_row(
            "SELECT name FROM services WHERE namespace = ?1",
            params![namespace],
            |row| row.get(0),
        )
        .optional()?;
    Ok(match (existing, exclude_name) {
        (Some(existing), Some(exclude)) => existing != exclude,
        (Some(_), None) => true,
        (None, _) => false,
    })
}

type TokenRow = Result<TokenRecord, StoreError>;

fn token_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TokenRow> {
    let audience_json: String = row.get(4)?;
    let capabilities_json: String = row.get(5)?;
    let act_json: Option<String> = row.get(13)?;
    let revoked_at: Option<i64> = row.get(11)?;
    let depth: i64 = row.get(8)?;
    let issued_at: i64 = row.get(9)?;
    let expires_at: i64 = row.get(10)?;
    let jti: String = row.get(0)?;
    let parent_jti: Option<String> = row.get(1)?;
    let root_jti: String = row.get(2)?;
    let subject: String = row.get(3)?;
    let scope: String = row.get(6)?;
    let issued_by: String = row.get(7)?;
    let trace_id: Option<String> = row.get(12)?;

    Ok((|| {
        let audience: Vec<String> = serde_json::from_str(&audience_json)?;
        let capabilities: Vec<String> = serde_json::from_str(&capabilities_json)?;
        let act: Option<Act> = match act_json {
            Some(json) => Some(serde_json::from_str(&json)?),
            None => None,
        };
        Ok(TokenRecord {
            jti,
            parent_jti,
            root_jti,
            subject,
            audience,
            capabilities,
            scope,
            issued_by,
            depth: depth.max(0) as u32,
            issued_at: issued_at.max(0) as u64,
            expires_at: expires_at.max(0) as u64,
            revoked_at: revoked_at.map(|value| value.max(0) as u64),
            trace_id,
            act,
        })
    })())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(jti: &str, parent: Option<&str>, root: &str) -> TokenRecord {
        TokenRecord {
            jti: jti.into(),
            parent_jti: parent.map(str::to_string),
            root_jti: root.into(),
            subject: "user:alice".into(),
            audience: vec!["grit".into()],
            capabilities: vec!["delegation:token:*:delegate".into()],
            scope: "delegation:token:*:delegate".into(),
            issued_by: "grit".into(),
            depth: if parent.is_some() { 1 } else { 0 },
            issued_at: 100,
            expires_at: 1000,
            revoked_at: None,
            trace_id: Some("trace-1".into()),
            act: None,
        }
    }

    #[test]
    fn token_lineage_and_revocation_cascade() {
        let store = Store::open_in_memory().unwrap();
        store.insert_token(&record("root", None, "root")).unwrap();
        store
            .insert_token(&record("child", Some("root"), "root"))
            .unwrap();
        store
            .insert_token(&record("grandchild", Some("child"), "root"))
            .unwrap();
        assert_eq!(store.count_active_tokens(100).unwrap(), 3);
        assert_eq!(store.revoke_cascade("child", 200).unwrap(), 2);
        assert!(
            store
                .find_token("root")
                .unwrap()
                .unwrap()
                .revoked_at
                .is_none()
        );
        assert_eq!(
            store.find_token("child").unwrap().unwrap().revoked_at,
            Some(200)
        );
        assert_eq!(
            store.find_token("grandchild").unwrap().unwrap().revoked_at,
            Some(200)
        );
        assert_eq!(store.revoke_cascade("child", 300).unwrap(), 0);
        assert_eq!(store.count_active_tokens(100).unwrap(), 1);
        assert_eq!(store.count_active_tokens(1001).unwrap(), 0);
        let revocations = store.revocations_since(150).unwrap();
        assert_eq!(revocations.len(), 2);
        assert_eq!(revocations[0].root_jti, "root");
    }

    #[test]
    fn persists_across_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("whittle.db");
        {
            let store = Store::open(&path).unwrap();
            store
                .create_service("grit", "grit", &util::hash_secret("secret"))
                .unwrap();
            store
                .put_schema(&crate::schema::delegation_schema())
                .unwrap();
            store.insert_token(&record("root", None, "root")).unwrap();
        }
        let store = Store::open(&path).unwrap();
        let service = store.find_service("grit").unwrap().unwrap();
        assert!(service.verify_secret("secret"));
        assert!(!service.verify_secret("wrong"));
        assert!(store.get_schema("delegation").unwrap().is_some());
        assert!(store.find_token("root").unwrap().is_some());
    }
}
