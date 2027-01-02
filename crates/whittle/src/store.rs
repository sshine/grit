//! SQLite persistence for services, schemas, token lineage and revocations.

use std::collections::HashMap;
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

/// Lifecycle state of a persisted token at a particular instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenStatus {
    Active,
    Expired,
    Revoked,
}

impl TokenRecord {
    pub fn status(&self, now: u64) -> TokenStatus {
        if self.revoked_at.is_some() {
            TokenStatus::Revoked
        } else if self.expires_at <= now {
            TokenStatus::Expired
        } else {
            TokenStatus::Active
        }
    }
}

/// Token counts that partition the persisted rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenCounts {
    pub total: u64,
    pub active: u64,
    pub expired: u64,
    pub revoked: u64,
}

impl TokenCounts {
    fn add(&mut self, status: TokenStatus) {
        self.total += 1;
        match status {
            TokenStatus::Active => self.active += 1,
            TokenStatus::Expired => self.expired += 1,
            TokenStatus::Revoked => self.revoked += 1,
        }
    }
}

/// Filter for the token list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenFilter {
    All,
    Active,
    Expired,
    Revoked,
}

/// A registered service together with its schema and issuance totals.
#[derive(Debug, Clone)]
pub struct ServiceOverview {
    pub name: String,
    pub namespace: String,
    pub created_at: u64,
    pub schema: Option<Schema>,
    pub schema_updated_at: Option<u64>,
    pub tokens: TokenCounts,
}

/// One page of tokens and the unpaginated total.
#[derive(Debug, Clone)]
pub struct TokenPage {
    pub items: Vec<TokenRecord>,
    pub total: u64,
}

/// A pending OIDC login transaction.
#[derive(Debug, Clone)]
pub struct LoginState {
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
    pub return_to: String,
    pub expires_at: u64,
}

/// An authenticated browser session loaded from the store.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub subject: String,
    pub display_name: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
    pub created_at: u64,
    pub expires_at: u64,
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
             CREATE INDEX IF NOT EXISTS tokens_revoked_at ON tokens(revoked_at);
             CREATE TABLE IF NOT EXISTS ui_login_states (
                 state TEXT PRIMARY KEY,
                 nonce TEXT NOT NULL,
                 code_verifier TEXT NOT NULL,
                 return_to TEXT NOT NULL,
                 expires_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS ui_sessions (
                 id_hash TEXT PRIMARY KEY,
                 subject TEXT NOT NULL,
                 display_name TEXT NOT NULL,
                 email TEXT,
                 groups_json TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS ui_sessions_expires_at ON ui_sessions(expires_at);",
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

    /// Count every persisted token, partitioned into active, expired and revoked.
    pub fn token_counts(&self, now: u64) -> Result<TokenCounts, StoreError> {
        let connection = self.lock()?;
        token_counts_query(&connection, now)
    }

    /// List services with their configured schema and token counts.
    pub fn list_service_overviews(&self, now: u64) -> Result<Vec<ServiceOverview>, StoreError> {
        let connection = self.lock()?;
        let mut counts = issued_by_counts(&connection, now)?;
        let mut statement = connection.prepare(
            "SELECT s.name, s.namespace, s.created_at, sc.schema_json, sc.updated_at
             FROM services s
             LEFT JOIN schemas sc ON sc.namespace = s.namespace
             ORDER BY s.name",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<i64>>(4)?,
            ))
        })?;
        let mut services = Vec::new();
        for row in rows {
            let (name, namespace, created_at, schema_json, schema_updated_at) = row?;
            let schema = schema_json
                .map(|json| serde_json::from_str::<Schema>(&json))
                .transpose()?;
            let tokens = counts.remove(&name).unwrap_or_default();
            services.push(ServiceOverview {
                name,
                namespace,
                created_at: created_at.max(0) as u64,
                schema,
                schema_updated_at: schema_updated_at.map(|value| value.max(0) as u64),
                tokens,
            });
        }
        Ok(services)
    }

    /// Aggregate issued tokens by their exact canonical capability strings.
    pub fn capability_usage(&self, now: u64) -> Result<HashMap<String, TokenCounts>, StoreError> {
        let connection = self.lock()?;
        let mut statement =
            connection.prepare("SELECT capabilities_json, revoked_at, expires_at FROM tokens")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut usage: HashMap<String, TokenCounts> = HashMap::new();
        for row in rows {
            let (json, revoked_at, expires_at) = row?;
            let capabilities: Vec<String> = serde_json::from_str(&json)?;
            let status = if revoked_at.is_some() {
                TokenStatus::Revoked
            } else if expires_at.max(0) as u64 <= now {
                TokenStatus::Expired
            } else {
                TokenStatus::Active
            };
            for capability in capabilities {
                usage.entry(capability).or_default().add(status);
            }
        }
        Ok(usage)
    }

    /// List tokens newest first, optionally filtered by lifecycle state.
    pub fn list_tokens(
        &self,
        now: u64,
        filter: TokenFilter,
        limit: u64,
        offset: u64,
    ) -> Result<TokenPage, StoreError> {
        let connection = self.lock()?;
        let filter = match filter {
            TokenFilter::All => "all",
            TokenFilter::Active => "active",
            TokenFilter::Expired => "expired",
            TokenFilter::Revoked => "revoked",
        };
        let condition = "CASE ?1
            WHEN 'active' THEN revoked_at IS NULL AND expires_at > ?2
            WHEN 'expired' THEN revoked_at IS NULL AND expires_at <= ?2
            WHEN 'revoked' THEN revoked_at IS NOT NULL
            ELSE 1 END";
        let total: i64 = connection.query_row(
            &format!("SELECT COUNT(*) FROM tokens WHERE {condition}"),
            params![filter, now as i64],
            |row| row.get(0),
        )?;
        let mut statement = connection.prepare(&format!(
            "SELECT jti, parent_jti, root_jti, subject, audience_json,
                    capabilities_json, scope, issued_by, depth, issued_at,
                    expires_at, revoked_at, trace_id, act_json
             FROM tokens WHERE {condition}
             ORDER BY issued_at DESC, jti DESC LIMIT ?3 OFFSET ?4"
        ))?;
        let rows = statement.query_map(
            params![filter, now as i64, limit as i64, offset as i64],
            token_from_row,
        )?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row??);
        }
        Ok(TokenPage {
            items,
            total: total.max(0) as u64,
        })
    }

    /// Return every token in one root lineage, ordered from root to leaves.
    pub fn token_lineage(&self, root_jti: &str) -> Result<Vec<TokenRecord>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT jti, parent_jti, root_jti, subject, audience_json,
                    capabilities_json, scope, issued_by, depth, issued_at,
                    expires_at, revoked_at, trace_id, act_json
             FROM tokens WHERE root_jti = ?1
             ORDER BY depth, issued_at, jti",
        )?;
        let rows = statement.query_map(params![root_jti], token_from_row)?;
        let mut tokens = Vec::new();
        for row in rows {
            tokens.push(row??);
        }
        Ok(tokens)
    }

    /// List revoked tokens newest revocation first.
    pub fn list_revocations(&self, limit: u64, offset: u64) -> Result<TokenPage, StoreError> {
        let connection = self.lock()?;
        let total: i64 = connection.query_row(
            "SELECT COUNT(*) FROM tokens WHERE revoked_at IS NOT NULL",
            [],
            |row| row.get(0),
        )?;
        let mut statement = connection.prepare(
            "SELECT jti, parent_jti, root_jti, subject, audience_json,
                    capabilities_json, scope, issued_by, depth, issued_at,
                    expires_at, revoked_at, trace_id, act_json
             FROM tokens WHERE revoked_at IS NOT NULL
             ORDER BY revoked_at DESC, jti DESC LIMIT ?1 OFFSET ?2",
        )?;
        let rows = statement.query_map(params![limit as i64, offset as i64], token_from_row)?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row??);
        }
        Ok(TokenPage {
            items,
            total: total.max(0) as u64,
        })
    }

    /// Persist a short-lived OIDC login transaction.
    pub fn insert_login_state(&self, state: &LoginState, now: u64) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "DELETE FROM ui_login_states WHERE expires_at <= ?1",
            params![now as i64],
        )?;
        connection.execute(
            "INSERT INTO ui_login_states (state, nonce, code_verifier, return_to, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                state.state,
                state.nonce,
                state.code_verifier,
                state.return_to,
                state.expires_at as i64
            ],
        )?;
        Ok(())
    }

    /// Fetch and consume a login transaction. Expiry is checked by the caller.
    pub fn take_login_state(&self, state: &str) -> Result<Option<LoginState>, StoreError> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction()?;
        let row = transaction
            .query_row(
                "SELECT state, nonce, code_verifier, return_to, expires_at
                 FROM ui_login_states WHERE state = ?1",
                params![state],
                |row| {
                    Ok(LoginState {
                        state: row.get(0)?,
                        nonce: row.get(1)?,
                        code_verifier: row.get(2)?,
                        return_to: row.get(3)?,
                        expires_at: row.get::<_, i64>(4)?.max(0) as u64,
                    })
                },
            )
            .optional()?;
        if row.is_some() {
            transaction.execute(
                "DELETE FROM ui_login_states WHERE state = ?1",
                params![state],
            )?;
        }
        transaction.commit()?;
        Ok(row)
    }

    /// Store a server-side browser session keyed by a hash of its cookie value.
    pub fn insert_session(
        &self,
        id_hash: &str,
        session: &SessionRecord,
        now: u64,
    ) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "DELETE FROM ui_sessions WHERE expires_at <= ?1",
            params![now as i64],
        )?;
        connection.execute(
            "DELETE FROM ui_login_states WHERE expires_at <= ?1",
            params![now as i64],
        )?;
        connection.execute(
            "INSERT INTO ui_sessions
                 (id_hash, subject, display_name, email, groups_json, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id_hash,
                session.subject,
                session.display_name,
                session.email,
                serde_json::to_string(&session.groups)?,
                session.created_at as i64,
                session.expires_at as i64
            ],
        )?;
        Ok(())
    }

    /// Load an unexpired browser session by the hash of its cookie value.
    pub fn find_session(
        &self,
        id_hash: &str,
        now: u64,
    ) -> Result<Option<SessionRecord>, StoreError> {
        let connection = self.lock()?;
        let row = connection
            .query_row(
                "SELECT subject, display_name, email, groups_json, created_at, expires_at
                 FROM ui_sessions WHERE id_hash = ?1 AND expires_at > ?2",
                params![id_hash, now as i64],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some((subject, display_name, email, groups_json, created_at, expires_at)) => {
                let groups: Vec<String> = serde_json::from_str(&groups_json)?;
                Ok(Some(SessionRecord {
                    subject,
                    display_name,
                    email,
                    groups,
                    created_at: created_at.max(0) as u64,
                    expires_at: expires_at.max(0) as u64,
                }))
            }
            None => Ok(None),
        }
    }

    /// Delete a browser session on logout.
    pub fn delete_session(&self, id_hash: &str) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "DELETE FROM ui_sessions WHERE id_hash = ?1",
            params![id_hash],
        )?;
        Ok(())
    }
}

fn token_counts_query(connection: &Connection, now: u64) -> Result<TokenCounts, StoreError> {
    let (total, active, expired, revoked): (i64, i64, i64, i64) = connection.query_row(
        "SELECT COUNT(*),
                COALESCE(SUM(CASE WHEN revoked_at IS NULL AND expires_at > ?1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN revoked_at IS NULL AND expires_at <= ?1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END), 0)
         FROM tokens",
        params![now as i64],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    Ok(TokenCounts {
        total: total.max(0) as u64,
        active: active.max(0) as u64,
        expired: expired.max(0) as u64,
        revoked: revoked.max(0) as u64,
    })
}

fn issued_by_counts(
    connection: &Connection,
    now: u64,
) -> Result<HashMap<String, TokenCounts>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT issued_by, COUNT(*),
                COALESCE(SUM(CASE WHEN revoked_at IS NULL AND expires_at > ?1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN revoked_at IS NULL AND expires_at <= ?1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END), 0)
         FROM tokens GROUP BY issued_by",
    )?;
    let rows = statement.query_map(params![now as i64], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(4)?,
        ))
    })?;
    let mut counts = HashMap::new();
    for row in rows {
        let (name, total, active, expired, revoked) = row?;
        counts.insert(
            name,
            TokenCounts {
                total: total.max(0) as u64,
                active: active.max(0) as u64,
                expired: expired.max(0) as u64,
                revoked: revoked.max(0) as u64,
            },
        );
    }
    Ok(counts)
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
