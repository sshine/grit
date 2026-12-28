//! Filesystem storage and SQLite indexing for cache entries.
//!
//! Archive bytes live below the cache root beside SQLite and release assets.
//! Uploads are streamed into a temporary file and renamed into place only after
//! the complete body and size check succeed, so partial writes never appear as
//! cache entries.

use std::path::{Path, PathBuf};

use axum::body::Bytes;
use futures_util::StreamExt as _;
use rusqlite::{OptionalExtension, params};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncWriteExt as _;

use crate::cache::{
    CacheEntryRecord, CacheList, CachePrunePolicy, CachePruneReport, DEFAULT_CACHE_SCOPE,
};
use crate::store::{Store, StoreError};

/// Error returned by the cache blob store.
#[derive(Debug, thiserror::Error)]
pub enum CacheBlobError {
    #[error("cache archive exceeds the {0} byte upload limit")]
    TooLarge(u64),
    #[error("invalid cache archive upload: {0}")]
    Invalid(String),
    #[error("cache archive write failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Result of storing a cache archive blob.
#[derive(Clone, Debug)]
pub struct StoredCacheBlob {
    pub storage_name: String,
    pub size: u64,
    pub sha256: String,
}

/// Cache archive bytes stored in a directory beside SQLite, while metadata
/// lives in the `cache_entries` table.
#[derive(Clone, Debug)]
pub struct CacheStore {
    root: PathBuf,
    max_bytes: u64,
}

impl CacheStore {
    pub fn new(root: PathBuf, max_bytes: u64) -> Result<Self, CacheBlobError> {
        std::fs::create_dir_all(&root).map_err(CacheBlobError::Io)?;
        Ok(Self { root, max_bytes })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    pub fn path_for(&self, storage_name: &str) -> PathBuf {
        self.root.join(storage_name)
    }

    pub async fn store_stream<S, E>(
        &self,
        expected_length: Option<u64>,
        mut stream: S,
    ) -> Result<StoredCacheBlob, CacheBlobError>
    where
        S: futures_util::Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        if let Some(expected) = expected_length
            && expected > self.max_bytes
        {
            return Err(CacheBlobError::TooLarge(self.max_bytes));
        }
        let storage_name = uuid::Uuid::new_v4().to_string();
        let temp_path = self
            .root
            .join(format!(".upload-{}-{}", storage_name, std::process::id()));
        let final_path = self.root.join(&storage_name);
        let mut file = match tokio::fs::File::create(&temp_path).await {
            Ok(file) => file,
            Err(error) => return Err(CacheBlobError::Io(error)),
        };
        let mut hasher = Sha256::new();
        let mut size = 0u64;
        let mut failure = None;
        while let Some(chunk) = stream.next().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(error) => {
                    failure = Some(CacheBlobError::Invalid(error.to_string()));
                    break;
                }
            };
            let next_size = size.saturating_add(chunk.len() as u64);
            if next_size > self.max_bytes {
                failure = Some(CacheBlobError::TooLarge(self.max_bytes));
                break;
            }
            if let Err(error) = file.write_all(&chunk).await {
                failure = Some(CacheBlobError::Io(error));
                break;
            }
            hasher.update(&chunk);
            size = next_size;
        }
        if failure.is_none() && expected_length.is_some_and(|expected| expected != size) {
            failure = Some(CacheBlobError::Invalid(format!(
                "content length did not match uploaded bytes ({size})"
            )));
        }
        if failure.is_none()
            && let Err(error) = file.flush().await
        {
            failure = Some(CacheBlobError::Io(error));
        }
        drop(file);
        if let Some(error) = failure {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return Err(error);
        }
        if let Err(error) = tokio::fs::rename(&temp_path, &final_path).await {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return Err(CacheBlobError::Io(error));
        }
        let digest = hasher.finalize();
        let sha256 = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        Ok(StoredCacheBlob {
            storage_name,
            size,
            sha256,
        })
    }

    pub fn remove(&self, storage_name: &str) {
        let _ = std::fs::remove_file(self.path_for(storage_name));
    }

    pub fn remove_many(&self, names: &[String]) {
        for name in names {
            self.remove(name);
        }
    }
}

#[derive(Clone, Debug)]
pub struct CacheRow {
    pub id: i64,
    pub storage_name: String,
    pub record: CacheEntryRecord,
}

impl CacheRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            storage_name: row.get(1)?,
            record: CacheEntryRecord {
                scope: row.get(2)?,
                key: row.get(3)?,
                size: row.get::<_, i64>(4)? as u64,
                sha256: row.get(5)?,
                created_at: row.get(6)?,
                accessed_at: row.get(7)?,
                accessed_count: row.get::<_, i64>(8)? as u64,
            },
        })
    }
}

const CACHE_COLUMNS: &str =
    "id, storage_name, scope, key, size, sha256, created_at, accessed_at, accessed_count";

impl Store {
    pub fn cache_list(&self, repo_id: i64, scope: Option<&str>) -> Result<CacheList, StoreError> {
        let connection = self.lock()?;
        let rows = list_cache_rows(&connection, repo_id, scope)?;
        let total_bytes = rows
            .iter()
            .fold(0u64, |total, row| total.saturating_add(row.record.size));
        Ok(CacheList {
            entries: rows.into_iter().map(|row| row.record).collect(),
            total_bytes,
        })
    }

    pub fn cache_find_exact(
        &self,
        repo_id: i64,
        scope: &str,
        key: &str,
    ) -> Result<Option<CacheRow>, StoreError> {
        let connection = self.lock()?;
        let sql = format!(
            "SELECT {CACHE_COLUMNS} FROM cache_entries
             WHERE repo_id = ?1 AND scope = ?2 AND key = ?3"
        );
        connection
            .query_row(&sql, params![repo_id, scope, key], CacheRow::from_row)
            .optional()
            .map_err(StoreError::from)
    }

    pub fn cache_find_prefix(
        &self,
        repo_id: i64,
        scope: &str,
        prefix: &str,
    ) -> Result<Option<CacheRow>, StoreError> {
        let connection = self.lock()?;
        let sql = format!(
            "SELECT {CACHE_COLUMNS} FROM cache_entries
             WHERE repo_id = ?1 AND scope = ?2
               AND substr(key, 1, length(?3)) = ?3
             ORDER BY created_at DESC, id DESC LIMIT 1"
        );
        connection
            .query_row(&sql, params![repo_id, scope, prefix], CacheRow::from_row)
            .optional()
            .map_err(StoreError::from)
    }

    pub fn cache_touch(&self, id: i64, now: i64) -> Result<(), StoreError> {
        let connection = self.lock()?;
        connection.execute(
            "UPDATE cache_entries
             SET accessed_at = ?1, accessed_count = accessed_count + 1
             WHERE id = ?2",
            params![now, id],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cache_put(
        &self,
        repo_id: i64,
        scope: &str,
        key: &str,
        size: u64,
        sha256: &str,
        storage_name: &str,
        now: i64,
    ) -> Result<(CacheEntryRecord, Option<String>), StoreError> {
        let connection = self.lock()?;
        let old_storage: Option<String> = connection
            .query_row(
                "SELECT storage_name FROM cache_entries
                 WHERE repo_id = ?1 AND scope = ?2 AND key = ?3",
                params![repo_id, scope, key],
                |row| row.get(0),
            )
            .optional()?;
        connection.execute(
            "INSERT INTO cache_entries(
                repo_id, scope, key, size, sha256, storage_name,
                created_at, accessed_at, accessed_count
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 0)
             ON CONFLICT(repo_id, scope, key) DO UPDATE SET
                size = excluded.size,
                sha256 = excluded.sha256,
                storage_name = excluded.storage_name,
                created_at = excluded.created_at,
                accessed_at = excluded.accessed_at,
                accessed_count = 0",
            params![repo_id, scope, key, size as i64, sha256, storage_name, now],
        )?;
        let record = connection.query_row(
            "SELECT scope, key, size, sha256, created_at, accessed_at, accessed_count
             FROM cache_entries WHERE repo_id = ?1 AND scope = ?2 AND key = ?3",
            params![repo_id, scope, key],
            |row| {
                Ok(CacheEntryRecord {
                    scope: row.get(0)?,
                    key: row.get(1)?,
                    size: row.get::<_, i64>(2)? as u64,
                    sha256: row.get(3)?,
                    created_at: row.get(4)?,
                    accessed_at: row.get(5)?,
                    accessed_count: row.get::<_, i64>(6)? as u64,
                })
            },
        )?;
        Ok((record, old_storage))
    }

    pub fn cache_delete(
        &self,
        repo_id: i64,
        scope: &str,
        key: &str,
    ) -> Result<Option<CacheRow>, StoreError> {
        let connection = self.lock()?;
        let sql = format!(
            "SELECT {CACHE_COLUMNS} FROM cache_entries
             WHERE repo_id = ?1 AND scope = ?2 AND key = ?3"
        );
        let row = connection
            .query_row(&sql, params![repo_id, scope, key], CacheRow::from_row)
            .optional()?;
        if row.is_some() {
            connection.execute(
                "DELETE FROM cache_entries WHERE repo_id = ?1 AND scope = ?2 AND key = ?3",
                params![repo_id, scope, key],
            )?;
        }
        Ok(row)
    }

    /// Remove a specific entry id and return its storage name, if it existed.
    pub fn cache_delete_by_id(&self, id: i64) -> Result<Option<String>, StoreError> {
        let connection = self.lock()?;
        let storage: Option<String> = connection
            .query_row(
                "SELECT storage_name FROM cache_entries WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        if storage.is_some() {
            connection.execute("DELETE FROM cache_entries WHERE id = ?1", params![id])?;
        }
        Ok(storage)
    }

    pub fn cache_rows(
        &self,
        repo_id: i64,
        scope: Option<&str>,
    ) -> Result<Vec<CacheRow>, StoreError> {
        let connection = self.lock()?;
        list_cache_rows(&connection, repo_id, scope)
    }

    pub fn cache_storage_names_for_repo(&self, repo_id: i64) -> Result<Vec<String>, StoreError> {
        let connection = self.lock()?;
        let mut statement =
            connection.prepare("SELECT storage_name FROM cache_entries WHERE repo_id = ?1")?;
        let rows = statement.query_map(params![repo_id], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn cache_storage_names_for_org(&self, org_id: i64) -> Result<Vec<String>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(
            "SELECT cache_entries.storage_name
             FROM cache_entries
             JOIN repos ON repos.id = cache_entries.repo_id
             WHERE repos.org_id = ?1",
        )?;
        let rows = statement.query_map(params![org_id], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Return the repository id owning the workflow job, used to let a job
    /// token save cache entries for its own repository.
    pub fn repo_id_for_job(&self, job_id: i64) -> Result<Option<i64>, StoreError> {
        let connection = self.lock()?;
        connection
            .query_row(
                "SELECT r.repo_id FROM workflow_jobs j
                 JOIN workflow_runs r ON r.id = j.run_id
                 WHERE j.id = ?1",
                params![job_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::from)
    }
}

fn list_cache_rows(
    connection: &rusqlite::Connection,
    repo_id: i64,
    scope: Option<&str>,
) -> Result<Vec<CacheRow>, StoreError> {
    let sql = match scope {
        Some(_) => format!(
            "SELECT {CACHE_COLUMNS} FROM cache_entries
             WHERE repo_id = ?1 AND scope = ?2
             ORDER BY accessed_at DESC, id DESC"
        ),
        None => format!(
            "SELECT {CACHE_COLUMNS} FROM cache_entries
             WHERE repo_id = ?1
             ORDER BY accessed_at DESC, id DESC"
        ),
    };
    let mut statement = connection.prepare(&sql)?;
    let rows = match scope {
        Some(scope) => statement.query_map(params![repo_id, scope], CacheRow::from_row)?,
        None => statement.query_map(params![repo_id], CacheRow::from_row)?,
    };
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(StoreError::from)
}

/// Prune cache entries matching `policy` in one repository.
///
/// Least-recently-accessed entries are removed until the entry-count and byte
/// bounds hold; entries at least `max_age_seconds` old since last access are
/// always removed. Files are deleted from the blob store as well as metadata
/// from SQLite.
pub fn prune_cache(
    store: &Store,
    cache: &CacheStore,
    repo_id: i64,
    policy: &CachePrunePolicy,
    now: i64,
) -> Result<CachePruneReport, String> {
    if let Some(scope) = &policy.scope {
        crate::cache::validate_scope(scope)?;
    }
    let rows = store
        .cache_rows(repo_id, policy.scope.as_deref())
        .map_err(|error| error.to_string())?;
    let total_entries = rows.len() as u64;
    let total_bytes = rows
        .iter()
        .fold(0u64, |total, row| total.saturating_add(row.record.size));

    // Most recently accessed first; entries kept in that order up to bounds.
    let mut ordered = rows;
    ordered.sort_by(|left, right| {
        right
            .record
            .accessed_at
            .cmp(&left.record.accessed_at)
            .then_with(|| right.id.cmp(&left.id))
    });
    let mut kept_entries = 0usize;
    let mut kept_bytes = 0u64;
    let mut removed_ids = Vec::new();
    let mut removed_entries = 0u64;
    let mut removed_bytes = 0u64;
    for row in ordered {
        let too_old = policy
            .max_age_seconds
            .is_some_and(|max_age| now.saturating_sub(row.record.accessed_at) >= max_age as i64);
        let over_count = policy
            .max_entries
            .is_some_and(|max_entries| kept_entries >= max_entries);
        let over_bytes = policy
            .max_bytes
            .is_some_and(|max_bytes| kept_bytes.saturating_add(row.record.size) > max_bytes);
        if too_old || over_count || over_bytes {
            removed_entries += 1;
            removed_bytes = removed_bytes.saturating_add(row.record.size);
            removed_ids.push(row.id);
        } else {
            kept_entries += 1;
            kept_bytes = kept_bytes.saturating_add(row.record.size);
        }
    }
    let mut removed_storage = Vec::new();
    for id in removed_ids {
        if let Some(storage) = store
            .cache_delete_by_id(id)
            .map_err(|error| error.to_string())?
        {
            removed_storage.push(storage);
        }
    }
    cache.remove_many(&removed_storage);
    Ok(CachePruneReport {
        removed_entries,
        removed_bytes,
        remaining_entries: total_entries.saturating_sub(removed_entries),
        remaining_bytes: total_bytes.saturating_sub(removed_bytes),
    })
}

/// Helper used by the server tests and CLI-like callers that need default scope.
pub fn default_scope(scope: Option<&str>) -> Result<String, String> {
    let scope = scope.unwrap_or(DEFAULT_CACHE_SCOPE);
    crate::cache::validate_scope(scope)?;
    Ok(scope.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::sha256_hex;
    use futures_util::stream;

    fn blob_stream(
        chunks: Vec<Vec<u8>>,
    ) -> impl futures_util::Stream<Item = Result<Bytes, String>> + Unpin {
        stream::iter(chunks.into_iter().map(|chunk| Ok(Bytes::from(chunk))))
    }

    #[tokio::test]
    async fn store_stream_writes_atomically_and_rejects_oversized_uploads() {
        let directory = tempfile::tempdir().unwrap();
        let cache = CacheStore::new(directory.path().join("cache"), 8).unwrap();
        let stored = cache
            .store_stream(
                Some(5),
                Box::pin(blob_stream(vec![b"hel".to_vec(), b"lo".to_vec()])),
            )
            .await
            .unwrap();
        assert_eq!(stored.size, 5);
        assert_eq!(stored.sha256, sha256_hex(b"hello"));
        assert_eq!(
            std::fs::read(cache.path_for(&stored.storage_name)).unwrap(),
            b"hello"
        );

        let error = cache
            .store_stream(
                None,
                Box::pin(blob_stream(vec![b"1234".to_vec(), b"567890".to_vec()])),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, CacheBlobError::TooLarge(8)));
        let entries: Vec<_> = std::fs::read_dir(cache.root()).unwrap().collect();
        assert_eq!(entries.len(), 1, "failed upload leaked temp file");
    }

    #[tokio::test]
    async fn store_stream_rejects_length_mismatch() {
        let directory = tempfile::tempdir().unwrap();
        let cache = CacheStore::new(directory.path().join("cache"), 16).unwrap();
        let error = cache
            .store_stream(Some(5), Box::pin(blob_stream(vec![b"abc".to_vec()])))
            .await
            .unwrap_err();
        assert!(matches!(error, CacheBlobError::Invalid(_)));
        assert!(std::fs::read_dir(cache.root()).unwrap().next().is_none());
    }
}
