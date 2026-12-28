//! HTTP client for the repository cache API.
//!
//! Shared by the runner-side cache actions and exercised directly by the
//! server integration tests so the client and server wire format stay aligned.

use std::path::Path;

use async_trait::async_trait;

use crate::cache::{
    CacheEntryRecord, CachePrunePolicy, CachePruneReport, CacheTransport, RestoredCache,
    cache_archive_path, cache_prune_path, cache_restore_path, sha256_hex,
};

/// HTTP implementation of [`CacheTransport`] talking to one repository's
/// cache endpoints with a bearer token (normally a job token).
pub struct HttpCacheTransport {
    http: reqwest::Client,
    base: String,
    token: String,
    org: String,
    repo: String,
}

impl HttpCacheTransport {
    pub fn new(
        http: reqwest::Client,
        base: impl Into<String>,
        token: impl Into<String>,
        org: impl Into<String>,
        repo: impl Into<String>,
    ) -> Self {
        Self {
            http,
            base: base.into().trim_end_matches('/').to_string(),
            token: token.into(),
            org: org.into(),
            repo: repo.into(),
        }
    }
}

#[async_trait]
impl CacheTransport for HttpCacheTransport {
    async fn restore(
        &self,
        scope: &str,
        key: &str,
        restore_keys: &[String],
        destination: &Path,
    ) -> Result<Option<RestoredCache>, String> {
        let restore_keys = restore_keys.join("\n");
        let url = format!("{}{}", self.base, cache_restore_path(&self.org, &self.repo));
        let response = self
            .http
            .get(&url)
            .bearer_auth(&self.token)
            .query(&[
                ("scope", scope),
                ("key", key),
                ("restore_keys", restore_keys.as_str()),
            ])
            .send()
            .await
            .map_err(|error| format!("request cache restore: {error}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(format!("cache restore returned HTTP {status}: {body}"));
        }
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string)
        };
        let matched_key = header("x-grit-cache-key")
            .ok_or_else(|| "cache restore response is missing x-grit-cache-key".to_string())?;
        let matched_scope = header("x-grit-cache-scope").unwrap_or_else(|| scope.to_string());
        let sha256 = header("x-grit-cache-sha256").unwrap_or_default();
        let size = header("x-grit-cache-size")
            .or_else(|| header("x-grit-cache-length"))
            .and_then(|value| value.parse::<u64>().ok())
            .or_else(|| response.content_length())
            .unwrap_or(0);
        let bytes = response
            .bytes()
            .await
            .map_err(|error| format!("read cache archive response: {error}"))?;
        if let Some(parent) = destination.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|error| format!("create cache download directory: {error}"))?;
        }
        tokio::fs::write(destination, &bytes)
            .await
            .map_err(|error| format!("write cache archive download: {error}"))?;
        Ok(Some(RestoredCache {
            scope: matched_scope,
            key: matched_key,
            sha256,
            size,
        }))
    }

    async fn save(
        &self,
        scope: &str,
        key: &str,
        archive: &Path,
    ) -> Result<CacheEntryRecord, String> {
        let bytes = tokio::fs::read(archive)
            .await
            .map_err(|error| format!("read cache archive for upload: {error}"))?;
        let sha256 = sha256_hex(&bytes);
        let url = format!("{}{}", self.base, cache_archive_path(&self.org, &self.repo));
        let response = self
            .http
            .put(&url)
            .bearer_auth(&self.token)
            .query(&[("scope", scope), ("key", key)])
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header("x-grit-content-sha256", &sha256)
            .body(bytes)
            .send()
            .await
            .map_err(|error| format!("request cache save: {error}"))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(format!("cache save returned HTTP {status}: {body}"));
        }
        response
            .json::<CacheEntryRecord>()
            .await
            .map_err(|error| format!("decode cache save response: {error}"))
    }

    async fn prune(&self, policy: &CachePrunePolicy) -> Result<CachePruneReport, String> {
        let url = format!("{}{}", self.base, cache_prune_path(&self.org, &self.repo));
        let response = self
            .http
            .post(&url)
            .bearer_auth(&self.token)
            .json(policy)
            .send()
            .await
            .map_err(|error| format!("request cache prune: {error}"))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(format!("cache prune returned HTTP {status}: {body}"));
        }
        response
            .json::<CachePruneReport>()
            .await
            .map_err(|error| format!("decode cache prune response: {error}"))
    }
}
