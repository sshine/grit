//! Generic content-keyed cache primitive for Grit CI.
//!
//! A **cache entry** belongs to a repository and a logical scope, is keyed by
//! a printable key, and stores an opaque content-addressed archive. The server
//! stores archive bytes beside SQLite and release assets; metadata lives in the
//! `cache_entries` table. Entries are immutable in content per save (a save
//! replaces the previous archive for the same scope and key) and are bounded
//! by a retention policy that prunes least-recently-accessed entries.

pub mod archive;
pub mod http;
pub mod store;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use archive::{ArchiveError, PackSummary, UnpackSummary, pack_paths, unpack_paths};
pub use http::HttpCacheTransport;
pub use store::{CacheBlobError, CacheStore, StoredCacheBlob, prune_cache};

/// Default maximum size of a single cache archive (2 GiB).
pub const DEFAULT_CACHE_ENTRY_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default maximum number of entries retained in one repository/scope.
pub const DEFAULT_CACHE_MAX_ENTRIES_PER_SCOPE: usize = 20;
/// Default maximum total bytes retained in one repository/scope (10 GiB).
pub const DEFAULT_CACHE_MAX_BYTES_PER_SCOPE: u64 = 10 * 1024 * 1024 * 1024;
/// Default maximum age since last access before an entry is pruned (30 days).
pub const DEFAULT_CACHE_MAX_AGE_SECONDS: u64 = 30 * 24 * 60 * 60;
/// Default logical scope for the generic cache action.
pub const DEFAULT_CACHE_SCOPE: &str = "default";
/// Standard scope for the built-in Nix cache action.
pub const NIX_CACHE_SCOPE: &str = "nix-cache";

/// Maximum key/restore-prefix length in bytes.
pub const MAX_CACHE_KEY_LEN: usize = 512;
/// Maximum scope length in bytes.
pub const MAX_CACHE_SCOPE_LEN: usize = 64;

/// Path of a repository's cache collection (list/prune base).
pub fn cache_collection_path(org: &str, repo: &str) -> String {
    format!("/api/v1/orgs/{org}/repos/{repo}/cache")
}

/// Path for restoring one archive (or the newest matching restore-key prefix).
pub fn cache_restore_path(org: &str, repo: &str) -> String {
    format!("{}/restore", cache_collection_path(org, repo))
}

/// Path for uploading or deleting one cache archive.
pub fn cache_archive_path(org: &str, repo: &str) -> String {
    format!("{}/archive", cache_collection_path(org, repo))
}

/// Path for pruning cache entries.
pub fn cache_prune_path(org: &str, repo: &str) -> String {
    format!("{}/prune", cache_collection_path(org, repo))
}

/// Metadata for one cache entry returned by the API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheEntryRecord {
    pub scope: String,
    pub key: String,
    pub size: u64,
    pub sha256: String,
    pub created_at: i64,
    pub accessed_at: i64,
    pub accessed_count: u64,
}

/// Response listing the entries visible for a repository.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheList {
    pub entries: Vec<CacheEntryRecord>,
    pub total_bytes: u64,
}

/// Retention/prune policy. All limits are optional; omitted limits are not
/// enforced for that call.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePrunePolicy {
    /// Restrict the prune to one scope; `None` prunes all scopes in the repo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Keep at most this many entries in the matching set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<usize>,
    /// Keep total archive bytes at or below this value in the matching set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Remove entries whose last access is at least this old.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_seconds: Option<u64>,
}

impl CachePrunePolicy {
    /// Default bounded retention applied after every save.
    pub fn default_for_scope(scope: &str) -> Self {
        Self {
            scope: Some(scope.to_string()),
            max_entries: Some(DEFAULT_CACHE_MAX_ENTRIES_PER_SCOPE),
            max_bytes: Some(DEFAULT_CACHE_MAX_BYTES_PER_SCOPE),
            max_age_seconds: Some(DEFAULT_CACHE_MAX_AGE_SECONDS),
        }
    }
}

/// Result of a prune operation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePruneReport {
    pub removed_entries: u64,
    pub removed_bytes: u64,
    pub remaining_entries: u64,
    pub remaining_bytes: u64,
}

/// A restored cache lookup result returned by the transport layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredCache {
    pub scope: String,
    pub key: String,
    pub sha256: String,
    pub size: u64,
}

/// Validate a logical cache scope name.
pub fn validate_scope(scope: &str) -> Result<(), String> {
    if scope.is_empty() || scope.len() > MAX_CACHE_SCOPE_LEN {
        return Err(format!(
            "cache scope must be between 1 and {MAX_CACHE_SCOPE_LEN} characters"
        ));
    }
    if !scope
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-'))
    {
        return Err(format!(
            "invalid cache scope `{scope}`: use ASCII letters, digits, `.`, `_` or `-`"
        ));
    }
    Ok(())
}

/// Validate a cache key or restore-key prefix.
pub fn validate_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > MAX_CACHE_KEY_LEN {
        return Err(format!(
            "cache key must be between 1 and {MAX_CACHE_KEY_LEN} characters"
        ));
    }
    if !key.chars().all(|character| character.is_ascii_graphic()) {
        return Err(format!(
            "invalid cache key `{key}`: use printable ASCII characters without whitespace"
        ));
    }
    Ok(())
}

/// Parse a newline-separated list of restore-key prefixes.
pub fn parse_restore_keys(input: &str) -> Result<Vec<String>, String> {
    let mut prefixes = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        validate_key(trimmed)?;
        prefixes.push(trimmed.to_string());
    }
    Ok(prefixes)
}

/// Split a newline-separated `path` input into non-empty trimmed lines.
pub fn parse_paths(input: &str) -> Vec<String> {
    input
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// Lowercase hexadecimal SHA-256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

/// Parse a standalone SHA-256 header value if it looks complete.
pub fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|character| character.is_ascii_hexdigit())
}

/// Canonicalize a JSON value with object keys sorted recursively so
/// fingerprinting does not depend on key insertion order or whitespace.
pub fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut output = String::from("{");
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(&serde_json::to_string(key).unwrap_or_default());
                output.push(':');
                output.push_str(&canonical_json(&map[key]));
            }
            output.push('}');
            output
        }
        serde_json::Value::Array(items) => {
            let mut output = String::from("[");
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(&canonical_json(item));
            }
            output.push(']');
            output
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn sanitize_nix_system(system: &str) -> String {
    let sanitized: String = system
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
                character
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('-');
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Derive a deterministic cache key for a Nix job from the contents of
/// `flake.lock` and the target Nix system.
///
/// The key is `nix-<system>-<32 hex digest>`. The digest is computed over the
/// canonical JSON of the whole lock file (sorted object keys, no whitespace),
/// so a lock file whose inputs change produces a new key while formatting-only
/// changes do not.
pub fn nix_lock_cache_key(lock_text: &str, system: &str) -> Result<String, String> {
    let value: serde_json::Value =
        serde_json::from_str(lock_text).map_err(|error| format!("parse flake.lock: {error}"))?;
    let nodes = value
        .get("nodes")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "flake.lock must contain a `nodes` object".to_string())?;
    if nodes.is_empty() {
        return Err("flake.lock `nodes` must not be empty".to_string());
    }
    let canonical = canonical_json(&value);
    let digest = sha256_hex(canonical.as_bytes());
    Ok(format!(
        "nix-{}-{}",
        sanitize_nix_system(system),
        &digest[..32]
    ))
}

/// Default restore-key prefix for a Nix cache key on a given system.
pub fn nix_lock_restore_prefix(system: &str) -> String {
    format!("nix-{}-", sanitize_nix_system(system))
}

/// A repository/scope/key tuple used to key cache entries.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheIdentity {
    pub org: String,
    pub repo: String,
    pub scope: String,
    pub key: String,
}

/// A shared reference to a cache transport, used by runner-side actions.
pub type SharedCacheTransport = Arc<dyn CacheTransport>;

/// Transport contract used by runner cache actions. Implemented over HTTP by
/// `grit-runner` and in memory in tests.
#[async_trait::async_trait]
pub trait CacheTransport: Send + Sync {
    async fn restore(
        &self,
        scope: &str,
        key: &str,
        restore_keys: &[String],
        destination: &std::path::Path,
    ) -> Result<Option<RestoredCache>, String>;

    async fn save(
        &self,
        scope: &str,
        key: &str,
        archive: &std::path::Path,
    ) -> Result<CacheEntryRecord, String>;

    async fn prune(&self, policy: &CachePrunePolicy) -> Result<CachePruneReport, String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK_A: &str = r#"{
      "nodes": {
        "nixpkgs": {
          "locked": {
            "lastModified": 1700000000,
            "narHash": "sha256-aaa",
            "rev": "1111111111111111111111111111111111111111",
            "type": "github",
            "owner": "NixOS",
            "repo": "nixpkgs"
          },
          "original": {
            "type": "github",
            "owner": "NixOS",
            "repo": "nixpkgs"
          }
        },
        "root": {
          "inputs": { "nixpkgs": "nixpkgs" }
        }
      },
      "root": "root",
      "version": 7
    }"#;

    const LOCK_A_REORDERED: &str = r#"{"version":7,"root":"root","nodes":{"root":{"inputs":{"nixpkgs":"nixpkgs"}},"nixpkgs":{"original":{"repo":"nixpkgs","owner":"NixOS","type":"github"},"locked":{"repo":"nixpkgs","owner":"NixOS","type":"github","rev":"1111111111111111111111111111111111111111","narHash":"sha256-aaa","lastModified":1700000000}}}}"#;

    const LOCK_B: &str = r#"{
      "nodes": {
        "nixpkgs": {
          "locked": {
            "lastModified": 1700000000,
            "narHash": "sha256-bbb",
            "rev": "2222222222222222222222222222222222222222",
            "type": "github",
            "owner": "NixOS",
            "repo": "nixpkgs"
          }
        },
        "root": {
          "inputs": { "nixpkgs": "nixpkgs" }
        }
      },
      "root": "root",
      "version": 7
    }"#;

    #[test]
    fn nix_lock_key_is_deterministic_across_formatting_and_key_order() {
        let a = nix_lock_cache_key(LOCK_A, "x86_64-linux").unwrap();
        let reordered = nix_lock_cache_key(LOCK_A_REORDERED, "x86_64-linux").unwrap();
        assert_eq!(a, reordered);
        assert!(a.starts_with("nix-x86_64-linux-"), "{a}");
        assert_eq!(a.len(), "nix-x86_64-linux-".len() + 32);
    }

    #[test]
    fn nix_lock_key_changes_when_inputs_or_system_change() {
        let a = nix_lock_cache_key(LOCK_A, "x86_64-linux").unwrap();
        let b = nix_lock_cache_key(LOCK_B, "x86_64-linux").unwrap();
        let mac = nix_lock_cache_key(LOCK_A, "aarch64-darwin").unwrap();
        assert_ne!(a, b);
        assert_ne!(a, mac);
        assert_ne!(
            nix_lock_restore_prefix("x86_64-linux"),
            nix_lock_restore_prefix("aarch64-darwin")
        );
    }

    #[test]
    fn nix_lock_key_rejects_malformed_lock_files() {
        assert!(nix_lock_cache_key("not json", "x86_64-linux").is_err());
        assert!(nix_lock_cache_key(r#"{"root":"root"}"#, "x86_64-linux").is_err());
        assert!(nix_lock_cache_key(r#"{"nodes":{}}"#, "x86_64-linux").is_err());
    }

    #[test]
    fn validates_cache_scopes_and_keys() {
        assert!(validate_scope("default").is_ok());
        assert!(validate_scope("nix-cache_v1").is_ok());
        assert!(validate_scope("").is_err());
        assert!(validate_scope("bad scope").is_err());
        assert!(validate_scope("bad/scope").is_err());

        assert!(validate_key("Linux-rust-abc").is_ok());
        assert!(validate_key("nix-x86_64-linux-abc").is_ok());
        assert!(validate_key("").is_err());
        assert!(validate_key("has space").is_err());
        assert!(validate_key(&"x".repeat(MAX_CACHE_KEY_LEN + 1)).is_err());
    }

    #[test]
    fn parses_restore_keys_and_paths() {
        let keys = parse_restore_keys("Linux-rust-\n\n  Linux-  \r\n").unwrap();
        assert_eq!(keys, vec!["Linux-rust-", "Linux-"]);
        assert!(parse_restore_keys("bad key").is_err());
        let paths = parse_paths("target\n\n ~/.cache/x \n");
        assert_eq!(paths, vec!["target", "~/.cache/x"]);
    }
}
