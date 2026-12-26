//! Release storage helpers: asset files, validation and generated notes.

use std::path::{Path, PathBuf};

use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::enroute::{BackendError, GitBackend};
use crate::model::{ReleaseAssetRecord, ReleaseRecord};

/// Default maximum size of a single release asset upload (256 MiB).
pub const DEFAULT_ASSET_MAX_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum AssetStoreError {
    #[error("asset exceeds the {0} byte upload limit")]
    TooLarge(u64),
    #[error("asset write failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid asset upload: {0}")]
    Invalid(String),
}

#[derive(Clone, Debug)]
pub struct StoredAsset {
    pub storage_name: String,
    pub size: u64,
    pub sha256: String,
}

/// Releases store asset bytes in a directory next to SQLite, while their
/// metadata lives in the database.
#[derive(Clone, Debug)]
pub struct AssetStore {
    root: PathBuf,
    max_bytes: u64,
}

impl AssetStore {
    pub fn new(root: PathBuf, max_bytes: u64) -> Result<Self, String> {
        std::fs::create_dir_all(&root)
            .map_err(|error| format!("create asset directory {}: {error}", root.display()))?;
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

    pub fn usage(&self) -> Option<StorageUsage> {
        filesystem_usage(&self.root)
    }

    pub async fn store_stream<S, E>(
        &self,
        expected_length: Option<u64>,
        mut stream: S,
    ) -> Result<StoredAsset, AssetStoreError>
    where
        S: futures_util::Stream<Item = Result<axum::body::Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        if let Some(expected) = expected_length
            && expected > self.max_bytes
        {
            return Err(AssetStoreError::TooLarge(self.max_bytes));
        }
        let storage_name = uuid::Uuid::new_v4().to_string();
        let temp_path = self
            .root
            .join(format!(".upload-{}-{}", storage_name, std::process::id()));
        let final_path = self.root.join(&storage_name);
        let mut file = match tokio::fs::File::create(&temp_path).await {
            Ok(file) => file,
            Err(error) => return Err(AssetStoreError::Io(error)),
        };
        let mut hasher = Sha256::new();
        let mut size = 0u64;
        let mut failure = None;
        while let Some(chunk) = stream.next().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(error) => {
                    failure = Some(AssetStoreError::Invalid(error.to_string()));
                    break;
                }
            };
            let next_size = size.saturating_add(chunk.len() as u64);
            if next_size > self.max_bytes {
                failure = Some(AssetStoreError::TooLarge(self.max_bytes));
                break;
            }
            if let Err(error) = file.write_all(&chunk).await {
                failure = Some(AssetStoreError::Io(error));
                break;
            }
            hasher.update(&chunk);
            size = next_size;
        }
        if failure.is_none() && expected_length.is_some_and(|expected| expected != size) {
            failure = Some(AssetStoreError::Invalid(format!(
                "content length did not match uploaded bytes ({size})"
            )));
        }
        if failure.is_none()
            && let Err(error) = file.flush().await
        {
            failure = Some(AssetStoreError::Io(error));
        }
        drop(file);
        if let Some(error) = failure {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return Err(error);
        }
        if let Err(error) = tokio::fs::rename(&temp_path, &final_path).await {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return Err(AssetStoreError::Io(error));
        }
        Ok(StoredAsset {
            storage_name,
            size,
            sha256: hex_lower(hasher.finalize().as_slice()),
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

fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageUsage {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
}

impl StorageUsage {
    pub fn used_percent(self) -> u64 {
        self.used_bytes
            .saturating_mul(100)
            .checked_div(self.total_bytes)
            .unwrap_or(0)
            .min(100)
    }
}

#[cfg(unix)]
fn filesystem_usage(path: &Path) -> Option<StorageUsage> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statvfs` initializes the supplied structure on success; the
    // path is a valid NUL-terminated C string for the duration of the call.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let result = unsafe { libc::statvfs(path.as_ptr(), &mut stat) };
    if result != 0 {
        return None;
    }
    let block_size = stat.f_frsize as u64;
    let total_bytes = stat.f_blocks as u64 * block_size;
    let free_bytes = stat.f_bfree as u64 * block_size;
    let available_bytes = stat.f_bavail as u64 * block_size;
    Some(StorageUsage {
        total_bytes,
        used_bytes: total_bytes.saturating_sub(free_bytes),
        available_bytes,
    })
}

#[cfg(not(unix))]
fn filesystem_usage(_path: &Path) -> Option<StorageUsage> {
    None
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else if value >= 10.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// Normalize a release tag name. Tags are stored without `refs/tags/`.
pub fn normalize_tag_name(input: &str) -> Result<String, String> {
    let tag = input.strip_prefix("refs/tags/").unwrap_or(input);
    if tag.is_empty()
        || tag.len() > 255
        || tag.starts_with('.')
        || tag.ends_with('.')
        || tag.starts_with('/')
        || tag.ends_with('/')
        || tag.contains("..")
        || tag.contains("//")
        || tag.contains("@{")
        || tag
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
        || tag
            .chars()
            .any(|character| matches!(character, '~' | '^' | ':' | '?' | '*' | '[' | '\\'))
    {
        return Err(format!("invalid tag name `{input}`"));
    }
    Ok(tag.to_string())
}

pub fn validate_asset_name(input: &str) -> Result<String, String> {
    if input.is_empty()
        || input.len() > 255
        || input == "."
        || input == ".."
        || input.contains('/')
        || input.contains('\\')
        || input.chars().any(char::is_control)
    {
        return Err(format!("invalid asset name `{input}`"));
    }
    Ok(input.to_string())
}

pub fn validate_asset_label(input: &str) -> Result<String, String> {
    if input.len() > 255 || input.chars().any(char::is_control) {
        return Err(
            "asset label is limited to 255 characters without control characters".to_string(),
        );
    }
    Ok(input.to_string())
}

pub fn validate_title(input: &str) -> Result<(), String> {
    if input.len() > 255 || input.chars().any(|character| character == '\0') {
        return Err("release title is limited to 255 characters".to_string());
    }
    Ok(())
}

/// Percent-encode a path value while keeping `/` and `:` readable, matching
/// the existing HTML URL escaping.
pub fn path_escape(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/' | b':') {
            output.push(byte as char);
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

pub fn release_html_path(org: &str, repo: &str, tag: &str) -> String {
    format!(
        "/r/{}/{}/releases/{}",
        path_escape(org),
        path_escape(repo),
        path_escape(tag)
    )
}

pub fn release_asset_download_path(
    org: &str,
    repo: &str,
    release_id: i64,
    asset_id: i64,
) -> String {
    format!(
        "/api/v1/orgs/{}/repos/{}/releases/{}/assets/{}/download",
        path_escape(org),
        path_escape(repo),
        release_id,
        asset_id
    )
}

/// Fill in computed URLs on a release and its assets.
pub fn hydrate_release(release: &mut ReleaseRecord, org: &str, repo: &str) {
    release.html_url = release_html_path(org, repo, &release.tag_name);
    for asset in &mut release.assets {
        asset.download_url = release_asset_download_path(org, repo, release.id, asset.id);
    }
}

/// Mark the latest published non-draft, non-prerelease release in a set.
pub fn apply_latest(releases: &mut [ReleaseRecord]) {
    let latest_id = releases
        .iter()
        .filter(|release| !release.draft && !release.prerelease)
        .max_by_key(|release| {
            (
                release.published_at.unwrap_or(release.created_at),
                release.id,
            )
        })
        .map(|release| release.id);
    for release in releases {
        release.latest = Some(release.id) == latest_id;
    }
}

/// Generate simple release notes from commits reachable from `tag_name`,
/// stopping at `previous_commit` when it is in the history.
pub async fn generate_release_notes(
    backend: &dyn GitBackend,
    storage_key: &str,
    tag_name: &str,
    previous_commit: Option<&str>,
) -> Result<String, BackendError> {
    const PAGE_SIZE: u32 = 100;
    const MAX_COMMITS: usize = 500;
    let mut entries: Vec<(String, String, String)> = Vec::new();
    let mut page_token: Option<String> = None;
    let mut stop = false;
    while !stop && entries.len() < MAX_COMMITS {
        let page = backend
            .list_commits(
                storage_key,
                &format!("refs/tags/{tag_name}"),
                PAGE_SIZE,
                None,
                page_token.as_deref(),
            )
            .await?;
        for commit in page.commits {
            if previous_commit.is_some_and(|previous| previous == commit.id) {
                stop = true;
                break;
            }
            let summary = if commit.summary.trim().is_empty() {
                "(no commit summary)".to_string()
            } else {
                commit.summary.trim().to_string()
            };
            let author = if commit.author.name.trim().is_empty() {
                "unknown".to_string()
            } else {
                commit.author.name.trim().to_string()
            };
            let short = commit.id.get(..7).unwrap_or(&commit.id).to_string();
            entries.push((summary, author, short));
            if entries.len() >= MAX_COMMITS {
                stop = true;
                break;
            }
        }
        if stop || page.next_page_token.is_empty() {
            break;
        }
        page_token = Some(page.next_page_token);
    }
    if entries.is_empty() {
        return Ok(String::new());
    }
    let mut body = String::from("## What's Changed\n\n");
    for (summary, author, sha) in entries {
        body.push_str(&format!("* {summary} by {author} in `{sha}`\n"));
    }
    Ok(body)
}

/// Render a markdown-ish release body into plain text for search attributes.
pub fn asset_summary(asset: &ReleaseAssetRecord) -> String {
    if asset.label.is_empty() {
        asset.name.clone()
    } else {
        format!("{} ({})", asset.name, asset.label)
    }
}
