use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use clocr::{LanguageRegistry, count_lines, decode_text};
use futures_util::stream::{self, StreamExt};
use sha2::{Digest, Sha256};

use crate::enroute::{BackendError, TreeEntryView};
use crate::model::{LanguageStat, RepoRecord};
use crate::server::AppState;

/// Enroute caps blobs at 8 MiB, so anything larger cannot be fetched anyway.
const MAX_SCAN_BYTES: u64 = 8 * 1024 * 1024;
/// Extensionless files may be scripts, so read small ones to check their shebang.
const MAX_SHEBANG_BYTES: u64 = 1024 * 1024;
const FETCH_CONCURRENCY: usize = 16;

/// Return the code-line distribution of a repository snapshot.
///
/// Results are cached in SQLite for the latest scanned commit of each
/// repository, so repeated page loads and API calls do not rescan unchanged
/// trees. The scan reads the tree and blobs from Enroute and counts languages
/// with `clocr`'s in-memory language registry and line counter.
pub async fn repository_languages(
    state: &AppState,
    repo: &RepoRecord,
    commit_id: &str,
) -> Result<Vec<LanguageStat>, BackendError> {
    if commit_id.is_empty() {
        return Ok(Vec::new());
    }
    match state.store.repo_languages(repo.id, commit_id) {
        Ok(Some(cached)) => return Ok(cached),
        Ok(None) => {}
        Err(error) => {
            tracing::warn!(%error, repo = %repo.path(), "failed to read cached language distribution");
        }
    }

    let languages = scan_commit(state, repo, commit_id).await?;
    if let Err(error) = state
        .store
        .set_repo_languages(repo.id, commit_id, &languages)
    {
        tracing::warn!(%error, repo = %repo.path(), "failed to cache language distribution");
    }
    Ok(languages)
}

async fn scan_commit(
    state: &AppState,
    repo: &RepoRecord,
    commit_id: &str,
) -> Result<Vec<LanguageStat>, BackendError> {
    let tree = state
        .backend
        .list_tree(&repo.storage_key, commit_id, "", Some(0))
        .await?;
    let registry = LanguageRegistry::builtin();
    let candidates = tree
        .entries
        .into_iter()
        .filter(|entry| is_scan_candidate(entry, registry))
        .collect::<Vec<_>>();

    let backend = state.backend.clone();
    let storage_key = repo.storage_key.clone();
    let commit_id = commit_id.to_string();
    let scanned = stream::iter(candidates.into_iter().map(|entry| {
        let backend = backend.clone();
        let storage_key = storage_key.clone();
        let commit_id = commit_id.clone();
        async move {
            let spec = format!("{commit_id}:{}", entry.path);
            let blob = backend.get_blob(&storage_key, &spec).await.ok()?;
            let path = Path::new(&entry.path);
            let language = registry.detect(path, &blob.bytes)?;
            let text = decode_text(&blob.bytes)?;
            if text.is_empty() {
                return None;
            }
            let counts = count_lines(&text, language);
            let digest = Sha256::digest(&blob.bytes);
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&digest);
            Some(ScannedFile {
                hash,
                language: language.name,
                code: counts.code as u64,
            })
        }
    }))
    .buffered(FETCH_CONCURRENCY)
    .collect::<Vec<_>>()
    .await;

    let mut seen = HashSet::new();
    let mut counts = BTreeMap::<&'static str, u64>::new();
    let mut total = 0u64;
    for file in scanned.into_iter().flatten() {
        if !seen.insert(file.hash) {
            continue;
        }
        *counts.entry(file.language).or_insert(0) += file.code;
        total = total.saturating_add(file.code);
    }

    let mut languages = counts
        .into_iter()
        .filter(|(_, code)| *code > 0)
        .map(|(name, code)| LanguageStat {
            name: name.to_string(),
            code,
            percentage: if total == 0 {
                0.0
            } else {
                code as f64 * 100.0 / total as f64
            },
        })
        .collect::<Vec<_>>();
    languages.sort_by(|left, right| {
        right
            .code
            .cmp(&left.code)
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(languages)
}

fn is_scan_candidate(entry: &TreeEntryView, registry: &LanguageRegistry) -> bool {
    if entry.kind != "blob"
        || entry.file_mode == "symlink"
        || entry.size > MAX_SCAN_BYTES
        || entry.path.is_empty()
    {
        return false;
    }
    let path = Path::new(&entry.path);
    registry.by_path(path).is_some()
        || (path.extension().is_none() && entry.size <= MAX_SHEBANG_BYTES)
}

struct ScannedFile {
    hash: [u8; 32],
    language: &'static str,
    code: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_filter_accepts_known_languages_and_small_extensionless_files() {
        let registry = LanguageRegistry::builtin();
        let entry = |path: &str, kind: &str, mode: &str, size: u64| TreeEntryView {
            path: path.to_string(),
            kind: kind.to_string(),
            object_id: "1".repeat(40),
            file_mode: mode.to_string(),
            size,
        };
        assert!(is_scan_candidate(
            &entry("src/main.rs", "blob", "regular", 100),
            registry
        ));
        assert!(is_scan_candidate(
            &entry("bin/tool", "blob", "regular", 100),
            registry
        ));
        assert!(!is_scan_candidate(
            &entry("image.png", "blob", "regular", 100),
            registry
        ));
        assert!(!is_scan_candidate(
            &entry("src/link.rs", "blob", "symlink", 100),
            registry
        ));
        assert!(!is_scan_candidate(
            &entry("src", "tree", "regular", 0),
            registry
        ));
    }
}
