//! Built-in runner-side cache actions.
//!
//! `actions/cache@*` / `grit/cache@*` is a generic path cache backed by the
//! repository cache API. `actions/nix-cache@*` / `grit/nix-cache@*` specializes
//! that primitive for the Nix store and derives its key from `flake.lock`.
//! Both restore when the step runs and register a save action that executes at
//! the end of a successful job.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow, bail};
use async_trait::async_trait;
use grit::cache::archive::{pack_paths, unpack_paths};
use grit::cache::{
    CachePrunePolicy, CacheTransport, DEFAULT_CACHE_SCOPE, HttpCacheTransport, NIX_CACHE_SCOPE,
    parse_paths, parse_restore_keys, validate_key, validate_scope,
};
use grit::ci::protocol::ResolvedStep;

use crate::nix_cache::{
    CommandRunner, DEFAULT_NIX_STORE_PATH, NixStoreOps, SystemCommandRunner, default_nix_system,
    parse_prune_policy,
};

/// Minimal logger interface used by cache actions to stream messages back to
/// the job. `execute.rs` implements this over `ReportEvent::Log`.
#[async_trait]
pub trait ActionLogger: Send + Sync {
    async fn log(&self, index: Option<usize>, line: String);
}

/// Whether a `uses` string is a built-in cache action handled here.
pub fn is_cache_action_uses(uses: &str) -> bool {
    grit::ci::is_builtin_cache(uses) || grit::ci::is_builtin_nix_cache(uses)
}

/// Validated inputs for the generic cache action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheInputs {
    pub key: String,
    pub paths: Vec<String>,
    pub restore_keys: Vec<String>,
    pub scope: String,
    pub fail_on_cache_miss: bool,
}

/// Parse and validate the `with:` inputs of the generic cache action.
pub fn parse_cache_inputs(with: &BTreeMap<String, String>) -> Result<CacheInputs, String> {
    for input in with.keys() {
        if !matches!(
            input.as_str(),
            "key" | "path" | "restore-keys" | "scope" | "fail-on-cache-miss"
        ) {
            return Err(format!(
                "unsupported cache input `{input}`; supported inputs are key, path, restore-keys, scope and fail-on-cache-miss"
            ));
        }
    }
    let key = with
        .get("key")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "cache action requires a non-empty `key` input".to_string())?;
    validate_key(key)?;
    let paths = with
        .get("path")
        .map(|value| parse_paths(value))
        .unwrap_or_default();
    if paths.is_empty() {
        return Err("cache action requires a non-empty `path` input".to_string());
    }
    let restore_keys = with
        .get("restore-keys")
        .map(|value| parse_restore_keys(value))
        .transpose()?
        .unwrap_or_default();
    let scope = with
        .get("scope")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_CACHE_SCOPE);
    validate_scope(scope)?;
    let fail_on_cache_miss = match with.get("fail-on-cache-miss").map(|value| value.trim()) {
        None | Some("") => false,
        Some(value) if value.eq_ignore_ascii_case("true") => true,
        Some(value) if value.eq_ignore_ascii_case("false") => false,
        Some(value) => {
            return Err(format!(
                "cache `fail-on-cache-miss` must be `true` or `false`, got `{value}`"
            ));
        }
    };
    Ok(CacheInputs {
        key: key.to_string(),
        paths,
        restore_keys,
        scope: scope.to_string(),
        fail_on_cache_miss,
    })
}

/// Validated and key-resolved inputs for the Nix cache action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NixCacheInputs {
    pub key: String,
    pub restore_keys: Vec<String>,
    pub scope: String,
    pub store_paths: Vec<String>,
    pub system: String,
    pub prune: Option<CachePrunePolicy>,
}

/// Parse the `with:` inputs of the Nix cache action and derive the cache key
/// from `flake.lock` when no explicit `key` input is given.
pub fn resolve_nix_cache_inputs(
    with: &BTreeMap<String, String>,
    workspace: &Path,
) -> Result<NixCacheInputs, String> {
    for input in with.keys() {
        if !matches!(
            input.as_str(),
            "key" | "restore-keys" | "path" | "flake-lock" | "system" | "scope" | "prune"
        ) {
            return Err(format!(
                "unsupported nix-cache input `{input}`; supported inputs are key, restore-keys, path, flake-lock, system, scope and prune"
            ));
        }
    }
    let scope = with
        .get("scope")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .unwrap_or(NIX_CACHE_SCOPE);
    validate_scope(scope)?;
    let system = with
        .get("system")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(default_nix_system);
    let store_paths = match with.get("path") {
        Some(value) => {
            let paths = parse_paths(value);
            if paths.is_empty() {
                return Err("nix-cache `path` input must not be empty".to_string());
            }
            paths
        }
        None => vec![DEFAULT_NIX_STORE_PATH.to_string()],
    };
    let flake_lock = with
        .get("flake-lock")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .unwrap_or("flake.lock");
    let prune = parse_prune_policy(with.get("prune").map(String::as_str), scope)?;
    let explicit_key = with
        .get("key")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    if let Some(key) = explicit_key {
        validate_key(key)?;
    }
    let restore_keys = match with.get("restore-keys") {
        Some(value) => parse_restore_keys(value)?,
        None if explicit_key.is_some() => Vec::new(),
        None => vec![grit::cache::nix_lock_restore_prefix(&system)],
    };
    let key = match explicit_key {
        Some(key) => key.to_string(),
        None => {
            let lock_path = {
                let path = Path::new(flake_lock);
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    workspace.join(path)
                }
            };
            let lock_text = fs::read_to_string(&lock_path).map_err(|error| {
                format!(
                    "nix-cache could not read `{flake_lock}` to derive a cache key: {error}; set the `key` input to override key derivation"
                )
            })?;
            grit::cache::nix_lock_cache_key(&lock_text, &system)?
        }
    };
    Ok(NixCacheInputs {
        key,
        restore_keys,
        scope: scope.to_string(),
        store_paths,
        system,
        prune,
    })
}

/// Guard that removes a temporary file on drop.
struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn new(prefix: &str) -> Self {
        Self {
            path: std::env::temp_dir().join(format!("grit-{prefix}-{}", uuid::Uuid::new_v4())),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Guard that removes a temporary directory tree on drop.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self> {
        let path = std::env::temp_dir().join(format!("grit-{prefix}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&path)
            .with_context(|| format!("create temp directory {}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Debug)]
enum PendingSave {
    Generic {
        index: usize,
        scope: String,
        key: String,
        paths: Vec<String>,
    },
    Nix {
        index: usize,
        scope: String,
        key: String,
        store_paths: Vec<String>,
        prune: Option<CachePrunePolicy>,
    },
}

/// Per-job cache runtime: restores when cache steps execute and saves/ prunes
/// pending actions once at the end of a successful job.
pub struct CacheRuntime {
    transport: Arc<dyn CacheTransport>,
    commands: Arc<dyn CommandRunner>,
    pending: Vec<PendingSave>,
}

impl CacheRuntime {
    pub fn new(transport: Arc<dyn CacheTransport>, commands: Arc<dyn CommandRunner>) -> Self {
        Self {
            transport,
            commands,
            pending: Vec::new(),
        }
    }

    /// Production runtime talking to the Grit HTTP API and the system shell.
    pub fn from_env(base: String, token: String, org: String, repo: String) -> Self {
        // Cache archives are much larger than job reports, so use a longer
        // timeout than the runner's progress API client.
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(600))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self::new(
            Arc::new(HttpCacheTransport::new(http, base, token, org, repo)),
            Arc::new(SystemCommandRunner),
        )
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub async fn execute_step(
        &mut self,
        step: &ResolvedStep,
        workspace: &Path,
        logger: &dyn ActionLogger,
    ) -> Result<Option<i32>> {
        let uses = step
            .uses
            .as_deref()
            .ok_or_else(|| anyhow!("cache action step has no `uses`"))?;
        if grit::ci::is_builtin_cache(uses) {
            self.execute_builtin_step(step.index, "cache", &step.with, workspace, logger)
                .await
        } else if grit::ci::is_builtin_nix_cache(uses) {
            self.execute_builtin_step(step.index, "nix-cache", &step.with, workspace, logger)
                .await
        } else if is_cache_action_uses(uses) {
            bail!("unsupported cache action `{uses}`")
        } else {
            bail!("`{uses}` is not a cache action")
        }
    }

    /// Execute one resolved built-in cache action step (`cache` or `nix-cache`)
    /// with already-interpolated inputs, returning its declared outputs.
    pub async fn execute_builtin_step_outputs(
        &mut self,
        index: usize,
        builtin: &str,
        with: &BTreeMap<String, String>,
        workspace: &Path,
        logger: &dyn ActionLogger,
    ) -> Result<(Option<i32>, BTreeMap<String, String>)> {
        match builtin {
            "cache" => {
                let inputs = parse_cache_inputs(with).map_err(anyhow::Error::msg)?;
                let cache_hit = self
                    .restore_generic(index, &inputs, workspace, logger)
                    .await?;
                self.pending.push(PendingSave::Generic {
                    index,
                    scope: inputs.scope,
                    key: inputs.key,
                    paths: inputs.paths,
                });
                Ok((
                    Some(0),
                    BTreeMap::from([("cache-hit".to_string(), cache_hit.to_string())]),
                ))
            }
            "nix-cache" => {
                let inputs =
                    resolve_nix_cache_inputs(with, workspace).map_err(anyhow::Error::msg)?;
                let hit = self.restore_nix(index, &inputs, logger).await?;
                if !hit {
                    logger
                        .log(
                            Some(index),
                            format!(
                                "nix-cache miss for key `{}` (scope `{}`)",
                                inputs.key, inputs.scope
                            ),
                        )
                        .await;
                }
                self.pending.push(PendingSave::Nix {
                    index,
                    scope: inputs.scope,
                    key: inputs.key,
                    store_paths: inputs.store_paths,
                    prune: inputs.prune,
                });
                Ok((
                    Some(0),
                    BTreeMap::from([("cache-hit".to_string(), hit.to_string())]),
                ))
            }
            other => bail!("unsupported built-in cache action `{other}`"),
        }
    }

    /// Execute one resolved built-in cache action step, discarding outputs.
    pub async fn execute_builtin_step(
        &mut self,
        index: usize,
        builtin: &str,
        with: &BTreeMap<String, String>,
        workspace: &Path,
        logger: &dyn ActionLogger,
    ) -> Result<Option<i32>> {
        self.execute_builtin_step_outputs(index, builtin, with, workspace, logger)
            .await
            .map(|(status, _)| status)
    }

    async fn restore_generic(
        &self,
        index: usize,
        inputs: &CacheInputs,
        workspace: &Path,
        logger: &dyn ActionLogger,
    ) -> Result<bool> {
        let temp = TempFile::new("cache-restore");
        let restored = self
            .transport
            .restore(
                &inputs.scope,
                &inputs.key,
                &inputs.restore_keys,
                temp.path(),
            )
            .await
            .map_err(|error| anyhow!("restore cache: {error}"))?;
        let Some(restored) = restored else {
            logger
                .log(
                    Some(index),
                    format!(
                        "cache miss for key `{}` (scope `{}`)",
                        inputs.key, inputs.scope
                    ),
                )
                .await;
            if inputs.fail_on_cache_miss {
                bail!(
                    "cache miss for key `{}` in scope `{}` and fail-on-cache-miss is true",
                    inputs.key,
                    inputs.scope
                );
            }
            return Ok(false);
        };
        let exact = restored.key == inputs.key;
        let file = fs::File::open(temp.path())
            .with_context(|| format!("open downloaded cache archive {}", temp.path().display()))?;
        let mut reader = std::io::BufReader::new(file);
        unpack_paths(&mut reader, workspace).context("unpack cache archive")?;
        logger
            .log(
                Some(index),
                format!(
                    "cache hit: restored key `{}` (requested `{}`, scope `{}`)",
                    restored.key, inputs.key, restored.scope
                ),
            )
            .await;
        Ok(exact)
    }

    async fn restore_nix(
        &self,
        index: usize,
        inputs: &NixCacheInputs,
        logger: &dyn ActionLogger,
    ) -> Result<bool> {
        let temp = TempFile::new("nix-cache-restore");
        let restored = self
            .transport
            .restore(
                &inputs.scope,
                &inputs.key,
                &inputs.restore_keys,
                temp.path(),
            )
            .await
            .map_err(|error| anyhow!("restore nix cache: {error}"))?;
        let Some(restored) = restored else {
            return Ok(false);
        };
        let stage = TempDir::new("nix-cache-stage")?;
        let file = fs::File::open(temp.path()).with_context(|| {
            format!(
                "open downloaded nix cache archive {}",
                temp.path().display()
            )
        })?;
        let mut reader = std::io::BufReader::new(file);
        unpack_paths(&mut reader, stage.path()).context("unpack nix cache bundle")?;
        NixStoreOps::new(self.commands.clone())
            .import(stage.path())
            .await
            .map_err(|error| anyhow!("import nix store cache: {error}"))?;
        logger
            .log(
                Some(index),
                format!(
                    "nix-cache hit: restored key `{}` (system `{}`, scope `{}`)",
                    restored.key, inputs.system, restored.scope
                ),
            )
            .await;
        Ok(true)
    }

    /// Run pending save/prune actions. Errors are logged and do not fail the
    /// already-successful job.
    pub async fn finish(&mut self, workspace: &Path, logger: &dyn ActionLogger) {
        let pending = std::mem::take(&mut self.pending);
        for save in pending {
            match save {
                PendingSave::Generic {
                    index,
                    scope,
                    key,
                    paths,
                } => {
                    self.save_generic(index, &scope, &key, &paths, workspace, logger)
                        .await;
                }
                PendingSave::Nix {
                    index,
                    scope,
                    key,
                    store_paths,
                    prune,
                } => {
                    self.save_nix(index, &scope, &key, &store_paths, prune.as_ref(), logger)
                        .await;
                }
            }
        }
    }

    async fn save_generic(
        &self,
        index: usize,
        scope: &str,
        key: &str,
        paths: &[String],
        workspace: &Path,
        logger: &dyn ActionLogger,
    ) {
        let temp = TempFile::new("cache-save");
        let pack_result = (|| -> Result<()> {
            let file = fs::File::create(temp.path())
                .with_context(|| format!("create cache archive {}", temp.path().display()))?;
            let mut writer = std::io::BufWriter::new(file);
            let summary = pack_paths(workspace, paths, &mut writer)?;
            writer.flush()?;
            logger_summary_size(&summary);
            Ok(())
        })();
        if let Err(error) = pack_result {
            logger
                .log(
                    Some(index),
                    format!("cache save skipped for key `{key}`: {error:#}"),
                )
                .await;
            return;
        }
        match self.transport.save(scope, key, temp.path()).await {
            Ok(entry) => {
                logger
                    .log(
                        Some(index),
                        format!(
                            "cache saved key `{}` ({} bytes, scope `{}`)",
                            entry.key, entry.size, entry.scope
                        ),
                    )
                    .await;
            }
            Err(error) => {
                logger
                    .log(
                        Some(index),
                        format!("cache save failed for key `{key}`: {error}"),
                    )
                    .await;
            }
        }
    }

    async fn save_nix(
        &self,
        index: usize,
        scope: &str,
        key: &str,
        store_paths: &[String],
        prune: Option<&CachePrunePolicy>,
        logger: &dyn ActionLogger,
    ) {
        let saved = self
            .try_save_nix(index, scope, key, store_paths, logger)
            .await;
        if let Some(policy) = prune {
            match self.transport.prune(policy).await {
                Ok(report) => {
                    logger
                        .log(
                            Some(index),
                            format!(
                                "nix-cache pruned scope `{scope}`: removed {} entries ({} bytes), {} entries remain",
                                report.removed_entries,
                                report.removed_bytes,
                                report.remaining_entries
                            ),
                        )
                        .await;
                }
                Err(error) => {
                    logger
                        .log(
                            Some(index),
                            format!("nix-cache prune failed for scope `{scope}`: {error}"),
                        )
                        .await;
                }
            }
        }
        let _ = saved;
    }

    async fn try_save_nix(
        &self,
        index: usize,
        scope: &str,
        key: &str,
        store_paths: &[String],
        logger: &dyn ActionLogger,
    ) -> bool {
        let stage = match TempDir::new("nix-cache-save") {
            Ok(stage) => stage,
            Err(error) => {
                logger
                    .log(
                        Some(index),
                        format!("nix-cache save skipped for key `{key}`: {error:#}"),
                    )
                    .await;
                return false;
            }
        };
        if let Err(error) = NixStoreOps::new(self.commands.clone())
            .export(store_paths, stage.path())
            .await
        {
            logger
                .log(
                    Some(index),
                    format!("nix-cache save skipped for key `{key}`: {error}"),
                )
                .await;
            return false;
        }
        let temp = TempFile::new("nix-cache-archive");
        let pack_result = (|| -> Result<()> {
            let file = fs::File::create(temp.path())
                .with_context(|| format!("create nix cache archive {}", temp.path().display()))?;
            let mut writer = std::io::BufWriter::new(file);
            pack_paths(
                stage.path(),
                &["store.tar".to_string(), "nix-db".to_string()],
                &mut writer,
            )?;
            writer.flush()?;
            Ok(())
        })();
        if let Err(error) = pack_result {
            logger
                .log(
                    Some(index),
                    format!("nix-cache save skipped for key `{key}`: {error:#}"),
                )
                .await;
            return false;
        }
        match self.transport.save(scope, key, temp.path()).await {
            Ok(entry) => {
                logger
                    .log(
                        Some(index),
                        format!(
                            "nix-cache saved key `{}` ({} bytes, scope `{}`)",
                            entry.key, entry.size, entry.scope
                        ),
                    )
                    .await;
                true
            }
            Err(error) => {
                logger
                    .log(
                        Some(index),
                        format!("nix-cache save failed for key `{key}`: {error}"),
                    )
                    .await;
                false
            }
        }
    }
}

fn logger_summary_size(summary: &grit::cache::PackSummary) {
    tracing::debug!(
        files = summary.files,
        directories = summary.directories,
        symlinks = summary.symlinks,
        file_bytes = summary.file_bytes,
        "packed cache archive"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    use crate::nix_cache::CommandOutput;
    use grit::cache::{CacheEntryRecord, CachePruneReport, RestoredCache, sha256_hex};

    #[derive(Default)]
    struct MemoryLogger {
        lines: Mutex<Vec<String>>,
    }

    impl MemoryLogger {
        fn lines(&self) -> Vec<String> {
            self.lines.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl ActionLogger for MemoryLogger {
        async fn log(&self, _index: Option<usize>, line: String) {
            self.lines.lock().unwrap().push(line);
        }
    }

    #[derive(Default)]
    struct MemoryState {
        entries: HashMap<(String, String), MemoryEntry>,
        sequence: u64,
        prunes: Vec<CachePrunePolicy>,
    }

    struct MemoryEntry {
        bytes: Vec<u8>,
        sha256: String,
        sequence: u64,
        accessed_at: i64,
    }

    #[derive(Default)]
    struct MemoryTransport {
        state: Mutex<MemoryState>,
    }

    impl MemoryTransport {
        fn keys(&self) -> Vec<(String, String)> {
            let mut keys: Vec<_> = self.state.lock().unwrap().entries.keys().cloned().collect();
            keys.sort();
            keys
        }

        fn raw_save(&self, scope: &str, key: &str, bytes: Vec<u8>) {
            let mut state = self.state.lock().unwrap();
            state.sequence += 1;
            let sequence = state.sequence;
            let sha256 = sha256_hex(&bytes);
            state.entries.insert(
                (scope.to_string(), key.to_string()),
                MemoryEntry {
                    bytes,
                    sha256,
                    sequence,
                    accessed_at: sequence as i64,
                },
            );
        }

        fn prunes(&self) -> Vec<CachePrunePolicy> {
            self.state.lock().unwrap().prunes.clone()
        }
    }

    #[async_trait]
    impl CacheTransport for MemoryTransport {
        async fn restore(
            &self,
            scope: &str,
            key: &str,
            restore_keys: &[String],
            destination: &Path,
        ) -> Result<Option<RestoredCache>, String> {
            let mut state = self.state.lock().unwrap();
            let mut matched: Option<(String, Vec<u8>, String, u64)> = None;
            if let Some(entry) = state.entries.get(&(scope.to_string(), key.to_string())) {
                matched = Some((
                    key.to_string(),
                    entry.bytes.clone(),
                    entry.sha256.clone(),
                    entry.sequence,
                ));
            } else {
                for prefix in restore_keys {
                    let mut best: Option<(String, u64, Vec<u8>, String)> = None;
                    for ((entry_scope, entry_key), entry) in &state.entries {
                        if entry_scope != scope || !entry_key.starts_with(prefix) {
                            continue;
                        }
                        if best
                            .as_ref()
                            .is_none_or(|(_, sequence, _, _)| *sequence < entry.sequence)
                        {
                            best = Some((
                                entry_key.clone(),
                                entry.sequence,
                                entry.bytes.clone(),
                                entry.sha256.clone(),
                            ));
                        }
                    }
                    if let Some((found_key, sequence, bytes, sha256)) = best {
                        matched = Some((found_key, bytes, sha256, sequence));
                        break;
                    }
                }
            }
            let Some((matched_key, bytes, sha256, sequence)) = matched else {
                return Ok(None);
            };
            let next_access = state.sequence as i64 + 1;
            if let Some(entry) = state
                .entries
                .get_mut(&(scope.to_string(), matched_key.clone()))
            {
                entry.accessed_at = next_access;
            }
            let _ = sequence;
            std::fs::write(destination, &bytes).map_err(|error| error.to_string())?;
            Ok(Some(RestoredCache {
                scope: scope.to_string(),
                key: matched_key,
                sha256,
                size: bytes.len() as u64,
            }))
        }

        async fn save(
            &self,
            scope: &str,
            key: &str,
            archive: &Path,
        ) -> Result<CacheEntryRecord, String> {
            let bytes = std::fs::read(archive).map_err(|error| error.to_string())?;
            let sha256 = sha256_hex(&bytes);
            let size = bytes.len() as u64;
            let mut state = self.state.lock().unwrap();
            state.sequence += 1;
            let sequence = state.sequence;
            state.entries.insert(
                (scope.to_string(), key.to_string()),
                MemoryEntry {
                    bytes,
                    sha256: sha256.clone(),
                    sequence,
                    accessed_at: sequence as i64,
                },
            );
            Ok(CacheEntryRecord {
                scope: scope.to_string(),
                key: key.to_string(),
                size,
                sha256,
                created_at: sequence as i64,
                accessed_at: sequence as i64,
                accessed_count: 0,
            })
        }

        async fn prune(&self, policy: &CachePrunePolicy) -> Result<CachePruneReport, String> {
            let mut state = self.state.lock().unwrap();
            state.prunes.push(policy.clone());
            let scoped: Vec<(String, String)> = state
                .entries
                .keys()
                .filter(|(scope, _)| policy.scope.as_deref().is_none_or(|wanted| wanted == scope))
                .cloned()
                .collect();
            let before_entries = scoped.len() as u64;
            let before_bytes: u64 = scoped
                .iter()
                .map(|key| state.entries[key].bytes.len() as u64)
                .sum();
            if let Some(max_entries) = policy.max_entries {
                let mut ordered: Vec<(String, String, u64)> = scoped
                    .iter()
                    .map(|(scope, key)| {
                        (
                            scope.clone(),
                            key.clone(),
                            state.entries[&(scope.clone(), key.clone())].sequence,
                        )
                    })
                    .collect();
                ordered.sort_by_key(|(_, _, sequence)| std::cmp::Reverse(*sequence));
                for (scope, key, _) in ordered.into_iter().skip(max_entries) {
                    state.entries.remove(&(scope, key));
                }
            }
            let after_bytes: u64 = state
                .entries
                .iter()
                .filter(|((scope, _), _)| {
                    policy.scope.as_deref().is_none_or(|wanted| wanted == scope)
                })
                .map(|(_, entry)| entry.bytes.len() as u64)
                .sum();
            Ok(CachePruneReport {
                removed_entries: before_entries.saturating_sub(
                    state
                        .entries
                        .keys()
                        .filter(|(scope, _)| {
                            policy.scope.as_deref().is_none_or(|wanted| wanted == scope)
                        })
                        .count() as u64,
                ),
                removed_bytes: before_bytes.saturating_sub(after_bytes),
                remaining_entries: state
                    .entries
                    .keys()
                    .filter(|(scope, _)| {
                        policy.scope.as_deref().is_none_or(|wanted| wanted == scope)
                    })
                    .count() as u64,
                remaining_bytes: after_bytes,
            })
        }
    }

    type RecordedCall = (String, Vec<String>, Option<Vec<u8>>);

    #[derive(Default)]
    struct FakeCommands {
        calls: Mutex<Vec<RecordedCall>>,
        failure: Mutex<Option<String>>,
    }

    impl FakeCommands {
        fn fail_on(&self, program: &str) {
            *self.failure.lock().unwrap() = Some(program.to_string());
        }

        fn calls(&self) -> Vec<RecordedCall> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl CommandRunner for FakeCommands {
        async fn run(
            &self,
            program: &str,
            args: &[String],
            _cwd: Option<&Path>,
            stdin: Option<&[u8]>,
        ) -> Result<CommandOutput, String> {
            self.calls.lock().unwrap().push((
                program.to_string(),
                args.to_vec(),
                stdin.map(|bytes| bytes.to_vec()),
            ));
            if self.failure.lock().unwrap().as_deref() == Some(program) {
                return Ok(CommandOutput {
                    success: false,
                    status: Some(1),
                    stdout: Vec::new(),
                    stderr: b"injected command failure".to_vec(),
                });
            }
            if program == "tar"
                && let Some(position) = args.iter().position(|arg| arg == "-cf")
                && let Some(output) = args.get(position + 1)
            {
                std::fs::write(output, b"fake-store-tar").map_err(|error| error.to_string())?;
            }
            Ok(CommandOutput {
                success: true,
                status: Some(0),
                stdout: if program == "nix-store" && args == ["--dump-db"] {
                    b"fake-db\n".to_vec()
                } else {
                    Vec::new()
                },
                stderr: Vec::new(),
            })
        }
    }

    fn step(uses: &str, with: &[(&str, &str)]) -> ResolvedStep {
        ResolvedStep {
            index: 0,
            id: None,
            name: "cache".to_string(),
            run: None,
            uses: Some(uses.to_string()),
            with: with
                .iter()
                .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                .collect(),
            env: BTreeMap::new(),
            condition: None,
            shell: None,
            working_directory: None,
            continue_on_error: false,
            action_capabilities: Vec::new(),
        }
    }

    const FLAKE_LOCK: &str = r#"{
      "nodes": {
        "nixpkgs": {
          "locked": {
            "rev": "1111111111111111111111111111111111111111",
            "narHash": "sha256-aaa",
            "type": "github",
            "owner": "NixOS",
            "repo": "nixpkgs"
          }
        },
        "root": { "inputs": { "nixpkgs": "nixpkgs" } }
      },
      "root": "root",
      "version": 7
    }"#;

    #[tokio::test]
    async fn generic_cache_round_trip_restore_keys_scope_and_failures() {
        let transport = Arc::new(MemoryTransport::default());
        let commands = Arc::new(FakeCommands::default());
        let logger = MemoryLogger::default();
        let source = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(source.path().join("target")).unwrap();
        std::fs::write(source.path().join("target/out.txt"), b"built").unwrap();
        std::fs::write(source.path().join("artifact.bin"), b"binary").unwrap();

        let cache_step = step(
            "grit/cache@v1",
            &[
                ("key", "Linux-build-abc"),
                ("path", "target\nartifact.bin"),
                ("restore-keys", "Linux-build-"),
            ],
        );
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        assert_eq!(
            runtime
                .execute_step(&cache_step, source.path(), &logger)
                .await
                .unwrap(),
            Some(0)
        );
        assert!(
            logger
                .lines()
                .iter()
                .any(|line| line.contains("cache miss")),
            "{:?}",
            logger.lines()
        );
        runtime.finish(source.path(), &logger).await;
        assert_eq!(
            transport.keys(),
            vec![("default".to_string(), "Linux-build-abc".to_string())]
        );
        assert!(
            logger
                .lines()
                .iter()
                .any(|line| line.contains("cache saved")),
            "{:?}",
            logger.lines()
        );

        // Exact key restores files.
        let exact_workspace = tempfile::tempdir().unwrap();
        let exact_step = step(
            "actions/cache@v4",
            &[("key", "Linux-build-abc"), ("path", "target\nartifact.bin")],
        );
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        runtime
            .execute_step(&exact_step, exact_workspace.path(), &logger)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(exact_workspace.path().join("target/out.txt")).unwrap(),
            b"built"
        );
        assert_eq!(
            std::fs::read(exact_workspace.path().join("artifact.bin")).unwrap(),
            b"binary"
        );
        assert!(logger.lines().iter().any(|line| line.contains("cache hit")));
        runtime.finish(exact_workspace.path(), &logger).await;

        // Restore-key prefix matches the previous key for a new key.
        let prefix_workspace = tempfile::tempdir().unwrap();
        let prefix_step = step(
            "actions/cache@v4",
            &[
                ("key", "Linux-build-def"),
                ("path", "target"),
                ("restore-keys", "Linux-build-"),
            ],
        );
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        runtime
            .execute_step(&prefix_step, prefix_workspace.path(), &logger)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(prefix_workspace.path().join("target/out.txt")).unwrap(),
            b"built"
        );
        assert!(
            logger
                .lines()
                .iter()
                .any(|line| line.contains("restored key `Linux-build-abc`")),
            "{:?}",
            logger.lines()
        );

        // Same key in a different scope is isolated.
        let isolated_workspace = tempfile::tempdir().unwrap();
        let isolated_step = step(
            "grit/cache@v1",
            &[
                ("key", "Linux-build-abc"),
                ("path", "target"),
                ("scope", "other"),
            ],
        );
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        runtime
            .execute_step(&isolated_step, isolated_workspace.path(), &logger)
            .await
            .unwrap();
        assert!(!isolated_workspace.path().join("target").exists());

        // Miss with fail-on-cache-miss fails the step.
        let missing_workspace = tempfile::tempdir().unwrap();
        let missing_step = step(
            "grit/cache@v1",
            &[
                ("key", "never-saved"),
                ("path", "target"),
                ("fail-on-cache-miss", "true"),
            ],
        );
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        let error = runtime
            .execute_step(&missing_step, missing_workspace.path(), &logger)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("fail-on-cache-miss"), "{error}");

        // Corrupt archive fails restore instead of silently succeeding.
        transport.raw_save("default", "corrupt", b"not an archive".to_vec());
        let corrupt_workspace = tempfile::tempdir().unwrap();
        let corrupt_step = step("grit/cache@v1", &[("key", "corrupt"), ("path", "target")]);
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        let error = runtime
            .execute_step(&corrupt_step, corrupt_workspace.path(), &logger)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("unpack cache archive"),
            "{error}"
        );

        // Save with missing path logs a warning and does not create a new key.
        let missing_path_step = step(
            "grit/cache@v1",
            &[("key", "no-such-path"), ("path", "does-not-exist")],
        );
        let workspace = tempfile::tempdir().unwrap();
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        runtime
            .execute_step(&missing_path_step, workspace.path(), &logger)
            .await
            .unwrap();
        runtime.finish(workspace.path(), &logger).await;
        assert!(
            !transport
                .keys()
                .iter()
                .any(|(_, key)| key == "no-such-path")
        );
        assert!(
            logger
                .lines()
                .iter()
                .any(|line| line.contains("cache save skipped")),
            "{:?}",
            logger.lines()
        );
    }

    #[tokio::test]
    async fn two_runs_sharing_a_key_skip_repeated_work() {
        let transport = Arc::new(MemoryTransport::default());
        let commands = Arc::new(FakeCommands::default());
        let logger = MemoryLogger::default();
        let work_counter = std::sync::atomic::AtomicUsize::new(0);
        let cache_step = step(
            "grit/cache@v1",
            &[("key", "build-v1"), ("path", "artifact")],
        );

        let run = |workspace: PathBuf| {
            let transport = transport.clone();
            let commands = commands.clone();
            let cache_step = cache_step.clone();
            let work_counter = &work_counter;
            let logger = &logger;
            async move {
                let mut runtime = CacheRuntime::new(transport, commands);
                runtime
                    .execute_step(&cache_step, &workspace, logger)
                    .await
                    .unwrap();
                let artifact = workspace.join("artifact/result.txt");
                if !artifact.exists() {
                    std::fs::create_dir_all(artifact.parent().unwrap()).unwrap();
                    std::fs::write(&artifact, b"expensive result").unwrap();
                    work_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                runtime.finish(&workspace, logger).await;
            }
        };

        let first = tempfile::tempdir().unwrap();
        run(first.path().to_path_buf()).await;
        assert_eq!(work_counter.load(std::sync::atomic::Ordering::SeqCst), 1);

        let second = tempfile::tempdir().unwrap();
        run(second.path().to_path_buf()).await;
        assert_eq!(work_counter.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            std::fs::read(second.path().join("artifact/result.txt")).unwrap(),
            b"expensive result"
        );

        // A different key misses, so work runs again.
        let third = tempfile::tempdir().unwrap();
        let other_step = step(
            "grit/cache@v1",
            &[("key", "build-v2"), ("path", "artifact")],
        );
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        runtime
            .execute_step(&other_step, third.path(), &logger)
            .await
            .unwrap();
        if !third.path().join("artifact/result.txt").exists() {
            std::fs::create_dir_all(third.path().join("artifact")).unwrap();
            std::fs::write(third.path().join("artifact/result.txt"), b"v2").unwrap();
            work_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        assert_eq!(work_counter.load(std::sync::atomic::Ordering::SeqCst), 2);

        // A different scope cannot read the key.
        let fourth = tempfile::tempdir().unwrap();
        let other_scope = step(
            "grit/cache@v1",
            &[
                ("key", "build-v1"),
                ("path", "artifact"),
                ("scope", "isolated"),
            ],
        );
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        runtime
            .execute_step(&other_scope, fourth.path(), &logger)
            .await
            .unwrap();
        assert!(!fourth.path().join("artifact/result.txt").exists());
    }

    #[tokio::test]
    async fn nix_cache_derives_key_exports_restores_and_prunes() {
        let transport = Arc::new(MemoryTransport::default());
        let commands = Arc::new(FakeCommands::default());
        let logger = MemoryLogger::default();
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("flake.lock"), FLAKE_LOCK).unwrap();
        let nix_step = step(
            "actions/nix-cache@v1",
            &[("system", "x86_64-linux"), ("prune", "keep=2")],
        )
        .with_paths();

        let expected_key = grit::cache::nix_lock_cache_key(FLAKE_LOCK, "x86_64-linux").unwrap();
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        runtime
            .execute_step(&nix_step, workspace.path(), &logger)
            .await
            .unwrap();
        assert!(
            logger
                .lines()
                .iter()
                .any(|line| line.contains("nix-cache miss"))
        );
        runtime.finish(workspace.path(), &logger).await;
        assert_eq!(
            transport.keys(),
            vec![("nix-cache".to_string(), expected_key.clone())]
        );
        let export_calls = commands.calls();
        assert!(export_calls.iter().any(|(program, args, _)| {
            program == "tar" && args.iter().any(|arg| arg == "--sort=name")
        }));
        assert!(export_calls.iter().any(|(program, args, _)| {
            program == "nix-store" && args == &["--dump-db".to_string()]
        }));
        let prunes = transport.prunes();
        assert_eq!(prunes.len(), 1);
        assert_eq!(prunes[0].scope.as_deref(), Some("nix-cache"));
        assert_eq!(prunes[0].max_entries, Some(2));

        // Reordered formatting of the same lock yields the same key and hits.
        let reformatted = r#"{"version":7,"root":"root","nodes":{"root":{"inputs":{"nixpkgs":"nixpkgs"}},"nixpkgs":{"locked":{"repo":"nixpkgs","owner":"NixOS","type":"github","narHash":"sha256-aaa","rev":"1111111111111111111111111111111111111111"}}}}"#;
        let second = tempfile::tempdir().unwrap();
        std::fs::write(second.path().join("flake.lock"), reformatted).unwrap();
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        runtime
            .execute_step(&nix_step, second.path(), &logger)
            .await
            .unwrap();
        assert!(
            logger
                .lines()
                .iter()
                .any(|line| line.contains("nix-cache hit") && line.contains(&expected_key)),
            "{:?}",
            logger.lines()
        );
        let restore_calls = commands.calls();
        assert!(restore_calls.iter().any(|(program, args, stdin)| {
            program == "nix-store"
                && args == &["--load-db".to_string()]
                && stdin.as_deref() == Some(&b"fake-db\n"[..])
        }));

        // A changed lock revision produces a different key and misses.
        let changed_lock = FLAKE_LOCK.replace(
            "1111111111111111111111111111111111111111",
            "2222222222222222222222222222222222222222",
        );
        let third = tempfile::tempdir().unwrap();
        std::fs::write(third.path().join("flake.lock"), changed_lock).unwrap();
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        runtime
            .execute_step(&nix_step, third.path(), &logger)
            .await
            .unwrap();
        assert!(
            logger
                .lines()
                .iter()
                .any(|line| line.contains("nix-cache miss"))
        );

        // Explicit key overrides lock derivation and prune=off skips pruning.
        let before_prunes = transport.prunes().len();
        let explicit_step = step(
            "grit/nix-cache@v1",
            &[
                ("key", "explicit-nix-key"),
                ("system", "x86_64-linux"),
                ("prune", "off"),
            ],
        );
        let fourth = tempfile::tempdir().unwrap();
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        runtime
            .execute_step(&explicit_step, fourth.path(), &logger)
            .await
            .unwrap();
        runtime.finish(fourth.path(), &logger).await;
        assert!(
            transport
                .keys()
                .iter()
                .any(|(_, key)| key == "explicit-nix-key")
        );
        assert_eq!(transport.prunes().len(), before_prunes);
    }

    #[tokio::test]
    async fn nix_cache_handles_missing_or_bad_lock_and_command_failures() {
        let transport = Arc::new(MemoryTransport::default());
        let commands = Arc::new(FakeCommands::default());
        let logger = MemoryLogger::default();
        let empty = tempfile::tempdir().unwrap();
        let nix_step = step("grit/nix-cache@v1", &[("system", "x86_64-linux")]);
        let mut runtime = CacheRuntime::new(transport.clone(), commands.clone());
        let error = runtime
            .execute_step(&nix_step, empty.path(), &logger)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("flake.lock"), "{error}");

        std::fs::write(empty.path().join("flake.lock"), "not json").unwrap();
        let error = runtime
            .execute_step(&nix_step, empty.path(), &logger)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("parse flake.lock"), "{error}");

        let error = runtime
            .execute_step(
                &step(
                    "grit/nix-cache@v1",
                    &[("system", "x86_64-linux"), ("prune", "bogus=1")],
                ),
                empty.path(),
                &logger,
            )
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("unknown prune policy"),
            "{error}"
        );

        // Missing explicit key lock not needed when key is set.
        let workspace = tempfile::tempdir().unwrap();
        let failing_commands = Arc::new(FakeCommands::default());
        failing_commands.fail_on("tar");
        let mut runtime = CacheRuntime::new(transport.clone(), failing_commands);
        let explicit_step = step("grit/nix-cache@v1", &[("key", "fail-export")]);
        runtime
            .execute_step(&explicit_step, workspace.path(), &logger)
            .await
            .unwrap();
        runtime.finish(workspace.path(), &logger).await;
        assert!(
            !transport.keys().iter().any(|(_, key)| key == "fail-export"),
            "failed export should not save a cache entry"
        );
        assert!(
            logger
                .lines()
                .iter()
                .any(|line| line.contains("nix-cache save skipped")),
            "{:?}",
            logger.lines()
        );

        // Restore command failure fails the step.
        let good_commands = Arc::new(FakeCommands::default());
        let good_transport = Arc::new(MemoryTransport::default());
        let mut runtime = CacheRuntime::new(good_transport.clone(), good_commands);
        let seed_workspace = tempfile::tempdir().unwrap();
        runtime
            .execute_step(&explicit_step, seed_workspace.path(), &logger)
            .await
            .unwrap();
        runtime.finish(seed_workspace.path(), &logger).await;
        assert_eq!(
            good_transport.keys(),
            vec![("nix-cache".to_string(), "fail-export".to_string())]
        );

        let broken_commands = Arc::new(FakeCommands::default());
        broken_commands.fail_on("tar");
        let mut runtime = CacheRuntime::new(good_transport, broken_commands);
        let restore_workspace = tempfile::tempdir().unwrap();
        let error = runtime
            .execute_step(&explicit_step, restore_workspace.path(), &logger)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("import nix store cache"),
            "{error}"
        );
    }

    trait StepPathsExt {
        fn with_paths(self) -> Self;
    }

    impl StepPathsExt for ResolvedStep {
        fn with_paths(mut self) -> Self {
            self.with
                .insert("path".to_string(), "/nix/store".to_string());
            self
        }
    }

    #[test]
    fn action_input_validation_reports_clear_errors() {
        let error = parse_cache_inputs(&BTreeMap::new()).unwrap_err();
        assert!(error.contains("requires a non-empty `key`"), "{error}");
        let mut with = BTreeMap::new();
        with.insert("key".to_string(), "k".to_string());
        let error = parse_cache_inputs(&with).unwrap_err();
        assert!(error.contains("non-empty `path`"), "{error}");
        with.insert("path".to_string(), "target".to_string());
        with.insert("bogus".to_string(), "x".to_string());
        let error = parse_cache_inputs(&with).unwrap_err();
        assert!(error.contains("unsupported cache input"), "{error}");
        with.remove("bogus");
        with.insert("fail-on-cache-miss".to_string(), "maybe".to_string());
        let error = parse_cache_inputs(&with).unwrap_err();
        assert!(error.contains("must be `true` or `false`"), "{error}");
        with.insert("fail-on-cache-miss".to_string(), "true".to_string());
        with.insert("scope".to_string(), "bad scope".to_string());
        let error = parse_cache_inputs(&with).unwrap_err();
        assert!(error.contains("invalid cache scope"), "{error}");
    }
}
