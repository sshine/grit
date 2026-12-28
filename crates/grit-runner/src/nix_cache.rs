//! Nix store export/import commands for the built-in `nix-cache` action.
//!
//! The action stages a `tar` archive of the configured Nix store paths plus
//! the output of `nix-store --dump-db` into the generic cache archive format.
//! Shelling out is isolated behind [`CommandRunner`] so unit tests can verify
//! the exact commands and exercise failure handling without a live Nix daemon.

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use async_trait::async_trait;
use grit::cache::{CachePrunePolicy, validate_scope};
use tokio::io::AsyncWriteExt as _;
use tokio::process::Command;

/// Output of a command invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl CommandOutput {
    pub fn describe_failure(&self, program: &str, args: &[String]) -> String {
        let stderr = String::from_utf8_lossy(&self.stderr);
        let stderr = stderr.trim();
        let status = self.status.map_or_else(
            || "terminated by signal".to_string(),
            |code| format!("exit {code}"),
        );
        if stderr.is_empty() {
            format!("`{program} {}` failed ({status})", args.join(" "))
        } else {
            format!("`{program} {}` failed ({status}): {stderr}", args.join(" "))
        }
    }
}

/// Injectable command runner used by the Nix cache action.
#[async_trait]
pub trait CommandRunner: Send + Sync {
    async fn run(
        &self,
        program: &str,
        args: &[String],
        cwd: Option<&Path>,
        stdin: Option<&[u8]>,
    ) -> Result<CommandOutput, String>;
}

/// Production command runner backed by `tokio::process`.
pub struct SystemCommandRunner;

#[async_trait]
impl CommandRunner for SystemCommandRunner {
    async fn run(
        &self,
        program: &str,
        args: &[String],
        cwd: Option<&Path>,
        stdin: Option<&[u8]>,
    ) -> Result<CommandOutput, String> {
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(cwd) = cwd {
            command.current_dir(cwd);
        }
        let mut child = command
            .spawn()
            .map_err(|error| format!("spawn `{program}`: {error}"))?;
        if let Some(bytes) = stdin {
            let mut handle = child
                .stdin
                .take()
                .ok_or_else(|| format!("open stdin for `{program}`"))?;
            handle
                .write_all(bytes)
                .await
                .map_err(|error| format!("write stdin for `{program}`: {error}"))?;
            drop(handle);
        }
        let output = child
            .wait_with_output()
            .await
            .map_err(|error| format!("wait for `{program}`: {error}"))?;
        Ok(CommandOutput {
            success: output.status.success(),
            status: output.status.code(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }
}

/// Default Nix store path archived by the Nix cache action.
pub const DEFAULT_NIX_STORE_PATH: &str = "/nix/store";

/// Default Nix system (`x86_64-linux`, `aarch64-darwin`, ...) derived from the
/// runner platform, or `GRIT_NIX_SYSTEM` when set.
pub fn default_nix_system() -> String {
    if let Ok(system) = std::env::var("GRIT_NIX_SYSTEM") {
        let trimmed = system.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let arch = std::env::consts::ARCH;
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    format!("{arch}-{os}")
}

/// Parse the `prune` input of the Nix cache action.
///
/// Supported forms: `off`/`none`/`false` disables client-side pruning; a
/// comma-separated list of `keep=<entries>`, `max-age=<days>` (or `Nd`/`Ns`)
/// and `max-bytes=<bytes>`. When the input is omitted the default is `keep=5`.
pub fn parse_prune_policy(
    input: Option<&str>,
    scope: &str,
) -> Result<Option<CachePrunePolicy>, String> {
    validate_scope(scope)?;
    let text = input.map(str::trim).filter(|value| !value.is_empty());
    let Some(text) = text else {
        return Ok(Some(CachePrunePolicy {
            scope: Some(scope.to_string()),
            max_entries: Some(5),
            ..CachePrunePolicy::default()
        }));
    };
    let lower = text.to_ascii_lowercase();
    if matches!(lower.as_str(), "off" | "none" | "false" | "disabled") {
        return Ok(None);
    }
    let mut policy = CachePrunePolicy {
        scope: Some(scope.to_string()),
        ..CachePrunePolicy::default()
    };
    let mut any = false;
    for clause in text.split(',') {
        let clause = clause.trim();
        if clause.is_empty() {
            continue;
        }
        let Some((name, value)) = clause.split_once('=') else {
            return Err(format!(
                "invalid prune clause `{clause}`; expected `keep=N`, `max-age=DAYS`, `max-bytes=BYTES` or `off`"
            ));
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "keep" => {
                let entries = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid prune keep value `{value}`"))?;
                policy.max_entries = Some(entries);
                any = true;
            }
            "max-age" => {
                let seconds = parse_max_age(value)?;
                policy.max_age_seconds = Some(seconds);
                any = true;
            }
            "max-bytes" => {
                let bytes = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid prune max-bytes value `{value}`"))?;
                policy.max_bytes = Some(bytes);
                any = true;
            }
            other => {
                return Err(format!(
                    "unknown prune policy `{other}`; expected keep, max-age, max-bytes or off"
                ));
            }
        }
    }
    if !any {
        return Err("prune policy has no clauses".to_string());
    }
    Ok(Some(policy))
}

fn parse_max_age(value: &str) -> Result<u64, String> {
    if let Some(days) = value.strip_suffix('d') {
        let days = days
            .parse::<u64>()
            .map_err(|_| format!("invalid prune max-age value `{value}`"))?;
        return days
            .checked_mul(24 * 60 * 60)
            .ok_or_else(|| format!("prune max-age value `{value}` is too large"));
    }
    if let Some(seconds) = value.strip_suffix('s') {
        return seconds
            .parse::<u64>()
            .map_err(|_| format!("invalid prune max-age value `{value}`"));
    }
    let days = value
        .parse::<u64>()
        .map_err(|_| format!("invalid prune max-age value `{value}`"))?;
    days.checked_mul(24 * 60 * 60)
        .ok_or_else(|| format!("prune max-age value `{value}` is too large"))
}

/// Nix store export/import operations behind an injectable command runner.
pub struct NixStoreOps {
    commands: Arc<dyn CommandRunner>,
}

impl NixStoreOps {
    pub fn new(commands: Arc<dyn CommandRunner>) -> Self {
        Self { commands }
    }

    /// Create `stage_dir/store.tar` from the configured paths and
    /// `stage_dir/nix-db` from `nix-store --dump-db`.
    pub async fn export(&self, store_paths: &[String], stage_dir: &Path) -> Result<(), String> {
        tokio::fs::create_dir_all(stage_dir)
            .await
            .map_err(|error| format!("create nix cache staging directory: {error}"))?;
        let store_tar = stage_dir.join("store.tar");
        let normalized_paths: Vec<String> = store_paths
            .iter()
            .map(|path| path.trim().trim_start_matches('/').to_string())
            .filter(|path| !path.is_empty())
            .collect();
        if normalized_paths.is_empty() {
            return Err("nix-cache has no paths to archive".to_string());
        }
        let mut args = vec![
            "--sort=name".to_string(),
            "--mtime=@0".to_string(),
            "--owner=0".to_string(),
            "--group=0".to_string(),
            "--numeric-owner".to_string(),
            "-C".to_string(),
            "/".to_string(),
            "-cf".to_string(),
            store_tar.to_string_lossy().into_owned(),
        ];
        args.extend(normalized_paths);
        let tar = self
            .commands
            .run("tar", &args, None, None)
            .await
            .map_err(|error| format!("run tar to export Nix store: {error}"))?;
        if !tar.success {
            return Err(tar.describe_failure("tar", &args));
        }
        let dump_args = vec!["--dump-db".to_string()];
        let dump = self
            .commands
            .run("nix-store", &dump_args, None, None)
            .await
            .map_err(|error| format!("run nix-store --dump-db: {error}"))?;
        if !dump.success {
            return Err(dump.describe_failure("nix-store", &dump_args));
        }
        tokio::fs::write(stage_dir.join("nix-db"), &dump.stdout)
            .await
            .map_err(|error| format!("write nix cache database dump: {error}"))?;
        Ok(())
    }

    /// Restore `stage_dir/store.tar` and `stage_dir/nix-db` into `/` and the
    /// Nix store database.
    pub async fn import(&self, stage_dir: &Path) -> Result<(), String> {
        let store_tar = stage_dir.join("store.tar");
        if !store_tar.exists() {
            return Err("nix cache archive is missing store.tar".to_string());
        }
        let args = vec![
            "-C".to_string(),
            "/".to_string(),
            "-xf".to_string(),
            store_tar.to_string_lossy().into_owned(),
        ];
        let tar = self
            .commands
            .run("tar", &args, None, None)
            .await
            .map_err(|error| format!("run tar to restore Nix store: {error}"))?;
        if !tar.success {
            return Err(tar.describe_failure("tar", &args));
        }
        let db_path = stage_dir.join("nix-db");
        if let Ok(database) = tokio::fs::read(&db_path).await {
            let load_args = vec!["--load-db".to_string()];
            let loaded = self
                .commands
                .run("nix-store", &load_args, None, Some(&database))
                .await
                .map_err(|error| format!("run nix-store --load-db: {error}"))?;
            if !loaded.success {
                return Err(loaded.describe_failure("nix-store", &load_args));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    type RecordedCall = (String, Vec<String>, Option<Vec<u8>>);

    struct RecordingRunner {
        calls: Mutex<Vec<RecordedCall>>,
        failure_program: Option<String>,
    }

    impl RecordingRunner {
        fn ok() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                failure_program: None,
            }
        }

        fn failing(program: &str) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                failure_program: Some(program.to_string()),
            }
        }

        fn calls(&self) -> Vec<RecordedCall> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl CommandRunner for RecordingRunner {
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
            if self.failure_program.as_deref() == Some(program) {
                return Ok(CommandOutput {
                    success: false,
                    status: Some(1),
                    stdout: Vec::new(),
                    stderr: b"boom".to_vec(),
                });
            }
            if program == "tar"
                && let Some(position) = args.iter().position(|arg| arg == "-cf")
                && let Some(output) = args.get(position + 1)
            {
                std::fs::write(output, b"fake-tar").unwrap();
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

    #[tokio::test]
    async fn export_and_import_issue_expected_commands_and_files() {
        let directory = tempfile::tempdir().unwrap();
        let runner = Arc::new(RecordingRunner::ok());
        let ops = NixStoreOps::new(runner.clone());
        ops.export(
            &["/nix/store".to_string()],
            &directory.path().join("export"),
        )
        .await
        .unwrap();
        let exported = directory.path().join("export");
        assert!(exported.join("store.tar").exists());
        assert_eq!(
            std::fs::read(exported.join("nix-db")).unwrap(),
            b"fake-db\n"
        );
        let calls = runner.calls();
        assert_eq!(calls[0].0, "tar");
        assert!(calls[0].1.contains(&"--sort=name".to_string()));
        assert!(calls[0].1.contains(&"nix/store".to_string()));
        assert_eq!(calls[1].0, "nix-store");
        assert_eq!(calls[1].1, vec!["--dump-db".to_string()]);

        ops.import(&exported).await.unwrap();
        let calls = runner.calls();
        assert_eq!(calls[2].0, "tar");
        assert!(calls[2].1.contains(&"-xf".to_string()));
        assert_eq!(calls[3].0, "nix-store");
        assert_eq!(calls[3].1, vec!["--load-db".to_string()]);
        assert_eq!(calls[3].2.as_deref(), Some(&b"fake-db\n"[..]));
    }

    #[tokio::test]
    async fn command_failure_is_reported_with_stderr() {
        let directory = tempfile::tempdir().unwrap();
        let runner = Arc::new(RecordingRunner::failing("tar"));
        let ops = NixStoreOps::new(runner);
        let error = ops
            .export(&["/nix/store".to_string()], &directory.path().join("stage"))
            .await
            .unwrap_err();
        assert!(error.contains("boom"), "{error}");
    }

    #[test]
    fn parses_prune_policy_forms_and_defaults() {
        let default = parse_prune_policy(None, "nix-cache").unwrap().unwrap();
        assert_eq!(default.scope.as_deref(), Some("nix-cache"));
        assert_eq!(default.max_entries, Some(5));
        assert_eq!(default.max_bytes, None);
        assert_eq!(default.max_age_seconds, None);

        assert_eq!(parse_prune_policy(Some("off"), "nix-cache").unwrap(), None);
        assert_eq!(parse_prune_policy(Some("none"), "nix-cache").unwrap(), None);
        let policy = parse_prune_policy(Some("keep=3, max-age=7d, max-bytes=1024"), "nix-cache")
            .unwrap()
            .unwrap();
        assert_eq!(policy.max_entries, Some(3));
        assert_eq!(policy.max_age_seconds, Some(7 * 24 * 60 * 60));
        assert_eq!(policy.max_bytes, Some(1024));
        let seconds = parse_prune_policy(Some("max-age=120s"), "nix-cache")
            .unwrap()
            .unwrap();
        assert_eq!(seconds.max_age_seconds, Some(120));
        assert!(parse_prune_policy(Some("keep=abc"), "nix-cache").is_err());
        assert!(parse_prune_policy(Some("unknown=1"), "nix-cache").is_err());
        assert!(parse_prune_policy(Some("keep=1"), "bad scope").is_err());
    }
}
