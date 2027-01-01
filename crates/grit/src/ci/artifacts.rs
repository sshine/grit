//! Workflow artifacts: storage metadata, HTTP transport and the built-in
//! `upload-artifact`/`download-artifact` action logic.
//!
//! Artifacts are deterministic Grit archives stored beside cache entries and
//! release assets. Metadata is indexed per workflow run and artifact name. The
//! runner talks to job-token-authenticated endpoints so an action never needs
//! the full job token in its environment.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cache::{pack_paths, sha256_hex, unpack_paths};
use crate::ci::workflow::glob_match;

/// Endpoint for listing artifacts of the job's workflow run.
pub const RUNNER_ARTIFACTS_PATH: &str = "/api/v1/runner/artifacts";
/// Endpoint for uploading or downloading one artifact archive.
pub const RUNNER_ARTIFACT_ARCHIVE_PATH: &str = "/api/v1/runner/artifacts/archive";

/// Metadata for one workflow artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub id: i64,
    pub run_id: i64,
    pub name: String,
    pub size: u64,
    pub sha256: String,
    pub created_at: i64,
}

/// Response listing artifacts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactList {
    pub artifacts: Vec<ArtifactRecord>,
}

/// Validate an artifact name before it is sent to the server.
pub fn validate_artifact_name(name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("artifact name must not be empty".to_string());
    }
    if trimmed.len() > 255 {
        return Err("artifact name must be at most 255 characters".to_string());
    }
    if trimmed == "." || trimmed == ".." {
        return Err(format!("invalid artifact name `{name}`"));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '/' | '\\'))
    {
        return Err(format!(
            "invalid artifact name `{name}`: use a file-name-like name without slashes or control characters"
        ));
    }
    Ok(())
}

/// Transport contract for artifact actions.
#[async_trait::async_trait]
pub trait ArtifactTransport: Send + Sync {
    async fn upload(
        &self,
        name: &str,
        archive: &Path,
        overwrite: bool,
    ) -> Result<ArtifactRecord, String>;

    async fn download(&self, name: &str, destination: &Path) -> Result<ArtifactRecord, String>;

    async fn list(&self) -> Result<Vec<ArtifactRecord>, String>;
}

/// HTTP implementation of [`ArtifactTransport`] authenticated with the job
/// token. Both cluster and local runners use this transport.
pub struct HttpArtifactTransport {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl HttpArtifactTransport {
    pub fn new(http: reqwest::Client, base: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            http,
            base: base.into().trim_end_matches('/').to_string(),
            token: token.into(),
        }
    }

    pub fn from_runner(base: impl Into<String>, token: impl Into<String>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(600))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self::new(http, base, token)
    }
}

#[async_trait::async_trait]
impl ArtifactTransport for HttpArtifactTransport {
    async fn upload(
        &self,
        name: &str,
        archive: &Path,
        overwrite: bool,
    ) -> Result<ArtifactRecord, String> {
        validate_artifact_name(name)?;
        let bytes = tokio::fs::read(archive)
            .await
            .map_err(|error| format!("read artifact archive for upload: {error}"))?;
        let sha = sha256_hex(&bytes);
        let url = format!("{}{}", self.base, RUNNER_ARTIFACT_ARCHIVE_PATH);
        let response = self
            .http
            .put(&url)
            .bearer_auth(&self.token)
            .query(&[
                ("name", name),
                ("overwrite", if overwrite { "true" } else { "false" }),
            ])
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header("x-grit-content-sha256", &sha)
            .body(bytes)
            .send()
            .await
            .map_err(|error| format!("request artifact upload: {error}"))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(format!("artifact upload returned HTTP {status}: {body}"));
        }
        response
            .json::<ArtifactRecord>()
            .await
            .map_err(|error| format!("decode artifact upload response: {error}"))
    }

    async fn download(&self, name: &str, destination: &Path) -> Result<ArtifactRecord, String> {
        validate_artifact_name(name)?;
        let url = format!("{}{}", self.base, RUNNER_ARTIFACT_ARCHIVE_PATH);
        let response = self
            .http
            .get(&url)
            .bearer_auth(&self.token)
            .query(&[("name", name)])
            .send()
            .await
            .map_err(|error| format!("request artifact download: {error}"))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(format!("artifact download returned HTTP {status}: {body}"));
        }
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string)
        };
        let sha256 = header("x-grit-artifact-sha256").unwrap_or_default();
        let size = response.content_length().unwrap_or(0);
        let record = ArtifactRecord {
            id: header("x-grit-artifact-id")
                .and_then(|value| value.parse().ok())
                .unwrap_or(0),
            run_id: header("x-grit-artifact-run-id")
                .and_then(|value| value.parse().ok())
                .unwrap_or(0),
            name: header("x-grit-artifact-name").unwrap_or_else(|| name.to_string()),
            size,
            sha256: sha256.clone(),
            created_at: header("x-grit-artifact-created-at")
                .and_then(|value| value.parse().ok())
                .unwrap_or(0),
        };
        let bytes = response
            .bytes()
            .await
            .map_err(|error| format!("read artifact response: {error}"))?;
        if !sha256.is_empty() && !sha256.eq_ignore_ascii_case(&sha256_hex(&bytes)) {
            return Err(format!(
                "artifact `{name}` digest mismatch: server advertised {sha256}"
            ));
        }
        if let Some(parent) = destination.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|error| format!("create artifact download directory: {error}"))?;
        }
        tokio::fs::write(destination, &bytes)
            .await
            .map_err(|error| format!("write artifact download: {error}"))?;
        Ok(record)
    }

    async fn list(&self) -> Result<Vec<ArtifactRecord>, String> {
        let url = format!("{}{}", self.base, RUNNER_ARTIFACTS_PATH);
        let response = self
            .http
            .get(&url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|error| format!("request artifact list: {error}"))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(format!("artifact list returned HTTP {status}: {body}"));
        }
        response
            .json::<ArtifactList>()
            .await
            .map(|list| list.artifacts)
            .map_err(|error| format!("decode artifact list response: {error}"))
    }
}

/// Result of running one artifact action: declared outputs and log lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactActionOutcome {
    pub outputs: BTreeMap<String, String>,
    pub messages: Vec<String>,
}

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

fn parse_bool(input: &BTreeMap<String, String>, key: &str, default: bool) -> Result<bool, String> {
    match input.get(key).map(|value| value.trim()) {
        None | Some("") => Ok(default),
        Some(value) if value.eq_ignore_ascii_case("true") => Ok(true),
        Some(value) if value.eq_ignore_ascii_case("false") => Ok(false),
        Some(value) => Err(format!("`{key}` must be `true` or `false`, got `{value}`")),
    }
}

fn expand_glob_paths(workspace: &Path, pattern: &str) -> Vec<String> {
    // Find the static prefix before the first component containing a wildcard
    // so common patterns such as `dist/*.tar.gz` do not walk the whole
    // workspace.
    let mut static_parts = Vec::new();
    for part in pattern.split('/') {
        if part.contains('*') || part.contains('?') {
            break;
        }
        static_parts.push(part);
    }
    let start = if static_parts.is_empty() {
        workspace.to_path_buf()
    } else {
        workspace.join(static_parts.join("/"))
    };
    let mut results = BTreeSet::new();
    collect_matching_files(workspace, &start, pattern, &mut results);
    results.into_iter().collect()
}

fn collect_matching_files(
    workspace: &Path,
    path: &Path,
    pattern: &str,
    results: &mut BTreeSet<String>,
) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.file_type().is_dir() {
        let Ok(entries) = fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            collect_matching_files(workspace, &entry.path(), pattern, results);
        }
        return;
    }
    let Ok(relative) = path.strip_prefix(workspace) else {
        return;
    };
    let relative = relative
        .components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    if glob_match(pattern, &relative) {
        results.insert(relative);
    }
}

/// Resolve literal paths, directories and simple file glob patterns relative
/// to the workspace. Shared by artifact and release upload actions.
pub fn resolve_upload_paths(workspace: &Path, raw_paths: &[String]) -> Vec<String> {
    let mut resolved = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in raw_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let literal = if Path::new(trimmed).is_absolute() {
            PathBuf::from(trimmed)
        } else {
            workspace.join(trimmed)
        };
        if literal.exists() || fs::symlink_metadata(&literal).is_ok() {
            if seen.insert(trimmed.to_string()) {
                resolved.push(trimmed.to_string());
            }
            continue;
        }
        if trimmed.contains('*') || trimmed.contains('?') {
            for matched in expand_glob_paths(workspace, trimmed) {
                if seen.insert(matched.clone()) {
                    resolved.push(matched);
                }
            }
        }
    }
    resolved
}

/// Execute the built-in `upload-artifact` action.
pub async fn upload_artifact(
    transport: &dyn ArtifactTransport,
    workspace: &Path,
    inputs: &BTreeMap<String, String>,
) -> Result<ArtifactActionOutcome, String> {
    let name = inputs
        .get("name")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .unwrap_or("artifact");
    validate_artifact_name(name)?;
    let path_input = inputs.get("path").map(String::as_str).unwrap_or("");
    let raw_paths = crate::cache::parse_paths(path_input);
    if raw_paths.is_empty() {
        return Err("upload-artifact requires a non-empty `path` input".to_string());
    }
    let if_no_files = inputs
        .get("if-no-files-found")
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "warn".to_string());
    if !matches!(if_no_files.as_str(), "warn" | "error" | "ignore") {
        return Err(format!(
            "upload-artifact `if-no-files-found` must be warn, error or ignore, got `{if_no_files}`"
        ));
    }
    let overwrite = parse_bool(inputs, "overwrite", false)?;
    let resolved = resolve_upload_paths(workspace, &raw_paths);
    if resolved.is_empty() {
        let message = format!("upload-artifact: no files found for path `{path_input}`");
        return match if_no_files.as_str() {
            "error" => Err(message),
            "ignore" => Ok(ArtifactActionOutcome::default()),
            _ => Ok(ArtifactActionOutcome {
                outputs: BTreeMap::new(),
                messages: vec![format!("::warning::{message}")],
            }),
        };
    }
    let temp = TempFile::new("artifact-upload");
    let pack = (|| -> Result<(), String> {
        let file = fs::File::create(temp.path())
            .map_err(|error| format!("create artifact archive: {error}"))?;
        let mut writer = BufWriter::new(file);
        pack_paths(workspace, &resolved, &mut writer)
            .map_err(|error| format!("pack artifact paths: {error}"))?;
        use std::io::Write as _;
        writer
            .flush()
            .map_err(|error| format!("flush artifact archive: {error}"))?;
        Ok(())
    })();
    pack?;
    let record = transport
        .upload(name, temp.path(), overwrite)
        .await
        .map_err(|error| format!("upload artifact `{name}`: {error}"))?;
    let mut outputs = BTreeMap::new();
    outputs.insert("artifact-id".to_string(), record.id.to_string());
    outputs.insert(
        "artifact-url".to_string(),
        format!("{RUNNER_ARTIFACT_ARCHIVE_PATH}?name={name}"),
    );
    outputs.insert(
        "artifact-digest".to_string(),
        format!("sha256:{}", record.sha256),
    );
    Ok(ArtifactActionOutcome {
        outputs,
        messages: vec![format!(
            "uploaded artifact `{}` ({} bytes, sha256:{})",
            record.name, record.size, record.sha256
        )],
    })
}

fn default_download_outputs(destination: &str) -> BTreeMap<String, String> {
    BTreeMap::from([("download-path".to_string(), destination.to_string())])
}

/// Execute the built-in `download-artifact` action.
pub async fn download_artifact(
    transport: &dyn ArtifactTransport,
    workspace: &Path,
    inputs: &BTreeMap<String, String>,
) -> Result<ArtifactActionOutcome, String> {
    let name = inputs
        .get("name")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    if let Some(name) = name {
        validate_artifact_name(name)?;
    }
    let pattern = inputs
        .get("pattern")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    let merge_multiple = parse_bool(inputs, "merge-multiple", false)?;
    let path_input = inputs
        .get("path")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .unwrap_or(".");
    let artifacts = transport
        .list()
        .await
        .map_err(|error| format!("list artifacts: {error}"))?;
    let mut selected: Vec<ArtifactRecord> = artifacts
        .into_iter()
        .filter(|artifact| {
            if let Some(name) = name {
                artifact.name == name
            } else if let Some(pattern) = pattern {
                glob_match(pattern, &artifact.name)
            } else {
                true
            }
        })
        .collect();
    selected.sort_by(|left, right| left.name.cmp(&right.name));
    if selected.is_empty() {
        return Err(match (name, pattern) {
            (Some(name), _) => format!("artifact `{name}` was not found in this workflow run"),
            (None, Some(pattern)) => {
                format!("no artifacts matched pattern `{pattern}` in this workflow run")
            }
            (None, None) => "no artifacts were found in this workflow run".to_string(),
        });
    }
    let base_destination = {
        let path = Path::new(path_input);
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            workspace.join(path)
        }
    };
    fs::create_dir_all(&base_destination)
        .map_err(|error| format!("create artifact download directory: {error}"))?;
    let multiple = selected.len() > 1;
    let mut messages = Vec::new();
    for artifact in selected {
        let destination = if multiple && !merge_multiple {
            base_destination.join(&artifact.name)
        } else {
            base_destination.clone()
        };
        fs::create_dir_all(&destination)
            .map_err(|error| format!("create artifact directory: {error}"))?;
        let temp = TempFile::new("artifact-download");
        let record = transport
            .download(&artifact.name, temp.path())
            .await
            .map_err(|error| format!("download artifact `{}`: {error}", artifact.name))?;
        let file = fs::File::open(temp.path())
            .map_err(|error| format!("open downloaded artifact archive: {error}"))?;
        let mut reader = BufReader::new(file);
        unpack_paths(&mut reader, &destination)
            .map_err(|error| format!("unpack artifact `{}`: {error}", artifact.name))?;
        messages.push(format!(
            "downloaded artifact `{}` into {} ({} bytes)",
            record.name,
            destination.display(),
            record.size
        ));
    }
    Ok(ArtifactActionOutcome {
        outputs: default_download_outputs(path_input),
        messages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MemoryTransport {
        records: Mutex<Vec<(ArtifactRecord, Vec<u8>)>>,
    }

    #[async_trait::async_trait]
    impl ArtifactTransport for MemoryTransport {
        async fn upload(
            &self,
            name: &str,
            archive: &Path,
            overwrite: bool,
        ) -> Result<ArtifactRecord, String> {
            let bytes = fs::read(archive).map_err(|error| error.to_string())?;
            let mut records = self.records.lock().unwrap();
            if !overwrite && records.iter().any(|(record, _)| record.name == name) {
                return Err(format!("artifact `{name}` already exists"));
            }
            records.retain(|(record, _)| record.name != name);
            let record = ArtifactRecord {
                id: records.len() as i64 + 1,
                run_id: 1,
                name: name.to_string(),
                size: bytes.len() as u64,
                sha256: sha256_hex(&bytes),
                created_at: 1,
            };
            records.push((record.clone(), bytes));
            Ok(record)
        }

        async fn download(&self, name: &str, destination: &Path) -> Result<ArtifactRecord, String> {
            let records = self.records.lock().unwrap();
            let (record, bytes) = records
                .iter()
                .find(|(record, _)| record.name == name)
                .ok_or_else(|| format!("artifact `{name}` not found"))?;
            fs::write(destination, bytes).map_err(|error| error.to_string())?;
            Ok(record.clone())
        }

        async fn list(&self) -> Result<Vec<ArtifactRecord>, String> {
            Ok(self
                .records
                .lock()
                .unwrap()
                .iter()
                .map(|(record, _)| record.clone())
                .collect())
        }
    }

    #[tokio::test]
    async fn uploads_then_downloads_an_artifact() {
        let workspace = tempfile::tempdir().unwrap();
        fs::create_dir_all(workspace.path().join("dist")).unwrap();
        fs::write(workspace.path().join("dist/app.tar"), b"payload").unwrap();
        let transport = MemoryTransport::default();
        let upload = upload_artifact(
            &transport,
            workspace.path(),
            &BTreeMap::from([
                ("name".to_string(), "dist".to_string()),
                ("path".to_string(), "dist/*.tar".to_string()),
            ]),
        )
        .await
        .unwrap();
        assert_eq!(upload.outputs["artifact-id"], "1");
        assert!(upload.outputs["artifact-digest"].starts_with("sha256:"));

        let destination = tempfile::tempdir().unwrap();
        let download = download_artifact(
            &transport,
            destination.path(),
            &BTreeMap::from([
                ("name".to_string(), "dist".to_string()),
                ("path".to_string(), "out".to_string()),
            ]),
        )
        .await
        .unwrap();
        assert_eq!(download.outputs["download-path"], "out");
        assert_eq!(
            fs::read(destination.path().join("out/dist/app.tar")).unwrap(),
            b"payload"
        );
    }

    #[tokio::test]
    async fn upload_honours_if_no_files_found() {
        let workspace = tempfile::tempdir().unwrap();
        let transport = MemoryTransport::default();
        let ignored = upload_artifact(
            &transport,
            workspace.path(),
            &BTreeMap::from([
                ("path".to_string(), "missing".to_string()),
                ("if-no-files-found".to_string(), "ignore".to_string()),
            ]),
        )
        .await
        .unwrap();
        assert!(ignored.outputs.is_empty());
        let error = upload_artifact(
            &transport,
            workspace.path(),
            &BTreeMap::from([
                ("path".to_string(), "missing".to_string()),
                ("if-no-files-found".to_string(), "error".to_string()),
            ]),
        )
        .await
        .unwrap_err();
        assert!(error.contains("no files found"), "{error}");
    }
}
