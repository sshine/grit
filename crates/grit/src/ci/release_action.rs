//! Built-in `actions/release` and `actions/gh-release` implementation.
//!
//! Creates or updates a Grit release attached to an existing tag, optionally
//! generating release notes from commits and uploading workspace files as
//! release assets. The shared implementation understands both Grit-native
//! hyphenated inputs and the underscore inputs inspired by
//! `softprops/action-gh-release`. Uses the job token directly; release write
//! access still comes from the workflow's `release:write` permission.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::ci::artifacts::resolve_upload_paths;
use crate::model::{ReleaseAssetRecord, ReleaseRecord};

/// Result of running the release action.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReleaseActionOutcome {
    pub outputs: BTreeMap<String, String>,
    pub messages: Vec<String>,
}

fn input<'a>(inputs: &'a BTreeMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| inputs.get(*key).map(String::as_str))
}

fn parse_bool_any(inputs: &BTreeMap<String, String>, keys: &[&str], default: bool) -> bool {
    match input(inputs, keys).map(str::trim) {
        Some(value) if value.eq_ignore_ascii_case("true") => true,
        Some(value) if value.eq_ignore_ascii_case("false") => false,
        _ => default,
    }
}

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) {
    let Ok(metadata) = fs::metadata(path) else {
        return;
    };
    if metadata.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            let mut children: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
            children.sort();
            for child in children {
                collect_files(&child, out);
            }
        }
        return;
    }
    if metadata.is_file() {
        out.push(path.to_path_buf());
    }
}

async fn response_error(response: reqwest::Response, action: &str) -> String {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if body.trim().is_empty() {
        format!("{action} returned HTTP {status}")
    } else {
        format!("{action} returned HTTP {status}: {body}")
    }
}

/// Execute the built-in release action.
pub async fn run_release(
    base: &str,
    token: &str,
    org: &str,
    repo: &str,
    workspace: &Path,
    inputs: &BTreeMap<String, String>,
    fallback_tag: Option<&str>,
) -> Result<ReleaseActionOutcome, String> {
    let base = base.trim_end_matches('/');
    let tag = input(inputs, &["tag_name", "tag"])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| fallback_tag.map(str::to_string))
        .ok_or_else(|| {
            "release action requires `tag_name`/`tag` when the workflow was not triggered by a tag"
                .to_string()
        })?;
    let body = match input(inputs, &["body"]).map(str::trim) {
        Some(value) if !value.is_empty() => value.to_string(),
        _ => {
            let body_path = input(inputs, &["body_path", "body-path"])
                .map(str::trim)
                .filter(|value| !value.is_empty());
            match body_path {
                Some(path) => {
                    let path = if Path::new(path).is_absolute() {
                        PathBuf::from(path)
                    } else {
                        workspace.join(path)
                    };
                    fs::read_to_string(&path).map_err(|error| {
                        format!(
                            "release action could not read body_path `{}`: {error}",
                            path.display()
                        )
                    })?
                }
                None => String::new(),
            }
        }
    };
    let title = input(inputs, &["name"])
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let draft = parse_bool_any(inputs, &["draft"], false);
    let prerelease = parse_bool_any(inputs, &["prerelease"], false);
    let generate_release_notes = parse_bool_any(
        inputs,
        &["generate_release_notes", "generate-release-notes"],
        false,
    );
    let overwrite_files = parse_bool_any(inputs, &["overwrite_files", "overwrite-files"], false);
    let fail_on_unmatched_files = parse_bool_any(
        inputs,
        &["fail_on_unmatched_files", "fail-on-unmatched-files"],
        false,
    );
    let append_body = parse_bool_any(inputs, &["append_body", "append-body"], false);
    let preserve_order = parse_bool_any(inputs, &["preserve_order", "preserve-order"], false);

    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|error| format!("build HTTP client: {error}"))?;
    let collection = format!("{base}/api/v1/orgs/{org}/repos/{repo}/releases");
    let tag_url = format!("{collection}/tags/{tag}");
    let lookup = http
        .get(&tag_url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|error| format!("look up release `{tag}`: {error}"))?;
    let mut messages = Vec::new();
    let release: ReleaseRecord = if lookup.status() == StatusCode::NOT_FOUND {
        let mut payload = json!({
            "tag_name": tag,
            "body": body,
            "draft": draft,
            "prerelease": prerelease,
            "generate_release_notes": generate_release_notes,
        });
        if let Some(title) = title {
            payload["title"] = Value::String(title.to_string());
        }
        let response = http
            .post(&collection)
            .bearer_auth(token)
            .json(&payload)
            .send()
            .await
            .map_err(|error| format!("create release `{tag}`: {error}"))?;
        if !response.status().is_success() {
            return Err(response_error(response, "create release").await);
        }
        messages.push(format!("created release `{tag}`"));
        response
            .json::<ReleaseRecord>()
            .await
            .map_err(|error| format!("decode created release: {error}"))?
    } else if lookup.status().is_success() {
        let existing = lookup
            .json::<ReleaseRecord>()
            .await
            .map_err(|error| format!("decode existing release: {error}"))?;
        let mut payload = json!({
            "draft": draft,
            "prerelease": prerelease,
        });
        if let Some(title) = title {
            payload["title"] = Value::String(title.to_string());
        }
        let has_body_path = input(inputs, &["body_path", "body-path"])
            .is_some_and(|value| !value.trim().is_empty());
        if !body.is_empty() || has_body_path {
            let next_body = if append_body && !existing.body.trim().is_empty() {
                if body.trim().is_empty() {
                    existing.body.clone()
                } else {
                    format!("{}\n\n{}", existing.body.trim_end(), body)
                }
            } else {
                body.clone()
            };
            payload["body"] = Value::String(next_body);
        }
        let response = http
            .patch(format!("{collection}/{}", existing.id))
            .bearer_auth(token)
            .json(&payload)
            .send()
            .await
            .map_err(|error| format!("update release `{tag}`: {error}"))?;
        if !response.status().is_success() {
            return Err(response_error(response, "update release").await);
        }
        messages.push(format!("updated release `{tag}`"));
        response
            .json::<ReleaseRecord>()
            .await
            .map_err(|error| format!("decode updated release: {error}"))?
    } else {
        return Err(response_error(lookup, "look up release").await);
    };

    let files_input = input(inputs, &["files"])
        .map(crate::cache::parse_paths)
        .unwrap_or_default();
    let resolved = resolve_upload_paths(workspace, &files_input);
    let mut files = Vec::new();
    for path in &resolved {
        let full = if Path::new(path).is_absolute() {
            PathBuf::from(path)
        } else {
            workspace.join(path)
        };
        collect_files(&full, &mut files);
    }
    if !preserve_order {
        files.sort();
    }
    if files.is_empty() && !files_input.is_empty() && fail_on_unmatched_files {
        return Err("release action `files` input matched no files".to_string());
    }
    let mut uploaded_assets = Vec::new();
    let mut existing_assets: BTreeMap<String, i64> = release
        .assets
        .iter()
        .map(|asset: &ReleaseAssetRecord| (asset.name.clone(), asset.id))
        .collect();
    for file in files {
        let name = file
            .file_name()
            .map(|value| value.to_string_lossy().to_string())
            .ok_or_else(|| format!("release asset has no file name: {}", file.display()))?;
        if let Some(asset_id) = existing_assets.get(&name).copied() {
            if !overwrite_files {
                return Err(format!(
                    "release `{tag}` already has an asset named `{name}`; set overwrite_files: true to replace it"
                ));
            }
            let response = http
                .delete(format!("{collection}/{}/assets/{asset_id}", release.id))
                .bearer_auth(token)
                .send()
                .await
                .map_err(|error| format!("delete existing asset `{name}`: {error}"))?;
            if !response.status().is_success() && response.status() != StatusCode::NOT_FOUND {
                return Err(response_error(response, "delete existing asset").await);
            }
            existing_assets.remove(&name);
        }
        let bytes = fs::read(&file)
            .map_err(|error| format!("read release asset {}: {error}", file.display()))?;
        let response = http
            .post(format!("{collection}/{}/assets", release.id))
            .bearer_auth(token)
            .query(&[("name", name.as_str())])
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes)
            .send()
            .await
            .map_err(|error| format!("upload release asset `{name}`: {error}"))?;
        if !response.status().is_success() {
            return Err(response_error(response, "upload release asset").await);
        }
        messages.push(format!("uploaded release asset `{name}`"));
        uploaded_assets.push(name);
    }
    let upload_url = format!("{collection}/{}/assets?name=", release.id);
    let mut outputs = BTreeMap::new();
    outputs.insert("url".to_string(), release.html_url.clone());
    outputs.insert("html_url".to_string(), release.html_url);
    outputs.insert("id".to_string(), release.id.to_string());
    outputs.insert("tag".to_string(), release.tag_name.clone());
    outputs.insert("tag_name".to_string(), release.tag_name);
    outputs.insert("upload_url".to_string(), upload_url.clone());
    outputs.insert("upload-url".to_string(), upload_url);
    outputs.insert("body".to_string(), release.body);
    outputs.insert("assets".to_string(), uploaded_assets.join("\n"));
    if inputs.contains_key("make_latest") || inputs.contains_key("make-latest") {
        messages.push(
            "Grit tracks the latest published non-prerelease release automatically; make_latest is accepted for compatibility"
                .to_string(),
        );
    }
    Ok(ReleaseActionOutcome { outputs, messages })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_release_booleans_and_aliases() {
        let inputs = BTreeMap::from([
            ("draft".to_string(), "true".to_string()),
            ("prerelease".to_string(), "false".to_string()),
            ("generate-release-notes".to_string(), "true".to_string()),
        ]);
        assert!(parse_bool_any(&inputs, &["draft"], false));
        assert!(!parse_bool_any(&inputs, &["prerelease"], true));
        assert!(parse_bool_any(
            &inputs,
            &["generate_release_notes", "generate-release-notes"],
            false
        ));
        assert!(parse_bool_any(&inputs, &["missing"], true));
    }
}
