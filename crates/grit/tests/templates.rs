mod common;

use std::process::Command;

use anyhow::{Context as _, Result, anyhow, ensure};
use axum::http::StatusCode;
use common::{
    Harness, delete, form_body, get, grant_org_repo_admin, identity, patch_json, post_form,
    post_json, put_json,
};
use grit::config_files::{self, repo_file_path, rule_file_path};
use grit::enroute::{CommitIdentity, ExpectedOld, FileChange, FileMode, GitBackend};
use grit::model::OrgRecord;
use serde_json::{Value, json};

async fn seeded_harness() -> Result<(Harness, OrgRecord)> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    grant_org_repo_admin(&harness.store, &org, "user:alice")?;
    Ok((harness, org))
}

async fn create_repo(harness: &Harness, token: &str, body: &Value) -> Result<Value> {
    let response = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some(token),
        body,
    )
    .await?;
    ensure!(
        response.status == StatusCode::CREATED,
        "create repo failed ({}): {}",
        response.status,
        response.text()
    );
    response.json()
}

async fn config_doc(harness: &Harness) -> Result<Value> {
    let response = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-owner"),
    )
    .await?;
    ensure!(
        response.status == StatusCode::OK,
        "read config failed ({}): {}",
        response.status,
        response.text()
    );
    response.json()
}

async fn config_file(harness: &Harness, path: &str) -> Result<Option<String>> {
    let doc = config_doc(harness).await?;
    Ok(doc["files"].as_array().and_then(|files| {
        files
            .iter()
            .find(|file| file["path"].as_str() == Some(path))
            .and_then(|file| file["content"].as_str())
            .map(str::to_string)
    }))
}

async fn update_config_files(harness: &Harness, files: &[(&str, &str)]) -> Result<()> {
    let doc = config_doc(harness).await?;
    let head = doc["head"]
        .as_str()
        .ok_or_else(|| anyhow!("config head missing"))?
        .to_string();
    let payload = json!({
        "base_commit": head,
        "files": files
            .iter()
            .map(|(path, content)| json!({ "path": path, "content": content }))
            .collect::<Vec<_>>(),
    });
    let response = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-owner"),
        &payload,
    )
    .await?;
    ensure!(
        response.status == StatusCode::OK,
        "update config failed ({}): {}",
        response.status,
        response.text()
    );
    Ok(())
}

fn source_repo_toml(
    storage_key: &str,
    description: &str,
    visibility: &str,
    archived: bool,
    immutable_releases: bool,
) -> String {
    format!(
        r#"[repo]
description = "{description}"
storage_key = "{storage_key}"
visibility = "{visibility}"
default_branch = "main"
archived = {archived}
immutable_releases = {immutable_releases}

[[binding]]
subject = "user:bob"
action = "contents:write"
"#
    )
}

const SOURCE_RULES: &str = r#"[[rule]]
name = "protect-main"
enforcement = "active"
default_branch = true
restrict_deletions = true
"#;

async fn configure_source_template(harness: &Harness, name: &str) -> Result<(String, String)> {
    let created = create_repo(
        harness,
        "alice-owner",
        &json!({
            "name": name,
            "description": "Template repo",
            "visibility": "internal",
        }),
    )
    .await?;
    let storage_key = created["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("missing template storage_key"))?
        .to_string();
    update_config_files(
        harness,
        &[
            (
                &repo_file_path(name),
                &source_repo_toml(&storage_key, "Template repo", "internal", false, true),
            ),
            (&rule_file_path(name), SOURCE_RULES),
        ],
    )
    .await?;
    Ok((storage_key, repo_file_path(name)))
}

#[tokio::test]
async fn template_config_copy_is_point_in_time_snapshot_with_rules_and_bindings() -> Result<()> {
    let (harness, org) = seeded_harness().await?;
    let (_source_key, source_path) = configure_source_template(&harness, "template").await?;

    let copied = create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "copy",
            "template": { "repo": "template", "config": "copy" },
        }),
    )
    .await?;
    assert_eq!(copied["description"], "Template repo");
    assert_eq!(copied["visibility"], "internal");
    assert_eq!(copied["immutable_releases"], true);
    assert_eq!(copied["archived"], false);
    let child_rules = copied["rules"].as_array().ok_or_else(|| anyhow!("rules"))?;
    assert_eq!(child_rules.len(), 1);
    assert_eq!(child_rules[0]["name"], "protect-main");

    let child_record = harness
        .store
        .find_repo("acme", "copy")?
        .ok_or_else(|| anyhow!("copy repo missing"))?;
    let child_bindings = harness
        .store
        .list_bindings_for_repo(org.id, child_record.id)?;
    assert!(child_bindings.iter().any(|binding| {
        binding.subject == "user:bob"
            && binding.action == "contents:write"
            && binding.origin == "config"
    }));

    let child_toml = config_file(&harness, &repo_file_path("copy"))
        .await?
        .ok_or_else(|| anyhow!("copy repo config missing"))?;
    assert!(child_toml.contains("description = \"Template repo\""));
    assert!(!child_toml.contains("config_from"));
    assert!(!child_toml.contains("extends"));
    let child_rules_toml = config_file(&harness, &rule_file_path("copy"))
        .await?
        .ok_or_else(|| anyhow!("copy rules file missing"))?;
    assert!(child_rules_toml.contains("protect-main"));
    assert!(config_files::parse_repo_file(&repo_file_path("copy"), &child_toml).is_ok());

    // Later changes to the template must not affect the independent snapshot.
    let original_source = config_file(&harness, &source_path)
        .await?
        .ok_or_else(|| anyhow!("source config missing"))?;
    let source_key = config_files::parse_repo_file(&source_path, &original_source)
        .map_err(|error| anyhow!(error))?
        .repo
        .storage_key
        .ok_or_else(|| anyhow!("source key missing"))?;
    let changed_source = source_repo_toml(&source_key, "Changed template", "public", true, false);
    let changed_rules = r#"[[rule]]
name = "different-rule"
enforcement = "active"
default_branch = true
restrict_updates = true
"#;
    update_config_files(
        &harness,
        &[
            (&source_path, &changed_source),
            (&rule_file_path("template"), changed_rules),
        ],
    )
    .await?;
    let refreshed_source = harness
        .store
        .find_repo("acme", "template")?
        .ok_or_else(|| anyhow!("source missing"))?;
    assert_eq!(refreshed_source.description, "Changed template");
    assert_eq!(refreshed_source.visibility, "public");
    assert!(refreshed_source.archived);
    assert!(!refreshed_source.immutable_releases);

    let refreshed_child = harness
        .store
        .find_repo("acme", "copy")?
        .ok_or_else(|| anyhow!("copy missing"))?;
    assert_eq!(refreshed_child.description, "Template repo");
    assert_eq!(refreshed_child.visibility, "internal");
    assert!(!refreshed_child.archived);
    assert!(refreshed_child.immutable_releases);
    assert_eq!(refreshed_child.rules[0].name, "protect-main");
    assert_eq!(
        config_file(&harness, &repo_file_path("copy")).await?,
        Some(child_toml)
    );
    Ok(())
}

#[tokio::test]
async fn template_config_sync_tracks_source_changes_with_config_from() -> Result<()> {
    let (harness, org) = seeded_harness().await?;
    let (source_key, source_path) = configure_source_template(&harness, "template").await?;

    let synced = create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "synced",
            "template": { "repo": "template", "config": "sync" },
        }),
    )
    .await?;
    let synced_key = synced["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("missing synced storage key"))?
        .to_string();
    assert_ne!(synced_key, source_key);
    assert_eq!(synced["description"], "Template repo");
    assert_eq!(synced["visibility"], "internal");
    assert_eq!(synced["immutable_releases"], true);
    assert_eq!(synced["rules"][0]["name"], "protect-main");

    let synced_toml = config_file(&harness, &repo_file_path("synced"))
        .await?
        .ok_or_else(|| anyhow!("synced config missing"))?;
    assert!(synced_toml.contains("config_from = \"template\""));
    assert!(synced_toml.contains(&format!("storage_key = \"{synced_key}\"")));
    assert!(!synced_toml.contains("description"));
    assert!(!synced_toml.contains("visibility"));
    assert!(!synced_toml.contains("immutable_releases"));
    assert!(!synced_toml.contains("[[binding]]"));
    assert!(
        config_file(&harness, &rule_file_path("synced"))
            .await?
            .is_none(),
        "a synced child must not have its own rules file"
    );

    let synced_record = harness
        .store
        .find_repo("acme", "synced")?
        .ok_or_else(|| anyhow!("synced missing"))?;
    let synced_bindings = harness
        .store
        .list_bindings_for_repo(org.id, synced_record.id)?;
    assert!(synced_bindings.iter().any(|binding| {
        binding.subject == "user:bob"
            && binding.action == "contents:write"
            && binding.origin == "config"
    }));

    // Change settings, bindings, immutable_releases, archived and rules on the
    // source; the synced child must follow all of them.
    let changed_source = format!(
        r#"[repo]
description = "Updated template"
storage_key = "{source_key}"
visibility = "public"
default_branch = "main"
archived = true
immutable_releases = false

[[binding]]
subject = "user:carol"
action = "contents:read"
"#
    );
    let changed_rules = r#"[[rule]]
name = "protect-updates"
enforcement = "active"
default_branch = true
restrict_updates = true
"#;
    update_config_files(
        &harness,
        &[
            (&source_path, &changed_source),
            (&rule_file_path("template"), changed_rules),
        ],
    )
    .await?;
    let synced = harness
        .store
        .find_repo("acme", "synced")?
        .ok_or_else(|| anyhow!("synced missing"))?;
    assert_eq!(synced.description, "Updated template");
    assert_eq!(synced.visibility, "public");
    assert!(synced.archived);
    assert!(!synced.immutable_releases);
    assert_eq!(synced.rules.len(), 1);
    assert_eq!(synced.rules[0].name, "protect-updates");
    let synced_bindings = harness.store.list_bindings_for_repo(org.id, synced.id)?;
    assert!(synced_bindings.iter().any(|binding| {
        binding.subject == "user:carol"
            && binding.action == "contents:read"
            && binding.origin == "config"
    }));
    assert!(
        !synced_bindings.iter().any(|binding| {
            binding.subject == "user:bob"
                && binding.action == "contents:write"
                && binding.origin == "config"
        }),
        "old source binding must be removed by sync"
    );
    let new_synced_toml = config_file(&harness, &repo_file_path("synced"))
        .await?
        .ok_or_else(|| anyhow!("synced config missing"))?;
    assert!(!new_synced_toml.contains("description"));
    assert!(new_synced_toml.contains("config_from = \"template\""));

    // Actual Git storage and content stay independent.
    let author = CommitIdentity {
        name: "Alice".to_string(),
        email: "alice@oidc.invalid".to_string(),
    };
    harness
        .backend
        .create_commit(
            &synced_key,
            "refs/heads/main",
            Some(ExpectedOld::Absent),
            "Child-only content",
            &author,
            vec![FileChange::Put {
                path: "child.txt".to_string(),
                content: b"only child\n".to_vec(),
                mode: FileMode::Regular,
            }],
        )
        .await?;
    assert!(
        !harness
            .backend
            .latest_files(&source_key)
            .contains_key("child.txt")
    );
    assert_eq!(
        harness
            .backend
            .latest_files(&synced_key)
            .get("child.txt")
            .map(Vec::as_slice),
        Some(b"only child\n".as_slice())
    );
    Ok(())
}

#[tokio::test]
async fn template_selection_rejects_explicit_config_overrides() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    configure_source_template(&harness, "template").await?;

    for (config, field, value) in [
        ("copy", "description", json!("override")),
        ("copy", "visibility", json!("public")),
        ("copy", "default_branch", json!("trunk")),
        ("sync", "description", json!("override")),
        ("sync", "visibility", json!("public")),
        ("sync", "default_branch", json!("trunk")),
    ] {
        let mut body = json!({
            "name": format!("bad-{config}-{field}"),
            "template": { "repo": "template", "config": config },
        });
        body[field] = value;
        let response = post_json(
            &harness.router,
            "/api/v1/orgs/acme/repos",
            Some("alice-owner"),
            &body,
        )
        .await?;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "config={config} field={field}: {}",
            response.text()
        );
        assert!(
            response.text().contains("template configuration supplies"),
            "{}",
            response.text()
        );
        assert!(
            harness
                .store
                .find_repo("acme", &format!("bad-{config}-{field}"))?
                .is_none()
        );
    }
    Ok(())
}

#[tokio::test]
async fn missing_template_repository_and_invalid_template_mode_fail_cleanly() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    let missing = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({
            "name": "orphan",
            "template": { "repo": "does-not-exist", "config": "copy" },
        }),
    )
    .await?;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert!(missing.text().contains("does-not-exist"));
    assert!(harness.store.find_repo("acme", "orphan")?.is_none());

    configure_source_template(&harness, "template").await?;
    let invalid_mode = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({
            "name": "bad-mode",
            "template": { "repo": "template", "config": "mirror" },
        }),
    )
    .await?;
    assert!(
        matches!(
            invalid_mode.status,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
        ),
        "{}",
        invalid_mode.status
    );
    Ok(())
}

#[tokio::test]
async fn template_content_copy_creates_one_initial_commit_with_modes_and_no_history() -> Result<()>
{
    let (harness, _org) = seeded_harness().await?;
    let source = create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "template",
            "description": "Content template",
            "visibility": "internal",
        }),
    )
    .await?;
    let source_key = source["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("source key"))?
        .to_string();
    let author = CommitIdentity {
        name: "Alice".to_string(),
        email: "alice@oidc.invalid".to_string(),
    };
    harness
        .backend
        .create_commit(
            &source_key,
            "refs/heads/main",
            Some(ExpectedOld::Absent),
            "First source commit",
            &author,
            vec![
                FileChange::Put {
                    path: "README.md".to_string(),
                    content: b"hello template\n".to_vec(),
                    mode: FileMode::Regular,
                },
                FileChange::Put {
                    path: "bin/run.sh".to_string(),
                    content: b"#!/bin/sh\necho hi\n".to_vec(),
                    mode: FileMode::Executable,
                },
                FileChange::Put {
                    path: "README-link".to_string(),
                    content: b"README.md".to_vec(),
                    mode: FileMode::Symlink,
                },
            ],
        )
        .await?;
    let source_tip = harness
        .backend
        .commits(&source_key)
        .last()
        .ok_or_else(|| anyhow!("source tip missing"))?
        .id
        .clone();
    harness
        .backend
        .create_commit(
            &source_key,
            "refs/heads/main",
            Some(ExpectedOld::Commit(source_tip)),
            "Second source commit",
            &author,
            vec![FileChange::Put {
                path: "README.md".to_string(),
                content: b"hello template v2\n".to_vec(),
                mode: FileMode::Regular,
            }],
        )
        .await?;
    assert_eq!(harness.backend.commits(&source_key).len(), 2);

    let child = create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "content-copy",
            "description": "Explicit child description",
            "visibility": "public",
            "default_branch": "main",
            "template": { "repo": "template", "config": "none", "content": true },
        }),
    )
    .await?;
    assert_eq!(child["description"], "Explicit child description");
    assert_eq!(child["visibility"], "public");
    let child_key = child["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("child key"))?
        .to_string();
    let child_commits = harness.backend.commits(&child_key);
    assert_eq!(child_commits.len(), 1, "content copy must not copy history");
    let initial = &child_commits[0];
    assert_eq!(initial.parent, None);
    assert_eq!(initial.message, "Create repository from template template");
    assert_eq!(initial.author.name, "alice");
    assert_eq!(initial.author.email, "alice@oidc.invalid");
    assert_eq!(
        initial.files.get("README.md").map(Vec::as_slice),
        Some(b"hello template v2\n".as_slice())
    );
    assert_eq!(initial.modes.get("README.md"), Some(&FileMode::Regular));
    assert_eq!(initial.modes.get("bin/run.sh"), Some(&FileMode::Executable));
    assert_eq!(initial.modes.get("README-link"), Some(&FileMode::Symlink));

    let child_toml = config_file(&harness, &repo_file_path("content-copy"))
        .await?
        .ok_or_else(|| anyhow!("child config missing"))?;
    assert!(child_toml.contains("description = \"Explicit child description\""));
    assert!(child_toml.contains("visibility = \"public\""));
    assert!(!child_toml.contains("config_from"));
    Ok(())
}

#[tokio::test]
async fn template_content_copy_handles_empty_missing_and_too_large_content() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    let empty = create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "empty-template",
            "visibility": "internal",
        }),
    )
    .await?;
    assert_eq!(empty["name"], "empty-template");
    let empty_child = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({
            "name": "from-empty",
            "template": { "repo": "empty-template", "config": "none", "content": true },
        }),
    )
    .await?;
    assert_eq!(empty_child.status, StatusCode::BAD_REQUEST);
    assert!(
        empty_child.text().contains("empty")
            || empty_child
                .text()
                .contains("has no `refs/heads/main` branch"),
        "{}",
        empty_child.text()
    );
    assert!(harness.store.find_repo("acme", "from-empty")?.is_none());

    let missing_branch = create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "trunk-template",
            "visibility": "internal",
            "default_branch": "trunk",
        }),
    )
    .await?;
    let trunk_key = missing_branch["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("trunk source key"))?
        .to_string();
    let author = CommitIdentity {
        name: "Alice".to_string(),
        email: "alice@oidc.invalid".to_string(),
    };
    harness
        .backend
        .create_commit(
            &trunk_key,
            "refs/heads/main",
            Some(ExpectedOld::Absent),
            "Main branch only",
            &author,
            vec![FileChange::Put {
                path: "README.md".to_string(),
                content: b"main only\n".to_vec(),
                mode: FileMode::Regular,
            }],
        )
        .await?;
    let missing_branch_child = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({
            "name": "from-missing-branch",
            "template": { "repo": "trunk-template", "config": "none", "content": true },
        }),
    )
    .await?;
    assert_eq!(missing_branch_child.status, StatusCode::BAD_REQUEST);
    assert!(
        missing_branch_child.text().contains("refs/heads/trunk")
            && missing_branch_child
                .text()
                .contains("default branch is missing"),
        "{}",
        missing_branch_child.text()
    );
    assert!(
        harness
            .store
            .find_repo("acme", "from-missing-branch")?
            .is_none()
    );

    let source = create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "large-template",
            "visibility": "internal",
        }),
    )
    .await?;
    let source_key = source["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("source key"))?
        .to_string();
    harness
        .backend
        .create_commit(
            &source_key,
            "refs/heads/main",
            Some(ExpectedOld::Absent),
            "Large file",
            &author,
            vec![
                FileChange::Put {
                    path: "README.md".to_string(),
                    content: b"small\n".to_vec(),
                    mode: FileMode::Regular,
                },
                FileChange::Put {
                    path: "too-large".to_string(),
                    content: b"x".to_vec(),
                    mode: FileMode::Regular,
                },
            ],
        )
        .await?;
    let large_child = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({
            "name": "from-large",
            "template": { "repo": "large-template", "config": "copy", "content": true },
        }),
    )
    .await?;
    assert_eq!(large_child.status, StatusCode::BAD_REQUEST);
    assert!(
        large_child.text().contains("too-large") && large_child.text().contains("8 MiB"),
        "{}",
        large_child.text()
    );
    assert!(harness.store.find_repo("acme", "from-large")?.is_none());
    Ok(())
}

#[tokio::test]
async fn template_selection_requires_read_permission_on_private_template() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "secret-template",
            "visibility": "private",
        }),
    )
    .await?;
    grant_org_repo_admin(
        &harness.store,
        &harness.store.find_org("acme")?.unwrap(),
        "user:bob",
    )?;
    harness
        .verifier
        .insert("bob-create", identity("bob", &["repo:create"]));
    let refused = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("bob-create"),
        &json!({
            "name": "stolen",
            "template": { "repo": "secret-template", "config": "copy" },
        }),
    )
    .await?;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    assert!(harness.store.find_repo("acme", "stolen")?.is_none());
    let refused_content = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("bob-create"),
        &json!({
            "name": "stolen-content",
            "template": { "repo": "secret-template", "config": "none", "content": true },
        }),
    )
    .await?;
    assert_eq!(
        refused_content.status,
        StatusCode::FORBIDDEN,
        "{}",
        refused_content.text()
    );
    assert!(harness.store.find_repo("acme", "stolen-content")?.is_none());
    Ok(())
}

#[tokio::test]
async fn config_from_source_cannot_be_renamed_or_deleted_while_referenced() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    configure_source_template(&harness, "template").await?;
    create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "child",
            "template": { "repo": "template", "config": "sync" },
        }),
    )
    .await?;
    let config_before = config_doc(&harness).await?["head"]
        .as_str()
        .map(str::to_string);

    let rename = patch_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/template",
        Some("alice-owner"),
        &json!({ "name": "renamed" }),
    )
    .await?;
    assert_eq!(rename.status, StatusCode::CONFLICT, "{}", rename.text());
    assert!(rename.text().contains("config_from"));
    assert!(harness.store.find_repo("acme", "template")?.is_some());
    assert!(harness.store.find_repo("acme", "renamed")?.is_none());

    let delete_result = delete(
        &harness.router,
        "/api/v1/orgs/acme/repos/template",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(
        delete_result.status,
        StatusCode::CONFLICT,
        "{}",
        delete_result.text()
    );
    assert!(delete_result.text().contains("config_from"));
    assert!(harness.store.find_repo("acme", "template")?.is_some());
    assert_eq!(
        config_doc(&harness).await?["head"]
            .as_str()
            .map(str::to_string),
        config_before,
        "refused operations must not commit configuration"
    );
    Ok(())
}

#[tokio::test]
async fn synced_child_rejects_direct_setting_bindings_and_visibility_edits() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    configure_source_template(&harness, "template").await?;
    create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "child",
            "template": { "repo": "template", "config": "sync" },
        }),
    )
    .await?;
    let patch = patch_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/child",
        Some("alice-owner"),
        &json!({ "description": "direct edit" }),
    )
    .await?;
    assert_eq!(patch.status, StatusCode::CONFLICT, "{}", patch.text());
    let visibility = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/child/visibility",
        Some("alice-owner"),
        &json!({ "preset": "public" }),
    )
    .await?;
    assert_eq!(
        visibility.status,
        StatusCode::CONFLICT,
        "{}",
        visibility.text()
    );
    let binding = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/child/bindings",
        Some("alice-owner"),
        &json!({ "subject": "user:dave", "action": "contents:read" }),
    )
    .await?;
    assert_eq!(binding.status, StatusCode::CONFLICT, "{}", binding.text());
    Ok(())
}

#[tokio::test]
async fn config_update_rejects_dangling_and_conflicting_config_from() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    configure_source_template(&harness, "template").await?;
    let child_path = repo_file_path("child");
    let doc = config_doc(&harness).await?;
    let head = doc["head"]
        .as_str()
        .ok_or_else(|| anyhow!("head"))?
        .to_string();
    let response = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-owner"),
        &json!({
            "base_commit": head,
            "files": [{
                "path": child_path,
                "content": "[repo]\nconfig_from = \"missing\"\n"
            }],
        }),
    )
    .await?;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{}",
        response.text()
    );
    assert!(
        response.text().contains("config::unknown-config-from")
            || response.text().contains("unknown repository"),
        "{}",
        response.text()
    );

    let doc = config_doc(&harness).await?;
    let head = doc["head"]
        .as_str()
        .ok_or_else(|| anyhow!("head"))?
        .to_string();
    let response = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-owner"),
        &json!({
            "base_commit": head,
            "files": [{
                "path": repo_file_path("conflict"),
                "content": "[repo]\nconfig_from = \"template\"\nvisibility = \"public\"\n\n[[binding]]\nsubject = \"user:bob\"\naction = \"contents:read\"\n"
            }],
        }),
    )
    .await?;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{}",
        response.text()
    );
    assert!(response.text().contains("config::config-from-conflict"));
    assert!(harness.store.find_repo("acme", "conflict")?.is_none());
    Ok(())
}

#[tokio::test]
async fn new_repository_form_offers_templates_respects_hidden_and_creates_from_template()
-> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    let source = create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "template",
            "description": "HTML template",
            "visibility": "internal",
        }),
    )
    .await?;
    let source_key = source["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("source key"))?
        .to_string();
    create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "_template",
            "visibility": "internal",
        }),
    )
    .await?;
    update_config_files(
        &harness,
        &[
            (
                &repo_file_path("template"),
                &source_repo_toml(&source_key, "HTML template", "internal", false, true),
            ),
            (&rule_file_path("template"), SOURCE_RULES),
        ],
    )
    .await?;
    let author = CommitIdentity {
        name: "Alice".to_string(),
        email: "alice@oidc.invalid".to_string(),
    };
    harness
        .backend
        .create_commit(
            &source_key,
            "refs/heads/main",
            Some(ExpectedOld::Absent),
            "Template content",
            &author,
            vec![FileChange::Put {
                path: "README.md".to_string(),
                content: b"# HTML template\n".to_vec(),
                mode: FileMode::Regular,
            }],
        )
        .await?;

    let page = get(&harness.router, "/new?org=acme", Some("alice-owner")).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("name=\"template_repo\""));
    assert!(html.contains("<option value=\"template\">template</option>"));
    assert!(html.contains("name=\"template_config\""));
    assert!(html.contains("value=\"copy\" selected"));
    assert!(html.contains("value=\"sync\""));
    assert!(html.contains("value=\"none\""));
    assert!(html.contains("name=\"template_content\""));
    assert!(!html.contains("<option value=\"_template\">_template</option>"));

    let hidden_page = get(
        &harness.router,
        "/new?org=acme&show_hidden=true",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(hidden_page.status, StatusCode::OK);
    assert!(
        hidden_page
            .text()
            .contains("<option value=\"_template\">_template</option>")
    );

    let form = form_body(&[
        ("org", "acme"),
        ("name", "webchild"),
        (
            "description",
            "ignored because template supplies configuration",
        ),
        ("visibility", "private"),
        ("default_branch", "main"),
        ("template_repo", "template"),
        ("template_config", "copy"),
        ("template_content", "true"),
    ]);
    let created = post_form(&harness.router, "/new", Some("alice-owner"), &form).await?;
    assert_eq!(created.status, StatusCode::FOUND, "{}", created.text());
    assert_eq!(created.header("location"), Some("/r/acme/webchild"));
    let child = harness
        .store
        .find_repo("acme", "webchild")?
        .ok_or_else(|| anyhow!("webchild missing"))?;
    assert_eq!(child.description, "HTML template");
    assert_eq!(child.visibility, "internal");
    assert!(child.immutable_releases);
    assert_eq!(child.rules.len(), 1);
    let child_key = child.storage_key;
    assert_eq!(
        harness
            .backend
            .latest_files(&child_key)
            .get("README.md")
            .map(Vec::as_slice),
        Some(b"# HTML template\n".as_slice())
    );
    assert_eq!(harness.backend.commits(&child_key).len(), 1);
    Ok(())
}

#[tokio::test]
async fn hidden_template_can_be_used_as_ordinary_template() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    let hidden = create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "_template",
            "description": "Hidden template",
            "visibility": "internal",
        }),
    )
    .await?;
    assert_eq!(hidden["hidden"], true);
    let hidden_record = harness
        .store
        .find_repo("acme", "_template")?
        .ok_or_else(|| anyhow!("hidden template missing"))?;
    assert!(hidden_record.hidden);
    let child = create_repo(
        &harness,
        "alice-owner",
        &json!({
            "name": "child",
            "template": { "repo": "_template", "config": "copy" },
        }),
    )
    .await?;
    assert_eq!(child["description"], "Hidden template");
    assert_eq!(child["hidden"], false);
    let child_record = harness
        .store
        .find_repo("acme", "child")?
        .ok_or_else(|| anyhow!("child missing"))?;
    let toml = config_file(&harness, &repo_file_path("child"))
        .await?
        .ok_or_else(|| anyhow!("child config missing"))?;
    assert!(!toml.contains("config_from"));
    assert_eq!(
        config_files::parse_repo_file(&repo_file_path("child"), &toml)
            .map_err(|error| anyhow!(error))?
            .repo
            .storage_key
            .as_deref(),
        Some(child_record.storage_key.as_str())
    );
    Ok(())
}

#[test]
fn cli_repo_create_exposes_template_options() -> Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_grit"))
        .args(["repo", "create", "--help"])
        .output()
        .context("run grit repo create --help")?;
    ensure!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for option in ["--template", "--template-config", "--template-content"] {
        ensure!(
            stdout.contains(option),
            "missing {option} in help: {stdout}"
        );
    }
    Ok(())
}
