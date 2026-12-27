mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use anyhow::{Context as _, Result, anyhow, ensure};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{
    Harness, TEST_ISSUER, TestResponse, authorize_context, delete, form_body, get,
    grant_org_repo_admin, identity, patch_json, post_form, post_json, pre_receive, put_json,
    ref_command,
};
use grit::config_files::{
    self, BindingSpec, CONFIG_REPO, RepoFile, repo_file_path, rule_file_path,
};
use grit::enroute::{CommitIdentity, ExpectedOld, FileChange, FileMode, GitBackend};
use grit::model::OrgRecord;
use grit::proto::enroute::hook::v1alpha1 as hook;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const PROTECT_MAIN: &str = r#"[[rule]]
name = "protect-main"
enforcement = "active"
default_branch = true
block_force_push = true
restrict_deletions = true
"#;

async fn seeded_harness() -> Result<(Harness, OrgRecord)> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    grant_org_repo_admin(&harness.store, &org, "user:alice")?;
    Ok((harness, org))
}

async fn create_repo(harness: &Harness, body: &Value) -> Result<Value> {
    let response = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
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

async fn config_files_map(harness: &Harness) -> Result<BTreeMap<String, String>> {
    let doc = config_doc(harness).await?;
    let mut files = BTreeMap::new();
    for file in doc["files"]
        .as_array()
        .ok_or_else(|| anyhow!("files missing"))?
    {
        let path = file["path"]
            .as_str()
            .ok_or_else(|| anyhow!("file path missing"))?;
        let content = file["content"]
            .as_str()
            .ok_or_else(|| anyhow!("file content missing"))?;
        files.insert(path.to_string(), content.to_string());
    }
    Ok(files)
}

async fn config_file(harness: &Harness, path: &str) -> Result<Option<String>> {
    Ok(config_files_map(harness).await?.remove(path))
}

async fn put_config_files(harness: &Harness, files: &[(&str, &str)]) -> Result<Value> {
    let doc = config_doc(harness).await?;
    let head = doc["head"]
        .as_str()
        .ok_or_else(|| anyhow!("config head missing"))?
        .to_string();
    let payload = json!({
        "base_commit": head,
        "message": "Acceptance test configuration update",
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
    response.json()
}

async fn update_repo_file<F>(harness: &Harness, repo_name: &str, mutate: F) -> Result<Value>
where
    F: FnOnce(&mut RepoFile),
{
    let path = repo_file_path(repo_name);
    let content = config_file(harness, &path)
        .await?
        .ok_or_else(|| anyhow!("missing {path}"))?;
    let mut repo_file =
        config_files::parse_repo_file(&path, &content).map_err(|error| anyhow!(error))?;
    mutate(&mut repo_file);
    let rendered = config_files::render_repo_file(&repo_file).map_err(|error| anyhow!(error))?;
    put_config_files(harness, &[(&path, &rendered)]).await
}

async fn seed_template_content(harness: &Harness, key: &str) -> Result<()> {
    let author = CommitIdentity {
        name: "Alice".to_string(),
        email: "alice@oidc.invalid".to_string(),
    };
    harness
        .backend
        .create_commit(
            key,
            "refs/heads/main",
            Some(ExpectedOld::Absent),
            "Initial template content",
            &author,
            vec![FileChange::Put {
                path: "README.md".to_string(),
                content: b"template readme\n".to_vec(),
                mode: FileMode::Regular,
            }],
        )
        .await?;
    Ok(())
}

async fn create_template(
    harness: &Harness,
    rules: &str,
    bindings: &[(&str, &str)],
    immutable: bool,
) -> Result<String> {
    let template = create_repo(
        harness,
        &json!({
            "name": "template",
            "description": "Service template",
            "visibility": "internal",
        }),
    )
    .await?;
    let key = template["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("template storage_key missing"))?
        .to_string();
    seed_template_content(harness, &key).await?;

    let path = repo_file_path("template");
    let content = config_file(harness, &path)
        .await?
        .ok_or_else(|| anyhow!("template repo config missing"))?;
    let mut repo_file =
        config_files::parse_repo_file(&path, &content).map_err(|error| anyhow!(error))?;
    repo_file.repo.immutable_releases = Some(immutable);
    for (subject, action) in bindings {
        repo_file.bindings.push(BindingSpec {
            subject: (*subject).to_string(),
            action: (*action).to_string(),
            ref_pattern: None,
        });
    }
    let rendered = config_files::render_repo_file(&repo_file).map_err(|error| anyhow!(error))?;
    let rules_path = rule_file_path("template");
    put_config_files(harness, &[(&path, &rendered), (&rules_path, rules)]).await?;
    Ok(key)
}

async fn put_rules(
    harness: &Harness,
    repo: &str,
    token: &str,
    base_commit: &str,
    rules: Value,
) -> Result<TestResponse> {
    put_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/{repo}/rules"),
        Some(token),
        &json!({ "base_commit": base_commit, "rules": rules }),
    )
    .await
}

async fn current_rules_doc(harness: &Harness, repo: &str, token: &str) -> Result<Value> {
    let response = get(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/{repo}/rules"),
        Some(token),
    )
    .await?;
    ensure!(
        response.status == StatusCode::OK,
        "read rules failed ({}): {}",
        response.status,
        response.text()
    );
    response.json()
}

async fn send_raw(
    router: &axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    content_type: &str,
    body: Vec<u8>,
) -> Result<TestResponse> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, content_type);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::from(body))?)
        .await
        .map_err(|never| anyhow!("router infallible: {never:?}"))?;
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok(TestResponse {
        status,
        headers,
        body,
    })
}

fn write_tree(root: &Path, files: &BTreeMap<String, String>) -> Result<()> {
    for (relative, content) in files {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, content)?;
    }
    Ok(())
}

fn run_validate(args: &[&str]) -> Result<std::process::Output> {
    Command::new(env!("CARGO_BIN_EXE_grit"))
        .arg("config")
        .arg("validate")
        .args(args)
        .output()
        .context("run grit config validate")
}

fn ensure_eq_reports(left: &str, right: &str) -> Result<()> {
    if left != right {
        anyhow::bail!("reports differ\n--- left ---\n{left}\n--- right ---\n{right}");
    }
    Ok(())
}

fn materialize_files(files: &BTreeMap<String, String>) -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    write_tree(dir.path(), files)?;
    Ok(dir)
}

async fn assert_invalid_tree_parity(
    harness: &Harness,
    files: &BTreeMap<String, String>,
    expected_codes: &[&str],
) -> Result<()> {
    let dir = materialize_files(files)?;
    let cli = run_validate(&[dir.path().to_str().unwrap_or(".")])?;
    ensure!(!cli.status.success(), "invalid config unexpectedly passed");
    let cli_report = String::from_utf8_lossy(&cli.stderr).trim_end().to_string();
    for code in expected_codes {
        ensure!(
            cli_report.contains(&format!("error[{code}]")),
            "missing {code} in CLI report:\n{cli_report}"
        );
    }
    let engine_report =
        grit::config_validate::validate_config_files(grit::config_validate::ConfigKind::Org, files)
            .render_human();
    ensure_eq_reports(&cli_report, &engine_report)?;

    let direct_error = config_files::validate_org_files(files).expect_err("invalid config");
    for code in expected_codes {
        ensure!(
            direct_error.contains(&format!("error[{code}]")),
            "missing {code} in validate_org_files error:\n{direct_error}"
        );
    }

    let doc = config_doc(harness).await?;
    let head = doc["head"]
        .as_str()
        .ok_or_else(|| anyhow!("config head missing"))?
        .to_string();
    let current = config_files_map(harness).await?;
    let mut changed = Vec::new();
    for (path, content) in files {
        if current.get(path) != Some(content) {
            changed.push(json!({ "path": path, "content": content }));
        }
    }
    let response = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-owner"),
        &json!({ "base_commit": head, "files": changed }),
    )
    .await?;
    ensure!(
        response.status == StatusCode::BAD_REQUEST,
        "API accepted invalid config ({}): {}",
        response.status,
        response.text()
    );
    let api_body = response.json()?;
    let api_error = api_body["error"]
        .as_str()
        .ok_or_else(|| anyhow!("API error body missing error string: {api_body}"))?;
    ensure_eq_reports(api_error.trim_end(), &cli_report)?;

    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let current_files = harness.backend.latest_files(&config_repo.storage_key);
    let mut changes = Vec::new();
    for (path, content) in files {
        let already_matches = current_files
            .get(path)
            .is_some_and(|bytes| bytes.as_slice() == content.as_bytes());
        if !already_matches {
            changes.push(FileChange::Put {
                path: path.clone(),
                content: content.as_bytes().to_vec(),
                mode: FileMode::Regular,
            });
        }
    }
    for path in current.keys() {
        if !files.contains_key(path) {
            changes.push(FileChange::Delete { path: path.clone() });
        }
    }
    let author = CommitIdentity {
        name: "alice".to_string(),
        email: "alice@oidc.invalid".to_string(),
    };
    let created = harness
        .backend
        .create_commit(
            &config_repo.storage_key,
            "refs/heads/main",
            Some(ExpectedOld::Commit(head.clone())),
            "Invalid configuration for acceptance parity",
            &author,
            changes,
        )
        .await?;
    let context = authorize_context(
        harness,
        "/acme/_config",
        Some("alice-owner"),
        hook::Access::Write,
    )
    .await?;
    let refused = pre_receive(
        harness,
        &config_repo.storage_key,
        context,
        vec![ref_command(
            "refs/heads/main",
            Some(&head),
            Some(&created.commit_id),
            false,
        )],
    )
    .await?;
    ensure!(refused.judgements.len() == 1);
    ensure!(
        refused.judgements[0].judgement == hook::Judgement::Refuse as i32,
        "pre_receive allowed invalid config: {}",
        refused.judgements[0].reason
    );
    ensure_eq_reports(refused.judgements[0].reason.trim_end(), &cli_report)?;
    Ok(())
}

#[tokio::test]
async fn template_copy_child_keeps_independent_config_rules_and_content() -> Result<()> {
    let (harness, org) = seeded_harness().await?;
    let template_key = create_template(
        &harness,
        PROTECT_MAIN,
        &[
            ("user:bob", "rule:manage"),
            ("user:maintainer", "contents:write"),
            ("user:maintainer", "ref:force"),
            ("user:maintainer", "ref:delete"),
        ],
        true,
    )
    .await?;

    let copied = create_repo(
        &harness,
        &json!({
            "name": "copy",
            "template": { "repo": "template", "config": "copy", "content": true },
        }),
    )
    .await?;
    let child_key = copied["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("copy storage_key missing"))?
        .to_string();
    ensure!(child_key != template_key);
    assert_eq!(copied["description"], "Service template");
    assert_eq!(copied["visibility"], "internal");
    assert_eq!(copied["immutable_releases"], true);
    assert_eq!(copied["rules"].as_array().map(Vec::len), Some(1));
    assert_eq!(copied["rules"][0]["name"], "protect-main");
    assert_eq!(
        harness.backend.latest_files(&child_key).get("README.md"),
        Some(&b"template readme\n".to_vec()),
        "content copy must include template files"
    );
    assert_eq!(harness.backend.commits(&child_key).len(), 1);

    let copy_toml = config_file(&harness, &repo_file_path("copy"))
        .await?
        .ok_or_else(|| anyhow!("copy repo config missing"))?;
    let copy_rules = config_file(&harness, &rule_file_path("copy"))
        .await?
        .ok_or_else(|| anyhow!("copy rules config missing"))?;
    ensure!(copy_toml.contains("immutable_releases = true"));
    ensure!(copy_toml.contains("description = \"Service template\""));
    ensure!(!copy_toml.contains("config_from"));
    ensure!(copy_rules.contains("protect-main"));
    config_files::parse_repo_file(&repo_file_path("copy"), &copy_toml)
        .map_err(|error| anyhow!(error))?;

    let child_record = harness
        .store
        .find_repo("acme", "copy")?
        .ok_or_else(|| anyhow!("copy repo missing"))?;
    ensure!(child_record.immutable_releases);
    ensure!(child_record.rules.len() == 1);
    let child_bindings = harness
        .store
        .list_bindings_for_repo(org.id, child_record.id)?;
    ensure!(
        child_bindings
            .iter()
            .any(|binding| { binding.subject == "user:bob" && binding.action == "rule:manage" })
    );
    ensure!(child_bindings.iter().any(|binding| {
        binding.subject == "user:maintainer" && binding.action == "contents:write"
    }));

    let context = authorize_context(
        &harness,
        "/acme/copy",
        Some("maintainer"),
        hook::Access::Write,
    )
    .await?;
    let old = "1".repeat(40);
    let new = "2".repeat(40);
    let response = pre_receive(
        &harness,
        &child_key,
        context,
        vec![
            ref_command("refs/heads/main", Some(&old), Some(&new), true),
            ref_command("refs/heads/main", Some(&old), None, false),
            ref_command("refs/heads/main", Some(&old), Some(&new), false),
        ],
    )
    .await?;
    ensure!(
        response.judgements[0].judgement == hook::Judgement::Refuse as i32,
        "force push must be refused by copied rule"
    );
    ensure!(response.judgements[0].reason.contains("force pushes"));
    ensure!(response.judgements[1].judgement == hook::Judgement::Refuse as i32);
    ensure!(response.judgements[1].reason.contains("deletions"));
    ensure!(response.judgements[2].judgement == hook::Judgement::Allow as i32);

    update_repo_file(&harness, "template", |repo| {
        repo.repo.description = "Changed template".to_string();
        repo.repo.visibility = Some("public".to_string());
        repo.repo.archived = Some(true);
        repo.repo.immutable_releases = Some(false);
    })
    .await?;
    let template_rules_doc = current_rules_doc(&harness, "template", "alice-owner").await?;
    let template_base = template_rules_doc["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("template rules base missing"))?;
    let updated_template_rules = put_rules(
        &harness,
        "template",
        "alice-owner",
        template_base,
        json!([{
            "name": "changed-rule",
            "enforcement": "active",
            "default_branch": true,
            "restrict_updates": true
        }]),
    )
    .await?;
    ensure!(
        updated_template_rules.status == StatusCode::OK,
        "{}",
        updated_template_rules.text()
    );

    let refreshed_template = harness
        .store
        .find_repo("acme", "template")?
        .ok_or_else(|| anyhow!("template missing"))?;
    assert_eq!(refreshed_template.description, "Changed template");
    assert_eq!(refreshed_template.visibility, "public");
    assert!(refreshed_template.archived);
    assert!(!refreshed_template.immutable_releases);
    assert_eq!(refreshed_template.rules[0].name, "changed-rule");

    let refreshed_child = harness
        .store
        .find_repo("acme", "copy")?
        .ok_or_else(|| anyhow!("copy missing"))?;
    assert_eq!(refreshed_child.description, "Service template");
    assert_eq!(refreshed_child.visibility, "internal");
    assert!(!refreshed_child.archived);
    assert!(refreshed_child.immutable_releases);
    assert_eq!(refreshed_child.rules.len(), 1);
    assert_eq!(refreshed_child.rules[0].name, "protect-main");
    assert_eq!(
        config_file(&harness, &repo_file_path("copy")).await?,
        Some(copy_toml.clone())
    );
    assert_eq!(
        config_file(&harness, &rule_file_path("copy")).await?,
        Some(copy_rules.clone())
    );
    assert_eq!(harness.backend.commits(&child_key).len(), 1);

    // Editing the copy child's rules must not mutate the template either.
    let child_rules_doc = current_rules_doc(&harness, "copy", "alice-owner").await?;
    let child_base = child_rules_doc["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("child rules base missing"))?;
    let child_rules_update = put_rules(
        &harness,
        "copy",
        "alice-owner",
        child_base,
        json!([{
            "name": "copy-only",
            "enforcement": "active",
            "default_branch": true,
            "restrict_updates": true
        }]),
    )
    .await?;
    ensure!(
        child_rules_update.status == StatusCode::OK,
        "{}",
        child_rules_update.text()
    );
    let copy_after_edit = harness
        .store
        .find_repo("acme", "copy")?
        .ok_or_else(|| anyhow!("copy missing"))?;
    let template_after_edit = harness
        .store
        .find_repo("acme", "template")?
        .ok_or_else(|| anyhow!("template missing"))?;
    assert_eq!(copy_after_edit.rules[0].name, "copy-only");
    assert_eq!(template_after_edit.rules[0].name, "changed-rule");
    Ok(())
}

#[tokio::test]
async fn template_sync_child_inherits_config_rules_and_rejects_overrides() -> Result<()> {
    let (harness, org) = seeded_harness().await?;
    let template_key = create_template(
        &harness,
        PROTECT_MAIN,
        &[
            ("user:bob", "rule:manage"),
            ("user:maintainer", "contents:write"),
            ("user:maintainer", "ref:force"),
            ("user:maintainer", "ref:delete"),
        ],
        true,
    )
    .await?;

    let synced = create_repo(
        &harness,
        &json!({
            "name": "synced",
            "template": { "repo": "template", "config": "sync", "content": true },
        }),
    )
    .await?;
    let child_key = synced["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("synced storage_key missing"))?
        .to_string();
    ensure!(child_key != template_key);
    assert_eq!(synced["description"], "Service template");
    assert_eq!(synced["visibility"], "internal");
    assert_eq!(synced["immutable_releases"], true);
    assert_eq!(synced["rules"].as_array().map(Vec::len), Some(1));
    assert_eq!(synced["rules"][0]["name"], "protect-main");
    assert_eq!(
        harness.backend.latest_files(&child_key).get("README.md"),
        Some(&b"template readme\n".to_vec())
    );

    let sync_toml = config_file(&harness, &repo_file_path("synced"))
        .await?
        .ok_or_else(|| anyhow!("synced config missing"))?;
    ensure!(sync_toml.contains("config_from = \"template\""));
    ensure!(sync_toml.contains(&format!("storage_key = \"{child_key}\"")));
    assert!(!sync_toml.contains("description"));
    assert!(!sync_toml.contains("visibility"));
    assert!(!sync_toml.contains("immutable_releases"));
    assert!(!sync_toml.contains("[[binding]]"));
    assert!(
        config_file(&harness, &rule_file_path("synced"))
            .await?
            .is_none(),
        "synced child must not have its own rules file"
    );

    let synced_record = harness
        .store
        .find_repo("acme", "synced")?
        .ok_or_else(|| anyhow!("synced missing"))?;
    let synced_bindings = harness
        .store
        .list_bindings_for_repo(org.id, synced_record.id)?;
    ensure!(
        synced_bindings
            .iter()
            .any(|binding| { binding.subject == "user:bob" && binding.action == "rule:manage" })
    );
    ensure!(synced_bindings.iter().any(|binding| {
        binding.subject == "user:maintainer" && binding.action == "contents:write"
    }));

    let context = authorize_context(
        &harness,
        "/acme/synced",
        Some("maintainer"),
        hook::Access::Write,
    )
    .await?;
    let old = "1".repeat(40);
    let new = "2".repeat(40);
    let response = pre_receive(
        &harness,
        &child_key,
        context,
        vec![
            ref_command("refs/heads/main", Some(&old), Some(&new), true),
            ref_command("refs/heads/main", Some(&old), None, false),
        ],
    )
    .await?;
    ensure!(
        response.judgements[0].judgement == hook::Judgement::Refuse as i32,
        "force push must be refused by inherited rule"
    );
    ensure!(response.judgements[1].judgement == hook::Judgement::Refuse as i32);

    update_repo_file(&harness, "template", |repo| {
        repo.repo.description = "Updated template".to_string();
        repo.repo.visibility = Some("public".to_string());
        repo.repo.archived = Some(true);
        repo.repo.immutable_releases = Some(false);
    })
    .await?;
    let template_rules_doc = current_rules_doc(&harness, "template", "alice-owner").await?;
    let template_base = template_rules_doc["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("template rules base missing"))?;
    let updated_template_rules = put_rules(
        &harness,
        "template",
        "alice-owner",
        template_base,
        json!([{
            "name": "changed-rule",
            "enforcement": "active",
            "default_branch": true,
            "restrict_updates": true
        }]),
    )
    .await?;
    ensure!(
        updated_template_rules.status == StatusCode::OK,
        "{}",
        updated_template_rules.text()
    );

    let refreshed = harness
        .store
        .find_repo("acme", "synced")?
        .ok_or_else(|| anyhow!("synced missing"))?;
    assert_eq!(refreshed.description, "Updated template");
    assert_eq!(refreshed.visibility, "public");
    assert!(refreshed.archived);
    assert!(!refreshed.immutable_releases);
    assert_eq!(refreshed.rules.len(), 1);
    assert_eq!(refreshed.rules[0].name, "changed-rule");
    let refreshed_bindings = harness.store.list_bindings_for_repo(org.id, refreshed.id)?;
    ensure!(refreshed_bindings.iter().any(|binding| {
        binding.subject == "user:maintainer" && binding.action == "contents:write"
    }));
    let refreshed_toml = config_file(&harness, &repo_file_path("synced"))
        .await?
        .ok_or_else(|| anyhow!("synced config missing"))?;
    ensure!(refreshed_toml.contains("config_from = \"template\""));
    ensure!(!refreshed_toml.contains("description"));
    assert!(
        config_file(&harness, &rule_file_path("synced"))
            .await?
            .is_none()
    );

    // A synced child's own rules and configuration overrides must be rejected.
    let rules_base = current_rules_doc(&harness, "synced", "alice-owner").await?["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("synced rules base missing"))?
        .to_string();
    let own_rules = put_rules(
        &harness,
        "synced",
        "alice-owner",
        &rules_base,
        json!([{
            "name": "own-rule",
            "enforcement": "active",
            "default_branch": true,
            "restrict_updates": true
        }]),
    )
    .await?;
    ensure!(own_rules.status == StatusCode::BAD_REQUEST);
    ensure!(
        own_rules.text().contains("config::config-from-rules"),
        "{}",
        own_rules.text()
    );
    ensure!(own_rules.text().contains("rules/synced.toml"));

    let doc = config_doc(&harness).await?;
    let head = doc["head"]
        .as_str()
        .ok_or_else(|| anyhow!("config head missing"))?
        .to_string();
    let conflict_toml = format!(
        "[repo]\nconfig_from = \"template\"\nstorage_key = \"{child_key}\"\nvisibility = \"public\"\n"
    );
    let conflicting = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-owner"),
        &json!({
            "base_commit": head,
            "files": [{
                "path": repo_file_path("synced"),
                "content": conflict_toml
            }]
        }),
    )
    .await?;
    ensure!(conflicting.status == StatusCode::BAD_REQUEST);
    ensure!(
        conflicting.text().contains("config::config-from-conflict"),
        "{}",
        conflicting.text()
    );
    ensure!(conflicting.text().contains("visibility"));

    let patch = patch_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/synced",
        Some("alice-owner"),
        &json!({ "description": "direct edit" }),
    )
    .await?;
    assert_eq!(patch.status, StatusCode::CONFLICT, "{}", patch.text());

    // Content stays independent even for synced configuration.
    let author = CommitIdentity {
        name: "Alice".to_string(),
        email: "alice@oidc.invalid".to_string(),
    };
    harness
        .backend
        .create_commit(
            &child_key,
            "refs/heads/main",
            Some(ExpectedOld::Commit(
                harness.backend.commits(&child_key)[0].id.clone(),
            )),
            "Child-only content",
            &author,
            vec![FileChange::Put {
                path: "child.txt".to_string(),
                content: b"only synced\n".to_vec(),
                mode: FileMode::Regular,
            }],
        )
        .await?;
    assert!(
        !harness
            .backend
            .latest_files(&template_key)
            .contains_key("child.txt")
    );
    assert!(
        harness
            .backend
            .latest_files(&child_key)
            .contains_key("child.txt")
    );

    // The config_from source cannot be renamed or deleted while referenced.
    let before = config_doc(&harness).await?["head"]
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
    ensure!(rename.text().contains("config_from"));
    let delete_template = delete(
        &harness.router,
        "/api/v1/orgs/acme/repos/template",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(
        delete_template.status,
        StatusCode::CONFLICT,
        "{}",
        delete_template.text()
    );
    ensure!(delete_template.text().contains("config_from"));
    ensure!(harness.store.find_repo("acme", "template")?.is_some());
    ensure!(harness.store.find_repo("acme", "renamed")?.is_none());
    assert_eq!(
        config_doc(&harness).await?["head"]
            .as_str()
            .map(str::to_string),
        before
    );
    Ok(())
}

async fn assert_immutable_release_enforcement(harness: &Harness, repo_name: &str) -> Result<i64> {
    let repo = harness
        .store
        .find_repo("acme", repo_name)?
        .ok_or_else(|| anyhow!("{repo_name} missing"))?;
    ensure!(repo.immutable_releases);
    let collection = format!("/api/v1/orgs/acme/repos/{repo_name}/releases");

    let draft = harness.store.create_release(
        repo.id,
        "v1.0.0",
        "Draft before publish",
        "",
        true,
        false,
        &"3".repeat(40),
        "alice",
        "Alice",
        1_700_000_000,
    )?;
    let id = draft.id;
    let upload = send_raw(
        &harness.router,
        Method::POST,
        &format!("{collection}/{id}/assets?name=artifact.bin"),
        Some("alice-owner"),
        "application/octet-stream",
        b"artifact".to_vec(),
    )
    .await?;
    assert_eq!(upload.status, StatusCode::CREATED, "{}", upload.text());
    let asset_id = upload.json()?["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("asset id missing"))?;

    let published = patch_json(
        &harness.router,
        &format!("{collection}/{id}"),
        Some("alice-owner"),
        &json!({ "draft": false }),
    )
    .await?;
    assert_eq!(published.status, StatusCode::OK, "{}", published.text());
    assert_eq!(published.json()?["draft"], false);

    let blocked_upload = send_raw(
        &harness.router,
        Method::POST,
        &format!("{collection}/{id}/assets?name=blocked.bin"),
        Some("alice-owner"),
        "application/octet-stream",
        b"blocked".to_vec(),
    )
    .await?;
    assert_eq!(blocked_upload.status, StatusCode::CONFLICT);
    let upload_error = blocked_upload.json()?["error"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    ensure!(upload_error.contains("immutable"), "{upload_error}");
    ensure!(
        upload_error.contains("immutable_releases"),
        "{upload_error}"
    );

    let blocked_asset_delete = delete(
        &harness.router,
        &format!("{collection}/{id}/assets/{asset_id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(blocked_asset_delete.status, StatusCode::CONFLICT);
    let assets = get(
        &harness.router,
        &format!("{collection}/{id}/assets"),
        Some("alice-owner"),
    )
    .await?;
    ensure!(
        assets.json()?.as_array().map(Vec::len) == Some(1),
        "blocked asset delete must keep the asset"
    );

    let metadata_edit = patch_json(
        &harness.router,
        &format!("{collection}/{id}"),
        Some("alice-owner"),
        &json!({
            "title": "Edited inherited immutable release",
            "body": "Updated notes",
            "prerelease": true
        }),
    )
    .await?;
    assert_eq!(
        metadata_edit.status,
        StatusCode::OK,
        "{}",
        metadata_edit.text()
    );
    assert_eq!(
        metadata_edit.json()?["title"],
        "Edited inherited immutable release"
    );

    let blocked_retag = patch_json(
        &harness.router,
        &format!("{collection}/{id}"),
        Some("alice-owner"),
        &json!({ "tag_name": "v2.0.0" }),
    )
    .await?;
    assert_eq!(blocked_retag.status, StatusCode::CONFLICT);
    ensure!(
        blocked_retag.json()?["error"]
            .as_str()
            .is_some_and(|message| message.contains("immutable"))
    );

    let blocked_draft_move = patch_json(
        &harness.router,
        &format!("{collection}/{id}"),
        Some("alice-owner"),
        &json!({ "draft": true }),
    )
    .await?;
    assert_eq!(blocked_draft_move.status, StatusCode::CONFLICT);

    let blocked_delete = delete(
        &harness.router,
        &format!("{collection}/{id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(blocked_delete.status, StatusCode::CONFLICT);
    let blocked_cleanup = delete(
        &harness.router,
        &format!("{collection}/{id}?cleanup_tag=true"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(blocked_cleanup.status, StatusCode::CONFLICT);

    let draft_two = harness.store.create_release(
        repo.id,
        "v2.0.0",
        "Mutable draft",
        "",
        true,
        false,
        &"4".repeat(40),
        "alice",
        "Alice",
        1_700_000_001,
    )?;
    let draft_two_id = draft_two.id;

    let context = authorize_context(
        harness,
        &format!("/acme/{repo_name}"),
        Some("maintainer"),
        hook::Access::Write,
    )
    .await?;
    let old = "1".repeat(40);
    let new = "2".repeat(40);
    let commands = vec![
        ref_command("refs/tags/v1.0.0", Some(&old), Some(&new), false),
        ref_command("refs/tags/v1.0.0", Some(&old), None, false),
        ref_command("refs/tags/v2.0.0", Some(&old), Some(&new), false),
        ref_command("refs/tags/v2.0.0", Some(&old), None, false),
        ref_command("refs/tags/v9.0.0", None, Some(&new), false),
    ];
    let response = pre_receive(harness, &repo.storage_key, context, commands).await?;
    ensure!(response.judgements.len() == 5);
    for index in 0..2 {
        ensure!(
            response.judgements[index].judgement == hook::Judgement::Refuse as i32,
            "published tag change must be refused at index {index}"
        );
        let reason = &response.judgements[index].reason;
        ensure!(reason.contains("immutable"), "{reason}");
        ensure!(reason.contains("v1.0.0"), "{reason}");
    }
    for index in 2..5 {
        ensure!(
            response.judgements[index].judgement == hook::Judgement::Allow as i32,
            "draft/new tag must be allowed at index {index}: {}",
            response.judgements[index].reason
        );
    }

    let draft_upload = send_raw(
        &harness.router,
        Method::POST,
        &format!("{collection}/{draft_two_id}/assets?name=draft.bin"),
        Some("alice-owner"),
        "application/octet-stream",
        b"draft".to_vec(),
    )
    .await?;
    assert_eq!(
        draft_upload.status,
        StatusCode::CREATED,
        "{}",
        draft_upload.text()
    );
    let draft_asset_id = draft_upload.json()?["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("draft asset id missing"))?;
    let draft_edit = patch_json(
        &harness.router,
        &format!("{collection}/{draft_two_id}"),
        Some("alice-owner"),
        &json!({ "title": "Draft retitled", "prerelease": true }),
    )
    .await?;
    assert_eq!(draft_edit.status, StatusCode::OK, "{}", draft_edit.text());
    let draft_asset_delete = delete(
        &harness.router,
        &format!("{collection}/{draft_two_id}/assets/{draft_asset_id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(draft_asset_delete.status, StatusCode::NO_CONTENT);
    let draft_delete = delete(
        &harness.router,
        &format!("{collection}/{draft_two_id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(draft_delete.status, StatusCode::NO_CONTENT);
    Ok(id)
}

#[tokio::test]
async fn inherited_immutable_releases_apply_to_copy_and_sync_children() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    create_template(
        &harness,
        PROTECT_MAIN,
        &[
            ("user:alice", "release:read"),
            ("user:alice", "release:write"),
            ("user:maintainer", "contents:write"),
            ("user:maintainer", "ref:force"),
            ("user:maintainer", "ref:delete"),
        ],
        true,
    )
    .await?;
    for (name, mode) in [("copy", "copy"), ("synced", "sync")] {
        create_repo(
            &harness,
            &json!({
                "name": name,
                "template": { "repo": "template", "config": mode, "content": true },
            }),
        )
        .await?;
    }

    let copy_release = assert_immutable_release_enforcement(&harness, "copy").await?;
    let sync_release = assert_immutable_release_enforcement(&harness, "synced").await?;

    update_repo_file(&harness, "template", |repo| {
        repo.repo.immutable_releases = Some(false);
    })
    .await?;
    let copy_repo = harness
        .store
        .find_repo("acme", "copy")?
        .ok_or_else(|| anyhow!("copy missing"))?;
    let sync_repo = harness
        .store
        .find_repo("acme", "synced")?
        .ok_or_else(|| anyhow!("synced missing"))?;
    ensure!(copy_repo.immutable_releases);
    ensure!(!sync_repo.immutable_releases);

    let sync_upload = send_raw(
        &harness.router,
        Method::POST,
        &format!(
            "/api/v1/orgs/acme/repos/synced/releases/{sync_release}/assets?name=after-sync.bin"
        ),
        Some("alice-owner"),
        "application/octet-stream",
        b"allowed".to_vec(),
    )
    .await?;
    assert_eq!(
        sync_upload.status,
        StatusCode::CREATED,
        "{}",
        sync_upload.text()
    );
    let copy_upload = send_raw(
        &harness.router,
        Method::POST,
        &format!("/api/v1/orgs/acme/repos/copy/releases/{copy_release}/assets?name=after-copy.bin"),
        Some("alice-owner"),
        "application/octet-stream",
        b"blocked".to_vec(),
    )
    .await?;
    assert_eq!(copy_upload.status, StatusCode::CONFLICT);
    Ok(())
}

#[tokio::test]
async fn validation_parity_for_rules_config_from_and_immutable_releases() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    create_template(&harness, PROTECT_MAIN, &[], true).await?;
    let synced = create_repo(
        &harness,
        &json!({
            "name": "synced",
            "template": { "repo": "template", "config": "sync", "content": false },
        }),
    )
    .await?;
    ensure!(synced["immutable_releases"] == true);
    ensure!(synced["rules"].as_array().map(Vec::len) == Some(1));

    let valid_files = config_files_map(&harness).await?;
    let valid_dir = materialize_files(&valid_files)?;
    let output = run_validate(&[valid_dir.path().to_str().unwrap_or(".")])?;
    ensure!(
        output.status.success(),
        "valid tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(stdout.contains("Configuration is valid (org)"), "{stdout}");
    ensure!(output.stderr.is_empty());
    let resolved =
        config_files::validate_org_files(&valid_files).map_err(|error| anyhow!(error))?;
    let template = resolved
        .repos
        .get("template")
        .ok_or_else(|| anyhow!("template missing"))?;
    let synced_resolved = resolved
        .repos
        .get("synced")
        .ok_or_else(|| anyhow!("synced missing"))?;
    ensure!(template.immutable_releases);
    ensure!(synced_resolved.immutable_releases);
    ensure!(synced_resolved.rules.len() == 1);
    ensure!(synced_resolved.rules[0].name == "protect-main");

    let mut invalid_files = valid_files;
    invalid_files.insert(
        rule_file_path("template"),
        r#"[[rule]]
name = "bad-enforcement"
enforcement = "sometimes"
default_branch = true
block_force_push = true
branch_name_patterns = ["(["]

[[rule]]
name = "no-restrictions"
enforcement = "active"
default_branch = true
"#
        .to_string(),
    );
    invalid_files.insert(
        rule_file_path("synced"),
        r#"[[rule]]
name = "own-rule"
enforcement = "active"
default_branch = true
restrict_updates = true
"#
        .to_string(),
    );
    let synced_file = invalid_files
        .get(&repo_file_path("synced"))
        .cloned()
        .ok_or_else(|| anyhow!("synced config missing"))?
        .replace(
            "config_from = \"template\"",
            "config_from = \"template\"\nvisibility = \"public\"",
        );
    invalid_files.insert(repo_file_path("synced"), synced_file);
    invalid_files.insert(
        repo_file_path("dangling"),
        "[repo]\nconfig_from = \"nowhere\"\nstorage_key = \"repo-dangling\"\n".to_string(),
    );
    assert_invalid_tree_parity(
        &harness,
        &invalid_files,
        &[
            "config::invalid-enforcement",
            "config::invalid-regex",
            "config::missing-rule-restriction",
            "config::config-from-rules",
            "config::config-from-conflict",
            "config::unknown-config-from",
        ],
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn validation_parity_for_invalid_immutable_releases_type() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    create_template(&harness, PROTECT_MAIN, &[], true).await?;
    create_repo(
        &harness,
        &json!({
            "name": "synced",
            "template": { "repo": "template", "config": "sync", "content": false },
        }),
    )
    .await?;

    let mut invalid_files = config_files_map(&harness).await?;
    let template_path = repo_file_path("template");
    let template_text = invalid_files
        .get(&template_path)
        .cloned()
        .ok_or_else(|| anyhow!("template config missing"))?
        .replace("immutable_releases = true", "immutable_releases = \"yes\"");
    ensure!(
        template_text.contains("immutable_releases = \"yes\""),
        "immutable_releases field not found in template config"
    );
    invalid_files.insert(template_path, template_text);

    assert_invalid_tree_parity(&harness, &invalid_files, &["config::wrong-type"]).await?;
    let error = config_files::validate_org_files(&invalid_files).expect_err("invalid type");
    ensure!(error.contains("immutable_releases"));
    Ok(())
}

async fn run_cli(
    server: &str,
    token_store: &Path,
    args: Vec<String>,
) -> Result<std::process::Output> {
    let server = server.to_string();
    let token_store = token_store.to_path_buf();
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_grit"))
            .arg("--server")
            .arg(&server)
            .args(&args)
            .env("GRIT_TOKEN_STORE", &token_store)
            .output()
            .with_context(|| format!("run grit {}", args.join(" ")))
    })
    .await
    .map_err(|error| anyhow!("join CLI task: {error}"))?
}

fn write_token_store(path: &Path, access_token: &str, scopes: &[&str]) -> Result<()> {
    std::fs::write(
        path,
        serde_json::to_vec_pretty(&json!({
            TEST_ISSUER: {
                "issuer": TEST_ISSUER,
                "client_id": "grit-cli",
                "audience": "grit",
                "access_token": access_token,
                "refresh_token": null,
                "expires_at": 4_102_444_800u64,
                "token_endpoint": "http://127.0.0.1:1/token",
                "revocation_endpoint": null,
                "scopes": scopes
            }
        }))?,
    )?;
    Ok(())
}

async fn start_server(harness: &Harness) -> Result<(String, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let router = harness.router.clone();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok((format!("http://{address}"), handle))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn template_child_rules_api_html_cli_flow() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    harness
        .verifier
        .insert("bob-rule", identity("bob", &["repo:read", "rule:manage"]));
    harness
        .verifier
        .insert("carol-read", identity("carol", &["repo:read"]));
    create_template(
        &harness,
        PROTECT_MAIN,
        &[("user:bob", "rule:manage"), ("user:carol", "contents:read")],
        true,
    )
    .await?;
    create_repo(
        &harness,
        &json!({
            "name": "child",
            "template": { "repo": "template", "config": "copy", "content": false },
        }),
    )
    .await?;

    let api_uri = "/api/v1/orgs/acme/repos/child/rules";
    let initial = get(&harness.router, api_uri, Some("carol-read")).await?;
    assert_eq!(initial.status, StatusCode::OK, "{}", initial.text());
    let initial_json = initial.json()?;
    assert_eq!(initial_json["can_manage"], false);
    assert_eq!(initial_json["rules"].as_array().map(Vec::len), Some(1));
    assert_eq!(initial_json["rules"][0]["name"], "protect-main");
    let base = initial_json["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("base_commit missing"))?
        .to_string();
    assert!(!base.is_empty());

    let manager = get(&harness.router, api_uri, Some("bob-rule")).await?;
    assert_eq!(manager.status, StatusCode::OK);
    assert_eq!(manager.json()?["can_manage"], true);

    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let commits_before = harness.backend.commits(&config_repo.storage_key).len();
    let invalid = put_rules(
        &harness,
        "child",
        "bob-rule",
        &base,
        json!([{
            "name": "empty",
            "enforcement": "active",
            "default_branch": true
        }]),
    )
    .await?;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    let invalid_text = invalid.text();
    ensure!(
        invalid_text.contains("error[config::missing-rule-restriction]"),
        "{invalid_text}"
    );
    ensure!(invalid_text.contains("rules/child.toml"), "{invalid_text}");
    ensure!(
        invalid_text.contains("defines no restrictions"),
        "{invalid_text}"
    );
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_before
    );

    let forbidden = put_rules(
        &harness,
        "child",
        "bob-write",
        &base,
        json!([{
            "name": "nope",
            "enforcement": "active",
            "default_branch": true,
            "block_force_push": true
        }]),
    )
    .await?;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);

    let updated = put_rules(
        &harness,
        "child",
        "bob-rule",
        &base,
        json!([{
            "name": "protect-copy",
            "enforcement": "active",
            "default_branch": true,
            "block_force_push": true
        }]),
    )
    .await?;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text());
    let updated_json = updated.json()?;
    assert_eq!(updated_json["rules"][0]["name"], "protect-copy");
    let new_base = updated_json["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("updated base missing"))?
        .to_string();
    assert_ne!(new_base, base);
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_before + 1
    );

    let stale = put_rules(&harness, "child", "bob-rule", &base, json!([])).await?;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    ensure!(
        stale
            .text()
            .contains("configuration changed since it was loaded")
    );

    let repo_page = get(&harness.router, "/r/acme/child", Some("carol-read")).await?;
    assert_eq!(repo_page.status, StatusCode::OK);
    ensure!(repo_page.text().contains("href=\"/r/acme/child/settings\""));
    let rules_page = get(
        &harness.router,
        "/r/acme/child/settings/rules",
        Some("carol-read"),
    )
    .await?;
    assert_eq!(rules_page.status, StatusCode::OK, "{}", rules_page.text());
    let read_only_html = rules_page.text();
    ensure!(read_only_html.contains("href=\"/r/acme/child/settings/rules\""));
    ensure!(read_only_html.contains("class=\"active\" href=\"/r/acme/child/settings/rules\""));
    ensure!(read_only_html.contains("Read-only"));
    ensure!(read_only_html.contains("protect-copy"));
    ensure!(read_only_html.contains("rules/child.toml"));
    ensure!(!read_only_html.contains("name=\"operation\""));

    let manager_page = get(
        &harness.router,
        "/r/acme/child/settings/rules",
        Some("bob-rule"),
    )
    .await?;
    assert_eq!(
        manager_page.status,
        StatusCode::OK,
        "{}",
        manager_page.text()
    );
    let manager_html = manager_page.text();
    ensure!(manager_html.contains("action=\"/r/acme/child/settings/rules\""));
    ensure!(manager_html.contains("name=\"operation\" value=\"create\""));
    ensure!(manager_html.contains(&format!("name=\"base_commit\" value=\"{new_base}\"")));
    ensure!(!manager_html.contains("Read-only"));

    let invalid_form = post_form(
        &harness.router,
        "/r/acme/child/settings/rules",
        Some("bob-rule"),
        &form_body(&[
            ("operation", "create"),
            ("base_commit", &new_base),
            ("name", "broken"),
            ("enforcement", "active"),
            ("default_branch", "true"),
        ]),
    )
    .await?;
    assert_eq!(invalid_form.status, StatusCode::BAD_REQUEST);
    let invalid_html = invalid_form.text();
    ensure!(invalid_html.contains("form-error"));
    ensure!(invalid_html.contains("error[config::missing-rule-restriction]"));
    ensure!(invalid_html.contains("rules/child.toml"));
    ensure!(invalid_html.contains("defines no restrictions"));

    let created_form = post_form(
        &harness.router,
        "/r/acme/child/settings/rules",
        Some("bob-rule"),
        &form_body(&[
            ("operation", "create"),
            ("base_commit", &new_base),
            ("name", "html-rule"),
            ("enforcement", "active"),
            ("default_branch", "true"),
            ("restrict_updates", "true"),
        ]),
    )
    .await?;
    assert_eq!(
        created_form.status,
        StatusCode::FOUND,
        "{}",
        created_form.text()
    );
    assert_eq!(
        created_form.header("location"),
        Some("/r/acme/child/settings/rules")
    );
    let after_html = get(&harness.router, api_uri, Some("bob-rule"))
        .await?
        .json()?;
    assert_eq!(after_html["rules"].as_array().map(Vec::len), Some(2));

    let (server, server_task) = start_server(&harness).await?;
    let directory = tempfile::tempdir()?;
    let token_path = directory.path().join("tokens.json");
    write_token_store(&token_path, "bob-rule", &["repo:read", "rule:manage"])?;
    let listed = run_cli(
        &server,
        &token_path,
        vec![
            "rules".to_string(),
            "list".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "child".to_string(),
        ],
    )
    .await?;
    ensure!(
        listed.status.success(),
        "rules list failed: stdout={} stderr={}",
        String::from_utf8_lossy(&listed.stdout),
        String::from_utf8_lossy(&listed.stderr)
    );
    let listed_json: Value = serde_json::from_slice(&listed.stdout)?;
    assert_eq!(listed_json["can_manage"], true);
    assert_eq!(listed_json["rules"].as_array().map(Vec::len), Some(2));

    let rules_file = directory.path().join("rules.toml");
    std::fs::write(
        &rules_file,
        r#"[[rule]]
name = "cli-rule"
enforcement = "active"
default_branch = true
restrict_deletions = true
"#,
    )?;
    let set_output = run_cli(
        &server,
        &token_path,
        vec![
            "rules".to_string(),
            "set".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "child".to_string(),
            "--file".to_string(),
            rules_file.display().to_string(),
            "--message".to_string(),
            "CLI rules update on template child".to_string(),
        ],
    )
    .await?;
    ensure!(
        set_output.status.success(),
        "rules set failed: stdout={} stderr={}",
        String::from_utf8_lossy(&set_output.stdout),
        String::from_utf8_lossy(&set_output.stderr)
    );
    let set_json: Value = serde_json::from_slice(&set_output.stdout)?;
    assert_eq!(set_json["rules"].as_array().map(Vec::len), Some(1));
    assert_eq!(set_json["rules"][0]["name"], "cli-rule");

    let clear_output = run_cli(
        &server,
        &token_path,
        vec![
            "rules".to_string(),
            "set".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "child".to_string(),
            "--clear".to_string(),
        ],
    )
    .await?;
    ensure!(
        clear_output.status.success(),
        "rules clear failed: stdout={} stderr={}",
        String::from_utf8_lossy(&clear_output.stdout),
        String::from_utf8_lossy(&clear_output.stderr)
    );
    let clear_json: Value = serde_json::from_slice(&clear_output.stdout)?;
    assert_eq!(clear_json["rules"], json!([]));
    let files = harness.backend.latest_files(&config_repo.storage_key);
    assert!(!files.contains_key(&rule_file_path("child")));

    let template_after = harness
        .store
        .find_repo("acme", "template")?
        .ok_or_else(|| anyhow!("template missing"))?;
    assert_eq!(template_after.rules[0].name, "protect-main");
    server_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn templates_and_plain_repo_creation_interoperate_across_api_cli_html() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    create_template(&harness, PROTECT_MAIN, &[], true).await?;

    // Existing API payload without a template must continue to work unchanged.
    let api_plain = create_repo(
        &harness,
        &json!({
            "name": "api-plain",
            "description": "API plain",
            "visibility": "private",
            "default_branch": "trunk"
        }),
    )
    .await?;
    assert_eq!(api_plain["description"], "API plain");
    assert_eq!(api_plain["visibility"], "private");
    assert_eq!(api_plain["default_branch"], "refs/heads/trunk");
    assert_eq!(api_plain["immutable_releases"], false);
    assert_eq!(api_plain["rules"], json!([]));
    let api_plain_toml = config_file(&harness, &repo_file_path("api-plain"))
        .await?
        .ok_or_else(|| anyhow!("api-plain config missing"))?;
    assert!(!api_plain_toml.contains("config_from"));

    let (server, server_task) = start_server(&harness).await?;
    let directory = tempfile::tempdir()?;
    let token_path = directory.path().join("tokens.json");
    write_token_store(
        &token_path,
        "alice-owner",
        &[
            "repo:read",
            "repo:write",
            "repo:maintain",
            "repo:manage",
            "repo:create",
            "org:read",
            "org:manage",
        ],
    )?;

    let cli_plain = run_cli(
        &server,
        &token_path,
        vec![
            "repo".to_string(),
            "create".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--name".to_string(),
            "cli-plain".to_string(),
            "--description".to_string(),
            "CLI plain".to_string(),
            "--visibility".to_string(),
            "internal".to_string(),
            "--default-branch".to_string(),
            "main".to_string(),
        ],
    )
    .await?;
    ensure!(
        cli_plain.status.success(),
        "cli plain repo create failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cli_plain.stdout),
        String::from_utf8_lossy(&cli_plain.stderr)
    );
    let cli_plain_json: Value = serde_json::from_slice(&cli_plain.stdout)?;
    assert_eq!(cli_plain_json["description"], "CLI plain");
    assert_eq!(cli_plain_json["visibility"], "internal");
    assert_eq!(cli_plain_json["default_branch"], "refs/heads/main");
    let cli_plain_toml = config_file(&harness, &repo_file_path("cli-plain"))
        .await?
        .ok_or_else(|| anyhow!("cli-plain config missing"))?;
    assert!(!cli_plain_toml.contains("config_from"));

    let cli_copy = run_cli(
        &server,
        &token_path,
        vec![
            "repo".to_string(),
            "create".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--name".to_string(),
            "cli-copy".to_string(),
            "--template".to_string(),
            "template".to_string(),
            "--template-config".to_string(),
            "copy".to_string(),
            "--template-content".to_string(),
        ],
    )
    .await?;
    ensure!(
        cli_copy.status.success(),
        "cli template copy repo create failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cli_copy.stdout),
        String::from_utf8_lossy(&cli_copy.stderr)
    );
    let cli_copy_json: Value = serde_json::from_slice(&cli_copy.stdout)?;
    assert_eq!(cli_copy_json["description"], "Service template");
    assert_eq!(cli_copy_json["visibility"], "internal");
    assert_eq!(cli_copy_json["immutable_releases"], true);
    assert_eq!(cli_copy_json["rules"][0]["name"], "protect-main");
    let cli_copy_key = cli_copy_json["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("cli-copy key missing"))?
        .to_string();
    assert_eq!(
        harness.backend.latest_files(&cli_copy_key).get("README.md"),
        Some(&b"template readme\n".to_vec())
    );
    assert!(
        config_file(&harness, &rule_file_path("cli-copy"))
            .await?
            .is_some_and(|text| text.contains("protect-main"))
    );

    let cli_sync = run_cli(
        &server,
        &token_path,
        vec![
            "repo".to_string(),
            "create".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--name".to_string(),
            "cli-sync".to_string(),
            "--template".to_string(),
            "template".to_string(),
            "--template-config".to_string(),
            "sync".to_string(),
            "--template-content".to_string(),
        ],
    )
    .await?;
    ensure!(
        cli_sync.status.success(),
        "cli template sync repo create failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cli_sync.stdout),
        String::from_utf8_lossy(&cli_sync.stderr)
    );
    let cli_sync_json: Value = serde_json::from_slice(&cli_sync.stdout)?;
    assert_eq!(cli_sync_json["description"], "Service template");
    assert_eq!(cli_sync_json["immutable_releases"], true);
    assert_eq!(cli_sync_json["rules"][0]["name"], "protect-main");
    let cli_sync_key = cli_sync_json["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("cli-sync key missing"))?
        .to_string();
    assert_eq!(
        harness.backend.latest_files(&cli_sync_key).get("README.md"),
        Some(&b"template readme\n".to_vec())
    );
    let cli_sync_toml = config_file(&harness, &repo_file_path("cli-sync"))
        .await?
        .ok_or_else(|| anyhow!("cli-sync config missing"))?;
    assert!(cli_sync_toml.contains("config_from = \"template\""));
    assert!(cli_sync_toml.contains(&format!("storage_key = \"{cli_sync_key}\"")));
    assert!(
        config_file(&harness, &rule_file_path("cli-sync"))
            .await?
            .is_none()
    );

    let new_page = get(&harness.router, "/new?org=acme", Some("alice-owner")).await?;
    assert_eq!(new_page.status, StatusCode::OK);
    let new_html = new_page.text();
    ensure!(new_html.contains("name=\"template_repo\""));
    ensure!(new_html.contains("<option value=\"template\">template</option>"));
    ensure!(new_html.contains("name=\"template_config\""));
    ensure!(new_html.contains("name=\"template_content\""));

    let html_plain = post_form(
        &harness.router,
        "/new",
        Some("alice-owner"),
        &form_body(&[
            ("org", "acme"),
            ("name", "html-plain"),
            ("description", "HTML plain"),
            ("visibility", "internal"),
            ("default_branch", "main"),
        ]),
    )
    .await?;
    assert_eq!(
        html_plain.status,
        StatusCode::FOUND,
        "{}",
        html_plain.text()
    );
    assert_eq!(html_plain.header("location"), Some("/r/acme/html-plain"));
    let html_plain_repo = harness
        .store
        .find_repo("acme", "html-plain")?
        .ok_or_else(|| anyhow!("html-plain missing"))?;
    assert_eq!(html_plain_repo.description, "HTML plain");
    assert_eq!(html_plain_repo.visibility, "internal");
    assert!(!html_plain_repo.immutable_releases);
    assert!(html_plain_repo.rules.is_empty());
    let html_plain_toml = config_file(&harness, &repo_file_path("html-plain"))
        .await?
        .ok_or_else(|| anyhow!("html-plain config missing"))?;
    assert!(!html_plain_toml.contains("config_from"));

    let html_copy = post_form(
        &harness.router,
        "/new",
        Some("alice-owner"),
        &form_body(&[
            ("org", "acme"),
            ("name", "html-copy"),
            ("template_repo", "template"),
            ("template_config", "copy"),
            ("template_content", "true"),
        ]),
    )
    .await?;
    assert_eq!(html_copy.status, StatusCode::FOUND, "{}", html_copy.text());
    assert_eq!(html_copy.header("location"), Some("/r/acme/html-copy"));
    let html_copy_repo = harness
        .store
        .find_repo("acme", "html-copy")?
        .ok_or_else(|| anyhow!("html-copy missing"))?;
    assert_eq!(html_copy_repo.description, "Service template");
    assert_eq!(html_copy_repo.visibility, "internal");
    assert!(html_copy_repo.immutable_releases);
    assert_eq!(html_copy_repo.rules.len(), 1);
    assert_eq!(html_copy_repo.rules[0].name, "protect-main");
    assert_eq!(
        harness
            .backend
            .latest_files(&html_copy_repo.storage_key)
            .get("README.md"),
        Some(&b"template readme\n".to_vec())
    );
    server_task.abort();
    Ok(())
}
