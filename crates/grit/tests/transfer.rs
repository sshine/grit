mod common;

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow, ensure};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{
    Harness, add_binding, authorize, delete, denied, get, grant_org_repo_admin, granted, identity,
    post_json, put_json,
};
use grit::config_files::{
    self, ActionPolicyMode, ActionPolicySettings, BindingSpec, CONFIG_REPO, FastForwardPolicy,
    WorkflowSource, repo_file_path, rule_file_path,
};
use grit::enroute::{CommitIdentity, ExpectedOld, FileChange, FileMode, GitBackend};
use grit::model::{Action, OrgRecord, RepoRecord};
use grit::proto::enroute::hook::v1alpha1 as hook;
use grit::store::Store;
use rusqlite::Connection;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const PROTECT_MAIN: &str = r#"[[rule]]
name = "protect-main"
enforcement = "active"
default_branch = true
block_force_push = true
restrict_deletions = true
"#;

async fn setup_orgs(harness: &Harness) -> Result<(OrgRecord, OrgRecord)> {
    let acme = harness.store.ensure_org("acme")?;
    let beta = harness.store.ensure_org("beta")?;
    grant_org_repo_admin(&harness.store, &acme, "user:alice")?;
    grant_org_repo_admin(&harness.store, &beta, "user:alice")?;
    Ok((acme, beta))
}

async fn create_repo(harness: &Harness, org: &str, token: &str, body: &Value) -> Result<Value> {
    let response = post_json(
        &harness.router,
        &format!("/api/v1/orgs/{org}/repos"),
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

async fn config_doc(harness: &Harness, org: &str) -> Result<Value> {
    let response = get(
        &harness.router,
        &format!("/api/v1/orgs/{org}/repos/_config/config"),
        Some("alice-owner"),
    )
    .await?;
    ensure!(
        response.status == StatusCode::OK,
        "read {org} config failed ({}): {}",
        response.status,
        response.text()
    );
    response.json()
}

async fn config_files(harness: &Harness, org: &str) -> Result<BTreeMap<String, String>> {
    let doc = config_doc(harness, org).await?;
    let mut files = BTreeMap::new();
    for file in doc["files"]
        .as_array()
        .ok_or_else(|| anyhow!("files missing"))?
    {
        files.insert(
            file["path"]
                .as_str()
                .ok_or_else(|| anyhow!("file path missing"))?
                .to_string(),
            file["content"]
                .as_str()
                .ok_or_else(|| anyhow!("file content missing"))?
                .to_string(),
        );
    }
    Ok(files)
}

async fn put_config_files(harness: &Harness, org: &str, files: &[(&str, &str)]) -> Result<Value> {
    let doc = config_doc(harness, org).await?;
    let payload = json!({
        "base_commit": doc["head"],
        "message": "Transfer test configuration update",
        "files": files
            .iter()
            .map(|(path, content)| json!({ "path": path, "content": content }))
            .collect::<Vec<_>>(),
    });
    let response = put_json(
        &harness.router,
        &format!("/api/v1/orgs/{org}/repos/_config/config"),
        Some("alice-owner"),
        &payload,
    )
    .await?;
    ensure!(
        response.status == StatusCode::OK,
        "update {org} config failed ({}): {}",
        response.status,
        response.text()
    );
    response.json()
}

async fn seed_history(harness: &Harness, key: &str) -> Result<()> {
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
            "Initial repository content",
            &author,
            vec![FileChange::Put {
                path: "README.md".to_string(),
                content: b"# Widget\n".to_vec(),
                mode: FileMode::Regular,
            }],
        )
        .await?;
    Ok(())
}

fn config_commits(harness: &Harness, repo: &RepoRecord) -> usize {
    harness.backend.commits(&repo.storage_key).len()
}

async fn transfer(
    harness: &Harness,
    org: &str,
    repo: &str,
    target: &str,
    token: Option<&str>,
) -> Result<common::TestResponse> {
    post_json(
        &harness.router,
        &format!("/api/v1/orgs/{org}/repos/{repo}/transfer"),
        token,
        &json!({ "org": target }),
    )
    .await
}

#[tokio::test]
async fn api_transfers_repository_and_preserves_storage_history_settings_bindings_rules_and_configs()
-> Result<()> {
    let directory = tempfile::tempdir()?;
    let db_path = directory.path().join("grit.sqlite3");
    let store = Arc::new(Store::open(&db_path)?);
    let harness = Harness::from_store(store)?;
    let (acme, beta) = setup_orgs(&harness).await?;

    let created = create_repo(
        &harness,
        "acme",
        "alice-owner",
        &json!({
            "name": "widget",
            "description": "Widgets",
            "visibility": "public",
        }),
    )
    .await?;
    let storage_key = created["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("storage_key missing"))?
        .to_string();
    let repo_id = created["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("repo id missing"))?;
    seed_history(&harness, &storage_key).await?;

    let repo_path = repo_file_path("widget");
    let source_files = config_files(&harness, "acme").await?;
    let mut repo_file = config_files::parse_repo_file(
        &repo_path,
        source_files
            .get(&repo_path)
            .ok_or_else(|| anyhow!("widget config missing"))?,
    )
    .map_err(|error| anyhow!(error))?;
    repo_file.repo.default_branch = Some("refs/heads/develop".to_string());
    repo_file.repo.archived = Some(true);
    repo_file.repo.immutable_releases = Some(true);
    repo_file.repo.workflows = Some(WorkflowSource::Github);
    repo_file.repo.actions = Some(ActionPolicySettings {
        mode: ActionPolicyMode::All,
        allow: Vec::new(),
        fast_forward: FastForwardPolicy::Advisory,
        fast_forward_override: Vec::new(),
    });
    repo_file.bindings.push(BindingSpec {
        subject: "user:bob".to_string(),
        action: "contents:write".to_string(),
        ref_pattern: Some("refs/heads/feature/*".to_string()),
    });
    let rendered_repo =
        config_files::render_repo_file(&repo_file).map_err(|error| anyhow!(error))?;
    let rules_path = rule_file_path("widget");
    put_config_files(
        &harness,
        "acme",
        &[(&repo_path, &rendered_repo), (&rules_path, PROTECT_MAIN)],
    )
    .await?;

    let repo_record = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing after config update"))?;
    let carol = post_json(
        &harness.router,
        "/api/v1/orgs/acme/bindings",
        Some("alice-owner"),
        &json!({ "subject": "user:carol", "action": "org:read" }),
    )
    .await?;
    assert_eq!(carol.status, StatusCode::CREATED, "{}", carol.text());
    let dave = post_json(
        &harness.router,
        "/api/v1/orgs/beta/bindings",
        Some("alice-owner"),
        &json!({ "subject": "user:dave", "action": "org:read" }),
    )
    .await?;
    assert_eq!(dave.status, StatusCode::CREATED, "{}", dave.text());
    harness.store.create_release(
        repo_record.id,
        "v1.0.0",
        "Widget release",
        "Release notes",
        false,
        false,
        "abc123",
        "user:alice",
        "Alice",
        100,
    )?;

    let source_config = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme _config missing"))?;
    let _ = config_doc(&harness, "beta").await?;
    let target_config = harness
        .store
        .find_repo("beta", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("beta _config missing"))?;
    let source_commits_before = config_commits(&harness, &source_config);
    let target_commits_before = config_commits(&harness, &target_config);
    let backend_commits_before = harness.backend.commits(&storage_key).len();
    let backend_calls_before = harness.backend.calls();

    let response = transfer(&harness, "acme", "widget", "beta", Some("alice-owner")).await?;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let moved = response.json()?;
    assert_eq!(moved["org"], "beta");
    assert_eq!(moved["name"], "widget");
    assert_eq!(moved["id"], repo_id);
    assert_eq!(moved["storage_key"], storage_key);

    assert!(harness.store.find_repo("acme", "widget")?.is_none());
    let projected = harness
        .store
        .find_repo("beta", "widget")?
        .ok_or_else(|| anyhow!("transferred widget missing"))?;
    assert_eq!(projected.id, repo_id);
    assert_eq!(projected.storage_key, storage_key);
    assert_eq!(projected.description, "Widgets");
    assert_eq!(projected.visibility, "public");
    assert_eq!(projected.default_branch, "refs/heads/develop");
    assert!(projected.archived);
    assert!(projected.immutable_releases);
    assert_eq!(projected.rules.len(), 1);
    assert_eq!(projected.rules[0].name, "protect-main");
    assert_eq!(
        harness.store.repo_workflow_source(repo_id)?,
        WorkflowSource::Github.as_str()
    );
    let action_policy = harness.state.gitops.repo_action_policy(repo_id)?;
    assert_eq!(action_policy.mode, ActionPolicyMode::All);
    assert_eq!(action_policy.fast_forward, FastForwardPolicy::Advisory);

    let backend_commits_after = harness.backend.commits(&storage_key);
    assert_eq!(backend_commits_after.len(), backend_commits_before);
    assert_eq!(
        backend_commits_after
            .last()
            .and_then(|commit| commit.files.get("README.md"))
            .map(Vec::as_slice),
        Some(b"# Widget\n".as_slice())
    );
    let backend_calls_after = harness.backend.calls();
    assert!(
        !backend_calls_after.deleted.contains(&storage_key),
        "transfer must not delete Enroute storage"
    );
    assert_eq!(
        backend_calls_after.created, backend_calls_before.created,
        "transfer must not recreate Enroute storage"
    );
    assert_eq!(
        backend_calls_after.default_branches, backend_calls_before.default_branches,
        "transfer must preserve the existing default branch without backend changes"
    );

    let releases = harness.store.list_releases(repo_id)?;
    assert_eq!(releases.len(), 1);
    assert_eq!(releases[0].tag_name, "v1.0.0");
    assert_eq!(releases[0].title, "Widget release");

    let target_bindings = harness.store.list_bindings_for_repo(beta.id, repo_id)?;
    assert!(target_bindings.iter().any(|binding| {
        binding.repo_id == Some(repo_id)
            && binding.subject == "user:bob"
            && binding.action == "contents:write"
            && binding.ref_pattern.as_deref() == Some("refs/heads/feature/*")
            && binding.origin == "config"
    }));
    assert!(target_bindings.iter().any(|binding| {
        binding.repo_id == Some(repo_id)
            && binding.origin == "preset:public"
            && binding.subject == "anonymous"
            && binding.action == "contents:read"
    }));
    assert!(
        target_bindings
            .iter()
            .any(|binding| { binding.repo_id.is_none() && binding.subject == "user:dave" })
    );
    let source_bindings = harness.store.list_bindings_for_repo(acme.id, repo_id)?;
    assert!(
        source_bindings
            .iter()
            .all(|binding| binding.repo_id.is_none())
    );
    assert!(
        source_bindings
            .iter()
            .any(|binding| binding.subject == "user:carol")
    );
    assert!(
        !source_bindings
            .iter()
            .any(|binding| binding.subject == "user:bob")
    );

    let source_files_after = config_files(&harness, "acme").await?;
    let target_files_after = config_files(&harness, "beta").await?;
    assert!(!source_files_after.contains_key(&repo_path));
    assert!(!source_files_after.contains_key(&rules_path));
    let target_repo_text = target_files_after
        .get(&repo_path)
        .ok_or_else(|| anyhow!("target repo config missing"))?;
    let target_repo_file = config_files::parse_repo_file(&repo_path, target_repo_text)
        .map_err(|error| anyhow!(error))?;
    assert_eq!(
        target_repo_file.repo.storage_key.as_deref(),
        Some(storage_key.as_str())
    );
    assert_eq!(target_repo_file.repo.description, "Widgets");
    assert_eq!(target_repo_file.repo.visibility.as_deref(), Some("public"));
    assert_eq!(
        target_repo_file.repo.default_branch.as_deref(),
        Some("refs/heads/develop")
    );
    assert_eq!(target_repo_file.repo.archived, Some(true));
    assert_eq!(target_repo_file.repo.immutable_releases, Some(true));
    assert_eq!(
        target_repo_file.repo.workflows,
        Some(WorkflowSource::Github)
    );
    assert_eq!(
        target_repo_file
            .repo
            .actions
            .as_ref()
            .map(|actions| actions.mode),
        Some(ActionPolicyMode::All)
    );
    assert!(target_repo_file.repo.extends.is_none());
    assert!(target_repo_file.repo.config_from.is_none());
    assert!(target_repo_file.bindings.iter().any(|binding| {
        binding.subject == "user:bob"
            && binding.action == "contents:write"
            && binding.ref_pattern.as_deref() == Some("refs/heads/feature/*")
    }));
    assert_eq!(
        target_files_after.get(&rules_path).map(String::as_str),
        Some(PROTECT_MAIN)
    );
    config_files::validate_org_files(&source_files_after).map_err(|error| anyhow!(error))?;
    config_files::validate_org_files(&target_files_after).map_err(|error| anyhow!(error))?;

    assert_eq!(
        config_commits(&harness, &source_config),
        source_commits_before + 1
    );
    assert_eq!(
        config_commits(&harness, &target_config),
        target_commits_before + 1
    );
    let source_last = harness
        .backend
        .commits(&source_config.storage_key)
        .pop()
        .ok_or_else(|| anyhow!("source commit missing"))?;
    assert_eq!(
        source_last.message,
        "Transfer repository acme/widget to beta/widget"
    );
    assert_eq!(source_last.author.name, "alice");
    assert_eq!(source_last.author.email, "alice@oidc.invalid");
    let target_last = harness
        .backend
        .commits(&target_config.storage_key)
        .pop()
        .ok_or_else(|| anyhow!("target commit missing"))?;
    assert_eq!(
        target_last.message,
        "Transfer repository beta/widget from acme/widget"
    );
    assert_eq!(target_last.author.name, "alice");
    assert_eq!(target_last.author.email, "alice@oidc.invalid");

    let connection = Connection::open(&db_path)?;
    let audit: (String, String, i64, Option<String>) = connection.query_row(
        "SELECT resource, action, decision, reason FROM audit_events
         WHERE action = 'repo:transfer' ORDER BY id DESC LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    assert_eq!(audit.0, "repo:beta/widget");
    assert_eq!(audit.1, "repo:transfer");
    assert_eq!(audit.2, 1);
    assert!(
        audit
            .3
            .as_deref()
            .is_some_and(|reason| reason.contains("transferred from acme/widget"))
    );
    Ok(())
}

#[tokio::test]
async fn transfer_enforces_both_permissions_scopes_and_allow_mutations() -> Result<()> {
    let harness = Harness::new()?;
    let (acme, beta) = setup_orgs(&harness).await?;
    let created = create_repo(
        &harness,
        "acme",
        "alice-owner",
        &json!({ "name": "widget", "visibility": "private" }),
    )
    .await?;
    let storage_key = created["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("storage_key missing"))?
        .to_string();
    let repo = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    // Seed the target config so we can assert refused transfers do not commit.
    let _ = config_doc(&harness, "beta").await?;
    let source_config = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme _config missing"))?;
    let target_config = harness
        .store
        .find_repo("beta", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("beta _config missing"))?;
    let source_before = config_commits(&harness, &source_config);
    let target_before = config_commits(&harness, &target_config);

    let anonymous = transfer(&harness, "acme", "widget", "beta", None).await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    harness.verifier.insert(
        "source-only",
        identity("sourcer", &["repo:read", "repo:manage", "repo:create"]),
    );
    add_binding(
        &harness.store,
        &acme,
        Some(&repo),
        "user:sourcer",
        Action::RepoManage,
        None,
    )?;
    let source_only = transfer(&harness, "acme", "widget", "beta", Some("source-only")).await?;
    assert_eq!(
        source_only.status,
        StatusCode::FORBIDDEN,
        "{}",
        source_only.text()
    );

    harness.verifier.insert(
        "target-only",
        identity("targeter", &["repo:read", "repo:manage", "repo:create"]),
    );
    add_binding(
        &harness.store,
        &beta,
        None,
        "user:targeter",
        Action::RepoCreate,
        None,
    )?;
    let target_only = transfer(&harness, "acme", "widget", "beta", Some("target-only")).await?;
    assert_eq!(
        target_only.status,
        StatusCode::FORBIDDEN,
        "{}",
        target_only.text()
    );

    harness
        .verifier
        .insert("mover", identity("mover", &["repo:manage", "repo:create"]));
    harness
        .verifier
        .insert("mover-no-scope", identity("mover", &["repo:manage"]));
    add_binding(
        &harness.store,
        &acme,
        Some(&repo),
        "user:mover",
        Action::RepoManage,
        None,
    )?;
    add_binding(
        &harness.store,
        &beta,
        None,
        "user:mover",
        Action::RepoCreate,
        None,
    )?;
    let missing_scope =
        transfer(&harness, "acme", "widget", "beta", Some("mover-no-scope")).await?;
    assert_eq!(
        missing_scope.status,
        StatusCode::FORBIDDEN,
        "{}",
        missing_scope.text()
    );

    harness.store.set_setting_bool("allow_mutations", false)?;
    let blocked = transfer(&harness, "acme", "widget", "beta", Some("mover")).await?;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN, "{}", blocked.text());
    assert!(
        blocked
            .text()
            .contains("configuration mutations are disabled")
    );

    assert_eq!(
        config_commits(&harness, &source_config),
        source_before,
        "refused transfers must not commit source configuration"
    );
    assert_eq!(
        config_commits(&harness, &target_config),
        target_before,
        "refused transfers must not commit target configuration"
    );
    assert_eq!(
        harness
            .store
            .find_repo("acme", "widget")?
            .ok_or_else(|| anyhow!("widget moved unexpectedly"))?
            .storage_key,
        storage_key
    );

    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/orgs/acme/repos/widget/transfer")
        .header(header::AUTHORIZATION, "Bearer mover")
        .header("X-Grit-Allow-Mutations", "true")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "org": "beta" }).to_string()))?;
    let response = harness
        .router
        .clone()
        .oneshot(request)
        .await
        .map_err(|never| anyhow!("infallible: {never:?}"))?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(harness.store.find_repo("acme", "widget")?.is_none());
    assert_eq!(
        harness
            .store
            .find_repo("beta", "widget")?
            .ok_or_else(|| anyhow!("widget missing in beta"))?
            .storage_key,
        storage_key
    );
    Ok(())
}

#[tokio::test]
async fn transfer_rejects_reserved_same_org_missing_target_and_name_conflicts() -> Result<()> {
    let harness = Harness::new()?;
    let (_acme, beta) = setup_orgs(&harness).await?;
    let created = create_repo(
        &harness,
        "acme",
        "alice-owner",
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;
    let repo_id = created["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("repo id missing"))?;

    let source_config = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme _config missing"))?;
    let _ = config_doc(&harness, "beta").await?;
    let target_config = harness
        .store
        .find_repo("beta", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("beta _config missing"))?;

    // Reserved _config cannot be transferred.
    let reserved = transfer(&harness, "acme", CONFIG_REPO, "beta", Some("alice-owner")).await?;
    assert_eq!(
        reserved.status,
        StatusCode::FORBIDDEN,
        "{}",
        reserved.text()
    );

    // Same organisation uses rename instead.
    let same_org = transfer(&harness, "acme", "widget", "acme", Some("alice-owner")).await?;
    assert_eq!(
        same_org.status,
        StatusCode::BAD_REQUEST,
        "{}",
        same_org.text()
    );

    let missing = transfer(
        &harness,
        "acme",
        "widget",
        "missing-org",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.text());

    let reserved_target =
        transfer(&harness, "acme", "widget", "_root", Some("alice-owner")).await?;
    assert_eq!(
        reserved_target.status,
        StatusCode::BAD_REQUEST,
        "{}",
        reserved_target.text()
    );

    let source_before = config_commits(&harness, &source_config);

    create_repo(
        &harness,
        "beta",
        "alice-owner",
        &json!({ "name": "widget", "visibility": "private" }),
    )
    .await?;
    let target_after_conflict_setup = config_commits(&harness, &target_config);
    let conflict = transfer(&harness, "acme", "widget", "beta", Some("alice-owner")).await?;
    assert_eq!(conflict.status, StatusCode::CONFLICT, "{}", conflict.text());
    assert!(conflict.text().contains("already exists"));

    assert_eq!(config_commits(&harness, &source_config), source_before);
    assert_eq!(
        config_commits(&harness, &target_config),
        target_after_conflict_setup
    );
    assert_eq!(
        harness
            .store
            .find_repo("acme", "widget")?
            .ok_or_else(|| anyhow!("source widget disappeared"))?
            .id,
        repo_id
    );
    assert_eq!(
        harness
            .store
            .list_repos(beta.id)?
            .iter()
            .filter(|repo| repo.name == "widget")
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn transfer_rejects_config_from_and_extends_relationships_without_committing() -> Result<()> {
    let harness = Harness::new()?;
    let (acme, _beta) = setup_orgs(&harness).await?;
    let _ = config_doc(&harness, "acme").await?;
    let source_config = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme _config missing"))?;
    let _ = config_doc(&harness, "beta").await?;
    let target_config = harness
        .store
        .find_repo("beta", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("beta _config missing"))?;

    create_repo(
        &harness,
        "acme",
        "alice-owner",
        &json!({ "name": "base", "visibility": "private" }),
    )
    .await?;
    let base_record = harness
        .store
        .find_repo("acme", "base")?
        .ok_or_else(|| anyhow!("base missing"))?;
    add_binding(
        &harness.store,
        &acme,
        Some(&base_record),
        "user:alice",
        Action::ContentsRead,
        None,
    )?;
    create_repo(
        &harness,
        "acme",
        "alice-owner",
        &json!({
            "name": "child",
            "template": { "repo": "base", "config": "sync" },
        }),
    )
    .await?;
    let source_before = config_commits(&harness, &source_config);
    let target_before = config_commits(&harness, &target_config);

    let referenced = transfer(&harness, "acme", "base", "beta", Some("alice-owner")).await?;
    assert_eq!(
        referenced.status,
        StatusCode::CONFLICT,
        "{}",
        referenced.text()
    );
    assert!(referenced.text().contains("config_from"));
    assert!(harness.store.find_repo("acme", "base")?.is_some());
    assert!(harness.store.find_repo("beta", "base")?.is_none());

    let inheriting = transfer(&harness, "acme", "child", "beta", Some("alice-owner")).await?;
    assert_eq!(
        inheriting.status,
        StatusCode::CONFLICT,
        "{}",
        inheriting.text()
    );
    assert!(inheriting.text().contains("config_from"));
    assert!(harness.store.find_repo("acme", "child")?.is_some());
    assert!(harness.store.find_repo("beta", "child")?.is_none());
    assert_eq!(config_commits(&harness, &source_config), source_before);
    assert_eq!(config_commits(&harness, &target_config), target_before);

    create_repo(
        &harness,
        "acme",
        "alice-owner",
        &json!({ "name": "base2", "visibility": "private" }),
    )
    .await?;
    create_repo(
        &harness,
        "acme",
        "alice-owner",
        &json!({ "name": "child2", "visibility": "private" }),
    )
    .await?;
    let child2_path = repo_file_path("child2");
    let files = config_files(&harness, "acme").await?;
    let mut child2 = config_files::parse_repo_file(
        &child2_path,
        files
            .get(&child2_path)
            .ok_or_else(|| anyhow!("child2 config missing"))?,
    )
    .map_err(|error| anyhow!(error))?;
    child2.repo.extends = Some("base2".to_string());
    let rendered = config_files::render_repo_file(&child2).map_err(|error| anyhow!(error))?;
    put_config_files(&harness, "acme", &[(&child2_path, &rendered)]).await?;
    let source_before_refusals = config_commits(&harness, &source_config);
    let target_before_refusals = config_commits(&harness, &target_config);

    let extends_referrer = transfer(&harness, "acme", "base2", "beta", Some("alice-owner")).await?;
    assert_eq!(
        extends_referrer.status,
        StatusCode::CONFLICT,
        "{}",
        extends_referrer.text()
    );
    assert!(extends_referrer.text().contains("extends"));
    assert!(harness.store.find_repo("acme", "base2")?.is_some());
    assert!(harness.store.find_repo("beta", "base2")?.is_none());

    let extends_child = transfer(&harness, "acme", "child2", "beta", Some("alice-owner")).await?;
    assert_eq!(
        extends_child.status,
        StatusCode::CONFLICT,
        "{}",
        extends_child.text()
    );
    assert!(extends_child.text().contains("extends"));
    assert!(harness.store.find_repo("acme", "child2")?.is_some());
    assert!(harness.store.find_repo("beta", "child2")?.is_none());

    assert_eq!(
        config_commits(&harness, &source_config),
        source_before_refusals
    );
    assert_eq!(
        config_commits(&harness, &target_config),
        target_before_refusals
    );
    Ok(())
}

#[tokio::test]
async fn transfer_keeps_old_clone_url_and_redirects_web_and_api_urls_until_name_is_reused()
-> Result<()> {
    let harness = Harness::new()?;
    let (acme, beta) = setup_orgs(&harness).await?;
    let created = create_repo(
        &harness,
        "acme",
        "alice-owner",
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;
    let old_storage_key = created["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("old storage_key missing"))?
        .to_string();
    let old_repo_id = created["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("old repo id missing"))?;
    let write_binding = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/bindings",
        Some("alice-owner"),
        &json!({ "subject": "user:alice", "action": "contents:write" }),
    )
    .await?;
    assert_eq!(
        write_binding.status,
        StatusCode::CREATED,
        "{}",
        write_binding.text()
    );

    let moved = transfer(&harness, "acme", "widget", "beta", Some("alice-owner")).await?;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.text());

    // Existing remotes and new clones keep working through the old Git URL,
    // with or without the conventional `.git` suffix.
    for path in ["/acme/widget", "/acme/widget.git"] {
        let response = authorize(&harness, path, None, hook::Access::Read).await?;
        let grant = granted(&response)?;
        assert_eq!(
            grant.repo.as_ref().map(|repo| repo.key.as_str()),
            Some(old_storage_key.as_str()),
            "old clone path {path} must resolve to the moved repository"
        );
    }
    let write = authorize(
        &harness,
        "/acme/widget.git",
        Some("alice-owner"),
        hook::Access::Write,
    )
    .await?;
    assert_eq!(
        granted(&write)?.repo.as_ref().map(|repo| repo.key.as_str()),
        Some(old_storage_key.as_str()),
        "old clone path must resolve writes to the moved repository"
    );

    // Old browser URLs redirect to the repository's new organisation.
    let web = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(web.status, StatusCode::FOUND, "{}", web.text());
    assert_eq!(web.header("location"), Some("/r/beta/widget"));
    let nested = get(
        &harness.router,
        "/r/acme/widget/commits?ref=refs%2Fheads%2Fmain",
        None,
    )
    .await?;
    assert_eq!(nested.status, StatusCode::FOUND, "{}", nested.text());
    assert_eq!(
        nested.header("location"),
        Some("/r/beta/widget/commits?ref=refs%2Fheads%2Fmain")
    );

    // Old API URLs redirect too, preserving the rest of the path and query.
    let api = get(&harness.router, "/api/v1/orgs/acme/repos/widget", None).await?;
    assert_eq!(api.status, StatusCode::FOUND, "{}", api.text());
    assert_eq!(
        api.header("location"),
        Some("/api/v1/orgs/beta/repos/widget")
    );
    let api_refs = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/refs?page=2",
        None,
    )
    .await?;
    assert_eq!(api_refs.status, StatusCode::FOUND, "{}", api_refs.text());
    assert_eq!(
        api_refs.header("location"),
        Some("/api/v1/orgs/beta/repos/widget/refs?page=2")
    );

    // Creating a new repository at the old path overwrites the redirect and
    // old-clone/API/web lookups now refer to the new repository instead.
    let replacement = create_repo(
        &harness,
        "acme",
        "alice-owner",
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;
    let new_storage_key = replacement["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("new storage_key missing"))?
        .to_string();
    let new_repo_id = replacement["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("new repo id missing"))?;
    assert_ne!(new_storage_key, old_storage_key);
    assert_ne!(new_repo_id, old_repo_id);
    assert!(
        harness
            .store
            .find_repo_redirect("acme", "widget")?
            .is_none()
    );

    let replaced_clone = authorize(&harness, "/acme/widget.git", None, hook::Access::Read).await?;
    assert_eq!(
        granted(&replaced_clone)?
            .repo
            .as_ref()
            .map(|repo| repo.key.as_str()),
        Some(new_storage_key.as_str()),
        "reusing the old name must make the old clone URL resolve to the new repository"
    );
    let replaced_web = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(
        replaced_web.status,
        StatusCode::OK,
        "{}",
        replaced_web.text()
    );
    let replaced_api = get(&harness.router, "/api/v1/orgs/acme/repos/widget", None).await?;
    assert_eq!(
        replaced_api.status,
        StatusCode::OK,
        "{}",
        replaced_api.text()
    );
    assert_eq!(replaced_api.json()?["id"], new_repo_id);
    let moved_api = get(&harness.router, "/api/v1/orgs/beta/repos/widget", None).await?;
    assert_eq!(moved_api.status, StatusCode::OK, "{}", moved_api.text());
    assert_eq!(moved_api.json()?["id"], old_repo_id);

    // Deleting the replacement does not resurrect the earlier redirect.
    let deleted = delete(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text());
    let old_after_delete = authorize(&harness, "/acme/widget", None, hook::Access::Read).await?;
    assert_eq!(
        denied(&old_after_delete)?.denial,
        hook::Denial::NotFound as i32
    );
    let web_after_delete = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(web_after_delete.status, StatusCode::NOT_FOUND);
    let api_after_delete = get(&harness.router, "/api/v1/orgs/acme/repos/widget", None).await?;
    assert_eq!(api_after_delete.status, StatusCode::NOT_FOUND);
    let _ = (acme, beta);
    Ok(())
}

#[tokio::test]
async fn transfer_old_clone_url_authorizes_against_target_not_source_organisation() -> Result<()> {
    let harness = Harness::new()?;
    let _ = setup_orgs(&harness).await?;
    let created = create_repo(
        &harness,
        "acme",
        "alice-owner",
        &json!({ "name": "widget", "visibility": "private" }),
    )
    .await?;
    let storage_key = created["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("storage_key missing"))?
        .to_string();

    // A source-organisation binding stays with acme and must not authorize the
    // old path after transfer; a repository binding moves with the repo; a
    // target-organisation binding applies at the target.
    harness
        .verifier
        .insert("carol-read", identity("carol", &["contents:read"]));
    let carol = post_json(
        &harness.router,
        "/api/v1/orgs/acme/bindings",
        Some("alice-owner"),
        &json!({ "subject": "user:carol", "action": "contents:read" }),
    )
    .await?;
    assert_eq!(carol.status, StatusCode::CREATED, "{}", carol.text());
    harness
        .verifier
        .insert("dave-read", identity("dave", &["contents:read"]));
    let dave = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/bindings",
        Some("alice-owner"),
        &json!({ "subject": "user:dave", "action": "contents:read" }),
    )
    .await?;
    assert_eq!(dave.status, StatusCode::CREATED, "{}", dave.text());
    harness
        .verifier
        .insert("erin-read", identity("erin", &["contents:read"]));
    let erin = post_json(
        &harness.router,
        "/api/v1/orgs/beta/bindings",
        Some("alice-owner"),
        &json!({ "subject": "user:erin", "action": "contents:read" }),
    )
    .await?;
    assert_eq!(erin.status, StatusCode::CREATED, "{}", erin.text());

    let moved = transfer(&harness, "acme", "widget", "beta", Some("alice-owner")).await?;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.text());

    let source_only = authorize(
        &harness,
        "/acme/widget.git",
        Some("carol-read"),
        hook::Access::Read,
    )
    .await?;
    assert_eq!(
        denied(&source_only)?.denial,
        hook::Denial::Forbidden as i32,
        "source organisation bindings must not authorize the old URL after transfer"
    );
    let repo_scoped = authorize(
        &harness,
        "/acme/widget.git",
        Some("dave-read"),
        hook::Access::Read,
    )
    .await?;
    assert_eq!(
        granted(&repo_scoped)?
            .repo
            .as_ref()
            .map(|repo| repo.key.as_str()),
        Some(storage_key.as_str())
    );
    let target_org = authorize(
        &harness,
        "/acme/widget.git",
        Some("erin-read"),
        hook::Access::Read,
    )
    .await?;
    assert_eq!(
        granted(&target_org)?
            .repo
            .as_ref()
            .map(|repo| repo.key.as_str()),
        Some(storage_key.as_str())
    );
    let anonymous = authorize(&harness, "/acme/widget.git", None, hook::Access::Read).await?;
    assert_eq!(
        denied(&anonymous)?.denial,
        hook::Denial::Unauthorized as i32
    );
    Ok(())
}

#[test]
fn cli_repo_transfer_exposes_options() -> Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_grit"))
        .args(["repo", "transfer", "--help"])
        .output()
        .context("run grit repo transfer --help")?;
    ensure!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for option in ["--org", "--name", "--to-org"] {
        ensure!(
            stdout.contains(option),
            "missing {option} in help: {stdout}"
        );
    }
    Ok(())
}

async fn run_cli(
    server: &str,
    token_store: &std::path::Path,
    args: Vec<String>,
) -> Result<std::process::Output> {
    let server = server.to_string();
    let token_store = token_store.to_path_buf();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_grit"))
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_repo_transfer_moves_repository_over_rest() -> Result<()> {
    let harness = Harness::new()?;
    let (_acme, beta) = setup_orgs(&harness).await?;
    let created = create_repo(
        &harness,
        "acme",
        "alice-owner",
        &json!({ "name": "widget", "visibility": "private" }),
    )
    .await?;
    let storage_key = created["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("storage_key missing"))?
        .to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = format!("http://{address}");
    let router = harness.router.clone();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let directory = tempfile::tempdir()?;
    let token_path = directory.path().join("tokens.json");
    std::fs::write(
        &token_path,
        serde_json::to_vec_pretty(&json!({
            "https://idp.test": {
                "issuer": "https://idp.test",
                "client_id": "grit-cli",
                "audience": "grit",
                "access_token": "alice-owner",
                "refresh_token": null,
                "expires_at": 4_102_444_800u64,
                "token_endpoint": "http://127.0.0.1:1/token",
                "revocation_endpoint": null,
                "scopes": ["repo:read", "repo:write", "repo:maintain", "repo:manage", "repo:create", "org:read", "org:manage"]
            }
        }))?,
    )?;
    let output = run_cli(
        &server,
        &token_path,
        vec![
            "repo".to_string(),
            "transfer".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--name".to_string(),
            "widget".to_string(),
            "--to-org".to_string(),
            "beta".to_string(),
        ],
    )
    .await?;
    assert!(
        output.status.success(),
        "cli transfer failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let moved: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(moved["org"], "beta");
    assert_eq!(moved["name"], "widget");
    assert_eq!(moved["storage_key"], storage_key);
    assert!(harness.store.find_repo("acme", "widget")?.is_none());
    assert_eq!(
        harness
            .store
            .find_repo("beta", "widget")?
            .ok_or_else(|| anyhow!("transferred widget missing"))?
            .storage_key,
        storage_key
    );
    server_task.abort();
    let _ = beta;
    Ok(())
}
