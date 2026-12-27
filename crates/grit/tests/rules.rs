mod common;

use std::collections::BTreeMap;

use std::process::Command;

use anyhow::{Context as _, Result, anyhow};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{
    Harness, StoredCommit, TestResponse, authorize_context, form_body, get, grant_org_repo_admin,
    grant_repo_owner, identity, patch_json, post_form, post_json, pre_receive, put_json,
    ref_command,
};
use grit::config_files::{self, CONFIG_REPO, rule_file_path};
use grit::enroute::CommitIdentity;
use grit::proto::enroute::hook::v1alpha1 as hook;
use grit::rules::RuleEnforcement;
use serde_json::{Value, json};
use tower::ServiceExt as _;

async fn harness_with_widget() -> Result<(Harness, grit::model::OrgRecord)> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    grant_org_repo_admin(&harness.store, &org, "user:alice")?;
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED);
    let widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    grant_repo_owner(&harness.store, &org, &widget, "user:maintainer")?;
    Ok((harness, org))
}

async fn regrant_maintainer(harness: &Harness, org: &grit::model::OrgRecord) -> Result<()> {
    let widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    grant_repo_owner(&harness.store, org, &widget, "user:maintainer")
}

async fn write_rules(harness: &Harness, org: &grit::model::OrgRecord, rules: &str) -> Result<()> {
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let (head, mut files) = harness.state.gitops.load_files(&config_repo).await?;
    files.insert(rule_file_path("widget"), rules.to_string());
    let author = CommitIdentity {
        name: "Simon Shine".to_string(),
        email: "simon@simonshine.dk".to_string(),
    };
    harness
        .state
        .gitops
        .commit_tree(
            org,
            &config_repo,
            head.as_deref(),
            &files,
            false,
            "Add widget rules",
            &author,
        )
        .await?;
    Ok(())
}

#[tokio::test]
async fn rules_are_projected_and_enforced_in_pre_receive() -> Result<()> {
    let (harness, org) = harness_with_widget().await?;
    write_rules(
        &harness,
        &org,
        r#"
[[rule]]
name = "protect-default"
enforcement = "active"
default_branch = true
block_force_push = true
restrict_deletions = true

[[rule]]
name = "release-names"
enforcement = "active"
branch_patterns = ["release/*"]
branch_name_patterns = ["^release/[0-9]+\\.[0-9]+$"]

[[rule]]
name = "no-create"
enforcement = "active"
branch_patterns = ["frozen/*"]
restrict_creations = true

[[rule]]
name = "disabled"
enforcement = "disabled"
branch_patterns = ["feature/*"]
block_force_push = true
"#,
    )
    .await?;
    regrant_maintainer(&harness, &org).await?;
    let widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    assert_eq!(widget.rules.len(), 4);
    assert_eq!(widget.rules[0].enforcement, RuleEnforcement::Active);

    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("maintainer"),
        hook::Access::Write,
    )
    .await?;
    let old = "1".repeat(40);
    let new = "2".repeat(40);
    let parse_commit = "3".repeat(40);
    let response = pre_receive(
        &harness,
        &widget.storage_key,
        context.clone(),
        vec![
            ref_command("refs/heads/main", Some(&old), Some(&new), false),
            ref_command("refs/heads/main", Some(&old), Some(&new), true),
            ref_command("refs/heads/main", Some(&old), None, false),
            ref_command("refs/heads/release/1.0", None, Some(&parse_commit), false),
            ref_command("refs/heads/release/bad", None, Some(&parse_commit), false),
            ref_command("refs/heads/frozen/new", None, Some(&parse_commit), false),
            ref_command("refs/heads/feature/x", Some(&old), Some(&new), true),
        ],
    )
    .await?;
    assert_eq!(response.judgements.len(), 7);
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32
    );
    assert_eq!(
        response.judgements[1].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(response.judgements[1].reason.contains("force pushes"));
    assert_eq!(
        response.judgements[2].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(response.judgements[2].reason.contains("deletions"));
    assert_eq!(
        response.judgements[3].judgement,
        hook::Judgement::Allow as i32
    );
    assert_eq!(
        response.judgements[4].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(response.judgements[4].reason.contains("branch name"));
    assert_eq!(
        response.judgements[5].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(response.judgements[5].reason.contains("creations"));
    assert_eq!(
        response.judgements[6].judgement,
        hook::Judgement::Allow as i32
    );

    // A disabled rule does not block updates.
    let response = pre_receive(
        &harness,
        &widget.storage_key,
        context,
        vec![ref_command(
            "refs/heads/feature/x",
            Some(&old),
            Some(&new),
            false,
        )],
    )
    .await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32
    );
    Ok(())
}

#[tokio::test]
async fn commit_metadata_rule_checks_introduced_commits() -> Result<()> {
    let (harness, org) = harness_with_widget().await?;
    write_rules(
        &harness,
        &org,
        r#"
[[rule]]
name = "commit-metadata"
enforcement = "active"
default_branch = true

[rule.commit_metadata]
email = ["^[^@]+@simonshine\\.dk$"]
message_subject = ["^(feat|fix): .+"]
"#,
    )
    .await?;
    regrant_maintainer(&harness, &org).await?;
    let widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    let base = "1".repeat(40);
    let bad = "2".repeat(40);
    let good = "3".repeat(40);
    let author = |email: &str, message: &str| StoredCommit {
        id: String::new(),
        parent: None,
        message: message.to_string(),
        author: CommitIdentity {
            name: "Committer".to_string(),
            email: email.to_string(),
        },
        files: BTreeMap::new(),
        modes: BTreeMap::new(),
    };
    let mut base_commit = author("old@example.com", "old");
    base_commit.id = base.clone();
    let mut bad_commit = author("other@example.com", "feat: bad author");
    bad_commit.id = bad.clone();
    bad_commit.parent = Some(base.clone());
    let mut good_commit = author("simon@simonshine.dk", "feat: good");
    good_commit.id = good.clone();
    good_commit.parent = Some(base.clone());
    harness.backend.set_repo_commits(
        &widget.storage_key,
        vec![base_commit, bad_commit, good_commit],
    );
    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("maintainer"),
        hook::Access::Write,
    )
    .await?;

    let response = pre_receive(
        &harness,
        &widget.storage_key,
        context.clone(),
        vec![ref_command(
            "refs/heads/main",
            Some(&base),
            Some(&good),
            false,
        )],
    )
    .await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32,
        "{}",
        response.judgements[0].reason
    );

    let response = pre_receive(
        &harness,
        &widget.storage_key,
        context,
        vec![ref_command(
            "refs/heads/main",
            Some(&base),
            Some(&bad),
            false,
        )],
    )
    .await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(response.judgements[0].reason.contains("author email"));
    Ok(())
}

#[tokio::test]
async fn rule_manage_permits_editing_only_rules_files() -> Result<()> {
    let (harness, org) = harness_with_widget().await?;
    // Put bob's binding in org.toml so later config projections keep it.
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let (head, mut files) = harness.state.gitops.load_files(&config_repo).await?;
    let org_text = files
        .get(config_files::ORG_FILE)
        .ok_or_else(|| anyhow!("org.toml missing"))?;
    let mut org_file = config_files::parse_org_file(org_text).map_err(|error| anyhow!(error))?;
    org_file.bindings.push(config_files::BindingSpec {
        subject: "user:bob".to_string(),
        action: "rule:manage".to_string(),
        ref_pattern: None,
    });
    files.insert(
        config_files::ORG_FILE.to_string(),
        config_files::render_org_file(&org_file).map_err(|error| anyhow!(error))?,
    );
    let author = CommitIdentity {
        name: "Simon Shine".to_string(),
        email: "simon@simonshine.dk".to_string(),
    };
    harness
        .state
        .gitops
        .commit_tree(
            &org,
            &config_repo,
            head.as_deref(),
            &files,
            false,
            "Grant rule management",
            &author,
        )
        .await?;
    harness
        .verifier
        .insert("bob-rule", identity("bob", &["repo:read", "repo:maintain"]));
    let doc = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("bob-rule"),
    )
    .await?;
    assert_eq!(doc.status, StatusCode::OK);
    let doc = doc.json()?;
    assert_eq!(doc["can_edit"], true);
    let files = doc["files"]
        .as_array()
        .ok_or_else(|| anyhow!("files missing"))?;
    assert!(
        files
            .iter()
            .all(|file| file["path"] != rule_file_path("widget")),
        "rules file should not exist yet"
    );

    // Create the rules file as bob through the config API.
    let rule_text = r#"
[[rule]]
name = "protect"
enforcement = "active"
default_branch = true
block_force_push = true
"#;
    let update = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("bob-rule"),
        &json!({
            "base_commit": doc["head"],
            "files": [{ "path": rule_file_path("widget"), "content": rule_text }]
        }),
    )
    .await?;
    assert_eq!(update.status, StatusCode::OK, "{}", update.text());
    let doc = update.json()?;
    let rules_file = doc["files"]
        .as_array()
        .ok_or_else(|| anyhow!("files missing"))?
        .iter()
        .find(|file| file["path"] == rule_file_path("widget"))
        .ok_or_else(|| anyhow!("rules file missing after update"))?;
    assert_eq!(rules_file["editable"], true);

    // Bob may not edit repository settings with only rule:manage.
    let repos_file = doc["files"]
        .as_array()
        .ok_or_else(|| anyhow!("files missing"))?
        .iter()
        .find(|file| file["path"] == config_files::repo_file_path("widget"))
        .ok_or_else(|| anyhow!("repos/widget.toml missing"))?;
    assert_eq!(repos_file["editable"], false);
    let forbidden = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("bob-rule"),
        &json!({
            "base_commit": doc["head"],
            "files": [{ "path": config_files::repo_file_path("widget"), "content": repos_file["content"] }]
        }),
    )
    .await?;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);

    let updated_widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    assert_eq!(updated_widget.rules.len(), 1);
    assert_eq!(updated_widget.rules[0].name, "protect");
    Ok(())
}

struct RulesFixture {
    harness: Harness,
}

async fn rules_fixture() -> Result<RulesFixture> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    grant_org_repo_admin(&harness.store, &org, "user:alice")?;
    harness
        .verifier
        .insert("bob-rule", identity("bob", &["repo:read", "rule:manage"]));
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED);

    // Put bob's repo-scoped rule:manage binding into repos/widget.toml so later
    // configuration projections keep it.
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let (head, mut files) = harness.state.gitops.load_files(&config_repo).await?;
    let path = config_files::repo_file_path("widget");
    let text = files
        .get(&path)
        .ok_or_else(|| anyhow!("widget config missing"))?;
    let mut repo_file =
        config_files::parse_repo_file(&path, text).map_err(|error| anyhow!(error))?;
    repo_file.bindings.push(config_files::BindingSpec {
        subject: "user:bob".to_string(),
        action: "rule:manage".to_string(),
        ref_pattern: None,
    });
    files.insert(
        path,
        config_files::render_repo_file(&repo_file).map_err(|error| anyhow!(error))?,
    );
    let author = CommitIdentity {
        name: "Simon Shine".to_string(),
        email: "simon@simonshine.dk".to_string(),
    };
    harness
        .state
        .gitops
        .commit_tree(
            &org,
            &config_repo,
            head.as_deref(),
            &files,
            false,
            "Grant rule management",
            &author,
        )
        .await?;
    Ok(RulesFixture { harness })
}

async fn put_json_with_headers(
    router: &axum::Router,
    uri: &str,
    token: Option<&str>,
    value: &Value,
    extra_headers: &[(&str, &str)],
) -> Result<TestResponse> {
    let payload = serde_json::to_vec(value)?;
    let mut builder = Request::builder()
        .method(Method::PUT)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::from(payload))?)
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

async fn run_cli(
    server: &str,
    token_store: &std::path::Path,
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

#[tokio::test]
async fn rules_api_lists_creates_updates_and_deletes_rules() -> Result<()> {
    let RulesFixture { harness, .. } = rules_fixture().await?;
    let uri = "/api/v1/orgs/acme/repos/widget/rules";

    let initial = get(&harness.router, uri, None).await?;
    assert_eq!(initial.status, StatusCode::OK, "{}", initial.text());
    let initial_json = initial.json()?;
    assert_eq!(initial_json["org"], "acme");
    assert_eq!(initial_json["repo"], "widget");
    assert_eq!(initial_json["can_manage"], false);
    assert_eq!(initial_json["rules"], json!([]));
    let base_commit = initial_json["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("base_commit missing"))?
        .to_string();
    assert!(!base_commit.is_empty());
    assert_eq!(initial_json["head"], base_commit);

    let first_rule = json!({
        "name": "protect-default",
        "enforcement": "active",
        "default_branch": true,
        "block_force_push": true,
        "restrict_deletions": true,
        "branch_name_patterns": ["^main$"]
    });
    let second_rule = json!({
        "name": "release",
        "enforcement": "active",
        "branch_patterns": ["release/*"],
        "tag_patterns": ["v*"],
        "exclude": ["refs/heads/release/next"],
        "restrict_updates": true,
        "branch_name_patterns": ["^release/[0-9]+\\.[0-9]+$"],
        "commit_metadata": { "message_subject": ["^release: .+"] }
    });
    let created = put_json(
        &harness.router,
        uri,
        Some("bob-rule"),
        &json!({
            "base_commit": base_commit,
            "message": "Add widget rules",
            "rules": [first_rule.clone(), second_rule.clone()]
        }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text());
    let created_json = created.json()?;
    assert_eq!(created_json["can_manage"], true);
    assert_eq!(created_json["rules"].as_array().map(Vec::len), Some(2));
    assert_ne!(created_json["base_commit"], base_commit);

    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let commits = harness.backend.commits(&config_repo.storage_key);
    let last = commits.last().ok_or_else(|| anyhow!("missing commit"))?;
    assert_eq!(last.message, "Add widget rules");
    assert_eq!(last.author.name, "bob");
    assert_eq!(last.author.email, "bob@oidc.invalid");
    let files = harness.backend.latest_files(&config_repo.storage_key);
    let rule_text = String::from_utf8(
        files
            .get(&rule_file_path("widget"))
            .ok_or_else(|| anyhow!("rules/widget.toml missing"))?
            .clone(),
    )?;
    let parsed = grit::rules::parse_rule_file(&rule_file_path("widget"), &rule_text)
        .map_err(|error| anyhow!(error))?;
    assert_eq!(parsed.rules.len(), 2);
    let widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    assert_eq!(widget.rules.len(), 2);
    assert_eq!(widget.rules[0].name, "protect-default");

    // Rule management must leave the repository settings file intact.
    let repo_config_text = String::from_utf8(
        files
            .get(&config_files::repo_file_path("widget"))
            .ok_or_else(|| anyhow!("repos/widget.toml missing"))?
            .clone(),
    )?;
    assert!(repo_config_text.contains("action = \"rule:manage\""));

    let anonymous = get(&harness.router, uri, None).await?;
    assert_eq!(anonymous.status, StatusCode::OK);
    let anonymous_json = anonymous.json()?;
    assert_eq!(anonymous_json["can_manage"], false);
    assert_eq!(anonymous_json["rules"].as_array().map(Vec::len), Some(2));

    let bob_read = get(&harness.router, uri, Some("bob-rule")).await?;
    assert_eq!(bob_read.status, StatusCode::OK);
    assert_eq!(bob_read.json()?["can_manage"], true);

    let replacement = json!({
        "name": "release",
        "enforcement": "disabled",
        "tag_patterns": ["v*"],
        "block_force_push": true
    });
    let base_two = created_json["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("base_commit missing"))?;
    let updated = put_json(
        &harness.router,
        uri,
        Some("bob-rule"),
        &json!({ "base_commit": base_two, "rules": [replacement] }),
    )
    .await?;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text());
    let updated_json = updated.json()?;
    assert_eq!(updated_json["rules"].as_array().map(Vec::len), Some(1));
    assert_eq!(updated_json["rules"][0]["name"], "release");
    assert_eq!(updated_json["rules"][0]["enforcement"], "disabled");

    let base_three = updated_json["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("base_commit missing"))?;
    let cleared = put_json(
        &harness.router,
        uri,
        Some("alice-owner"),
        &json!({ "base_commit": base_three, "rules": [] }),
    )
    .await?;
    assert_eq!(cleared.status, StatusCode::OK, "{}", cleared.text());
    let cleared_json = cleared.json()?;
    assert_eq!(cleared_json["rules"], json!([]));
    let cleared_files = harness.backend.latest_files(&config_repo.storage_key);
    assert!(!cleared_files.contains_key(&rule_file_path("widget")));
    assert!(cleared_files.contains_key(&config_files::repo_file_path("widget")));
    let widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    assert!(widget.rules.is_empty());
    Ok(())
}

#[tokio::test]
async fn rules_api_validation_permissions_cas_and_mutation_gate() -> Result<()> {
    let RulesFixture { harness, .. } = rules_fixture().await?;
    let uri = "/api/v1/orgs/acme/repos/widget/rules";
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let initial = get(&harness.router, uri, None).await?;
    let initial_json = initial.json()?;
    let base_commit = initial_json["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("base_commit missing"))?
        .to_string();
    let commits_before = harness.backend.commits(&config_repo.storage_key).len();

    // Semantic rule validation is rendered as progressive configuration diagnostics.
    let invalid = put_json(
        &harness.router,
        uri,
        Some("bob-rule"),
        &json!({
            "base_commit": base_commit,
            "rules": [{
                "name": "empty",
                "enforcement": "active",
                "default_branch": true
            }]
        }),
    )
    .await?;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    let invalid_text = invalid.text();
    assert!(
        invalid_text.contains("Configuration validation failed (org)"),
        "diagnostics missing: {invalid_text}"
    );
    assert!(
        invalid_text.contains("error[config::missing-rule-restriction]"),
        "diagnostics code missing: {invalid_text}"
    );
    assert!(
        invalid_text.contains("rules/widget.toml"),
        "diagnostics path missing: {invalid_text}"
    );
    assert!(
        invalid_text.contains("defines no restrictions"),
        "rule error missing: {invalid_text}"
    );

    let invalid_regex = put_json(
        &harness.router,
        uri,
        Some("bob-rule"),
        &json!({
            "base_commit": base_commit,
            "rules": [{
                "name": "bad-regex",
                "enforcement": "active",
                "default_branch": true,
                "branch_name_patterns": ["(["]
            }]
        }),
    )
    .await?;
    assert_eq!(invalid_regex.status, StatusCode::BAD_REQUEST);
    assert!(invalid_regex.text().contains("invalid regex"));

    let invalid_default = put_json(
        &harness.router,
        uri,
        Some("bob-rule"),
        &json!({
            "base_commit": base_commit,
            "rules": [{
                "name": "wrong-default",
                "enforcement": "active",
                "default_branch": true,
                "branch_name_patterns": ["^trunk$"]
            }]
        }),
    )
    .await?;
    assert_eq!(invalid_default.status, StatusCode::BAD_REQUEST);
    assert!(invalid_default.text().contains("default branch"));

    // Malformed rule bodies are invalid rules, not schema-unprocessable.
    let missing_name = put_json(
        &harness.router,
        uri,
        Some("bob-rule"),
        &json!({
            "base_commit": base_commit,
            "rules": [{
                "enforcement": "active",
                "default_branch": true,
                "block_force_push": true
            }]
        }),
    )
    .await?;
    assert_eq!(missing_name.status, StatusCode::BAD_REQUEST);
    assert!(missing_name.text().contains("invalid rules request body"));

    let forbidden = put_json(
        &harness.router,
        uri,
        Some("bob-write"),
        &json!({ "base_commit": base_commit, "rules": [] }),
    )
    .await?;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);

    let anonymous = put_json(
        &harness.router,
        uri,
        None,
        &json!({ "base_commit": base_commit, "rules": [] }),
    )
    .await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let missing_repo = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/missing/rules",
        None,
    )
    .await?;
    assert_eq!(missing_repo.status, StatusCode::NOT_FOUND);
    let missing_repo_put = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/missing/rules",
        Some("alice-owner"),
        &json!({ "base_commit": base_commit, "rules": [] }),
    )
    .await?;
    assert_eq!(missing_repo_put.status, StatusCode::NOT_FOUND);
    let missing_org = get(
        &harness.router,
        "/api/v1/orgs/missing/repos/widget/rules",
        None,
    )
    .await?;
    assert_eq!(missing_org.status, StatusCode::NOT_FOUND);
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_before
    );

    let valid = put_json(
        &harness.router,
        uri,
        Some("bob-rule"),
        &json!({
            "base_commit": base_commit,
            "rules": [{
                "name": "protect-default",
                "enforcement": "active",
                "default_branch": true,
                "block_force_push": true
            }]
        }),
    )
    .await?;
    assert_eq!(valid.status, StatusCode::OK, "{}", valid.text());
    let valid_json = valid.json()?;
    let current_base = valid_json["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("base_commit missing"))?
        .to_string();
    let commits_after_create = harness.backend.commits(&config_repo.storage_key).len();
    assert_eq!(commits_after_create, commits_before + 1);

    let stale = put_json(
        &harness.router,
        uri,
        Some("bob-rule"),
        &json!({ "base_commit": base_commit, "rules": [] }),
    )
    .await?;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert!(
        stale
            .text()
            .contains("configuration changed since it was loaded")
    );
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_after_create
    );

    harness.store.set_setting_bool("allow_mutations", false)?;
    let blocked = put_json(
        &harness.router,
        uri,
        Some("bob-rule"),
        &json!({ "base_commit": current_base, "rules": [] }),
    )
    .await?;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN);
    assert!(
        blocked
            .text()
            .contains("configuration mutations are disabled")
    );
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_after_create
    );

    let allowed = put_json_with_headers(
        &harness.router,
        uri,
        Some("bob-rule"),
        &json!({ "base_commit": current_base, "rules": [] }),
        &[("x-grit-allow-mutations", "true")],
    )
    .await?;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.text());
    assert_eq!(allowed.json()?["rules"], json!([]));
    Ok(())
}

#[tokio::test]
async fn rules_html_page_renders_and_manages_rules() -> Result<()> {
    let RulesFixture { harness, .. } = rules_fixture().await?;
    let api_uri = "/api/v1/orgs/acme/repos/widget/rules";
    let base = get(&harness.router, api_uri, None).await?.json()?["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("base_commit missing"))?
        .to_string();
    let seeded = put_json(
        &harness.router,
        api_uri,
        Some("bob-rule"),
        &json!({
            "base_commit": base,
            "rules": [{
                "name": "protect-main",
                "enforcement": "active",
                "default_branch": true,
                "branch_patterns": ["release/*"],
                "tag_patterns": ["v*"],
                "exclude": ["refs/heads/release/next"],
                "block_force_push": true,
                "restrict_creations": true,
                "restrict_updates": false,
                "restrict_deletions": true,
                "branch_name_patterns": ["^main$"],
                "commit_metadata": {
                    "email": ["^[^@]+@simonshine\\.dk$"],
                    "message_subject": ["^(feat|fix): .+"]
                }
            }]
        }),
    )
    .await?;
    assert_eq!(seeded.status, StatusCode::OK, "{}", seeded.text());
    let seeded_json = seeded.json()?;
    let base = seeded_json["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("base_commit missing"))?
        .to_string();

    let repo_page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(repo_page.status, StatusCode::OK);
    let repo_html = repo_page.text();
    assert!(repo_html.contains("href=\"/r/acme/widget/settings\""));
    assert!(!repo_html.contains("href=\"/r/acme/widget/settings/rules\""));

    let read_only = get(&harness.router, "/r/acme/widget/settings/rules", None).await?;
    assert_eq!(read_only.status, StatusCode::OK, "{}", read_only.text());
    let read_only_html = read_only.text();
    assert!(read_only_html.contains("href=\"/r/acme/widget/settings/rules\""));
    assert!(read_only_html.contains("class=\"active\" href=\"/r/acme/widget/settings/rules\""));
    assert!(read_only_html.contains("Rules <span class=\"counter\">1</span>"));
    assert!(read_only_html.contains("Read-only"));
    assert!(read_only_html.contains("protect-main"));
    assert!(read_only_html.contains(">Active</span>"));
    assert!(read_only_html.contains("Default branch"));
    assert!(read_only_html.contains("Branch patterns"));
    assert!(read_only_html.contains("release/*"));
    assert!(read_only_html.contains("Tag patterns"));
    assert!(read_only_html.contains("v*"));
    assert!(read_only_html.contains("Exclusions"));
    assert!(read_only_html.contains("refs/heads/release/next"));
    assert!(read_only_html.contains("Block force pushes"));
    assert!(read_only_html.contains("Block creations"));
    assert!(read_only_html.contains("Block updates"));
    assert!(read_only_html.contains("Block deletions"));
    assert!(read_only_html.contains("Branch name allowlist"));
    assert!(read_only_html.contains("^main$"));
    assert!(read_only_html.contains("Commit metadata allowlists"));
    assert!(read_only_html.contains("^[^@]+@simonshine\\.dk$"));
    assert!(read_only_html.contains("^(feat|fix): .+"));
    assert!(read_only_html.contains("rules/widget.toml"));
    assert!(!read_only_html.contains("name=\"operation\""));
    assert!(!read_only_html.contains("name=\"base_commit\""));

    let manager = get(
        &harness.router,
        "/r/acme/widget/settings/rules",
        Some("bob-rule"),
    )
    .await?;
    assert_eq!(manager.status, StatusCode::OK, "{}", manager.text());
    let manager_html = manager.text();
    assert!(manager_html.contains("action=\"/r/acme/widget/settings/rules\""));
    assert!(manager_html.contains(&format!("name=\"base_commit\" value=\"{base}\"")));
    assert!(manager_html.contains("name=\"operation\" value=\"create\""));
    assert!(manager_html.contains("name=\"operation\" value=\"update\""));
    assert!(manager_html.contains("name=\"operation\" value=\"delete\""));
    assert!(manager_html.contains("Create rule"));
    assert!(manager_html.contains("Save rule"));
    assert!(manager_html.contains("Delete rule"));
    assert!(manager_html.contains("name=\"branch_patterns\""));
    assert!(manager_html.contains("name=\"branch_name_patterns\""));
    assert!(manager_html.contains("name=\"email\""));
    assert!(manager_html.contains("name=\"message_subject\""));
    assert!(manager_html.contains("Branch name allowlist"));
    assert!(manager_html.contains("Commit metadata allowlists"));
    assert!(manager_html.contains("Block force pushes"));
    assert!(manager_html.contains("Block creations"));
    assert!(manager_html.contains("Block updates"));
    assert!(manager_html.contains("Block deletions"));
    assert!(manager_html.contains("Email address allowlist"));
    assert!(manager_html.contains("Message subject allowlist"));
    for removed in [
        "name=\"author_email\"",
        "name=\"committer_email\"",
        "name=\"author_name\"",
        "name=\"committer_name\"",
        "name=\"message_body\"",
        "Author email regexes",
        "Committer email regexes",
        "Message body regexes",
    ] {
        assert!(
            !manager_html.contains(removed),
            "removed rule field `{removed}` should not render"
        );
    }
    assert!(!manager_html.contains("Read-only"));

    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;

    let create_body = form_body(&[
        ("operation", "create"),
        ("base_commit", &base),
        ("name", "release-rules"),
        ("enforcement", "active"),
        ("default_branch", "false"),
        ("branch_patterns", "release/*"),
        ("tag_patterns", "v*"),
        ("exclude", ""),
        ("block_force_push", "false"),
        ("restrict_creations", "false"),
        ("restrict_updates", "true"),
        ("restrict_deletions", "false"),
        ("branch_name_patterns", "^release/[0-9]+$"),
        ("message_subject", "^release: .+"),
    ]);
    let created = post_form(
        &harness.router,
        "/r/acme/widget/settings/rules",
        Some("bob-rule"),
        &create_body,
    )
    .await?;
    assert_eq!(created.status, StatusCode::FOUND, "{}", created.text());
    assert_eq!(
        created.header("location"),
        Some("/r/acme/widget/settings/rules")
    );
    let after_create = get(&harness.router, api_uri, None).await?.json()?;
    assert_eq!(after_create["rules"].as_array().map(Vec::len), Some(2));
    let new_rule = after_create["rules"]
        .as_array()
        .ok_or_else(|| anyhow!("rules missing"))?
        .iter()
        .find(|rule| rule["name"] == "release-rules")
        .ok_or_else(|| anyhow!("release-rules missing"))?;
    assert_eq!(new_rule["branch_patterns"], json!(["release/*"]));
    assert_eq!(new_rule["restrict_updates"], true);
    assert_eq!(new_rule["block_force_push"], false);
    assert_eq!(
        new_rule["commit_metadata"],
        json!({ "message_subject": ["^release: .+"] })
    );
    let latest = harness.backend.commits(&config_repo.storage_key);
    let last = latest.last().ok_or_else(|| anyhow!("missing commit"))?;
    assert_eq!(last.author.name, "bob");

    let base_two = after_create["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("base_commit missing"))?
        .to_string();
    let edit_body = form_body(&[
        ("operation", "update"),
        ("rule_index", "1"),
        ("original_name", "release-rules"),
        ("base_commit", &base_two),
        ("name", "release-v2"),
        ("enforcement", "disabled"),
        ("default_branch", "false"),
        ("branch_patterns", "release/*"),
        ("tag_patterns", "v*"),
        ("block_force_push", "true"),
        ("restrict_updates", "true"),
        ("message_subject", "^release: .+"),
    ]);
    let edited = post_form(
        &harness.router,
        "/r/acme/widget/settings/rules",
        Some("alice-owner"),
        &edit_body,
    )
    .await?;
    assert_eq!(edited.status, StatusCode::FOUND, "{}", edited.text());
    let after_edit = get(&harness.router, api_uri, None).await?.json()?;
    assert_eq!(after_edit["rules"].as_array().map(Vec::len), Some(2));
    assert_eq!(after_edit["rules"][0]["name"], "protect-main");
    assert_eq!(after_edit["rules"][1]["name"], "release-v2");
    assert_eq!(after_edit["rules"][1]["enforcement"], "disabled");
    assert_eq!(after_edit["rules"][1]["block_force_push"], true);

    let base_three = after_edit["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("base_commit missing"))?
        .to_string();
    let delete_body = form_body(&[
        ("operation", "delete"),
        ("rule_index", "1"),
        ("base_commit", &base_three),
    ]);
    let deleted = post_form(
        &harness.router,
        "/r/acme/widget/settings/rules",
        Some("bob-rule"),
        &delete_body,
    )
    .await?;
    assert_eq!(deleted.status, StatusCode::FOUND, "{}", deleted.text());
    let after_delete = get(&harness.router, api_uri, None).await?.json()?;
    assert_eq!(after_delete["rules"].as_array().map(Vec::len), Some(1));
    assert_eq!(after_delete["rules"][0]["name"], "protect-main");

    let base_four = after_delete["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("base_commit missing"))?
        .to_string();
    let delete_last = form_body(&[
        ("operation", "delete"),
        ("rule_index", "0"),
        ("base_commit", &base_four),
    ]);
    let deleted_last = post_form(
        &harness.router,
        "/r/acme/widget/settings/rules",
        Some("alice-owner"),
        &delete_last,
    )
    .await?;
    assert_eq!(deleted_last.status, StatusCode::FOUND);
    let after_last = get(&harness.router, api_uri, None).await?.json()?;
    assert_eq!(after_last["rules"], json!([]));
    let files = harness.backend.latest_files(&config_repo.storage_key);
    assert!(!files.contains_key(&rule_file_path("widget")));
    let empty_page = get(&harness.router, "/r/acme/widget/settings/rules", None).await?;
    assert!(empty_page.text().contains("No rules are configured"));
    Ok(())
}

#[tokio::test]
async fn rules_html_validation_errors_permissions_cas_and_mutation_gate() -> Result<()> {
    let RulesFixture { harness, .. } = rules_fixture().await?;
    let api_uri = "/api/v1/orgs/acme/repos/widget/rules";
    let page_uri = "/r/acme/widget/settings/rules";
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let base = get(&harness.router, api_uri, None).await?.json()?["base_commit"]
        .as_str()
        .ok_or_else(|| anyhow!("base_commit missing"))?
        .to_string();
    let commits_before = harness.backend.commits(&config_repo.storage_key).len();

    let invalid_body = form_body(&[
        ("operation", "create"),
        ("base_commit", &base),
        ("name", "broken"),
        ("enforcement", "active"),
        ("default_branch", "true"),
    ]);
    let invalid = post_form(&harness.router, page_uri, Some("bob-rule"), &invalid_body).await?;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    let invalid_html = invalid.text();
    assert!(invalid_html.contains("form-error"));
    assert!(invalid_html.contains("Configuration validation failed (org)"));
    assert!(invalid_html.contains("error[config::missing-rule-restriction]"));
    assert!(invalid_html.contains("rules/widget.toml"));
    assert!(invalid_html.contains("defines no restrictions"));
    assert!(invalid_html.contains("value=\"broken\""));
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_before
    );

    let forbidden_body = form_body(&[
        ("operation", "create"),
        ("base_commit", &base),
        ("name", "nope"),
        ("enforcement", "active"),
        ("default_branch", "true"),
        ("block_force_push", "true"),
    ]);
    let forbidden = post_form(
        &harness.router,
        page_uri,
        Some("bob-write"),
        &forbidden_body,
    )
    .await?;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    assert!(forbidden.text().contains("Access denied"));
    let anonymous = post_form(&harness.router, page_uri, None, &forbidden_body).await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert!(anonymous.text().contains("Sign in required"));

    harness.store.set_setting_bool("allow_mutations", false)?;
    let blocked = post_form(&harness.router, page_uri, Some("bob-rule"), &forbidden_body).await?;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN);
    assert!(
        blocked
            .text()
            .contains("configuration mutations are disabled")
    );
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_before
    );
    harness.store.set_setting_bool("allow_mutations", true)?;

    let valid_body = form_body(&[
        ("operation", "create"),
        ("base_commit", &base),
        ("name", "protect-default"),
        ("enforcement", "active"),
        ("default_branch", "true"),
        ("block_force_push", "true"),
    ]);
    let created = post_form(&harness.router, page_uri, Some("bob-rule"), &valid_body).await?;
    assert_eq!(created.status, StatusCode::FOUND, "{}", created.text());
    let commits_after = harness.backend.commits(&config_repo.storage_key).len();
    assert_eq!(commits_after, commits_before + 1);

    let stale = post_form(&harness.router, page_uri, Some("bob-rule"), &valid_body).await?;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    let stale_html = stale.text();
    assert!(stale_html.contains("configuration changed since it was loaded"));
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_after
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_rules_list_set_and_clear_roundtrip() -> Result<()> {
    let RulesFixture { harness, .. } = rules_fixture().await?;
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
            "rules".to_string(),
            "list".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
        ],
    )
    .await?;
    assert!(
        output.status.success(),
        "rules list failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let listed: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(listed["rules"], json!([]));
    assert_eq!(listed["can_manage"], true);
    assert!(
        listed["base_commit"]
            .as_str()
            .is_some_and(|base| !base.is_empty())
    );

    let rules_file = directory.path().join("rules.toml");
    std::fs::write(
        &rules_file,
        r#"
[[rule]]
name = "protect-default"
enforcement = "active"
default_branch = true
block_force_push = true
"#,
    )?;
    let output = run_cli(
        &server,
        &token_path,
        vec![
            "rules".to_string(),
            "set".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--file".to_string(),
            rules_file.display().to_string(),
            "--message".to_string(),
            "CLI rules update".to_string(),
        ],
    )
    .await?;
    assert!(
        output.status.success(),
        "rules set failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let updated: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(updated["rules"].as_array().map(Vec::len), Some(1));
    assert_eq!(updated["rules"][0]["name"], "protect-default");

    let listed = serde_json::from_slice::<Value>(
        &run_cli(
            &server,
            &token_path,
            vec![
                "rules".to_string(),
                "list".to_string(),
                "--org".to_string(),
                "acme".to_string(),
                "--repo".to_string(),
                "widget".to_string(),
            ],
        )
        .await?
        .stdout,
    )?;
    assert_eq!(listed["rules"][0]["name"], "protect-default");

    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let commits_before_invalid = harness.backend.commits(&config_repo.storage_key).len();
    let invalid_file = directory.path().join("invalid.toml");
    std::fs::write(
        &invalid_file,
        r#"
[[rule]]
name = "broken"
enforcement = "active"
default_branch = true
"#,
    )?;
    let output = run_cli(
        &server,
        &token_path,
        vec![
            "rules".to_string(),
            "set".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--file".to_string(),
            invalid_file.display().to_string(),
        ],
    )
    .await?;
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("defines no restrictions"),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_before_invalid
    );

    let empty_file = directory.path().join("empty.toml");
    std::fs::write(&empty_file, "rule = []\n")?;
    let output = run_cli(
        &server,
        &token_path,
        vec![
            "rules".to_string(),
            "set".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--file".to_string(),
            empty_file.display().to_string(),
        ],
    )
    .await?;
    assert!(
        output.status.success(),
        "empty rules set failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let cleared: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(cleared["rules"], json!([]));
    let files = harness.backend.latest_files(&config_repo.storage_key);
    assert!(!files.contains_key(&rule_file_path("widget")));

    let output = run_cli(
        &server,
        &token_path,
        vec![
            "rules".to_string(),
            "set".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--file".to_string(),
            rules_file.display().to_string(),
        ],
    )
    .await?;
    assert!(output.status.success());
    let output = run_cli(
        &server,
        &token_path,
        vec![
            "rules".to_string(),
            "set".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--clear".to_string(),
        ],
    )
    .await?;
    assert!(
        output.status.success(),
        "rules clear failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let cleared: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(cleared["rules"], json!([]));
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn commit_metadata_checks_only_newly_introduced_commits_on_force_pushes() -> Result<()> {
    let (harness, org) = harness_with_widget().await?;
    write_rules(
        &harness,
        &org,
        r#"
[[rule]]
name = "commit-metadata"
enforcement = "active"
default_branch = true

[rule.commit_metadata]
email = ["^[^@]+@simonshine\\.dk$"]
"#,
    )
    .await?;
    regrant_maintainer(&harness, &org).await?;
    let widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;

    let commit = |id: &str, parent: Option<&str>, email: &str, message: &str| {
        let mut stored = StoredCommit {
            id: String::new(),
            parent: parent.map(str::to_string),
            message: message.to_string(),
            author: CommitIdentity {
                name: "Committer".to_string(),
                email: email.to_string(),
            },
            files: BTreeMap::new(),
            modes: BTreeMap::new(),
        };
        stored.id = id.to_string();
        stored
    };
    let root = "1".repeat(40);
    let old_head = "2".repeat(40);
    let new_good = "3".repeat(40);
    let new_bad = "4".repeat(40);
    harness.backend.set_repo_commits(
        &widget.storage_key,
        vec![
            commit(&root, None, "legacy@example.com", "Legacy commit"),
            commit(&old_head, Some(&root), "simon@simonshine.dk", "Old head"),
            commit(
                &new_good,
                Some(&root),
                "simon@simonshine.dk",
                "New good commit",
            ),
            commit(&new_bad, Some(&root), "other@example.com", "New bad commit"),
        ],
    );
    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("maintainer"),
        hook::Access::Write,
    )
    .await?;

    // A force rewrite onto a pre-existing shared history must only check the
    // newly introduced commit, not the legacy root already reachable from the
    // old head.
    let response = pre_receive(
        &harness,
        &widget.storage_key,
        context.clone(),
        vec![ref_command(
            "refs/heads/main",
            Some(&old_head),
            Some(&new_good),
            true,
        )],
    )
    .await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32,
        "{}",
        response.judgements[0].reason
    );

    // Rewinding to an ancestor introduces no commits, so the legacy bad
    // metadata must not block the force push.
    let response = pre_receive(
        &harness,
        &widget.storage_key,
        context.clone(),
        vec![ref_command(
            "refs/heads/main",
            Some(&old_head),
            Some(&root),
            true,
        )],
    )
    .await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32,
        "{}",
        response.judgements[0].reason
    );

    // A genuinely new bad commit is still rejected.
    let response = pre_receive(
        &harness,
        &widget.storage_key,
        context,
        vec![ref_command(
            "refs/heads/main",
            Some(&old_head),
            Some(&new_bad),
            true,
        )],
    )
    .await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(response.judgements[0].reason.contains("author email"));
    assert!(response.judgements[0].reason.contains("commit-metadata"));
    Ok(())
}

#[tokio::test]
async fn branch_name_patterns_are_full_match_and_disabled_rules_are_skipped() -> Result<()> {
    let (harness, org) = harness_with_widget().await?;
    write_rules(
        &harness,
        &org,
        r#"
[[rule]]
name = "branch-allowlist"
enforcement = "active"
branch_patterns = ["release/*"]
branch_name_patterns = ["release/[0-9]+"]

[[rule]]
name = "disabled-tag"
enforcement = "disabled"
tag_patterns = ["v*"]
restrict_updates = true
restrict_deletions = true
"#,
    )
    .await?;
    regrant_maintainer(&harness, &org).await?;
    let widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("maintainer"),
        hook::Access::Write,
    )
    .await?;
    let generated = "9".repeat(40);
    let old = "1".repeat(40);
    let new = "2".repeat(40);
    let response = pre_receive(
        &harness,
        &widget.storage_key,
        context,
        vec![
            ref_command("refs/heads/release/123", None, Some(&generated), false),
            ref_command("refs/heads/release/123x", None, Some(&generated), false),
            ref_command("refs/heads/release/x", None, Some(&generated), false),
            ref_command("refs/tags/v1.0.0", Some(&old), Some(&new), false),
            ref_command("refs/tags/v1.0.0", Some(&old), None, false),
        ],
    )
    .await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32,
        "{}",
        response.judgements[0].reason
    );
    for index in 1..3 {
        let judgement = &response.judgements[index];
        assert_eq!(
            judgement.judgement,
            hook::Judgement::Refuse as i32,
            "full-match violation must be refused at index {index}: {}",
            judgement.reason
        );
        assert!(judgement.reason.contains("branch name"));
        assert!(judgement.reason.contains("branch-allowlist"));
    }
    for index in 3..5 {
        assert_eq!(
            response.judgements[index].judgement,
            hook::Judgement::Allow as i32,
            "disabled rule must not block index {index}: {}",
            response.judgements[index].reason
        );
    }
    Ok(())
}

#[tokio::test]
async fn default_branch_rule_follows_renamed_default_branch() -> Result<()> {
    let (harness, org) = harness_with_widget().await?;
    write_rules(
        &harness,
        &org,
        r#"
[[rule]]
name = "lock-default"
enforcement = "active"
default_branch = true
restrict_updates = true
restrict_deletions = true
"#,
    )
    .await?;
    regrant_maintainer(&harness, &org).await?;
    let widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("maintainer"),
        hook::Access::Write,
    )
    .await?;
    let old = "1".repeat(40);
    let new = "2".repeat(40);
    let response = pre_receive(
        &harness,
        &widget.storage_key,
        context.clone(),
        vec![
            ref_command("refs/heads/main", Some(&old), Some(&new), false),
            ref_command("refs/heads/trunk", Some(&old), Some(&new), false),
        ],
    )
    .await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(response.judgements[0].reason.contains("lock-default"));
    assert_eq!(
        response.judgements[1].judgement,
        hook::Judgement::Allow as i32,
        "{}",
        response.judgements[1].reason
    );

    let renamed = patch_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget",
        Some("alice-owner"),
        &json!({ "default_branch": "trunk" }),
    )
    .await?;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.text());
    let widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    assert_eq!(widget.default_branch, "refs/heads/trunk");
    regrant_maintainer(&harness, &org).await?;
    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("maintainer"),
        hook::Access::Write,
    )
    .await?;
    let response = pre_receive(
        &harness,
        &widget.storage_key,
        context,
        vec![
            ref_command("refs/heads/main", Some(&old), Some(&new), false),
            ref_command("refs/heads/trunk", Some(&old), Some(&new), false),
            ref_command("refs/heads/trunk", Some(&old), None, false),
        ],
    )
    .await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32,
        "old default branch is no longer targeted: {}",
        response.judgements[0].reason
    );
    for index in 1..3 {
        let judgement = &response.judgements[index];
        assert_eq!(
            judgement.judgement,
            hook::Judgement::Refuse as i32,
            "renamed default branch action {index} must be refused: {}",
            judgement.reason
        );
        assert!(judgement.reason.contains("lock-default"));
    }
    Ok(())
}
