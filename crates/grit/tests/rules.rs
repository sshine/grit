mod common;

use std::collections::BTreeMap;

use anyhow::{Result, anyhow};
use axum::http::StatusCode;
use common::{
    Harness, StoredCommit, authorize_context, get, grant_org_repo_admin, grant_repo_owner,
    identity, post_json, pre_receive, put_json, ref_command,
};
use grit::config_files::{self, CONFIG_REPO, rule_file_path};
use grit::enroute::CommitIdentity;
use grit::proto::enroute::hook::v1alpha1 as hook;
use grit::rules::RuleEnforcement;
use serde_json::json;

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
author_email = ["^[^@]+@simonshine\\.dk$"]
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
