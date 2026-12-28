mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use anyhow::{Context as _, Result, anyhow, ensure};
use common::{
    Harness, authorize_context, grant_org_repo_admin, post_json, pre_receive, put_json, ref_command,
};
use grit::config_files::{self, CONFIG_REPO, DEFAULTS_FILE, ORG_FILE};
use grit::enroute::{CommitIdentity, ExpectedOld, FileChange, FileMode, GitBackend};
use serde_json::{Value, json};

fn write_tree(root: &Path, files: &[(&str, &str)]) -> Result<()> {
    for (relative, content) in files {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, content)?;
    }
    Ok(())
}

fn run_grit_validate(args: &[&str]) -> Result<std::process::Output> {
    Command::new(env!("CARGO_BIN_EXE_grit"))
        .arg("config")
        .arg("validate")
        .args(args)
        .output()
        .context("run grit config validate")
}

const VALID_ORG_FILES: &[(&str, &str)] = &[
    (
        ORG_FILE,
        "[org]\ndescription = \"Acme\"\n\n[[binding]]\nsubject = \"user:alice\"\naction = \"org:manage\"\n",
    ),
    (
        DEFAULTS_FILE,
        "[repo]\nvisibility = \"internal\"\ndefault_branch = \"main\"\n",
    ),
    (
        "repos/widget.toml",
        "[repo]\nstorage_key = \"repo-widget\"\nvisibility = \"public\"\n\n[[binding]]\nsubject = \"group:devs\"\naction = \"contents:write\"\nref_pattern = \"refs/heads/main\"\n",
    ),
    (
        "repos/_config.toml",
        "[repo]\nstorage_key = \"repo-config\"\nvisibility = \"private\"\n",
    ),
];

const VALID_RULES_FILE: &str = r#"
[[rule]]
name = "everything"
enforcement = "active"
default_branch = true
branch_patterns = ["release/*"]
tag_patterns = ["v*"]
exclude = ["refs/heads/release/next"]
block_force_push = true
restrict_creations = true
restrict_updates = true
restrict_deletions = true
branch_name_patterns = ["^main$", "^release/[0-9]+$"]

[rule.commit_metadata]
email = ["^.+@simonshine\\.dk$"]
message_subject = ["^(feat|fix): .+"]
"#;

const VALID_ROOT_FILES: &[(&str, &str)] = &[
    (
        "config.toml",
        "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n\n[site]\ntitle = \"grit\"\n",
    ),
    ("org-template.toml", "[org]\ndescription = \"\"\n"),
    (
        "repo-defaults.toml",
        "[repo]\nvisibility = \"internal\"\ndefault_branch = \"main\"\n",
    ),
    ("orgs.toml", "orgs = [\"acme\"]\n"),
];

#[test]
fn cli_validate_accepts_valid_org_and_root_trees() -> Result<()> {
    let org_dir = tempfile::tempdir()?;
    write_tree(org_dir.path(), VALID_ORG_FILES)?;
    let output = run_grit_validate(&[org_dir.path().to_str().unwrap_or(".")])?;
    ensure!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(
        stdout.contains("Configuration is valid (org)"),
        "stdout: {stdout}"
    );
    ensure!(stdout.contains("Stage 4 · Semantics"), "stdout: {stdout}");
    ensure!(output.stderr.is_empty());

    let root_dir = tempfile::tempdir()?;
    write_tree(root_dir.path(), VALID_ROOT_FILES)?;
    let output = run_grit_validate(&[
        root_dir.path().to_str().unwrap_or("."),
        "--kind",
        "root",
        "--format",
        "json",
    ])?;
    ensure!(output.status.success());
    let json: Value = serde_json::from_slice(&output.stdout)?;
    ensure!(json["kind"] == "root");
    ensure!(json["diagnostics"].as_array().is_some_and(Vec::is_empty));

    let output = run_grit_validate(&[root_dir.path().to_str().unwrap_or(".")])?;
    ensure!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(
        stdout.contains("Configuration is valid (root)"),
        "stdout: {stdout}"
    );
    Ok(())
}

#[test]
fn cli_validate_reports_invalid_config_exit_code_stderr_and_json() -> Result<()> {
    let dir = tempfile::tempdir()?;
    write_tree(
        dir.path(),
        &[
            (
                ORG_FILE,
                "[org]\ndescription = \"Acme\"\n\n[[binding]]\nsubject = \"user:alice\"\naction = \"contents:reed\"\n",
            ),
            (
                DEFAULTS_FILE,
                "[repo]\nvisibility = \"internal\"\ndefault_branch = \"main\"\n",
            ),
            (
                "repos/_config.toml",
                "[repo]\nstorage_key = \"repo-config\"\n",
            ),
            ("repos/widget.toml", "[repo]\nvisibility = \"world\"\n"),
        ],
    )?;
    let output = run_grit_validate(&[dir.path().to_str().unwrap_or(".")])?;
    ensure!(!output.status.success());
    ensure!(
        output.stdout.is_empty(),
        "stdout should be empty for human diagnostics"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(
        stderr.contains("Configuration validation failed (org)"),
        "stderr: {stderr}"
    );
    ensure!(stderr.contains("Stage 2 · TOML syntax"), "stderr: {stderr}");
    ensure!(
        stderr.contains("error[config::unknown-action]"),
        "stderr: {stderr}"
    );
    ensure!(stderr.contains("contents:read"), "stderr: {stderr}");
    ensure!(
        stderr.contains("error[config::invalid-visibility]"),
        "stderr: {stderr}"
    );
    ensure!(stderr.contains("--> org.toml:"), "stderr: {stderr}");
    ensure!(stderr.contains('^'), "stderr: {stderr}");

    let output = run_grit_validate(&[dir.path().to_str().unwrap_or("."), "--format", "json"])?;
    ensure!(!output.status.success());
    let json: Value = serde_json::from_slice(&output.stdout)?;
    ensure!(json["kind"] == "org");
    let diagnostics = json["diagnostics"]
        .as_array()
        .ok_or_else(|| anyhow!("diagnostics missing"))?;
    ensure!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic["code"] == "config::unknown-action")
    );
    ensure!(output.stderr.is_empty());

    let output = run_grit_validate(&[dir.path().to_str().unwrap_or("."), "--kind", "root"])?;
    ensure!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(stderr.contains("Configuration validation failed (root)"));
    ensure!(stderr.contains("config::missing-file"));
    Ok(())
}

#[test]
fn cli_validate_accepts_specific_file_and_reports_syntax_caret() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("widget.toml");
    std::fs::write(&file, "[repo]\nvisibility = \"public\"\n")?;
    // A bare file is treated as a repo file only when it sits under repos/;
    // pass repos/widget.toml explicitly to exercise specific-file detection.
    let repo_dir = tempfile::tempdir()?;
    write_tree(
        repo_dir.path(),
        &[(
            "repos/widget.toml",
            "[repo]\ndescription = \"unterminated\n",
        )],
    )?;
    let repo_file = repo_dir.path().join("repos/widget.toml");
    let output = run_grit_validate(&[repo_file.to_str().unwrap_or(".")])?;
    ensure!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(stderr.contains("Configuration validation failed (org)"));
    ensure!(stderr.contains("config::syntax"), "stderr: {stderr}");
    ensure!(stderr.contains("repos/widget.toml:2:"), "stderr: {stderr}");
    ensure!(stderr.contains('^'), "stderr: {stderr}");
    ensure!(stderr.contains("config::missing-file"), "stderr: {stderr}");

    let config_file = dir.path().join("config.toml");
    std::fs::write(
        &config_file,
        "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n",
    )?;
    let output = run_grit_validate(&[config_file.to_str().unwrap_or(".")])?;
    ensure!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(
        stderr.contains("Configuration validation failed (root)"),
        "stderr: {stderr}"
    );
    ensure!(stderr.contains("config::missing-file"), "stderr: {stderr}");
    Ok(())
}

#[tokio::test]
async fn hook_rejection_report_matches_cli_report() -> Result<()> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    grant_org_repo_admin(&harness.store, &org, "user:alice")?;
    harness.state.gitops.initialize(None).await?;
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let head = harness
        .backend
        .commits(&config_repo.storage_key)
        .last()
        .map(|commit| commit.id.clone())
        .ok_or_else(|| anyhow!("missing config head"))?;
    let latest = harness.backend.latest_files(&config_repo.storage_key);
    let invalid_org = "[org]\ndescription = \"Acme\"\n\n[[binding]]\nsubject = \"user:alice\"\naction = \"contents:reed\"\n";
    let new_files: BTreeMap<String, String> = latest
        .iter()
        .filter(|(path, _)| path.ends_with(".toml"))
        .map(|(path, content)| {
            let content = if path == ORG_FILE {
                invalid_org.to_string()
            } else {
                String::from_utf8(content.clone())?
            };
            Ok((path.clone(), content))
        })
        .collect::<Result<_>>()?;

    let tempdir = tempfile::tempdir()?;
    for (relative, content) in &new_files {
        let path = tempdir.path().join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, content)?;
    }
    let cli = run_grit_validate(&[tempdir.path().to_str().unwrap_or(".")])?;
    ensure!(!cli.status.success());
    let cli_report = String::from_utf8_lossy(&cli.stderr).trim_end().to_string();
    ensure!(
        cli_report.contains("error[config::unknown-action]"),
        "cli report: {cli_report}"
    );
    let engine_report = grit::config_validate::validate_config_files(
        grit::config_validate::ConfigKind::Org,
        &new_files,
    )
    .render_human();
    ensure_eq_reports(&cli_report, &engine_report)?;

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
            "Break org action",
            &author,
            vec![FileChange::Put {
                path: ORG_FILE.to_string(),
                content: invalid_org.as_bytes().to_vec(),
                mode: FileMode::Regular,
            }],
        )
        .await?;
    let context = authorize_context(
        &harness,
        "/acme/_config",
        Some("alice-owner"),
        grit::proto::enroute::hook::v1alpha1::Access::Write,
    )
    .await?;
    let refused = pre_receive(
        &harness,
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
    ensure_eq_reports(refused.judgements[0].reason.trim_end(), &cli_report)?;
    ensure!(refused.judgements[0].reason.contains("Stage 4 · Semantics"));
    ensure!(refused.judgements[0].reason.contains("contents:read"));

    // The same engine also validates direct API writes to `_config`.
    let files = config_files::validate_org_files(&new_files)
        .err()
        .unwrap_or_default();
    ensure!(files.contains("error[config::unknown-action]"));
    Ok(())
}

#[test]
fn cli_and_validate_org_files_accept_rules_with_all_fields_and_immutable_releases() -> Result<()> {
    let files = [
        VALID_ORG_FILES[0],
        (
            DEFAULTS_FILE,
            "[repo]\nvisibility = \"internal\"\ndefault_branch = \"main\"\nimmutable_releases = true\n",
        ),
        (
            "repos/widget.toml",
            "[repo]\nstorage_key = \"repo-widget\"\nvisibility = \"public\"\nimmutable_releases = false\n",
        ),
        (
            "repos/_config.toml",
            "[repo]\nstorage_key = \"repo-config\"\nvisibility = \"private\"\nimmutable_releases = true\n",
        ),
        ("rules/widget.toml", VALID_RULES_FILE),
    ];
    let dir = tempfile::tempdir()?;
    write_tree(dir.path(), &files)?;
    let output = run_grit_validate(&[dir.path().to_str().unwrap_or(".")])?;
    ensure!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(
        stdout.contains("Configuration is valid (org)"),
        "stdout: {stdout}"
    );
    ensure!(output.stderr.is_empty());

    let output = run_grit_validate(&[dir.path().to_str().unwrap_or("."), "--format", "json"])?;
    ensure!(output.status.success());
    let json: Value = serde_json::from_slice(&output.stdout)?;
    ensure!(json["kind"] == "org");
    ensure!(json["diagnostics"].as_array().is_some_and(Vec::is_empty));

    let map: BTreeMap<String, String> = files
        .iter()
        .map(|(path, content)| ((*path).to_string(), (*content).to_string()))
        .collect();
    let resolved = config_files::validate_org_files(&map).map_err(|error| anyhow!(error))?;
    let widget = resolved
        .repos
        .get("widget")
        .ok_or_else(|| anyhow!("widget repo missing"))?;
    ensure_eq_rules(&widget.rules)?;
    ensure!(!widget.immutable_releases);
    let config = resolved
        .repos
        .get(CONFIG_REPO)
        .ok_or_else(|| anyhow!("_config repo missing"))?;
    ensure!(config.immutable_releases);

    let root_dir = tempfile::tempdir()?;
    write_tree(
        root_dir.path(),
        &[
            VALID_ROOT_FILES[0],
            VALID_ROOT_FILES[1],
            (
                "repo-defaults.toml",
                "[repo]\nvisibility = \"internal\"\ndefault_branch = \"main\"\nimmutable_releases = true\n",
            ),
            VALID_ROOT_FILES[3],
        ],
    )?;
    let output = run_grit_validate(&[root_dir.path().to_str().unwrap_or(".")])?;
    ensure!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(
        stdout.contains("Configuration is valid (root)"),
        "stdout: {stdout}"
    );
    Ok(())
}

fn ensure_eq_rules(rules: &[grit::rules::RuleSpec]) -> Result<()> {
    ensure!(rules.len() == 1);
    let rule = &rules[0];
    ensure!(rule.name == "everything");
    ensure!(rule.is_active());
    ensure!(rule.default_branch);
    ensure!(rule.branch_patterns == ["release/*"]);
    ensure!(rule.tag_patterns == ["v*"]);
    ensure!(rule.exclude == ["refs/heads/release/next"]);
    ensure!(rule.block_force_push);
    ensure!(rule.restrict_creations);
    ensure!(rule.restrict_updates);
    ensure!(rule.restrict_deletions);
    ensure!(rule.branch_name_patterns == ["^main$", "^release/[0-9]+$"]);
    let metadata = rule
        .commit_metadata
        .as_ref()
        .ok_or_else(|| anyhow!("commit_metadata missing"))?;
    ensure!(metadata.email == ["^.+@simonshine\\.dk$"]);
    ensure!(metadata.message_subject == ["^(feat|fix): .+"]);
    Ok(())
}

#[test]
fn cli_and_validate_org_files_report_immutable_releases_wrong_type() -> Result<()> {
    let files = [
        VALID_ORG_FILES[0],
        (
            DEFAULTS_FILE,
            "[repo]\nvisibility = \"internal\"\ndefault_branch = \"main\"\nimmutable_releases = \"yes\"\n",
        ),
        VALID_ORG_FILES[2],
        VALID_ORG_FILES[3],
    ];
    let dir = tempfile::tempdir()?;
    write_tree(dir.path(), &files)?;
    let output = run_grit_validate(&[dir.path().to_str().unwrap_or("."), "--format", "json"])?;
    ensure!(!output.status.success());
    let json: Value = serde_json::from_slice(&output.stdout)?;
    let diagnostic = json["diagnostics"]
        .as_array()
        .ok_or_else(|| anyhow!("diagnostics missing"))?
        .iter()
        .find(|diagnostic| {
            diagnostic["code"] == "config::wrong-type"
                && diagnostic["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("immutable_releases"))
        })
        .ok_or_else(|| anyhow!("immutable_releases wrong-type diagnostic missing: {json}"))?;
    ensure!(diagnostic["stage"] == "schema");
    ensure!(
        diagnostic["message"]
            .as_str()
            .is_some_and(|message| message.contains("`repo.immutable_releases` must be a boolean"))
    );
    ensure!(
        diagnostic["help"]
            .as_str()
            .is_some_and(|help| help.contains("true") && help.contains("false"))
    );
    ensure!(diagnostic["location"]["file"] == DEFAULTS_FILE);

    let map: BTreeMap<String, String> = files
        .iter()
        .map(|(path, content)| ((*path).to_string(), (*content).to_string()))
        .collect();
    let error = config_files::validate_org_files(&map).expect_err("invalid immutable_releases");
    ensure!(error.contains("error[config::wrong-type]"));
    ensure!(error.contains("immutable_releases"));
    Ok(())
}

#[tokio::test]
async fn hook_rejection_for_invalid_rules_file_matches_cli_report() -> Result<()> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    grant_org_repo_admin(&harness.store, &org, "user:alice")?;
    harness.state.gitops.initialize(None).await?;
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let head = harness
        .backend
        .commits(&config_repo.storage_key)
        .last()
        .map(|commit| commit.id.clone())
        .ok_or_else(|| anyhow!("missing config head"))?;
    let latest = harness.backend.latest_files(&config_repo.storage_key);
    let invalid_rules = r#"
[[rule]]
name = "broken"
enforcement = "sometimes"
default_branch = true
branch_name_patterns = ["^main$", "(["]
block_force_push = true
"#;
    let mut new_files: BTreeMap<String, String> = latest
        .iter()
        .filter(|(path, _)| path.ends_with(".toml"))
        .map(|(path, content)| Ok((path.clone(), String::from_utf8(content.clone())?)))
        .collect::<Result<_>>()?;
    new_files.insert("rules/_config.toml".to_string(), invalid_rules.to_string());

    let tempdir = tempfile::tempdir()?;
    for (relative, content) in &new_files {
        let path = tempdir.path().join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, content)?;
    }
    let cli = run_grit_validate(&[tempdir.path().to_str().unwrap_or(".")])?;
    ensure!(!cli.status.success());
    let cli_report = String::from_utf8_lossy(&cli.stderr).trim_end().to_string();
    ensure!(
        cli_report.contains("error[config::invalid-enforcement]"),
        "cli report: {cli_report}"
    );
    ensure!(
        cli_report.contains("error[config::invalid-regex]"),
        "cli report: {cli_report}"
    );
    ensure!(
        cli_report.contains("allowed values: `active`, `disabled`"),
        "cli report: {cli_report}"
    );
    ensure!(
        cli_report.contains("Stage 4 · Semantics"),
        "cli report: {cli_report}"
    );
    let engine_report = grit::config_validate::validate_config_files(
        grit::config_validate::ConfigKind::Org,
        &new_files,
    )
    .render_human();
    ensure_eq_reports(&cli_report, &engine_report)?;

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
            "Add invalid rules file",
            &author,
            vec![FileChange::Put {
                path: "rules/_config.toml".to_string(),
                content: invalid_rules.as_bytes().to_vec(),
                mode: FileMode::Regular,
            }],
        )
        .await?;
    let context = authorize_context(
        &harness,
        "/acme/_config",
        Some("alice-owner"),
        grit::proto::enroute::hook::v1alpha1::Access::Write,
    )
    .await?;
    let refused = pre_receive(
        &harness,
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
    ensure_eq_reports(refused.judgements[0].reason.trim_end(), &cli_report)?;
    ensure!(
        refused.judgements[0]
            .reason
            .contains("error[config::invalid-enforcement]")
    );

    let files = config_files::validate_org_files(&new_files)
        .err()
        .unwrap_or_default();
    ensure!(files.contains("error[config::invalid-enforcement]"));
    ensure!(files.contains("error[config::invalid-regex]"));
    Ok(())
}

#[test]
fn cli_validate_accepts_action_policy_and_reports_invalid_policy() -> Result<()> {
    let root_dir = tempfile::tempdir()?;
    write_tree(
        root_dir.path(),
        &[
            (
                "config.toml",
                r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true

[site]
title = "grit"

[actions]
mode = "allowlist"
allow = ["acme/*", "actions/checkout"]
fast_forward = "advisory"

[[actions.fast_forward_override]]
action = "acme/actions/deploy"
policy = "strict"
"#,
            ),
            ("org-template.toml", "[org]\ndescription = \"\"\n"),
            (
                "repo-defaults.toml",
                "[repo]\nvisibility = \"internal\"\ndefault_branch = \"main\"\n\n[repo.actions]\nmode = \"all\"\n",
            ),
            ("orgs.toml", "orgs = [\"acme\"]\n"),
        ],
    )?;
    let output = run_grit_validate(&[root_dir.path().to_str().unwrap_or(".")])?;
    ensure!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let bad_dir = tempfile::tempdir()?;
    write_tree(
        bad_dir.path(),
        &[
            (
                "config.toml",
                "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n\n[actions]\nmode = \"allowlist\"\nallow = [\"acme/*\", \"acme//deploy\"]\n",
            ),
            ("org-template.toml", "[org]\ndescription = \"\"\n"),
            (
                "repo-defaults.toml",
                "[repo]\nvisibility = \"internal\"\ndefault_branch = \"main\"\n",
            ),
            ("orgs.toml", "orgs = [\"acme\"]\n"),
        ],
    )?;
    let output = run_grit_validate(&[bad_dir.path().to_str().unwrap_or("."), "--format", "json"])?;
    ensure!(!output.status.success());
    let json: Value = serde_json::from_slice(&output.stdout)?;
    ensure!(
        json["diagnostics"].as_array().is_some_and(|diagnostics| {
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic["code"] == "config::invalid-action-allow-entry")
        }),
        "{json}"
    );
    Ok(())
}

fn ensure_eq_reports(left: &str, right: &str) -> Result<()> {
    if left != right {
        anyhow::bail!("reports differ\n--- left ---\n{left}\n--- right ---\n{right}");
    }
    Ok(())
}

#[tokio::test]
async fn server_and_pre_receive_report_invalid_immutable_and_config_from_conflicts() -> Result<()> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    grant_org_repo_admin(&harness.store, &org, "user:alice")?;
    harness.state.gitops.initialize(None).await?;
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;
    ensure!(
        created.status == axum::http::StatusCode::CREATED,
        "{}",
        created.text()
    );
    let widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let head = harness
        .backend
        .commits(&config_repo.storage_key)
        .last()
        .map(|commit| commit.id.clone())
        .ok_or_else(|| anyhow!("missing config head"))?;
    let latest = harness.backend.latest_files(&config_repo.storage_key);
    let mut invalid_files: BTreeMap<String, String> = latest
        .iter()
        .filter(|(path, _)| path.ends_with(".toml"))
        .map(|(path, content)| Ok((path.clone(), String::from_utf8(content.clone())?)))
        .collect::<Result<_>>()?;
    let widget_path = config_files::repo_file_path("widget");
    let invalid_widget = format!(
        "[repo]\ndescription = \"\"\nstorage_key = \"{}\"\nvisibility = \"public\"\ndefault_branch = \"main\"\narchived = false\nimmutable_releases = \"yes\"\n",
        widget.storage_key
    );
    invalid_files.insert(widget_path.clone(), invalid_widget.clone());
    let child_conflict = r#"[[rule]]
name = "child-rule"
enforcement = "active"
default_branch = true
restrict_deletions = true
"#;
    let conflicting_child = "[repo]\nconfig_from = \"widget\"\nstorage_key = \"repo-child\"\nimmutable_releases = true\n";
    invalid_files.insert(
        config_files::repo_file_path("child"),
        conflicting_child.to_string(),
    );
    invalid_files.insert(
        config_files::rule_file_path("child"),
        child_conflict.to_string(),
    );
    let engine_report = grit::config_validate::validate_config_files(
        grit::config_validate::ConfigKind::Org,
        &invalid_files,
    )
    .render_human();
    ensure!(
        engine_report.contains("error[config::wrong-type]"),
        "engine report: {engine_report}"
    );
    ensure!(
        engine_report.contains("immutable_releases"),
        "engine report: {engine_report}"
    );
    ensure!(
        engine_report.contains("error[config::config-from-conflict]"),
        "engine report: {engine_report}"
    );
    ensure!(
        engine_report.contains("error[config::config-from-rules]"),
        "engine report: {engine_report}"
    );

    // The config API rejects the same wrong type with the progressive report.
    let api_invalid = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-owner"),
        &json!({
            "base_commit": head,
            "files": [{ "path": widget_path, "content": invalid_widget }],
        }),
    )
    .await?;
    ensure!(
        api_invalid.status == axum::http::StatusCode::BAD_REQUEST,
        "{}",
        api_invalid.text()
    );
    ensure!(
        api_invalid.text().contains("config::wrong-type"),
        "{}",
        api_invalid.text()
    );
    ensure!(
        api_invalid.text().contains("immutable_releases"),
        "{}",
        api_invalid.text()
    );

    // config_from conflicts for immutable_releases and rules are rejected by
    // the API before any commit is made.
    let api_conflict = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-owner"),
        &json!({
            "base_commit": head,
            "files": [
                {
                    "path": config_files::repo_file_path("child"),
                    "content": conflicting_child
                },
                {
                    "path": config_files::rule_file_path("child"),
                    "content": child_conflict
                }
            ],
        }),
    )
    .await?;
    ensure!(
        api_conflict.status == axum::http::StatusCode::BAD_REQUEST,
        "{}",
        api_conflict.text()
    );
    let conflict_text = api_conflict.text();
    ensure!(
        conflict_text.contains("config::config-from-conflict"),
        "{}",
        conflict_text
    );
    ensure!(
        conflict_text.contains("immutable_releases"),
        "{}",
        conflict_text
    );
    ensure!(
        conflict_text.contains("config::config-from-rules"),
        "{}",
        conflict_text
    );
    ensure!(
        conflict_text.contains("rules/child.toml"),
        "{}",
        conflict_text
    );

    // pre_receive validates the pushed tree with the same report.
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
            "Break immutable_releases type",
            &author,
            vec![
                FileChange::Put {
                    path: widget_path,
                    content: invalid_widget.as_bytes().to_vec(),
                    mode: FileMode::Regular,
                },
                FileChange::Put {
                    path: config_files::repo_file_path("child"),
                    content: conflicting_child.as_bytes().to_vec(),
                    mode: FileMode::Regular,
                },
                FileChange::Put {
                    path: config_files::rule_file_path("child"),
                    content: child_conflict.as_bytes().to_vec(),
                    mode: FileMode::Regular,
                },
            ],
        )
        .await?;
    let context = authorize_context(
        &harness,
        "/acme/_config",
        Some("alice-owner"),
        grit::proto::enroute::hook::v1alpha1::Access::Write,
    )
    .await?;
    let refused = pre_receive(
        &harness,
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
    ensure_eq_reports(
        refused.judgements[0].reason.trim_end(),
        engine_report.trim_end(),
    )?;
    ensure!(
        refused.judgements[0].reason.contains("config::wrong-type"),
        "{}",
        refused.judgements[0].reason
    );
    ensure!(
        refused.judgements[0]
            .reason
            .contains("config::config-from-conflict"),
        "{}",
        refused.judgements[0].reason
    );
    ensure!(
        refused.judgements[0]
            .reason
            .contains("config::config-from-rules"),
        "{}",
        refused.judgements[0].reason
    );
    Ok(())
}
