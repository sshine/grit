mod common;

use std::collections::BTreeMap;

use anyhow::{Result, anyhow};
use axum::http::StatusCode;
use common::{
    FAR_FUTURE, Harness, StoredCommit, add_binding, authorize_context, get, make_simple_repo,
    post_json, ref_command, repo_key,
};
use grit::ci::protocol::{ClaimRequest, JobReport, JobStatus, LogStream, ReportEvent, StepStatus};
use grit::ci::store as ci_store;
use grit::model::{Action, Identity, VisibilityPreset};
use grit::proto::enroute::hook::v1alpha1 as hook;
use serde_json::{Value, json};

fn workflow_file(yaml: &str) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    files.insert(
        ".grit/workflows/ci.yml".to_string(),
        yaml.as_bytes().to_vec(),
    );
    files
}

fn seed_commit(harness: &Harness, repo_key: &str, commit: &str, files: BTreeMap<String, Vec<u8>>) {
    harness.backend.set_repo_commits(
        repo_key,
        vec![StoredCommit {
            id: commit.to_string(),
            parent: None,
            message: "Initial commit".to_string(),
            author: grit::enroute::CommitIdentity {
                name: "Alice".to_string(),
                email: "alice@example.test".to_string(),
            },
            files,
            modes: BTreeMap::new(),
        }],
    );
}

fn job_identity(job_id: i64, jti: &str) -> Identity {
    let mut identity = Identity::anonymous();
    identity.anonymous = false;
    identity.subject = format!("job:{job_id}");
    identity.issuer = "https://whittle.test".to_string();
    identity.scopes = vec![
        "cap:grit:repo:acme/widget:contents:read".to_string(),
        "cap:delegation:token:*:delegate".to_string(),
    ];
    identity.jti = Some(jti.to_string());
    identity.expires_at = Some(FAR_FUTURE);
    identity
}

const SIMPLE_WORKFLOW: &str = r#"
name: CI
on:
  workflow_dispatch:
jobs:
  build:
    runs-on: nixos
    steps:
      - name: Print greeting
        run: echo hello
"#;

#[tokio::test]
async fn manual_dispatch_creates_run_and_runner_reports_logs_and_success() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::RunnerExec,
        None,
    )?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::ContentsRead,
        None,
    )?;
    seed_commit(
        &harness,
        &repo.storage_key,
        &"a".repeat(40),
        workflow_file(SIMPLE_WORKFLOW),
    );
    let no_ci_page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(no_ci_page.status, StatusCode::OK);
    let no_ci_html = no_ci_page.text();
    assert!(!no_ci_html.contains("commit-ci"), "{no_ci_html}");
    assert!(
        no_ci_html.contains("Actions <span class=\"counter\">1</span>"),
        "{no_ci_html}"
    );
    assert_eq!(harness.store.repo_workflow_count(repo.id)?, Some(1));

    let dispatch = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/runs",
        Some("alice-owner"),
        &json!({}),
    )
    .await?;
    assert_eq!(dispatch.status, StatusCode::CREATED, "{}", dispatch.text());
    let body = dispatch.json()?;
    let run = &body["run"];
    let run_id = run["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("missing run id"))?;
    assert_eq!(run["workflow_name"], "CI");
    assert_eq!(run["event"], "workflow_dispatch");
    assert_eq!(run["status"], "queued");
    assert_eq!(run["ref_short"], "main");

    let jobs = ci_store::list_run_jobs(&harness.store, run_id)?;
    assert_eq!(jobs.len(), 1);
    let job = &jobs[0];
    assert_eq!(job.job_key, "build");
    assert_eq!(job.runs_on, vec!["nixos".to_string()]);
    assert!(
        job.capabilities
            .iter()
            .any(|cap| cap == "grit:repo:acme/widget:contents:read?ref=refs/heads/main"),
        "unexpected capabilities: {:?}",
        job.capabilities
    );
    assert!(
        job.capabilities
            .iter()
            .any(|cap| cap == "delegation:token:*:delegate")
    );

    // The daemon can see and claim it.
    let launchable = ci_store::launchable_jobs(&harness.store)?;
    assert_eq!(launchable.len(), 1);
    assert_eq!(launchable[0].job_id, job.id);
    assert_eq!(launchable[0].org, "acme");
    assert_eq!(launchable[0].repo, "widget");

    let queued_ci_page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(queued_ci_page.status, StatusCode::OK);
    let queued_ci_html = queued_ci_page.text();
    assert!(
        queued_ci_html.contains(&format!("/actions/runs/{run_id}")),
        "{queued_ci_html}"
    );
    assert!(
        queued_ci_html.contains("ci-status-queued"),
        "{queued_ci_html}"
    );

    // Simulate a runner holding a Whittle job token for this job.
    let jti = "job-jti-1";
    harness
        .verifier
        .insert("job-token-1", job_identity(job.id, jti));
    let claim = post_json(
        &harness.router,
        "/api/v1/runner/claim",
        Some("job-token-1"),
        &serde_json::to_value(ClaimRequest {
            runner_id: "k8s-job-1".to_string(),
            labels: Vec::new(),
            capacity: 1,
        })?,
    )
    .await?;
    assert_eq!(claim.status, StatusCode::OK, "{}", claim.text());
    let claim_body = claim.json()?;
    let assignment = &claim_body["job"];
    assert_eq!(assignment["job_id"], job.id);
    assert_eq!(assignment["org"], "acme");
    assert_eq!(assignment["repo"], "widget");
    assert_eq!(assignment["git_url"], "http://grit.test/acme/widget.git");
    assert_eq!(assignment["steps"].as_array().map(Vec::len), Some(1));
    assert_eq!(assignment["env"], json!({}));

    let status = get(
        &harness.router,
        "/api/v1/runner/status",
        Some("job-token-1"),
    )
    .await?;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.json()?["cancel"], false);

    let events = [
        ReportEvent::JobStarted { started_at: 1 },
        ReportEvent::StepStarted {
            index: 0,
            started_at: 2,
        },
        ReportEvent::Log {
            index: Some(0),
            stream: LogStream::Stdout,
            line: "hello".to_string(),
            ts: 3,
        },
        ReportEvent::StepFinished {
            index: 0,
            status: StepStatus::Success,
            exit_code: Some(0),
            finished_at: 4,
        },
        ReportEvent::JobFinished {
            status: JobStatus::Success,
            exit_code: Some(0),
            finished_at: 5,
        },
    ];
    for event in events {
        let report = post_json(
            &harness.router,
            "/api/v1/runner/report",
            Some("job-token-1"),
            &serde_json::to_value(JobReport {
                job_id: job.id,
                runner_id: "k8s-job-1".to_string(),
                event,
            })?,
        )
        .await?;
        assert_eq!(report.status, StatusCode::OK, "{}", report.text());
    }

    let detail = get(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/runs/{run_id}"),
        None,
    )
    .await?;
    assert_eq!(detail.status, StatusCode::OK);
    let detail = detail.json()?;
    assert_eq!(detail["run"]["status"], "success");
    assert_eq!(detail["jobs"][0]["job"]["status"], "success");
    assert_eq!(detail["jobs"][0]["steps"][0]["status"], "success");

    let logs = get(
        &harness.router,
        &format!(
            "/api/v1/orgs/acme/repos/widget/runs/{run_id}/jobs/{}/logs",
            job.id
        ),
        None,
    )
    .await?;
    assert_eq!(logs.status, StatusCode::OK);
    assert_eq!(logs.json()?["logs"][0]["line"], "hello");

    let actions_page = get(&harness.router, "/r/acme/widget/actions", None).await?;
    assert_eq!(actions_page.status, StatusCode::OK);
    let actions_html = actions_page.text();
    assert!(actions_html.contains("All workflows"), "{actions_html}");
    assert!(actions_html.contains("CI"), "{actions_html}");
    assert!(actions_html.contains("/actions/runs/"), "{actions_html}");
    let run_page = get(
        &harness.router,
        &format!("/r/acme/widget/actions/runs/{run_id}"),
        None,
    )
    .await?;
    assert_eq!(run_page.status, StatusCode::OK);
    let run_html = run_page.text();
    assert!(run_html.contains("Print greeting"), "{run_html}");
    assert!(run_html.contains("hello"), "{run_html}");

    let success_ci_page = get(&harness.router, "/r/acme/widget", None).await?;
    let success_ci_html = success_ci_page.text();
    assert!(
        success_ci_html.contains("ci-status-success"),
        "{success_ci_html}"
    );
    assert!(
        success_ci_html.contains(&format!("/actions/runs/{run_id}")),
        "{success_ci_html}"
    );

    assert!(ci_store::launchable_jobs(&harness.store)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn push_hook_triggers_matching_workflow_run() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    for action in [Action::ContentsRead, Action::ContentsWrite] {
        add_binding(&harness.store, &org, Some(&repo), "user:bob", action, None)?;
    }
    let commit = "f".repeat(40);
    let yaml = r#"
name: Push CI
on:
  push:
    branches: [main]
jobs:
  build:
    runs-on: nixos
    steps:
      - run: echo pushed
"#;
    seed_commit(&harness, &repo.storage_key, &commit, workflow_file(yaml));
    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("bob-write"),
        hook::Access::Write,
    )
    .await?;
    let request = hook::HookRequest {
        call: Some(hook::hook_request::Call::PostReceive(
            hook::PostReceiveRequest {
                repo: Some(repo_key(&repo.storage_key)),
                actor: "bob".to_string(),
                commands: vec![ref_command("refs/heads/main", None, Some(&commit), false)],
                context,
                push_options: Vec::new(),
            },
        )),
    };
    let outcome = harness.call_hook(&request).await?;
    let messages = match outcome.response.answer {
        Some(hook::hook_response::Answer::PostReceive(response)) => response.messages,
        other => return Err(anyhow!("unexpected post_receive answer: {other:?}")),
    };
    assert!(
        messages
            .iter()
            .any(|message| message.contains("started Push CI run #1")),
        "messages: {messages:?}"
    );
    let runs = ci_store::list_runs(
        &harness.store,
        repo.id,
        &ci_store::RunFilters {
            limit: Some(10),
            ..Default::default()
        },
    )?;
    assert_eq!(harness.store.repo_workflow_count(repo.id)?, Some(1));
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].workflow_name, "Push CI");
    assert_eq!(runs[0].event, "push");
    assert_eq!(runs[0].ref_short, "main");
    assert_eq!(runs[0].commit_sha, commit);
    let jobs = ci_store::list_run_jobs(&harness.store, runs[0].id)?;
    assert_eq!(jobs.len(), 1);
    assert!(
        jobs[0]
            .capabilities
            .iter()
            .any(|cap| cap == "grit:repo:acme/widget:contents:read?ref=refs/heads/main"),
        "capabilities: {:?}",
        jobs[0].capabilities
    );
    Ok(())
}

#[tokio::test]
async fn dispatch_requires_runner_exec_and_read_does_not_suffice() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    seed_commit(
        &harness,
        &repo.storage_key,
        &"b".repeat(40),
        workflow_file(SIMPLE_WORKFLOW),
    );
    let uri = "/api/v1/orgs/acme/repos/widget/runs";

    let anonymous = post_json(&harness.router, uri, None, &json!({})).await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    // alice-read has repo:read scope but no runner:exec binding.
    let denied = post_json(&harness.router, uri, Some("alice-read"), &json!({})).await?;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);

    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::RunnerExec,
        None,
    )?;
    let allowed = post_json(&harness.router, uri, Some("alice-owner"), &json!({})).await?;
    assert_eq!(allowed.status, StatusCode::CREATED, "{}", allowed.text());

    // Public read still sees the run list.
    let list = get(&harness.router, uri, None).await?;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json()?["runs"].as_array().map(Vec::len), Some(1));
    Ok(())
}

#[tokio::test]
async fn explicit_permissions_add_write_and_cross_repo_capabilities() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let other = harness.store.create_repo(
        &org,
        "shared",
        "repo-acme-shared",
        "refs/heads/main",
        &VisibilityPreset::Public,
    )?;
    for action in [
        Action::RunnerExec,
        Action::ContentsRead,
        Action::ContentsWrite,
    ] {
        add_binding(
            &harness.store,
            &org,
            Some(&repo),
            "user:alice",
            action,
            None,
        )?;
    }
    add_binding(
        &harness.store,
        &org,
        Some(&other),
        "user:alice",
        Action::ContentsRead,
        None,
    )?;
    let yaml = r#"
name: Release
on:
  workflow_dispatch:
permissions:
  contents: write
  capabilities:
    - repo:acme/shared:contents:read@refs/heads/main
jobs:
  build:
    runs-on: nixos
    steps:
      - run: echo publish
"#;
    seed_commit(
        &harness,
        &repo.storage_key,
        &"c".repeat(40),
        workflow_file(yaml),
    );
    let dispatch = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/runs",
        Some("alice-owner"),
        &json!({}),
    )
    .await?;
    assert_eq!(dispatch.status, StatusCode::CREATED, "{}", dispatch.text());
    let run_id = dispatch.json()?["run"]["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("missing run id"))?;
    let job = ci_store::list_run_jobs(&harness.store, run_id)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("missing job"))?;
    assert!(
        job.capabilities
            .iter()
            .any(|cap| { cap.starts_with("grit:repo:acme/widget:contents:write") })
    );
    assert!(
        job.capabilities
            .contains(&"grit:repo:acme/shared:contents:read?ref=refs/heads/main".to_string())
    );
    Ok(())
}

#[tokio::test]
async fn cancel_marks_run_cancelled_and_blocks_claims() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::RunnerExec,
        None,
    )?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::ContentsRead,
        None,
    )?;
    seed_commit(
        &harness,
        &repo.storage_key,
        &"d".repeat(40),
        workflow_file(SIMPLE_WORKFLOW),
    );
    let dispatch = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/runs",
        Some("alice-owner"),
        &json!({}),
    )
    .await?;
    let run_id = dispatch.json()?["run"]["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("missing run id"))?;
    let job = ci_store::list_run_jobs(&harness.store, run_id)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("missing job"))?;
    harness
        .verifier
        .insert("job-token-cancel", job_identity(job.id, "jti-cancel"));

    let queued_page = get(&harness.router, "/r/acme/widget", None).await?;
    assert!(queued_page.text().contains("ci-status-queued"));

    let cancel = post_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/runs/{run_id}/cancel"),
        Some("alice-owner"),
        &json!({}),
    )
    .await?;
    assert_eq!(cancel.status, StatusCode::OK, "{}", cancel.text());
    assert_eq!(cancel.json()?["run"]["status"], "cancelled");

    // A cancelled run has no eligible CI status, so the repo front page
    // renders no checkbox.
    let cancelled_page = get(&harness.router, "/r/acme/widget", None).await?;
    assert!(
        !cancelled_page.text().contains("commit-ci"),
        "{}",
        cancelled_page.text()
    );

    let claim = post_json(
        &harness.router,
        "/api/v1/runner/claim",
        Some("job-token-cancel"),
        &json!({"runner_id": "r", "labels": [], "capacity": 1}),
    )
    .await?;
    assert_eq!(claim.status, StatusCode::CONFLICT);
    Ok(())
}

#[tokio::test]
async fn rerun_creates_new_run_at_same_commit() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    for action in [Action::RunnerExec, Action::ContentsRead] {
        add_binding(
            &harness.store,
            &org,
            Some(&repo),
            "user:alice",
            action,
            None,
        )?;
    }
    seed_commit(
        &harness,
        &repo.storage_key,
        &"e".repeat(40),
        workflow_file(SIMPLE_WORKFLOW),
    );
    let first = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/runs",
        Some("alice-owner"),
        &json!({}),
    )
    .await?;
    let run_id = first.json()?["run"]["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("missing run id"))?;
    let rerun = post_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/runs/{run_id}/rerun"),
        Some("alice-owner"),
        &Value::Null,
    )
    .await?;
    assert_eq!(rerun.status, StatusCode::CREATED, "{}", rerun.text());
    let new_run = &rerun.json()?["run"];
    assert!(new_run["id"].as_i64().unwrap_or(0) > run_id);
    assert_eq!(new_run["run_number"], 2);
    assert_eq!(new_run["commit_sha"], "e".repeat(40));
    assert_eq!(new_run["event"], "workflow_dispatch");
    Ok(())
}
