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

fn workflow_file_with_actions(yaml: &str, actions: &[(&str, &str)]) -> BTreeMap<String, Vec<u8>> {
    let mut files = workflow_file(yaml);
    for (path, content) in actions {
        files.insert((*path).to_string(), content.as_bytes().to_vec());
    }
    files
}

fn grant_ci_bindings(
    harness: &Harness,
    org: &grit::model::OrgRecord,
    repo: &grit::model::RepoRecord,
) -> Result<()> {
    for action in [
        Action::RunnerExec,
        Action::ContentsRead,
        Action::ContentsWrite,
        Action::ReleaseRead,
        Action::ReleaseWrite,
    ] {
        add_binding(&harness.store, org, Some(repo), "user:alice", action, None)?;
    }
    Ok(())
}

async fn dispatch_ci(harness: &Harness) -> Result<common::TestResponse> {
    post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/runs",
        Some("alice-owner"),
        &json!({}),
    )
    .await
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
async fn workflow_actions_resolve_vendored_builtins_and_custom_composites() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    grant_ci_bindings(&harness, &org, &repo)?;
    let workflow = r#"
name: Actions
on:
  workflow_dispatch:
permissions:
  contents: write
  release: write
jobs:
  build:
    runs-on: nixos
    steps:
      - uses: actions/checkout@v4
      - uses: actions/echo@v1
        with:
          message: hi
      - id: greet
        uses: acme/widget/greet@v1
        with:
          who: grit
      - run: echo done
"#;
    let greet = r#"
name: Greet
inputs:
  who:
    type: string
    required: true
outputs:
  greeting:
    type: string
    value: ${{ steps.say.outputs.greeting }}
permissions:
  contents: read
runs:
  using: composite
  steps:
    - id: say
      shell: sh
      run: echo hello
"#;
    seed_commit(
        &harness,
        &repo.storage_key,
        &"a".repeat(40),
        workflow_file_with_actions(workflow, &[("greet/action.yml", greet)]),
    );
    let dispatch = dispatch_ci(&harness).await?;
    assert_eq!(dispatch.status, StatusCode::CREATED, "{}", dispatch.text());
    let run_id = dispatch.json()?["run"]["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("missing run id"))?;
    let job = ci_store::list_run_jobs(&harness.store, run_id)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("missing job"))?;
    let contents_read = "grit:repo:acme/widget:contents:read?ref=refs/heads/main".to_string();
    assert!(
        job.capabilities
            .iter()
            .any(|cap| cap == "delegation:token:*:delegate"),
        "job capabilities: {:?}",
        job.capabilities
    );
    assert!(
        job.capabilities
            .iter()
            .any(|cap| cap.starts_with("grit:repo:acme/widget:contents:write")),
        "job capabilities: {:?}",
        job.capabilities
    );
    let spec = ci_store::get_job_spec(&harness.store, job.id)?
        .ok_or_else(|| anyhow!("missing job spec"))?;
    assert_eq!(spec.steps.len(), 4);
    assert_eq!(spec.steps[0].uses.as_deref(), Some("grit/checkout@v1"));
    assert_eq!(
        spec.steps[0].with.get("fetch-depth").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        spec.steps[0].with.get("path").map(String::as_str),
        Some(".")
    );
    assert_eq!(
        spec.steps[0].action_capabilities,
        vec![contents_read.clone()]
    );
    assert_eq!(spec.steps[1].uses.as_deref(), Some("grit/echo@v1"));
    assert_eq!(
        spec.steps[1].with.get("uppercase").map(String::as_str),
        Some("false")
    );
    assert!(spec.steps[1].action_capabilities.is_empty());
    assert_eq!(spec.steps[2].uses.as_deref(), Some("acme/widget/greet@v1"));
    assert_eq!(
        spec.steps[2].with.get("who").map(String::as_str),
        Some("grit")
    );
    assert_eq!(
        spec.steps[2].action_capabilities,
        vec![contents_read.clone()]
    );
    assert!(spec.steps[3].uses.is_none());

    let checkout = spec
        .actions
        .get("grit/checkout@v1")
        .expect("checkout action");
    assert!(checkout.manifest.is_builtin_checkout());
    assert_eq!(checkout.capabilities, vec![contents_read.clone()]);
    let echo = spec.actions.get("grit/echo@v1").expect("echo action");
    assert!(echo.manifest.composite_steps().is_some());
    assert!(echo.capabilities.is_empty());
    let greet_action = spec
        .actions
        .get("acme/widget/greet@v1")
        .expect("greet action");
    assert_eq!(
        greet_action.origin,
        grit::ci::actions::ActionOrigin::Repository
    );
    assert_eq!(greet_action.capabilities, vec![contents_read.clone()]);
    assert!(!spec.allow_privileged_actions);

    harness
        .verifier
        .insert("job-token-actions", job_identity(job.id, "job-jti-actions"));
    let claim = post_json(
        &harness.router,
        "/api/v1/runner/claim",
        Some("job-token-actions"),
        &serde_json::to_value(ClaimRequest {
            runner_id: "k8s-job-actions".to_string(),
            labels: Vec::new(),
            capacity: 1,
        })?,
    )
    .await?;
    assert_eq!(claim.status, StatusCode::OK, "{}", claim.text());
    let assignment = claim.json()?;
    let claimed = &assignment["job"];
    assert_eq!(claimed["job_id"], job.id);
    assert_eq!(claimed["allow_privileged_actions"], false);
    assert!(
        claimed["capabilities"]
            .as_array()
            .is_some_and(|caps| caps.iter().any(|cap| cap == "delegation:token:*:delegate")),
        "assignment capabilities: {}",
        claimed["capabilities"]
    );
    assert!(claimed["actions"].get("grit/checkout@v1").is_some());
    assert!(claimed["actions"].get("grit/echo@v1").is_some());
    assert!(claimed["actions"].get("acme/widget/greet@v1").is_some());
    assert_eq!(
        claimed["steps"][2]["action_capabilities"],
        json!([contents_read])
    );
    Ok(())
}

#[tokio::test]
async fn unknown_privileged_and_mistyped_actions_fail_before_runner_execution() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    grant_ci_bindings(&harness, &org, &repo)?;
    let base_workflow = |step: &str| {
        format!(
            "name: Actions\non:\n  workflow_dispatch:\njobs:\n  build:\n    runs-on: nixos\n    steps:\n      - {step}\n"
        )
    };
    let greet = r#"
name: Greet
inputs:
  who:
    type: string
    required: true
  retries:
    type: number
    default: 1
runs:
  using: composite
  steps:
    - run: echo hi
"#;
    let root_action = r#"
name: Root
privileged: true
runs:
  using: composite
  steps:
    - run: echo root
"#;
    let cases = [
        (
            "uses: acme/widget/missing@v1",
            vec![("greet/action.yml", greet)],
            "unknown action",
        ),
        (
            "uses: acme/widget/greet@v1",
            vec![("greet/action.yml", greet)],
            "requires input `who`",
        ),
        (
            "uses: acme/widget/greet@v1\n        with:\n          who: grit\n          bogus: x",
            vec![("greet/action.yml", greet)],
            "does not accept input `bogus`",
        ),
        (
            "uses: acme/widget/greet@v1\n        with:\n          who: grit\n          retries: many",
            vec![("greet/action.yml", greet)],
            "not a valid number",
        ),
        (
            "uses: acme/widget/root@v1",
            vec![("root/action.yml", root_action)],
            "privileged",
        ),
    ];
    for (index, (step, actions, needle)) in cases.into_iter().enumerate() {
        // Use distinct commits and workflow selections, but each seed replaces
        // the repository files used by dispatch.
        seed_commit(
            &harness,
            &repo.storage_key,
            &format!("{:040x}", index + 1),
            workflow_file_with_actions(&base_workflow(step), &actions),
        );
        let dispatch = dispatch_ci(&harness).await?;
        assert_eq!(
            dispatch.status,
            StatusCode::BAD_REQUEST,
            "case {index} unexpected response: {}",
            dispatch.text()
        );
        let text = dispatch.text();
        assert!(
            text.contains(needle),
            "case {index}: expected `{needle}` in `{text}`"
        );
    }
    let runs = ci_store::list_runs(
        &harness.store,
        repo.id,
        &ci_store::RunFilters {
            limit: Some(10),
            ..Default::default()
        },
    )?;
    assert!(
        runs.is_empty(),
        "no run should be created for rejected actions"
    );

    // Explicit opt-in allows a privileged action to resolve.
    seed_commit(
        &harness,
        &repo.storage_key,
        &"f".repeat(40),
        workflow_file_with_actions(
            &base_workflow("uses: acme/widget/root@v1"),
            &[("root/action.yml", root_action)],
        ),
    );
    let files = grit::ci::read_action_files(&harness.state, &repo, &"f".repeat(40))
        .await
        .map_err(anyhow::Error::msg)?;
    let discovered = grit::ci::discover_workflows(
        &BTreeMap::from([(
            ".grit/workflows/ci.yml".to_string(),
            base_workflow("uses: acme/widget/root@v1"),
        )]),
        grit::config_files::WorkflowSource::Grit,
    );
    let discovered = discovered.into_iter().next().unwrap().unwrap();
    let run = grit::ci::create_run_for_workflow_with_actions(
        &harness.state,
        &repo,
        &alice_identity(),
        &discovered,
        "workflow_dispatch",
        "refs/heads/main",
        &"f".repeat(40),
        None,
        &files,
        grit::ci::ActionResolutionPolicy {
            allow_privileged_actions: true,
        },
    )
    .map_err(anyhow::Error::msg)?;
    let job = ci_store::list_run_jobs(&harness.store, run.id)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("missing privileged job"))?;
    let spec = ci_store::get_job_spec(&harness.store, job.id)?
        .ok_or_else(|| anyhow!("missing privileged spec"))?;
    assert!(spec.allow_privileged_actions);
    assert!(
        spec.actions
            .get("acme/widget/root@v1")
            .is_some_and(|action| action.manifest.privileged)
    );
    Ok(())
}

fn alice_identity() -> Identity {
    let mut identity = Identity::anonymous();
    identity.anonymous = false;
    identity.subject = "user:alice".to_string();
    identity.name = Some("Alice".to_string());
    identity.email = Some("alice@example.test".to_string());
    identity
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
