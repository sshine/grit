mod common;

use std::collections::BTreeMap;

use anyhow::{Result, anyhow};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{
    FAR_FUTURE, Harness, StoredCommit, add_binding, authorize_context, form_body, get,
    make_simple_repo, post_form, post_json, ref_command, repo_key,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt as _;

use async_trait::async_trait;
use grit::ci::local::{
    CommandEvent, CommandOutcome, CommandRunner, CommandSpec, HttpRunnerApi, LocalRunnerConfig,
    StaticTokenProvider, register_runner, run_poll_loop,
};
use grit::ci::protocol::{
    ClaimRequest, JobReport, JobStatus, LogStream, ReportEvent, RunnerRegistration, StepStatus,
};
use grit::ci::store as ci_store;
use grit::config_files::RunnerDefinition;
use grit::model::{Action, Identity, VisibilityPreset};
use grit::proto::enroute::hook::v1alpha1 as hook;
use serde_json::{Value, json};
use tokio::sync::mpsc;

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

async fn send_raw(
    harness: &Harness,
    method: Method,
    uri: &str,
    token: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Result<common::TestResponse> {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body))?;
    let response = harness.router.clone().oneshot(request).await?;
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok(common::TestResponse {
        status,
        headers,
        body,
    })
}

#[tokio::test]
async fn builtin_action_docs_pages_render_and_actions_org_is_reserved() -> Result<()> {
    let harness = Harness::new()?;
    let (org, _repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    add_binding(
        &harness.store,
        &org,
        None,
        "user:alice",
        Action::OrgManage,
        None,
    )?;

    let index = get(&harness.router, "/actions", None).await?;
    assert_eq!(index.status, StatusCode::OK);
    let index_html = index.text();
    assert!(index_html.contains("built-in CI actions"), "{index_html}");
    assert!(index_html.contains("actions/checkout@..."), "{index_html}");
    assert!(index_html.contains("actions/gh-release"), "{index_html}");

    let checkout = get(&harness.router, "/actions/checkout", None).await?;
    assert_eq!(checkout.status, StatusCode::OK);
    let checkout_html = checkout.text();
    assert!(checkout_html.contains("<h1"), "{checkout_html}");
    assert!(checkout_html.contains("Checkout"), "{checkout_html}");
    assert!(
        checkout_html.contains("actions/checkout@v4"),
        "{checkout_html}"
    );
    assert!(
        checkout_html.contains("Upgraded only with Grit deployments"),
        "{checkout_html}"
    );

    let missing = get(&harness.router, "/actions/not-an-action", None).await?;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let create_api = post_json(
        &harness.router,
        "/api/v1/orgs",
        Some("alice-owner"),
        &json!({ "name": "actions" }),
    )
    .await?;
    assert_eq!(create_api.status, StatusCode::BAD_REQUEST);
    assert!(
        create_api
            .text()
            .contains("reserved `actions` organisation")
    );

    let create_form = post_form(
        &harness.router,
        "/new/org",
        Some("alice-owner"),
        &form_body(&[
            ("name", "actions"),
            ("description", "Nope"),
            ("visibility", "public"),
            ("default_branch", "main"),
        ]),
    )
    .await?;
    assert_eq!(create_form.status, StatusCode::BAD_REQUEST);
    assert!(
        create_form
            .text()
            .contains("reserved `actions` organisation")
    );
    assert!(harness.store.find_org("actions")?.is_none());
    Ok(())
}

#[tokio::test]
async fn artifacts_can_be_uploaded_listed_downloaded_and_overwritten_by_a_job_token() -> Result<()>
{
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    grant_ci_bindings(&harness, &org, &repo)?;
    seed_commit(
        &harness,
        &repo.storage_key,
        &"e".repeat(40),
        workflow_file(SIMPLE_WORKFLOW),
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
    harness
        .verifier
        .insert("job-token-artifact", job_identity(job.id, "jti-artifact"));

    let uploaded = send_raw(
        &harness,
        Method::PUT,
        "/api/v1/runner/artifacts/archive?name=dist",
        "job-token-artifact",
        "application/octet-stream",
        b"artifact-bytes".to_vec(),
    )
    .await?;
    assert_eq!(uploaded.status, StatusCode::CREATED, "{}", uploaded.text());
    let uploaded = uploaded.json()?;
    assert_eq!(uploaded["name"], "dist");
    assert_eq!(uploaded["run_id"], run_id);
    assert_eq!(uploaded["size"], 14);

    let listed = get(
        &harness.router,
        "/api/v1/runner/artifacts",
        Some("job-token-artifact"),
    )
    .await?;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    assert_eq!(listed.json()?["artifacts"][0]["name"], "dist");

    let downloaded = get(
        &harness.router,
        "/api/v1/runner/artifacts/archive?name=dist",
        Some("job-token-artifact"),
    )
    .await?;
    assert_eq!(downloaded.status, StatusCode::OK, "{}", downloaded.text());
    assert_eq!(downloaded.body.as_ref(), b"artifact-bytes");
    assert_eq!(
        downloaded.header("x-grit-artifact-sha256"),
        Some(grit::cache::sha256_hex(b"artifact-bytes").as_str())
    );

    let conflict = send_raw(
        &harness,
        Method::PUT,
        "/api/v1/runner/artifacts/archive?name=dist",
        "job-token-artifact",
        "application/octet-stream",
        b"replacement".to_vec(),
    )
    .await?;
    assert_eq!(conflict.status, StatusCode::CONFLICT);

    let replaced = send_raw(
        &harness,
        Method::PUT,
        "/api/v1/runner/artifacts/archive?name=dist&overwrite=true",
        "job-token-artifact",
        "application/octet-stream",
        b"replacement".to_vec(),
    )
    .await?;
    assert_eq!(replaced.status, StatusCode::CREATED, "{}", replaced.text());
    let downloaded = get(
        &harness.router,
        "/api/v1/runner/artifacts/archive?name=dist",
        Some("job-token-artifact"),
    )
    .await?;
    assert_eq!(downloaded.body.as_ref(), b"replacement");
    Ok(())
}

#[tokio::test]
async fn release_action_creates_updates_and_uploads_assets_with_release_scope() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    grant_ci_bindings(&harness, &org, &repo)?;
    let mut identity = Identity::anonymous();
    identity.anonymous = false;
    identity.subject = "job:1".to_string();
    identity.issuer = "https://whittle.test".to_string();
    identity.scopes = vec![
        "cap:grit:repo:acme/widget:release:read?ref=refs/tags/v1.0.0".to_string(),
        "cap:grit:repo:acme/widget:release:write?ref=refs/tags/v1.0.0".to_string(),
    ];
    identity.jti = Some("jti-release".to_string());
    identity.expires_at = Some(FAR_FUTURE);
    harness.verifier.insert("job-token-release", identity);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = harness.router.clone();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://{addr}");
    let workspace = tempfile::tempdir()?;
    std::fs::create_dir_all(workspace.path().join("dist"))?;
    std::fs::write(workspace.path().join("dist/app.tar"), b"release-binary")?;
    let inputs = BTreeMap::from([
        ("tag".to_string(), "v1.0.0".to_string()),
        ("name".to_string(), "Version 1".to_string()),
        ("body".to_string(), "Release notes".to_string()),
        ("files".to_string(), "dist/*.tar".to_string()),
        ("overwrite-files".to_string(), "true".to_string()),
    ]);
    let outcome = grit::ci::run_release(
        &base,
        "job-token-release",
        "acme",
        "widget",
        workspace.path(),
        &inputs,
        Some("v1.0.0"),
    )
    .await
    .map_err(|error| anyhow!(error))?;
    assert_eq!(outcome.outputs["tag"], "v1.0.0");
    assert_eq!(outcome.outputs["tag_name"], "v1.0.0");
    assert_eq!(outcome.outputs["url"], "/r/acme/widget/releases/v1.0.0");
    assert_eq!(outcome.outputs["assets"], "app.tar");
    assert!(outcome.outputs["id"].parse::<i64>().is_ok());

    let release = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/releases/tags/v1.0.0",
        None,
    )
    .await?;
    assert_eq!(release.status, StatusCode::OK, "{}", release.text());
    let release = release.json()?;
    assert_eq!(release["title"], "Version 1");
    assert_eq!(release["body"], "Release notes");
    assert_eq!(release["assets"][0]["name"], "app.tar");
    assert_eq!(release["assets"][0]["size"], 14);

    // Re-running updates the existing release and replaces the asset.
    std::fs::write(workspace.path().join("dist/app.tar"), b"new-release-binary")?;
    let inputs = inputs
        .into_iter()
        .chain([("body".to_string(), "Updated notes".to_string())])
        .collect();
    let outcome = grit::ci::run_release(
        &base,
        "job-token-release",
        "acme",
        "widget",
        workspace.path(),
        &inputs,
        None,
    )
    .await
    .map_err(|error| anyhow!(error))?;
    assert_eq!(outcome.outputs["body"], "Updated notes");
    let release = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/releases/tags/v1.0.0",
        None,
    )
    .await?;
    let release = release.json()?;
    assert_eq!(release["body"], "Updated notes");
    assert_eq!(release["assets"].as_array().map(Vec::len), Some(1));
    assert_eq!(release["assets"][0]["size"], 18);

    // The softprops-inspired action accepts append_body and underscore inputs.
    let gh_inputs = BTreeMap::from([
        ("tag_name".to_string(), "v1.0.0".to_string()),
        ("body".to_string(), "More notes".to_string()),
        ("append_body".to_string(), "true".to_string()),
        ("make_latest".to_string(), "true".to_string()),
    ]);
    let outcome = grit::ci::run_release(
        &base,
        "job-token-release",
        "acme",
        "widget",
        workspace.path(),
        &gh_inputs,
        None,
    )
    .await
    .map_err(|error| anyhow!(error))?;
    assert_eq!(outcome.outputs["body"], "Updated notes\n\nMore notes");
    assert_eq!(outcome.outputs["tag_name"], "v1.0.0");
    server.abort();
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

fn local_runner_definition() -> RunnerDefinition {
    RunnerDefinition {
        name: "nixos".to_string(),
        labels: vec!["nixos".to_string()],
        image: "cr.example/runners/nixos:latest".to_string(),
        pull_policy: "Always".to_string(),
        privileged: true,
        cpu_limit: "2".to_string(),
        memory_limit: "1Gi".to_string(),
        timeout_seconds: 600,
        env: vec![grit::config_files::RunnerEnv {
            name: "CARGO_BUILD_JOBS".to_string(),
            value: "2".to_string(),
        }],
        ..RunnerDefinition::default()
    }
}

fn set_runner_definitions(harness: &Harness) -> Result<()> {
    harness.store.set_setting_string(
        "runner_definitions",
        &serde_json::to_string(&vec![local_runner_definition()])?,
    )?;
    Ok(())
}

async fn dispatch_ci_run(harness: &Harness) -> Result<i64> {
    let dispatch = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/runs",
        Some("alice-owner"),
        &json!({}),
    )
    .await?;
    assert_eq!(dispatch.status, StatusCode::CREATED, "{}", dispatch.text());
    dispatch.json()?["run"]["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("missing run id"))
}

#[tokio::test]
async fn local_runner_registration_claims_job_reports_and_handles_cancel() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    for action in [
        Action::RunnerManage,
        Action::RunnerExec,
        Action::ContentsRead,
    ] {
        add_binding(
            &harness.store,
            &org,
            if action == Action::RunnerManage {
                None
            } else {
                Some(&repo)
            },
            "user:alice",
            action,
            None,
        )?;
    }
    seed_commit(
        &harness,
        &repo.storage_key,
        &"1".repeat(40),
        workflow_file(SIMPLE_WORKFLOW),
    );
    set_runner_definitions(&harness)?;

    let registration = RunnerRegistration {
        runner_id: "local-1".to_string(),
        display_name: "Local laptop".to_string(),
        labels: vec!["nixos".to_string()],
        capacity: 1,
        version: Some("0.1.0".to_string()),
        cpu: Some("4".to_string()),
    };
    let anonymous = post_json(
        &harness.router,
        "/api/v1/runner/register",
        None,
        &serde_json::to_value(&registration)?,
    )
    .await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let forbidden = post_json(
        &harness.router,
        "/api/v1/runner/register",
        Some("alice-read"),
        &serde_json::to_value(&registration)?,
    )
    .await?;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);

    let registered = post_json(
        &harness.router,
        "/api/v1/runner/register",
        Some("alice-owner"),
        &serde_json::to_value(&registration)?,
    )
    .await?;
    assert_eq!(registered.status, StatusCode::OK, "{}", registered.text());
    assert_eq!(registered.json()?["registered"], true);
    assert_eq!(registered.json()?["runner_id"], "local-1");

    let claim = ClaimRequest {
        runner_id: "local-1".to_string(),
        labels: vec!["nixos".to_string()],
        capacity: 1,
    };
    let empty = post_json(
        &harness.router,
        "/api/v1/runner/work?wait_seconds=0",
        Some("alice-owner"),
        &serde_json::to_value(&claim)?,
    )
    .await?;
    assert_eq!(empty.status, StatusCode::OK, "{}", empty.text());
    assert!(empty.json()?["job"].is_null());

    let run_id = dispatch_ci_run(&harness).await?;
    let polled = post_json(
        &harness.router,
        "/api/v1/runner/work?wait_seconds=0",
        Some("alice-owner"),
        &serde_json::to_value(&claim)?,
    )
    .await?;
    assert_eq!(polled.status, StatusCode::OK, "{}", polled.text());
    let body = polled.json()?;
    let job = &body["job"];
    let job_id = job["job_id"]
        .as_i64()
        .ok_or_else(|| anyhow!("missing job id"))?;
    assert_eq!(job["org"], "acme");
    assert_eq!(job["repo"], "widget");
    let job_token = job["job_token"]
        .as_str()
        .ok_or_else(|| anyhow!("missing job token"))?
        .to_string();
    assert!(!job_token.is_empty());
    assert_eq!(body["runner"]["image"], "cr.example/runners/nixos:latest");
    assert_eq!(body["runner"]["privileged"], true);
    assert_eq!(body["runner"]["env"]["CARGO_BUILD_JOBS"], "2");

    let stored_job = ci_store::get_job(&harness.store, job_id)?.expect("job");
    assert_eq!(stored_job.status, "running");
    assert_eq!(stored_job.runner_id.as_deref(), Some("local-1"));
    assert!(stored_job.k8s_job_name.is_none());

    // A second runner cannot claim the same running job.
    let other = post_json(
        &harness.router,
        "/api/v1/runner/work?wait_seconds=0",
        Some("alice-owner"),
        &serde_json::to_value(&claim)?,
    )
    .await?;
    assert_eq!(other.status, StatusCode::OK);
    assert!(other.json()?["job"].is_null());

    let status = get(&harness.router, "/api/v1/runner/status", Some(&job_token)).await?;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.json()?["cancel"], false);

    let log_report = post_json(
        &harness.router,
        "/api/v1/runner/report",
        Some(&job_token),
        &serde_json::to_value(JobReport {
            job_id,
            runner_id: "local-1".to_string(),
            event: ReportEvent::Log {
                index: Some(0),
                stream: LogStream::Stdout,
                line: "hello from local runner".to_string(),
                ts: 1,
            },
        })?,
    )
    .await?;
    assert_eq!(log_report.status, StatusCode::OK, "{}", log_report.text());

    let cancel = post_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/runs/{run_id}/cancel"),
        Some("alice-owner"),
        &json!({}),
    )
    .await?;
    assert_eq!(cancel.status, StatusCode::OK, "{}", cancel.text());
    let status = get(&harness.router, "/api/v1/runner/status", Some(&job_token)).await?;
    assert_eq!(status.json()?["cancel"], true);

    let finished = post_json(
        &harness.router,
        "/api/v1/runner/report",
        Some(&job_token),
        &serde_json::to_value(JobReport {
            job_id,
            runner_id: "local-1".to_string(),
            event: ReportEvent::JobFinished {
                status: JobStatus::Cancelled,
                exit_code: Some(130),
                finished_at: 2,
            },
        })?,
    )
    .await?;
    assert_eq!(finished.status, StatusCode::OK, "{}", finished.text());
    Ok(())
}

#[tokio::test]
async fn local_runner_work_long_polls_until_a_job_is_queued() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    for action in [
        Action::RunnerManage,
        Action::RunnerExec,
        Action::ContentsRead,
    ] {
        add_binding(
            &harness.store,
            &org,
            if action == Action::RunnerManage {
                None
            } else {
                Some(&repo)
            },
            "user:alice",
            action,
            None,
        )?;
    }
    seed_commit(
        &harness,
        &repo.storage_key,
        &"2".repeat(40),
        workflow_file(SIMPLE_WORKFLOW),
    );
    set_runner_definitions(&harness)?;
    let router = harness.router.clone();
    let claim = ClaimRequest {
        runner_id: "local-wait".to_string(),
        labels: vec!["nixos".to_string()],
        capacity: 1,
    };
    let poll = tokio::spawn(async move {
        post_json(
            &router,
            "/api/v1/runner/work?wait_seconds=5",
            Some("alice-owner"),
            &serde_json::to_value(&claim).unwrap(),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _run_id = dispatch_ci_run(&harness).await?;
    let polled = tokio::time::timeout(Duration::from_secs(5), poll)
        .await
        .expect("long poll returns")
        .expect("poll task")?;
    assert_eq!(polled.status, StatusCode::OK, "{}", polled.text());
    assert_eq!(polled.json()?["job"]["job_name"], "build");
    assert_eq!(polled.json()?["job"]["labels"], json!(["nixos"]));
    Ok(())
}

struct RecordingCommands {
    specs: Mutex<Vec<CommandSpec>>,
    output: Vec<CommandEvent>,
}

#[async_trait]
impl CommandRunner for RecordingCommands {
    async fn run(
        &self,
        spec: CommandSpec,
        events: mpsc::UnboundedSender<CommandEvent>,
        _cancel: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<CommandOutcome> {
        self.specs.lock().unwrap().push(spec);
        for event in &self.output {
            let _ = events.send(event.clone());
        }
        Ok(CommandOutcome {
            exit_code: 0,
            cancelled: false,
        })
    }
}

async fn fake_whittle_token_endpoint() -> Result<(String, Arc<Mutex<Vec<String>>>)> {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let app = axum::Router::new().route(
        "/oauth/token",
        axum::routing::post(move |body: String| {
            let seen = seen.clone();
            async move {
                seen.lock().unwrap().push(body);
                (
                    StatusCode::OK,
                    axum::Json(json!({
                        "access_token": "attenuated-checkout-token",
                        "token_type": "Bearer",
                        "expires_in": 300
                    })),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((format!("http://{address}"), requests))
}

#[tokio::test]
async fn local_runner_assignment_advertises_grit_whittle_proxy_and_forwards_exchange() -> Result<()>
{
    let (whittle_url, seen) = fake_whittle_token_endpoint().await?;
    let harness = Harness::new_with_whittle_url(Some(whittle_url))?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    for action in [
        Action::RunnerManage,
        Action::RunnerExec,
        Action::ContentsRead,
    ] {
        add_binding(
            &harness.store,
            &org,
            if action == Action::RunnerManage {
                None
            } else {
                Some(&repo)
            },
            "user:alice",
            action,
            None,
        )?;
    }
    seed_commit(
        &harness,
        &repo.storage_key,
        &"4".repeat(40),
        workflow_file(SIMPLE_WORKFLOW),
    );
    set_runner_definitions(&harness)?;
    let _run_id = dispatch_ci_run(&harness).await?;
    let claim = ClaimRequest {
        runner_id: "local-proxy".to_string(),
        labels: vec!["nixos".to_string()],
        capacity: 1,
    };
    let polled = post_json(
        &harness.router,
        "/api/v1/runner/work?wait_seconds=0",
        Some("alice-owner"),
        &serde_json::to_value(&claim)?,
    )
    .await?;
    assert_eq!(polled.status, StatusCode::OK, "{}", polled.text());
    assert_eq!(
        polled.json()?["runner"]["whittle_url"],
        json!("http://grit.test/api/v1/whittle")
    );

    let body = form_body(&[
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token", "job-token-value"),
        ("scope", "grit:repo:acme/widget:contents:read"),
    ]);
    let response = post_form(&harness.router, "/api/v1/whittle/oauth/token", None, &body).await?;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(
        response.json()?["access_token"],
        "attenuated-checkout-token"
    );
    assert_eq!(response.header("content-type"), Some("application/json"));
    assert_eq!(seen.lock().unwrap().as_slice(), [body]);

    let no_whittle = Harness::new_with_whittle_url(None)?;
    let unavailable = post_form(
        &no_whittle.router,
        "/api/v1/whittle/oauth/token",
        None,
        "grant_type=x",
    )
    .await?;
    assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[tokio::test]
async fn local_runner_end_to_end_claims_executes_reports_and_stops() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    for action in [
        Action::RunnerManage,
        Action::RunnerExec,
        Action::ContentsRead,
    ] {
        add_binding(
            &harness.store,
            &org,
            if action == Action::RunnerManage {
                None
            } else {
                Some(&repo)
            },
            "user:alice",
            action,
            None,
        )?;
    }
    seed_commit(
        &harness,
        &repo.storage_key,
        &"3".repeat(40),
        workflow_file(SIMPLE_WORKFLOW),
    );
    set_runner_definitions(&harness)?;
    let run_id = dispatch_ci_run(&harness).await?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server_router = harness.state.clone().router();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, server_router).await;
    });
    let api = Arc::new(HttpRunnerApi::new(
        format!("http://{address}"),
        Arc::new(StaticTokenProvider("alice-owner".to_string())),
    )?);
    let mut config = LocalRunnerConfig::new(
        format!("http://{address}"),
        "local-test-runner",
        "Local test runner",
        vec!["nixos".to_string()],
    );
    config.poll_wait_seconds = 0;
    config.poll_interval = Duration::from_millis(10);
    config.cancel_poll_interval = Duration::from_millis(10);
    config.max_jobs = Some(1);
    register_runner(api.as_ref(), &config).await?;
    let commands = Arc::new(RecordingCommands {
        specs: Mutex::new(Vec::new()),
        output: vec![
            CommandEvent::Stdout("hello from container".to_string()),
            CommandEvent::Stderr("container warning".to_string()),
        ],
    });
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    run_poll_loop(&config, api, commands.clone(), shutdown).await?;
    server.abort();

    {
        let specs = commands.specs.lock().unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].program, "podman");
        assert!(
            specs[0]
                .args
                .contains(&"cr.example/runners/nixos:latest".to_string())
        );
    }
    let detail = get(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/runs/{run_id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(detail.status, StatusCode::OK);
    let detail = detail.json()?;
    assert_eq!(detail["run"]["status"], "success");
    assert_eq!(detail["jobs"][0]["job"]["status"], "success");
    assert_eq!(detail["jobs"][0]["job"]["runner_id"], "local-test-runner");
    assert_eq!(detail["jobs"][0]["steps"][0]["status"], "success");
    let job_id = detail["jobs"][0]["job"]["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("missing job id"))?;
    let logs = get(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/runs/{run_id}/jobs/{job_id}/logs"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(logs.status, StatusCode::OK);
    let logs = logs.json()?["logs"].clone();
    assert!(
        logs.as_array()
            .is_some_and(|logs| logs.iter().any(|log| log["line"] == "hello from container")),
        "logs missing container stdout: {logs}"
    );
    Ok(())
}

#[tokio::test]
async fn local_runner_exchanges_action_token_through_grit_and_runs_checkout() -> Result<()> {
    let (whittle_url, seen_whittle) = fake_whittle_token_endpoint().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let public_url = format!("http://{address}");
    let harness = Harness::new_with_public_url_and_whittle(public_url.clone(), Some(whittle_url))?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    for action in [
        Action::RunnerManage,
        Action::RunnerExec,
        Action::ContentsRead,
    ] {
        add_binding(
            &harness.store,
            &org,
            if action == Action::RunnerManage {
                None
            } else {
                Some(&repo)
            },
            "user:alice",
            action,
            None,
        )?;
    }
    let workflow = r#"
name: CI
on:
  workflow_dispatch:
jobs:
  build:
    runs-on: nixos
    steps:
      - uses: actions/checkout@v4
      - name: Print greeting
        run: echo hello
"#;
    seed_commit(
        &harness,
        &repo.storage_key,
        &"5".repeat(40),
        workflow_file(workflow),
    );
    set_runner_definitions(&harness)?;
    let run_id = dispatch_ci_run(&harness).await?;

    let server_router = harness.state.clone().router();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, server_router).await;
    });
    let api = Arc::new(HttpRunnerApi::new(
        public_url.clone(),
        Arc::new(StaticTokenProvider("alice-owner".to_string())),
    )?);
    let mut config = LocalRunnerConfig::new(
        public_url,
        "local-action-runner",
        "Local action runner",
        vec!["nixos".to_string()],
    );
    config.poll_wait_seconds = 0;
    config.poll_interval = Duration::from_millis(10);
    config.cancel_poll_interval = Duration::from_millis(10);
    config.max_jobs = Some(1);
    register_runner(api.as_ref(), &config).await?;
    let commands = Arc::new(RecordingCommands {
        specs: Mutex::new(Vec::new()),
        output: vec![CommandEvent::Stdout("hello from container".to_string())],
    });
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    run_poll_loop(&config, api, commands.clone(), shutdown).await?;
    server.abort();

    {
        let whittle_requests = seen_whittle.lock().unwrap();
        assert_eq!(whittle_requests.len(), 1);
        assert!(whittle_requests[0].contains("subject_token="));
        assert!(whittle_requests[0].contains("contents%3Aread"));
    }
    {
        let specs = commands.specs.lock().unwrap();
        assert!(
            specs.iter().any(|spec| {
                spec.program == "git"
                    && spec.args.first().map(String::as_str) == Some("fetch")
                    && spec.env.get("GRIT_TOKEN").map(String::as_str)
                        == Some("attenuated-checkout-token")
            }),
            "checkout did not use the attenuated action token: {specs:?}"
        );
        assert!(specs.iter().any(|spec| spec.program == "podman"));
    }

    let detail = get(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/runs/{run_id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(detail.status, StatusCode::OK);
    let detail = detail.json()?;
    assert_eq!(detail["run"]["status"], "success");
    assert_eq!(detail["jobs"][0]["job"]["runner_id"], "local-action-runner");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_runner_cli_writes_state_reports_status_and_stops() -> Result<()> {
    use std::process::Command as ProcessCommand;

    let app = axum::Router::new()
        .route(
            "/api/v1/runner/register",
            axum::routing::post(|| async { axum::Json(json!({"registered": true})) }),
        )
        .route(
            "/api/v1/runner/work",
            axum::routing::post(|| async { axum::Json(json!({"job": null, "runner": null})) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir()?;
    let token_store = dir.path().join("tokens.json");
    let state_dir = dir.path().join("state");
    let sessions = json!({
        "https://idp.test": {
            "issuer": "https://idp.test",
            "client_id": "grit-cli",
            "audience": "grit",
            "access_token": "mock-token",
            "refresh_token": null,
            "expires_at": 4_102_444_800u64,
            "token_endpoint": "http://127.0.0.1:1/token",
            "revocation_endpoint": null,
            "scopes": ["org:manage"]
        }
    });
    std::fs::write(&token_store, serde_json::to_vec_pretty(&sessions)?)?;
    let server_url = format!("http://{address}");
    let grit = env!("CARGO_BIN_EXE_grit");
    let output = ProcessCommand::new(grit)
        .args([
            "--server",
            &server_url,
            "ci",
            "runner",
            "start",
            "--background",
            "--name",
            "bg-test",
            "--label",
            "nixos",
        ])
        .env("GRIT_TOKEN_STORE", &token_store)
        .env("GRIT_RUNNER_STATE_DIR", &state_dir)
        .output()?;
    let log = std::fs::read_to_string(state_dir.join("bg-test.log")).unwrap_or_default();
    assert!(
        output.status.success(),
        "background start failed: stdout={} stderr={} log={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        log
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("started in background"), "{stdout}");
    assert!(
        stdout.contains("grit ci runner stop --name bg-test"),
        "{stdout}"
    );
    let state_file = state_dir.join("bg-test.json");
    assert!(state_file.exists(), "state file missing: {stdout}");

    let status = ProcessCommand::new(grit)
        .args(["ci", "runner", "status", "--name", "bg-test"])
        .env("GRIT_RUNNER_STATE_DIR", &state_dir)
        .output()?;
    assert!(
        status.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_json: Value = serde_json::from_slice(&status.stdout)?;
    assert_eq!(status_json["name"], "bg-test");
    assert_eq!(status_json["running"], true);
    assert_eq!(status_json["labels"], json!(["nixos"]));
    let pid = status_json["pid"].as_u64().expect("pid");

    let stop = ProcessCommand::new(grit)
        .args(["ci", "runner", "stop", "--name", "bg-test"])
        .env("GRIT_RUNNER_STATE_DIR", &state_dir)
        .output()?;
    assert!(
        stop.status.success(),
        "stop failed: stdout={} stderr={}",
        String::from_utf8_lossy(&stop.stdout),
        String::from_utf8_lossy(&stop.stderr)
    );
    let stop_json: Value = serde_json::from_slice(&stop.stdout)?;
    assert_eq!(stop_json["name"], "bg-test");
    assert_eq!(stop_json["was_running"], true);
    assert!(!state_file.exists(), "stop must remove the state file");
    assert!(!grit::ci::local::is_process_alive(pid as u32));

    let missing = ProcessCommand::new(grit)
        .args(["ci", "runner", "status", "--name", "bg-test"])
        .env("GRIT_RUNNER_STATE_DIR", &state_dir)
        .output()?;
    assert!(!missing.status.success());
    server.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ci_wait_cli_streams_status_logs_and_maps_exit_codes() -> Result<()> {
    use std::process::Command as ProcessCommand;

    fn detail(id: i64, run_status: &str, job_status: &str) -> ci_store::RunDetail {
        ci_store::RunDetail {
            run: ci_store::RunRecord {
                id,
                run_number: id,
                workflow_path: ".grit/workflows/ci.yml".to_string(),
                workflow_name: "CI".to_string(),
                ref_name: "refs/heads/main".to_string(),
                ref_short: "main".to_string(),
                commit_sha: "a".repeat(40),
                status: run_status.to_string(),
                job_count: 1,
                passed_jobs: 0,
                ..Default::default()
            },
            jobs: vec![ci_store::JobDetail {
                job: ci_store::JobRecord {
                    id: id * 10,
                    run_id: id,
                    job_key: "build".to_string(),
                    name: "Build".to_string(),
                    status: job_status.to_string(),
                    ..Default::default()
                },
                ..Default::default()
            }],
        }
    }

    let failed = serde_json::to_value(detail(7, "failure", "failure"))?;
    let running = serde_json::to_value(detail(8, "running", "running"))?;
    let logs = json!({
        "logs": [{ "step_index": 0, "stream": "stdout", "line": "hello from job", "ts": 1 }]
    });
    let failed_route = failed.clone();
    let running_route = running.clone();
    let logs_route = logs.clone();
    let app = axum::Router::new()
        .route(
            "/api/v1/orgs/acme/repos/widget/runs/{run_id}",
            axum::routing::get(
                move |axum::extract::Path(run_id): axum::extract::Path<i64>| {
                    let body = if run_id == 7 {
                        failed_route.clone()
                    } else {
                        running_route.clone()
                    };
                    async move { axum::Json(body) }
                },
            ),
        )
        .route(
            "/api/v1/orgs/acme/repos/widget/runs/{run_id}/jobs/{job_id}/logs",
            axum::routing::get(move || {
                let logs = logs_route.clone();
                async move { axum::Json(logs) }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir()?;
    let token_store = dir.path().join("tokens.json");
    let sessions = json!({
        "https://idp.test": {
            "issuer": "https://idp.test",
            "client_id": "grit-cli",
            "audience": "grit",
            "access_token": "mock-token",
            "refresh_token": null,
            "expires_at": 4_102_444_800u64,
            "token_endpoint": "http://127.0.0.1:1/token",
            "revocation_endpoint": null,
            "scopes": ["org:read"]
        }
    });
    std::fs::write(&token_store, serde_json::to_vec_pretty(&sessions)?)?;
    let server_url = format!("http://{address}");
    let grit = env!("CARGO_BIN_EXE_grit");

    let failed_output = ProcessCommand::new(grit)
        .args([
            "--server",
            &server_url,
            "ci",
            "wait",
            "--org",
            "acme",
            "--repo",
            "widget",
            "7",
            "--follow-logs",
        ])
        .env("GRIT_TOKEN_STORE", &token_store)
        .output()?;
    assert_eq!(
        failed_output.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&failed_output.stdout),
        String::from_utf8_lossy(&failed_output.stderr)
    );
    let stdout = String::from_utf8_lossy(&failed_output.stdout);
    assert!(
        stdout.contains("job build (Build) [70]: failure"),
        "{stdout}"
    );
    assert!(stdout.contains("[build] hello from job"), "{stdout}");
    assert!(
        stdout.contains("run #7 finished: failure (0/1 jobs succeeded)"),
        "{stdout}"
    );

    let timeout_output = ProcessCommand::new(grit)
        .args([
            "--server",
            &server_url,
            "ci",
            "wait",
            "--org",
            "acme",
            "--repo",
            "widget",
            "8",
            "--interval",
            "1",
            "--timeout",
            "1",
        ])
        .env("GRIT_TOKEN_STORE", &token_store)
        .output()?;
    assert_eq!(
        timeout_output.status.code(),
        Some(3),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&timeout_output.stdout),
        String::from_utf8_lossy(&timeout_output.stderr)
    );
    let stdout = String::from_utf8_lossy(&timeout_output.stdout);
    assert!(stdout.contains("run #8 still running after 1s"), "{stdout}");

    server.abort();
    Ok(())
}
