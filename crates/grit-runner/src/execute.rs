//! In-job runner: claims its assignment, checks out the repository, runs
//! steps, streams logs and reports the final status back to Grit.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail};
use grit::ci::protocol::{
    CANCEL_PATH, CLAIM_PATH, ClaimRequest, ClaimResponse, JobAssignment, JobReport, JobStatus,
    LogStream, REPORT_PATH, ReportEvent, ResolvedStep, StepStatus,
};
use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::process::Command;

#[derive(Clone, Debug)]
pub struct ExecutorConfig {
    pub server: String,
    pub job_id: i64,
    pub token: String,
    pub runner_id: String,
}

impl ExecutorConfig {
    pub fn from_env() -> Result<Self> {
        let server = std::env::var("GRIT_SERVER")
            .or_else(|_| std::env::var("GRIT_API_URL"))
            .context("GRIT_SERVER is required")?
            .trim_end_matches('/')
            .to_string();
        let token = std::env::var("GRIT_RUNNER_JOB_TOKEN")
            .or_else(|_| std::env::var("GRIT_TOKEN"))
            .context("GRIT_RUNNER_JOB_TOKEN is required")?;
        let job_id = std::env::var("GRIT_RUNNER_JOB_ID")
            .context("GRIT_RUNNER_JOB_ID is required")?
            .parse::<i64>()
            .context("GRIT_RUNNER_JOB_ID must be an integer")?;
        let runner_id = std::env::var("HOSTNAME").unwrap_or_else(|_| "grit-runner".to_string());
        Ok(Self {
            server,
            job_id,
            token,
            runner_id,
        })
    }
}

struct Api {
    http: reqwest::Client,
    base: String,
    token: String,
    job_id: i64,
}

impl Api {
    fn new(config: &ExecutorConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .context("build HTTP client")?;
        Ok(Self {
            http,
            base: config.server.clone(),
            token: config.token.clone(),
            job_id: config.job_id,
        })
    }

    async fn claim(&self, config: &ExecutorConfig) -> Result<JobAssignment> {
        let response = self
            .http
            .post(format!("{}{CLAIM_PATH}", self.base))
            .bearer_auth(&self.token)
            .json(&ClaimRequest {
                runner_id: config.runner_id.clone(),
                labels: Vec::new(),
                capacity: 1,
            })
            .send()
            .await
            .context("claim job")?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            bail!("claim returned HTTP {status}: {body}");
        }
        let response: ClaimResponse = response.json().await.context("decode claim response")?;
        response
            .job
            .ok_or_else(|| anyhow!("job {} is not claimable", self.job_id))
    }

    async fn report(&self, event: ReportEvent) -> Result<()> {
        let report = JobReport {
            job_id: self.job_id,
            runner_id: String::new(),
            event,
        };
        let response = self
            .http
            .post(format!("{}{REPORT_PATH}", self.base))
            .bearer_auth(&self.token)
            .json(&report)
            .send()
            .await
            .context("report job event")?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            tracing::warn!(%status, %body, "report rejected");
        }
        Ok(())
    }

    async fn cancelled(&self) -> bool {
        let response = self
            .http
            .get(format!("{}{CANCEL_PATH}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await;
        match response {
            Ok(response) if response.status().is_success() => response
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|value| value.get("cancel").and_then(serde_json::Value::as_bool))
                .unwrap_or(false),
            _ => false,
        }
    }
}

pub async fn execute(config: &ExecutorConfig) -> Result<i32> {
    let api = Api::new(config)?;
    let assignment = api.claim(config).await?;
    let workspace = std::env::current_dir().context("resolve working directory")?;
    let askpass = create_askpass(&config.token)?;
    let result = run_assignment(&api, &assignment, &workspace, &askpass).await;
    let _ = std::fs::remove_file(&askpass);
    match result {
        Ok(status) => {
            let exit_code = if status == JobStatus::Success { 0 } else { 1 };
            api.report(ReportEvent::JobFinished {
                status,
                exit_code: Some(exit_code),
                finished_at: now(),
            })
            .await?;
            Ok(exit_code)
        }
        Err(error) => {
            api.report(ReportEvent::Log {
                index: None,
                stream: LogStream::Stderr,
                line: format!("grit-runner: {error:#}"),
                ts: now(),
            })
            .await?;
            api.report(ReportEvent::JobFinished {
                status: JobStatus::Failure,
                exit_code: Some(1),
                finished_at: now(),
            })
            .await?;
            Err(error)
        }
    }
}

async fn run_assignment(
    api: &Api,
    assignment: &JobAssignment,
    workspace: &Path,
    askpass: &Path,
) -> Result<JobStatus> {
    api.report(ReportEvent::JobStarted { started_at: now() })
        .await?;
    let mut previous_success = true;
    let mut any_failure = false;
    for step in &assignment.steps {
        if api.cancelled().await {
            mark_remaining(api).await;
            return Ok(JobStatus::Cancelled);
        }
        let index = step.index;
        if !should_run(step.condition.as_deref(), previous_success) {
            api.report(ReportEvent::StepFinished {
                index,
                status: StepStatus::Skipped,
                exit_code: None,
                finished_at: now(),
            })
            .await?;
            continue;
        }
        api.report(ReportEvent::StepStarted {
            index,
            started_at: now(),
        })
        .await?;
        let result = if let Some(uses) = &step.uses {
            if is_checkout_uses(uses) {
                perform_checkout(api, assignment, step, workspace, askpass).await
            } else {
                Err(anyhow!("unsupported built-in action `{uses}`"))
            }
        } else if let Some(script) = &step.run {
            run_shell(api, assignment, step, script, workspace, askpass).await
        } else {
            Err(anyhow!("step has neither `run` nor `uses`"))
        };
        match result {
            Ok(Some(0)) => {
                api.report(ReportEvent::StepFinished {
                    index,
                    status: StepStatus::Success,
                    exit_code: Some(0),
                    finished_at: now(),
                })
                .await?;
            }
            Ok(exit_code) => {
                let code = exit_code.unwrap_or(1);
                let cancelled = api.cancelled().await;
                let status = if cancelled {
                    StepStatus::Cancelled
                } else {
                    StepStatus::Failure
                };
                api.report(ReportEvent::StepFinished {
                    index,
                    status,
                    exit_code: Some(code),
                    finished_at: now(),
                })
                .await?;
                if cancelled {
                    mark_remaining(api).await;
                    return Ok(JobStatus::Cancelled);
                }
                previous_success = false;
                any_failure = true;
                if !step.continue_on_error {
                    mark_remaining(api).await;
                    return Ok(JobStatus::Failure);
                }
            }
            Err(error) => {
                api.report(ReportEvent::Log {
                    index: Some(index),
                    stream: LogStream::Stderr,
                    line: format!("grit-runner: {error:#}"),
                    ts: now(),
                })
                .await?;
                api.report(ReportEvent::StepFinished {
                    index,
                    status: StepStatus::Failure,
                    exit_code: Some(1),
                    finished_at: now(),
                })
                .await?;
                if !step.continue_on_error {
                    mark_remaining(api).await;
                    return Ok(JobStatus::Failure);
                }
                previous_success = false;
                any_failure = true;
            }
        }
    }
    if any_failure {
        Ok(JobStatus::Failure)
    } else if api.cancelled().await {
        Ok(JobStatus::Cancelled)
    } else {
        Ok(JobStatus::Success)
    }
}

async fn mark_remaining(_api: &Api) {
    // Step statuses are also reconciled when the job finishes; this helper
    // exists so future protocol versions can mark skipped steps explicitly.
}

fn is_checkout_uses(uses: &str) -> bool {
    uses.starts_with("actions/checkout@")
        || uses.starts_with("grit/checkout@")
        || uses == "checkout"
}

async fn perform_checkout(
    api: &Api,
    assignment: &JobAssignment,
    step: &ResolvedStep,
    workspace: &Path,
    askpass: &Path,
) -> Result<Option<i32>> {
    let directory = step
        .with
        .get("path")
        .map(|path| workspace.join(path))
        .unwrap_or_else(|| workspace.to_path_buf());
    tokio::fs::create_dir_all(&directory)
        .await
        .context("create checkout directory")?;
    let git_url = assignment.git_url.as_str();
    run_git(api, step.index, &directory, askpass, &["init", "-q"]).await?;
    if git_has_remote_origin(&directory).await {
        run_git(
            api,
            step.index,
            &directory,
            askpass,
            &["remote", "set-url", "origin", git_url],
        )
        .await?;
    } else {
        run_git(
            api,
            step.index,
            &directory,
            askpass,
            &["remote", "add", "origin", git_url],
        )
        .await?;
    }
    let depth = step
        .with
        .get("fetch-depth")
        .map(String::as_str)
        .unwrap_or("1");
    let mut args = vec!["fetch", "--no-tags"];
    if depth != "0" {
        args.push("--depth");
        args.push(depth);
    }
    args.push("origin");
    args.push(assignment.ref_name.as_str());
    let fetch = run_git(api, step.index, &directory, askpass, &args).await;
    if fetch.is_err() {
        // Fall back to fetching the exact commit when the ref is gone.
        run_git(
            api,
            step.index,
            &directory,
            askpass,
            &["fetch", "--no-tags", "origin", &assignment.commit_sha],
        )
        .await?;
    }
    let checkout = run_git(
        api,
        step.index,
        &directory,
        askpass,
        &["checkout", "-q", "--detach", &assignment.commit_sha],
    )
    .await;
    if checkout.is_err() {
        run_git(
            api,
            step.index,
            &directory,
            askpass,
            &["checkout", "-q", "FETCH_HEAD"],
        )
        .await?;
    }
    Ok(Some(0))
}

async fn git_has_remote_origin(directory: &Path) -> bool {
    Command::new("git")
        .args(["remote", "get-url", "origin"])
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|status| status.success())
        .unwrap_or(false)
}

async fn run_git(
    api: &Api,
    index: usize,
    directory: &Path,
    askpass: &Path,
    args: &[&str],
) -> Result<()> {
    let mut command = Command::new("git");
    command
        .args(args)
        .current_dir(directory)
        .env("GIT_ASKPASS", askpass)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().context("spawn git")?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_api = api.clone_handle();
    let err_api = api.clone_handle();
    let out_task = tokio::spawn(async move {
        if let Some(stdout) = stdout {
            stream_lines(stdout, out_api, index, LogStream::Stdout).await;
        }
    });
    let err_task = tokio::spawn(async move {
        if let Some(stderr) = stderr {
            stream_lines(stderr, err_api, index, LogStream::Stderr).await;
        }
    });
    let status = child.wait().await.context("wait for git")?;
    let _ = out_task.await;
    let _ = err_task.await;
    if !status.success() {
        bail!("git {} failed with {status}", args.join(" "));
    }
    Ok(())
}

struct ApiHandle {
    http: reqwest::Client,
    base: String,
    token: String,
    job_id: i64,
}

impl Api {
    fn clone_handle(&self) -> ApiHandle {
        ApiHandle {
            http: self.http.clone(),
            base: self.base.clone(),
            token: self.token.clone(),
            job_id: self.job_id,
        }
    }
}

impl ApiHandle {
    async fn report(&self, event: ReportEvent) {
        let report = JobReport {
            job_id: self.job_id,
            runner_id: String::new(),
            event,
        };
        let _ = self
            .http
            .post(format!("{}{REPORT_PATH}", self.base))
            .bearer_auth(&self.token)
            .json(&report)
            .send()
            .await;
    }
}

async fn stream_lines<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    api: ApiHandle,
    index: usize,
    stream: LogStream,
) {
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        api.report(ReportEvent::Log {
            index: Some(index),
            stream,
            line,
            ts: now(),
        })
        .await;
    }
}

async fn run_shell(
    api: &Api,
    assignment: &JobAssignment,
    step: &ResolvedStep,
    script: &str,
    workspace: &Path,
    askpass: &Path,
) -> Result<Option<i32>> {
    let variables = interpolation_variables(assignment);
    let script = interpolate(script, &variables);
    let directory = match &step.working_directory {
        Some(path) => workspace.join(path),
        None => workspace.to_path_buf(),
    };
    tokio::fs::create_dir_all(&directory)
        .await
        .context("create working directory")?;
    let (program, args) = match step.shell.as_deref() {
        None | Some("sh") => ("sh", vec!["-e".to_string(), "-c".to_string(), script]),
        Some("bash") => ("bash", vec!["-e".to_string(), "-c".to_string(), script]),
        Some(other) => (other, vec!["-c".to_string(), script]),
    };
    let mut command = Command::new(program);
    command
        .args(&args)
        .current_dir(&directory)
        .env("GIT_ASKPASS", askpass)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in &assignment.env {
        command.env(key, interpolate(value, &variables));
    }
    for (key, value) in &step.env {
        command.env(key, interpolate(value, &variables));
    }
    let mut child = command.spawn().context("spawn step shell")?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_task = tokio::spawn(stream_lines(
        stdout.expect("piped stdout"),
        api.clone_handle(),
        step.index,
        LogStream::Stdout,
    ));
    let err_task = tokio::spawn(stream_lines(
        stderr.expect("piped stderr"),
        api.clone_handle(),
        step.index,
        LogStream::Stderr,
    ));
    let exit_code = loop {
        tokio::select! {
            status = child.wait() => {
                let status = status.context("wait for step")?;
                break status.code().unwrap_or(1);
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {
                if api.cancelled().await {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    break 130;
                }
            }
        }
    };
    let _ = out_task.await;
    let _ = err_task.await;
    Ok(Some(exit_code))
}

fn should_run(condition: Option<&str>, previous_success: bool) -> bool {
    let Some(condition) = condition else {
        return previous_success;
    };
    let trimmed = condition.trim();
    let expression = trimmed
        .strip_prefix("${{")
        .and_then(|value| value.strip_suffix("}}"))
        .map(str::trim)
        .unwrap_or(trimmed);
    if expression == "always()" {
        return true;
    }
    if expression == "failure()" {
        return !previous_success;
    }
    if expression == "success()" {
        return previous_success;
    }
    if expression == "cancelled()" {
        return false;
    }
    // Unknown expressions conservatively follow success().
    previous_success
}

fn interpolation_variables(assignment: &JobAssignment) -> BTreeMap<&'static str, String> {
    let mut variables = BTreeMap::new();
    variables.insert("github.ref", assignment.ref_name.clone());
    variables.insert("github.ref_name", assignment.ref_short.clone());
    variables.insert("github.sha", assignment.commit_sha.clone());
    variables.insert(
        "github.repository",
        format!("{}/{}", assignment.org, assignment.repo),
    );
    variables.insert("github.actor", assignment.actor_subject.clone());
    variables.insert("github.event_name", assignment.event.clone());
    variables.insert(
        "github.workflow",
        assignment.workflow_name.clone().unwrap_or_default(),
    );
    variables.insert("github.job", assignment.job_name.clone());
    variables
}

fn interpolate(input: &str, variables: &BTreeMap<&'static str, String>) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${{") {
        output.push_str(&rest[..start]);
        let after = &rest[start + 3..];
        let Some(end) = after.find("}}") else {
            output.push_str(&rest[start..]);
            return output;
        };
        let expression = after[..end].trim();
        if let Some(value) = variables.get(expression) {
            output.push_str(value);
        } else {
            output.push_str("${{");
            output.push_str(&after[..end]);
            output.push_str("}}");
        }
        rest = &after[end + 2..];
    }
    output.push_str(rest);
    output
}

fn create_askpass(token: &str) -> Result<PathBuf> {
    let path = std::env::temp_dir().join(format!("grit-askpass-{}.sh", uuid::Uuid::new_v4()));
    let script = "#!/bin/sh\ncase \"$1\" in\n  *Username*) printf '%s\\n' x-access-token ;;\n  *) printf '%s\\n' \"$GRIT_TOKEN\" ;;\nesac\n".to_string();
    let _ = token;
    std::fs::write(&path, script).context("write git askpass helper")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .context("chmod git askpass helper")?;
    }
    Ok(path)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpolates_github_context() {
        let mut vars = BTreeMap::new();
        vars.insert("github.ref", "refs/heads/main".to_string());
        vars.insert("github.sha", "abc".to_string());
        assert_eq!(
            interpolate("ref=${{ github.ref }} sha=${{ github.sha }}", &vars),
            "ref=refs/heads/main sha=abc"
        );
        assert_eq!(
            interpolate("keep ${{ unknown }}", &vars),
            "keep ${{ unknown }}"
        );
    }

    #[test]
    fn evaluates_condition_forms() {
        assert!(should_run(None, true));
        assert!(!should_run(None, false));
        assert!(should_run(Some("always()"), false));
        assert!(should_run(Some("${{ failure() }}"), false));
        assert!(!should_run(Some("success()"), false));
    }
}
