//! Local CI runner support: authenticated registration and long-polling,
//! Podman-backed step execution, and protected state files for background
//! runners.
//!
//! The local runner uses the same [`JobAssignment`] and [`ResolvedStep`] shape
//! as the in-job `grit-runner`, but executes each step inside a Podman
//! container instead of a Kubernetes Job. The actual process spawning is
//! behind [`CommandRunner`] so tests can exercise command construction,
//! streaming, cancellation and cleanup without Podman installed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::ci::protocol::{
    CancelSignal, ClaimRequest, JobAssignment, JobReport, JobStatus, LocalClaimResponse,
    LocalRunnerSpec, LogStream, REPORT_PATH, RUNNER_CANCEL_PATH, RUNNER_REGISTER_PATH,
    RUNNER_WORK_PATH, ReportEvent, ResolvedStep, RunnerRegistration, StepStatus,
};
use crate::whittle::IssueRequest;

/// Request for one short-lived job token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobTokenRequest {
    pub subject: String,
    pub capabilities: Vec<String>,
    pub ttl_seconds: u64,
    pub trace_id: Option<String>,
}

/// A newly issued job token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedJobToken {
    pub token: String,
    pub jti: Option<String>,
    pub expires_at: Option<u64>,
}

/// Issues short-lived job tokens for locally assigned jobs.
#[async_trait]
pub trait JobTokenIssuer: Send + Sync {
    async fn issue_job_token(&self, request: &JobTokenRequest) -> Result<IssuedJobToken, String>;
}

/// Production issuer backed by Whittle.
pub struct WhittleJobTokenIssuer {
    client: crate::whittle::WhittleClient,
    audience: String,
}

impl WhittleJobTokenIssuer {
    pub fn new(client: crate::whittle::WhittleClient, audience: impl Into<String>) -> Self {
        Self {
            client,
            audience: audience.into(),
        }
    }
}

#[async_trait]
impl JobTokenIssuer for WhittleJobTokenIssuer {
    async fn issue_job_token(&self, request: &JobTokenRequest) -> Result<IssuedJobToken, String> {
        let response = self
            .client
            .issue(&IssueRequest {
                subject: request.subject.clone(),
                capabilities: request.capabilities.clone(),
                audience: self.audience.clone(),
                ttl_seconds: Some(request.ttl_seconds),
                trace_id: request.trace_id.clone(),
            })
            .await
            .map_err(|error| error.to_string())?;
        let jti = response
            .jti
            .clone()
            .or_else(|| decode_jwt_jti(&response.access_token));
        Ok(IssuedJobToken {
            token: response.access_token,
            jti,
            expires_at: response
                .expires_in
                .map(|seconds| now().saturating_add(seconds)),
        })
    }
}

fn decode_jwt_jti(token: &str) -> Option<String> {
    use base64::Engine as _;
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value
        .get("jti")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

/// Supplies the OIDC access token used for runner registration and polling.
#[async_trait]
pub trait AccessTokenProvider: Send + Sync {
    async fn access_token(&self) -> Result<String>;
}

/// Token provider that always returns one fixed token (useful for tests).
pub struct StaticTokenProvider(pub String);

#[async_trait]
impl AccessTokenProvider for StaticTokenProvider {
    async fn access_token(&self) -> Result<String> {
        Ok(self.0.clone())
    }
}

/// Network operations a local runner performs against Grit.
#[async_trait]
pub trait RunnerApi: Send + Sync {
    async fn register(&self, registration: &RunnerRegistration) -> Result<()>;
    async fn poll(&self, request: &ClaimRequest, wait_seconds: u64) -> Result<LocalClaimResponse>;
    async fn report(&self, job_token: &str, report: &JobReport) -> Result<()>;
    async fn cancelled(&self, job_token: &str) -> Result<bool>;
}

/// HTTP implementation of [`RunnerApi`].
pub struct HttpRunnerApi {
    http: reqwest::Client,
    base: String,
    tokens: Arc<dyn AccessTokenProvider>,
}

impl HttpRunnerApi {
    pub fn new(server: impl Into<String>, tokens: Arc<dyn AccessTokenProvider>) -> Result<Self> {
        let base = server.into().trim_end_matches('/').to_string();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .context("build local runner HTTP client")?;
        Ok(Self { http, base, tokens })
    }
}

#[async_trait]
impl RunnerApi for HttpRunnerApi {
    async fn register(&self, registration: &RunnerRegistration) -> Result<()> {
        let token = self.tokens.access_token().await?;
        let response = self
            .http
            .post(format!("{}{RUNNER_REGISTER_PATH}", self.base))
            .bearer_auth(token)
            .json(registration)
            .send()
            .await
            .context("register local runner")?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            bail!("runner registration returned HTTP {status}: {body}");
        }
        Ok(())
    }

    async fn poll(&self, request: &ClaimRequest, wait_seconds: u64) -> Result<LocalClaimResponse> {
        let token = self.tokens.access_token().await?;
        let response = self
            .http
            .post(format!(
                "{}{RUNNER_WORK_PATH}?wait_seconds={wait_seconds}",
                self.base
            ))
            .bearer_auth(token)
            .json(request)
            .send()
            .await
            .context("poll local runner work")?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            bail!("runner work poll returned HTTP {status}: {body}");
        }
        response
            .json()
            .await
            .context("decode local runner work response")
    }

    async fn report(&self, job_token: &str, report: &JobReport) -> Result<()> {
        let response = self
            .http
            .post(format!("{}{REPORT_PATH}", self.base))
            .bearer_auth(job_token)
            .json(report)
            .send()
            .await
            .context("report local runner event")?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            bail!("runner report returned HTTP {status}: {body}");
        }
        Ok(())
    }

    async fn cancelled(&self, job_token: &str) -> Result<bool> {
        let response = self
            .http
            .get(format!("{}{RUNNER_CANCEL_PATH}", self.base))
            .bearer_auth(job_token)
            .send()
            .await
            .context("poll runner cancellation")?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            bail!("runner status returned HTTP {status}: {body}");
        }
        let signal: CancelSignal = response
            .json()
            .await
            .context("decode runner cancellation response")?;
        Ok(signal.cancel)
    }
}

/// One command invocation for the injectable command runner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub cwd: Option<PathBuf>,
    pub stdin: Option<String>,
}

/// A line of command output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandEvent {
    Stdout(String),
    Stderr(String),
}

/// Result of a command invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutcome {
    pub exit_code: i32,
    pub cancelled: bool,
}

/// Injectable command execution boundary (Podman and git in production).
#[async_trait]
pub trait CommandRunner: Send + Sync {
    async fn run(
        &self,
        spec: CommandSpec,
        events: mpsc::UnboundedSender<CommandEvent>,
        cancel: Arc<AtomicBool>,
    ) -> Result<CommandOutcome>;
}

/// Runs commands as local child processes.
#[derive(Clone, Debug, Default)]
pub struct TokioCommandRunner;

#[async_trait]
impl CommandRunner for TokioCommandRunner {
    async fn run(
        &self,
        spec: CommandSpec,
        events: mpsc::UnboundedSender<CommandEvent>,
        cancel: Arc<AtomicBool>,
    ) -> Result<CommandOutcome> {
        let mut command = Command::new(&spec.program);
        command
            .args(&spec.args)
            .envs(&spec.env)
            .stdin(if spec.stdin.is_some() {
                std::process::Stdio::piped()
            } else {
                std::process::Stdio::null()
            })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if let Some(cwd) = &spec.cwd {
            command.current_dir(cwd);
        }
        let mut child = command
            .spawn()
            .with_context(|| format!("spawn `{}`", spec.program))?;
        if let Some(stdin) = spec.stdin
            && let Some(mut handle) = child.stdin.take()
        {
            handle
                .write_all(stdin.as_bytes())
                .await
                .context("write command stdin")?;
            let _ = handle.shutdown().await;
        }
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let out_tx = events.clone();
        let err_tx = events.clone();
        let out_task = tokio::spawn(async move {
            if let Some(stdout) = stdout {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = out_tx.send(CommandEvent::Stdout(line));
                }
            }
        });
        let err_task = tokio::spawn(async move {
            if let Some(stderr) = stderr {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = err_tx.send(CommandEvent::Stderr(line));
                }
            }
        });
        drop(events);
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tick.tick().await;
        let status = loop {
            tokio::select! {
                status = child.wait() => break status.context("wait for command")?,
                _ = tick.tick() => {
                    if cancel.load(Ordering::SeqCst) {
                        let _ = child.kill().await;
                        break child.wait().await.context("wait for killed command")?;
                    }
                }
            }
        };
        let _ = out_task.await;
        let _ = err_task.await;
        let cancelled = cancel.load(Ordering::SeqCst);
        Ok(CommandOutcome {
            exit_code: status.code().unwrap_or(if cancelled { 130 } else { 1 }),
            cancelled,
        })
    }
}

/// Configuration for one local runner process.
#[derive(Clone, Debug)]
pub struct LocalRunnerConfig {
    pub server: String,
    pub runner_id: String,
    pub display_name: String,
    pub labels: Vec<String>,
    pub capacity: u32,
    pub cpu: Option<String>,
    pub version: Option<String>,
    pub poll_wait_seconds: u64,
    pub poll_interval: Duration,
    pub cancel_poll_interval: Duration,
    /// Stop after processing this many jobs (tests, or future one-shot mode).
    pub max_jobs: Option<usize>,
    /// Stop after this many polls (tests).
    pub max_polls: Option<usize>,
}

impl LocalRunnerConfig {
    pub fn new(
        server: impl Into<String>,
        runner_id: impl Into<String>,
        display_name: impl Into<String>,
        labels: Vec<String>,
    ) -> Self {
        Self {
            server: server.into(),
            runner_id: runner_id.into(),
            display_name: display_name.into(),
            labels,
            capacity: 1,
            cpu: None,
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
            poll_wait_seconds: 20,
            poll_interval: Duration::from_secs(2),
            cancel_poll_interval: Duration::from_secs(1),
            max_jobs: None,
            max_polls: None,
        }
    }

    pub fn registration(&self) -> RunnerRegistration {
        RunnerRegistration {
            runner_id: self.runner_id.clone(),
            display_name: self.display_name.clone(),
            labels: self.labels.clone(),
            capacity: self.capacity,
            version: self.version.clone(),
            cpu: self.cpu.clone(),
        }
    }

    pub fn claim_request(&self) -> ClaimRequest {
        ClaimRequest {
            runner_id: self.runner_id.clone(),
            labels: self.labels.clone(),
            // This milestone runs one job at a time per local runner.
            capacity: 1,
        }
    }
}

/// Register a local runner using its stored OIDC token.
pub async fn register_runner<A: RunnerApi + ?Sized>(
    api: &A,
    config: &LocalRunnerConfig,
) -> Result<()> {
    api.register(&config.registration())
        .await
        .context("register local runner")
}

/// Long-poll for jobs and execute them one at a time until shutdown, a job
/// limit, or a poll limit is reached.
pub async fn run_poll_loop<A: RunnerApi + ?Sized, R: CommandRunner + ?Sized>(
    config: &LocalRunnerConfig,
    api: Arc<A>,
    commands: Arc<R>,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    let mut jobs = 0usize;
    let mut polls = 0usize;
    loop {
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        if config.max_jobs.is_some_and(|max| jobs >= max)
            || config.max_polls.is_some_and(|max| polls >= max)
        {
            break;
        }
        polls += 1;
        let claim_request = config.claim_request();
        let poll = api.poll(&claim_request, config.poll_wait_seconds);
        tokio::pin!(poll);
        let mut response = None;
        loop {
            tokio::select! {
                result = &mut poll => {
                    response = Some(result);
                    break;
                }
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    if shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                }
            }
        }
        let Some(response) = response else {
            break;
        };
        match response {
            Ok(response) => {
                if let Some(assignment) = response.job {
                    let Some(spec) = response.runner else {
                        tracing::warn!(
                            job_id = assignment.job_id,
                            "server returned a job without a runner definition"
                        );
                        continue;
                    };
                    execute_job(
                        api.as_ref(),
                        commands.as_ref(),
                        config,
                        &assignment,
                        &spec,
                        &shutdown,
                    )
                    .await;
                    jobs += 1;
                    if config.max_jobs.is_some_and(|max| jobs >= max) {
                        break;
                    }
                    continue;
                }
            }
            Err(error) => {
                tracing::warn!(%error, "local runner poll failed");
            }
        }
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        sleep_interruptible(config.poll_interval, &shutdown).await;
    }
    Ok(())
}

async fn sleep_interruptible(duration: Duration, shutdown: &AtomicBool) {
    if duration.is_zero() {
        return;
    }
    let deadline = tokio::time::Instant::now() + duration;
    while !shutdown.load(Ordering::SeqCst) {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        tokio::time::sleep((deadline - now).min(Duration::from_millis(100))).await;
    }
}

/// Build the `podman run` command for one resolved step.
pub fn build_podman_run(
    runner: &LocalRunnerSpec,
    assignment: &JobAssignment,
    step: &ResolvedStep,
    workspace: &Path,
    container_name: &str,
) -> CommandSpec {
    let variables = interpolation_variables(assignment);
    let script = step
        .run
        .as_deref()
        .map(|script| interpolate(script, &variables))
        .unwrap_or_default();
    let working_directory = step
        .working_directory
        .as_deref()
        .map(|directory| interpolate(directory, &variables))
        .filter(|directory| !directory.trim().is_empty());
    let container_workdir = match working_directory.as_deref() {
        Some(directory) => format!("/workspace/{}", directory.trim_start_matches('/')),
        None => "/workspace".to_string(),
    };

    let mut env = BTreeMap::new();
    env.insert("GRIT_SERVER".to_string(), assignment.api_url.clone());
    env.insert(
        "GRIT_RUNNER_JOB_ID".to_string(),
        assignment.job_id.to_string(),
    );
    env.insert(
        "GRIT_RUNNER_JOB_TOKEN".to_string(),
        assignment.job_token.clone(),
    );
    env.insert("GRIT_TOKEN".to_string(), assignment.job_token.clone());
    env.insert("GRIT_COMMIT_SHA".to_string(), assignment.commit_sha.clone());
    env.insert("GRIT_REF".to_string(), assignment.ref_name.clone());
    env.insert(
        "GRIT_REPOSITORY".to_string(),
        format!("{}/{}", assignment.org, assignment.repo),
    );
    env.insert(
        "GIT_ASKPASS".to_string(),
        "/workspace/.grit-askpass.sh".to_string(),
    );
    env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());
    for (key, value) in &runner.env {
        env.insert(key.clone(), interpolate(value, &variables));
    }
    for (key, value) in &assignment.env {
        env.insert(key.clone(), interpolate(value, &variables));
    }
    for (key, value) in &step.env {
        env.insert(key.clone(), interpolate(value, &variables));
    }

    let mut args = vec![
        "run".to_string(),
        "--rm".to_string(),
        "--name".to_string(),
        container_name.to_string(),
        "--pull".to_string(),
        podman_pull_policy(&runner.pull_policy).to_string(),
        "--workdir".to_string(),
        container_workdir,
        "--volume".to_string(),
        format!("{}:/workspace:rw", workspace.display()),
    ];
    if runner.privileged {
        args.push("--privileged".to_string());
    }
    if let Some(cpus) = runner.cpu_limit.as_deref().and_then(podman_cpus) {
        args.push("--cpus".to_string());
        args.push(cpus);
    }
    if let Some(memory) = runner.memory_limit.as_deref().and_then(podman_memory) {
        args.push("--memory".to_string());
        args.push(memory);
    }
    for (key, value) in &env {
        args.push("--env".to_string());
        args.push(format!("{key}={value}"));
    }
    args.push(runner.image.clone());
    match step.shell.as_deref() {
        None | Some("sh") => {
            args.extend(["sh", "-e", "-c"].map(str::to_string));
            args.push(script);
        }
        Some("bash") => {
            args.extend(["bash", "-e", "-c"].map(str::to_string));
            args.push(script);
        }
        Some(shell) => {
            args.extend([shell.to_string(), "-c".to_string(), script]);
        }
    }
    CommandSpec {
        program: "podman".to_string(),
        args,
        env: BTreeMap::new(),
        cwd: None,
        stdin: None,
    }
}

fn podman_pull_policy(policy: &str) -> &str {
    match policy.trim().to_ascii_lowercase().as_str() {
        "always" => "always",
        "never" => "never",
        "ifnotpresent" | "if-not-present" | "missing" => "missing",
        _ => "missing",
    }
}

fn podman_cpus(quantity: &str) -> Option<String> {
    let value = quantity.trim();
    if value.is_empty() {
        return None;
    }
    if let Some(millis) = value.strip_suffix('m') {
        let millis: u64 = millis.parse().ok()?;
        let cpus = millis as f64 / 1000.0;
        return Some(trim_float(cpus));
    }
    value.parse::<f64>().ok().map(trim_float)
}

fn trim_float(value: f64) -> String {
    let formatted = format!("{value:.6}");
    formatted
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_string()
}

fn podman_memory(quantity: &str) -> Option<String> {
    let value = quantity.trim();
    if value.is_empty() {
        return None;
    }
    for (suffix, replacement) in [
        ("Gi", "g"),
        ("Mi", "m"),
        ("Ki", "k"),
        ("G", "g"),
        ("M", "m"),
        ("K", "k"),
    ] {
        if let Some(number) = value.strip_suffix(suffix) {
            if number.is_empty() || !number.chars().all(|ch| ch.is_ascii_digit()) {
                return None;
            }
            return Some(format!("{number}{replacement}"));
        }
    }
    value
        .chars()
        .all(|ch| ch.is_ascii_digit())
        .then(|| value.to_string())
}

fn cleanup_podman_container(container_name: &str) -> CommandSpec {
    CommandSpec {
        program: "podman".to_string(),
        args: vec![
            "rm".to_string(),
            "-f".to_string(),
            container_name.to_string(),
        ],
        env: BTreeMap::new(),
        cwd: None,
        stdin: None,
    }
}

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn create() -> Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "grit-local-runner-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&path)
            .with_context(|| format!("create runner workspace {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("chmod runner workspace {}", path.display()))?;
        }
        Ok(Self { path })
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn execute_job<A: RunnerApi + ?Sized, R: CommandRunner + ?Sized>(
    api: &A,
    commands: &R,
    config: &LocalRunnerConfig,
    assignment: &JobAssignment,
    runner: &LocalRunnerSpec,
    shutdown: &AtomicBool,
) {
    let result = execute_job_inner(api, commands, config, assignment, runner, shutdown).await;
    if let Err(error) = result {
        report_event(
            api,
            assignment,
            config,
            ReportEvent::Log {
                index: None,
                stream: LogStream::Stderr,
                line: format!("grit local runner: {error:#}"),
                ts: now(),
            },
        )
        .await;
        report_event(
            api,
            assignment,
            config,
            ReportEvent::JobFinished {
                status: JobStatus::Failure,
                exit_code: Some(1),
                finished_at: now(),
            },
        )
        .await;
    }
}

async fn execute_job_inner<A: RunnerApi + ?Sized, R: CommandRunner + ?Sized>(
    api: &A,
    commands: &R,
    config: &LocalRunnerConfig,
    assignment: &JobAssignment,
    runner: &LocalRunnerSpec,
    shutdown: &AtomicBool,
) -> Result<()> {
    report_event(
        api,
        assignment,
        config,
        ReportEvent::JobStarted { started_at: now() },
    )
    .await;
    let workspace = TempWorkspace::create()?;
    let askpass = workspace.path.join(".grit-askpass.sh");
    std::fs::write(
        &askpass,
        "#!/bin/sh\ncase \"$1\" in\n  *Username*) printf '%s\\n' x-access-token ;;\n  *) printf '%s\\n' \"$GRIT_TOKEN\" ;;\nesac\n",
    )
    .context("write git askpass helper")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700))
            .context("chmod git askpass helper")?;
    }

    let mut previous_success = true;
    let mut any_failure = false;
    for (position, step) in assignment.steps.iter().enumerate() {
        if shutdown.load(Ordering::SeqCst) || is_cancelled(api, assignment).await {
            terminate_remaining(api, assignment, config, position, StepStatus::Skipped).await;
            report_event(
                api,
                assignment,
                config,
                ReportEvent::JobFinished {
                    status: JobStatus::Cancelled,
                    exit_code: Some(130),
                    finished_at: now(),
                },
            )
            .await;
            return Ok(());
        }
        let index = step.index;
        if !should_run(step.condition.as_deref(), previous_success) {
            report_event(
                api,
                assignment,
                config,
                ReportEvent::StepFinished {
                    index,
                    status: StepStatus::Skipped,
                    exit_code: None,
                    finished_at: now(),
                },
            )
            .await;
            continue;
        }
        report_event(
            api,
            assignment,
            config,
            ReportEvent::StepStarted {
                index,
                started_at: now(),
            },
        )
        .await;
        let cancel = Arc::new(AtomicBool::new(false));
        let result = execute_step(
            api,
            commands,
            config,
            assignment,
            runner,
            step,
            &workspace.path,
            cancel.clone(),
            shutdown,
        )
        .await;
        let cancelled = cancel.load(Ordering::SeqCst)
            || shutdown.load(Ordering::SeqCst)
            || is_cancelled(api, assignment).await;
        match result {
            Ok(Some(0)) if !cancelled => {
                report_event(
                    api,
                    assignment,
                    config,
                    ReportEvent::StepFinished {
                        index,
                        status: StepStatus::Success,
                        exit_code: Some(0),
                        finished_at: now(),
                    },
                )
                .await;
            }
            Ok(exit_code) => {
                let code = exit_code.unwrap_or(1);
                let status = if cancelled {
                    StepStatus::Cancelled
                } else {
                    StepStatus::Failure
                };
                report_event(
                    api,
                    assignment,
                    config,
                    ReportEvent::StepFinished {
                        index,
                        status,
                        exit_code: Some(code),
                        finished_at: now(),
                    },
                )
                .await;
                if cancelled {
                    terminate_remaining(api, assignment, config, position + 1, StepStatus::Skipped)
                        .await;
                    report_event(
                        api,
                        assignment,
                        config,
                        ReportEvent::JobFinished {
                            status: JobStatus::Cancelled,
                            exit_code: Some(130),
                            finished_at: now(),
                        },
                    )
                    .await;
                    return Ok(());
                }
                previous_success = false;
                any_failure = true;
                if !step.continue_on_error {
                    terminate_remaining(api, assignment, config, position + 1, StepStatus::Skipped)
                        .await;
                    break;
                }
            }
            Err(error) => {
                let cancelled = cancel.load(Ordering::SeqCst)
                    || shutdown.load(Ordering::SeqCst)
                    || is_cancelled(api, assignment).await;
                let status = if cancelled {
                    StepStatus::Cancelled
                } else {
                    StepStatus::Failure
                };
                report_event(
                    api,
                    assignment,
                    config,
                    ReportEvent::Log {
                        index: Some(index),
                        stream: LogStream::Stderr,
                        line: format!("grit local runner: {error:#}"),
                        ts: now(),
                    },
                )
                .await;
                report_event(
                    api,
                    assignment,
                    config,
                    ReportEvent::StepFinished {
                        index,
                        status,
                        exit_code: Some(if cancelled { 130 } else { 1 }),
                        finished_at: now(),
                    },
                )
                .await;
                if cancelled {
                    terminate_remaining(api, assignment, config, position + 1, StepStatus::Skipped)
                        .await;
                    report_event(
                        api,
                        assignment,
                        config,
                        ReportEvent::JobFinished {
                            status: JobStatus::Cancelled,
                            exit_code: Some(130),
                            finished_at: now(),
                        },
                    )
                    .await;
                    return Ok(());
                }
                previous_success = false;
                any_failure = true;
                if !step.continue_on_error {
                    terminate_remaining(api, assignment, config, position + 1, StepStatus::Skipped)
                        .await;
                    break;
                }
            }
        }
    }
    let cancelled = shutdown.load(Ordering::SeqCst) || is_cancelled(api, assignment).await;
    let status = if cancelled {
        JobStatus::Cancelled
    } else if any_failure {
        JobStatus::Failure
    } else {
        JobStatus::Success
    };
    let exit_code = match status {
        JobStatus::Success => 0,
        JobStatus::Cancelled => 130,
        _ => 1,
    };
    report_event(
        api,
        assignment,
        config,
        ReportEvent::JobFinished {
            status,
            exit_code: Some(exit_code),
            finished_at: now(),
        },
    )
    .await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn execute_step<A: RunnerApi + ?Sized, R: CommandRunner + ?Sized>(
    api: &A,
    commands: &R,
    config: &LocalRunnerConfig,
    assignment: &JobAssignment,
    runner: &LocalRunnerSpec,
    step: &ResolvedStep,
    workspace: &Path,
    cancel: Arc<AtomicBool>,
    shutdown: &AtomicBool,
) -> Result<Option<i32>> {
    if let Some(uses) = &step.uses {
        if is_checkout_uses(uses) {
            return perform_checkout(
                api, commands, config, assignment, step, workspace, cancel, shutdown,
            )
            .await;
        }
        bail!("unsupported built-in action `{uses}`");
    }
    if step.run.is_none() {
        bail!("step has neither `run` nor `uses`");
    }
    let variables = interpolation_variables(assignment);
    if let Some(directory) = &step.working_directory {
        let directory = interpolate(directory, &variables);
        std::fs::create_dir_all(workspace.join(directory.trim_start_matches('/')))
            .context("create step working directory")?;
    }
    let container_name = format!(
        "grit-local-{}-{}-{}",
        assignment.job_id,
        step.index,
        std::process::id()
    );
    let spec = build_podman_run(runner, assignment, step, workspace, &container_name);
    let outcome = run_command_streaming(
        api,
        commands,
        config,
        assignment,
        step.index,
        spec,
        cancel.clone(),
        shutdown,
    )
    .await?;
    if outcome.cancelled || cancel.load(Ordering::SeqCst) {
        cleanup_container(commands, &container_name).await;
        return Ok(Some(130));
    }
    Ok(Some(outcome.exit_code))
}

#[allow(clippy::too_many_arguments)]
async fn perform_checkout<A: RunnerApi + ?Sized, R: CommandRunner + ?Sized>(
    api: &A,
    commands: &R,
    config: &LocalRunnerConfig,
    assignment: &JobAssignment,
    step: &ResolvedStep,
    workspace: &Path,
    cancel: Arc<AtomicBool>,
    shutdown: &AtomicBool,
) -> Result<Option<i32>> {
    let variables = interpolation_variables(assignment);
    let directory = step
        .with
        .get("path")
        .map(|path| workspace.join(interpolate(path, &variables)))
        .unwrap_or_else(|| workspace.to_path_buf());
    std::fs::create_dir_all(&directory).context("create checkout directory")?;
    let askpass = workspace.join(".grit-askpass.sh");
    let git_args: [&[&str]; 1] = [&["init", "-q"]];
    for args in git_args {
        if let Some(code) = run_git(
            api,
            commands,
            config,
            assignment,
            step.index,
            &directory,
            &askpass,
            args,
            cancel.clone(),
            shutdown,
        )
        .await?
        {
            return Ok(Some(code));
        }
    }
    let has_origin = run_git(
        api,
        commands,
        config,
        assignment,
        step.index,
        &directory,
        &askpass,
        &["remote", "get-url", "origin"],
        cancel.clone(),
        shutdown,
    )
    .await;
    match has_origin {
        Ok(None) => {
            run_git(
                api,
                commands,
                config,
                assignment,
                step.index,
                &directory,
                &askpass,
                &["remote", "set-url", "origin", assignment.git_url.as_str()],
                cancel.clone(),
                shutdown,
            )
            .await?;
        }
        Err(_) => {
            run_git(
                api,
                commands,
                config,
                assignment,
                step.index,
                &directory,
                &askpass,
                &["remote", "add", "origin", assignment.git_url.as_str()],
                cancel.clone(),
                shutdown,
            )
            .await?;
        }
        Ok(Some(code)) => return Ok(Some(code)),
    }
    let depth = step
        .with
        .get("fetch-depth")
        .map(String::as_str)
        .unwrap_or("1");
    let mut fetch = vec!["fetch", "--no-tags"];
    if depth != "0" {
        fetch.push("--depth");
        fetch.push(depth);
    }
    fetch.push("origin");
    fetch.push(assignment.ref_name.as_str());
    let fetched = run_git(
        api,
        commands,
        config,
        assignment,
        step.index,
        &directory,
        &askpass,
        &fetch,
        cancel.clone(),
        shutdown,
    )
    .await;
    match fetched {
        Ok(Some(code)) => return Ok(Some(code)),
        Ok(None) => {}
        Err(_) => {
            if let Some(code) = run_git(
                api,
                commands,
                config,
                assignment,
                step.index,
                &directory,
                &askpass,
                &[
                    "fetch",
                    "--no-tags",
                    "origin",
                    assignment.commit_sha.as_str(),
                ],
                cancel.clone(),
                shutdown,
            )
            .await?
            {
                return Ok(Some(code));
            }
        }
    }
    match run_git(
        api,
        commands,
        config,
        assignment,
        step.index,
        &directory,
        &askpass,
        &["checkout", "-q", "--detach", assignment.commit_sha.as_str()],
        cancel.clone(),
        shutdown,
    )
    .await
    {
        Ok(None) => Ok(Some(0)),
        Ok(Some(code)) => Ok(Some(code)),
        Err(_) => {
            let fallback = run_git(
                api,
                commands,
                config,
                assignment,
                step.index,
                &directory,
                &askpass,
                &["checkout", "-q", "FETCH_HEAD"],
                cancel.clone(),
                shutdown,
            )
            .await?;
            Ok(Some(fallback.unwrap_or(0)))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_git<A: RunnerApi + ?Sized, R: CommandRunner + ?Sized>(
    api: &A,
    commands: &R,
    config: &LocalRunnerConfig,
    assignment: &JobAssignment,
    step_index: usize,
    directory: &Path,
    askpass: &Path,
    args: &[&str],
    cancel: Arc<AtomicBool>,
    shutdown: &AtomicBool,
) -> Result<Option<i32>> {
    let mut env = BTreeMap::new();
    env.insert("GIT_ASKPASS".to_string(), askpass.display().to_string());
    env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());
    let spec = CommandSpec {
        program: "git".to_string(),
        args: args.iter().map(|arg| (*arg).to_string()).collect(),
        env,
        cwd: Some(directory.to_path_buf()),
        stdin: None,
    };
    let outcome = run_command_streaming(
        api,
        commands,
        config,
        assignment,
        step_index,
        spec,
        cancel.clone(),
        shutdown,
    )
    .await?;
    if outcome.cancelled || cancel.load(Ordering::SeqCst) {
        return Ok(Some(130));
    }
    if outcome.exit_code != 0 {
        bail!(
            "git {} failed with exit code {}",
            args.join(" "),
            outcome.exit_code
        );
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
async fn run_command_streaming<A: RunnerApi + ?Sized, R: CommandRunner + ?Sized>(
    api: &A,
    commands: &R,
    config: &LocalRunnerConfig,
    assignment: &JobAssignment,
    step_index: usize,
    spec: CommandSpec,
    cancel: Arc<AtomicBool>,
    shutdown: &AtomicBool,
) -> Result<CommandOutcome> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let run = commands.run(spec, tx, cancel.clone());
    tokio::pin!(run);
    let mut tick = tokio::time::interval(config.cancel_poll_interval);
    tick.tick().await;
    let outcome = loop {
        tokio::select! {
            outcome = &mut run => break outcome?,
            Some(event) = rx.recv() => {
                report_command_event(api, assignment, config, step_index, event).await;
            }
            _ = tick.tick() => {
                if shutdown.load(Ordering::SeqCst) {
                    cancel.store(true, Ordering::SeqCst);
                }
                if !cancel.load(Ordering::SeqCst) && is_cancelled(api, assignment).await {
                    cancel.store(true, Ordering::SeqCst);
                }
            }
        }
    };
    while let Ok(event) = rx.try_recv() {
        report_command_event(api, assignment, config, step_index, event).await;
    }
    Ok(outcome)
}

async fn report_command_event<A: RunnerApi + ?Sized>(
    api: &A,
    assignment: &JobAssignment,
    config: &LocalRunnerConfig,
    step_index: usize,
    event: CommandEvent,
) {
    let (stream, line) = match event {
        CommandEvent::Stdout(line) => (LogStream::Stdout, line),
        CommandEvent::Stderr(line) => (LogStream::Stderr, line),
    };
    report_event(
        api,
        assignment,
        config,
        ReportEvent::Log {
            index: Some(step_index),
            stream,
            line,
            ts: now(),
        },
    )
    .await;
}

async fn cleanup_container<R: CommandRunner + ?Sized>(commands: &R, container_name: &str) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let spec = cleanup_podman_container(container_name);
    let outcome = commands.run(spec, tx, cancel).await;
    while rx.try_recv().is_ok() {}
    match outcome {
        Ok(outcome) if outcome.exit_code == 0 => {
            tracing::debug!(container_name, "removed cancelled local runner container");
        }
        Ok(outcome) => {
            tracing::warn!(
                container_name,
                exit_code = outcome.exit_code,
                "podman rm -f for cancelled container returned nonzero"
            );
        }
        Err(error) => {
            tracing::warn!(container_name, %error, "podman rm -f for cancelled container failed");
        }
    }
}

async fn terminate_remaining<A: RunnerApi + ?Sized>(
    api: &A,
    assignment: &JobAssignment,
    config: &LocalRunnerConfig,
    start: usize,
    status: StepStatus,
) {
    for step in assignment.steps.iter().skip(start) {
        report_event(
            api,
            assignment,
            config,
            ReportEvent::StepFinished {
                index: step.index,
                status,
                exit_code: None,
                finished_at: now(),
            },
        )
        .await;
    }
}

async fn report_event<A: RunnerApi + ?Sized>(
    api: &A,
    assignment: &JobAssignment,
    config: &LocalRunnerConfig,
    event: ReportEvent,
) {
    let report = JobReport {
        job_id: assignment.job_id,
        runner_id: config.runner_id.clone(),
        event,
    };
    if let Err(error) = api.report(&assignment.job_token, &report).await {
        tracing::warn!(%error, job_id = assignment.job_id, "runner report failed");
    }
}

async fn is_cancelled<A: RunnerApi + ?Sized>(api: &A, assignment: &JobAssignment) -> bool {
    match api.cancelled(&assignment.job_token).await {
        Ok(cancel) => cancel,
        Err(error) => {
            tracing::warn!(%error, job_id = assignment.job_id, "poll runner cancellation failed");
            false
        }
    }
}

fn is_checkout_uses(uses: &str) -> bool {
    uses.starts_with("actions/checkout@")
        || uses.starts_with("grit/checkout@")
        || uses == "checkout"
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

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Persisted state for a local runner process.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerState {
    pub runner_id: String,
    pub name: String,
    pub server: String,
    pub labels: Vec<String>,
    pub capacity: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<String>,
    pub pid: u32,
    pub started_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_file: Option<PathBuf>,
}

/// A loaded state file and its location.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerStateRecord {
    pub state_file: PathBuf,
    #[serde(flatten)]
    pub state: RunnerState,
}

impl RunnerStateRecord {
    pub fn running(&self) -> bool {
        is_process_alive(self.state.pid)
    }
}

/// Directory for local runner state and log files.
///
/// `$GRIT_RUNNER_STATE_DIR` overrides `$XDG_STATE_HOME/grit/runners`, which
/// overrides `$HOME/.local/state/grit/runners`.
pub fn state_dir() -> Result<PathBuf> {
    let dir = if let Some(dir) = std::env::var_os("GRIT_RUNNER_STATE_DIR")
        && !dir.is_empty()
    {
        PathBuf::from(dir)
    } else if let Some(state_home) = std::env::var_os("XDG_STATE_HOME")
        && !state_home.is_empty()
    {
        PathBuf::from(state_home).join("grit").join("runners")
    } else {
        let home = std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .ok_or_else(|| {
                anyhow!("HOME is not set; set GRIT_RUNNER_STATE_DIR or XDG_STATE_HOME")
            })?;
        PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("grit")
            .join("runners")
    };
    ensure_private_dir(&dir)?;
    Ok(dir)
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("create runner state directory {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod runner state directory {}", dir.display()))?;
    }
    Ok(())
}

fn sanitize_runner_name(name: &str) -> String {
    let sanitized: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "runner".to_string()
    } else {
        sanitized
    }
}

pub fn state_file_path(name: &str) -> Result<PathBuf> {
    Ok(state_dir()?.join(format!("{}.json", sanitize_runner_name(name))))
}

pub fn log_file_path(name: &str) -> Result<PathBuf> {
    Ok(state_dir()?.join(format!("{}.log", sanitize_runner_name(name))))
}

pub fn write_runner_state(state: &RunnerState) -> Result<PathBuf> {
    let path = state_file_path(&state.name)?;
    let data = serde_json::to_vec_pretty(state).context("serialize runner state")?;
    write_private_file(&path, &data)?;
    Ok(path)
}

pub fn write_private_file(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write as _;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true).mode(0o600);
        let mut file = options
            .open(path)
            .with_context(|| format!("open runner file {}", path.display()))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod runner file {}", path.display()))?;
        file.write_all(data)
            .with_context(|| format!("write runner file {}", path.display()))?;
        file.flush()
            .with_context(|| format!("flush runner file {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let mut file = std::fs::File::create(path)
            .with_context(|| format!("open runner file {}", path.display()))?;
        file.write_all(data)
            .with_context(|| format!("write runner file {}", path.display()))?;
        file.flush()
            .with_context(|| format!("flush runner file {}", path.display()))?;
    }
    Ok(())
}

pub fn read_runner_state(path: &Path) -> Result<RunnerState> {
    let bytes =
        std::fs::read(path).with_context(|| format!("read runner state {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parse runner state {}", path.display()))
}

pub fn list_runner_states() -> Result<Vec<RunnerStateRecord>> {
    let dir = state_dir()?;
    let mut records = Vec::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(records),
        Err(error) => return Err(error).with_context(|| format!("read {}", dir.display())),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        match read_runner_state(&path) {
            Ok(state) => records.push(RunnerStateRecord {
                state_file: path,
                state,
            }),
            Err(error) => tracing::warn!(%error, "ignoring unreadable runner state"),
        }
    }
    records.sort_by(|left, right| left.state.name.cmp(&right.state.name));
    Ok(records)
}

pub fn remove_runner_state_if_pid(name: &str, pid: u32) -> Result<()> {
    let path = state_file_path(name)?;
    if let Ok(state) = read_runner_state(&path)
        && state.pid == pid
    {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("remove runner state {}", path.display()));
            }
        }
    }
    Ok(())
}

pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    #[cfg(unix)]
    {
        // Signal 0 checks existence and permission without delivering a signal.
        let result = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if result == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Send SIGTERM to a local runner process.
pub fn terminate_process(pid: u32) -> Result<()> {
    if pid == 0 || pid > i32::MAX as u32 {
        bail!("invalid runner pid {pid}");
    }
    #[cfg(unix)]
    {
        let result = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        if result == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error()).context(format!("send SIGTERM to pid {pid}"))
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        bail!("stopping local runners is only supported on Unix");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci::protocol::ResolvedStep;
    use std::sync::Mutex;

    fn runner_spec() -> LocalRunnerSpec {
        LocalRunnerSpec {
            name: "nixos".to_string(),
            labels: vec!["nixos".to_string()],
            image: "cr.example/runners/nixos:latest".to_string(),
            pull_policy: "Always".to_string(),
            privileged: true,
            cpu_limit: Some("2".to_string()),
            memory_limit: Some("1Gi".to_string()),
            timeout_seconds: 600,
            env: BTreeMap::from([("CARGO_BUILD_JOBS".to_string(), "2".to_string())]),
        }
    }

    fn step(index: usize, script: &str) -> ResolvedStep {
        ResolvedStep {
            index,
            id: None,
            name: format!("step {index}"),
            run: Some(script.to_string()),
            uses: None,
            with: BTreeMap::new(),
            env: BTreeMap::new(),
            condition: None,
            shell: None,
            working_directory: None,
            continue_on_error: false,
        }
    }

    fn assignment(steps: Vec<ResolvedStep>) -> JobAssignment {
        JobAssignment {
            job_id: 42,
            run_id: 7,
            org: "acme".to_string(),
            repo: "widget".to_string(),
            workflow_path: ".grit/workflows/ci.yml".to_string(),
            workflow_name: Some("CI".to_string()),
            job_key: "build".to_string(),
            job_name: "Build".to_string(),
            run_number: 1,
            attempt: 1,
            ref_name: "refs/heads/main".to_string(),
            ref_short: "main".to_string(),
            commit_sha: "abc123".to_string(),
            event: "push".to_string(),
            actor_subject: "user:alice".to_string(),
            actor_name: Some("Alice".to_string()),
            default_branch: "refs/heads/main".to_string(),
            git_url: "https://grit.example/acme/widget.git".to_string(),
            api_url: "https://grit.example".to_string(),
            job_token: "job-token".to_string(),
            token_expires_at: Some(1234),
            env: BTreeMap::from([("JOB_ENV".to_string(), "job".to_string())]),
            steps,
            timeout_seconds: 600,
            checkout_enabled: true,
            labels: vec!["nixos".to_string()],
        }
    }

    #[test]
    fn builds_podman_run_command_from_runner_spec_and_step() {
        let assignment = assignment(vec![step(0, "echo ${{ github.ref_name }}")]);
        let mut step = assignment.steps[0].clone();
        step.working_directory = Some("sub".to_string());
        step.env.insert("STEP_ENV".to_string(), "step".to_string());
        let spec = build_podman_run(
            &runner_spec(),
            &assignment,
            &step,
            Path::new("/tmp/ws"),
            "grit-local-42-0",
        );
        assert_eq!(spec.program, "podman");
        let args = &spec.args;
        assert_eq!(args[0], "run");
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--name", "grit-local-42-0"])
        );
        assert!(args.windows(2).any(|pair| pair == ["--pull", "always"]));
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--workdir", "/workspace/sub"])
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--volume", "/tmp/ws:/workspace:rw"])
        );
        assert!(args.iter().any(|arg| arg == "--privileged"));
        assert!(args.windows(2).any(|pair| pair == ["--cpus", "2"]));
        assert!(args.windows(2).any(|pair| pair == ["--memory", "1g"]));
        assert!(args.iter().any(|arg| arg == "GRIT_TOKEN=job-token"));
        assert!(args.iter().any(|arg| arg == "CARGO_BUILD_JOBS=2"));
        assert!(args.iter().any(|arg| arg == "JOB_ENV=job"));
        assert!(args.iter().any(|arg| arg == "STEP_ENV=step"));
        assert!(
            args.iter()
                .any(|arg| arg == "GIT_ASKPASS=/workspace/.grit-askpass.sh")
        );
        let image_pos = args
            .iter()
            .position(|arg| arg == "cr.example/runners/nixos:latest")
            .expect("image argument");
        assert_eq!(&args[image_pos + 1..image_pos + 4], ["sh", "-e", "-c"]);
        assert_eq!(args.last().unwrap(), "echo main");
    }

    #[test]
    fn podman_command_omits_privileged_and_honours_pull_policy_and_working_dir() {
        let mut runner = runner_spec();
        runner.privileged = false;
        runner.pull_policy = "IfNotPresent".to_string();
        runner.cpu_limit = None;
        runner.memory_limit = None;
        let mut assignment = assignment(vec![step(0, "true")]);
        let mut step = assignment.steps[0].clone();
        step.shell = Some("bash".to_string());
        step.working_directory = Some("nested/dir".to_string());
        assignment.steps[0] = step.clone();
        let spec = build_podman_run(&runner, &assignment, &step, Path::new("/tmp/ws"), "name");
        assert!(!spec.args.iter().any(|arg| arg == "--privileged"));
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["--pull", "missing"])
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["--workdir", "/workspace/nested/dir"])
        );
        assert!(
            spec.args
                .windows(2)
                .any(|pair| pair == ["--env", "GRIT_REF=refs/heads/main"])
        );
        let image_pos = spec
            .args
            .iter()
            .position(|arg| arg == "cr.example/runners/nixos:latest")
            .unwrap();
        assert_eq!(
            &spec.args[image_pos + 1..image_pos + 4],
            ["bash", "-e", "-c"]
        );
    }

    #[derive(Default)]
    struct FakeApi {
        registered: Mutex<Vec<RunnerRegistration>>,
        polls: Mutex<usize>,
        responses: Mutex<Vec<LocalClaimResponse>>,
        reports: Mutex<Vec<JobReport>>,
        cancel_calls: Mutex<usize>,
        cancel_after: Mutex<Option<usize>>,
    }

    #[async_trait]
    impl RunnerApi for FakeApi {
        async fn register(&self, registration: &RunnerRegistration) -> Result<()> {
            self.registered.lock().unwrap().push(registration.clone());
            Ok(())
        }

        async fn poll(
            &self,
            _request: &ClaimRequest,
            _wait_seconds: u64,
        ) -> Result<LocalClaimResponse> {
            *self.polls.lock().unwrap() += 1;
            let mut responses = self.responses.lock().unwrap();
            if responses.is_empty() {
                Ok(LocalClaimResponse {
                    job: None,
                    runner: None,
                })
            } else {
                Ok(responses.remove(0))
            }
        }

        async fn report(&self, _job_token: &str, report: &JobReport) -> Result<()> {
            self.reports.lock().unwrap().push(report.clone());
            Ok(())
        }

        async fn cancelled(&self, _job_token: &str) -> Result<bool> {
            let mut calls = self.cancel_calls.lock().unwrap();
            *calls += 1;
            let after = *self.cancel_after.lock().unwrap();
            Ok(after.is_some_and(|after| *calls > after))
        }
    }

    #[derive(Default)]
    struct FakeCommands {
        specs: Mutex<Vec<CommandSpec>>,
        outcomes: Mutex<Vec<CommandOutcome>>,
        output: Mutex<Vec<CommandEvent>>,
        wait_for_cancel: AtomicBool,
    }

    #[async_trait]
    impl CommandRunner for FakeCommands {
        async fn run(
            &self,
            spec: CommandSpec,
            events: mpsc::UnboundedSender<CommandEvent>,
            cancel: Arc<AtomicBool>,
        ) -> Result<CommandOutcome> {
            let is_run =
                spec.program == "podman" && spec.args.first().map(String::as_str) == Some("run");
            self.specs.lock().unwrap().push(spec);
            if !is_run {
                return Ok(CommandOutcome {
                    exit_code: 0,
                    cancelled: false,
                });
            }
            for event in self.output.lock().unwrap().drain(..) {
                let _ = events.send(event);
            }
            if self.wait_for_cancel.load(Ordering::SeqCst) {
                while !cancel.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                return Ok(CommandOutcome {
                    exit_code: 130,
                    cancelled: true,
                });
            }
            let mut outcomes = self.outcomes.lock().unwrap();
            Ok(if outcomes.is_empty() {
                CommandOutcome {
                    exit_code: 0,
                    cancelled: false,
                }
            } else {
                outcomes.remove(0)
            })
        }
    }

    fn config() -> LocalRunnerConfig {
        LocalRunnerConfig {
            poll_wait_seconds: 0,
            poll_interval: Duration::from_millis(5),
            cancel_poll_interval: Duration::from_millis(5),
            max_jobs: Some(1),
            max_polls: Some(4),
            ..LocalRunnerConfig::new(
                "http://grit.test",
                "local-test",
                "Local test",
                vec!["nixos".to_string()],
            )
        }
    }

    #[tokio::test]
    async fn registration_has_name_labels_capacity_cpu_and_version() {
        let api = Arc::new(FakeApi::default());
        let commands = Arc::new(FakeCommands::default());
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut config = config();
        config.labels = vec!["nixos".to_string(), "linux".to_string()];
        config.capacity = 2;
        config.cpu = Some("4".to_string());
        config.max_polls = Some(1);
        register_runner(api.as_ref(), &config).await.unwrap();
        run_poll_loop(&config, api.clone(), commands, shutdown)
            .await
            .unwrap();
        let registered = api.registered.lock().unwrap();
        assert_eq!(registered.len(), 1);
        assert_eq!(registered[0].runner_id, "local-test");
        assert_eq!(registered[0].display_name, "Local test");
        assert_eq!(registered[0].labels, vec!["nixos", "linux"]);
        assert_eq!(registered[0].capacity, 2);
        assert_eq!(registered[0].cpu.as_deref(), Some("4"));
        assert!(registered[0].version.is_some());
    }

    #[tokio::test]
    async fn claims_one_job_streams_logs_and_reports_success() {
        let api = Arc::new(FakeApi::default());
        let commands = Arc::new(FakeCommands::default());
        let assignment = assignment(vec![step(0, "echo hello")]);
        *api.responses.lock().unwrap() = vec![LocalClaimResponse {
            job: Some(assignment.clone()),
            runner: Some(runner_spec()),
        }];
        *commands.outcomes.lock().unwrap() = vec![CommandOutcome {
            exit_code: 0,
            cancelled: false,
        }];
        *commands.output.lock().unwrap() = vec![
            CommandEvent::Stdout("hello".to_string()),
            CommandEvent::Stderr("warning".to_string()),
        ];
        let shutdown = Arc::new(AtomicBool::new(false));
        run_poll_loop(&config(), api.clone(), commands.clone(), shutdown)
            .await
            .unwrap();
        let specs = commands.specs.lock().unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].program, "podman");
        assert!(
            specs[0]
                .args
                .contains(&"cr.example/runners/nixos:latest".to_string())
        );
        let reports = api.reports.lock().unwrap();
        let events: Vec<&ReportEvent> = reports.iter().map(|report| &report.event).collect();
        assert!(matches!(
            events.first(),
            Some(ReportEvent::JobStarted { .. })
        ));
        assert!(
            events
                .iter()
                .any(|event| matches!(event, ReportEvent::StepStarted { index: 0, .. }))
        );
        assert!(events.iter().any(|event| matches!(
            event,
            ReportEvent::Log {
                index: Some(0),
                stream: LogStream::Stdout,
                line,
                ..
            } if line == "hello"
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            ReportEvent::Log {
                index: Some(0),
                stream: LogStream::Stderr,
                line,
                ..
            } if line == "warning"
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            ReportEvent::StepFinished {
                index: 0,
                status: StepStatus::Success,
                exit_code: Some(0),
                ..
            }
        )));
        assert!(matches!(
            events.last(),
            Some(ReportEvent::JobFinished {
                status: JobStatus::Success,
                exit_code: Some(0),
                ..
            })
        ));
        assert!(
            reports
                .iter()
                .all(|report| report.runner_id == "local-test")
        );
    }

    #[tokio::test]
    async fn failing_step_reports_failure_and_skips_remaining_steps() {
        let api = Arc::new(FakeApi::default());
        let commands = Arc::new(FakeCommands::default());
        let assignment = assignment(vec![step(0, "false"), step(1, "echo never")]);
        *api.responses.lock().unwrap() = vec![LocalClaimResponse {
            job: Some(assignment),
            runner: Some(runner_spec()),
        }];
        *commands.outcomes.lock().unwrap() = vec![CommandOutcome {
            exit_code: 7,
            cancelled: false,
        }];
        let shutdown = Arc::new(AtomicBool::new(false));
        run_poll_loop(&config(), api.clone(), commands.clone(), shutdown)
            .await
            .unwrap();
        assert_eq!(commands.specs.lock().unwrap().len(), 1);
        let reports = api.reports.lock().unwrap();
        assert!(reports.iter().any(|report| matches!(
            &report.event,
            ReportEvent::StepFinished {
                index: 0,
                status: StepStatus::Failure,
                exit_code: Some(7),
                ..
            }
        )));
        assert!(reports.iter().any(|report| matches!(
            &report.event,
            ReportEvent::StepFinished {
                index: 1,
                status: StepStatus::Skipped,
                ..
            }
        )));
        assert!(matches!(
            reports.last().map(|report| &report.event),
            Some(ReportEvent::JobFinished {
                status: JobStatus::Failure,
                exit_code: Some(1),
                ..
            })
        ));
    }

    #[tokio::test]
    async fn cancellation_kills_container_cleans_up_and_reports_cancelled() {
        let api = Arc::new(FakeApi::default());
        let commands = Arc::new(FakeCommands::default());
        commands.wait_for_cancel.store(true, Ordering::SeqCst);
        *api.cancel_after.lock().unwrap() = Some(1);
        let assignment = assignment(vec![step(0, "sleep 30")]);
        *api.responses.lock().unwrap() = vec![LocalClaimResponse {
            job: Some(assignment),
            runner: Some(runner_spec()),
        }];
        let shutdown = Arc::new(AtomicBool::new(false));
        run_poll_loop(&config(), api.clone(), commands.clone(), shutdown)
            .await
            .unwrap();
        let specs = commands.specs.lock().unwrap();
        assert_eq!(specs.len(), 2, "run plus podman rm -f cleanup");
        assert_eq!(specs[0].program, "podman");
        assert_eq!(specs[1].program, "podman");
        assert_eq!(&specs[1].args[0..2], ["rm", "-f"]);
        assert!(specs[1].args[2].starts_with("grit-local-42-0-"));
        let reports = api.reports.lock().unwrap();
        assert!(reports.iter().any(|report| matches!(
            &report.event,
            ReportEvent::StepFinished {
                status: StepStatus::Cancelled,
                ..
            }
        )));
        assert!(matches!(
            reports.last().map(|report| &report.event),
            Some(ReportEvent::JobFinished {
                status: JobStatus::Cancelled,
                exit_code: Some(130),
                ..
            })
        ));
    }

    #[test]
    fn state_files_are_private_and_discovered() {
        let dir = tempfile::tempdir().unwrap();
        let old = std::env::var_os("GRIT_RUNNER_STATE_DIR");
        // SAFETY: this unit test serializes its environment mutation with a
        // single test function; no other test reads this variable here.
        unsafe {
            std::env::set_var("GRIT_RUNNER_STATE_DIR", dir.path());
        }
        let state = RunnerState {
            runner_id: "local-test".to_string(),
            name: "my runner".to_string(),
            server: "http://grit.test".to_string(),
            labels: vec!["nixos".to_string()],
            capacity: 1,
            cpu: Some("4".to_string()),
            pid: std::process::id(),
            started_at: now(),
            log_file: Some(dir.path().join("my_runner.log")),
        };
        let path = write_runner_state(&state).unwrap();
        assert_eq!(path, dir.path().join("my_runner.json"));
        assert_eq!(read_runner_state(&path).unwrap(), state);
        let records = list_runner_states().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].state.name, "my runner");
        assert!(records[0].running());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
        remove_runner_state_if_pid("my runner", 999_999).unwrap();
        assert!(path.exists());
        remove_runner_state_if_pid("my runner", std::process::id()).unwrap();
        assert!(!path.exists());
        if let Some(old) = old {
            unsafe {
                std::env::set_var("GRIT_RUNNER_STATE_DIR", old);
            }
        } else {
            unsafe {
                std::env::remove_var("GRIT_RUNNER_STATE_DIR");
            }
        }
    }

    #[tokio::test]
    async fn stopping_a_recorded_process_terminates_it() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        assert!(is_process_alive(pid));
        terminate_process(pid).unwrap();
        let status = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("process exits after SIGTERM");
        assert!(!status.success());
        assert!(!is_process_alive(pid));
    }
}
