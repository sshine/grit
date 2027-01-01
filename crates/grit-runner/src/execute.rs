//! In-job runner: claims its assignment, checks out the repository, runs
//! steps, streams logs and reports the final status back to Grit.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail};
use grit::ci::actions::{
    ActionOrigin, ActionValueType, CANONICAL_CHECKOUT, ResolvedAction, builtin_action,
    validate_action_capabilities,
};
use grit::ci::artifacts::{HttpArtifactTransport, download_artifact, upload_artifact};
use grit::ci::output_files::parse_key_value_file;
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
    /// Optional Whittle base URL used to exchange the job token for per-action
    /// attenuated tokens.
    pub whittle_url: Option<String>,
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
        let whittle_url = std::env::var("GRIT_WHITTLE_URL")
            .ok()
            .map(|value| value.trim().trim_end_matches('/').to_string())
            .filter(|value| !value.is_empty());
        Ok(Self {
            server,
            job_id,
            token,
            runner_id,
            whittle_url,
        })
    }
}

#[derive(Clone, Debug, Default)]
struct ExecutionSettings {
    whittle_url: Option<String>,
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

    /// Exchange the job token at Whittle for a narrower per-action token.
    async fn exchange_action_token(
        &self,
        whittle_url: &str,
        capabilities: &[String],
    ) -> Result<String> {
        if capabilities.is_empty() {
            return Ok(String::new());
        }
        let form = [
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
            ),
            ("subject_token", self.token.clone()),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token".to_string(),
            ),
            (
                "requested_token_type",
                "urn:ietf:params:oauth:token-type:access_token".to_string(),
            ),
            ("scope", capabilities.join(" ")),
        ];
        let response = self
            .http
            .post(format!("{}/oauth/token", whittle_url.trim_end_matches('/')))
            .form(&form)
            .send()
            .await
            .context("exchange per-action token at Whittle")?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            bail!("Whittle token exchange returned HTTP {status}: {body}");
        }
        let body: serde_json::Value = response
            .json()
            .await
            .context("decode Whittle token exchange response")?;
        body.get("access_token")
            .and_then(serde_json::Value::as_str)
            .filter(|token| !token.is_empty())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("Whittle token exchange returned no access_token"))
    }
}

struct JobRuntime<'a> {
    api: &'a Api,
    assignment: &'a JobAssignment,
    workspace: &'a Path,
    askpass: &'a Path,
    settings: &'a ExecutionSettings,
    cache: tokio::sync::Mutex<crate::cache_action::CacheRuntime>,
    artifacts: HttpArtifactTransport,
}

impl JobRuntime<'_> {
    /// Validate and obtain the attenuated token for one action invocation.
    async fn action_token(&self, action: &ResolvedAction) -> Result<String> {
        validate_action_capabilities(
            &action.reference,
            &self.assignment.capabilities,
            &action.capabilities,
        )
        .map_err(|error| anyhow!(error))?;
        if action.capabilities.is_empty() {
            return Ok(String::new());
        }
        // Backwards compatibility for jobs claimed from a pre-attenuation
        // server: checkout used the full job token directly.
        if self.assignment.actions.is_empty()
            && self.assignment.capabilities.is_empty()
            && action.reference == CANONICAL_CHECKOUT
        {
            return Ok(self.api.token.clone());
        }
        let Some(whittle_url) = self.settings.whittle_url.as_deref() else {
            bail!(
                "cannot attenuate token for action `{}`: GRIT_WHITTLE_URL is not configured and the action's capabilities are narrower than the job token",
                action.reference
            );
        };
        self.api
            .exchange_action_token(whittle_url, &action.capabilities)
            .await
    }
}

#[derive(Default)]
struct ActionRunOutcome {
    exit_code: i32,
    outputs: BTreeMap<String, String>,
}

#[derive(Default)]
struct StepOutcome {
    exit_code: i32,
    outputs: BTreeMap<String, String>,
}

struct ShellOutcome {
    exit_code: i32,
    outputs: BTreeMap<String, String>,
}

pub async fn execute(config: &ExecutorConfig) -> Result<i32> {
    let api = Api::new(config)?;
    let assignment = api.claim(config).await?;
    let workspace = std::env::current_dir().context("resolve working directory")?;
    let askpass = create_askpass(&config.token)?;
    let settings = ExecutionSettings {
        whittle_url: config.whittle_url.clone(),
    };
    let result = run_assignment(&api, &assignment, &workspace, &askpass, &settings).await;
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
    settings: &ExecutionSettings,
) -> Result<JobStatus> {
    api.report(ReportEvent::JobStarted { started_at: now() })
        .await?;
    let runtime = JobRuntime {
        api,
        assignment,
        workspace,
        askpass,
        settings,
        cache: tokio::sync::Mutex::new(crate::cache_action::CacheRuntime::from_env(
            api.base.clone(),
            api.token.clone(),
            assignment.org.clone(),
            assignment.repo.clone(),
        )),
        artifacts: HttpArtifactTransport::from_runner(
            api.base.clone(),
            assignment.job_token.clone(),
        ),
    };
    let mut job_outputs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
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
        let variables = interpolation_variables(assignment, &job_outputs);
        let result: Result<StepOutcome> = if let Some(uses) = &step.uses {
            execute_top_level_action(&runtime, step, uses, &variables)
                .await
                .map(|outcome| StepOutcome {
                    exit_code: outcome.exit_code,
                    outputs: outcome.outputs,
                })
        } else if let Some(script) = &step.run {
            let script = interpolate(script, &variables);
            let directory = workspace.join(step.working_directory.as_deref().unwrap_or(""));
            let mut env = assignment.env.clone();
            for (key, value) in &step.env {
                env.insert(key.clone(), interpolate(value, &variables));
            }
            run_shell(
                api,
                step.index,
                &script,
                &env,
                &directory,
                step.shell.as_deref(),
                askpass,
                None,
                true,
            )
            .await
            .map(|outcome| StepOutcome {
                exit_code: outcome.exit_code,
                outputs: outcome.outputs,
            })
        } else {
            Err(anyhow!("step has neither `run` nor `uses`"))
        };
        match result {
            Ok(StepOutcome {
                exit_code: 0,
                outputs,
            }) => {
                record_step_outputs(&mut job_outputs, step, outputs);
                api.report(ReportEvent::StepFinished {
                    index,
                    status: StepStatus::Success,
                    exit_code: Some(0),
                    finished_at: now(),
                })
                .await?;
            }
            Ok(StepOutcome {
                exit_code: code, ..
            }) => {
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
        runtime.cache.lock().await.finish(workspace, api).await;
        Ok(JobStatus::Success)
    }
}

fn record_step_outputs(
    job_outputs: &mut BTreeMap<String, BTreeMap<String, String>>,
    step: &ResolvedStep,
    outputs: BTreeMap<String, String>,
) {
    if let Some(id) = &step.id
        && !outputs.is_empty()
    {
        job_outputs.insert(id.clone(), outputs);
    }
}

async fn execute_top_level_action(
    runtime: &JobRuntime<'_>,
    step: &ResolvedStep,
    uses: &str,
    variables: &BTreeMap<String, String>,
) -> Result<ActionRunOutcome> {
    let legacy = runtime.assignment.actions.is_empty()
        && runtime.assignment.capabilities.is_empty()
        && uses == CANONICAL_CHECKOUT;
    let action = match runtime.assignment.actions.get(uses) {
        Some(action) => action.clone(),
        None => match builtin_action(uses) {
            Ok(Some(manifest)) => ResolvedAction {
                reference: uses.to_string(),
                origin: ActionOrigin::Builtin,
                manifest,
                capabilities: runtime.assignment.capabilities.clone(),
            },
            Ok(None) => bail!(
                "action `{uses}` is not vendored in the job assignment; the server must resolve actions before execution"
            ),
            Err(error) => bail!("{error}"),
        },
    };
    if action.manifest.privileged && !runtime.assignment.allow_privileged_actions {
        bail!(
            "action `{}` is privileged and requires explicit opt-in; privileged actions are disabled by default",
            action.reference
        );
    }
    let provided: BTreeMap<String, String> = step
        .with
        .iter()
        .map(|(key, value)| (key.clone(), interpolate(value, variables)))
        .collect();
    let inputs = action
        .manifest
        .resolve_inputs(&action.reference, &provided)
        .map_err(|error| anyhow!(error))?;
    let token = if legacy {
        runtime.api.token.clone()
    } else {
        runtime.action_token(&action).await?
    };
    let directory = runtime
        .workspace
        .join(step.working_directory.as_deref().unwrap_or(""));
    let mut env = runtime.assignment.env.clone();
    for (key, value) in &step.env {
        env.insert(key.clone(), interpolate(value, variables));
    }
    execute_action(
        runtime, &action, inputs, token, &directory, &env, step.index, 0,
    )
    .await
}

/// Execute a resolved action. Composite actions get their own `inputs` and
/// `steps` scopes plus `github.*`.
#[allow(clippy::too_many_arguments)]
fn execute_action<'a>(
    runtime: &'a JobRuntime<'a>,
    action: &'a ResolvedAction,
    inputs: BTreeMap<String, String>,
    token: String,
    working_directory: &'a Path,
    base_env: &'a BTreeMap<String, String>,
    parent_step_index: usize,
    depth: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ActionRunOutcome>> + Send + 'a>> {
    Box::pin(async move {
        if depth > 16 {
            bail!(
                "action nesting depth exceeds 16 while executing `{}`",
                action.reference
            );
        }
        if action.manifest.privileged && !runtime.assignment.allow_privileged_actions {
            bail!(
                "action `{}` is privileged and requires explicit opt-in; privileged actions are disabled by default",
                action.reference
            );
        }
        let github_vars = github_variables(runtime.assignment);
        let mut action_vars = github_vars.clone();
        for (key, value) in &inputs {
            action_vars.insert(format!("inputs.{key}"), value.clone());
        }
        let builtin = action.manifest.runs.using == "builtin";
        if builtin {
            let builtin_name = action.manifest.runs.builtin.as_deref().unwrap_or("");
            let mut runtime_outputs = BTreeMap::new();
            match builtin_name {
                "checkout" => {
                    perform_checkout(
                        runtime.api,
                        runtime.assignment,
                        parent_step_index,
                        &inputs,
                        working_directory,
                        runtime.askpass,
                        Some(token.as_str()),
                    )
                    .await?;
                }
                "cache" | "nix-cache" => {
                    let resolved_inputs: BTreeMap<String, String> = inputs
                        .iter()
                        .map(|(key, value)| (key.clone(), interpolate(value, &action_vars)))
                        .collect();
                    let (_status, outputs) = runtime
                        .cache
                        .lock()
                        .await
                        .execute_builtin_step_outputs(
                            parent_step_index,
                            builtin_name,
                            &resolved_inputs,
                            runtime.workspace,
                            runtime.api,
                        )
                        .await?;
                    runtime_outputs = outputs;
                }
                "upload-artifact" | "download-artifact" => {
                    let resolved_inputs: BTreeMap<String, String> = inputs
                        .iter()
                        .map(|(key, value)| (key.clone(), interpolate(value, &action_vars)))
                        .collect();
                    let outcome = if builtin_name == "upload-artifact" {
                        upload_artifact(&runtime.artifacts, runtime.workspace, &resolved_inputs)
                            .await
                    } else {
                        download_artifact(&runtime.artifacts, runtime.workspace, &resolved_inputs)
                            .await
                    }
                    .map_err(|error| anyhow!(error))?;
                    for message in &outcome.messages {
                        crate::cache_action::ActionLogger::log(
                            runtime.api,
                            Some(parent_step_index),
                            message.clone(),
                        )
                        .await;
                    }
                    runtime_outputs = outcome.outputs;
                }
                "release" | "gh-release" => {
                    let resolved_inputs: BTreeMap<String, String> = inputs
                        .iter()
                        .map(|(key, value)| (key.clone(), interpolate(value, &action_vars)))
                        .collect();
                    let fallback_tag = runtime.assignment.ref_name.strip_prefix("refs/tags/");
                    let outcome = grit::ci::run_release(
                        &runtime.api.base,
                        &runtime.assignment.job_token,
                        &runtime.assignment.org,
                        &runtime.assignment.repo,
                        runtime.workspace,
                        &resolved_inputs,
                        fallback_tag,
                    )
                    .await
                    .map_err(|error| anyhow!(error))?;
                    for message in &outcome.messages {
                        crate::cache_action::ActionLogger::log(
                            runtime.api,
                            Some(parent_step_index),
                            message.clone(),
                        )
                        .await;
                    }
                    runtime_outputs = outcome.outputs;
                }
                other => bail!(
                    "unsupported built-in action `{}` for `{}`",
                    other,
                    action.reference
                ),
            }
            let outputs =
                evaluate_builtin_outputs(&action.manifest, &action_vars, &runtime_outputs)?;
            return Ok(ActionRunOutcome {
                exit_code: 0,
                outputs,
            });
        }
        let Some(steps) = action.manifest.composite_steps() else {
            bail!(
                "action `{}` uses unsupported runtime `{}`",
                action.reference,
                action.manifest.runs.using
            );
        };
        let mut previous_success = true;
        let mut any_failure = false;
        let mut step_outputs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let input_env = input_env_map(&inputs);
        for (index, step) in steps.iter().enumerate() {
            if !should_run(step.condition.as_deref(), previous_success) {
                continue;
            }
            let mut variables = action_vars.clone();
            for (id, outputs) in &step_outputs {
                for (key, value) in outputs {
                    variables.insert(format!("steps.{id}.outputs.{key}"), value.clone());
                }
            }
            let step_result: Result<StepOutcome> = if let Some(script) = &step.run {
                let mut env = base_env.clone();
                for (key, value) in &input_env {
                    env.insert(key.clone(), value.clone());
                }
                let env_vars = variables_with_env(&variables, &env);
                for (key, value) in &step.env {
                    env.insert(key.clone(), interpolate(value, &env_vars));
                }
                let combined_vars = variables_with_env(&variables, &env);
                let script = interpolate(script, &combined_vars);
                let directory = match &step.working_directory {
                    Some(path) => working_directory.join(interpolate(path, &variables)),
                    None => working_directory.to_path_buf(),
                };
                let shell = step
                    .shell
                    .as_deref()
                    .map(|shell| interpolate(shell, &variables));
                run_shell(
                    runtime.api,
                    parent_step_index,
                    &script,
                    &env,
                    &directory,
                    shell.as_deref().or(Some("sh")),
                    runtime.askpass,
                    Some(token.as_str()),
                    true,
                )
                .await
                .map(|outcome| StepOutcome {
                    exit_code: outcome.exit_code,
                    outputs: outcome.outputs,
                })
            } else if let Some(uses) = &step.uses {
                let nested = lookup_assignment_action(runtime.assignment, uses)?;
                if nested.manifest.privileged && !runtime.assignment.allow_privileged_actions {
                    bail!(
                        "action `{}` is privileged and requires explicit opt-in; privileged actions are disabled by default",
                        nested.reference
                    );
                }
                let provided: BTreeMap<String, String> = step
                    .with
                    .iter()
                    .map(|(key, value)| (key.clone(), interpolate(value, &variables)))
                    .collect();
                let nested_inputs = nested
                    .manifest
                    .resolve_inputs(&nested.reference, &provided)
                    .map_err(|error| anyhow!(error))?;
                let nested_token = runtime.action_token(&nested).await?;
                let mut nested_env = base_env.clone();
                for (key, value) in &step.env {
                    nested_env.insert(key.clone(), interpolate(value, &variables));
                }
                let nested_dir = match &step.working_directory {
                    Some(path) => working_directory.join(interpolate(path, &variables)),
                    None => working_directory.to_path_buf(),
                };
                let outcome = execute_action(
                    runtime,
                    &nested,
                    nested_inputs,
                    nested_token,
                    &nested_dir,
                    &nested_env,
                    parent_step_index,
                    depth + 1,
                )
                .await?;
                Ok(StepOutcome {
                    exit_code: outcome.exit_code,
                    outputs: outcome.outputs,
                })
            } else {
                Err(anyhow!(
                    "action `{}` step {} has neither `run` nor `uses`",
                    action.reference,
                    index + 1
                ))
            };
            match step_result {
                Ok(StepOutcome {
                    exit_code: 0,
                    outputs,
                }) => {
                    if let Some(id) = &step.id {
                        step_outputs.insert(id.clone(), outputs);
                    }
                }
                Ok(StepOutcome {
                    exit_code: code, ..
                }) => {
                    if runtime.api.cancelled().await {
                        return Ok(ActionRunOutcome {
                            exit_code: 130,
                            outputs: BTreeMap::new(),
                        });
                    }
                    previous_success = false;
                    any_failure = true;
                    if !step.continue_on_error {
                        return Ok(ActionRunOutcome {
                            exit_code: if code == 0 { 1 } else { code },
                            outputs: BTreeMap::new(),
                        });
                    }
                }
                Err(error) => {
                    runtime
                        .api
                        .report(ReportEvent::Log {
                            index: Some(parent_step_index),
                            stream: LogStream::Stderr,
                            line: format!("grit-runner: action `{}`: {error:#}", action.reference),
                            ts: now(),
                        })
                        .await?;
                    previous_success = false;
                    any_failure = true;
                    if !step.continue_on_error {
                        return Ok(ActionRunOutcome {
                            exit_code: 1,
                            outputs: BTreeMap::new(),
                        });
                    }
                }
            }
        }
        for (id, outputs) in &step_outputs {
            for (key, value) in outputs {
                action_vars.insert(format!("steps.{id}.outputs.{key}"), value.clone());
            }
        }
        let outputs = evaluate_action_outputs(&action.manifest, &action_vars)?;
        Ok(ActionRunOutcome {
            exit_code: if any_failure { 1 } else { 0 },
            outputs,
        })
    })
}

fn lookup_assignment_action(assignment: &JobAssignment, reference: &str) -> Result<ResolvedAction> {
    if let Some(action) = assignment.actions.get(reference) {
        return Ok(action.clone());
    }
    let canonical =
        grit::ci::actions::canonicalize_uses(reference).map_err(|error| anyhow!(error))?;
    if let Some(action) = assignment.actions.get(&canonical) {
        return Ok(action.clone());
    }
    match builtin_action(&canonical).map_err(|error| anyhow!(error))? {
        Some(manifest) => Ok(ResolvedAction {
            reference: canonical,
            origin: ActionOrigin::Builtin,
            manifest,
            capabilities: assignment.capabilities.clone(),
        }),
        None => bail!(
            "action `{reference}` is not vendored in the job assignment; the server must resolve actions before execution"
        ),
    }
}

fn evaluate_action_outputs(
    manifest: &grit::ci::actions::ActionManifest,
    variables: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    let mut outputs = BTreeMap::new();
    for (name, output) in &manifest.outputs {
        let raw = interpolate(&output.value, variables);
        let value = output.value_type.normalize(&raw).map_err(|error| {
            anyhow!(
                "output `{name}` has invalid {} value {error}",
                type_name(output.value_type)
            )
        })?;
        outputs.insert(name.clone(), value);
    }
    Ok(outputs)
}

fn evaluate_builtin_outputs(
    manifest: &grit::ci::actions::ActionManifest,
    variables: &BTreeMap<String, String>,
    runtime_outputs: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    let mut outputs = BTreeMap::new();
    for (name, output) in &manifest.outputs {
        let raw = match runtime_outputs.get(name) {
            Some(value) => value.clone(),
            None if output.value.contains("outputs.") => String::new(),
            None => interpolate(&output.value, variables),
        };
        let value = output.value_type.normalize(&raw).map_err(|error| {
            anyhow!(
                "output `{name}` has invalid {} value {error}",
                type_name(output.value_type)
            )
        })?;
        outputs.insert(name.clone(), value);
    }
    Ok(outputs)
}

fn type_name(value_type: ActionValueType) -> &'static str {
    match value_type {
        ActionValueType::String => "string",
        ActionValueType::Number => "number",
        ActionValueType::Boolean => "boolean",
    }
}

fn input_env_map(inputs: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    inputs
        .iter()
        .map(|(name, value)| {
            let upper = name
                .chars()
                .map(|ch| match ch {
                    '-' => '_',
                    other => other.to_ascii_uppercase(),
                })
                .collect::<String>();
            (format!("INPUT_{upper}"), value.clone())
        })
        .collect()
}

fn variables_with_env(
    variables: &BTreeMap<String, String>,
    env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut combined = variables.clone();
    for (key, value) in env {
        combined.insert(format!("env.{key}"), value.clone());
    }
    combined
}

#[async_trait::async_trait]
impl crate::cache_action::ActionLogger for Api {
    async fn log(&self, index: Option<usize>, line: String) {
        let _ = self
            .report(ReportEvent::Log {
                index,
                stream: LogStream::Stdout,
                line,
                ts: now(),
            })
            .await;
    }
}

async fn mark_remaining(_api: &Api) {
    // Step statuses are also reconciled when the job finishes; this helper
    // exists so future protocol versions can mark skipped steps explicitly.
}

async fn perform_checkout(
    api: &Api,
    assignment: &JobAssignment,
    index: usize,
    inputs: &BTreeMap<String, String>,
    workspace: &Path,
    askpass: &Path,
    token_override: Option<&str>,
) -> Result<()> {
    let path = inputs.get("path").map(String::as_str).unwrap_or(".");
    let directory = if path == "." || path.is_empty() {
        workspace.to_path_buf()
    } else {
        workspace.join(path)
    };
    tokio::fs::create_dir_all(&directory)
        .await
        .context("create checkout directory")?;
    let git_url = assignment.git_url.as_str();
    run_git(
        api,
        index,
        &directory,
        askpass,
        &["init", "-q"],
        token_override,
    )
    .await?;
    if git_has_remote_origin(&directory, token_override).await {
        run_git(
            api,
            index,
            &directory,
            askpass,
            &["remote", "set-url", "origin", git_url],
            token_override,
        )
        .await?;
    } else {
        run_git(
            api,
            index,
            &directory,
            askpass,
            &["remote", "add", "origin", git_url],
            token_override,
        )
        .await?;
    }
    let depth = inputs.get("fetch-depth").map(String::as_str).unwrap_or("1");
    let requested_ref = inputs
        .get("ref")
        .map(String::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let custom_ref = requested_ref.is_some_and(|value| value != assignment.ref_name);
    let ref_to_fetch = requested_ref.unwrap_or(assignment.ref_name.as_str());
    let mut args = vec!["fetch", "--no-tags"];
    if depth != "0" {
        args.push("--depth");
        args.push(depth);
    }
    args.push("origin");
    args.push(ref_to_fetch);
    let fetch = run_git(api, index, &directory, askpass, &args, token_override).await;
    if fetch.is_err() && !custom_ref {
        // Fall back to fetching the exact commit when the ref is gone.
        run_git(
            api,
            index,
            &directory,
            askpass,
            &["fetch", "--no-tags", "origin", &assignment.commit_sha],
            token_override,
        )
        .await?;
    } else {
        fetch?;
    }
    let checkout = if custom_ref {
        run_git(
            api,
            index,
            &directory,
            askpass,
            &["checkout", "-q", "--detach", "FETCH_HEAD"],
            token_override,
        )
        .await
    } else {
        run_git(
            api,
            index,
            &directory,
            askpass,
            &["checkout", "-q", "--detach", &assignment.commit_sha],
            token_override,
        )
        .await
    };
    if checkout.is_err() {
        run_git(
            api,
            index,
            &directory,
            askpass,
            &["checkout", "-q", "FETCH_HEAD"],
            token_override,
        )
        .await?;
    }
    Ok(())
}

async fn git_has_remote_origin(directory: &Path, token_override: Option<&str>) -> bool {
    let mut command = Command::new("git");
    command
        .args(["remote", "get-url", "origin"])
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    apply_token_env(&mut command, token_override);
    command
        .status()
        .await
        .map(|status| status.success())
        .unwrap_or(false)
}

fn apply_token_env(command: &mut Command, token_override: Option<&str>) {
    let Some(token) = token_override else {
        return;
    };
    command.env_remove("GRIT_RUNNER_JOB_TOKEN");
    if token.is_empty() {
        command.env_remove("GRIT_TOKEN");
    } else {
        command.env("GRIT_TOKEN", token);
    }
}

async fn run_git(
    api: &Api,
    index: usize,
    directory: &Path,
    askpass: &Path,
    args: &[&str],
    token_override: Option<&str>,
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
    apply_token_env(&mut command, token_override);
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

#[allow(clippy::too_many_arguments)]
async fn run_shell(
    api: &Api,
    index: usize,
    script: &str,
    env: &BTreeMap<String, String>,
    directory: &Path,
    shell: Option<&str>,
    askpass: &Path,
    token_override: Option<&str>,
    capture_outputs: bool,
) -> Result<ShellOutcome> {
    tokio::fs::create_dir_all(directory)
        .await
        .context("create working directory")?;
    let temp_file = |kind: &str| {
        Some(std::env::temp_dir().join(format!(
            "grit-{kind}-{}-{}.txt",
            api.job_id,
            uuid::Uuid::new_v4()
        )))
    };
    let output_path = if capture_outputs {
        temp_file("output")
    } else {
        None
    };
    let (program, args) = match shell {
        None | Some("sh") => (
            "sh",
            vec!["-e".to_string(), "-c".to_string(), script.to_string()],
        ),
        Some("bash") => (
            "bash",
            vec!["-e".to_string(), "-c".to_string(), script.to_string()],
        ),
        Some(other) => (other, vec!["-c".to_string(), script.to_string()]),
    };
    let mut command = Command::new(program);
    command
        .args(&args)
        .current_dir(directory)
        .env("GIT_ASKPASS", askpass)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_token_env(&mut command, token_override);
    for (key, value) in env {
        command.env(key, value);
    }
    if let Some(path) = &output_path {
        command.env("GRIT_OUTPUT", path);
        command.env("GITHUB_OUTPUT", path);
    }
    let mut child = command.spawn().context("spawn step shell")?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_task = tokio::spawn(stream_lines(
        stdout.expect("piped stdout"),
        api.clone_handle(),
        index,
        LogStream::Stdout,
    ));
    let err_task = tokio::spawn(stream_lines(
        stderr.expect("piped stderr"),
        api.clone_handle(),
        index,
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
    let outputs = match &output_path {
        Some(path) => {
            let outputs = parse_output_file(path);
            let _ = std::fs::remove_file(path);
            outputs
        }
        None => BTreeMap::new(),
    };
    Ok(ShellOutcome { exit_code, outputs })
}

fn parse_output_file(path: &Path) -> BTreeMap<String, String> {
    parse_key_value_file(path)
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

fn github_variables(assignment: &JobAssignment) -> BTreeMap<String, String> {
    let mut variables = BTreeMap::new();
    variables.insert("github.ref".to_string(), assignment.ref_name.clone());
    variables.insert("github.ref_name".to_string(), assignment.ref_short.clone());
    variables.insert("github.sha".to_string(), assignment.commit_sha.clone());
    variables.insert(
        "github.repository".to_string(),
        format!("{}/{}", assignment.org, assignment.repo),
    );
    variables.insert("github.actor".to_string(), assignment.actor_subject.clone());
    variables.insert("github.event_name".to_string(), assignment.event.clone());
    variables.insert(
        "github.workflow".to_string(),
        assignment.workflow_name.clone().unwrap_or_default(),
    );
    variables.insert("github.job".to_string(), assignment.job_name.clone());
    variables
}

fn interpolation_variables(
    assignment: &JobAssignment,
    job_outputs: &BTreeMap<String, BTreeMap<String, String>>,
) -> BTreeMap<String, String> {
    let mut variables = github_variables(assignment);
    for (id, outputs) in job_outputs {
        for (key, value) in outputs {
            variables.insert(format!("steps.{id}.outputs.{key}"), value.clone());
        }
    }
    variables
}

fn interpolate(input: &str, variables: &BTreeMap<String, String>) -> String {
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
        vars.insert("github.ref".to_string(), "refs/heads/main".to_string());
        vars.insert("github.sha".to_string(), "abc".to_string());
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

    #[test]
    fn parses_output_file_formats() {
        let path =
            std::env::temp_dir().join(format!("grit-test-output-{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(
            &path,
            "message=hello\nmultiline<<EOF\nline one\nline two\nEOF\nignored\n",
        )
        .unwrap();
        let outputs = parse_output_file(&path);
        assert_eq!(outputs.get("message").map(String::as_str), Some("hello"));
        assert_eq!(
            outputs.get("multiline").map(String::as_str),
            Some("line one\nline two")
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn input_env_names_are_uppercased_with_underscores() {
        let inputs = BTreeMap::from([
            ("fetch-depth".to_string(), "0".to_string()),
            ("message".to_string(), "hi".to_string()),
        ]);
        let env = input_env_map(&inputs);
        assert_eq!(env.get("INPUT_FETCH_DEPTH").map(String::as_str), Some("0"));
        assert_eq!(env.get("INPUT_MESSAGE").map(String::as_str), Some("hi"));
    }

    #[test]
    fn parses_action_refs_for_nested_lookup() {
        assert!(grit::ci::actions::ActionRef::parse("acme/widget/greet@v1").is_ok());
    }

    use std::sync::{Arc, Mutex};

    use axum::extract::{Form, State as AxumState};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use grit::ci::actions::{
        ActionOrigin, CANONICAL_CACHE, CANONICAL_ECHO, builtin_action, derive_action_capabilities,
        parse_action_manifest,
    };
    use grit::ci::permissions::{
        DELEGATION_CAPABILITY, JobCapabilityInput, derive_job_capabilities,
    };
    use serde_json::{Value, json};

    #[derive(Default)]
    struct MockState {
        reports: Vec<JobReport>,
        exchange_scopes: Vec<Vec<String>>,
    }

    type SharedMock = Arc<Mutex<MockState>>;

    async fn mock_report(
        AxumState(state): AxumState<SharedMock>,
        Json(report): Json<JobReport>,
    ) -> Json<Value> {
        state.lock().unwrap().reports.push(report);
        Json(json!({"ok": true}))
    }

    async fn mock_status() -> Json<Value> {
        Json(json!({"cancel": false}))
    }

    async fn mock_exchange(
        AxumState(state): AxumState<SharedMock>,
        Form(form): Form<std::collections::HashMap<String, String>>,
    ) -> Json<Value> {
        let scope = form.get("scope").cloned().unwrap_or_default();
        let capabilities: Vec<String> = scope.split_whitespace().map(str::to_string).collect();
        state
            .lock()
            .unwrap()
            .exchange_scopes
            .push(capabilities.clone());
        Json(json!({
            "access_token": format!("attenuated[{}]", capabilities.join(" ")),
            "token_type": "Bearer"
        }))
    }

    async fn spawn_mock() -> (String, SharedMock) {
        let shared: SharedMock = Arc::new(Mutex::new(MockState::default()));
        let app = Router::new()
            .route(REPORT_PATH, post(mock_report))
            .route(CANCEL_PATH, get(mock_status))
            .route("/oauth/token", post(mock_exchange))
            .with_state(shared.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), shared)
    }

    fn run_step(index: usize, id: &str, script: &str) -> ResolvedStep {
        ResolvedStep {
            index,
            id: Some(id.to_string()),
            name: format!("run {id}"),
            run: Some(script.to_string()),
            uses: None,
            with: BTreeMap::new(),
            env: BTreeMap::new(),
            condition: None,
            shell: None,
            working_directory: None,
            continue_on_error: false,
            action_capabilities: Vec::new(),
        }
    }

    fn action_step(
        index: usize,
        id: &str,
        uses: &str,
        with: BTreeMap<String, String>,
        action_capabilities: Vec<String>,
    ) -> ResolvedStep {
        ResolvedStep {
            index,
            id: Some(id.to_string()),
            name: uses.to_string(),
            run: None,
            uses: Some(uses.to_string()),
            with,
            env: BTreeMap::new(),
            condition: None,
            shell: None,
            working_directory: None,
            continue_on_error: false,
            action_capabilities,
        }
    }

    fn test_assignment(
        steps: Vec<ResolvedStep>,
        actions: BTreeMap<String, ResolvedAction>,
        capabilities: Vec<String>,
        allow_privileged_actions: bool,
    ) -> JobAssignment {
        JobAssignment {
            job_id: 7,
            run_id: 3,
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
            git_url: "https://git.example/acme/widget.git".to_string(),
            api_url: "https://git.example".to_string(),
            job_token: "job-token".to_string(),
            token_expires_at: None,
            env: BTreeMap::from([("JOB_VAR".to_string(), "job".to_string())]),
            steps,
            actions,
            capabilities,
            allow_privileged_actions,
            timeout_seconds: 900,
            checkout_enabled: true,
            labels: vec!["nixos".to_string()],
        }
    }

    fn repo_contents_read() -> String {
        "grit:repo:acme/widget:contents:read?ref=refs/heads/main".to_string()
    }

    fn resolved(
        reference: &str,
        yaml: &str,
        origin: ActionOrigin,
        capabilities: Vec<String>,
    ) -> ResolvedAction {
        ResolvedAction {
            reference: reference.to_string(),
            origin,
            manifest: parse_action_manifest("test action.yml", yaml).expect("manifest"),
            capabilities,
        }
    }

    async fn run_test_assignment(
        assignment: JobAssignment,
        whittle_url: Option<String>,
    ) -> (
        JobStatus,
        Vec<ReportEvent>,
        Vec<Vec<String>>,
        tempfile::TempDir,
    ) {
        let (base, mock) = spawn_mock().await;
        let config = ExecutorConfig {
            server: base.clone(),
            job_id: assignment.job_id,
            token: assignment.job_token.clone(),
            runner_id: "test-runner".to_string(),
            whittle_url: whittle_url.map(|_| base.clone()),
        };
        let api = Api::new(&config).expect("api");
        let workspace = tempfile::tempdir().expect("tempdir");
        let askpass = create_askpass(&config.token).expect("askpass");
        let settings = ExecutionSettings {
            whittle_url: config.whittle_url.clone(),
        };
        let status = run_assignment(&api, &assignment, workspace.path(), &askpass, &settings)
            .await
            .expect("run assignment");
        let _ = std::fs::remove_file(&askpass);
        let state = mock.lock().unwrap();
        let events = state
            .reports
            .iter()
            .map(|report| report.event.clone())
            .collect();
        let exchanges = state.exchange_scopes.clone();
        (status, events, exchanges, workspace)
    }

    fn log_lines(events: &[ReportEvent]) -> Vec<String> {
        events
            .iter()
            .filter_map(|event| match event {
                ReportEvent::Log { line, .. } => Some(line.clone()),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn composite_actions_execute_with_inputs_outputs_nesting_and_attenuated_tokens() {
        let greet_yaml = r#"
name: Greet
inputs:
  who:
    type: string
    required: true
  loud:
    type: boolean
    default: false
outputs:
  greeting:
    type: string
    value: ${{ steps.first.outputs.greeting }}
  count:
    type: number
    value: ${{ steps.second.outputs.count }}
  inner:
    type: string
    value: ${{ steps.inner.outputs.message }}
permissions:
  contents: read
runs:
  using: composite
  steps:
    - id: first
      shell: sh
      working-directory: sub
      env:
        GREETING: hello-${{ inputs.who }}
      run: |
        printf '%s\n' "$GREETING" > greeting.txt
        printf 'greeting=%s\n' "$GREETING" >> "$GRIT_OUTPUT"
        printf 'greeting=%s\n' "$GREETING"
        printf 'token=%s\n' "${GRIT_TOKEN:-unset}"
        printf 'input=%s job=%s top=%s\n' "$INPUT_WHO" "$JOB_VAR" "$TOP_VAR"
    - id: second
      shell: sh
      working-directory: sub
      env:
        GREETING: ${{ steps.first.outputs.greeting }}
      run: |
        printf 'second=%s\n' "$GREETING"
        printf 'count=3\n' >> "$GRIT_OUTPUT"
    - id: inner
      uses: grit/echo@v1
      with:
        message: nested-${{ steps.first.outputs.greeting }}
        uppercase: true
    - id: report
      shell: sh
      run: printf 'inner=%s\n' "${{ steps.inner.outputs.message }}"
"#;
        let contents_read = repo_contents_read();
        let job_capabilities = vec![
            DELEGATION_CAPABILITY.to_string(),
            contents_read.clone(),
            "grit:repo:acme/widget:contents:write?ref=refs/heads/main".to_string(),
            "grit:repo:acme/widget:release:write?ref=refs/heads/main".to_string(),
        ];
        let mut actions = BTreeMap::new();
        actions.insert(
            "acme/widget/greet@v1".to_string(),
            resolved(
                "acme/widget/greet@v1",
                greet_yaml,
                ActionOrigin::Repository,
                vec![contents_read.clone()],
            ),
        );
        actions.insert(
            CANONICAL_ECHO.to_string(),
            ResolvedAction {
                reference: CANONICAL_ECHO.to_string(),
                origin: ActionOrigin::Builtin,
                manifest: builtin_action(CANONICAL_ECHO).unwrap().unwrap(),
                capabilities: Vec::new(),
            },
        );
        let steps = vec![
            {
                let mut step = action_step(
                    0,
                    "greet",
                    "acme/widget/greet@v1",
                    BTreeMap::from([("who".to_string(), "grit".to_string())]),
                    vec![contents_read],
                );
                step.env = BTreeMap::from([("TOP_VAR".to_string(), "top".to_string())]);
                step
            },
            run_step(
                1,
                "after",
                "printf 'from-action=%s count=%s inner=%s\\n' \"${{ steps.greet.outputs.greeting }}\" \"${{ steps.greet.outputs.count }}\" \"${{ steps.greet.outputs.inner }}\"",
            ),
            action_step(
                2,
                "echo",
                CANONICAL_ECHO,
                BTreeMap::from([
                    (
                        "message".to_string(),
                        "hello ${{ github.ref_name }}".to_string(),
                    ),
                    ("uppercase".to_string(), "true".to_string()),
                ]),
                Vec::new(),
            ),
            run_step(
                3,
                "after-echo",
                "printf 'echoed=%s\\n' \"${{ steps.echo.outputs.message }}\"",
            ),
        ];
        let assignment = test_assignment(steps, actions, job_capabilities, false);
        let (status, events, exchanges, workspace) =
            run_test_assignment(assignment, Some("http://whittle".to_string())).await;
        assert_eq!(status, JobStatus::Success, "logs: {:?}", log_lines(&events));
        let logs = log_lines(&events).join("\n");
        assert!(logs.contains("greeting=hello-grit"), "{logs}");
        assert!(
            logs.contains(
                "token=attenuated[grit:repo:acme/widget:contents:read?ref=refs/heads/main]"
            ),
            "{logs}"
        );
        assert!(logs.contains("input=grit job=job top=top"), "{logs}");
        assert!(logs.contains("second=hello-grit"), "{logs}");
        assert!(logs.contains("inner=NESTED-HELLO-GRIT"), "{logs}");
        assert!(
            logs.contains("from-action=hello-grit count=3 inner=NESTED-HELLO-GRIT"),
            "{logs}"
        );
        assert!(logs.contains("HELLO MAIN"), "{logs}");
        assert!(logs.contains("echoed=HELLO MAIN"), "{logs}");
        assert_eq!(
            std::fs::read_to_string(workspace.path().join("sub/greeting.txt")).unwrap(),
            "hello-grit\n"
        );
        assert_eq!(exchanges, vec![vec![repo_contents_read()]]);
        let finished: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                ReportEvent::StepFinished { index, status, .. } => Some((*index, *status)),
                _ => None,
            })
            .collect();
        assert_eq!(
            finished,
            vec![
                (0, StepStatus::Success),
                (1, StepStatus::Success),
                (2, StepStatus::Success),
                (3, StepStatus::Success),
            ]
        );
    }

    #[tokio::test]
    async fn composite_failure_and_continue_on_error_semantics() {
        let tolerated_yaml = r#"
name: Tolerated
runs:
  using: composite
  steps:
    - id: fail
      shell: sh
      run: exit 3
      continue-on-error: true
    - id: after
      if: always()
      shell: sh
      run: printf 'after-tolerated\n'
    - id: skipped
      shell: sh
      run: printf 'should-not-run\n'
"#;
        let fatal_yaml = r#"
name: Fatal
runs:
  using: composite
  steps:
    - id: fail
      shell: sh
      run: exit 4
    - id: after
      if: always()
      shell: sh
      run: printf 'never-ran\n'
"#;
        let actions = BTreeMap::from([
            (
                "acme/widget/tolerated@v1".to_string(),
                resolved(
                    "acme/widget/tolerated@v1",
                    tolerated_yaml,
                    ActionOrigin::Repository,
                    Vec::new(),
                ),
            ),
            (
                "acme/widget/fatal@v1".to_string(),
                resolved(
                    "acme/widget/fatal@v1",
                    fatal_yaml,
                    ActionOrigin::Repository,
                    Vec::new(),
                ),
            ),
        ]);
        let assignment = test_assignment(
            vec![action_step(
                0,
                "tolerated",
                "acme/widget/tolerated@v1",
                BTreeMap::new(),
                Vec::new(),
            )],
            actions.clone(),
            vec![DELEGATION_CAPABILITY.to_string()],
            false,
        );
        let (status, events, _, _) = run_test_assignment(assignment, None).await;
        assert_eq!(status, JobStatus::Failure);
        let logs = log_lines(&events).join("\n");
        assert!(logs.contains("after-tolerated"), "{logs}");
        assert!(!logs.contains("should-not-run"), "{logs}");

        let assignment = test_assignment(
            vec![action_step(
                0,
                "fatal",
                "acme/widget/fatal@v1",
                BTreeMap::new(),
                Vec::new(),
            )],
            actions,
            vec![DELEGATION_CAPABILITY.to_string()],
            false,
        );
        let (status, events, _, _) = run_test_assignment(assignment, None).await;
        assert_eq!(status, JobStatus::Failure);
        let logs = log_lines(&events).join("\n");
        assert!(!logs.contains("never-ran"), "{logs}");
    }

    #[tokio::test]
    async fn privileged_actions_require_opt_in() {
        let yaml = r#"
name: Root
privileged: true
runs:
  using: composite
  steps:
    - shell: sh
      run: touch privileged-ran
"#;
        let action = resolved(
            "acme/widget/root@v1",
            yaml,
            ActionOrigin::Repository,
            Vec::new(),
        );
        let make_assignment = |allow: bool| {
            test_assignment(
                vec![action_step(
                    0,
                    "root",
                    "acme/widget/root@v1",
                    BTreeMap::new(),
                    Vec::new(),
                )],
                BTreeMap::from([("acme/widget/root@v1".to_string(), action.clone())]),
                vec![DELEGATION_CAPABILITY.to_string()],
                allow,
            )
        };
        let (status, events, _, workspace) =
            run_test_assignment(make_assignment(false), None).await;
        assert_eq!(status, JobStatus::Failure);
        let logs = log_lines(&events).join("\n");
        assert!(logs.contains("privileged"), "{logs}");
        assert!(logs.contains("disabled by default"), "{logs}");
        assert!(!workspace.path().join("privileged-ran").exists());

        let (status, events, _, workspace) = run_test_assignment(make_assignment(true), None).await;
        assert_eq!(status, JobStatus::Success, "{:?}", log_lines(&events));
        assert!(workspace.path().join("privileged-ran").exists());
    }

    #[tokio::test]
    async fn action_capabilities_must_be_attenuated_from_job_token() {
        let yaml = r#"
name: Writes
runs:
  using: composite
  steps:
    - shell: sh
      run: touch action-ran
"#;
        let action = resolved(
            "acme/widget/writes@v1",
            yaml,
            ActionOrigin::Repository,
            vec!["grit:repo:acme/widget:contents:write?ref=refs/heads/main".to_string()],
        );
        let assignment = test_assignment(
            vec![action_step(
                0,
                "writes",
                "acme/widget/writes@v1",
                BTreeMap::new(),
                action.capabilities.clone(),
            )],
            BTreeMap::from([("acme/widget/writes@v1".to_string(), action)]),
            vec![DELEGATION_CAPABILITY.to_string(), repo_contents_read()],
            false,
        );
        let (status, events, _, workspace) =
            run_test_assignment(assignment, Some("http://whittle".to_string())).await;
        assert_eq!(status, JobStatus::Failure);
        let logs = log_lines(&events).join("\n");
        assert!(logs.contains("not granted to the job token"), "{logs}");
        assert!(!workspace.path().join("action-ran").exists());

        // Narrowed action capabilities fail closed without a Whittle URL.
        let yaml = r#"
name: Reads
runs:
  using: composite
  steps:
    - shell: sh
      run: touch action-ran
"#;
        let contents_read = repo_contents_read();
        let action = resolved(
            "acme/widget/reads@v1",
            yaml,
            ActionOrigin::Repository,
            vec![contents_read.clone()],
        );
        let assignment = test_assignment(
            vec![action_step(
                0,
                "reads",
                "acme/widget/reads@v1",
                BTreeMap::new(),
                vec![contents_read],
            )],
            BTreeMap::from([("acme/widget/reads@v1".to_string(), action)]),
            vec![DELEGATION_CAPABILITY.to_string(), repo_contents_read()],
            false,
        );
        let (status, events, exchanges, workspace) = run_test_assignment(assignment, None).await;
        assert_eq!(status, JobStatus::Failure);
        let logs = log_lines(&events).join("\n");
        assert!(
            logs.contains("GRIT_WHITTLE_URL is not configured"),
            "{logs}"
        );
        assert!(exchanges.is_empty());
        assert!(!workspace.path().join("action-ran").exists());
    }

    #[tokio::test]
    async fn fixture_workflow_actions_resolve_and_execute_end_to_end() {
        use std::process::Command as StdCommand;

        use grit::ci::actions::{
            ActionCapabilityContext, ActionResolutionPolicy, ActionSource,
            derive_action_capabilities, resolve_action,
        };
        use grit::ci::protocol::resolve_steps;
        use grit::ci::workflow::parse_workflow;

        let origin = tempfile::tempdir().expect("origin tempdir");
        let git = |args: &[&str]| {
            let output = StdCommand::new("git")
                .args(args)
                .current_dir(origin.path())
                .output()
                .expect("run git");
            assert!(output.status.success(), "git {args:?}: {output:?}");
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "test@example.test"]);
        git(&["config", "user.name", "Test"]);
        std::fs::write(origin.path().join("README.md"), "fixture\n").unwrap();
        git(&["add", "README.md"]);
        git(&["commit", "-q", "-m", "fixture"]);
        let commit_sha = git(&["rev-parse", "HEAD"]);

        let greet_yaml = r#"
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
      run: |
        printf 'greeting=hello-%s\n' "${{ inputs.who }}" >> "$GRIT_OUTPUT"
        printf 'hello-%s\n' "${{ inputs.who }}"
"#;
        let workflow_yaml = r#"
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  build:
    runs-on: nixos
    steps:
      - uses: actions/checkout@v4
      - uses: actions/echo@v1
        with:
          message: built-${{ github.ref_name }}
          uppercase: true
      - id: greet
        uses: acme/widget/greet@v1
        with:
          who: end-to-end
      - run: test -f README.md && printf 'e2e=%s\n' "${{ steps.greet.outputs.greeting }}"
"#;
        let workflow = parse_workflow(".grit/workflows/ci.yml", workflow_yaml).expect("workflow");
        let job = &workflow.jobs["build"];
        let mut steps = resolve_steps(job, None);
        let permissions = workflow.effective_permissions("build");
        let job_capabilities = derive_job_capabilities(&JobCapabilityInput {
            repo_org: "acme",
            repo_name: "widget",
            default_branch: "refs/heads/main",
            trigger_ref: "refs/heads/main",
            trigger_event: "workflow_dispatch",
            effective_permissions: &permissions,
            delegable: true,
        })
        .unwrap();
        let action_files =
            BTreeMap::from([("greet/action.yml".to_string(), greet_yaml.to_string())]);
        let source = ActionSource {
            org: "acme",
            repo: "widget",
            action_files: &action_files,
        };
        let policy = ActionResolutionPolicy::default();
        let cap_context = ActionCapabilityContext {
            repo_org: "acme",
            repo_name: "widget",
            default_branch: "refs/heads/main",
            trigger_ref: "refs/heads/main",
            trigger_event: "workflow_dispatch",
        };
        let mut actions = BTreeMap::new();
        for step in &mut steps {
            let Some(uses) = step.uses.clone() else {
                continue;
            };
            let mut action = resolve_action(&uses, &source, &policy).expect("resolve action");
            action.capabilities =
                derive_action_capabilities(&job_capabilities, &action.manifest, &cap_context)
                    .unwrap();
            step.with = action
                .manifest
                .resolve_inputs(&action.reference, &step.with)
                .expect("resolve inputs");
            step.action_capabilities = action.capabilities.clone();
            actions.insert(action.reference.clone(), action);
        }
        let mut assignment = test_assignment(steps, actions, job_capabilities, false);
        assignment.git_url = origin.path().display().to_string();
        assignment.commit_sha = commit_sha;
        assignment.ref_name = "refs/heads/main".to_string();
        assignment.ref_short = "main".to_string();
        assignment.event = "workflow_dispatch".to_string();

        let (status, events, exchanges, workspace) =
            run_test_assignment(assignment, Some("http://whittle".to_string())).await;
        let logs = log_lines(&events).join("\n");
        assert_eq!(status, JobStatus::Success, "{logs}");
        assert!(logs.contains("BUILT-MAIN"), "{logs}");
        assert!(logs.contains("hello-end-to-end"), "{logs}");
        assert!(logs.contains("e2e=hello-end-to-end"), "{logs}");
        assert!(workspace.path().join("README.md").exists());
        let contents_read = repo_contents_read();
        assert!(
            exchanges
                .iter()
                .all(|scope| scope == &vec![contents_read.clone()]),
            "{exchanges:?}"
        );
        assert!(!exchanges.is_empty());
    }

    #[tokio::test]
    async fn builtin_cache_action_dispatches_restore_and_save() {
        let manifest = builtin_action(CANONICAL_CACHE)
            .expect("builtin cache manifest")
            .expect("cache manifest present");
        let action = ResolvedAction {
            reference: CANONICAL_CACHE.to_string(),
            origin: ActionOrigin::Builtin,
            manifest,
            capabilities: Vec::new(),
        };
        let steps = vec![action_step(
            0,
            "cache",
            CANONICAL_CACHE,
            BTreeMap::from([
                ("key".to_string(), "dispatch-test".to_string()),
                ("path".to_string(), ".".to_string()),
            ]),
            Vec::new(),
        )];
        let assignment = test_assignment(
            steps,
            BTreeMap::from([(CANONICAL_CACHE.to_string(), action)]),
            vec![DELEGATION_CAPABILITY.to_string()],
            false,
        );
        let (status, events, _, _) = run_test_assignment(assignment, None).await;
        assert_eq!(status, JobStatus::Success, "{:?}", log_lines(&events));
        let logs = log_lines(&events).join("\n");
        assert!(
            logs.contains("cache miss for key `dispatch-test`"),
            "{logs}"
        );
        assert!(logs.contains("cache save failed"), "{logs}");
    }

    #[test]
    fn derived_manifest_capabilities_are_subset_of_job_capabilities() {
        let permissions: grit::ci::permissions::PermissionsSpec =
            "contents: write\nrelease: write\n".parse().unwrap();
        let job = derive_job_capabilities(&JobCapabilityInput {
            repo_org: "acme",
            repo_name: "widget",
            default_branch: "refs/heads/main",
            trigger_ref: "refs/heads/main",
            trigger_event: "push",
            effective_permissions: &permissions,
            delegable: true,
        })
        .unwrap();
        let manifest = parse_action_manifest(
            "action.yml",
            "name: Read\npermissions:\n  contents: read\nruns:\n  using: composite\n  steps:\n    - run: echo\n",
        )
        .unwrap();
        let caps = derive_action_capabilities(
            &job,
            &manifest,
            &grit::ci::actions::ActionCapabilityContext {
                repo_org: "acme",
                repo_name: "widget",
                default_branch: "refs/heads/main",
                trigger_ref: "refs/heads/main",
                trigger_event: "push",
            },
        )
        .unwrap();
        assert_eq!(caps, vec![repo_contents_read()]);
        assert!(!caps.iter().any(|cap| cap == DELEGATION_CAPABILITY));
        assert!(job.iter().any(|cap| cap == DELEGATION_CAPABILITY));
    }
}
