//! Runner protocol types shared between Grit and CI runners.
//!
//! All types are plain serde JSON structures and are independent of the store
//! and HTTP server. Jobs are claimed by runners, executed step by step, and
//! reporting flows back as [`JobReport`] events.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::ci::actions::ResolvedAction;
use crate::ci::workflow::{JobSpec, Workflow};

/// Endpoint for runner registration.
pub const RUNNER_REGISTER_PATH: &str = "/api/v1/runner/register";
/// Endpoint for claiming a queued job using a job token.
pub const RUNNER_CLAIM_PATH: &str = "/api/v1/runner/claim";
/// Endpoint for a local runner to long-poll for a job matching its labels.
///
/// Unlike [`RUNNER_CLAIM_PATH`], this endpoint is authenticated with the
/// caller's OIDC token carrying `runner:manage` and issues a job token for the
/// assigned job before returning it.
pub const RUNNER_WORK_PATH: &str = "/api/v1/runner/work";
/// Endpoint for reporting job/step progress and logs.
pub const RUNNER_REPORT_PATH: &str = "/api/v1/runner/report";
/// Endpoint for polling whether a running job was cancelled.
pub const RUNNER_CANCEL_PATH: &str = "/api/v1/runner/status";

/// Short alias for [`RUNNER_REGISTER_PATH`].
pub const REGISTER_PATH: &str = RUNNER_REGISTER_PATH;
/// Short alias for [`RUNNER_CLAIM_PATH`].
pub const CLAIM_PATH: &str = RUNNER_CLAIM_PATH;
/// Short alias for [`RUNNER_REPORT_PATH`].
pub const REPORT_PATH: &str = RUNNER_REPORT_PATH;
/// Short alias for [`RUNNER_CANCEL_PATH`].
pub const CANCEL_PATH: &str = RUNNER_CANCEL_PATH;
/// Short alias for [`RUNNER_WORK_PATH`].
pub const WORK_PATH: &str = RUNNER_WORK_PATH;

/// Runner registration payload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerRegistration {
    pub runner_id: String,
    pub display_name: String,
    pub labels: Vec<String>,
    pub capacity: u32,
    pub version: Option<String>,
    /// Optional declared CPU capacity for a local runner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<String>,
}

/// Runner definition subset needed by a local runner to launch Podman
/// containers for jobs matching its labels.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalRunnerSpec {
    pub name: String,
    pub labels: Vec<String>,
    pub image: String,
    pub pull_policy: String,
    pub privileged: bool,
    #[serde(default)]
    pub cpu_limit: Option<String>,
    #[serde(default)]
    pub memory_limit: Option<String>,
    pub timeout_seconds: u64,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Whittle API base URL for exchanging the job token into per-action
    /// action tokens. Present when the Grit server has Whittle configured.
    /// Grit advertises its public `/api/v1/whittle` proxy so local runners do
    /// not need direct network access to an internal Whittle service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whittle_url: Option<String>,
}

/// Response to a local runner's long-poll for work.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalClaimResponse {
    pub job: Option<JobAssignment>,
    /// The matched runner definition for `job`, present whenever `job` is.
    pub runner: Option<LocalRunnerSpec>,
}

/// Request to claim the next matching job.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimRequest {
    pub runner_id: String,
    pub labels: Vec<String>,
    pub capacity: u32,
}

/// Response to a claim request; `job` is `None` when no work is available.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimResponse {
    pub job: Option<JobAssignment>,
}

/// Everything a runner needs to execute one job.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobAssignment {
    pub job_id: i64,
    pub run_id: i64,
    pub org: String,
    pub repo: String,
    pub workflow_path: String,
    pub workflow_name: Option<String>,
    pub job_key: String,
    pub job_name: String,
    pub run_number: u64,
    pub attempt: u32,
    pub ref_name: String,
    pub ref_short: String,
    pub commit_sha: String,
    pub event: String,
    pub actor_subject: String,
    pub actor_name: Option<String>,
    pub default_branch: String,
    pub git_url: String,
    pub api_url: String,
    pub job_token: String,
    pub token_expires_at: Option<u64>,
    pub env: BTreeMap<String, String>,
    pub steps: Vec<ResolvedStep>,
    /// Resolved action manifests and their attenuated capabilities, keyed by
    /// canonical action reference. Vendored into the assignment so the runner
    /// never fetches actions over the network.
    #[serde(default)]
    pub actions: BTreeMap<String, ResolvedAction>,
    /// Job-token capabilities; action capabilities must be a subset.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Whether privileged actions were explicitly opted in for this job.
    #[serde(default)]
    pub allow_privileged_actions: bool,
    pub timeout_seconds: u64,
    pub checkout_enabled: bool,
    pub labels: Vec<String>,
}

/// A single step after workflow/matrix resolution.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolvedStep {
    pub index: usize,
    pub id: Option<String>,
    pub name: String,
    pub run: Option<String>,
    pub uses: Option<String>,
    pub with: BTreeMap<String, String>,
    pub env: BTreeMap<String, String>,
    pub condition: Option<String>,
    pub shell: Option<String>,
    pub working_directory: Option<String>,
    pub continue_on_error: bool,
    /// Attenuated capabilities derived for this action step. Empty for run
    /// steps and for actions whose manifest declares no permissions.
    #[serde(default)]
    pub action_capabilities: Vec<String>,
}

/// Shared lifecycle status for runs, jobs and (with fewer states) steps.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    Success,
    Failure,
    Cancelled,
    Skipped,
    TimedOut,
}

/// Run status uses the same lifecycle states as a job.
pub type RunStatus = JobStatus;

/// Common alias for job/run status.
pub type Status = JobStatus;

/// Lifecycle status of a single step.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Pending,
    Running,
    Success,
    Failure,
    Skipped,
    Cancelled,
}

/// Which output stream a log line came from.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LogStream {
    Stdout,
    Stderr,
}

/// A batch of runner reports for one job.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobReport {
    pub job_id: i64,
    pub runner_id: String,
    pub event: ReportEvent,
}

/// Progress events reported by a runner.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ReportEvent {
    JobStarted {
        started_at: u64,
    },
    StepStarted {
        index: usize,
        started_at: u64,
    },
    Log {
        index: Option<usize>,
        stream: LogStream,
        line: String,
        ts: u64,
    },
    StepFinished {
        index: usize,
        status: StepStatus,
        exit_code: Option<i32>,
        finished_at: u64,
    },
    JobFinished {
        status: JobStatus,
        exit_code: Option<i32>,
        finished_at: u64,
    },
    Heartbeat {
        ts: u64,
    },
}

/// Poll response telling a runner whether its current job is cancelled.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CancelSignal {
    pub cancel: bool,
}

/// Replace `${{ matrix.KEY }}` expressions in a string with matrix values.
///
/// Whitespace inside `${{ ... }}` is flexible. Expressions that are not matrix
/// references or reference a missing key are left untouched for the runner.
pub fn substitute_matrix(input: &str, values: &BTreeMap<String, String>) -> String {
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
        if let Some(key) = expression.strip_prefix("matrix.") {
            let key = key.trim();
            if let Some(value) = values.get(key) {
                output.push_str(value);
            } else {
                output.push_str(&rest[start..start + 3 + end + 2]);
            }
        } else {
            output.push_str(&rest[start..start + 3 + end + 2]);
        }
        rest = &after[end + 2..];
    }
    output.push_str(rest);
    output
}

/// Resolve a job's steps, optionally substituting matrix values.
///
/// Job-level `env` is merged beneath step-level `env` (step entries win).
/// Unnamed steps get a readable fallback name from the action or first line of
/// the script.
pub fn resolve_steps(
    job: &JobSpec,
    matrix_values: Option<&BTreeMap<String, String>>,
) -> Vec<ResolvedStep> {
    let empty = BTreeMap::new();
    let values = matrix_values.unwrap_or(&empty);
    let substitute = |text: &str| substitute_matrix(text, values);

    let job_env: BTreeMap<String, String> = job
        .env
        .iter()
        .map(|(key, value)| (key.clone(), substitute(value)))
        .collect();

    job.steps
        .iter()
        .enumerate()
        .map(|(index, step)| {
            let run = step.run.as_deref().map(substitute);
            let uses = step.uses.as_deref().map(substitute);
            let id = step.id.as_deref().map(substitute);
            let name = step
                .name
                .as_deref()
                .map(substitute)
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| default_step_name(index, &run, &uses));
            let with = step
                .with
                .iter()
                .map(|(key, value)| (key.clone(), substitute(value)))
                .collect();
            let mut env = job_env.clone();
            for (key, value) in &step.env {
                env.insert(key.clone(), substitute(value));
            }
            let condition = step.if_condition.as_deref().map(substitute);
            let shell = step.shell.as_deref().map(substitute);
            let working_directory = step.working_directory.as_deref().map(substitute);
            ResolvedStep {
                index,
                id,
                name,
                run,
                uses,
                with,
                env,
                condition,
                shell,
                working_directory,
                continue_on_error: step.continue_on_error,
                action_capabilities: Vec::new(),
            }
        })
        .collect()
}

fn default_step_name(index: usize, run: &Option<String>, uses: &Option<String>) -> String {
    if let Some(uses) = uses {
        return uses.clone();
    }
    if let Some(run) = run
        && let Some(line) = run.lines().map(str::trim).find(|line| !line.is_empty())
    {
        return line.to_string();
    }
    format!("step {}", index + 1)
}

/// Resolve steps for a job key in a workflow, or `None` if the job is missing.
pub fn resolve_workflow_steps(
    workflow: &Workflow,
    job_id: &str,
    matrix_values: Option<&BTreeMap<String, String>>,
) -> Option<Vec<ResolvedStep>> {
    workflow
        .jobs
        .get(job_id)
        .map(|job| resolve_steps(job, matrix_values))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci::workflow::parse_workflow;

    #[test]
    fn protocol_types_json_round_trip() {
        let registration = RunnerRegistration {
            runner_id: "runner-1".to_string(),
            display_name: "Linux runner".to_string(),
            labels: vec!["linux".to_string(), "x86_64".to_string()],
            capacity: 4,
            version: Some("1.2.3".to_string()),
            cpu: Some("4".to_string()),
        };
        let json = serde_json::to_string(&registration).unwrap();
        let decoded: RunnerRegistration = serde_json::from_str(&json).unwrap();
        assert_eq!(registration, decoded);

        let claim = ClaimRequest {
            runner_id: "runner-1".to_string(),
            labels: vec!["linux".to_string()],
            capacity: 2,
        };
        let json = serde_json::to_string(&claim).unwrap();
        let decoded: ClaimRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(claim, decoded);

        let empty = ClaimResponse { job: None };
        let json = serde_json::to_string(&empty).unwrap();
        let decoded: ClaimResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(empty, decoded);

        let cancel = CancelSignal { cancel: true };
        let json = serde_json::to_string(&cancel).unwrap();
        let decoded: CancelSignal = serde_json::from_str(&json).unwrap();
        assert_eq!(cancel, decoded);

        let local = LocalClaimResponse {
            job: None,
            runner: Some(LocalRunnerSpec {
                name: "nixos".to_string(),
                labels: vec!["nixos".to_string()],
                image: "cr.example/runners/nixos:latest".to_string(),
                pull_policy: "Always".to_string(),
                privileged: true,
                cpu_limit: Some("2".to_string()),
                memory_limit: Some("1Gi".to_string()),
                timeout_seconds: 10800,
                env: BTreeMap::from([("RUST_LOG".to_string(), "info".to_string())]),
                whittle_url: Some("http://whittle.default.svc:8080".to_string()),
            }),
        };
        let json = serde_json::to_string(&local).unwrap();
        let decoded: LocalClaimResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(local, decoded);
    }

    #[test]
    fn job_assignment_round_trip() {
        let assignment = JobAssignment {
            job_id: 42,
            run_id: 7,
            org: "acme".to_string(),
            repo: "widget".to_string(),
            workflow_path: ".grit/workflows/ci.yml".to_string(),
            workflow_name: Some("CI".to_string()),
            job_key: "build".to_string(),
            job_name: "Build".to_string(),
            run_number: 3,
            attempt: 1,
            ref_name: "refs/heads/main".to_string(),
            ref_short: "main".to_string(),
            commit_sha: "abc123".to_string(),
            event: "push".to_string(),
            actor_subject: "user:alice".to_string(),
            actor_name: Some("Alice".to_string()),
            default_branch: "refs/heads/main".to_string(),
            git_url: "https://git.example/acme/widget.git".to_string(),
            api_url: "https://git.example/api/v1".to_string(),
            job_token: "token".to_string(),
            token_expires_at: Some(1_900_000_000),
            env: BTreeMap::from([("RUST_LOG".to_string(), "info".to_string())]),
            steps: vec![ResolvedStep {
                index: 0,
                id: Some("checkout".to_string()),
                name: "Checkout".to_string(),
                run: None,
                uses: Some("grit/checkout@v1".to_string()),
                with: BTreeMap::from([("fetch-depth".to_string(), "0".to_string())]),
                env: BTreeMap::new(),
                condition: None,
                shell: None,
                working_directory: None,
                continue_on_error: false,
                action_capabilities: Vec::new(),
            }],
            actions: BTreeMap::new(),
            capabilities: Vec::new(),
            allow_privileged_actions: false,
            timeout_seconds: 900,
            checkout_enabled: true,
            labels: vec!["linux".to_string()],
        };
        let json = serde_json::to_string(&assignment).unwrap();
        let decoded: JobAssignment = serde_json::from_str(&json).unwrap();
        assert_eq!(assignment, decoded);
    }

    #[test]
    fn report_events_use_tagged_json() {
        let report = JobReport {
            job_id: 1,
            runner_id: "runner-1".to_string(),
            event: ReportEvent::JobStarted { started_at: 100 },
        };
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["event"]["type"], "job_started");
        assert_eq!(value["event"]["started_at"], 100);
        let decoded: JobReport = serde_json::from_value(value).unwrap();
        assert_eq!(report, decoded);

        let log = ReportEvent::Log {
            index: Some(0),
            stream: LogStream::Stderr,
            line: "oops".to_string(),
            ts: 101,
        };
        let value = serde_json::to_value(&log).unwrap();
        assert_eq!(value["type"], "log");
        assert_eq!(value["stream"], "stderr");
        let decoded: ReportEvent = serde_json::from_value(value).unwrap();
        assert_eq!(log, decoded);

        let finished = ReportEvent::JobFinished {
            status: JobStatus::TimedOut,
            exit_code: None,
            finished_at: 200,
        };
        let value = serde_json::to_value(&finished).unwrap();
        assert_eq!(value["type"], "job_finished");
        assert_eq!(value["status"], "timed_out");
        let decoded: ReportEvent = serde_json::from_value(value).unwrap();
        assert_eq!(finished, decoded);

        for event in [
            ReportEvent::StepStarted {
                index: 1,
                started_at: 102,
            },
            ReportEvent::StepFinished {
                index: 1,
                status: StepStatus::Success,
                exit_code: Some(0),
                finished_at: 110,
            },
            ReportEvent::Heartbeat { ts: 120 },
        ] {
            let json = serde_json::to_string(&event).unwrap();
            let decoded: ReportEvent = serde_json::from_str(&json).unwrap();
            assert_eq!(event, decoded);
        }
    }

    #[test]
    fn status_and_stream_serde_spellings() {
        assert_eq!(
            serde_json::to_string(&JobStatus::Skipped).unwrap(),
            "\"skipped\""
        );
        assert_eq!(
            serde_json::to_string(&StepStatus::Cancelled).unwrap(),
            "\"cancelled\""
        );
        assert_eq!(
            serde_json::to_string(&LogStream::Stdout).unwrap(),
            "\"stdout\""
        );
        let run_status: RunStatus = JobStatus::Success;
        assert_eq!(run_status, Status::Success);
    }

    #[test]
    fn substitute_matrix_replaces_simple_and_spaced_expressions() {
        let values = BTreeMap::from([
            ("os".to_string(), "linux".to_string()),
            ("rust".to_string(), "stable".to_string()),
        ]);
        assert_eq!(
            substitute_matrix("echo ${{ matrix.os }}", &values),
            "echo linux"
        );
        assert_eq!(
            substitute_matrix("${{matrix.os}}-${{  matrix.rust  }}", &values),
            "linux-stable"
        );
        assert_eq!(
            substitute_matrix("${{ github.ref }} ${{ matrix.missing }}", &values),
            "${{ github.ref }} ${{ matrix.missing }}"
        );
        assert_eq!(
            substitute_matrix("no expressions", &values),
            "no expressions"
        );
    }

    #[test]
    fn resolve_steps_merges_env_and_substitutes_matrix() {
        let workflow = parse_workflow(
            ".grit/workflows/ci.yml",
            r#"
on: push
env:
  GLOBAL: g
jobs:
  test:
    runs-on: x
    env:
      JOB_ENV: ${{ matrix.os }}
      SHARED: job
    matrix:
      os: [linux, mac]
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ matrix.os }}
      - name: Run on ${{ matrix.os }}
        id: run-step
        if: ${{ matrix.os == 'linux' }}
        run: |
          echo ${{ matrix.os }}
          echo done
        shell: bash
        working-directory: sub/${{ matrix.os }}
        continue-on-error: true
        env:
          SHARED: step
      - run: echo third
"#,
        )
        .unwrap();
        let matrices = workflow.jobs["test"].expand_matrix().unwrap();
        assert_eq!(matrices.len(), 2);

        let steps = resolve_steps(&workflow.jobs["test"], Some(&matrices[0]));
        assert_eq!(steps.len(), 3);

        assert_eq!(steps[0].index, 0);
        assert_eq!(steps[0].name, "grit/checkout@v1");
        assert_eq!(steps[0].uses.as_deref(), Some("grit/checkout@v1"));
        assert_eq!(steps[0].run, None);
        assert_eq!(steps[0].with.get("ref").map(String::as_str), Some("linux"));
        assert_eq!(
            steps[0].env.get("JOB_ENV").map(String::as_str),
            Some("linux")
        );
        assert_eq!(steps[0].env.get("SHARED").map(String::as_str), Some("job"));

        assert_eq!(steps[1].index, 1);
        assert_eq!(steps[1].id.as_deref(), Some("run-step"));
        assert_eq!(steps[1].name, "Run on linux");
        assert_eq!(steps[1].run.as_deref(), Some("echo linux\necho done\n"));
        assert_eq!(
            steps[1].condition.as_deref(),
            Some("${{ matrix.os == 'linux' }}")
        );
        assert_eq!(steps[1].shell.as_deref(), Some("bash"));
        assert_eq!(steps[1].working_directory.as_deref(), Some("sub/linux"));
        assert!(steps[1].continue_on_error);
        assert_eq!(steps[1].env.get("SHARED").map(String::as_str), Some("step"));

        assert_eq!(steps[2].index, 2);
        assert_eq!(steps[2].name, "echo third");

        let resolved = resolve_workflow_steps(&workflow, "test", None).unwrap();
        assert_eq!(
            resolved[0].env.get("JOB_ENV").map(String::as_str),
            Some("${{ matrix.os }}")
        );
        assert!(resolve_workflow_steps(&workflow, "missing", None).is_none());
    }

    #[test]
    fn path_constants() {
        assert_eq!(RUNNER_CLAIM_PATH, "/api/v1/runner/claim");
        assert_eq!(RUNNER_REPORT_PATH, "/api/v1/runner/report");
        assert_eq!(RUNNER_CANCEL_PATH, "/api/v1/runner/status");
        assert_eq!(RUNNER_REGISTER_PATH, "/api/v1/runner/register");
        assert_eq!(RUNNER_WORK_PATH, "/api/v1/runner/work");
        assert_eq!(WORK_PATH, RUNNER_WORK_PATH);
        assert_eq!(CLAIM_PATH, RUNNER_CLAIM_PATH);
        assert_eq!(REPORT_PATH, RUNNER_REPORT_PATH);
        assert_eq!(CANCEL_PATH, RUNNER_CANCEL_PATH);
        assert_eq!(REGISTER_PATH, RUNNER_REGISTER_PATH);
    }
}
