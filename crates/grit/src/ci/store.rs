//! SQLite-backed storage for CI workflow runs, jobs, steps and logs.
//!
//! The tables live in [`crate::store`] (`workflow_runs`, `workflow_jobs`,
//! `workflow_steps`, `workflow_logs`); this module contains the typed API used
//! by the server, the trigger code and the CI daemon.

use std::collections::{BTreeMap, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::ci::actions::ResolvedAction;
use crate::ci::artifacts::ArtifactRecord;
use crate::ci::protocol::{JobAssignment, JobStatus, ResolvedStep, RunStatus, StepStatus};
use crate::store::{Store, StoreError};

/// Current Unix timestamp in seconds.
pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// A resolved job specification persisted as JSON.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredJobSpec {
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub steps: Vec<ResolvedStep>,
    #[serde(default)]
    pub actions: BTreeMap<String, ResolvedAction>,
    #[serde(default)]
    pub allow_privileged_actions: bool,
    #[serde(default)]
    pub timeout_seconds: u64,
    #[serde(default)]
    pub checkout_enabled: bool,
}

/// One job to insert when creating a workflow run.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NewJob {
    pub job_key: String,
    pub name: String,
    pub runs_on: Vec<String>,
    pub needs: Vec<String>,
    pub spec: StoredJobSpec,
    pub capabilities: Vec<String>,
    pub matrix: Option<BTreeMap<String, String>>,
}

/// Input for [`create_run`].
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateRunInput {
    pub repo_id: i64,
    pub workflow_path: String,
    pub workflow_name: String,
    pub title: String,
    pub event: String,
    pub ref_name: String,
    pub ref_short: String,
    pub commit_sha: String,
    pub actor_subject: String,
    pub actor_name: String,
    pub trace_id: String,
    pub jobs: Vec<NewJob>,
}

/// A workflow run row with aggregate job counters.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunRecord {
    pub id: i64,
    pub repo_id: i64,
    pub run_number: i64,
    pub workflow_path: String,
    pub workflow_name: String,
    pub title: String,
    pub event: String,
    pub ref_name: String,
    pub ref_short: String,
    pub commit_sha: String,
    pub actor_subject: String,
    pub actor_name: String,
    pub status: String,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub cancel_requested: bool,
    pub trace_id: String,
    #[serde(default)]
    pub job_count: i64,
    #[serde(default)]
    pub passed_jobs: i64,
}

/// A job row.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobRecord {
    pub id: i64,
    pub run_id: i64,
    pub job_key: String,
    pub name: String,
    pub status: String,
    pub runs_on: Vec<String>,
    pub needs: Vec<String>,
    pub capabilities: Vec<String>,
    pub matrix: Option<BTreeMap<String, String>>,
    pub runner_id: Option<String>,
    pub k8s_job_name: Option<String>,
    pub token_jti: Option<String>,
    pub queued_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub exit_code: Option<i32>,
    pub cancel_requested: bool,
}

/// A step row. `id` comes from the persisted job spec since the step table
/// stores only the index, name, status, timestamps and exit code.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepRecord {
    pub index: usize,
    pub name: String,
    pub id: Option<String>,
    pub status: String,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub exit_code: Option<i32>,
}

/// One streamed log line.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogLine {
    pub step_index: Option<usize>,
    pub stream: String,
    pub line: String,
    pub ts: i64,
}

/// A job with its steps and (optionally) logs.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobDetail {
    pub job: JobRecord,
    pub steps: Vec<StepRecord>,
    pub logs: Vec<LogLine>,
}

/// A run with all of its jobs, steps and (for [`get_run_detail_with_logs`])
/// logs.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunDetail {
    pub run: RunRecord,
    pub jobs: Vec<JobDetail>,
}

/// Filters for [`list_runs`].
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunFilters {
    pub status: Option<String>,
    pub event: Option<String>,
    /// Matches either the short ref (`main`) or the full ref
    /// (`refs/heads/main`).
    pub branch: Option<String>,
    /// Case-insensitive substring match against workflow name or path.
    pub workflow: Option<String>,
    /// Exact match against the actor subject or display name.
    pub actor: Option<String>,
    /// Maximum number of runs to return; defaults to 50.
    pub limit: Option<usize>,
}

/// A queued job that is ready for the CI daemon to schedule.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LaunchableJob {
    pub job_id: i64,
    pub run_id: i64,
    pub job_key: String,
    pub job_name: String,
    pub org: String,
    pub repo: String,
    pub run_number: i64,
    pub workflow_path: String,
    pub workflow_name: String,
    pub ref_name: String,
    pub ref_short: String,
    pub commit_sha: String,
    pub event: String,
    pub actor_subject: String,
    pub actor_name: String,
    pub default_branch: String,
    pub runs_on: Vec<String>,
    pub needs: Vec<String>,
    pub capabilities: Vec<String>,
    pub spec: StoredJobSpec,
    pub timeout_seconds: u64,
    pub queued_at: i64,
    pub trace_id: String,
}

const RUN_SELECT: &str = "SELECT r.id, r.repo_id, r.run_number, r.workflow_path, \
    r.workflow_name, r.title, r.event, r.ref_name, r.ref_short, r.commit_sha, \
    r.actor_subject, r.actor_name, r.status, r.created_at, r.started_at, \
    r.finished_at, r.cancel_requested, r.trace_id, \
    (SELECT COUNT(*) FROM workflow_jobs j WHERE j.run_id = r.id), \
    (SELECT COUNT(*) FROM workflow_jobs j WHERE j.run_id = r.id AND j.status = 'success') \
    FROM workflow_runs r";

const JOB_COLUMNS: &str = "j.id, j.run_id, j.job_key, j.name, j.status, \
    j.runs_on_json, j.needs_json, j.spec_json, j.capabilities_json, j.matrix_json, \
    j.runner_id, j.k8s_job_name, j.queued_at, j.started_at, j.finished_at, \
    j.exit_code, j.cancel_requested, j.token_jti";

fn status_db(status: JobStatus) -> &'static str {
    match status {
        JobStatus::Queued => "queued",
        JobStatus::Running => "running",
        JobStatus::Success => "success",
        JobStatus::Failure => "failure",
        JobStatus::Cancelled => "cancelled",
        JobStatus::Skipped => "skipped",
        JobStatus::TimedOut => "timed_out",
    }
}

fn step_status_db(status: StepStatus) -> &'static str {
    match status {
        StepStatus::Pending => "pending",
        StepStatus::Running => "running",
        StepStatus::Success => "success",
        StepStatus::Failure => "failure",
        StepStatus::Skipped => "skipped",
        StepStatus::Cancelled => "cancelled",
    }
}

fn parse_job_status(status: &str) -> Result<JobStatus, StoreError> {
    match status {
        "queued" => Ok(JobStatus::Queued),
        "running" => Ok(JobStatus::Running),
        "success" => Ok(JobStatus::Success),
        "failure" => Ok(JobStatus::Failure),
        "cancelled" => Ok(JobStatus::Cancelled),
        "skipped" => Ok(JobStatus::Skipped),
        "timed_out" => Ok(JobStatus::TimedOut),
        other => Err(StoreError::Invalid(format!(
            "unknown job/run status `{other}`"
        ))),
    }
}

fn is_terminal_status(status: &str) -> bool {
    matches!(
        status,
        "success" | "failure" | "cancelled" | "skipped" | "timed_out"
    )
}

fn is_blocking_status(status: &str) -> bool {
    matches!(status, "failure" | "cancelled" | "timed_out" | "skipped")
}

fn parse_json<T: serde::de::DeserializeOwned>(raw: &str, what: &str) -> Result<T, StoreError> {
    serde_json::from_str(raw)
        .map_err(|error| StoreError::Invalid(format!("invalid {what}: {error}")))
}

fn json_string<T: Serialize>(value: &T, what: &str) -> Result<String, StoreError> {
    serde_json::to_string(value)
        .map_err(|error| StoreError::Invalid(format!("invalid {what}: {error}")))
}

fn short_ref(reference: &str) -> &str {
    reference
        .strip_prefix("refs/heads/")
        .or_else(|| reference.strip_prefix("refs/tags/"))
        .unwrap_or(reference)
}

struct JobRow {
    record: JobRecord,
    needs_raw: String,
    matrix_json: Option<String>,
}

impl JobRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let status: String = row.get(4)?;
        let runs_on_json: String = row.get(5)?;
        let needs_json: String = row.get(6)?;
        let capabilities_json: String = row.get(8)?;
        let matrix_json: Option<String> = row.get(9)?;
        let runs_on: Vec<String> = serde_json::from_str(&runs_on_json).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
        let capabilities: Vec<String> =
            serde_json::from_str(&capabilities_json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    8,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?;
        Ok(Self {
            record: JobRecord {
                id: row.get(0)?,
                run_id: row.get(1)?,
                job_key: row.get(2)?,
                name: row.get(3)?,
                status,
                runs_on,
                needs: Vec::new(),
                capabilities,
                matrix: None,
                runner_id: row.get(10)?,
                k8s_job_name: row.get(11)?,
                queued_at: row.get(12)?,
                started_at: row.get(13)?,
                finished_at: row.get(14)?,
                exit_code: row.get(15)?,
                cancel_requested: row.get::<_, i64>(16)? != 0,
                token_jti: row.get(17)?,
            },
            needs_raw: needs_json,
            matrix_json,
        })
    }

    fn into_record(self) -> Result<JobRecord, StoreError> {
        let mut record = self.record;
        record.needs = parse_json(&self.needs_raw, "job needs")?;
        record.matrix = match self.matrix_json {
            Some(raw) => Some(parse_json(&raw, "job matrix")?),
            None => None,
        };
        Ok(record)
    }
}

fn map_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<RunRecord> {
    Ok(RunRecord {
        id: row.get(0)?,
        repo_id: row.get(1)?,
        run_number: row.get(2)?,
        workflow_path: row.get(3)?,
        workflow_name: row.get(4)?,
        title: row.get(5)?,
        event: row.get(6)?,
        ref_name: row.get(7)?,
        ref_short: row.get(8)?,
        commit_sha: row.get(9)?,
        actor_subject: row.get(10)?,
        actor_name: row.get(11)?,
        status: row.get(12)?,
        created_at: row.get(13)?,
        started_at: row.get(14)?,
        finished_at: row.get(15)?,
        cancel_requested: row.get::<_, i64>(16)? != 0,
        trace_id: row.get(17)?,
        job_count: row.get(18)?,
        passed_jobs: row.get(19)?,
    })
}

/// Insert a new workflow run and all of its jobs and steps atomically.
pub fn create_run(store: &Store, input: CreateRunInput) -> Result<RunRecord, StoreError> {
    let now = unix_now();
    let mut connection = store.lock()?;
    let transaction = connection.transaction()?;
    let next_number: i64 = transaction.query_row(
        "SELECT COALESCE(MAX(run_number), 0) + 1 FROM workflow_runs WHERE repo_id = ?1",
        params![input.repo_id],
        |row| row.get(0),
    )?;
    transaction.execute(
        "INSERT INTO workflow_runs(repo_id, run_number, workflow_path, workflow_name, title, \
         event, ref_name, ref_short, commit_sha, actor_subject, actor_name, status, created_at, \
         cancel_requested, trace_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'queued', ?12, 0, ?13)",
        params![
            input.repo_id,
            next_number,
            input.workflow_path,
            input.workflow_name,
            input.title,
            input.event,
            input.ref_name,
            input.ref_short,
            input.commit_sha,
            input.actor_subject,
            input.actor_name,
            now,
            input.trace_id,
        ],
    )?;
    let run_id = transaction.last_insert_rowid();
    for job in &input.jobs {
        let runs_on_json = json_string(&job.runs_on, "runs_on")?;
        let needs_json = json_string(&job.needs, "needs")?;
        let spec_json = json_string(&job.spec, "job spec")?;
        let capabilities_json = json_string(&job.capabilities, "capabilities")?;
        let matrix_json = match &job.matrix {
            Some(matrix) => Some(json_string(matrix, "matrix")?),
            None => None,
        };
        transaction.execute(
            "INSERT INTO workflow_jobs(run_id, job_key, name, status, runs_on_json, needs_json, \
             spec_json, capabilities_json, matrix_json, queued_at, cancel_requested) \
             VALUES (?1, ?2, ?3, 'queued', ?4, ?5, ?6, ?7, ?8, ?9, 0)",
            params![
                run_id,
                job.job_key,
                job.name,
                runs_on_json,
                needs_json,
                spec_json,
                capabilities_json,
                matrix_json,
                now,
            ],
        )?;
        let job_id = transaction.last_insert_rowid();
        for step in &job.spec.steps {
            transaction.execute(
                "INSERT INTO workflow_steps(job_id, step_index, name, status) \
                 VALUES (?1, ?2, ?3, 'pending')",
                params![job_id, step.index as i64, step.name],
            )?;
        }
    }
    transaction.commit()?;
    Ok(RunRecord {
        id: run_id,
        repo_id: input.repo_id,
        run_number: next_number,
        workflow_path: input.workflow_path,
        workflow_name: input.workflow_name,
        title: input.title,
        event: input.event,
        ref_name: input.ref_name,
        ref_short: input.ref_short,
        commit_sha: input.commit_sha,
        actor_subject: input.actor_subject,
        actor_name: input.actor_name,
        status: "queued".to_string(),
        created_at: now,
        started_at: None,
        finished_at: None,
        cancel_requested: false,
        trace_id: input.trace_id,
        job_count: input.jobs.len() as i64,
        passed_jobs: 0,
    })
}

/// List runs for a repository, newest run number first.
pub fn list_runs(
    store: &Store,
    repo_id: i64,
    filters: &RunFilters,
) -> Result<Vec<RunRecord>, StoreError> {
    let connection = store.lock()?;
    let sql = format!("{RUN_SELECT} WHERE r.repo_id = ?1 ORDER BY r.run_number DESC");
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map(params![repo_id], map_run)?;
    let limit = filters.limit.unwrap_or(50);
    let mut runs = Vec::new();
    for row in rows {
        let run = row?;
        if let Some(status) = filters.status.as_deref()
            && run.status != status
        {
            continue;
        }
        if let Some(event) = filters.event.as_deref()
            && run.event != event
        {
            continue;
        }
        if let Some(branch) = filters.branch.as_deref()
            && run.ref_short != branch
            && run.ref_name != branch
        {
            continue;
        }
        if let Some(workflow) = filters.workflow.as_deref() {
            let needle = workflow.to_ascii_lowercase();
            if !run.workflow_name.to_ascii_lowercase().contains(&needle)
                && !run.workflow_path.to_ascii_lowercase().contains(&needle)
            {
                continue;
            }
        }
        if let Some(actor) = filters.actor.as_deref()
            && run.actor_subject != actor
            && run.actor_name != actor
        {
            continue;
        }
        runs.push(run);
        if runs.len() >= limit {
            break;
        }
    }
    Ok(runs)
}

/// The newest run on `ref_name` whose status is one of success, failure,
/// ongoing (`queued`/`running`) and that has at least one job in one of those
/// states. Cancelled, skipped and timed-out runs (and runs without jobs) are
/// ignored, so an old successful run remains visible if a later run was
/// cancelled.
pub fn latest_ci_status(
    store: &Store,
    repo_id: i64,
    ref_name: &str,
) -> Result<Option<(i64, String)>, StoreError> {
    let connection = store.lock()?;
    connection
        .query_row(
            "SELECT r.id, r.status FROM workflow_runs r \
             WHERE r.repo_id = ?1 AND r.ref_name = ?2 \
               AND r.status IN ('success', 'failure', 'queued', 'running') \
               AND EXISTS ( \
                   SELECT 1 FROM workflow_jobs j \
                   WHERE j.run_id = r.id \
                     AND j.status IN ('success', 'failure', 'queued', 'running') \
               ) \
             ORDER BY r.run_number DESC, r.id DESC LIMIT 1",
            params![repo_id, ref_name],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(StoreError::from)
}

/// Fetch one run scoped to its repository.
/// Stored artifact row including its private storage name.
#[derive(Clone, Debug)]
pub struct StoredArtifact {
    pub record: ArtifactRecord,
    pub storage_name: String,
}

/// List artifacts attached to one workflow run, ordered by name.
pub fn list_artifacts(store: &Store, run_id: i64) -> Result<Vec<ArtifactRecord>, StoreError> {
    let connection = store.lock()?;
    let mut statement = connection.prepare(
        "SELECT id, run_id, name, size, sha256, created_at
         FROM workflow_artifacts WHERE run_id = ?1 ORDER BY name ASC",
    )?;
    let rows = statement.query_map(params![run_id], |row| {
        Ok(ArtifactRecord {
            id: row.get(0)?,
            run_id: row.get(1)?,
            name: row.get(2)?,
            size: row.get::<_, i64>(3)? as u64,
            sha256: row.get(4)?,
            created_at: row.get(5)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(StoreError::from)
}

/// Find one artifact by workflow run and name.
pub fn find_artifact(
    store: &Store,
    run_id: i64,
    name: &str,
) -> Result<Option<StoredArtifact>, StoreError> {
    let connection = store.lock()?;
    connection
        .query_row(
            "SELECT id, run_id, name, size, sha256, created_at, storage_name
             FROM workflow_artifacts WHERE run_id = ?1 AND name = ?2",
            params![run_id, name],
            |row| {
                Ok(StoredArtifact {
                    record: ArtifactRecord {
                        id: row.get(0)?,
                        run_id: row.get(1)?,
                        name: row.get(2)?,
                        size: row.get::<_, i64>(3)? as u64,
                        sha256: row.get(4)?,
                        created_at: row.get(5)?,
                    },
                    storage_name: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(StoreError::from)
}

/// Insert or replace an artifact and return the record plus the previous
/// storage name when an upload replaced an existing artifact.
pub fn put_artifact(
    store: &Store,
    run_id: i64,
    name: &str,
    size: u64,
    sha256: &str,
    storage_name: &str,
    now: i64,
) -> Result<(ArtifactRecord, Option<String>), StoreError> {
    let connection = store.lock()?;
    let old_storage: Option<String> = connection
        .query_row(
            "SELECT storage_name FROM workflow_artifacts WHERE run_id = ?1 AND name = ?2",
            params![run_id, name],
            |row| row.get(0),
        )
        .optional()?;
    connection.execute(
        "INSERT INTO workflow_artifacts(run_id, name, size, sha256, storage_name, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(run_id, name) DO UPDATE SET
            size = excluded.size,
            sha256 = excluded.sha256,
            storage_name = excluded.storage_name,
            created_at = excluded.created_at",
        params![run_id, name, size as i64, sha256, storage_name, now],
    )?;
    let record = connection.query_row(
        "SELECT id, run_id, name, size, sha256, created_at
         FROM workflow_artifacts WHERE run_id = ?1 AND name = ?2",
        params![run_id, name],
        |row| {
            Ok(ArtifactRecord {
                id: row.get(0)?,
                run_id: row.get(1)?,
                name: row.get(2)?,
                size: row.get::<_, i64>(3)? as u64,
                sha256: row.get(4)?,
                created_at: row.get(5)?,
            })
        },
    )?;
    Ok((record, old_storage))
}

/// Storage names of all artifacts attached to a repository's runs.
pub fn artifact_storage_names_for_repo(
    store: &Store,
    repo_id: i64,
) -> Result<Vec<String>, StoreError> {
    let connection = store.lock()?;
    let mut statement = connection.prepare(
        "SELECT a.storage_name FROM workflow_artifacts a
         JOIN workflow_runs r ON r.id = a.run_id
         WHERE r.repo_id = ?1",
    )?;
    let rows = statement.query_map(params![repo_id], |row| row.get(0))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(StoreError::from)
}

/// Storage names of all artifacts attached to an organisation's runs.
pub fn artifact_storage_names_for_org(
    store: &Store,
    org_id: i64,
) -> Result<Vec<String>, StoreError> {
    let connection = store.lock()?;
    let mut statement = connection.prepare(
        "SELECT a.storage_name FROM workflow_artifacts a
         JOIN workflow_runs r ON r.id = a.run_id
         JOIN repos p ON p.id = r.repo_id
         WHERE p.org_id = ?1",
    )?;
    let rows = statement.query_map(params![org_id], |row| row.get(0))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(StoreError::from)
}

pub fn get_run(store: &Store, repo_id: i64, run_id: i64) -> Result<Option<RunRecord>, StoreError> {
    let connection = store.lock()?;
    let sql = format!("{RUN_SELECT} WHERE r.repo_id = ?1 AND r.id = ?2");
    connection
        .query_row(&sql, params![repo_id, run_id], map_run)
        .optional()
        .map_err(StoreError::from)
}

/// Fetch a run without repository scoping (used internally and by daemons).
pub fn get_run_by_id(store: &Store, run_id: i64) -> Result<Option<RunRecord>, StoreError> {
    let connection = store.lock()?;
    let sql = format!("{RUN_SELECT} WHERE r.id = ?1");
    connection
        .query_row(&sql, params![run_id], map_run)
        .optional()
        .map_err(StoreError::from)
}

fn job_rows_for_run(conn: &Connection, run_id: i64) -> Result<Vec<JobRecord>, StoreError> {
    let sql =
        format!("SELECT {JOB_COLUMNS} FROM workflow_jobs j WHERE j.run_id = ?1 ORDER BY j.id");
    let mut statement = conn.prepare(&sql)?;
    let rows = statement.query_map(params![run_id], JobRow::from_row)?;
    let mut jobs = Vec::new();
    for row in rows {
        jobs.push(row?.into_record()?);
    }
    Ok(jobs)
}

/// List all jobs of a run ordered by insertion id.
pub fn list_run_jobs(store: &Store, run_id: i64) -> Result<Vec<JobRecord>, StoreError> {
    let connection = store.lock()?;
    job_rows_for_run(&connection, run_id)
}

/// Fetch a single job.
pub fn get_job(store: &Store, job_id: i64) -> Result<Option<JobRecord>, StoreError> {
    let connection = store.lock()?;
    let sql = format!("SELECT {JOB_COLUMNS} FROM workflow_jobs j WHERE j.id = ?1");
    let row = connection
        .query_row(&sql, params![job_id], JobRow::from_row)
        .optional()?;
    match row {
        Some(row) => row.into_record().map(Some),
        None => Ok(None),
    }
}

/// Fetch the persisted job spec for a job.
pub fn get_job_spec(store: &Store, job_id: i64) -> Result<Option<StoredJobSpec>, StoreError> {
    let connection = store.lock()?;
    let raw: Option<String> = connection
        .query_row(
            "SELECT spec_json FROM workflow_jobs WHERE id = ?1",
            params![job_id],
            |row| row.get(0),
        )
        .optional()?;
    match raw {
        Some(raw) => parse_json(&raw, "job spec").map(Some),
        None => Ok(None),
    }
}

fn step_records(conn: &Connection, job_id: i64) -> Result<Vec<StepRecord>, StoreError> {
    let spec_raw: Option<String> = conn
        .query_row(
            "SELECT spec_json FROM workflow_jobs WHERE id = ?1",
            params![job_id],
            |row| row.get(0),
        )
        .optional()?;
    let step_ids: Vec<Option<String>> = spec_raw
        .and_then(|raw| serde_json::from_str::<StoredJobSpec>(&raw).ok())
        .map(|spec| spec.steps.into_iter().map(|step| step.id).collect())
        .unwrap_or_default();
    let mut statement = conn.prepare(
        "SELECT step_index, name, status, started_at, finished_at, exit_code \
         FROM workflow_steps WHERE job_id = ?1 ORDER BY step_index, id",
    )?;
    let rows = statement.query_map(params![job_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, Option<i64>>(3)?,
            row.get::<_, Option<i64>>(4)?,
            row.get::<_, Option<i32>>(5)?,
        ))
    })?;
    let mut steps = Vec::new();
    for row in rows {
        let (index, name, status, started_at, finished_at, exit_code) = row?;
        let index = usize::try_from(index).map_err(|_| {
            StoreError::Invalid(format!("negative step index {index} for job {job_id}"))
        })?;
        let id = step_ids.get(index).cloned().flatten();
        steps.push(StepRecord {
            index,
            name,
            id,
            status,
            started_at,
            finished_at,
            exit_code,
        });
    }
    Ok(steps)
}

/// List a job's steps ordered by step index.
pub fn list_job_steps(store: &Store, job_id: i64) -> Result<Vec<StepRecord>, StoreError> {
    let connection = store.lock()?;
    step_records(&connection, job_id)
}

fn log_lines(conn: &Connection, job_id: i64) -> Result<Vec<LogLine>, StoreError> {
    let mut statement = conn.prepare(
        "SELECT step_index, stream, line, ts FROM workflow_logs \
         WHERE job_id = ?1 ORDER BY id",
    )?;
    let rows = statement.query_map(params![job_id], |row| {
        Ok((
            row.get::<_, Option<i64>>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    let mut logs = Vec::new();
    for row in rows {
        let (step_index, stream, line, ts) = row?;
        let step_index = step_index
            .map(|index| {
                usize::try_from(index)
                    .map_err(|_| StoreError::Invalid(format!("negative log step index {index}")))
            })
            .transpose()?;
        logs.push(LogLine {
            step_index,
            stream,
            line,
            ts,
        });
    }
    Ok(logs)
}

/// List log lines for a job in arrival order.
pub fn list_job_logs(store: &Store, job_id: i64) -> Result<Vec<LogLine>, StoreError> {
    let connection = store.lock()?;
    log_lines(&connection, job_id)
}

fn build_run_detail(
    conn: &Connection,
    run: RunRecord,
    include_logs: bool,
) -> Result<RunDetail, StoreError> {
    let jobs = job_rows_for_run(conn, run.id)?;
    let mut details = Vec::with_capacity(jobs.len());
    for job in jobs {
        let steps = step_records(conn, job.id)?;
        let logs = if include_logs {
            log_lines(conn, job.id)?
        } else {
            Vec::new()
        };
        details.push(JobDetail { job, steps, logs });
    }
    Ok(RunDetail { run, jobs: details })
}

/// Fetch a run with all its jobs and steps (logs are loaded separately).
pub fn get_run_detail(
    store: &Store,
    repo_id: i64,
    run_id: i64,
) -> Result<Option<RunDetail>, StoreError> {
    let connection = store.lock()?;
    let sql = format!("{RUN_SELECT} WHERE r.repo_id = ?1 AND r.id = ?2");
    let run = connection
        .query_row(&sql, params![repo_id, run_id], map_run)
        .optional()?;
    match run {
        Some(run) => build_run_detail(&connection, run, false).map(Some),
        None => Ok(None),
    }
}

/// Fetch a run with all jobs, steps and log lines.
pub fn get_run_detail_with_logs(
    store: &Store,
    repo_id: i64,
    run_id: i64,
) -> Result<Option<RunDetail>, StoreError> {
    let connection = store.lock()?;
    let sql = format!("{RUN_SELECT} WHERE r.repo_id = ?1 AND r.id = ?2");
    let run = connection
        .query_row(&sql, params![repo_id, run_id], map_run)
        .optional()?;
    match run {
        Some(run) => build_run_detail(&connection, run, true).map(Some),
        None => Ok(None),
    }
}

/// Fetch one job with its steps and optionally its logs.
pub fn get_job_detail(
    store: &Store,
    job_id: i64,
    include_logs: bool,
) -> Result<Option<JobDetail>, StoreError> {
    let connection = store.lock()?;
    let sql = format!("SELECT {JOB_COLUMNS} FROM workflow_jobs j WHERE j.id = ?1");
    let row = connection
        .query_row(&sql, params![job_id], JobRow::from_row)
        .optional()?;
    let Some(row) = row else {
        return Ok(None);
    };
    let job = row.into_record()?;
    let steps = step_records(&connection, job_id)?;
    let logs = if include_logs {
        log_lines(&connection, job_id)?
    } else {
        Vec::new()
    };
    Ok(Some(JobDetail { job, steps, logs }))
}

/// Append one log line to a job.
pub fn append_log(
    store: &Store,
    job_id: i64,
    step_index: Option<usize>,
    stream: &str,
    line: &str,
    ts: i64,
) -> Result<(), StoreError> {
    let connection = store.lock()?;
    connection.execute(
        "INSERT INTO workflow_logs(job_id, step_index, stream, line, ts) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            job_id,
            step_index.map(|index| index as i64),
            stream,
            line,
            ts
        ],
    )?;
    Ok(())
}

/// Mark a job as running/launched.
///
/// Returns `false` when the job is missing or already terminal.
pub fn mark_job_running(
    store: &Store,
    job_id: i64,
    runner_id: &str,
    token_jti: &str,
    k8s_job_name: &str,
    now: i64,
) -> Result<bool, StoreError> {
    let mut connection = store.lock()?;
    let transaction = connection.transaction()?;
    let run_id: Option<i64> = transaction
        .query_row(
            "SELECT run_id FROM workflow_jobs WHERE id = ?1 AND status IN ('queued', 'running')",
            params![job_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(run_id) = run_id else {
        return Ok(false);
    };
    transaction.execute(
        "UPDATE workflow_jobs SET status = 'running', \
         started_at = COALESCE(started_at, ?1), token_jti = ?2, \
         k8s_job_name = ?3, runner_id = ?4 \
         WHERE id = ?5 AND status IN ('queued', 'running')",
        params![now, token_jti, k8s_job_name, runner_id, job_id],
    )?;
    transaction.execute(
        "UPDATE workflow_runs SET status = 'running', started_at = COALESCE(started_at, ?1) \
         WHERE id = ?2 AND status IN ('queued', 'running')",
        params![now, run_id],
    )?;
    transaction.commit()?;
    Ok(true)
}

/// Atomically claim a queued job for a local runner.
///
/// Unlike [`mark_job_running`], this refuses jobs that are already running or
/// terminal so two local runners long-polling at once cannot both claim the
/// same job. Local runner jobs leave `k8s_job_name` NULL so the Kubernetes
/// daemon does not try to delete a container it does not own.
pub fn claim_queued_job(
    store: &Store,
    job_id: i64,
    runner_id: &str,
    token_jti: &str,
    now: i64,
) -> Result<bool, StoreError> {
    let mut connection = store.lock()?;
    let transaction = connection.transaction()?;
    let changed = transaction.execute(
        "UPDATE workflow_jobs SET status = 'running', \
         started_at = COALESCE(started_at, ?1), token_jti = ?2, \
         k8s_job_name = NULL, runner_id = ?3 \
         WHERE id = ?4 AND status = 'queued' AND cancel_requested = 0",
        params![now, token_jti, runner_id, job_id],
    )?;
    if changed == 0 {
        return Ok(false);
    }
    let run_id: i64 = transaction.query_row(
        "SELECT run_id FROM workflow_jobs WHERE id = ?1",
        params![job_id],
        |row| row.get(0),
    )?;
    transaction.execute(
        "UPDATE workflow_runs SET status = 'running', started_at = COALESCE(started_at, ?1) \
         WHERE id = ?2 AND status IN ('queued', 'running')",
        params![now, run_id],
    )?;
    transaction.commit()?;
    Ok(true)
}

/// Record the JWT id of the job token issued for a job.
pub fn set_job_token_jti(store: &Store, job_id: i64, jti: &str) -> Result<(), StoreError> {
    let connection = store.lock()?;
    connection.execute(
        "UPDATE workflow_jobs SET token_jti = ?1 WHERE id = ?2",
        params![jti, job_id],
    )?;
    Ok(())
}

/// Fetch the stored job-token JWT id for a job.
pub fn job_token_jti(store: &Store, job_id: i64) -> Result<Option<String>, StoreError> {
    let connection = store.lock()?;
    connection
        .query_row(
            "SELECT token_jti FROM workflow_jobs WHERE id = ?1",
            params![job_id],
            |row| row.get(0),
        )
        .optional()
        .map(Option::flatten)
        .map_err(StoreError::from)
}

/// Mark a step as started.
pub fn mark_step_started(
    store: &Store,
    job_id: i64,
    index: usize,
    now: i64,
) -> Result<(), StoreError> {
    let connection = store.lock()?;
    connection.execute(
        "UPDATE workflow_steps SET status = 'running', \
         started_at = COALESCE(started_at, ?1), finished_at = NULL, exit_code = NULL \
         WHERE job_id = ?2 AND step_index = ?3",
        params![now, job_id, index as i64],
    )?;
    Ok(())
}

/// Mark a step as finished.
pub fn mark_step_finished(
    store: &Store,
    job_id: i64,
    index: usize,
    status: StepStatus,
    exit_code: Option<i32>,
    now: i64,
) -> Result<(), StoreError> {
    let connection = store.lock()?;
    connection.execute(
        "UPDATE workflow_steps SET status = ?1, \
         started_at = COALESCE(started_at, ?2), finished_at = ?2, exit_code = ?3 \
         WHERE job_id = ?4 AND step_index = ?5",
        params![step_status_db(status), now, exit_code, job_id, index as i64],
    )?;
    Ok(())
}

type RunJobStateRow = (i64, String, String, Vec<String>);

fn load_run_job_states(conn: &Connection, run_id: i64) -> Result<Vec<RunJobStateRow>, StoreError> {
    let mut statement = conn.prepare(
        "SELECT id, job_key, status, needs_json FROM workflow_jobs \
         WHERE run_id = ?1 ORDER BY id",
    )?;
    let rows = statement.query_map(params![run_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
        ))
    })?;
    let mut jobs = Vec::new();
    for row in rows {
        let (id, job_key, status, needs_raw) = row?;
        let needs = parse_json(&needs_raw, "job needs")?;
        jobs.push((id, job_key, status, needs));
    }
    Ok(jobs)
}

fn cascade_dependents_in_tx(
    transaction: &Transaction<'_>,
    run_id: i64,
    now: i64,
) -> Result<usize, StoreError> {
    let mut jobs = load_run_job_states(transaction, run_id)?;
    // Jobs that failed, were cancelled or timed out block their dependents.
    // A job that was already skipped because one of *its* dependencies was
    // blocked also propagates the block; a directly skipped job does not.
    let mut blocked: std::collections::HashSet<String> = jobs
        .iter()
        .filter(|(_, _, status, _)| is_blocking_status(status) && status != "skipped")
        .map(|(_, key, _, _)| key.clone())
        .collect();
    let mut skipped = 0usize;
    loop {
        let mut changed = false;
        let mut newly_skipped = Vec::new();
        for (id, key, status, needs) in &jobs {
            if blocked.contains(key) {
                continue;
            }
            let blocked_by_need = needs.iter().any(|need| blocked.contains(need));
            match status.as_str() {
                "queued" => {
                    if blocked_by_need
                        || needs
                            .iter()
                            .any(|need| !jobs.iter().any(|(_, key, _, _)| key == need))
                    {
                        newly_skipped.push(*id);
                        blocked.insert(key.clone());
                        changed = true;
                    }
                }
                "skipped" if blocked_by_need => {
                    blocked.insert(key.clone());
                    changed = true;
                }
                _ => {}
            }
        }
        for id in newly_skipped {
            transaction.execute(
                "UPDATE workflow_jobs SET status = 'skipped', \
                 finished_at = COALESCE(finished_at, ?1) \
                 WHERE id = ?2 AND status = 'queued'",
                params![now, id],
            )?;
            transaction.execute(
                "UPDATE workflow_steps SET status = 'skipped', \
                 finished_at = COALESCE(finished_at, ?1) \
                 WHERE job_id = ?2 AND status = 'pending'",
                params![now, id],
            )?;
            if let Some(job) = jobs.iter_mut().find(|(job_id, _, _, _)| *job_id == id) {
                job.2 = "skipped".to_string();
            }
            skipped += 1;
        }
        if !changed {
            break;
        }
    }
    Ok(skipped)
}

/// Skip queued jobs whose dependencies failed, were cancelled or were skipped.
pub fn mark_blocked_dependents(store: &Store, now: i64) -> Result<usize, StoreError> {
    let mut connection = store.lock()?;
    let transaction = connection.transaction()?;
    let run_ids: Vec<i64> = {
        let mut statement = transaction.prepare(
            "SELECT DISTINCT run_id FROM workflow_jobs WHERE status = 'queued' ORDER BY run_id",
        )?;
        let rows = statement.query_map([], |row| row.get(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        ids
    };
    let mut skipped = 0usize;
    for run_id in run_ids {
        skipped += cascade_dependents_in_tx(&transaction, run_id, now)?;
    }
    transaction.commit()?;
    Ok(skipped)
}

fn recompute_run_status_in_tx(
    transaction: &Transaction<'_>,
    run_id: i64,
    now: i64,
) -> Result<RunStatus, StoreError> {
    let mut statement =
        transaction.prepare("SELECT status FROM workflow_jobs WHERE run_id = ?1")?;
    let rows = statement.query_map(params![run_id], |row| row.get::<_, String>(0))?;
    let mut statuses = Vec::new();
    for row in rows {
        statuses.push(row?);
    }
    let all_terminal = statuses.iter().all(|status| is_terminal_status(status));
    if all_terminal {
        let status = if statuses
            .iter()
            .any(|status| matches!(status.as_str(), "failure" | "timed_out"))
        {
            "failure"
        } else if statuses.iter().any(|status| status == "cancelled") {
            "cancelled"
        } else {
            "success"
        };
        transaction.execute(
            "UPDATE workflow_runs SET status = ?1, finished_at = COALESCE(finished_at, ?2) \
             WHERE id = ?3",
            params![status, now, run_id],
        )?;
        parse_job_status(status)
    } else {
        transaction.execute(
            "UPDATE workflow_runs SET status = 'running', started_at = COALESCE(started_at, ?1) \
             WHERE id = ?2 AND status IN ('queued', 'running')",
            params![now, run_id],
        )?;
        let status: String = transaction.query_row(
            "SELECT status FROM workflow_runs WHERE id = ?1",
            params![run_id],
            |row| row.get(0),
        )?;
        parse_job_status(&status)
    }
}

/// Finish a job with a terminal status and recompute its run.
///
/// Blocked queued dependents are skipped (transitively); when all jobs are
/// terminal the run is finished too. Returns the resulting run status.
pub fn finish_job(
    store: &Store,
    job_id: i64,
    status: JobStatus,
    exit_code: Option<i32>,
    now: i64,
) -> Result<RunStatus, StoreError> {
    let mut connection = store.lock()?;
    let transaction = connection.transaction()?;
    let row: Option<(i64, String)> = transaction
        .query_row(
            "SELECT run_id, status FROM workflow_jobs WHERE id = ?1",
            params![job_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((run_id, current_status)) = row else {
        return Err(StoreError::NotFound(format!("job {job_id}")));
    };
    if is_terminal_status(&current_status) {
        let run_status: String = transaction.query_row(
            "SELECT status FROM workflow_runs WHERE id = ?1",
            params![run_id],
            |row| row.get(0),
        )?;
        return parse_job_status(&run_status);
    }
    transaction.execute(
        "UPDATE workflow_jobs SET status = ?1, exit_code = ?2, \
         finished_at = COALESCE(finished_at, ?3) WHERE id = ?4",
        params![status_db(status), exit_code, now, job_id],
    )?;
    cascade_dependents_in_tx(&transaction, run_id, now)?;
    let run_status = recompute_run_status_in_tx(&transaction, run_id, now)?;
    transaction.commit()?;
    Ok(run_status)
}

/// Convenience wrapper around [`finish_job`] for jobs that timed out.
pub fn mark_job_timed_out(store: &Store, job_id: i64, now: i64) -> Result<RunStatus, StoreError> {
    finish_job(store, job_id, JobStatus::TimedOut, None, now)
}

/// Cancel a run and its non-terminal jobs/steps.
///
/// Returns `false` if the run does not exist or is already terminal.
pub fn cancel_run(store: &Store, repo_id: i64, run_id: i64, now: i64) -> Result<bool, StoreError> {
    let mut connection = store.lock()?;
    let transaction = connection.transaction()?;
    let run_status: Option<String> = transaction
        .query_row(
            "SELECT status FROM workflow_runs WHERE id = ?1 AND repo_id = ?2",
            params![run_id, repo_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(run_status) = run_status else {
        return Ok(false);
    };
    if is_terminal_status(&run_status) {
        return Ok(false);
    }
    transaction.execute(
        "UPDATE workflow_runs SET cancel_requested = 1, status = 'cancelled', \
         finished_at = COALESCE(finished_at, ?1) WHERE id = ?2",
        params![now, run_id],
    )?;
    let mut statement =
        transaction.prepare("SELECT id, status FROM workflow_jobs WHERE run_id = ?1")?;
    let rows = statement.query_map(params![run_id], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut affected = Vec::new();
    for row in rows {
        let (job_id, status) = row?;
        if !is_terminal_status(&status) {
            affected.push(job_id);
        }
    }
    drop(statement);
    for job_id in affected {
        transaction.execute(
            "UPDATE workflow_jobs SET status = 'cancelled', cancel_requested = 1, \
             finished_at = COALESCE(finished_at, ?1) WHERE id = ?2",
            params![now, job_id],
        )?;
        transaction.execute(
            "UPDATE workflow_steps SET status = 'cancelled', \
             finished_at = COALESCE(finished_at, ?1) \
             WHERE job_id = ?2 AND status IN ('pending', 'running')",
            params![now, job_id],
        )?;
    }
    transaction.commit()?;
    Ok(true)
}

/// Jobs whose Kubernetes Job should be deleted because their run was cancelled.
///
/// Repeated deletion is expected to be idempotent; daemon callers ignore
/// NotFound responses.
pub fn list_jobs_needing_cancel(store: &Store) -> Result<Vec<JobRecord>, StoreError> {
    let connection = store.lock()?;
    let sql = format!(
        "SELECT {JOB_COLUMNS} FROM workflow_jobs j \
         WHERE j.cancel_requested = 1 AND j.k8s_job_name IS NOT NULL AND j.status = 'cancelled' \
         ORDER BY j.id"
    );
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map([], JobRow::from_row)?;
    let mut jobs = Vec::new();
    for row in rows {
        jobs.push(row?.into_record()?);
    }
    Ok(jobs)
}

/// A running job's scheduling facts used by the daemon for capacity and
/// timeout reconciliation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningJobState {
    pub job_id: i64,
    pub k8s_job_name: Option<String>,
    pub started_at: Option<i64>,
    pub timeout_seconds: u64,
    pub runs_on: Vec<String>,
}

/// Running jobs with their labels, Kubernetes Job name and timeout.
pub fn running_jobs(store: &Store) -> Result<Vec<RunningJobState>, StoreError> {
    let connection = store.lock()?;
    let mut statement = connection.prepare(
        "SELECT id, k8s_job_name, started_at, spec_json, runs_on_json \
         FROM workflow_jobs WHERE status = 'running' ORDER BY id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, Option<i64>>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
        ))
    })?;
    let mut jobs = Vec::new();
    for row in rows {
        let (job_id, k8s_job_name, started_at, spec_json, runs_on_json) = row?;
        let spec: StoredJobSpec = parse_json(&spec_json, "job spec")?;
        let runs_on: Vec<String> = parse_json(&runs_on_json, "runs_on")?;
        jobs.push(RunningJobState {
            job_id,
            k8s_job_name,
            started_at,
            timeout_seconds: spec.timeout_seconds,
            runs_on,
        });
    }
    Ok(jobs)
}

/// A terminal job whose job token may need revocation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerminalJob {
    pub job_id: i64,
    pub token_jti: Option<String>,
}

/// Jobs that reached a terminal status, used to revoke their job tokens.
pub fn terminal_jobs(store: &Store) -> Result<Vec<TerminalJob>, StoreError> {
    let connection = store.lock()?;
    let mut statement = connection.prepare(
        "SELECT id, token_jti FROM workflow_jobs \
         WHERE status IN ('success', 'failure', 'cancelled', 'skipped', 'timed_out') \
         ORDER BY id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(TerminalJob {
            job_id: row.get(0)?,
            token_jti: row.get(1)?,
        })
    })?;
    let mut jobs = Vec::new();
    for row in rows {
        jobs.push(row?);
    }
    Ok(jobs)
}

/// Clear the Kubernetes Job name once the Job has been deleted, so the daemon
/// does not delete it again on every poll.
pub fn clear_k8s_job_name(store: &Store, job_id: i64) -> Result<(), StoreError> {
    let connection = store.lock()?;
    connection.execute(
        "UPDATE workflow_jobs SET k8s_job_name = NULL WHERE id = ?1",
        params![job_id],
    )?;
    Ok(())
}

/// Pairs of `(job_id, k8s_job_name)` for cancelled jobs that had a Kubernetes
/// Job created.
pub fn jobs_to_cancel(store: &Store) -> Result<Vec<(i64, Option<String>)>, StoreError> {
    let connection = store.lock()?;
    let mut statement = connection.prepare(
        "SELECT id, k8s_job_name FROM workflow_jobs \
         WHERE cancel_requested = 1 AND k8s_job_name IS NOT NULL AND status = 'cancelled' \
         ORDER BY id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?))
    })?;
    let mut jobs = Vec::new();
    for row in rows {
        jobs.push(row?);
    }
    Ok(jobs)
}

/// Queued jobs whose dependencies are all satisfied and can be scheduled now.
pub fn launchable_jobs(store: &Store) -> Result<Vec<LaunchableJob>, StoreError> {
    let now = unix_now();
    let mut connection = store.lock()?;
    let transaction = connection.transaction()?;
    let run_ids: Vec<i64> = {
        let mut statement = transaction.prepare(
            "SELECT DISTINCT run_id FROM workflow_jobs WHERE status = 'queued' ORDER BY run_id",
        )?;
        let rows = statement.query_map([], |row| row.get(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        ids
    };
    for run_id in run_ids {
        cascade_dependents_in_tx(&transaction, run_id, now)?;
    }
    let sibling_statuses: HashMap<(i64, String), String> = {
        let mut statement = transaction.prepare(
            "SELECT run_id, job_key, status FROM workflow_jobs \
             WHERE run_id IN (SELECT DISTINCT run_id FROM workflow_jobs WHERE status = 'queued')",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let mut map = HashMap::new();
        for row in rows {
            let (run_id, job_key, status) = row?;
            map.insert((run_id, job_key), status);
        }
        map
    };
    let sql = "SELECT j.id, j.run_id, j.job_key, j.name, j.runs_on_json, j.needs_json, \
        j.spec_json, j.capabilities_json, j.queued_at, \
        r.run_number, r.workflow_path, r.workflow_name, r.ref_name, r.ref_short, \
        r.commit_sha, r.event, r.actor_subject, r.actor_name, \
        o.name, p.name, p.default_branch, r.trace_id \
        FROM workflow_jobs j \
        JOIN workflow_runs r ON r.id = j.run_id \
        JOIN repos p ON p.id = r.repo_id \
        JOIN orgs o ON o.id = p.org_id \
        WHERE j.status = 'queued' AND j.cancel_requested = 0 AND r.cancel_requested = 0 \
        AND r.status IN ('queued', 'running') \
        ORDER BY j.queued_at ASC, j.id ASC";
    let mut statement = transaction.prepare(sql)?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, String>(6)?,
            row.get::<_, String>(7)?,
            row.get::<_, i64>(8)?,
            row.get::<_, i64>(9)?,
            row.get::<_, String>(10)?,
            row.get::<_, String>(11)?,
            row.get::<_, String>(12)?,
            row.get::<_, String>(13)?,
            row.get::<_, String>(14)?,
            row.get::<_, String>(15)?,
            row.get::<_, String>(16)?,
            row.get::<_, String>(17)?,
            row.get::<_, String>(18)?,
            row.get::<_, String>(19)?,
            row.get::<_, String>(20)?,
            row.get::<_, String>(21)?,
        ))
    })?;
    let mut launchable = Vec::new();
    for row in rows {
        let (
            job_id,
            run_id,
            job_key,
            job_name,
            runs_on_json,
            needs_json,
            spec_json,
            capabilities_json,
            queued_at,
            run_number,
            workflow_path,
            workflow_name,
            ref_name,
            ref_short,
            commit_sha,
            event,
            actor_subject,
            actor_name,
            org,
            repo,
            default_branch,
            trace_id,
        ) = row?;
        let needs: Vec<String> = parse_json(&needs_json, "job needs")?;
        let ready = needs.iter().all(|need| {
            sibling_statuses
                .get(&(run_id, need.clone()))
                .is_some_and(|status| matches!(status.as_str(), "success" | "skipped"))
        });
        if !ready {
            continue;
        }
        let runs_on: Vec<String> = parse_json(&runs_on_json, "runs_on")?;
        let capabilities: Vec<String> = parse_json(&capabilities_json, "capabilities")?;
        let spec: StoredJobSpec = parse_json(&spec_json, "job spec")?;
        let timeout_seconds = spec.timeout_seconds;
        let ref_short = if ref_short.is_empty() {
            short_ref(&ref_name).to_string()
        } else {
            ref_short
        };
        launchable.push(LaunchableJob {
            job_id,
            run_id,
            job_key,
            job_name,
            org,
            repo,
            run_number,
            workflow_path,
            workflow_name,
            ref_name,
            ref_short,
            commit_sha,
            event,
            actor_subject,
            actor_name,
            default_branch,
            runs_on,
            needs,
            capabilities,
            spec,
            timeout_seconds,
            queued_at,
            trace_id,
        });
    }
    drop(statement);
    transaction.commit()?;
    Ok(launchable)
}

/// Build the [`JobAssignment`] a runner receives when it claims a job.
pub fn assignment_for_job(
    store: &Store,
    job_id: i64,
    public_url: &str,
    job_token: &str,
    token_expires_at: Option<u64>,
) -> Result<Option<JobAssignment>, StoreError> {
    let connection = store.lock()?;
    let row = connection
        .query_row(
            "SELECT j.id, j.run_id, j.job_key, j.name, j.runs_on_json, j.spec_json, \
             j.capabilities_json, r.run_number, r.workflow_path, r.workflow_name, r.ref_name, \
             r.ref_short, r.commit_sha, r.event, r.actor_subject, r.actor_name, \
             o.name, p.name, p.default_branch \
             FROM workflow_jobs j \
             JOIN workflow_runs r ON r.id = j.run_id \
             JOIN repos p ON p.id = r.repo_id \
             JOIN orgs o ON o.id = p.org_id \
             WHERE j.id = ?1",
            params![job_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, String>(11)?,
                    row.get::<_, String>(12)?,
                    row.get::<_, String>(13)?,
                    row.get::<_, String>(14)?,
                    row.get::<_, String>(15)?,
                    row.get::<_, String>(16)?,
                    row.get::<_, String>(17)?,
                    row.get::<_, String>(18)?,
                ))
            },
        )
        .optional()?;
    let Some((
        id,
        run_id,
        job_key,
        job_name,
        runs_on_json,
        spec_json,
        capabilities_json,
        run_number,
        workflow_path,
        workflow_name,
        ref_name,
        ref_short,
        commit_sha,
        event,
        actor_subject,
        actor_name,
        org,
        repo,
        default_branch,
    )) = row
    else {
        return Ok(None);
    };
    let runs_on: Vec<String> = parse_json(&runs_on_json, "runs_on")?;
    let capabilities: Vec<String> = parse_json(&capabilities_json, "capabilities")?;
    let spec: StoredJobSpec = parse_json(&spec_json, "job spec")?;
    let run_number = u64::try_from(run_number)
        .map_err(|_| StoreError::Invalid(format!("negative run number {run_number}")))?;
    let ref_short = if ref_short.is_empty() {
        short_ref(&ref_name).to_string()
    } else {
        ref_short
    };
    let base_url = public_url.trim_end_matches('/');
    Ok(Some(JobAssignment {
        job_id: id,
        run_id,
        org: org.clone(),
        repo: repo.clone(),
        workflow_path,
        workflow_name: Some(workflow_name),
        job_key,
        job_name,
        run_number,
        attempt: 1,
        ref_name,
        ref_short,
        commit_sha,
        event,
        actor_subject,
        actor_name: Some(actor_name),
        default_branch,
        git_url: format!("{base_url}/{org}/{repo}.git"),
        api_url: base_url.to_string(),
        job_token: job_token.to_string(),
        token_expires_at,
        env: spec.env,
        steps: spec.steps,
        actions: spec.actions,
        capabilities,
        allow_privileged_actions: spec.allow_privileged_actions,
        timeout_seconds: spec.timeout_seconds,
        checkout_enabled: spec.checkout_enabled,
        labels: runs_on,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::VisibilityPreset;
    use crate::store::Store;

    fn test_repo(store: &Store) -> crate::model::RepoRecord {
        let org = store.ensure_org("acme").expect("org");
        store
            .create_repo(
                &org,
                "widget",
                "acme/widget",
                "refs/heads/main",
                &VisibilityPreset::Public,
            )
            .expect("repo")
    }

    fn step(index: usize, name: &str) -> ResolvedStep {
        ResolvedStep {
            index,
            id: Some(format!("step-{index}")),
            name: name.to_string(),
            run: Some(format!("echo {name}")),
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

    fn spec() -> StoredJobSpec {
        StoredJobSpec {
            env: BTreeMap::from([("GREETING".to_string(), "hi".to_string())]),
            steps: vec![step(0, "build"), step(1, "test")],
            actions: BTreeMap::new(),
            allow_privileged_actions: false,
            timeout_seconds: 3600,
            checkout_enabled: true,
        }
    }

    fn job(key: &str, needs: &[&str]) -> NewJob {
        NewJob {
            job_key: key.to_string(),
            name: key.to_ascii_uppercase(),
            runs_on: vec!["nixos".to_string()],
            needs: needs.iter().map(|need| need.to_string()).collect(),
            spec: spec(),
            capabilities: vec![
                "grit:repo:acme/widget:contents:read?ref=refs/heads/main".to_string(),
            ],
            matrix: None,
        }
    }

    fn input(repo_id: i64, title: &str, jobs: Vec<NewJob>) -> CreateRunInput {
        CreateRunInput {
            repo_id,
            workflow_path: ".grit/workflows/ci.yml".to_string(),
            workflow_name: "CI".to_string(),
            title: title.to_string(),
            event: "push".to_string(),
            ref_name: "refs/heads/main".to_string(),
            ref_short: "main".to_string(),
            commit_sha: "abc123".to_string(),
            actor_subject: "user:alice".to_string(),
            actor_name: "Alice".to_string(),
            trace_id: "trace-1".to_string(),
            jobs,
        }
    }

    #[test]
    fn create_run_numbers_per_repo_and_creates_jobs_and_steps() {
        let store = Store::open_in_memory().expect("store");
        let repo = test_repo(&store);
        let other_repo = store
            .create_repo(
                &store.ensure_org("acme").unwrap(),
                "gadget",
                "acme/gadget",
                "refs/heads/main",
                &VisibilityPreset::Public,
            )
            .unwrap();

        let first = create_run(&store, input(repo.id, "first", vec![job("build", &[])])).unwrap();
        assert_eq!(first.run_number, 1);
        assert_eq!(first.status, "queued");
        assert_eq!(first.job_count, 1);
        assert_eq!(first.passed_jobs, 0);
        assert_eq!(first.ref_short, "main");

        let second = create_run(&store, input(repo.id, "second", vec![])).unwrap();
        assert_eq!(second.run_number, 2);
        assert_eq!(second.job_count, 0);

        let other = create_run(&store, input(other_repo.id, "other", vec![])).unwrap();
        assert_eq!(other.run_number, 1);

        let jobs = list_run_jobs(&store, first.id).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].job_key, "build");
        assert_eq!(jobs[0].status, "queued");
        assert_eq!(jobs[0].runs_on, vec!["nixos"]);
        assert_eq!(
            jobs[0].capabilities,
            vec!["grit:repo:acme/widget:contents:read?ref=refs/heads/main"]
        );

        let steps = list_job_steps(&store, jobs[0].id).unwrap();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].index, 0);
        assert_eq!(steps[0].name, "build");
        assert_eq!(steps[0].id.as_deref(), Some("step-0"));
        assert_eq!(steps[0].status, "pending");
        assert_eq!(steps[1].name, "test");

        let detail = get_run_detail(&store, repo.id, first.id).unwrap().unwrap();
        assert_eq!(detail.run.id, first.id);
        assert_eq!(detail.jobs.len(), 1);
        assert_eq!(detail.jobs[0].steps.len(), 2);
        assert!(detail.jobs[0].logs.is_empty());

        // Runs are scoped to their repository.
        assert!(get_run(&store, repo.id, other.id).unwrap().is_none());
        assert!(get_run(&store, other_repo.id, other.id).unwrap().is_some());
    }

    #[test]
    fn list_runs_filters_and_orders_newest_first() {
        let store = Store::open_in_memory().expect("store");
        let repo = test_repo(&store);
        let mut first_input = input(repo.id, "first", vec![]);
        first_input.event = "workflow_dispatch".to_string();
        first_input.workflow_name = "Docs".to_string();
        first_input.workflow_path = ".grit/workflows/docs.yml".to_string();
        first_input.actor_subject = "user:bob".to_string();
        first_input.actor_name = "Bob".to_string();
        first_input.ref_name = "refs/heads/feature".to_string();
        first_input.ref_short = "feature".to_string();
        create_run(&store, first_input).unwrap();
        let second = create_run(&store, input(repo.id, "second", vec![])).unwrap();
        let third = create_run(&store, input(repo.id, "third", vec![])).unwrap();

        let all = list_runs(&store, repo.id, &RunFilters::default()).unwrap();
        assert_eq!(
            all.iter().map(|run| run.run_number).collect::<Vec<_>>(),
            vec![3, 2, 1]
        );
        assert_eq!(third.run_number, 3);
        assert_eq!(second.run_number, 2);

        let by_event = list_runs(
            &store,
            repo.id,
            &RunFilters {
                event: Some("workflow_dispatch".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(by_event.len(), 1);
        assert_eq!(by_event[0].title, "first");

        let by_branch = list_runs(
            &store,
            repo.id,
            &RunFilters {
                branch: Some("main".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(by_branch.len(), 2);

        let by_full_ref = list_runs(
            &store,
            repo.id,
            &RunFilters {
                branch: Some("refs/heads/feature".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(by_full_ref.len(), 1);

        let by_workflow = list_runs(
            &store,
            repo.id,
            &RunFilters {
                workflow: Some("docs".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(by_workflow.len(), 1);

        let by_actor = list_runs(
            &store,
            repo.id,
            &RunFilters {
                actor: Some("user:bob".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(by_actor.len(), 1);

        let limited = list_runs(
            &store,
            repo.id,
            &RunFilters {
                limit: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].run_number, 3);
    }

    #[test]
    fn logs_append_and_list_in_order() {
        let store = Store::open_in_memory().expect("store");
        let repo = test_repo(&store);
        let run = create_run(&store, input(repo.id, "run", vec![job("build", &[])])).unwrap();
        let job_id = list_run_jobs(&store, run.id).unwrap()[0].id;

        append_log(&store, job_id, Some(0), "stdout", "hello", 100).unwrap();
        append_log(&store, job_id, None, "stderr", "oops", 101).unwrap();
        let logs = list_job_logs(&store, job_id).unwrap();
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0].step_index, Some(0));
        assert_eq!(logs[0].stream, "stdout");
        assert_eq!(logs[1].step_index, None);
        assert_eq!(logs[1].line, "oops");

        let detail = get_run_detail_with_logs(&store, repo.id, run.id)
            .unwrap()
            .unwrap();
        assert_eq!(detail.jobs[0].logs.len(), 2);
    }

    #[test]
    fn step_and_job_lifecycle_and_cascade_skip() {
        let store = Store::open_in_memory().expect("store");
        let repo = test_repo(&store);
        let run = create_run(
            &store,
            input(
                repo.id,
                "pipeline",
                vec![
                    job("build", &[]),
                    job("test", &["build"]),
                    job("deploy", &["test"]),
                ],
            ),
        )
        .unwrap();
        let jobs = list_run_jobs(&store, run.id).unwrap();
        let build_id = jobs[0].id;
        let test_id = jobs[1].id;
        let deploy_id = jobs[2].id;

        // Only the dependency-free job is launchable initially.
        let launchable = launchable_jobs(&store).unwrap();
        assert_eq!(launchable.len(), 1);
        assert_eq!(launchable[0].job_id, build_id);
        assert_eq!(launchable[0].org, "acme");
        assert_eq!(launchable[0].repo, "widget");
        assert_eq!(launchable[0].default_branch, "refs/heads/main");
        assert_eq!(launchable[0].run_number, 1);
        assert_eq!(launchable[0].timeout_seconds, 3600);
        assert_eq!(launchable[0].trace_id, "trace-1");

        assert!(mark_job_running(&store, build_id, "runner-1", "jti-1", "job-build", 200).unwrap());
        // Already terminal jobs cannot be started again.
        let running = get_job(&store, build_id).unwrap().unwrap();
        assert_eq!(running.status, "running");
        assert_eq!(running.runner_id.as_deref(), Some("runner-1"));
        assert_eq!(running.k8s_job_name.as_deref(), Some("job-build"));
        assert_eq!(
            job_token_jti(&store, build_id).unwrap().as_deref(),
            Some("jti-1")
        );
        let run_now = get_run(&store, repo.id, run.id).unwrap().unwrap();
        assert_eq!(run_now.status, "running");
        assert_eq!(run_now.started_at, Some(200));

        let launchable = launchable_jobs(&store).unwrap();
        assert!(launchable.is_empty());

        mark_step_started(&store, build_id, 0, 201).unwrap();
        mark_step_finished(&store, build_id, 0, StepStatus::Success, Some(0), 202).unwrap();
        mark_step_started(&store, build_id, 1, 203).unwrap();
        mark_step_finished(&store, build_id, 1, StepStatus::Success, Some(0), 204).unwrap();
        let steps = list_job_steps(&store, build_id).unwrap();
        assert_eq!(steps[0].status, "success");
        assert_eq!(steps[1].status, "success");
        assert_eq!(steps[1].finished_at, Some(204));

        // Build succeeds -> test becomes launchable.
        let status = finish_job(&store, build_id, JobStatus::Success, Some(0), 205).unwrap();
        assert_eq!(status, RunStatus::Running);
        let launchable = launchable_jobs(&store).unwrap();
        assert_eq!(launchable.len(), 1);
        assert_eq!(launchable[0].job_id, test_id);

        // Test fails -> deploy is skipped and the run finishes as a failure.
        let status = finish_job(&store, test_id, JobStatus::Failure, Some(1), 210).unwrap();
        assert_eq!(status, RunStatus::Failure);
        let run_done = get_run(&store, repo.id, run.id).unwrap().unwrap();
        assert_eq!(run_done.status, "failure");
        assert_eq!(run_done.finished_at, Some(210));
        let deploy = get_job(&store, deploy_id).unwrap().unwrap();
        assert_eq!(deploy.status, "skipped");
        assert_eq!(deploy.finished_at, Some(210));
        let deploy_steps = list_job_steps(&store, deploy_id).unwrap();
        assert!(deploy_steps.iter().all(|step| step.status == "skipped"));
        assert!(launchable_jobs(&store).unwrap().is_empty());

        // Duplicate finish reports are ignored.
        let status = finish_job(&store, test_id, JobStatus::Success, Some(0), 220).unwrap();
        assert_eq!(status, RunStatus::Failure);
        assert_eq!(get_job(&store, test_id).unwrap().unwrap().status, "failure");
    }

    #[test]
    fn finish_job_all_success_sets_run_success_and_counts_passed() {
        let store = Store::open_in_memory().expect("store");
        let repo = test_repo(&store);
        let run = create_run(
            &store,
            input(
                repo.id,
                "ok",
                vec![job("build", &[]), job("test", &["build"])],
            ),
        )
        .unwrap();
        let jobs = list_run_jobs(&store, run.id).unwrap();
        finish_job(&store, jobs[0].id, JobStatus::Success, Some(0), 100).unwrap();
        let status = finish_job(&store, jobs[1].id, JobStatus::Success, Some(0), 110).unwrap();
        assert_eq!(status, RunStatus::Success);
        let run = get_run(&store, repo.id, run.id).unwrap().unwrap();
        assert_eq!(run.status, "success");
        assert_eq!(run.job_count, 2);
        assert_eq!(run.passed_jobs, 2);
        assert_eq!(run.finished_at, Some(110));
    }

    #[test]
    fn cancel_run_cancels_non_terminal_jobs_steps_and_marks_daemon_deletes() {
        let store = Store::open_in_memory().expect("store");
        let repo = test_repo(&store);
        let run = create_run(
            &store,
            input(
                repo.id,
                "cancel",
                vec![job("build", &[]), job("test", &["build"])],
            ),
        )
        .unwrap();
        let jobs = list_run_jobs(&store, run.id).unwrap();
        let build_id = jobs[0].id;
        let test_id = jobs[1].id;
        mark_job_running(&store, build_id, "runner-1", "jti-1", "job-build", 100).unwrap();
        mark_step_started(&store, build_id, 0, 101).unwrap();

        assert!(cancel_run(&store, repo.id, run.id, 120).unwrap());
        let run = get_run(&store, repo.id, run.id).unwrap().unwrap();
        assert_eq!(run.status, "cancelled");
        assert!(run.cancel_requested);
        assert_eq!(run.finished_at, Some(120));
        let build = get_job(&store, build_id).unwrap().unwrap();
        assert_eq!(build.status, "cancelled");
        assert!(build.cancel_requested);
        assert_eq!(build.finished_at, Some(120));
        let test = get_job(&store, test_id).unwrap().unwrap();
        assert_eq!(test.status, "cancelled");
        assert!(test.cancel_requested);
        let steps = list_job_steps(&store, build_id).unwrap();
        assert!(steps.iter().all(|step| step.status == "cancelled"));

        let needs_cancel = jobs_to_cancel(&store).unwrap();
        assert_eq!(
            needs_cancel,
            vec![(build_id, Some("job-build".to_string()))]
        );
        assert_eq!(list_jobs_needing_cancel(&store).unwrap().len(), 1);
        let terminals = terminal_jobs(&store).unwrap();
        assert_eq!(
            terminals,
            vec![
                TerminalJob {
                    job_id: build_id,
                    token_jti: Some("jti-1".to_string()),
                },
                TerminalJob {
                    job_id: test_id,
                    token_jti: None,
                },
            ]
        );

        // Already terminal runs cannot be cancelled again.
        assert!(!cancel_run(&store, repo.id, run.id, 130).unwrap());
        // Runner report after cancel is ignored.
        let status = finish_job(&store, build_id, JobStatus::Failure, Some(1), 131).unwrap();
        assert_eq!(status, RunStatus::Cancelled);
    }

    #[test]
    fn assignment_for_job_builds_protocol_payload() {
        let store = Store::open_in_memory().expect("store");
        let repo = test_repo(&store);
        let run = create_run(&store, input(repo.id, "assign", vec![job("build", &[])])).unwrap();
        let job_id = list_run_jobs(&store, run.id).unwrap()[0].id;

        assert!(
            assignment_for_job(&store, 9999, "https://git.example/", "tok", None)
                .unwrap()
                .is_none()
        );

        let assignment =
            assignment_for_job(&store, job_id, "https://git.example/", "tok", Some(1234))
                .unwrap()
                .unwrap();
        assert_eq!(assignment.job_id, job_id);
        assert_eq!(assignment.run_id, run.id);
        assert_eq!(assignment.org, "acme");
        assert_eq!(assignment.repo, "widget");
        assert_eq!(assignment.job_key, "build");
        assert_eq!(assignment.job_name, "BUILD");
        assert_eq!(assignment.run_number, 1);
        assert_eq!(assignment.attempt, 1);
        assert_eq!(assignment.workflow_name.as_deref(), Some("CI"));
        assert_eq!(assignment.ref_name, "refs/heads/main");
        assert_eq!(assignment.ref_short, "main");
        assert_eq!(assignment.default_branch, "refs/heads/main");
        assert_eq!(assignment.git_url, "https://git.example/acme/widget.git");
        assert_eq!(assignment.api_url, "https://git.example");
        assert_eq!(assignment.job_token, "tok");
        assert_eq!(assignment.token_expires_at, Some(1234));
        assert_eq!(assignment.actor_name.as_deref(), Some("Alice"));
        assert_eq!(assignment.labels, vec!["nixos"]);
        assert_eq!(
            assignment.env.get("GREETING").map(String::as_str),
            Some("hi")
        );
        assert_eq!(assignment.steps.len(), 2);
        assert!(assignment.checkout_enabled);
        assert_eq!(assignment.timeout_seconds, 3600);
    }

    #[test]
    fn launchable_waits_for_all_needs_and_allows_skipped_dependencies() {
        let store = Store::open_in_memory().expect("store");
        let repo = test_repo(&store);
        let run = create_run(
            &store,
            input(
                repo.id,
                "fan-in",
                vec![
                    job("lint", &[]),
                    job("build", &[]),
                    job("package", &["lint", "build"]),
                ],
            ),
        )
        .unwrap();
        let jobs = list_run_jobs(&store, run.id).unwrap();
        let lint_id = jobs[0].id;
        let build_id = jobs[1].id;
        let package_id = jobs[2].id;

        let launchable = launchable_jobs(&store).unwrap();
        assert_eq!(
            launchable.iter().map(|job| job.job_id).collect::<Vec<_>>(),
            vec![lint_id, build_id]
        );

        finish_job(&store, lint_id, JobStatus::Skipped, None, 100).unwrap();
        // Build is still queued, so package must wait.
        assert!(
            launchable_jobs(&store)
                .unwrap()
                .iter()
                .all(|job| job.job_id != package_id)
        );

        finish_job(&store, build_id, JobStatus::Success, Some(0), 101).unwrap();
        let launchable = launchable_jobs(&store).unwrap();
        assert_eq!(launchable.len(), 1);
        assert_eq!(launchable[0].job_id, package_id);
    }

    #[test]
    fn timed_out_job_fails_run_and_cascades() {
        let store = Store::open_in_memory().expect("store");
        let repo = test_repo(&store);
        let run = create_run(
            &store,
            input(
                repo.id,
                "timeout",
                vec![job("build", &[]), job("after", &["build"])],
            ),
        )
        .unwrap();
        let jobs = list_run_jobs(&store, run.id).unwrap();
        let status = mark_job_timed_out(&store, jobs[0].id, 300).unwrap();
        assert_eq!(status, RunStatus::Failure);
        assert_eq!(
            get_job(&store, jobs[0].id).unwrap().unwrap().status,
            "timed_out"
        );
        assert_eq!(
            get_job(&store, jobs[1].id).unwrap().unwrap().status,
            "skipped"
        );
    }

    #[test]
    fn matrix_and_feature_metadata_round_trip() {
        let store = Store::open_in_memory().expect("store");
        let repo = test_repo(&store);
        let mut matrix_job = job("test", &[]);
        matrix_job.matrix = Some(BTreeMap::from([
            ("os".to_string(), "linux".to_string()),
            ("rust".to_string(), "stable".to_string()),
        ]));
        let run = create_run(&store, input(repo.id, "matrix", vec![matrix_job])).unwrap();
        let jobs = list_run_jobs(&store, run.id).unwrap();
        assert_eq!(
            jobs[0].matrix,
            Some(BTreeMap::from([
                ("os".to_string(), "linux".to_string()),
                ("rust".to_string(), "stable".to_string()),
            ]))
        );
        let detail = get_job_detail(&store, jobs[0].id, true).unwrap().unwrap();
        assert_eq!(detail.job.id, jobs[0].id);
        assert_eq!(detail.steps.len(), 2);
        assert!(detail.logs.is_empty());
    }

    #[test]
    fn latest_ci_status_ignores_empty_and_deferred_runs() {
        let store = Store::open_in_memory().expect("store");
        let repo = test_repo(&store);
        assert_eq!(
            latest_ci_status(&store, repo.id, "refs/heads/main").unwrap(),
            None
        );

        let first = create_run(&store, input(repo.id, "first", vec![job("build", &[])])).unwrap();
        let first_job = list_run_jobs(&store, first.id).unwrap()[0].id;
        finish_job(&store, first_job, JobStatus::Success, Some(0), 10).unwrap();
        assert_eq!(
            latest_ci_status(&store, repo.id, "refs/heads/main").unwrap(),
            Some((first.id, "success".to_string()))
        );

        // A newer run without jobs must not hide the successful one.
        create_run(&store, input(repo.id, "empty", vec![])).unwrap();
        assert_eq!(
            latest_ci_status(&store, repo.id, "refs/heads/main").unwrap(),
            Some((first.id, "success".to_string()))
        );

        // A newer cancelled run is deferred and is skipped in favour of the
        // latest success/failure/ongoing run.
        let cancelled =
            create_run(&store, input(repo.id, "cancelled", vec![job("build", &[])])).unwrap();
        let cancelled_job = list_run_jobs(&store, cancelled.id).unwrap()[0].id;
        finish_job(&store, cancelled_job, JobStatus::Cancelled, None, 20).unwrap();
        assert_eq!(
            latest_ci_status(&store, repo.id, "refs/heads/main").unwrap(),
            Some((first.id, "success".to_string()))
        );

        // A newer queued (ongoing) run becomes the status, then failure.
        let ongoing =
            create_run(&store, input(repo.id, "ongoing", vec![job("build", &[])])).unwrap();
        assert_eq!(
            latest_ci_status(&store, repo.id, "refs/heads/main").unwrap(),
            Some((ongoing.id, "queued".to_string()))
        );
        let failed = create_run(&store, input(repo.id, "failed", vec![job("build", &[])])).unwrap();
        let failed_job = list_run_jobs(&store, failed.id).unwrap()[0].id;
        finish_job(&store, failed_job, JobStatus::Failure, Some(1), 30).unwrap();
        assert_eq!(
            latest_ci_status(&store, repo.id, "refs/heads/main").unwrap(),
            Some((failed.id, "failure".to_string()))
        );

        // Other branches are independent.
        assert_eq!(
            latest_ci_status(&store, repo.id, "refs/heads/other").unwrap(),
            None
        );
    }
}
