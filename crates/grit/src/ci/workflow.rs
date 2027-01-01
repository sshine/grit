//! Grit CI workflow format.
//!
//! The YAML dialect is close to GitHub/Forgejo Actions and is parsed from a
//! [`serde_yaml::Value`] so validation errors can carry friendly workflow path
//! context. Canonical location is `.grit/workflows/*.yml` (or `.yaml`);
//! `.forgejo/workflows/` and `.github/workflows/` are supported through
//! translation in [`crate::ci::translate`].
//!
//! Expressions such as `${{ github.ref }}` or `${{ matrix.os }}` are preserved
//! verbatim for the runner to evaluate.
//!
//! `uses:` steps accept Grit action references `org/repo[/path]@ref`.
//! Built-in references in the `actions/` and `grit/` namespaces are
//! canonicalized to embedded built-in actions (`actions/checkout@*` and
//! `grit/checkout@*` become `grit/checkout@v1`); malformed references and
//! unknown built-ins fail parsing with a clear diagnostic.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};

use crate::ci::actions::canonicalize_uses;
use crate::ci::permissions::{PermissionsSpec, default_permissions, parse_permissions_value};

pub use crate::ci::actions::{CANONICAL_CACHE, CANONICAL_CHECKOUT, CANONICAL_NIX_CACHE};
/// A parsed CI workflow.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Workflow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "on")]
    pub on: Triggers,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<PermissionsSpec>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub jobs: BTreeMap<String, JobSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
}

/// Workflow trigger configuration.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Triggers {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push: Option<PushFilter>,
    #[serde(default)]
    pub workflow_dispatch: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schedule: Vec<String>,
}

/// Filtering for `push` triggers.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct PushFilter {
    #[serde(default)]
    pub branches: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(
        rename = "branches-ignore",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub branches_ignore: Vec<String>,
    #[serde(rename = "tags-ignore", default, skip_serializing_if = "Vec::is_empty")]
    pub tags_ignore: Vec<String>,
}

/// One job in a workflow.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct JobSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub needs: Vec<String>,
    #[serde(rename = "runs-on", default)]
    pub runs_on: Vec<String>,
    #[serde(rename = "if", default, skip_serializing_if = "Option::is_none")]
    pub if_condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<PermissionsSpec>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(
        rename = "timeout-minutes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub timeout_minutes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matrix: Option<BTreeMap<String, Vec<Value>>>,
    pub steps: Vec<StepSpec>,
}

/// One step in a job.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct StepSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses: Option<String>,
    #[serde(default)]
    pub with: BTreeMap<String, String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(rename = "if", default, skip_serializing_if = "Option::is_none")]
    pub if_condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    #[serde(
        rename = "working-directory",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub working_directory: Option<String>,
    #[serde(rename = "continue-on-error", default)]
    pub continue_on_error: bool,
}

/// Validation or parse error carrying the workflow path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowError {
    pub path: String,
    pub message: String,
}

impl WorkflowError {
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for WorkflowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

impl std::error::Error for WorkflowError {}

/// Parse a workflow from YAML text with path context.
pub fn parse_workflow(path: &str, yaml: &str) -> Result<Workflow, WorkflowError> {
    let value: Value = serde_yaml::from_str(yaml)
        .map_err(|error| WorkflowError::new(path, format!("invalid YAML: {error}")))?;
    parse_workflow_value(path, &value)
}

/// Parse a workflow from an already-parsed YAML value.
pub fn parse_workflow_value(path: &str, value: &Value) -> Result<Workflow, WorkflowError> {
    parse_workflow_inner(path, value).map_err(|message| WorkflowError::new(path, message))
}

fn parse_workflow_inner(path: &str, value: &Value) -> Result<Workflow, String> {
    let map = expect_mapping(value, "workflow")?;
    let mut name = None;
    let mut triggers = None;
    let mut permissions = None;
    let mut env = BTreeMap::new();
    let mut jobs = None;

    for (key, entry) in map {
        if is_on_key(key) {
            triggers = Some(parse_triggers(entry)?);
            continue;
        }
        let key = key
            .as_str()
            .ok_or_else(|| "workflow mapping keys must be strings".to_string())?;
        match key {
            "name" => {
                name = Some(expect_scalar_string(entry, "workflow `name`")?);
            }
            "on" => {
                triggers = Some(parse_triggers(entry)?);
            }
            "permissions" => {
                if entry.is_null() {
                    permissions = None;
                } else {
                    let parsed = parse_permissions_value(entry)
                        .map_err(|error| format!("permissions: {error}"))?;
                    permissions = Some(parsed);
                }
            }
            "env" => {
                env = parse_string_map(entry, "workflow env")?;
            }
            "jobs" => {
                jobs = Some(parse_jobs(entry)?);
            }
            other => {
                return Err(format!("unsupported workflow key `{other}`"));
            }
        }
    }

    let on = triggers.ok_or_else(|| "workflow must define `on` triggers".to_string())?;
    let jobs = jobs.ok_or_else(|| "workflow must define `jobs`".to_string())?;
    validate_jobs(&jobs)?;

    Ok(Workflow {
        name,
        on,
        permissions,
        env,
        jobs,
        source_path: if path.is_empty() {
            None
        } else {
            Some(path.to_string())
        },
    })
}

/// Whether a mapping key is a YAML spelling of the `on` trigger key.
///
/// YAML 1.1 treats bare `on` as a boolean, so some parsers see the key as
/// `true`; both spellings are accepted defensively.
fn is_on_key(key: &Value) -> bool {
    match key {
        Value::String(text) => text == "on",
        Value::Bool(flag) => *flag,
        _ => false,
    }
}

fn parse_triggers(value: &Value) -> Result<Triggers, String> {
    let mut triggers = Triggers::default();
    match value {
        Value::String(event) => {
            apply_single_event(&mut triggers, event.trim())?;
        }
        Value::Sequence(events) => {
            if events.is_empty() {
                return Err("workflow `on` must specify at least one trigger".to_string());
            }
            for event in events {
                let event = expect_scalar_string(event, "trigger event")?;
                apply_single_event(&mut triggers, &event)?;
            }
        }
        Value::Mapping(map) => {
            for (key, entry) in map {
                let event = key
                    .as_str()
                    .ok_or_else(|| "trigger event names must be strings".to_string())?
                    .trim();
                match event {
                    "push" => {
                        triggers.push = Some(parse_push_filter(entry)?);
                    }
                    "workflow_dispatch" => {
                        triggers.workflow_dispatch = parse_workflow_dispatch(entry)?;
                    }
                    "schedule" => {
                        triggers.schedule = parse_schedule(entry)?;
                    }
                    other => return Err(unsupported_event_error(other)),
                }
            }
        }
        Value::Null => {
            return Err("workflow `on` must specify at least one trigger".to_string());
        }
        other => {
            return Err(format!(
                "workflow `on` must be a string, list or mapping, got {}",
                yaml_kind(other)
            ));
        }
    }

    if triggers.push.is_none() && !triggers.workflow_dispatch && triggers.schedule.is_empty() {
        return Err("workflow `on` must specify at least one trigger".to_string());
    }
    Ok(triggers)
}

fn apply_single_event(triggers: &mut Triggers, event: &str) -> Result<(), String> {
    match event {
        "push" => triggers.push = Some(PushFilter::default()),
        "workflow_dispatch" => triggers.workflow_dispatch = true,
        "schedule" => {
            return Err(
                "`on: schedule` requires a list of cron expressions in a mapping".to_string(),
            );
        }
        "" => return Err("trigger event name must not be empty".to_string()),
        other => return Err(unsupported_event_error(other)),
    }
    Ok(())
}

fn unsupported_event_error(event: &str) -> String {
    match event {
        "pull_request" | "pull_request_target" => format!(
            "unsupported trigger event `{event}`: Grit has no pull requests; supported events are push, workflow_dispatch and schedule"
        ),
        other => format!(
            "unsupported trigger event `{other}`; supported events are push, workflow_dispatch and schedule"
        ),
    }
}

fn parse_push_filter(value: &Value) -> Result<PushFilter, String> {
    if value.is_null() {
        return Ok(PushFilter::default());
    }
    let map = expect_mapping(value, "push trigger")?;
    let mut filter = PushFilter::default();
    for (key, entry) in map {
        let key = key
            .as_str()
            .ok_or_else(|| "push filter keys must be strings".to_string())?;
        match key {
            "branches" => filter.branches = parse_string_or_list(entry, "push branches")?,
            "tags" => filter.tags = parse_string_or_list(entry, "push tags")?,
            "paths" => filter.paths = parse_string_or_list(entry, "push paths")?,
            "branches-ignore" => {
                filter.branches_ignore = parse_string_or_list(entry, "push branches-ignore")?;
            }
            "tags-ignore" => {
                filter.tags_ignore = parse_string_or_list(entry, "push tags-ignore")?;
            }
            other => {
                return Err(format!(
                    "unsupported push filter key `{other}`; supported keys are branches, tags, paths, branches-ignore and tags-ignore"
                ));
            }
        }
    }
    Ok(filter)
}

fn parse_workflow_dispatch(value: &Value) -> Result<bool, String> {
    match value {
        Value::Null => Ok(true),
        Value::Bool(flag) => Ok(*flag),
        Value::Mapping(_) => Ok(true),
        other => Err(format!(
            "`workflow_dispatch` trigger must be empty, a boolean or a mapping, got {}",
            yaml_kind(other)
        )),
    }
}

fn parse_schedule(value: &Value) -> Result<Vec<String>, String> {
    let entries = match value {
        Value::Sequence(entries) => entries,
        Value::Mapping(_) => {
            return Err(
                "`schedule` trigger must be a list of `{ cron: \"...\" }` mappings".to_string(),
            );
        }
        other => {
            return Err(format!(
                "`schedule` trigger must be a list of cron entries, got {}",
                yaml_kind(other)
            ));
        }
    };
    if entries.is_empty() {
        return Err("`schedule` trigger must list at least one cron expression".to_string());
    }
    let mut crons = Vec::new();
    for entry in entries {
        match entry {
            Value::String(cron) => {
                if cron.trim().is_empty() {
                    return Err("schedule cron expression must not be empty".to_string());
                }
                crons.push(cron.clone());
            }
            Value::Mapping(map) => {
                let mut cron = None;
                for (key, value) in map {
                    let key = key
                        .as_str()
                        .ok_or_else(|| "schedule entry keys must be strings".to_string())?;
                    match key {
                        "cron" => {
                            let text = expect_scalar_string(value, "schedule `cron`")?;
                            if text.trim().is_empty() {
                                return Err(
                                    "schedule cron expression must not be empty".to_string()
                                );
                            }
                            cron = Some(text);
                        }
                        other => {
                            return Err(format!(
                                "unsupported schedule entry key `{other}`; expected `cron`"
                            ));
                        }
                    }
                }
                let cron = cron.ok_or_else(|| "schedule entry must define `cron`".to_string())?;
                crons.push(cron);
            }
            other => {
                return Err(format!(
                    "schedule entry must be a `{{ cron: \"...\" }}` mapping, got {}",
                    yaml_kind(other)
                ));
            }
        }
    }
    Ok(crons)
}

fn parse_jobs(value: &Value) -> Result<BTreeMap<String, JobSpec>, String> {
    let map = expect_mapping(value, "`jobs`")?;
    let mut jobs = BTreeMap::new();
    for (key, entry) in map {
        let id = key
            .as_str()
            .ok_or_else(|| "job ids must be strings".to_string())?;
        validate_identifier(id, "job id")?;
        if jobs.contains_key(id) {
            return Err(format!("duplicate job id `{id}`"));
        }
        let job = parse_job(id, entry)?;
        jobs.insert(id.to_string(), job);
    }
    if jobs.is_empty() {
        return Err("workflow must define at least one job".to_string());
    }
    Ok(jobs)
}

fn parse_job(id: &str, value: &Value) -> Result<JobSpec, String> {
    let map = expect_mapping(value, &format!("job `{id}`"))?;
    let mut job = JobSpec::default();
    let mut steps = None;
    let mut matrix = None;
    let mut timeout_minutes = None;

    for (key, entry) in map {
        let key = key
            .as_str()
            .ok_or_else(|| format!("job `{id}` keys must be strings"))?;
        match key {
            "name" => job.name = Some(expect_scalar_string(entry, "job `name`")?),
            "needs" => job.needs = parse_string_or_list(entry, "`needs`")?,
            "runs-on" => {
                job.runs_on = parse_string_or_list(entry, "`runs-on`")?;
                if job.runs_on.is_empty() {
                    return Err(format!("job `{id}` must specify a non-empty `runs-on`"));
                }
            }
            "if" => job.if_condition = Some(parse_condition(entry, "job `if`")?),
            "permissions" => {
                if !entry.is_null() {
                    job.permissions = Some(
                        parse_permissions_value(entry)
                            .map_err(|error| format!("job `{id}` permissions: {error}"))?,
                    );
                }
            }
            "env" => job.env = parse_string_map(entry, &format!("job `{id}` env"))?,
            "timeout-minutes" => {
                let minutes = expect_u64(entry, &format!("job `{id}` `timeout-minutes`"))?;
                if minutes == 0 {
                    return Err(format!(
                        "job `{id}` `timeout-minutes` must be a positive integer"
                    ));
                }
                timeout_minutes = Some(minutes);
            }
            "matrix" => {
                matrix = Some(parse_matrix(entry, &format!("job `{id}` matrix"))?);
            }
            "strategy" => {
                matrix = Some(parse_strategy(entry, id)?);
            }
            "steps" => {
                steps = Some(parse_steps(entry, id)?);
            }
            other => {
                return Err(format!("unsupported key `{other}` in job `{id}`"));
            }
        }
    }

    job.timeout_minutes = timeout_minutes;
    job.matrix = matrix;
    let steps = steps.ok_or_else(|| format!("job `{id}` must define `steps`"))?;
    if steps.is_empty() {
        return Err(format!("job `{id}` must define at least one step"));
    }
    job.steps = steps;
    if job.runs_on.is_empty() {
        return Err(format!("job `{id}` must specify a non-empty `runs-on`"));
    }
    Ok(job)
}

fn parse_strategy(value: &Value, job_id: &str) -> Result<BTreeMap<String, Vec<Value>>, String> {
    let map = expect_mapping(value, &format!("job `{job_id}` `strategy`"))?;
    let mut matrix = None;
    for (key, entry) in map {
        let key = key
            .as_str()
            .ok_or_else(|| format!("job `{job_id}` strategy keys must be strings"))?;
        match key {
            "matrix" => {
                matrix = Some(parse_matrix(entry, &format!("job `{job_id}` matrix"))?);
            }
            "fail-fast" | "max-parallel" => {
                // Accepted for GitHub compatibility; the runner currently
                // executes matrix combinations sequentially.
            }
            other => {
                return Err(format!(
                    "unsupported key `{other}` in job `{job_id}` strategy"
                ));
            }
        }
    }
    matrix.ok_or_else(|| format!("job `{job_id}` strategy must define `matrix`"))
}

fn parse_matrix(value: &Value, what: &str) -> Result<BTreeMap<String, Vec<Value>>, String> {
    let map = expect_mapping(value, what)?;
    let mut matrix = BTreeMap::new();
    for (key, entry) in map {
        let key = key
            .as_str()
            .ok_or_else(|| format!("{what} keys must be strings"))?;
        if key == "include" || key == "exclude" {
            return Err(format!(
                "{what}: `{key}` is not supported yet; only key-to-value-list matrices are supported"
            ));
        }
        let values = match entry {
            Value::Sequence(values) if !values.is_empty() => values,
            Value::Sequence(_) => {
                return Err(format!("{what} entry `{key}` must not be empty"));
            }
            other => {
                return Err(format!(
                    "{what} entry `{key}` must be a list of values, got {}",
                    yaml_kind(other)
                ));
            }
        };
        let mut parsed = Vec::new();
        for item in values {
            if !(item.is_string() || item.is_number() || item.is_bool()) {
                return Err(format!(
                    "{what} entry `{key}` values must be scalars, got {}",
                    yaml_kind(item)
                ));
            }
            parsed.push(item.clone());
        }
        matrix.insert(key.to_string(), parsed);
    }
    if matrix.is_empty() {
        return Err(format!("{what} must not be empty"));
    }
    Ok(matrix)
}

fn parse_steps(value: &Value, job_id: &str) -> Result<Vec<StepSpec>, String> {
    let entries = match value {
        Value::Sequence(entries) => entries,
        other => {
            return Err(format!(
                "job `{job_id}` `steps` must be a list, got {}",
                yaml_kind(other)
            ));
        }
    };
    let mut steps = Vec::new();
    let mut ids = BTreeSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let step_number = index + 1;
        let step = parse_step(entry, job_id, step_number)?;
        if let Some(id) = &step.id {
            validate_identifier(id, &format!("step id in job `{job_id}`"))?;
            if !ids.insert(id.clone()) {
                return Err(format!("job `{job_id}`: duplicate step id `{id}`"));
            }
        }
        steps.push(step);
    }
    Ok(steps)
}

fn parse_step(value: &Value, job_id: &str, step_number: usize) -> Result<StepSpec, String> {
    let what = format!("step {step_number} in job `{job_id}`");
    let map = expect_mapping(value, &what)?;
    let mut step = StepSpec::default();

    for (key, entry) in map {
        let key = key
            .as_str()
            .ok_or_else(|| format!("{what}: keys must be strings"))?;
        match key {
            "name" => step.name = Some(expect_scalar_string(entry, &format!("{what} `name`"))?),
            "id" => step.id = Some(expect_scalar_string(entry, &format!("{what} `id`"))?),
            "run" => step.run = Some(expect_scalar_string(entry, &format!("{what} `run`"))?),
            "uses" => step.uses = Some(expect_scalar_string(entry, &format!("{what} `uses`"))?),
            "with" => step.with = parse_string_map(entry, &format!("{what} `with`"))?,
            "env" => step.env = parse_string_map(entry, &format!("{what} `env`"))?,
            "if" => step.if_condition = Some(parse_condition(entry, &format!("{what} `if`"))?),
            "shell" => step.shell = Some(expect_scalar_string(entry, &format!("{what} `shell`"))?),
            "working-directory" => {
                step.working_directory = Some(expect_scalar_string(
                    entry,
                    &format!("{what} `working-directory`"),
                )?);
            }
            "continue-on-error" => {
                step.continue_on_error =
                    expect_bool(entry, &format!("{what} `continue-on-error`"))?;
            }
            other => {
                return Err(format!("{what}: unsupported step key `{other}`"));
            }
        }
    }

    match (&step.run, &step.uses) {
        (Some(_), Some(_)) => {
            return Err(format!(
                "{what}: a step must set exactly one of `run` or `uses`"
            ));
        }
        (None, None) => {
            return Err(format!(
                "{what}: a step must set exactly one of `run` or `uses`"
            ));
        }
        (Some(run), None) => {
            if run.trim().is_empty() {
                return Err(format!("{what}: `run` must not be empty"));
            }
        }
        (None, Some(uses)) => {
            let uses = uses.trim();
            if uses.is_empty() {
                return Err(format!("{what}: `uses` must not be empty"));
            }
            let canonical = canonicalize_uses(uses).map_err(|error| format!("{what}: {error}"))?;
            if canonical == CANONICAL_CHECKOUT {
                for input in step.with.keys() {
                    if !matches!(input.as_str(), "ref" | "path" | "fetch-depth") {
                        return Err(format!(
                            "{what}: unsupported checkout input `{input}`; supported inputs are ref, path and fetch-depth"
                        ));
                    }
                }
            } else if canonical == CANONICAL_CACHE {
                for input in step.with.keys() {
                    if !matches!(
                        input.as_str(),
                        "key" | "path" | "restore-keys" | "scope" | "fail-on-cache-miss"
                    ) {
                        return Err(format!(
                            "{what}: unsupported cache input `{input}`; supported inputs are key, path, restore-keys, scope and fail-on-cache-miss"
                        ));
                    }
                }
            } else if canonical == CANONICAL_NIX_CACHE {
                for input in step.with.keys() {
                    if !matches!(
                        input.as_str(),
                        "key"
                            | "restore-keys"
                            | "path"
                            | "flake-lock"
                            | "system"
                            | "scope"
                            | "prune"
                    ) {
                        return Err(format!(
                            "{what}: unsupported nix-cache input `{input}`; supported inputs are key, restore-keys, path, flake-lock, system, scope and prune"
                        ));
                    }
                }
            }
            step.uses = Some(canonical);
        }
    }
    Ok(step)
}

/// Whether `uses` names or canonicalizes to the built-in checkout action.
pub fn is_builtin_checkout(uses: &str) -> bool {
    uses == CANONICAL_CHECKOUT
        || canonicalize_uses(uses).is_ok_and(|canonical| canonical == CANONICAL_CHECKOUT)
}

/// Whether `uses` names or canonicalizes to the built-in generic cache action.
pub fn is_builtin_cache(uses: &str) -> bool {
    uses == CANONICAL_CACHE
        || canonicalize_uses(uses).is_ok_and(|canonical| canonical == CANONICAL_CACHE)
}

/// Whether `uses` names or canonicalizes to the built-in Nix cache action.
pub fn is_builtin_nix_cache(uses: &str) -> bool {
    uses == CANONICAL_NIX_CACHE
        || canonicalize_uses(uses).is_ok_and(|canonical| canonical == CANONICAL_NIX_CACHE)
}

fn validate_jobs(jobs: &BTreeMap<String, JobSpec>) -> Result<(), String> {
    for (id, job) in jobs {
        for need in &job.needs {
            if !jobs.contains_key(need) {
                return Err(format!("job `{id}` needs unknown job `{need}`"));
            }
        }
    }
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack = Vec::new();
    for id in jobs.keys() {
        visit_job(id, jobs, &mut state, &mut stack)?;
    }
    Ok(())
}

fn visit_job<'a>(
    id: &'a str,
    jobs: &'a BTreeMap<String, JobSpec>,
    state: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
) -> Result<(), String> {
    match state.get(id).copied().unwrap_or(0) {
        2 => return Ok(()),
        1 => {
            let start = stack.iter().position(|item| *item == id).unwrap_or(0);
            let mut cycle: Vec<&str> = stack[start..].to_vec();
            cycle.push(id);
            return Err(format!("job dependency cycle: {}", cycle.join(" -> ")));
        }
        _ => {}
    }
    state.insert(id, 1);
    stack.push(id);
    if let Some(job) = jobs.get(id) {
        for need in &job.needs {
            let need_key = jobs
                .get_key_value(need)
                .map(|(key, _)| key.as_str())
                .ok_or_else(|| format!("job `{id}` needs unknown job `{need}`"))?;
            visit_job(need_key, jobs, state, stack)?;
        }
    }
    stack.pop();
    state.insert(id, 2);
    Ok(())
}

/// Validate a job or step identifier: `[A-Za-z_][A-Za-z0-9_-]*`.
pub fn is_safe_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
}

fn validate_identifier(value: &str, what: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{what} must not be empty"));
    }
    if !is_safe_identifier(value) {
        return Err(format!(
            "invalid {what} `{value}`: must match [A-Za-z_][A-Za-z0-9_-]*"
        ));
    }
    Ok(())
}

/// Glob matching for rough ref/branch patterns.
///
/// `*` matches any run of characters including `/`, `?` matches exactly one
/// character; `**` behaves the same as `*`. A leading `!` negates the match.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    if let Some(rest) = pattern.strip_prefix('!') {
        return !glob_match_positive(rest, name);
    }
    glob_match_positive(pattern, name)
}

fn glob_match_positive(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let mut previous = vec![false; name.len() + 1];
    previous[0] = true;
    for token in &pattern {
        let mut current = vec![false; name.len() + 1];
        if *token == '*' {
            current[0] = previous[0];
            for position in 1..=name.len() {
                current[position] = previous[position] || current[position - 1];
            }
        } else {
            for position in 1..=name.len() {
                let matched = *token == '?' || *token == name[position - 1];
                current[position] = matched && previous[position - 1];
            }
        }
        previous = current;
    }
    previous[name.len()]
}

fn matches_glob_list(include: &[String], ignore: &[String], name: &str) -> bool {
    let mut positives: Vec<&str> = Vec::new();
    let mut negatives: Vec<&str> = Vec::new();
    for pattern in include {
        if let Some(rest) = pattern.strip_prefix('!') {
            negatives.push(rest);
        } else {
            positives.push(pattern);
        }
    }
    for pattern in ignore {
        negatives.push(pattern);
    }
    let included = positives.is_empty() || positives.iter().any(|p| glob_match(p, name));
    let excluded = negatives.iter().any(|p| glob_match(p, name));
    included && !excluded
}

impl Workflow {
    /// Effective permissions for a job: job override, else workflow spec, else
    /// the default read-only `contents:read` on the same repository.
    pub fn effective_permissions(&self, job_id: &str) -> PermissionsSpec {
        if let Some(job) = self.jobs.get(job_id)
            && let Some(permissions) = &job.permissions
        {
            return permissions.clone();
        }
        if let Some(permissions) = &self.permissions {
            return permissions.clone();
        }
        default_permissions()
    }

    /// Whether this workflow is triggered for `event` at `refname`.
    ///
    /// For `push`, branch globs match the short branch name and tag globs match
    /// the short tag name. If a push filter specifies only branches, tag pushes
    /// do not match (and vice versa); with neither, any branch or tag matches.
    /// `workflow_dispatch` matches when enabled; `schedule` matches when at
    /// least one cron expression is configured.
    pub fn matches_ref(&self, event: &str, refname: &str) -> bool {
        match event {
            "push" => {
                let Some(filter) = &self.on.push else {
                    return false;
                };
                if let Some(branch) = refname.strip_prefix("refs/heads/") {
                    let has_branch =
                        !filter.branches.is_empty() || !filter.branches_ignore.is_empty();
                    let has_tag = !filter.tags.is_empty() || !filter.tags_ignore.is_empty();
                    if has_branch {
                        matches_glob_list(&filter.branches, &filter.branches_ignore, branch)
                    } else {
                        !has_tag
                    }
                } else if let Some(tag) = refname.strip_prefix("refs/tags/") {
                    let has_branch =
                        !filter.branches.is_empty() || !filter.branches_ignore.is_empty();
                    let has_tag = !filter.tags.is_empty() || !filter.tags_ignore.is_empty();
                    if has_tag {
                        matches_glob_list(&filter.tags, &filter.tags_ignore, tag)
                    } else {
                        !has_branch
                    }
                } else {
                    false
                }
            }
            "workflow_dispatch" => self.on.workflow_dispatch,
            "schedule" => !self.on.schedule.is_empty(),
            _ => false,
        }
    }
}

impl JobSpec {
    /// Expand this job's matrix into one value map per combination.
    ///
    /// Returns a single empty map when the job has no matrix.
    pub fn expand_matrix(&self) -> Result<Vec<BTreeMap<String, String>>, String> {
        match &self.matrix {
            Some(matrix) => expand_matrix(matrix),
            None => Ok(vec![BTreeMap::new()]),
        }
    }
}

/// Expand a matrix definition into one string map per combination.
pub fn expand_matrix(
    matrix: &BTreeMap<String, Vec<Value>>,
) -> Result<Vec<BTreeMap<String, String>>, String> {
    let mut combinations: Vec<BTreeMap<String, String>> = vec![BTreeMap::new()];
    for (key, values) in matrix {
        if values.is_empty() {
            return Err(format!("matrix entry `{key}` must not be empty"));
        }
        let mut rendered = Vec::with_capacity(values.len());
        for value in values {
            rendered.push(scalar_to_string(value, &format!("matrix entry `{key}`"))?);
        }
        let mut next = Vec::new();
        for combination in &combinations {
            for value in &rendered {
                let mut extended = combination.clone();
                extended.insert(key.clone(), value.clone());
                next.push(extended);
            }
        }
        combinations = next;
    }
    Ok(combinations)
}

fn parse_string_or_list(value: &Value, what: &str) -> Result<Vec<String>, String> {
    match value {
        Value::Null => Ok(Vec::new()),
        Value::String(text) => Ok(vec![text.clone()]),
        Value::Sequence(items) => {
            let mut result = Vec::new();
            for item in items {
                result.push(expect_scalar_string(item, what)?);
            }
            Ok(result)
        }
        other => Err(format!(
            "{what} must be a string or list of strings, got {}",
            yaml_kind(other)
        )),
    }
}

fn parse_string_map(value: &Value, what: &str) -> Result<BTreeMap<String, String>, String> {
    if value.is_null() {
        return Ok(BTreeMap::new());
    }
    let map = expect_mapping(value, what)?;
    let mut result = BTreeMap::new();
    for (key, entry) in map {
        let key = key
            .as_str()
            .ok_or_else(|| format!("{what} keys must be strings"))?;
        let value = if entry.is_null() {
            String::new()
        } else {
            expect_scalar_string(entry, &format!("{what} value for `{key}`"))?
        };
        result.insert(key.to_string(), value);
    }
    Ok(result)
}

fn parse_condition(value: &Value, what: &str) -> Result<String, String> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Bool(flag) => Ok(flag.to_string()),
        Value::Number(number) => Ok(number.to_string()),
        Value::Null => Ok("false".to_string()),
        other => Err(format!(
            "{what} must be a scalar expression, got {}",
            yaml_kind(other)
        )),
    }
}

fn expect_mapping<'a>(value: &'a Value, what: &str) -> Result<&'a Mapping, String> {
    value
        .as_mapping()
        .ok_or_else(|| format!("{what} must be a mapping, got {}", yaml_kind(value)))
}

fn expect_scalar_string(value: &Value, what: &str) -> Result<String, String> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Bool(flag) => Ok(flag.to_string()),
        Value::Number(number) => Ok(number.to_string()),
        other => Err(format!(
            "{what} must be a scalar string, got {}",
            yaml_kind(other)
        )),
    }
}

fn scalar_to_string(value: &Value, what: &str) -> Result<String, String> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Bool(flag) => Ok(flag.to_string()),
        Value::Number(number) => Ok(number.to_string()),
        other => Err(format!(
            "{what} value must be a scalar, got {}",
            yaml_kind(other)
        )),
    }
}

fn expect_u64(value: &Value, what: &str) -> Result<u64, String> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| format!("{what} must be a non-negative integer")),
        other => Err(format!(
            "{what} must be a non-negative integer, got {}",
            yaml_kind(other)
        )),
    }
}

fn expect_bool(value: &Value, what: &str) -> Result<bool, String> {
    value
        .as_bool()
        .ok_or_else(|| format!("{what} must be a boolean, got {}", yaml_kind(value)))
}

fn yaml_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Sequence(_) => "a list",
        Value::Mapping(_) => "a mapping",
        Value::Tagged(_) => "a tagged value",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASIC: &str = r#"
name: CI
on:
  push:
    branches: [main, 'release/*']
  workflow_dispatch:
permissions:
  contents: read
env:
  RUST_LOG: info
jobs:
  build:
    name: Build
    runs-on: ubuntu-latest
    timeout-minutes: 15
    env:
      CARGO_TERM_COLOR: always
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Compile
        id: compile
        run: cargo build
        env:
          FOO: bar
"#;

    #[test]
    fn parses_basic_workflow() {
        let workflow = parse_workflow(".grit/workflows/ci.yml", BASIC).unwrap();
        assert_eq!(workflow.name.as_deref(), Some("CI"));
        assert_eq!(
            workflow.source_path.as_deref(),
            Some(".grit/workflows/ci.yml")
        );
        assert!(workflow.on.push.is_some());
        assert!(workflow.on.workflow_dispatch);
        assert_eq!(workflow.jobs.len(), 1);
        let job = &workflow.jobs["build"];
        assert_eq!(job.name.as_deref(), Some("Build"));
        assert_eq!(job.runs_on, vec!["ubuntu-latest"]);
        assert_eq!(job.timeout_minutes, Some(15));
        assert_eq!(job.steps.len(), 2);
        assert_eq!(job.steps[0].uses.as_deref(), Some("grit/checkout@v1"));
        assert_eq!(
            job.steps[0].with.get("fetch-depth").map(String::as_str),
            Some("0")
        );
        assert_eq!(job.steps[1].id.as_deref(), Some("compile"));
        assert_eq!(
            workflow.env.get("RUST_LOG").map(String::as_str),
            Some("info")
        );
        let permissions = workflow.effective_permissions("build");
        assert_eq!(permissions.grants.len(), 1);
        assert_eq!(permissions.grants[0].action, "contents:read");
    }

    #[test]
    fn parses_builtin_cache_and_nix_cache_actions() {
        let workflow = parse_workflow(
            "p.yml",
            r#"
on: workflow_dispatch
jobs:
  build:
    runs-on: x
    steps:
      - uses: actions/cache@v4
        with:
          key: Linux-rust-${{ github.sha }}
          path: target
          restore-keys: |
            Linux-rust-
      - uses: actions/nix-cache@v1
        with:
          system: x86_64-linux
          prune: keep=3
      - name: run
        run: echo ok
"#,
        )
        .unwrap();
        let steps = &workflow.jobs["build"].steps;
        assert_eq!(steps[0].uses.as_deref(), Some(CANONICAL_CACHE));
        assert_eq!(steps[1].uses.as_deref(), Some(CANONICAL_NIX_CACHE));
        assert_eq!(
            steps[1].with.get("prune").map(String::as_str),
            Some("keep=3")
        );

        let canonical = parse_workflow(
            "p.yml",
            "on: workflow_dispatch\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: grit/cache@v1\n      - uses: grit/nix-cache@v1\n",
        )
        .unwrap();
        assert_eq!(
            canonical.jobs["a"].steps[0].uses.as_deref(),
            Some(CANONICAL_CACHE)
        );
        assert_eq!(
            canonical.jobs["a"].steps[1].uses.as_deref(),
            Some(CANONICAL_NIX_CACHE)
        );

        let error = parse_workflow(
            "p.yml",
            "on: workflow_dispatch\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/cache@v4\n        with:\n          key: k\n          bogus: x\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("unsupported cache input"));
        let error = parse_workflow(
            "p.yml",
            "on: workflow_dispatch\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/nix-cache@v1\n        with:\n          bogus: x\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("unsupported nix-cache input"));
    }

    #[test]
    fn on_forms_and_bool_key_handling() {
        let string_form = parse_workflow(
            "p.yml",
            "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo hi\n",
        )
        .unwrap();
        assert!(string_form.on.push.is_some());

        let sequence_form = parse_workflow(
            "p.yml",
            "on: [push, workflow_dispatch]\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo hi\n",
        )
        .unwrap();
        assert!(sequence_form.on.push.is_some());
        assert!(sequence_form.on.workflow_dispatch);

        let nested = parse_workflow(
            "p.yml",
            "on:\n  push:\n    tags: v*\n  workflow_dispatch:\n    inputs:\n      debug:\n        type: boolean\n  schedule:\n    - cron: '0 0 * * *'\njobs:\n  a:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: echo hi\n",
        )
        .unwrap();
        assert_eq!(nested.on.push.as_ref().unwrap().tags, vec!["v*"]);
        assert_eq!(nested.on.schedule, vec!["0 0 * * *"]);
        assert_eq!(nested.jobs["a"].runs_on, vec!["self-hosted", "linux"]);

        // Simulate a YAML 1.1 parser seeing `on` as boolean true.
        let mut map = Mapping::new();
        map.insert(Value::Bool(true), serde_yaml::from_str("push").unwrap());
        map.insert(
            Value::String("jobs".to_string()),
            serde_yaml::from_str("a: {runs-on: x, steps: [{run: echo hi}]}").unwrap(),
        );
        let workflow = parse_workflow_value("p.yml", &Value::Mapping(map)).unwrap();
        assert!(workflow.on.push.is_some());
    }

    #[test]
    fn rejects_pull_request_and_unknown_events() {
        let error = parse_workflow(
            ".grit/workflows/pr.yml",
            "on: pull_request\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains(".grit/workflows/pr.yml"));
        assert!(error.to_string().contains("pull_request"));
        assert!(error.to_string().contains("no pull requests"));

        let error = parse_workflow(
            "p.yml",
            "on: [push, bogus]\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("bogus"));
    }

    #[test]
    fn effective_permissions_precedence_and_empty() {
        let workflow = parse_workflow(
            "p.yml",
            r#"
on: push
permissions:
  contents: read
jobs:
  default:
    runs-on: x
    steps: [{run: echo}]
  override:
    runs-on: x
    permissions:
      release: write
    steps: [{run: echo}]
  none:
    runs-on: x
    permissions: {}
    steps: [{run: echo}]
  no-workflow:
    runs-on: x
    steps: [{run: echo}]
"#,
        )
        .unwrap();
        assert_eq!(
            workflow.effective_permissions("default").grants[0].action,
            "contents:read"
        );
        let job_override = workflow.effective_permissions("override");
        assert!(
            job_override
                .grants
                .iter()
                .any(|g| g.action == "release:write")
        );
        assert!(
            job_override
                .grants
                .iter()
                .any(|g| g.action == "release:read")
        );
        assert!(workflow.effective_permissions("none").is_empty());
    }

    #[test]
    fn omitted_permissions_default_to_contents_read() {
        let workflow = parse_workflow(
            "p.yml",
            "on: push\njobs:\n  a:\n    runs-on: x\n    steps: [{run: echo}]\n",
        )
        .unwrap();
        let permissions = workflow.effective_permissions("a");
        assert_eq!(permissions.grants.len(), 1);
        assert_eq!(permissions.grants[0].action, "contents:read");
    }

    #[test]
    fn permissions_error_has_path_context() {
        let error = parse_workflow(
            ".grit/workflows/bad.yml",
            "on: push\njobs:\n  a:\n    runs-on: x\n    permissions:\n      contents: bogus\n    steps: [{run: echo}]\n",
        )
        .unwrap_err();
        let text = error.to_string();
        assert!(text.starts_with(".grit/workflows/bad.yml: "), "{text}");
        assert!(text.contains("permissions"), "{text}");
    }

    #[test]
    fn validation_errors() {
        let cases = [
            ("no jobs", "on: push\njobs: {}\n"),
            (
                "bad job id",
                "on: push\njobs:\n  '1bad':\n    runs-on: x\n    steps: [{run: e}]\n",
            ),
            (
                "missing runs-on",
                "on: push\njobs:\n  a:\n    steps: [{run: e}]\n",
            ),
            (
                "no steps",
                "on: push\njobs:\n  a:\n    runs-on: x\n    steps: []\n",
            ),
            (
                "unknown need",
                "on: push\njobs:\n  a:\n    needs: b\n    runs-on: x\n    steps: [{run: e}]\n",
            ),
            (
                "cycle",
                "on: push\njobs:\n  a:\n    needs: b\n    runs-on: x\n    steps: [{run: e}]\n  b:\n    needs: a\n    runs-on: x\n    steps: [{run: e}]\n",
            ),
            (
                "both run and uses",
                "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: e\n        uses: actions/checkout@v4\n",
            ),
            (
                "unsupported action",
                "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: docker://alpine\n",
            ),
            (
                "duplicate step id",
                "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - {id: s, run: e}\n      - {id: s, run: e}\n",
            ),
            (
                "bad step id",
                "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - {id: 'bad!', run: e}\n",
            ),
            (
                "unsupported checkout input",
                "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          sparse-checkout: x\n",
            ),
            (
                "timeout zero",
                "on: push\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 0\n    steps: [{run: e}]\n",
            ),
            (
                "unsupported workflow key",
                "on: push\nconcurrency: x\njobs:\n  a:\n    runs-on: x\n    steps: [{run: e}]\n",
            ),
            (
                "unsupported matrix include",
                "on: push\njobs:\n  a:\n    runs-on: x\n    matrix:\n      include: [{os: linux}]\n    steps: [{run: e}]\n",
            ),
        ];
        for (label, yaml) in cases {
            assert!(
                parse_workflow("p.yml", yaml).is_err(),
                "expected {label} to fail"
            );
        }
    }

    #[test]
    fn accepts_custom_and_builtin_composite_action_references() {
        let workflow = parse_workflow(
            "p.yml",
            r#"
on: push
jobs:
  build:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
      - uses: actions/echo@v1
        with:
          message: hi
      - uses: acme/widget/actions/greet@v1
        with:
          who: grit
      - uses: org/shared-action@refs/heads/main
"#,
        )
        .unwrap();
        let steps = &workflow.jobs["build"].steps;
        assert_eq!(steps[0].uses.as_deref(), Some("grit/checkout@v1"));
        assert_eq!(steps[1].uses.as_deref(), Some("grit/echo@v1"));
        assert_eq!(
            steps[2].uses.as_deref(),
            Some("acme/widget/actions/greet@v1")
        );
        assert_eq!(
            steps[3].uses.as_deref(),
            Some("org/shared-action@refs/heads/main")
        );
    }

    #[test]
    fn rejects_malformed_unknown_and_remote_action_references() {
        let cases = [
            (
                "missing version",
                "actions/checkout",
                "must include a version",
            ),
            ("empty version", "actions/checkout@", "empty version"),
            (
                "malformed path",
                "org//repo@v1",
                "malformed action reference",
            ),
            (
                "parent traversal",
                "org/repo/../x@v1",
                "malformed action reference",
            ),
            ("docker action", "docker://alpine", "Docker action"),
            ("local action", "./local", "local action path"),
            ("remote url", "https://example.com/action.yml", "remote URL"),
            (
                "unknown builtin",
                "actions/github-script@v7",
                "unknown built-in action",
            ),
            (
                "unknown builtin version",
                "actions/echo@v2",
                "unknown version",
            ),
        ];
        for (label, uses, needle) in cases {
            let yaml = format!(
                "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: {uses}\n"
            );
            let error =
                parse_workflow("p.yml", &yaml).expect_err(&format!("expected {label} to fail"));
            assert!(
                error.to_string().contains(needle),
                "{label}: expected `{needle}` in `{error}`"
            );
        }
    }

    #[test]
    fn needs_and_acyclic_graph() {
        let workflow = parse_workflow(
            "p.yml",
            r#"
on: push
jobs:
  build:
    runs-on: x
    steps: [{run: echo}]
  test:
    needs: build
    runs-on: x
    steps: [{run: echo}]
  package:
    needs: [build, test]
    runs-on: x
    steps: [{run: echo}]
"#,
        )
        .unwrap();
        assert_eq!(workflow.jobs["package"].needs, vec!["build", "test"]);
    }

    #[test]
    fn matches_ref_branches_tags_and_ignores() {
        let workflow = parse_workflow(
            "p.yml",
            r#"
on:
  push:
    branches: [main, 'release/*', '!release/broken']
    tags: ['v*']
  workflow_dispatch:
jobs:
  a:
    runs-on: x
    steps: [{run: echo}]
"#,
        )
        .unwrap();
        assert!(workflow.matches_ref("push", "refs/heads/main"));
        assert!(workflow.matches_ref("push", "refs/heads/release/1.0"));
        assert!(!workflow.matches_ref("push", "refs/heads/release/broken"));
        assert!(!workflow.matches_ref("push", "refs/heads/feature"));
        assert!(workflow.matches_ref("push", "refs/tags/v1.2.3"));
        assert!(workflow.matches_ref("workflow_dispatch", "refs/heads/anything"));
        assert!(!workflow.matches_ref("schedule", "refs/heads/main"));
        assert!(!workflow.matches_ref("bogus", "refs/heads/main"));

        let branches_only = parse_workflow(
            "p.yml",
            "on:\n  push:\n    branches: main\njobs:\n  a:\n    runs-on: x\n    steps: [{run: e}]\n",
        )
        .unwrap();
        assert!(branches_only.matches_ref("push", "refs/heads/main"));
        assert!(!branches_only.matches_ref("push", "refs/tags/v1"));

        let tags_only = parse_workflow(
            "p.yml",
            "on:\n  push:\n    tags: ['v*']\njobs:\n  a:\n    runs-on: x\n    steps: [{run: e}]\n",
        )
        .unwrap();
        assert!(tags_only.matches_ref("push", "refs/tags/v2"));
        assert!(!tags_only.matches_ref("push", "refs/heads/main"));

        let any = parse_workflow(
            "p.yml",
            "on: push\njobs:\n  a:\n    runs-on: x\n    steps: [{run: e}]\n",
        )
        .unwrap();
        assert!(any.matches_ref("push", "refs/heads/dev"));
        assert!(any.matches_ref("push", "refs/tags/v1"));

        let ignore = parse_workflow(
            "p.yml",
            "on:\n  push:\n    branches-ignore: ['wip/*']\njobs:\n  a:\n    runs-on: x\n    steps: [{run: e}]\n",
        )
        .unwrap();
        assert!(ignore.matches_ref("push", "refs/heads/main"));
        assert!(!ignore.matches_ref("push", "refs/heads/wip/foo"));
    }

    #[test]
    fn glob_match_semantics() {
        assert!(glob_match("main", "main"));
        assert!(!glob_match("main", "main2"));
        assert!(glob_match("release/*", "release/1/2"));
        assert!(glob_match("release/**", "release/1/2"));
        assert!(glob_match("v?", "v1"));
        assert!(!glob_match("v?", "v12"));
        assert!(glob_match("refs/heads/*", "refs/heads/a/b"));
        assert!(glob_match("!main", "dev"));
        assert!(!glob_match("!main", "main"));
    }

    #[test]
    fn matrix_expansion_and_resolution() {
        let workflow = parse_workflow(
            "p.yml",
            r#"
on: push
jobs:
  test:
    runs-on: x
    strategy:
      matrix:
        os: [linux, mac]
        rust: [stable, beta]
    steps:
      - run: echo ${{ matrix.os }}
"#,
        )
        .unwrap();
        let combos = workflow.jobs["test"].expand_matrix().unwrap();
        assert_eq!(combos.len(), 4);
        assert_eq!(
            combos[0],
            BTreeMap::from([
                ("os".to_string(), "linux".to_string()),
                ("rust".to_string(), "stable".to_string()),
            ])
        );
    }

    #[test]
    fn is_safe_identifier_rules() {
        assert!(is_safe_identifier("build"));
        assert!(is_safe_identifier("_a-b_1"));
        assert!(!is_safe_identifier(""));
        assert!(!is_safe_identifier("1abc"));
        assert!(!is_safe_identifier("a.b"));
        assert!(!is_safe_identifier("a b"));
    }
}
