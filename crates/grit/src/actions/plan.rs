//! Dry-run planning for Grit Actions.
//!
//! `grit actions plan` parses a workflow YAML file directly (without the CI
//! runner's translation/execution path), resolves every `uses:` through the
//! same [`crate::actions::resolver::Resolver`] used at runtime, recursively
//! expands composite action dependencies, validates typed inputs and reports
//! an execution graph tree with declared versions, resolved hashes, policy
//! statuses and diagnostics sorted by severity.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_yaml::Value;

use crate::actions::diagnostics::{Diagnostic, PolicyStatus, sort_diagnostics};
use crate::actions::manifest::{InputError, validate_inputs};
use crate::actions::pin::PinFile;
use crate::actions::reference::ActionRef;
use crate::actions::registry::ActionRegistry;
use crate::actions::resolver::{ResolvePolicy, ResolvedAction, Resolver};

/// Result of planning a workflow or one of its jobs.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PlanReport {
    pub workflow: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow_name: Option<String>,
    pub jobs: Vec<PlanJobReport>,
    pub diagnostics: Vec<Diagnostic>,
}

impl PlanReport {
    pub fn has_errors(&self) -> bool {
        self.diagnostics.iter().any(Diagnostic::is_error)
    }

    pub fn error_count(&self) -> usize {
        self.diagnostics.iter().filter(|d| d.is_error()).count()
    }

    pub fn warning_count(&self) -> usize {
        self.diagnostics.iter().filter(|d| !d.is_error()).count()
    }
}

/// One planned job.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PlanJobReport {
    pub job: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub steps: Vec<PlanStepReport>,
}

/// One planned workflow step.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PlanStepReport {
    pub index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uses: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved: Option<ResolvedAction>,
    pub diagnostics: Vec<Diagnostic>,
}

struct ParsedWorkflow {
    name: Option<String>,
    jobs: BTreeMap<String, ParsedJob>,
}

struct ParsedJob {
    name: Option<String>,
    steps: Vec<ParsedStep>,
}

struct ParsedStep {
    name: Option<String>,
    id: Option<String>,
    run: Option<String>,
    uses: Option<String>,
    with: BTreeMap<String, serde_json::Value>,
}

/// Plan a raw workflow YAML document, optionally restricted to one job.
pub fn plan_workflow<R: ActionRegistry + ?Sized>(
    registry: &R,
    pins: Option<&PinFile>,
    policy: &ResolvePolicy,
    workflow_path: &str,
    yaml: &str,
    job_filter: Option<&str>,
) -> Result<PlanReport, Diagnostic> {
    let parsed = parse_workflow_raw(yaml, job_filter)?;
    let resolver = Resolver::new(registry)
        .with_pins(pins)
        .with_policy(policy.clone());
    let mut global_diagnostics = Vec::new();
    let mut jobs = Vec::new();
    for (job_key, job) in parsed.jobs {
        let mut steps = Vec::new();
        for (zero_index, step) in job.steps.iter().enumerate() {
            let index = zero_index + 1;
            let mut step_diagnostics = Vec::new();
            let mut resolved = None;
            if let Some(uses) = &step.uses {
                match ActionRef::parse(uses) {
                    Ok(reference) => match resolver.resolve(&reference) {
                        Ok(action) => {
                            let mut input_errors = Vec::new();
                            for error in validate_inputs(&action.manifest, &step.with) {
                                input_errors.push(input_diagnostic(&action.requested, error));
                            }
                            validate_nested_inputs(&action, &mut input_errors);
                            sort_diagnostics(&mut input_errors);
                            step_diagnostics.extend(input_errors);
                            step_diagnostics.extend(action.all_diagnostics());
                            sort_diagnostics(&mut step_diagnostics);
                            resolved = Some(action);
                        }
                        Err(error) => {
                            step_diagnostics.extend(error.into_diagnostics());
                            sort_diagnostics(&mut step_diagnostics);
                        }
                    },
                    Err(error) => {
                        step_diagnostics.push(Diagnostic::error(
                            "plan::invalid-ref",
                            Some(uses.clone()),
                            error.to_string(),
                        ));
                    }
                }
            }
            global_diagnostics.extend(step_diagnostics.clone());
            steps.push(PlanStepReport {
                index,
                name: step.name.clone(),
                id: step.id.clone(),
                uses: step.uses.clone(),
                run: step.run.clone(),
                resolved,
                diagnostics: step_diagnostics,
            });
        }
        jobs.push(PlanJobReport {
            job: job_key,
            name: job.name,
            steps,
        });
    }
    sort_diagnostics(&mut global_diagnostics);
    Ok(PlanReport {
        workflow: workflow_path.to_string(),
        workflow_name: parsed.name,
        jobs,
        diagnostics: global_diagnostics,
    })
}

fn input_diagnostic(action_ref: &str, error: InputError) -> Diagnostic {
    let mut diagnostic = Diagnostic::error(
        format!("plan::{}", error.code),
        Some(action_ref.to_string()),
        format!("input `{}`: {}", error.input, error.message),
    );
    if let Some(help) = error.help {
        diagnostic = diagnostic.with_help(help);
    }
    diagnostic
}

fn validate_nested_inputs(action: &ResolvedAction, diagnostics: &mut Vec<Diagnostic>) {
    for dependency in &action.dependencies {
        for error in validate_inputs(&dependency.action.manifest, &dependency.inputs) {
            diagnostics.push(input_diagnostic(&dependency.reference, error));
        }
        validate_nested_inputs(&dependency.action, diagnostics);
    }
}

fn parse_workflow_raw(yaml: &str, job_filter: Option<&str>) -> Result<ParsedWorkflow, Diagnostic> {
    let value: Value = serde_yaml::from_str(yaml).map_err(|error| {
        Diagnostic::error(
            "plan::invalid-yaml",
            None,
            format!("invalid workflow YAML: {error}"),
        )
    })?;
    let root = value.as_mapping().ok_or_else(|| {
        Diagnostic::error(
            "plan::invalid-workflow",
            None,
            "workflow must be a YAML mapping",
        )
    })?;
    let name = root
        .get(Value::String("name".to_string()))
        .and_then(Value::as_str)
        .map(str::to_string);
    let jobs_value = root.get(Value::String("jobs".to_string())).ok_or_else(|| {
        Diagnostic::error(
            "plan::invalid-workflow",
            None,
            "workflow must define `jobs`",
        )
    })?;
    let jobs_map = jobs_value.as_mapping().ok_or_else(|| {
        Diagnostic::error(
            "plan::invalid-workflow",
            None,
            "workflow `jobs` must be a mapping",
        )
    })?;
    let mut jobs = BTreeMap::new();
    for (key, job_value) in jobs_map {
        let job_key = key.as_str().ok_or_else(|| {
            Diagnostic::error(
                "plan::invalid-workflow",
                None,
                "workflow job keys must be strings",
            )
        })?;
        if let Some(filter) = job_filter
            && filter != job_key
        {
            continue;
        }
        let job = parse_job(job_key, job_value)?;
        jobs.insert(job_key.to_string(), job);
    }
    if jobs.is_empty() {
        if let Some(filter) = job_filter {
            let available: Vec<String> = jobs_map
                .keys()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            return Err(Diagnostic::error(
                "plan::unknown-job",
                None,
                format!("workflow has no job `{filter}`"),
            )
            .with_help(format!("available jobs: {}", available.join(", "))));
        }
        return Err(Diagnostic::error(
            "plan::invalid-workflow",
            None,
            "workflow must define at least one job",
        ));
    }
    Ok(ParsedWorkflow { name, jobs })
}

fn parse_job(job_key: &str, value: &Value) -> Result<ParsedJob, Diagnostic> {
    let map = value.as_mapping().ok_or_else(|| {
        Diagnostic::error(
            "plan::invalid-workflow",
            None,
            format!("job `{job_key}` must be a mapping"),
        )
    })?;
    let name = map
        .get(Value::String("name".to_string()))
        .and_then(Value::as_str)
        .map(str::to_string);
    let steps_value = map.get(Value::String("steps".to_string())).ok_or_else(|| {
        Diagnostic::error(
            "plan::invalid-workflow",
            None,
            format!("job `{job_key}` must define `steps`"),
        )
    })?;
    let steps_seq = steps_value.as_sequence().ok_or_else(|| {
        Diagnostic::error(
            "plan::invalid-workflow",
            None,
            format!("job `{job_key}` `steps` must be a sequence"),
        )
    })?;
    if steps_seq.is_empty() {
        return Err(Diagnostic::error(
            "plan::invalid-workflow",
            None,
            format!("job `{job_key}` must define at least one step"),
        ));
    }
    let mut steps = Vec::new();
    for (index, step_value) in steps_seq.iter().enumerate() {
        steps.push(parse_step(job_key, index + 1, step_value)?);
    }
    Ok(ParsedJob { name, steps })
}

fn parse_step(job_key: &str, index: usize, value: &Value) -> Result<ParsedStep, Diagnostic> {
    let what = format!("job `{job_key}` step {index}");
    let map = value.as_mapping().ok_or_else(|| {
        Diagnostic::error(
            "plan::invalid-workflow",
            None,
            format!("{what} must be a mapping"),
        )
    })?;
    let get_string = |key: &str| -> Result<Option<String>, Diagnostic> {
        match map.get(Value::String(key.to_string())) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(Diagnostic::error(
                "plan::invalid-workflow",
                None,
                format!("{what}: `{key}` must be a string"),
            )),
        }
    };
    let name = get_string("name")?;
    let id = get_string("id")?;
    let run = get_string("run")?;
    let uses = get_string("uses")?.map(|uses| uses.trim().to_string());
    match (&run, &uses) {
        (Some(_), Some(_)) | (None, None) => {
            return Err(Diagnostic::error(
                "plan::invalid-workflow",
                None,
                format!("{what}: a step must set exactly one of `run` or `uses`"),
            ));
        }
        (Some(run), None) if run.trim().is_empty() => {
            return Err(Diagnostic::error(
                "plan::invalid-workflow",
                None,
                format!("{what}: `run` must not be empty"),
            ));
        }
        (None, Some(uses)) if uses.is_empty() => {
            return Err(Diagnostic::error(
                "plan::invalid-workflow",
                None,
                format!("{what}: `uses` must not be empty"),
            ));
        }
        _ => {}
    }
    let mut with = BTreeMap::new();
    if let Some(with_value) = map.get(Value::String("with".to_string()))
        && !with_value.is_null()
    {
        let with_map = with_value.as_mapping().ok_or_else(|| {
            Diagnostic::error(
                "plan::invalid-workflow",
                None,
                format!("{what}: `with` must be a mapping"),
            )
        })?;
        for (key, value) in with_map {
            let key = key.as_str().ok_or_else(|| {
                Diagnostic::error(
                    "plan::invalid-workflow",
                    None,
                    format!("{what}: `with` keys must be strings"),
                )
            })?;
            let converted = yaml_scalar_to_json(value).map_err(|message| {
                Diagnostic::error(
                    "plan::invalid-input",
                    Some(uses.clone().unwrap_or_default()),
                    format!("{what}: input `{key}`: {message}"),
                )
            })?;
            with.insert(key.to_string(), converted);
        }
    }
    Ok(ParsedStep {
        name,
        id,
        run,
        uses,
        with,
    })
}

fn yaml_scalar_to_json(value: &Value) -> Result<serde_json::Value, String> {
    match value {
        Value::Null => Ok(serde_json::Value::Null),
        Value::Bool(flag) => Ok(serde_json::Value::Bool(*flag)),
        Value::String(text) => Ok(serde_json::Value::String(text.clone())),
        Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                Ok(serde_json::Value::Number(value.into()))
            } else if let Some(value) = number.as_u64() {
                Ok(serde_json::Value::Number(value.into()))
            } else if let Some(value) = number.as_f64()
                && let Some(json_number) = serde_json::Number::from_f64(value)
            {
                Ok(serde_json::Value::Number(json_number))
            } else {
                Err("number is out of range".to_string())
            }
        }
        Value::Sequence(_) => Err("action inputs must be scalars, not sequences".to_string()),
        Value::Mapping(_) => Err("action inputs must be scalars, not mappings".to_string()),
        Value::Tagged(_) => Err("action inputs must be plain scalar values".to_string()),
    }
}

/// Render a plan report as a human-readable execution graph tree.
pub fn render_plan_human(report: &PlanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("Workflow: {}", report.workflow));
    if let Some(name) = &report.workflow_name {
        out.push_str(&format!(" ({name})"));
    }
    out.push('\n');
    for job in &report.jobs {
        match &job.name {
            Some(name) => out.push_str(&format!("Job: {} ({name})\n", job.job)),
            None => out.push_str(&format!("Job: {}\n", job.job)),
        }
        for step in &job.steps {
            if let Some(uses) = &step.uses {
                out.push_str(&format!("  Step {}: uses {uses}", step.index));
            } else if let Some(run) = &step.run {
                let first_line = run.lines().next().unwrap_or("");
                out.push_str(&format!("  Step {}: run {first_line}", step.index));
            } else {
                out.push_str(&format!("  Step {}", step.index));
            }
            if let Some(name) = &step.name {
                out.push_str(&format!(" ({name})"));
            }
            out.push('\n');
            match &step.resolved {
                Some(action) => render_resolved(action, "    ", &mut out),
                None => {
                    if step.diagnostics.iter().all(|d| d.is_error()) {
                        out.push_str("    unresolved (see diagnostics)\n");
                    }
                }
            }
        }
    }
    out.push_str("Diagnostics:\n");
    if report.diagnostics.is_empty() {
        out.push_str("  none\n");
    } else {
        for diagnostic in &report.diagnostics {
            out.push_str(&format!("  {}\n", diagnostic.render_human()));
        }
    }
    out.push_str(&format!(
        "Result: {} ({} error(s), {} warning(s))\n",
        if report.has_errors() { "failed" } else { "ok" },
        report.error_count(),
        report.warning_count()
    ));
    out
}

fn render_resolved(action: &ResolvedAction, indent: &str, out: &mut String) {
    out.push_str(&format!(
        "{indent}action: {} (requested {})\n",
        action.action, action.requested
    ));
    out.push_str(&format!(
        "{indent}declared: {} ({})\n",
        action.declared_version,
        action.declared_version.kind_label()
    ));
    out.push_str(&format!(
        "{indent}resolved: {} (tag {})\n",
        action.version, action.tag
    ));
    out.push_str(&format!("{indent}digest: {}\n", action.digest));
    out.push_str(&format!("{indent}privileged: {}\n", action.privileged));
    out.push_str(&format!(
        "{indent}pinned: {}\n",
        if action.pinned { "yes" } else { "no" }
    ));
    if action.manifest.outputs.is_empty() {
        out.push_str(&format!("{indent}outputs: none\n"));
    } else {
        let outputs: Vec<String> = action
            .manifest
            .outputs
            .iter()
            .map(|(name, output)| format!("{name}: {}", output.output_type))
            .collect();
        out.push_str(&format!("{indent}outputs: {}\n", outputs.join(", ")));
    }
    out.push_str(&format!("{indent}policy:\n"));
    for check in &action.policy_checks {
        let marker = match check.status {
            PolicyStatus::Pass => "pass",
            PolicyStatus::Advisory => "advisory",
            PolicyStatus::FastForward => "fast-forward",
            PolicyStatus::Fail => "fail",
        };
        out.push_str(&format!(
            "{indent}  {}: {marker} — {}\n",
            check.policy, check.detail
        ));
    }
    if !action.dependencies.is_empty() {
        out.push_str(&format!("{indent}dependencies:\n"));
        for dependency in &action.dependencies {
            out.push_str(&format!(
                "{indent}  - {}: {} {} (tag {})\n",
                dependency.reference,
                dependency.action.action,
                dependency.action.version,
                dependency.action.tag
            ));
            render_resolved(&dependency.action, &format!("{indent}    "), out);
        }
    }
}
