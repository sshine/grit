//! Workflow discovery and run creation for CI triggers.
//!
//! Workflows are read from the repository at the triggering commit and
//! translated by [`crate::ci::translate`]. Job-token capabilities are derived
//! from the workflow's effective permissions and intersected with what the
//! triggering identity may do before the run is stored.

use std::collections::BTreeMap;
use std::str::FromStr;

use crate::ci::actions::{
    ActionCapabilityContext, ActionResolutionPolicy, ActionSource, ResolvedAction,
    derive_action_capabilities, resolve_action,
};
use crate::ci::permissions::{DELEGATION_CAPABILITY, JobCapabilityInput, derive_job_capabilities};
use crate::ci::protocol::{ResolvedStep, RunStatus, resolve_steps, substitute_matrix};
use crate::ci::store::{self, CreateRunInput, NewJob, RunRecord, StoredJobSpec};
use crate::ci::translate::{DiscoveredWorkflow, discover_workflows};
use crate::ci::workflow::{JobSpec, Workflow, is_builtin_checkout};
use crate::config_files::{CONFIG_REPO, WorkflowSource};
use crate::enroute::{RefsView, TreeEntryView};
use crate::model::{Action, Identity, RepoRecord};
use crate::server::{AppState, policy_allows};
use crate::whittle::GritCapability;

const WORKFLOW_DIRS: [&str; 3] = [
    ".grit/workflows/",
    ".forgejo/workflows/",
    ".github/workflows/",
];

fn short_ref(reference: &str) -> &str {
    reference
        .strip_prefix("refs/heads/")
        .or_else(|| reference.strip_prefix("refs/tags/"))
        .unwrap_or(reference)
}

fn is_workflow_file_path(path: &str) -> bool {
    let Some(rest) = WORKFLOW_DIRS
        .iter()
        .find_map(|directory| path.strip_prefix(directory))
    else {
        return false;
    };
    if rest.is_empty() || rest.contains('/') {
        return false;
    }
    matches!(
        rest.rsplit_once('.'),
        Some((stem, extension)) if !stem.is_empty() && matches!(extension, "yml" | "yaml")
    )
}

/// Read all workflow files from the repository at `revision`.
pub async fn read_workflow_files(
    state: &AppState,
    repo: &RepoRecord,
    revision: &str,
) -> Result<BTreeMap<String, String>, String> {
    let tree = state
        .backend
        .list_tree(&repo.storage_key, revision, "", Some(0))
        .await
        .map_err(|error| error.to_string())?;
    let mut entries: Vec<TreeEntryView> = tree
        .entries
        .into_iter()
        .filter(|entry| entry.kind == "blob" && is_workflow_file_path(&entry.path))
        .collect();
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    let mut files = BTreeMap::new();
    for entry in entries {
        let blob = state
            .backend
            .get_blob(&repo.storage_key, &format!("{revision}:{}", entry.path))
            .await
            .map_err(|error| format!("read workflow `{}`: {error}", entry.path))?;
        let text = String::from_utf8(blob.bytes)
            .map_err(|error| format!("workflow `{}` is not valid UTF-8: {error}", entry.path))?;
        files.insert(entry.path, text);
    }
    Ok(files)
}

/// Read vendored action manifests (`action.yml`/`action.yaml`) from the
/// repository at `revision`. Manifests are loaded from the local repository
/// store only; no network fetch is performed.
pub async fn read_action_files(
    state: &AppState,
    repo: &RepoRecord,
    revision: &str,
) -> Result<BTreeMap<String, String>, String> {
    let tree = state
        .backend
        .list_tree(&repo.storage_key, revision, "", Some(0))
        .await
        .map_err(|error| error.to_string())?;
    let mut entries: Vec<_> = tree
        .entries
        .into_iter()
        .filter(|entry| entry.kind == "blob" && is_action_manifest_path(&entry.path))
        .collect();
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    let mut files = BTreeMap::new();
    for entry in entries {
        let blob = state
            .backend
            .get_blob(&repo.storage_key, &format!("{revision}:{}", entry.path))
            .await
            .map_err(|error| format!("read action manifest `{}`: {error}", entry.path))?;
        let text = String::from_utf8(blob.bytes).map_err(|error| {
            format!(
                "action manifest `{}` is not valid UTF-8: {error}",
                entry.path
            )
        })?;
        files.insert(entry.path, text);
    }
    Ok(files)
}

fn is_action_manifest_path(path: &str) -> bool {
    matches!(path.rsplit('/').next(), Some("action.yml" | "action.yaml"))
}

async fn commit_title(state: &AppState, repo: &RepoRecord, revision: &str) -> Option<String> {
    state
        .backend
        .list_commits(&repo.storage_key, revision, 1, None, None)
        .await
        .ok()
        .and_then(|commits| commits.commits.into_iter().next())
        .map(|commit| commit.summary.trim().to_string())
        .filter(|summary| !summary.is_empty())
}

fn log_invalid_workflow(error: &crate::ci::workflow::WorkflowError) {
    tracing::warn!(
        path = %error.path,
        error = %error.message,
        "skipping invalid workflow"
    );
}

/// The effective workflow directory preference for a repository.
fn repo_workflow_source(state: &AppState, repo: &RepoRecord) -> WorkflowSource {
    state
        .store
        .repo_workflow_source(repo.id)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or_default()
}

/// Discover and parse the selected workflows for a repository.
fn discover_repo_workflows(
    state: &AppState,
    repo: &RepoRecord,
    files: &BTreeMap<String, String>,
) -> Vec<Result<DiscoveredWorkflow, crate::ci::workflow::WorkflowError>> {
    discover_workflows(files, repo_workflow_source(state, repo))
}

/// Read and cache the number of valid workflows at `revision`.
pub async fn refresh_workflow_count(
    state: &AppState,
    repo: &RepoRecord,
    revision: &str,
) -> Result<i64, String> {
    let files = read_workflow_files(state, repo, revision).await?;
    let count = discover_repo_workflows(state, repo, &files)
        .into_iter()
        .filter(Result::is_ok)
        .count() as i64;
    state
        .store
        .set_repo_workflow_count(repo.id, Some(count))
        .map_err(|error| error.to_string())?;
    Ok(count)
}

/// Populate the cached workflow count once for a repository (for example
/// after an upgrade or a config change that invalidated it).
pub async fn ensure_workflow_count(state: &AppState, repo: &RepoRecord) -> Result<i64, String> {
    if let Some(count) = state
        .store
        .repo_workflow_count(repo.id)
        .map_err(|error| error.to_string())?
    {
        return Ok(count);
    }
    let refs = state
        .backend
        .list_refs(&repo.storage_key)
        .await
        .map_err(|error| error.to_string())?;
    let revision = refs
        .refs
        .iter()
        .find(|reference| reference.name == repo.default_branch)
        .or_else(|| {
            refs.refs
                .iter()
                .find(|reference| reference.name == refs.default_branch)
        })
        .map(|reference| reference.object_id.clone());
    match revision {
        Some(revision) if !revision.is_empty() => {
            refresh_workflow_count(state, repo, &revision).await
        }
        _ => {
            state
                .store
                .set_repo_workflow_count(repo.id, Some(0))
                .map_err(|error| error.to_string())?;
            Ok(0)
        }
    }
}

/// Whether a push changed any file under the workflow directories. Used to
/// decide whether the cached workflow count needs recomputing.
pub async fn workflow_dirs_touched(
    state: &AppState,
    repo: &RepoRecord,
    old_revision: Option<&str>,
    new_revision: &str,
) -> Result<bool, String> {
    async fn workflow_entries(
        state: &AppState,
        repo: &RepoRecord,
        revision: &str,
    ) -> Result<BTreeMap<String, String>, String> {
        let tree = state
            .backend
            .list_tree(&repo.storage_key, revision, "", Some(0))
            .await
            .map_err(|error| error.to_string())?;
        Ok(tree
            .entries
            .into_iter()
            .filter(|entry| {
                entry.kind == "blob"
                    && WORKFLOW_DIRS
                        .iter()
                        .any(|directory| entry.path.starts_with(directory))
            })
            .map(|entry| (entry.path, entry.object_id))
            .collect())
    }
    let new_entries = workflow_entries(state, repo, new_revision).await?;
    let old_entries = match old_revision.filter(|revision| !revision.is_empty()) {
        Some(revision) => workflow_entries(state, repo, revision)
            .await
            .unwrap_or_default(),
        None => BTreeMap::new(),
    };
    Ok(new_entries != old_entries)
}

/// Trigger all matching workflows on a push to `refname`.
pub async fn trigger_push(
    state: &AppState,
    repo: &RepoRecord,
    identity: &Identity,
    refname: &str,
    commit_sha: &str,
) -> Result<Vec<RunRecord>, String> {
    if repo.name == CONFIG_REPO {
        return Ok(Vec::new());
    }
    let files = read_workflow_files(state, repo, commit_sha).await?;
    let action_files = read_action_files(state, repo, commit_sha).await?;
    let title = commit_title(state, repo, commit_sha).await;
    let mut runs = Vec::new();
    for result in discover_repo_workflows(state, repo, &files) {
        let discovered = match result {
            Ok(discovered) => discovered,
            Err(error) => {
                log_invalid_workflow(&error);
                continue;
            }
        };
        if !discovered.workflow.matches_ref("push", refname) {
            continue;
        }
        let run = create_run_for_workflow_with_actions(
            state,
            repo,
            identity,
            &discovered,
            "push",
            refname,
            commit_sha,
            title.clone(),
            &action_files,
            ActionResolutionPolicy::default(),
        )?;
        runs.push(run);
    }
    Ok(runs)
}

fn resolve_manual_target(
    refs: &RefsView,
    ref_spec: Option<&str>,
    repo_default_branch: &str,
) -> Result<(String, String), String> {
    let find = |name: &str| {
        refs.refs
            .iter()
            .find(|reference| reference.name == name)
            .map(|reference| reference.object_id.clone())
    };
    match ref_spec {
        None => {
            let name = if refs.default_branch.is_empty() {
                repo_default_branch
            } else {
                refs.default_branch.as_str()
            };
            if name.is_empty() {
                return Err("repository has no default branch".to_string());
            }
            let object_id =
                find(name).ok_or_else(|| format!("default branch `{name}` not found"))?;
            Ok((name.to_string(), object_id))
        }
        Some(spec) => {
            let spec = spec.trim();
            if spec.is_empty() {
                return Err("ref must not be empty".to_string());
            }
            if spec.starts_with("refs/") {
                let object_id = find(spec).ok_or_else(|| format!("ref `{spec}` not found"))?;
                return Ok((spec.to_string(), object_id));
            }
            // Match git's rev-parse precedence: a tag wins over a branch with
            // the same short name.
            for candidate in [format!("refs/tags/{spec}"), format!("refs/heads/{spec}")] {
                if let Some(object_id) = find(&candidate) {
                    return Ok((candidate, object_id));
                }
            }
            Err(format!("ref `{spec}` not found"))
        }
    }
}

fn workflow_stem(path: &str) -> &str {
    let file = path.rsplit('/').next().unwrap_or(path);
    file.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(file)
}

fn workflow_matches_selector(discovered: &DiscoveredWorkflow, selector: &str) -> bool {
    let file = discovered
        .path
        .rsplit('/')
        .next()
        .unwrap_or(&discovered.path);
    discovered.path == selector
        || file == selector
        || discovered.workflow.name.as_deref() == Some(selector)
        || workflow_stem(&discovered.path) == selector
}

/// Manually dispatch a workflow via `workflow_dispatch`.
pub async fn trigger_manual(
    state: &AppState,
    repo: &RepoRecord,
    identity: &Identity,
    selector: Option<&str>,
    ref_spec: Option<&str>,
) -> Result<Vec<RunRecord>, String> {
    let refs = state
        .backend
        .list_refs(&repo.storage_key)
        .await
        .map_err(|error| error.to_string())?;
    let (refname, commit_sha) = resolve_manual_target(&refs, ref_spec, &repo.default_branch)?;
    let files = read_workflow_files(state, repo, &commit_sha).await?;
    let action_files = read_action_files(state, repo, &commit_sha).await?;
    let title = commit_title(state, repo, &commit_sha).await;
    let mut matched = Vec::new();
    for result in discover_repo_workflows(state, repo, &files) {
        let discovered = match result {
            Ok(discovered) => discovered,
            Err(error) => {
                log_invalid_workflow(&error);
                continue;
            }
        };
        if !discovered
            .workflow
            .matches_ref("workflow_dispatch", &refname)
        {
            continue;
        }
        if let Some(selector) = selector
            && !workflow_matches_selector(&discovered, selector)
        {
            continue;
        }
        matched.push(discovered);
    }
    if matched.is_empty() {
        return Err(match selector {
            Some(selector) => {
                format!("no matching workflow `{selector}` with a workflow_dispatch trigger")
            }
            None => "no matching workflow with a workflow_dispatch trigger".to_string(),
        });
    }
    let mut runs = Vec::with_capacity(matched.len());
    for discovered in &matched {
        let run = create_run_for_workflow_with_actions(
            state,
            repo,
            identity,
            discovered,
            "workflow_dispatch",
            &refname,
            &commit_sha,
            title.clone(),
            &action_files,
            ActionResolutionPolicy::default(),
        )?;
        runs.push(run);
    }
    Ok(runs)
}

/// Re-run a workflow from an existing run, using the same workflow path,
/// commit, ref and event.
pub async fn rerun_run(
    state: &AppState,
    repo: &RepoRecord,
    identity: &Identity,
    run_id: i64,
) -> Result<RunRecord, String> {
    let original = store::get_run(&state.store, repo.id, run_id)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("workflow run {run_id} not found"))?;
    let files = read_workflow_files(state, repo, &original.commit_sha).await?;
    let action_files = read_action_files(state, repo, &original.commit_sha).await?;
    let mut found = None;
    for result in discover_repo_workflows(state, repo, &files) {
        match result {
            Ok(discovered) if discovered.path == original.workflow_path => {
                found = Some(discovered);
                break;
            }
            Ok(_) => {}
            Err(error) => log_invalid_workflow(&error),
        }
    }
    let discovered = found.ok_or_else(|| {
        format!(
            "workflow `{}` not found at commit {}",
            original.workflow_path, original.commit_sha
        )
    })?;
    let title = if original.title.is_empty() {
        commit_title(state, repo, &original.commit_sha).await
    } else {
        Some(original.title.clone())
    };
    create_run_for_workflow_with_actions(
        state,
        repo,
        identity,
        &discovered,
        &original.event,
        &original.ref_name,
        &original.commit_sha,
        title,
        &action_files,
        ActionResolutionPolicy::default(),
    )
}

struct ExpandedJob<'a> {
    base_key: String,
    job_key: String,
    job: &'a JobSpec,
    matrix_values: Option<BTreeMap<String, String>>,
    display_name: String,
}

/// Expand one discovered workflow into jobs, filter its job-token capabilities
/// against the triggering identity and create the workflow run.
///
/// This compatibility wrapper resolves built-in actions only (no repository
/// action manifests) with default policy. Trigger paths use
/// [`create_run_for_workflow_with_actions`].
#[allow(clippy::too_many_arguments)]
pub fn create_run_for_workflow(
    state: &AppState,
    repo: &RepoRecord,
    identity: &Identity,
    discovered: &DiscoveredWorkflow,
    event: &str,
    refname: &str,
    commit_sha: &str,
    title_override: Option<String>,
) -> Result<RunRecord, String> {
    create_run_for_workflow_with_actions(
        state,
        repo,
        identity,
        discovered,
        event,
        refname,
        commit_sha,
        title_override,
        &BTreeMap::new(),
        ActionResolutionPolicy::default(),
    )
}

/// Expand one discovered workflow with vendored repository action manifests
/// and an explicit resolution policy.
#[allow(clippy::too_many_arguments)]
pub fn create_run_for_workflow_with_actions(
    state: &AppState,
    repo: &RepoRecord,
    identity: &Identity,
    discovered: &DiscoveredWorkflow,
    event: &str,
    refname: &str,
    commit_sha: &str,
    title_override: Option<String>,
    action_files: &BTreeMap<String, String>,
    policy: ActionResolutionPolicy,
) -> Result<RunRecord, String> {
    let workflow = &discovered.workflow;
    let mut expanded_keys: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut expanded: Vec<ExpandedJob<'_>> = Vec::new();

    for (base_key, job) in &workflow.jobs {
        let combinations = job
            .expand_matrix()
            .map_err(|error| format!("workflow `{}` job `{base_key}`: {error}", discovered.path))?;
        let single = combinations.len() == 1;
        let has_matrix = job.matrix.is_some();
        for (index, combination) in combinations.into_iter().enumerate() {
            let job_key = if single {
                base_key.clone()
            } else {
                format!("{base_key}#{index}")
            };
            expanded_keys
                .entry(base_key.clone())
                .or_default()
                .push(job_key.clone());
            let base_name = job
                .name
                .clone()
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| base_key.clone());
            let display_name = if has_matrix && !combination.is_empty() {
                let suffix = combination
                    .iter()
                    .map(|(key, value)| format!("{key}={value}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{base_name} ({suffix})")
            } else {
                base_name
            };
            expanded.push(ExpandedJob {
                base_key: base_key.clone(),
                job_key,
                job,
                matrix_values: if has_matrix { Some(combination) } else { None },
                display_name,
            });
        }
    }

    let mut jobs = Vec::with_capacity(expanded.len());
    for item in &expanded {
        let job = item.job;
        let mut needs = Vec::new();
        for need in &job.needs {
            match expanded_keys.get(need) {
                Some(keys) => needs.extend(keys.iter().cloned()),
                None => needs.push(need.clone()),
            }
        }
        let permissions = workflow.effective_permissions(&item.base_key);
        let derived = derive_job_capabilities(&JobCapabilityInput {
            repo_org: &repo.org,
            repo_name: &repo.name,
            default_branch: &repo.default_branch,
            trigger_ref: refname,
            trigger_event: event,
            effective_permissions: &permissions,
            delegable: true,
        })
        .map_err(|error| {
            format!(
                "workflow `{}` job `{}`: {error}",
                discovered.path, item.base_key
            )
        })?;
        let capabilities = filter_capabilities_for_identity(state, identity, &derived)?;
        let mut steps: Vec<ResolvedStep> = resolve_steps(job, item.matrix_values.as_ref());
        let source = ActionSource {
            org: &repo.org,
            repo: &repo.name,
            action_files,
        };
        let cap_context = ActionCapabilityContext {
            repo_org: &repo.org,
            repo_name: &repo.name,
            default_branch: &repo.default_branch,
            trigger_ref: refname,
            trigger_event: event,
        };
        let mut actions = BTreeMap::new();
        let mut stack = Vec::new();
        for step in &mut steps {
            let Some(uses) = step.uses.clone() else {
                continue;
            };
            let resolved = resolve_action_tree(
                &uses,
                &source,
                &policy,
                &capabilities,
                &cap_context,
                &mut actions,
                &mut stack,
            )
            .map_err(|error| {
                format!(
                    "workflow `{}` job `{}` step {}: {error}",
                    discovered.path,
                    item.base_key,
                    step.index + 1
                )
            })?;
            let resolved_inputs = resolved
                .manifest
                .resolve_inputs(&resolved.reference, &step.with)
                .map_err(|error| {
                    format!(
                        "workflow `{}` job `{}` step {}: {error}",
                        discovered.path,
                        item.base_key,
                        step.index + 1
                    )
                })?;
            step.with = resolved_inputs;
            step.action_capabilities = resolved.capabilities.clone();
        }
        let checkout_enabled = steps
            .iter()
            .any(|step| step.uses.as_deref().is_some_and(is_builtin_checkout));
        let timeout_seconds = job
            .timeout_minutes
            .map(|minutes| minutes.saturating_mul(60))
            .unwrap_or(3 * 3600);
        let empty_matrix = BTreeMap::new();
        let matrix = item.matrix_values.as_ref().unwrap_or(&empty_matrix);
        let mut env = BTreeMap::new();
        for (key, value) in &workflow.env {
            env.insert(key.clone(), substitute_matrix(value, matrix));
        }
        for (key, value) in &job.env {
            env.insert(key.clone(), substitute_matrix(value, matrix));
        }
        let matrix = if job.matrix.is_some() {
            item.matrix_values.clone()
        } else {
            None
        };
        jobs.push(NewJob {
            job_key: item.job_key.clone(),
            name: item.display_name.clone(),
            runs_on: job.runs_on.clone(),
            needs,
            spec: StoredJobSpec {
                env,
                steps,
                actions,
                allow_privileged_actions: policy.allow_privileged_actions,
                timeout_seconds,
                checkout_enabled,
            },
            capabilities,
            matrix,
        });
    }

    let workflow_name = workflow
        .name
        .clone()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| discovered.path.clone());
    let title = title_override
        .filter(|title| !title.trim().is_empty())
        .unwrap_or_else(|| workflow_name.clone());
    let input = CreateRunInput {
        repo_id: repo.id,
        workflow_path: discovered.path.clone(),
        workflow_name,
        title,
        event: event.to_string(),
        ref_name: refname.to_string(),
        ref_short: short_ref(refname).to_string(),
        commit_sha: commit_sha.to_string(),
        actor_subject: identity.subject.clone(),
        actor_name: identity.display_name(),
        trace_id: uuid::Uuid::new_v4().to_string(),
        jobs,
    };
    store::create_run(&state.store, input).map_err(|error| error.to_string())
}

const MAX_ACTION_DEPTH: usize = 16;

#[allow(clippy::too_many_arguments)]
fn resolve_action_tree(
    reference: &str,
    source: &ActionSource<'_>,
    policy: &ActionResolutionPolicy,
    job_capabilities: &[String],
    cap_context: &ActionCapabilityContext<'_>,
    cache: &mut BTreeMap<String, ResolvedAction>,
    stack: &mut Vec<String>,
) -> Result<ResolvedAction, String> {
    let canonical = crate::ci::actions::canonicalize_uses(reference)?;
    if let Some(existing) = cache.get(&canonical) {
        return Ok(existing.clone());
    }
    if let Some(position) = stack.iter().position(|item| item == &canonical) {
        let mut cycle = stack[position..].to_vec();
        cycle.push(canonical);
        return Err(format!("action dependency cycle: {}", cycle.join(" -> ")));
    }
    if stack.len() >= MAX_ACTION_DEPTH {
        return Err(format!(
            "action dependency depth exceeds {MAX_ACTION_DEPTH} while resolving `{canonical}`"
        ));
    }
    let mut resolved = resolve_action(&canonical, source, policy)?;
    resolved.capabilities =
        derive_action_capabilities(job_capabilities, &resolved.manifest, cap_context)?;
    stack.push(canonical.clone());
    let step_count = resolved.manifest.runs.steps.len();
    for index in 0..step_count {
        let nested_uses = resolved.manifest.runs.steps[index].uses.clone();
        let Some(nested_uses) = nested_uses else {
            continue;
        };
        let nested = resolve_action_tree(
            &nested_uses,
            source,
            policy,
            job_capabilities,
            cap_context,
            cache,
            stack,
        )
        .map_err(|error| format!("action `{canonical}` step {}: {error}", index + 1))?;
        let provided = resolved.manifest.runs.steps[index].with.clone();
        let resolved_inputs = nested
            .manifest
            .resolve_inputs(&nested.reference, &provided)
            .map_err(|error| format!("action `{canonical}` step {}: {error}", index + 1))?;
        resolved.manifest.runs.steps[index].with = resolved_inputs;
    }
    stack.pop();
    cache.insert(canonical, resolved.clone());
    Ok(resolved)
}

/// Intersect derived job capabilities with what the triggering identity may do.
///
/// Repository and org capabilities are checked with the same policy engine as
/// requests. The delegation capability is only kept for authenticated
/// identities.
pub fn filter_capabilities_for_identity(
    state: &AppState,
    identity: &Identity,
    capabilities: &[String],
) -> Result<Vec<String>, String> {
    let mut kept = Vec::new();
    for raw in capabilities {
        if raw == DELEGATION_CAPABILITY {
            if !identity.anonymous {
                kept.push(raw.clone());
            }
            continue;
        }
        let Some(capability) = GritCapability::parse(raw) else {
            tracing::warn!(capability = %raw, "dropping unparseable job capability");
            continue;
        };
        if capability.namespace != "grit" {
            tracing::warn!(
                capability = %raw,
                namespace = %capability.namespace,
                "dropping job capability with unsupported namespace"
            );
            continue;
        }
        let Ok(action) = Action::from_str(&capability.action) else {
            tracing::warn!(
                capability = %raw,
                action = %capability.action,
                "dropping job capability with unknown action"
            );
            continue;
        };
        let ref_for_check = if action.is_ref_scoped() {
            capability.ref_pattern()
        } else {
            None
        };
        let allowed = match capability.resource_type.as_str() {
            "repo" => {
                let Some((org_name, repo_name)) = capability.resource.split_once('/') else {
                    continue;
                };
                if org_name.is_empty() || repo_name.is_empty() || repo_name.contains('/') {
                    continue;
                }
                let Some(org) = state
                    .store
                    .find_org(org_name)
                    .map_err(|error| error.to_string())?
                else {
                    continue;
                };
                let Some(repo) = state
                    .store
                    .find_repo(org_name, repo_name)
                    .map_err(|error| error.to_string())?
                else {
                    continue;
                };
                policy_allows(state, identity, &org, Some(&repo), action, ref_for_check)
                    .map_err(|error| error.message)?
            }
            "org" => {
                let Some(org) = state
                    .store
                    .find_org(&capability.resource)
                    .map_err(|error| error.to_string())?
                else {
                    continue;
                };
                policy_allows(state, identity, &org, None, action, ref_for_check)
                    .map_err(|error| error.message)?
            }
            other => {
                tracing::warn!(
                    capability = %raw,
                    resource_type = %other,
                    "dropping job capability with unsupported resource type"
                );
                false
            }
        };
        if allowed {
            kept.push(raw.clone());
        }
    }
    kept.sort();
    kept.dedup();
    Ok(kept)
}

/// Normalize a workflow's job display name for UI and API callers.
pub fn workflow_display_name(workflow: &Workflow, path: &str) -> String {
    workflow
        .name
        .clone()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| path.to_string())
}

/// Return the status label corresponding to a run's stored status string.
pub fn run_status_label(status: &str) -> Option<RunStatus> {
    match status {
        "queued" => Some(RunStatus::Queued),
        "running" => Some(RunStatus::Running),
        "success" => Some(RunStatus::Success),
        "failure" => Some(RunStatus::Failure),
        "cancelled" => Some(RunStatus::Cancelled),
        "skipped" => Some(RunStatus::Skipped),
        "timed_out" => Some(RunStatus::TimedOut),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enroute::RefView;

    fn refs() -> RefsView {
        RefsView {
            default_branch: "refs/heads/main".to_string(),
            refs: vec![
                RefView {
                    name: "refs/heads/main".to_string(),
                    object_id: "main-sha".to_string(),
                    updated_at: None,
                },
                RefView {
                    name: "refs/heads/v1".to_string(),
                    object_id: "branch-sha".to_string(),
                    updated_at: None,
                },
                RefView {
                    name: "refs/tags/v1".to_string(),
                    object_id: "tag-sha".to_string(),
                    updated_at: None,
                },
            ],
        }
    }

    #[test]
    fn workflow_paths_accept_only_direct_yaml_files() {
        assert!(is_workflow_file_path(".grit/workflows/ci.yml"));
        assert!(is_workflow_file_path(".github/workflows/ci.yaml"));
        assert!(is_workflow_file_path(".forgejo/workflows/ci.yml"));
        assert!(!is_workflow_file_path(".grit/workflows/nested/ci.yml"));
        assert!(!is_workflow_file_path(".grit/workflows/readme.md"));
        assert!(!is_workflow_file_path("workflows/ci.yml"));
        assert!(!is_workflow_file_path(".grit/workflows/.yml"));
    }

    #[test]
    fn manual_target_uses_default_ref_specs_and_tag_precedence() {
        let refs = refs();
        assert_eq!(
            resolve_manual_target(&refs, None, "").unwrap(),
            ("refs/heads/main".to_string(), "main-sha".to_string())
        );
        assert_eq!(
            resolve_manual_target(&refs, Some("v1"), "").unwrap(),
            ("refs/tags/v1".to_string(), "tag-sha".to_string())
        );
        assert_eq!(
            resolve_manual_target(&refs, Some("refs/heads/v1"), "").unwrap(),
            ("refs/heads/v1".to_string(), "branch-sha".to_string())
        );
        assert!(resolve_manual_target(&refs, Some("missing"), "").is_err());
    }

    #[test]
    fn selectors_match_path_name_file_and_stem() {
        let discovered = DiscoveredWorkflow {
            path: ".grit/workflows/ci.yml".to_string(),
            dialect: crate::ci::WorkflowDialect::Grit,
            workflow: Workflow {
                name: Some("Rust CI".to_string()),
                on: Default::default(),
                permissions: None,
                env: BTreeMap::new(),
                jobs: BTreeMap::new(),
                source_path: None,
            },
        };
        assert!(workflow_matches_selector(
            &discovered,
            ".grit/workflows/ci.yml"
        ));
        assert!(workflow_matches_selector(&discovered, "ci.yml"));
        assert!(workflow_matches_selector(&discovered, "ci"));
        assert!(workflow_matches_selector(&discovered, "Rust CI"));
        assert!(!workflow_matches_selector(&discovered, "other"));
    }

    #[test]
    fn display_name_falls_back_to_path() {
        let workflow = Workflow {
            name: None,
            on: Default::default(),
            permissions: None,
            env: BTreeMap::new(),
            jobs: BTreeMap::new(),
            source_path: None,
        };
        assert_eq!(
            workflow_display_name(&workflow, ".grit/workflows/ci.yml"),
            ".grit/workflows/ci.yml"
        );
    }
}
