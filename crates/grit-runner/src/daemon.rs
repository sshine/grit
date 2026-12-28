//! The `grit-ci` daemon: turns queued CI jobs into Kubernetes `batch/v1` Jobs.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow};
use grit::ci::store::{self, LaunchableJob};
use grit::config_files::RunnerDefinition;
use grit::store::Store;
use grit::whittle::{IssueRequest, WhittleClient, WhittleConfig};

use crate::k8s::{JobLaunch, RunnerSpec, build_job_manifest, job_resource_name};
use crate::kube::{KubeClient, namespace_from_service_account};

#[derive(Clone, Debug)]
pub struct DaemonConfig {
    pub database: PathBuf,
    pub namespace: String,
    pub runner_install_image: String,
    pub grit_api_url: String,
    pub whittle: WhittleConfig,
    pub poll_interval: Duration,
    pub dry_run: bool,
    pub once: bool,
}

impl DaemonConfig {
    pub fn namespace(&self) -> String {
        if self.namespace.trim().is_empty() {
            namespace_from_service_account()
        } else {
            self.namespace.clone()
        }
    }
}

pub async fn run_daemon(config: DaemonConfig) -> Result<()> {
    let store = Store::open(&config.database)
        .with_context(|| format!("open database {}", config.database.display()))?;
    let whittle = WhittleClient::new(config.whittle.clone())
        .map_err(|error| anyhow!("configure Whittle client: {error}"))?;
    let kube = if config.dry_run {
        None
    } else {
        Some(KubeClient::in_cluster().map_err(|error| anyhow!(error))?)
    };
    let mut revoked_jobs: HashSet<i64> = HashSet::new();
    loop {
        if let Err(error) = tick(&config, &store, &whittle, kube.as_ref(), &mut revoked_jobs).await
        {
            tracing::warn!(%error, "grit-ci tick failed");
        }
        if config.once {
            break;
        }
        tokio::time::sleep(config.poll_interval).await;
    }
    Ok(())
}

async fn tick(
    config: &DaemonConfig,
    store: &Store,
    whittle: &WhittleClient,
    kube: Option<&KubeClient>,
    revoked_jobs: &mut HashSet<i64>,
) -> Result<()> {
    let definitions = runner_definitions(store)?;
    let namespace = config.namespace();
    let now = unix_now();

    // Track active Kubernetes Jobs for capacity and timeout reconciliation.
    let mut active = Vec::new();
    for running in store::running_jobs(store).map_err(|error| anyhow!(error))? {
        let deadline = running.started_at.map(|started| {
            started.saturating_add(running.timeout_seconds.min(i64::MAX as u64) as i64)
        });
        if deadline.is_some_and(|deadline| now >= deadline) {
            if !config.dry_run
                && let Some(k8s_name) = running.k8s_job_name.as_deref()
                && let Some(kube) = kube
            {
                let _ = kube.delete_job(&namespace, k8s_name).await;
            }
            match store::mark_job_timed_out(store, running.job_id, now) {
                Ok(_) => tracing::warn!(job_id = running.job_id, "marked job timed out"),
                Err(error) => {
                    tracing::warn!(job_id = running.job_id, %error, "mark timed-out job failed")
                }
            }
            continue;
        }
        active.push(running);
    }
    let mut active_by_runner: HashMap<String, u32> = HashMap::new();
    for running in &active {
        if let Some(definition) = match_runner(&definitions, &running.runs_on) {
            *active_by_runner.entry(definition.name.clone()).or_default() += 1;
        }
    }

    let launchable = store::launchable_jobs(store).map_err(|error| anyhow!(error))?;
    for job in launchable {
        let Some(definition) = match_runner(&definitions, &job.runs_on) else {
            tracing::debug!(job_id = job.job_id, runs_on = ?job.runs_on, "no runner definition matches job yet");
            continue;
        };
        let used = active_by_runner.get(&definition.name).copied().unwrap_or(0);
        if used >= definition.capacity {
            tracing::debug!(
                job_id = job.job_id,
                runner = %definition.name,
                capacity = definition.capacity,
                "runner at capacity; leaving job queued"
            );
            continue;
        }
        match launch_job(config, store, whittle, kube, &namespace, definition, &job).await {
            Ok(true) => {
                *active_by_runner.entry(definition.name.clone()).or_default() += 1;
            }
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(job_id = job.job_id, %error, "failed to launch job");
            }
        }
    }
    // Cancel Kubernetes Jobs whose run was cancelled while running. Delete is
    // idempotent (404 is accepted); clear the Job name after deletion so the
    // daemon does not repeat the API call on every poll.
    for (job_id, k8s_name) in store::jobs_to_cancel(store).map_err(|error| anyhow!(error))? {
        if let Some(k8s_name) = k8s_name
            && let Some(kube) = kube
        {
            match kube.delete_job(&namespace, &k8s_name).await {
                Ok(()) => {
                    tracing::info!(job_id, %k8s_name, "deleted cancelled Kubernetes Job");
                    if let Err(error) = store::clear_k8s_job_name(store, job_id) {
                        tracing::warn!(job_id, %error, "clear deleted Kubernetes Job name failed");
                    }
                }
                Err(error) => {
                    tracing::warn!(job_id, %k8s_name, %error, "delete cancelled Kubernetes Job failed")
                }
            }
        }
    }
    // Revoke job tokens for terminal jobs the daemon has seen finish. The
    // daemon keeps a small in-memory set so each token is revoked once under
    // normal operation; revocation is idempotent in Whittle.
    let terminal = store::terminal_jobs(store).map_err(|error| anyhow!(error))?;
    for job in terminal {
        if revoked_jobs.contains(&job.job_id) {
            continue;
        }
        if let Some(jti) = job.token_jti.as_deref() {
            match whittle.revoke_jti(jti).await {
                Ok(()) => {
                    tracing::info!(job_id = job.job_id, jti, "revoked job token");
                    revoked_jobs.insert(job.job_id);
                }
                Err(error) => {
                    tracing::warn!(job_id = job.job_id, jti, %error, "revoke job token failed; will retry");
                }
            }
        } else {
            revoked_jobs.insert(job.job_id);
        }
    }
    Ok(())
}

fn runner_definitions(store: &Store) -> Result<Vec<RunnerDefinition>> {
    let raw = store
        .setting_string("runner_definitions", "[]")
        .map_err(|error| anyhow!("read runner definitions: {error}"))?;
    serde_json::from_str(&raw).context("parse runner definitions setting")
}

fn match_runner<'a>(
    definitions: &'a [RunnerDefinition],
    runs_on: &[String],
) -> Option<&'a RunnerDefinition> {
    if runs_on.is_empty() {
        return None;
    }
    definitions.iter().find(|definition| {
        runs_on
            .iter()
            .all(|label| definition.labels.iter().any(|candidate| candidate == label))
    })
}

fn runner_spec(definition: &RunnerDefinition) -> RunnerSpec {
    RunnerSpec {
        name: definition.name.clone(),
        labels: definition.labels.clone(),
        image: definition.image.clone(),
        pull_policy: definition.pull_policy.clone(),
        privileged: definition.privileged,
        cpu_request: definition.cpu_request.clone(),
        memory_request: definition.memory_request.clone(),
        cpu_limit: definition.cpu_limit.clone(),
        memory_limit: definition.memory_limit.clone(),
        capacity: definition.capacity,
        timeout_seconds: definition.timeout_seconds,
        node_selector: definition.node_selector.clone(),
        affinity: definition.affinity.clone(),
        tolerations: definition.tolerations.clone(),
        pod_labels: definition.pod_labels.clone(),
        pod_annotations: definition.pod_annotations.clone(),
        env: definition
            .env
            .iter()
            .map(|entry| (entry.name.clone(), entry.value.clone()))
            .collect(),
    }
}

async fn launch_job(
    config: &DaemonConfig,
    store: &Store,
    whittle: &WhittleClient,
    kube: Option<&KubeClient>,
    namespace: &str,
    definition: &RunnerDefinition,
    job: &LaunchableJob,
) -> Result<bool> {
    let now = unix_now();
    let ttl_seconds = job.timeout_seconds.saturating_add(600);
    let token = whittle
        .issue(&IssueRequest {
            subject: format!("job:{}", job.job_id),
            capabilities: job.capabilities.clone(),
            audience: config.whittle.audience.clone(),
            ttl_seconds: Some(ttl_seconds),
            trace_id: Some(job.trace_id.clone()),
        })
        .await
        .map_err(|error| anyhow!("issue job token: {error}"))?;
    let jti = token
        .jti
        .clone()
        .or_else(|| decode_jti(&token.access_token))
        .ok_or_else(|| anyhow!("issued token has no jti"))?;
    let resource_name = job_resource_name(job.job_id);
    let launch = JobLaunch {
        job_id: job.job_id,
        run_id: job.run_id,
        org: job.org.clone(),
        repo: job.repo.clone(),
        job_name: job.job_name.clone(),
        runner: runner_spec(definition),
        runner_install_image: config.runner_install_image.clone(),
        namespace: namespace.to_string(),
        grit_api_url: config.grit_api_url.trim_end_matches('/').to_string(),
        whittle_url: Some(config.whittle.base_url.trim_end_matches('/').to_string()),
        job_token: token.access_token,
        job_token_expires_at: Some((now.max(0) as u64).saturating_add(ttl_seconds.min(24 * 3600))),
        git_url: None,
        commit_sha: job.commit_sha.clone(),
        ref_name: job.ref_name.clone(),
    };
    let manifest = build_job_manifest(&launch);
    if config.dry_run {
        println!(
            "{}",
            serde_json::to_string_pretty(&manifest).context("render Job manifest")?
        );
        return Ok(false);
    }
    let kube = kube.ok_or_else(|| anyhow!("Kubernetes client unavailable"))?;
    if let Err(error) = kube.create_job(namespace, &manifest).await {
        let _ = whittle.revoke_jti(&jti).await;
        return Err(anyhow!(error));
    }
    let started = store::mark_job_running(store, job.job_id, "grit-ci", &jti, &resource_name, now)
        .map_err(|error| anyhow!(error))?;
    if !started {
        // The job was cancelled between scheduling and launch; clean up.
        let _ = kube.delete_job(namespace, &resource_name).await;
        let _ = whittle.revoke_jti(&jti).await;
        return Ok(false);
    }
    tracing::info!(job_id = job.job_id, %resource_name, "launched Kubernetes Job");
    Ok(true)
}

fn decode_jti(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value
        .get("jti")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}
