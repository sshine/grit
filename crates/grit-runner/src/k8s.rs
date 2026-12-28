//! Rendering and managing Kubernetes `batch/v1` Jobs for CI jobs.
//!
//! The manifest is intentionally a plain JSON value so it can be unit tested
//! and inspected with `grit-ci --dry-run`, and sent to a minimal in-cluster
//! Kubernetes REST client without pulling in a generated client crate.

use serde_json::{Value, json};

#[derive(Clone, Debug)]
pub struct RunnerSpec {
    pub name: String,
    pub labels: Vec<String>,
    pub image: String,
    pub pull_policy: String,
    pub privileged: bool,
    pub cpu_request: String,
    pub memory_request: String,
    pub cpu_limit: String,
    pub memory_limit: String,
    pub capacity: u32,
    pub timeout_seconds: u64,
    pub env: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub struct JobLaunch {
    pub job_id: i64,
    pub run_id: i64,
    pub org: String,
    pub repo: String,
    pub job_name: String,
    pub runner: RunnerSpec,
    pub runner_install_image: String,
    pub namespace: String,
    pub grit_api_url: String,
    pub whittle_url: Option<String>,
    pub job_token: String,
    pub job_token_expires_at: Option<u64>,
    pub git_url: Option<String>,
    pub commit_sha: String,
    pub ref_name: String,
}

pub fn job_resource_name(job_id: i64) -> String {
    format!("grit-job-{job_id}")
}

/// Render the batch/v1 Job that runs a single CI job.
///
/// The job container keeps the runner definition's image (an
/// infra/runners-compatible image) and receives the `grit-runner` binary from
/// an init container through a shared emptyDir volume. The runner claims its
/// assignment from the Grit API using the short-lived job token, executes the
/// steps, and reports logs and final status back.
pub fn build_job_manifest(launch: &JobLaunch) -> Value {
    let name = job_resource_name(launch.job_id);
    let mut env = vec![
        json!({"name": "GRIT_SERVER", "value": launch.grit_api_url}),
        json!({"name": "GRIT_RUNNER_JOB_ID", "value": launch.job_id.to_string()}),
        json!({"name": "GRIT_RUNNER_JOB_TOKEN", "value": launch.job_token}),
        json!({"name": "GRIT_TOKEN", "value": launch.job_token}),
        json!({"name": "GRIT_COMMIT_SHA", "value": launch.commit_sha}),
        json!({"name": "GRIT_REF", "value": launch.ref_name}),
    ];
    if let Some(git_url) = &launch.git_url {
        env.push(json!({"name": "GRIT_GIT_URL", "value": git_url}));
    }
    if let Some(expires_at) = launch.job_token_expires_at {
        env.push(json!({"name": "GRIT_TOKEN_EXPIRES_AT", "value": expires_at.to_string()}));
    }
    if let Some(whittle_url) = &launch.whittle_url {
        env.push(json!({"name": "GRIT_WHITTLE_URL", "value": whittle_url}));
    }
    for (key, value) in &launch.runner.env {
        env.push(json!({"name": key, "value": value}));
    }
    let env = merge_env(env);
    let labels = json!({
        "app.kubernetes.io/managed-by": "grit-ci",
        "app.kubernetes.io/name": "grit-runner",
        "grit.shine.town/job-id": launch.job_id.to_string(),
        "grit.shine.town/run-id": launch.run_id.to_string(),
        "grit.shine.town/repository": format!("{}-{}", launch.org, launch.repo),
        "grit.shine.town/runner": launch.runner.name,
    });
    json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": name,
            "namespace": launch.namespace,
            "labels": labels,
        },
        "spec": {
            "backoffLimit": 0,
            "activeDeadlineSeconds": launch.runner.timeout_seconds,
            "ttlSecondsAfterFinished": 3600,
            "template": {
                "metadata": {
                    "labels": labels,
                },
                "spec": {
                    "restartPolicy": "Never",
                    "automountServiceAccountToken": false,
                    "initContainers": [{
                        "name": "install-grit-runner",
                        "image": launch.runner_install_image,
                        "imagePullPolicy": "IfNotPresent",
                        "command": ["/bin/cp", "-a", "/opt/grit-runner-payload/.", "/opt/grit-runner/"],
                        "volumeMounts": [{
                            "name": "grit-runner-bin",
                            "mountPath": "/opt/grit-runner",
                        }],
                    }],
                    "containers": [{
                        "name": "main",
                        "image": launch.runner.image,
                        "imagePullPolicy": launch.runner.pull_policy,
                        "command": ["/opt/grit-runner/bin/grit-runner", "execute"],
                        "workingDir": "/workspace",
                        "env": env,
                        "resources": {
                            "requests": {
                                "cpu": launch.runner.cpu_request,
                                "memory": launch.runner.memory_request,
                            },
                            "limits": {
                                "cpu": launch.runner.cpu_limit,
                                "memory": launch.runner.memory_limit,
                            },
                        },
                        "securityContext": {
                            "privileged": launch.runner.privileged,
                        },
                        "volumeMounts": [
                            {"name": "grit-runner-bin", "mountPath": "/opt/grit-runner", "readOnly": true},
                            {"name": "workspace", "mountPath": "/workspace"},
                        ],
                    }],
                    "volumes": [
                        {"name": "grit-runner-bin", "emptyDir": {}},
                        {"name": "workspace", "emptyDir": {}},
                    ],
                },
            },
        },
    })
}

fn merge_env(entries: Vec<Value>) -> Vec<Value> {
    let mut result: Vec<Value> = Vec::new();
    for entry in entries {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if let Some(existing) = result
            .iter_mut()
            .find(|item| item.get("name").and_then(Value::as_str) == Some(name))
        {
            *existing = entry;
        } else {
            result.push(entry);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch() -> JobLaunch {
        JobLaunch {
            job_id: 7,
            run_id: 3,
            org: "acme".to_string(),
            repo: "widget".to_string(),
            job_name: "build".to_string(),
            runner: RunnerSpec {
                name: "nixos".to_string(),
                labels: vec!["nixos".to_string()],
                image: "cr.shine.town/infra/runners/nixos:latest".to_string(),
                pull_policy: "Always".to_string(),
                privileged: true,
                cpu_request: "500m".to_string(),
                memory_request: "1Gi".to_string(),
                cpu_limit: "2".to_string(),
                memory_limit: "1Gi".to_string(),
                capacity: 1,
                timeout_seconds: 10800,
                env: vec![("CARGO_BUILD_JOBS".to_string(), "2".to_string())],
            },
            runner_install_image: "cr.shine.town/sshine/grit-runner:latest".to_string(),
            namespace: "grit".to_string(),
            grit_api_url: "https://grit.example.com".to_string(),
            whittle_url: Some("http://whittle:8080".to_string()),
            job_token: "token".to_string(),
            job_token_expires_at: Some(1234),
            git_url: Some("https://grit.example.com/acme/widget.git".to_string()),
            commit_sha: "abc".to_string(),
            ref_name: "refs/heads/main".to_string(),
        }
    }

    #[test]
    fn renders_batch_job_with_runner_image_and_token_env() {
        let manifest = build_job_manifest(&launch());
        assert_eq!(manifest["apiVersion"], "batch/v1");
        assert_eq!(manifest["kind"], "Job");
        assert_eq!(manifest["metadata"]["name"], "grit-job-7");
        let spec = &manifest["spec"];
        assert_eq!(spec["backoffLimit"], 0);
        assert_eq!(spec["activeDeadlineSeconds"], 10800);
        let pod = &spec["template"]["spec"];
        assert_eq!(pod["restartPolicy"], "Never");
        let container = &pod["containers"][0];
        assert_eq!(
            container["image"],
            "cr.shine.town/infra/runners/nixos:latest"
        );
        assert_eq!(container["imagePullPolicy"], "Always");
        assert_eq!(container["securityContext"]["privileged"], true);
        let env = container["env"].as_array().expect("env array");
        assert!(
            env.iter()
                .any(|item| item["name"] == "GRIT_RUNNER_JOB_TOKEN")
        );
        assert!(env.iter().any(|item| item["name"] == "CARGO_BUILD_JOBS"));
    }
}
