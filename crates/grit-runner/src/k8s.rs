//! Rendering and managing Kubernetes `batch/v1` Jobs for CI jobs.
//!
//! The manifest is intentionally a plain JSON value so it can be unit tested
//! and inspected with `grit-ci --dry-run`, and sent to a minimal in-cluster
//! Kubernetes REST client without pulling in a generated client crate.

use std::collections::BTreeMap;

use grit::config_files::RunnerToleration;
use serde_json::{Map, Value, json};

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
    pub node_selector: BTreeMap<String, String>,
    pub affinity: BTreeMap<String, Value>,
    pub tolerations: Vec<RunnerToleration>,
    pub pod_labels: BTreeMap<String, String>,
    pub pod_annotations: BTreeMap<String, String>,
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
    // Pod labels from the runner definition are additional; generated Grit
    // labels take precedence so runner identity stays stable.
    let mut template_labels = Map::new();
    for (key, value) in &launch.runner.pod_labels {
        template_labels.insert(key.clone(), Value::String(value.clone()));
    }
    if let Some(generated) = labels.as_object() {
        for (key, value) in generated {
            template_labels.insert(key.clone(), value.clone());
        }
    }
    let mut template_metadata = json!({ "labels": template_labels });
    if !launch.runner.pod_annotations.is_empty() {
        template_metadata["annotations"] = json!(launch.runner.pod_annotations);
    }
    let mut pod = json!({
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
    });
    if let Some(spec) = pod.as_object_mut() {
        if !launch.runner.node_selector.is_empty() {
            spec.insert(
                "nodeSelector".to_string(),
                json!(launch.runner.node_selector),
            );
        }
        if !launch.runner.affinity.is_empty() {
            spec.insert("affinity".to_string(), json!(launch.runner.affinity));
        }
        if !launch.runner.tolerations.is_empty() {
            let tolerations: Vec<Value> = launch
                .runner
                .tolerations
                .iter()
                .map(toleration_manifest)
                .collect();
            spec.insert("tolerations".to_string(), Value::Array(tolerations));
        }
    }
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
                "metadata": template_metadata,
                "spec": pod,
            },
        },
    })
}

fn toleration_manifest(toleration: &RunnerToleration) -> Value {
    let mut fields = Map::new();
    if let Some(key) = &toleration.key {
        fields.insert("key".to_string(), Value::String(key.clone()));
    }
    if let Some(operator) = &toleration.operator {
        fields.insert("operator".to_string(), Value::String(operator.clone()));
    }
    if let Some(value) = &toleration.value {
        fields.insert("value".to_string(), Value::String(value.clone()));
    }
    if let Some(effect) = &toleration.effect {
        fields.insert("effect".to_string(), Value::String(effect.clone()));
    }
    if let Some(seconds) = toleration.toleration_seconds {
        fields.insert("tolerationSeconds".to_string(), json!(seconds));
    }
    Value::Object(fields)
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
                node_selector: BTreeMap::new(),
                affinity: BTreeMap::new(),
                tolerations: Vec::new(),
                pod_labels: BTreeMap::new(),
                pod_annotations: BTreeMap::new(),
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
        assert!(pod.get("nodeSelector").is_none());
        assert!(pod.get("affinity").is_none());
        assert!(pod.get("tolerations").is_none());
        assert!(spec["template"]["metadata"].get("annotations").is_none());
        assert_eq!(
            spec["template"]["metadata"]["labels"]["app.kubernetes.io/name"],
            "grit-runner"
        );
    }

    #[test]
    fn renders_worker_pool_scheduling_fields() {
        let mut launch = launch();
        launch.runner.node_selector = BTreeMap::from([
            ("kubernetes.io/os".to_string(), "linux".to_string()),
            ("grit.shine.town/pool".to_string(), "nixos".to_string()),
        ]);
        launch.runner.affinity = BTreeMap::from([(
            "nodeAffinity".to_string(),
            json!({
                "requiredDuringSchedulingIgnoredDuringExecution": {
                    "nodeSelectorTerms": [{
                        "matchExpressions": [{
                            "key": "grit.shine.town/pool",
                            "operator": "In",
                            "values": ["nixos"],
                        }],
                    }],
                },
            }),
        )]);
        launch.runner.tolerations = vec![
            RunnerToleration {
                key: Some("dedicated".to_string()),
                operator: Some("Equal".to_string()),
                value: Some("nixos".to_string()),
                effect: Some("NoSchedule".to_string()),
                toleration_seconds: Some(60),
            },
            RunnerToleration {
                operator: Some("Exists".to_string()),
                ..RunnerToleration::default()
            },
        ];
        launch.runner.pod_labels = BTreeMap::from([
            ("grit.shine.town/pool".to_string(), "nixos".to_string()),
            (
                "grit.shine.town/runner".to_string(),
                "ignored-override".to_string(),
            ),
        ]);
        launch.runner.pod_annotations =
            BTreeMap::from([("example.com/pool".to_string(), "nixos".to_string())]);

        let manifest = build_job_manifest(&launch);
        let spec = &manifest["spec"];
        let template = &spec["template"];
        let pod = &template["spec"];

        assert_eq!(pod["nodeSelector"]["kubernetes.io/os"], "linux");
        assert_eq!(pod["nodeSelector"]["grit.shine.town/pool"], "nixos");
        assert_eq!(
            pod["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
                [0]["matchExpressions"][0]["values"][0],
            "nixos"
        );
        assert_eq!(pod["tolerations"].as_array().map(Vec::len), Some(2));
        assert_eq!(pod["tolerations"][0]["key"], "dedicated");
        assert_eq!(pod["tolerations"][0]["operator"], "Equal");
        assert_eq!(pod["tolerations"][0]["value"], "nixos");
        assert_eq!(pod["tolerations"][0]["effect"], "NoSchedule");
        assert_eq!(pod["tolerations"][0]["tolerationSeconds"], 60);
        assert_eq!(pod["tolerations"][1]["operator"], "Exists");
        assert!(pod["tolerations"][1].get("key").is_none());
        assert_eq!(
            template["metadata"]["labels"]["grit.shine.town/pool"],
            "nixos"
        );
        // Generated runner identity labels win over pod_labels collisions.
        assert_eq!(
            template["metadata"]["labels"]["grit.shine.town/runner"],
            "nixos"
        );
        assert_eq!(
            template["metadata"]["labels"]["app.kubernetes.io/managed-by"],
            "grit-ci"
        );
        assert_eq!(
            template["metadata"]["annotations"]["example.com/pool"],
            "nixos"
        );
    }
}
