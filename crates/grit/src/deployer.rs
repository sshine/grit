//! Resolve the Helm deployer identity from Kubernetes API audit logs shipped to
//! Loki.
//!
//! The apply-defaults Job runs after the chart manifests have been applied, so
//! the Kubernetes API server has already recorded the authenticated user who
//! patched the Grit Deployment. Alloy exports those audit events to Loki with
//! the `kubernetes-audit` job label; this module asks Loki for the newest
//! successful non-system Deployment mutation and turns the audit username into
//! commit attribution.

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;

use crate::enroute::CommitIdentity;

pub const DEPLOYER_NAME_HEADER: &str = "x-grit-deployer-name";
pub const DEPLOYER_EMAIL_HEADER: &str = "x-grit-deployer-email";

const AUDIT_JOB: &str = "kubernetes-audit";
const QUERY_WINDOW_SECS: u64 = 600;
const LOKI_LIMIT: u32 = 500;

#[derive(Debug, Deserialize)]
struct LokiResponse {
    #[serde(default)]
    data: LokiData,
}

#[derive(Debug, Default, Deserialize)]
struct LokiData {
    #[serde(default)]
    result: Vec<LokiStream>,
}

#[derive(Debug, Default, Deserialize)]
struct LokiStream {
    #[serde(default)]
    values: Vec<Vec<Value>>,
}

#[derive(Debug, Default, Deserialize)]
struct AuditEvent {
    #[serde(default)]
    stage: String,
    #[serde(default)]
    verb: String,
    #[serde(default)]
    user: AuditUser,
    #[serde(default, rename = "objectRef")]
    object_ref: AuditObjectRef,
    #[serde(default, rename = "responseStatus")]
    response_status: AuditResponseStatus,
}

#[derive(Debug, Default, Deserialize)]
struct AuditUser {
    #[serde(default)]
    username: String,
}

#[derive(Debug, Default, Deserialize)]
struct AuditObjectRef {
    #[serde(default)]
    resource: String,
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    name: String,
}

#[derive(Debug, Default, Deserialize)]
struct AuditResponseStatus {
    #[serde(default)]
    code: i64,
}

/// Query Loki until a matching Deployment apply appears or `wait` elapses.
pub async fn resolve_deployer_from_loki(
    loki_url: &str,
    namespace: &str,
    deployment: &str,
    wait: Duration,
) -> Option<CommitIdentity> {
    let client = match Client::builder().timeout(Duration::from_secs(15)).build() {
        Ok(client) => client,
        Err(error) => {
            eprintln!("warning: could not create Loki HTTP client: {error}");
            return None;
        }
    };
    let deadline = Instant::now() + wait;
    let mut last_error = None;
    loop {
        match query_once(&client, loki_url, namespace, deployment).await {
            Ok(Some(identity)) => return Some(identity),
            Ok(None) => {}
            Err(error) => last_error = Some(error),
        }
        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    if let Some(error) = last_error {
        eprintln!("warning: could not read Kubernetes audit logs from Loki: {error:#}");
    }
    None
}

async fn query_once(
    client: &Client,
    loki_url: &str,
    namespace: &str,
    deployment: &str,
) -> Result<Option<CommitIdentity>> {
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let end_ns = u128::from(now_secs) * 1_000_000_000;
    let start_ns = end_ns.saturating_sub(u128::from(QUERY_WINDOW_SECS) * 1_000_000_000);
    let query =
        format!("{{job=\"{AUDIT_JOB}\", resource=\"deployments\", verb=~\"create|patch|update\"}}");
    let limit = LOKI_LIMIT.to_string();
    let start = start_ns.to_string();
    let end = end_ns.to_string();
    let response = client
        .get(loki_query_range_url(loki_url))
        .query(&[
            ("query", query.as_str()),
            ("limit", limit.as_str()),
            ("direction", "backward"),
            ("start", start.as_str()),
            ("end", end.as_str()),
        ])
        .send()
        .await
        .context("query Loki audit logs")?;
    let status = response.status();
    let body = response.text().await.context("read Loki response")?;
    if !status.is_success() {
        anyhow::bail!("Loki returned HTTP {status}: {body}");
    }
    latest_deployer_from_response(&body, namespace, deployment)
        .context("parse Loki audit log response")
}

fn loki_query_range_url(base: &str) -> String {
    let base = base.trim_end_matches('/');
    if base.ends_with("/loki/api/v1") {
        format!("{base}/query_range")
    } else {
        format!("{base}/loki/api/v1/query_range")
    }
}

fn latest_deployer_from_response(
    body: &str,
    namespace: &str,
    deployment: &str,
) -> Result<Option<CommitIdentity>> {
    let response: LokiResponse = serde_json::from_str(body)?;
    let mut latest: Option<(u128, String)> = None;
    for stream in response.data.result {
        for entry in stream.values {
            let Some(line) = entry.get(1).and_then(Value::as_str) else {
                continue;
            };
            let Ok(event) = serde_json::from_str::<AuditEvent>(line) else {
                continue;
            };
            if !is_deployment_apply(&event, namespace, deployment) {
                continue;
            }
            let timestamp = entry
                .first()
                .and_then(Value::as_str)
                .and_then(|value| value.parse::<u128>().ok())
                .unwrap_or(0);
            if latest
                .as_ref()
                .is_none_or(|(latest_timestamp, _)| timestamp > *latest_timestamp)
            {
                latest = Some((timestamp, event.user.username));
            }
        }
    }
    Ok(latest.map(|(_, username)| identity_from_audit_username(&username)))
}

fn is_deployment_apply(event: &AuditEvent, namespace: &str, deployment: &str) -> bool {
    event.stage == "ResponseComplete"
        && matches!(event.verb.as_str(), "create" | "patch" | "update")
        && event.object_ref.resource == "deployments"
        && event.object_ref.namespace == namespace
        && event.object_ref.name == deployment
        && (200..300).contains(&event.response_status.code)
        && !event.user.username.is_empty()
        && !event.user.username.starts_with("system:")
}

fn identity_from_audit_username(username: &str) -> CommitIdentity {
    let username = username.trim();
    let stripped = username.strip_prefix("oidc:").unwrap_or(username);
    let name = sanitize(stripped);
    let email = if stripped.contains('@') {
        sanitize(stripped)
    } else {
        format!("{name}@kubernetes.audit")
    };
    CommitIdentity { name, email }
}

fn sanitize(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|character| !matches!(character, '<' | '>' | '\n' | '\r' | '\0'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response_with(entries: &[(&str, &str)]) -> String {
        let values = entries
            .iter()
            .map(|(timestamp, line)| serde_json::json!([timestamp, line]).to_string())
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"status":"success","data":{{"resultType":"streams","result":[{{"stream":{{"job":"kubernetes-audit"}},"values":[{values}]}}]}}}}"#
        )
    }

    fn event(
        stage: &str,
        verb: &str,
        username: &str,
        resource: &str,
        namespace: &str,
        name: &str,
        code: i64,
    ) -> String {
        serde_json::json!({
            "kind": "Event",
            "stage": stage,
            "verb": verb,
            "user": { "username": username },
            "objectRef": { "resource": resource, "namespace": namespace, "name": name },
            "responseStatus": { "code": code }
        })
        .to_string()
    }

    #[test]
    fn picks_latest_successful_human_deployment_mutation() {
        let old = event(
            "ResponseComplete",
            "patch",
            "admin",
            "deployments",
            "grit",
            "grit",
            200,
        );
        let oidc = event(
            "ResponseComplete",
            "patch",
            "oidc:simon@simonshine.dk",
            "deployments",
            "grit",
            "grit",
            200,
        );
        let controller = event(
            "ResponseComplete",
            "update",
            "system:serviceaccount:kube-system:deployment-controller",
            "deployments",
            "grit",
            "grit",
            200,
        );
        let failed = event(
            "ResponseComplete",
            "patch",
            "other",
            "deployments",
            "grit",
            "grit",
            409,
        );
        let request_only = event(
            "RequestReceived",
            "patch",
            "request-only",
            "deployments",
            "grit",
            "grit",
            0,
        );
        let other_deployment = event(
            "ResponseComplete",
            "patch",
            "someone-else",
            "deployments",
            "grit",
            "grit-enroute",
            200,
        );
        let body = response_with(&[
            ("100", &old),
            ("200", &oidc),
            ("300", &controller),
            ("400", &failed),
            ("500", &request_only),
            ("600", &other_deployment),
        ]);
        let identity = latest_deployer_from_response(&body, "grit", "grit")
            .expect("parse")
            .expect("identity");
        assert_eq!(identity.name, "simon@simonshine.dk");
        assert_eq!(identity.email, "simon@simonshine.dk");
    }

    #[test]
    fn admin_identity_uses_audit_username_and_source_email() {
        let identity = identity_from_audit_username("admin");
        assert_eq!(identity.name, "admin");
        assert_eq!(identity.email, "admin@kubernetes.audit");
    }

    #[test]
    fn returns_none_when_no_matching_event_exists() {
        let body = response_with(&[(
            "100",
            &event(
                "ResponseComplete",
                "patch",
                "system:serviceaccount:grit:grit",
                "deployments",
                "grit",
                "grit",
                200,
            ),
        )]);
        assert!(
            latest_deployer_from_response(&body, "grit", "grit")
                .expect("parse")
                .is_none()
        );
    }

    #[test]
    fn query_url_accepts_gateway_root_or_api_base() {
        assert_eq!(
            loki_query_range_url("http://loki-gateway:80"),
            "http://loki-gateway:80/loki/api/v1/query_range"
        );
        assert_eq!(
            loki_query_range_url("http://loki-gateway:80/loki/api/v1/"),
            "http://loki-gateway:80/loki/api/v1/query_range"
        );
    }
}
