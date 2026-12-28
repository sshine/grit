//! Minimal in-cluster Kubernetes REST client for `batch/v1` Jobs.

use std::time::Duration;

use serde_json::Value;

#[derive(Clone, Debug)]
pub struct KubeClient {
    api_url: String,
    token: String,
    http: reqwest::Client,
}

#[derive(Debug, thiserror::Error)]
pub enum KubeError {
    #[error("kubernetes request failed: {0}")]
    Request(String),
    #[error("kubernetes returned {status}: {body}")]
    Status { status: u16, body: String },
    #[error("kubernetes configuration error: {0}")]
    Config(String),
}

impl KubeClient {
    pub fn in_cluster() -> Result<Self, KubeError> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST")
            .map_err(|_| KubeError::Config("KUBERNETES_SERVICE_HOST is not set".to_string()))?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".to_string());
        let token_path = "/var/run/secrets/kubernetes.io/serviceaccount/token";
        let token = std::fs::read_to_string(token_path)
            .map_err(|error| KubeError::Config(format!("read {token_path}: {error}")))?
            .trim()
            .to_string();
        let ca_path = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
        let ca_pem = std::fs::read(ca_path)
            .map_err(|error| KubeError::Config(format!("read {ca_path}: {error}")))?;
        let cert = reqwest::Certificate::from_pem(&ca_pem)
            .map_err(|error| KubeError::Config(format!("parse cluster CA: {error}")))?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .add_root_certificate(cert)
            .build()
            .map_err(|error| KubeError::Request(error.to_string()))?;
        Ok(Self {
            api_url: format!("https://{host}:{port}"),
            token,
            http,
        })
    }

    fn jobs_url(&self, namespace: &str, name: Option<&str>) -> String {
        match name {
            Some(name) => format!(
                "{}/apis/batch/v1/namespaces/{namespace}/jobs/{name}",
                self.api_url
            ),
            None => format!("{}/apis/batch/v1/namespaces/{namespace}/jobs", self.api_url),
        }
    }

    pub async fn create_job(&self, namespace: &str, manifest: &Value) -> Result<(), KubeError> {
        let response = self
            .http
            .post(self.jobs_url(namespace, None))
            .bearer_auth(&self.token)
            .json(manifest)
            .send()
            .await
            .map_err(|error| KubeError::Request(error.to_string()))?;
        if response.status().is_success() || response.status().as_u16() == 409 {
            return Ok(());
        }
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        Err(KubeError::Status { status, body })
    }

    pub async fn delete_job(&self, namespace: &str, name: &str) -> Result<(), KubeError> {
        let response = self
            .http
            .delete(self.jobs_url(namespace, Some(name)))
            .query(&[("propagationPolicy", "Background")])
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|error| KubeError::Request(error.to_string()))?;
        if response.status().is_success() || response.status().as_u16() == 404 {
            return Ok(());
        }
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        Err(KubeError::Status { status, body })
    }
}

pub fn namespace_from_service_account() -> String {
    std::env::var("GRIT_CI_NAMESPACE").unwrap_or_else(|_| {
        std::fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
            .map(|value| value.trim().to_string())
            .ok()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "default".to_string())
    })
}
