use std::collections::HashMap;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use url::Url;

const PENDING_TTL: Duration = Duration::from_secs(600);
const STANDARD_SCOPES: &str = "openid offline_access profile email";

#[derive(Debug, thiserror::Error)]
pub enum WebAuthError {
    #[error("OIDC discovery failed: {0}")]
    Discovery(String),
    #[error("login request expired or was already used")]
    InvalidState,
    #[error("token exchange failed: {0}")]
    Exchange(String),
    #[error("OIDC endpoint request failed: {0}")]
    Request(String),
}

#[derive(Clone, Debug)]
struct Endpoints {
    authorization: String,
    token: String,
}

struct Pending {
    verifier: String,
    return_to: String,
    created: Instant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedLogin {
    pub access_token: String,
    pub return_to: String,
}

/// Keep browser sign-in on the same origin and default to the home page.
pub fn sanitize_return_to(raw: &str) -> String {
    let candidate = raw.trim();
    if candidate.is_empty()
        || !candidate.starts_with('/')
        || candidate.starts_with("//")
        || candidate.contains('\\')
        || candidate.chars().any(char::is_control)
    {
        return "/".to_string();
    }
    candidate.to_string()
}

/// Browser authorization-code + PKCE flow for the crude HTML UI.
///
/// Pending verifiers live in process memory; the deployment is single-instance
/// with SQLite, so this matches the rest of the server's state model.
pub struct WebAuth {
    issuer: String,
    client_id: String,
    audience: String,
    http: reqwest::Client,
    endpoints: RwLock<Option<Endpoints>>,
    pending: Mutex<HashMap<String, Pending>>,
}

impl WebAuth {
    pub fn new(issuer: String, client_id: String, audience: String) -> Self {
        Self {
            issuer,
            client_id,
            audience,
            http: reqwest::Client::new(),
            endpoints: RwLock::new(None),
            pending: Mutex::new(HashMap::new()),
        }
    }

    async fn endpoints(&self) -> Result<Endpoints, WebAuthError> {
        if let Ok(guard) = self.endpoints.read()
            && let Some(endpoints) = guard.as_ref()
        {
            return Ok(endpoints.clone());
        }
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let response = self
            .http
            .get(&discovery_url)
            .send()
            .await
            .map_err(|error| WebAuthError::Discovery(error.to_string()))?;
        if !response.status().is_success() {
            return Err(WebAuthError::Discovery(format!(
                "discovery returned {}",
                response.status()
            )));
        }
        #[derive(Deserialize)]
        struct Discovery {
            authorization_endpoint: String,
            token_endpoint: String,
        }
        let discovery: Discovery = response
            .json()
            .await
            .map_err(|error| WebAuthError::Discovery(error.to_string()))?;
        let endpoints = Endpoints {
            authorization: discovery.authorization_endpoint,
            token: discovery.token_endpoint,
        };
        if let Ok(mut guard) = self.endpoints.write() {
            *guard = Some(endpoints.clone());
        }
        Ok(endpoints)
    }

    pub async fn start(&self, redirect_uri: &str, return_to: &str) -> Result<String, WebAuthError> {
        let return_to = sanitize_return_to(return_to);
        if let Ok(mut pending) = self.pending.lock() {
            pending.retain(|_, value| value.created.elapsed() < PENDING_TTL);
        }
        let endpoints = self.endpoints().await?;
        let state = uuid::Uuid::new_v4().to_string();
        let verifier = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = Url::parse(&endpoints.authorization)
            .map_err(|error| WebAuthError::Discovery(error.to_string()))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("response_type", "code");
            query.append_pair("client_id", &self.client_id);
            query.append_pair("redirect_uri", redirect_uri);
            query.append_pair("scope", STANDARD_SCOPES);
            query.append_pair("state", &state);
            query.append_pair("code_challenge", &challenge);
            query.append_pair("code_challenge_method", "S256");
            if !self.audience.is_empty() {
                query.append_pair("audience", &self.audience);
            }
        }
        self.pending
            .lock()
            .map_err(|_| WebAuthError::Request("pending-login lock poisoned".to_string()))?
            .insert(
                state,
                Pending {
                    verifier,
                    return_to,
                    created: Instant::now(),
                },
            );
        Ok(url.to_string())
    }

    pub async fn finish(
        &self,
        state: &str,
        code: &str,
        redirect_uri: &str,
    ) -> Result<CompletedLogin, WebAuthError> {
        let Pending {
            verifier,
            return_to,
            created,
        } = self
            .pending
            .lock()
            .map_err(|_| WebAuthError::Request("pending-login lock poisoned".to_string()))?
            .remove(state)
            .ok_or(WebAuthError::InvalidState)?;
        if created.elapsed() > PENDING_TTL {
            return Err(WebAuthError::InvalidState);
        }
        let endpoints = self.endpoints().await?;
        let form = [
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("redirect_uri", redirect_uri.to_string()),
            ("client_id", self.client_id.clone()),
            ("code_verifier", verifier),
        ];
        let response = self
            .http
            .post(&endpoints.token)
            .form(&form)
            .send()
            .await
            .map_err(|error| WebAuthError::Request(error.to_string()))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|error| WebAuthError::Request(error.to_string()))?;
        if !status.is_success() {
            return Err(WebAuthError::Exchange(format!(
                "HTTP {status}: {}",
                truncate(&text, 200)
            )));
        }
        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
        }
        let token: TokenResponse = serde_json::from_str(&text)
            .map_err(|error| WebAuthError::Exchange(error.to_string()))?;
        if token.access_token.is_empty() {
            return Err(WebAuthError::Exchange("empty access token".to_string()));
        }
        Ok(CompletedLogin {
            access_token: token.access_token,
            return_to,
        })
    }
}

fn truncate(value: &str, limit: usize) -> &str {
    match value.char_indices().nth(limit) {
        Some((index, _)) => &value[..index],
        None => value,
    }
}
