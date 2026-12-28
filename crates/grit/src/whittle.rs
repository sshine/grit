//! Client for the stand-alone Whittle capability-token service.
//!
//! Whittle issues short-lived, attenuable capability JWTs. Grit registers its
//! capability schema with Whittle at startup, asks Whittle to issue job tokens
//! after authorizing a workflow run, and later validates those tokens as a
//! resource server. This module deliberately knows nothing about Grit's policy
//! model: it only speaks Whittle's HTTP API and wire types.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::model::Identity;

#[derive(Debug, thiserror::Error)]
pub enum WhittleError {
    #[error("whittle request failed: {0}")]
    Request(String),
    #[error("whittle returned {status}: {body}")]
    Status { status: u16, body: String },
    #[error("could not decode whittle response: {0}")]
    Decode(String),
}

#[derive(Clone, Debug)]
pub struct WhittleConfig {
    /// Internal base URL used to reach Whittle's HTTP API.
    pub base_url: String,
    /// Public issuer URL written into tokens and discovery metadata.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub audience: String,
    pub timeout: Duration,
}

impl WhittleConfig {
    pub fn from_env() -> Option<Self> {
        let base_url = std::env::var("GRIT_WHITTLE_URL").ok()?;
        let issuer = std::env::var("GRIT_WHITTLE_ISSUER")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| base_url.clone());
        let client_id = std::env::var("GRIT_WHITTLE_CLIENT_ID").unwrap_or_else(|_| "grit".into());
        let client_secret = std::env::var("GRIT_WHITTLE_CLIENT_SECRET").unwrap_or_default();
        let audience =
            std::env::var("GRIT_WHITTLE_AUDIENCE").unwrap_or_else(|_| "grit".to_string());
        Some(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            issuer: issuer.trim_end_matches('/').to_string(),
            client_id,
            client_secret,
            audience,
            timeout: Duration::from_secs(10),
        })
    }
}

#[derive(Clone, Debug)]
pub struct WhittleClient {
    config: WhittleConfig,
    http: reqwest::Client,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceTypeSchema {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConstraintSchema {
    pub name: String,
    #[serde(default = "default_constraint_kind")]
    pub kind: String,
}

fn default_constraint_kind() -> String {
    "glob".to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilitySchema {
    pub namespace: String,
    pub resource_types: Vec<ResourceTypeSchema>,
    pub actions: Vec<String>,
    #[serde(default)]
    pub constraints: Vec<ConstraintSchema>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IssueRequest {
    pub subject: String,
    pub capabilities: Vec<String>,
    pub audience: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub token_type: String,
    #[serde(default)]
    pub issued_token_type: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub jti: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntrospectResponse {
    pub active: bool,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(default)]
    pub aud: Option<serde_json::Value>,
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub exp: Option<u64>,
    #[serde(default)]
    pub iat: Option<u64>,
    #[serde(default)]
    pub jti: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<serde_json::Value>,
    #[serde(default)]
    pub parent_jti: Option<String>,
    #[serde(default)]
    pub root_jti: Option<String>,
    #[serde(default)]
    pub depth: Option<u32>,
    #[serde(default)]
    pub issued_by: Option<String>,
    #[serde(default)]
    pub trace_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub jti: String,
    pub root_jti: Option<String>,
    pub revoked_at: i64,
}

impl WhittleClient {
    pub fn new(config: WhittleConfig) -> Result<Self, WhittleError> {
        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|error| WhittleError::Request(error.to_string()))?;
        Ok(Self { config, http })
    }

    pub fn config(&self) -> &WhittleConfig {
        &self.config
    }

    fn auth_header(&self) -> String {
        let raw = format!("{}:{}", self.config.client_id, self.config.client_secret);
        format!("Basic {}", STANDARD.encode(raw))
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.config.base_url, path)
    }

    pub async fn register_schema(&self, schema: &CapabilitySchema) -> Result<(), WhittleError> {
        let response = self
            .http
            .put(self.url(&format!(
                "/api/v1/services/{}/schema",
                self.config.client_id
            )))
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .json(schema)
            .send()
            .await
            .map_err(|error| WhittleError::Request(error.to_string()))?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            return Err(WhittleError::Status { status, body });
        }
        Ok(())
    }

    pub async fn issue(&self, request: &IssueRequest) -> Result<TokenResponse, WhittleError> {
        let response = self
            .http
            .post(self.url("/api/v1/issue"))
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .json(request)
            .send()
            .await
            .map_err(|error| WhittleError::Request(error.to_string()))?;
        decode_response(response).await
    }

    pub async fn exchange(
        &self,
        subject_token: &str,
        capabilities: &[String],
        audience: Option<&str>,
        trace_id: Option<&str>,
    ) -> Result<TokenResponse, WhittleError> {
        let mut form: Vec<(&str, String)> = vec![
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
            ),
            ("subject_token", subject_token.to_string()),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token".to_string(),
            ),
            (
                "requested_token_type",
                "urn:ietf:params:oauth:token-type:access_token".to_string(),
            ),
            ("scope", capabilities.join(" ")),
        ];
        if let Some(audience) = audience {
            form.push(("audience", audience.to_string()));
        }
        if let Some(trace_id) = trace_id {
            form.push(("trace_id", trace_id.to_string()));
        }
        let response = self
            .http
            .post(self.url("/oauth/token"))
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .form(&form)
            .send()
            .await
            .map_err(|error| WhittleError::Request(error.to_string()))?;
        decode_response(response).await
    }

    pub async fn introspect(&self, token: &str) -> Result<IntrospectResponse, WhittleError> {
        let response = self
            .http
            .post(self.url("/oauth/introspect"))
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .form(&[("token", token)])
            .send()
            .await
            .map_err(|error| WhittleError::Request(error.to_string()))?;
        decode_response(response).await
    }

    pub async fn revoke(&self, token: &str) -> Result<(), WhittleError> {
        let response = self
            .http
            .post(self.url("/oauth/revoke"))
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .form(&[("token", token)])
            .send()
            .await
            .map_err(|error| WhittleError::Request(error.to_string()))?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            return Err(WhittleError::Status { status, body });
        }
        Ok(())
    }

    /// Revoke a token by `jti` and cascade to all its descendants. The
    /// service may revoke tokens it issued or tokens in its namespace.
    pub async fn revoke_jti(&self, jti: &str) -> Result<(), WhittleError> {
        let response = self
            .http
            .post(self.url("/api/v1/revocations"))
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .json(&serde_json::json!({ "jti": jti }))
            .send()
            .await
            .map_err(|error| WhittleError::Request(error.to_string()))?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            return Err(WhittleError::Status { status, body });
        }
        Ok(())
    }

    pub async fn revocations_since(
        &self,
        since: i64,
    ) -> Result<Vec<RevocationRecord>, WhittleError> {
        let response = self
            .http
            .get(self.url(&format!("/api/v1/revocations?since={since}")))
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .send()
            .await
            .map_err(|error| WhittleError::Request(error.to_string()))?;
        decode_response(response).await
    }
}

async fn decode_response<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, WhittleError> {
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        return Err(WhittleError::Status { status, body });
    }
    response
        .json::<T>()
        .await
        .map_err(|error| WhittleError::Decode(error.to_string()))
}

/// A parsed Grit capability from a Whittle token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GritCapability {
    pub namespace: String,
    pub resource_type: String,
    pub resource: String,
    pub action: String,
    pub constraints: Vec<(String, String)>,
}

impl GritCapability {
    pub fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.splitn(4, ':');
        let namespace = parts.next()?.to_string();
        let resource_type = parts.next()?.to_string();
        let resource = parts.next()?.to_string();
        let rest = parts.next()?;
        let (action, query) = match rest.split_once('?') {
            Some((action, query)) => (action.to_string(), Some(query)),
            None => (rest.to_string(), None),
        };
        if namespace.is_empty()
            || resource_type.is_empty()
            || action.is_empty()
            || resource.is_empty()
        {
            return None;
        }
        let mut constraints = Vec::new();
        if let Some(query) = query {
            for pair in query.split('&').filter(|pair| !pair.is_empty()) {
                let (key, value) = pair.split_once('=').ok_or(()).ok()?;
                constraints.push((key.to_string(), percent_decode(value)?));
            }
        }
        Some(Self {
            namespace,
            resource_type,
            resource,
            action,
            constraints,
        })
    }

    pub fn ref_pattern(&self) -> Option<&str> {
        self.constraints
            .iter()
            .find(|(key, _)| key == "ref")
            .map(|(_, value)| value.as_str())
    }

    pub fn has_unknown_constraints(&self) -> bool {
        self.constraints.iter().any(|(key, _)| key != "ref")
    }

    pub fn render(&self) -> String {
        let mut rendered = format!(
            "{}:{}:{}:{}",
            self.namespace, self.resource_type, self.resource, self.action
        );
        if !self.constraints.is_empty() {
            rendered.push('?');
            let query = self
                .constraints
                .iter()
                .map(|(key, value)| format!("{key}={}", percent_encode(value)))
                .collect::<Vec<_>>()
                .join("&");
            rendered.push_str(&query);
        }
        rendered
    }

    /// Whether this capability grants `action` on (org, optional repo) at ref.
    ///
    /// An `org` capability covers repositories in that organisation because
    /// Whittle's registered schema makes `org` the parent of `repo`. A missing
    /// refname accepts a ref-patterned capability as a possible grant, matching
    /// the policy engine's repository-level check; the exact ref is checked on
    /// ref-aware requests.
    pub fn grants(
        &self,
        action: &str,
        org: &str,
        repo: Option<&str>,
        refname: Option<&str>,
    ) -> bool {
        if self.namespace != "grit" || self.action != action || self.has_unknown_constraints() {
            return false;
        }
        let resource_matches = match self.resource_type.as_str() {
            "repo" => repo.is_some_and(|repo| {
                let concrete = format!("{org}/{repo}");
                glob_matches(&self.resource, &concrete)
            }),
            "org" => glob_matches(&self.resource, org),
            _ => false,
        };
        if !resource_matches {
            return false;
        }
        match self.ref_pattern() {
            Some(pattern) => match refname {
                Some(refname) => glob_matches(pattern, refname),
                None => true,
            },
            None => true,
        }
    }
}

pub fn capability_grants(
    capabilities: &[String],
    action: &str,
    org: &str,
    repo: Option<&str>,
    refname: Option<&str>,
) -> bool {
    capabilities.iter().any(|raw| {
        GritCapability::parse(raw)
            .is_some_and(|capability| capability.grants(action, org, repo, refname))
    })
}

/// Glob matching used by capability ref constraints: `*` matches any run of
/// characters including `/`, `?` matches exactly one character.
pub fn glob_matches(pattern: &str, value: &str) -> bool {
    glob_match_bytes(pattern.as_bytes(), value.as_bytes())
}

fn glob_match_bytes(pattern: &[u8], value: &[u8]) -> bool {
    let mut p = 0;
    let mut v = 0;
    let mut star_p: Option<usize> = None;
    let mut star_v: usize = 0;
    while v < value.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == value[v]) {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star_p = Some(p);
            p += 1;
            star_v = v;
        } else if let Some(star) = star_p {
            p = star + 1;
            star_v += 1;
            v = star_v;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return None;
                }
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok()?;
                let byte = u8::from_str_radix(hex, 16).ok()?;
                out.push(byte);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        let keep = byte.is_ascii_graphic()
            && !matches!(byte, b'%' | b'&' | b'=' | b'?' | b' ' | b'\\' | b'"');
        if keep {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches_ref_scoped_repo_capability() {
        let capability =
            GritCapability::parse("grit:repo:acme/widget:contents:read?ref=refs/heads/feature/*")
                .expect("parse");
        assert!(capability.grants(
            "contents:read",
            "acme",
            Some("widget"),
            Some("refs/heads/feature/x"),
        ));
        assert!(!capability.grants(
            "contents:read",
            "acme",
            Some("widget"),
            Some("refs/heads/main"),
        ));
        assert!(!capability.grants(
            "contents:write",
            "acme",
            Some("widget"),
            Some("refs/heads/feature/x"),
        ));
        assert!(capability.grants("contents:read", "acme", Some("widget"), None));
    }

    #[test]
    fn org_capability_covers_repositories_and_round_trips() {
        let capability = GritCapability::parse("grit:org:acme:contents:read").expect("parse");
        assert!(capability.grants(
            "contents:read",
            "acme",
            Some("widget"),
            Some("refs/heads/main")
        ));
        assert!(!capability.grants("contents:read", "other", Some("widget"), None));
        let constrained =
            GritCapability::parse("grit:repo:acme/widget:contents:write?ref=refs%2Fheads%2Fa%26b")
                .expect("parse encoded");
        assert_eq!(
            constrained.render(),
            "grit:repo:acme/widget:contents:write?ref=refs/heads/a%26b"
        );
        assert!(capability_grants(
            &["grit:repo:acme/widget:contents:read".to_string()],
            "contents:read",
            "acme",
            Some("widget"),
            Some("refs/tags/v1"),
        ));
    }

    #[test]
    fn capability_scopes_round_trip_without_colliding_with_zitadel_scopes() {
        let caps = vec![
            "grit:repo:acme/widget:contents:read?ref=refs/heads/main".to_string(),
            "delegation:token:*:delegate".to_string(),
        ];
        let mut scopes = vec!["repo:read".to_string()];
        scopes.extend(capability_scopes(&caps));
        assert_eq!(capabilities_from_scopes(&scopes), Some(caps));
        assert_eq!(capabilities_from_scopes(&["repo:read".to_string()]), None);
    }

    #[tokio::test]
    async fn verifies_whittle_jwt_and_marks_capability_scopes() {
        use axum::{Json, Router, routing::get, routing::post};
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::SigningKey;
        use ed25519_dalek::pkcs8::EncodePrivateKey as _;
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        use serde_json::json;

        let signing = SigningKey::from_bytes(&[7_u8; 32]);
        let der = signing
            .to_pkcs8_der()
            .expect("pkcs8 private key")
            .as_bytes()
            .to_vec();
        let x = URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes());
        let jwks = json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "whittle-key",
                "alg": "EdDSA",
                "x": x,
            }]
        });
        let app = Router::new()
            .route("/jwks", get(move || async move { Json(jwks.clone()) }))
            .route(
                "/oauth/introspect",
                post(|| async { Json(json!({"active": true})) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock whittle");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://{addr}");
        let config = WhittleConfig {
            base_url: base.clone(),
            issuer: base.clone(),
            client_id: "grit".to_string(),
            client_secret: "secret".to_string(),
            audience: "grit".to_string(),
            timeout: Duration::from_secs(5),
        };
        let verifier = WhittleVerifier::new(config).expect("verifier");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let claims = json!({
            "iss": base,
            "sub": "job:7",
            "aud": "grit",
            "exp": now + 300,
            "iat": now,
            "jti": "token-1",
            "scope": "grit:repo:acme/widget:contents:read?ref=refs/heads/main delegation:token:*:delegate",
            "issued_by": "grit",
            "trace_id": "trace-1",
        });
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("whittle-key".to_string());
        let token = encode(&header, &claims, &EncodingKey::from_ed_der(&der)).expect("token");
        let (identity, decoded) = verifier
            .verify_capability_token(&token)
            .await
            .expect("verify token");
        assert_eq!(identity.subject, "job:7");
        assert_eq!(decoded.trace_id.as_deref(), Some("trace-1"));
        let caps = capabilities_from_scopes(&identity.scopes).expect("capability scopes");
        assert_eq!(
            caps,
            vec![
                "grit:repo:acme/widget:contents:read?ref=refs/heads/main",
                "delegation:token:*:delegate"
            ]
        );
        server.abort();
    }

    #[test]
    fn glob_matches_star_across_slashes_and_question_marks() {
        assert!(glob_matches("refs/heads/*", "refs/heads/a/b"));
        assert!(!glob_matches("refs/heads/*", "refs/tags/v1"));
        assert!(glob_matches("refs/heads/v?", "refs/heads/v1"));
        assert!(!glob_matches("refs/heads/v?", "refs/heads/v10"));
        assert!(glob_matches("grit:org:", "grit:org:"));
    }
}

/// Prefix used in `Identity.scopes` to carry Whittle-issued capabilities
/// without widening the OIDC `Identity` wire layout. Grit policy recognizes
/// these entries as pre-authorized capability tokens.
pub const CAPABILITY_SCOPE_PREFIX: &str = "cap:";

pub fn capability_scopes(capabilities: &[String]) -> Vec<String> {
    capabilities
        .iter()
        .map(|capability| format!("{CAPABILITY_SCOPE_PREFIX}{capability}"))
        .collect()
}

pub fn capabilities_from_scopes(scopes: &[String]) -> Option<Vec<String>> {
    let mut found = false;
    let mut capabilities = Vec::new();
    for scope in scopes {
        if let Some(capability) = scope.strip_prefix(CAPABILITY_SCOPE_PREFIX) {
            found = true;
            capabilities.push(capability.to_string());
        }
    }
    found.then_some(capabilities)
}

#[derive(Clone, Debug, Deserialize)]
pub struct WhittleClaims {
    pub iss: String,
    pub sub: String,
    #[serde(default)]
    pub aud: serde_json::Value,
    pub exp: u64,
    #[serde(default)]
    pub iat: Option<u64>,
    #[serde(default)]
    pub jti: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub capabilities: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub issued_by: Option<String>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub parent_jti: Option<String>,
    #[serde(default)]
    pub root_jti: Option<String>,
    #[serde(default)]
    pub depth: Option<u32>,
    #[serde(default)]
    pub act: Option<serde_json::Value>,
}

#[derive(Clone)]
struct CachedWhittleJwks {
    set: jsonwebtoken::jwk::JwkSet,
    fetched_at: std::time::Instant,
}

/// Verifies Whittle-issued capability JWTs for Grit as a resource server.
pub struct WhittleVerifier {
    config: WhittleConfig,
    client: WhittleClient,
    jwks_cache: std::sync::RwLock<Option<CachedWhittleJwks>>,
    http: reqwest::Client,
    verify_revocation: bool,
}

impl WhittleVerifier {
    pub fn new(config: WhittleConfig) -> Result<Self, WhittleError> {
        let client = WhittleClient::new(config.clone())?;
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|error| WhittleError::Request(error.to_string()))?;
        let verify_revocation = !config.client_secret.is_empty();
        Ok(Self {
            config,
            client,
            jwks_cache: std::sync::RwLock::new(None),
            http,
            verify_revocation,
        })
    }

    pub fn issuer(&self) -> &str {
        &self.config.issuer
    }

    pub fn client(&self) -> &WhittleClient {
        &self.client
    }

    async fn jwks(&self) -> Result<jsonwebtoken::jwk::JwkSet, crate::auth::AuthError> {
        if let Ok(guard) = self.jwks_cache.read()
            && let Some(cached) = guard.as_ref()
            && cached.fetched_at.elapsed() < std::time::Duration::from_secs(300)
        {
            return Ok(cached.set.clone());
        }
        let jwks_url = format!("{}/jwks", self.config.base_url.trim_end_matches('/'));
        let response = self.http.get(&jwks_url).send().await.map_err(|error| {
            crate::auth::AuthError::Unavailable(format!("fetch whittle JWKS: {error}"))
        })?;
        if !response.status().is_success() {
            return Err(crate::auth::AuthError::Unavailable(format!(
                "whittle JWKS returned {}",
                response.status()
            )));
        }
        let set: jsonwebtoken::jwk::JwkSet = response.json().await.map_err(|error| {
            crate::auth::AuthError::Unavailable(format!("decode whittle JWKS: {error}"))
        })?;
        if let Ok(mut guard) = self.jwks_cache.write() {
            *guard = Some(CachedWhittleJwks {
                set: set.clone(),
                fetched_at: std::time::Instant::now(),
            });
        }
        Ok(set)
    }

    fn decode(
        &self,
        token: &str,
        jwks: &jsonwebtoken::jwk::JwkSet,
        header: &jsonwebtoken::Header,
    ) -> Result<WhittleClaims, crate::auth::AuthError> {
        let jwk = match &header.kid {
            Some(kid) => jwks
                .keys
                .iter()
                .find(|key| key.common.key_id.as_deref() == Some(kid.as_str())),
            None => {
                if jwks.keys.len() == 1 {
                    jwks.keys.first()
                } else {
                    None
                }
            }
        }
        .ok_or_else(|| {
            crate::auth::AuthError::Invalid("no matching whittle signing key".to_string())
        })?;
        let key = jsonwebtoken::DecodingKey::from_jwk(jwk).map_err(|error| {
            crate::auth::AuthError::Invalid(format!("unusable whittle signing key: {error}"))
        })?;
        let mut validation = jsonwebtoken::Validation::new(header.alg);
        validation.leeway = 60;
        validation.validate_nbf = true;
        validation.set_audience(std::slice::from_ref(&self.config.audience));
        validation.set_issuer(std::slice::from_ref(&self.config.issuer));
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        jsonwebtoken::decode::<WhittleClaims>(token, &key, &validation)
            .map(|data| data.claims)
            .map_err(|error| crate::auth::AuthError::Invalid(error.to_string()))
    }

    pub async fn verify_capability_token(
        &self,
        token: &str,
    ) -> Result<(Identity, WhittleClaims), crate::auth::AuthError> {
        let header = jsonwebtoken::decode_header(token)
            .map_err(|error| crate::auth::AuthError::Malformed(error.to_string()))?;
        if !matches!(
            header.alg,
            jsonwebtoken::Algorithm::EdDSA
                | jsonwebtoken::Algorithm::RS256
                | jsonwebtoken::Algorithm::RS384
                | jsonwebtoken::Algorithm::RS512
                | jsonwebtoken::Algorithm::PS256
                | jsonwebtoken::Algorithm::PS384
                | jsonwebtoken::Algorithm::PS512
                | jsonwebtoken::Algorithm::ES256
                | jsonwebtoken::Algorithm::ES384
        ) {
            return Err(crate::auth::AuthError::Invalid(format!(
                "whittle algorithm {:?} is not allowed",
                header.alg
            )));
        }
        let jwks = self.jwks().await?;
        let claims = match self.decode(token, &jwks, &header) {
            Ok(claims) => claims,
            Err(_) => {
                // Force a refresh once for key rotation.
                if let Ok(mut guard) = self.jwks_cache.write() {
                    *guard = None;
                }
                let jwks = self.jwks().await?;
                self.decode(token, &jwks, &header)?
            }
        };
        if self.verify_revocation {
            let introspection = self
                .client
                .introspect(token)
                .await
                .map_err(|error| crate::auth::AuthError::Unavailable(error.to_string()))?;
            if !introspection.active {
                return Err(crate::auth::AuthError::Invalid(
                    "whittle token is revoked or inactive".to_string(),
                ));
            }
        }
        let capabilities = capabilities_from_claims(&claims);
        let scopes = capability_scopes(&capabilities);
        let subject = claims.sub.clone();
        let identity = Identity {
            subject,
            issuer: claims.iss.clone(),
            name: claims.issued_by.clone(),
            email: None,
            preferred_username: None,
            picture_url: None,
            avatar_key: None,
            org: None,
            groups: Vec::new(),
            roles: Vec::new(),
            scopes,
            client_id: claims
                .client_id
                .clone()
                .or_else(|| claims.issued_by.clone()),
            jti: claims.jti.clone(),
            delegator: None,
            expires_at: Some(claims.exp),
            anonymous: false,
        };
        Ok((identity, claims))
    }
}

fn capabilities_from_claims(claims: &WhittleClaims) -> Vec<String> {
    if let Some(scope) = &claims.scope
        && !scope.trim().is_empty()
    {
        return scope.split_whitespace().map(str::to_string).collect();
    }
    claims
        .capabilities
        .as_ref()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[async_trait::async_trait]
impl crate::auth::TokenVerifier for WhittleVerifier {
    async fn verify(&self, token: &str) -> Result<Identity, crate::auth::AuthError> {
        self.verify_capability_token(token)
            .await
            .map(|(identity, _)| identity)
    }
}

/// Try the human OIDC verifier for ZITADEL tokens and the Whittle verifier for
/// capability tokens, routing by the unverified issuer claim.
pub struct LayeredVerifier {
    pub oidc: std::sync::Arc<dyn crate::auth::TokenVerifier>,
    pub whittle: Option<std::sync::Arc<WhittleVerifier>>,
}

impl LayeredVerifier {
    pub fn new(
        oidc: std::sync::Arc<dyn crate::auth::TokenVerifier>,
        whittle: Option<std::sync::Arc<WhittleVerifier>>,
    ) -> Self {
        Self { oidc, whittle }
    }
}

#[async_trait::async_trait]
impl crate::auth::TokenVerifier for LayeredVerifier {
    async fn verify(&self, token: &str) -> Result<Identity, crate::auth::AuthError> {
        if let Some(whittle) = &self.whittle
            && token_issuer(token).as_deref() == Some(whittle.issuer())
        {
            return whittle.verify(token).await;
        }
        self.oidc.verify(token).await
    }

    fn enriches_profile(&self) -> bool {
        self.oidc.enriches_profile()
    }

    async fn fetch_profile(
        &self,
        token: &str,
        subject: &str,
    ) -> Result<Option<crate::profile::ProfileClaims>, crate::auth::AuthError> {
        if let Some(whittle) = &self.whittle
            && token_issuer(token).as_deref() == Some(whittle.issuer())
        {
            return Ok(None);
        }
        self.oidc.fetch_profile(token, subject).await
    }
}

fn token_issuer(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value
        .get("iss")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

/// The capability schema Grit registers with Whittle.
///
/// Resource types form the hierarchy `org -> repo`; ref constraints are glob
/// patterns attached to ref-scoped actions. Actions have no implicit ordering.
pub fn grit_capability_schema() -> CapabilitySchema {
    CapabilitySchema {
        namespace: "grit".to_string(),
        resource_types: vec![
            ResourceTypeSchema {
                name: "org".to_string(),
                parent: None,
            },
            ResourceTypeSchema {
                name: "repo".to_string(),
                parent: Some("org".to_string()),
            },
        ],
        actions: crate::model::Action::ALL
            .iter()
            .map(|action| action.as_str().to_string())
            .collect(),
        constraints: vec![ConstraintSchema {
            name: "ref".to_string(),
            kind: "glob".to_string(),
        }],
    }
}
