//! Minimal OIDC relying-party client for the Whittle browser UI.

use std::time::Duration;

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::util;

const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const CLOCK_LEEWAY_SECONDS: u64 = 60;

/// OIDC settings for browser login. The client secret is never rendered.
#[derive(Clone)]
pub struct OidcConfig {
    issuer: String,
    client_id: String,
    client_secret: String,
    redirect_url: String,
    groups_claim: String,
    allowed_groups: Vec<String>,
    http: reqwest::Client,
}

/// Authenticated human identity returned by the provider.
#[derive(Debug, Clone)]
pub struct OidcIdentity {
    pub subject: String,
    pub display_name: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("OIDC discovery failed: {0}")]
    Discovery(String),
    #[error("OIDC provider returned an invalid configuration: {0}")]
    Configuration(String),
    #[error("OIDC authorization request failed: {0}")]
    Authorization(String),
    #[error("OIDC code exchange failed: {0}")]
    TokenExchange(String),
    #[error("OIDC key set could not be fetched: {0}")]
    Jwks(String),
    #[error("ID token is invalid: {0}")]
    InvalidToken(String),
    #[error("ID token does not match this login")]
    NonceMismatch,
}

#[derive(Debug, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

impl OidcConfig {
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_url: impl Into<String>,
        groups_claim: impl Into<String>,
        allowed_groups: Vec<String>,
    ) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder().timeout(HTTP_TIMEOUT).build()?;
        Ok(Self {
            issuer: normalize_issuer(&issuer.into()),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            redirect_url: redirect_url.into(),
            groups_claim: groups_claim.into(),
            allowed_groups,
            http,
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn redirect_url(&self) -> &str {
        &self.redirect_url
    }

    pub fn public_origin(&self) -> String {
        Url::parse(&self.redirect_url)
            .ok()
            .and_then(|url| {
                let host = url.host_str()?;
                Some(match url.port() {
                    Some(port) => format!("{}://{}:{}", url.scheme(), host, port),
                    None => format!("{}://{}", url.scheme(), host),
                })
            })
            .unwrap_or_else(|| self.issuer.clone())
    }

    pub fn allowed_groups(&self) -> &[String] {
        &self.allowed_groups
    }

    pub fn allows_groups(&self, groups: &[String]) -> bool {
        self.allowed_groups.is_empty()
            || groups
                .iter()
                .any(|group| self.allowed_groups.iter().any(|allowed| allowed == group))
    }

    /// Fetch discovery and construct the provider authorization URL.
    pub async fn authorization_url(
        &self,
        state: &str,
        nonce: &str,
        code_challenge: &str,
    ) -> Result<String, OidcError> {
        let discovery = self.discover().await?;
        let mut url = Url::parse(&discovery.authorization_endpoint)
            .map_err(|error| OidcError::Configuration(error.to_string()))?;
        url.query_pairs_mut()
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_url)
            .append_pair("response_type", "code")
            .append_pair("scope", "openid profile email")
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", code_challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(url.to_string())
    }

    /// Exchange an authorization code and verify the returned ID token.
    pub async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        expected_nonce: &str,
    ) -> Result<OidcIdentity, OidcError> {
        let discovery = self.discover().await?;
        let response = self
            .http
            .post(&discovery.token_endpoint)
            .basic_auth(&self.client_id, Some(&self.client_secret))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect_url.as_str()),
                ("code_verifier", code_verifier),
            ])
            .send()
            .await
            .map_err(|error| OidcError::TokenExchange(error.to_string()))?;
        let status = response.status();
        let body: Value = response
            .json()
            .await
            .map_err(|error| OidcError::TokenExchange(error.to_string()))?;
        if !status.is_success() {
            let description = body
                .get("error_description")
                .and_then(Value::as_str)
                .or_else(|| body.get("error").and_then(Value::as_str))
                .unwrap_or("provider rejected the authorization code");
            return Err(OidcError::TokenExchange(description.to_string()));
        }
        let id_token = body
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or_else(|| OidcError::TokenExchange("response has no id_token".into()))?;
        self.verify_id_token(id_token, expected_nonce, &discovery)
            .await
    }

    async fn discover(&self) -> Result<Discovery, OidcError> {
        let url = format!("{}/.well-known/openid-configuration", self.issuer);
        let discovery: Discovery = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|error| OidcError::Discovery(error.to_string()))?
            .error_for_status()
            .map_err(|error| OidcError::Discovery(error.to_string()))?
            .json()
            .await
            .map_err(|error| OidcError::Discovery(error.to_string()))?;
        if normalize_issuer(&discovery.issuer) != self.issuer {
            return Err(OidcError::Configuration(format!(
                "discovery issuer `{}` does not match configured issuer `{}`",
                discovery.issuer, self.issuer
            )));
        }
        Ok(discovery)
    }

    async fn jwks(&self, jwks_uri: &str) -> Result<JwkSet, OidcError> {
        self.http
            .get(jwks_uri)
            .send()
            .await
            .map_err(|error| OidcError::Jwks(error.to_string()))?
            .error_for_status()
            .map_err(|error| OidcError::Jwks(error.to_string()))?
            .json::<JwkSet>()
            .await
            .map_err(|error| OidcError::Jwks(error.to_string()))
    }

    async fn verify_id_token(
        &self,
        id_token: &str,
        expected_nonce: &str,
        discovery: &Discovery,
    ) -> Result<OidcIdentity, OidcError> {
        let header =
            decode_header(id_token).map_err(|error| OidcError::InvalidToken(error.to_string()))?;
        if !matches!(
            header.alg,
            Algorithm::RS256
                | Algorithm::RS384
                | Algorithm::RS512
                | Algorithm::PS256
                | Algorithm::PS384
                | Algorithm::PS512
                | Algorithm::ES256
                | Algorithm::ES384
                | Algorithm::EdDSA
        ) {
            return Err(OidcError::InvalidToken(format!(
                "unsupported signing algorithm {:?}",
                header.alg
            )));
        }
        let jwks = self.jwks(&discovery.jwks_uri).await?;
        let jwk = match &header.kid {
            Some(kid) => jwks
                .keys
                .iter()
                .find(|key| key.common.key_id.as_deref() == Some(kid.as_str())),
            None if jwks.keys.len() == 1 => jwks.keys.first(),
            None => None,
        }
        .ok_or_else(|| OidcError::InvalidToken("signing key not found in JWKS".into()))?;
        let key = DecodingKey::from_jwk(jwk)
            .map_err(|error| OidcError::InvalidToken(error.to_string()))?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.set_audience(&[self.client_id.as_str()]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = CLOCK_LEEWAY_SECONDS;
        let claims = decode::<Value>(id_token, &key, &validation)
            .map_err(|error| OidcError::InvalidToken(error.to_string()))?
            .claims;

        let nonce = claims
            .get("nonce")
            .and_then(Value::as_str)
            .ok_or(OidcError::NonceMismatch)?;
        if !util::constant_time_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
            return Err(OidcError::NonceMismatch);
        }
        let subject = claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| OidcError::InvalidToken("ID token has no subject".into()))?
            .to_string();
        let email = claims
            .get("email")
            .and_then(Value::as_str)
            .map(str::to_string);
        let display_name = claims
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| claims.get("preferred_username").and_then(Value::as_str))
            .or(email.as_deref())
            .unwrap_or(&subject)
            .to_string();
        let groups = match claims.get(&self.groups_claim) {
            Some(Value::Array(values)) => values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            Some(Value::String(value)) => vec![value.clone()],
            _ => Vec::new(),
        };
        Ok(OidcIdentity {
            subject,
            display_name,
            email,
            groups,
        })
    }
}

fn normalize_issuer(value: &str) -> String {
    value.trim_end_matches('/').to_string()
}

/// Create a PKCE S256 code challenge from a verifier.
pub fn pkce_challenge(verifier: &str) -> String {
    use base64::Engine as _;
    use sha2::{Digest as _, Sha256};
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}
