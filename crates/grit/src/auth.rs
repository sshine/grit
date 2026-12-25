use std::collections::BTreeMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::Value;

use crate::model::{Delegator, Identity};
use crate::profile::ProfileClaims;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("malformed token: {0}")]
    Malformed(String),
    #[error("token validation failed: {0}")]
    Invalid(String),
    #[error("identity provider unavailable: {0}")]
    Unavailable(String),
}

#[async_trait]
pub trait TokenVerifier: Send + Sync {
    async fn verify(&self, token: &str) -> Result<Identity, AuthError>;

    /// Whether this verifier can fetch richer profile claims from the identity
    /// provider's UserInfo endpoint. Test and offline verifiers leave this
    /// false.
    fn enriches_profile(&self) -> bool {
        false
    }

    /// Fetch profile claims from the provider's UserInfo endpoint for a
    /// validated access token.
    async fn fetch_profile(
        &self,
        _token: &str,
        _subject: &str,
    ) -> Result<Option<ProfileClaims>, AuthError> {
        Ok(None)
    }
}

/// OIDC access-token verifier. The forge is a resource server: it validates
/// tokens issued by ZITADEL and never issues credentials of its own.
pub struct OidcVerifier {
    issuer: String,
    audience: String,
    jwks_url: Option<String>,
    http: reqwest::Client,
    cache: RwLock<Option<CachedJwks>>,
    resolved_jwks_url: RwLock<Option<String>>,
    resolved_userinfo_url: RwLock<Option<String>>,
    roles_claim: String,
    groups_claim: String,
}

struct CachedJwks {
    set: JwkSet,
    fetched_at: Instant,
}

impl OidcVerifier {
    pub fn new(
        issuer: String,
        audience: String,
        jwks_url: Option<String>,
        roles_claim: String,
        groups_claim: String,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            issuer,
            audience,
            jwks_url,
            http,
            cache: RwLock::new(None),
            resolved_jwks_url: RwLock::new(None),
            resolved_userinfo_url: RwLock::new(None),
            roles_claim,
            groups_claim,
        }
    }

    async fn jwks(&self, force_refresh: bool) -> Result<JwkSet, AuthError> {
        if !force_refresh {
            let guard = self
                .cache
                .read()
                .map_err(|_| AuthError::Unavailable("JWKS cache lock poisoned".to_string()))?;
            if let Some(cached) = guard.as_ref()
                && cached.fetched_at.elapsed() < Duration::from_secs(300)
            {
                return Ok(cached.set.clone());
            }
        }

        let url = self.resolve_jwks_url().await?;
        let response = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|error| AuthError::Unavailable(format!("fetch JWKS: {error}")))?;
        if !response.status().is_success() {
            return Err(AuthError::Unavailable(format!(
                "JWKS endpoint returned {}",
                response.status()
            )));
        }
        let set: JwkSet = response
            .json()
            .await
            .map_err(|error| AuthError::Unavailable(format!("decode JWKS: {error}")))?;
        let mut guard = self
            .cache
            .write()
            .map_err(|_| AuthError::Unavailable("JWKS cache lock poisoned".to_string()))?;
        *guard = Some(CachedJwks {
            set: set.clone(),
            fetched_at: Instant::now(),
        });
        Ok(set)
    }

    async fn resolve_jwks_url(&self) -> Result<String, AuthError> {
        if let Some(url) = &self.jwks_url {
            return Ok(url.clone());
        }
        if let Ok(guard) = self.resolved_jwks_url.read()
            && let Some(url) = guard.as_ref()
        {
            return Ok(url.clone());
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
            .map_err(|error| AuthError::Unavailable(format!("fetch OIDC discovery: {error}")))?;
        if !response.status().is_success() {
            return Err(AuthError::Unavailable(format!(
                "OIDC discovery returned {}",
                response.status()
            )));
        }
        #[derive(Deserialize)]
        struct Discovery {
            jwks_uri: String,
        }
        let discovery: Discovery = response
            .json()
            .await
            .map_err(|error| AuthError::Unavailable(format!("decode OIDC discovery: {error}")))?;
        if let Ok(mut guard) = self.resolved_jwks_url.write() {
            *guard = Some(discovery.jwks_uri.clone());
        }
        Ok(discovery.jwks_uri)
    }

    async fn resolve_userinfo_url(&self) -> Result<String, AuthError> {
        if let Ok(guard) = self.resolved_userinfo_url.read()
            && let Some(url) = guard.as_ref()
        {
            if url.is_empty() {
                return Err(AuthError::Unavailable(
                    "OIDC provider has no userinfo endpoint".to_string(),
                ));
            }
            return Ok(url.clone());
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
            .map_err(|error| AuthError::Unavailable(format!("fetch OIDC discovery: {error}")))?;
        if !response.status().is_success() {
            return Err(AuthError::Unavailable(format!(
                "OIDC discovery returned {}",
                response.status()
            )));
        }
        #[derive(Deserialize)]
        struct Discovery {
            #[serde(default)]
            userinfo_endpoint: Option<String>,
        }
        let discovery: Discovery = response
            .json()
            .await
            .map_err(|error| AuthError::Unavailable(format!("decode OIDC discovery: {error}")))?;
        let endpoint = discovery.userinfo_endpoint.unwrap_or_default();
        if let Ok(mut guard) = self.resolved_userinfo_url.write() {
            *guard = Some(endpoint.clone());
        }
        if endpoint.is_empty() {
            return Err(AuthError::Unavailable(
                "OIDC provider has no userinfo endpoint".to_string(),
            ));
        }
        Ok(endpoint)
    }

    fn decode_token(
        &self,
        token: &str,
        jwks: &JwkSet,
        header: &jsonwebtoken::Header,
    ) -> Result<Claims, AuthError> {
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
        .ok_or_else(|| AuthError::Invalid("no matching signing key".to_string()))?;
        let key = DecodingKey::from_jwk(jwk)
            .map_err(|error| AuthError::Invalid(format!("unusable signing key: {error}")))?;
        let mut validation = Validation::new(header.alg);
        validation.leeway = 60;
        validation.validate_nbf = true;
        validation.set_audience(std::slice::from_ref(&self.audience));
        validation.set_issuer(std::slice::from_ref(&self.issuer));
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        decode::<Claims>(token, &key, &validation)
            .map(|data| data.claims)
            .map_err(|error| AuthError::Invalid(error.to_string()))
    }
}

#[async_trait]
impl TokenVerifier for OidcVerifier {
    async fn verify(&self, token: &str) -> Result<Identity, AuthError> {
        let header =
            decode_header(token).map_err(|error| AuthError::Malformed(error.to_string()))?;
        if !allowed_algorithm(header.alg) {
            return Err(AuthError::Invalid(format!(
                "algorithm {:?} is not allowed",
                header.alg
            )));
        }
        if let Some(token_type) = &header.typ {
            let token_type = token_type.to_ascii_lowercase();
            if !matches!(token_type.as_str(), "jwt" | "at+jwt" | "application/at+jwt") {
                return Err(AuthError::Invalid(format!(
                    "unsupported token type `{token_type}`"
                )));
            }
        }

        let cached = {
            let guard = self
                .cache
                .read()
                .map_err(|_| AuthError::Unavailable("JWKS cache lock poisoned".to_string()))?;
            guard
                .as_ref()
                .filter(|cached| cached.fetched_at.elapsed() < Duration::from_secs(300))
                .map(|cached| cached.set.clone())
        };
        let claims = match cached {
            Some(set) => match self.decode_token(token, &set, &header) {
                Ok(claims) => claims,
                Err(_) => {
                    let set = self.jwks(true).await?;
                    self.decode_token(token, &set, &header)?
                }
            },
            None => {
                let set = self.jwks(false).await?;
                self.decode_token(token, &set, &header)?
            }
        };
        self.identity_from_claims(claims)
    }

    fn enriches_profile(&self) -> bool {
        true
    }

    async fn fetch_profile(
        &self,
        token: &str,
        subject: &str,
    ) -> Result<Option<ProfileClaims>, AuthError> {
        let url = match self.resolve_userinfo_url().await {
            Ok(url) => url,
            Err(_) => return Ok(None),
        };
        let response = self
            .http
            .get(&url)
            .bearer_auth(token)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|error| AuthError::Unavailable(format!("fetch userinfo: {error}")))?;
        if !response.status().is_success() {
            return Ok(None);
        }
        let value: Value = response
            .json()
            .await
            .map_err(|error| AuthError::Unavailable(format!("decode userinfo: {error}")))?;
        let Ok(info) = serde_json::from_value::<UserInfoResponse>(value) else {
            return Ok(None);
        };
        if let Some(returned_subject) = &info.sub
            && returned_subject != subject
        {
            return Ok(None);
        }
        let mut claims = ProfileClaims {
            name: info.name,
            given_name: info.given_name,
            family_name: info.family_name,
            preferred_username: info.preferred_username,
            nickname: info.nickname,
            email: info.email,
            picture: info.picture,
        };
        claims.fill_from_extra(&info.extra);
        Ok(Some(claims))
    }
}

impl OidcVerifier {
    fn identity_from_claims(&self, claims: Claims) -> Result<Identity, AuthError> {
        let mut scopes = claims.scope.unwrap_or_default().into_vec();
        let mut groups = claims.groups.as_ref().map(claim_values).unwrap_or_default();
        let mut roles = claims.roles.as_ref().map(claim_values).unwrap_or_default();
        if groups.is_empty()
            && let Some(value) = claims.extra.get(&self.groups_claim)
        {
            groups = claim_values(value);
        }
        if roles.is_empty()
            && let Some(value) = claims.extra.get(&self.roles_claim)
        {
            roles = claim_values(value);
        }
        // ZITADEL puts project roles in a claim and, for JWT access tokens, does
        // not include a standard OAuth `scope` claim. Role keys in the forge's
        // scope vocabulary are token capabilities just like scopes.
        for role in &roles {
            if role.contains(':') && !scopes.iter().any(|scope| scope == role) {
                scopes.push(role.clone());
            }
        }
        let org = claims.org.or_else(|| {
            ["org_id", "urn:zitadel:iam:user:resourceowner:id"]
                .into_iter()
                .find_map(|key| claims.extra.get(key).and_then(Value::as_str))
                .map(str::to_string)
        });
        let delegator = claims.act.as_ref().and_then(parse_delegator);
        let mut profile = ProfileClaims {
            name: claims.name.clone(),
            given_name: claims.given_name.clone(),
            family_name: claims.family_name.clone(),
            preferred_username: claims.preferred_username.clone(),
            nickname: claims.nickname.clone(),
            email: claims.email.clone(),
            picture: claims.picture.clone(),
        };
        profile.fill_from_extra(&claims.extra);
        Ok(Identity {
            subject: claims.sub,
            issuer: claims.iss,
            name: profile.display_name(),
            email: profile.email(),
            preferred_username: profile.username(),
            picture_url: profile.picture_url(),
            avatar_key: None,
            org,
            groups,
            roles,
            scopes,
            client_id: claims.client_id.or(claims.azp),
            jti: claims.jti,
            delegator,
            expires_at: Some(
                u64::try_from(claims.exp)
                    .map_err(|_| AuthError::Invalid("exp is not a unix timestamp".to_string()))?,
            ),
            anonymous: false,
        })
    }
}

fn allowed_algorithm(algorithm: Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

fn parse_delegator(value: &Value) -> Option<Delegator> {
    match value {
        Value::String(subject) => Some(Delegator {
            sub: subject.clone(),
            ..Delegator::default()
        }),
        Value::Object(map) => {
            let sub = map.get("sub")?.as_str()?.to_string();
            let org = map
                .get("org")
                .or_else(|| map.get("org_id"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let groups = map.get("groups").map(claim_values).unwrap_or_default();
            let roles = map.get("roles").map(claim_values).unwrap_or_default();
            Some(Delegator {
                sub,
                org,
                groups,
                roles,
            })
        }
        _ => None,
    }
}

fn claim_values(value: &Value) -> Vec<String> {
    match value {
        Value::String(single) => vec![single.clone()],
        Value::Array(items) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        Value::Object(map) => map.keys().cloned().collect(),
        _ => Vec::new(),
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StringOrList {
    One(String),
    Many(Vec<String>),
}

impl Default for StringOrList {
    fn default() -> Self {
        StringOrList::Many(Vec::new())
    }
}

impl StringOrList {
    fn into_vec(self) -> Vec<String> {
        match self {
            StringOrList::One(value) => value.split_whitespace().map(str::to_string).collect(),
            StringOrList::Many(values) => values,
        }
    }
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    iss: String,
    #[allow(dead_code)]
    exp: usize,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    given_name: Option<String>,
    #[serde(default)]
    family_name: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    nickname: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    picture: Option<String>,
    #[serde(default)]
    jti: Option<String>,
    #[serde(default)]
    scope: Option<StringOrList>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    org: Option<String>,
    #[serde(default)]
    groups: Option<Value>,
    #[serde(default)]
    roles: Option<Value>,
    #[serde(default)]
    act: Option<Value>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
struct UserInfoResponse {
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    given_name: Option<String>,
    #[serde(default)]
    family_name: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    nickname: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    picture: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use ed25519_dalek::pkcs8::EncodePrivateKey as _;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::json;

    fn test_verifier() -> OidcVerifier {
        OidcVerifier::new(
            "https://idp.example".to_string(),
            "grit".to_string(),
            None,
            "roles".to_string(),
            "groups".to_string(),
        )
    }

    fn test_token(claims: &Value) -> (String, JwkSet) {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let signing = SigningKey::from_bytes(&[9_u8; 32]);
        let der = signing
            .to_pkcs8_der()
            .expect("pkcs8 private key")
            .as_bytes()
            .to_vec();
        let encoding = EncodingKey::from_ed_der(&der);
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("test-key".to_string());
        let token = encode(&header, claims, &encoding).expect("encode test token");
        let x = URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes());
        let set: JwkSet = serde_json::from_value(json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "test-key",
                "alg": "EdDSA",
                "x": x
            }]
        }))
        .expect("test jwks");
        (token, set)
    }

    #[test]
    fn validates_token_claims_and_extracts_roles_and_delegation() {
        let verifier = test_verifier();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let claims = json!({
            "iss": "https://idp.example",
            "sub": "agent-7",
            "aud": "grit",
            "exp": now + 300,
            "jti": "jti-123",
            "scope": "repo:read repo:acme/widget:contents:write@refs/heads/feature/*",
            "client_id": "cli",
            "org": "acme-org",
            "roles": {"maintainer": "acme-org"},
            "groups": ["platform"],
            "act": {"sub": "alice", "roles": ["owner"], "groups": ["platform"]}
        });
        let (token, set) = test_token(&claims);
        let header = decode_header(&token).expect("header");
        let decoded = verifier
            .decode_token(&token, &set, &header)
            .expect("claims");
        let identity = verifier.identity_from_claims(decoded).expect("identity");
        assert_eq!(identity.subject, "agent-7");
        assert_eq!(identity.jti.as_deref(), Some("jti-123"));
        assert_eq!(identity.roles, vec!["maintainer"]);
        assert_eq!(identity.groups, vec!["platform"]);
        assert!(identity.scopes.iter().any(|scope| scope == "repo:read"));
        assert_eq!(
            identity.delegator.as_ref().map(|value| value.sub.as_str()),
            Some("alice")
        );
    }

    #[test]
    fn extracts_profile_claims_with_given_and_family_name_fallback() {
        let verifier = test_verifier();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let claims = json!({
            "iss": "https://idp.example",
            "sub": "398483154014308154",
            "aud": "grit",
            "exp": now + 300,
            "given_name": "Ada",
            "family_name": "Lovelace",
            "preferred_username": "ada@example.com",
            "email": "ada@example.com",
            "picture": "https://idp.example/avatar/ada.png"
        });
        let (token, set) = test_token(&claims);
        let header = decode_header(&token).expect("header");
        let decoded = verifier
            .decode_token(&token, &set, &header)
            .expect("claims");
        let identity = verifier.identity_from_claims(decoded).expect("identity");
        assert_eq!(identity.name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(
            identity.preferred_username.as_deref(),
            Some("ada@example.com")
        );
        assert_eq!(identity.email.as_deref(), Some("ada@example.com"));
        assert_eq!(
            identity.picture_url.as_deref(),
            Some("https://idp.example/avatar/ada.png")
        );
        assert_eq!(identity.commit_identity().name, "Ada Lovelace");
    }

    #[test]
    fn zitadel_role_claim_becomes_token_capability() {
        let verifier = OidcVerifier::new(
            "https://idp.example".to_string(),
            "grit".to_string(),
            None,
            "urn:zitadel:iam:org:project:roles".to_string(),
            "groups".to_string(),
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let claims = json!({
            "iss": "https://idp.example",
            "sub": "alice",
            "aud": "grit",
            "exp": now + 300,
            "urn:zitadel:iam:org:project:roles": {
                "repo:read": {"405366887581485012": "shine.town"}
            }
        });
        let (token, set) = test_token(&claims);
        let header = decode_header(&token).expect("header");
        let decoded = verifier
            .decode_token(&token, &set, &header)
            .expect("claims");
        let identity = verifier.identity_from_claims(decoded).expect("identity");
        assert!(identity.roles.iter().any(|role| role == "repo:read"));
        assert!(identity.scopes.iter().any(|scope| scope == "repo:read"));
    }

    #[test]
    fn rejects_wrong_audience() {
        let verifier = test_verifier();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let claims = json!({
            "iss": "https://idp.example",
            "sub": "alice",
            "aud": "another-service",
            "exp": now + 300
        });
        let (token, set) = test_token(&claims);
        let header = decode_header(&token).expect("header");
        assert!(verifier.decode_token(&token, &set, &header).is_err());
    }
}
