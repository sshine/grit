//! Core Whittle token service: service registration, issuance, attenuation,
//! introspection and revocation independent of HTTP.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::capability::{Capability, DELEGATION_CAPABILITY, DELEGATION_NAMESPACE};
use crate::metrics::Metrics;
use crate::schema::{Schema, check_attenuation, delegation_schema};
use crate::store::{ServiceRecord, Store, StoreError, TokenRecord};
use crate::token::{Act, Audience, Claims, KeyPair, TokenError};
use crate::util;

pub const DEFAULT_TTL_SECONDS: u64 = 900;
pub const DEFAULT_MAX_TTL_SECONDS: u64 = 86_400;
pub const DEFAULT_MAX_DEPTH: u32 = 16;

/// Errors from core token operations.
#[derive(Debug, thiserror::Error)]
pub enum WhittleError {
    #[error("{0}")]
    InvalidRequest(String),
    #[error("{0}")]
    InvalidSchema(String),
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    InvalidToken(String),
    #[error("{0}")]
    InvalidScope(String),
    #[error("{0}")]
    InvalidAudience(String),
    #[error("maximum token depth exceeded")]
    MaxDepth,
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),
    #[error(transparent)]
    Storage(#[from] StoreError),
}

/// Request body for root capability issuance.
#[derive(Debug, Clone, Deserialize)]
pub struct IssueRequest {
    pub subject: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub audience: Option<Audience>,
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

/// Response body for root capability issuance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub jti: String,
    pub scope: String,
}

/// Newly created service returned by the admin API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreatedService {
    pub name: String,
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
}

/// Parameters for an RFC 8693 token exchange.
#[derive(Debug, Clone, Default)]
pub struct ExchangeRequest {
    pub subject_token: String,
    pub scope: String,
    pub audience: Option<Vec<String>>,
    pub actor_token: Option<String>,
    pub client: Option<ServiceRecord>,
    pub ttl_seconds: Option<u64>,
}

/// Response body for a successful token exchange.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExchangeResponse {
    pub access_token: String,
    pub issued_token_type: String,
    pub token_type: String,
    pub expires_in: u64,
    pub scope: String,
}

/// Details returned for an active introspected token.
#[derive(Debug, Clone, Serialize)]
struct IntrospectionDetails {
    active: bool,
    scope: String,
    sub: String,
    aud: Audience,
    iss: String,
    exp: u64,
    iat: u64,
    jti: String,
    capabilities: Vec<String>,
    parent_jti: Option<String>,
    root_jti: String,
    depth: u32,
    issued_by: String,
    trace_id: Option<String>,
    act: Option<Act>,
}

/// The core Whittle service, usable as a library or behind the HTTP router.
pub struct Whittle {
    store: Store,
    keys: KeyPair,
    issuer: String,
    max_ttl_seconds: u64,
    max_depth: u32,
    metrics: Metrics,
}

impl Whittle {
    pub fn new(
        store: Store,
        keys: KeyPair,
        issuer: String,
        max_ttl_seconds: u64,
        max_depth: u32,
    ) -> Self {
        Self {
            store,
            keys,
            issuer,
            max_ttl_seconds: max_ttl_seconds.max(1),
            max_depth,
            metrics: Metrics::new(),
        }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn keys(&self) -> &KeyPair {
        &self.keys
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn max_ttl_seconds(&self) -> u64 {
        self.max_ttl_seconds
    }

    pub fn max_depth(&self) -> u32 {
        self.max_depth
    }

    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    /// Authenticate a service using its name and client secret.
    pub fn authenticate_service(
        &self,
        name: &str,
        secret: &str,
    ) -> Result<ServiceRecord, WhittleError> {
        let service = self.store.find_service(name)?;
        match service {
            Some(service) if service.verify_secret(secret) => Ok(service),
            _ => {
                // Always perform a hash comparison to keep timing broadly even
                // for unknown service names.
                let _ = util::verify_secret_hash(&"0".repeat(64), secret);
                Err(WhittleError::Unauthorized(
                    "invalid client credentials".to_string(),
                ))
            }
        }
    }

    /// Validate a service name or namespace identifier.
    pub fn validate_identifier(kind: &str, value: &str) -> Result<(), WhittleError> {
        let valid = !value.is_empty()
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        if !valid {
            return Err(WhittleError::InvalidRequest(format!(
                "invalid {kind} `{value}`"
            )));
        }
        if value == DELEGATION_NAMESPACE {
            return Err(WhittleError::InvalidRequest(format!(
                "the `{DELEGATION_NAMESPACE}` namespace is reserved"
            )));
        }
        Ok(())
    }

    /// Create a service (admin operation). Returns a generated secret once
    /// when the caller did not supply one.
    pub fn create_service(
        &self,
        name: &str,
        namespace: Option<&str>,
        client_secret: Option<&str>,
    ) -> Result<CreatedService, WhittleError> {
        Self::validate_identifier("service name", name)?;
        let namespace = namespace.unwrap_or(name);
        Self::validate_identifier("namespace", namespace)?;
        if let Some(secret) = client_secret
            && secret.is_empty()
        {
            return Err(WhittleError::InvalidRequest(
                "client_secret must not be empty".into(),
            ));
        }
        let (secret, generated) = match client_secret {
            Some(secret) => (secret.to_string(), false),
            None => (
                util::generate_secret()
                    .map_err(|error| WhittleError::Crypto(format!("secret generation: {error}")))?,
                true,
            ),
        };
        let secret_hash = util::hash_secret(&secret);
        let record = self
            .store
            .create_service(name, namespace, &secret_hash)
            .map_err(|error| match error {
                StoreError::Conflict(message) => WhittleError::Conflict(message),
                other => WhittleError::Storage(other),
            })?;
        Ok(CreatedService {
            name: record.name,
            namespace: record.namespace,
            client_secret: generated.then_some(secret),
        })
    }

    /// Idempotently load a bootstrap service. Existing secrets are kept when
    /// the bootstrap entry omits `client_secret`; a new service requires one.
    pub fn upsert_bootstrap_service(
        &self,
        name: &str,
        namespace: Option<&str>,
        client_secret: Option<&str>,
    ) -> Result<ServiceRecord, WhittleError> {
        Self::validate_identifier("service name", name)?;
        let namespace = namespace.unwrap_or(name);
        Self::validate_identifier("namespace", namespace)?;
        let existing = self.store.find_service(name)?;
        let secret = match client_secret {
            Some(secret) if !secret.is_empty() => secret.to_string(),
            Some(_) => {
                return Err(WhittleError::InvalidRequest(format!(
                    "bootstrap client_secret for service `{name}` must not be empty"
                )));
            }
            None => match existing {
                Some(existing) => {
                    // Keep the existing hash by reusing the stored hash via a
                    // direct upsert path below.
                    return self
                        .store
                        .upsert_service(name, namespace, &existing.secret_hash)
                        .map_err(|error| match error {
                            StoreError::Conflict(message) => WhittleError::Conflict(message),
                            other => WhittleError::Storage(other),
                        });
                }
                None => {
                    return Err(WhittleError::InvalidRequest(format!(
                        "bootstrap service `{name}` requires a client_secret"
                    )));
                }
            },
        };
        let secret_hash = util::hash_secret(&secret);
        self.store
            .upsert_service(name, namespace, &secret_hash)
            .map_err(|error| match error {
                StoreError::Conflict(message) => WhittleError::Conflict(message),
                other => WhittleError::Storage(other),
            })
    }

    /// Delete a registered service and its schema.
    pub fn delete_service(&self, name: &str) -> Result<bool, WhittleError> {
        Ok(self.store.delete_service(name)?)
    }

    /// Register or update the schema for a service's namespace.
    pub fn put_schema(
        &self,
        service: &ServiceRecord,
        schema: Schema,
    ) -> Result<Schema, WhittleError> {
        if schema.namespace != service.namespace {
            return Err(WhittleError::InvalidSchema(format!(
                "schema namespace `{}` must match service namespace `{}`",
                schema.namespace, service.namespace
            )));
        }
        schema.validate().map_err(WhittleError::InvalidSchema)?;
        self.store.put_schema(&schema)?;
        Ok(schema)
    }

    fn schema_for_namespace(&self, namespace: &str) -> Result<Option<Schema>, WhittleError> {
        if namespace == DELEGATION_NAMESPACE {
            return Ok(Some(delegation_schema()));
        }
        Ok(self.store.get_schema(namespace)?)
    }

    fn resolve_ttl(&self, requested: Option<u64>) -> Result<u64, WhittleError> {
        let requested = requested.unwrap_or(DEFAULT_TTL_SECONDS);
        if requested == 0 {
            return Err(WhittleError::InvalidRequest(
                "ttl_seconds must be positive".into(),
            ));
        }
        Ok(requested.min(self.max_ttl_seconds))
    }

    fn canonical_capabilities(raw: &[String]) -> Result<Vec<Capability>, WhittleError> {
        let mut capabilities = Vec::with_capacity(raw.len());
        let mut seen = HashSet::new();
        for item in raw {
            let capability = Capability::parse(item)
                .map_err(|error| WhittleError::InvalidScope(error.to_string()))?;
            let canonical = capability.to_string();
            if seen.insert(canonical) {
                capabilities.push(capability);
            }
        }
        Ok(capabilities)
    }

    /// Issue a root capability token on behalf of an authenticated service.
    pub fn issue_root(
        &self,
        service: &ServiceRecord,
        request: IssueRequest,
    ) -> Result<IssueResponse, WhittleError> {
        if request.subject.trim().is_empty() {
            return Err(WhittleError::InvalidRequest(
                "subject must not be empty".into(),
            ));
        }
        let audience = request
            .audience
            .ok_or_else(|| WhittleError::InvalidRequest("audience is required".into()))?;
        let audience_values: Vec<String> = audience
            .0
            .into_iter()
            .filter(|value| !value.is_empty())
            .collect();
        if audience_values.is_empty() {
            return Err(WhittleError::InvalidRequest(
                "audience must contain at least one value".into(),
            ));
        }
        if request.capabilities.is_empty() {
            return Err(WhittleError::InvalidScope(
                "capabilities must not be empty".into(),
            ));
        }
        let parsed = Self::canonical_capabilities(&request.capabilities)?;
        let service_schema = self.store.get_schema(&service.namespace)?;
        for capability in &parsed {
            if capability.is_delegation_namespace() {
                if capability.to_string() != DELEGATION_CAPABILITY {
                    return Err(WhittleError::InvalidScope(format!(
                        "only `{DELEGATION_CAPABILITY}` is allowed in the `delegation` namespace"
                    )));
                }
                continue;
            }
            if capability.namespace != service.namespace {
                return Err(WhittleError::InvalidScope(format!(
                    "service `{}` may only issue capabilities in namespace `{}`",
                    service.name, service.namespace
                )));
            }
            let schema = service_schema.as_ref().ok_or_else(|| {
                WhittleError::InvalidScope(format!(
                    "service `{}` has no registered schema for namespace `{}`",
                    service.name, service.namespace
                ))
            })?;
            schema
                .validate_capability(capability)
                .map_err(WhittleError::InvalidScope)?;
        }

        let ttl = self.resolve_ttl(request.ttl_seconds)?;
        let now = util::unix_now();
        let exp = now.saturating_add(ttl);
        let jti = Uuid::new_v4().to_string();
        let scope = parsed
            .iter()
            .map(|capability| capability.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        let capabilities = parsed
            .iter()
            .map(|capability| capability.to_string())
            .collect::<Vec<_>>();
        let act = match request.actor {
            Some(actor) if actor.trim().is_empty() => {
                return Err(WhittleError::InvalidRequest(
                    "actor must not be empty when present".into(),
                ));
            }
            Some(actor) => Some(Act {
                sub: actor,
                jti: None,
            }),
            None => None,
        };
        let claims = Claims {
            iss: self.issuer.clone(),
            sub: request.subject,
            aud: Audience::new(audience_values),
            iat: now,
            exp,
            jti: jti.clone(),
            scope: scope.clone(),
            capabilities,
            parent_jti: None,
            root_jti: jti.clone(),
            depth: 0,
            issued_by: service.name.clone(),
            trace_id: request.trace_id,
            act,
        };
        let access_token = self
            .keys
            .sign(&claims)
            .map_err(|error| WhittleError::Crypto(error.to_string()))?;
        self.store
            .insert_token(&TokenRecord::from_claims(&claims))?;
        self.metrics.record_issued();
        Ok(IssueResponse {
            access_token,
            token_type: "Bearer".to_string(),
            expires_in: exp.saturating_sub(now),
            jti,
            scope,
        })
    }

    fn verify_decode(
        &self,
        token: &str,
        label: &str,
    ) -> Result<(Claims, Vec<Capability>), WhittleError> {
        let claims = self
            .keys
            .verify(token, &self.issuer)
            .map_err(|error| match error {
                TokenError::Expired => WhittleError::InvalidToken(format!("{label} has expired")),
                other => WhittleError::InvalidToken(format!("{label} is invalid: {other}")),
            })?;
        let capabilities = claims
            .parsed_capabilities()
            .map_err(|error| WhittleError::InvalidToken(format!("{label} is invalid: {error}")))?;
        Ok((claims, capabilities))
    }

    fn verify_active_token(
        &self,
        token: &str,
        label: &str,
    ) -> Result<(Claims, Vec<Capability>, TokenRecord), WhittleError> {
        let (claims, capabilities) = self.verify_decode(token, label)?;
        let record = self
            .store
            .find_token(&claims.jti)?
            .ok_or_else(|| WhittleError::InvalidToken(format!("{label} is unknown")))?;
        if record.is_revoked() {
            return Err(WhittleError::InvalidToken(format!(
                "{label} has been revoked"
            )));
        }
        let now = util::unix_now();
        if claims.exp <= now || record.expires_at <= now {
            return Err(WhittleError::InvalidToken(format!("{label} has expired")));
        }
        Ok((claims, capabilities, record))
    }

    /// Exchange a subject token for an attenuated child token (RFC 8693).
    pub fn exchange_token(
        &self,
        request: ExchangeRequest,
    ) -> Result<ExchangeResponse, WhittleError> {
        match self.exchange_token_inner(request) {
            Ok(response) => {
                self.metrics.record_exchange();
                Ok(response)
            }
            Err(error) => {
                self.metrics.record_exchange_denied();
                Err(error)
            }
        }
    }

    fn exchange_token_inner(
        &self,
        request: ExchangeRequest,
    ) -> Result<ExchangeResponse, WhittleError> {
        let requested_raw: Vec<String> = request
            .scope
            .split_whitespace()
            .map(str::to_string)
            .collect();
        if requested_raw.is_empty() {
            return Err(WhittleError::InvalidScope(
                "scope must contain at least one capability".into(),
            ));
        }
        let requested = Self::canonical_capabilities(&requested_raw)?;

        let (parent_claims, parent_capabilities, _parent_record) =
            self.verify_active_token(&request.subject_token, "subject token")?;
        if !parent_capabilities
            .iter()
            .any(|capability| capability.is_delegation())
        {
            return Err(WhittleError::InvalidScope(format!(
                "subject token lacks `{DELEGATION_CAPABILITY}`"
            )));
        }
        if parent_claims.depth >= self.max_depth {
            return Err(WhittleError::MaxDepth);
        }

        for capability in &requested {
            let schema = self
                .schema_for_namespace(&capability.namespace)?
                .ok_or_else(|| {
                    WhittleError::InvalidScope(format!(
                        "no schema registered for namespace `{}`",
                        capability.namespace
                    ))
                })?;
            schema.validate_capability(capability).map_err(|error| {
                WhittleError::InvalidScope(format!(
                    "requested capability `{capability}` is invalid: {error}"
                ))
            })?;
            let mut contained = false;
            let mut reason = String::new();
            for parent in &parent_capabilities {
                if parent.namespace != capability.namespace {
                    continue;
                }
                match check_attenuation(capability, parent, &schema) {
                    Ok(()) => {
                        contained = true;
                        break;
                    }
                    Err(error) => reason = error,
                }
            }
            if !contained {
                return Err(WhittleError::InvalidScope(format!(
                    "requested capability `{capability}` is not contained in any parent capability: {reason}"
                )));
            }
        }

        let child_audience = match request.audience {
            Some(values) => {
                let values: Vec<String> = values
                    .into_iter()
                    .filter(|value| !value.is_empty())
                    .collect();
                if values.is_empty() {
                    return Err(WhittleError::InvalidAudience(
                        "audience must contain at least one value".into(),
                    ));
                }
                let audience = Audience::new(values);
                if !audience.is_subset_of(&parent_claims.aud) {
                    return Err(WhittleError::InvalidAudience(format!(
                        "requested audience `{}` is not a subset of parent audience `{}`",
                        audience.0.join(" "),
                        parent_claims.aud.0.join(" ")
                    )));
                }
                audience
            }
            None => parent_claims.aud.clone(),
        };

        let ttl = self.resolve_ttl(request.ttl_seconds)?;
        let now = util::unix_now();
        let requested_exp = now.saturating_add(ttl);
        let exp = requested_exp.min(parent_claims.exp);
        if exp <= now {
            return Err(WhittleError::InvalidToken(
                "subject token has expired".into(),
            ));
        }

        let act = if let Some(actor_token) = &request.actor_token {
            let (actor_claims, _actor_caps, _actor_record) =
                self.verify_active_token(actor_token, "actor token")?;
            Some(Act {
                sub: actor_claims.sub,
                jti: Some(actor_claims.jti),
            })
        } else {
            parent_claims.act.clone()
        };

        let scope = requested
            .iter()
            .map(|capability| capability.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        let capabilities = requested
            .iter()
            .map(|capability| capability.to_string())
            .collect::<Vec<_>>();
        let jti = Uuid::new_v4().to_string();
        let claims = Claims {
            iss: self.issuer.clone(),
            sub: parent_claims.sub.clone(),
            aud: child_audience,
            iat: now,
            exp,
            jti: jti.clone(),
            scope: scope.clone(),
            capabilities,
            parent_jti: Some(parent_claims.jti.clone()),
            root_jti: parent_claims.root_jti.clone(),
            depth: parent_claims.depth + 1,
            issued_by: request
                .client
                .as_ref()
                .map(|service| service.name.clone())
                .unwrap_or_else(|| parent_claims.issued_by.clone()),
            trace_id: parent_claims.trace_id.clone(),
            act,
        };
        let access_token = self
            .keys
            .sign(&claims)
            .map_err(|error| WhittleError::Crypto(error.to_string()))?;
        self.store
            .insert_token(&TokenRecord::from_claims(&claims))?;
        Ok(ExchangeResponse {
            access_token,
            issued_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: exp.saturating_sub(now),
            scope,
        })
    }

    /// Introspect a token. Always returns a JSON object with `active`.
    pub fn introspect(&self, token: &str) -> serde_json::Value {
        match self.verify_active_token(token, "token") {
            Ok((claims, _capabilities, _record)) => {
                self.metrics.record_introspection(true);
                let details = IntrospectionDetails {
                    active: true,
                    scope: claims.scope,
                    sub: claims.sub,
                    aud: claims.aud,
                    iss: claims.iss,
                    exp: claims.exp,
                    iat: claims.iat,
                    jti: claims.jti,
                    capabilities: claims.capabilities,
                    parent_jti: claims.parent_jti,
                    root_jti: claims.root_jti,
                    depth: claims.depth,
                    issued_by: claims.issued_by,
                    trace_id: claims.trace_id,
                    act: claims.act,
                };
                serde_json::to_value(details)
                    .unwrap_or_else(|_| serde_json::json!({"active": false}))
            }
            Err(_) => {
                self.metrics.record_introspection(false);
                serde_json::json!({"active": false})
            }
        }
    }

    /// Revoke a token as an authenticated service. A service may revoke
    /// tokens it issued or tokens carrying a capability in its namespace.
    pub fn revoke_with_service(
        &self,
        service: &ServiceRecord,
        token: &str,
    ) -> Result<(), WhittleError> {
        // Unverifiable or unknown tokens still receive a successful response
        // per RFC 7009.
        let Ok((claims, _capabilities)) = self.verify_decode(token, "token") else {
            return Ok(());
        };
        let Some(record) = self.store.find_token(&claims.jti)? else {
            return Ok(());
        };
        let owns_namespace = record.capabilities.iter().any(|raw| {
            Capability::parse(raw)
                .map(|capability| capability.namespace == service.namespace)
                .unwrap_or(false)
        });
        if record.issued_by != service.name && !owns_namespace {
            return Err(WhittleError::Forbidden(format!(
                "service `{}` may only revoke tokens it issued or tokens in namespace `{}`",
                service.name, service.namespace
            )));
        }
        let revoked = self.store.revoke_cascade(&claims.jti, util::unix_now())?;
        self.metrics.record_revocations(revoked as u64);
        Ok(())
    }

    pub fn revoke_jti(&self, service: &ServiceRecord, jti: &str) -> Result<(), WhittleError> {
        let Some(record) = self.store.find_token(jti)? else {
            return Ok(());
        };
        let owns_namespace = record.capabilities.iter().any(|raw| {
            Capability::parse(raw)
                .map(|capability| capability.namespace == service.namespace)
                .unwrap_or(false)
        });
        if record.issued_by != service.name && !owns_namespace {
            return Err(WhittleError::Forbidden(format!(
                "service `{}` may only revoke tokens it issued or tokens in namespace `{}`",
                service.name, service.namespace
            )));
        }
        let revoked = self.store.revoke_cascade(jti, util::unix_now())?;
        self.metrics.record_revocations(revoked as u64);
        Ok(())
    }

    /// Revoke a token using the token itself as bearer authorization.
    pub fn revoke_self(&self, token: &str) -> Result<(), WhittleError> {
        let (claims, _capabilities) = self.verify_decode(token, "bearer token")?;
        let Some(_record) = self.store.find_token(&claims.jti)? else {
            return Ok(());
        };
        let revoked = self.store.revoke_cascade(&claims.jti, util::unix_now())?;
        self.metrics.record_revocations(revoked as u64);
        Ok(())
    }

    /// Verify the signature/claims of an access token and parse its
    /// capabilities without consulting revocation state.
    pub fn verify_access_token(
        &self,
        token: &str,
    ) -> Result<(Claims, Vec<Capability>), WhittleError> {
        self.verify_decode(token, "token")
    }
}
