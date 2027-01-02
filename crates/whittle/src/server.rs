//! Axum HTTP routes for Whittle.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{MatchedPath, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::core::{ExchangeRequest, IssueRequest, Whittle, WhittleError};
use crate::schema::Schema;
use crate::store::ServiceRecord;
use crate::util;

/// Shared HTTP application state.
#[derive(Clone)]
pub struct AppState {
    pub core: Arc<Whittle>,
    pub admin_token: Option<String>,
    pub ui: Option<Arc<crate::ui::UiConfig>>,
}

impl AppState {
    pub fn new(core: Whittle, admin_token: Option<String>) -> Self {
        Self {
            core: Arc::new(core),
            admin_token,
            ui: None,
        }
    }

    /// Enable the OIDC-protected browser interface.
    pub fn with_ui(mut self, ui: crate::ui::UiConfig) -> Self {
        self.ui = Some(Arc::new(ui));
        self
    }
}

/// Build the Whittle HTTP router.
pub fn build_router(state: AppState) -> Router {
    let middleware_state = state.clone();
    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route(
            "/.well-known/openid-configuration",
            get(openid_configuration),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(openid_configuration),
        )
        .route("/jwks", get(jwks))
        .route("/oauth/jwks", get(jwks))
        .route("/oauth/token", post(oauth_token))
        .route("/oauth/introspect", post(oauth_introspect))
        .route("/oauth/revoke", post(oauth_revoke))
        .route("/api/v1/services", post(admin_create_service))
        .route(
            "/api/v1/services/{name}",
            axum::routing::delete(admin_delete_service),
        )
        .route(
            "/api/v1/services/{name}/schema",
            get(get_schema).put(put_schema),
        )
        .route("/api/v1/issue", post(issue))
        .route("/api/v1/revocations", get(revocations).post(revoke_jti))
        .merge(crate::ui::routes(state.clone()))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            middleware_state,
            track_http_requests,
        ))
}

async fn track_http_requests(
    State(state): State<AppState>,
    request: Request,
    next: axum::middleware::Next,
) -> Response {
    let endpoint = request
        .extensions()
        .get::<MatchedPath>()
        .map(|path| path.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let response = next.run(request).await;
    state
        .core
        .metrics()
        .record_http_request(&endpoint, response.status().as_u16());
    response
}

struct ApiError {
    status: StatusCode,
    message: String,
    authenticate: Option<&'static str>,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            authenticate: None,
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
            authenticate: Some("Basic realm=\"whittle\""),
        }
    }

    fn internal(error: impl std::fmt::Display) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("internal error: {error}"),
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(json!({ "error": self.message }));
        let mut response = (self.status, body).into_response();
        if let Some(challenge) = self.authenticate {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(challenge),
            );
        }
        response
    }
}

struct OAuthError {
    status: StatusCode,
    code: &'static str,
    description: String,
    authenticate: Option<&'static str>,
}

impl OAuthError {
    fn new(status: StatusCode, code: &'static str, description: impl Into<String>) -> Self {
        Self {
            status,
            code,
            description: description.into(),
            authenticate: None,
        }
    }

    fn basic(mut self) -> Self {
        self.authenticate = Some("Basic realm=\"whittle\"");
        self
    }
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        let body = Json(json!({
            "error": self.code,
            "error_description": self.description,
        }));
        let mut response = (self.status, body).into_response();
        if let Some(challenge) = self.authenticate {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(challenge),
            );
        }
        response
    }
}

fn api_error_from_whittle(error: WhittleError) -> ApiError {
    match error {
        WhittleError::InvalidRequest(message)
        | WhittleError::InvalidSchema(message)
        | WhittleError::InvalidScope(message)
        | WhittleError::InvalidAudience(message) => ApiError::new(StatusCode::BAD_REQUEST, message),
        WhittleError::Unauthorized(message) => ApiError::unauthorized(message),
        WhittleError::Forbidden(message) => ApiError::new(StatusCode::FORBIDDEN, message),
        WhittleError::NotFound(message) => ApiError::new(StatusCode::NOT_FOUND, message),
        WhittleError::Conflict(message) => ApiError::new(StatusCode::CONFLICT, message),
        WhittleError::InvalidToken(message) => ApiError::new(StatusCode::UNAUTHORIZED, message),
        WhittleError::MaxDepth => {
            ApiError::new(StatusCode::BAD_REQUEST, "maximum token depth exceeded")
        }
        WhittleError::Crypto(message) => ApiError::internal(message),
        WhittleError::Storage(error) => ApiError::internal(error),
    }
}

fn oauth_error_from_whittle(error: WhittleError) -> OAuthError {
    match error {
        WhittleError::InvalidRequest(message) => {
            OAuthError::new(StatusCode::BAD_REQUEST, "invalid_request", message)
        }
        WhittleError::InvalidSchema(message) => {
            OAuthError::new(StatusCode::BAD_REQUEST, "invalid_request", message)
        }
        WhittleError::InvalidScope(message) => {
            OAuthError::new(StatusCode::BAD_REQUEST, "invalid_scope", message)
        }
        WhittleError::InvalidAudience(message) => {
            OAuthError::new(StatusCode::BAD_REQUEST, "invalid_target", message)
        }
        WhittleError::InvalidToken(message) => {
            OAuthError::new(StatusCode::BAD_REQUEST, "invalid_token", message)
        }
        WhittleError::MaxDepth => OAuthError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "maximum token depth exceeded",
        ),
        WhittleError::Unauthorized(message) => {
            OAuthError::new(StatusCode::UNAUTHORIZED, "invalid_client", message).basic()
        }
        WhittleError::Forbidden(message) => {
            OAuthError::new(StatusCode::FORBIDDEN, "access_denied", message)
        }
        WhittleError::NotFound(message) => {
            OAuthError::new(StatusCode::BAD_REQUEST, "invalid_request", message)
        }
        WhittleError::Conflict(message) => {
            OAuthError::new(StatusCode::BAD_REQUEST, "invalid_request", message)
        }
        WhittleError::Crypto(message) => {
            OAuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "server_error", message)
        }
        WhittleError::Storage(error) => OAuthError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            error.to_string(),
        ),
    }
}

enum ParsedAuth {
    Missing,
    Basic(Result<(String, String), ()>),
    Bearer(String),
    Other,
}

fn parse_auth(headers: &HeaderMap) -> ParsedAuth {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return ParsedAuth::Missing;
    };
    let Ok(text) = value.to_str() else {
        return ParsedAuth::Other;
    };
    let mut parts = text.splitn(2, ' ');
    let scheme = parts.next().unwrap_or_default();
    let rest = parts.next().unwrap_or_default().trim();
    if scheme.eq_ignore_ascii_case("basic") {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(rest)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|text| {
                text.split_once(':')
                    .map(|(id, secret)| (id.to_string(), secret.to_string()))
            });
        ParsedAuth::Basic(decoded.ok_or(()))
    } else if scheme.eq_ignore_ascii_case("bearer") && !rest.is_empty() {
        ParsedAuth::Bearer(rest.to_string())
    } else {
        ParsedAuth::Other
    }
}

fn optional_client_auth(
    core: &Whittle,
    headers: &HeaderMap,
    form_id: Option<&str>,
    form_secret: Option<&str>,
) -> Result<Option<ServiceRecord>, String> {
    match parse_auth(headers) {
        ParsedAuth::Basic(Ok((id, secret))) => core
            .authenticate_service(&id, &secret)
            .map(Some)
            .map_err(|_| "invalid client credentials".to_string()),
        ParsedAuth::Basic(Err(())) => Err("malformed Basic credentials".to_string()),
        ParsedAuth::Bearer(_) => {
            Err("Bearer authorization is not accepted for client authentication".to_string())
        }
        ParsedAuth::Other => Err("unsupported authorization scheme".to_string()),
        ParsedAuth::Missing => match (form_id, form_secret) {
            (None, None) => Ok(None),
            (Some(id), Some(secret)) if !id.is_empty() && !secret.is_empty() => core
                .authenticate_service(id, secret)
                .map(Some)
                .map_err(|_| "invalid client credentials".to_string()),
            _ => Err("invalid client credentials".to_string()),
        },
    }
}

fn require_service_basic(core: &Whittle, headers: &HeaderMap) -> Result<ServiceRecord, ApiError> {
    match parse_auth(headers) {
        ParsedAuth::Basic(Ok((id, secret))) => core
            .authenticate_service(&id, &secret)
            .map_err(|_| ApiError::unauthorized("invalid client credentials")),
        _ => Err(ApiError::unauthorized("client authentication required")),
    }
}

fn is_admin(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(expected) = &state.admin_token else {
        return false;
    };
    match parse_auth(headers) {
        ParsedAuth::Bearer(token) => util::constant_time_eq(token.as_bytes(), expected.as_bytes()),
        _ => false,
    }
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    if state.admin_token.is_none() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "admin API is disabled because no admin token is configured",
        ));
    }
    if is_admin(state, headers) {
        Ok(())
    } else {
        Err(ApiError {
            status: StatusCode::UNAUTHORIZED,
            message: "invalid admin token".into(),
            authenticate: Some("Bearer"),
        })
    }
}

fn parse_form(body: &[u8]) -> HashMap<String, String> {
    url::form_urlencoded::parse(body)
        .into_owned()
        .collect::<HashMap<_, _>>()
}

fn parse_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|error| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("invalid JSON body: {error}"),
        )
    })
}

async fn healthz() -> Response {
    Json(json!({ "status": "ok" })).into_response()
}

async fn metrics(State(state): State<AppState>) -> Response {
    let active = state
        .core
        .store()
        .count_active_tokens(util::unix_now())
        .unwrap_or(0);
    let body = state.core.metrics().render(active);
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

async fn openid_configuration(State(state): State<AppState>) -> Response {
    let issuer = state.core.issuer().to_string();
    let base = issuer.trim_end_matches('/');
    Json(json!({
        "issuer": issuer,
        "jwks_uri": format!("{base}/jwks"),
        "token_endpoint": format!("{base}/oauth/token"),
        "introspection_endpoint": format!("{base}/oauth/introspect"),
        "revocation_endpoint": format!("{base}/oauth/revoke"),
        "grant_types_supported": ["urn:ietf:params:oauth:grant-type:token-exchange"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "response_types_supported": [],
    }))
    .into_response()
}

async fn jwks(State(state): State<AppState>) -> Response {
    Json(state.core.keys().jwks()).into_response()
}

#[derive(Serialize)]
struct CreatedServiceResponse {
    name: String,
    namespace: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
}

async fn admin_create_service(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(error) = require_admin(&state, &headers) {
        return error.into_response();
    }
    #[derive(serde::Deserialize)]
    struct CreateServiceBody {
        name: String,
        #[serde(default)]
        namespace: Option<String>,
        #[serde(default)]
        client_secret: Option<String>,
    }
    let parsed: CreateServiceBody = match parse_json(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    match state.core.create_service(
        &parsed.name,
        parsed.namespace.as_deref(),
        parsed.client_secret.as_deref(),
    ) {
        Ok(created) => (
            StatusCode::CREATED,
            Json(CreatedServiceResponse {
                name: created.name,
                namespace: created.namespace,
                client_secret: created.client_secret,
            }),
        )
            .into_response(),
        Err(error) => api_error_from_whittle(error).into_response(),
    }
}

async fn admin_delete_service(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if let Err(error) = require_admin(&state, &headers) {
        return error.into_response();
    }
    match state.core.delete_service(&name) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => ApiError::new(StatusCode::NOT_FOUND, "service not found").into_response(),
        Err(error) => api_error_from_whittle(error).into_response(),
    }
}

async fn put_schema(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    let service = match require_service_basic(&state.core, &headers) {
        Ok(service) => service,
        Err(error) => return error.into_response(),
    };
    if service.name != name {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "service may only update its own schema",
        )
        .into_response();
    }
    let schema: Schema = match parse_json(&body) {
        Ok(schema) => schema,
        Err(error) => return error.into_response(),
    };
    match state.core.put_schema(&service, schema) {
        Ok(schema) => Json(schema).into_response(),
        Err(error) => api_error_from_whittle(error).into_response(),
    }
}

async fn get_schema(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if !is_admin(&state, &headers) {
        let service = match require_service_basic(&state.core, &headers) {
            Ok(service) => service,
            Err(error) => return error.into_response(),
        };
        if service.name != name {
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "service may only read its own schema",
            )
            .into_response();
        }
    }
    let Some(service) = (match state.core.store().find_service(&name) {
        Ok(service) => service,
        Err(error) => return ApiError::internal(error).into_response(),
    }) else {
        return ApiError::new(StatusCode::NOT_FOUND, "service not found").into_response();
    };
    match state.core.store().get_schema(&service.namespace) {
        Ok(Some(schema)) => Json(schema).into_response(),
        Ok(None) => ApiError::new(StatusCode::NOT_FOUND, "schema not registered").into_response(),
        Err(error) => ApiError::internal(error).into_response(),
    }
}

async fn issue(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let service = match require_service_basic(&state.core, &headers) {
        Ok(service) => service,
        Err(error) => return error.into_response(),
    };
    let request: IssueRequest = match parse_json(&body) {
        Ok(request) => request,
        Err(error) => return error.into_response(),
    };
    match state.core.issue_root(&service, request) {
        Ok(response) => Json(response).into_response(),
        Err(error) => api_error_from_whittle(error).into_response(),
    }
}

async fn revocations(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(error) = require_service_basic(&state.core, &headers) {
        return error.into_response();
    }
    let since = match query.get("since") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(value) => value,
            Err(_) => {
                return ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "since must be a Unix timestamp in seconds",
                )
                .into_response();
            }
        },
        None => 0,
    };
    match state.core.store().revocations_since(since) {
        Ok(revocations) => Json(revocations).into_response(),
        Err(error) => ApiError::internal(error).into_response(),
    }
}

async fn revoke_jti(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let service = match require_service_basic(&state.core, &headers) {
        Ok(service) => service,
        Err(error) => return error.into_response(),
    };
    #[derive(serde::Deserialize)]
    struct RevokeJtiBody {
        jti: String,
    }
    let parsed: RevokeJtiBody = match parse_json(&body) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    if parsed.jti.trim().is_empty() {
        return ApiError::new(StatusCode::BAD_REQUEST, "jti must not be empty").into_response();
    }
    match state.core.revoke_jti(&service, parsed.jti.trim()) {
        Ok(()) => StatusCode::OK.into_response(),
        Err(error) => api_error_from_whittle(error).into_response(),
    }
}

fn deny_exchange(state: &AppState, error: OAuthError) -> Response {
    state.core.metrics().record_exchange_denied();
    error.into_response()
}

async fn oauth_token(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let form = parse_form(&body);
    let client = match optional_client_auth(
        &state.core,
        &headers,
        form.get("client_id").map(String::as_str),
        form.get("client_secret").map(String::as_str),
    ) {
        Ok(client) => client,
        Err(message) => {
            return deny_exchange(
                &state,
                OAuthError::new(StatusCode::UNAUTHORIZED, "invalid_client", message).basic(),
            );
        }
    };

    let Some(grant_type) = form.get("grant_type") else {
        return deny_exchange(
            &state,
            OAuthError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "grant_type is required",
            ),
        );
    };
    if grant_type != "urn:ietf:params:oauth:grant-type:token-exchange" {
        return deny_exchange(
            &state,
            OAuthError::new(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "only urn:ietf:params:oauth:grant-type:token-exchange is supported",
            ),
        );
    }
    let Some(subject_token) = form.get("subject_token").filter(|value| !value.is_empty()) else {
        return deny_exchange(
            &state,
            OAuthError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "subject_token is required",
            ),
        );
    };
    if let Some(subject_token_type) = form.get("subject_token_type")
        && !matches!(
            subject_token_type.as_str(),
            "urn:ietf:params:oauth:token-type:access_token"
                | "urn:ietf:params:oauth:token-type:jwt"
                | "jwt"
        )
    {
        return deny_exchange(
            &state,
            OAuthError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "unsupported subject_token_type",
            ),
        );
    }
    if let Some(requested_token_type) = form.get("requested_token_type")
        && requested_token_type != "urn:ietf:params:oauth:token-type:access_token"
    {
        return deny_exchange(
            &state,
            OAuthError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "unsupported requested_token_type",
            ),
        );
    }
    let audience = match form.get("audience").or_else(|| form.get("resource")) {
        Some(raw) => {
            let values: Vec<String> = raw.split_whitespace().map(str::to_string).collect();
            if values.is_empty() {
                return deny_exchange(
                    &state,
                    OAuthError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_target",
                        "audience must not be empty",
                    ),
                );
            }
            Some(values)
        }
        None => None,
    };
    let ttl_seconds = match form.get("ttl_seconds") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(value) => Some(value),
            Err(_) => {
                return deny_exchange(
                    &state,
                    OAuthError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "ttl_seconds must be an integer",
                    ),
                );
            }
        },
        None => None,
    };
    let actor_token = match form.get("actor_token") {
        Some(raw) if raw.is_empty() => {
            return deny_exchange(
                &state,
                OAuthError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "actor_token must not be empty",
                ),
            );
        }
        Some(raw) => Some(raw.clone()),
        None => None,
    };
    let scope = form.get("scope").cloned().unwrap_or_default();
    let request = ExchangeRequest {
        subject_token: subject_token.clone(),
        scope,
        audience,
        actor_token,
        client,
        ttl_seconds,
    };
    match state.core.exchange_token(request) {
        Ok(response) => Json(response).into_response(),
        Err(error) => oauth_error_from_whittle(error).into_response(),
    }
}

async fn oauth_introspect(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let form = parse_form(&body);
    match optional_client_auth(
        &state.core,
        &headers,
        form.get("client_id").map(String::as_str),
        form.get("client_secret").map(String::as_str),
    ) {
        Ok(Some(_service)) => {}
        Ok(None) => {
            return OAuthError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client authentication is required",
            )
            .basic()
            .into_response();
        }
        Err(message) => {
            return OAuthError::new(StatusCode::UNAUTHORIZED, "invalid_client", message)
                .basic()
                .into_response();
        }
    }
    let Some(token) = form.get("token").filter(|value| !value.is_empty()) else {
        return OAuthError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "token is required",
        )
        .into_response();
    };
    Json(state.core.introspect(token)).into_response()
}

async fn oauth_revoke(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let form = parse_form(&body);
    let auth = parse_auth(&headers);
    let has_form_credentials = form.contains_key("client_id") || form.contains_key("client_secret");
    if matches!(auth, ParsedAuth::Basic(_)) || has_form_credentials {
        let client = match optional_client_auth(
            &state.core,
            &headers,
            form.get("client_id").map(String::as_str),
            form.get("client_secret").map(String::as_str),
        ) {
            Ok(Some(client)) => client,
            Ok(None) => {
                return OAuthError::new(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "client authentication is required",
                )
                .basic()
                .into_response();
            }
            Err(message) => {
                return OAuthError::new(StatusCode::UNAUTHORIZED, "invalid_client", message)
                    .basic()
                    .into_response();
            }
        };
        let Some(token) = form.get("token").filter(|value| !value.is_empty()) else {
            return OAuthError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "token is required",
            )
            .into_response();
        };
        return match state.core.revoke_with_service(&client, token) {
            Ok(()) => StatusCode::OK.into_response(),
            Err(WhittleError::Forbidden(message)) => {
                OAuthError::new(StatusCode::FORBIDDEN, "access_denied", message).into_response()
            }
            Err(error) => oauth_error_from_whittle(error).into_response(),
        };
    }
    if let ParsedAuth::Bearer(bearer) = auth {
        let target = form
            .get("token")
            .map(String::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or(&bearer);
        if target != bearer {
            return OAuthError::new(
                StatusCode::FORBIDDEN,
                "access_denied",
                "a bearer token may only revoke itself",
            )
            .into_response();
        }
        return match state.core.revoke_self(&bearer) {
            Ok(()) => StatusCode::OK.into_response(),
            Err(error) => {
                let mut oauth_error = oauth_error_from_whittle(error);
                if oauth_error.status == StatusCode::BAD_REQUEST {
                    oauth_error.status = StatusCode::UNAUTHORIZED;
                    oauth_error.authenticate = Some("Bearer");
                }
                oauth_error.into_response()
            }
        };
    }
    OAuthError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client authentication or a bearer token is required",
    )
    .basic()
    .into_response()
}
