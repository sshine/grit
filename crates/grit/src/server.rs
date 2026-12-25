use std::borrow::Cow;
use std::sync::Arc;

use aide::OperationOutput;
use aide::axum::ApiRouter;
use aide::axum::routing::{delete_with, get_with, put_with};
use aide::openapi::{Info, OpenApi, SecurityScheme, Tag};
use aide::transform::TransformOperation;
use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::auth::{AuthError, TokenVerifier};
use crate::config_files::RootConfigFile;
use crate::enroute::{BackendError, GitBackend, RefsView, TreeView};
use crate::gitops::GitOps;
use crate::hook_sig::{self, HookVerifyingKey};
use crate::model::{
    Action, AuditEvent, BindingRecord, Identity, OrgRecord, RepoRecord, VisibilityPreset,
};
use crate::policy::Policy;
use crate::proto::enroute::common::v1alpha1::RepoKey;
use crate::proto::enroute::hook::v1alpha1 as hook;
use crate::store::{Store, StoreError};
use crate::webauth::WebAuth;

pub const SESSION_COOKIE: &str = "grit_session";
const HOOK_PATH: &str = "/api/enroute/hooks";
const GIT_CHALLENGE: &str = "Basic realm=\"grit\"";
const GIT_HELP: &str =
    "Authenticate with ZITADEL: run `grit login`, then configure `grit git-credential`.\n";

#[derive(Clone, Debug)]
pub struct OidcPublicConfig {
    pub issuer: String,
    pub client_id: String,
    pub audience: String,
}

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
    pub verifier: Arc<dyn TokenVerifier>,
    pub backend: Arc<dyn GitBackend>,
    pub gitops: Arc<GitOps>,
    pub hook_keys: Arc<Vec<HookVerifyingKey>>,
    pub hook_authority: String,
    pub hook_path: String,
    pub public_url: String,
    pub oidc_issuer: String,
    pub oidc_client_id: String,
    pub oidc_audience: String,
    pub web_auth: Arc<WebAuth>,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<Store>,
        verifier: Arc<dyn TokenVerifier>,
        backend: Arc<dyn GitBackend>,
        hook_keys: Vec<HookVerifyingKey>,
        hook_endpoint_url: &str,
        public_url: String,
        oidc: OidcPublicConfig,
        defaults: RootConfigFile,
    ) -> Result<Self, String> {
        let (hook_authority, hook_path) =
            hook_sig::authority_and_path(hook_endpoint_url).map_err(|error| error.to_string())?;
        let web_auth = Arc::new(WebAuth::new(
            oidc.issuer.clone(),
            oidc.client_id.clone(),
            oidc.audience.clone(),
        ));
        let gitops = Arc::new(GitOps::new(store.clone(), backend.clone(), defaults));
        Ok(Self {
            store,
            verifier,
            backend,
            gitops,
            hook_keys: Arc::new(hook_keys),
            hook_authority,
            hook_path,
            public_url,
            oidc_issuer: oidc.issuer,
            oidc_client_id: oidc.client_id,
            oidc_audience: oidc.audience,
            web_auth,
        })
    }

    pub fn router(self) -> Router {
        let mut api = ApiDoc::openapi();
        let app = ApiRouter::new()
            .api_route("/healthz", get_with(healthz, doc_healthz))
            .api_route("/api/v1/openapi.json", get_with(openapi_json, doc_openapi))
            .api_route("/api/v1/me", get_with(me, doc_me))
            .api_route("/api/v1/orgs", get_with(list_orgs, doc_list_orgs))
            .api_route(
                "/api/v1/orgs/{org}",
                aide::axum::routing::patch_with(rename_org, doc_rename_org),
            )
            .api_route(
                "/api/v1/orgs/{org}/bindings",
                get_with(list_org_bindings, doc_list_org_bindings)
                    .post_with(add_org_binding, doc_add_org_binding),
            )
            .api_route(
                "/api/v1/orgs/{org}/bindings/{id}",
                delete_with(delete_org_binding, doc_delete_org_binding),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos",
                get_with(list_repos, doc_list_repos).post_with(create_repo, doc_create_repo),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}",
                get_with(get_repo, doc_get_repo)
                    .patch_with(patch_repo, doc_patch_repo)
                    .delete_with(delete_repo, doc_delete_repo),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/visibility",
                put_with(set_visibility, doc_set_visibility),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/bindings",
                get_with(list_repo_bindings, doc_list_repo_bindings)
                    .post_with(add_repo_binding, doc_add_repo_binding),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/bindings/{id}",
                delete_with(delete_repo_binding, doc_delete_repo_binding),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/refs",
                get_with(list_refs, doc_list_refs),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/commits",
                get_with(list_commits, doc_list_commits),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/tree",
                get_with(list_tree, doc_list_tree),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/blob",
                get_with(get_blob, doc_get_blob),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/diff",
                get_with(get_diff, doc_get_diff),
            )
            .route(HOOK_PATH, axum::routing::post(enroute_hook))
            .route("/", axum::routing::get(crate::html::landing))
            .route("/login", axum::routing::get(crate::html::login))
            .route(
                "/auth/callback",
                axum::routing::get(crate::html::auth_callback),
            )
            .route("/logout", axum::routing::get(crate::html::logout))
            .route(
                "/r/{org}/{repo}",
                axum::routing::get(crate::html::repo_page),
            );
        let router = app.finish_api_with(&mut api, |api| {
            api.security_scheme(
                "bearerAuth",
                SecurityScheme::Http {
                    scheme: "bearer".to_string(),
                    bearer_format: Some("JWT".to_string()),
                    description: Some(
                        "OIDC access token issued by ZITADEL. API clients send \
                         `Authorization: Bearer <token>`; Git clients send the same token \
                         as the Basic auth password."
                            .to_string(),
                    ),
                    extensions: Default::default(),
                },
            )
        });
        let spec = Arc::new(api);
        router.layer(Extension(spec)).with_state(self)
    }
}

/// OpenAPI metadata for the public grit API.
pub struct ApiDoc;

impl ApiDoc {
    pub fn openapi() -> OpenApi {
        OpenApi {
            openapi: Cow::Borrowed("3.1.0"),
            info: Info {
                title: "grit".to_string(),
                summary: Some("OIDC-first Git forge API".to_string()),
                description: Some(
                    "Organisation, repository, binding and content API for grit. \
                     Authentication uses OIDC access tokens validated against ZITADEL; \
                     public reads may be anonymous. Internal Enroute hooks and HTML routes \
                     are not part of this document."
                        .to_string(),
                ),
                version: env!("CARGO_PKG_VERSION").to_string(),
                ..Info::default()
            },
            tags: vec![
                Tag {
                    name: "health".to_string(),
                    description: Some("Service liveness.".to_string()),
                    ..Tag::default()
                },
                Tag {
                    name: "identity".to_string(),
                    description: Some("Validated caller identity.".to_string()),
                    ..Tag::default()
                },
                Tag {
                    name: "orgs".to_string(),
                    description: Some("Readable organisations.".to_string()),
                    ..Tag::default()
                },
                Tag {
                    name: "repositories".to_string(),
                    description: Some("Repository registry and visibility.".to_string()),
                    ..Tag::default()
                },
                Tag {
                    name: "bindings".to_string(),
                    description: Some("Organisation and repository RBAC bindings.".to_string()),
                    ..Tag::default()
                },
                Tag {
                    name: "contents".to_string(),
                    description: Some("Refs, commits, trees, blobs and diffs.".to_string()),
                    ..Tag::default()
                },
                Tag {
                    name: "meta".to_string(),
                    description: Some("API documentation.".to_string()),
                    ..Tag::default()
                },
            ],
            ..OpenApi::default()
        }
    }
}

#[derive(Debug)]
pub enum AccessError {
    Denied(String),
    Internal(String),
}

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    pub www_authenticate: Option<&'static str>,
}

impl ApiError {
    fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
            www_authenticate: Some("Bearer"),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
            www_authenticate: None,
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
            www_authenticate: None,
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
            www_authenticate: None,
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
            www_authenticate: None,
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
            www_authenticate: None,
        }
    }

    fn bad_gateway(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            message: message.into(),
            www_authenticate: None,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let Some(challenge) = self.www_authenticate
            && let Ok(value) = HeaderValue::from_str(challenge)
        {
            headers.insert(header::WWW_AUTHENTICATE, value);
        }
        let body = Json(ErrorResponse {
            error: self.message,
        });
        (self.status, headers, body).into_response()
    }
}

impl OperationOutput for ApiError {
    type Inner = ErrorResponse;
}

/// Error envelope returned by JSON API errors.
#[derive(Debug, Serialize, JsonSchema)]
pub struct ErrorResponse {
    /// Human-readable error message.
    pub error: String,
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Conflict(message) => ApiError::conflict(message),
            StoreError::NotFound(message) => ApiError::not_found(message),
            StoreError::Invalid(message) => ApiError::bad_request(message),
            StoreError::Db(error) => ApiError::internal(error.to_string()),
        }
    }
}

pub fn extract_token(headers: &HeaderMap) -> Result<Option<String>, String> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .map_err(|_| "invalid authorization header".to_string())?;
    let (scheme, credentials) = value
        .split_once(' ')
        .ok_or_else(|| "invalid authorization header".to_string())?;
    let credentials = credentials.trim();
    if scheme.eq_ignore_ascii_case("bearer") {
        if credentials.is_empty() {
            return Err("empty bearer token".to_string());
        }
        return Ok(Some(credentials.to_string()));
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(credentials)
            .map_err(|_| "invalid basic credentials".to_string())?;
        let decoded =
            String::from_utf8(decoded).map_err(|_| "invalid basic credentials".to_string())?;
        let (_, password) = decoded
            .split_once(':')
            .ok_or_else(|| "invalid basic credentials".to_string())?;
        if password.is_empty() {
            return Err("empty basic token".to_string());
        }
        return Ok(Some(password.to_string()));
    }
    Err(format!("unsupported authorization scheme `{scheme}`"))
}

pub async fn authenticate_optional(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Identity, ApiError> {
    match extract_token(headers) {
        Ok(Some(token)) => state
            .verifier
            .verify(&token)
            .await
            .map_err(|error| ApiError::unauthorized(auth_error_message(&error))),
        Ok(None) => Ok(Identity::anonymous()),
        Err(message) => Err(ApiError::unauthorized(message)),
    }
}

pub async fn authenticate_required(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Identity, ApiError> {
    match extract_token(headers) {
        Ok(Some(token)) => state
            .verifier
            .verify(&token)
            .await
            .map_err(|error| ApiError::unauthorized(auth_error_message(&error))),
        Ok(None) => Err(ApiError::unauthorized("missing bearer token")),
        Err(message) => Err(ApiError::unauthorized(message)),
    }
}

pub async fn authenticate_html(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Identity, ApiError> {
    match extract_token(headers) {
        Ok(Some(token)) => state
            .verifier
            .verify(&token)
            .await
            .map_err(|error| ApiError::unauthorized(auth_error_message(&error))),
        Ok(None) => match session_token(headers) {
            Some(token) => match state.verifier.verify(&token).await {
                Ok(identity) => Ok(identity),
                Err(_) => Ok(Identity::anonymous()),
            },
            None => Ok(Identity::anonymous()),
        },
        Err(message) => Err(ApiError::unauthorized(message)),
    }
}

pub fn session_token(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for pair in text.split(';') {
            let Some((name, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if name == SESSION_COOKIE && !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn auth_error_message(error: &AuthError) -> String {
    match error {
        AuthError::Malformed(message) | AuthError::Invalid(message) => {
            format!("invalid token: {message}")
        }
        AuthError::Unavailable(message) => format!("identity provider unavailable: {message}"),
    }
}

pub fn evaluate_access(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: Option<&RepoRecord>,
    action: Action,
    refname: Option<&str>,
) -> Result<(), AccessError> {
    let bindings_result = match repo {
        Some(repo) => state.store.list_bindings_for_repo(org.id, repo.id),
        None => state.store.list_bindings_for_org(org.id),
    };
    let bindings = bindings_result.map_err(|error| AccessError::Internal(error.to_string()))?;
    let outcome = Policy::evaluate(identity, &bindings, action, &org.name, repo, refname);
    let audit_outcome = outcome.as_ref().map(|_| ()).map_err(String::as_str);
    record_audit(
        state,
        identity,
        org,
        repo,
        action.as_str(),
        refname,
        audit_outcome,
    )
    .map_err(|error| AccessError::Internal(error.to_string()))?;
    outcome.map_err(AccessError::Denied)
}

fn record_audit(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: Option<&RepoRecord>,
    action: &str,
    refname: Option<&str>,
    outcome: Result<(), &str>,
) -> Result<(), StoreError> {
    let resource = repo.map_or_else(
        || format!("org:{}", org.name),
        |repo| format!("repo:{}/{}", repo.org, repo.name),
    );
    let audit = AuditEvent {
        issuer: identity.issuer.clone(),
        subject: identity.subject.clone(),
        client_id: identity.client_id.clone(),
        scopes: identity.scopes.join(" "),
        jti: identity.jti.clone(),
        delegator: identity
            .delegator
            .as_ref()
            .map(|delegator| delegator.sub.clone()),
        resource,
        action: action.to_string(),
        refname: refname.map(str::to_string),
        decision: outcome.is_ok(),
        reason: outcome.err().map(str::to_string),
    };
    state.store.audit(&audit)
}

pub fn map_access_error(error: AccessError, anonymous: bool) -> ApiError {
    match error {
        AccessError::Denied(message) => {
            if anonymous {
                ApiError::unauthorized(message)
            } else {
                ApiError::forbidden(message)
            }
        }
        AccessError::Internal(message) => ApiError::internal(message),
    }
}

fn require_allowed(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: Option<&RepoRecord>,
    action: Action,
    refname: Option<&str>,
) -> Result<(), ApiError> {
    evaluate_access(state, identity, org, repo, action, refname)
        .map_err(|error| map_access_error(error, identity.anonymous))
}

/// Liveness status.
#[derive(Debug, Serialize, JsonSchema)]
struct HealthResponse {
    /// Always `ok` when the service is running.
    status: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[serde(untagged)]
enum MeResponse {
    Anonymous(AnonymousMe),
    Authenticated(Box<AuthenticatedMe>),
}

#[derive(Debug, Serialize, JsonSchema)]
struct AnonymousMe {
    /// Always `false` for a request without credentials.
    authenticated: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
struct AuthenticatedMe {
    /// Always `true` for a validated token.
    authenticated: bool,
    /// Validated subject claim.
    subject: String,
    /// Token issuer.
    issuer: String,
    /// Organisation claim, if present.
    org: Option<String>,
    /// Group claims.
    groups: Vec<String>,
    /// Role claims.
    roles: Vec<String>,
    /// Scopes granted to the token.
    scopes: Vec<String>,
    /// OAuth client identifier, if present.
    client_id: Option<String>,
    /// Token identifier, if present.
    jti: Option<String>,
    /// Delegator subject from the `act` claim, if present.
    delegator: Option<String>,
    /// Token expiry as Unix seconds, if present.
    expires_at: Option<u64>,
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
    })
}

async fn me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<MeResponse>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    if identity.anonymous {
        return Ok(Json(MeResponse::Anonymous(AnonymousMe {
            authenticated: false,
        })));
    }
    Ok(Json(MeResponse::Authenticated(Box::new(AuthenticatedMe {
        authenticated: true,
        subject: identity.subject,
        issuer: identity.issuer,
        org: identity.org,
        groups: identity.groups,
        roles: identity.roles,
        scopes: identity.scopes,
        client_id: identity.client_id,
        jti: identity.jti,
        delegator: identity
            .delegator
            .as_ref()
            .map(|delegator| delegator.sub.clone()),
        expires_at: identity.expires_at,
    }))))
}

async fn list_orgs(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<OrgRecord>>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let mut visible = Vec::new();
    for org in state.store.list_orgs()? {
        let mut can_read =
            match evaluate_access(&state, &identity, &org, None, Action::OrgRead, None) {
                Ok(()) => true,
                Err(AccessError::Denied(_)) => false,
                Err(AccessError::Internal(message)) => return Err(ApiError::internal(message)),
            };
        if !can_read {
            for repo in state.store.list_repos(org.id)? {
                match evaluate_access(
                    &state,
                    &identity,
                    &org,
                    Some(&repo),
                    Action::ContentsRead,
                    None,
                ) {
                    Ok(()) => {
                        can_read = true;
                        break;
                    }
                    Err(AccessError::Denied(_)) => {}
                    Err(AccessError::Internal(message)) => {
                        return Err(ApiError::internal(message));
                    }
                }
            }
        }
        if can_read {
            visible.push(org);
        }
    }
    Ok(Json(visible))
}

#[derive(Deserialize, JsonSchema)]
struct RenameOrgBody {
    /// New organisation name: ASCII letters, digits, `.`, `_` and `-`, up to 100 characters.
    name: String,
}

fn validate_org_name(name: &str) -> Result<(), ApiError> {
    let valid = !name.is_empty()
        && name.len() <= 100
        && name != "."
        && name != ".."
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        });
    if valid {
        Ok(())
    } else {
        Err(ApiError::bad_request(
            "organisation names may use ASCII letters, digits, `.`, `_` and `-`",
        ))
    }
}

async fn rename_org(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(OrgPath { org: org_name }): Path<OrgPath>,
    Json(body): Json<RenameOrgBody>,
) -> Result<Json<OrgRecord>, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    require_allowed(&state, &identity, &org, None, Action::OrgManage, None)?;
    validate_org_name(&body.name)?;
    let updated = state.store.rename_org(org.id, &body.name)?;
    Ok(Json(updated))
}

async fn find_org(state: &AppState, name: &str) -> Result<OrgRecord, ApiError> {
    state
        .store
        .find_org(name)?
        .ok_or_else(|| ApiError::not_found(format!("organisation `{name}` not found")))
}

async fn find_repo(state: &AppState, org: &OrgRecord, name: &str) -> Result<RepoRecord, ApiError> {
    state
        .store
        .find_repo(&org.name, name)?
        .ok_or_else(|| ApiError::not_found(format!("repository `{}/{}` not found", org.name, name)))
}

#[derive(Deserialize, JsonSchema)]
struct OrgPath {
    /// Organisation name.
    org: String,
}

#[derive(Deserialize, JsonSchema)]
struct RepoPath {
    /// Organisation name.
    org: String,
    /// Repository name.
    repo: String,
}

#[derive(Deserialize, JsonSchema)]
struct OrgBindingPath {
    /// Organisation name.
    org: String,
    /// Binding identifier.
    id: i64,
}

#[derive(Deserialize, JsonSchema)]
struct RepoBindingPath {
    /// Organisation name.
    org: String,
    /// Repository name.
    repo: String,
    /// Binding identifier.
    id: i64,
}

#[derive(Deserialize, JsonSchema)]
struct CreateRepoBody {
    /// Repository name: ASCII letters, digits, `.`, `_` and `-`, up to 100 characters.
    name: String,
    /// Initial visibility preset; defaults to `private`.
    #[serde(default)]
    visibility: Option<VisibilityPreset>,
    /// Initial default branch; accepts a short branch name or `refs/heads/...`
    /// and defaults to `main` (`refs/heads/main`).
    #[serde(default)]
    default_branch: Option<String>,
}

fn validate_repo_name(name: &str) -> Result<(), ApiError> {
    let valid = !name.is_empty()
        && name.len() <= 100
        && name != "."
        && name != ".."
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        });
    if valid {
        Ok(())
    } else {
        Err(ApiError::bad_request(
            "repository names may use ASCII letters, digits, `.`, `_` and `-`",
        ))
    }
}

fn normalize_branch(input: &str) -> Result<String, ApiError> {
    let branch = if input.starts_with("refs/heads/") {
        input.to_string()
    } else {
        format!("refs/heads/{input}")
    };
    let tail = branch
        .strip_prefix("refs/heads/")
        .ok_or_else(|| ApiError::bad_request("invalid default branch"))?;
    if tail.is_empty()
        || tail.contains("..")
        || tail.contains("//")
        || tail.ends_with('/')
        || tail.chars().any(char::is_whitespace)
    {
        return Err(ApiError::bad_request("invalid default branch"));
    }
    Ok(branch)
}

async fn create_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(OrgPath { org: org_name }): Path<OrgPath>,
    Json(body): Json<CreateRepoBody>,
) -> Result<(StatusCode, Json<RepoRecord>), ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    validate_repo_name(&body.name)?;
    require_allowed(&state, &identity, &org, None, Action::RepoCreate, None)?;
    let default_branch =
        normalize_branch(body.default_branch.as_deref().unwrap_or("refs/heads/main"))?;
    let visibility = body.visibility.unwrap_or(VisibilityPreset::Private);
    let storage_key = format!("repo-{}", Uuid::new_v4());
    let repo =
        state
            .store
            .create_repo(&org, &body.name, &storage_key, &default_branch, &visibility)?;
    if let Err(error) = state
        .backend
        .create_repository(&repo.storage_key, &repo.default_branch)
        .await
    {
        let _ = state.store.delete_repo(org.id, repo.id);
        return Err(map_backend_error(error));
    }
    Ok((StatusCode::CREATED, Json(repo)))
}

async fn list_repos(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(OrgPath { org: org_name }): Path<OrgPath>,
) -> Result<Json<Vec<RepoRecord>>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let mut visible = Vec::new();
    for repo in state.store.list_repos(org.id)? {
        match evaluate_access(
            &state,
            &identity,
            &org,
            Some(&repo),
            Action::ContentsRead,
            None,
        ) {
            Ok(()) => visible.push(repo),
            Err(AccessError::Denied(_)) => {}
            Err(AccessError::Internal(message)) => return Err(ApiError::internal(message)),
        }
    }
    Ok(Json(visible))
}

async fn get_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
) -> Result<Json<RepoRecord>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::ContentsRead,
        None,
    )?;
    Ok(Json(repo))
}

#[derive(Deserialize, JsonSchema)]
struct PatchRepoBody {
    /// New repository name; omitted to keep the current name.
    #[serde(default)]
    name: Option<String>,
    /// New default branch; accepts a short name or `refs/heads/...`.
    #[serde(default)]
    default_branch: Option<String>,
}

async fn patch_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Json(body): Json<PatchRepoBody>,
) -> Result<Json<RepoRecord>, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::RepoManage,
        None,
    )?;
    let new_name = match body.name {
        Some(name) => {
            validate_repo_name(&name)?;
            if name != repo.name
                && let Some(existing) = state.store.find_repo(&org.name, &name)?
                && existing.id != repo.id
            {
                return Err(ApiError::conflict(format!(
                    "repository `{}/{}` already exists",
                    org.name, name
                )));
            }
            Some(name)
        }
        None => None,
    };
    if let Some(branch) = body.default_branch {
        let branch = normalize_branch(&branch)?;
        state
            .backend
            .set_default_branch(&repo.storage_key, &branch)
            .await
            .map_err(map_backend_error)?;
        state.store.set_default_branch(repo.id, &branch)?;
    }
    if let Some(name) = new_name {
        let _ = state.store.rename_repo(repo.id, &name)?;
    }
    let updated = state
        .store
        .find_repo_by_id(repo.id)?
        .ok_or_else(|| ApiError::not_found("repository disappeared"))?;
    Ok(Json(updated))
}

async fn delete_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
) -> Result<StatusCode, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::RepoManage,
        None,
    )?;
    state
        .backend
        .delete_repository(&repo.storage_key)
        .await
        .map_err(map_backend_error)?;
    let _ = state.store.delete_repo(org.id, repo.id)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, JsonSchema)]
struct VisibilityBody {
    /// Visibility preset to apply.
    preset: VisibilityPreset,
}

async fn set_visibility(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Json(body): Json<VisibilityBody>,
) -> Result<Json<RepoRecord>, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::RepoManage,
        None,
    )?;
    let updated = state.store.set_visibility(org.id, repo.id, &body.preset)?;
    Ok(Json(updated))
}

#[derive(Deserialize, JsonSchema)]
struct BindingBody {
    /// Policy subject: `anonymous`, `authenticated`, `user:<sub>`, `group:<name>`,
    /// `org:<name>`, `role:<name>` or `client:<id>`.
    subject: String,
    /// Action to grant.
    #[schemars(with = "Action")]
    action: String,
    /// Optional ref glob pattern (`*` matches any run including `/`, `?` matches
    /// one character); only valid for ref-scoped actions.
    #[serde(default)]
    ref_pattern: Option<String>,
}

async fn list_repo_bindings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
) -> Result<Json<Vec<BindingRecord>>, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::RepoManage,
        None,
    )?;
    Ok(Json(state.store.list_bindings_for_repo(org.id, repo.id)?))
}

async fn add_repo_binding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Json(body): Json<BindingBody>,
) -> Result<(StatusCode, Json<BindingRecord>), ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::RepoManage,
        None,
    )?;
    let action: Action = body
        .action
        .parse()
        .map_err(|message: String| ApiError::bad_request(message))?;
    let binding = state.store.add_binding(
        org.id,
        Some(repo.id),
        &body.subject,
        action,
        body.ref_pattern.as_deref(),
        "manual",
    )?;
    Ok((StatusCode::CREATED, Json(binding)))
}

async fn delete_repo_binding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoBindingPath {
        org: org_name,
        repo: repo_name,
        id,
    }): Path<RepoBindingPath>,
) -> Result<StatusCode, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::RepoManage,
        None,
    )?;
    if state.store.delete_binding(org.id, Some(repo.id), id)? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found("binding not found"))
    }
}

async fn list_org_bindings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(OrgPath { org: org_name }): Path<OrgPath>,
) -> Result<Json<Vec<BindingRecord>>, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    require_allowed(&state, &identity, &org, None, Action::OrgManage, None)?;
    Ok(Json(state.store.list_bindings_for_org(org.id)?))
}

async fn add_org_binding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(OrgPath { org: org_name }): Path<OrgPath>,
    Json(body): Json<BindingBody>,
) -> Result<(StatusCode, Json<BindingRecord>), ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    require_allowed(&state, &identity, &org, None, Action::OrgManage, None)?;
    let action: Action = body
        .action
        .parse()
        .map_err(|message: String| ApiError::bad_request(message))?;
    let binding = state.store.add_binding(
        org.id,
        None,
        &body.subject,
        action,
        body.ref_pattern.as_deref(),
        "manual",
    )?;
    Ok((StatusCode::CREATED, Json(binding)))
}

async fn delete_org_binding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(OrgBindingPath { org: org_name, id }): Path<OrgBindingPath>,
) -> Result<StatusCode, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    require_allowed(&state, &identity, &org, None, Action::OrgManage, None)?;
    if state.store.delete_binding(org.id, None, id)? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found("binding not found"))
    }
}

#[derive(Clone, Debug)]
pub enum RevisionTarget {
    Ref(String),
    Other(String),
}

impl RevisionTarget {
    pub fn spec(&self) -> &str {
        match self {
            RevisionTarget::Ref(name) | RevisionTarget::Other(name) => name,
        }
    }

    pub fn policy_ref(&self) -> Option<&str> {
        match self {
            RevisionTarget::Ref(name) => Some(name),
            RevisionTarget::Other(_) => None,
        }
    }
}

pub async fn resolve_revision(
    state: &AppState,
    repo: &RepoRecord,
    requested: Option<&str>,
) -> Result<RevisionTarget, ApiError> {
    let Some(requested) = requested else {
        return Ok(RevisionTarget::Ref(repo.default_branch.clone()));
    };
    if requested == "HEAD" {
        return Ok(RevisionTarget::Ref(repo.default_branch.clone()));
    }
    if requested.starts_with("refs/") {
        return Ok(RevisionTarget::Ref(requested.to_string()));
    }
    let refs = state
        .backend
        .list_refs(&repo.storage_key)
        .await
        .map_err(map_backend_error)?;
    // Match git's rev-parse order: a tag wins over a branch with the same
    // short name.
    for candidate in [
        format!("refs/tags/{requested}"),
        format!("refs/heads/{requested}"),
        requested.to_string(),
    ] {
        if refs
            .refs
            .iter()
            .any(|reference| reference.name == candidate)
        {
            return Ok(RevisionTarget::Ref(candidate));
        }
    }
    Ok(RevisionTarget::Other(requested.to_string()))
}

pub async fn authorize_read(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    target: &RevisionTarget,
) -> Result<(), ApiError> {
    require_allowed(
        state,
        identity,
        org,
        Some(repo),
        Action::ContentsRead,
        target.policy_ref(),
    )
}

#[derive(Deserialize, JsonSchema)]
struct CommitsQuery {
    /// Revision to list from: ref, branch, tag or commit; defaults to the
    /// repository default branch.
    #[serde(rename = "ref")]
    rev: Option<String>,
    /// Maximum commits to return; defaults to 50 and caps at 200.
    limit: Option<u32>,
    /// Restrict commits to those touching this path.
    path: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct TreeQuery {
    /// Revision to read: ref, branch, tag or commit; defaults to the
    /// repository default branch.
    #[serde(rename = "ref")]
    rev: Option<String>,
    /// Directory path within the tree; defaults to the root.
    path: Option<String>,
    /// Maximum tree depth; defaults to 1.
    depth: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
struct BlobQuery {
    /// Revision to read: ref, branch, tag or commit; defaults to the
    /// repository default branch.
    #[serde(rename = "ref")]
    rev: Option<String>,
    /// Path to the blob within the repository.
    path: String,
}

#[derive(Deserialize, JsonSchema)]
struct DiffQuery {
    /// Commit id to diff.
    commit: String,
}

async fn list_refs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
) -> Result<Json<RefsView>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::ContentsRead,
        None,
    )?;
    let refs = state
        .backend
        .list_refs(&repo.storage_key)
        .await
        .map_err(map_backend_error)?;
    let mut visible_refs = Vec::new();
    for reference in refs.refs {
        match evaluate_access(
            &state,
            &identity,
            &org,
            Some(&repo),
            Action::ContentsRead,
            Some(&reference.name),
        ) {
            Ok(()) => visible_refs.push(reference),
            Err(AccessError::Denied(_)) => {}
            Err(AccessError::Internal(message)) => return Err(ApiError::internal(message)),
        }
    }
    let default_branch = if visible_refs
        .iter()
        .any(|reference| reference.name == refs.default_branch)
    {
        refs.default_branch
    } else {
        String::new()
    };
    Ok(Json(RefsView {
        default_branch,
        refs: visible_refs,
    }))
}

async fn list_commits(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Query(query): Query<CommitsQuery>,
) -> Result<Json<crate::enroute::CommitsView>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    let target = resolve_revision(&state, &repo, query.rev.as_deref()).await?;
    authorize_read(&state, &identity, &org, &repo, &target).await?;
    let limit = query.limit.unwrap_or(50).min(200);
    let commits = state
        .backend
        .list_commits(
            &repo.storage_key,
            target.spec(),
            limit,
            query.path.as_deref(),
        )
        .await
        .map_err(map_backend_error)?;
    Ok(Json(commits))
}

async fn list_tree(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Query(query): Query<TreeQuery>,
) -> Result<Json<TreeView>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    let target = resolve_revision(&state, &repo, query.rev.as_deref()).await?;
    authorize_read(&state, &identity, &org, &repo, &target).await?;
    let tree = state
        .backend
        .list_tree(
            &repo.storage_key,
            target.spec(),
            query.path.as_deref().unwrap_or(""),
            Some(query.depth.unwrap_or(1)),
        )
        .await
        .map_err(map_backend_error)?;
    Ok(Json(tree))
}

async fn get_blob(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Query(query): Query<BlobQuery>,
) -> Result<Response, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    let target = resolve_revision(&state, &repo, query.rev.as_deref()).await?;
    authorize_read(&state, &identity, &org, &repo, &target).await?;
    let spec = format!("{}:{}", target.spec(), query.path);
    let blob = state
        .backend
        .get_blob(&repo.storage_key, &spec)
        .await
        .map_err(map_backend_error)?;
    let content_type = if !blob.bytes.contains(&0) && std::str::from_utf8(&blob.bytes).is_ok() {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    };
    let mut response_headers = HeaderMap::new();
    response_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    Ok((response_headers, blob.bytes).into_response())
}

async fn get_diff(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Query(query): Query<DiffQuery>,
) -> Result<Json<crate::enroute::DiffView>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::ContentsRead,
        None,
    )?;
    let diff = state
        .backend
        .diff_commit(&repo.storage_key, &query.commit)
        .await
        .map_err(map_backend_error)?;
    Ok(Json(diff))
}

pub fn map_backend_error(error: BackendError) -> ApiError {
    match error {
        BackendError::TooLarge(_) => ApiError {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            message: error.to_string(),
            www_authenticate: None,
        },
        BackendError::Invalid(message) => ApiError::bad_request(message),
        BackendError::Rpc(message) if message.contains("NotFound") => ApiError::not_found(message),
        BackendError::Rpc(message) if message.contains("InvalidArgument") => {
            ApiError::bad_request(message)
        }
        BackendError::Rpc(message) => ApiError::bad_gateway(message),
    }
}

fn response<'a, const N: u16, R>(
    op: TransformOperation<'a>,
    description: &'static str,
) -> TransformOperation<'a>
where
    R: OperationOutput,
{
    op.response_with::<N, R, _>(move |res| res.description(description))
}

fn required_auth(op: TransformOperation<'_>) -> TransformOperation<'_> {
    op.security_requirement("bearerAuth")
}

fn optional_auth(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op.security_requirement("bearerAuth");
    op.inner_mut().security.insert(0, Default::default());
    op
}

fn error<'a, const N: u16>(
    op: TransformOperation<'a>,
    description: &'static str,
) -> TransformOperation<'a> {
    response::<N, Json<ErrorResponse>>(op, description)
}

fn blob_response(op: TransformOperation<'_>) -> TransformOperation<'_> {
    op.response_with::<200, Bytes, _>(|res| {
        let mut res = res.description(
            "Raw blob bytes up to 8 MiB. UTF-8 text without NUL bytes is served as \
             `text/plain; charset=utf-8`; other content is `application/octet-stream`.",
        );
        res.inner()
            .content
            .insert("text/plain; charset=utf-8".to_string(), Default::default());
        res
    })
}

fn doc_healthz(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("getHealth")
        .tag("health")
        .summary("Liveness check")
        .description("Return `{\"status\":\"ok\"}` when the service is running. Public.");
    response::<200, Json<HealthResponse>>(op, "Service is alive.")
}

fn doc_openapi(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("getOpenApiDocument")
        .tag("meta")
        .summary("Public OpenAPI document")
        .description(
            "Return the generated OpenAPI 3.1 document for the public JSON API. \
             Public metadata; internal Enroute hooks and HTML routes are excluded.",
        );
    response::<200, Json<OpenApiDocument>>(op, "OpenAPI 3.1 document.")
}

fn doc_me(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("getMe")
        .tag("identity")
        .summary("Current caller identity")
        .description(
            "Validate an OIDC access token (as a Bearer header or Git Basic password) \
             and return the caller's claims. Without credentials the response is \
             `{\"authenticated\":false}`.",
        );
    op = optional_auth(op);
    op = response::<200, Json<MeResponse>>(op, "Validated caller identity.");
    error::<401>(op, "Malformed or invalid access token.")
}

fn doc_list_orgs(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("listOrgs")
        .tag("orgs")
        .summary("List readable organisations")
        .description(
            "List organisations where the caller has `org:read` or read access to at \
             least one repository.",
        );
    op = optional_auth(op);
    op = response::<200, Json<Vec<OrgRecord>>>(op, "Organisations the caller may read.");
    op = error::<401>(op, "Malformed or invalid access token.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_list_org_bindings(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("listOrgBindings")
        .tag("bindings")
        .summary("List organisation bindings")
        .description("List organisation-wide bindings. Requires `org:manage`.");
    op = required_auth(op);
    op = response::<200, Json<Vec<BindingRecord>>>(op, "Organisation bindings.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(op, "Caller lacks `org:manage` or a sufficient token scope.");
    op = error::<404>(op, "Organisation not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_add_org_binding(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("addOrgBinding")
        .tag("bindings")
        .summary("Add organisation binding")
        .description(
            "Add a manual organisation-wide binding. Requires `org:manage`. \
             A ref pattern is only valid for ref-scoped actions.",
        );
    op = required_auth(op);
    op = response::<201, Json<BindingRecord>>(op, "Binding created.");
    op = error::<400>(op, "Invalid action, subject or ref pattern.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(op, "Caller lacks `org:manage` or a sufficient token scope.");
    op = error::<404>(op, "Organisation not found.");
    op = error::<409>(op, "An identical binding already exists.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_delete_org_binding(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("deleteOrgBinding")
        .tag("bindings")
        .summary("Delete organisation binding")
        .description("Delete an organisation-wide binding. Requires `org:manage`.");
    op = required_auth(op);
    op = response::<204, ()>(op, "Binding deleted.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(op, "Caller lacks `org:manage` or a sufficient token scope.");
    op = error::<404>(op, "Organisation or binding not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_rename_org(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("renameOrg")
        .tag("orgs")
        .summary("Rename organisation")
        .description(
            "Rename an organisation. Repository URLs change while storage keys remain stable. \
             Requires `org:manage`.",
        );
    op = required_auth(op);
    op = response::<200, Json<OrgRecord>>(op, "Updated organisation record.");
    op = error::<400>(op, "Invalid organisation name.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(op, "Caller lacks `org:manage` or a sufficient token scope.");
    op = error::<404>(op, "Organisation not found.");
    op = error::<409>(op, "Target organisation name already exists.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_list_repos(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("listRepos")
        .tag("repositories")
        .summary("List readable repositories")
        .description("List repositories in an organisation that the caller may read.");
    op = optional_auth(op);
    op = response::<200, Json<Vec<RepoRecord>>>(op, "Repositories the caller may read.");
    op = error::<401>(op, "Malformed or invalid access token.");
    op = error::<404>(op, "Organisation not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_create_repo(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("createRepo")
        .tag("repositories")
        .summary("Create repository")
        .description(
            "Create a repository registry entry and its Enroute storage. \
             Requires `repo:create`.",
        );
    op = required_auth(op);
    op = response::<201, Json<RepoRecord>>(op, "Repository created.");
    op = error::<400>(op, "Invalid repository name or default branch.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(
        op,
        "Caller lacks `repo:create` or a sufficient token scope.",
    );
    op = error::<404>(op, "Organisation not found.");
    op = error::<409>(op, "Repository already exists in the organisation.");
    op = error::<500>(op, "Internal server or storage error.");
    error::<502>(op, "Enroute backend request failed.")
}

fn doc_get_repo(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("getRepo")
        .tag("repositories")
        .summary("Get repository")
        .description("Return one repository registry record if the caller may read it.");
    op = optional_auth(op);
    op = response::<200, Json<RepoRecord>>(op, "Repository record.");
    op = error::<401>(
        op,
        "Malformed token or authentication required for a private repository.",
    );
    op = error::<403>(op, "Authenticated caller lacks `contents:read`.");
    op = error::<404>(op, "Organisation or repository not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_patch_repo(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("patchRepo")
        .tag("repositories")
        .summary("Update repository")
        .description(
            "Rename the repository and/or set its default branch. Requires `repo:manage`.",
        );
    op = required_auth(op);
    op = response::<200, Json<RepoRecord>>(op, "Updated repository record.");
    op = error::<400>(op, "Invalid repository name or default branch.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(
        op,
        "Caller lacks `repo:manage` or a sufficient token scope.",
    );
    op = error::<404>(op, "Organisation or repository not found.");
    op = error::<409>(op, "Target repository name already exists.");
    op = error::<500>(op, "Internal server or storage error.");
    error::<502>(op, "Enroute backend request failed.")
}

fn doc_delete_repo(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("deleteRepo")
        .tag("repositories")
        .summary("Delete repository")
        .description(
            "Delete the Enroute storage and registry entry for a repository. \
             Requires `repo:manage`.",
        );
    op = required_auth(op);
    op = response::<204, ()>(op, "Repository deleted.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(
        op,
        "Caller lacks `repo:manage` or a sufficient token scope.",
    );
    op = error::<404>(op, "Organisation or repository not found.");
    op = error::<500>(op, "Internal server or storage error.");
    error::<502>(op, "Enroute backend request failed.")
}

fn doc_set_visibility(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("setRepoVisibility")
        .tag("repositories")
        .summary("Set repository visibility preset")
        .description(
            "Change the visibility preset and replace only bindings created by the \
             previous preset. Requires `repo:manage`.",
        );
    op = required_auth(op);
    op = response::<200, Json<RepoRecord>>(op, "Updated repository record.");
    op = error::<400>(op, "Invalid visibility preset.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(
        op,
        "Caller lacks `repo:manage` or a sufficient token scope.",
    );
    op = error::<404>(op, "Organisation or repository not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_list_repo_bindings(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("listRepoBindings")
        .tag("bindings")
        .summary("List repository bindings")
        .description(
            "List repository bindings, including inherited organisation bindings. \
             Requires `repo:manage`.",
        );
    op = required_auth(op);
    op = response::<200, Json<Vec<BindingRecord>>>(op, "Repository bindings.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(
        op,
        "Caller lacks `repo:manage` or a sufficient token scope.",
    );
    op = error::<404>(op, "Organisation or repository not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_add_repo_binding(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("addRepoBinding")
        .tag("bindings")
        .summary("Add repository binding")
        .description(
            "Add a manual binding scoped to a repository. Requires `repo:manage`. \
             A ref pattern is only valid for ref-scoped actions.",
        );
    op = required_auth(op);
    op = response::<201, Json<BindingRecord>>(op, "Binding created.");
    op = error::<400>(op, "Invalid action, subject or ref pattern.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(
        op,
        "Caller lacks `repo:manage` or a sufficient token scope.",
    );
    op = error::<404>(op, "Organisation or repository not found.");
    op = error::<409>(op, "An identical binding already exists.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_delete_repo_binding(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("deleteRepoBinding")
        .tag("bindings")
        .summary("Delete repository binding")
        .description("Delete a binding scoped to a repository. Requires `repo:manage`.");
    op = required_auth(op);
    op = response::<204, ()>(op, "Binding deleted.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(
        op,
        "Caller lacks `repo:manage` or a sufficient token scope.",
    );
    op = error::<404>(op, "Organisation, repository or binding not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_list_refs(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("listRefs")
        .tag("contents")
        .summary("List visible refs")
        .description(
            "List refs filtered through the policy bindings and ref patterns. \
             `default_branch` is empty when the caller cannot read it.",
        );
    op = optional_auth(op);
    op = response::<200, Json<RefsView>>(op, "Visible refs and effective default branch.");
    op = error::<401>(
        op,
        "Malformed token or authentication required for this repository.",
    );
    op = error::<403>(op, "Authenticated caller lacks `contents:read`.");
    op = error::<404>(op, "Organisation or repository not found.");
    op = error::<500>(op, "Internal server or storage error.");
    error::<502>(op, "Enroute backend request failed.")
}

fn doc_list_commits(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("listCommits")
        .tag("contents")
        .summary("List commits")
        .description(
            "List commits reachable from a revision, optionally filtered by path. \
             `limit` defaults to 50 and caps at 200.",
        );
    op = optional_auth(op);
    op = response::<200, Json<crate::enroute::CommitsView>>(op, "Commits and page token.");
    op = error::<400>(op, "Invalid revision or path.");
    op = error::<401>(
        op,
        "Malformed token or authentication required for this repository.",
    );
    op = error::<403>(
        op,
        "Authenticated caller lacks `contents:read` for the revision.",
    );
    op = error::<404>(op, "Organisation or repository not found.");
    op = error::<500>(op, "Internal server or storage error.");
    error::<502>(op, "Enroute backend request failed.")
}

fn doc_list_tree(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("listTree")
        .tag("contents")
        .summary("List tree entries")
        .description("List tree entries at a revision and path. `depth` defaults to 1.");
    op = optional_auth(op);
    op = response::<200, Json<TreeView>>(op, "Tree entries and page token.");
    op = error::<400>(op, "Invalid revision or path.");
    op = error::<401>(
        op,
        "Malformed token or authentication required for this repository.",
    );
    op = error::<403>(
        op,
        "Authenticated caller lacks `contents:read` for the revision.",
    );
    op = error::<404>(op, "Organisation or repository not found.");
    op = error::<500>(op, "Internal server or storage error.");
    error::<502>(op, "Enroute backend request failed.")
}

fn doc_get_blob(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("getBlob")
        .tag("contents")
        .summary("Read blob")
        .description("Read raw blob bytes up to 8 MiB.");
    op = optional_auth(op);
    op = blob_response(op);
    op = error::<400>(op, "Invalid revision or path.");
    op = error::<401>(
        op,
        "Malformed token or authentication required for this repository.",
    );
    op = error::<403>(
        op,
        "Authenticated caller lacks `contents:read` for the revision.",
    );
    op = error::<404>(op, "Organisation, repository or blob not found.");
    op = error::<413>(op, "Blob exceeds the 8 MiB API limit.");
    op = error::<500>(op, "Internal server or storage error.");
    error::<502>(op, "Enroute backend request failed.")
}

fn doc_get_diff(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("getDiff")
        .tag("contents")
        .summary("Diff commit")
        .description("Return file changes for a commit.");
    op = optional_auth(op);
    op = response::<200, Json<crate::enroute::DiffView>>(op, "File changes for the commit.");
    op = error::<400>(op, "Invalid commit id.");
    op = error::<401>(
        op,
        "Malformed token or authentication required for this repository.",
    );
    op = error::<403>(op, "Authenticated caller lacks `contents:read`.");
    op = error::<404>(op, "Organisation, repository or commit not found.");
    op = error::<500>(op, "Internal server or storage error.");
    error::<502>(op, "Enroute backend request failed.")
}

/// Shape of the generated OpenAPI document.
#[derive(Serialize, JsonSchema)]
struct OpenApiDocument {
    /// OpenAPI specification version.
    openapi: String,
    /// API metadata.
    info: Value,
    /// Available paths and operations.
    paths: Value,
    /// Reusable schemas and security schemes.
    components: Option<Value>,
}

async fn openapi_json(Extension(api): Extension<Arc<OpenApi>>) -> Response {
    Json(api.as_ref()).into_response()
}

async fn enroute_hook(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let covered = hook_sig::Covered {
        method: "POST",
        authority: &state.hook_authority,
        path: &state.hook_path,
        body: &body,
    };
    if let Err(error) = hook_sig::verify(
        &state.hook_keys,
        &covered,
        &headers,
        hook_sig::now_unix_secs(),
    ) {
        tracing::warn!(%error, "rejected unsigned hook call");
        return (StatusCode::UNAUTHORIZED, error.to_string()).into_response();
    }
    let request = match prost::Message::decode(body.as_ref()) {
        Ok(request) => request,
        Err(error) => {
            tracing::warn!(%error, "malformed hook request");
            return (StatusCode::BAD_REQUEST, "malformed hook request").into_response();
        }
    };
    match handle_hook(&state, request).await {
        Ok(response) => {
            let bytes = prost::Message::encode_to_vec(&response);
            let mut response_headers = HeaderMap::new();
            response_headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-protobuf"),
            );
            (response_headers, bytes).into_response()
        }
        Err(message) => {
            tracing::error!(%message, "hook handling failed");
            (StatusCode::INTERNAL_SERVER_ERROR, message).into_response()
        }
    }
}

async fn handle_hook(
    state: &AppState,
    request: hook::HookRequest,
) -> Result<hook::HookResponse, String> {
    use hook::hook_request::Call;
    let answer = match request.call {
        Some(Call::Authorize(request)) => {
            hook::hook_response::Answer::Authorize(handle_authorize(state, request).await?)
        }
        Some(Call::VisibleRefs(request)) => {
            hook::hook_response::Answer::VisibleRefs(handle_visible_refs(state, request)?)
        }
        Some(Call::PreReceive(request)) => {
            hook::hook_response::Answer::PreReceive(handle_pre_receive(state, request)?)
        }
        Some(Call::PostReceive(request)) => {
            hook::hook_response::Answer::PostReceive(handle_post_receive(request))
        }
        None => return Err("hook call is missing".to_string()),
    };
    Ok(hook::HookResponse {
        answer: Some(answer),
    })
}

fn header_map(headers: &[hook::Header]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for header in headers {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(header.name.as_bytes()),
            HeaderValue::from_str(&header.value),
        ) {
            map.append(name, value);
        }
    }
    map
}

async fn authorize_hook_identity(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Identity, hook::Denied> {
    match extract_token(headers) {
        Ok(Some(token)) => match state.verifier.verify(&token).await {
            Ok(identity) => Ok(identity),
            Err(_) => Err(hook::Denied {
                denial: hook::Denial::Unauthorized as i32,
                challenge: Some(git_challenge()),
            }),
        },
        Ok(None) => Ok(Identity::anonymous()),
        Err(_) => Err(hook::Denied {
            denial: hook::Denial::Unauthorized as i32,
            challenge: Some(git_challenge()),
        }),
    }
}

fn git_challenge() -> hook::Challenge {
    hook::Challenge {
        www_authenticate: GIT_CHALLENGE.to_string(),
        help: GIT_HELP.to_string(),
    }
}

fn denied(denial: hook::Denial) -> hook::AuthorizeResponse {
    hook::AuthorizeResponse {
        outcome: Some(hook::authorize_response::Outcome::Denied(hook::Denied {
            denial: denial as i32,
            challenge: if denial == hook::Denial::Unauthorized {
                Some(git_challenge())
            } else {
                None
            },
        })),
    }
}

async fn handle_authorize(
    state: &AppState,
    request: hook::AuthorizeRequest,
) -> Result<hook::AuthorizeResponse, String> {
    let headers = header_map(&request.headers);
    let identity = match authorize_hook_identity(state, &headers).await {
        Ok(identity) => identity,
        Err(denial) => {
            return Ok(hook::AuthorizeResponse {
                outcome: Some(hook::authorize_response::Outcome::Denied(denial)),
            });
        }
    };
    let access = hook::Access::try_from(request.access).unwrap_or(hook::Access::Unspecified);
    if access == hook::Access::Unspecified {
        return Ok(denied(hook::Denial::NotFound));
    }
    if access == hook::Access::Write && identity.anonymous {
        return Ok(denied(hook::Denial::Unauthorized));
    }
    let path = request
        .repo_path
        .trim_start_matches('/')
        .strip_suffix(".git")
        .unwrap_or(request.repo_path.trim_start_matches('/'))
        .to_string();
    let Some((org_name, repo_name)) = path.split_once('/') else {
        return Ok(denied(hook::Denial::NotFound));
    };
    let Some(org) = state
        .store
        .find_org(org_name)
        .map_err(|error| error.to_string())?
    else {
        return Ok(denied(hook::Denial::NotFound));
    };
    let repo = state
        .store
        .find_repo(&org.name, repo_name)
        .map_err(|error| error.to_string())?;
    let Some(repo) = repo else {
        return Ok(denied(hook::Denial::NotFound));
    };
    let action = if access == hook::Access::Write {
        Action::ContentsWrite
    } else {
        Action::ContentsRead
    };
    match evaluate_access(state, &identity, &org, Some(&repo), action, None) {
        Ok(()) => {
            let context = serde_json::to_vec(&identity).map_err(|error| error.to_string())?;
            Ok(hook::AuthorizeResponse {
                outcome: Some(hook::authorize_response::Outcome::Granted(hook::Granted {
                    repo: Some(RepoKey {
                        key: repo.storage_key,
                    }),
                    actor: identity.actor().to_string(),
                    context,
                })),
            })
        }
        Err(AccessError::Denied(_)) => {
            if identity.anonymous {
                Ok(denied(hook::Denial::Unauthorized))
            } else {
                Ok(denied(hook::Denial::Forbidden))
            }
        }
        Err(AccessError::Internal(message)) => Err(message),
    }
}

fn context_identity(context: &[u8]) -> Result<Identity, String> {
    serde_json::from_slice(context).map_err(|error| format!("invalid hook context: {error}"))
}

fn find_repo_by_key(state: &AppState, key: &str) -> Result<Option<RepoRecord>, String> {
    state
        .store
        .find_repo_by_key(key)
        .map_err(|error| error.to_string())
}

fn handle_visible_refs(
    state: &AppState,
    request: hook::VisibleRefsRequest,
) -> Result<hook::VisibleRefsResponse, String> {
    let identity = context_identity(&request.context)?;
    let key = request
        .repo
        .as_ref()
        .map(|repo| repo.key.as_str())
        .unwrap_or_default();
    let Some(repo) = find_repo_by_key(state, key)? else {
        return Ok(hook::VisibleRefsResponse {
            refnames: Vec::new(),
        });
    };
    let org = state
        .store
        .find_org(&repo.org)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "repository organisation is missing".to_string())?;
    let access = hook::Access::try_from(request.access).unwrap_or(hook::Access::Unspecified);
    let action = if access == hook::Access::Write {
        Action::ContentsWrite
    } else {
        Action::ContentsRead
    };
    let mut visible = Vec::new();
    for refname in &request.refnames {
        match evaluate_access(state, &identity, &org, Some(&repo), action, Some(refname)) {
            Ok(()) => visible.push(refname.clone()),
            Err(AccessError::Denied(_)) => {}
            Err(AccessError::Internal(message)) => return Err(message),
        }
    }
    Ok(hook::VisibleRefsResponse { refnames: visible })
}

fn handle_pre_receive(
    state: &AppState,
    request: hook::PreReceiveRequest,
) -> Result<hook::PreReceiveResponse, String> {
    let identity = context_identity(&request.context)?;
    let key = request
        .repo
        .as_ref()
        .map(|repo| repo.key.as_str())
        .unwrap_or_default();
    let Some(repo) = find_repo_by_key(state, key)? else {
        return Err(format!("unknown repository key `{key}`"));
    };
    let org = state
        .store
        .find_org(&repo.org)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "repository organisation is missing".to_string())?;
    let expired = identity
        .expires_at
        .is_some_and(|expires_at| hook_sig::now_unix_secs() > expires_at);
    let mut judgements = Vec::with_capacity(request.commands.len());
    for command in &request.commands {
        let mut required = Vec::new();
        if command.new_object_id.is_none() {
            required.push(Action::RefDelete);
        } else if command.force {
            required.push(Action::ContentsWrite);
            required.push(Action::RefForce);
        } else {
            required.push(Action::ContentsWrite);
        }
        let mut refusal = None;
        if expired {
            let reason = "access token expired during the push; refresh and retry";
            for action in &required {
                record_audit(
                    state,
                    &identity,
                    &org,
                    Some(&repo),
                    action.as_str(),
                    Some(&command.refname),
                    Err(reason),
                )
                .map_err(|error| error.to_string())?;
            }
            refusal = Some(reason.to_string());
        } else {
            for action in required {
                match evaluate_access(
                    state,
                    &identity,
                    &org,
                    Some(&repo),
                    action,
                    Some(&command.refname),
                ) {
                    Ok(()) => {}
                    Err(AccessError::Denied(reason)) => {
                        refusal = Some(reason);
                        break;
                    }
                    Err(AccessError::Internal(message)) => return Err(message),
                }
            }
        }
        judgements.push(match refusal {
            Some(reason) => hook::RefJudgement {
                refname: command.refname.clone(),
                judgement: hook::Judgement::Refuse as i32,
                reason,
            },
            None => hook::RefJudgement {
                refname: command.refname.clone(),
                judgement: hook::Judgement::Allow as i32,
                reason: String::new(),
            },
        });
    }
    Ok(hook::PreReceiveResponse { judgements })
}

fn handle_post_receive(_request: hook::PostReceiveRequest) -> hook::PostReceiveResponse {
    hook::PostReceiveResponse {
        messages: Vec::new(),
    }
}
