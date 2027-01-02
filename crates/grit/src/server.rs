use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aide::OperationOutput;
use aide::axum::ApiRouter;
use aide::axum::routing::{delete_with, get_with, post_with, put_with};
use aide::openapi::{Info, OpenApi, SecurityScheme, Tag};
use aide::transform::TransformOperation;
use axum::Json;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, Request as AxumRequest, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use crate::auth::{AuthError, TokenVerifier};
use crate::cache::{
    CacheBlobError, CacheEntryRecord, CacheList, CachePrunePolicy, CachePruneReport, CacheStore,
    DEFAULT_CACHE_ENTRY_MAX_BYTES, DEFAULT_CACHE_SCOPE, parse_restore_keys, prune_cache,
    validate_key, validate_scope,
};
use crate::ci::artifacts::{
    ArtifactList, RUNNER_ARTIFACT_ARCHIVE_PATH, RUNNER_ARTIFACTS_PATH, validate_artifact_name,
};
use crate::ci::local::{JobTokenIssuer, JobTokenRequest};
use crate::ci::protocol::{
    CancelSignal, ClaimRequest, ClaimResponse, JobReport, LocalClaimResponse, LocalRunnerSpec,
    LogStream, ReportEvent, RunnerRegistration,
};
use crate::ci::{store as ci_store, trigger as ci_trigger};
use crate::config_files::{
    self, CONFIG_REPO, DEFAULTS_FILE, ORG_FILE, ROOT_ORG, RepoFile, RepoSection, RootConfigFile,
    RunnerDefinition,
};
use crate::enroute::{BackendError, CreatedCommit, GitBackend, RefUpdate, RefsView, TreeView};
use crate::gitops::{ConfigDocView, ConfigFileView, GitOps, GitOpsError};
use crate::hook_sig::{self, HookVerifyingKey};
use crate::model::{
    Action, AuditEvent, BindingRecord, Identity, LanguageDistribution, OrgRecord,
    ReleaseAssetRecord, ReleaseAuthor, ReleaseRecord, RepoRecord, VisibilityPreset,
};
use crate::policy::Policy;
use crate::profile::ProfileService;
use crate::proto::enroute::common::v1alpha1::RepoKey;
use crate::proto::enroute::hook::v1alpha1 as hook;
use crate::releases::{AssetStore, AssetStoreError};
use crate::rules::{RuleFile, RuleSpec};
use crate::store::{ReleaseUpdate, Store, StoreError};
use crate::webauth::WebAuth;

pub const SESSION_COOKIE: &str = "grit_session";
const HOOK_PATH: &str = "/api/enroute/hooks";
const ALLOW_MUTATIONS_HEADER: &str = "x-grit-allow-mutations";
const GIT_CHALLENGE: &str = "Basic realm=\"grit\"";
const GIT_HELP: &str =
    "Authenticate with ZITADEL: run `grit login`, then configure `grit git-credential`.\n";

#[derive(Clone, Debug)]
pub struct OidcPublicConfig {
    pub issuer: String,
    pub client_id: String,
    pub audience: String,
}

#[derive(Clone, Default)]
pub struct CommitCounts {
    entries: Arc<Mutex<HashMap<(String, String), u64>>>,
}

impl CommitCounts {
    pub fn get(&self, storage_key: &str, head_id: &str) -> Option<u64> {
        self.entries
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(&(storage_key.to_string(), head_id.to_string()))
            .copied()
    }

    pub fn insert(&self, storage_key: &str, head_id: &str, count: u64) {
        self.entries
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .insert((storage_key.to_string(), head_id.to_string()), count);
    }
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
    pub profiles: Arc<ProfileService>,
    pub assets: AssetStore,
    pub cache: CacheStore,
    pub artifacts: CacheStore,
    pub language_scans: crate::languages::LanguageScans,
    pub activity: crate::activity::ActivityQueue,
    pub commit_counts: CommitCounts,
    /// Optional Whittle-backed issuer used when a local runner claims work.
    pub job_tokens: Option<Arc<dyn JobTokenIssuer>>,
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
        assets: AssetStore,
    ) -> Result<Self, String> {
        let (hook_authority, hook_path) =
            hook_sig::authority_and_path(hook_endpoint_url).map_err(|error| error.to_string())?;
        let web_auth = Arc::new(WebAuth::new(
            oidc.issuer.clone(),
            oidc.client_id.clone(),
            oidc.audience.clone(),
        ));
        let cache_root = assets
            .root()
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("cache");
        let cache = CacheStore::new(cache_root, DEFAULT_CACHE_ENTRY_MAX_BYTES)
            .map_err(|error| error.to_string())?;
        let artifacts_root = assets
            .root()
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("artifacts");
        let artifacts = CacheStore::new(artifacts_root, DEFAULT_CACHE_ENTRY_MAX_BYTES)
            .map_err(|error| error.to_string())?;
        let gitops = Arc::new(GitOps::new(
            store.clone(),
            backend.clone(),
            defaults,
            assets.clone(),
            cache.clone(),
        ));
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
            profiles: Arc::new(ProfileService::new()),
            assets,
            cache,
            artifacts,
            language_scans: crate::languages::LanguageScans::default(),
            activity: crate::activity::ActivityQueue::default(),
            commit_counts: CommitCounts::default(),
            job_tokens: None,
        })
    }

    /// Attach a job-token issuer so local runners can claim queued work.
    pub fn with_job_token_issuer(mut self, issuer: Arc<dyn JobTokenIssuer>) -> Self {
        self.job_tokens = Some(issuer);
        self
    }

    pub fn router(self) -> Router {
        let mut api = ApiDoc::openapi();
        let app = ApiRouter::new()
            .api_route("/healthz", get_with(healthz, doc_healthz))
            .api_route("/api/v1/openapi.json", get_with(openapi_json, doc_openapi))
            .api_route("/api/v1/me", get_with(me, doc_me))
            .api_route(
                "/api/v1/orgs",
                get_with(list_orgs, doc_list_orgs).post_with(create_org, doc_create_org),
            )
            .api_route(
                "/api/v1/orgs/{org}",
                aide::axum::routing::patch_with(rename_org, doc_rename_org)
                    .delete_with(delete_org, doc_delete_org),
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
                "/api/v1/orgs/{org}/repos/{repo}/transfer",
                post_with(transfer_repo, doc_transfer_repo),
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
                "/api/v1/orgs/{org}/repos/{repo}/config",
                get_with(get_repo_config, doc_get_repo_config)
                    .put_with(update_repo_config, doc_update_repo_config),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/rules",
                get_with(get_repo_rules, doc_get_repo_rules)
                    .put_with(update_repo_rules, doc_update_repo_rules),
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
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/languages",
                get_with(get_languages, doc_get_languages),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/releases",
                get_with(list_releases, doc_list_releases)
                    .post_with(create_release, doc_create_release),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/releases/latest",
                get_with(get_latest_release, doc_get_latest_release),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/releases/tags/{*tag}",
                get_with(get_release_by_tag, doc_get_release_by_tag),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/releases/generate-notes",
                post_with(generate_release_notes, doc_generate_release_notes),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/releases/{id}",
                get_with(get_release, doc_get_release)
                    .patch_with(update_release, doc_update_release)
                    .delete_with(delete_release, doc_delete_release),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/releases/{id}/assets",
                get_with(list_release_assets, doc_list_release_assets)
                    .post_with(upload_release_asset, doc_upload_release_asset),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/releases/{id}/assets/{asset_id}",
                get_with(get_release_asset, doc_get_release_asset)
                    .delete_with(delete_release_asset, doc_delete_release_asset),
            )
            .api_route(
                "/api/v1/orgs/{org}/repos/{repo}/releases/{id}/assets/{asset_id}/download",
                get_with(download_release_asset, doc_download_release_asset),
            )
            .route("/api/v1/runner/claim", axum::routing::post(runner_claim))
            .route("/api/v1/runner/report", axum::routing::post(runner_report))
            .route("/api/v1/runner/status", axum::routing::get(runner_status))
            .route(
                RUNNER_ARTIFACTS_PATH,
                axum::routing::get(runner_list_artifacts),
            )
            .route(
                RUNNER_ARTIFACT_ARCHIVE_PATH,
                axum::routing::get(runner_download_artifact).put(runner_upload_artifact),
            )
            .route(
                "/api/v1/runner/register",
                axum::routing::post(runner_register),
            )
            .route("/api/v1/runner/work", axum::routing::post(runner_work))
            .route(
                "/api/v1/whittle/oauth/token",
                axum::routing::post(whittle_oauth_token_proxy),
            )
            .route(
                "/api/v1/orgs/{org}/repos/{repo}/runs",
                axum::routing::get(list_ci_runs).post(create_ci_run),
            )
            .route(
                "/api/v1/orgs/{org}/repos/{repo}/runs/{run_id}",
                axum::routing::get(get_ci_run),
            )
            .route(
                "/api/v1/orgs/{org}/repos/{repo}/runs/{run_id}/cancel",
                axum::routing::post(cancel_ci_run),
            )
            .route(
                "/api/v1/orgs/{org}/repos/{repo}/runs/{run_id}/rerun",
                axum::routing::post(rerun_ci_run),
            )
            .route(
                "/api/v1/orgs/{org}/repos/{repo}/runs/{run_id}/jobs/{job_id}/logs",
                axum::routing::get(ci_job_logs),
            )
            .route(
                "/api/v1/orgs/{org}/repos/{repo}/cache",
                axum::routing::get(list_cache_entries),
            )
            .route(
                "/api/v1/orgs/{org}/repos/{repo}/cache/restore",
                axum::routing::get(restore_cache_entry),
            )
            .route(
                "/api/v1/orgs/{org}/repos/{repo}/cache/archive",
                axum::routing::put(upload_cache_entry).delete(delete_cache_entry),
            )
            .route(
                "/api/v1/orgs/{org}/repos/{repo}/cache/prune",
                axum::routing::post(prune_cache_entries),
            )
            .route(HOOK_PATH, axum::routing::post(enroute_hook))
            .route(
                "/internal/defaults",
                axum::routing::post(apply_defaults_endpoint),
            )
            .route("/ui/app.js", axum::routing::get(crate::html::ui_js))
            .route("/ui/app_bg.wasm", axum::routing::get(crate::html::ui_wasm))
            .route("/ui/editor.css", axum::routing::get(crate::html::ui_css))
            .route("/ui/site.css", axum::routing::get(crate::html::ui_site_css))
            .route("/ui/site.js", axum::routing::get(crate::html::ui_site_js))
            .route(
                "/ui/mermaid.min.js",
                axum::routing::get(crate::html::ui_mermaid_js),
            )
            .route(
                "/ui/font/ComicShannsMono-Regular.ttf",
                axum::routing::get(crate::html::ui_font),
            )
            .route("/ui/logo/{name}", axum::routing::get(crate::html::ui_logo))
            .route(
                "/ui/avatar/{key}",
                axum::routing::get(crate::html::ui_avatar),
            )
            .route(
                "/r/{org}/{repo}/commits",
                axum::routing::get(crate::html::commits_page),
            )
            .route(
                "/r/{org}/{repo}/commit/{commit}",
                axum::routing::get(crate::html::commit_page),
            )
            .route(
                "/r/{org}/{repo}/branches",
                axum::routing::get(crate::html::branches_page),
            )
            .route(
                "/r/{org}/{repo}/tags",
                axum::routing::get(crate::html::tags_page),
            )
            .route(
                "/r/{org}/{repo}/releases",
                axum::routing::get(crate::html::releases_page),
            )
            .route(
                "/r/{org}/{repo}/releases/{*tag}",
                axum::routing::get(crate::html::release_page),
            )
            .route(
                "/r/{org}/{repo}/settings",
                axum::routing::get(crate::html::repo_settings_page)
                    .post(crate::html::repo_settings_post),
            )
            .route(
                "/r/{org}/{repo}/settings/rules",
                axum::routing::get(crate::html::rules_page).post(crate::html::rules_page_post),
            )
            .route(
                "/r/{org}/{repo}/settings/code",
                axum::routing::get(crate::html::repo_settings_code_page),
            )
            .route("/", axum::routing::get(crate::html::landing))
            .route(
                "/actions",
                axum::routing::get(crate::html::builtin_actions_index_page),
            )
            .route(
                "/actions/{action}",
                axum::routing::get(crate::html::builtin_action_docs_page),
            )
            .route("/orgs/{org}", axum::routing::get(crate::html::org_page))
            .route("/settings", axum::routing::get(crate::html::settings_page))
            .route("/login", axum::routing::get(crate::html::login))
            .route(
                "/auth/callback",
                axum::routing::get(crate::html::auth_callback),
            )
            .route("/logout", axum::routing::get(crate::html::logout))
            .route(
                "/r/{org}/{repo}",
                axum::routing::get(crate::html::repo_page),
            )
            .route(
                "/r/{org}/{repo}/actions",
                axum::routing::get(crate::html::actions_page),
            )
            .route(
                "/r/{org}/{repo}/actions/runs/{run_id}",
                axum::routing::get(crate::html::workflow_run_page),
            )
            .route(
                "/new",
                axum::routing::get(crate::html::new_repo_page).post(crate::html::create_repo_form),
            )
            .route(
                "/new/org",
                axum::routing::get(crate::html::new_org_page).post(crate::html::create_org_form),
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
        let redirect_state = self.clone();
        router
            .layer(Extension(spec))
            .with_state(self)
            .layer(axum::middleware::from_fn(capture_return_path))
            .layer(axum::middleware::from_fn_with_state(
                redirect_state,
                redirect_moved_repo,
            ))
    }
}

async fn redirect_moved_repo(
    State(state): State<AppState>,
    request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    if !matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    ) {
        return next.run(request).await;
    }
    let Some(location) = moved_repo_location(&state, request.uri()) else {
        return next.run(request).await;
    };
    let mut headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(&location) {
        headers.insert(header::LOCATION, value);
    }
    (StatusCode::FOUND, headers).into_response()
}

fn moved_repo_location(state: &AppState, uri: &axum::http::Uri) -> Option<String> {
    let path = uri.path();
    let segments = path.trim_matches('/').split('/').collect::<Vec<_>>();
    let (org, repo, consumed, html) = if segments.len() >= 3 && segments[0] == "r" {
        (segments[1], segments[2], 3, true)
    } else if segments.len() >= 6
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "orgs"
        && segments[4] == "repos"
    {
        (segments[3], segments[5], 6, false)
    } else {
        return None;
    };
    if org.is_empty() || repo.is_empty() {
        return None;
    }
    if state.store.find_repo(org, repo).ok().flatten().is_some() {
        return None;
    }
    let target = state.store.find_repo_redirect(org, repo).ok().flatten()?;
    if target.org == org && target.name == repo {
        return None;
    }
    let mut location = if html {
        format!(
            "/r/{}/{}",
            crate::html::escape_url(&target.org),
            crate::html::escape_url(&target.name)
        )
    } else {
        format!(
            "/api/v1/orgs/{}/repos/{}",
            crate::html::escape_url(&target.org),
            crate::html::escape_url(&target.name)
        )
    };
    if segments.len() > consumed {
        location.push('/');
        location.push_str(&segments[consumed..].join("/"));
    }
    if let Some(query) = uri.query() {
        location.push('?');
        location.push_str(query);
    }
    Some(location)
}

async fn capture_return_path(request: AxumRequest, next: axum::middleware::Next) -> Response {
    let path = request
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_string(), |value| value.as_str().to_string());
    crate::html::with_return_path(path, next.run(request)).await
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
                    name: "releases".to_string(),
                    description: Some("GitHub-style releases and release assets.".to_string()),
                    ..Tag::default()
                },
                Tag {
                    name: "rules".to_string(),
                    description: Some(
                        "Repository rules stored in organisation configuration.".to_string(),
                    ),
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

    fn service_unavailable(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: message.into(),
            www_authenticate: None,
        }
    }

    fn payload_too_large(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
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

impl From<String> for ApiError {
    fn from(error: String) -> Self {
        ApiError::bad_request(error)
    }
}

impl From<GitOpsError> for ApiError {
    fn from(error: GitOpsError) -> Self {
        match error {
            GitOpsError::Store(error) => ApiError::from(error),
            GitOpsError::Backend(error) => map_backend_error(error),
            GitOpsError::Config(message) => ApiError::bad_request(message),
            GitOpsError::Validation(message) => ApiError::bad_request(message),
            GitOpsError::Conflict(message) => ApiError::conflict(message),
            GitOpsError::NotFound(message) => ApiError::not_found(message),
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

pub(crate) async fn verify_identity(state: &AppState, token: &str) -> Result<Identity, AuthError> {
    let identity = state.verifier.verify(token).await?;
    Ok(state
        .profiles
        .enrich(&state.store, state.verifier.as_ref(), token, identity)
        .await)
}

pub async fn authenticate_optional(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Identity, ApiError> {
    match extract_token(headers) {
        Ok(Some(token)) => verify_identity(state, &token)
            .await
            .map_err(|error| ApiError::unauthorized(auth_error_message(&error))),
        Ok(None) => match session_token(headers) {
            Some(token) => match verify_identity(state, &token).await {
                Ok(identity) => Ok(identity),
                Err(_) => Ok(Identity::anonymous()),
            },
            None => Ok(Identity::anonymous()),
        },
        Err(message) => Err(ApiError::unauthorized(message)),
    }
}

pub async fn authenticate_required(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Identity, ApiError> {
    match extract_token(headers) {
        Ok(Some(token)) => verify_identity(state, &token)
            .await
            .map_err(|error| ApiError::unauthorized(auth_error_message(&error))),
        Ok(None) => match session_token(headers) {
            Some(token) => verify_identity(state, &token)
                .await
                .map_err(|error| ApiError::unauthorized(auth_error_message(&error))),
            None => Err(ApiError::unauthorized("missing bearer token")),
        },
        Err(message) => Err(ApiError::unauthorized(message)),
    }
}

pub async fn authenticate_html(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Identity, ApiError> {
    match extract_token(headers) {
        Ok(Some(token)) => verify_identity(state, &token)
            .await
            .map_err(|error| ApiError::unauthorized(auth_error_message(&error))),
        Ok(None) => match session_token(headers) {
            Some(token) => match verify_identity(state, &token).await {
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

fn policy_allowed_for(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: Option<&RepoRecord>,
    action: Action,
    refname: Option<&str>,
) -> Result<Result<(), String>, String> {
    let bindings = match repo {
        Some(repo) => state
            .store
            .list_bindings_for_repo(org.id, repo.id)
            .map_err(|error| error.to_string())?,
        None => state
            .store
            .list_bindings_for_org(org.id)
            .map_err(|error| error.to_string())?,
    };
    Ok(Policy::evaluate(
        identity, &bindings, action, &org.name, repo, refname,
    ))
}

fn evaluate_access_outcome(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: Option<&RepoRecord>,
    action: Action,
    refname: Option<&str>,
) -> Result<Result<(), String>, String> {
    let normal = policy_allowed_for(state, identity, org, repo, action, refname)?;
    if normal.is_ok() {
        return Ok(normal);
    }
    let Some(repo) = repo else {
        return Ok(normal);
    };
    // Root `_config` has no bindings file of its own, so managers of any
    // organisation may read, write, or force-replace it like the config API.
    if repo.name != CONFIG_REPO
        || !matches!(
            action,
            Action::ContentsRead | Action::ContentsWrite | Action::RefForce
        )
    {
        return Ok(normal);
    }
    if org.name == ROOT_ORG {
        for candidate in state.store.list_orgs().map_err(|error| error.to_string())? {
            let outcome =
                policy_allowed_for(state, identity, &candidate, None, Action::OrgManage, None)?;
            if outcome.is_ok() {
                return Ok(Ok(()));
            }
            for candidate_repo in state
                .store
                .list_repos(candidate.id)
                .map_err(|error| error.to_string())?
            {
                let outcome = policy_allowed_for(
                    state,
                    identity,
                    &candidate,
                    Some(&candidate_repo),
                    Action::RepoManage,
                    None,
                )?;
                if outcome.is_ok() {
                    return Ok(Ok(()));
                }
            }
        }
        return Ok(normal);
    }
    let org_manage = policy_allowed_for(state, identity, org, None, Action::OrgManage, None)?;
    if org_manage.is_ok() {
        return Ok(Ok(()));
    }
    for candidate_repo in state
        .store
        .list_repos(org.id)
        .map_err(|error| error.to_string())?
    {
        let outcome = policy_allowed_for(
            state,
            identity,
            org,
            Some(&candidate_repo),
            Action::RepoManage,
            None,
        )?;
        if outcome.is_ok() {
            return Ok(Ok(()));
        }
    }
    Ok(normal)
}

pub fn policy_allows(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: Option<&RepoRecord>,
    action: Action,
    refname: Option<&str>,
) -> Result<bool, ApiError> {
    let outcome = evaluate_access_outcome(state, identity, org, repo, action, refname)
        .map_err(ApiError::internal)?;
    Ok(outcome.is_ok())
}

pub fn evaluate_access(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: Option<&RepoRecord>,
    action: Action,
    refname: Option<&str>,
) -> Result<(), AccessError> {
    let outcome = evaluate_access_outcome(state, identity, org, repo, action, refname)
        .map_err(AccessError::Internal)?;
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

pub(crate) fn require_mutations_enabled(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    if state.gitops.mutations_allowed()? {
        return Ok(());
    }
    if headers
        .get(ALLOW_MUTATIONS_HEADER)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    {
        return Ok(());
    }
    Err(ApiError::forbidden(
        "configuration mutations are disabled; set gitops.allow_mutations=true in _root/_config/config.toml or explicitly enable this request",
    ))
}

async fn ensure_org_config_repo(state: &AppState, org: &OrgRecord) -> Result<RepoRecord, ApiError> {
    state
        .gitops
        .ensure_org_config(org, None)
        .await
        .map_err(ApiError::from)
}

async fn find_config_repo_for_route(
    state: &AppState,
    org_name: &str,
    repo_name: &str,
) -> Result<(OrgRecord, RepoRecord), ApiError> {
    let org = if org_name == ROOT_ORG && state.store.find_org(org_name)?.is_none() {
        let org = state.gitops.ensure_root_org().await?;
        let names = state
            .store
            .list_orgs()?
            .into_iter()
            .filter(|org| org.name != ROOT_ORG)
            .map(|org| org.name)
            .collect::<std::collections::BTreeSet<_>>();
        state.gitops.ensure_root_config(&names).await?;
        org
    } else {
        find_org(state, org_name).await?
    };
    let repo = match state.store.find_repo(&org.name, repo_name)? {
        Some(repo) => repo,
        None if repo_name == CONFIG_REPO => state
            .gitops
            .ensure_org_config(&org, None)
            .await
            .map_err(ApiError::from)?,
        None => {
            return Err(ApiError::not_found(format!(
                "repository `{}/{}` not found",
                org.name, repo_name
            )));
        }
    };
    if repo.name != CONFIG_REPO {
        return Err(ApiError::bad_request(
            "only the reserved `_config` repositories expose configuration documents",
        ));
    }
    Ok((org, repo))
}

async fn load_org_config(
    state: &AppState,
    org: &OrgRecord,
) -> Result<
    (
        RepoRecord,
        Option<String>,
        std::collections::BTreeMap<String, String>,
    ),
    ApiError,
> {
    let repo = ensure_org_config_repo(state, org).await?;
    let (head, files) = state.gitops.load_files(&repo).await?;
    Ok((repo, head, files))
}

#[allow(clippy::too_many_arguments)]
async fn commit_org_config(
    state: &AppState,
    org: &OrgRecord,
    repo: &RepoRecord,
    head: Option<&str>,
    files: &std::collections::BTreeMap<String, String>,
    allow_delete: bool,
    message: &str,
    identity: &Identity,
) -> Result<CreatedCommit, ApiError> {
    state
        .gitops
        .commit_tree(
            org,
            repo,
            head,
            files,
            allow_delete,
            message,
            &identity.commit_identity(),
        )
        .await
        .map_err(ApiError::from)
}

pub(crate) fn identity_manages_org(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
) -> Result<bool, ApiError> {
    policy_allows(state, identity, org, None, Action::OrgManage, None)
}

pub(crate) fn identity_manages_repo(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<bool, ApiError> {
    policy_allows(state, identity, org, Some(repo), Action::RepoManage, None)
}

/// Whether the caller may edit repository settings for `repo`: `org:manage`,
/// or `repo:manage` on the target repository. Configuration repositories use
/// the organisation/root settings permission.
pub(crate) fn repo_settings_editable(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<bool, ApiError> {
    if identity.anonymous {
        return Ok(false);
    }
    if org.name == ROOT_ORG {
        return identity_manages_any_org(state, identity);
    }
    if repo.name == CONFIG_REPO {
        return identity_manages_org(state, identity, org);
    }
    if identity_manages_org(state, identity, org)? {
        return Ok(true);
    }
    identity_manages_repo(state, identity, org, repo)
}

pub(crate) fn require_repo_settings_manage(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<(), ApiError> {
    if identity.anonymous {
        return Err(ApiError::unauthorized(
            "sign in to change repository settings",
        ));
    }
    if repo_settings_editable(state, identity, org, repo)? {
        Ok(())
    } else {
        Err(ApiError::forbidden(format!(
            "caller lacks `repo:manage` on `{}/{}` or `org:manage`",
            org.name, repo.name
        )))
    }
}

pub(crate) fn identity_manages_any_org(
    state: &AppState,
    identity: &Identity,
) -> Result<bool, ApiError> {
    for org in state.store.list_orgs()? {
        if identity_manages_org(state, identity, &org)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn repo_creatable_orgs(
    state: &AppState,
    identity: &Identity,
) -> Result<Vec<OrgRecord>, ApiError> {
    let mut orgs = Vec::new();
    for org in state.store.list_orgs()? {
        if org.name == ROOT_ORG {
            continue;
        }
        if policy_allows(state, identity, &org, None, Action::RepoCreate, None)? {
            orgs.push(org);
        }
    }
    Ok(orgs)
}

pub(crate) fn config_settings_editable(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
) -> Result<bool, ApiError> {
    if identity.anonymous {
        return Ok(false);
    }
    if org.name == ROOT_ORG {
        identity_manages_any_org(state, identity)
    } else {
        identity_manages_org(state, identity, org)
    }
}

/// Require `org:manage` for the target organisation, or on at least one
/// organisation for the reserved `_root` configuration. Also records the
/// audited policy decision.
pub(crate) fn require_config_settings_manage(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
) -> Result<(), ApiError> {
    if identity.anonymous {
        return Err(ApiError::unauthorized(
            "sign in to change configuration settings",
        ));
    }
    if org.name != ROOT_ORG {
        return require_allowed(state, identity, org, None, Action::OrgManage, None);
    }
    let mut managed = None;
    for candidate in state.store.list_orgs()? {
        if policy_allows(state, identity, &candidate, None, Action::OrgManage, None)? {
            managed = Some(candidate);
            break;
        }
    }
    if let Some(candidate) = managed {
        return evaluate_access(state, identity, &candidate, None, Action::OrgManage, None)
            .map_err(|error| map_access_error(error, identity.anonymous));
    }
    Err(ApiError::forbidden(
        "caller lacks `org:manage` on any organisation or a sufficient token scope",
    ))
}

pub(crate) fn require_any_org_manage(
    state: &AppState,
    identity: &Identity,
) -> Result<(), ApiError> {
    if identity.anonymous {
        return Err(ApiError::unauthorized("sign in to create an organisation"));
    }
    let mut managed = None;
    for candidate in state.store.list_orgs()? {
        if policy_allows(state, identity, &candidate, None, Action::OrgManage, None)? {
            managed = Some(candidate);
            break;
        }
    }
    if let Some(candidate) = managed {
        return evaluate_access(state, identity, &candidate, None, Action::OrgManage, None)
            .map_err(|error| map_access_error(error, identity.anonymous));
    }
    Err(ApiError::forbidden(
        "caller lacks `org:manage` on any organisation or a sufficient token scope",
    ))
}

fn config_file_editable(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    config_repo: &RepoRecord,
    path: &str,
) -> Result<bool, ApiError> {
    if org.name == ROOT_ORG {
        return identity_manages_any_org(state, identity);
    }
    if path == ORG_FILE || path == DEFAULTS_FILE {
        return identity_manages_org(state, identity, org);
    }
    if let Some(name) = path
        .strip_prefix("rules/")
        .and_then(|rest| rest.strip_suffix(".toml"))
    {
        if name.is_empty() || name.contains('/') {
            return Ok(false);
        }
        if identity_manages_org(state, identity, org)? {
            return Ok(true);
        }
        if policy_allows(
            state,
            identity,
            org,
            Some(config_repo),
            Action::RuleManage,
            None,
        )? {
            return Ok(true);
        }
        if let Some(repo) = state.store.find_repo(&org.name, name)? {
            return policy_allows(state, identity, org, Some(&repo), Action::RuleManage, None);
        }
        return Ok(false);
    }
    if let Some(rest) = path.strip_prefix("repos/")
        && let Some(name) = rest.strip_suffix(".toml")
    {
        if name == CONFIG_REPO {
            return Ok(identity_manages_org(state, identity, org)?
                || identity_manages_repo(state, identity, org, config_repo)?);
        }
        if let Some(repo) = state.store.find_repo(&org.name, name)? {
            return Ok(identity_manages_org(state, identity, org)?
                || identity_manages_repo(state, identity, org, &repo)?);
        }
        return identity_manages_org(state, identity, org);
    }
    policy_allows(
        state,
        identity,
        org,
        Some(config_repo),
        Action::ContentsWrite,
        None,
    )
}

pub(crate) fn config_write_allowed(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    config_repo: &RepoRecord,
) -> Result<bool, ApiError> {
    if org.name == ROOT_ORG {
        return identity_manages_any_org(state, identity);
    }
    if policy_allows(
        state,
        identity,
        org,
        Some(config_repo),
        Action::ContentsWrite,
        None,
    )? {
        return Ok(true);
    }
    if identity_manages_org(state, identity, org)? {
        return Ok(true);
    }
    if policy_allows(
        state,
        identity,
        org,
        Some(config_repo),
        Action::RuleManage,
        None,
    )? {
        return Ok(true);
    }
    for repo in state.store.list_repos(org.id)? {
        if policy_allows(state, identity, org, Some(&repo), Action::RuleManage, None)? {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn config_doc(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<ConfigDocView, ApiError> {
    let (head, files) = state.gitops.load_files(repo).await?;
    let can_edit = config_write_allowed(state, identity, org, repo)?;
    let mut views = Vec::new();
    for (path, content) in files {
        let editable = can_edit && config_file_editable(state, identity, org, repo, &path)?;
        views.push(ConfigFileView {
            path,
            content,
            editable,
        });
    }
    Ok(ConfigDocView {
        org: org.name.clone(),
        repo: repo.name.clone(),
        head: head.unwrap_or_default(),
        can_edit,
        files: views,
    })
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
    /// Display name from OIDC profile claims, if available.
    name: Option<String>,
    /// Email from OIDC profile claims, if available.
    email: Option<String>,
    /// Preferred username from OIDC profile claims, if available.
    preferred_username: Option<String>,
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
        name: identity.name,
        email: identity.email,
        preferred_username: identity.preferred_username,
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

#[derive(Deserialize, JsonSchema, Default)]
pub struct ShowHiddenQuery {
    /// Include underscore-prefixed hidden repositories and the reserved `_root`
    /// organisation in listings.
    #[serde(default, alias = "show-hidden")]
    pub show_hidden: Option<bool>,
}

async fn list_orgs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ShowHiddenQuery>,
) -> Result<Json<Vec<OrgRecord>>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let show_hidden = query.show_hidden.unwrap_or(false);
    let mut visible = Vec::new();
    for org in state.store.list_orgs()? {
        if org.name == ROOT_ORG && !show_hidden {
            continue;
        }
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

#[derive(Deserialize, JsonSchema)]
struct CreateOrgBody {
    /// Organisation name: ASCII letters, digits, `.`, `_` and `-`, up to 100 characters.
    name: String,
    /// Optional organisation description.
    #[serde(default)]
    description: Option<String>,
    /// Default repository visibility for new repositories; defaults to `internal`.
    #[serde(default)]
    visibility: Option<VisibilityPreset>,
    /// Default repository branch for new repositories; accepts a short branch
    /// name or `refs/heads/...` and defaults to `main` (`refs/heads/main`).
    #[serde(default)]
    default_branch: Option<String>,
}

async fn create_org(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateOrgBody>,
) -> Result<(StatusCode, Json<OrgRecord>), ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    validate_org_name(&body.name)?;
    if body.name == ROOT_ORG {
        return Err(ApiError::bad_request(
            "the reserved `_root` organisation cannot be created",
        ));
    }
    if body.name == config_files::RESERVED_ACTIONS_ORG {
        return Err(ApiError::bad_request(
            "the reserved `actions` organisation is for built-in CI actions and cannot be created",
        ));
    }
    require_any_org_manage(&state, &identity)?;
    require_mutations_enabled(&state, &headers)?;
    let visibility = body.visibility.unwrap_or(VisibilityPreset::Internal);
    let default_branch = body.default_branch.unwrap_or_else(|| "main".to_string());
    let org = state
        .gitops
        .create_org(
            &body.name,
            body.description.as_deref().unwrap_or_default(),
            visibility,
            &default_branch,
            &identity.subject,
            &identity.commit_identity(),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(org)))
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
    require_mutations_enabled(&state, &headers)?;
    validate_org_name(&body.name)?;
    if org.name == ROOT_ORG || body.name == ROOT_ORG {
        return Err(ApiError::bad_request(
            "the reserved `_root` organisation cannot be renamed or replaced",
        ));
    }
    if org.name == config_files::RESERVED_ACTIONS_ORG
        || body.name == config_files::RESERVED_ACTIONS_ORG
    {
        return Err(ApiError::bad_request(
            "the reserved `actions` organisation cannot be renamed or replaced",
        ));
    }
    if state.store.find_org(&body.name)?.is_some() && body.name != org.name {
        return Err(ApiError::conflict(format!(
            "organisation `{}` already exists",
            body.name
        )));
    }
    if state.store.find_repo(&org.name, CONFIG_REPO)?.is_none() {
        ensure_org_config_repo(&state, &org).await?;
    }
    let updated = state
        .gitops
        .rename_org(&org, &body.name, &identity.commit_identity())
        .await?;
    Ok(Json(updated))
}

async fn delete_org(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(OrgPath { org: org_name }): Path<OrgPath>,
) -> Result<StatusCode, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    require_allowed(&state, &identity, &org, None, Action::OrgManage, None)?;
    require_mutations_enabled(&state, &headers)?;
    if org.name == ROOT_ORG {
        return Err(ApiError::forbidden(
            "the reserved `_root` organisation cannot be deleted",
        ));
    }
    if org.name == config_files::RESERVED_ACTIONS_ORG {
        return Err(ApiError::forbidden(
            "the reserved `actions` organisation is for built-in CI actions and cannot be deleted",
        ));
    }
    let artifact_files = ci_store::artifact_storage_names_for_org(&state.store, org.id)?;
    state
        .gitops
        .delete_org(&org, &identity.commit_identity())
        .await?;
    state.artifacts.remove_many(&artifact_files);
    Ok(StatusCode::NO_CONTENT)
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum TemplateConfigMode {
    /// Snapshot the template's resolved configuration at creation time.
    #[default]
    Copy,
    /// Resolve configuration live through `config_from`.
    Sync,
    /// Do not copy or sync configuration.
    None,
}

impl TemplateConfigMode {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        match value {
            "copy" => Ok(TemplateConfigMode::Copy),
            "sync" => Ok(TemplateConfigMode::Sync),
            "none" => Ok(TemplateConfigMode::None),
            other => Err(format!(
                "invalid template config mode `{other}`: use `copy`, `sync` or `none`"
            )),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub(crate) struct CreateRepoTemplate {
    /// Source repository name in the same organisation.
    pub(crate) repo: String,
    /// How repository configuration is taken from the template: `copy` takes a
    /// point-in-time snapshot, `sync` writes `config_from` for live tracking,
    /// and `none` does not copy configuration.
    #[serde(default)]
    pub(crate) config: TemplateConfigMode,
    /// Copy the template's default-branch files into an initial commit of the
    /// new repository (content is point-in-time only).
    #[serde(default)]
    pub(crate) content: bool,
}

pub(crate) struct CreateRepoOptions {
    pub name: String,
    pub description: Option<String>,
    pub visibility: Option<VisibilityPreset>,
    pub default_branch: Option<String>,
    pub template: Option<CreateRepoTemplate>,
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
    /// Optional repository description; at most 350 characters.
    #[serde(default)]
    description: Option<String>,
    /// Optional template repository selection. Omit for the ordinary empty
    /// repository with explicitly provided settings.
    #[serde(default)]
    template: Option<CreateRepoTemplate>,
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

#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_repo_for_org(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    options: CreateRepoOptions,
    headers: &HeaderMap,
) -> Result<RepoRecord, ApiError> {
    validate_repo_name(&options.name)?;
    if config_files::is_reserved_repo_name(&options.name) {
        return Err(ApiError::conflict(format!(
            "repository name `{}` is reserved",
            options.name
        )));
    }
    require_allowed(state, identity, org, None, Action::RepoCreate, None)?;
    require_mutations_enabled(state, headers)?;
    if state.store.find_repo(&org.name, &options.name)?.is_some() {
        return Err(ApiError::conflict(format!(
            "repository `{}/{}` already exists",
            org.name, options.name
        )));
    }
    let mut template_content_changes = None;
    if let Some(template) = &options.template {
        config_files::validate_repo_name(&template.repo)?;
        let source = state
            .store
            .find_repo(&org.name, &template.repo)?
            .ok_or_else(|| {
                ApiError::not_found(format!(
                    "template repository `{}/{}` not found",
                    org.name, template.repo
                ))
            })?;
        require_allowed(
            state,
            identity,
            org,
            Some(&source),
            Action::ContentsRead,
            None,
        )?;
        if template.config != TemplateConfigMode::None
            && (options.description.is_some()
                || options.visibility.is_some()
                || options.default_branch.is_some())
        {
            return Err(ApiError::bad_request(
                "template configuration supplies repository settings; omit `description`, `visibility` and `default_branch` or use template config `none`",
            ));
        }
        if template.content {
            template_content_changes = Some(state.gitops.snapshot_template_content(&source).await?);
        }
    }
    let explicit_branch = if options
        .template
        .as_ref()
        .is_some_and(|template| template.config != TemplateConfigMode::None)
    {
        None
    } else {
        Some(normalize_branch(
            options
                .default_branch
                .as_deref()
                .unwrap_or("refs/heads/main"),
        )?)
    };
    let description = options.description.as_deref().unwrap_or_default();
    if explicit_branch.is_some() {
        config_files::validate_repo_description(description)?;
    }
    let (config_repo, head, mut files) = load_org_config(state, org).await?;
    let storage_key = format!("repo-{}", Uuid::new_v4());
    let (repo_file, rule_file) = match &options.template {
        Some(template)
            if matches!(
                template.config,
                TemplateConfigMode::Copy | TemplateConfigMode::Sync
            ) =>
        {
            let resolved = config_files::validate_org_files(&files)?;
            let source = resolved.repos.get(&template.repo).ok_or_else(|| {
                ApiError::bad_request(format!(
                    "template repository `{}/{}` has no repository configuration",
                    org.name, template.repo
                ))
            })?;
            match template.config {
                TemplateConfigMode::Copy => {
                    config_files::snapshot_repo_config(storage_key.clone(), source)
                }
                TemplateConfigMode::Sync => (
                    RepoFile {
                        repo: RepoSection {
                            config_from: Some(template.repo.clone()),
                            storage_key: Some(storage_key.clone()),
                            ..RepoSection::default()
                        },
                        bindings: Vec::new(),
                    },
                    None,
                ),
                TemplateConfigMode::None => unreachable!(),
            }
        }
        _ => {
            let branch = explicit_branch
                .clone()
                .unwrap_or_else(|| "refs/heads/main".to_string());
            let visibility = options.visibility.unwrap_or(VisibilityPreset::Private);
            (
                RepoFile {
                    repo: RepoSection {
                        description: description.to_string(),
                        storage_key: Some(storage_key.clone()),
                        extends: None,
                        config_from: None,
                        visibility: Some(visibility.as_str().to_string()),
                        default_branch: Some(branch),
                        archived: Some(false),
                        immutable_releases: None,
                        workflows: None,
                        actions: None,
                    },
                    bindings: Vec::new(),
                },
                None,
            )
        }
    };
    files.insert(
        config_files::repo_file_path(&options.name),
        config_files::render_repo_file(&repo_file)?,
    );
    if let Some(rule_file) = rule_file {
        files.insert(
            config_files::rule_file_path(&options.name),
            crate::rules::render_rule_file(&rule_file)?,
        );
    }
    commit_org_config(
        state,
        org,
        &config_repo,
        head.as_deref(),
        &files,
        false,
        &format!("Create repository {}/{}", org.name, options.name),
        identity,
    )
    .await?;
    let repo = state
        .store
        .find_repo(&org.name, &options.name)?
        .ok_or_else(|| ApiError::internal("repository was not projected from configuration"))?;
    if let Some(changes) = template_content_changes {
        let template_name = options
            .template
            .as_ref()
            .map(|template| template.repo.as_str())
            .unwrap_or_default();
        state
            .backend
            .create_commit(
                &repo.storage_key,
                &repo.default_branch,
                Some(crate::enroute::ExpectedOld::Absent),
                &format!("Create repository from template {template_name}"),
                &identity.commit_identity(),
                changes,
            )
            .await
            .map_err(map_backend_error)?;
    }
    Ok(repo)
}

async fn create_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(OrgPath { org: org_name }): Path<OrgPath>,
    Json(body): Json<CreateRepoBody>,
) -> Result<(StatusCode, Json<RepoRecord>), ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = create_repo_for_org(
        &state,
        &identity,
        &org,
        CreateRepoOptions {
            name: body.name,
            description: body.description,
            visibility: body.visibility,
            default_branch: body.default_branch,
            template: body.template,
        },
        &headers,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(repo)))
}

async fn list_repos(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(OrgPath { org: org_name }): Path<OrgPath>,
    Query(query): Query<ShowHiddenQuery>,
) -> Result<Json<Vec<RepoRecord>>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let show_hidden = query.show_hidden.unwrap_or(false);
    let hide_underscores = state.gitops.hide_underscore_repos()?;
    let mut visible = Vec::new();
    for repo in state.store.list_repos(org.id)? {
        if repo.hidden && hide_underscores && !show_hidden {
            continue;
        }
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
    /// Repository description; omitted to keep the current description.
    #[serde(default)]
    description: Option<String>,
    /// Whether the repository is archived.
    #[serde(default)]
    archived: Option<bool>,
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
    require_mutations_enabled(&state, &headers)?;
    if repo.name == CONFIG_REPO
        && (body.name.is_some() && body.name.as_deref() != Some(repo.name.as_str())
            || body.default_branch.is_some())
    {
        return Err(ApiError::bad_request(
            "the reserved `_config` repository cannot be renamed or have its branch changed through the repository API",
        ));
    }
    let new_name = match body.name {
        Some(name) => {
            validate_repo_name(&name)?;
            if config_files::is_reserved_repo_name(&name) && name != repo.name {
                return Err(ApiError::conflict("repository name `_config` is reserved"));
            }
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
    let (config_repo, head, mut files) = load_org_config(&state, &org).await?;
    let old_path = config_files::repo_file_path(&repo.name);
    let text = files
        .remove(&old_path)
        .ok_or_else(|| ApiError::internal(format!("missing configuration for {old_path}")))?;
    let mut repo_file = config_files::parse_repo_file(&old_path, &text)?;
    if repo_file.repo.config_from.is_some()
        && (body.default_branch.is_some() || body.description.is_some() || body.archived.is_some())
    {
        return Err(ApiError::conflict(format!(
            "repository `{}/{}` follows config_from and its settings cannot be edited directly; edit the source repository instead",
            org.name, repo.name
        )));
    }
    if let Some(name) = new_name.as_deref()
        && name != repo.name
    {
        let referrers = config_files::config_from_referrers(&files, &repo.name)?;
        if !referrers.is_empty() {
            return Err(ApiError::conflict(format!(
                "repository `{}/{}` is a config_from source for {}; cannot rename it while referenced",
                org.name,
                repo.name,
                referrers.join(", ")
            )));
        }
    }
    if let Some(branch) = body.default_branch {
        repo_file.repo.default_branch = Some(normalize_branch(&branch)?);
    }
    if let Some(description) = body.description {
        config_files::validate_repo_description(&description)?;
        repo_file.repo.description = description;
    }
    if let Some(archived) = body.archived {
        repo_file.repo.archived = Some(archived);
    }
    let target_name = new_name.unwrap_or_else(|| repo.name.clone());
    let new_path = config_files::repo_file_path(&target_name);
    files.insert(new_path, config_files::render_repo_file(&repo_file)?);
    commit_org_config(
        &state,
        &org,
        &config_repo,
        head.as_deref(),
        &files,
        true,
        &format!("Update repository {}/{}", org.name, target_name),
        &identity,
    )
    .await?;
    let updated = state
        .store
        .find_repo(&org.name, &target_name)?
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
    require_mutations_enabled(&state, &headers)?;
    if repo.name == CONFIG_REPO {
        return Err(ApiError::forbidden(
            "the reserved `_config` repository cannot be deleted",
        ));
    }
    let (config_repo, head, mut files) = load_org_config(&state, &org).await?;
    let referrers = config_files::config_from_referrers(&files, &repo.name)?;
    if !referrers.is_empty() {
        return Err(ApiError::conflict(format!(
            "repository `{}/{}` is a config_from source for {}; cannot delete it while referenced",
            org.name,
            repo.name,
            referrers.join(", ")
        )));
    }
    files.remove(&config_files::repo_file_path(&repo.name));
    commit_org_config(
        &state,
        &org,
        &config_repo,
        head.as_deref(),
        &files,
        true,
        &format!("Delete repository {}/{}", org.name, repo.name),
        &identity,
    )
    .await?;
    let artifact_files = ci_store::artifact_storage_names_for_repo(&state.store, repo.id)?;
    state.gitops.delete_repo_storage(&org, &repo).await?;
    state.artifacts.remove_many(&artifact_files);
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
    require_mutations_enabled(&state, &headers)?;
    let (config_repo, head, mut files) = load_org_config(&state, &org).await?;
    let path = config_files::repo_file_path(&repo.name);
    let text = files
        .get(&path)
        .ok_or_else(|| ApiError::internal(format!("missing configuration for {path}")))?;
    let mut repo_file = config_files::parse_repo_file(&path, text)?;
    if repo_file.repo.config_from.is_some() {
        return Err(ApiError::conflict(format!(
            "repository `{}/{}` follows config_from and its visibility cannot be set directly",
            org.name, repo.name
        )));
    }
    repo_file.repo.visibility = Some(body.preset.as_str().to_string());
    files.insert(path, config_files::render_repo_file(&repo_file)?);
    commit_org_config(
        &state,
        &org,
        &config_repo,
        head.as_deref(),
        &files,
        false,
        &format!("Set visibility of {}/{}", org.name, repo.name),
        &identity,
    )
    .await?;
    let updated = state
        .store
        .find_repo(&org.name, &repo.name)?
        .ok_or_else(|| ApiError::not_found("repository disappeared"))?;
    Ok(Json(updated))
}

#[derive(Debug, Deserialize, JsonSchema)]
struct TransferRepoBody {
    /// Destination organisation name.
    org: String,
}

fn record_transfer_audit(
    state: &AppState,
    identity: &Identity,
    source_org: &OrgRecord,
    repo: &RepoRecord,
    target_org: &OrgRecord,
) -> Result<(), ApiError> {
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
        resource: format!("repo:{}/{}", target_org.name, repo.name),
        action: "repo:transfer".to_string(),
        refname: None,
        decision: true,
        reason: Some(format!(
            "transferred from {}/{}",
            source_org.name, repo.name
        )),
    };
    state.store.audit(&audit).map_err(ApiError::from)
}

async fn transfer_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Json(body): Json<TransferRepoBody>,
) -> Result<Json<RepoRecord>, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let source_org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &source_org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &source_org,
        Some(&repo),
        Action::RepoManage,
        None,
    )?;
    if source_org.name == ROOT_ORG || source_org.name == config_files::RESERVED_ACTIONS_ORG {
        return Err(ApiError::bad_request(format!(
            "the reserved `{}` organisation cannot transfer repositories",
            source_org.name
        )));
    }
    if repo.name == CONFIG_REPO || config_files::is_reserved_repo_name(&repo.name) {
        return Err(ApiError::forbidden(
            "the reserved `_config` repository cannot be transferred",
        ));
    }
    let target_name = body.org.trim();
    if target_name.is_empty() {
        return Err(ApiError::bad_request(
            "target organisation name is required",
        ));
    }
    validate_org_name(target_name)?;
    if target_name == source_org.name {
        return Err(ApiError::bad_request(
            "source and target organisations must differ; use rename to change a repository name within an organisation",
        ));
    }
    if target_name == ROOT_ORG || target_name == config_files::RESERVED_ACTIONS_ORG {
        return Err(ApiError::bad_request(format!(
            "the reserved `{target_name}` organisation cannot receive transferred repositories"
        )));
    }
    let target_org = find_org(&state, target_name).await?;
    require_allowed(
        &state,
        &identity,
        &target_org,
        None,
        Action::RepoCreate,
        None,
    )?;
    require_mutations_enabled(&state, &headers)?;
    let updated = state
        .gitops
        .transfer_repo(&source_org, &repo, &target_org, &identity.commit_identity())
        .await?;
    record_transfer_audit(&state, &identity, &source_org, &repo, &target_org)?;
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

fn binding_spec_from_body(body: &BindingBody) -> Result<config_files::BindingSpec, ApiError> {
    let spec = config_files::BindingSpec {
        subject: body.subject.clone(),
        action: body.action.clone(),
        ref_pattern: body.ref_pattern.clone(),
    };
    let validated = spec.validate().map_err(ApiError::bad_request)?;
    Ok(config_files::BindingSpec {
        subject: validated.subject,
        action: validated.action.as_str().to_string(),
        ref_pattern: validated.ref_pattern,
    })
}

fn find_binding_by_id(
    state: &AppState,
    org: &OrgRecord,
    repo: Option<&RepoRecord>,
    id: i64,
) -> Result<BindingRecord, ApiError> {
    let bindings = match repo {
        Some(repo) => state.store.list_bindings_for_repo(org.id, repo.id)?,
        None => state.store.list_bindings_for_org(org.id)?,
    };
    bindings
        .into_iter()
        .find(|binding| {
            binding.id == id
                && match repo {
                    Some(_) => binding.repo_id.is_some(),
                    None => binding.repo_id.is_none(),
                }
        })
        .ok_or_else(|| ApiError::not_found("binding not found"))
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
    require_mutations_enabled(&state, &headers)?;
    let spec = binding_spec_from_body(&body)?;
    let (config_repo, head, mut files) = load_org_config(&state, &org).await?;
    let path = config_files::repo_file_path(&repo.name);
    let text = files
        .get(&path)
        .ok_or_else(|| ApiError::internal(format!("missing configuration for {path}")))?;
    let mut repo_file = config_files::parse_repo_file(&path, text)?;
    if repo_file.repo.config_from.is_some() {
        return Err(ApiError::conflict(format!(
            "repository `{}/{}` follows config_from and cannot declare bindings directly",
            org.name, repo.name
        )));
    }
    if repo_file.bindings.iter().any(|binding| binding == &spec) {
        return Err(ApiError::conflict("binding already exists"));
    }
    repo_file.bindings.push(spec.clone());
    files.insert(path, config_files::render_repo_file(&repo_file)?);
    commit_org_config(
        &state,
        &org,
        &config_repo,
        head.as_deref(),
        &files,
        false,
        &format!("Add binding on {}/{}", org.name, repo.name),
        &identity,
    )
    .await?;
    let binding = state
        .store
        .list_bindings_for_repo(org.id, repo.id)?
        .into_iter()
        .find(|binding| {
            binding.repo_id.is_some()
                && binding.subject == spec.subject
                && binding.action == spec.action
                && binding.ref_pattern == spec.ref_pattern
        })
        .ok_or_else(|| ApiError::internal("binding was not projected from configuration"))?;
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
    require_mutations_enabled(&state, &headers)?;
    let binding = find_binding_by_id(&state, &org, Some(&repo), id)?;
    if binding.origin.starts_with("preset:") {
        return Err(ApiError::conflict(
            "preset bindings are managed by the repository visibility",
        ));
    }
    let (config_repo, head, mut files) = load_org_config(&state, &org).await?;
    let path = config_files::repo_file_path(&repo.name);
    let text = files
        .get(&path)
        .ok_or_else(|| ApiError::internal(format!("missing configuration for {path}")))?;
    let mut repo_file = config_files::parse_repo_file(&path, text)?;
    if repo_file.repo.config_from.is_some() {
        return Err(ApiError::conflict(format!(
            "repository `{}/{}` follows config_from and its bindings cannot be edited directly",
            org.name, repo.name
        )));
    }
    repo_file.bindings.retain(|spec| {
        !(spec.subject == binding.subject
            && spec.action == binding.action
            && spec.ref_pattern == binding.ref_pattern)
    });
    files.insert(path, config_files::render_repo_file(&repo_file)?);
    commit_org_config(
        &state,
        &org,
        &config_repo,
        head.as_deref(),
        &files,
        false,
        &format!("Remove binding on {}/{}", org.name, repo.name),
        &identity,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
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
    require_mutations_enabled(&state, &headers)?;
    let spec = binding_spec_from_body(&body)?;
    let (config_repo, head, mut files) = load_org_config(&state, &org).await?;
    let text = files
        .get(ORG_FILE)
        .ok_or_else(|| ApiError::internal("organisation configuration is missing"))?;
    let mut org_file = config_files::parse_org_file(text)?;
    if org_file.bindings.iter().any(|binding| binding == &spec) {
        return Err(ApiError::conflict("binding already exists"));
    }
    org_file.bindings.push(spec.clone());
    files.insert(
        ORG_FILE.to_string(),
        config_files::render_org_file(&org_file)?,
    );
    commit_org_config(
        &state,
        &org,
        &config_repo,
        head.as_deref(),
        &files,
        false,
        &format!("Add organisation binding on {}", org.name),
        &identity,
    )
    .await?;
    let binding = state
        .store
        .list_bindings_for_org(org.id)?
        .into_iter()
        .find(|binding| {
            binding.subject == spec.subject
                && binding.action == spec.action
                && binding.ref_pattern == spec.ref_pattern
        })
        .ok_or_else(|| ApiError::internal("binding was not projected from configuration"))?;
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
    require_mutations_enabled(&state, &headers)?;
    let binding = find_binding_by_id(&state, &org, None, id)?;
    let (config_repo, head, mut files) = load_org_config(&state, &org).await?;
    let text = files
        .get(ORG_FILE)
        .ok_or_else(|| ApiError::internal("organisation configuration is missing"))?;
    let mut org_file = config_files::parse_org_file(text)?;
    org_file.bindings.retain(|spec| {
        !(spec.subject == binding.subject
            && spec.action == binding.action
            && spec.ref_pattern == binding.ref_pattern)
    });
    files.insert(
        ORG_FILE.to_string(),
        config_files::render_org_file(&org_file)?,
    );
    commit_org_config(
        &state,
        &org,
        &config_repo,
        head.as_deref(),
        &files,
        false,
        &format!("Remove organisation binding on {}", org.name),
        &identity,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_repo_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
) -> Result<Json<ConfigDocView>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let (org, repo) = find_config_repo_for_route(&state, &org_name, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::ContentsRead,
        None,
    )?;
    Ok(Json(config_doc(&state, &identity, &org, &repo).await?))
}

#[derive(Deserialize, JsonSchema)]
struct ConfigUpdateFile {
    path: String,
    content: String,
}

#[derive(Deserialize, JsonSchema)]
struct ConfigUpdateBody {
    base_commit: String,
    #[serde(default)]
    message: Option<String>,
    files: Vec<ConfigUpdateFile>,
}

async fn update_repo_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Json(body): Json<ConfigUpdateBody>,
) -> Result<Json<ConfigDocView>, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let (org, repo) = find_config_repo_for_route(&state, &org_name, &repo_name).await?;
    require_mutations_enabled(&state, &headers)?;
    let (head, mut new_files) = state.gitops.load_files(&repo).await?;
    for file in &body.files {
        validate_config_path(&file.path)?;
        if !config_file_editable(&state, &identity, &org, &repo, &file.path)? {
            return Err(ApiError::forbidden(format!(
                "caller may not edit configuration file `{}`",
                file.path
            )));
        }
        new_files.insert(file.path.clone(), file.content.clone());
    }
    let base = if body.base_commit.is_empty() {
        None
    } else {
        Some(body.base_commit.as_str())
    };
    if let Some(base) = base
        && head.as_deref() != Some(base)
    {
        return Err(ApiError::conflict(
            "configuration changed since it was loaded",
        ));
    }
    state
        .gitops
        .commit_tree(
            &org,
            &repo,
            base,
            &new_files,
            false,
            body.message
                .as_deref()
                .filter(|message| !message.trim().is_empty())
                .unwrap_or("Update grit configuration"),
            &identity.commit_identity(),
        )
        .await?;
    Ok(Json(config_doc(&state, &identity, &org, &repo).await?))
}

/// Rules for one repository, read from `rules/<repo>.toml` in the
/// organisation's `_config` repository. For a repository that follows
/// `config_from`, the effective rules come from the source chain instead.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub(crate) struct RulesDocView {
    /// Organisation name.
    pub org: String,
    /// Target repository name.
    pub repo: String,
    /// Current `_config` head commit, used as the compare-and-swap token on PUT.
    pub base_commit: String,
    /// Alias of `base_commit`, matching the configuration document shape.
    pub head: String,
    /// Immediate `config_from` source repository when this repository inherits
    /// its rules from another repository in the same organisation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_from: Option<String>,
    /// Whether the caller may manage rules for this repository. Always false
    /// when rules are inherited through `config_from`.
    pub can_manage: bool,
    /// Effective rules configured for the repository.
    pub rules: Vec<RuleSpec>,
}

#[derive(Deserialize, JsonSchema)]
struct RulesUpdateBody {
    /// Current `_config` head commit from a previous GET or PUT.
    base_commit: String,
    /// Optional commit message for the configuration repository.
    #[serde(default)]
    message: Option<String>,
    /// Replacement rule list. An empty list removes `rules/<repo>.toml`.
    rules: Vec<RuleSpec>,
}

/// Whether the caller may manage rules for `repo`: `org:manage`, or
/// `rule:manage` on the target repository or the organisation's `_config`
/// repository, matching the `rules/<name>.toml` editability rule of the
/// configuration API.
pub(crate) fn rules_manage_allowed(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<bool, ApiError> {
    if identity.anonymous {
        return Ok(false);
    }
    if org.name == ROOT_ORG {
        return identity_manages_any_org(state, identity);
    }
    if identity_manages_org(state, identity, org)? {
        return Ok(true);
    }
    if let Some(config_repo) = state.store.find_repo(&org.name, CONFIG_REPO)?
        && policy_allows(
            state,
            identity,
            org,
            Some(&config_repo),
            Action::RuleManage,
            None,
        )?
    {
        return Ok(true);
    }
    policy_allows(state, identity, org, Some(repo), Action::RuleManage, None)
}

pub(crate) fn authorize_rules_manage(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<(), ApiError> {
    let allowed = rules_manage_allowed(state, identity, org, repo)?;
    let message = format!(
        "caller lacks `rule:manage` on repository `{}/{}` or `org:manage`",
        org.name, repo.name
    );
    record_audit(
        state,
        identity,
        org,
        Some(repo),
        Action::RuleManage.as_str(),
        None,
        if allowed {
            Ok(())
        } else {
            Err(message.as_str())
        },
    )
    .map_err(|error| ApiError::internal(error.to_string()))?;
    if allowed {
        Ok(())
    } else {
        Err(ApiError::forbidden(message))
    }
}

pub(crate) fn authorize_rules_read(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<(), ApiError> {
    if rules_manage_allowed(state, identity, org, repo)? {
        return Ok(());
    }
    require_allowed(state, identity, org, Some(repo), Action::ContentsRead, None)
}

pub(crate) struct LoadedRulesDoc {
    pub(crate) doc: RulesDocView,
    pub(crate) source_repo: String,
}

pub(crate) async fn load_repo_rules_doc_with_source(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<LoadedRulesDoc, ApiError> {
    let config_repo = ensure_org_config_repo(state, org).await?;
    let (head, files) = state.gitops.load_files(&config_repo).await?;
    let effective =
        config_files::effective_rules_source(&files, &repo.name).map_err(ApiError::bad_request)?;
    let path = config_files::rule_file_path(&effective.rule_repo);
    let rules = match files.get(&path) {
        Some(text) => {
            crate::rules::parse_rule_file(&path, text)
                .map_err(ApiError::bad_request)?
                .rules
        }
        None => Vec::new(),
    };
    let head = head.unwrap_or_default();
    let can_manage =
        effective.config_from.is_none() && rules_manage_allowed(state, identity, org, repo)?;
    let doc = RulesDocView {
        org: org.name.clone(),
        repo: repo.name.clone(),
        base_commit: head.clone(),
        head,
        config_from: effective.config_from,
        can_manage,
        rules,
    };
    Ok(LoadedRulesDoc {
        doc,
        source_repo: effective.rule_repo,
    })
}

pub(crate) async fn load_repo_rules_doc(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<RulesDocView, ApiError> {
    Ok(load_repo_rules_doc_with_source(state, identity, org, repo)
        .await?
        .doc)
}

pub(crate) async fn save_repo_rules(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    base_commit: Option<&str>,
    rules: &[RuleSpec],
    message: Option<&str>,
) -> Result<RulesDocView, ApiError> {
    let base_commit = base_commit.filter(|base| !base.is_empty());
    let config_repo = ensure_org_config_repo(state, org).await?;
    let (head, mut files) = state.gitops.load_files(&config_repo).await?;
    if let Some(base) = base_commit
        && head.as_deref() != Some(base)
    {
        return Err(ApiError::conflict(
            "configuration changed since it was loaded",
        ));
    }
    let path = config_files::rule_file_path(&repo.name);
    if rules.is_empty() {
        files.remove(&path);
    } else {
        let rendered = crate::rules::render_rule_file(&RuleFile {
            rules: rules.to_vec(),
        })
        .map_err(ApiError::bad_request)?;
        files.insert(path, rendered);
    }
    let default_message = format!("Update rules for {}/{}", org.name, repo.name);
    let message = message
        .map(str::trim)
        .filter(|message| !message.is_empty())
        .unwrap_or(&default_message);
    state
        .gitops
        .commit_tree(
            org,
            &config_repo,
            base_commit,
            &files,
            true,
            message,
            &identity.commit_identity(),
        )
        .await?;
    load_repo_rules_doc(state, identity, org, repo).await
}

fn rules_target_repo(
    state: &AppState,
    org: &OrgRecord,
    repo_name: &str,
) -> Result<RepoRecord, ApiError> {
    state.store.find_repo(&org.name, repo_name)?.ok_or_else(|| {
        ApiError::not_found(format!("repository `{}/{}` not found", org.name, repo_name))
    })
}

async fn get_repo_rules(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
) -> Result<Json<RulesDocView>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = rules_target_repo(&state, &org, &repo_name)?;
    authorize_rules_read(&state, &identity, &org, &repo)?;
    Ok(Json(
        load_repo_rules_doc(&state, &identity, &org, &repo).await?,
    ))
}

async fn update_repo_rules(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    body: Bytes,
) -> Result<Json<RulesDocView>, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = rules_target_repo(&state, &org, &repo_name)?;
    authorize_rules_manage(&state, &identity, &org, &repo)?;
    require_mutations_enabled(&state, &headers)?;
    let body: RulesUpdateBody = serde_json::from_slice(&body)
        .map_err(|error| ApiError::bad_request(format!("invalid rules request body: {error}")))?;
    let base = if body.base_commit.trim().is_empty() {
        None
    } else {
        Some(body.base_commit.as_str())
    };
    let doc = save_repo_rules(
        &state,
        &identity,
        &org,
        &repo,
        base,
        &body.rules,
        body.message.as_deref(),
    )
    .await?;
    Ok(Json(doc))
}

fn validate_config_path(path: &str) -> Result<(), ApiError> {
    let valid = !path.is_empty()
        && !path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains('\\')
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..");
    if valid {
        Ok(())
    } else {
        Err(ApiError::bad_request(format!(
            "invalid configuration path `{path}`"
        )))
    }
}

async fn apply_defaults_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let authority = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.strip_suffix(":80").unwrap_or(value).to_string())
        .unwrap_or_else(|| state.hook_authority.clone());
    let covered = hook_sig::Covered {
        method: "POST",
        authority: &authority,
        path: "/internal/defaults",
        body: &body,
    };
    if let Err(error) = hook_sig::verify(
        &state.hook_keys,
        &covered,
        &headers,
        hook_sig::now_unix_secs(),
    ) {
        tracing::warn!(%error, "rejected unsigned defaults call");
        return (StatusCode::UNAUTHORIZED, error.to_string()).into_response();
    }
    let text = match std::str::from_utf8(&body) {
        Ok(text) => text,
        Err(_) => return (StatusCode::BAD_REQUEST, "defaults are not UTF-8").into_response(),
    };
    let identity = defaults_commit_identity(&state, &headers);
    match state.gitops.apply_defaults_file(text, &identity).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => ApiError::from(error).into_response(),
    }
}

fn defaults_commit_identity(
    state: &AppState,
    headers: &HeaderMap,
) -> crate::enroute::CommitIdentity {
    let name = headers
        .get(crate::deployer::DEPLOYER_NAME_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let email = headers
        .get(crate::deployer::DEPLOYER_EMAIL_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty());
    match (name, email) {
        (Some(name), Some(email)) => {
            let resolved_name = state
                .store
                .find_profile_by_email(email)
                .ok()
                .flatten()
                .and_then(|profile| profile.display_name)
                .map(|display_name| display_name.trim().to_string())
                .filter(|display_name| !display_name.is_empty())
                .unwrap_or_else(|| name.to_string());
            crate::enroute::CommitIdentity {
                name: resolved_name,
                email: email.to_string(),
            }
        }
        _ => crate::gitops::helm_identity(),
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
    /// Opaque page token returned as `next_page_token` by a previous call.
    after: Option<String>,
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

#[derive(Deserialize, JsonSchema)]
struct LanguagesQuery {
    /// Revision to scan: ref, branch, tag or commit; defaults to the
    /// repository default branch.
    #[serde(rename = "ref")]
    rev: Option<String>,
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
            query.after.as_deref(),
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

async fn get_languages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Query(query): Query<LanguagesQuery>,
) -> Result<Json<LanguageDistribution>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    let target = resolve_revision(&state, &repo, query.rev.as_deref()).await?;
    authorize_read(&state, &identity, &org, &repo, &target).await?;
    let commits = state
        .backend
        .list_commits(&repo.storage_key, target.spec(), 1, None, None)
        .await
        .map_err(map_backend_error)?;
    let Some(commit) = commits.commits.first() else {
        return Ok(Json(LanguageDistribution {
            languages: Vec::new(),
        }));
    };
    let languages = crate::languages::repository_languages(&state, &repo, &commit.id);
    Ok(Json(LanguageDistribution { languages }))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn release_author(identity: &Identity) -> ReleaseAuthor {
    ReleaseAuthor {
        subject: identity.subject.clone(),
        name: identity.display_name(),
    }
}

fn normalize_tag(tag: &str) -> Result<String, ApiError> {
    crate::releases::normalize_tag_name(tag).map_err(ApiError::bad_request)
}

fn tag_ref(tag: &str) -> String {
    format!("refs/tags/{tag}")
}

fn release_is_published(release: &ReleaseRecord) -> bool {
    !release.draft || release.published_at.is_some()
}

/// Enforce repository-level release immutability for published releases.
fn require_release_mutable(
    repo: &RepoRecord,
    release: &ReleaseRecord,
    action: &str,
) -> Result<(), ApiError> {
    if repo.immutable_releases && release_is_published(release) {
        return Err(ApiError::conflict(format!(
            "published release `{}` in repository `{}` is immutable: {action} is not allowed because the repository enforces release immutability. Disable `immutable_releases` in repository configuration to allow changes.",
            release.tag_name,
            repo.path()
        )));
    }
    Ok(())
}

fn require_release_write(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    tag: &str,
) -> Result<(), ApiError> {
    require_allowed(
        state,
        identity,
        org,
        Some(repo),
        Action::ReleaseWrite,
        Some(&tag_ref(tag)),
    )
}

fn require_release_read(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    release: &ReleaseRecord,
) -> Result<(), ApiError> {
    let refname = tag_ref(&release.tag_name);
    require_allowed(
        state,
        identity,
        org,
        Some(repo),
        Action::ReleaseRead,
        Some(&refname),
    )?;
    if release.draft {
        require_allowed(
            state,
            identity,
            org,
            Some(repo),
            Action::ReleaseWrite,
            Some(&refname),
        )?;
    }
    Ok(())
}

/// Require an existing Git tag and resolve its target commit. Annotated tags
/// are peeled through Enroute's commit walk.
async fn require_existing_tag(
    state: &AppState,
    repo: &RepoRecord,
    tag: &str,
) -> Result<String, ApiError> {
    let refs = state
        .backend
        .list_refs(&repo.storage_key)
        .await
        .map_err(map_backend_error)?;
    let refname = tag_ref(tag);
    if !refs.refs.iter().any(|reference| reference.name == refname) {
        return Err(ApiError::bad_request(format!(
            "tag `{tag}` does not exist; push the tag with Git before creating a release"
        )));
    }
    let view = state
        .backend
        .list_commits(&repo.storage_key, &refname, 1, None, None)
        .await
        .map_err(|error| {
            ApiError::bad_request(format!("tag `{tag}` does not point to a commit: {error}"))
        })?;
    view.commits
        .into_iter()
        .next()
        .map(|commit| commit.id)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| ApiError::bad_request(format!("tag `{tag}` does not point to a commit")))
}

async fn previous_release_commit(
    state: &AppState,
    repo: &RepoRecord,
    exclude_tag: &str,
    explicit_tag: Option<&str>,
) -> Result<Option<String>, ApiError> {
    if let Some(tag) = explicit_tag {
        let tag = normalize_tag(tag)?;
        return require_existing_tag(state, repo, &tag).await.map(Some);
    }
    for release in state.store.list_releases(repo.id)? {
        if release.tag_name == exclude_tag || release.draft {
            continue;
        }
        if !release.target_commitish.is_empty() {
            return Ok(Some(release.target_commitish));
        }
    }
    Ok(None)
}

async fn generated_notes_for(
    state: &AppState,
    repo: &RepoRecord,
    tag: &str,
    previous_tag: Option<&str>,
) -> Result<String, ApiError> {
    let previous = previous_release_commit(state, repo, tag, previous_tag).await?;
    crate::releases::generate_release_notes(
        state.backend.as_ref(),
        &repo.storage_key,
        tag,
        previous.as_deref(),
    )
    .await
    .map_err(map_backend_error)
}

fn hydrate_asset(
    org: &OrgRecord,
    repo: &RepoRecord,
    release_id: i64,
    asset: &mut ReleaseAssetRecord,
) {
    asset.download_url =
        crate::releases::release_asset_download_path(&org.name, &repo.name, release_id, asset.id);
}

fn hydrate_release_for(
    state: &AppState,
    org: &OrgRecord,
    repo: &RepoRecord,
    mut release: ReleaseRecord,
) -> Result<ReleaseRecord, ApiError> {
    let mut all = state.store.list_releases(repo.id)?;
    crate::releases::apply_latest(&mut all);
    release.latest = all
        .iter()
        .find(|candidate| candidate.id == release.id)
        .is_some_and(|candidate| candidate.latest);
    crate::releases::hydrate_release(&mut release, &org.name, &repo.name);
    Ok(release)
}

/// Releases visible to a caller, newest first, with latest flags and URLs set.
pub(crate) async fn visible_releases_for(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<Vec<ReleaseRecord>, ApiError> {
    let mut records = state.store.list_releases(repo.id)?;
    crate::releases::apply_latest(&mut records);
    let mut visible = Vec::new();
    for mut release in records {
        let refname = tag_ref(&release.tag_name);
        if evaluate_access(
            state,
            identity,
            org,
            Some(repo),
            Action::ReleaseRead,
            Some(&refname),
        )
        .is_err()
        {
            continue;
        }
        if release.draft
            && !policy_allows(
                state,
                identity,
                org,
                Some(repo),
                Action::ReleaseWrite,
                Some(&refname),
            )?
        {
            continue;
        }
        crate::releases::hydrate_release(&mut release, &org.name, &repo.name);
        visible.push(release);
    }
    Ok(visible)
}

/// Synchronous count used by the repository tab bar.
pub(crate) fn visible_release_count(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> usize {
    state
        .store
        .list_releases(repo.id)
        .map(|releases| {
            releases
                .into_iter()
                .filter(|release| {
                    let refname = tag_ref(&release.tag_name);
                    if !policy_allows(
                        state,
                        identity,
                        org,
                        Some(repo),
                        Action::ReleaseRead,
                        Some(&refname),
                    )
                    .unwrap_or(false)
                    {
                        return false;
                    }
                    if release.draft {
                        policy_allows(
                            state,
                            identity,
                            org,
                            Some(repo),
                            Action::ReleaseWrite,
                            Some(&refname),
                        )
                        .unwrap_or(false)
                    } else {
                        true
                    }
                })
                .count()
        })
        .unwrap_or(0)
}

/// A single release looked up by tag for HTML pages, with policy applied.
pub(crate) async fn visible_release_by_tag(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    tag: &str,
) -> Result<Option<ReleaseRecord>, ApiError> {
    let tag = normalize_tag(tag)?;
    let Some(release) = state.store.find_release_by_tag(repo.id, &tag)? else {
        return Ok(None);
    };
    require_release_read(state, identity, org, repo, &release)?;
    Ok(Some(hydrate_release_for(state, org, repo, release)?))
}

#[derive(Deserialize, JsonSchema)]
struct CreateReleaseBody {
    /// Tag name the release is attached to. The tag must already exist in Git.
    tag_name: String,
    /// Optional release title; defaults to the tag name.
    #[serde(default, alias = "name")]
    title: Option<String>,
    /// Optional Markdown release notes.
    #[serde(default)]
    body: Option<String>,
    /// Save as an unpublished draft.
    #[serde(default)]
    draft: bool,
    /// Mark as a pre-release.
    #[serde(default)]
    prerelease: bool,
    /// Generate release notes from commits since the previous release.
    #[serde(default)]
    generate_release_notes: bool,
}

#[derive(Deserialize, JsonSchema, Default)]
struct UpdateReleaseBody {
    /// Optional new tag name; the tag must already exist.
    #[serde(default)]
    tag_name: Option<String>,
    /// New title.
    #[serde(default, alias = "name")]
    title: Option<String>,
    /// New Markdown notes.
    #[serde(default)]
    body: Option<String>,
    /// Change draft state; publishing sets `published_at`.
    #[serde(default)]
    draft: Option<bool>,
    /// Change pre-release state.
    #[serde(default)]
    prerelease: Option<bool>,
}

#[derive(Deserialize, JsonSchema, Default)]
struct DeleteReleaseQuery {
    /// Also delete the Git tag after deleting the release.
    #[serde(default, alias = "cleanup-tag")]
    cleanup_tag: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
struct GenerateNotesBody {
    /// Tag whose commits should be used.
    tag_name: String,
    /// Optional previous tag to stop at; defaults to the previous release.
    #[serde(default)]
    previous_tag_name: Option<String>,
}

#[derive(Serialize, JsonSchema)]
struct GeneratedNotes {
    name: String,
    body: String,
}

#[derive(Deserialize, JsonSchema)]
struct ReleaseIdPath {
    org: String,
    repo: String,
    id: i64,
}

#[derive(Deserialize, JsonSchema)]
struct ReleaseTagPath {
    org: String,
    repo: String,
    /// Tag name, including `/` characters captured by the wildcard route.
    tag: String,
}

#[derive(Deserialize, JsonSchema)]
struct ReleaseAssetPath {
    org: String,
    repo: String,
    id: i64,
    asset_id: i64,
}

#[derive(Deserialize, JsonSchema)]
struct UploadAssetQuery {
    /// File name shown on the release.
    name: String,
    /// Optional display label.
    #[serde(default)]
    label: Option<String>,
}

async fn list_releases(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
) -> Result<Json<Vec<ReleaseRecord>>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::ReleaseRead,
        None,
    )?;
    Ok(Json(
        visible_releases_for(&state, &identity, &org, &repo).await?,
    ))
}

async fn create_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Json(body): Json<CreateReleaseBody>,
) -> Result<(StatusCode, Json<ReleaseRecord>), ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    let tag = normalize_tag(&body.tag_name)?;
    require_release_write(&state, &identity, &org, &repo, &tag)?;
    let commit_id = require_existing_tag(&state, &repo, &tag).await?;
    if state.store.find_release_by_tag(repo.id, &tag)?.is_some() {
        return Err(ApiError::conflict(format!(
            "a release for tag `{tag}` already exists"
        )));
    }
    let mut title = body.title.unwrap_or_default();
    if title.trim().is_empty() {
        title = tag.clone();
    }
    crate::releases::validate_title(&title).map_err(ApiError::bad_request)?;
    let mut notes = body.body.unwrap_or_default();
    if body.generate_release_notes {
        let generated = generated_notes_for(&state, &repo, &tag, None).await?;
        if !generated.trim().is_empty() {
            notes = if notes.trim().is_empty() {
                generated
            } else {
                format!("{}\n\n{}", notes.trim_end(), generated)
            };
        }
    }
    let author = release_author(&identity);
    let now = unix_now();
    let release = state.store.create_release(
        repo.id,
        &tag,
        &title,
        &notes,
        body.draft,
        body.prerelease,
        &commit_id,
        &author.subject,
        &author.name,
        now,
    )?;
    let release = hydrate_release_for(&state, &org, &repo, release)?;
    Ok((StatusCode::CREATED, Json(release)))
}

async fn get_latest_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
) -> Result<Json<ReleaseRecord>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::ReleaseRead,
        None,
    )?;
    let releases = visible_releases_for(&state, &identity, &org, &repo).await?;
    let Some(latest) = releases.into_iter().find(|release| release.latest) else {
        return Err(ApiError::not_found("no published release found"));
    };
    Ok(Json(latest))
}

async fn get_release_by_tag(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ReleaseTagPath {
        org: org_name,
        repo: repo_name,
        tag,
    }): Path<ReleaseTagPath>,
) -> Result<Json<ReleaseRecord>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::ReleaseRead,
        None,
    )?;
    let tag = normalize_tag(&tag)?;
    let Some(release) = state.store.find_release_by_tag(repo.id, &tag)? else {
        return Err(ApiError::not_found(format!(
            "release for tag `{tag}` not found"
        )));
    };
    require_release_read(&state, &identity, &org, &repo, &release)?;
    Ok(Json(hydrate_release_for(&state, &org, &repo, release)?))
}

async fn get_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ReleaseIdPath {
        org: org_name,
        repo: repo_name,
        id,
    }): Path<ReleaseIdPath>,
) -> Result<Json<ReleaseRecord>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::ReleaseRead,
        None,
    )?;
    let Some(release) = state.store.find_release_by_id(repo.id, id)? else {
        return Err(ApiError::not_found(format!("release {id} not found")));
    };
    require_release_read(&state, &identity, &org, &repo, &release)?;
    Ok(Json(hydrate_release_for(&state, &org, &repo, release)?))
}

async fn update_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ReleaseIdPath {
        org: org_name,
        repo: repo_name,
        id,
    }): Path<ReleaseIdPath>,
    Json(body): Json<UpdateReleaseBody>,
) -> Result<Json<ReleaseRecord>, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    let Some(existing) = state.store.find_release_by_id(repo.id, id)? else {
        return Err(ApiError::not_found(format!("release {id} not found")));
    };
    require_release_write(&state, &identity, &org, &repo, &existing.tag_name)?;
    let requested_tag = match body.tag_name.as_deref() {
        Some(requested_tag) => Some(normalize_tag(requested_tag)?),
        None => None,
    };
    if repo.immutable_releases && release_is_published(&existing) {
        if let Some(new_tag) = &requested_tag
            && *new_tag != existing.tag_name
        {
            require_release_mutable(&repo, &existing, "changing its tag")?;
        }
        if body.draft == Some(true) {
            require_release_mutable(&repo, &existing, "moving it back to draft")?;
        }
    }
    let mut update = ReleaseUpdate {
        title: body.title,
        body: body.body,
        draft: body.draft,
        prerelease: body.prerelease,
        updated_at: unix_now(),
        ..ReleaseUpdate::default()
    };
    if let Some(title) = &update.title {
        crate::releases::validate_title(title).map_err(ApiError::bad_request)?;
    }
    if let Some(new_tag) = requested_tag
        && new_tag != existing.tag_name
    {
        let commit_id = require_existing_tag(&state, &repo, &new_tag).await?;
        require_release_write(&state, &identity, &org, &repo, &new_tag)?;
        update.tag_name = Some(new_tag);
        update.target_commitish = Some(commit_id);
    }
    let release = state.store.update_release(repo.id, id, update)?;
    Ok(Json(hydrate_release_for(&state, &org, &repo, release)?))
}

async fn delete_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ReleaseIdPath {
        org: org_name,
        repo: repo_name,
        id,
    }): Path<ReleaseIdPath>,
    Query(query): Query<DeleteReleaseQuery>,
) -> Result<StatusCode, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    let Some(release) = state.store.find_release_by_id(repo.id, id)? else {
        return Err(ApiError::not_found(format!("release {id} not found")));
    };
    require_release_write(&state, &identity, &org, &repo, &release.tag_name)?;
    require_release_mutable(&repo, &release, "deleting it")?;
    let cleanup_tag = query.cleanup_tag.unwrap_or(false);
    let tag_refname = tag_ref(&release.tag_name);
    let tag_object_id = if cleanup_tag {
        require_allowed(
            &state,
            &identity,
            &org,
            Some(&repo),
            Action::RefDelete,
            Some(&tag_refname),
        )?;
        let refs = state
            .backend
            .list_refs(&repo.storage_key)
            .await
            .map_err(map_backend_error)?;
        refs.refs
            .into_iter()
            .find(|reference| reference.name == tag_refname)
            .map(|reference| reference.object_id)
    } else {
        None
    };
    state.store.delete_release(repo.id, id)?;
    let asset_files = release
        .assets
        .iter()
        .map(|asset| asset.storage_name.clone())
        .collect::<Vec<_>>();
    state.assets.remove_many(&asset_files);
    if let Some(object_id) = tag_object_id {
        let outcomes = state
            .backend
            .update_refs(
                &repo.storage_key,
                vec![RefUpdate::delete(&tag_refname, &object_id)],
                false,
            )
            .await
            .map_err(map_backend_error)?;
        if let Some(outcome) = outcomes
            .into_iter()
            .find(|outcome| outcome.rejection.is_some())
        {
            return Err(ApiError::bad_gateway(format!(
                "release deleted but deleting tag `{}` failed: {}",
                release.tag_name,
                outcome.rejection.unwrap_or_default()
            )));
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn evaluate_rules_for_command(
    state: &AppState,
    repo: &RepoRecord,
    command: &hook::RefCommand,
) -> Result<(), String> {
    let matching: Vec<&RuleSpec> = repo
        .rules
        .iter()
        .filter(|rule| rule.is_active() && rule.matches_ref(&repo.default_branch, &command.refname))
        .collect();
    if matching.is_empty() {
        return Ok(());
    }
    let is_delete = command.new_object_id.is_none();
    let is_create = command.old_object_id.is_none() && !is_delete;
    let is_update = command.old_object_id.is_some() && !is_delete;
    for rule in &matching {
        if rule.restrict_deletions && is_delete {
            return Err(format!(
                "{} is blocked by rule `{}`: deletions are not allowed",
                command.refname, rule.name
            ));
        }
        if rule.restrict_creations && is_create {
            return Err(format!(
                "{} is blocked by rule `{}`: creations are not allowed",
                command.refname, rule.name
            ));
        }
        if rule.restrict_updates && is_update {
            return Err(format!(
                "{} is blocked by rule `{}`: updates are not allowed",
                command.refname, rule.name
            ));
        }
        if rule.block_force_push && command.force {
            return Err(format!(
                "{} is blocked by rule `{}`: force pushes are not allowed",
                command.refname, rule.name
            ));
        }
        if is_create
            && command.refname.starts_with("refs/heads/")
            && let Err(reason) = rule.check_branch_name(&command.refname)
        {
            return Err(format!(
                "{} is blocked by rule `{}`: {reason}",
                command.refname, rule.name
            ));
        }
    }
    if command.refname.starts_with("refs/heads/")
        && !is_delete
        && let Some(new_id) = &command.new_object_id
    {
        let metadata_rules: Vec<&RuleSpec> = matching
            .iter()
            .copied()
            .filter(|rule| rule.commit_metadata.is_some())
            .collect();
        if !metadata_rules.is_empty() {
            let commits = introduced_commits(
                state,
                repo,
                command.old_object_id.as_ref().map(|id| id.hex.as_str()),
                &new_id.hex,
            )
            .await?;
            for rule in metadata_rules {
                let Some(metadata) = &rule.commit_metadata else {
                    continue;
                };
                for commit in &commits {
                    if let Err(reason) = metadata.check(commit) {
                        return Err(format!(
                            "{} is blocked by rule `{}`: {reason}",
                            command.refname, rule.name
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

async fn commit_for_rules(
    state: &AppState,
    repo: &RepoRecord,
    id: &str,
) -> Result<crate::enroute::CommitView, String> {
    let view = state
        .backend
        .list_commits(&repo.storage_key, id, 1, None, None)
        .await
        .map_err(|error| format!("cannot inspect commit `{id}` for rules: {error}"))?;
    view.commits
        .into_iter()
        .find(|commit| commit.id == id)
        .ok_or_else(|| {
            format!("cannot inspect commit `{id}` for rules: backend returned no matching commit")
        })
}

/// Commits reachable from `new_id` that are not reachable from `old_id`.
///
/// A normal fast-forward visits only the new commits before reaching `old_id`.
/// Force pushes that rewind or rewrite history fall back to excluding the full
/// reachable set of `old_id`, so pre-existing commits are never re-checked.
async fn introduced_commits(
    state: &AppState,
    repo: &RepoRecord,
    old_id: Option<&str>,
    new_id: &str,
) -> Result<Vec<crate::enroute::CommitView>, String> {
    let mut collected: std::collections::BTreeMap<String, crate::enroute::CommitView> =
        std::collections::BTreeMap::new();
    let mut seen = HashSet::new();
    let mut stack = vec![new_id.to_string()];
    while let Some(id) = stack.pop() {
        if Some(id.as_str()) == old_id || !seen.insert(id.clone()) {
            continue;
        }
        let commit = commit_for_rules(state, repo, &id).await?;
        for parent in &commit.parent_ids {
            stack.push(parent.clone());
        }
        collected.insert(id, commit);
    }
    let Some(old_id) = old_id else {
        return Ok(collected.into_values().collect());
    };

    // Fast path: if every collected commit descends from `old_id`, none is
    // reachable from the old head and no old-history walk is needed.
    let mut reaches_old = HashSet::new();
    let mut changed = true;
    while changed {
        changed = false;
        for (id, commit) in &collected {
            if !reaches_old.contains(id)
                && commit
                    .parent_ids
                    .iter()
                    .any(|parent| parent == old_id || reaches_old.contains(parent))
            {
                reaches_old.insert(id.clone());
                changed = true;
            }
        }
    }
    if reaches_old.len() == collected.len() {
        return Ok(collected.into_values().collect());
    }

    // Slow path: collect everything reachable from the old head so commits
    // shared with an unrelated new history are excluded.
    let mut old_reachable = HashSet::new();
    let mut stack = vec![old_id.to_string()];
    while let Some(id) = stack.pop() {
        if !old_reachable.insert(id.clone()) {
            continue;
        }
        let commit = match collected.get(&id) {
            Some(commit) => commit.clone(),
            None => commit_for_rules(state, repo, &id).await?,
        };
        for parent in &commit.parent_ids {
            if !old_reachable.contains(parent) {
                stack.push(parent.clone());
            }
        }
    }
    collected.retain(|id, _| !old_reachable.contains(id));
    Ok(collected.into_values().collect())
}

async fn generate_release_notes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Json(body): Json<GenerateNotesBody>,
) -> Result<Json<GeneratedNotes>, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    let tag = normalize_tag(&body.tag_name)?;
    require_release_write(&state, &identity, &org, &repo, &tag)?;
    require_existing_tag(&state, &repo, &tag).await?;
    let notes = generated_notes_for(&state, &repo, &tag, body.previous_tag_name.as_deref()).await?;
    Ok(Json(GeneratedNotes {
        name: tag,
        body: notes,
    }))
}

async fn list_release_assets(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ReleaseIdPath {
        org: org_name,
        repo: repo_name,
        id,
    }): Path<ReleaseIdPath>,
) -> Result<Json<Vec<ReleaseAssetRecord>>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::ReleaseRead,
        None,
    )?;
    let Some(release) = state.store.find_release_by_id(repo.id, id)? else {
        return Err(ApiError::not_found(format!("release {id} not found")));
    };
    require_release_read(&state, &identity, &org, &repo, &release)?;
    let mut assets = state.store.list_assets_for_release(release.id)?;
    for asset in &mut assets {
        hydrate_asset(&org, &repo, release.id, asset);
    }
    Ok(Json(assets))
}

async fn get_release_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ReleaseAssetPath {
        org: org_name,
        repo: repo_name,
        id,
        asset_id,
    }): Path<ReleaseAssetPath>,
) -> Result<Json<ReleaseAssetRecord>, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::ReleaseRead,
        None,
    )?;
    let Some(release) = state.store.find_release_by_id(repo.id, id)? else {
        return Err(ApiError::not_found(format!("release {id} not found")));
    };
    require_release_read(&state, &identity, &org, &repo, &release)?;
    let Some(mut asset) = state.store.find_asset(release.id, asset_id)? else {
        return Err(ApiError::not_found(format!("asset {asset_id} not found")));
    };
    hydrate_asset(&org, &repo, release.id, &mut asset);
    Ok(Json(asset))
}

async fn upload_release_asset(
    State(state): State<AppState>,
    Path(ReleaseIdPath {
        org: org_name,
        repo: repo_name,
        id,
    }): Path<ReleaseIdPath>,
    Query(query): Query<UploadAssetQuery>,
    request: AxumRequest,
) -> Result<(StatusCode, Json<ReleaseAssetRecord>), ApiError> {
    let identity = authenticate_required(&state, request.headers()).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    let Some(release) = state.store.find_release_by_id(repo.id, id)? else {
        return Err(ApiError::not_found(format!("release {id} not found")));
    };
    require_release_write(&state, &identity, &org, &repo, &release.tag_name)?;
    require_release_mutable(&repo, &release, "uploading assets")?;
    let name = crate::releases::validate_asset_name(&query.name).map_err(ApiError::bad_request)?;
    let label = crate::releases::validate_asset_label(query.label.as_deref().unwrap_or(""))
        .map_err(ApiError::bad_request)?;
    if state.store.find_asset_by_name(release.id, &name)?.is_some() {
        return Err(ApiError::conflict(format!(
            "an asset named `{name}` already exists on this release"
        )));
    }
    let expected_length = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 255)
        .unwrap_or("application/octet-stream")
        .to_string();
    let stream = request.into_body().into_data_stream();
    let stored = state
        .assets
        .store_stream(expected_length, Box::pin(stream))
        .await
        .map_err(|error| match error {
            AssetStoreError::TooLarge(limit) => {
                ApiError::payload_too_large(format!("asset upload exceeds the {limit} byte limit"))
            }
            AssetStoreError::Invalid(message) => ApiError::bad_request(message),
            AssetStoreError::Io(error) => ApiError::internal(format!("store asset: {error}")),
        })?;
    let now = unix_now();
    let created = state.store.create_asset(
        release.id,
        &name,
        &label,
        &content_type,
        stored.size,
        &stored.sha256,
        &stored.storage_name,
        now,
    );
    match created {
        Ok(mut asset) => {
            hydrate_asset(&org, &repo, release.id, &mut asset);
            Ok((StatusCode::CREATED, Json(asset)))
        }
        Err(error) => {
            state.assets.remove(&stored.storage_name);
            Err(error.into())
        }
    }
}

async fn delete_release_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ReleaseAssetPath {
        org: org_name,
        repo: repo_name,
        id,
        asset_id,
    }): Path<ReleaseAssetPath>,
) -> Result<StatusCode, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    let Some(release) = state.store.find_release_by_id(repo.id, id)? else {
        return Err(ApiError::not_found(format!("release {id} not found")));
    };
    require_release_write(&state, &identity, &org, &repo, &release.tag_name)?;
    require_release_mutable(&repo, &release, "deleting assets")?;
    let Some(asset) = state.store.delete_asset(release.id, asset_id)? else {
        return Err(ApiError::not_found(format!("asset {asset_id} not found")));
    };
    state.assets.remove(&asset.storage_name);
    Ok(StatusCode::NO_CONTENT)
}

async fn download_release_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ReleaseAssetPath {
        org: org_name,
        repo: repo_name,
        id,
        asset_id,
    }): Path<ReleaseAssetPath>,
) -> Result<Response, ApiError> {
    let identity = authenticate_optional(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::ReleaseRead,
        None,
    )?;
    let Some(release) = state.store.find_release_by_id(repo.id, id)? else {
        return Err(ApiError::not_found(format!("release {id} not found")));
    };
    require_release_read(&state, &identity, &org, &repo, &release)?;
    let Some(asset) = state.store.find_asset(release.id, asset_id)? else {
        return Err(ApiError::not_found(format!("asset {asset_id} not found")));
    };
    let path = state.assets.path_for(&asset.storage_name);
    let file = match tokio::fs::File::open(&path).await {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ApiError::not_found("asset file is missing"));
        }
        Err(error) => {
            return Err(ApiError::internal(format!("open asset file: {error}")));
        }
    };
    state.store.increment_asset_download(release.id, asset.id)?;
    let mut response_headers = HeaderMap::new();
    let content_type = HeaderValue::from_str(&asset.content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    response_headers.insert(header::CONTENT_TYPE, content_type);
    if let Ok(value) = HeaderValue::from_str(&asset.size.to_string()) {
        response_headers.insert(header::CONTENT_LENGTH, value);
    }
    let safe_name = asset
        .name
        .chars()
        .map(|character| match character {
            '"' | '\\' | '\r' | '\n' => '_',
            other if other.is_control() => '_',
            other => other,
        })
        .collect::<String>();
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}\"")) {
        response_headers.insert(header::CONTENT_DISPOSITION, value);
    }
    let stream = ReaderStream::new(file);
    Ok((StatusCode::OK, response_headers, Body::from_stream(stream)).into_response())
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

fn doc_create_org(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("createOrg")
        .tag("orgs")
        .summary("Create organisation")
        .description(
            "Create an organisation in `_root/_config/orgs.toml`, seed its `_config` \
             repository, and grant the creator `org:manage` and `repo:create`. Requires \
             `org:manage` on at least one existing organisation.",
        );
    op = required_auth(op);
    op = response::<201, Json<OrgRecord>>(op, "Organisation created.");
    op = error::<400>(op, "Invalid organisation name or default branch.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(
        op,
        "Caller lacks `org:manage` on any organisation or a sufficient token scope.",
    );
    op = error::<409>(op, "Organisation already exists.");
    op = error::<500>(op, "Internal server or storage error.");
    error::<502>(op, "Enroute backend request failed.")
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

fn doc_delete_org(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("deleteOrg")
        .tag("orgs")
        .summary("Delete organisation")
        .description(
            "Delete an empty organisation and its reserved `_config` repository. \
             Requires `org:manage`.",
        );
    op = required_auth(op);
    op = response::<204, ()>(op, "Organisation deleted.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(op, "Caller lacks `org:manage` or a sufficient token scope.");
    op = error::<404>(op, "Organisation not found.");
    op = error::<409>(op, "Organisation still contains repositories.");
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
             Requires `repo:create`; selecting a template also requires \
             `contents:read` on the template repository. The optional \
             `template` object can snapshot configuration (`copy`), track it \
             live via `config_from` (`sync`), skip configuration (`none`) and \
             copy default-branch content into one initial commit.",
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

fn doc_transfer_repo(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("transferRepo")
        .tag("repositories")
        .summary("Transfer repository to another organisation")
        .description(
            "Move a repository to another organisation while preserving its stable \
             `storage_key`, Enroute history and contents, rules, settings and \
             repository-scoped bindings. Organisation-scoped bindings stay with \
             their organisations. Requires `repo:manage` on the source repository \
             and `repo:create` on the target organisation; configuration mutations \
             must be enabled. Writes one commit to each organisation's `_config` \
             repository. Rejects the reserved `_config` repository, name conflicts, \
             and repositories with `config_from`/`extends` relationships or \
             referrers.",
        );
    op = required_auth(op);
    op = response::<200, Json<RepoRecord>>(op, "Transferred repository record.");
    op = error::<400>(
        op,
        "Invalid target, same organisation, reserved target, or configuration validation error.",
    );
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(
        op,
        "Caller lacks `repo:manage` on the source repository, `repo:create` on the target organisation, or configuration mutations are disabled.",
    );
    op = error::<404>(op, "Organisation or repository not found.");
    op = error::<409>(
        op,
        "Target repository already exists or the repository is referenced via config_from/extends.",
    );
    op = error::<500>(op, "Internal server or storage error.");
    error::<502>(op, "Enroute backend request failed.")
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

fn doc_get_repo_config(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("getRepoConfig")
        .tag("repositories")
        .summary("Read configuration repository document")
        .description("Read the TOML files of a reserved `_config` repository.");
    op = optional_auth(op);
    op = response::<200, Json<ConfigDocView>>(op, "Configuration document.");
    op = error::<400>(op, "Repository is not a reserved `_config` repository.");
    op = error::<401>(op, "Malformed token or authentication required.");
    op = error::<403>(
        op,
        "Caller lacks read access to the configuration repository.",
    );
    op = error::<404>(op, "Organisation or repository not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_update_repo_config(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("updateRepoConfig")
        .tag("repositories")
        .summary("Update configuration repository document")
        .description(
            "Commit changed TOML files to a reserved `_config` repository with \
             optimistically checked `base_commit`. Requires configuration write access.",
        );
    op = required_auth(op);
    op = response::<200, Json<ConfigDocView>>(op, "Updated configuration document.");
    op = error::<400>(op, "Invalid path or configuration TOML.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(
        op,
        "Caller may not edit the configuration repository or file.",
    );
    op = error::<404>(op, "Organisation or repository not found.");
    op = error::<409>(
        op,
        "Configuration changed since `base_commit` or had no changes.",
    );
    error::<500>(op, "Internal server or storage error.")
}

fn doc_get_repo_rules(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("getRepoRules")
        .tag("rules")
        .summary("Read repository rules")
        .description(
            "Read the effective rules for a repository from `rules/<repo>.toml` \
             in the organisation's `_config` repository, together with the \
             current `base_commit` and whether the caller may manage rules. A \
             repository following `config_from` returns the rules inherited \
             from its source chain, includes the immediate `config_from` \
             source, and reports `can_manage` as false.",
        );
    op = optional_auth(op);
    op = response::<200, Json<RulesDocView>>(op, "Repository rules document.");
    op = error::<401>(
        op,
        "Malformed token or authentication required for this repository.",
    );
    op = error::<403>(
        op,
        "Authenticated caller lacks `contents:read` or `rule:manage`.",
    );
    op = error::<404>(op, "Organisation or repository not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_update_repo_rules(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("updateRepoRules")
        .tag("rules")
        .summary("Replace repository rules")
        .description(
            "Replace the rules for a repository by committing `rules/<repo>.toml` \
             to the organisation's `_config` repository with optimistic \
             `base_commit` checking. An empty `rules` list removes the file. \
             Requires `rule:manage` on the repository or `org:manage`. A \
             repository following `config_from` cannot declare its own rules; \
             writes are rejected with `config::config-from-rules` validation \
             diagnostics.",
        );
    op = op.input::<Json<RulesUpdateBody>>();
    op = required_auth(op);
    op = response::<200, Json<RulesDocView>>(op, "Updated repository rules document.");
    op = error::<400>(op, "Invalid rules body or configuration validation errors.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(
        op,
        "Caller lacks `rule:manage`, lacks `org:manage`, or mutations are disabled.",
    );
    op = error::<404>(op, "Organisation or repository not found.");
    op = error::<409>(
        op,
        "Configuration changed since `base_commit` or had no changes.",
    );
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

fn doc_get_languages(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("getLanguages")
        .tag("contents")
        .summary("Get repository language distribution")
        .description(
            "Count code lines by language for a revision snapshot using clocr, \
             sorted by code lines descending. Defaults to the repository default branch.",
        );
    op = optional_auth(op);
    op =
        response::<200, Json<LanguageDistribution>>(op, "Languages and their share of code lines.");
    op = error::<400>(op, "Invalid revision.");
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

fn doc_list_releases(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("listReleases")
        .tag("releases")
        .summary("List releases")
        .description(
            "List GitHub-style releases for a repository, newest first. Draft releases \
             are returned only to callers with `release:write` on the release tag.",
        );
    op = optional_auth(op);
    op = response::<200, Json<Vec<ReleaseRecord>>>(op, "Visible releases.");
    op = error::<401>(op, "Malformed token or authentication required.");
    op = error::<403>(op, "Authenticated caller lacks `release:read`.");
    op = error::<404>(op, "Organisation or repository not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_create_release(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("createRelease")
        .tag("releases")
        .summary("Create release")
        .description(
            "Create a release attached to an existing Git tag. Requires `release:write` \
             for `refs/tags/<tag_name>`.",
        );
    op = required_auth(op);
    op = response::<201, Json<ReleaseRecord>>(op, "Release created.");
    op = error::<400>(
        op,
        "Invalid tag, title or request body; the tag must exist.",
    );
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(op, "Caller lacks `release:write` for the tag.");
    op = error::<404>(op, "Organisation or repository not found.");
    op = error::<409>(op, "A release for this tag already exists.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_get_latest_release(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("getLatestRelease")
        .tag("releases")
        .summary("Get latest release")
        .description("Return the latest published non-draft, non-prerelease release.");
    op = optional_auth(op);
    op = response::<200, Json<ReleaseRecord>>(op, "Latest release.");
    op = error::<401>(op, "Malformed token or authentication required.");
    op = error::<403>(op, "Authenticated caller lacks `release:read`.");
    op = error::<404>(op, "Organisation, repository or latest release not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_get_release_by_tag(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("getReleaseByTag")
        .tag("releases")
        .summary("Get release by tag")
        .description("Return one release by its Git tag name.");
    op = optional_auth(op);
    op = response::<200, Json<ReleaseRecord>>(op, "Release.");
    op = error::<401>(op, "Malformed token or authentication required.");
    op = error::<403>(op, "Authenticated caller lacks `release:read`.");
    op = error::<404>(op, "Organisation, repository or release not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_generate_release_notes(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("generateReleaseNotes")
        .tag("releases")
        .summary("Generate release notes")
        .description(
            "Generate Markdown release notes from commits reachable from the tag, \
             stopping at the previous release or an explicit previous tag. Requires \
             `release:write` for the tag.",
        );
    op = required_auth(op);
    op = response::<200, Json<GeneratedNotes>>(op, "Generated name and Markdown body.");
    op = error::<400>(op, "Invalid or missing tag.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(op, "Caller lacks `release:write` for the tag.");
    op = error::<404>(op, "Organisation or repository not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_get_release(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("getRelease")
        .tag("releases")
        .summary("Get release")
        .description("Return one release by numeric identifier.");
    op = optional_auth(op);
    op = response::<200, Json<ReleaseRecord>>(op, "Release.");
    op = error::<401>(op, "Malformed token or authentication required.");
    op = error::<403>(op, "Authenticated caller lacks `release:read`.");
    op = error::<404>(op, "Organisation, repository or release not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_update_release(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("updateRelease")
        .tag("releases")
        .summary("Update release")
        .description(
            "Edit a release's tag, title, notes, draft or prerelease state. Requires \
             `release:write` for the release tag. In repositories with \
             `immutable_releases = true`, published releases reject tag changes and \
             moving back to draft with `409 Conflict`.",
        );
    op = required_auth(op);
    op = response::<200, Json<ReleaseRecord>>(op, "Updated release.");
    op = error::<400>(op, "Invalid tag, title or request body.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(op, "Caller lacks `release:write` for the release tag.");
    op = error::<404>(op, "Organisation, repository or release not found.");
    op = error::<409>(
        op,
        "Tag is already attached to another release, or the release is immutable.",
    );
    error::<500>(op, "Internal server or storage error.")
}

fn doc_delete_release(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("deleteRelease")
        .tag("releases")
        .summary("Delete release")
        .description(
            "Delete a release and its asset files. `cleanup_tag=true` also deletes the \
             Git tag and requires `ref:delete`. Published releases cannot be deleted \
             when the repository has `immutable_releases = true`.",
        );
    op = required_auth(op);
    op = response::<204, ()>(op, "Release deleted.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(op, "Caller lacks `release:write` or `ref:delete`.");
    op = error::<404>(op, "Organisation, repository or release not found.");
    op = error::<409>(op, "The release is published and immutable.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_list_release_assets(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("listReleaseAssets")
        .tag("releases")
        .summary("List release assets")
        .description("List assets attached to a release.");
    op = optional_auth(op);
    op = response::<200, Json<Vec<ReleaseAssetRecord>>>(op, "Release assets.");
    op = error::<401>(op, "Malformed token or authentication required.");
    op = error::<403>(op, "Authenticated caller lacks `release:read`.");
    op = error::<404>(op, "Organisation, repository or release not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_upload_release_asset(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("uploadReleaseAsset")
        .tag("releases")
        .summary("Upload release asset")
        .description(
            "Upload raw asset bytes as the request body with `name` and optional \
             `label` query parameters. Requires `release:write` for the release tag. \
             Uploads are limited by the configured asset limit (default 256 MiB). \
             Published releases in immutable-release repositories reject uploads.",
        );
    op = required_auth(op);
    op = response::<201, Json<ReleaseAssetRecord>>(op, "Asset uploaded.");
    op = error::<400>(op, "Invalid asset name or label.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(op, "Caller lacks `release:write` for the release tag.");
    op = error::<404>(op, "Organisation, repository or release not found.");
    op = error::<409>(
        op,
        "An asset with this name already exists, or the release is immutable.",
    );
    op = error::<413>(op, "Asset upload exceeds the configured limit.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_get_release_asset(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("getReleaseAsset")
        .tag("releases")
        .summary("Get release asset")
        .description("Return metadata for one release asset.");
    op = optional_auth(op);
    op = response::<200, Json<ReleaseAssetRecord>>(op, "Release asset metadata.");
    op = error::<401>(op, "Malformed token or authentication required.");
    op = error::<403>(op, "Authenticated caller lacks `release:read`.");
    op = error::<404>(op, "Organisation, repository, release or asset not found.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_delete_release_asset(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("deleteReleaseAsset")
        .tag("releases")
        .summary("Delete release asset")
        .description(
            "Delete a release asset and its stored file. Requires `release:write` for \
             the release tag. Published releases in immutable-release repositories \
             reject asset deletion.",
        );
    op = required_auth(op);
    op = response::<204, ()>(op, "Asset deleted.");
    op = error::<401>(op, "Missing, malformed or invalid credentials.");
    op = error::<403>(op, "Caller lacks `release:write` for the release tag.");
    op = error::<404>(op, "Organisation, repository, release or asset not found.");
    op = error::<409>(op, "The release is published and immutable.");
    error::<500>(op, "Internal server or storage error.")
}

fn doc_download_release_asset(mut op: TransformOperation<'_>) -> TransformOperation<'_> {
    op = op
        .id("downloadReleaseAsset")
        .tag("releases")
        .summary("Download release asset")
        .description("Stream the raw asset bytes and increment the download count.");
    op = optional_auth(op);
    op = op.response_with::<200, Bytes, _>(|res| {
        let mut res = res.description("Raw asset bytes.");
        res.inner()
            .content
            .insert("application/octet-stream".to_string(), Default::default());
        res
    });
    op = error::<401>(op, "Malformed token or authentication required.");
    op = error::<403>(op, "Authenticated caller lacks `release:read`.");
    op = error::<404>(op, "Organisation, repository, release or asset not found.");
    error::<500>(op, "Internal server or storage error.")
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
            hook::hook_response::Answer::PreReceive(handle_pre_receive(state, request).await?)
        }
        Some(Call::PostReceive(request)) => {
            hook::hook_response::Answer::PostReceive(handle_post_receive(state, request).await)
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
    let (access_org, repo) = match repo {
        Some(repo) => (org, repo),
        None => {
            let Some(repo) = state
                .store
                .find_repo_redirect(&org.name, repo_name)
                .map_err(|error| error.to_string())?
            else {
                return Ok(denied(hook::Denial::NotFound));
            };
            let Some(target_org) = state
                .store
                .find_org(&repo.org)
                .map_err(|error| error.to_string())?
            else {
                return Ok(denied(hook::Denial::NotFound));
            };
            (target_org, repo)
        }
    };
    let action = if access == hook::Access::Write {
        Action::ContentsWrite
    } else {
        Action::ContentsRead
    };
    match evaluate_access(state, &identity, &access_org, Some(&repo), action, None) {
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

fn tag_ref_immutability_refusal(
    state: &AppState,
    repo: &RepoRecord,
    command: &hook::RefCommand,
) -> Result<Option<String>, String> {
    if !repo.immutable_releases {
        return Ok(None);
    }
    let creates_ref = command.old_object_id.is_none() && command.new_object_id.is_some();
    if creates_ref {
        return Ok(None);
    }
    let Some(tag) = command.refname.strip_prefix("refs/tags/") else {
        return Ok(None);
    };
    if tag.is_empty() {
        return Ok(None);
    }
    let Some(release) = state
        .store
        .find_release_by_tag(repo.id, tag)
        .map_err(|error| error.to_string())?
    else {
        return Ok(None);
    };
    if release.draft && release.published_at.is_none() {
        return Ok(None);
    }
    Ok(Some(format!(
        "tag ref `{}` is locked by published release `{}` because repository `{}` enforces release immutability; updating or deleting this tag is not allowed. Push a new tag instead, or disable `immutable_releases` in repository configuration to allow changes.",
        command.refname,
        release.tag_name,
        repo.path()
    )))
}

async fn handle_pre_receive(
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
        if refusal.is_none()
            && let Some(reason) = tag_ref_immutability_refusal(state, &repo, command)?
        {
            refusal = Some(reason);
        }
        if refusal.is_none() {
            match evaluate_rules_for_command(state, &repo, command).await {
                Ok(()) => {}
                Err(reason) => refusal = Some(reason),
            }
        }
        if refusal.is_none() && repo.name == CONFIG_REPO {
            let config_check: Result<(), String> = async {
                if command.refname != repo.default_branch {
                    return Err(format!(
                        "configuration repositories only accept pushes to `{}`",
                        repo.default_branch
                    ));
                }
                let Some(new_id) = command.new_object_id.as_ref() else {
                    return Err("configuration repository refs cannot be deleted".to_string());
                };
                let old_id = command.old_object_id.as_ref().map(|id| id.hex.as_str());
                let preview = state
                    .gitops
                    .preview_push(&org, &repo, old_id, &new_id.hex)
                    .await
                    .map_err(|error| error.to_string())?;
                for path in &preview.changed_paths {
                    let editable = config_file_editable(state, &identity, &org, &repo, path)
                        .map_err(|error| error.message)?;
                    if !editable {
                        return Err(format!("caller may not edit configuration file `{path}`"));
                    }
                }
                Ok(())
            }
            .await;
            if let Err(reason) = config_check {
                refusal = Some(reason);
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

async fn handle_post_receive(
    state: &AppState,
    request: hook::PostReceiveRequest,
) -> hook::PostReceiveResponse {
    let mut messages = Vec::new();
    let key = request
        .repo
        .as_ref()
        .map(|repo| repo.key.as_str())
        .unwrap_or_default();
    let Some(repo) = find_repo_by_key(state, key).ok().flatten() else {
        return hook::PostReceiveResponse { messages };
    };
    if repo.name != CONFIG_REPO {
        let mut activity_pushed = false;
        let mut force_or_delete = false;
        for command in &request.commands {
            if command.refname.starts_with("refs/heads/") {
                activity_pushed = true;
                if command.new_object_id.is_none() || command.force {
                    force_or_delete = true;
                }
            }
        }
        if activity_pushed {
            let now = unix_now();
            if let Err(error) = state.store.set_repo_last_pushed(repo.id, now) {
                tracing::warn!(%error, repo = %repo.path(), "failed to record last pushed time");
            }
            crate::activity::enqueue_push_activity(state, &repo, force_or_delete);
        }
        let identity = context_identity(&request.context).unwrap_or_else(|error| {
            tracing::warn!(%error, "post_receive context has no identity; not triggering workflows");
            Identity::anonymous()
        });
        for command in &request.commands {
            let Some(new_id) = command.new_object_id.as_ref() else {
                continue;
            };
            if !(command.refname.starts_with("refs/heads/")
                || command.refname.starts_with("refs/tags/"))
            {
                continue;
            }
            if command.refname == repo.default_branch {
                let old_id = command.old_object_id.as_ref().map(|id| id.hex.as_str());
                match ci_trigger::workflow_dirs_touched(state, &repo, old_id, &new_id.hex).await {
                    Ok(true) => {
                        if let Err(error) =
                            ci_trigger::refresh_workflow_count(state, &repo, &new_id.hex).await
                        {
                            tracing::warn!(%error, "failed to refresh cached workflow count");
                        }
                    }
                    Ok(false) => {}
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            "failed to check whether workflow directories changed"
                        );
                    }
                }
            }
            match ci_trigger::trigger_push(state, &repo, &identity, &command.refname, &new_id.hex)
                .await
            {
                Ok(runs) => {
                    for run in runs {
                        messages.push(format!(
                            "grit: started {} run #{} on {}",
                            run.workflow_name, run.run_number, command.refname
                        ));
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, refname = %command.refname, "failed to trigger CI workflows");
                }
            }
        }
        return hook::PostReceiveResponse { messages };
    }
    for command in &request.commands {
        let Some(new_id) = command.new_object_id.as_ref() else {
            continue;
        };
        match state.gitops.apply_config_push(&repo, &new_id.hex).await {
            Ok(()) => messages.push(format!(
                "grit: applied configuration from {}",
                new_id.hex.get(..12).unwrap_or(&new_id.hex)
            )),
            Err(error) => {
                tracing::error!(%error, "failed to apply configuration push");
                messages.push(format!("grit: failed to apply configuration: {error}"));
            }
        }
    }
    hook::PostReceiveResponse { messages }
}

#[derive(Deserialize)]
struct CiRunsQuery {
    status: Option<String>,
    event: Option<String>,
    branch: Option<String>,
    workflow: Option<String>,
    actor: Option<String>,
    limit: Option<usize>,
}

async fn list_ci_runs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
    Query(query): Query<CiRunsQuery>,
) -> Result<Json<Value>, ApiError> {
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
    let filters = ci_store::RunFilters {
        status: query.status,
        event: query.event,
        branch: query.branch,
        workflow: query.workflow,
        actor: query.actor,
        limit: Some(query.limit.unwrap_or(50).clamp(1, 200)),
    };
    let runs = ci_store::list_runs(&state.store, repo.id, &filters)?;
    Ok(Json(serde_json::json!({ "runs": runs })))
}

#[derive(Deserialize)]
struct CiDispatchBody {
    #[serde(default)]
    workflow: Option<String>,
    #[serde(default, rename = "ref")]
    git_ref: Option<String>,
}

async fn create_ci_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
    Json(body): Json<CiDispatchBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::RunnerExec,
        None,
    )?;
    let runs = ci_trigger::trigger_manual(
        &state,
        &repo,
        &identity,
        body.workflow.as_deref(),
        body.git_ref.as_deref(),
    )
    .await
    .map_err(ApiError::bad_request)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "runs": runs, "run": runs.first() })),
    ))
}

async fn get_ci_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name, run_id)): Path<(String, String, i64)>,
) -> Result<Json<ci_store::RunDetail>, ApiError> {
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
    let Some(detail) = ci_store::get_run_detail(&state.store, repo.id, run_id)? else {
        return Err(ApiError::not_found(format!(
            "workflow run {run_id} not found"
        )));
    };
    Ok(Json(detail))
}

async fn cancel_ci_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name, run_id)): Path<(String, String, i64)>,
) -> Result<Json<Value>, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::RunnerExec,
        None,
    )?;
    let Some(_run) = ci_store::get_run(&state.store, repo.id, run_id)? else {
        return Err(ApiError::not_found(format!(
            "workflow run {run_id} not found"
        )));
    };
    let cancelled = ci_store::cancel_run(&state.store, repo.id, run_id, ci_store::unix_now())?;
    if !cancelled {
        return Err(ApiError::conflict("workflow run is already finished"));
    }
    let run = ci_store::get_run(&state.store, repo.id, run_id)?;
    Ok(Json(serde_json::json!({ "cancelled": true, "run": run })))
}

async fn rerun_ci_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name, run_id)): Path<(String, String, i64)>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    require_allowed(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::RunnerExec,
        None,
    )?;
    if ci_store::get_run(&state.store, repo.id, run_id)?.is_none() {
        return Err(ApiError::not_found(format!(
            "workflow run {run_id} not found"
        )));
    }
    let run = ci_trigger::rerun_run(&state, &repo, &identity, run_id)
        .await
        .map_err(ApiError::bad_request)?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "run": run }))))
}

async fn ci_job_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name, run_id, job_id)): Path<(String, String, i64, i64)>,
) -> Result<Json<Value>, ApiError> {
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
    let Some(run) = ci_store::get_run(&state.store, repo.id, run_id)? else {
        return Err(ApiError::not_found(format!(
            "workflow run {run_id} not found"
        )));
    };
    let Some(job) = ci_store::get_job(&state.store, job_id)? else {
        return Err(ApiError::not_found(format!("job {job_id} not found")));
    };
    if job.run_id != run.id {
        return Err(ApiError::not_found(format!(
            "job {job_id} is not part of workflow run {run_id}"
        )));
    }
    let logs = ci_store::list_job_logs(&state.store, job_id)?;
    Ok(Json(serde_json::json!({ "logs": logs })))
}

struct JobTokenAuth {
    identity: Identity,
    job_id: i64,
    token: String,
}

async fn authenticate_job_token(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<JobTokenAuth, ApiError> {
    let token = match extract_token(headers) {
        Ok(Some(token)) => token,
        Ok(None) => return Err(ApiError::unauthorized("missing job token")),
        Err(message) => return Err(ApiError::unauthorized(message)),
    };
    let identity = verify_identity(state, &token)
        .await
        .map_err(|error| ApiError::unauthorized(auth_error_message(&error)))?;
    if crate::whittle::capabilities_from_scopes(&identity.scopes).is_none() {
        return Err(ApiError::forbidden(
            "this endpoint requires a Whittle capability token",
        ));
    }
    let job_id = identity
        .subject
        .strip_prefix("job:")
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or_else(|| ApiError::forbidden("job token subject must be `job:<id>`"))?;
    if let Some(stored_jti) = ci_store::job_token_jti(&state.store, job_id)?
        && identity.jti.as_deref() != Some(stored_jti.as_str())
    {
        return Err(ApiError::unauthorized(
            "job token is not the token issued for this job",
        ));
    }
    Ok(JobTokenAuth {
        identity,
        job_id,
        token,
    })
}

#[derive(Deserialize)]
struct CacheScopeQuery {
    scope: Option<String>,
}

#[derive(Deserialize)]
struct CacheEntryQuery {
    scope: Option<String>,
    key: String,
}

#[derive(Deserialize)]
struct CacheRestoreQuery {
    scope: Option<String>,
    key: String,
    restore_keys: Option<String>,
}

fn cache_blob_error(error: CacheBlobError) -> ApiError {
    match error {
        CacheBlobError::TooLarge(limit) => {
            ApiError::payload_too_large(format!("cache archive exceeds the {limit} byte limit"))
        }
        CacheBlobError::Invalid(message) => ApiError::bad_request(message),
        CacheBlobError::Io(error) => ApiError::internal(format!("store cache archive: {error}")),
    }
}

fn job_id_from_identity(identity: &Identity) -> Option<i64> {
    crate::whittle::capabilities_from_scopes(&identity.scopes)?;
    identity
        .subject
        .strip_prefix("job:")
        .and_then(|value| value.parse::<i64>().ok())
}

fn authorize_cache_write(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<(), ApiError> {
    let can_write = policy_allows(
        state,
        identity,
        org,
        Some(repo),
        Action::ContentsWrite,
        None,
    )?;
    if can_write {
        return evaluate_access(
            state,
            identity,
            org,
            Some(repo),
            Action::ContentsWrite,
            None,
        )
        .map_err(|error| map_access_error(error, identity.anonymous));
    }
    // A job token whose job belongs to this repository may populate CI cache
    // with its default read-only `contents:read` capability: executing code in
    // the repository is the grant, bounded by the job token's own lifetime and
    // the repository's cache retention policy.
    if let Some(job_id) = job_id_from_identity(identity) {
        let job_repo = state.store.repo_id_for_job(job_id)?;
        let can_read = policy_allows(state, identity, org, Some(repo), Action::ContentsRead, None)?;
        if job_repo == Some(repo.id) && can_read {
            return evaluate_access(state, identity, org, Some(repo), Action::ContentsRead, None)
                .map_err(|error| map_access_error(error, identity.anonymous));
        }
    }
    require_allowed(
        state,
        identity,
        org,
        Some(repo),
        Action::ContentsWrite,
        None,
    )
}

async fn list_cache_entries(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Query(query): Query<CacheScopeQuery>,
) -> Result<Json<CacheList>, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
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
    if let Some(scope) = &query.scope {
        validate_scope(scope).map_err(ApiError::bad_request)?;
    }
    let list = state.store.cache_list(repo.id, query.scope.as_deref())?;
    Ok(Json(list))
}

async fn restore_cache_entry(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Query(query): Query<CacheRestoreQuery>,
) -> Result<Response, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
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
    let scope = query.scope.as_deref().unwrap_or(DEFAULT_CACHE_SCOPE);
    validate_scope(scope).map_err(ApiError::bad_request)?;
    validate_key(&query.key).map_err(ApiError::bad_request)?;
    let prefixes = parse_restore_keys(query.restore_keys.as_deref().unwrap_or(""))
        .map_err(ApiError::bad_request)?;
    let mut matched = state.store.cache_find_exact(repo.id, scope, &query.key)?;
    if matched.is_none() {
        for prefix in &prefixes {
            if let Some(row) = state.store.cache_find_prefix(repo.id, scope, prefix)? {
                matched = Some(row);
                break;
            }
        }
    }
    let Some(row) = matched else {
        return Err(ApiError::not_found(format!(
            "cache key `{}` not found in scope `{scope}`",
            query.key
        )));
    };
    let path = state.cache.path_for(&row.storage_name);
    let file = match tokio::fs::File::open(&path).await {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let _ = state.store.cache_delete_by_id(row.id);
            return Err(ApiError::not_found("cache entry archive file is missing"));
        }
        Err(error) => return Err(ApiError::internal(format!("open cache archive: {error}"))),
    };
    state.store.cache_touch(row.id, unix_now())?;
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(value) = HeaderValue::from_str(&row.record.size.to_string()) {
        response_headers.insert(header::CONTENT_LENGTH, value.clone());
        response_headers.insert(HeaderName::from_static("x-grit-cache-size"), value);
    }
    if let Ok(value) = HeaderValue::from_str(&row.record.key) {
        response_headers.insert(HeaderName::from_static("x-grit-cache-key"), value);
    }
    if let Ok(value) = HeaderValue::from_str(&row.record.scope) {
        response_headers.insert(HeaderName::from_static("x-grit-cache-scope"), value);
    }
    if let Ok(value) = HeaderValue::from_str(&row.record.sha256) {
        response_headers.insert(HeaderName::from_static("x-grit-cache-sha256"), value);
    }
    let stream = ReaderStream::new(file);
    Ok((StatusCode::OK, response_headers, Body::from_stream(stream)).into_response())
}

async fn upload_cache_entry(
    State(state): State<AppState>,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Query(query): Query<CacheEntryQuery>,
    request: AxumRequest,
) -> Result<(StatusCode, Json<CacheEntryRecord>), ApiError> {
    let identity = authenticate_required(&state, request.headers()).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    authorize_cache_write(&state, &identity, &org, &repo)?;
    let scope = query.scope.as_deref().unwrap_or(DEFAULT_CACHE_SCOPE);
    validate_scope(scope).map_err(ApiError::bad_request)?;
    validate_key(&query.key).map_err(ApiError::bad_request)?;
    let expected_length = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let expected_sha = request
        .headers()
        .get("x-grit-content-sha256")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    if let Some(expected) = &expected_sha
        && !crate::cache::valid_sha256_hex(expected)
    {
        return Err(ApiError::bad_request(
            "x-grit-content-sha256 must be a 64-character hex SHA-256",
        ));
    }
    let stream = request.into_body().into_data_stream();
    let stored = state
        .cache
        .store_stream(expected_length, Box::pin(stream))
        .await
        .map_err(cache_blob_error)?;
    if let Some(expected) = expected_sha
        && !expected.eq_ignore_ascii_case(&stored.sha256)
    {
        state.cache.remove(&stored.storage_name);
        return Err(ApiError::bad_request(
            "uploaded cache archive SHA-256 does not match x-grit-content-sha256",
        ));
    }
    let now = unix_now();
    match state.store.cache_put(
        repo.id,
        scope,
        &query.key,
        stored.size,
        &stored.sha256,
        &stored.storage_name,
        now,
    ) {
        Ok((record, old_storage)) => {
            if let Some(old) = old_storage
                && old != stored.storage_name
            {
                state.cache.remove(&old);
            }
            prune_cache(
                &state.store,
                &state.cache,
                repo.id,
                &CachePrunePolicy::default_for_scope(scope),
                now,
            )
            .map_err(ApiError::internal)?;
            Ok((StatusCode::CREATED, Json(record)))
        }
        Err(error) => {
            state.cache.remove(&stored.storage_name);
            Err(error.into())
        }
    }
}

async fn delete_cache_entry(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Query(query): Query<CacheEntryQuery>,
) -> Result<StatusCode, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    authorize_cache_write(&state, &identity, &org, &repo)?;
    let scope = query.scope.as_deref().unwrap_or(DEFAULT_CACHE_SCOPE);
    validate_scope(scope).map_err(ApiError::bad_request)?;
    validate_key(&query.key).map_err(ApiError::bad_request)?;
    let Some(row) = state.store.cache_delete(repo.id, scope, &query.key)? else {
        return Err(ApiError::not_found(format!(
            "cache key `{}` not found in scope `{scope}`",
            query.key
        )));
    };
    state.cache.remove(&row.storage_name);
    Ok(StatusCode::NO_CONTENT)
}

async fn prune_cache_entries(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(RepoPath {
        org: org_name,
        repo: repo_name,
    }): Path<RepoPath>,
    Json(policy): Json<CachePrunePolicy>,
) -> Result<Json<CachePruneReport>, ApiError> {
    let identity = authenticate_required(&state, &headers).await?;
    let org = find_org(&state, &org_name).await?;
    let repo = find_repo(&state, &org, &repo_name).await?;
    authorize_cache_write(&state, &identity, &org, &repo)?;
    if let Some(scope) = &policy.scope {
        validate_scope(scope).map_err(ApiError::bad_request)?;
    }
    let report = prune_cache(&state.store, &state.cache, repo.id, &policy, unix_now())
        .map_err(ApiError::internal)?;
    Ok(Json(report))
}

#[derive(Deserialize)]
struct RunnerArtifactQuery {
    name: Option<String>,
    run_id: Option<i64>,
    overwrite: Option<bool>,
}

fn artifact_store_error(error: CacheBlobError) -> ApiError {
    match error {
        CacheBlobError::TooLarge(limit) => {
            ApiError::payload_too_large(format!("artifact archive exceeds the {limit} byte limit"))
        }
        CacheBlobError::Invalid(message) => ApiError::bad_request(message),
        CacheBlobError::Io(error) => ApiError::internal(format!("store artifact archive: {error}")),
    }
}

async fn runner_artifact_context(
    state: &AppState,
    auth: &JobTokenAuth,
    requested_run_id: Option<i64>,
) -> Result<ci_store::RunRecord, ApiError> {
    let job = ci_store::get_job(&state.store, auth.job_id)?
        .ok_or_else(|| ApiError::not_found(format!("job {} not found", auth.job_id)))?;
    let job_run = ci_store::get_run_by_id(&state.store, job.run_id)?
        .ok_or_else(|| ApiError::not_found(format!("workflow run {} not found", job.run_id)))?;
    let target_run_id = requested_run_id.unwrap_or(job.run_id);
    if target_run_id == job.run_id {
        return Ok(job_run);
    }
    let target_run = ci_store::get_run_by_id(&state.store, target_run_id)?
        .ok_or_else(|| ApiError::not_found(format!("workflow run {target_run_id} not found")))?;
    if target_run.repo_id != job_run.repo_id {
        return Err(ApiError::forbidden(
            "job token may only access artifacts in its own repository",
        ));
    }
    Ok(target_run)
}

async fn runner_list_artifacts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<RunnerArtifactQuery>,
) -> Result<Json<ArtifactList>, ApiError> {
    let auth = authenticate_job_token(&state, &headers).await?;
    let run = runner_artifact_context(&state, &auth, query.run_id).await?;
    let artifacts = ci_store::list_artifacts(&state.store, run.id)?;
    Ok(Json(ArtifactList { artifacts }))
}

async fn runner_upload_artifact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<RunnerArtifactQuery>,
    request: AxumRequest,
) -> Result<(StatusCode, Json<crate::ci::artifacts::ArtifactRecord>), ApiError> {
    let auth = authenticate_job_token(&state, &headers).await?;
    let run = runner_artifact_context(&state, &auth, query.run_id).await?;
    let name = query
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| ApiError::bad_request("artifact upload requires `name`"))?;
    validate_artifact_name(name).map_err(ApiError::bad_request)?;
    let overwrite = query.overwrite.unwrap_or(false);
    if !overwrite && ci_store::find_artifact(&state.store, run.id, name)?.is_some() {
        return Err(ApiError::conflict(format!(
            "artifact `{name}` already exists in workflow run {}; set overwrite: true to replace it",
            run.id
        )));
    }
    let expected_length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let expected_sha = headers
        .get("x-grit-content-sha256")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    if let Some(expected) = &expected_sha
        && !crate::cache::valid_sha256_hex(expected)
    {
        return Err(ApiError::bad_request(
            "x-grit-content-sha256 must be a 64-character hex SHA-256",
        ));
    }
    let stream = request.into_body().into_data_stream();
    let stored = state
        .artifacts
        .store_stream(expected_length, Box::pin(stream))
        .await
        .map_err(artifact_store_error)?;
    if let Some(expected) = &expected_sha
        && !expected.eq_ignore_ascii_case(&stored.sha256)
    {
        state.artifacts.remove(&stored.storage_name);
        return Err(ApiError::bad_request(
            "uploaded artifact SHA-256 does not match x-grit-content-sha256",
        ));
    }
    match ci_store::put_artifact(
        &state.store,
        run.id,
        name,
        stored.size,
        &stored.sha256,
        &stored.storage_name,
        unix_now(),
    ) {
        Ok((record, old_storage)) => {
            if let Some(old) = old_storage
                && old != stored.storage_name
            {
                state.artifacts.remove(&old);
            }
            Ok((StatusCode::CREATED, Json(record)))
        }
        Err(error) => {
            state.artifacts.remove(&stored.storage_name);
            Err(error.into())
        }
    }
}

async fn runner_download_artifact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<RunnerArtifactQuery>,
) -> Result<Response, ApiError> {
    let auth = authenticate_job_token(&state, &headers).await?;
    let run = runner_artifact_context(&state, &auth, query.run_id).await?;
    let name = query
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| ApiError::bad_request("artifact download requires `name`"))?;
    validate_artifact_name(name).map_err(ApiError::bad_request)?;
    let Some(stored) = ci_store::find_artifact(&state.store, run.id, name)? else {
        return Err(ApiError::not_found(format!(
            "artifact `{name}` not found in workflow run {}",
            run.id
        )));
    };
    let path = state.artifacts.path_for(&stored.storage_name);
    let file = match tokio::fs::File::open(&path).await {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ApiError::not_found("artifact archive file is missing"));
        }
        Err(error) => {
            return Err(ApiError::internal(format!(
                "open artifact archive: {error}"
            )));
        }
    };
    let record = stored.record;
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(value) = HeaderValue::from_str(&record.size.to_string()) {
        response_headers.insert(header::CONTENT_LENGTH, value);
    }
    if let Ok(value) = HeaderValue::from_str(&record.id.to_string()) {
        response_headers.insert(HeaderName::from_static("x-grit-artifact-id"), value);
    }
    if let Ok(value) = HeaderValue::from_str(&record.run_id.to_string()) {
        response_headers.insert(HeaderName::from_static("x-grit-artifact-run-id"), value);
    }
    if let Ok(value) = HeaderValue::from_str(&record.name) {
        response_headers.insert(HeaderName::from_static("x-grit-artifact-name"), value);
    }
    if let Ok(value) = HeaderValue::from_str(&record.sha256) {
        response_headers.insert(HeaderName::from_static("x-grit-artifact-sha256"), value);
    }
    if let Ok(value) = HeaderValue::from_str(&record.created_at.to_string()) {
        response_headers.insert(HeaderName::from_static("x-grit-artifact-created-at"), value);
    }
    let stream = ReaderStream::new(file);
    Ok((StatusCode::OK, response_headers, Body::from_stream(stream)).into_response())
}

async fn runner_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ClaimRequest>,
) -> Result<Json<ClaimResponse>, ApiError> {
    let auth = authenticate_job_token(&state, &headers).await?;
    let Some(job) = ci_store::get_job(&state.store, auth.job_id)? else {
        return Err(ApiError::not_found(format!(
            "job {} not found",
            auth.job_id
        )));
    };
    if matches!(
        job.status.as_str(),
        "success" | "failure" | "cancelled" | "skipped" | "timed_out"
    ) {
        return Err(ApiError::conflict("job is no longer claimable"));
    }
    if job.status == "queued" {
        ci_store::mark_job_running(
            &state.store,
            auth.job_id,
            &request.runner_id,
            auth.identity.jti.as_deref().unwrap_or(""),
            job.k8s_job_name.as_deref().unwrap_or(""),
            ci_store::unix_now(),
        )?;
    }
    let assignment = ci_store::assignment_for_job(
        &state.store,
        auth.job_id,
        &state.public_url,
        &auth.token,
        auth.identity.expires_at,
    )?;
    Ok(Json(ClaimResponse { job: assignment }))
}

async fn runner_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(report): Json<JobReport>,
) -> Result<Json<Value>, ApiError> {
    let auth = authenticate_job_token(&state, &headers).await?;
    if report.job_id != auth.job_id {
        return Err(ApiError::forbidden(
            "job token may only report for its own job",
        ));
    }
    match report.event {
        ReportEvent::JobStarted { started_at } => {
            let job = ci_store::get_job(&state.store, auth.job_id)?;
            if let Some(job) = job
                && job.status == "queued"
            {
                ci_store::mark_job_running(
                    &state.store,
                    auth.job_id,
                    &report.runner_id,
                    auth.identity.jti.as_deref().unwrap_or(""),
                    job.k8s_job_name.as_deref().unwrap_or(""),
                    started_at as i64,
                )?;
            }
        }
        ReportEvent::StepStarted { index, started_at } => {
            ci_store::mark_step_started(&state.store, auth.job_id, index, started_at as i64)?;
        }
        ReportEvent::Log {
            index,
            stream,
            line,
            ts,
        } => {
            let stream = match stream {
                LogStream::Stdout => "stdout",
                LogStream::Stderr => "stderr",
            };
            ci_store::append_log(&state.store, auth.job_id, index, stream, &line, ts as i64)?;
        }
        ReportEvent::StepFinished {
            index,
            status,
            exit_code,
            finished_at,
        } => {
            ci_store::mark_step_finished(
                &state.store,
                auth.job_id,
                index,
                status,
                exit_code,
                finished_at as i64,
            )?;
        }
        ReportEvent::JobFinished {
            status,
            exit_code,
            finished_at,
        } => {
            ci_store::finish_job(
                &state.store,
                auth.job_id,
                status,
                exit_code,
                finished_at as i64,
            )?;
        }
        ReportEvent::Heartbeat { .. } => {}
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn runner_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<CancelSignal>, ApiError> {
    let auth = authenticate_job_token(&state, &headers).await?;
    let cancel = ci_store::get_job(&state.store, auth.job_id)?
        .map(|job| job.cancel_requested)
        .unwrap_or(false);
    Ok(Json(CancelSignal { cancel }))
}

/// Authenticate a local runner caller. Local runners are trusted because they
/// authenticate with OIDC, but registering and receiving jobs still requires
/// `runner:manage` in at least one organisation.
async fn authenticate_runner(state: &AppState, headers: &HeaderMap) -> Result<Identity, ApiError> {
    let identity = authenticate_required(state, headers).await?;
    if identity.anonymous {
        return Err(ApiError::unauthorized("missing bearer token"));
    }
    let orgs = state.store.list_orgs().map_err(ApiError::from)?;
    for org in &orgs {
        if policy_allows(state, &identity, org, None, Action::RunnerManage, None)? {
            return Ok(identity);
        }
    }
    Err(ApiError::forbidden(
        "local runners require the `runner:manage` action",
    ))
}

async fn runner_register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(registration): Json<RunnerRegistration>,
) -> Result<Json<Value>, ApiError> {
    let _identity = authenticate_runner(&state, &headers).await?;
    if registration.runner_id.trim().is_empty() {
        return Err(ApiError::bad_request("runner_id must not be empty"));
    }
    if registration.display_name.trim().is_empty() {
        return Err(ApiError::bad_request("display_name must not be empty"));
    }
    if registration.labels.is_empty() {
        return Err(ApiError::bad_request(
            "runner must accept at least one label",
        ));
    }
    if registration.capacity == 0 {
        return Err(ApiError::bad_request("runner capacity must be at least 1"));
    }
    Ok(Json(serde_json::json!({
        "registered": true,
        "runner_id": registration.runner_id,
        "labels": registration.labels,
        "capacity": registration.capacity,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct RunnerWorkQuery {
    wait_seconds: Option<u64>,
}

async fn runner_work(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<RunnerWorkQuery>,
    Json(request): Json<ClaimRequest>,
) -> Result<Json<LocalClaimResponse>, ApiError> {
    let identity = authenticate_runner(&state, &headers).await?;
    if request.runner_id.trim().is_empty() {
        return Err(ApiError::bad_request("runner_id must not be empty"));
    }
    if request.labels.is_empty() {
        return Err(ApiError::bad_request(
            "runner must accept at least one label",
        ));
    }
    let definitions = local_runner_definitions(&state)?;
    let wait_seconds = query.wait_seconds.unwrap_or(0).min(30);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait_seconds);
    loop {
        if let Some((assignment, runner)) =
            try_claim_local_job(&state, &identity, &request, &definitions).await?
        {
            return Ok(Json(LocalClaimResponse {
                job: Some(assignment),
                runner: Some(runner),
            }));
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    Ok(Json(LocalClaimResponse {
        job: None,
        runner: None,
    }))
}

fn local_runner_definitions(state: &AppState) -> Result<Vec<RunnerDefinition>, ApiError> {
    let raw = state
        .store
        .setting_string("runner_definitions", "[]")
        .map_err(ApiError::from)?;
    serde_json::from_str(&raw)
        .map_err(|error| ApiError::internal(format!("parse runner definitions setting: {error}")))
}

fn local_runner_spec(state: &AppState, definition: &RunnerDefinition) -> LocalRunnerSpec {
    LocalRunnerSpec {
        name: definition.name.clone(),
        labels: definition.labels.clone(),
        image: definition.image.clone(),
        pull_policy: definition.pull_policy.clone(),
        privileged: definition.privileged,
        cpu_limit: Some(definition.cpu_limit.clone()),
        memory_limit: Some(definition.memory_limit.clone()),
        timeout_seconds: definition.timeout_seconds,
        env: definition
            .env
            .iter()
            .map(|entry| (entry.name.clone(), entry.value.clone()))
            .collect(),
        whittle_url: state
            .job_tokens
            .as_ref()
            .and_then(|issuer| issuer.whittle_base_url())
            .map(|_| format!("{}/api/v1/whittle", state.public_url.trim_end_matches('/'))),
    }
}

/// Proxy a local runner's Whittle token-exchange request through Grit's
/// public API. Whittle is normally cluster-private while a local runner only
/// knows the public Grit URL it registered with. Whittle validates the subject
/// token and enforces capability attenuation on the forwarded request.
async fn whittle_oauth_token_proxy(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let base = state
        .job_tokens
        .as_ref()
        .and_then(|issuer| issuer.whittle_base_url())
        .ok_or_else(|| ApiError::service_unavailable("Whittle is not configured"))?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|error| ApiError::internal(format!("configure Whittle proxy client: {error}")))?;
    let mut request = client
        .post(format!("{}/oauth/token", base.trim_end_matches('/')))
        .body(body);
    if let Some(content_type) = headers.get(header::CONTENT_TYPE) {
        request = request.header(reqwest::header::CONTENT_TYPE, content_type.as_bytes());
    }
    if let Some(authorization) = headers.get(header::AUTHORIZATION) {
        request = request.header(reqwest::header::AUTHORIZATION, authorization.as_bytes());
    }
    let response = request.send().await.map_err(|error| {
        ApiError::bad_gateway(format!("proxy token exchange to Whittle: {error}"))
    })?;
    let status =
        StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| HeaderValue::from_bytes(value.as_bytes()).ok());
    let bytes = response
        .bytes()
        .await
        .map_err(|error| ApiError::bad_gateway(format!("read Whittle token response: {error}")))?;
    let mut builder = Response::builder().status(status);
    if let Some(content_type) = content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    builder
        .body(Body::from(bytes))
        .map_err(|error| ApiError::internal(error.to_string()))
}

async fn try_claim_local_job(
    state: &AppState,
    identity: &Identity,
    request: &ClaimRequest,
    definitions: &[RunnerDefinition],
) -> Result<Option<(crate::ci::protocol::JobAssignment, LocalRunnerSpec)>, ApiError> {
    let Some(issuer) = state.job_tokens.as_ref() else {
        return Err(ApiError::service_unavailable(
            "local runner job assignment requires Whittle to be configured",
        ));
    };
    let jobs = ci_store::launchable_jobs(&state.store).map_err(ApiError::from)?;
    for job in jobs {
        if job.runs_on.is_empty()
            || !job
                .runs_on
                .iter()
                .all(|label| request.labels.iter().any(|candidate| candidate == label))
        {
            continue;
        }
        let Some(definition) = definitions.iter().find(|definition| {
            job.runs_on
                .iter()
                .all(|label| definition.labels.iter().any(|candidate| candidate == label))
        }) else {
            continue;
        };
        let Some(org) = state.store.find_org(&job.org).map_err(ApiError::from)? else {
            continue;
        };
        if !policy_allows(state, identity, &org, None, Action::RunnerManage, None)? {
            continue;
        }
        let ttl_seconds = job.timeout_seconds.saturating_add(600).min(24 * 3600);
        let token = match issuer
            .issue_job_token(&JobTokenRequest {
                subject: format!("job:{}", job.job_id),
                capabilities: job.capabilities.clone(),
                ttl_seconds,
                trace_id: Some(job.trace_id.clone()),
            })
            .await
        {
            Ok(token) => token,
            Err(error) => {
                return Err(ApiError::bad_gateway(format!(
                    "issue job token for job {}: {error}",
                    job.job_id
                )));
            }
        };
        let jti = token.jti.unwrap_or_default();
        let claimed = ci_store::claim_queued_job(
            &state.store,
            job.job_id,
            &request.runner_id,
            &jti,
            ci_store::unix_now(),
        )
        .map_err(ApiError::from)?;
        if !claimed {
            continue;
        }
        let Some(assignment) = ci_store::assignment_for_job(
            &state.store,
            job.job_id,
            &state.public_url,
            &token.token,
            token.expires_at,
        )
        .map_err(ApiError::from)?
        else {
            continue;
        };
        tracing::info!(
            job_id = job.job_id,
            runner_id = %request.runner_id,
            "claimed job for local runner"
        );
        return Ok(Some((assignment, local_runner_spec(state, definition))));
    }
    Ok(None)
}
