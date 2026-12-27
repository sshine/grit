use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::config_files::{
    self, BindingSpec, CONFIG_REPO, DEFAULTS_FILE, MAX_REPO_DESCRIPTION_CHARS, ORG_FILE,
    RepoSidebarComponent, RootConfigFile, SiteSettings,
};
use crate::enroute::{BackendError, CommitView, CommitsView, RefView, TreeEntryView};
use crate::gitops::GitOpsError;
use crate::model::{
    Action, Identity, LanguageStat, OrgRecord, ReleaseRecord, RepoRecord, SubjectRef,
    VisibilityPreset,
};
use crate::releases::format_bytes;
use crate::rules::{CommitMetadataRule, RuleEnforcement, RuleSpec};
use crate::server::{
    AppState, CreateRepoOptions, CreateRepoTemplate, RevisionTarget, SESSION_COOKIE,
    TemplateConfigMode, authenticate_html, authorize_read, authorize_rules_manage,
    authorize_rules_read, config_settings_editable, create_repo_for_org,
    evaluate_access, identity_manages_any_org, load_repo_rules_doc,
    load_repo_rules_doc_with_source, map_access_error, policy_allows, repo_creatable_orgs,
    repo_settings_editable, require_any_org_manage, require_config_settings_manage,
    require_mutations_enabled, require_repo_settings_manage, resolve_revision, save_repo_rules,
    verify_identity, visible_release_by_tag, visible_release_count, visible_releases_for,
};
use crate::store::ProfileSummary;

static UI_JS: &[u8] = include_bytes!("../assets/app.js");
static UI_WASM: &[u8] = include_bytes!("../assets/app_bg.wasm");
static UI_CSS: &[u8] = include_bytes!("../assets/editor.css");
static SITE_CSS: &[u8] = include_bytes!("../assets/site.css");
static SITE_JS: &[u8] = include_bytes!("../assets/site.js");
static MERMAID_JS: &[u8] = include_bytes!("../assets/mermaid.min.js");
static FONT_MONO: &[u8] = include_bytes!("../assets/ComicShannsMono-Regular.ttf");
static LOGO_16: &[u8] = include_bytes!("../assets/logo-16.png");
static LOGO_32: &[u8] = include_bytes!("../assets/logo-32.png");
static LOGO_64: &[u8] = include_bytes!("../assets/logo-64.png");
static LOGO_128: &[u8] = include_bytes!("../assets/logo-128.png");
static LOGO_256: &[u8] = include_bytes!("../assets/logo-256.png");
static LOGO_512: &[u8] = include_bytes!("../assets/logo-512.png");
static LOGO_1024: &[u8] = include_bytes!("../assets/logo-1024.png");

pub async fn ui_js() -> Response {
    static_response("application/javascript; charset=utf-8", UI_JS)
}

pub async fn ui_wasm() -> Response {
    static_response("application/wasm", UI_WASM)
}

pub async fn ui_css() -> Response {
    static_response("text/css; charset=utf-8", UI_CSS)
}

pub async fn ui_site_css() -> Response {
    static_response("text/css; charset=utf-8", SITE_CSS)
}

pub async fn ui_site_js() -> Response {
    static_response("application/javascript; charset=utf-8", SITE_JS)
}

pub async fn ui_mermaid_js() -> Response {
    static_response("application/javascript; charset=utf-8", MERMAID_JS)
}

pub async fn ui_font() -> Response {
    static_response("font/ttf", FONT_MONO)
}

pub async fn ui_logo(Path(name): Path<String>) -> Response {
    let bytes = match name.as_str() {
        "16.png" => LOGO_16,
        "32.png" => LOGO_32,
        "64.png" => LOGO_64,
        "128.png" => LOGO_128,
        "256.png" => LOGO_256,
        "512.png" => LOGO_512,
        "1024.png" => LOGO_1024,
        _ => {
            return html_response(StatusCode::NOT_FOUND, "not found");
        }
    };
    static_response("image/png", bytes)
}

pub async fn ui_avatar(State(state): State<AppState>, Path(key): Path<String>) -> Response {
    match state.store.find_profile_avatar(&key) {
        Ok(Some((bytes, content_type))) => {
            let mut headers = HeaderMap::new();
            let content_type = header::HeaderValue::from_str(&content_type)
                .unwrap_or_else(|_| header::HeaderValue::from_static("application/octet-stream"));
            headers.insert(header::CONTENT_TYPE, content_type);
            headers.insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-cache"),
            );
            (StatusCode::OK, headers, bytes).into_response()
        }
        Ok(None) => html_response(StatusCode::NOT_FOUND, "not found"),
        Err(error) => {
            tracing::warn!(%error, "failed to load cached avatar");
            html_response(StatusCode::INTERNAL_SERVER_ERROR, "avatar unavailable")
        }
    }
}

fn static_response(content_type: &'static str, bytes: &'static [u8]) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache"),
    );
    (StatusCode::OK, headers, bytes).into_response()
}

#[derive(Deserialize, Default)]
pub struct LandingQuery {
    #[serde(default)]
    show_hidden: Option<bool>,
    #[serde(default, alias = "show-hidden")]
    show_hidden_dash: Option<bool>,
    #[serde(default)]
    q: Option<String>,
}

#[derive(Deserialize)]
pub struct RepoPageQuery {
    #[serde(rename = "ref")]
    rev: Option<String>,
    path: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct SettingsCodeQuery {
    file: Option<String>,
}

pub async fn landing(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LandingQuery>,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let show_hidden = query
        .show_hidden
        .or(query.show_hidden_dash)
        .unwrap_or(false);
    let hide_underscores = state.gitops.hide_underscore_repos().unwrap_or(true);
    let orgs = match state.store.list_orgs() {
        Ok(orgs) => orgs,
        Err(error) => {
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &page(
                    &state,
                    "Server error",
                    Some(&identity),
                    &format!("<p>{}</p>", escape(&error.to_string())),
                ),
            );
        }
    };
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .to_lowercase();
    let mut repositories = Vec::new();
    for org in &orgs {
        if org.name == crate::config_files::ROOT_ORG && !show_hidden {
            continue;
        }
        let repos = match state.store.list_repos(org.id) {
            Ok(repos) => repos,
            Err(error) => {
                return html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &page(
                        &state,
                        "Server error",
                        Some(&identity),
                        &format!("<p>{}</p>", escape(&error.to_string())),
                    ),
                );
            }
        };
        for repo in repos {
            if repo.hidden && hide_underscores && !show_hidden {
                continue;
            }
            if evaluate_access(
                &state,
                &identity,
                org,
                Some(&repo),
                Action::ContentsRead,
                None,
            )
            .is_err()
            {
                continue;
            }
            let description = if !repo.description.trim().is_empty() {
                repo.description.trim().to_string()
            } else {
                org.description.trim().to_string()
            };
            if !search.is_empty() {
                let haystack = format!(
                    "{}/{} {} {}",
                    org.name, repo.name, description, repo.default_branch
                )
                .to_lowercase();
                if !haystack.contains(&search) {
                    continue;
                }
            }
            repositories.push((org.clone(), repo, description));
        }
    }
    let total = repositories.len();
    let site = site_settings(&state);
    let profile_name = if identity.anonymous {
        site.title.clone()
    } else {
        identity_display(&identity)
    };
    let profile_handle = if identity.anonymous {
        site.subtitle.clone()
    } else {
        identity_handle(&identity)
    };
    let profile_bio = if identity.anonymous {
        site.description.clone()
    } else {
        format!("Signed in with {} via OIDC.", identity.issuer)
    };
    let hidden_toggle = if show_hidden {
        "<a class=\"btn btn-sm\" href=\"/\">Hide hidden repositories</a>"
    } else {
        "<a class=\"btn btn-sm\" href=\"/?show_hidden=true\">Show hidden repositories</a>"
    };
    let mut rows = String::new();
    for (org, repo, description) in &repositories {
        let description_html = if description.is_empty() {
            "No description provided.".to_string()
        } else {
            escape(description)
        };
        let mut badges = format!("<span class=\"badge\">{}</span>", escape(&repo.visibility));
        if repo.hidden {
            badges.push_str("<span class=\"badge badge-warning\">Hidden</span>");
        }
        if repo.archived {
            badges.push_str("<span class=\"badge\">Archived</span>");
        }
        rows.push_str(&format!(
            "<article class=\"profile-repo-row\" data-repo-row data-name=\"{}/{}\" data-desc=\"{}\">\
             <div class=\"repo-row-main\">\
             <h2 class=\"repo-row-title\"><a href=\"/orgs/{}\">{}</a><span class=\"repo-title-sep\">/</span><a href=\"/r/{}/{}\">{}</a>{}</h2>\
             <p class=\"repo-row-desc\">{}</p>\
             <div class=\"repo-row-meta\">\
             <span class=\"repo-meta-item\"><span class=\"dot\"></span>{}</span>\
             <span class=\"repo-meta-item\">{}<code>{}</code></span>\
             </div></div>\
             </article>",
            escape(&org.name),
            escape(&repo.name),
            escape(description),
            escape_url(&org.name),
            escape(&org.name),
            escape_url(&org.name),
            escape_url(&repo.name),
            escape(&repo.name),
            badges,
            description_html,
            escape(&repo.visibility),
            icon("branch"),
            escape(&repo.default_branch)
        ));
    }
    let list_html = if rows.is_empty() {
        "<div class=\"empty-state\">No repositories to show.</div>".to_string()
    } else {
        format!(
            "<div class=\"repo-list\">{}<div class=\"empty-state\" data-repo-empty style=\"display:none\">No repositories match this search.</div></div>",
            rows
        )
    };
    let profile_avatar = if identity.anonymous {
        format!(
            "<span class=\"gh-avatar gh-avatar-xl\" aria-hidden=\"true\">{}</span>",
            escape(&initial_from_name(&site.title))
        )
    } else {
        identity_avatar_html(&identity, "gh-avatar-xl")
    };
    let body = format!(
        "<div class=\"profile-layout\">\
         <aside class=\"profile-sidebar\">\
         {}\
         <h1 class=\"profile-name\">{}</h1>\
         <div class=\"profile-handle\">{}</div>\
         <p class=\"profile-bio\">{}</p>\
         </aside>\
         <div class=\"profile-main\">\
         <div class=\"profile-tabs-row\">\
         <nav class=\"profile-tabs\" aria-label=\"Profile\">\
         <a class=\"profile-tab active\" href=\"/\">Repositories <span class=\"counter\">{}</span></a>\
         </nav></div>\
         <div class=\"repo-list-toolbar\">\
         <input type=\"search\" data-repo-filter placeholder=\"Find a repository...\" aria-label=\"Find a repository\" value=\"{}\">\
         {}</div>\
         {}\
         </div></div>",
        profile_avatar,
        escape(&profile_name),
        escape(&profile_handle),
        escape(&profile_bio),
        total,
        escape(query.q.as_deref().unwrap_or_default()),
        hidden_toggle,
        list_html
    );
    let title = format!("Repositories · {}", site.title);
    html_response(
        StatusCode::OK,
        &document_page(&state, &title, &identity, None, &body),
    )
}

pub async fn org_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(org_name): Path<String>,
    Query(query): Query<LandingQuery>,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let Some(org) = state.store.find_org(&org_name).ok().flatten() else {
        return not_found_response(&state, &identity);
    };
    let show_hidden = query
        .show_hidden
        .or(query.show_hidden_dash)
        .unwrap_or(false);
    let hide_underscores = state.gitops.hide_underscore_repos().unwrap_or(true);
    let can_read_org = matches!(
        evaluate_access(&state, &identity, &org, None, Action::OrgRead, None),
        Ok(())
    );
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .to_lowercase();
    let repos = match state.store.list_repos(org.id) {
        Ok(repos) => repos,
        Err(error) => {
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &page(
                    &state,
                    "Server error",
                    Some(&identity),
                    &format!("<p>{}</p>", escape(&error.to_string())),
                ),
            );
        }
    };
    let mut repositories = Vec::new();
    for repo in repos {
        if repo.hidden && hide_underscores && !show_hidden {
            continue;
        }
        if evaluate_access(
            &state,
            &identity,
            &org,
            Some(&repo),
            Action::ContentsRead,
            None,
        )
        .is_err()
        {
            continue;
        }
        let description = if !repo.description.trim().is_empty() {
            repo.description.trim().to_string()
        } else {
            org.description.trim().to_string()
        };
        if !search.is_empty() {
            let haystack = format!(
                "{}/{} {} {}",
                org.name, repo.name, description, repo.default_branch
            )
            .to_lowercase();
            if !haystack.contains(&search) {
                continue;
            }
        }
        repositories.push((repo, description));
    }
    if !can_read_org && repositories.is_empty() {
        return not_found_response(&state, &identity);
    }
    let total = repositories.len();
    let org_path = format!("/orgs/{}", escape_url(&org.name));
    let hidden_toggle = if show_hidden {
        format!(
            "<a class=\"btn btn-sm\" href=\"{}\">Hide hidden repositories</a>",
            escape(&org_path)
        )
    } else {
        format!(
            "<a class=\"btn btn-sm\" href=\"{}?show_hidden=true\">Show hidden repositories</a>",
            escape(&org_path)
        )
    };
    let mut rows = String::new();
    for (repo, description) in &repositories {
        let description_html = if description.is_empty() {
            "No description provided.".to_string()
        } else {
            escape(description)
        };
        let mut badges = format!("<span class=\"badge\">{}</span>", escape(&repo.visibility));
        if repo.hidden {
            badges.push_str("<span class=\"badge badge-warning\">Hidden</span>");
        }
        if repo.archived {
            badges.push_str("<span class=\"badge\">Archived</span>");
        }
        rows.push_str(&format!(
            "<article class=\"profile-repo-row\" data-repo-row data-name=\"{}/{}\" data-desc=\"{}\">\
             <div class=\"repo-row-main\">\
             <h2 class=\"repo-row-title\"><a href=\"/r/{}/{}\">{}</a>{}</h2>\
             <p class=\"repo-row-desc\">{}</p>\
             <div class=\"repo-row-meta\">\
             <span class=\"repo-meta-item\"><span class=\"dot\"></span>{}</span>\
             <span class=\"repo-meta-item\">{}<code>{}</code></span>\
             </div></div>\
             </article>",
            escape(&org.name),
            escape(&repo.name),
            escape(description),
            escape_url(&org.name),
            escape_url(&repo.name),
            escape(&repo.name),
            badges,
            description_html,
            escape(&repo.visibility),
            icon("branch"),
            escape(&repo.default_branch)
        ));
    }
    let list_html = if rows.is_empty() {
        "<div class=\"empty-state\">No repositories to show.</div>".to_string()
    } else {
        format!(
            "<div class=\"repo-list\">{}<div class=\"empty-state\" data-repo-empty style=\"display:none\">No repositories match this search.</div></div>",
            rows
        )
    };
    let org_description = if org.description.trim().is_empty() {
        "No description provided.".to_string()
    } else {
        escape(org.description.trim())
    };
    let org_avatar = format!(
        "<span class=\"gh-avatar gh-avatar-xl\" aria-hidden=\"true\">{}</span>",
        escape(&initial_from_name(&org.name))
    );
    let body = format!(
        "<div class=\"profile-layout\">\
         <aside class=\"profile-sidebar\">\
         {}\
         <h1 class=\"profile-name\">{}</h1>\
         <div class=\"profile-handle\">organisation</div>\
         <p class=\"profile-bio\">{}</p>\
         </aside>\
         <div class=\"profile-main\">\
         <div class=\"profile-tabs-row\">\
         <nav class=\"profile-tabs\" aria-label=\"Organisation\">\
         <a class=\"profile-tab active\" href=\"{}\">Repositories <span class=\"counter\">{}</span></a>\
         </nav></div>\
         <div class=\"repo-list-toolbar\">\
         <input type=\"search\" data-repo-filter placeholder=\"Find a repository...\" aria-label=\"Find a repository\" value=\"{}\">\
         {}</div>\
         {}\
         </div></div>",
        org_avatar,
        escape(&org.name),
        org_description,
        escape(&org_path),
        total,
        escape(query.q.as_deref().unwrap_or_default()),
        hidden_toggle,
        list_html
    );
    let site = site_settings(&state);
    html_response(
        StatusCode::OK,
        &document_page(
            &state,
            &format!("{} · {}", org.name, site.title),
            &identity,
            Some(PageContext::Plain(&org.name)),
            &body,
        ),
    )
}

pub async fn settings_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let display = identity_display(&identity);
    let handle = if identity.anonymous {
        "Not signed in".to_string()
    } else {
        format!("@{}", identity_handle(&identity))
    };
    let themes = [
        (
            "light",
            "Light default",
            "grit's standard light theme with full color contrast and brightness.",
        ),
        (
            "light_high_contrast",
            "Light high contrast",
            "A high-contrast light theme for stronger borders and text.",
        ),
        (
            "dark",
            "Dark default",
            "A dimmed dark theme that reduces brightness and glare.",
        ),
        (
            "dark_green",
            "Green on dark",
            "Green foreground and links on the standard dark background.",
        ),
        (
            "dark_purple_cyan",
            "Purple/cyan on dark",
            "Purple foreground and links with cyan accents on the standard dark background.",
        ),
        (
            "dark_high_contrast",
            "Dark high contrast",
            "A high-contrast dark theme for sharper separation.",
        ),
    ];
    let mut cards = String::new();
    for (value, name, description) in themes {
        let selected = value == "light";
        cards.push_str(&format!(
            "<label class=\"theme-card{}\" data-preview=\"{}\">\
             <input type=\"radio\" name=\"grit-theme\" value=\"{}\"{}>\
             <div class=\"theme-preview\" aria-hidden=\"true\">\
             <div class=\"preview-header\"><span class=\"bar short\"></span><span class=\"bar medium\"></span><span class=\"bar short\"></span></div>\
             <div class=\"preview-card\"></div><div class=\"preview-line\"></div>\
             </div>\
             <div class=\"theme-info\"><strong><span class=\"theme-radio\"></span>{}</strong><span>{}</span></div>\
             </label>",
            if selected { " selected" } else { "" },
            value,
            value,
            if selected { " checked" } else { "" },
            escape(name),
            escape(description)
        ));
    }
    let settings_avatar = if identity.anonymous {
        "<span class=\"gh-avatar gh-avatar-lg\" aria-hidden=\"true\">?</span>".to_string()
    } else {
        identity_avatar_html(&identity, "gh-avatar-lg")
    };
    let body = format!(
        "<div class=\"settings-layout\">\
         <aside class=\"settings-sidebar\">\
         <div class=\"settings-account\">\
         {}\
         <div><div class=\"account-name\">{}</div><div class=\"account-handle\">{}</div></div>\
         </div>\
         <nav class=\"settings-nav\" aria-label=\"Settings\">\
         <a class=\"active\" href=\"/settings\">{} Appearance</a>\
         <div class=\"settings-nav-group\">\
         <span class=\"settings-nav-heading\">{} Configuration</span>\
         <a class=\"settings-nav-sub\" href=\"/r/_root/_config/settings\">Click in menus</a>\
         <a class=\"settings-nav-sub\" href=\"/r/_root/_config/settings/code?file=config.toml\">Edit as code</a>\
         </div>\
         </nav>\
         </aside>\
         <section class=\"settings-main\">\
         <h1>Theme preferences</h1>\
         <p class=\"settings-lead\">Choose how grit looks to you. Select a single theme, or sync with your system and automatically switch between day and night themes. Selections are applied immediately and saved automatically.</p>\
         <h2 class=\"settings-section-title\">Theme mode</h2>\
         <div class=\"appearance-mode\">\
         <select id=\"theme-mode\" aria-label=\"Theme mode\">\
         <option value=\"single\">Single theme</option>\
         <option value=\"system\">Sync with system</option>\
         </select><label for=\"theme-mode\">grit will use your selected theme</label>\
         </div>\
         <div class=\"theme-grid\">{}</div>\
         </section></div>",
        settings_avatar,
        escape(&display),
        escape(&handle),
        icon("eye"),
        icon("lock"),
        cards
    );
    html_response(
        StatusCode::OK,
        &document_page(
            &state,
            "Theme preferences · Settings",
            &identity,
            Some(PageContext::Plain("Settings")),
            &body,
        ),
    )
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

pub async fn login(State(state): State<AppState>) -> Response {
    let redirect_uri = format!("{}/auth/callback", state.public_url.trim_end_matches('/'));
    match state.web_auth.start(&redirect_uri).await {
        Ok(location) => redirect_response(&location, None),
        Err(error) => html_response(
            StatusCode::BAD_GATEWAY,
            &page(
                &state,
                "Sign in unavailable",
                None,
                &format!("<p>{}</p>", escape(&error.to_string())),
            ),
        ),
    }
}

pub async fn auth_callback(
    State(state): State<AppState>,
    Query(query): Query<CallbackQuery>,
) -> Response {
    if let Some(error) = query.error {
        let description = query.error_description.unwrap_or_default();
        return html_response(
            StatusCode::UNAUTHORIZED,
            &page(
                &state,
                "Sign in failed",
                None,
                &format!("<p>{}: {}</p>", escape(&error), escape(&description)),
            ),
        );
    }
    let (Some(code), Some(login_state)) = (query.code, query.state) else {
        return html_response(
            StatusCode::BAD_REQUEST,
            &page(
                &state,
                "Sign in failed",
                None,
                "<p>Missing authorization code or state.</p>",
            ),
        );
    };
    let redirect_uri = format!("{}/auth/callback", state.public_url.trim_end_matches('/'));
    let token = match state
        .web_auth
        .finish(&login_state, &code, &redirect_uri)
        .await
    {
        Ok(token) => token,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Sign in failed",
                    None,
                    &format!("<p>{}</p>", escape(&error.to_string())),
                ),
            );
        }
    };
    if let Err(error) = verify_identity(&state, &token).await {
        return html_response(
            StatusCode::UNAUTHORIZED,
            &page(
                &state,
                "Sign in failed",
                None,
                &format!("<p>{}</p>", escape(&error.to_string())),
            ),
        );
    }
    let secure = if state.public_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let cookie =
        format!("{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600{secure}");
    redirect_response("/", Some(&cookie))
}

pub async fn logout(State(state): State<AppState>) -> Response {
    let secure = if state.public_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}");
    redirect_response("/", Some(&cookie))
}

fn redirect_response(location: &str, cookie: Option<&str>) -> Response {
    let mut headers = HeaderMap::new();
    if let Ok(value) = header::HeaderValue::from_str(location) {
        headers.insert(header::LOCATION, value);
    }
    if let Some(cookie) = cookie
        && let Ok(value) = header::HeaderValue::from_str(cookie)
    {
        headers.insert(header::SET_COOKIE, value);
    }
    (StatusCode::FOUND, headers).into_response()
}

pub async fn repo_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
    Query(query): Query<RepoPageQuery>,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let org = match state.store.find_org(&org_name).ok().flatten() {
        Some(org) => org,
        None if org_name == config_files::ROOT_ORG && repo_name == CONFIG_REPO => {
            match resolve_config_repo_page(&state, &identity, &org_name, &repo_name).await {
                Ok((org, _)) => org,
                Err(response) => return response,
            }
        }
        None => return not_found_response(&state, &identity),
    };
    let repo = match state.store.find_repo(&org.name, &repo_name).ok().flatten() {
        Some(repo) => repo,
        None if repo_name == CONFIG_REPO => {
            match resolve_config_repo_page(&state, &identity, &org_name, &repo_name).await {
                Ok((_, repo)) => repo,
                Err(response) => return response,
            }
        }
        None => return not_found_response(&state, &identity),
    };
    let target = match resolve_revision(&state, &repo, query.rev.as_deref()).await {
        Ok(target) => target,
        Err(error) => {
            return html_response(
                error.status,
                &page(
                    &state,
                    "Error",
                    Some(&identity),
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    if let Err(error) = authorize_read(&state, &identity, &org, &repo, &target).await {
        return render_access_error(&state, error, &identity);
    }
    if let Some(path) = &query.path {
        let path = match normalize_repo_path(path) {
            Ok(path) => path,
            Err(message) => {
                return html_response(
                    StatusCode::BAD_REQUEST,
                    &page(
                        &state,
                        "Invalid path",
                        Some(&identity),
                        &format!("<p>{}</p>", escape(&message)),
                    ),
                );
            }
        };
        if !path.is_empty() {
            return render_path(&state, &identity, &org, &repo, &path, &target).await;
        }
    }
    let visible_refs = match visible_refs_for(&state, &identity, &org, &repo).await {
        Ok(refs) => refs,
        Err(error) => {
            return html_response(
                StatusCode::BAD_GATEWAY,
                &page(
                    &state,
                    "Backend error",
                    Some(&identity),
                    &format!("<p>{}</p>", escape(&error.to_string())),
                ),
            );
        }
    };
    let commits = fetch_commits(&state, &repo, &target, 10, None).await;
    let entries = match state
        .backend
        .list_tree(&repo.storage_key, target.spec(), "", Some(1))
        .await
    {
        Ok(tree) => resolve_collapsed_entries(&state, &repo, &target, tree.entries).await,
        Err(_) => Vec::new(),
    };
    let row_commits = entry_commits(&state, &repo, &target, &entries, commits.first()).await;
    let docs = docs_section(&state, &org, &repo, &target, &entries).await;
    let main = format!(
        "{}{}",
        file_box_html(
            &org,
            &repo,
            &target,
            "",
            &entries,
            &commits,
            &row_commits,
            false
        ),
        docs.unwrap_or_default()
    );
    let sidebar = repo_sidebar_html(
        &state,
        &identity,
        &org,
        &repo,
        &target,
        &visible_refs,
        &commits,
    )
    .await;
    let body = format!(
        "{}<div class=\"repo-layout\"><div class=\"repo-main\">{}</div><aside class=\"repo-sidebar\">{}</aside></div>",
        repo_header_html(
            &state,
            &identity,
            &org,
            &repo,
            &target,
            &visible_refs,
            "code",
            "",
        ),
        main,
        sidebar
    );
    html_response(
        StatusCode::OK,
        &document_page(
            &state,
            &format!("{}/{}", org.name, repo.name),
            &identity,
            Some(PageContext::Repo {
                org: &org.name,
                repo: &repo.name,
                suffix: None,
            }),
            &body,
        ),
    )
}

#[derive(Deserialize)]
pub struct CommitsPageQuery {
    #[serde(rename = "ref")]
    rev: Option<String>,
    page: Option<u32>,
}

pub async fn commits_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
    Query(query): Query<CommitsPageQuery>,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let Some(org) = state.store.find_org(&org_name).ok().flatten() else {
        return not_found_response(&state, &identity);
    };
    let Some(repo) = state.store.find_repo(&org.name, &repo_name).ok().flatten() else {
        return not_found_response(&state, &identity);
    };
    let target = match resolve_revision(&state, &repo, query.rev.as_deref()).await {
        Ok(target) => target,
        Err(error) => {
            return html_response(
                error.status,
                &page(
                    &state,
                    "Error",
                    Some(&identity),
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    if let Err(error) = authorize_read(&state, &identity, &org, &repo, &target).await {
        return render_access_error(&state, error, &identity);
    }
    let visible_refs = visible_refs_for(&state, &identity, &org, &repo)
        .await
        .unwrap_or_default();
    let page_number = query.page.unwrap_or(1).clamp(1, 1000);
    let page_size = 20;
    let mut token: Option<String> = None;
    let mut view = CommitsView {
        commits: Vec::new(),
        next_page_token: String::new(),
    };
    for current in 1..=page_number {
        let fetched = match state
            .backend
            .list_commits(
                &repo.storage_key,
                target.spec(),
                page_size,
                None,
                token.as_deref(),
            )
            .await
        {
            Ok(fetched) => fetched,
            Err(error) => {
                return html_response(
                    StatusCode::BAD_GATEWAY,
                    &page(
                        &state,
                        "Backend error",
                        Some(&identity),
                        &format!("<p>{}</p>", escape(&error.to_string())),
                    ),
                );
            }
        };
        if current == page_number {
            view = fetched;
            break;
        }
        if fetched.next_page_token.is_empty() {
            break;
        }
        token = Some(fetched.next_page_token);
    }
    let mut rows = String::new();
    let mut current_date: Option<String> = None;
    let mut current_rows = String::new();
    let flush_group = |date: &str, group_rows: &mut String, output: &mut String| {
        if !group_rows.is_empty() {
            output.push_str(&format!(
                "<div class=\"commit-date-group\"><div class=\"commit-date-heading\">Commits on {}</div><div class=\"file-box commit-date-box\">{}</div></div>",
                escape(date),
                group_rows
            ));
            group_rows.clear();
        }
    };
    for commit in &view.commits {
        let date = format_commit_date(commit.author.timestamp.or(commit.committer.timestamp));
        if current_date.as_deref() != Some(date.as_str()) {
            if let Some(previous) = current_date.take() {
                flush_group(&previous, &mut current_rows, &mut rows);
            }
            current_date = Some(date);
        }
        let commit_view_url = format!(
            "/r/{}/{}/commit/{}",
            escape_url(&org.name),
            escape_url(&repo.name),
            escape_url(&commit.id)
        );
        let browse_url = format!(
            "/r/{}/{}?ref={}",
            escape_url(&org.name),
            escape_url(&repo.name),
            escape_url(&commit.id)
        );
        let author = commit.author.name.trim();
        current_rows.push_str(&format!(
            "<div class=\"commit-page-row\">\
             {}\
             <div class=\"commit-page-main\">\
             <a class=\"commit-page-title\" href=\"{}\">{}</a>\
             <div class=\"commit-page-meta\">{} committed {}</div>\
             </div>\
             <div class=\"commit-page-side\"><code>{}</code><a href=\"{}\">Browse</a></div>\
             </div>",
            avatar_name_html(author, "gh-avatar-sm"),
            escape(&commit_view_url),
            escape(&commit.summary),
            escape(author),
            relative_time_html(commit.author.timestamp.or(commit.committer.timestamp)),
            escape(commit.id.get(..7).unwrap_or(&commit.id)),
            escape(&browse_url)
        ));
    }
    if let Some(previous) = current_date.take() {
        flush_group(&previous, &mut current_rows, &mut rows);
    }
    if rows.is_empty() {
        rows = "<div class=\"empty-state\">No commits found for this revision.</div>".to_string();
    }
    let previous = if page_number > 1 {
        format!(
            "<a class=\"btn btn-sm\" href=\"{}\">&larr; Previous</a>",
            escape(&commits_page_url(
                &org,
                &repo,
                target.spec(),
                page_number - 1
            ))
        )
    } else {
        "<span class=\"btn btn-sm disabled\">&larr; Previous</span>".to_string()
    };
    let next = if !view.next_page_token.is_empty() {
        format!(
            "<a class=\"btn btn-sm\" href=\"{}\">Next &rarr;</a>",
            escape(&commits_page_url(
                &org,
                &repo,
                target.spec(),
                page_number + 1
            ))
        )
    } else {
        "<span class=\"btn btn-sm disabled\">Next &rarr;</span>".to_string()
    };
    let main = format!(
        "<div class=\"commits-toolbar\"><strong>Commits on <code>{}</code></strong></div>\
         <div class=\"file-box\">{}</div>\
         <nav class=\"pagination\" aria-label=\"Pagination\">{}<span class=\"toolbar-meta\">Page {}</span>{}</nav>",
        escape(&ref_label(target.spec())),
        rows,
        previous,
        page_number,
        next
    );
    let sidebar = repo_sidebar_html(
        &state,
        &identity,
        &org,
        &repo,
        &target,
        &visible_refs,
        &view.commits,
    )
    .await;
    let body = format!(
        "{}<div class=\"repo-layout\"><div class=\"repo-main\">{}</div><aside class=\"repo-sidebar\">{}</aside></div>",
        repo_header_html(
            &state,
            &identity,
            &org,
            &repo,
            &target,
            &visible_refs,
            "commits",
            ""
        ),
        main,
        sidebar
    );
    html_response(
        StatusCode::OK,
        &document_page(
            &state,
            &format!("Commits · {}/{}", org.name, repo.name),
            &identity,
            Some(PageContext::Repo {
                org: &org.name,
                repo: &repo.name,
                suffix: None,
            }),
            &body,
        ),
    )
}

pub async fn branches_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
) -> Response {
    refs_overview_page(&state, &headers, &org_name, &repo_name, "branches").await
}

pub async fn tags_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
) -> Response {
    refs_overview_page(&state, &headers, &org_name, &repo_name, "tags").await
}

async fn refs_overview_page(
    state: &AppState,
    headers: &HeaderMap,
    org_name: &str,
    repo_name: &str,
    kind: &str,
) -> Response {
    let identity = match authenticate_html(state, headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let Some(org) = state.store.find_org(org_name).ok().flatten() else {
        return not_found_response(state, &identity);
    };
    let Some(repo) = state.store.find_repo(&org.name, repo_name).ok().flatten() else {
        return not_found_response(state, &identity);
    };
    let target = match resolve_revision(state, &repo, None).await {
        Ok(target) => target,
        Err(error) => {
            return html_response(
                error.status,
                &page(
                    state,
                    "Error",
                    Some(&identity),
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    if let Err(error) = authorize_read(state, &identity, &org, &repo, &target).await {
        return render_access_error(state, error, &identity);
    }
    let visible_refs = visible_refs_for(state, &identity, &org, &repo)
        .await
        .unwrap_or_default();
    let commits = fetch_commits(state, &repo, &target, 10, None).await;
    let prefix = if kind == "branches" {
        "refs/heads/"
    } else {
        "refs/tags/"
    };
    let filtered = visible_refs
        .iter()
        .filter(|reference| reference.name.starts_with(prefix))
        .collect::<Vec<_>>();
    let mut rows = String::new();
    for reference in &filtered {
        let label = reference
            .name
            .strip_prefix(prefix)
            .unwrap_or(&reference.name);
        let ref_target = RevisionTarget::Ref(reference.name.clone());
        let ref_url = repo_path_url(&org, &repo, &ref_target, None);
        let ref_commits = fetch_commits(state, &repo, &ref_target, 1, None).await;
        let latest = ref_commits.first();
        let summary = latest
            .map(|commit| commit.summary.clone())
            .unwrap_or_else(|| "No commits yet".to_string());
        let time = latest
            .map(|commit| relative_time_html(commit.author.timestamp))
            .unwrap_or_else(|| "recently".to_string());
        let commit_url = latest.map_or_else(
            || ref_url.clone(),
            |commit| {
                format!(
                    "/r/{}/{}/commit/{}",
                    escape_url(&org.name),
                    escape_url(&repo.name),
                    escape_url(&commit.id)
                )
            },
        );
        let icon_html = if kind == "branches" {
            format!("<span class=\"file-icon\">{}</span>", icon("branch"))
        } else {
            format!("<span class=\"file-icon\">{}</span>", icon("tag"))
        };
        rows.push_str(&format!(
            "<div class=\"file-row\" data-file-row data-name=\"{}\">{}<a class=\"file-name\" href=\"{}\">{}</a><span class=\"file-commit\">{}</span><span class=\"file-time\"><a href=\"{}\"><code>{}</code></a> &middot; {}</span></div>",
            escape(label),
            icon_html,
            escape(&ref_url),
            escape(label),
            escape(&summary),
            escape(&commit_url),
            escape(
                reference
                    .object_id
                    .get(..7)
                    .unwrap_or(&reference.object_id)
            ),
            time
        ));
    }
    if rows.is_empty() {
        rows = format!("<div class=\"empty-state\">No {} to show.</div>", kind);
    }
    let heading = if kind == "branches" {
        "Branches"
    } else {
        "Tags"
    };
    let singular = if kind == "branches" { "Branch" } else { "Tag" };
    let count_heading = ref_count_name(singular, heading, filtered.len());
    let main = format!(
        "<div class=\"file-box\"><div class=\"file-list-header\"><strong>{} {}</strong><span class=\"commit-summary\"></span><span class=\"commit-meta\"><span>{}</span></span></div>{}</div>",
        filtered.len(),
        count_heading,
        count_heading.to_lowercase(),
        rows
    );
    let sidebar = repo_sidebar_html(
        state,
        &identity,
        &org,
        &repo,
        &target,
        &visible_refs,
        &commits,
    )
    .await;
    let body = format!(
        "{}<div class=\"repo-layout\"><div class=\"repo-main\">{}</div><aside class=\"repo-sidebar\">{}</aside></div>",
        repo_header_html(
            state,
            &identity,
            &org,
            &repo,
            &target,
            &visible_refs,
            kind,
            ""
        ),
        main,
        sidebar
    );
    html_response(
        StatusCode::OK,
        &document_page(
            state,
            &format!("{} · {}/{}", count_heading, org.name, repo.name),
            &identity,
            Some(PageContext::Repo {
                org: &org.name,
                repo: &repo.name,
                suffix: None,
            }),
            &body,
        ),
    )
}

pub async fn releases_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
) -> Response {
    releases_page_response(state, headers, org_name, repo_name, None).await
}

pub async fn release_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name, tag)): Path<(String, String, String)>,
) -> Response {
    let tag = tag.trim_start_matches('/').to_string();
    releases_page_response(state, headers, org_name, repo_name, Some(tag)).await
}

async fn releases_page_response(
    state: AppState,
    headers: HeaderMap,
    org_name: String,
    repo_name: String,
    selected_tag: Option<String>,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let Some(org) = state.store.find_org(&org_name).ok().flatten() else {
        return not_found_response(&state, &identity);
    };
    let Some(repo) = state.store.find_repo(&org.name, &repo_name).ok().flatten() else {
        return not_found_response(&state, &identity);
    };
    if let Err(error) = evaluate_access(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::ReleaseRead,
        None,
    ) {
        return render_access_error(
            &state,
            map_access_error(error, identity.anonymous),
            &identity,
        );
    }
    let target = RevisionTarget::Ref(repo.default_branch.clone());
    let visible_refs = visible_refs_for(&state, &identity, &org, &repo)
        .await
        .unwrap_or_default();
    let mut releases = match visible_releases_for(&state, &identity, &org, &repo).await {
        Ok(releases) => releases,
        Err(error) => {
            return html_response(
                error.status,
                &page(
                    &state,
                    "Error",
                    Some(&identity),
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let selected = if let Some(tag) = selected_tag {
        match visible_release_by_tag(&state, &identity, &org, &repo, &tag).await {
            Ok(Some(release)) => Some(release),
            Ok(None) => return not_found_response(&state, &identity),
            Err(error) => return render_access_error(&state, error, &identity),
        }
    } else {
        None
    };
    if let Some(release) = &selected
        && !releases.iter().any(|candidate| candidate.id == release.id)
    {
        releases.push(release.clone());
    }
    let main_sections = if let Some(release) = &selected {
        release_section_html(&state, &org, &repo, release, true)
    } else {
        releases
            .iter()
            .map(|release| release_section_html(&state, &org, &repo, release, false))
            .collect::<String>()
    };
    let empty_message = if releases.is_empty() {
        "<div class=\"empty-state\">No releases yet.</div>".to_string()
    } else {
        String::new()
    };
    let main = format!(
        "<div class=\"releases-page-header\"><h1>Releases</h1></div>\
         <div class=\"releases-list\">{}{}<div class=\"empty-state release-filter-empty\" style=\"display:none\">No releases match this filter.</div></div>",
        main_sections, empty_message
    );
    let sidebar = releases_sidebar_html(
        &state,
        &identity,
        &org,
        &repo,
        &releases,
        selected.as_ref().map(|release| release.id),
    );
    let body = format!(
        "{}<div class=\"repo-layout\"><div class=\"repo-main\">{}</div><aside class=\"repo-sidebar\">{}</aside></div>",
        repo_header_html(
            &state,
            &identity,
            &org,
            &repo,
            &target,
            &visible_refs,
            "releases",
            ""
        ),
        main,
        sidebar
    );
    let title = match &selected {
        Some(release) => format!(
            "{} · Releases · {}/{}",
            release_display_title(release),
            org.name,
            repo.name
        ),
        None => format!("Releases · {}/{}", org.name, repo.name),
    };
    html_response(
        StatusCode::OK,
        &document_page(
            &state,
            &title,
            &identity,
            Some(PageContext::Repo {
                org: &org.name,
                repo: &repo.name,
                suffix: None,
            }),
            &body,
        ),
    )
}

fn release_display_title(release: &ReleaseRecord) -> String {
    if release.title.trim().is_empty() {
        release.tag_name.clone()
    } else {
        release.title.clone()
    }
}

fn release_badges_html(release: &ReleaseRecord, immutable: bool) -> String {
    let mut badges = String::new();
    if release.latest {
        badges.push_str("<span class=\"badge release-badge-latest\">Latest</span>");
    }
    if release.draft {
        badges.push_str("<span class=\"badge badge-warning\">Draft</span>");
    } else if release.prerelease {
        badges.push_str("<span class=\"badge\">Pre-release</span>");
    }
    if immutable && !release.draft {
        badges.push_str("<span class=\"badge\" title=\"Published releases are immutable in this repository\">Immutable</span>");
    }
    badges
}

fn release_title_equals_tag(release: &ReleaseRecord) -> bool {
    release_display_title(release).trim() == release.tag_name.trim()
}

fn release_section_html(
    state: &AppState,
    org: &OrgRecord,
    repo: &RepoRecord,
    release: &ReleaseRecord,
    dedicated: bool,
) -> String {
    let title = release_display_title(release);
    let release_url = crate::releases::release_html_path(&org.name, &repo.name, &release.tag_name);
    let title_html = if dedicated {
        escape(&title)
    } else {
        format!(
            "<a href=\"{}\">{}</a>",
            escape(&release_url),
            escape(&title)
        )
    };
    let author = if release.author.name.trim().is_empty() {
        release.author.subject.as_str()
    } else {
        release.author.name.as_str()
    };
    let tag_ref = format!("refs/tags/{}", release.tag_name);
    let tag_url = repo_path_url(org, repo, &RevisionTarget::Ref(tag_ref.clone()), None);
    let tag_html = if release_title_equals_tag(release) {
        String::new()
    } else {
        format!(
            "<span class=\"release-meta-item\">{}<a href=\"{}\">{}</a></span>",
            icon("tag"),
            escape(&tag_url),
            escape(&release.tag_name)
        )
    };
    let commit_html = if release.target_commitish.is_empty() {
        String::new()
    } else {
        let short = release
            .target_commitish
            .get(..7)
            .unwrap_or(&release.target_commitish);
        format!(
            "<span class=\"release-meta-item\">{} <a href=\"/r/{}/{}/commit/{}\"><code>{}</code></a></span>",
            icon("code"),
            escape_url(&org.name),
            escape_url(&repo.name),
            escape_url(&release.target_commitish),
            escape(short)
        )
    };
    let published = release.published_at.or(Some(release.created_at));
    let time_label = if release.draft {
        format!("created {}", relative_time_html(Some(release.created_at)))
    } else {
        format!("released {}", relative_time_html(published))
    };
    let body_markdown = strip_leading_whats_changed_heading(&release.body);
    let body_html = if body_markdown.trim().is_empty() {
        String::new()
    } else {
        format!(
            "<div class=\"markdown-body release-body\">{}</div>",
            render_markdown(body_markdown)
        )
    };
    let changelog_url = commits_page_url(org, repo, &tag_ref, 1);
    let changelog_html = format!(
        "<div class=\"release-changelog\"><strong>Full Changelog:</strong> <a href=\"{}\">{}</a></div>",
        escape(&changelog_url),
        escape(&release.tag_name)
    );
    let assets_html = if release.assets.is_empty() {
        String::new()
    } else {
        let mut rows = String::new();
        for asset in &release.assets {
            let digest = if asset.sha256.len() > 12 {
                format!("sha256:{}", &asset.sha256[..12])
            } else {
                format!("sha256:{}", asset.sha256)
            };
            let label_html = if asset.label.trim().is_empty() {
                String::new()
            } else {
                format!(
                    "<span class=\"asset-label\">{}</span>",
                    escape(asset.label.trim())
                )
            };
            rows.push_str(&format!(
                "<div class=\"asset-row\">\
                 <span class=\"file-icon asset-icon\">{}</span>\
                 <a class=\"asset-name\" href=\"{}\">{}</a>{}\
                 <span class=\"asset-meta\">\
                 <code class=\"asset-digest\" title=\"sha256:{}\">{}</code>\
                 <span class=\"asset-size\">{}</span>\
                 <span class=\"asset-downloads\">{} download{}</span>\
                 <span class=\"asset-time\">{}</span>\
                 </span></div>",
                icon("file"),
                escape(&asset.download_url),
                escape(&asset.name),
                label_html,
                escape(&asset.sha256),
                escape(&digest),
                escape(&format_bytes(asset.size)),
                asset.download_count,
                if asset.download_count == 1 { "" } else { "s" },
                relative_time_html(Some(asset.updated_at))
            ));
        }
        format!(
            "<div class=\"release-assets\"><h3>Assets <span class=\"counter\">{}</span></h3><div class=\"asset-list\">{}</div></div>",
            release.assets.len(),
            rows
        )
    };
    let search_text = format!(
        "{} {} {} {}",
        release.tag_name,
        title,
        release.body,
        release
            .assets
            .iter()
            .map(|asset| asset.name.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    )
    .to_lowercase();
    let _ = state;
    format!(
        "<section class=\"release-section\" id=\"release-{}\" data-release-section data-name=\"{}\">\
         <div class=\"release-head\"><h2 class=\"release-title\">{}{}</h2>\
         <div class=\"release-meta\">{}<span class=\"release-author\">{}</span><span class=\"release-meta-item\">{}</span>{}{}</div></div>\
         {}<div class=\"release-changes\"><h3>What's changed</h3>{}<div class=\"release-actions\">{}</div></div></section>",
        release.id,
        escape(&search_text),
        title_html,
        release_badges_html(release, repo.immutable_releases),
        avatar_name_html(author, "gh-avatar-sm"),
        escape(author),
        time_label,
        commit_html,
        tag_html,
        assets_html,
        body_html,
        changelog_html
    )
}

fn releases_sidebar_html(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    releases: &[ReleaseRecord],
    selected_id: Option<i64>,
) -> String {
    let page_url = releases_page_url(org, repo);
    let mut items = String::new();
    for release in releases {
        let title = release_display_title(release);
        let active = if selected_id == Some(release.id) {
            " active"
        } else {
            ""
        };
        let href = if selected_id == Some(release.id) {
            crate::releases::release_html_path(&org.name, &repo.name, &release.tag_name)
        } else {
            format!("{}#release-{}", page_url, release.id)
        };
        let badge = if release.latest {
            "<span class=\"badge release-badge-latest\">Latest</span>"
        } else if release.draft {
            "<span class=\"badge badge-warning\">Draft</span>"
        } else if release.prerelease {
            "<span class=\"badge\">Pre-release</span>"
        } else {
            ""
        };
        let tag_html = if release_title_equals_tag(release) {
            String::new()
        } else {
            format!(
                "<span class=\"release-toc-tag\"><code>{}</code></span>",
                escape(&release.tag_name)
            )
        };
        items.push_str(&format!(
            "<li class=\"release-toc-item{}\" data-release-toc data-name=\"{}\"><a href=\"{}\">{}<span class=\"release-toc-title\">{}</span>{}</a></li>",
            active,
            escape(&format!("{} {}", release.tag_name, title).to_lowercase()),
            escape(&href),
            tag_html,
            escape(&title),
            badge
        ));
    }
    if items.is_empty() {
        items.push_str("<li class=\"release-toc-empty\">No releases yet.</li>");
    }
    let storage_html = if policy_allows(state, identity, org, Some(repo), Action::RepoManage, None)
        .unwrap_or(false)
        || policy_allows(state, identity, org, None, Action::OrgManage, None).unwrap_or(false)
    {
        state.assets.usage().map_or_else(String::new, |usage| {
            let percent = usage.used_percent();
            format!(
                "<section class=\"sidebar-card release-storage-card\"><h2>Storage</h2>\
                 <div class=\"storage-summary\"><strong>{}</strong> used of {}</div>\
                 <div class=\"storage-bar\" role=\"progressbar\" aria-valuemin=\"0\" aria-valuemax=\"100\" aria-valuenow=\"{}\"><span style=\"width:{}%\"></span></div>\
                 <p class=\"storage-meta\">{}% used · {} available · release assets live beside SQLite on this PVC</p></section>",
                escape(&format_bytes(usage.used_bytes)),
                escape(&format_bytes(usage.total_bytes)),
                percent,
                percent,
                percent,
                escape(&format_bytes(usage.available_bytes))
            )
        })
    } else {
        String::new()
    };
    format!(
        "<section class=\"sidebar-card release-toc-card\">\
         <h2><a href=\"{}\">Releases</a> <span class=\"counter\">{}</span></h2>\
         <input type=\"search\" class=\"form-control release-filter-input\" data-release-filter placeholder=\"Find a release...\" aria-label=\"Find a release\">\
         <ul class=\"release-toc-list\">{}</ul>\
         <div class=\"release-filter-empty\" style=\"display:none\">No releases match this filter.</div>\
         </section>{}",
        escape(&page_url),
        releases.len(),
        items,
        storage_html
    )
}

pub async fn commit_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name, commit_id)): Path<(String, String, String)>,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let Some(org) = state.store.find_org(&org_name).ok().flatten() else {
        return not_found_response(&state, &identity);
    };
    let Some(repo) = state.store.find_repo(&org.name, &repo_name).ok().flatten() else {
        return not_found_response(&state, &identity);
    };
    let target = RevisionTarget::Other(commit_id.clone());
    if let Err(error) = authorize_read(&state, &identity, &org, &repo, &target).await {
        return render_access_error(&state, error, &identity);
    }
    let visible_refs = visible_refs_for(&state, &identity, &org, &repo)
        .await
        .unwrap_or_default();
    let commit = match state
        .backend
        .list_commits(&repo.storage_key, &commit_id, 1, None, None)
        .await
    {
        Ok(view) => view
            .commits
            .into_iter()
            .find(|commit| commit.id == commit_id),
        Err(error) => {
            return html_response(
                StatusCode::BAD_GATEWAY,
                &page(
                    &state,
                    "Backend error",
                    Some(&identity),
                    &format!("<p>{}</p>", escape(&error.to_string())),
                ),
            );
        }
    };
    let Some(commit) = commit else {
        return not_found_response(&state, &identity);
    };
    let diff = match state
        .backend
        .diff_commit(&repo.storage_key, &commit_id)
        .await
    {
        Ok(diff) => diff,
        Err(error) => {
            return html_response(
                StatusCode::BAD_GATEWAY,
                &page(
                    &state,
                    "Backend error",
                    Some(&identity),
                    &format!("<p>{}</p>", escape(&error.to_string())),
                ),
            );
        }
    };
    let mut files_html = String::new();
    for change in &diff.changes {
        let old_path = if change.old_path.is_empty() {
            change.path.as_str()
        } else {
            change.old_path.as_str()
        };
        let status = if change.old_object_id.is_none() && change.new_object_id.is_some() {
            "added"
        } else if change.old_object_id.is_some() && change.new_object_id.is_none() {
            "deleted"
        } else if old_path != change.path {
            "renamed"
        } else if change.old_mode != change.new_mode {
            "mode changed"
        } else {
            "modified"
        };
        let old_text = if change.old_object_id.is_some() {
            match load_diff_blob(
                &state,
                &repo,
                commit.parent_ids.first().map(String::as_str),
                old_path,
            )
            .await
            {
                DiffBlob::Text(text) => Some(text),
                DiffBlob::Binary => None,
                DiffBlob::Missing => Some(String::new()),
            }
        } else {
            Some(String::new())
        };
        let new_text = if change.new_object_id.is_some() {
            match load_diff_blob(&state, &repo, Some(&commit_id), &change.path).await {
                DiffBlob::Text(text) => Some(text),
                DiffBlob::Binary => None,
                DiffBlob::Missing => Some(String::new()),
            }
        } else {
            Some(String::new())
        };
        let body = match (old_text, new_text) {
            (Some(old), Some(new)) => render_diff(&old, &new),
            _ => "<div class=\"diff-empty\">Binary file changed.</div>".to_string(),
        };
        let renamed_from = if old_path != change.path {
            format!(
                " <span class=\"diff-old-path\">from {}</span>",
                escape(old_path)
            )
        } else {
            String::new()
        };
        files_html.push_str(&format!(
            "<section class=\"diff-file\">\
             <div class=\"diff-file-header\"><span class=\"diff-status diff-status-{}\">{}</span><strong>{}</strong>{}</div>\
             <div class=\"diff-body\">{}</div>\
             </section>",
            status.replace(' ', "-"),
            escape(status),
            escape(&change.path),
            renamed_from,
            body
        ));
    }
    if files_html.is_empty() {
        files_html =
            "<div class=\"empty-state\">This commit has no changed files.</div>".to_string();
    }
    let author = commit.author.name.trim();
    let message = if !commit.body.trim().is_empty() && commit.body.trim() != commit.summary.trim() {
        format!(
            "<pre class=\"commit-message\">{}</pre>",
            escape(commit.body.trim())
        )
    } else {
        String::new()
    };
    let commit_url = format!(
        "/r/{}/{}/commits?ref={}",
        escape_url(&org.name),
        escape_url(&repo.name),
        escape_url(&commit.id)
    );
    let main = format!(
        "<section class=\"commit-head\">\
         <h1 class=\"commit-title\">{}</h1>\
         <div class=\"commit-meta\">{}<span><strong>{}</strong> committed {}</span><span><code>{}</code></span></div>\
         {}</section>\
         <div class=\"commits-toolbar\"><strong>{} changed {}</strong><a href=\"{}\">Commits for this revision</a></div>\
         {}",
        escape(&commit.summary),
        avatar_name_html(author, "gh-avatar-sm"),
        escape(author),
        relative_time_html(commit.author.timestamp),
        escape(&commit.id),
        message,
        diff.changes.len(),
        if diff.changes.len() == 1 {
            "file"
        } else {
            "files"
        },
        escape(&commit_url),
        files_html
    );
    let sidebar = repo_sidebar_html(
        &state,
        &identity,
        &org,
        &repo,
        &target,
        &visible_refs,
        std::slice::from_ref(&commit),
    )
    .await;
    let body = format!(
        "{}<div class=\"repo-layout\"><div class=\"repo-main\">{}</div><aside class=\"repo-sidebar\">{}</aside></div>",
        repo_header_html(
            &state,
            &identity,
            &org,
            &repo,
            &target,
            &visible_refs,
            "commits",
            ""
        ),
        main,
        sidebar
    );
    html_response(
        StatusCode::OK,
        &document_page(
            &state,
            &format!("{} · {}/{}", commit.summary, org.name, repo.name),
            &identity,
            Some(PageContext::Repo {
                org: &org.name,
                repo: &repo.name,
                suffix: Some("commit"),
            }),
            &body,
        ),
    )
}

enum DiffBlob {
    Text(String),
    Binary,
    Missing,
}

async fn load_diff_blob(
    state: &AppState,
    repo: &RepoRecord,
    revision: Option<&str>,
    path: &str,
) -> DiffBlob {
    let Some(revision) = revision else {
        return DiffBlob::Text(String::new());
    };
    let spec = format!("{revision}:{path}");
    match state.backend.get_blob(&repo.storage_key, &spec).await {
        Ok(blob) => {
            if blob.bytes.contains(&0) {
                return DiffBlob::Binary;
            }
            match String::from_utf8(blob.bytes) {
                Ok(text) => DiffBlob::Text(text),
                Err(_) => DiffBlob::Binary,
            }
        }
        Err(_) => DiffBlob::Missing,
    }
}

fn render_diff(old: &str, new: &str) -> String {
    let diff = similar::TextDiff::from_lines(old, new);
    let unified = diff.unified_diff();
    let mut output = String::new();
    for hunk in unified.iter_hunks() {
        output.push_str(&format!(
            "<div class=\"diff-hunk-header\">{}</div>",
            escape(&hunk.header().to_string())
        ));
        for change in hunk.iter_changes() {
            let (class, sign) = match change.tag() {
                similar::ChangeTag::Equal => ("diff-context", " "),
                similar::ChangeTag::Delete => ("diff-deletion", "-"),
                similar::ChangeTag::Insert => ("diff-addition", "+"),
            };
            let old_line = change
                .old_index()
                .map(|index| (index + 1).to_string())
                .unwrap_or_default();
            let new_line = change
                .new_index()
                .map(|index| (index + 1).to_string())
                .unwrap_or_default();
            let value = change.value().trim_end_matches('\n');
            output.push_str(&format!(
                "<div class=\"diff-line {class}\"><span class=\"diff-num\">{old_line}</span><span class=\"diff-num\">{new_line}</span><span class=\"diff-sign\">{sign}</span><code>{}</code></div>",
                escape(value)
            ));
        }
    }
    if output.is_empty() {
        output.push_str("<div class=\"diff-empty\">No textual changes.</div>");
    }
    output
}

pub async fn repo_settings_code_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
    Query(query): Query<SettingsCodeQuery>,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let (org, display_repo, config_repo) = if repo_name == CONFIG_REPO {
        let (org, repo) = match resolve_config_repo_page(&state, &identity, &org_name, &repo_name).await {
            Ok(value) => value,
            Err(response) => return response,
        };
        let config_repo = repo.clone();
        (org, repo, config_repo)
    } else {
        let Some(org) = state.store.find_org(&org_name).ok().flatten() else {
            return not_found_response(&state, &identity);
        };
        let Some(repo) = state.store.find_repo(&org.name, &repo_name).ok().flatten() else {
            return not_found_response(&state, &identity);
        };
        let config_repo = match state.gitops.ensure_org_config(&org, None).await {
            Ok(repo) => repo,
            Err(error) => {
                return internal_page_response(&state, &identity, &error.to_string());
            }
        };
        (org, repo, config_repo)
    };
    if let Err(error) = evaluate_access(
        &state,
        &identity,
        &org,
        Some(&display_repo),
        Action::ContentsRead,
        None,
    ) {
        let error = map_access_error(error, identity.anonymous);
        return render_access_error(&state, error, &identity);
    }
    let default_file = if display_repo.name == CONFIG_REPO {
        if org.name == config_files::ROOT_ORG {
            "config.toml".to_string()
        } else {
            "org.toml".to_string()
        }
    } else {
        config_files::repo_file_path(&display_repo.name)
    };
    let initial_file = query
        .file
        .as_deref()
        .map(str::trim)
        .filter(|file| !file.is_empty())
        .map(str::to_string)
        .unwrap_or(default_file);
    let target = RevisionTarget::Ref(display_repo.default_branch.clone());
    let visible_refs = visible_refs_for(&state, &identity, &org, &display_repo)
        .await
        .unwrap_or_default();
    let header = repo_header_html(
        &state,
        &identity,
        &org,
        &display_repo,
        &target,
        &visible_refs,
        "code",
        "",
    );
    let sidebar = repo_settings_sidebar_html(&org, &display_repo, "code");
    let main = format!(
        "<div id=\"grit-config-app\" data-org=\"{}\" data-repo=\"{}\" data-initial-file=\"{}\"></div>\
         <script type=\"module\" src=\"/ui/app.js\"></script>",
        escape(&org.name),
        escape(&config_repo.name),
        escape(&initial_file)
    );
    let body = format!("{}{}", header, settings_layout_html(&sidebar, &main));
    html_response(
        StatusCode::OK,
        &document_page(
            &state,
            &format!("{}/{} — Settings", org.name, display_repo.name),
            &identity,
            Some(PageContext::Repo {
                org: &org.name,
                repo: &display_repo.name,
                suffix: Some("Settings"),
            }),
            &body,
        ),
    )
}

async fn resolve_config_repo_page(
    state: &AppState,
    identity: &Identity,
    org_name: &str,
    repo_name: &str,
) -> Result<(OrgRecord, RepoRecord), Response> {
    if repo_name != CONFIG_REPO {
        return Err(not_found_response(state, identity));
    }
    let org = match state.store.find_org(org_name).ok().flatten() {
        Some(org) => org,
        None if org_name == config_files::ROOT_ORG => {
            let org = match state.gitops.ensure_root_org().await {
                Ok(org) => org,
                Err(error) => {
                    return Err(internal_page_response(state, identity, &error.to_string()));
                }
            };
            let names = state
                .store
                .list_orgs()
                .unwrap_or_default()
                .into_iter()
                .filter(|org| org.name != config_files::ROOT_ORG)
                .map(|org| org.name)
                .collect::<std::collections::BTreeSet<_>>();
            if let Err(error) = state.gitops.ensure_root_config(&names).await {
                return Err(internal_page_response(state, identity, &error.to_string()));
            }
            org
        }
        None => return Err(not_found_response(state, identity)),
    };
    let repo = match state.store.find_repo(&org.name, CONFIG_REPO).ok().flatten() {
        Some(repo) => repo,
        None if org.name == config_files::ROOT_ORG => {
            let names = state
                .store
                .list_orgs()
                .unwrap_or_default()
                .into_iter()
                .filter(|org| org.name != config_files::ROOT_ORG)
                .map(|org| org.name)
                .collect::<std::collections::BTreeSet<_>>();
            match state.gitops.ensure_root_config(&names).await {
                Ok(repo) => repo,
                Err(error) => {
                    return Err(internal_page_response(state, identity, &error.to_string()));
                }
            }
        }
        None => match state.gitops.ensure_org_config(&org, None).await {
            Ok(repo) => repo,
            Err(error) => {
                return Err(internal_page_response(state, identity, &error.to_string()));
            }
        },
    };
    Ok((org, repo))
}

fn internal_page_response(state: &AppState, identity: &Identity, message: &str) -> Response {
    html_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        &page(
            state,
            "Server error",
            Some(identity),
            &format!("<p>{}</p>", escape(message)),
        ),
    )
}

fn sign_in_required_page(state: &AppState, message: &str) -> Response {
    html_response(
        StatusCode::UNAUTHORIZED,
        &page(
            state,
            "Unauthorized",
            None,
            &format!(
                "<h1>Sign in required</h1><p>{}</p><p><a class=\"btn btn-sm\" href=\"/login\">Sign in</a></p>",
                escape(message)
            ),
        ),
    )
}

fn access_denied_page(
    state: &AppState,
    identity: &Identity,
    status: StatusCode,
    message: &str,
) -> Response {
    html_response(
        status,
        &page(
            state,
            "Access denied",
            Some(identity),
            &format!("<h1>Access denied</h1><p>{}</p>", escape(message)),
        ),
    )
}

fn parse_form_pairs(body: &[u8]) -> Vec<(String, String)> {
    url::form_urlencoded::parse(body)
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

fn form_value(pairs: &[(String, String)], key: &str) -> Option<String> {
    pairs
        .iter()
        .rev()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.clone())
}

fn form_value_alias(pairs: &[(String, String)], keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| form_value(pairs, key))
}

fn form_bool(pairs: &[(String, String)], key: &str) -> bool {
    pairs
        .iter()
        .rev()
        .find(|(name, _)| name == key)
        .is_some_and(|(_, value)| matches!(value.as_str(), "true" | "on" | "1" | "yes"))
}

fn form_bool_alias(pairs: &[(String, String)], keys: &[&str]) -> bool {
    keys.iter()
        .find(|key| pairs.iter().any(|(name, _)| name == *key))
        .is_some_and(|key| form_bool(pairs, key))
}

fn form_values(pairs: &[(String, String)], key: &str) -> Vec<String> {
    pairs
        .iter()
        .filter(|(name, _)| name == key)
        .map(|(_, value)| value.clone())
        .collect()
}

fn form_values_alias(pairs: &[(String, String)], keys: &[&str]) -> Vec<String> {
    for key in keys {
        let values = form_values(pairs, key);
        if !values.is_empty() {
            return values;
        }
    }
    Vec::new()
}

fn visibility_options_html(selected: &str) -> String {
    [
        ("public", "Public"),
        ("internal", "Internal"),
        ("private", "Private"),
    ]
    .into_iter()
    .map(|(value, label)| {
        let selected_attr = if selected == value { " selected" } else { "" };
        format!("<option value=\"{value}\"{selected_attr}>{label}</option>")
    })
    .collect()
}

fn visibility_descriptions_html() -> &'static str {
    r#"<div class="visibility-descriptions">
<div class="visibility-row"><strong>Public</strong><span>Anyone, including anonymous visitors, can read this repository.</span></div>
<div class="visibility-row"><strong>Internal</strong><span>Any signed-in user can read this repository.</span></div>
<div class="visibility-row"><strong>Private</strong><span>Only people and groups with explicit access can read this repository.</span></div>
</div>"#
}

#[derive(Deserialize, Default)]
pub struct NewRepoQuery {
    #[serde(default)]
    org: Option<String>,
    #[serde(default)]
    show_hidden: Option<bool>,
    #[serde(default, alias = "show-hidden")]
    show_hidden_dash: Option<bool>,
}

#[derive(Clone, Default)]
struct NewRepoFormValues {
    owner: String,
    name: String,
    description: String,
    visibility: String,
    default_branch: String,
    template_repo: String,
    template_config: String,
    template_content: bool,
    show_hidden: bool,
}

fn readable_template_repos(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    show_hidden: bool,
) -> Vec<RepoRecord> {
    let hide_underscores = state.gitops.hide_underscore_repos().unwrap_or(true);
    let mut repos = state.store.list_repos(org.id).unwrap_or_default();
    repos.retain(|repo| {
        if repo.hidden && hide_underscores && !show_hidden {
            return false;
        }
        evaluate_access(state, identity, org, Some(repo), Action::ContentsRead, None).is_ok()
    });
    repos
}

pub async fn new_repo_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<NewRepoQuery>,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    if identity.anonymous {
        return sign_in_required_page(&state, "Sign in with OIDC to create a repository.");
    }
    let orgs = match repo_creatable_orgs(&state, &identity) {
        Ok(orgs) => orgs,
        Err(error) => {
            return internal_page_response(&state, &identity, &error.message);
        }
    };
    if orgs.is_empty() {
        return access_denied_page(
            &state,
            &identity,
            StatusCode::FORBIDDEN,
            "You need `repo:create` on at least one organisation to create a repository.",
        );
    }
    let owner = query
        .org
        .filter(|name| orgs.iter().any(|org| &org.name == name))
        .unwrap_or_else(|| orgs[0].name.clone());
    let show_hidden = query
        .show_hidden
        .or(query.show_hidden_dash)
        .unwrap_or(false);
    let values = NewRepoFormValues {
        owner,
        name: String::new(),
        description: String::new(),
        visibility: "private".to_string(),
        default_branch: "main".to_string(),
        template_repo: String::new(),
        template_config: "copy".to_string(),
        template_content: false,
        show_hidden,
    };
    render_new_repo_page(&state, &identity, &orgs, &values, None)
}

fn render_new_repo_page(
    state: &AppState,
    identity: &Identity,
    orgs: &[OrgRecord],
    values: &NewRepoFormValues,
    error: Option<(StatusCode, String)>,
) -> Response {
    let status = error
        .as_ref()
        .map(|(status, _)| *status)
        .unwrap_or(StatusCode::OK);
    let error_html = error
        .as_ref()
        .map(|(_, message)| {
            format!(
                "<div class=\"form-error\" role=\"alert\">{}</div>",
                escape(message)
            )
        })
        .unwrap_or_default();
    let mut owner_options = String::new();
    for org in orgs {
        let selected = if org.name == values.owner {
            " selected"
        } else {
            ""
        };
        owner_options.push_str(&format!(
            "<option value=\"{}\"{}>{}</option>",
            escape(&org.name),
            selected,
            escape(&org.name)
        ));
    }
    let description_count = values.description.chars().count();
    let template_repos = orgs
        .iter()
        .find(|org| org.name == values.owner)
        .map(|org| readable_template_repos(state, identity, org, values.show_hidden))
        .unwrap_or_default();
    let mut template_options = String::from("<option value=\"\">None</option>");
    for repo in &template_repos {
        let selected = if repo.name == values.template_repo {
            " selected"
        } else {
            ""
        };
        template_options.push_str(&format!(
            "<option value=\"{}\"{}>{}</option>",
            escape(&repo.name),
            selected,
            escape(&repo.name)
        ));
    }
    let mut template_config_options = String::new();
    for (value, label) in [
        ("copy", "Copy configuration snapshot"),
        ("sync", "Sync configuration live"),
        ("none", "Do not copy configuration"),
    ] {
        let selected = if values.template_config == value {
            " selected"
        } else {
            ""
        };
        template_config_options.push_str(&format!(
            "<option value=\"{value}\"{selected}>{label}</option>"
        ));
    }
    let template_content_checked = if values.template_content {
        " checked"
    } else {
        ""
    };
    let hidden_template_link = if values.show_hidden {
        format!(
            "<a class=\"btn btn-sm\" href=\"/new?org={}\">Hide hidden templates</a>",
            escape_url(&values.owner)
        )
    } else {
        format!(
            "<a class=\"btn btn-sm\" href=\"/new?org={}&show_hidden=true\">Show hidden templates</a>",
            escape_url(&values.owner)
        )
    };
    let hidden_show_input = if values.show_hidden {
        "<input type=\"hidden\" name=\"show_hidden\" value=\"true\">"
    } else {
        ""
    };
    let body = format!(
        r#"<div class="creation-page">
<h1>Create a new repository</h1>
<form class="creation-form" method="post" action="/new">
{error_html}
{hidden_show_input}
<section class="creation-card">
<h2><span class="step-number">1</span> General</h2>
<div class="form-field">
<label class="field-label" for="new-repo-owner">Owner <span class="required">*</span></label>
<select class="form-control" id="new-repo-owner" name="org" required>{owner_options}</select>
<span class="field-hint">Choose an organisation where you have <code>repo:create</code>.</span>
</div>
<div class="form-field">
<label class="field-label" for="new-repo-name">Repository name <span class="required">*</span></label>
<input class="form-control" id="new-repo-name" name="name" type="text" maxlength="100" required value="{name}">
<span class="field-hint">Use ASCII letters, digits, <code>.</code>, <code>_</code> and <code>-</code>.</span>
</div>
<div class="form-field">
<label class="field-label" for="new-repo-description">Description</label>
<textarea class="form-control" id="new-repo-description" name="description" maxlength="{max_desc}" data-char-input="description">{description}</textarea>
<div class="char-counter" data-char-counter="description">{description_count} / {max_desc} characters</div>
</div>
</section>
<section class="creation-card">
<h2><span class="step-number">2</span> Configuration</h2>
<div class="form-field">
<label class="field-label" for="new-repo-visibility">Visibility <span class="required">*</span></label>
<select class="form-control" id="new-repo-visibility" name="visibility" required>{visibility_options}</select>
{visibility_descriptions}
</div>
<div class="form-field">
<label class="field-label" for="new-repo-branch">Default branch <span class="required">*</span></label>
<input class="form-control" id="new-repo-branch" name="default_branch" type="text" value="{branch}" placeholder="main" required>
<span class="field-hint">Defaults to <code>main</code> and is stored as <code>refs/heads/main</code>.</span>
</div>
<div class="form-field">
<label class="field-label" for="new-repo-template">Template repository</label>
<select class="form-control" id="new-repo-template" name="template_repo">{template_options}</select>
<div class="field-hint">Templates are ordinary repositories in the selected organisation. {hidden_template_link}</div>
</div>
<div class="form-field">
<label class="field-label" for="new-repo-template-config">Template configuration</label>
<select class="form-control" id="new-repo-template-config" name="template_config">{template_config_options}</select>
<span class="field-hint">Copy takes a snapshot of the template configuration; sync follows it live with <code>config_from</code>. When copying or syncing configuration, the template supplies visibility, default branch and description.</span>
</div>
<label class="checkbox-field"><input type="checkbox" id="new-repo-template-content" name="template_content" value="true"{template_content_checked}><span>Copy template content into the initial commit</span></label>
</section>
<div class="form-actions"><button type="submit" class="btn btn-primary">Create repository</button></div>
</form>
</div>"#,
        error_html = error_html,
        owner_options = owner_options,
        name = escape(&values.name),
        max_desc = MAX_REPO_DESCRIPTION_CHARS,
        description = escape(&values.description),
        description_count = description_count,
        visibility_options = visibility_options_html(&values.visibility),
        visibility_descriptions = visibility_descriptions_html(),
        branch = escape(&values.default_branch),
        template_options = template_options,
        hidden_template_link = hidden_template_link,
        template_config_options = template_config_options,
        template_content_checked = template_content_checked,
        hidden_show_input = hidden_show_input,
    );
    html_response(
        status,
        &document_page(state, "Create a new repository", identity, None, &body),
    )
}

pub async fn create_repo_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    if identity.anonymous {
        return sign_in_required_page(&state, "Sign in with OIDC to create a repository.");
    }
    let orgs = match repo_creatable_orgs(&state, &identity) {
        Ok(orgs) => orgs,
        Err(error) => return internal_page_response(&state, &identity, &error.message),
    };
    let pairs = parse_form_pairs(&body);
    let show_hidden = matches!(
        form_value(&pairs, "show_hidden").as_deref(),
        Some("true" | "on" | "1")
    );
    let values = NewRepoFormValues {
        owner: form_value(&pairs, "org")
            .or_else(|| form_value(&pairs, "owner"))
            .unwrap_or_default(),
        name: form_value(&pairs, "name").unwrap_or_default(),
        description: form_value(&pairs, "description").unwrap_or_default(),
        visibility: form_value(&pairs, "visibility").unwrap_or_else(|| "private".to_string()),
        default_branch: form_value(&pairs, "default_branch").unwrap_or_default(),
        template_repo: form_value(&pairs, "template_repo").unwrap_or_default(),
        template_config: form_value(&pairs, "template_config")
            .unwrap_or_else(|| "copy".to_string()),
        template_content: matches!(
            form_value(&pairs, "template_content").as_deref(),
            Some("true" | "on" | "1")
        ),
        show_hidden,
    };
    if orgs.is_empty() {
        return access_denied_page(
            &state,
            &identity,
            StatusCode::FORBIDDEN,
            "You need `repo:create` on at least one organisation to create a repository.",
        );
    }
    let org = match orgs.iter().find(|org| org.name == values.owner) {
        Some(org) => org.clone(),
        None => {
            let exists = state.store.find_org(&values.owner).ok().flatten().is_some();
            let (status, message) = if exists {
                (
                    StatusCode::FORBIDDEN,
                    format!(
                        "You do not have permission to create repositories in `{}`.",
                        values.owner
                    ),
                )
            } else {
                (
                    StatusCode::NOT_FOUND,
                    format!("Organisation `{}` not found.", values.owner),
                )
            };
            return render_new_repo_page(
                &state,
                &identity,
                &orgs,
                &values,
                Some((status, message)),
            );
        }
    };
    let template = if values.template_repo.is_empty() {
        None
    } else {
        match TemplateConfigMode::parse(&values.template_config) {
            Ok(config) => Some(CreateRepoTemplate {
                repo: values.template_repo.clone(),
                config,
                content: values.template_content,
            }),
            Err(error) => {
                return render_new_repo_page(
                    &state,
                    &identity,
                    &orgs,
                    &values,
                    Some((StatusCode::BAD_REQUEST, error)),
                );
            }
        }
    };
    let template_supplies_config = template
        .as_ref()
        .is_some_and(|template| template.config != TemplateConfigMode::None);
    let visibility = if template_supplies_config {
        VisibilityPreset::Private
    } else {
        match values.visibility.parse::<VisibilityPreset>() {
            Ok(visibility) => visibility,
            Err(error) => {
                return render_new_repo_page(
                    &state,
                    &identity,
                    &orgs,
                    &values,
                    Some((StatusCode::BAD_REQUEST, error)),
                );
            }
        }
    };
    let options = CreateRepoOptions {
        name: values.name.clone(),
        description: if template_supplies_config {
            None
        } else {
            Some(values.description.clone())
        },
        visibility: if template_supplies_config {
            None
        } else {
            Some(visibility)
        },
        default_branch: if template_supplies_config {
            None
        } else {
            Some(values.default_branch.clone())
        },
        template,
    };
    match create_repo_for_org(&state, &identity, &org, options, &headers).await {
        Ok(repo) => {
            let location = format!("/r/{}/{}", escape_url(&org.name), escape_url(&repo.name));
            redirect_response(&location, None)
        }
        Err(error) => {
            let status = error.status;
            render_new_repo_page(
                &state,
                &identity,
                &orgs,
                &values,
                Some((status, error.message)),
            )
        }
    }
}

#[derive(Clone, Default)]
struct NewOrgFormValues {
    name: String,
    description: String,
    visibility: String,
    default_branch: String,
}

pub async fn new_org_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    if identity.anonymous {
        return sign_in_required_page(&state, "Sign in with OIDC to create an organisation.");
    }
    match identity_manages_any_org(&state, &identity) {
        Ok(true) => {}
        Ok(false) => {
            return access_denied_page(
                &state,
                &identity,
                StatusCode::FORBIDDEN,
                "You need `org:manage` on at least one organisation to create an organisation.",
            );
        }
        Err(error) => return internal_page_response(&state, &identity, &error.message),
    }
    let values = NewOrgFormValues {
        name: String::new(),
        description: String::new(),
        visibility: "internal".to_string(),
        default_branch: "main".to_string(),
    };
    render_new_org_page(&state, &identity, &values, None)
}

fn render_new_org_page(
    state: &AppState,
    identity: &Identity,
    values: &NewOrgFormValues,
    error: Option<(StatusCode, String)>,
) -> Response {
    let status = error
        .as_ref()
        .map(|(status, _)| *status)
        .unwrap_or(StatusCode::OK);
    let error_html = error
        .as_ref()
        .map(|(_, message)| {
            format!(
                "<div class=\"form-error\" role=\"alert\">{}</div>",
                escape(message)
            )
        })
        .unwrap_or_default();
    let body = format!(
        r#"<div class="creation-page">
<h1>Create a new organization</h1>
<form class="creation-form" method="post" action="/new/org">
{error_html}
<section class="creation-card">
<h2><span class="step-number">1</span> General</h2>
<div class="form-field">
<label class="field-label" for="new-org-name">Organization name <span class="required">*</span></label>
<input class="form-control" id="new-org-name" name="name" type="text" maxlength="100" required value="{name}">
<span class="field-hint">Use ASCII letters, digits, <code>.</code>, <code>_</code> and <code>-</code>. <code>_root</code> is reserved.</span>
</div>
<div class="form-field">
<label class="field-label" for="new-org-description">Description</label>
<textarea class="form-control" id="new-org-description" name="description">{description}</textarea>
</div>
</section>
<section class="creation-card">
<h2><span class="step-number">2</span> Configuration</h2>
<div class="form-field">
<label class="field-label" for="new-org-visibility">Default repository visibility <span class="required">*</span></label>
<select class="form-control" id="new-org-visibility" name="visibility" required>{visibility_options}</select>
{visibility_descriptions}
</div>
<div class="form-field">
<label class="field-label" for="new-org-branch">Default repository branch <span class="required">*</span></label>
<input class="form-control" id="new-org-branch" name="default_branch" type="text" value="{branch}" placeholder="main" required>
<span class="field-hint">Defaults to <code>main</code> and is stored as <code>refs/heads/main</code>.</span>
</div>
</section>
<div class="form-actions"><button type="submit" class="btn btn-primary">Create organization</button></div>
</form>
</div>"#,
        error_html = error_html,
        name = escape(&values.name),
        description = escape(&values.description),
        visibility_options = visibility_options_html(&values.visibility),
        visibility_descriptions = visibility_descriptions_html(),
        branch = escape(&values.default_branch),
    );
    html_response(
        status,
        &document_page(state, "Create a new organization", identity, None, &body),
    )
}

pub async fn create_org_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    if identity.anonymous {
        return sign_in_required_page(&state, "Sign in with OIDC to create an organisation.");
    }
    if let Err(error) = require_any_org_manage(&state, &identity) {
        return access_denied_page(&state, &identity, error.status, &error.message);
    }
    let pairs = parse_form_pairs(&body);
    let values = NewOrgFormValues {
        name: form_value(&pairs, "name").unwrap_or_default(),
        description: form_value(&pairs, "description").unwrap_or_default(),
        visibility: form_value(&pairs, "visibility").unwrap_or_else(|| "internal".to_string()),
        default_branch: form_value(&pairs, "default_branch").unwrap_or_else(|| "main".to_string()),
    };
    if let Err(error) = require_mutations_enabled(&state, &headers) {
        return render_new_org_page(
            &state,
            &identity,
            &values,
            Some((error.status, error.message)),
        );
    }
    let visibility = match values.visibility.parse::<VisibilityPreset>() {
        Ok(visibility) => visibility,
        Err(error) => {
            return render_new_org_page(
                &state,
                &identity,
                &values,
                Some((StatusCode::BAD_REQUEST, error)),
            );
        }
    };
    match state
        .gitops
        .create_org(
            &values.name,
            &values.description,
            visibility,
            &values.default_branch,
            &identity.subject,
            &identity.commit_identity(),
        )
        .await
    {
        Ok(org) => {
            let location = format!("/r/{}/{}/settings", escape_url(&org.name), CONFIG_REPO);
            redirect_response(&location, None)
        }
        Err(error) => {
            let error = crate::server::ApiError::from(error);
            let status = error.status;
            render_new_org_page(&state, &identity, &values, Some((status, error.message)))
        }
    }
}

#[derive(Clone, Default)]
struct BindingActionValues {
    action: String,
    ref_pattern: String,
}

#[derive(Clone, Default)]
struct BindingGroupValues {
    subject: String,
    actions: Vec<BindingActionValues>,
}

#[derive(Clone)]
enum SettingsFormValues {
    Org {
        description: String,
        visibility: String,
        default_branch: String,
        immutable_releases: bool,
        bindings: Vec<BindingGroupValues>,
        base_commit: String,
    },
    Root {
        site_title: String,
        site_subtitle: String,
        site_description: String,
        allow_mutations: bool,
        hide_underscore_repos: bool,
        hide_unauthorized_pages: bool,
        base_commit: String,
    },
}

fn push_binding_action(
    groups: &mut Vec<BindingGroupValues>,
    subject: String,
    action: String,
    ref_pattern: String,
) {
    let group_index = match groups.iter().position(|group| group.subject == subject) {
        Some(index) => index,
        None => {
            groups.push(BindingGroupValues {
                subject,
                actions: Vec::new(),
            });
            groups.len() - 1
        }
    };
    groups[group_index].actions.push(BindingActionValues {
        action,
        ref_pattern,
    });
}

fn group_binding_rows(
    bindings: impl IntoIterator<Item = (String, String, String)>,
) -> Vec<BindingGroupValues> {
    let mut groups = Vec::new();
    for (subject, action, ref_pattern) in bindings {
        push_binding_action(&mut groups, subject, action, ref_pattern);
    }
    groups
}

async fn load_settings_values(
    state: &AppState,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<SettingsFormValues, String> {
    let (head, files) = state
        .gitops
        .load_files(repo)
        .await
        .map_err(|error| error.to_string())?;
    let head = head.unwrap_or_default();
    if org.name == config_files::ROOT_ORG {
        let bundle = config_files::validate_root_files(&files)?;
        Ok(SettingsFormValues::Root {
            site_title: bundle.config.site.title,
            site_subtitle: bundle.config.site.subtitle,
            site_description: bundle.config.site.description,
            allow_mutations: bundle.config.gitops.allow_mutations,
            hide_underscore_repos: bundle.config.display.hide_underscore_repos,
            hide_unauthorized_pages: bundle.config.display.hide_unauthorized_pages,
            base_commit: head,
        })
    } else {
        let org_file = config_files::parse_org_file(
            files
                .get(ORG_FILE)
                .ok_or_else(|| format!("{ORG_FILE} is required"))?,
        )?;
        let defaults = config_files::parse_repo_defaults(
            files
                .get(DEFAULTS_FILE)
                .ok_or_else(|| format!("{DEFAULTS_FILE} is required"))?,
        )?;
        let bindings = group_binding_rows(org_file.bindings.into_iter().map(|binding| {
            (
                binding.subject,
                binding.action,
                binding.ref_pattern.unwrap_or_default(),
            )
        }));
        let default_branch = defaults
            .repo
            .default_branch
            .unwrap_or_else(|| "main".to_string());
        let default_branch = default_branch
            .strip_prefix("refs/heads/")
            .unwrap_or(&default_branch)
            .to_string();
        Ok(SettingsFormValues::Org {
            description: org_file.org.description,
            visibility: defaults
                .repo
                .visibility
                .unwrap_or_else(|| "internal".to_string()),
            default_branch,
            immutable_releases: defaults.repo.immutable_releases.unwrap_or(false),
            bindings,
            base_commit: head,
        })
    }
}

fn binding_profile_summaries(
    state: &AppState,
    bindings: &[BindingGroupValues],
) -> BTreeMap<String, ProfileSummary> {
    let mut profiles = BTreeMap::new();
    for group in bindings {
        let subject = group.subject.trim();
        if subject.is_empty() || profiles.contains_key(subject) {
            continue;
        }
        let Ok(SubjectRef::User(id)) = SubjectRef::from_str(subject) else {
            continue;
        };
        if let Ok(Some(profile)) = state.store.find_profile_summary_by_subject(&id) {
            profiles.insert(subject.to_string(), profile);
        }
    }
    profiles
}

fn repo_settings_code_url(org: &OrgRecord, repo: &RepoRecord) -> String {
    let base = format!(
        "/r/{}/{}/settings/code",
        escape_url(&org.name),
        escape_url(&repo.name)
    );
    let file = if repo.name == CONFIG_REPO {
        if org.name == config_files::ROOT_ORG {
            "config.toml".to_string()
        } else {
            "org.toml".to_string()
        }
    } else {
        config_files::repo_file_path(&repo.name)
    };
    format!("{}?file={}", base, escape_url(&file))
}

fn repo_settings_sidebar_html(org: &OrgRecord, repo: &RepoRecord, active: &str) -> String {
    let base = format!(
        "/r/{}/{}",
        escape_url(&org.name),
        escape_url(&repo.name)
    );
    let settings_class = if active == "settings" { "active" } else { "" };
    let rules_class = if active == "rules" { "active" } else { "" };
    let code_class = if active == "code" { "active" } else { "" };
    let general_label = if repo.name == CONFIG_REPO {
        if org.name == config_files::ROOT_ORG {
            "Instance settings"
        } else {
            "Organisation settings"
        }
    } else {
        "General"
    };
    format!(
        "<aside class=\"settings-sidebar\">\
         <nav class=\"settings-nav\" aria-label=\"Repository settings\">\
         <a class=\"{settings_class}\" href=\"{base}/settings\">{} {general_label}</a>\
         <a class=\"{rules_class}\" href=\"{base}/settings/rules\">{} Rules <span class=\"counter\">{}</span></a>\
         <a class=\"{code_class}\" href=\"{code_url}\">{} Edit as code</a>\
         </nav></aside>",
        icon("settings"),
        icon("lock"),
        repo.rules.len(),
        icon("edit"),
        code_url = escape(&repo_settings_code_url(org, repo)),
    )
}

fn settings_layout_html(sidebar: &str, main: &str) -> String {
    format!(
        "<div class=\"settings-layout\">{sidebar}<section class=\"settings-main\">{main}</section></div>"
    )
}

async fn render_config_settings_page(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    overrides: Option<SettingsFormValues>,
    error: Option<(StatusCode, String)>,
) -> Response {
    if let Err(error) =
        evaluate_access(state, identity, org, Some(repo), Action::ContentsRead, None)
    {
        let error = map_access_error(error, identity.anonymous);
        return render_access_error(state, error, identity);
    }
    let values = match overrides {
        Some(values) => values,
        None => match load_settings_values(state, org, repo).await {
            Ok(values) => values,
            Err(message) => return internal_page_response(state, identity, &message),
        },
    };
    let can_edit = config_settings_editable(state, identity, org).unwrap_or(false);
    let target = RevisionTarget::Ref(repo.default_branch.clone());
    let visible_refs = visible_refs_for(state, identity, org, repo)
        .await
        .unwrap_or_default();
    let header = repo_header_html(
        state,
        identity,
        org,
        repo,
        &target,
        &visible_refs,
        "settings",
        "",
    );
    let is_root = org.name == config_files::ROOT_ORG;
    let heading = if is_root {
        "Instance settings"
    } else {
        "Organisation settings"
    };
    let banner = if can_edit {
        String::new()
    } else if is_root {
        "<div class=\"flash settings-banner\" role=\"status\">Read-only: you need <code>org:manage</code> on at least one organisation to change instance settings.</div>".to_string()
    } else {
        "<div class=\"flash settings-banner\" role=\"status\">Read-only: you need <code>org:manage</code> on this organisation to change its settings.</div>".to_string()
    };
    let error_html = error
        .as_ref()
        .map(|(_, message)| {
            format!(
                "<div class=\"form-error\" role=\"alert\">{}</div>",
                escape(message)
            )
        })
        .unwrap_or_default();
    let binding_profiles = match &values {
        SettingsFormValues::Org { bindings, .. } => binding_profile_summaries(state, bindings),
        SettingsFormValues::Root { .. } => BTreeMap::new(),
    };
    let form_html = match &values {
        SettingsFormValues::Org {
            description,
            visibility,
            default_branch,
            immutable_releases,
            bindings,
            base_commit,
        } => render_org_settings_form(
            org,
            description,
            visibility,
            default_branch,
            *immutable_releases,
            bindings,
            &binding_profiles,
            base_commit,
            can_edit,
        ),
        SettingsFormValues::Root {
            site_title,
            site_subtitle,
            site_description,
            allow_mutations,
            hide_underscore_repos,
            hide_unauthorized_pages,
            base_commit,
        } => render_root_settings_form(
            org,
            site_title,
            site_subtitle,
            site_description,
            *allow_mutations,
            *hide_underscore_repos,
            *hide_unauthorized_pages,
            base_commit,
            can_edit,
        ),
    };
    let sidebar = repo_settings_sidebar_html(org, repo, "settings");
    let main = format!(
        "<div class=\"config-settings\">{}<h1>{}</h1>{}{}</div>",
        banner,
        escape(heading),
        error_html,
        form_html
    );
    let body = format!("{}{}", header, settings_layout_html(&sidebar, &main));
    let status = error
        .as_ref()
        .map(|(status, _)| *status)
        .unwrap_or(StatusCode::OK);
    html_response(
        status,
        &document_page(
            state,
            &format!("{}/{} — Settings", org.name, repo.name),
            identity,
            Some(PageContext::Repo {
                org: &org.name,
                repo: &repo.name,
                suffix: None,
            }),
            &body,
        ),
    )
}

fn binding_action_human_label(action: &str) -> String {
    Action::from_str(action.trim())
        .map(|action| action.human_label().to_string())
        .unwrap_or_else(|_| action.to_string())
}

fn binding_action_options_html() -> String {
    Action::ALL
        .into_iter()
        .map(|action| {
            format!(
                r#"<option value="{value}" data-human-label="{human}" data-ref-scoped="{ref_scoped}">{value}</option>"#,
                value = action.as_str(),
                human = escape(action.human_label()),
                ref_scoped = if action.is_ref_scoped() { "true" } else { "false" },
            )
        })
        .collect()
}

struct BindingSubjectDisplay {
    primary: String,
    secondary: String,
    avatar_html: String,
}

fn binding_subject_display(
    subject: &str,
    profile: Option<&ProfileSummary>,
) -> BindingSubjectDisplay {
    let raw = subject.trim();
    let profile = match SubjectRef::from_str(raw) {
        Ok(SubjectRef::User(_)) => profile,
        _ => None,
    };
    let email = profile
        .and_then(|profile| profile.email.as_deref())
        .map(str::trim)
        .filter(|email| !email.is_empty());
    let display_name = profile
        .and_then(|profile| profile.display_name.as_deref())
        .map(str::trim)
        .filter(|name| !name.is_empty());
    let (primary, secondary) = if let Some(email) = email {
        let secondary = match display_name {
            Some(name) => format!("{name} · {raw}"),
            None => raw.to_string(),
        };
        (email.to_string(), secondary)
    } else {
        (raw.to_string(), display_name.unwrap_or("").to_string())
    };
    let avatar_html = match profile
        .and_then(|profile| profile.avatar_key.as_deref())
        .map(str::trim)
        .filter(|key| !key.is_empty())
    {
        Some(key) => format!(
            r#"<img class="gh-avatar gh-avatar-sm gh-avatar-img" src="/ui/avatar/{}" alt="">"#,
            escape_url(key)
        ),
        None => avatar_name_html(&primary, "gh-avatar-sm"),
    };
    BindingSubjectDisplay {
        primary,
        secondary,
        avatar_html,
    }
}

fn binding_group_html(
    index: &str,
    group: &BindingGroupValues,
    profiles: &BTreeMap<String, ProfileSummary>,
    disabled: &str,
) -> String {
    let remove_icon = icon("xmark");
    let subject_raw = group.subject.as_str();
    let subject_trimmed = subject_raw.trim();
    let (header, add_label) = if subject_trimmed.is_empty() {
        let header = format!(
            r#"<div class="binding-group-header">
<input class="form-control binding-subject-input" type="text" name="binding_group.{index}.subject" value="{subject}" placeholder="user:alice, group:devs, authenticated…" aria-label="Subject"{disabled}>
<button type="button" class="btn btn-sm binding-remove" data-remove-group aria-label="Remove subject"{disabled}>{remove_icon}</button>
</div>"#,
            index = escape(index),
            subject = escape(subject_raw),
            remove_icon = remove_icon,
        );
        (header, "subject".to_string())
    } else {
        let display = binding_subject_display(subject_raw, profiles.get(subject_trimmed));
        let secondary = if display.secondary.is_empty() {
            String::new()
        } else {
            format!(
                r#"<span class="binding-identity-secondary">{}</span>"#,
                escape(&display.secondary)
            )
        };
        let header = format!(
            r#"<div class="binding-group-header">
{avatar}
<div class="binding-identity">
<span class="binding-identity-primary">{primary}</span>
{secondary}</div>
<input type="hidden" name="binding_group.{index}.subject" value="{subject}">
<button type="button" class="btn btn-sm binding-remove" data-remove-group aria-label="Remove subject {primary_attr}"{disabled}>{remove_icon}</button>
</div>"#,
            avatar = display.avatar_html,
            primary = escape(&display.primary),
            primary_attr = escape(&display.primary),
            secondary = secondary,
            index = escape(index),
            subject = escape(subject_raw),
            disabled = disabled,
            remove_icon = remove_icon,
        );
        (header, display.primary)
    };
    let mut pills = String::new();
    for action in &group.actions {
        let action_raw = action.action.as_str();
        let parsed_action = Action::from_str(action_raw.trim()).ok();
        let ref_scoped = parsed_action.is_some_and(|action| action.is_ref_scoped());
        let human_label = binding_action_human_label(action_raw);
        let aria_label = if human_label == action_raw {
            action_raw.to_string()
        } else {
            format!("{action_raw} — {human_label}")
        };
        let ref_input = if ref_scoped {
            format!(
                r#"<input class="form-control binding-ref-input" type="text" name="binding_group.{index}.ref.{action}" value="{ref_pattern}" placeholder="any ref (optional)" aria-label="Ref pattern for {action}"{disabled}>"#,
                index = escape(index),
                action = escape(action_raw),
                ref_pattern = escape(&action.ref_pattern),
                disabled = disabled,
            )
        } else {
            String::new()
        };
        pills.push_str(&format!(
            r#"<div class="binding-pill" data-binding-pill data-action="{action}" data-ref-scoped="{ref_scoped}">
<input type="hidden" name="binding_group.{index}.action.{action}" value="1">
<span class="binding-pill-label" tabindex="0" data-tooltip="{human_label}" aria-label="{aria_label}">
<span class="action-technical">{action}</span>
</span>
{ref_input}<button type="button" class="binding-pill-remove" data-remove-pill aria-label="Remove {action}"{disabled}>{remove_icon}</button>
</div>"#,
            index = escape(index),
            action = escape(action_raw),
            ref_scoped = if ref_scoped { "true" } else { "false" },
            human_label = escape(&human_label),
            aria_label = escape(&aria_label),
            ref_input = ref_input,
            disabled = disabled,
            remove_icon = remove_icon,
        ));
    }
    let action_options = binding_action_options_html();
    format!(
        r#"<div class="binding-group" data-binding-group data-binding-index="{index}">
{header}
<div class="binding-pills" data-binding-pills>{pills}</div>
<div class="binding-pill-add">
<select class="form-control binding-add-action" data-add-action aria-label="Add action for {add_label}"{disabled}>
<option value="">Add action…</option>{action_options}</select>
</div>
</div>"#,
        index = escape(index),
        header = header,
        pills = pills,
        add_label = escape(&add_label),
        action_options = action_options,
        disabled = disabled,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_org_settings_form(
    org: &OrgRecord,
    description: &str,
    visibility: &str,
    default_branch: &str,
    immutable_releases: bool,
    bindings: &[BindingGroupValues],
    profiles: &BTreeMap<String, ProfileSummary>,
    base_commit: &str,
    can_edit: bool,
) -> String {
    let disabled = if can_edit { "" } else { " disabled" };
    let immutable_releases_checked = if immutable_releases { " checked" } else { "" };
    let mut binding_groups = String::new();
    for (index, group) in bindings.iter().enumerate() {
        binding_groups.push_str(&binding_group_html(
            &index.to_string(),
            group,
            profiles,
            disabled,
        ));
    }
    let template_group = binding_group_html(
        "__INDEX__",
        &BindingGroupValues::default(),
        &BTreeMap::new(),
        "",
    );
    let action = format!("/r/{}/{}/settings", escape_url(&org.name), CONFIG_REPO);
    format!(
        r#"<form class="settings-form" method="post" action="{action}">
<input type="hidden" name="base_commit" value="{base_commit}">
<input type="hidden" name="bindings_present" value="1">
<section class="creation-card settings-card">
<h2>General</h2>
<div class="form-field">
<label class="field-label" for="org-description">Organisation description</label>
<textarea class="form-control" id="org-description" name="description"{disabled}>{description}</textarea>
</div>
</section>
<section class="creation-card settings-card">
<h2>Repository defaults</h2>
<div class="form-field">
<label class="field-label" for="org-visibility">Default repository visibility</label>
<select class="form-control" id="org-visibility" name="visibility"{disabled}>{visibility_options}</select>
{visibility_descriptions}
</div>
<div class="form-field">
<label class="field-label" for="org-default-branch">Default repository branch</label>
<input class="form-control" id="org-default-branch" name="default_branch" type="text" value="{default_branch}"{disabled}>
<span class="field-hint">Saved as a full ref under <code>refs/heads/</code>.</span>
</div>
<div class="form-field">
<label class="checkbox-field" for="org-immutable-releases"><input type="hidden" name="immutable_releases" value="false"><input id="org-immutable-releases" type="checkbox" name="immutable_releases" value="true"{immutable_releases_checked}{disabled}><span>Default release immutability</span></label>
<span class="field-hint">When enabled, published releases and their tags become immutable; drafts remain mutable.</span>
</div>
</section>
<section class="creation-card settings-card" data-binding-section>
<h2>Organisation RBAC bindings</h2>
<p class="field-hint">Bindings apply to the whole organisation. Subjects group their actions; ref patterns only narrow ref-scoped actions, and leaving a ref pattern empty allows all refs.</p>
<div class="binding-groups" data-binding-groups>{binding_groups}</div>
<template data-new-subject-template>{template_group}</template>
<div class="binding-actions"><button type="button" class="btn btn-sm" data-add-group{disabled}>{add_icon} Add subject</button></div>
</section>
<div class="form-actions"><button type="submit" class="btn btn-primary"{disabled}>Save settings</button></div>
</form>"#,
        action = escape(&action),
        base_commit = escape(base_commit),
        disabled = disabled,
        description = escape(description),
        visibility_options = visibility_options_html(visibility),
        visibility_descriptions = visibility_descriptions_html(),
        default_branch = escape(default_branch),
        immutable_releases_checked = immutable_releases_checked,
        binding_groups = binding_groups,
        template_group = template_group,
        add_icon = icon("plus"),
    )
}

#[allow(clippy::too_many_arguments)]
fn render_root_settings_form(
    org: &OrgRecord,
    site_title: &str,
    site_subtitle: &str,
    site_description: &str,
    allow_mutations: bool,
    hide_underscore_repos: bool,
    hide_unauthorized_pages: bool,
    base_commit: &str,
    can_edit: bool,
) -> String {
    let disabled = if can_edit { "" } else { " disabled" };
    let checked = |value: bool| if value { " checked" } else { "" };
    let action = format!("/r/{}/{}/settings", escape_url(&org.name), CONFIG_REPO);
    format!(
        r#"<form class="settings-form" method="post" action="{action}">
<input type="hidden" name="base_commit" value="{base_commit}">
<section class="creation-card settings-card">
<h2>Site</h2>
<div class="form-field">
<label class="field-label" for="root-site-title">Site title</label>
<input class="form-control" id="root-site-title" name="site_title" type="text" value="{site_title}"{disabled}>
</div>
<div class="form-field">
<label class="field-label" for="root-site-subtitle">Site subtitle</label>
<input class="form-control" id="root-site-subtitle" name="site_subtitle" type="text" value="{site_subtitle}"{disabled}>
</div>
<div class="form-field">
<label class="field-label" for="root-site-description">Site description</label>
<textarea class="form-control" id="root-site-description" name="site_description"{disabled}>{site_description}</textarea>
</div>
</section>
<section class="creation-card settings-card">
<h2>GitOps</h2>
<label class="checkbox-field"><input type="hidden" name="allow_mutations" value="false"><input type="checkbox" name="allow_mutations" value="true"{allow_mutations_checked}{disabled}><span>Allow configuration changes via API / CLI / web</span></label>
<span class="field-hint">When disabled, only git pushes to <code>_config</code> can change configuration.</span>
</section>
<section class="creation-card settings-card">
<h2>Display</h2>
<label class="checkbox-field"><input type="hidden" name="hide_underscore_repos" value="false"><input type="checkbox" name="hide_underscore_repos" value="true"{hide_underscore_checked}{disabled}><span>Hide underscore-prefixed repositories</span></label>
<label class="checkbox-field"><input type="hidden" name="hide_unauthorized_pages" value="false"><input type="checkbox" name="hide_unauthorized_pages" value="true"{hide_unauthorized_checked}{disabled}><span>Hide unauthorized pages behind 404</span></label>
</section>
<div class="form-actions"><button type="submit" class="btn btn-primary"{disabled}>Save settings</button></div>
</form>"#,
        action = escape(&action),
        base_commit = escape(base_commit),
        disabled = disabled,
        site_title = escape(site_title),
        site_subtitle = escape(site_subtitle),
        site_description = escape(site_description),
        allow_mutations_checked = checked(allow_mutations),
        hide_underscore_checked = checked(hide_underscore_repos),
        hide_unauthorized_checked = checked(hide_unauthorized_pages),
    )
}

#[derive(Clone)]
struct RepoFormValues {
    description: String,
    visibility: String,
    default_branch: String,
    archived: bool,
    immutable_releases: bool,
    config_from: Option<String>,
    bindings: Vec<BindingSpec>,
    base_commit: String,
}

async fn ensure_org_config_repo_for_settings(
    state: &AppState,
    org: &OrgRecord,
) -> Result<RepoRecord, String> {
    if let Some(repo) = state
        .store
        .find_repo(&org.name, CONFIG_REPO)
        .map_err(|error| error.to_string())?
    {
        return Ok(repo);
    }
    state
        .gitops
        .ensure_org_config(org, None)
        .await
        .map_err(|error| error.to_string())
}

async fn load_repo_form_values(
    state: &AppState,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<RepoFormValues, String> {
    let config_repo = ensure_org_config_repo_for_settings(state, org).await?;
    let (head, files) = state
        .gitops
        .load_files(&config_repo)
        .await
        .map_err(|error| error.to_string())?;
    let path = config_files::repo_file_path(&repo.name);
    let repo_file = config_files::parse_repo_file(
        &path,
        files
            .get(&path)
            .ok_or_else(|| format!("`{path}` is missing from {}/{}", org.name, CONFIG_REPO))?,
    )
    .map_err(|error| error)?;
    Ok(RepoFormValues {
        description: repo_file.repo.description.clone(),
        visibility: repo.visibility.clone(),
        default_branch: repo
            .default_branch
            .strip_prefix("refs/heads/")
            .unwrap_or(&repo.default_branch)
            .to_string(),
        archived: repo.archived,
        immutable_releases: repo.immutable_releases,
        config_from: repo_file.repo.config_from.clone(),
        bindings: repo_file
            .bindings
            .iter()
            .map(|binding| BindingSpec {
                subject: binding.subject.clone(),
                action: binding.action.clone(),
                ref_pattern: binding.ref_pattern.clone(),
            })
            .collect(),
        base_commit: head.unwrap_or_default(),
    })
}

fn render_repo_settings_form(
    org: &OrgRecord,
    repo: &RepoRecord,
    values: &RepoFormValues,
    can_edit: bool,
) -> String {
    let disabled = if can_edit { "" } else { " disabled" };
    let checked = |value: bool| if value { " checked" } else { "" };
    let action = format!(
        "/r/{}/{}/settings",
        escape_url(&org.name),
        escape_url(&repo.name)
    );
    let code_url = repo_settings_code_url(org, repo);
    format!(
        r#"<form class="settings-form" method="post" action="{action}">
<input type="hidden" name="base_commit" value="{base_commit}">
<section class="creation-card settings-card">
<h2>General</h2>
<div class="form-field">
<label class="field-label" for="repo-description">Repository description</label>
<textarea class="form-control" id="repo-description" name="description"{disabled}>{description}</textarea>
</div>
<div class="form-field">
<label class="field-label" for="repo-visibility">Visibility</label>
<select class="form-control" id="repo-visibility" name="visibility"{disabled}>{visibility_options}</select>
{visibility_descriptions}
</div>
<div class="form-field">
<label class="field-label" for="repo-default-branch">Default branch</label>
<input class="form-control" id="repo-default-branch" name="default_branch" type="text" value="{default_branch}"{disabled}>
<span class="field-hint">Saved as a full ref under <code>refs/heads/</code>.</span>
</div>
<label class="checkbox-field"><input type="hidden" name="archived" value="false"><input type="checkbox" name="archived" value="true"{archived_checked}{disabled}><span>Archived</span></label>
<label class="checkbox-field"><input type="hidden" name="immutable_releases" value="false"><input type="checkbox" name="immutable_releases" value="true"{immutable_checked}{disabled}><span>Release immutability</span></label>
<span class="field-hint">When enabled, published releases and their tags become immutable; drafts remain mutable.</span>
</section>
<section class="creation-card settings-card">
<h2>Repository bindings</h2>
<div class="wizard-pending"><strong>Edit as code:</strong> repository bindings are not yet editable in this form. <a href="{code_url}">Edit <code>{repo_file}</code></a></div>
</section>
<div class="form-actions"><button type="submit" class="btn btn-primary"{disabled}>Save settings</button></div>
</form>"#,
        action = escape(&action),
        base_commit = escape(&values.base_commit),
        disabled = disabled,
        description = escape(&values.description),
        visibility_options = visibility_options_html(&values.visibility),
        visibility_descriptions = visibility_descriptions_html(),
        default_branch = escape(&values.default_branch),
        archived_checked = checked(values.archived),
        immutable_checked = checked(values.immutable_releases),
        code_url = escape(&code_url),
        repo_file = escape(&config_files::repo_file_path(&repo.name)),
    )
}

async fn render_repo_settings_page(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    overrides: Option<RepoFormValues>,
    error: Option<(StatusCode, String)>,
) -> Response {
    if let Err(error) =
        evaluate_access(state, identity, org, Some(repo), Action::ContentsRead, None)
    {
        let error = map_access_error(error, identity.anonymous);
        return render_access_error(state, error, identity);
    }
    let values = match overrides {
        Some(values) => values,
        None => match load_repo_form_values(state, org, repo).await {
            Ok(values) => values,
            Err(message) => return internal_page_response(state, identity, &message),
        },
    };
    let can_edit = repo_settings_editable(state, identity, org, repo).unwrap_or(false);
    let target = RevisionTarget::Ref(repo.default_branch.clone());
    let visible_refs = visible_refs_for(state, identity, org, repo)
        .await
        .unwrap_or_default();
    let header = repo_header_html(
        state,
        identity,
        org,
        repo,
        &target,
        &visible_refs,
        "settings",
        "",
    );
    let sidebar = repo_settings_sidebar_html(org, repo, "settings");
    let error_html = error
        .as_ref()
        .map(|(_, message)| {
            format!(
                "<div class=\"form-error\" role=\"alert\">{}</div>",
                escape(message)
            )
        })
        .unwrap_or_default();
    let main = if let Some(source) = values.config_from.as_deref() {
        let source_url = format!(
            "/r/{}/{}/settings",
            escape_url(&org.name),
            escape_url(source)
        );
        format!(
            "<div class=\"config-settings\"><h1>Repository settings</h1>\
             <div class=\"flash settings-banner\" role=\"status\">Settings for this repository are inherited from <code>config_from</code> source <a href=\"{}\">{}/{}</a>. Edit them on the source repository instead. <a href=\"{}\">Edit <code>{}</code> as code</a>.</div>{}</div>",
            escape(&source_url),
            escape(&org.name),
            escape(source),
            escape(&repo_settings_code_url(org, repo)),
            escape(&config_files::repo_file_path(&repo.name)),
            error_html
        )
    } else {
        let banner = if can_edit {
            String::new()
        } else {
            "<div class=\"flash settings-banner\" role=\"status\">Read-only: you need <code>repo:manage</code> on this repository or <code>org:manage</code> to change settings.</div>".to_string()
        };
        format!(
            "<div class=\"config-settings\">{}<h1>Repository settings</h1>{}{}</div>",
            banner,
            error_html,
            render_repo_settings_form(org, repo, &values, can_edit)
        )
    };
    let body = format!("{}{}", header, settings_layout_html(&sidebar, &main));
    html_response(
        error
            .as_ref()
            .map(|(status, _)| *status)
            .unwrap_or(StatusCode::OK),
        &document_page(
            state,
            &format!("{}/{} — Settings", org.name, repo.name),
            identity,
            Some(PageContext::Repo {
                org: &org.name,
                repo: &repo.name,
                suffix: Some("Settings"),
            }),
            &body,
        ),
    )
}

pub async fn repo_settings_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    if repo_name == CONFIG_REPO {
        let (org, repo) = match resolve_config_repo_page(&state, &identity, &org_name, &repo_name).await
        {
            Ok(value) => value,
            Err(response) => return response,
        };
        return render_config_settings_page(&state, &identity, &org, &repo, None, None).await;
    }
    let Some(org) = state.store.find_org(&org_name).ok().flatten() else {
        return not_found_response(&state, &identity);
    };
    let Some(repo) = state.store.find_repo(&org.name, &repo_name).ok().flatten() else {
        return not_found_response(&state, &identity);
    };
    render_repo_settings_page(&state, &identity, &org, &repo, None, None).await
}

#[derive(Default)]
struct NewBindingGroupBuilder {
    subject: Option<String>,
    actions: Vec<String>,
    ref_patterns: BTreeMap<String, String>,
}

fn parse_new_binding_groups(pairs: &[(String, String)]) -> Vec<BindingGroupValues> {
    let mut builders: BTreeMap<usize, NewBindingGroupBuilder> = BTreeMap::new();
    for (key, value) in pairs {
        let Some(rest) = key.strip_prefix("binding_group.") else {
            continue;
        };
        let Some((index_text, field)) = rest.split_once('.') else {
            continue;
        };
        let Ok(index) = index_text.parse::<usize>() else {
            continue;
        };
        if field == "subject" {
            builders.entry(index).or_default().subject = Some(value.clone());
        } else if let Some(action) = field.strip_prefix("action.") {
            let builder = builders.entry(index).or_default();
            if !builder.actions.iter().any(|existing| existing == action) {
                builder.actions.push(action.to_string());
            }
        } else if let Some(action) = field.strip_prefix("ref.") {
            builders
                .entry(index)
                .or_default()
                .ref_patterns
                .insert(action.to_string(), value.clone());
        }
    }
    builders
        .into_values()
        .map(|builder| {
            let NewBindingGroupBuilder {
                subject,
                actions,
                ref_patterns,
            } = builder;
            let actions = actions
                .into_iter()
                .map(|action| {
                    let ref_pattern = ref_patterns.get(&action).cloned().unwrap_or_default();
                    BindingActionValues {
                        action,
                        ref_pattern,
                    }
                })
                .collect();
            BindingGroupValues {
                subject: subject.unwrap_or_default(),
                actions,
            }
        })
        .collect()
}

fn parse_legacy_binding_groups(pairs: &[(String, String)]) -> Vec<BindingGroupValues> {
    let subjects = form_values_alias(pairs, &["binding_subject", "subject"]);
    let actions = form_values_alias(pairs, &["binding_action", "action"]);
    let patterns = form_values_alias(pairs, &["binding_ref_pattern", "ref_pattern"]);
    let count = subjects.len().max(actions.len()).max(patterns.len());
    let mut groups = Vec::new();
    for index in 0..count {
        let subject = subjects.get(index).cloned().unwrap_or_default();
        let action = actions.get(index).cloned().unwrap_or_default();
        let ref_pattern = patterns.get(index).cloned().unwrap_or_default();
        if subject.trim().is_empty() && ref_pattern.trim().is_empty() {
            continue;
        }
        push_binding_action(&mut groups, subject.trim().to_string(), action, ref_pattern);
    }
    groups
}

pub async fn repo_settings_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
    Query(_query): Query<RepoPageQuery>,
    body: Bytes,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    if identity.anonymous {
        return sign_in_required_page(
            &state,
            "Sign in with OIDC to change configuration settings.",
        );
    }
    if repo_name != CONFIG_REPO {
        let Some(org) = state.store.find_org(&org_name).ok().flatten() else {
            return not_found_response(&state, &identity);
        };
        let Some(repo) = state.store.find_repo(&org.name, &repo_name).ok().flatten() else {
            return not_found_response(&state, &identity);
        };
        if let Err(error) = require_repo_settings_manage(&state, &identity, &org, &repo) {
            return access_denied_page(&state, &identity, error.status, &error.message);
        }
        if let Err(error) = require_mutations_enabled(&state, &headers) {
            return access_denied_page(&state, &identity, error.status, &error.message);
        }
        let pairs = parse_form_pairs(&body);
        let base_commit = form_value_alias(&pairs, &["base_commit", "base"]).unwrap_or_default();
        let base = if base_commit.trim().is_empty() {
            None
        } else {
            Some(base_commit.as_str())
        };
        let mut values = match load_repo_form_values(&state, &org, &repo).await {
            Ok(values) => values,
            Err(message) => return internal_page_response(&state, &identity, &message),
        };
        if values.config_from.is_some() {
            return render_repo_settings_page(
                &state,
                &identity,
                &org,
                &repo,
                Some(values),
                Some((
                    StatusCode::BAD_REQUEST,
                    "inherited configuration cannot be edited on this repository".to_string(),
                )),
            )
            .await;
        }
        values.description =
            form_value_alias(&pairs, &["description", "repo_description"]).unwrap_or(values.description);
        values.visibility = form_value_alias(
            &pairs,
            &[
                "visibility",
                "repo_visibility",
                "default_visibility",
                "default_repo_visibility",
            ],
        )
        .unwrap_or(values.visibility);
        values.default_branch = form_value_alias(
            &pairs,
            &[
                "default_branch",
                "repo_default_branch",
                "default_repo_branch",
            ],
        )
        .unwrap_or(values.default_branch);
        values.archived = form_bool_alias(&pairs, &["archived", "repo_archived"]);
        values.immutable_releases = form_bool_alias(
            &pairs,
            &["immutable_releases", "repo_immutable_releases"],
        );
        values.base_commit = base_commit.clone();
        let visibility = match values.visibility.parse::<VisibilityPreset>() {
            Ok(visibility) => visibility,
            Err(error) => {
                return render_repo_settings_page(
                    &state,
                    &identity,
                    &org,
                    &repo,
                    Some(values),
                    Some((StatusCode::BAD_REQUEST, error)),
                )
                .await;
            }
        };
        if let Err(message) = config_files::normalize_branch(&values.default_branch) {
            return render_repo_settings_page(
                &state,
                &identity,
                &org,
                &repo,
                Some(values),
                Some((StatusCode::BAD_REQUEST, message)),
            )
            .await;
        }
        let config_repo = match ensure_org_config_repo_for_settings(&state, &org).await {
            Ok(repo) => repo,
            Err(message) => return internal_page_response(&state, &identity, &message),
        };
        let location = format!(
            "/r/{}/{}/settings",
            escape_url(&org.name),
            escape_url(&repo.name)
        );
        return match state
            .gitops
            .update_repo_settings(
                &org,
                &config_repo,
                &repo.name,
                base,
                &values.description,
                visibility,
                &values.default_branch,
                values.archived,
                values.immutable_releases,
                &values.bindings,
                &identity.commit_identity(),
            )
            .await
        {
            Ok(_) => redirect_response(&location, None),
            Err(GitOpsError::Conflict(message)) if message == "no changes to commit" => {
                redirect_response(&location, None)
            }
            Err(error) => {
                let error = crate::server::ApiError::from(error);
                let status = error.status;
                render_repo_settings_page(
                    &state,
                    &identity,
                    &org,
                    &repo,
                    Some(values),
                    Some((status, error.message)),
                )
                .await
            }
        };
    }
    let (org, repo) = match resolve_config_repo_page(&state, &identity, &org_name, &repo_name).await
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    if let Err(error) = require_config_settings_manage(&state, &identity, &org) {
        return access_denied_page(&state, &identity, error.status, &error.message);
    }
    if let Err(error) = require_mutations_enabled(&state, &headers) {
        return access_denied_page(&state, &identity, error.status, &error.message);
    }
    let pairs = parse_form_pairs(&body);
    let base_commit = form_value_alias(&pairs, &["base_commit", "base"]).unwrap_or_default();
    let base = if base_commit.trim().is_empty() {
        None
    } else {
        Some(base_commit.as_str())
    };
    let location = format!(
        "/r/{}/{}/settings",
        escape_url(&org.name),
        escape_url(&repo.name)
    );

    if org.name == config_files::ROOT_ORG {
        let values = SettingsFormValues::Root {
            site_title: form_value_alias(&pairs, &["site_title", "title"]).unwrap_or_default(),
            site_subtitle: form_value_alias(&pairs, &["site_subtitle", "subtitle"])
                .unwrap_or_default(),
            site_description: form_value_alias(&pairs, &["site_description", "description"])
                .unwrap_or_default(),
            allow_mutations: form_bool_alias(
                &pairs,
                &["allow_mutations", "gitops_allow_mutations"],
            ),
            hide_underscore_repos: form_bool_alias(
                &pairs,
                &["hide_underscore_repos", "display_hide_underscore_repos"],
            ),
            hide_unauthorized_pages: form_bool_alias(
                &pairs,
                &["hide_unauthorized_pages", "display_hide_unauthorized_pages"],
            ),
            base_commit: base_commit.clone(),
        };
        let config = match &values {
            SettingsFormValues::Root {
                site_title,
                site_subtitle,
                site_description,
                allow_mutations,
                hide_underscore_repos,
                hide_unauthorized_pages,
                ..
            } => RootConfigFile {
                schema_version: 0,
                gitops: config_files::GitopsSettings {
                    allow_mutations: *allow_mutations,
                },
                display: config_files::DisplaySettings {
                    hide_underscore_repos: *hide_underscore_repos,
                    hide_unauthorized_pages: *hide_unauthorized_pages,
                    repo_sidebar: config_files::default_repo_sidebar(),
                },
                site: config_files::SiteSettings {
                    title: site_title.clone(),
                    subtitle: site_subtitle.clone(),
                    description: site_description.clone(),
                },
            },
            SettingsFormValues::Org { .. } => unreachable!(),
        };
        return match state
            .gitops
            .update_root_settings(&repo, base, config, &identity.commit_identity())
            .await
        {
            Ok(_) => redirect_response(&location, None),
            Err(GitOpsError::Conflict(message)) if message == "no changes to commit" => {
                redirect_response(&location, None)
            }
            Err(error) => {
                let error = crate::server::ApiError::from(error);
                let status = error.status;
                render_config_settings_page(
                    &state,
                    &identity,
                    &org,
                    &repo,
                    Some(values),
                    Some((status, error.message)),
                )
                .await
            }
        };
    }

    let has_new_binding_fields = pairs
        .iter()
        .any(|(key, _)| key.starts_with("binding_group."));
    let has_legacy_binding_fields = pairs.iter().any(|(key, _)| {
        matches!(
            key.as_str(),
            "binding_subject"
                | "subject"
                | "binding_action"
                | "action"
                | "binding_ref_pattern"
                | "ref_pattern"
        )
    });
    let binding_groups = if has_new_binding_fields {
        parse_new_binding_groups(&pairs)
    } else if has_legacy_binding_fields {
        parse_legacy_binding_groups(&pairs)
    } else if form_value(&pairs, "bindings_present").is_none() {
        match state.gitops.load_files(&repo).await {
            Ok((_, files)) => {
                if let Some(text) = files.get(ORG_FILE)
                    && let Ok(current) = config_files::parse_org_file(text)
                {
                    group_binding_rows(current.bindings.into_iter().map(|binding| {
                        (
                            binding.subject,
                            binding.action,
                            binding.ref_pattern.unwrap_or_default(),
                        )
                    }))
                } else {
                    Vec::new()
                }
            }
            Err(error) => {
                return internal_page_response(&state, &identity, &error.to_string());
            }
        }
    } else {
        Vec::new()
    };
    let values = SettingsFormValues::Org {
        description: form_value_alias(&pairs, &["description", "org_description"])
            .unwrap_or_default(),
        visibility: form_value_alias(
            &pairs,
            &[
                "visibility",
                "repo_visibility",
                "default_visibility",
                "default_repo_visibility",
            ],
        )
        .unwrap_or_else(|| "internal".to_string()),
        default_branch: form_value_alias(
            &pairs,
            &[
                "default_branch",
                "repo_default_branch",
                "default_repo_branch",
            ],
        )
        .unwrap_or_default(),
        immutable_releases: form_bool_alias(
            &pairs,
            &["immutable_releases", "repo_immutable_releases"],
        ),
        bindings: binding_groups,
        base_commit: base_commit.clone(),
    };
    let (description, visibility_value, default_branch, immutable_releases, binding_groups) =
        match &values {
            SettingsFormValues::Org {
                description,
                visibility,
                default_branch,
                immutable_releases,
                bindings,
                ..
            } => (
                description.clone(),
                visibility.clone(),
                default_branch.clone(),
                *immutable_releases,
                bindings.clone(),
            ),
            SettingsFormValues::Root { .. } => unreachable!(),
        };
    let visibility = match visibility_value.parse::<VisibilityPreset>() {
        Ok(visibility) => visibility,
        Err(error) => {
            return render_config_settings_page(
                &state,
                &identity,
                &org,
                &repo,
                Some(values),
                Some((StatusCode::BAD_REQUEST, error)),
            )
            .await;
        }
    };
    if let Err(message) = config_files::normalize_branch(&default_branch) {
        return render_config_settings_page(
            &state,
            &identity,
            &org,
            &repo,
            Some(values),
            Some((StatusCode::BAD_REQUEST, message)),
        )
        .await;
    }
    let mut specs = Vec::new();
    for group in &binding_groups {
        let subject = group.subject.trim();
        let actions: Vec<&BindingActionValues> = group
            .actions
            .iter()
            .filter(|entry| !entry.action.trim().is_empty())
            .collect();
        if subject.is_empty() && actions.is_empty() {
            continue;
        }
        if !subject.is_empty() && actions.is_empty() {
            return render_config_settings_page(
                &state,
                &identity,
                &org,
                &repo,
                Some(values),
                Some((
                    StatusCode::BAD_REQUEST,
                    format!("subject `{subject}` needs at least one action"),
                )),
            )
            .await;
        }
        for entry in actions {
            let action = entry.action.trim();
            let parsed_action = Action::from_str(action).ok();
            let ref_pattern = entry.ref_pattern.trim();
            let ref_pattern = if parsed_action.is_some_and(|action| action.is_ref_scoped())
                && !ref_pattern.is_empty()
            {
                Some(ref_pattern.to_string())
            } else {
                None
            };
            let spec = BindingSpec {
                subject: subject.to_string(),
                action: action.to_string(),
                ref_pattern,
            };
            if let Err(message) = spec.validate() {
                return render_config_settings_page(
                    &state,
                    &identity,
                    &org,
                    &repo,
                    Some(values),
                    Some((StatusCode::BAD_REQUEST, message)),
                )
                .await;
            }
            specs.push(spec);
        }
    }
    match state
        .gitops
        .update_org_settings(
            &org,
            &repo,
            base,
            &description,
            visibility,
            &default_branch,
            immutable_releases,
            &specs,
            &identity.commit_identity(),
        )
        .await
    {
        Ok(_) => redirect_response(&location, None),
        Err(GitOpsError::Conflict(message)) if message == "no changes to commit" => {
            redirect_response(&location, None)
        }
        Err(error) => {
            let error = crate::server::ApiError::from(error);
            let status = error.status;
            render_config_settings_page(
                &state,
                &identity,
                &org,
                &repo,
                Some(values),
                Some((status, error.message)),
            )
            .await
        }
    }
}

struct RulesPageOverrides {
    create: Option<RuleSpec>,
    edit: Option<(usize, RuleSpec)>,
}

pub async fn rules_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let Some(org) = state.store.find_org(&org_name).ok().flatten() else {
        return not_found_response(&state, &identity);
    };
    let Some(repo) = state.store.find_repo(&org.name, &repo_name).ok().flatten() else {
        return not_found_response(&state, &identity);
    };
    if let Err(error) = authorize_rules_read(&state, &identity, &org, &repo) {
        return render_access_error(&state, error, &identity);
    }
    render_rules_page(&state, &identity, &org, &repo, None, None).await
}

pub async fn rules_page_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    &state,
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    if identity.anonymous {
        return sign_in_required_page(&state, "Sign in with OIDC to manage repository rules.");
    }
    let Some(org) = state.store.find_org(&org_name).ok().flatten() else {
        return not_found_response(&state, &identity);
    };
    let Some(repo) = state.store.find_repo(&org.name, &repo_name).ok().flatten() else {
        return not_found_response(&state, &identity);
    };
    if let Err(error) = authorize_rules_manage(&state, &identity, &org, &repo) {
        return access_denied_page(&state, &identity, error.status, &error.message);
    }
    if let Err(error) = require_mutations_enabled(&state, &headers) {
        return access_denied_page(&state, &identity, error.status, &error.message);
    }
    let doc = match load_repo_rules_doc(&state, &identity, &org, &repo).await {
        Ok(doc) => doc,
        Err(error) => return render_rules_load_error(&state, &identity, error),
    };
    let pairs = parse_form_pairs(&body);
    let base_commit = form_value_alias(&pairs, &["base_commit", "base"]).unwrap_or_default();
    let base = if base_commit.trim().is_empty() {
        None
    } else {
        Some(base_commit.as_str())
    };
    let operation = form_value_alias(&pairs, &["operation", "action", "intent", "op"])
        .unwrap_or_else(|| "create".to_string());
    let operation = operation.trim().to_ascii_lowercase();
    let mut rules = doc.rules.clone();
    let mut overrides = None;
    let message = match operation.as_str() {
        "create" | "add" | "new" => {
            let spec = match parse_rule_form(&pairs) {
                Ok(spec) => spec,
                Err(message) => {
                    return render_rules_page(
                        &state,
                        &identity,
                        &org,
                        &repo,
                        None,
                        Some((StatusCode::BAD_REQUEST, message)),
                    )
                    .await;
                }
            };
            let name = spec.name.clone();
            rules.push(spec.clone());
            overrides = Some(RulesPageOverrides {
                create: Some(spec),
                edit: None,
            });
            Some(format!(
                "Create rule `{name}` for {}/{}",
                org.name, repo.name
            ))
        }
        "update" | "edit" => {
            let spec = match parse_rule_form(&pairs) {
                Ok(spec) => spec,
                Err(message) => {
                    return render_rules_page(
                        &state,
                        &identity,
                        &org,
                        &repo,
                        None,
                        Some((StatusCode::BAD_REQUEST, message)),
                    )
                    .await;
                }
            };
            let index = match find_rule_index(&pairs, &doc.rules) {
                Ok(index) if index < doc.rules.len() => index,
                Ok(index) => {
                    return render_rules_page(
                        &state,
                        &identity,
                        &org,
                        &repo,
                        None,
                        Some((
                            StatusCode::BAD_REQUEST,
                            format!("rule index {index} is out of range"),
                        )),
                    )
                    .await;
                }
                Err(message) => {
                    return render_rules_page(
                        &state,
                        &identity,
                        &org,
                        &repo,
                        None,
                        Some((StatusCode::BAD_REQUEST, message)),
                    )
                    .await;
                }
            };
            let old_name = doc.rules[index].name.clone();
            rules[index] = spec.clone();
            overrides = Some(RulesPageOverrides {
                create: None,
                edit: Some((index, spec)),
            });
            Some(format!(
                "Update rule `{old_name}` for {}/{}",
                org.name, repo.name
            ))
        }
        "delete" | "remove" => {
            let index = match find_rule_index(&pairs, &doc.rules) {
                Ok(index) if index < doc.rules.len() => index,
                Ok(index) => {
                    return render_rules_page(
                        &state,
                        &identity,
                        &org,
                        &repo,
                        None,
                        Some((
                            StatusCode::BAD_REQUEST,
                            format!("rule index {index} is out of range"),
                        )),
                    )
                    .await;
                }
                Err(message) => {
                    return render_rules_page(
                        &state,
                        &identity,
                        &org,
                        &repo,
                        None,
                        Some((StatusCode::BAD_REQUEST, message)),
                    )
                    .await;
                }
            };
            let removed = rules.remove(index);
            Some(format!(
                "Delete rule `{}` for {}/{}",
                removed.name, org.name, repo.name
            ))
        }
        other => {
            return render_rules_page(
                &state,
                &identity,
                &org,
                &repo,
                None,
                Some((
                    StatusCode::BAD_REQUEST,
                    format!("unsupported rules operation `{other}`"),
                )),
            )
            .await;
        }
    };
    let location = format!(
        "/r/{}/{}/settings/rules",
        escape_url(&org.name),
        escape_url(&repo.name)
    );
    match save_repo_rules(
        &state,
        &identity,
        &org,
        &repo,
        base,
        &rules,
        message.as_deref(),
    )
    .await
    {
        Ok(_) => redirect_response(&location, None),
        Err(error)
            if error.status == StatusCode::CONFLICT && error.message == "no changes to commit" =>
        {
            redirect_response(&location, None)
        }
        Err(error) => {
            let status = error.status;
            let message = error.message;
            render_rules_page(
                &state,
                &identity,
                &org,
                &repo,
                overrides,
                Some((status, message)),
            )
            .await
        }
    }
}

fn render_rules_load_error(
    state: &AppState,
    identity: &Identity,
    error: crate::server::ApiError,
) -> Response {
    if matches!(
        error.status,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
    ) {
        render_access_error(state, error, identity)
    } else {
        internal_page_response(state, identity, &error.message)
    }
}

async fn render_rules_page(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    overrides: Option<RulesPageOverrides>,
    error: Option<(StatusCode, String)>,
) -> Response {
    let loaded = match load_repo_rules_doc_with_source(state, identity, org, repo).await {
        Ok(loaded) => loaded,
        Err(error) => return render_rules_load_error(state, identity, error),
    };
    let source_repo = loaded.source_repo;
    let doc = loaded.doc;
    let target = RevisionTarget::Ref(repo.default_branch.clone());
    let visible_refs = visible_refs_for(state, identity, org, repo)
        .await
        .unwrap_or_default();
    let header = repo_header_html(
        state,
        identity,
        org,
        repo,
        &target,
        &visible_refs,
        "rules",
        "",
    );
    let inherited_from = doc.config_from.as_deref();
    let can_manage = doc.can_manage && inherited_from.is_none();
    let action = format!(
        "/r/{}/{}/settings/rules",
        escape_url(&org.name),
        escape_url(&repo.name)
    );
    let (banner, description) = if let Some(source) = inherited_from {
        let source_url = format!(
            "/r/{}/{}/settings/rules",
            escape_url(&org.name),
            escape_url(source)
        );
        let source_label = format!("{}/{}", org.name, source);
        (
            format!(
                "<div class=\"flash settings-banner\" role=\"status\">Rules for this repository are inherited from <code>config_from</code> source <a href=\"{}\">{}</a>. Manage rules on the source repository instead.</div>",
                escape(&source_url),
                escape(&source_label),
            ),
            format!(
                "The inherited rules are stored in <code>{}</code> in the organisation <code>_config</code> repository and enforced by the pre-receive hook.",
                escape(&config_files::rule_file_path(&source_repo)),
            ),
        )
    } else {
        let banner = if can_manage {
            String::new()
        } else {
            "<div class=\"flash settings-banner\" role=\"status\">Read-only: you need <code>rule:manage</code> on this repository or <code>org:manage</code> to change rules.</div>".to_string()
        };
        (
            banner,
            format!(
                "Rules are stored in <code>{}</code> in the organisation <code>_config</code> repository and enforced by the pre-receive hook.",
                escape(&config_files::rule_file_path(&repo.name)),
            ),
        )
    };
    let error_html = error
        .as_ref()
        .map(|(_, message)| {
            format!(
                "<div class=\"form-error\" role=\"alert\"><pre class=\"validation-diagnostics\">{}</pre></div>",
                escape(message)
            )
        })
        .unwrap_or_default();
    let create_rule = overrides
        .as_ref()
        .and_then(|overrides| overrides.create.clone())
        .unwrap_or_else(|| RuleSpec {
            name: String::new(),
            enforcement: RuleEnforcement::Active,
            ..RuleSpec::default()
        });
    let mut cards = String::new();
    for (index, rule) in doc.rules.iter().enumerate() {
        let edit_override = overrides
            .as_ref()
            .and_then(|overrides| overrides.edit.as_ref())
            .filter(|(override_index, _)| *override_index == index)
            .map(|(_, spec)| spec.clone());
        let edit_open = edit_override.is_some();
        let edit_rule = edit_override.unwrap_or_else(|| rule.clone());
        cards.push_str(&rule_card_html(
            index,
            rule,
            &edit_rule,
            can_manage,
            &action,
            &doc.base_commit,
            edit_open,
        ));
    }
    let list_html = if doc.rules.is_empty() {
        "<p class=\"rules-empty field-hint\">No rules are configured for this repository.</p>"
            .to_string()
    } else {
        format!("<div class=\"rule-list\">{cards}</div>")
    };
    let create_html = if can_manage {
        format!(
            "<section class=\"creation-card settings-card rule-editor\" id=\"create-rule\">\
             <h2>Create rule</h2>\
             <form method=\"post\" action=\"{action}\" class=\"settings-form rule-form\">\
             <input type=\"hidden\" name=\"operation\" value=\"create\">\
             <input type=\"hidden\" name=\"base_commit\" value=\"{base_commit}\">\
             {fields}\
             <div class=\"form-actions\"><button type=\"submit\" class=\"btn btn-primary\">Create rule</button></div>\
             </form></section>",
            action = escape(&action),
            base_commit = escape(&doc.base_commit),
            fields = rule_form_fields_html("create", &create_rule),
        )
    } else {
        String::new()
    };
    let sidebar = repo_settings_sidebar_html(org, repo, "rules");
    let main = format!(
        "<div class=\"config-settings rules-page\">\
         {}<h1>Rules</h1>\
         <p class=\"field-hint\">{}</p>\
         {}{}{}</div>",
        banner, description, error_html, list_html, create_html
    );
    let body = format!("{}{}", header, settings_layout_html(&sidebar, &main));
    let status = error
        .as_ref()
        .map(|(status, _)| *status)
        .unwrap_or(StatusCode::OK);
    html_response(
        status,
        &document_page(
            state,
            &format!("{}/{} — Rules", org.name, repo.name),
            identity,
            Some(PageContext::Repo {
                org: &org.name,
                repo: &repo.name,
                suffix: Some("Rules"),
            }),
            &body,
        ),
    )
}

fn rule_card_html(
    index: usize,
    rule: &RuleSpec,
    edit_rule: &RuleSpec,
    can_manage: bool,
    action: &str,
    base_commit: &str,
    edit_open: bool,
) -> String {
    let patterns_html = |patterns: &[String]| {
        if patterns.is_empty() {
            "<span class=\"field-hint\">None</span>".to_string()
        } else {
            patterns
                .iter()
                .map(|pattern| format!("<code>{}</code>", escape(pattern)))
                .collect::<Vec<_>>()
                .join(" ")
        }
    };
    let enforcement_label = match rule.enforcement {
        RuleEnforcement::Active => "Active",
        RuleEnforcement::Disabled => "Disabled",
    };
    let enforcement_class = match rule.enforcement {
        RuleEnforcement::Active => "badge rule-enforcement-active",
        RuleEnforcement::Disabled => "badge badge-warning rule-enforcement-disabled",
    };
    let flag_html = |label: &str, value: bool| {
        format!(
            "<label class=\"checkbox-field\"><input type=\"checkbox\" disabled{}><span>{}</span></label>",
            if value { " checked" } else { "" },
            label
        )
    };
    let metadata_html = match &rule.commit_metadata {
        None => "None".to_string(),
        Some(metadata) => {
            let fields: [(&str, &[String]); 6] = [
                ("author email", &metadata.author_email),
                ("committer email", &metadata.committer_email),
                ("author name", &metadata.author_name),
                ("committer name", &metadata.committer_name),
                ("message subject", &metadata.message_subject),
                ("message body", &metadata.message_body),
            ];
            let parts = fields
                .into_iter()
                .filter(|(_, patterns)| !patterns.is_empty())
                .map(|(label, patterns)| {
                    format!(
                        "<span class=\"rule-metadata-field\"><strong>{label}:</strong> {}</span>",
                        patterns_html(patterns)
                    )
                })
                .collect::<Vec<_>>();
            if parts.is_empty() {
                "None".to_string()
            } else {
                parts.join(" ")
            }
        }
    };
    let manage_html = if can_manage {
        format!(
            "<details class=\"rule-edit\"{open}><summary>Edit rule</summary>\
             <form method=\"post\" action=\"{action}\" class=\"settings-form rule-form\">\
             <input type=\"hidden\" name=\"operation\" value=\"update\">\
             <input type=\"hidden\" name=\"rule_index\" value=\"{index}\">\
             <input type=\"hidden\" name=\"original_name\" value=\"{original_name}\">\
             <input type=\"hidden\" name=\"base_commit\" value=\"{base_commit}\">\
             {fields}\
             <div class=\"form-actions\"><button type=\"submit\" class=\"btn btn-primary\">Save rule</button></div>\
             </form></details>\
             <form method=\"post\" action=\"{action}\" class=\"rule-delete-form\">\
             <input type=\"hidden\" name=\"operation\" value=\"delete\">\
             <input type=\"hidden\" name=\"rule_index\" value=\"{index}\">\
             <input type=\"hidden\" name=\"rule_name\" value=\"{rule_name}\">\
             <input type=\"hidden\" name=\"base_commit\" value=\"{base_commit}\">\
             <button type=\"submit\" class=\"btn btn-sm rule-delete-button\">Delete rule</button>\
             </form>",
            open = if edit_open { " open" } else { "" },
            action = escape(action),
            index = index,
            original_name = escape(&rule.name),
            base_commit = escape(base_commit),
            fields = rule_form_fields_html(&format!("edit-{index}"), edit_rule),
            rule_name = escape(&rule.name),
        )
    } else {
        String::new()
    };
    format!(
        "<article class=\"rule-card\" data-rule-index=\"{index}\" data-rule-name=\"{name}\">\
         <div class=\"rule-card-head\"><h2 class=\"rule-name\">{name}</h2><span class=\"{enforcement_class}\">{enforcement_label}</span></div>\
         <dl class=\"rule-facts\">\
         <div class=\"rule-fact\"><dt>Default branch</dt><dd>{default_branch}</dd></div>\
         <div class=\"rule-fact\"><dt>Branch patterns</dt><dd>{branch_patterns}</dd></div>\
         <div class=\"rule-fact\"><dt>Tag patterns</dt><dd>{tag_patterns}</dd></div>\
         <div class=\"rule-fact\"><dt>Exclusions</dt><dd>{exclude}</dd></div>\
         </dl>\
         <div class=\"rule-flags\" aria-label=\"Restrictions\">{flags}</div>\
         <div class=\"rule-regexes\">\
         <div class=\"rule-regex-row\"><strong>Branch name regexes</strong> {branch_name_patterns}</div>\
         <div class=\"rule-regex-row\"><strong>Commit metadata regexes</strong> {metadata}</div>\
         </div>{manage_html}</article>",
        name = escape(&rule.name),
        enforcement_class = enforcement_class,
        enforcement_label = enforcement_label,
        default_branch = if rule.default_branch { "Yes" } else { "No" },
        branch_patterns = patterns_html(&rule.branch_patterns),
        tag_patterns = patterns_html(&rule.tag_patterns),
        exclude = patterns_html(&rule.exclude),
        flags = [
            flag_html("Block force pushes", rule.block_force_push),
            flag_html("Restrict creations", rule.restrict_creations),
            flag_html("Restrict updates", rule.restrict_updates),
            flag_html("Restrict deletions", rule.restrict_deletions),
        ]
        .join(""),
        branch_name_patterns = patterns_html(&rule.branch_name_patterns),
        metadata = metadata_html,
        manage_html = manage_html,
    )
}

fn rule_form_fields_html(prefix: &str, rule: &RuleSpec) -> String {
    let field_id = |name: &str| format!("{prefix}-{name}");
    let active_selected = if rule.enforcement == RuleEnforcement::Active {
        " selected"
    } else {
        ""
    };
    let disabled_selected = if rule.enforcement == RuleEnforcement::Disabled {
        " selected"
    } else {
        ""
    };
    let checkbox = |name: &str, label: &str, checked: bool| {
        format!(
            "<label class=\"checkbox-field\" for=\"{id}\"><input type=\"hidden\" name=\"{name}\" value=\"false\"><input id=\"{id}\" type=\"checkbox\" name=\"{name}\" value=\"true\"{checked}><span>{label}</span></label>",
            id = escape(&field_id(name)),
            name = name,
            checked = if checked { " checked" } else { "" },
            label = label,
        )
    };
    let textarea = |name: &str, label: &str, values: &[String], placeholder: &str, hint: &str| {
        format!(
            "<div class=\"form-field\"><label class=\"field-label\" for=\"{id}\">{label}</label><textarea class=\"form-control\" id=\"{id}\" name=\"{name}\" rows=\"3\" placeholder=\"{placeholder}\">{content}</textarea><span class=\"field-hint\">{hint}</span></div>",
            id = escape(&field_id(name)),
            label = label,
            name = name,
            placeholder = escape(placeholder),
            content = escape(&values.join("\n")),
            hint = hint,
        )
    };
    let metadata = rule.commit_metadata.clone().unwrap_or_default();
    format!(
        "<div class=\"rule-form-grid\">\
         <div class=\"form-field\"><label class=\"field-label\" for=\"{name_id}\">Name</label><input class=\"form-control\" id=\"{name_id}\" name=\"name\" type=\"text\" value=\"{name}\" placeholder=\"protect-default\"></div>\
         <div class=\"form-field\"><label class=\"field-label\" for=\"{enforcement_id}\">Enforcement</label><select class=\"form-control\" id=\"{enforcement_id}\" name=\"enforcement\"><option value=\"active\"{active_selected}>Active</option><option value=\"disabled\"{disabled_selected}>Disabled</option></select></div>\
         </div>\
         <fieldset class=\"rule-fieldset\"><legend>Targets</legend>{default_branch}{branch_patterns}{tag_patterns}{exclude}</fieldset>\
         <fieldset class=\"rule-fieldset\"><legend>Restrictions</legend><div class=\"rule-checkbox-grid\">{block_force_push}{restrict_creations}{restrict_updates}{restrict_deletions}</div></fieldset>\
         {branch_name_patterns}\
         <fieldset class=\"rule-fieldset\"><legend>Commit metadata regexes</legend><div class=\"rule-form-grid\">{author_email}{committer_email}{author_name}{committer_name}{message_subject}{message_body}</div></fieldset>",
        name_id = escape(&field_id("name")),
        name = escape(&rule.name),
        enforcement_id = escape(&field_id("enforcement")),
        active_selected = active_selected,
        disabled_selected = disabled_selected,
        default_branch = checkbox("default_branch", "Default branch", rule.default_branch),
        branch_patterns = textarea(
            "branch_patterns",
            "Branch patterns",
            &rule.branch_patterns,
            "release/*",
            "One glob per line, without <code>refs/heads/</code>.",
        ),
        tag_patterns = textarea(
            "tag_patterns",
            "Tag patterns",
            &rule.tag_patterns,
            "v*",
            "One glob per line, without <code>refs/tags/</code>.",
        ),
        exclude = textarea(
            "exclude",
            "Exclusions",
            &rule.exclude,
            "refs/heads/release/next",
            "One full ref pattern per line, starting with <code>refs/</code>.",
        ),
        block_force_push = checkbox(
            "block_force_push",
            "Block force pushes",
            rule.block_force_push
        ),
        restrict_creations = checkbox(
            "restrict_creations",
            "Restrict creations",
            rule.restrict_creations
        ),
        restrict_updates = checkbox(
            "restrict_updates",
            "Restrict updates",
            rule.restrict_updates
        ),
        restrict_deletions = checkbox(
            "restrict_deletions",
            "Restrict deletions",
            rule.restrict_deletions
        ),
        branch_name_patterns = textarea(
            "branch_name_patterns",
            "Branch name regexes",
            &rule.branch_name_patterns,
            "^feature/[a-z0-9._-]+$",
            "Full-match regexes, one per line; requires a branch target.",
        ),
        author_email = textarea(
            "author_email",
            "Author email regexes",
            &metadata.author_email,
            "^[^@]+@example\\.com$",
            "One full-match regex per line."
        ),
        committer_email = textarea(
            "committer_email",
            "Committer email regexes",
            &metadata.committer_email,
            "",
            "One full-match regex per line."
        ),
        author_name = textarea(
            "author_name",
            "Author name regexes",
            &metadata.author_name,
            "",
            "One full-match regex per line."
        ),
        committer_name = textarea(
            "committer_name",
            "Committer name regexes",
            &metadata.committer_name,
            "",
            "One full-match regex per line."
        ),
        message_subject = textarea(
            "message_subject",
            "Message subject regexes",
            &metadata.message_subject,
            "^(feat|fix): .+",
            "One full-match regex per line."
        ),
        message_body = textarea(
            "message_body",
            "Message body regexes",
            &metadata.message_body,
            "",
            "One full-match regex per line."
        ),
    )
}

fn form_pattern_list(pairs: &[(String, String)], key: &str) -> Vec<String> {
    let mut values = Vec::new();
    for raw in form_values(pairs, key) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                values.push(trimmed.to_string());
            }
        }
    }
    values
}

fn parse_rule_form(pairs: &[(String, String)]) -> Result<RuleSpec, String> {
    let name = form_value(pairs, "name")
        .unwrap_or_default()
        .trim()
        .to_string();
    let enforcement = match form_value(pairs, "enforcement")
        .unwrap_or_else(|| "active".to_string())
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "active" | "" => RuleEnforcement::Active,
        "disabled" => RuleEnforcement::Disabled,
        other => {
            return Err(format!(
                "invalid enforcement `{other}`; use `active` or `disabled`"
            ));
        }
    };
    let metadata = CommitMetadataRule {
        author_email: form_pattern_list(pairs, "author_email"),
        committer_email: form_pattern_list(pairs, "committer_email"),
        author_name: form_pattern_list(pairs, "author_name"),
        committer_name: form_pattern_list(pairs, "committer_name"),
        message_subject: form_pattern_list(pairs, "message_subject"),
        message_body: form_pattern_list(pairs, "message_body"),
    };
    Ok(RuleSpec {
        name,
        enforcement,
        default_branch: form_bool(pairs, "default_branch"),
        branch_patterns: form_pattern_list(pairs, "branch_patterns"),
        tag_patterns: form_pattern_list(pairs, "tag_patterns"),
        exclude: form_pattern_list(pairs, "exclude"),
        block_force_push: form_bool(pairs, "block_force_push"),
        restrict_creations: form_bool(pairs, "restrict_creations"),
        restrict_updates: form_bool(pairs, "restrict_updates"),
        restrict_deletions: form_bool(pairs, "restrict_deletions"),
        branch_name_patterns: form_pattern_list(pairs, "branch_name_patterns"),
        commit_metadata: if metadata.is_empty() {
            None
        } else {
            Some(metadata)
        },
    })
}

fn find_rule_index(pairs: &[(String, String)], rules: &[RuleSpec]) -> Result<usize, String> {
    if let Some(raw) = form_value_alias(pairs, &["rule_index", "index"])
        && !raw.trim().is_empty()
    {
        return raw
            .trim()
            .parse::<usize>()
            .map_err(|_| format!("invalid rule index `{raw}`"));
    }
    if let Some(name) = form_value_alias(pairs, &["original_name", "rule_name", "name"]) {
        let name = name.trim();
        if !name.is_empty() {
            return rules
                .iter()
                .position(|rule| rule.name == name)
                .ok_or_else(|| format!("rule `{name}` not found"));
        }
    }
    Err("missing rule index or name".to_string())
}

fn command_section(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> String {
    let server = state.public_url.trim_end_matches('/');
    let issuer = state.oidc_issuer.trim_end_matches('/');
    let client_id = &state.oidc_client_id;
    let audience = &state.oidc_audience;
    let org_name = &org.name;
    let repo_name = &repo.name;
    let clone_url = format!("{server}/{org_name}/{repo_name}.git");
    let login_rw = format!(
        "grit --server {server} login --issuer {issuer} --client-id {client_id} --audience {audience} --scope 'repo:read repo:write'"
    );
    let login_ro = format!(
        "grit --server {server} login --issuer {issuer} --client-id {client_id} --audience {audience} --scope 'repo:read'"
    );
    let git_config =
        format!("git config --global credential.{server}.helper '!grit git-credential'");
    let clone = format!("git clone {clone_url}");
    let remote = format!("git remote add grit {clone_url}");
    let whoami = format!("grit --server {server} whoami");
    let show = format!("grit --server {server} repo show --org {org_name} --name {repo_name}");
    let refs = format!("grit --server {server} refs --org {org_name} --repo {repo_name}");
    let identity_line = if identity.anonymous {
        "<p>Not signed in. <a href=\"/login\">Sign in</a>.</p>".to_string()
    } else {
        format!(
            "<p>Signed in as <code>{}</code>.</p>",
            escape(&identity.subject)
        )
    };
    format!(
        "<section id=\"command-line\" class=\"sidebar-card command-line\"><h2>Command line</h2>{identity_line}\
         <h3>Log in with read and write access</h3><pre><code>{}</code></pre>\
         <h3>Log in with read-only access</h3><pre><code>{}</code></pre>\
         <h3>Configure Git credentials</h3><pre><code>{}</code></pre>\
         <h3>Clone or add this repository as a remote</h3><pre><code>{}\n{}</code></pre>\
         <h3>API for this repository</h3><pre><code>{}\n{}\n{}</code></pre></section>",
        escape(&login_rw),
        escape(&login_ro),
        escape(&git_config),
        escape(&clone),
        escape(&remote),
        escape(&whoami),
        escape(&show),
        escape(&refs),
    )
}

fn render_access_error(
    state: &AppState,
    error: crate::server::ApiError,
    identity: &Identity,
) -> Response {
    let hide_unauthorized = state.gitops.hide_unauthorized_pages().unwrap_or(true);
    if hide_unauthorized
        && matches!(
            error.status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        )
    {
        return not_found_response(state, identity);
    }
    html_response(
        error.status,
        &page(
            state,
            "Access denied",
            Some(identity),
            &format!("<p>{}</p>", escape(&error.message)),
        ),
    )
}

struct SpecialDoc {
    key: &'static str,
    label: &'static str,
    primary: &'static str,
    stem: &'static str,
}

const SPECIAL_DOCS: [SpecialDoc; 3] = [
    SpecialDoc {
        key: "readme",
        label: "README",
        primary: "README.md",
        stem: "README",
    },
    SpecialDoc {
        key: "license",
        label: "LICENSE",
        primary: "LICENSE.md",
        stem: "LICENSE",
    },
    SpecialDoc {
        key: "contributing",
        label: "CONTRIBUTING",
        primary: "CONTRIBUTING.md",
        stem: "CONTRIBUTING",
    },
];

struct SelectedDoc {
    filename: String,
    kind: DocKind,
    text: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DocKind {
    Markdown,
    Plaintext,
}

fn select_doc_candidates(doc: &SpecialDoc, entries: &[TreeEntryView]) -> Vec<(String, DocKind)> {
    let mut root_files = entries
        .iter()
        .filter(|entry| entry.kind == "blob" && !entry.path.contains('/'))
        .map(|entry| entry.path.clone())
        .collect::<Vec<_>>();
    root_files.sort_by_key(|name| name.to_ascii_lowercase());
    let mut candidates = Vec::new();
    let primary_lower = doc.primary.to_ascii_lowercase();
    if let Some(name) = root_files
        .iter()
        .find(|name| name.to_ascii_lowercase() == primary_lower)
    {
        candidates.push((name.clone(), DocKind::Markdown));
    }
    let stem_lower = doc.stem.to_ascii_lowercase();
    if let Some(name) = root_files
        .iter()
        .find(|name| name.to_ascii_lowercase() == stem_lower)
    {
        candidates.push((name.clone(), DocKind::Plaintext));
    }
    let extension_prefix = format!("{stem_lower}.");
    for name in &root_files {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with(&extension_prefix)
            && lower.len() > extension_prefix.len()
            && lower != primary_lower
        {
            candidates.push((name.clone(), DocKind::Plaintext));
        }
    }
    candidates
}

async fn load_doc(
    state: &AppState,
    repo: &RepoRecord,
    target: &RevisionTarget,
    filename: String,
    kind: DocKind,
) -> Option<SelectedDoc> {
    let spec = format!("{}:{}", target.spec(), filename);
    let blob = state
        .backend
        .get_blob(&repo.storage_key, &spec)
        .await
        .ok()?;
    if blob.bytes.contains(&0) {
        return None;
    }
    let text = String::from_utf8(blob.bytes).ok()?;
    Some(SelectedDoc {
        filename,
        kind,
        text,
    })
}

async fn load_first_doc(
    state: &AppState,
    repo: &RepoRecord,
    target: &RevisionTarget,
    candidates: Vec<(String, DocKind)>,
) -> Option<SelectedDoc> {
    for (filename, kind) in candidates {
        if let Some(selected) = load_doc(state, repo, target, filename, kind).await {
            return Some(selected);
        }
    }
    None
}

async fn docs_section(
    state: &AppState,
    org: &OrgRecord,
    repo: &RepoRecord,
    target: &RevisionTarget,
    entries: &[TreeEntryView],
) -> Option<String> {
    let mut docs: Vec<(String, String, SelectedDoc)> = Vec::new();
    for doc in &SPECIAL_DOCS {
        if let Some(selected) =
            load_first_doc(state, repo, target, select_doc_candidates(doc, entries)).await
        {
            docs.push((doc.key.to_string(), doc.label.to_string(), selected));
        }
        if doc.key == "license" {
            let mut variants = entries
                .iter()
                .filter(|entry| {
                    entry.kind == "blob"
                        && !entry.path.contains('/')
                        && entry.path.to_ascii_uppercase().starts_with("LICENSE-")
                })
                .map(|entry| entry.path.clone())
                .collect::<Vec<_>>();
            variants.sort_by_key(|name| name.to_ascii_lowercase());
            for filename in variants {
                let label = filename
                    .rsplit_once('.')
                    .map_or_else(|| filename.clone(), |(stem, _)| stem.to_string())
                    .to_ascii_uppercase();
                let Some(selected) =
                    load_doc(state, repo, target, filename, DocKind::Plaintext).await
                else {
                    continue;
                };
                let count = docs
                    .iter()
                    .filter(|(key, _, _)| key == "license" || key.starts_with("license-"))
                    .count();
                let key = if count == 0 {
                    "license".to_string()
                } else {
                    format!("license-{}", count + 1)
                };
                docs.push((key, label, selected));
            }
        }
    }
    if docs.is_empty() {
        return None;
    }
    let mut tabs = String::new();
    let mut panels = String::new();
    for (index, (key, label, selected)) in docs.iter().enumerate() {
        let active = if index == 0 { " active" } else { "" };
        let hidden = if index == 0 { "" } else { " hidden" };
        let raw_url = format!(
            "/api/v1/orgs/{}/repos/{}/blob?ref={}&path={}",
            escape_url(&org.name),
            escape_url(&repo.name),
            escape_url(target.spec()),
            escape_url(&selected.filename)
        );
        let panel_id = format!("doc-panel-{key}");
        tabs.push_str(&format!(
            "<button type=\"button\" class=\"readme-tab{}\" role=\"tab\" aria-selected=\"{}\" aria-controls=\"{}\" data-doc-tab=\"{}\" data-doc-target=\"{}\" data-doc-raw=\"{}\">{}</button>",
            active,
            if index == 0 { "true" } else { "false" },
            panel_id,
            key,
            panel_id,
            escape(&raw_url),
            escape(label)
        ));
        let body = match selected.kind {
            DocKind::Markdown => format!(
                "<div class=\"markdown-body\" role=\"tabpanel\" id=\"{}\"{}>{}</div>",
                panel_id,
                hidden,
                render_markdown(&selected.text)
            ),
            DocKind::Plaintext => format!(
                "<div class=\"plaintext-body\" role=\"tabpanel\" id=\"{}\"{}><pre class=\"readme-plaintext\">{}</pre></div>",
                panel_id,
                hidden,
                escape(&selected.text)
            ),
        };
        panels.push_str(&body);
    }
    let first_raw = docs
        .first()
        .map(|(_, _, selected)| {
            format!(
                "/api/v1/orgs/{}/repos/{}/blob?ref={}&path={}",
                escape_url(&org.name),
                escape_url(&repo.name),
                escape_url(target.spec()),
                escape_url(&selected.filename)
            )
        })
        .unwrap_or_default();
    let section_id = if docs.iter().any(|(key, _, _)| key == "readme") {
        "readme"
    } else {
        "project-docs"
    };
    Some(format!(
        "<section id=\"{section_id}\" class=\"readme-box\">\
         <div class=\"readme-header\"><div class=\"readme-tabs\" role=\"tablist\">{tabs}</div>\
         <div class=\"readme-actions\"><a id=\"doc-raw\" class=\"btn btn-sm\" href=\"{}\">Raw</a></div></div>\
         {panels}</section>",
        escape(&first_raw)
    ))
}

fn render_markdown(markdown: &str) -> String {
    let mut options = comrak::Options::default();
    // GitHub-flavoured Markdown extensions.
    options.extension.table = true;
    options.extension.strikethrough = true;
    options.extension.autolink = true;
    options.extension.tasklist = true;
    options.extension.footnotes = true;
    options.extension.alerts = true;
    options.extension.header_id_prefix = Some("user-content-".to_string());
    options.extension.header_id_prefix_in_href = true;
    options.render.gfm_quirks = true;
    // Never emit raw HTML or dangerous link destinations; show source HTML as
    // escaped text instead, matching the previous safe renderer.
    options.render.r#unsafe = false;
    options.render.escape = true;
    let rendered = comrak::markdown_to_html(markdown, &options);
    add_left_heading_anchors(&rendered)
}

fn add_left_heading_anchors(html: &str) -> String {
    let mut output = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(start) = rest.find("<h") {
        let bytes = rest.as_bytes();
        let Some(level_byte) = bytes.get(start + 2) else {
            break;
        };
        if !(b'1'..=b'6').contains(level_byte) {
            output.push_str(&rest[..start + 2]);
            rest = &rest[start + 2..];
            continue;
        }
        let Some(open_end_rel) = rest[start + 3..].find('>') else {
            break;
        };
        let open_end = start + 3 + open_end_rel;
        let level = level_byte - b'0';
        let closing = format!("</h{level}>");
        let Some(close_start) = rest[open_end + 1..]
            .find(&closing)
            .map(|i| i + open_end + 1)
        else {
            output.push_str(&rest[..open_end + 1]);
            rest = &rest[open_end + 1..];
            continue;
        };
        let inner = &rest[open_end + 1..close_start];
        let Some(anchor_start) = inner.rfind("<a href=\"") else {
            output.push_str(&rest[..close_start + closing.len()]);
            rest = &rest[close_start + closing.len()..];
            continue;
        };
        let anchor = &inner[anchor_start..];
        if !anchor.contains("class=\"anchor\"") || !anchor.ends_with("</a>") {
            output.push_str(&rest[..close_start + closing.len()]);
            rest = &rest[close_start + closing.len()..];
            continue;
        }
        let href_start = anchor_start + "<a href=\"".len();
        let Some(href_end) = inner[href_start..].find('"').map(|i| i + href_start) else {
            output.push_str(&rest[..close_start + closing.len()]);
            rest = &rest[close_start + closing.len()..];
            continue;
        };
        let href = &inner[href_start..href_end];
        output.push_str(&rest[..open_end + 1]);
        output.push_str(&format!(
            "<a class=\"heading-anchor\" href=\"{}\" aria-label=\"Link to this heading\">#</a>",
            escape(href)
        ));
        output.push_str(&inner[..anchor_start]);
        output.push_str(&closing);
        rest = &rest[close_start + closing.len()..];
    }
    output.push_str(rest);
    output
}

fn normalize_repo_path(path: &str) -> Result<String, String> {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let segments = trimmed.split('/').collect::<Vec<_>>();
    if segments
        .iter()
        .any(|segment| segment.is_empty() || *segment == "." || *segment == "..")
    {
        return Err(format!("invalid repository path `{path}`"));
    }
    Ok(segments.join("/"))
}

async fn visible_refs_for(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Result<Vec<RefView>, BackendError> {
    let mut visible = Vec::new();
    for reference in state.backend.list_refs(&repo.storage_key).await?.refs {
        if evaluate_access(
            state,
            identity,
            org,
            Some(repo),
            Action::ContentsRead,
            Some(&reference.name),
        )
        .is_ok()
        {
            visible.push(reference);
        }
    }
    Ok(visible)
}

async fn fetch_commits(
    state: &AppState,
    repo: &RepoRecord,
    target: &RevisionTarget,
    limit: u32,
    path: Option<&str>,
) -> Vec<CommitView> {
    state
        .backend
        .list_commits(&repo.storage_key, target.spec(), limit, path, None)
        .await
        .map(|commits| commits.commits)
        .unwrap_or_default()
}

async fn resolve_collapsed_entries(
    state: &AppState,
    repo: &RepoRecord,
    target: &RevisionTarget,
    entries: Vec<TreeEntryView>,
) -> Vec<TreeEntryView> {
    let mut resolved = Vec::with_capacity(entries.len());
    for mut entry in entries {
        if entry.kind == "tree" {
            let mut depth = 0;
            loop {
                depth += 1;
                if depth > 64 {
                    break;
                }
                let Ok(tree) = state
                    .backend
                    .list_tree(&repo.storage_key, target.spec(), &entry.path, Some(1))
                    .await
                else {
                    break;
                };
                let children = tree
                    .entries
                    .into_iter()
                    .filter(|child| !(child.path == entry.path && child.kind == "tree"))
                    .collect::<Vec<_>>();
                if children.len() != 1 || children[0].kind != "tree" {
                    break;
                }
                let child = &children[0];
                let next_path =
                    if let Some(relative) = child.path.strip_prefix(&format!("{}/", entry.path)) {
                        format!("{}/{}", entry.path, relative)
                    } else if child.path.starts_with(&format!("{}/", entry.path)) {
                        child.path.clone()
                    } else {
                        format!("{}/{}", entry.path, child.path.trim_start_matches('/'))
                    };
                if next_path == entry.path {
                    break;
                }
                entry.path = next_path;
                entry.object_id = child.object_id.clone();
            }
        }
        resolved.push(entry);
    }
    resolved
}

async fn entry_commits(
    state: &AppState,
    repo: &RepoRecord,
    target: &RevisionTarget,
    entries: &[TreeEntryView],
    fallback: Option<&CommitView>,
) -> Vec<Option<CommitView>> {
    let mut result = Vec::with_capacity(entries.len());
    for entry in entries {
        let commit = state
            .backend
            .list_commits(&repo.storage_key, target.spec(), 1, Some(&entry.path), None)
            .await
            .ok()
            .and_then(|commits| commits.commits.into_iter().next())
            .or_else(|| fallback.cloned());
        result.push(commit);
    }
    result
}

fn ref_label(reference: &str) -> String {
    if let Some(name) = reference.strip_prefix("refs/heads/") {
        name.to_string()
    } else if let Some(name) = reference.strip_prefix("refs/tags/") {
        name.to_string()
    } else if reference.len() > 12 {
        reference[..12].to_string()
    } else {
        reference.to_string()
    }
}

fn relative_time(timestamp: Option<i64>) -> String {
    let Some(timestamp) = timestamp else {
        return "recently".to_string();
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(timestamp);
    let delta = now.saturating_sub(timestamp);
    if delta < 60 {
        return "just now".to_string();
    }
    let (count, unit) = if delta < 3600 {
        (delta / 60, "minute")
    } else if delta < 86_400 {
        (delta / 3600, "hour")
    } else if delta < 7 * 86_400 {
        (delta / 86_400, "day")
    } else if delta < 30 * 86_400 {
        (delta / (7 * 86_400), "week")
    } else if delta < 365 * 86_400 {
        (delta / (30 * 86_400), "month")
    } else {
        (delta / (365 * 86_400), "year")
    };
    if count == 1 {
        format!("1 {unit} ago")
    } else {
        format!("{count} {unit}s ago")
    }
}

/// Wrap a relative duration in a `<time>` element carrying its epoch timestamp
/// so the browser can replace the title with a local-timezone tooltip.
fn relative_time_html(timestamp: Option<i64>) -> String {
    let Some(timestamp) = timestamp else {
        return escape(&relative_time(None));
    };
    format!(
        "<time class=\"relative-time\" data-relative-time data-timestamp=\"{timestamp}\" title=\"{}\">{}</time>",
        escape(&format_utc_tooltip(timestamp)),
        escape(&relative_time(Some(timestamp)))
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

fn utc_time_parts(timestamp: i64) -> (i64, u32, u32, u32, u32) {
    let days = timestamp.div_euclid(86_400);
    let seconds = timestamp.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = (seconds / 3_600) as u32;
    let minute = ((seconds % 3_600) / 60) as u32;
    (year, month, day, hour, minute)
}

fn format_utc_tooltip(timestamp: i64) -> String {
    let (year, month, day, hour, minute) = utc_time_parts(timestamp);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC+0")
}

/// Remove a leading generated `## What's Changed` heading so the release page
/// can render its own consistent `What's changed` section heading.
fn strip_leading_whats_changed_heading(markdown: &str) -> &str {
    let trimmed = markdown.trim_start();
    let hashes = trimmed.bytes().take_while(|byte| *byte == b'#').count();
    if !(1..=6).contains(&hashes) {
        return markdown;
    }
    let rest = &trimmed[hashes..];
    if !rest.starts_with(' ') && !rest.starts_with('\t') {
        return markdown;
    }
    let line_end = rest.find('\n').unwrap_or(rest.len());
    let heading = rest[..line_end]
        .trim()
        .trim_end_matches(':')
        .replace('\u{2019}', "'")
        .to_lowercase();
    if heading != "what's changed" && heading != "whats changed" {
        return markdown;
    }
    rest[line_end..].trim_start_matches(['\r', '\n'])
}

fn format_commit_date(timestamp: Option<i64>) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let Some(timestamp) = timestamp else {
        return "Unknown date".to_string();
    };
    let days = timestamp.div_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{} {}, {}",
        MONTHS
            .get(month.saturating_sub(1) as usize)
            .copied()
            .unwrap_or("Unknown"),
        day,
        year
    )
}

fn ref_url(org: &OrgRecord, repo: &RepoRecord, reference: &str, path: &str) -> String {
    repo_path_url(
        org,
        repo,
        &RevisionTarget::Ref(reference.to_string()),
        if path.is_empty() { None } else { Some(path) },
    )
}

fn ref_count_name(single: &str, plural: &str, count: usize) -> String {
    if count == 1 {
        single.to_string()
    } else {
        plural.to_string()
    }
}

fn branches_page_url(org: &OrgRecord, repo: &RepoRecord) -> String {
    format!(
        "/r/{}/{}/branches",
        escape_url(&org.name),
        escape_url(&repo.name)
    )
}

fn tags_page_url(org: &OrgRecord, repo: &RepoRecord) -> String {
    format!(
        "/r/{}/{}/tags",
        escape_url(&org.name),
        escape_url(&repo.name)
    )
}

fn releases_page_url(org: &OrgRecord, repo: &RepoRecord) -> String {
    format!(
        "/r/{}/{}/releases",
        escape_url(&org.name),
        escape_url(&repo.name)
    )
}

fn commits_page_url(org: &OrgRecord, repo: &RepoRecord, reference: &str, page: u32) -> String {
    let mut url = format!(
        "/r/{}/{}/commits?ref={}",
        escape_url(&org.name),
        escape_url(&repo.name),
        escape_url(reference)
    );
    if page > 1 {
        url.push_str(&format!("&page={page}"));
    }
    url
}

#[allow(clippy::too_many_arguments)]
fn repo_header_html(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    target: &RevisionTarget,
    visible_refs: &[RefView],
    active: &str,
    path: &str,
) -> String {
    let root_url = repo_path_url(org, repo, target, None);
    let commits_url = commits_page_url(org, repo, target.spec(), 1);
    let branches_url = branches_page_url(org, repo);
    let tags_url = tags_page_url(org, repo);
    let releases_url = releases_page_url(org, repo);
    let release_count = visible_release_count(state, identity, org, repo);
    let clone_url = format!(
        "{}/{}/{}.git",
        state.public_url.trim_end_matches('/'),
        org.name,
        repo.name
    );
    let branch_count = visible_refs
        .iter()
        .filter(|reference| reference.name.starts_with("refs/heads/"))
        .count();
    let tag_count = visible_refs
        .iter()
        .filter(|reference| reference.name.starts_with("refs/tags/"))
        .count();
    let branch_label = "Branches";
    let tag_label = "Tags";
    let mut badges = format!("<span class=\"badge\">{}</span>", escape(&repo.visibility));
    if repo.hidden {
        badges.push_str("<span class=\"badge badge-warning\">Hidden</span>");
    }
    if repo.archived {
        badges.push_str("<span class=\"badge\">Archived</span>");
    }
    let code_active = if active == "code" { " active" } else { "" };
    let commits_active = if active == "commits" { " active" } else { "" };
    let releases_active = if active == "releases" { " active" } else { "" };
    let branches_active = if active == "branches" { " active" } else { "" };
    let tags_active = if active == "tags" { " active" } else { "" };
    let settings_active = if matches!(active, "settings" | "rules" | "code" | "edit") {
        " active"
    } else {
        ""
    };
    let mut ref_links = String::new();
    for reference in visible_refs.iter().take(30) {
        let url = if active == "commits" {
            commits_page_url(org, repo, &reference.name, 1)
        } else if active == "code" || active == "branches" || active == "tags" {
            ref_url(org, repo, &reference.name, path)
        } else {
            ref_url(org, repo, &reference.name, "")
        };
        ref_links.push_str(&format!(
            "<a href=\"{}\"><code>{}</code></a>",
            escape(&url),
            escape(&reference.name)
        ));
    }
    let mut tabs = format!(
        "<nav class=\"repo-tabs\" aria-label=\"Repository\">\
         <a class=\"repo-tab{}\" href=\"{}\">{} Code</a>\
         <a class=\"repo-tab{}\" href=\"{}\">{} Commits</a>\
         <a class=\"repo-tab{}\" href=\"{}\">{} Releases <span class=\"counter\">{}</span></a>\
         <a class=\"repo-tab{}\" href=\"{}\">{} {} <span class=\"counter\">{}</span></a>\
         <a class=\"repo-tab{}\" href=\"{}\">{} {} <span class=\"counter\">{}</span></a>",
        code_active,
        escape(&root_url),
        icon("code"),
        commits_active,
        escape(&commits_url),
        icon("code"),
        releases_active,
        escape(&releases_url),
        icon("tag"),
        release_count,
        branches_active,
        escape(&branches_url),
        icon("branch"),
        branch_label,
        branch_count,
        tags_active,
        escape(&tags_url),
        icon("tag"),
        tag_label,
        tag_count
    );
    let settings_url = format!(
        "/r/{}/{}/settings",
        escape_url(&org.name),
        escape_url(&repo.name)
    );
    tabs.push_str(&format!(
        "<a class=\"repo-tab{settings_active}\" href=\"{}\">{} Settings</a>",
        icon("settings"),
        escape(&settings_url)
    ));
    tabs.push_str("</nav>");
    format!(
        "<header class=\"repo-header\">\
         <div class=\"repo-title-row\"><div class=\"repo-title\">{}<a href=\"{}\">{}</a>{}</div></div>\
         <div class=\"repo-tabs-row\">{}<div class=\"repo-header-controls\">\
         <details class=\"dropdown\"><summary class=\"btn\">{} <strong>{}</strong></summary>\
         <div class=\"dropdown-menu right\"><h3>Switch ref</h3>{}</div></details>\
         <div class=\"clone-inline\"><input id=\"clone-url\" type=\"text\" readonly aria-label=\"Clone URL\" value=\"{}\">\
         <button type=\"button\" class=\"btn btn-primary copy-button\" data-copy=\"#clone-url\">{} Copy</button></div>\
         </div></div></header>",
        icon("repo"),
        escape(&root_url),
        escape(&repo.name),
        badges,
        tabs,
        icon("branch"),
        escape(&ref_label(target.spec())),
        ref_links,
        escape(&clone_url),
        icon("copy")
    )
}

#[allow(clippy::too_many_arguments)]
fn file_box_html(
    org: &OrgRecord,
    repo: &RepoRecord,
    target: &RevisionTarget,
    path: &str,
    entries: &[TreeEntryView],
    commits: &[CommitView],
    row_commits: &[Option<CommitView>],
    show_parent: bool,
) -> String {
    let header_commit = commits.first();
    let header_author = header_commit
        .map(|commit| commit.author.name.clone())
        .unwrap_or_else(|| "grit".to_string());
    let header_summary = header_commit
        .map(|commit| commit.summary.clone())
        .unwrap_or_else(|| "No commits yet".to_string());
    let header_sha = header_commit
        .map(|commit| commit.id.get(..12).unwrap_or(&commit.id).to_string())
        .unwrap_or_default();
    let header_commit_url = header_commit.map(|commit| {
        format!(
            "/r/{}/{}/commit/{}",
            escape_url(&org.name),
            escape_url(&repo.name),
            escape_url(&commit.id)
        )
    });
    let header_summary_html = match &header_commit_url {
        Some(url) => format!(
            "<a href=\"{}\">{}</a>",
            escape(url),
            escape(&header_summary)
        ),
        None => escape(&header_summary),
    };
    let header_sha_html = match &header_commit_url {
        Some(url) => format!("<a href=\"{}\">{}</a>", escape(url), escape(&header_sha)),
        None => escape(&header_sha),
    };
    let header_time = header_commit
        .map(|commit| relative_time_html(commit.author.timestamp))
        .unwrap_or_else(|| "recently".to_string());
    let commit_count = if commits.len() >= 10 {
        "Recent commits".to_string()
    } else {
        format!(
            "{} {}",
            commits.len(),
            ref_count_name("Commit", "Commits", commits.len())
        )
    };
    let commits_url = commits_page_url(org, repo, target.spec(), 1);
    let mut output = format!(
        "<div class=\"file-box\"><div class=\"file-list-header\">\
         {}<span class=\"commit-author\">{}</span>\
         <span class=\"commit-summary\">{}</span>\
         <span class=\"commit-meta\"><span class=\"commit-sha\">{}</span><span>{}</span><span class=\"commit-count\"><a href=\"{}\">{}</a></span></span>\
         </div>",
        avatar_name_html(&header_author, "gh-avatar-sm"),
        escape(&header_author),
        header_summary_html,
        header_sha_html,
        header_time,
        escape(&commits_url),
        escape(&commit_count)
    );
    let prefix = if path.is_empty() {
        String::new()
    } else {
        format!("{path}/")
    };
    if show_parent {
        let parent = parent_path(path).unwrap_or_default();
        let parent_url = repo_path_url(
            org,
            repo,
            target,
            if parent.is_empty() {
                None
            } else {
                Some(&parent)
            },
        );
        output.push_str(&format!(
            "<a class=\"parent-row\" href=\"{}\">&larr; parent directory</a>",
            escape(&parent_url)
        ));
    }
    let mut row_count = 0;
    for (index, entry) in entries.iter().enumerate() {
        if !path.is_empty() && entry.path == path && entry.kind == "tree" {
            continue;
        }
        let relative = if prefix.is_empty() {
            entry.path.as_str()
        } else {
            entry.path.strip_prefix(&prefix).unwrap_or(&entry.path)
        };
        if relative.is_empty() {
            continue;
        }
        row_count += 1;
        let link = repo_path_url(org, repo, target, Some(&entry.path));
        let is_tree = entry.kind == "tree";
        let label = if is_tree {
            format!("{}/", escape(relative))
        } else {
            escape(relative)
        };
        let icon_html = if is_tree {
            format!("<span class=\"file-icon folder\">{}</span>", icon("folder"))
        } else {
            format!("<span class=\"file-icon\">{}</span>", icon("file"))
        };
        let commit = row_commits.get(index).and_then(|value| value.as_ref());
        let summary = commit
            .map(|commit| commit.summary.clone())
            .unwrap_or_else(|| header_summary.clone());
        let time = commit
            .map(|commit| relative_time_html(commit.author.timestamp))
            .unwrap_or_else(|| header_time.clone());
        output.push_str(&format!(
            "<div class=\"file-row\" data-file-row data-name=\"{}\">{}<a class=\"file-name\" href=\"{}\">{}</a><span class=\"file-commit\">{}</span><span class=\"file-time\">{}</span></div>",
            escape(relative),
            icon_html,
            escape(&link),
            label,
            escape(&summary),
            time
        ));
    }
    if row_count == 0 {
        output.push_str("<div class=\"empty-state\">This directory is empty.</div>");
    }
    output.push_str(
        "<div class=\"file-filter-empty\">No files match this filter in the current directory.</div></div>",
    );
    output
}

const MAX_NAMED_LANGUAGES: usize = 5;

fn language_distribution_html(stats: &[LanguageStat]) -> Option<String> {
    let mut rows = stats
        .iter()
        .filter(|stat| stat.code > 0)
        .map(|stat| (stat.name.clone(), stat.percentage))
        .collect::<Vec<_>>();
    if rows.is_empty() {
        return Some(
            "<section class=\"sidebar-card\"><h2>Languages</h2><p class=\"about-text\">Calculating language distribution…</p></section>"
                .to_string(),
        );
    }
    if rows.len() > MAX_NAMED_LANGUAGES {
        let rest = rows.split_off(MAX_NAMED_LANGUAGES);
        let percentage = rest.iter().map(|(_, percentage)| *percentage).sum();
        rows.push(("Other".to_string(), percentage));
    }

    let mut legend = String::new();
    for (name, percentage) in &rows {
        let color = language_color(name);
        legend.push_str(&format!(
            "<li><span class=\"language-dot\" style=\"background-color: {color}\"></span><span class=\"language-name\">{}</span><span class=\"language-percent\">{}</span></li>",
            escape(name),
            escape(&format_language_percentage(*percentage))
        ));
    }
    Some(format!(
        "<section class=\"sidebar-card\"><h2>Languages</h2>\
         <ul class=\"language-list\" aria-label=\"Languages\">{legend}</ul></section>"
    ))
}

fn format_language_percentage(percentage: f64) -> String {
    if percentage > 0.0 && percentage < 0.1 {
        "<0.1%".to_string()
    } else {
        format!("{percentage:.1}%")
    }
}

fn language_color(name: &str) -> &'static str {
    match name {
        "Rust" => "#dea584",
        "Python" => "#3572a5",
        "JavaScript" => "#f1e05a",
        "TypeScript" => "#3178c6",
        "Go" => "#00add8",
        "C" => "#555555",
        "C++" | "C/C++ Header" => "#f34b7d",
        "C#" => "#178600",
        "Java" => "#b07219",
        "Kotlin" => "#a97bff",
        "Ruby" => "#701516",
        "PHP" => "#4f5d95",
        "Swift" => "#f05138",
        "Scala" => "#c22d40",
        "Dart" => "#00b4ab",
        "Elixir" => "#6e4a7e",
        "Erlang" => "#b83998",
        "Haskell" => "#5e5086",
        "Lua" => "#000080",
        "Nix" => "#7e7eff",
        "Zig" => "#ec915c",
        "HTML" | "Go HTML" | "Ruby HTML" => "#e34c26",
        "CSS" => "#663399",
        "SCSS" => "#c6538c",
        "Sass" => "#a53b70",
        "Vue" => "#41b883",
        "Svelte" => "#ff3e00",
        "JSON" | "JSON5" => "#292929",
        "YAML" => "#cb171e",
        "TOML" => "#9c4221",
        "XML" | "SVG" | "XSD" | "XSLT" | "XHTML" => "#0060ac",
        "Markdown" | "ReStructuredText" | "AsciiDoc" => "#083fa1",
        "SQL" => "#e38c00",
        "Shell" | "Bourne Again Shell" | "Bourne Shell" | "zsh" | "Fish Shell" => "#89e051",
        "Dockerfile" => "#384d54",
        "Justfile" => "#384d54",
        "make" => "#427819",
        "Other" => "var(--border)",
        _ => {
            const FALLBACK: [&str; 10] = [
                "#e34c26", "#563d7c", "#178600", "#f18e33", "#89e051", "#b07219", "#a97bff",
                "#00add8", "#dea584", "#3178c6",
            ];
            let mut hash = 2_166_136_261u32;
            for byte in name.bytes() {
                hash = (hash ^ u32::from(byte)).wrapping_mul(16_777_619);
            }
            FALLBACK[(hash as usize) % FALLBACK.len()]
        }
    }
}

fn repo_about_card_html(org: &OrgRecord, repo: &RepoRecord) -> String {
    let description = if !repo.description.trim().is_empty() {
        escape(repo.description.trim())
    } else if !org.description.trim().is_empty() {
        escape(org.description.trim())
    } else {
        "No description provided.".to_string()
    };
    let mut meta = format!(
        "<li>{}<span><strong>{}</strong></span></li>\
         <li>{}<span>default branch <strong>{}</strong></span></li>",
        icon("eye"),
        escape(&repo.visibility),
        icon("branch"),
        escape(&repo.default_branch)
    );
    if repo.hidden {
        meta.push_str(&format!(
            "<li>{}<span><strong>Hidden</strong> underscore-prefixed repository</span></li>",
            icon("lock")
        ));
    }
    if repo.archived {
        meta.push_str("<li><strong>Archived</strong></li>");
    }
    format!(
        "<section class=\"sidebar-card\"><h2>About</h2><p class=\"about-text\">{}</p><ul class=\"sidebar-meta-list\">{}</ul></section>",
        description, meta
    )
}

async fn repo_languages_card_html(
    state: &AppState,
    repo: &RepoRecord,
    target: &RevisionTarget,
) -> Option<String> {
    let revision_commits = state
        .backend
        .list_commits(&repo.storage_key, target.spec(), 1, None, None)
        .await
        .ok()?;
    let commit = revision_commits.commits.first()?;
    let languages = crate::languages::repository_languages(state, repo, &commit.id);
    language_distribution_html(&languages)
}

fn repo_releases_card_html(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> String {
    let releases = state
        .store
        .list_releases(repo.id)
        .unwrap_or_default()
        .into_iter()
        .filter(|release| {
            let refname = format!("refs/tags/{}", release.tag_name);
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
        .collect::<Vec<_>>();
    let release_count = releases.len();
    let releases_url = releases_page_url(org, repo);
    let latest_release = releases
        .iter()
        .find(|release| {
            !release.draft
                && !release.prerelease
                && release.published_at.is_some()
                && releases
                    .iter()
                    .filter(|candidate| !candidate.draft && !candidate.prerelease)
                    .max_by_key(|candidate| {
                        (
                            candidate.published_at.unwrap_or(candidate.created_at),
                            candidate.id,
                        )
                    })
                    .is_some_and(|candidate| candidate.id == release.id)
        })
        .or_else(|| {
            releases
                .iter()
                .find(|release| !release.draft)
                .or_else(|| releases.first())
        });
    let mut release_card = format!(
        "<section class=\"sidebar-card\"><h2><a href=\"{}\">Releases</a> <span class=\"counter\">{}</span></h2>",
        escape(&releases_url),
        release_count
    );
    if let Some(release) = latest_release {
        let title = release_display_title(release);
        let release_url =
            crate::releases::release_html_path(&org.name, &repo.name, &release.tag_name);
        let badge = if release.latest {
            "<span class=\"badge release-badge-latest\">Latest</span>"
        } else if release.prerelease {
            "<span class=\"badge\">Pre-release</span>"
        } else if release.draft {
            "<span class=\"badge badge-warning\">Draft</span>"
        } else {
            ""
        };
        let time = if release.draft {
            format!("created {}", relative_time_html(Some(release.created_at)))
        } else {
            format!(
                "released {}",
                relative_time_html(release.published_at.or(Some(release.created_at)))
            )
        };
        let tag_html = if release_title_equals_tag(release) {
            String::new()
        } else {
            format!(" <code>{}</code>", escape(&release.tag_name))
        };
        release_card.push_str(&format!(
            "<div class=\"sidebar-release\"><span class=\"file-icon\">{}</span><div><a class=\"sidebar-release-title\" href=\"{}\">{}</a>{} {}</div></div><div class=\"sidebar-release-meta\"><span class=\"sidebar-release-time\">{}</span><a href=\"{}\">All releases</a></div>",
            icon("tag"),
            escape(&release_url),
            escape(&title),
            tag_html,
            badge,
            time,
            escape(&releases_url)
        ));
    } else {
        release_card.push_str("<p class=\"about-text\">No releases yet.</p>");
    }
    release_card.push_str("</section>");
    release_card
}

fn repo_contributors_card_html(commits: &[CommitView]) -> Option<String> {
    let mut contributors = Vec::new();
    for commit in commits {
        let name = commit.author.name.trim();
        if !name.is_empty() && !contributors.iter().any(|existing| existing == name) {
            contributors.push(name.to_string());
        }
    }
    if contributors.is_empty() {
        return None;
    }
    let mut list = String::new();
    for name in contributors {
        list.push_str(&format!(
            "<li class=\"contributor\">{}<span>{}</span></li>",
            avatar_name_html(&name, "gh-avatar-md"),
            escape(&name)
        ));
    }
    Some(format!(
        "<section class=\"sidebar-card\"><h2>Contributors</h2><ul class=\"contributor-list\">{}</ul></section>",
        list
    ))
}

async fn repo_sidebar_html(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    target: &RevisionTarget,
    _visible_refs: &[RefView],
    commits: &[CommitView],
) -> String {
    let components = state
        .gitops
        .repo_sidebar()
        .unwrap_or_else(|_| config_files::default_repo_sidebar());
    let mut seen = Vec::new();
    let mut output = String::new();
    for component in components {
        if seen.contains(&component) {
            continue;
        }
        seen.push(component);
        match component {
            RepoSidebarComponent::About => output.push_str(&repo_about_card_html(org, repo)),
            RepoSidebarComponent::Contributors => {
                if let Some(card) = repo_contributors_card_html(commits) {
                    output.push_str(&card);
                }
            }
            RepoSidebarComponent::Releases => {
                output.push_str(&repo_releases_card_html(state, identity, org, repo));
            }
            RepoSidebarComponent::Languages => {
                if let Some(card) = repo_languages_card_html(state, repo, target).await {
                    output.push_str(&card);
                }
            }
            RepoSidebarComponent::CommandLine => {
                output.push_str(&command_section(state, identity, org, repo));
            }
        }
    }
    output
}

async fn render_path(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    path: &str,
    target: &RevisionTarget,
) -> Response {
    match state
        .backend
        .list_tree(&repo.storage_key, target.spec(), path, Some(1))
        .await
    {
        Ok(tree) => {
            let visible_refs = visible_refs_for(state, identity, org, repo)
                .await
                .unwrap_or_default();
            let commits = fetch_commits(state, repo, target, 10, Some(path)).await;
            let entries = resolve_collapsed_entries(state, repo, target, tree.entries).await;
            let row_commits = entry_commits(state, repo, target, &entries, commits.first()).await;
            let mut main = breadcrumb_html(org, repo, target, path, true);
            main.push_str(&file_box_html(
                org,
                repo,
                target,
                path,
                &entries,
                &commits,
                &row_commits,
                true,
            ));
            let sidebar =
                repo_sidebar_html(state, identity, org, repo, target, &visible_refs, &commits)
                    .await;
            let body = format!(
                "{}<div class=\"repo-layout\"><div class=\"repo-main\">{}</div><aside class=\"repo-sidebar\">{}</aside></div>",
                repo_header_html(
                    state,
                    identity,
                    org,
                    repo,
                    target,
                    &visible_refs,
                    "code",
                    path
                ),
                main,
                sidebar
            );
            let title = format!("{}/{}/{}", org.name, repo.name, path);
            html_response(
                StatusCode::OK,
                &document_page(
                    state,
                    &title,
                    identity,
                    Some(PageContext::Repo {
                        org: &org.name,
                        repo: &repo.name,
                        suffix: Some(path),
                    }),
                    &body,
                ),
            )
        }
        Err(_) => render_blob(state, identity, org, repo, path, target).await,
    }
}

fn repo_path_url(
    org: &OrgRecord,
    repo: &RepoRecord,
    target: &RevisionTarget,
    path: Option<&str>,
) -> String {
    let mut url = format!(
        "/r/{}/{}?ref={}",
        escape_url(&org.name),
        escape_url(&repo.name),
        escape_url(target.spec())
    );
    if let Some(path) = path
        && !path.is_empty()
    {
        url.push_str("&path=");
        url.push_str(&escape_url(path));
    }
    url
}

fn parent_path(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    Some(
        path.rsplit_once('/')
            .map(|(parent, _)| parent.to_string())
            .unwrap_or_default(),
    )
}

fn breadcrumb_html(
    org: &OrgRecord,
    repo: &RepoRecord,
    target: &RevisionTarget,
    path: &str,
    is_tree: bool,
) -> String {
    let mut output = String::from("<nav class=\"breadcrumb\" aria-label=\"Breadcrumb\">");
    let root_url = repo_path_url(org, repo, target, None);
    output.push_str(&format!(
        "<a href=\"{}\">{}/{}</a>",
        escape(&root_url),
        escape(&org.name),
        escape(&repo.name)
    ));
    let mut prefix = String::new();
    for segment in path.split('/').filter(|segment| !segment.is_empty()) {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(segment);
        output.push_str(" / ");
        let is_final_file = prefix == path && !is_tree;
        if is_final_file {
            output.push_str(&format!("<strong>{}</strong>", escape(segment)));
        } else {
            let url = repo_path_url(org, repo, target, Some(&prefix));
            output.push_str(&format!(
                "<a href=\"{}\">{}</a>",
                escape(&url),
                escape(segment)
            ));
        }
    }
    output.push_str("</nav>");
    if let Some(parent) = parent_path(path) {
        let parent_url = repo_path_url(
            org,
            repo,
            target,
            if parent.is_empty() {
                None
            } else {
                Some(&parent)
            },
        );
        output.push_str(&format!(
            "<p class=\"parent\"><a href=\"{}\">&larr; parent directory</a></p>",
            escape(&parent_url)
        ));
    }
    output
}

async fn render_blob(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    path: &str,
    target: &RevisionTarget,
) -> Response {
    let spec = format!("{}:{}", target.spec(), path);
    match state.backend.get_blob(&repo.storage_key, &spec).await {
        Ok(blob) => {
            let visible_refs = visible_refs_for(state, identity, org, repo)
                .await
                .unwrap_or_default();
            let filename = path.rsplit('/').next().unwrap_or(path);
            let raw_url = format!(
                "/api/v1/orgs/{}/repos/{}/blob?ref={}&path={}",
                escape_url(&org.name),
                escape_url(&repo.name),
                escape_url(target.spec()),
                escape_url(path)
            );
            let content = if blob.bytes.contains(&0) {
                format!(
                    "<div class=\"blob-empty\">Binary object ({} bytes).</div>",
                    blob.size
                )
            } else {
                match String::from_utf8(blob.bytes) {
                    Ok(text) => format!("<pre>{}</pre>", escape(&text)),
                    Err(_) => format!(
                        "<div class=\"blob-empty\">Binary object ({} bytes).</div>",
                        blob.size
                    ),
                }
            };
            let body = format!(
                "{}{}<div class=\"blob-box\"><div class=\"blob-header\"><div class=\"blob-path\">{}<strong>{}</strong></div><div class=\"blob-actions\"><button type=\"button\" class=\"copy-button\" data-copy=\".blob-box pre\">{} Copy</button><a class=\"btn btn-sm\" href=\"{}\">Raw</a></div></div>{}</div>",
                repo_header_html(
                    state,
                    identity,
                    org,
                    repo,
                    target,
                    &visible_refs,
                    "code",
                    path
                ),
                breadcrumb_html(org, repo, target, path, false),
                icon("file"),
                escape(filename),
                icon("copy"),
                escape(&raw_url),
                content
            );
            let title = format!("{}/{} — {}", repo.org, repo.name, path);
            html_response(
                StatusCode::OK,
                &document_page(
                    state,
                    &title,
                    identity,
                    Some(PageContext::Repo {
                        org: &org.name,
                        repo: &repo.name,
                        suffix: Some(path),
                    }),
                    &body,
                ),
            )
        }
        Err(error) => match error {
            BackendError::TooLarge(size) => html_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &page(
                    state,
                    "Too large",
                    Some(identity),
                    &format!("<p>Object is {size} bytes.</p>"),
                ),
            ),
            _ => not_found_response(state, identity),
        },
    }
}

fn html_response(status: StatusCode, body: &str) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/html; charset=utf-8"),
    );
    (status, headers, body.to_string()).into_response()
}

fn site_settings(state: &AppState) -> SiteSettings {
    state.gitops.site_settings().unwrap_or_default()
}

fn page(state: &AppState, title: &str, identity: Option<&Identity>, body: &str) -> String {
    let identity = identity.cloned().unwrap_or_else(Identity::anonymous);
    document_page(
        state,
        title,
        &identity,
        None,
        &format!("<div class=\"simple-page\">{body}</div>"),
    )
}

const NOT_FOUND_POEM: &str = r#"<section class="not-found-page" aria-labelledby="not-found-title">
  <div class="not-found-code" aria-hidden="true">404</div>
  <h1 id="not-found-title" class="not-found-title">Not found</h1>
  <div class="not-found-poem" lang="zh">
    <div class="not-found-poem-title">寻隐者不遇</div>
    <div class="not-found-poem-author">贾岛</div>
    <p>松下问童子，<br>言师采药去。<br>只在此山中，<br>云深不知处。</p>
  </div>
  <p class="not-found-translation">Seeking the Hermit and Not Finding Him · Jia Dao<br>Under the pine I ask the boy, who says the master went to gather herbs. He is somewhere in these mountains, but the clouds are deep and I know not where.</p>
</section>"#;

fn not_found_response(state: &AppState, identity: &Identity) -> Response {
    html_response(
        StatusCode::NOT_FOUND,
        &document_page(state, "404 Not Found", identity, None, NOT_FOUND_POEM),
    )
}

enum PageContext<'a> {
    Plain(&'a str),
    Repo {
        org: &'a str,
        repo: &'a str,
        suffix: Option<&'a str>,
    },
}

fn header_context_html(context: Option<PageContext<'_>>) -> String {
    match context {
        None => String::new(),
        Some(PageContext::Plain(text)) => format!(
            "<span class=\"gh-header-context\"><span class=\"context-main\">{}</span></span>",
            escape(text)
        ),
        Some(PageContext::Repo { org, repo, suffix }) => {
            let mut html = format!(
                "<span class=\"gh-header-context\">\
                 <a href=\"/orgs/{}\">{}</a>\
                 <span class=\"context-sep\">/</span>\
                 <a href=\"/r/{}/{}\">{}</a>",
                escape_url(org),
                escape(org),
                escape_url(org),
                escape_url(repo),
                escape(repo)
            );
            if let Some(suffix) = suffix.filter(|suffix| !suffix.is_empty()) {
                html.push_str(&format!(
                    "<span class=\"context-sep\">/</span><span class=\"context-main\">{}</span>",
                    escape(suffix)
                ));
            }
            html.push_str("</span>");
            html
        }
    }
}

fn document_page(
    state: &AppState,
    title: &str,
    identity: &Identity,
    context: Option<PageContext<'_>>,
    body: &str,
) -> String {
    let site = site_settings(state);
    let brand = escape(&site.title);
    let version = env!("CARGO_PKG_VERSION");
    let logo_label = format!("{} home", brand);
    let site_description = escape(&site.description);
    let context_html = header_context_html(context);
    let account = if identity.anonymous {
        "<a class=\"btn btn-sm\" href=\"/login\">Sign in</a>".to_string()
    } else {
        format!(
            "<span class=\"gh-account\">{}<span>{}</span></span>\
             <a class=\"btn btn-sm\" href=\"/settings\">Settings</a>\
             <a class=\"btn btn-sm\" href=\"/logout\">Sign out</a>",
            identity_avatar_html(identity, "gh-avatar-sm"),
            escape(&identity_display(identity))
        )
    };
    let header_actions = format!("{}{}", header_create_menu(state, identity), account);
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"description\" content=\"{}\">\
         <title>{}</title>\
         <link rel=\"icon\" type=\"image/png\" sizes=\"32x32\" href=\"/ui/logo/32.png\">\
         <link rel=\"apple-touch-icon\" href=\"/ui/logo/128.png\">\
         <link rel=\"stylesheet\" href=\"/ui/site.css\">\
         <link rel=\"stylesheet\" href=\"/ui/editor.css\">\
         <script>(function(){{try{{var m=localStorage.getItem('grit-theme-mode')||'single';var t=localStorage.getItem('grit-theme')||'light';if(m==='system'){{t=window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';}}document.documentElement.setAttribute('data-theme',t);}}catch(e){{}}}})();</script>\
         </head><body>\
         <header class=\"gh-header\"><div class=\"gh-header-inner\">\
         <a class=\"gh-logo\" href=\"/\" aria-label=\"{}\"><img class=\"gh-logo-img\" src=\"/ui/logo/32.png\" srcset=\"/ui/logo/32.png 1x, /ui/logo/64.png 2x\" width=\"32\" height=\"32\" alt=\"\"></a>\
         <a class=\"gh-brand\" href=\"/\">{}</a><span class=\"gh-version\">v{}</span>{}\
         <div class=\"gh-header-actions\">{}</div>\
         </div></header>\
         <main class=\"gh-main\">{}</main>\
         <script src=\"/ui/site.js\" defer></script>\
         </body></html>",
        site_description,
        escape(title),
        logo_label,
        brand,
        version,
        context_html,
        header_actions,
        body
    )
}

fn header_create_menu(state: &AppState, identity: &Identity) -> String {
    if identity.anonymous {
        return String::new();
    }
    let can_create_repo = repo_creatable_orgs(state, identity)
        .map(|orgs| !orgs.is_empty())
        .unwrap_or(false);
    let can_create_org = identity_manages_any_org(state, identity).unwrap_or(false);
    if !can_create_repo && !can_create_org {
        return String::new();
    }
    let mut entries = String::new();
    if can_create_repo {
        entries.push_str(&format!(
            "<a href=\"/new\">{} New repository</a>",
            icon("repo")
        ));
    }
    if can_create_org {
        entries.push_str(&format!(
            "<a href=\"/new/org\">{} New organization</a>",
            icon("building")
        ));
    }
    format!(
        "<details class=\"dropdown create-dropdown\">\
         <summary class=\"btn btn-sm create-button\" aria-label=\"Create new\">{}<span class=\"sr-only\">Create new</span></summary>\
         <div class=\"dropdown-menu right\"><h3>Create new</h3>{}</div>\
         </details>",
        icon("plus"),
        entries
    )
}

fn identity_display(identity: &Identity) -> String {
    identity.display_name()
}

fn identity_handle(identity: &Identity) -> String {
    identity
        .preferred_username
        .clone()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| identity.subject.clone())
}

fn identity_avatar_html(identity: &Identity, class: &str) -> String {
    if let Some(key) = identity.avatar_key.as_deref().filter(|key| !key.is_empty()) {
        format!(
            "<img class=\"gh-avatar gh-avatar-img {class}\" src=\"/ui/avatar/{}\" alt=\"\">",
            escape_url(key)
        )
    } else {
        format!(
            "<span class=\"gh-avatar {class}\" aria-hidden=\"true\">{}</span>",
            escape(&identity_initial(identity))
        )
    }
}

fn initial_from_name(name: &str) -> String {
    name.chars()
        .find(|character| character.is_alphanumeric())
        .map(|character| character.to_uppercase().collect())
        .unwrap_or_else(|| "?".to_string())
}

fn identity_initial(identity: &Identity) -> String {
    initial_from_name(&identity_display(identity))
}

fn avatar_name_html(name: &str, class: &str) -> String {
    let initial = name
        .chars()
        .find(|character| character.is_alphanumeric())
        .map(|character| character.to_uppercase().collect::<String>())
        .unwrap_or_else(|| "?".to_string());
    format!(
        "<span class=\"gh-avatar {class}\">{}</span>",
        escape(&initial)
    )
}

// Repository, branch, tag and edit icons are from Font Awesome Free 6.7.2
// (https://fontawesome.com, icons CC BY 4.0).
fn icon(name: &str) -> &'static str {
    match name {
        "repo" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 448 512\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M0 96C0 43 43 0 96 0l96 0 0 190.7c0 13.4 15.5 20.9 26 12.5L272 160l54 43.2c10.5 8.4 26 .9 26-12.5L352 0l32 0 32 0c17.7 0 32 14.3 32 32l0 320c0 17.7-14.3 32-32 32l0 64c17.7 0 32 14.3 32 32s-14.3 32-32 32l-32 0L96 512c-53 0-96-43-96-96L0 96zM64 416c0 17.7 14.3 32 32 32l256 0 0-64L96 384c-17.7 0-32 14.3-32 32z\"/></svg>"
        }
        "edit" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 512 512\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M471.6 21.7c-21.9-21.9-57.3-21.9-79.2 0L362.3 51.7l97.9 97.9 30.1-30.1c21.9-21.9 21.9-57.3 0-79.2L471.6 21.7zm-299.2 220c-6.1 6.1-10.8 13.6-13.5 21.9l-29.6 88.8c-2.9 8.6-.6 18.1 5.8 24.6s15.9 8.7 24.6 5.8l88.8-29.6c8.2-2.7 15.7-7.4 21.9-13.5L437.7 172.3 339.7 74.3 172.4 241.7zM96 64C43 64 0 107 0 160L0 416c0 53 43 96 96 96l256 0c53 0 96-43 96-96l0-96c0-17.7-14.3-32-32-32s-32 14.3-32 32l0 96c0 17.7-14.3 32-32 32L96 448c-17.7 0-32-14.3-32-32l0-256c0-17.7 14.3-32 32-32l96 0c17.7 0 32-14.3 32-32s-14.3-32-32-32L96 64z\"/></svg>"
        }
        "folder" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 16 16\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M1.75 3A1.75 1.75 0 0 1 3.5 1.25h2.19c.46 0 .9.18 1.24.5l.8.75h4.77A1.75 1.75 0 0 1 14.25 4.25v7.5a1.75 1.75 0 0 1-1.75 1.75h-9A1.75 1.75 0 0 1 1.75 11.75V3z\"/></svg>"
        }
        "file" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 16 16\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M3.75 1.5a.75.75 0 0 0-.75.75v11.5c0 .41.34.75.75.75h8.5a.75.75 0 0 0 .75-.75V5.5L9.5 1.5h-5.75ZM9 2.75 12 5.5H9V2.75Z\"/></svg>"
        }
        "code" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 16 16\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M4.72 3.22a.75.75 0 0 1 1.06 1.06L2.06 8l3.72 3.72a.75.75 0 1 1-1.06 1.06L.47 8.53a.75.75 0 0 1 0-1.06l4.25-4.25Zm6.56 0a.75.75 0 1 0-1.06 1.06L13.94 8l-3.72 3.72a.75.75 0 1 0 1.06 1.06l4.25-4.25a.75.75 0 0 0 0-1.06l-4.25-4.25Z\"/></svg>"
        }
        "branch" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 448 512\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M439.55 236.05L244 40.45a28.87 28.87 0 0 0-40.81 0l-40.66 40.63 51.52 51.52c27.06-9.14 52.68 16.77 43.39 43.68l49.66 49.66c34.23-11.8 61.18 31 35.47 56.69-26.49 26.49-70.21-2.87-56-37.34L240.22 199v121.85c25.3 12.54 22.26 41.85 9.08 55a34.34 34.34 0 0 1-48.55 0c-17.57-17.6-11.07-46.91 11.25-56v-123c-20.8-8.51-24.6-30.74-18.64-45L142.57 101 8.45 235.14a28.86 28.86 0 0 0 0 40.81l195.61 195.6a28.86 28.86 0 0 0 40.8 0l194.69-194.69a28.86 28.86 0 0 0 0-40.81z\"/></svg>"
        }
        "tag" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 448 512\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M0 80L0 229.5c0 17 6.7 33.3 18.7 45.3l176 176c25 25 65.5 25 90.5 0L418.7 317.3c25-25 25-65.5 0-90.5l-176-176c-12-12-28.3-18.7-45.3-18.7L48 32C21.5 32 0 53.5 0 80zm112 32a32 32 0 1 1 0 64 32 32 0 1 1 0-64z\"/></svg>"
        }
        "eye" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 16 16\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M8 2c3.1 0 5.7 2.1 7 4.8.2.5.2 1.1 0 1.6C13.7 11.1 11.1 13.2 8 13.2S2.3 11.1 1 8.4a1.8 1.8 0 0 1 0-1.6C2.3 4.1 4.9 2 8 2Zm0 1.5C5.6 3.5 3.4 5 2.3 7.5c0 .2 0 .4.1.5C3.5 10.5 5.6 12 8 12s4.5-1.5 5.6-4c.1-.1.1-.3.1-.5C12.6 5 10.4 3.5 8 3.5Zm0 1.5a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5Z\"/></svg>"
        }
        "copy" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 16 16\" width=\"14\" height=\"14\" fill=\"currentColor\"><path d=\"M0 6.75C0 5.784.784 5 1.75 5h1.5a.75.75 0 0 1 0 1.5h-1.5a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-1.5a.75.75 0 0 1 1.5 0v1.5A1.75 1.75 0 0 1 9.25 16h-7.5A1.75 1.75 0 0 1 0 14.25v-7.5Z\"/><path d=\"M5 1.75C5 .784 5.784 0 6.75 0h7.5C15.216 0 16 .784 16 1.75v7.5A1.75 1.75 0 0 1 14.25 11h-7.5A1.75 1.75 0 0 1 5 9.25v-7.5Zm1.75-.25a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-7.5a.25.25 0 0 0-.25-.25h-7.5Z\"/></svg>"
        }
        "lock" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 16 16\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M4 4a4 4 0 0 1 8 0v2h.25A1.75 1.75 0 0 1 14 7.75v5.5A1.75 1.75 0 0 1 12.25 15h-8.5A1.75 1.75 0 0 1 2 13.25v-5.5C2 6.784 2.784 6 3.75 6H4V4Zm1.5 2h5V4a2.5 2.5 0 0 0-5 0v2Z\"/></svg>"
        }
        "plus" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 448 512\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M256 80c0-17.7-14.3-32-32-32s-32 14.3-32 32l0 144L48 224c-17.7 0-32 14.3-32 32s14.3 32 32 32l144 0 0 144c0 17.7 14.3 32 32 32s32-14.3 32-32l0-144 144 0c17.7 0 32-14.3 32-32s-14.3-32-32-32l-144 0 0-144z\"/></svg>"
        }
        "xmark" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 384 512\" width=\"14\" height=\"14\" fill=\"currentColor\"><path d=\"M342.6 150.6c12.5-12.5 12.5-32.8 0-45.3s-32.8-12.5-45.3 0L192 210.7 86.6 105.4c-12.5-12.5-32.8-12.5-45.3 0s-12.5 32.8 0 45.3L146.7 256 41.4 361.4c-12.5 12.5-12.5 32.8 0 45.3s32.8 12.5 45.3 0L192 301.3 297.4 406.6c12.5 12.5 32.8 12.5 45.3 0s12.5-32.8 0-45.3L237.3 256 342.6 150.6z\"/></svg>"
        }
        "building" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 384 512\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M48 0C21.5 0 0 21.5 0 48L0 464c0 26.5 21.5 48 48 48l96 0 0-80c0-26.5 21.5-48 48-48s48 21.5 48 48l0 80 96 0c26.5 0 48-21.5 48-48l0-416c0-26.5-21.5-48-48-48L48 0zM64 240c0-8.8 7.2-16 16-16l32 0c8.8 0 16 7.2 16 16l0 32c0 8.8-7.2 16-16 16l-32 0c-8.8 0-16-7.2-16-16l0-32zm112-16l32 0c8.8 0 16 7.2 16 16l0 32c0 8.8-7.2 16-16 16l-32 0c-8.8 0-16-7.2-16-16l0-32c0-8.8 7.2-16 16-16zm80 16c0-8.8 7.2-16 16-16l32 0c8.8 0 16 7.2 16 16l0 32c0 8.8-7.2 16-16 16l-32 0c-8.8 0-16-7.2-16-16l0-32zM80 96l32 0c8.8 0 16 7.2 16 16l0 32c0 8.8-7.2 16-16 16l-32 0c-8.8 0-16-7.2-16-16l0-32c0-8.8 7.2-16 16-16zm80 16c0-8.8 7.2-16 16-16l32 0c8.8 0 16 7.2 16 16l0 32c0 8.8-7.2 16-16 16l-32 0c-8.8 0-16-7.2-16-16l0-32zM272 96l32 0c8.8 0 16 7.2 16 16l0 32c0 8.8-7.2 16-16 16l-32 0c-8.8 0-16-7.2-16-16l0-32c0-8.8 7.2-16 16-16z\"/></svg>"
        }
        "settings" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 512 512\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M495.9 166.6c3.2 8.7 .5 18.4-6.4 24.6l-43.3 39.4c1.1 8.3 1.7 16.8 1.7 25.4s-.6 17.1-1.7 25.4l43.3 39.4c6.9 6.2 9.6 15.9 6.4 24.6c-4.4 11.9-9.7 23.3-15.8 34.3l-4.7 8.1c-6.6 11-14 21.4-22.1 31.2c-5.9 7.2-15.7 9.6-24.5 6.8l-55.7-17.7c-13.4 10.3-28.2 18.9-44 25.4l-12.5 57.1c-2 9.1-9 16.3-18.2 17.8c-13.8 2.3-28 3.5-42.5 3.5s-28.7-1.2-42.5-3.5c-9.2-1.5-16.2-8.7-18.2-17.8l-12.5-57.1c-15.8-6.5-30.6-15.1-44-25.4L83.1 425.9c-8.8 2.8-18.6 .3-24.5-6.8c-8.1-9.8-15.5-20.2-22.1-31.2l-4.7-8.1c-6.1-11-11.4-22.4-15.8-34.3c-3.2-8.7-.5-18.4 6.4-24.6l43.3-39.4C64.6 273.1 64 264.6 64 256s.6-17.1 1.7-25.4L22.4 191.2c-6.9-6.2-9.6-15.9-6.4-24.6c4.4-11.9 9.7-23.3 15.8-34.3l4.7-8.1c6.6-11 14-21.4 22.1-31.2c5.9-7.2 15.7-9.6 24.5-6.8l55.7 17.7c13.4-10.3 28.2-18.9 44-25.4l12.5-57.1c2-9.1 9-16.3 18.2-17.8C227.3 1.2 241.5 0 256 0s28.7 1.2 42.5 3.5c9.2 1.5 16.2 8.7 18.2 17.8l12.5 57.1c15.8 6.5 30.6 15.1 44 25.4l55.7-17.7c8.8-2.8 18.6-.3 24.5 6.8c8.1 9.8 15.5 20.2 22.1 31.2l4.7 8.1c6.1 11 11.4 22.4 15.8 34.3zM256 336a80 80 0 1 0 0-160 80 80 0 1 0 0 160z\"/></svg>"
        }
        _ => "",
    }
}

fn escape(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for character in input.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&#39;"),
            other => output.push(other),
        }
    }
    output
}

fn escape_url(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/' | b':') {
            output.push(byte as char);
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_time_uses_singular_units() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0);
        assert_eq!(relative_time(Some(now - 60)), "1 minute ago");
        assert_eq!(relative_time(Some(now - 120)), "2 minutes ago");
        assert_eq!(relative_time(Some(now - 3600)), "1 hour ago");
        assert_eq!(relative_time(Some(now - 7200)), "2 hours ago");
        assert_eq!(relative_time(Some(now - 86_400)), "1 day ago");
        assert_eq!(relative_time(Some(now - 7 * 86_400)), "1 week ago");
    }

    #[test]
    fn relative_time_html_carries_epoch_and_utc_fallback_title() {
        let html = relative_time_html(Some(1_700_000_000));
        assert!(html.contains("class=\"relative-time\""));
        assert!(html.contains("data-relative-time"));
        assert!(html.contains("data-timestamp=\"1700000000\""));
        assert!(html.contains("title=\"2023-11-14 22:13 UTC+0\""));
        assert_eq!(relative_time_html(None), "recently");
    }

    #[test]
    fn strips_leading_generated_whats_changed_heading() {
        assert_eq!(
            strip_leading_whats_changed_heading("## What's Changed\n\n* change\n"),
            "* change\n"
        );
        assert_eq!(
            strip_leading_whats_changed_heading("\n## What's changed\r\n\r\nNotes"),
            "Notes"
        );
        assert_eq!(
            strip_leading_whats_changed_heading("# Custom heading\n\nNotes"),
            "# Custom heading\n\nNotes"
        );
        assert_eq!(
            strip_leading_whats_changed_heading("First release notes"),
            "First release notes"
        );
    }

    #[test]
    fn ref_count_labels_are_singular_when_one() {
        assert_eq!(ref_count_name("Branch", "Branches", 0), "Branches");
        assert_eq!(ref_count_name("Branch", "Branches", 1), "Branch");
        assert_eq!(ref_count_name("Branch", "Branches", 2), "Branches");
        assert_eq!(ref_count_name("Tag", "Tags", 0), "Tags");
        assert_eq!(ref_count_name("Tag", "Tags", 1), "Tag");
        assert_eq!(ref_count_name("Tag", "Tags", 2), "Tags");
    }

    #[test]
    fn language_distribution_groups_remainder_into_other() {
        let stats = [("A", 6), ("B", 5), ("C", 4), ("D", 3), ("E", 2), ("F", 1)]
            .into_iter()
            .map(|(name, code)| LanguageStat {
                name: name.to_string(),
                code,
                percentage: code as f64 * 100.0 / 21.0,
            })
            .collect::<Vec<_>>();
        let html = language_distribution_html(&stats).expect("language card");
        assert!(html.contains("<h2>Languages</h2>"));
        assert!(!html.contains("language-bar"));
        assert!(!html.contains("language-segment"));
        assert!(html.contains("class=\"language-list\""));
        assert!(html.contains("<span class=\"language-name\">A</span>"));
        assert!(html.contains("<span class=\"language-percent\">28.6%</span>"));
        assert!(!html.contains("<span class=\"language-name\">F</span>"));
        assert!(html.contains("<span class=\"language-name\">Other</span>"));
        assert_eq!(html.matches("<li>").count(), 6);
        let empty = language_distribution_html(&[]).expect("placeholder card");
        assert!(empty.contains("<h2>Languages</h2>"));
        assert!(empty.contains("Calculating language distribution"));
    }

    #[test]
    fn language_percentages_below_a_tenth_show_less_than() {
        assert_eq!(format_language_percentage(0.04), "<0.1%");
        assert_eq!(format_language_percentage(0.0), "0.0%");
        assert_eq!(format_language_percentage(99.44), "99.4%");
    }

}
