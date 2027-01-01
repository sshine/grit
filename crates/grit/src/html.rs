use std::collections::BTreeMap;
use std::future::Future;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::activity::{ActivityCalendar, ActivityGraph, ActivityWindow};
use crate::ci::actions::{builtin_action_doc, builtin_action_docs};
use crate::ci::store::{
    JobRecord, LogLine, RunDetail, RunFilters, RunRecord, StepRecord, get_run_detail_with_logs,
    latest_ci_status, list_runs,
};
use crate::config_files::{
    self, BindingSpec, CONFIG_REPO, DEFAULTS_FILE, MAX_REPO_DESCRIPTION_CHARS, ORG_FILE,
    RepoSidebarComponent, RepoTab, RootConfigFile, SiteSettings,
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
    authorize_rules_read, config_settings_editable, create_repo_for_org, evaluate_access,
    identity_manages_any_org, load_repo_rules_doc, load_repo_rules_doc_with_source,
    map_access_error, policy_allows, repo_creatable_orgs, repo_settings_editable,
    require_any_org_manage, require_config_settings_manage, require_mutations_enabled,
    require_repo_settings_manage, resolve_revision, save_repo_rules, verify_identity,
    visible_release_by_tag, visible_release_count, visible_releases_for,
};
use crate::settings_schema::{Section, WizardControl, WizardProjection};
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

tokio::task_local! {
    /// Request path and query captured by the server middleware so rendered
    /// sign-in links can return the browser to the page it came from.
    static RETURN_PATH: String;
}

pub async fn with_return_path<F: Future>(path: String, future: F) -> F::Output {
    RETURN_PATH.scope(path, future).await
}

fn login_href() -> String {
    let raw_path = RETURN_PATH
        .try_with(Clone::clone)
        .unwrap_or_else(|_| "/".to_string());
    let path = raw_path
        .split_once('?')
        .map_or(raw_path.as_str(), |(path, _)| path);
    let next = if matches!(path, "/login" | "/auth/callback") {
        "/".to_string()
    } else {
        crate::webauth::sanitize_return_to(&raw_path)
    };
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("next", &next)
        .finish();
    escape(&format!("/login?{query}"))
}

/// Binding lists are rendered and parsed by the dedicated binding editor
/// below; this placeholder keeps the enclosing TOML model exhaustively
/// projected without duplicating the binding UI.
struct ExternalBindingsControl;

impl<T: Clone> WizardControl<T> for ExternalBindingsControl {
    fn render(&self, _name: &str, _value: &T, _disabled: bool, _code_base_url: &str) -> String {
        String::new()
    }

    fn apply(&self, _form: &[(String, String)], _name: &str, current: &T) -> Result<T, String> {
        Ok(current.clone())
    }
}

crate::impl_wizard_projection! {
    config_files::OrgFile, "org.toml", {
        org => Section::<config_files::OrgSettings>::new("General"),
        bindings => ExternalBindingsControl,
    }
}

crate::impl_wizard_projection! {
    config_files::RepoFile, "repos/<name>.toml", {
        repo => Section::<config_files::RepoSection>::new("Repository"),
        bindings => ExternalBindingsControl,
    }
}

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
    #[serde(default)]
    view: Option<String>,
    #[serde(default)]
    sort: Option<String>,
    #[serde(default)]
    order: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OverviewSort {
    LastPushed,
    Name,
}

impl OverviewSort {
    fn from_query(value: Option<&str>) -> Self {
        match value {
            Some("name") => Self::Name,
            _ => Self::LastPushed,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::LastPushed => "last_pushed",
            Self::Name => "name",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::LastPushed => "Last pushed",
            Self::Name => "Name",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SortOrder {
    Asc,
    Desc,
}

impl SortOrder {
    fn from_query(value: Option<&str>) -> Self {
        match value {
            Some("asc") => Self::Asc,
            _ => Self::Desc,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Asc => "Ascending",
            Self::Desc => "Descending",
        }
    }

    fn arrow(self) -> &'static str {
        match self {
            Self::Asc => "↑",
            Self::Desc => "↓",
        }
    }
}

fn overview_query_url(
    path: &str,
    q: &str,
    show_hidden: bool,
    view: Option<RepoListView>,
    sort: OverviewSort,
    order: SortOrder,
) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if show_hidden {
        query.append_pair("show_hidden", "true");
    }
    if !q.is_empty() {
        query.append_pair("q", q);
    }
    if view == Some(RepoListView::Compact) {
        query.append_pair("view", "compact");
    }
    if sort != OverviewSort::LastPushed {
        query.append_pair("sort", sort.as_str());
    }
    if order != SortOrder::Desc {
        query.append_pair("order", order.as_str());
    }
    let query = query.finish();
    if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    }
}

fn sort_dropdown_html(
    current_sort: OverviewSort,
    current_order: SortOrder,
    url_for: impl Fn(OverviewSort, SortOrder) -> String,
) -> String {
    let mut sort_items = String::new();
    for sort in [OverviewSort::LastPushed, OverviewSort::Name] {
        let active = sort == current_sort;
        sort_items.push_str(&format!(
            "<a class=\"sort-option{}\" href=\"{}\"><span class=\"sort-check\">{}</span><span>{}</span></a>",
            if active { " active" } else { "" },
            escape(&url_for(sort, current_order)),
            if active { "✓" } else { "" },
            escape(sort.label())
        ));
    }
    let mut order_items = String::new();
    for order in [SortOrder::Asc, SortOrder::Desc] {
        let active = order == current_order;
        order_items.push_str(&format!(
            "<a class=\"sort-option{}\" href=\"{}\"><span class=\"sort-check\">{}</span><span>{}</span></a>",
            if active { " active" } else { "" },
            escape(&url_for(current_sort, order)),
            if active { "✓" } else { "" },
            escape(order.label())
        ));
    }
    format!(
        "<details class=\"dropdown sort-dropdown\">\
         <summary class=\"btn btn-sm sort-button\" aria-label=\"Sort repositories\">{}<span>{}</span><span class=\"sort-arrow\">{}</span></summary>\
         <div class=\"dropdown-menu right sort-menu\">\
         <h3>Sort by</h3>{}\
         <div class=\"sort-divider\"></div>\
         <h3>Order</h3>{}\
         </div></details>",
        icon("sort"),
        escape(current_sort.label()),
        current_order.arrow(),
        sort_items,
        order_items
    )
}

fn sort_organizations(
    organizations: &mut [(OrgRecord, Vec<RepoRecord>)],
    sort: OverviewSort,
    order: SortOrder,
) {
    organizations.sort_by(|(left_org, left_repos), (right_org, right_repos)| {
        let left_last = left_repos
            .iter()
            .filter_map(|repo| repo.last_pushed_at)
            .max()
            .unwrap_or(0);
        let right_last = right_repos
            .iter()
            .filter_map(|repo| repo.last_pushed_at)
            .max()
            .unwrap_or(0);
        let primary = match sort {
            OverviewSort::LastPushed => left_last.cmp(&right_last),
            OverviewSort::Name => left_org
                .name
                .to_lowercase()
                .cmp(&right_org.name.to_lowercase()),
        };
        let primary = if order == SortOrder::Desc {
            primary.reverse()
        } else {
            primary
        };
        primary.then_with(|| {
            left_org
                .name
                .to_lowercase()
                .cmp(&right_org.name.to_lowercase())
        })
    });
}

fn sort_repositories(
    repositories: &mut [(RepoRecord, String)],
    sort: OverviewSort,
    order: SortOrder,
) {
    repositories.sort_by(|(left, _), (right, _)| {
        let primary = match sort {
            OverviewSort::LastPushed => left
                .last_pushed_at
                .unwrap_or(0)
                .cmp(&right.last_pushed_at.unwrap_or(0)),
            OverviewSort::Name => left.name.to_lowercase().cmp(&right.name.to_lowercase()),
        };
        let primary = if order == SortOrder::Desc {
            primary.reverse()
        } else {
            primary
        };
        primary.then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
    });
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
    let raw_query = query.q.as_deref().unwrap_or_default();
    let sort = OverviewSort::from_query(query.sort.as_deref());
    let order = SortOrder::from_query(query.order.as_deref());
    let mut organizations: Vec<(OrgRecord, Vec<RepoRecord>)> = Vec::new();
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
        let mut visible = Vec::new();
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
            crate::activity::ensure_activity_backfilled(&state, &repo);
            visible.push(repo);
        }
        if visible.is_empty() {
            continue;
        }
        if !search.is_empty() {
            let haystack = format!("{} {}", org.name, org.description).to_lowercase();
            if !haystack.contains(&search) {
                continue;
            }
        }
        organizations.push((org.clone(), visible));
    }
    sort_organizations(&mut organizations, sort, order);
    let total = organizations.len();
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
        format!(
            "<a class=\"btn btn-sm\" href=\"{}\">Hide hidden repositories</a>",
            escape(&overview_query_url(
                "/", raw_query, false, None, sort, order
            ))
        )
    } else {
        format!(
            "<a class=\"btn btn-sm\" href=\"{}\">Show hidden repositories</a>",
            escape(&overview_query_url("/", raw_query, true, None, sort, order))
        )
    };
    let sort_menu = sort_dropdown_html(sort, order, |sort, order| {
        overview_query_url("/", raw_query, show_hidden, None, sort, order)
    });
    let mut cards = String::new();
    for (org, repos) in &organizations {
        let description = org.description.trim();
        let description_html = if description.is_empty() {
            "No description provided.".to_string()
        } else {
            escape(description)
        };
        let repo_ids = repos.iter().map(|repo| repo.id).collect::<Vec<_>>();
        let contributor_count = state.store.activity_contributors(&repo_ids).unwrap_or(0);
        cards.push_str(&format!(
            "<article class=\"org-card\" data-org-card data-name=\"{}\" data-desc=\"{}\">\
             <div class=\"org-card-head\">\
             <span class=\"gh-avatar gh-avatar-md\" aria-hidden=\"true\">{}</span>\
             <div class=\"org-card-heading\">\
             <h2 class=\"org-card-name\"><a href=\"/orgs/{}\">{}</a></h2>\
             <p class=\"org-card-desc\">{}</p>\
             </div></div>\
             <dl class=\"org-card-stats\">\
             <div class=\"org-stat\"><dt>Repositories</dt><dd>{}</dd></div>\
             <div class=\"org-stat\"><dt>Contributors</dt><dd>{}</dd></div>\
             </dl></article>",
            escape(&org.name),
            escape(description),
            escape(&initial_from_name(&org.name)),
            escape_url(&org.name),
            escape(&org.name),
            description_html,
            repos.len(),
            contributor_count
        ));
    }
    let list_html = if cards.is_empty() {
        "<div class=\"empty-state\">No organizations to show.</div>".to_string()
    } else {
        format!(
            "<div class=\"org-overview\"><div class=\"org-grid\">{}</div><div class=\"empty-state\" data-org-empty style=\"display:none\">No organizations match this search.</div></div>",
            cards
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
         <a class=\"profile-tab active\" href=\"/\">Organizations <span class=\"counter\">{}</span></a>\
         </nav></div>\
         <div class=\"repo-list-toolbar\">\
         <input type=\"search\" data-org-filter placeholder=\"Find an organization...\" aria-label=\"Find an organization\" value=\"{}\">\
         {}{}</div>\
         {}\
         </div></div>",
        profile_avatar,
        escape(&profile_name),
        escape(&profile_handle),
        escape(&profile_bio),
        total,
        escape(raw_query),
        sort_menu,
        hidden_toggle,
        list_html
    );
    let title = format!("Organizations · {}", site.title);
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
    let sort = OverviewSort::from_query(query.sort.as_deref());
    let order = SortOrder::from_query(query.order.as_deref());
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
    let mut activity_repo_ids = Vec::new();
    let mut activity_repo_names = BTreeMap::new();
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
        crate::activity::ensure_activity_backfilled(&state, &repo);
        activity_repo_ids.push(repo.id);
        activity_repo_names.insert(repo.id, repo.name.clone());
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
    sort_repositories(&mut repositories, sort, order);
    let total = repositories.len();
    let view = RepoListView::from_query(query.view.as_deref());
    let raw_query = query.q.as_deref().unwrap_or_default();
    let org_path = format!("/orgs/{}", escape_url(&org.name));
    let hidden_toggle = if show_hidden {
        format!(
            "<a class=\"btn btn-sm\" href=\"{}\">Hide hidden repositories</a>",
            escape(&org_page_url(
                &org.name, raw_query, false, view, sort, order
            ))
        )
    } else {
        format!(
            "<a class=\"btn btn-sm\" href=\"{}\">Show hidden repositories</a>",
            escape(&org_page_url(&org.name, raw_query, true, view, sort, order))
        )
    };
    let view_toggle = format!(
        "<div class=\"blob-view-toggle repo-view-toggle\" role=\"group\" aria-label=\"Repository view\">\
         <a class=\"btn btn-sm{}\" href=\"{}\"{} title=\"Show repository details\">List</a>\
         <a class=\"btn btn-sm{}\" href=\"{}\"{} title=\"Show a condensed repository list\">Compact</a>\
         </div>",
        if view == RepoListView::List {
            " active"
        } else {
            ""
        },
        escape(&org_page_url(
            &org.name,
            raw_query,
            show_hidden,
            RepoListView::List,
            sort,
            order
        )),
        if view == RepoListView::List {
            " aria-current=\"page\""
        } else {
            ""
        },
        if view == RepoListView::Compact {
            " active"
        } else {
            ""
        },
        escape(&org_page_url(
            &org.name,
            raw_query,
            show_hidden,
            RepoListView::Compact,
            sort,
            order
        )),
        if view == RepoListView::Compact {
            " aria-current=\"page\""
        } else {
            ""
        }
    );
    let org_name_for_sort = org.name.clone();
    let sort_menu = sort_dropdown_html(sort, order, |sort, order| {
        org_page_url(
            &org_name_for_sort,
            raw_query,
            show_hidden,
            view,
            sort,
            order,
        )
    });
    let now = unix_now_seconds();
    let fallback_graph = || {
        let window = ActivityWindow::for_oldest(None, now);
        ActivityGraph {
            window,
            buckets: vec![0; window.bucket_count()],
            total: 0,
            oldest_commit_at: None,
        }
    };
    let org_graph = if activity_repo_ids.is_empty() {
        None
    } else {
        Some(
            crate::activity::org_activity_graph(&state.store, &activity_repo_ids, now)
                .unwrap_or_else(|_| fallback_graph()),
        )
    };
    let mut repo_graphs = BTreeMap::new();
    let mut languages_by_repo: BTreeMap<i64, Option<Vec<LanguageStat>>> = BTreeMap::new();
    for (repo, _) in &repositories {
        let languages = crate::languages::listed_repository_languages(&state, repo);
        languages_by_repo.insert(repo.id, languages);
        let graph = crate::activity::repo_activity_graph(&state.store, repo.id, now)
            .unwrap_or_else(|_| fallback_graph());
        repo_graphs.insert(repo.id, graph);
    }
    let mut rows = String::new();
    for (repo, description) in &repositories {
        let languages = languages_by_repo
            .get(&repo.id)
            .and_then(|languages| languages.as_deref());
        let graph = repo_graphs.get(&repo.id);
        let graph_html = graph.map(activity_sparkline_html).unwrap_or_default();
        let description_html = if description.is_empty() {
            "No description provided.".to_string()
        } else {
            escape(description)
        };
        if view == RepoListView::Compact {
            let language_html = repo_language_html(languages);
            let compact_badges = repo_badges_html(repo);
            rows.push_str(&format!(
                "<article class=\"repo-compact-row\" data-repo-row data-name=\"{}/{}\" data-desc=\"{}\">\
                 <span class=\"repo-compact-icon\">{}</span>\
                 <span class=\"repo-compact-name-wrap\"><a class=\"repo-compact-name\" href=\"/r/{}/{}\">{}</a>{}</span>\
                 <span class=\"repo-compact-desc\">{}</span>\
                 <span class=\"repo-compact-meta\">{}</span>\
                 <span class=\"repo-compact-graph\">{}</span>\
                 </article>",
                escape(&org.name),
                escape(&repo.name),
                escape(description),
                icon("repo"),
                escape_url(&org.name),
                escape_url(&repo.name),
                escape(&repo.name),
                compact_badges,
                description_html,
                language_html,
                graph_html
            ));
        } else {
            let language_html = repo_language_html(languages);
            let language_meta = if language_html.is_empty() {
                String::new()
            } else {
                format!("<span class=\"repo-meta-item\">{language_html}</span>")
            };
            let badges = repo_badges_html(repo);
            rows.push_str(&format!(
                "<article class=\"profile-repo-row\" data-repo-row data-name=\"{}/{}\" data-desc=\"{}\">\
                 <div class=\"repo-row-main\">\
                 <h2 class=\"repo-row-title\"><a href=\"/r/{}/{}\">{}</a>{}</h2>\
                 <p class=\"repo-row-desc\">{}</p>\
                 <div class=\"repo-row-meta\">\
                 <span class=\"repo-meta-item\">{}<code>{}</code></span>\
                 {}\
                 </div></div>\
                 <div class=\"repo-row-graph\">{}</div>\
                 </article>",
                escape(&org.name),
                escape(&repo.name),
                escape(description),
                escape_url(&org.name),
                escape_url(&repo.name),
                escape(&repo.name),
                badges,
                description_html,
                icon("branch"),
                escape(&repo.default_branch),
                language_meta,
                graph_html
            ));
        }
    }
    let org_calendar = if org_graph
        .as_ref()
        .is_some_and(|graph| graph.oldest_commit_at.is_some())
    {
        crate::activity::org_activity_calendar(&state.store, &activity_repo_ids, now).ok()
    } else {
        None
    };
    let org_activity_html = org_graph
        .as_ref()
        .map(|graph| {
            activity_panel_html(
                "Activity",
                graph,
                org_calendar.as_ref(),
                &activity_repo_names,
            )
        })
        .unwrap_or_default();
    let list_html = if rows.is_empty() {
        "<div class=\"empty-state\">No repositories to show.</div>".to_string()
    } else if view == RepoListView::Compact {
        format!(
            "<div class=\"repo-compact-list\">{}<div class=\"empty-state\" data-repo-empty style=\"display:none\">No repositories match this search.</div></div>",
            rows
        )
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
         {}\
         <div class=\"repo-list-toolbar\">\
         <input type=\"search\" data-repo-filter placeholder=\"Find a repository...\" aria-label=\"Find a repository\" value=\"{}\">\
         {}{}{}</div>\
         {}\
         </div></div>",
        org_avatar,
        escape(&org.name),
        org_description,
        escape(&org_path),
        total,
        org_activity_html,
        escape(raw_query),
        sort_menu,
        hidden_toggle,
        view_toggle,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RepoListView {
    List,
    Compact,
}

impl RepoListView {
    fn from_query(value: Option<&str>) -> Self {
        match value {
            Some("compact") => Self::Compact,
            _ => Self::List,
        }
    }
}

fn org_page_url(
    org_name: &str,
    q: &str,
    show_hidden: bool,
    view: RepoListView,
    sort: OverviewSort,
    order: SortOrder,
) -> String {
    let path = format!("/orgs/{}", escape_url(org_name));
    overview_query_url(&path, q, show_hidden, Some(view), sort, order)
}

fn repo_badges_html(repo: &RepoRecord) -> String {
    let mut badges = format!("<span class=\"badge\">{}</span>", escape(&repo.visibility));
    if repo.hidden {
        badges.push_str("<span class=\"badge badge-warning\">hidden</span>");
    }
    if repo.archived {
        badges.push_str("<span class=\"badge\">Archived</span>");
    }
    badges
}

fn repo_language_html(languages: Option<&[LanguageStat]>) -> String {
    let Some(languages) = languages else {
        return "<span class=\"repo-language repo-language-pending\">Calculating…</span>"
            .to_string();
    };
    let top = languages
        .iter()
        .filter(|stat| stat.code > 0)
        .take(2)
        .map(|stat| {
            format!(
                "<span class=\"repo-language-item\"><span class=\"language-dot\" style=\"background-color: {}\"></span><span class=\"repo-language-name\">{}</span></span>",
                language_color(&stat.name),
                escape(&stat.name)
            )
        })
        .collect::<Vec<_>>();
    if top.is_empty() {
        return String::new();
    }
    format!("<span class=\"repo-language\">{}</span>", top.join(""))
}

fn activity_paths(graph: &ActivityGraph, width: f64, height: f64) -> Option<(String, String)> {
    graph.oldest_commit_at?;
    let visible = graph
        .window
        .visible_bucket_count()
        .min(graph.buckets.len())
        .max(1);
    let data = &graph.buckets[..visible];
    let max = data.iter().copied().max().unwrap_or(0).max(1) as f64;
    let step = if visible <= 1 {
        0.0
    } else {
        width / (visible - 1) as f64
    };
    let points = data
        .iter()
        .enumerate()
        .map(|(index, count)| {
            let x = index as f64 * step;
            let y = height - 2.0 - (*count as f64 / max) * (height - 4.0);
            (x, y)
        })
        .collect::<Vec<_>>();
    let mut line = String::new();
    for (index, (x, y)) in points.iter().enumerate() {
        if index == 0 {
            line.push_str(&format!("M {x:.2} {y:.2}"));
        } else {
            line.push_str(&format!(" L {x:.2} {y:.2}"));
        }
    }
    let last_x = points.last().map(|(x, _)| *x).unwrap_or(0.0);
    let area = format!("{line} L {last_x:.2} {height:.2} L 0 {height:.2} Z");
    Some((line, area))
}

fn activity_points_json(graph: &ActivityGraph) -> String {
    let visible = graph
        .window
        .visible_bucket_count()
        .min(graph.buckets.len())
        .max(1);
    let bucket = graph.window.bucket_seconds();
    let points = (0..visible)
        .map(|index| {
            let count = graph.buckets.get(index).copied().unwrap_or(0);
            let label = activity_point_label(&graph.window, index, bucket);
            serde_json::json!({ "label": label, "count": count })
        })
        .collect::<Vec<_>>();
    serde_json::Value::Array(points).to_string()
}

fn activity_svg(
    graph: &ActivityGraph,
    width: u32,
    height: u32,
    class: &str,
    interactive: bool,
) -> String {
    let Some((line, area)) = activity_paths(graph, width as f64, height as f64) else {
        return "<span class=\"activity-empty\" aria-label=\"No commits recorded\">—</span>"
            .to_string();
    };
    let label = format!("{} commits over {}", graph.total, graph.window.label());
    let points_attr = if interactive {
        format!(
            " data-activity-points=\"{}\"",
            escape(&activity_points_json(graph))
        )
    } else {
        String::new()
    };
    format!(
        "<svg class=\"activity-svg {}\" viewBox=\"0 0 {width} {height}\"{points_attr} role=\"img\" aria-label=\"{}\"><title>{}</title><path class=\"activity-area\" d=\"{}\"/><path class=\"activity-line\" d=\"{}\"/></svg>",
        class,
        escape(&label),
        escape(&label),
        area,
        line
    )
}

fn activity_sparkline_html(graph: &ActivityGraph) -> String {
    if graph.oldest_commit_at.is_none() {
        return activity_svg(graph, 112, 32, "activity-sparkline", false);
    }
    format!(
        "{}{}",
        activity_svg(graph, 112, 32, "activity-sparkline", false),
        activity_timespan_html(&graph.window)
    )
}

fn activity_timespan_html(window: &ActivityWindow) -> String {
    format!(
        "<span class=\"activity-timespan\" title=\"{} window\" aria-label=\"Timespan: {}\"><span class=\"activity-timespan-stick\" aria-hidden=\"true\"></span><span class=\"activity-timespan-label\">{}</span></span>",
        escape(window.label()),
        escape(window.label()),
        escape(window.short_label())
    )
}

const SHORT_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn format_short_date(timestamp: i64) -> String {
    let days = timestamp.div_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{} {}, {}",
        SHORT_MONTHS
            .get(month.saturating_sub(1) as usize)
            .copied()
            .unwrap_or("?"),
        day,
        year
    )
}

fn activity_point_label(window: &ActivityWindow, index: usize, bucket_seconds: i64) -> String {
    let timestamp = window.start + index as i64 * bucket_seconds;
    if bucket_seconds >= 86_400 {
        if bucket_seconds > 86_400 {
            let last_day = timestamp + bucket_seconds - 86_400;
            format!(
                "{} – {}",
                format_short_date(timestamp),
                format_short_date(last_day)
            )
        } else {
            format_short_date(timestamp)
        }
    } else {
        let (year, month, day, hour, minute, _) = utc_time_parts(timestamp);
        format!(
            "{} {}, {} {:02}:{:02}",
            SHORT_MONTHS
                .get(month.saturating_sub(1) as usize)
                .copied()
                .unwrap_or("?"),
            day,
            year,
            hour,
            minute
        )
    }
}

fn activity_axis_html(window: &ActivityWindow) -> String {
    let end_label = if window.rolling {
        "now".to_string()
    } else {
        format_short_date(window.end)
    };
    format!(
        "<div class=\"activity-axis\"><span>{}</span><span>{} window</span><span>{}</span></div>",
        escape(&format_short_date(window.start)),
        escape(window.label()),
        escape(&end_label)
    )
}

fn activity_heat_level(count: u64, max: u64) -> u8 {
    if count == 0 {
        return 0;
    }
    let denominator = max.max(4) as f64;
    (((count as f64 / denominator) * 4.0).ceil() as u8).clamp(1, 4)
}

fn activity_heatmap_html(
    calendar: &ActivityCalendar,
    repo_names: &BTreeMap<i64, String>,
) -> String {
    let mut cells = String::new();
    for _ in 0..calendar.leading_cells {
        cells.push_str(
            "<span class=\"activity-heatmap-cell activity-heatmap-blank\" aria-hidden=\"true\"></span>",
        );
    }
    for day in &calendar.days {
        let date_label = format_short_date(day.day * 86_400);
        let level = activity_heat_level(day.count, calendar.max);
        let mut repos = day
            .repos
            .iter()
            .filter_map(|(repo_id, count)| {
                repo_names.get(repo_id).map(|name| (name.clone(), *count))
            })
            .collect::<Vec<_>>();
        repos.sort_by(|left, right| {
            left.0
                .to_lowercase()
                .cmp(&right.0.to_lowercase())
                .then_with(|| left.0.cmp(&right.0))
        });
        let repos_attr = if repos.is_empty() {
            String::new()
        } else {
            let payload = serde_json::Value::Array(
                repos
                    .iter()
                    .map(|(name, count)| serde_json::json!({ "name": name, "count": count }))
                    .collect(),
            )
            .to_string();
            format!(" data-activity-repos=\"{}\"", escape(&payload))
        };
        cells.push_str(&format!(
            "<span class=\"activity-heatmap-cell level-{level}\" data-activity-day=\"{}\" data-activity-date=\"{}\" data-count=\"{}\"{repos_attr} aria-hidden=\"true\"></span>",
            day.day,
            escape(&date_label),
            day.count
        ));
    }
    let grid_start = calendar.start_day - calendar.leading_cells as i64;
    let mut month_labels = String::new();
    let mut last_label_col: Option<usize> = None;
    for col in 0..calendar.weeks {
        if col + 1 == calendar.weeks {
            break;
        }
        let week_start = grid_start + col as i64 * 7;
        let mut label_month = None;
        if col == 0 {
            let (_, month, _) = civil_from_days(calendar.start_day);
            label_month = Some(month);
        } else {
            let first_day = week_start.max(calendar.start_day);
            let last_day = (week_start + 6).min(calendar.end_day);
            for day in first_day..=last_day {
                let (_, month, day_of_month) = civil_from_days(day);
                if day_of_month == 1 {
                    label_month = Some(month);
                    break;
                }
            }
        }
        let Some(month) = label_month else {
            continue;
        };
        if let Some(previous) = last_label_col
            && col.saturating_sub(previous) < 3
        {
            continue;
        }
        last_label_col = Some(col);
        let month_name = SHORT_MONTHS
            .get(month.saturating_sub(1) as usize)
            .copied()
            .unwrap_or("?");
        month_labels.push_str(&format!(
            "<span style=\"grid-column: {} / span 2\">{}</span>",
            col + 1,
            month_name
        ));
    }
    let total_label = if calendar.total == 1 {
        "1 commit in the last year".to_string()
    } else {
        format!("{} commits in the last year", calendar.total)
    };
    let mut legend = String::from("Less ");
    for level in 0..=4 {
        legend.push_str(&format!(
            "<span class=\"activity-heatmap-swatch level-{level}\"></span>"
        ));
    }
    legend.push_str(" More");
    format!(
        "<div class=\"activity-heatmap\" role=\"img\" aria-label=\"{}\">\
         <div class=\"activity-heatmap-scroll\">\
         <div class=\"activity-heatmap-frame\" style=\"--activity-weeks: {}\">\
         <div class=\"activity-heatmap-months-row\"><span class=\"activity-heatmap-weekday-spacer\"></span><div class=\"activity-heatmap-months\">{}</div></div>\
         <div class=\"activity-heatmap-body\">\
         <div class=\"activity-heatmap-weekdays\" aria-hidden=\"true\"><span></span><span>Mon</span><span></span><span>Wed</span><span></span><span>Fri</span><span></span></div>\
         <div class=\"activity-heatmap-grid\" aria-hidden=\"true\">{}</div>\
         </div></div></div>\
         <div class=\"activity-heatmap-footer\"><span class=\"activity-heatmap-note\">Each square is one UTC day.</span>\
         <span class=\"activity-heatmap-legend\">{}</span></div></div>",
        escape(&total_label),
        calendar.weeks,
        month_labels,
        cells,
        legend
    )
}

fn activity_panel_html(
    title: &str,
    graph: &ActivityGraph,
    calendar: Option<&ActivityCalendar>,
    repo_names: &BTreeMap<i64, String>,
) -> String {
    if graph.oldest_commit_at.is_none() {
        return format!(
            "<section class=\"activity-panel\"><div class=\"activity-panel-head\"><h2>{}</h2></div><div class=\"activity-empty\">No commits recorded yet.</div></section>",
            escape(title)
        );
    }
    let chart = activity_svg(graph, 520, 96, "activity-chart-svg", true);
    let axis = activity_axis_html(&graph.window);
    let Some(calendar) = calendar else {
        return format!(
            "<section class=\"activity-panel\"><div class=\"activity-panel-head\"><h2>{}</h2><span class=\"activity-total\">{} commits · {}</span></div><div class=\"activity-chart\">{}</div>{}</section>",
            escape(title),
            graph.total,
            escape(graph.window.label()),
            chart,
            axis
        );
    };
    let heatmap = activity_heatmap_html(calendar, repo_names);
    format!(
        "<section class=\"activity-panel\">\
         <div class=\"activity-panel-head\">\
         <div class=\"activity-panel-heading\"><h2>{}</h2>\
         <div class=\"activity-tabs\" role=\"tablist\" aria-label=\"Activity view\">\
         <button type=\"button\" class=\"activity-tab active\" role=\"tab\" aria-selected=\"true\" data-activity-tab=\"graph\">Graph</button>\
         <button type=\"button\" class=\"activity-tab\" role=\"tab\" aria-selected=\"false\" data-activity-tab=\"heatmap\">Heatmap</button>\
         </div></div>\
         <div class=\"activity-panel-totals\">\
         <span class=\"activity-total\" data-activity-total=\"graph\">{} commits · {}</span>\
         <span class=\"activity-total\" data-activity-total=\"heatmap\" hidden>{} commits · last year</span>\
         </div></div>\
         <div class=\"activity-tab-panel\" data-activity-panel=\"graph\" role=\"tabpanel\"><div class=\"activity-chart\">{}</div>{}</div>\
         <div class=\"activity-tab-panel\" data-activity-panel=\"heatmap\" role=\"tabpanel\" hidden>{}</div>\
         </section>",
        escape(title),
        graph.total,
        escape(graph.window.label()),
        calendar.total,
        chart,
        axis,
        heatmap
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

#[derive(Deserialize, Default)]
pub struct LoginQuery {
    next: Option<String>,
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

pub async fn login(State(state): State<AppState>, Query(query): Query<LoginQuery>) -> Response {
    let return_to = crate::webauth::sanitize_return_to(query.next.as_deref().unwrap_or("/"));
    let redirect_uri = format!("{}/auth/callback", state.public_url.trim_end_matches('/'));
    match state.web_auth.start(&redirect_uri, &return_to).await {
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
    let completed = match state
        .web_auth
        .finish(&login_state, &code, &redirect_uri)
        .await
    {
        Ok(completed) => completed,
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
    if let Err(error) = verify_identity(&state, &completed.access_token).await {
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
    let cookie = format!(
        "{SESSION_COOKIE}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600{secure}",
        completed.access_token
    );
    redirect_response(&completed.return_to, Some(&cookie))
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

pub async fn builtin_actions_index_page(
    State(state): State<AppState>,
    headers: HeaderMap,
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
    let docs = match builtin_action_docs() {
        Ok(docs) => docs,
        Err(error) => return internal_page_response(&state, &identity, &error),
    };
    let mut cards = String::new();
    for doc in &docs {
        let description = doc
            .manifest
            .description
            .as_deref()
            .unwrap_or("Built-in CI action");
        cards.push_str(&format!(
            "<article class=\"repo-row\">\
             <div class=\"repo-row-main\">\
             <h2 class=\"repo-row-title\"><a href=\"/actions/{}\">{}</a></h2>\
             <p class=\"repo-row-desc\">{}</p>\
             <div class=\"repo-row-meta\"><span class=\"badge\">built-in</span>\
             <span class=\"repo-meta-item\"><code>actions/{}@...</code></span></div>\
             </div></article>",
            escape_url(doc.name),
            escape(doc.name),
            escape(description),
            escape(doc.name)
        ));
    }
    let body = format!(
        "<div class=\"profile-layout\">\
         <aside class=\"profile-sidebar\">\
         <span class=\"gh-avatar gh-avatar-xl\" aria-hidden=\"true\">A</span>\
         <h1 class=\"profile-name\">actions</h1>\
         <div class=\"profile-handle\">built-in CI actions</div>\
         <p class=\"profile-bio\">Documentation for the built-in CI actions shipped with Grit. They are embedded in the Grit binary and are upgraded only by deploying a new Grit version; workflows use <code>actions/&lt;name&gt;@...</code>.</p>\
         </aside>\
         <div class=\"profile-main\">\
         <nav class=\"profile-tabs\" aria-label=\"Built-in actions\">\
         <span class=\"profile-tab active\">Actions <span class=\"counter\">{}</span></span>\
         </nav>\
         <div class=\"repo-list\">{}</div>\
         </div></div>",
        docs.len(),
        cards
    );
    html_response(
        StatusCode::OK,
        &document_page(
            &state,
            &format!("actions · {}", site_settings(&state).title),
            &identity,
            Some(PageContext::Plain("actions")),
            &body,
        ),
    )
}

pub async fn builtin_action_docs_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(action): Path<String>,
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
    let doc = match builtin_action_doc(&action) {
        Ok(Some(doc)) => doc,
        Ok(None) => return not_found_response(&state, &identity),
        Err(error) => return internal_page_response(&state, &identity, &error),
    };
    let description = doc
        .manifest
        .description
        .as_deref()
        .unwrap_or("Built-in CI action");
    let body = format!(
        "<div class=\"profile-layout\">\
         <aside class=\"profile-sidebar\">\
         <span class=\"gh-avatar gh-avatar-xl\" aria-hidden=\"true\">{}</span>\
         <h1 class=\"profile-name\">{}</h1>\
         <div class=\"profile-handle\">built-in action</div>\
         <p class=\"profile-bio\">{}</p>\
         <p class=\"field-hint\">Reference: <code>actions/{}@...</code><br>Upgraded only with Grit deployments.</p>\
         <p><a href=\"/actions\">All built-in actions</a></p>\
         </aside>\
         <div class=\"profile-main\">\
         <section class=\"readme-box\">\
         <div class=\"markdown-body\">{}</div>\
         </section>\
         </div></div>",
        escape(&initial_from_name(doc.name)),
        escape(doc.name),
        escape(description),
        escape(doc.name),
        render_markdown(doc.markdown)
    );
    html_response(
        StatusCode::OK,
        &document_page(
            &state,
            &format!("actions/{} · {}", doc.name, site_settings(&state).title),
            &identity,
            Some(PageContext::BuiltinAction(doc.name)),
            &body,
        ),
    )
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
    if let Err(error) = crate::ci::trigger::ensure_workflow_count(&state, &repo).await {
        tracing::warn!(%error, "failed to scan repository workflows");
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
    let ci_status = target.policy_ref().and_then(|ref_name| {
        latest_ci_status(&state.store, repo.id, ref_name)
            .ok()
            .flatten()
    });
    let main = format!(
        "{}{}",
        file_box_html(
            &org,
            &repo,
            &target,
            &visible_refs,
            "",
            &entries,
            &commits,
            &row_commits,
            ci_status.as_ref(),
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
        )
        .await,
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

#[derive(Deserialize, Default)]
pub struct ActionsQuery {
    pub status: Option<String>,
    pub event: Option<String>,
    pub branch: Option<String>,
    pub workflow: Option<String>,
    pub actor: Option<String>,
    pub q: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct RunPageQuery {
    pub job: Option<i64>,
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
                "<div class=\"commit-date-group\"><div class=\"commit-date-heading\">Commits on {}</div>{}</div>",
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
             <a class=\"commit-page-link\" href=\"{}\" tabindex=\"-1\" aria-hidden=\"true\"></a>\
             </div>",
            avatar_name_html(author, "gh-avatar-sm"),
            escape(&commit_view_url),
            escape(&commit.summary),
            escape(author),
            relative_time_html(commit.author.timestamp.or(commit.committer.timestamp)),
            escape(commit.id.get(..7).unwrap_or(&commit.id)),
            escape(&browse_url),
            escape(&commit_view_url)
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
         {}\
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
            "",
        )
        .await,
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
            "",
        )
        .await,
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
            "",
        )
        .await,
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

fn is_commit_reference(value: &str) -> bool {
    (7..=40).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Link inline-code commit hashes in rendered release notes to their commit
/// pages without touching code spans already wrapped in a link.
fn linkify_release_commit_refs(html: &str, org: &str, repo: &str) -> String {
    const CODE_OPEN: &str = "<code>";
    const CODE_CLOSE: &str = "</code>";
    let mut output = String::with_capacity(html.len() + 64);
    let mut rest = html;
    let mut in_anchor = false;
    while !rest.is_empty() {
        let Some(lt) = rest.find('<') else {
            output.push_str(rest);
            break;
        };
        output.push_str(&rest[..lt]);
        rest = &rest[lt..];
        if rest.starts_with("<a ") || rest.starts_with("<a>") {
            in_anchor = true;
        } else if rest.starts_with("</a>") {
            in_anchor = false;
        } else if !in_anchor
            && rest.starts_with(CODE_OPEN)
            && let Some(end_rel) = rest[CODE_OPEN.len()..].find(CODE_CLOSE)
        {
            let content_start = CODE_OPEN.len();
            let content_end = content_start + end_rel;
            let content = &rest[content_start..content_end];
            if is_commit_reference(content) {
                let url = format!(
                    "/r/{}/{}/commit/{}",
                    escape_url(org),
                    escape_url(repo),
                    escape_url(content)
                );
                output.push_str(&format!(
                    "<a class=\"release-commit-link\" href=\"{}\"><code>{}</code></a>",
                    escape(&url),
                    escape(content)
                ));
                rest = &rest[content_end + CODE_CLOSE.len()..];
                continue;
            }
        }
        let Some(gt) = rest.find('>') else {
            output.push_str(rest);
            break;
        };
        output.push_str(&rest[..=gt]);
        rest = &rest[gt + 1..];
    }
    output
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
        let rendered = render_markdown(body_markdown);
        let linked = linkify_release_commit_refs(&rendered, &org.name, &repo.name);
        format!("<div class=\"markdown-body release-body\">{linked}</div>")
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
            "<li class=\"release-toc-item{}\" data-release-toc data-name=\"{}\"><a href=\"{}\"><span class=\"release-toc-text\">{}<span class=\"release-toc-title\">{}</span></span>{}</a></li>",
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

async fn resolve_commit_for_page(
    state: &AppState,
    repo: &RepoRecord,
    requested: &str,
) -> Result<Option<CommitView>, BackendError> {
    if let Ok(view) = state
        .backend
        .list_commits(&repo.storage_key, requested, 1, None, None)
        .await
        && let Some(commit) = view
            .commits
            .into_iter()
            .find(|commit| commit.id == requested)
    {
        return Ok(Some(commit));
    }
    if !(4..40).contains(&requested.len())
        || !requested.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Ok(None);
    }
    let refs = state.backend.list_refs(&repo.storage_key).await?;
    let mut matched_id: Option<String> = None;
    let mut matched_commit: Option<CommitView> = None;
    for reference in refs.refs {
        if !(reference.name.starts_with("refs/heads/") || reference.name.starts_with("refs/tags/"))
        {
            continue;
        }
        let mut page_token: Option<String> = None;
        loop {
            let page = state
                .backend
                .list_commits(
                    &repo.storage_key,
                    &reference.name,
                    100,
                    None,
                    page_token.as_deref(),
                )
                .await?;
            for commit in page.commits {
                if commit.id == requested {
                    return Ok(Some(commit));
                }
                if commit.id.starts_with(requested) {
                    if let Some(existing) = &matched_id {
                        if existing != &commit.id {
                            return Ok(None);
                        }
                    } else {
                        matched_id = Some(commit.id.clone());
                        matched_commit = Some(commit);
                    }
                }
            }
            if page.next_page_token.is_empty()
                || page_token.as_deref() == Some(page.next_page_token.as_str())
            {
                break;
            }
            page_token = Some(page.next_page_token);
        }
    }
    Ok(matched_commit)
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
    let commit = match resolve_commit_for_page(&state, &repo, &commit_id).await {
        Ok(Some(commit)) => commit,
        Ok(None) => return not_found_response(&state, &identity),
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
    let resolved_commit_id = commit.id.clone();
    let target = RevisionTarget::Other(resolved_commit_id.clone());
    let diff = match state
        .backend
        .diff_commit(&repo.storage_key, &resolved_commit_id)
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
            match load_diff_blob(&state, &repo, Some(&resolved_commit_id), &change.path).await {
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
            "",
        )
        .await,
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
        let (org, repo) =
            match resolve_config_repo_page(&state, &identity, &org_name, &repo_name).await {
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
        "settings",
        "",
    )
    .await;
    let sidebar = repo_settings_sidebar_html(&org, &display_repo, "code", &[]);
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
                "<h1>Sign in required</h1><p>{}</p><p><a class=\"btn btn-sm\" href=\"{}\">Sign in</a></p>",
                escape(message),
                login_href()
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

fn form_pairs_with_aliases(
    pairs: &[(String, String)],
    aliases: &[(&str, &str)],
) -> Vec<(String, String)> {
    let mut updated = pairs.to_vec();
    for (alias, canonical) in aliases {
        if updated.iter().any(|(key, _)| key == canonical) {
            continue;
        }
        let values = updated
            .iter()
            .filter(|(key, _)| key == alias)
            .map(|(_, value)| (canonical.to_string(), value.clone()))
            .collect::<Vec<_>>();
        updated.extend(values);
    }
    updated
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
<span class="field-hint">Use ASCII letters, digits, <code>.</code>, <code>_</code> and <code>-</code>. <code>_root</code> and <code>actions</code> are reserved.</span>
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
    if values.name == config_files::RESERVED_ACTIONS_ORG {
        return render_new_org_page(
            &state,
            &identity,
            &values,
            Some((
                StatusCode::BAD_REQUEST,
                "the reserved `actions` organisation is for built-in CI actions and cannot be created"
                    .to_string(),
            )),
        );
    }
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
        org_file: config_files::OrgFile,
        defaults: config_files::RepoDefaultsFile,
        bindings: Vec<BindingGroupValues>,
        base_commit: String,
    },
    Root {
        config: RootConfigFile,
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
            config: bundle.config,
            base_commit: head,
        })
    } else {
        let org_file = config_files::parse_org_file(
            files
                .get(ORG_FILE)
                .ok_or_else(|| format!("{ORG_FILE} is required"))?,
        )?;
        let mut defaults = config_files::parse_repo_defaults(
            files
                .get(DEFAULTS_FILE)
                .ok_or_else(|| format!("{DEFAULTS_FILE} is required"))?,
        )?;
        if defaults.repo.visibility.is_none() {
            defaults.repo.visibility = Some("internal".to_string());
        }
        if defaults.repo.default_branch.is_none() {
            defaults.repo.default_branch = Some("main".to_string());
        }
        if defaults.repo.archived.is_none() {
            defaults.repo.archived = Some(false);
        }
        if defaults.repo.immutable_releases.is_none() {
            defaults.repo.immutable_releases = Some(false);
        }
        if defaults.repo.actions.is_none() {
            defaults.repo.actions = Some(
                state
                    .gitops
                    .action_policy()
                    .unwrap_or_else(|_| config_files::ActionPolicySettings::default()),
            );
        }
        let bindings = group_binding_rows(org_file.bindings.iter().map(|binding| {
            (
                binding.subject.clone(),
                binding.action.clone(),
                binding.ref_pattern.clone().unwrap_or_default(),
            )
        }));
        Ok(SettingsFormValues::Org {
            org_file,
            defaults,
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

fn repo_settings_sidebar_html(
    org: &OrgRecord,
    repo: &RepoRecord,
    active: &str,
    subsections: &[(&str, &str)],
) -> String {
    let base = format!("/r/{}/{}", escape_url(&org.name), escape_url(&repo.name));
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
    let subsection_html = if subsections.is_empty() {
        String::new()
    } else {
        let mut links = String::new();
        for (anchor, label) in subsections {
            links.push_str(&format!(
                "<a class=\"settings-nav-sub\" href=\"#{}\">{}</a>",
                escape(anchor),
                escape(label)
            ));
        }
        format!("<div class=\"settings-nav-group\">{links}</div>")
    };
    format!(
        "<aside class=\"settings-sidebar\">\
         <nav class=\"settings-nav\" aria-label=\"Repository settings\">\
         <a class=\"{settings_class}\" href=\"{base}/settings\">{} {general_label}</a>\
         {subsection_html}\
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
    )
    .await;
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
            org_file,
            defaults,
            bindings,
            base_commit,
        } => render_org_settings_form(
            org,
            org_file,
            defaults,
            bindings,
            &binding_profiles,
            base_commit,
            can_edit,
        ),
        SettingsFormValues::Root {
            config,
            base_commit,
        } => render_root_settings_form(org, config, base_commit, can_edit),
    };
    let sidebar = repo_settings_sidebar_html(
        org,
        repo,
        "settings",
        if is_root {
            &[
                ("gitops", "GitOps"),
                ("display", "Display"),
                ("site", "Site"),
                ("grit-actions", "Grit Actions"),
            ]
        } else {
            &[
                ("general", "General"),
                ("repository-defaults", "Repository defaults"),
                ("organisation-rbac-bindings", "Organisation RBAC bindings"),
            ]
        },
    );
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

/// Render a settings card heading with the same hover `#` anchor as rendered Markdown headings.
fn settings_card_heading_html(id: &str, label: &str) -> String {
    format!(
        r##"<h2 id="{id}"><a class="heading-anchor" href="#{id}" aria-label="Link to this heading">#</a>{label}</h2>"##,
        id = escape(id),
        label = escape(label),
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
    org_file: &config_files::OrgFile,
    defaults: &config_files::RepoDefaultsFile,
    bindings: &[BindingGroupValues],
    profiles: &BTreeMap<String, ProfileSummary>,
    base_commit: &str,
    can_edit: bool,
) -> String {
    let disabled = if can_edit { "" } else { " disabled" };
    let code_url = format!("/r/{}/_config/settings/code", escape_url(&org.name));
    let org_fields = org_file.render_fields("", !can_edit, &code_url);
    let defaults_fields = defaults.render_fields("", !can_edit, &code_url);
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
    let bindings_heading =
        settings_card_heading_html("organisation-rbac-bindings", "Organisation RBAC bindings");
    format!(
        r#"<form class="settings-form" method="post" action="{action}">
<input type="hidden" name="base_commit" value="{base_commit}">
<input type="hidden" name="bindings_present" value="1">
{org_fields}
{defaults_fields}
<section class="creation-card settings-card" data-binding-section>
{heading}
<p class="field-hint">Bindings apply to the whole organisation. Subjects group their actions; ref patterns only narrow ref-scoped actions, and leaving a ref pattern empty allows all refs.</p>
<div class="binding-groups" data-binding-groups>{binding_groups}</div>
<template data-new-subject-template>{template_group}</template>
<div class="binding-actions"><button type="button" class="btn btn-sm" data-add-group{disabled}>{add_icon} Add subject</button></div>
</section>
<div class="form-actions"><button type="submit" class="btn btn-primary"{disabled}>Save settings</button></div>
</form>"#,
        action = escape(&action),
        base_commit = escape(base_commit),
        org_fields = org_fields,
        defaults_fields = defaults_fields,
        disabled = disabled,
        binding_groups = binding_groups,
        template_group = template_group,
        add_icon = icon("plus"),
        heading = bindings_heading,
    )
}

fn render_root_settings_form(
    org: &OrgRecord,
    config: &RootConfigFile,
    base_commit: &str,
    can_edit: bool,
) -> String {
    let disabled = if can_edit { "" } else { " disabled" };
    let action = format!("/r/{}/{}/settings", escape_url(&org.name), CONFIG_REPO);
    let code_url = format!("/r/{}/_config/settings/code", escape_url(&org.name));
    let fields = config.render_fields("", !can_edit, &code_url);
    format!(
        r#"<form class="settings-form" method="post" action="{action}">
<input type="hidden" name="base_commit" value="{base_commit}">
{fields}
<div class="form-actions"><button type="submit" class="btn btn-primary"{disabled}>Save settings</button></div>
</form>"#,
        action = escape(&action),
        base_commit = escape(base_commit),
        fields = fields,
        disabled = disabled,
    )
}

#[derive(Clone)]
struct RepoFormValues {
    description: String,
    visibility: String,
    default_branch: String,
    archived: bool,
    immutable_releases: bool,
    workflows: Option<config_files::WorkflowSource>,
    actions: Option<config_files::ActionPolicySettings>,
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
    )?;
    let resolved_actions = config_files::validate_org_files(&files)
        .ok()
        .and_then(|resolved| resolved.repos.get(&repo.name).cloned())
        .and_then(|resolved| resolved.actions);
    let root_actions = state
        .gitops
        .action_policy()
        .unwrap_or_else(|_| config_files::ActionPolicySettings::default());
    let effective_actions = root_actions.resolve_with(
        repo_file
            .repo
            .actions
            .as_ref()
            .or(resolved_actions.as_ref()),
    );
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
        workflows: repo_file.repo.workflows,
        actions: Some(effective_actions),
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
    let action = format!(
        "/r/{}/{}/settings",
        escape_url(&org.name),
        escape_url(&repo.name)
    );
    let code_url = repo_settings_code_url(org, repo);
    let repo_file = config_files::RepoFile {
        repo: config_files::RepoSection {
            description: values.description.clone(),
            storage_key: None,
            extends: None,
            config_from: values.config_from.clone(),
            visibility: Some(values.visibility.clone()),
            default_branch: Some(values.default_branch.clone()),
            archived: Some(values.archived),
            immutable_releases: Some(values.immutable_releases),
            workflows: values.workflows,
            actions: values.actions.clone(),
        },
        bindings: values.bindings.clone(),
    };
    let fields = repo_file.render_fields("", !can_edit, &code_url);
    let bindings_heading = settings_card_heading_html("repository-bindings", "Repository bindings");
    format!(
        r#"<form class="settings-form" method="post" action="{action}">
<input type="hidden" name="base_commit" value="{base_commit}">
{fields}
<section class="creation-card settings-card">
{heading}
<div class="wizard-pending"><strong>Not yet editable in this form — edit as code:</strong> repository bindings. <a href="{code_url}">Edit <code>{repo_file_path}</code></a></div>
</section>
<div class="form-actions"><button type="submit" class="btn btn-primary"{disabled}>Save settings</button></div>
</form>"#,
        action = escape(&action),
        base_commit = escape(&values.base_commit),
        fields = fields,
        code_url = escape(&code_url),
        repo_file_path = escape(&config_files::repo_file_path(&repo.name)),
        disabled = disabled,
        heading = bindings_heading,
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
    )
    .await;
    let subsections: &[(&str, &str)] = if values.config_from.is_some() {
        &[]
    } else {
        &[
            ("repository", "Repository"),
            ("repository-bindings", "Repository bindings"),
        ]
    };
    let sidebar = repo_settings_sidebar_html(org, repo, "settings", subsections);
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
        let (org, repo) =
            match resolve_config_repo_page(&state, &identity, &org_name, &repo_name).await {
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
        let repo_pairs = form_pairs_with_aliases(
            &pairs,
            &[
                ("description", "repo.description"),
                ("repo_description", "repo.description"),
                ("visibility", "repo.visibility"),
                ("repo_visibility", "repo.visibility"),
                ("default_visibility", "repo.visibility"),
                ("default_repo_visibility", "repo.visibility"),
                ("default_branch", "repo.default_branch"),
                ("repo_default_branch", "repo.default_branch"),
                ("default_repo_branch", "repo.default_branch"),
                ("archived", "repo.archived"),
                ("repo_archived", "repo.archived"),
                ("immutable_releases", "repo.immutable_releases"),
                ("repo_immutable_releases", "repo.immutable_releases"),
            ],
        );
        let config_repo = match ensure_org_config_repo_for_settings(&state, &org).await {
            Ok(repo) => repo,
            Err(message) => return internal_page_response(&state, &identity, &message),
        };
        let (_, config_files_map) = match state.gitops.load_files(&config_repo).await {
            Ok(value) => value,
            Err(error) => return internal_page_response(&state, &identity, &error.to_string()),
        };
        let path = config_files::repo_file_path(&repo.name);
        let mut repo_file = match config_files_map
            .get(&path)
            .ok_or_else(|| format!("{path} is missing"))
            .and_then(|text| config_files::parse_repo_file(&path, text))
        {
            Ok(value) => value,
            Err(message) => return internal_page_response(&state, &identity, &message),
        };
        if let Err(message) = repo_file.apply_fields(&repo_pairs, "") {
            values.base_commit = base_commit.clone();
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
        if let Some(branch) = repo_file.repo.default_branch.as_deref() {
            match config_files::normalize_branch(branch) {
                Ok(normalized) => repo_file.repo.default_branch = Some(normalized),
                Err(message) => {
                    values.base_commit = base_commit.clone();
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
            }
        }
        values.description = repo_file.repo.description.clone();
        values.visibility = repo_file
            .repo
            .visibility
            .clone()
            .unwrap_or(values.visibility);
        let next_default_branch = repo_file
            .repo
            .default_branch
            .as_deref()
            .map(|branch| {
                branch
                    .strip_prefix("refs/heads/")
                    .unwrap_or(branch)
                    .to_string()
            })
            .unwrap_or_else(|| values.default_branch.clone());
        values.default_branch = next_default_branch;
        values.archived = repo_file.repo.archived.unwrap_or(values.archived);
        values.immutable_releases = repo_file
            .repo
            .immutable_releases
            .unwrap_or(values.immutable_releases);
        values.actions = repo_file.repo.actions.clone();
        values.bindings = repo_file.bindings.clone();
        values.base_commit = base_commit.clone();
        let location = format!(
            "/r/{}/{}/settings",
            escape_url(&org.name),
            escape_url(&repo.name)
        );
        return match state
            .gitops
            .update_repo_settings_document(
                &org,
                &config_repo,
                &repo.name,
                base,
                &repo_file,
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

    let root_pairs = form_pairs_with_aliases(
        &pairs,
        &[
            ("site_title", "site.title"),
            ("title", "site.title"),
            ("site_subtitle", "site.subtitle"),
            ("subtitle", "site.subtitle"),
            ("site_description", "site.description"),
            ("description", "site.description"),
            ("allow_mutations", "gitops.allow_mutations"),
            ("gitops_allow_mutations", "gitops.allow_mutations"),
            ("hide_underscore_repos", "display.hide_underscore_repos"),
            (
                "display_hide_underscore_repos",
                "display.hide_underscore_repos",
            ),
            ("hide_unauthorized_pages", "display.hide_unauthorized_pages"),
            (
                "display_hide_unauthorized_pages",
                "display.hide_unauthorized_pages",
            ),
        ],
    );
    if org.name == config_files::ROOT_ORG {
        let (_, files) = match state.gitops.load_files(&repo).await {
            Ok(value) => value,
            Err(error) => return internal_page_response(&state, &identity, &error.to_string()),
        };
        let mut config = match config_files::validate_root_files(&files) {
            Ok(bundle) => bundle.config,
            Err(message) => return internal_page_response(&state, &identity, &message),
        };
        if let Err(message) = config.apply_fields(&root_pairs, "") {
            let values = SettingsFormValues::Root {
                config,
                base_commit: base_commit.clone(),
            };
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
        let values = SettingsFormValues::Root {
            config: config.clone(),
            base_commit: base_commit.clone(),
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

    let org_pairs = form_pairs_with_aliases(
        &pairs,
        &[
            ("description", "org.description"),
            ("org_description", "org.description"),
            ("visibility", "repo.visibility"),
            ("repo_visibility", "repo.visibility"),
            ("default_visibility", "repo.visibility"),
            ("default_repo_visibility", "repo.visibility"),
            ("default_branch", "repo.default_branch"),
            ("repo_default_branch", "repo.default_branch"),
            ("default_repo_branch", "repo.default_branch"),
            ("immutable_releases", "repo.immutable_releases"),
            ("repo_immutable_releases", "repo.immutable_releases"),
            ("archived", "repo.archived"),
            ("repo_archived", "repo.archived"),
        ],
    );
    let (_, files) = match state.gitops.load_files(&repo).await {
        Ok(value) => value,
        Err(error) => return internal_page_response(&state, &identity, &error.to_string()),
    };
    let mut org_file = match files
        .get(ORG_FILE)
        .ok_or_else(|| format!("{ORG_FILE} is required"))
        .and_then(|text| config_files::parse_org_file(text))
    {
        Ok(value) => value,
        Err(message) => return internal_page_response(&state, &identity, &message),
    };
    let mut defaults = match files
        .get(DEFAULTS_FILE)
        .ok_or_else(|| format!("{DEFAULTS_FILE} is required"))
        .and_then(|text| config_files::parse_repo_defaults(text))
    {
        Ok(value) => value,
        Err(message) => return internal_page_response(&state, &identity, &message),
    };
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
        group_binding_rows(org_file.bindings.iter().map(|binding| {
            (
                binding.subject.clone(),
                binding.action.clone(),
                binding.ref_pattern.clone().unwrap_or_default(),
            )
        }))
    } else {
        Vec::new()
    };
    let mut values = SettingsFormValues::Org {
        org_file: org_file.clone(),
        defaults: defaults.clone(),
        bindings: binding_groups.clone(),
        base_commit: base_commit.clone(),
    };
    if let Err(message) = org_file.apply_fields(&org_pairs, "") {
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
    if let Err(message) = defaults.apply_fields(&org_pairs, "") {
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
    if let Some(branch) = defaults.repo.default_branch.as_deref() {
        match config_files::normalize_branch(branch) {
            Ok(normalized) => defaults.repo.default_branch = Some(normalized),
            Err(message) => {
                values = SettingsFormValues::Org {
                    org_file: org_file.clone(),
                    defaults: defaults.clone(),
                    bindings: binding_groups.clone(),
                    base_commit: base_commit.clone(),
                };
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
        }
    }
    values = SettingsFormValues::Org {
        org_file: org_file.clone(),
        defaults: defaults.clone(),
        bindings: binding_groups.clone(),
        base_commit: base_commit.clone(),
    };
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
    org_file.bindings = specs;
    let values = SettingsFormValues::Org {
        org_file: org_file.clone(),
        defaults: defaults.clone(),
        bindings: binding_groups,
        base_commit: base_commit.clone(),
    };
    match state
        .gitops
        .update_org_settings_documents(
            &org,
            &repo,
            base,
            &org_file,
            &defaults,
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
    )
    .await;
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
        let heading = settings_card_heading_html("create-rule", "Create rule");
        format!(
            "<section class=\"creation-card settings-card rule-editor\">\
             {heading}\
             <form method=\"post\" action=\"{action}\" class=\"settings-form rule-form\">\
             <input type=\"hidden\" name=\"operation\" value=\"create\">\
             <input type=\"hidden\" name=\"base_commit\" value=\"{base_commit}\">\
             {fields}\
             <div class=\"form-actions\"><button type=\"submit\" class=\"btn btn-primary\">Create rule</button></div>\
             </form></section>",
            action = escape(&action),
            base_commit = escape(&doc.base_commit),
            fields = rule_form_fields_html("create", &create_rule),
            heading = heading,
        )
    } else {
        String::new()
    };
    let sidebar = repo_settings_sidebar_html(org, repo, "rules", &[]);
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
            let fields: [(&str, &[String]); 2] = [
                ("email", &metadata.email),
                ("message subject", &metadata.message_subject),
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
         <div class=\"rule-regex-row\"><strong>Branch name allowlist</strong> {branch_name_patterns}</div>\
         <div class=\"rule-regex-row\"><strong>Commit metadata allowlists</strong> {metadata}</div>\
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
            flag_html("Block creations", rule.restrict_creations),
            flag_html("Block updates", rule.restrict_updates),
            flag_html("Block deletions", rule.restrict_deletions),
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
         <fieldset class=\"rule-fieldset\"><legend>Commit metadata allowlists</legend><div class=\"rule-form-grid\">{email}{message_subject}</div></fieldset>",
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
            "Block creations",
            rule.restrict_creations
        ),
        restrict_updates = checkbox("restrict_updates", "Block updates", rule.restrict_updates),
        restrict_deletions = checkbox(
            "restrict_deletions",
            "Block deletions",
            rule.restrict_deletions
        ),
        branch_name_patterns = textarea(
            "branch_name_patterns",
            "Branch name allowlist",
            &rule.branch_name_patterns,
            "^feature/[a-z0-9._-]+$",
            "Full-match regex allowlist, one per line; a new branch name must match one of these. Requires a branch target.",
        ),
        email = textarea(
            "email",
            "Email address allowlist",
            &metadata.email,
            "^[^@]+@example\\.com$",
            "Full-match regex allowlist, one per line; both author and committer email addresses must match one of these."
        ),
        message_subject = textarea(
            "message_subject",
            "Message subject allowlist",
            &metadata.message_subject,
            "^(feat|fix): .+",
            "Full-match regex allowlist, one per line; every introduced commit subject must match one of these."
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
        email: form_pattern_list(pairs, "email"),
        message_subject: form_pattern_list(pairs, "message_subject"),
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
        format!(
            "<p>Not signed in. <a href=\"{}\">Sign in</a>.</p>",
            login_href()
        )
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
                if children.len() != 1 {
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
                if child.kind != "tree" {
                    entry.kind = child.kind.clone();
                    entry.file_mode = child.file_mode.clone();
                    entry.size = child.size;
                    break;
                }
            }
        }
        resolved.push(entry);
    }
    resolved.sort_by(|left, right| {
        let left_is_dir = left.kind == "tree";
        let right_is_dir = right.kind == "tree";
        right_is_dir
            .cmp(&left_is_dir)
            .then_with(|| {
                left.path
                    .to_ascii_lowercase()
                    .cmp(&right.path.to_ascii_lowercase())
            })
            .then_with(|| left.path.cmp(&right.path))
    });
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

fn utc_time_parts(timestamp: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = timestamp.div_euclid(86_400);
    let seconds = timestamp.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = (seconds / 3_600) as u32;
    let minute = ((seconds % 3_600) / 60) as u32;
    let second = (seconds % 60) as u32;
    (year, month, day, hour, minute, second)
}

fn format_utc_tooltip(timestamp: i64) -> String {
    let (year, month, day, hour, minute, second) = utc_time_parts(timestamp);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC+0")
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

fn ref_dropdown_html(
    org: &OrgRecord,
    repo: &RepoRecord,
    target: &RevisionTarget,
    visible_refs: &[RefView],
    path: &str,
) -> String {
    let mut ref_links = String::new();
    for reference in visible_refs.iter().take(30) {
        let url = ref_url(org, repo, &reference.name, path);
        ref_links.push_str(&format!(
            "<a href=\"{}\"><code>{}</code></a>",
            escape(&url),
            escape(&reference.name)
        ));
    }
    format!(
        "<details class=\"dropdown ref-dropdown\"><summary class=\"btn\">{} <strong>{}</strong></summary>\
         <div class=\"dropdown-menu\"><h3>Switch ref</h3>{}</div></details>",
        icon("branch"),
        escape(&ref_label(target.spec())),
        ref_links
    )
}

/// Count commits reachable from the target revision, caching by the resolved
/// head commit so repeated page renders do not re-walk the history.
async fn commit_count_for(state: &AppState, repo: &RepoRecord, target: &RevisionTarget) -> u64 {
    let head = match state
        .backend
        .list_commits(&repo.storage_key, target.spec(), 1, None, None)
        .await
    {
        Ok(view) => view.commits.into_iter().next(),
        Err(_) => return 0,
    };
    let Some(head) = head else {
        return 0;
    };
    if let Some(count) = state.commit_counts.get(&repo.storage_key, &head.id) {
        return count;
    }
    let mut total = 0u64;
    let mut token: Option<String> = None;
    loop {
        let page = match state
            .backend
            .list_commits(&repo.storage_key, target.spec(), 0, None, token.as_deref())
            .await
        {
            Ok(page) => page,
            Err(_) => break,
        };
        total = total.saturating_add(page.commits.len() as u64);
        if page.next_page_token.is_empty()
            || token.as_deref() == Some(page.next_page_token.as_str())
        {
            break;
        }
        token = Some(page.next_page_token);
    }
    state
        .commit_counts
        .insert(&repo.storage_key, &head.id, total);
    total
}

#[allow(clippy::too_many_arguments)]
async fn repo_header_html(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
    target: &RevisionTarget,
    visible_refs: &[RefView],
    active: &str,
    _path: &str,
) -> String {
    let root_url = repo_path_url(org, repo, target, None);
    let commits_url = commits_page_url(org, repo, target.spec(), 1);
    let branches_url = branches_page_url(org, repo);
    let tags_url = tags_page_url(org, repo);
    let releases_url = releases_page_url(org, repo);
    let release_count = visible_release_count(state, identity, org, repo);
    let commit_count = commit_count_for(state, repo, target).await;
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
        badges.push_str("<span class=\"badge badge-warning\">hidden</span>");
    }
    if repo.archived {
        badges.push_str("<span class=\"badge\">Archived</span>");
    }
    let code_active = if active == "code" { " active" } else { "" };
    let commits_active = if active == "commits" { " active" } else { "" };
    let actions_active = if active == "actions" { " active" } else { "" };
    let releases_active = if active == "releases" { " active" } else { "" };
    let branches_active = if active == "branches" { " active" } else { "" };
    let tags_active = if active == "tags" { " active" } else { "" };
    let settings_active = if matches!(active, "settings" | "rules") {
        " active"
    } else {
        ""
    };
    let actions_url = actions_page_url(org, repo);
    let action_count = state
        .store
        .repo_workflow_count(repo.id)
        .ok()
        .flatten()
        .unwrap_or(0);
    let settings_url = format!(
        "/r/{}/{}/settings",
        escape_url(&org.name),
        escape_url(&repo.name)
    );
    let configured_tabs = state
        .gitops
        .repo_tabs()
        .unwrap_or_else(|_| config_files::default_repo_tabs());
    let mut seen_tabs = Vec::new();
    let mut tab_links = String::new();
    for tab in configured_tabs {
        if seen_tabs.contains(&tab) {
            continue;
        }
        seen_tabs.push(tab);
        let link = match tab {
            RepoTab::Code => format!(
                "<a class=\"repo-tab{code_active}\" href=\"{}\">{} Code</a>",
                escape(&root_url),
                icon("code")
            ),
            RepoTab::Commits => format!(
                "<a class=\"repo-tab{commits_active}\" href=\"{}\">{} Commits <span class=\"counter\">{}</span></a>",
                escape(&commits_url),
                icon("commit"),
                commit_count
            ),
            RepoTab::Branches => format!(
                "<a class=\"repo-tab{branches_active}\" href=\"{}\">{} {} <span class=\"counter\">{}</span></a>",
                escape(&branches_url),
                icon("branch"),
                branch_label,
                branch_count
            ),
            RepoTab::Tags => format!(
                "<a class=\"repo-tab{tags_active}\" href=\"{}\">{} {} <span class=\"counter\">{}</span></a>",
                escape(&tags_url),
                icon("tag"),
                tag_label,
                tag_count
            ),
            RepoTab::Actions => format!(
                "<a class=\"repo-tab{actions_active}\" href=\"{}\">{} Actions <span class=\"counter\">{}</span></a>",
                escape(&actions_url),
                icon("actions"),
                action_count
            ),
            RepoTab::Releases => format!(
                "<a class=\"repo-tab{releases_active}\" href=\"{}\">{} Releases <span class=\"counter\">{}</span></a>",
                escape(&releases_url),
                icon("tag"),
                release_count
            ),
            RepoTab::Settings => format!(
                "<a class=\"repo-tab{settings_active}\" href=\"{}\">{} Settings</a>",
                escape(&settings_url),
                icon("settings")
            ),
        };
        tab_links.push_str(&link);
    }
    let tabs = format!("<nav class=\"repo-tabs\" aria-label=\"Repository\">{tab_links}</nav>");
    format!(
        "<header class=\"repo-header\">\
         <div class=\"repo-title-row\"><div class=\"repo-title\">{}<a href=\"{}\">{}</a>{}</div></div>\
         <div class=\"repo-tabs-row\">{}</div></header>",
        icon("repo"),
        escape(&root_url),
        escape(&repo.name),
        badges,
        tabs
    )
}

#[allow(clippy::too_many_arguments)]
fn file_box_html(
    org: &OrgRecord,
    repo: &RepoRecord,
    target: &RevisionTarget,
    visible_refs: &[RefView],
    path: &str,
    entries: &[TreeEntryView],
    commits: &[CommitView],
    row_commits: &[Option<CommitView>],
    ci_status: Option<&(i64, String)>,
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
    let ci_status_html = match ci_status {
        Some((run_id, status)) => format!(
            "<a class=\"commit-ci\" href=\"/r/{}/{}/actions/runs/{}\" title=\"Latest CI run: {}\">{}</a>",
            escape_url(&org.name),
            escape_url(&repo.name),
            run_id,
            escape(ci_status_label(status)),
            ci_status_icon(status)
        ),
        None => String::new(),
    };
    let ref_selector = ref_dropdown_html(org, repo, target, visible_refs, path);
    let mut output = format!(
        "<div class=\"file-box directory-box\"><div class=\"file-list-header\">\
         {}{}<span class=\"commit-author\">{}</span>{}\
         <span class=\"commit-summary\">{}</span>\
         <span class=\"commit-meta\"><span class=\"commit-sha\">{}</span></span><span class=\"commit-time\">{}</span>\
         </div>",
        ref_selector,
        avatar_name_html(&header_author, "gh-avatar-sm"),
        escape(&header_author),
        ci_status_html,
        header_summary_html,
        header_sha_html,
        header_time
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
            "<li>{}<span><strong>hidden</strong> underscore-prefixed repository</span></li>",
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

fn repo_clone_card_html(state: &AppState, org: &OrgRecord, repo: &RepoRecord) -> String {
    let clone_url = format!(
        "{}/{}/{}.git",
        state.public_url.trim_end_matches('/'),
        org.name,
        repo.name
    );
    format!(
        "<section id=\"clone-repository\" class=\"sidebar-card sidebar-clone\"><h2>Clone this repository</h2>\
         <div class=\"clone-field\"><input id=\"clone-url\" type=\"text\" readonly aria-label=\"Clone URL\" value=\"{}\" data-select-all>\
         <button type=\"button\" class=\"btn copy-button\" data-copy=\"#clone-url\">{} Copy</button></div></section>",
        escape(&clone_url),
        icon("copy")
    )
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
            RepoSidebarComponent::Clone => output.push_str(&repo_clone_card_html(state, org, repo)),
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
            RepoSidebarComponent::Activity => {
                crate::activity::ensure_activity_backfilled(state, repo);
                if let Ok(graph) =
                    crate::activity::repo_activity_graph(&state.store, repo.id, unix_now_seconds())
                {
                    output.push_str(&repo_activity_card_html(&graph));
                }
            }
            RepoSidebarComponent::CommandLine => {
                output.push_str(&command_section(state, identity, org, repo));
            }
        }
    }
    output
}

fn repo_activity_card_html(graph: &ActivityGraph) -> String {
    if graph.oldest_commit_at.is_none() {
        return "<section class=\"sidebar-card repo-activity-card\"><h2>Activity</h2><p class=\"about-text\">No commits recorded yet.</p></section>".to_string();
    }
    format!(
        "<section class=\"sidebar-card repo-activity-card\"><h2>Activity</h2><p class=\"activity-summary\">{} commits · {}</p><div class=\"activity-chart\">{}</div>{}</section>",
        graph.total,
        escape(graph.window.label()),
        activity_svg(graph, 260, 72, "activity-chart-svg", true),
        activity_axis_html(&graph.window)
    )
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
                &visible_refs,
                path,
                &entries,
                &commits,
                &row_commits,
                None,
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
                )
                .await,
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

fn is_markdown_path(path: &str) -> bool {
    let filename = path.rsplit('/').next().unwrap_or(path);
    filename.rsplit_once('.').is_some_and(|(stem, extension)| {
        !stem.is_empty()
            && (extension.eq_ignore_ascii_case("md") || extension.eq_ignore_ascii_case("markdown"))
    })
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
            let mut view_toggle = String::new();
            let content = if blob.bytes.contains(&0) {
                format!(
                    "<div class=\"blob-empty\">Binary object ({} bytes).</div>",
                    blob.size
                )
            } else {
                match String::from_utf8(blob.bytes) {
                    Ok(text) if is_markdown_path(path) => {
                        view_toggle.push_str(
                            "<div class=\"blob-view-toggle\" role=\"group\" aria-label=\"File view\">\
                             <button type=\"button\" class=\"btn btn-sm active\" data-blob-view=\"markdown\" aria-pressed=\"true\">Markdown</button>\
                             <button type=\"button\" class=\"btn btn-sm\" data-blob-view=\"source\" aria-pressed=\"false\">Source</button></div>",
                        );
                        format!(
                            "<div class=\"markdown-body\" data-blob-panel=\"markdown\">{}</div>\
                             <div class=\"blob-source\" data-blob-panel=\"source\" hidden><pre>{}</pre></div>",
                            render_markdown(&text),
                            escape(&text)
                        )
                    }
                    Ok(text) => format!("<pre>{}</pre>", escape(&text)),
                    Err(_) => format!(
                        "<div class=\"blob-empty\">Binary object ({} bytes).</div>",
                        blob.size
                    ),
                }
            };
            let body = format!(
                "{}{}<div class=\"blob-box\"><div class=\"blob-header\"><div class=\"blob-path\">{}<strong>{}</strong></div><div class=\"blob-actions\">{}<div class=\"blob-action-group\" role=\"group\" aria-label=\"File actions\"><a class=\"btn btn-sm\" href=\"{}\">Raw</a><button type=\"button\" class=\"copy-button\" data-copy=\".blob-box pre\">{} Copy</button></div></div></div>{}</div>",
                repo_header_html(
                    state,
                    identity,
                    org,
                    repo,
                    target,
                    &visible_refs,
                    "code",
                    path
                )
                .await,
                breadcrumb_html(org, repo, target, path, false),
                icon("file"),
                escape(filename),
                view_toggle,
                escape(&raw_url),
                icon("copy"),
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
    BuiltinAction(&'a str),
}

fn header_context_html(context: Option<PageContext<'_>>) -> String {
    match context {
        None => String::new(),
        Some(PageContext::Plain(text)) => format!(
            "<span class=\"gh-header-context\"><span class=\"context-main\">{}</span></span>",
            escape(text)
        ),
        Some(PageContext::BuiltinAction(action)) => format!(
            "<span class=\"gh-header-context\">\
             <a href=\"/actions\">actions</a>\
             <span class=\"context-sep\">/</span>\
             <a href=\"/actions/{}\">{}</a>\
             </span>",
            escape_url(action),
            escape(action)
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
        format!(
            "<a class=\"btn btn-sm\" href=\"{}\">Sign in</a>",
            login_href()
        )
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
        "commit" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 16 16\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M11.93 8.5a4.002 4.002 0 0 1-7.86 0H.75a.75.75 0 0 1 0-1.5h3.32a4.002 4.002 0 0 1 7.86 0h3.32a.75.75 0 0 1 0 1.5h-3.32ZM8 10.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z\"/></svg>"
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
        "sort" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 16 16\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M1 2.5h14V4H1zM1 7.25h10v1.5H1zM1 12h6v1.5H1z\"/></svg>"
        }
        "settings" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 512 512\" width=\"16\" height=\"16\" fill=\"currentColor\"><path d=\"M495.9 166.6c3.2 8.7 .5 18.4-6.4 24.6l-43.3 39.4c1.1 8.3 1.7 16.8 1.7 25.4s-.6 17.1-1.7 25.4l43.3 39.4c6.9 6.2 9.6 15.9 6.4 24.6c-4.4 11.9-9.7 23.3-15.8 34.3l-4.7 8.1c-6.6 11-14 21.4-22.1 31.2c-5.9 7.2-15.7 9.6-24.5 6.8l-55.7-17.7c-13.4 10.3-28.2 18.9-44 25.4l-12.5 57.1c-2 9.1-9 16.3-18.2 17.8c-13.8 2.3-28 3.5-42.5 3.5s-28.7-1.2-42.5-3.5c-9.2-1.5-16.2-8.7-18.2-17.8l-12.5-57.1c-15.8-6.5-30.6-15.1-44-25.4L83.1 425.9c-8.8 2.8-18.6 .3-24.5-6.8c-8.1-9.8-15.5-20.2-22.1-31.2l-4.7-8.1c-6.1-11-11.4-22.4-15.8-34.3c-3.2-8.7-.5-18.4 6.4-24.6l43.3-39.4C64.6 273.1 64 264.6 64 256s.6-17.1 1.7-25.4L22.4 191.2c-6.9-6.2-9.6-15.9-6.4-24.6c4.4-11.9 9.7-23.3 15.8-34.3l4.7-8.1c6.6-11 14-21.4 22.1-31.2c5.9-7.2 15.7-9.6 24.5-6.8l55.7 17.7c13.4-10.3 28.2-18.9 44-25.4l12.5-57.1c2-9.1 9-16.3 18.2-17.8C227.3 1.2 241.5 0 256 0s28.7 1.2 42.5 3.5c9.2 1.5 16.2 8.7 18.2 17.8l12.5 57.1c15.8 6.5 30.6 15.1 44 25.4l55.7-17.7c8.8-2.8 18.6-.3 24.5 6.8c8.1 9.8 15.5 20.2 22.1 31.2l4.7 8.1c6.1 11 11.4 22.4 15.8 34.3zM256 336a80 80 0 1 0 0-160 80 80 0 1 0 0 160z\"/></svg>"
        }
        "actions" => {
            "<svg aria-hidden=\"true\" viewBox=\"0 0 16 16\" width=\"16\" height=\"16\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"><circle cx=\"8\" cy=\"8\" r=\"6.25\"/><path fill=\"currentColor\" stroke=\"none\" d=\"M6.5 5.25 11 8l-4.5 2.75v-5.5Z\"/></svg>"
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

const CI_RUN_STATUSES: [&str; 7] = [
    "queued",
    "running",
    "success",
    "failure",
    "cancelled",
    "skipped",
    "timed_out",
];

const CI_EVENT_OPTIONS: [&str; 4] = ["push", "workflow_dispatch", "pull_request", "schedule"];

const CI_RERUN_SCRIPT: &str = r#"<script>
(function () {
  var box = document.getElementById("ci-action-error");
  document.querySelectorAll("[data-ci-post]").forEach(function (button) {
    button.addEventListener("click", function () {
      var url = button.getAttribute("data-ci-post");
      if (!url) {
        return;
      }
      button.disabled = true;
      fetch(url, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Accept": "application/json" },
      })
        .then(function (response) {
          if (response.ok) {
            location.reload();
            return null;
          }
          return response.text().then(function (text) {
            var message = text.trim();
            if (message) {
              try {
                var data = JSON.parse(message);
                message = data.error || data.message || message;
              } catch (error) {}
            } else {
              message = "Request failed (" + response.status + ")";
            }
            throw new Error(message);
          });
        })
        .catch(function (error) {
          var message = error && error.message ? error.message : "Request failed";
          if (box) {
            box.textContent = message;
            box.hidden = false;
          } else {
            window.alert(message);
          }
          button.disabled = false;
        });
    });
  });
})();
</script>"#;

const CI_LOG_FILTER_SCRIPT: &str = r#"<script>
(function () {
  var input = document.querySelector("[data-ci-log-filter]");
  if (!input) {
    return;
  }
  function applyFilter() {
    var needle = input.value.trim().toLowerCase();
    document.querySelectorAll(".ci-log-line").forEach(function (line) {
      var text = (line.textContent || "").toLowerCase();
      line.hidden = Boolean(needle) && text.indexOf(needle) === -1;
    });
  }
  input.addEventListener("input", applyFilter);
  input.addEventListener("keyup", applyFilter);
})();
</script>"#;

pub async fn actions_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
    Query(query): Query<ActionsQuery>,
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
        Action::ContentsRead,
        None,
    ) {
        let error = map_access_error(error, identity.anonymous);
        return render_access_error(&state, error, &identity);
    }
    let target = RevisionTarget::Ref(repo.default_branch.clone());
    if let Err(error) = crate::ci::trigger::ensure_workflow_count(&state, &repo).await {
        tracing::warn!(%error, "failed to scan repository workflows");
    }
    let visible_refs = visible_refs_for(&state, &identity, &org, &repo)
        .await
        .unwrap_or_default();
    let filters = RunFilters {
        status: ci_non_empty(query.status.as_deref()),
        event: ci_non_empty(query.event.as_deref()),
        branch: ci_non_empty(query.branch.as_deref()),
        workflow: ci_non_empty(query.workflow.as_deref()),
        actor: ci_non_empty(query.actor.as_deref()),
        limit: Some(50),
    };
    let mut runs = match list_runs(&state.store, repo.id, &filters) {
        Ok(runs) => runs,
        Err(error) => return internal_page_response(&state, &identity, &error.to_string()),
    };
    let search = query.q.as_deref().map(str::trim).unwrap_or_default();
    if !search.is_empty() {
        let needle = search.to_lowercase();
        runs.retain(|run| {
            let haystack = format!(
                "{} {} {} {} {} {} {} {} {}",
                run.title,
                run.workflow_name,
                run.workflow_path,
                run.ref_short,
                run.ref_name,
                run.event,
                run.status,
                ci_actor_name(run),
                run.commit_sha,
            )
            .to_lowercase();
            haystack.contains(&needle)
        });
    }
    let now = unix_now_seconds();
    let any_active = runs.iter().any(|run| ci_status_is_active(&run.status));
    let mut rows = String::new();
    for run in &runs {
        rows.push_str(&ci_run_row_html(&org, &repo, run, now));
    }
    let filtered = [
        &query.status,
        &query.event,
        &query.branch,
        &query.workflow,
        &query.actor,
    ]
    .into_iter()
    .chain(std::iter::once(&query.q))
    .flatten()
    .any(|value| !value.trim().is_empty());
    let list_html = if runs.is_empty() {
        ci_empty_runs_html(filtered)
    } else {
        format!("<div class=\"file-box ci-run-list\">{rows}</div>")
    };
    let count_label = if runs.len() == 1 {
        "1 workflow run".to_string()
    } else {
        format!("{} workflow runs", runs.len())
    };
    let filter_form = ci_filter_form_html(&org, &repo, &query);
    let refresh_notice = if any_active {
        "<div class=\"flash ci-auto-refresh\" role=\"status\">Auto-refreshing every 30 seconds while workflow runs are in progress.</div>\
         <script>setTimeout(()=>location.reload(),30000)</script>"
            .to_string()
    } else {
        String::new()
    };
    let main = format!(
        "<div class=\"ci-page\">\
         <div class=\"ci-page-head\"><div><h1 class=\"ci-page-title\">All workflows</h1>\
         <p class=\"ci-page-subtitle\">{}</p></div></div>\
         {}{}{}\
         </div>",
        escape(&count_label),
        filter_form,
        refresh_notice,
        list_html
    );
    let body = format!(
        "{}{}",
        repo_header_html(
            &state,
            &identity,
            &org,
            &repo,
            &target,
            &visible_refs,
            "actions",
            "",
        )
        .await,
        main
    );
    html_response(
        StatusCode::OK,
        &document_page(
            &state,
            &format!("All workflows · {}/{}", org.name, repo.name),
            &identity,
            Some(PageContext::Repo {
                org: &org.name,
                repo: &repo.name,
                suffix: Some("Actions"),
            }),
            &body,
        ),
    )
}

pub async fn workflow_run_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name, run_id)): Path<(String, String, i64)>,
    Query(query): Query<RunPageQuery>,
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
        Action::ContentsRead,
        None,
    ) {
        let error = map_access_error(error, identity.anonymous);
        return render_access_error(&state, error, &identity);
    }
    let detail = match get_run_detail_with_logs(&state.store, repo.id, run_id) {
        Ok(Some(detail)) => detail,
        Ok(None) => return not_found_response(&state, &identity),
        Err(error) => return internal_page_response(&state, &identity, &error.to_string()),
    };
    if detail.jobs.is_empty() {
        return not_found_response(&state, &identity);
    }
    let run = &detail.run;
    let target = RevisionTarget::Ref(repo.default_branch.clone());
    let visible_refs = visible_refs_for(&state, &identity, &org, &repo)
        .await
        .unwrap_or_default();
    let now = unix_now_seconds();
    let selected_index = query
        .job
        .and_then(|job_id| detail.jobs.iter().position(|entry| entry.job.id == job_id))
        .unwrap_or(0);
    let selected = &detail.jobs[selected_index];
    let can_exec = policy_allows(
        &state,
        &identity,
        &org,
        Some(&repo),
        Action::RunnerExec,
        None,
    )
    .unwrap_or(false);
    let actions_url = actions_page_url(&org, &repo);
    let mut action_buttons = String::new();
    if can_exec {
        let rerun_url = format!(
            "/api/v1/orgs/{}/repos/{}/runs/{}/rerun",
            escape_url(&org.name),
            escape_url(&repo.name),
            run.id
        );
        action_buttons.push_str(&format!(
            "<button type=\"button\" class=\"btn btn-sm\" data-ci-post=\"{}\">Re-run all jobs</button>",
            escape(&rerun_url)
        ));
        if matches!(run.status.as_str(), "queued" | "running") {
            let cancel_url = format!(
                "/api/v1/orgs/{}/repos/{}/runs/{}/cancel",
                escape_url(&org.name),
                escape_url(&repo.name),
                run.id
            );
            action_buttons.push_str(&format!(
                "<button type=\"button\" class=\"btn btn-sm btn-danger\" data-ci-post=\"{}\">Cancel workflow</button>",
                escape(&cancel_url)
            ));
        }
    }
    let action_script = if action_buttons.is_empty() {
        String::new()
    } else {
        CI_RERUN_SCRIPT.to_string()
    };
    let error_box = if can_exec {
        "<div id=\"ci-action-error\" class=\"form-error ci-action-error\" role=\"alert\" hidden></div>"
    } else {
        ""
    };
    let run_title = format!("{} #{}", run_display_title(run), run.run_number);
    let actor = ci_actor_name(run);
    let actor_phrase = ci_actor_phrase(&run.event);
    let run_submeta = format!(
        "<div class=\"ci-run-submeta\">\
         <span><strong>{}</strong></span>\
         <span class=\"badge\">{}</span>\
         <span class=\"ci-ref-pill\"><code>{}</code></span>\
         <span>{} <strong>{}</strong></span>\
         </div>",
        escape(ci_workflow_label(run)),
        escape(&ci_event_label(&run.event)),
        escape(&run.ref_short),
        actor_phrase,
        escape(actor),
    );
    let page_head = format!(
        "<div class=\"ci-run-page-head\">\
         <a class=\"ci-back-link\" href=\"{}\">&larr; All workflows</a>\
         <div class=\"ci-run-heading\">\
         <h1 class=\"ci-run-heading-title\">{}<span>{}</span></h1>\
         <div class=\"ci-run-actions\">{}</div>\
         </div>\
         {}{}\
         </div>",
        escape(&actions_url),
        ci_status_icon(&run.status),
        escape(&run_title),
        action_buttons,
        run_submeta,
        error_box,
    );
    let any_running = run.status == "running"
        || detail
            .jobs
            .iter()
            .any(|entry| entry.job.status == "running");
    let any_queued =
        run.status == "queued" || detail.jobs.iter().any(|entry| entry.job.status == "queued");
    let refresh_html = if any_running {
        "<div class=\"flash ci-auto-refresh\" role=\"status\">Auto-refreshing while this workflow run is active.</div>\
         <script>setTimeout(function(){location.reload();},5000);</script>"
            .to_string()
    } else if any_queued {
        "<div class=\"flash ci-auto-refresh\" role=\"status\">Auto-refreshing while this workflow run is waiting for a runner.</div>\
         <script>setTimeout(function(){location.reload();},15000);</script>"
            .to_string()
    } else {
        String::new()
    };
    let sidebar = ci_run_sidebar_html(
        &org,
        &repo,
        &detail,
        selected.job.id,
        query.job.is_none(),
        now,
    );
    let main = ci_job_panel_html(&selected.job, &selected.steps, &selected.logs, now);
    let header = repo_header_html(
        &state,
        &identity,
        &org,
        &repo,
        &target,
        &visible_refs,
        "actions",
        "",
    )
    .await;
    let body = format!(
        "{header}<div class=\"ci-run-page\">{page_head}{refresh_html}<div class=\"ci-run-layout\">{sidebar}{main}</div></div>{CI_LOG_FILTER_SCRIPT}{action_script}"
    );
    html_response(
        StatusCode::OK,
        &document_page(
            &state,
            &format!("{} · {}/{}", run_title, org.name, repo.name),
            &identity,
            Some(PageContext::Repo {
                org: &org.name,
                repo: &repo.name,
                suffix: Some("Actions"),
            }),
            &body,
        ),
    )
}

fn actions_page_url(org: &OrgRecord, repo: &RepoRecord) -> String {
    format!(
        "/r/{}/{}/actions",
        escape_url(&org.name),
        escape_url(&repo.name)
    )
}

fn workflow_run_url(
    org: &OrgRecord,
    repo: &RepoRecord,
    run_id: i64,
    job_id: Option<i64>,
) -> String {
    let mut url = format!(
        "/r/{}/{}/actions/runs/{}",
        escape_url(&org.name),
        escape_url(&repo.name),
        run_id
    );
    if let Some(job_id) = job_id {
        url.push_str(&format!("?job={job_id}"));
    }
    url
}

fn ci_commit_url(org: &OrgRecord, repo: &RepoRecord, commit_sha: &str) -> String {
    format!(
        "/r/{}/{}/commit/{}",
        escape_url(&org.name),
        escape_url(&repo.name),
        escape_url(commit_sha)
    )
}

fn ci_non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn unix_now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn ci_status_is_active(status: &str) -> bool {
    matches!(status, "queued" | "running" | "pending")
}

fn ci_status_label(status: &str) -> &'static str {
    match status {
        "queued" => "Queued",
        "running" => "Running",
        "success" => "Success",
        "failure" => "Failure",
        "cancelled" => "Cancelled",
        "skipped" => "Skipped",
        "timed_out" => "Timed out",
        "pending" => "Pending",
        _ => "Unknown",
    }
}

fn ci_status_class(status: &str) -> &'static str {
    match status {
        "queued" => "queued",
        "running" => "running",
        "success" => "success",
        "failure" => "failure",
        "cancelled" => "cancelled",
        "skipped" => "skipped",
        "timed_out" => "timed_out",
        "pending" => "pending",
        _ => "pending",
    }
}

fn ci_status_icon(status: &str) -> String {
    let label = ci_status_label(status);
    let class = ci_status_class(status);
    let svg = match class {
        "success" => {
            r#"<svg aria-hidden="true" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="6.25"/><path d="m5.1 8.2 2 2 3.8-3.8"/></svg>"#
        }
        "failure" => {
            r#"<svg aria-hidden="true" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="6.25"/><path d="m5.8 5.8 4.4 4.4M10.2 5.8l-4.4 4.4"/></svg>"#
        }
        "timed_out" => {
            r#"<svg aria-hidden="true" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="6.25"/><path d="M8 4.5v3.8l2.5 1.5"/></svg>"#
        }
        "running" => {
            r#"<svg class="ci-spinner" aria-hidden="true" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="8" cy="8" r="5.5" opacity="0.25"/><path d="M13.5 8A5.5 5.5 0 0 0 8 2.5"/></svg>"#
        }
        "queued" => {
            r#"<svg aria-hidden="true" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="6.25"/><path d="M8 4.5v3.8l2.5 1.5"/></svg>"#
        }
        "cancelled" => {
            r#"<svg aria-hidden="true" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="6.25"/><path d="m4.2 4.2 7.6 7.6"/></svg>"#
        }
        "skipped" => {
            r#"<svg aria-hidden="true" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="6.25"/><path d="M4.8 8h6.4"/></svg>"#
        }
        _ => {
            r#"<svg aria-hidden="true" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="8" cy="8" r="6.25"/><circle cx="8" cy="8" r="2" fill="currentColor" stroke="none"/></svg>"#
        }
    };
    format!(
        "<span class=\"ci-status ci-status-{class}\" title=\"{}\" aria-label=\"{}\">{svg}</span>",
        escape(label),
        escape(label)
    )
}

fn ci_event_label(event: &str) -> String {
    match event {
        "push" => "Push".to_string(),
        "workflow_dispatch" => "Workflow dispatch".to_string(),
        "pull_request" => "Pull request".to_string(),
        "schedule" => "Schedule".to_string(),
        "" => "Unknown".to_string(),
        other => {
            let mut characters = other.replace('_', " ").chars().collect::<Vec<_>>();
            if let Some(first) = characters.first_mut() {
                first.make_ascii_uppercase();
            }
            characters.into_iter().collect()
        }
    }
}

fn ci_workflow_label(run: &RunRecord) -> &str {
    let name = run.workflow_name.trim();
    if name.is_empty() {
        run.workflow_path.trim()
    } else {
        name
    }
}

fn run_display_title(run: &RunRecord) -> String {
    let title = run.title.trim();
    if title.is_empty() {
        ci_workflow_label(run).to_string()
    } else {
        title.to_string()
    }
}

fn ci_actor_name(run: &RunRecord) -> &str {
    let name = run.actor_name.trim();
    if name.is_empty() {
        let subject = run.actor_subject.trim();
        if subject.is_empty() {
            "unknown"
        } else {
            subject
        }
    } else {
        name
    }
}

fn ci_actor_phrase(event: &str) -> &'static str {
    if event == "push" {
        "pushed by"
    } else {
        "triggered by"
    }
}

fn ci_short_sha(sha: &str) -> &str {
    sha.get(..7).unwrap_or(sha)
}

fn format_duration(seconds: i64) -> String {
    let seconds = seconds.max(0);
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3_600 {
        let minutes = seconds / 60;
        let remainder = seconds % 60;
        if remainder == 0 {
            format!("{minutes}m")
        } else {
            format!("{minutes}m {remainder}s")
        }
    } else if seconds < 86_400 {
        let hours = seconds / 3_600;
        let minutes = (seconds % 3_600) / 60;
        if minutes == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {minutes}m")
        }
    } else {
        let days = seconds / 86_400;
        let hours = (seconds % 86_400) / 3_600;
        if hours == 0 {
            format!("{days}d")
        } else {
            format!("{days}d {hours}h")
        }
    }
}

fn elapsed_seconds(start: Option<i64>, end: Option<i64>, now: i64, active: bool) -> Option<i64> {
    let start = start?;
    let end = match end {
        Some(end) => end,
        None if active => now,
        None => return None,
    };
    Some(end.saturating_sub(start).max(0))
}

fn run_duration_seconds(run: &RunRecord, now: i64) -> Option<i64> {
    let active = ci_status_is_active(&run.status);
    let start = run.started_at.or(Some(run.created_at));
    elapsed_seconds(start, run.finished_at, now, active)
}

fn job_duration_seconds(job: &JobRecord, now: i64) -> Option<i64> {
    let active = ci_status_is_active(&job.status);
    let start = job.started_at.or(Some(job.queued_at));
    elapsed_seconds(start, job.finished_at, now, active)
}

fn step_duration_seconds(step: &StepRecord, now: i64) -> Option<i64> {
    let active = step.status == "running";
    elapsed_seconds(step.started_at, step.finished_at, now, active)
}

fn ci_timestamp_html(timestamp: Option<i64>) -> String {
    match timestamp {
        Some(timestamp) => relative_time_html(Some(timestamp)),
        None => "—".to_string(),
    }
}

fn ci_select_html(
    name: &str,
    aria_label: &str,
    selected: Option<&str>,
    all_label: &str,
    options: &[(&str, String)],
) -> String {
    let selected = selected.unwrap_or("");
    let mut html = format!(
        "<select name=\"{}\" aria-label=\"{}\"><option value=\"\"{}>{}</option>",
        escape(name),
        escape(aria_label),
        if selected.is_empty() { " selected" } else { "" },
        escape(all_label)
    );
    let mut selected_seen = false;
    for (value, label) in options {
        let is_selected = *value == selected;
        if is_selected {
            selected_seen = true;
        }
        html.push_str(&format!(
            "<option value=\"{}\"{}>{}</option>",
            escape(value),
            if is_selected { " selected" } else { "" },
            escape(label)
        ));
    }
    if !selected.is_empty() && !selected_seen {
        html.push_str(&format!(
            "<option value=\"{}\" selected>{}</option>",
            escape(selected),
            escape(selected)
        ));
    }
    html.push_str("</select>");
    html
}

fn ci_filter_form_html(org: &OrgRecord, repo: &RepoRecord, query: &ActionsQuery) -> String {
    let action_url = actions_page_url(org, repo);
    let status_options = CI_RUN_STATUSES
        .iter()
        .map(|status| (*status, ci_status_label(status).to_string()))
        .collect::<Vec<_>>();
    let event_options = CI_EVENT_OPTIONS
        .iter()
        .map(|event| (*event, ci_event_label(event)))
        .collect::<Vec<_>>();
    let has_filters = [
        query.status.as_deref(),
        query.event.as_deref(),
        query.branch.as_deref(),
        query.workflow.as_deref(),
        query.actor.as_deref(),
        query.q.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|value| !value.trim().is_empty());
    let clear = if has_filters {
        format!(
            "<a class=\"btn btn-sm\" href=\"{}\">Clear</a>",
            escape(&action_url)
        )
    } else {
        String::new()
    };
    format!(
        "<form class=\"ci-filters\" method=\"get\" action=\"{}\">\
         <input class=\"ci-filter-search\" type=\"search\" name=\"q\" value=\"{}\" placeholder=\"Search workflow runs\" aria-label=\"Search workflow runs\">\
         {}{}\
         <input class=\"ci-filter-input\" type=\"text\" name=\"branch\" value=\"{}\" placeholder=\"Branch or tag\" aria-label=\"Branch or tag\">\
         <input class=\"ci-filter-input\" type=\"text\" name=\"workflow\" value=\"{}\" placeholder=\"Workflow\" aria-label=\"Workflow\">\
         <input class=\"ci-filter-input\" type=\"text\" name=\"actor\" value=\"{}\" placeholder=\"Actor\" aria-label=\"Actor\">\
         <button type=\"submit\" class=\"btn btn-sm\">Filter</button>{}\
         </form>",
        escape(&action_url),
        escape(query.q.as_deref().unwrap_or("")),
        ci_select_html(
            "status",
            "Status",
            query.status.as_deref(),
            "All statuses",
            &status_options
        ),
        ci_select_html(
            "event",
            "Event",
            query.event.as_deref(),
            "All events",
            &event_options
        ),
        escape(query.branch.as_deref().unwrap_or("")),
        escape(query.workflow.as_deref().unwrap_or("")),
        escape(query.actor.as_deref().unwrap_or("")),
        clear
    )
}

fn ci_empty_runs_html(filtered: bool) -> String {
    let message = if filtered {
        "No workflow runs match these filters."
    } else {
        "No workflow runs yet."
    };
    format!(
        "<div class=\"empty-state ci-empty\"><p>{message}</p>\
         <p>Add workflow definitions under <code>.grit/workflows/*.yml</code> to run workflows on push or manually.</p></div>"
    )
}

fn ci_run_row_html(org: &OrgRecord, repo: &RepoRecord, run: &RunRecord, now: i64) -> String {
    let run_url = workflow_run_url(org, repo, run.id, None);
    let commit_url = ci_commit_url(org, repo, &run.commit_sha);
    let commit_short = ci_short_sha(&run.commit_sha);
    let title = run_display_title(run);
    let actor = ci_actor_name(run);
    let actor_phrase = ci_actor_phrase(&run.event);
    let duration = run_duration_seconds(run, now)
        .map(format_duration)
        .unwrap_or_else(|| "—".to_string());
    let ref_class = if run.ref_name.starts_with("refs/tags/") {
        "ci-ref-pill ci-ref-tag"
    } else {
        "ci-ref-pill"
    };
    let progress = format!("{}/{} jobs", run.passed_jobs, run.job_count);
    format!(
        "<article class=\"ci-run-row\">\
         <div class=\"ci-run-status\">{}</div>\
         <div class=\"ci-run-main\">\
         <a class=\"ci-run-title\" href=\"{}\">{}</a>\
         <div class=\"ci-run-meta\">\
         <span class=\"ci-run-workflow\">{}</span>\
         <span class=\"ci-run-number\">#{}</span>\
         <a class=\"ci-run-sha\" href=\"{}\"><code>{}</code></a>\
         <span>{} <strong>{}</strong></span>\
         <span class=\"badge\">{}</span>\
         </div></div>\
         <div class=\"ci-run-side\">\
         <span class=\"{}\"><code>{}</code></span>\
         <span class=\"ci-run-time\">{}</span>\
         <span class=\"ci-run-duration\">{}</span>\
         <span class=\"ci-run-progress\">{}</span>\
         </div>\
         </article>",
        ci_status_icon(&run.status),
        escape(&run_url),
        escape(&title),
        escape(ci_workflow_label(run)),
        run.run_number,
        escape(&commit_url),
        escape(commit_short),
        actor_phrase,
        escape(actor),
        escape(&ci_event_label(&run.event)),
        ref_class,
        escape(&run.ref_short),
        relative_time_html(Some(run.created_at)),
        escape(&duration),
        escape(&progress),
    )
}

fn ci_run_sidebar_html(
    org: &OrgRecord,
    repo: &RepoRecord,
    detail: &RunDetail,
    selected_job_id: i64,
    summary_active: bool,
    now: i64,
) -> String {
    let run = &detail.run;
    let base_url = workflow_run_url(org, repo, run.id, None);
    let summary_class = if summary_active {
        "ci-sidebar-link active"
    } else {
        "ci-sidebar-link"
    };
    let mut jobs_html = String::new();
    for entry in &detail.jobs {
        let job = &entry.job;
        let url = workflow_run_url(org, repo, run.id, Some(job.id));
        let active = job.id == selected_job_id;
        let duration = job_duration_seconds(job, now)
            .map(format_duration)
            .unwrap_or_else(|| "—".to_string());
        jobs_html.push_str(&format!(
            "<li><a class=\"ci-job-link{}\" href=\"{}\"{}>{}{}<span class=\"ci-job-elapsed\">{}</span></a></li>",
            if active { " active" } else { "" },
            escape(&url),
            if active { " aria-current=\"page\"" } else { "" },
            ci_status_icon(&job.status),
            escape(&job.name),
            escape(&duration),
        ));
    }
    let commit_url = ci_commit_url(org, repo, &run.commit_sha);
    let actor = ci_actor_name(run);
    let created = ci_timestamp_html(Some(run.created_at));
    let created_label = if run.event == "push" {
        "Pushed"
    } else {
        "Triggered"
    };
    let started = ci_timestamp_html(run.started_at);
    let finished = ci_timestamp_html(run.finished_at);
    format!(
        "<aside class=\"ci-run-sidebar\">\
         <nav class=\"ci-sidebar-nav\" aria-label=\"Workflow run\">\
         <a class=\"{}\" href=\"{}\">Summary</a>\
         </nav>\
         <div class=\"ci-sidebar-section\"><h2>All jobs</h2><ul class=\"ci-job-list\">{}</ul></div>\
         <div class=\"ci-sidebar-section ci-run-details\"><h2>Run details</h2>\
         <dl class=\"ci-run-facts\">\
         <dt>Event</dt><dd>{}</dd>\
         <dt>Ref</dt><dd><code>{}</code></dd>\
         <dt>Commit</dt><dd><a href=\"{}\"><code>{}</code></a></dd>\
         <dt>Actor</dt><dd>{}</dd>\
         <dt>Workflow</dt><dd><code>{}</code></dd>\
         <dt>Trace ID</dt><dd><code>{}</code></dd>\
         <dt>{}</dt><dd>{}</dd>\
         <dt>Started</dt><dd>{}</dd>\
         <dt>Finished</dt><dd>{}</dd>\
         </dl></div>\
         </aside>",
        summary_class,
        escape(&base_url),
        jobs_html,
        escape(&ci_event_label(&run.event)),
        escape(&run.ref_short),
        escape(&commit_url),
        escape(ci_short_sha(&run.commit_sha)),
        escape(actor),
        escape(&run.workflow_path),
        escape(&run.trace_id),
        created_label,
        created,
        started,
        finished,
    )
}

fn render_ci_logs(logs: &[&LogLine]) -> String {
    let mut html = String::from("<pre class=\"ci-log\">");
    for line in logs {
        let stream_class = if line.stream == "stderr" {
            " ci-log-line-stderr"
        } else {
            ""
        };
        html.push_str(&format!(
            "<span class=\"ci-log-line{}\">{}</span>",
            stream_class,
            escape(&line.line)
        ));
    }
    html.push_str("</pre>");
    html
}

fn ci_job_log_details_html(title: &str, logs: &[&LogLine], open: bool) -> String {
    format!(
        "<details class=\"ci-step ci-job-log\"{}>\
         <summary class=\"ci-step-summary\"><span class=\"ci-step-name\">{}</span></summary>\
         <div class=\"ci-step-body\">{}</div>\
         </details>",
        if open { " open" } else { "" },
        escape(title),
        render_ci_logs(logs)
    )
}

fn ci_steps_html(steps: &[StepRecord], logs: &[LogLine], now: i64) -> String {
    let mut logs_by_step: BTreeMap<Option<usize>, Vec<&LogLine>> = BTreeMap::new();
    for line in logs {
        logs_by_step.entry(line.step_index).or_default().push(line);
    }
    let mut html = String::new();
    if let Some(job_logs) = logs_by_step.get(&None).filter(|lines| !lines.is_empty()) {
        html.push_str(&ci_job_log_details_html("Job log", job_logs, true));
    }
    for step in steps {
        let step_logs = logs_by_step
            .get(&Some(step.index))
            .map(Vec::as_slice)
            .filter(|lines| !lines.is_empty());
        let duration = step_duration_seconds(step, now)
            .map(format_duration)
            .unwrap_or_else(|| "—".to_string());
        let body = match step_logs {
            Some(lines) => render_ci_logs(lines),
            None => "<div class=\"ci-no-logs\">No logs recorded for this step.</div>".to_string(),
        };
        html.push_str(&format!(
            "<details class=\"ci-step\"{}>\
             <summary class=\"ci-step-summary\">{}<span class=\"ci-step-name\">{}</span>\
             <span class=\"ci-step-duration\">{}</span></summary>\
             <div class=\"ci-step-body\">{}</div>\
             </details>",
            if step_logs.is_some() { " open" } else { "" },
            ci_status_icon(&step.status),
            escape(&step.name),
            escape(&duration),
            body,
        ));
    }
    for (step_index, step_logs) in &logs_by_step {
        let Some(index) = step_index else {
            continue;
        };
        if step_logs.is_empty() || steps.iter().any(|step| step.index == *index) {
            continue;
        }
        html.push_str(&ci_job_log_details_html(
            &format!("Step {index} log"),
            step_logs,
            true,
        ));
    }
    if html.is_empty() {
        html = "<div class=\"empty-state\">This job has no steps.</div>".to_string();
    }
    html
}

fn ci_job_panel_html(job: &JobRecord, steps: &[StepRecord], logs: &[LogLine], now: i64) -> String {
    let duration = job_duration_seconds(job, now)
        .map(format_duration)
        .unwrap_or_else(|| "—".to_string());
    let started = ci_timestamp_html(job.started_at);
    let queued = if job.status == "queued" {
        let labels = if job.runs_on.is_empty() {
            String::new()
        } else {
            format!(
                " It requires runner labels <code>{}</code>.",
                escape(&job.runs_on.join(", "))
            )
        };
        format!(
            "<div class=\"ci-queued-notice\"><strong>Waiting for a runner.</strong> \
             This job is queued and will start when a matching runner is available.{labels}</div>"
        )
    } else {
        String::new()
    };
    let steps_html = ci_steps_html(steps, logs, now);
    format!(
        "<section class=\"ci-job-panel\">\
         <div class=\"ci-job-header\">\
         <div class=\"ci-job-title\">{}<h2>{}</h2></div>\
         <div class=\"ci-job-meta\"><span class=\"ci-job-status\">{}</span>\
         <span>Duration: {}</span><span>Started {}</span></div>\
         </div>\
         {}\
         <div class=\"ci-log-toolbar\"><input class=\"ci-log-filter\" type=\"search\" data-ci-log-filter placeholder=\"Search logs\" aria-label=\"Search logs\"></div>\
         <div class=\"ci-steps\">{}</div>\
         </section>",
        ci_status_icon(&job.status),
        escape(&job.name),
        escape(ci_status_label(&job.status)),
        escape(&duration),
        started,
        queued,
        steps_html,
    )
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
        assert!(html.contains("title=\"2023-11-14 22:13:20 UTC+0\""));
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
