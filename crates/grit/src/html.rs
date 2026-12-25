use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::config_files::CONFIG_REPO;
use crate::enroute::{BackendError, TreeEntryView};
use crate::model::{Action, Identity, OrgRecord, RepoRecord};
use crate::server::{
    AccessError, AppState, RevisionTarget, SESSION_COOKIE, ShowHiddenQuery, authenticate_html,
    authorize_read, evaluate_access, map_access_error, resolve_revision,
};

static UI_JS: &[u8] = include_bytes!("../assets/app.js");
static UI_WASM: &[u8] = include_bytes!("../assets/app_bg.wasm");
static UI_CSS: &[u8] = include_bytes!("../assets/editor.css");

pub async fn ui_js() -> Response {
    static_response("application/javascript; charset=utf-8", UI_JS)
}

pub async fn ui_wasm() -> Response {
    static_response("application/wasm", UI_WASM)
}

pub async fn ui_css() -> Response {
    static_response("text/css; charset=utf-8", UI_CSS)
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

#[derive(Deserialize)]
pub struct RepoPageQuery {
    #[serde(rename = "ref")]
    rev: Option<String>,
    path: Option<String>,
}

pub async fn landing(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ShowHiddenQuery>,
) -> Response {
    let identity = match authenticate_html(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let orgs = match state.store.list_orgs() {
        Ok(orgs) => orgs,
        Err(error) => {
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &page(
                    "Server error",
                    Some(&identity),
                    &format!("<p>{}</p>", escape(&error.to_string())),
                ),
            );
        }
    };
    let show_hidden = query.show_hidden.unwrap_or(false);
    let hide_underscores = state.gitops.hide_underscore_repos().unwrap_or(true);
    let toggle = if show_hidden {
        "<p><a href=\"/\">Hide hidden repositories</a></p>".to_string()
    } else {
        "<p><a href=\"/?show_hidden=true\">Show hidden repositories</a></p>".to_string()
    };
    let mut body = String::from(
        "<p>A minimal OIDC-first git forge. API lives under <code>/api/v1</code>.</p>",
    );
    body.push_str(&toggle);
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
                        "Server error",
                        Some(&identity),
                        &format!("<p>{}</p>", escape(&error.to_string())),
                    ),
                );
            }
        };
        let mut items = String::new();
        for repo in repos {
            if repo.hidden && hide_underscores && !show_hidden {
                continue;
            }
            match evaluate_access(
                &state,
                &identity,
                org,
                Some(&repo),
                Action::ContentsRead,
                None,
            ) {
                Ok(()) => {
                    items.push_str(&format!(
                        "<li><a href=\"/r/{}/{}\">{}/{}</a></li>",
                        escape(&org.name),
                        escape(&repo.name),
                        escape(&org.name),
                        escape(&repo.name)
                    ));
                }
                Err(AccessError::Denied(_)) => {}
                Err(AccessError::Internal(_)) => {}
            }
        }
        if !items.is_empty() {
            body.push_str(&format!("<h2>{}</h2><ul>{}</ul>", escape(&org.name), items));
        }
    }
    if identity.anonymous {
        body.push_str(
            "<p>Use the API or CLI with a ZITADEL access token for private repositories.</p>",
        );
    }
    html_response(StatusCode::OK, &page("grit", Some(&identity), &body))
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
                    "Sign in failed",
                    None,
                    &format!("<p>{}</p>", escape(&error.to_string())),
                ),
            );
        }
    };
    if let Err(error) = state.verifier.verify(&token).await {
        return html_response(
            StatusCode::UNAUTHORIZED,
            &page(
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
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let Some(org) = state.store.find_org(&org_name).ok().flatten() else {
        return html_response(
            StatusCode::NOT_FOUND,
            &page(
                "Not found",
                Some(&identity),
                "<p>Organisation not found.</p>",
            ),
        );
    };
    let Some(repo) = state.store.find_repo(&org.name, &repo_name).ok().flatten() else {
        return html_response(
            StatusCode::NOT_FOUND,
            &page("Not found", Some(&identity), "<p>Repository not found.</p>"),
        );
    };
    if repo.name == CONFIG_REPO {
        return render_config_page(&state, &identity, &org, &repo);
    }
    let target = match resolve_revision(&state, &repo, query.rev.as_deref()).await {
        Ok(target) => target,
        Err(error) => {
            return html_response(
                error.status,
                &page(
                    "Error",
                    Some(&identity),
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    if let Err(error) = authorize_read(&state, &identity, &org, &repo, &target).await {
        return render_access_error(error, &identity);
    }
    if let Some(path) = &query.path {
        let path = match normalize_repo_path(path) {
            Ok(path) => path,
            Err(message) => {
                return html_response(
                    StatusCode::BAD_REQUEST,
                    &page(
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
    let mut body = format!(
        "<h1>{}/{}</h1><p>default branch: <code>{}</code></p>",
        escape(&org.name),
        escape(&repo.name),
        escape(&repo.default_branch)
    );
    body.push_str(&command_section(&state, &identity, &org, &repo));
    if let Some(section) = readme_section(&state, &repo, &target).await {
        body.push_str(&section);
    }
    let refs = match state.backend.list_refs(&repo.storage_key).await {
        Ok(refs) => refs,
        Err(error) => {
            return html_response(
                StatusCode::BAD_GATEWAY,
                &page(
                    "Backend error",
                    Some(&identity),
                    &format!("<p>{}</p>", escape(&error.to_string())),
                ),
            );
        }
    };
    let mut visible_refs = Vec::new();
    for reference in refs.refs {
        if evaluate_access(
            &state,
            &identity,
            &org,
            Some(&repo),
            Action::ContentsRead,
            Some(&reference.name),
        )
        .is_ok()
        {
            visible_refs.push(reference);
        }
    }
    body.push_str("<h2>Refs</h2><ul>");
    for reference in &visible_refs {
        body.push_str(&format!(
            "<li><code>{}</code> <a href=\"/r/{}/{}?ref={}\">{}</a></li>",
            escape(&reference.name),
            escape(&org.name),
            escape(&repo.name),
            escape_url(&reference.name),
            escape(
                reference
                    .object_id
                    .get(..12)
                    .unwrap_or(&reference.object_id)
            )
        ));
    }
    body.push_str("</ul>");

    match state
        .backend
        .list_tree(&repo.storage_key, target.spec(), "", Some(1))
        .await
    {
        Ok(tree) => {
            body.push_str(&tree_listing_html(&org, &repo, &target, "", &tree.entries));
        }
        Err(error) => {
            body.push_str(&format!(
                "<p>No tree available: {}</p>",
                escape(&error.to_string())
            ));
        }
    }

    match state
        .backend
        .list_commits(&repo.storage_key, target.spec(), 10, None)
        .await
    {
        Ok(commits) => {
            body.push_str("<h2>Recent commits</h2><ul>");
            for commit in commits.commits {
                body.push_str(&format!(
                    "<li><code>{}</code> {}</li>",
                    escape(commit.id.get(..12).unwrap_or(&commit.id)),
                    escape(&commit.summary)
                ));
            }
            body.push_str("</ul>");
        }
        Err(error) => {
            body.push_str(&format!(
                "<p>No history available: {}</p>",
                escape(&error.to_string())
            ));
        }
    }
    html_response(
        StatusCode::OK,
        &page(
            &format!("{}/{}", org.name, repo.name),
            Some(&identity),
            &body,
        ),
    )
}

pub async fn config_page(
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
                    "Unauthorized",
                    None,
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let org = match state.store.find_org(&org_name).ok().flatten() {
        Some(org) => org,
        None if org_name == crate::config_files::ROOT_ORG => {
            let Ok(org) = state.gitops.ensure_root_org().await else {
                return html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &page(
                        "Server error",
                        Some(&identity),
                        "<p>Could not load root organisation.</p>",
                    ),
                );
            };
            let names = state
                .store
                .list_orgs()
                .unwrap_or_default()
                .into_iter()
                .filter(|org| org.name != crate::config_files::ROOT_ORG)
                .map(|org| org.name)
                .collect::<std::collections::BTreeSet<_>>();
            let _ = state.gitops.ensure_root_config(&names).await;
            org
        }
        None => {
            return html_response(
                StatusCode::NOT_FOUND,
                &page(
                    "Not found",
                    Some(&identity),
                    "<p>Organisation not found.</p>",
                ),
            );
        }
    };
    if repo_name != CONFIG_REPO {
        return html_response(
            StatusCode::NOT_FOUND,
            &page(
                "Not found",
                Some(&identity),
                "<p>Not a configuration repository.</p>",
            ),
        );
    }
    let repo = match state.store.find_repo(&org.name, CONFIG_REPO).ok().flatten() {
        Some(repo) => repo,
        None => match state.gitops.ensure_org_config(&org, None).await {
            Ok(repo) => repo,
            Err(error) => {
                return html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &page(
                        "Server error",
                        Some(&identity),
                        &format!("<p>{}</p>", escape(&error.to_string())),
                    ),
                );
            }
        },
    };
    render_config_page(&state, &identity, &org, &repo)
}

fn render_config_page(
    state: &AppState,
    identity: &Identity,
    org: &OrgRecord,
    repo: &RepoRecord,
) -> Response {
    if let Err(error) =
        evaluate_access(state, identity, org, Some(repo), Action::ContentsRead, None)
    {
        let error = map_access_error(error, identity.anonymous);
        return render_access_error(error, identity);
    }
    let body = format!(
        "<div id=\"grit-config-app\" data-org=\"{}\" data-repo=\"{}\"></div>\
         <script type=\"module\" src=\"/ui/app.js\"></script>",
        escape(&org.name),
        escape(&repo.name)
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/html; charset=utf-8"),
    );
    let page = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{}/{}</title><link rel=\"stylesheet\" href=\"/ui/editor.css\"></head>\
         <body>{}{}</body></html>",
        escape(&org.name),
        escape(&repo.name),
        page_nav(identity),
        body
    );
    (StatusCode::OK, headers, page).into_response()
}

fn page_nav(identity: &Identity) -> String {
    match identity {
        identity if !identity.anonymous => format!(
            "<nav><a href=\"/\">grit</a> &middot; <span>{}</span> &middot; \
             <a href=\"/logout\">sign out</a></nav>",
            escape(&identity.subject)
        ),
        _ => {
            "<nav><a href=\"/\">grit</a> &middot; <a href=\"/login\">sign in</a></nav>".to_string()
        }
    }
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
        "<section id=\"command-line\"><h2>Command line</h2>{identity_line}\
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

fn render_access_error(error: crate::server::ApiError, identity: &Identity) -> Response {
    html_response(
        error.status,
        &page(
            "Access denied",
            Some(identity),
            &format!("<p>{}</p>", escape(&error.message)),
        ),
    )
}

async fn readme_section(
    state: &AppState,
    repo: &RepoRecord,
    target: &RevisionTarget,
) -> Option<String> {
    let spec = format!("{}:README.md", target.spec());
    let blob = state
        .backend
        .get_blob(&repo.storage_key, &spec)
        .await
        .ok()?;
    if blob.bytes.contains(&0) {
        return None;
    }
    let markdown = String::from_utf8(blob.bytes).ok()?;
    Some(format!(
        "<section id=\"readme\"><h2>README.md</h2>{}</section>",
        render_markdown(&markdown)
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
    options.render.gfm_quirks = true;
    // Never emit raw HTML or dangerous link destinations; show source HTML as
    // escaped text instead, matching the previous safe renderer.
    options.render.r#unsafe = false;
    options.render.escape = true;
    comrak::markdown_to_html(markdown, &options)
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
            let title = format!("{}/{} — {}", org.name, repo.name, path);
            let mut body = format!(
                "<h1>{}/{}/{}</h1><p>ref: <code>{}</code></p>",
                escape(&org.name),
                escape(&repo.name),
                escape(path),
                escape(target.spec())
            );
            body.push_str(&breadcrumb_html(org, repo, target, path, true));
            body.push_str(&tree_listing_html(org, repo, target, path, &tree.entries));
            html_response(StatusCode::OK, &page(&title, Some(identity), &body))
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

fn tree_listing_html(
    org: &OrgRecord,
    repo: &RepoRecord,
    target: &RevisionTarget,
    path: &str,
    entries: &[TreeEntryView],
) -> String {
    let mut output = String::new();
    if !path.is_empty() {
        output.push_str(&breadcrumb_html(org, repo, target, path, true));
    }
    output.push_str("<h2>Files</h2>");
    let prefix = if path.is_empty() {
        String::new()
    } else {
        format!("{path}/")
    };
    let mut items = Vec::new();
    for entry in entries {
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
        let link = repo_path_url(org, repo, target, Some(&entry.path));
        let label = if entry.kind == "tree" {
            format!("{}/", escape(relative))
        } else {
            escape(relative)
        };
        items.push(format!(
            "<li><a href=\"{}\">{}</a> <small>({})</small></li>",
            escape(&link),
            label,
            escape(&entry.kind)
        ));
    }
    if items.is_empty() {
        output.push_str("<p>This directory is empty.</p>");
    } else {
        output.push_str("<ul>");
        for item in items {
            output.push_str(&item);
        }
        output.push_str("</ul>");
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
            let body = if blob.bytes.contains(&0) {
                format!(
                    "{}<p>Binary object ({} bytes).</p>",
                    breadcrumb_html(org, repo, target, path, false),
                    blob.size
                )
            } else {
                match String::from_utf8(blob.bytes) {
                    Ok(text) => format!(
                        "{}<pre>{}</pre>",
                        breadcrumb_html(org, repo, target, path, false),
                        escape(&text)
                    ),
                    Err(_) => format!(
                        "{}<p>Binary object ({} bytes).</p>",
                        breadcrumb_html(org, repo, target, path, false),
                        blob.size
                    ),
                }
            };
            html_response(
                StatusCode::OK,
                &page(
                    &format!("{}/{} — {}", repo.org, repo.name, path),
                    Some(identity),
                    &body,
                ),
            )
        }
        Err(error) => match error {
            BackendError::TooLarge(size) => html_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &page(
                    "Too large",
                    Some(identity),
                    &format!("<p>Object is {size} bytes.</p>"),
                ),
            ),
            other => html_response(
                StatusCode::NOT_FOUND,
                &page(
                    "Not found",
                    Some(identity),
                    &format!("<p>{}</p>", escape(&other.to_string())),
                ),
            ),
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

fn page(title: &str, identity: Option<&Identity>, body: &str) -> String {
    let nav = match identity {
        Some(identity) if !identity.anonymous => format!(
            "<nav><a href=\"/\">grit</a> &middot; <span>{}</span> &middot; \
             <a href=\"/logout\">sign out</a></nav>",
            escape(&identity.subject)
        ),
        _ => {
            "<nav><a href=\"/\">grit</a> &middot; <a href=\"/login\">sign in</a></nav>".to_string()
        }
    };
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{}</title></head>\
         <body>{}{}</body></html>",
        escape(title),
        nav,
        body
    )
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
