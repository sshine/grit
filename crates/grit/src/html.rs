use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pulldown_cmark::{CowStr, Event, Options, Parser, Tag, html};
use serde::Deserialize;

use crate::enroute::BackendError;
use crate::model::{Action, Identity, OrgRecord, RepoRecord};
use crate::server::{
    AccessError, AppState, RevisionTarget, authenticate_optional, authorize_read, evaluate_access,
    resolve_revision,
};

#[derive(Deserialize)]
pub struct RepoPageQuery {
    #[serde(rename = "ref")]
    rev: Option<String>,
    path: Option<String>,
}

pub async fn landing(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let identity = match authenticate_optional(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    "Unauthorized",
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
                    &format!("<p>{}</p>", escape(&error.to_string())),
                ),
            );
        }
    };
    let mut body = String::from(
        "<p>A minimal OIDC-first git forge. API lives under <code>/api/v1</code>.</p>",
    );
    for org in &orgs {
        let repos = match state.store.list_repos(org.id) {
            Ok(repos) => repos,
            Err(error) => {
                return html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &page(
                        "Server error",
                        &format!("<p>{}</p>", escape(&error.to_string())),
                    ),
                );
            }
        };
        let mut items = String::new();
        for repo in repos {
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
    html_response(StatusCode::OK, &page("grit", &body))
}

pub async fn repo_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((org_name, repo_name)): Path<(String, String)>,
    Query(query): Query<RepoPageQuery>,
) -> Response {
    let identity = match authenticate_optional(&state, &headers).await {
        Ok(identity) => identity,
        Err(error) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                &page(
                    "Unauthorized",
                    &format!("<p>{}</p>", escape(&error.message)),
                ),
            );
        }
    };
    let Some(org) = state.store.find_org(&org_name).ok().flatten() else {
        return html_response(
            StatusCode::NOT_FOUND,
            &page("Not found", "<p>Organisation not found.</p>"),
        );
    };
    let Some(repo) = state.store.find_repo(&org.name, &repo_name).ok().flatten() else {
        return html_response(
            StatusCode::NOT_FOUND,
            &page("Not found", "<p>Repository not found.</p>"),
        );
    };
    let target = match resolve_revision(&state, &repo, query.rev.as_deref()).await {
        Ok(target) => target,
        Err(error) => {
            return html_response(
                error.status,
                &page("Error", &format!("<p>{}</p>", escape(&error.message))),
            );
        }
    };
    if let Err(error) = authorize_read(&state, &identity, &org, &repo, &target).await {
        return render_access_error(error);
    }
    if let Some(path) = &query.path {
        return render_blob(&state, &repo, path, &target).await;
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
            body.push_str("<h2>Files</h2><ul>");
            for entry in tree.entries {
                let link = format!(
                    "/r/{}/{}?ref={}&path={}",
                    escape(&org.name),
                    escape(&repo.name),
                    escape_url(target.spec()),
                    escape_url(&entry.path)
                );
                body.push_str(&format!(
                    "<li><a href=\"{}\">{}</a> <small>({})</small></li>",
                    escape(&link),
                    escape(&entry.path),
                    escape(&entry.kind)
                ));
            }
            body.push_str("</ul>");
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
        &page(&format!("{}/{}", org.name, repo.name), &body),
    )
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
        "<p>Not signed in.</p>".to_string()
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

fn render_access_error(error: crate::server::ApiError) -> Response {
    html_response(
        error.status,
        &page(
            "Access denied",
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
    let events = Parser::new_ext(markdown, Options::empty()).map(|event| match event {
        Event::Html(text) | Event::InlineHtml(text) => Event::Text(text),
        Event::Start(Tag::Link {
            link_type,
            dest_url,
            title,
            id,
        }) => Event::Start(Tag::Link {
            link_type,
            dest_url: sanitize_link(dest_url),
            title,
            id,
        }),
        Event::Start(Tag::Image {
            link_type,
            dest_url,
            title,
            id,
        }) => Event::Start(Tag::Image {
            link_type,
            dest_url: sanitize_link(dest_url),
            title,
            id,
        }),
        other => other,
    });
    let mut rendered = String::new();
    html::push_html(&mut rendered, events);
    rendered
}

fn sanitize_link(url: CowStr<'_>) -> CowStr<'_> {
    let normalized: String = url
        .chars()
        .filter(|character| !character.is_ascii_control() && !character.is_ascii_whitespace())
        .collect();
    if let Some(colon) = normalized.find(':') {
        let before_slash = normalized.find(['/', '?', '#']);
        if before_slash.is_none_or(|slash| colon < slash) {
            let scheme = normalized[..colon].to_ascii_lowercase();
            if !matches!(scheme.as_str(), "http" | "https" | "mailto") {
                return CowStr::Borrowed("#");
            }
        }
    }
    url
}

async fn render_blob(
    state: &AppState,
    repo: &RepoRecord,
    path: &str,
    target: &RevisionTarget,
) -> Response {
    let spec = format!("{}:{}", target.spec(), path);
    match state.backend.get_blob(&repo.storage_key, &spec).await {
        Ok(blob) => {
            let body = if blob.bytes.contains(&0) {
                format!("<p>Binary object ({} bytes).</p>", blob.size)
            } else {
                match String::from_utf8(blob.bytes) {
                    Ok(text) => format!("<pre>{}</pre>", escape(&text)),
                    Err(_) => format!("<p>Binary object ({} bytes).</p>", blob.size),
                }
            };
            html_response(
                StatusCode::OK,
                &page(&format!("{}/{} — {}", repo.org, repo.name, path), &body),
            )
        }
        Err(error) => match error {
            BackendError::TooLarge(size) => html_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &page("Too large", &format!("<p>Object is {size} bytes.</p>")),
            ),
            other => html_response(
                StatusCode::NOT_FOUND,
                &page(
                    "Not found",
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

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{}</title></head>\
         <body><nav><a href=\"/\">grit</a></nav>{}</body></html>",
        escape(title),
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
