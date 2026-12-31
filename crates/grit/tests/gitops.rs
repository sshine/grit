mod common;

use std::collections::BTreeMap;

use anyhow::{Result, anyhow, ensure};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{
    Harness, StoredCommit, TEST_ISSUER, add_binding, authorize_context, form_body, get,
    grant_org_repo_admin, identity, post_form, post_json, post_receive, pre_receive, put_json,
    ref_command,
};
use grit::config_files::{
    self, CONFIG_REPO, ORG_FILE, ROOT_CONFIG_FILE, ROOT_ORG, RepoSidebarComponent, RepoTab,
    repo_file_path,
};
use grit::enroute::{CommitIdentity, ExpectedOld, FileChange, FileMode, GitBackend};
use grit::model::{Action, VisibilityPreset};
use grit::profile::ProfileClaims;
use grit::store::{BootstrapBinding, BootstrapConfig, ProfileRecord};
use serde_json::json;
use tower::ServiceExt as _;

fn bindings_for(org: &grit::model::OrgRecord, store: &grit::store::Store) -> Result<Vec<String>> {
    Ok(store
        .list_bindings_for_org(org.id)?
        .into_iter()
        .map(|binding| format!("{}:{}", binding.subject, binding.action))
        .collect())
}

fn sidebar_fragment(html: &str) -> &str {
    let marker = "<aside class=\"repo-sidebar\">";
    let start = html.find(marker).expect("repo sidebar missing") + marker.len();
    let end = html[start..]
        .find("</aside>")
        .expect("repo sidebar end missing")
        + start;
    &html[start..end]
}

async fn update_root_config<F>(harness: &Harness, update: F) -> Result<()>
where
    F: FnOnce(&mut config_files::RootConfigFile),
{
    let doc = get(
        &harness.router,
        "/api/v1/orgs/_root/repos/_config/config",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(doc.status, StatusCode::OK);
    let doc_json = doc.json()?;
    let config_file = doc_json["files"]
        .as_array()
        .and_then(|files| files.iter().find(|file| file["path"] == ROOT_CONFIG_FILE))
        .ok_or_else(|| anyhow!("root config.toml missing"))?;
    let mut root_config = config_files::parse_root_config(
        config_file["content"]
            .as_str()
            .ok_or_else(|| anyhow!("root config content missing"))?,
    )
    .map_err(|error| anyhow!(error))?;
    update(&mut root_config);
    let updated = config_files::render_root_config(&root_config).map_err(|error| anyhow!(error))?;
    let put = put_json(
        &harness.router,
        "/api/v1/orgs/_root/repos/_config/config",
        Some("alice-owner"),
        &json!({
            "base_commit": doc_json["head"],
            "files": [{ "path": ROOT_CONFIG_FILE, "content": updated }]
        }),
    )
    .await?;
    assert_eq!(put.status, StatusCode::OK);
    Ok(())
}

async fn set_root_sidebar_order(harness: &Harness, order: Vec<RepoSidebarComponent>) -> Result<()> {
    update_root_config(harness, move |config| {
        config.display.repo_sidebar = order;
    })
    .await
}

async fn set_root_tab_order(harness: &Harness, order: Vec<RepoTab>) -> Result<()> {
    update_root_config(harness, move |config| {
        config.display.repo_tabs = order;
    })
    .await
}

async fn raw_request(
    harness: &Harness,
    method: Method,
    uri: &str,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
) -> Result<(StatusCode, String)> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers.iter() {
        builder = builder.header(name, value);
    }
    let response = harness
        .router
        .clone()
        .oneshot(builder.body(Body::from(body))?)
        .await
        .map_err(|never| anyhow!("infallible: {never:?}"))?;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

async fn seeded_harness() -> Result<(Harness, grit::model::OrgRecord)> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    grant_org_repo_admin(&harness.store, &org, "user:alice")?;
    Ok((harness, org))
}

#[tokio::test]
async fn api_mutations_commit_to_config_repo_and_project_back() -> Result<()> {
    let (harness, org) = seeded_harness().await?;
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED);
    let widget = created.json()?;
    let storage_key = widget["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("missing storage_key"))?
        .to_string();

    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let files = harness.backend.latest_files(&config_repo.storage_key);
    let parsed = config_files::validate_org_files(
        &files
            .iter()
            .map(|(k, v)| Ok((k.clone(), String::from_utf8(v.clone())?)))
            .collect::<Result<BTreeMap<_, _>>>()?,
    )
    .map_err(|error| anyhow!(error))?;
    let resolved = parsed
        .repos
        .get("widget")
        .ok_or_else(|| anyhow!("widget config missing"))?;
    assert_eq!(resolved.storage_key.as_deref(), Some(storage_key.as_str()));
    assert_eq!(resolved.visibility, VisibilityPreset::Public);
    let commits = harness.backend.commits(&config_repo.storage_key);
    assert_eq!(commits.len(), 2, "seed commit plus repository creation");
    let last = commits.last().ok_or_else(|| anyhow!("missing commit"))?;
    assert_eq!(last.message, "Create repository acme/widget");
    assert_eq!(last.author.name, "alice");
    assert_eq!(last.author.email, "alice@oidc.invalid");

    let visibility = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/visibility",
        Some("alice-owner"),
        &json!({ "preset": "internal" }),
    )
    .await?;
    assert_eq!(visibility.status, StatusCode::OK);
    assert_eq!(
        harness
            .store
            .find_repo("acme", "widget")?
            .ok_or_else(|| anyhow!("widget missing"))?
            .visibility,
        "internal"
    );

    let binding = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/bindings",
        Some("alice-owner"),
        &json!({ "subject": "user:bob", "action": "contents:write" }),
    )
    .await?;
    assert_eq!(binding.status, StatusCode::CREATED);
    assert_eq!(binding.json()?["origin"], "config");
    let bindings = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    let config_bindings = harness.store.list_bindings_for_repo(org.id, bindings.id)?;
    assert!(config_bindings.iter().any(|binding| {
        binding.subject == "user:bob"
            && binding.action == "contents:write"
            && binding.origin == "config"
    }));

    let renamed = common::patch_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget",
        Some("alice-owner"),
        &json!({ "name": "gadget" }),
    )
    .await?;
    assert_eq!(renamed.status, StatusCode::OK);
    assert_eq!(renamed.json()?["storage_key"], storage_key);
    let files = harness.backend.latest_files(&config_repo.storage_key);
    assert!(!files.contains_key(&repo_file_path("widget")));
    assert!(files.contains_key(&repo_file_path("gadget")));
    assert!(files.contains_key(&repo_file_path(CONFIG_REPO)));

    let deleted = common::delete(
        &harness.router,
        "/api/v1/orgs/acme/repos/gadget",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert!(harness.store.find_repo("acme", "gadget")?.is_none());
    let files = harness.backend.latest_files(&config_repo.storage_key);
    assert!(!files.contains_key(&repo_file_path("gadget")));
    assert!(harness.backend.calls().deleted.contains(&storage_key));
    Ok(())
}

#[tokio::test]
async fn config_commits_use_enriched_full_name_and_identity_fallbacks() -> Result<()> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    let scopes = [
        "org:read",
        "org:manage",
        "repo:create",
        "repo:manage",
        "repo:read",
        "repo:write",
        "repo:maintain",
    ];

    // ZITADEL JWT access tokens can carry only the subject. The full name is
    // supplied by profile enrichment from the UserInfo endpoint.
    let full_name_subject = "398483154014308154";
    let mut full_name_user = identity(full_name_subject, &scopes);
    full_name_user.name = None;
    full_name_user.preferred_username = None;
    full_name_user.email = None;
    full_name_user.client_id = Some("405366890651715540".to_string());
    harness
        .verifier
        .insert("oauth-subject-only", full_name_user);
    harness.verifier.insert_profile(
        full_name_subject,
        ProfileClaims {
            name: Some("Simon Shine".to_string()),
            preferred_username: Some("simon".to_string()),
            email: Some("simon@example.com".to_string()),
            ..ProfileClaims::default()
        },
    );
    grant_org_repo_admin(&harness.store, &org, &format!("user:{full_name_subject}"))?;

    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("oauth-subject-only"),
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let last = harness
        .backend
        .commits(&config_repo.storage_key)
        .pop()
        .ok_or_else(|| anyhow!("missing config commit"))?;
    assert_eq!(last.message, "Create repository acme/widget");
    assert_eq!(last.author.name, "Simon Shine");
    assert_eq!(last.author.email, "simon@example.com");

    // Web form configuration mutations use the same enriched full name.
    let web_created = post_form(
        &harness.router,
        "/new",
        Some("oauth-subject-only"),
        &form_body(&[
            ("org", "acme"),
            ("name", "webwidget"),
            ("description", ""),
            ("visibility", "internal"),
            ("default_branch", "main"),
        ]),
    )
    .await?;
    assert_eq!(web_created.status, StatusCode::FOUND);
    let web_last = harness
        .backend
        .commits(&config_repo.storage_key)
        .pop()
        .ok_or_else(|| anyhow!("missing web config commit"))?;
    assert_eq!(web_last.message, "Create repository acme/webwidget");
    assert_eq!(web_last.author.name, "Simon Shine");
    assert_eq!(web_last.author.email, "simon@example.com");

    // A cached profile record from an earlier UserInfo fetch also enriches a
    // subject-only token.
    let cached_subject = "398483154014308155";
    let mut cached_user = identity(cached_subject, &scopes);
    cached_user.name = None;
    cached_user.preferred_username = None;
    cached_user.email = None;
    harness.verifier.insert("oauth-cached-profile", cached_user);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    harness.store.upsert_profile(
        TEST_ISSUER,
        cached_subject,
        &ProfileRecord {
            display_name: Some("Grace Hopper".to_string()),
            email: Some("grace@example.com".to_string()),
            preferred_username: Some("grace".to_string()),
            picture_url: None,
            avatar_bytes: None,
            avatar_content_type: None,
            avatar_key: None,
            fetched_at: now,
        },
    )?;
    grant_org_repo_admin(&harness.store, &org, &format!("user:{cached_subject}"))?;
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("oauth-cached-profile"),
        &json!({ "name": "gadget", "visibility": "public" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let last = harness
        .backend
        .commits(&config_repo.storage_key)
        .pop()
        .ok_or_else(|| anyhow!("missing config commit"))?;
    assert_eq!(last.message, "Create repository acme/gadget");
    assert_eq!(last.author.name, "Grace Hopper");
    assert_eq!(last.author.email, "grace@example.com");

    // Without a full name, prefer the username before the email address.
    let username_subject = "398483154014308156";
    let mut username_user = identity(username_subject, &scopes);
    username_user.name = None;
    username_user.preferred_username = Some("ada".to_string());
    username_user.email = Some("ada@example.com".to_string());
    harness
        .verifier
        .insert("oauth-username-only", username_user);
    grant_org_repo_admin(&harness.store, &org, &format!("user:{username_subject}"))?;
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("oauth-username-only"),
        &json!({ "name": "wrench", "visibility": "public" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let last = harness
        .backend
        .commits(&config_repo.storage_key)
        .pop()
        .ok_or_else(|| anyhow!("missing config commit"))?;
    assert_eq!(last.message, "Create repository acme/wrench");
    assert_eq!(last.author.name, "ada");
    assert_eq!(last.author.email, "ada@example.com");

    // Without a full name or username, prefer the email address.
    let email_subject = "398483154014308157";
    let mut email_user = identity(email_subject, &scopes);
    email_user.name = None;
    email_user.preferred_username = None;
    email_user.email = Some("linus@example.com".to_string());
    harness.verifier.insert("oauth-email-only", email_user);
    grant_org_repo_admin(&harness.store, &org, &format!("user:{email_subject}"))?;
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("oauth-email-only"),
        &json!({ "name": "sprocket", "visibility": "public" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let last = harness
        .backend
        .commits(&config_repo.storage_key)
        .pop()
        .ok_or_else(|| anyhow!("missing config commit"))?;
    assert_eq!(last.message, "Create repository acme/sprocket");
    assert_eq!(last.author.name, "linus@example.com");
    assert_eq!(last.author.email, "linus@example.com");

    // With no profile fields at all, keep the previous subject fallback.
    let subject_only = "398483154014308158";
    let mut subject_only_user = identity(subject_only, &scopes);
    subject_only_user.name = None;
    subject_only_user.preferred_username = None;
    subject_only_user.email = None;
    harness
        .verifier
        .insert("oauth-subject-fallback", subject_only_user);
    grant_org_repo_admin(&harness.store, &org, &format!("user:{subject_only}"))?;
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("oauth-subject-fallback"),
        &json!({ "name": "cog", "visibility": "public" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let last = harness
        .backend
        .commits(&config_repo.storage_key)
        .pop()
        .ok_or_else(|| anyhow!("missing config commit"))?;
    assert_eq!(last.message, "Create repository acme/cog");
    assert_eq!(last.author.name, subject_only);
    assert_eq!(last.author.email, format!("{subject_only}@oidc.invalid"));
    Ok(())
}

#[tokio::test]
async fn config_editor_api_enforces_access_and_commits_with_cas() -> Result<()> {
    let (harness, org) = seeded_harness().await?;
    let _ = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;

    let doc = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(doc.status, StatusCode::OK);
    let doc_json = doc.json()?;
    assert_eq!(doc_json["can_edit"], true);
    let files = doc_json["files"]
        .as_array()
        .ok_or_else(|| anyhow!("files not an array"))?;
    let org_file = files
        .iter()
        .find(|file| file["path"] == ORG_FILE)
        .ok_or_else(|| anyhow!("org.toml missing"))?;
    assert_eq!(org_file["editable"], true);
    let head = doc_json["head"]
        .as_str()
        .ok_or_else(|| anyhow!("head missing"))?
        .to_string();
    let widget_file = files
        .iter()
        .find(|file| file["path"] == repo_file_path("widget"))
        .ok_or_else(|| anyhow!("repo file missing"))?;
    let mut widget_file = config_files::parse_repo_file(
        &repo_file_path("widget"),
        widget_file["content"]
            .as_str()
            .ok_or_else(|| anyhow!("repo content missing"))?,
    )
    .map_err(|error| anyhow!(error))?;
    widget_file.repo.archived = Some(true);
    widget_file.repo.immutable_releases = Some(true);

    let bad = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-owner"),
        &json!({
            "base_commit": head,
            "files": [{ "path": repo_file_path("widget"), "content": "" }]
        }),
    )
    .await?;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    let updated = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-owner"),
        &json!({
            "base_commit": head,
            "message": "Archive widget",
            "files": [{ "path": repo_file_path("widget"), "content": config_files::render_repo_file(&widget_file).map_err(|e| anyhow!(e))? }]
        }),
    )
    .await?;
    assert_eq!(updated.status, StatusCode::OK);
    let updated_json = updated.json()?;
    assert_ne!(updated_json["head"], head);
    let archived_repo = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    assert!(archived_repo.archived);
    assert!(archived_repo.immutable_releases);
    let stale = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-owner"),
        &json!({
            "base_commit": head,
            "files": [{ "path": ORG_FILE, "content": files[0]["content"] }]
        }),
    )
    .await?;
    assert_eq!(stale.status, StatusCode::CONFLICT);

    let anonymous = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        None,
    )
    .await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let read_only = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(read_only.status, StatusCode::OK);
    let read_only_json = read_only.json()?;
    assert_eq!(read_only_json["can_edit"], false);
    assert!(
        read_only_json["files"]
            .as_array()
            .ok_or_else(|| anyhow!("files missing"))?
            .iter()
            .all(|file| file["editable"] == false)
    );
    let denied_edit = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-read"),
        &json!({
            "base_commit": updated_json["head"],
            "files": [{ "path": ORG_FILE, "content": "bad" }]
        }),
    )
    .await?;
    assert_eq!(denied_edit.status, StatusCode::FORBIDDEN);

    // A repository manager may only edit the repository files they manage.
    let mut bob_manage = identity("bob", &["repo:read", "repo:manage"]);
    bob_manage.org = Some("acme".to_string());
    harness.verifier.insert("bob-manage", bob_manage);
    let widget_repo = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    add_binding(
        &harness.store,
        &org,
        Some(&widget_repo),
        "user:bob",
        Action::RepoManage,
        None,
    )?;
    let scoped = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("bob-manage"),
    )
    .await?;
    assert_eq!(scoped.status, StatusCode::OK);
    let scoped_json = scoped.json()?;
    assert_eq!(scoped_json["can_edit"], true);
    let scoped_files = scoped_json["files"]
        .as_array()
        .ok_or_else(|| anyhow!("files missing"))?;
    let file_editable = |path: &str| {
        scoped_files
            .iter()
            .find(|file| file["path"] == path)
            .and_then(|file| file["editable"].as_bool())
    };
    assert_eq!(file_editable(ORG_FILE), Some(false));
    assert_eq!(file_editable(&repo_file_path("widget")), Some(true));
    assert_eq!(file_editable(&repo_file_path(CONFIG_REPO)), Some(false));
    let forbidden_file = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("bob-manage"),
        &json!({
            "base_commit": scoped_json["head"],
            "files": [{ "path": ORG_FILE, "content": "bad" }]
        }),
    )
    .await?;
    assert_eq!(forbidden_file.status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn hidden_repositories_and_root_config_are_filtered_and_show_hidden_works() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    let _ = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;

    let default_list = get(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
    )
    .await?;
    let names = default_list
        .json()?
        .as_array()
        .ok_or_else(|| anyhow!("repo list not array"))?
        .iter()
        .filter_map(|repo| repo["name"].as_str().map(str::to_string))
        .collect::<Vec<_>>();
    assert_eq!(names, vec!["widget"]);

    let shown = get(
        &harness.router,
        "/api/v1/orgs/acme/repos?show_hidden=true",
        Some("alice-owner"),
    )
    .await?;
    let names = shown
        .json()?
        .as_array()
        .ok_or_else(|| anyhow!("repo list not array"))?
        .iter()
        .filter_map(|repo| repo["name"].as_str().map(str::to_string))
        .collect::<Vec<_>>();
    assert!(names.contains(&"_config".to_string()));
    assert!(names.contains(&"widget".to_string()));

    let root_doc = get(
        &harness.router,
        "/api/v1/orgs/_root/repos/_config/config",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(root_doc.status, StatusCode::OK);
    let root_json = root_doc.json()?;
    assert_eq!(root_json["can_edit"], true);
    let files = root_json["files"]
        .as_array()
        .ok_or_else(|| anyhow!("files missing"))?;
    let config_file = files
        .iter()
        .find(|file| file["path"] == ROOT_CONFIG_FILE)
        .ok_or_else(|| anyhow!("root config.toml missing"))?;
    let updated_root = format!(
        "{}\n",
        config_file["content"]
            .as_str()
            .ok_or_else(|| anyhow!("content missing"))?
            .replace(
                "hide_underscore_repos = true",
                "hide_underscore_repos = false"
            )
    );
    let update = put_json(
        &harness.router,
        "/api/v1/orgs/_root/repos/_config/config",
        Some("alice-owner"),
        &json!({
            "base_commit": root_json["head"],
            "files": [{ "path": ROOT_CONFIG_FILE, "content": updated_root }]
        }),
    )
    .await?;
    assert_eq!(update.status, StatusCode::OK);
    let default_list = get(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
    )
    .await?;
    let names = default_list
        .json()?
        .as_array()
        .ok_or_else(|| anyhow!("repo list not array"))?
        .iter()
        .filter_map(|repo| repo["name"].as_str().map(str::to_string))
        .collect::<Vec<_>>();
    assert!(names.contains(&"_config".to_string()));

    let orgs = get(&harness.router, "/api/v1/orgs", Some("alice-owner")).await?;
    let org_names = orgs
        .json()?
        .as_array()
        .ok_or_else(|| anyhow!("org list not array"))?
        .iter()
        .filter_map(|org| org["name"].as_str().map(str::to_string))
        .collect::<Vec<_>>();
    assert!(!org_names.contains(&ROOT_ORG.to_string()));
    let orgs_hidden = get(
        &harness.router,
        "/api/v1/orgs?show_hidden=true",
        Some("alice-owner"),
    )
    .await?;
    let org_names = orgs_hidden
        .json()?
        .as_array()
        .ok_or_else(|| anyhow!("org list not array"))?
        .iter()
        .filter_map(|org| org["name"].as_str().map(str::to_string))
        .collect::<Vec<_>>();
    assert!(org_names.contains(&ROOT_ORG.to_string()));

    let page = get(
        &harness.router,
        "/r/acme/_config/settings/code",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("id=\"grit-config-app\""));
    assert!(html.contains("data-org=\"acme\""));
    assert!(html.contains("/ui/app.js"));
    assert!(html.contains("class=\"repo-header\""));
    assert!(html.contains("class=\"repo-tab active\" href=\"/r/acme/_config/settings\">"));
    assert!(html.contains("class=\"active\" href=\"/r/acme/_config/settings/code?file=org.toml\""));
    assert!(!html.contains("> Edit</a>"));
    assert!(html.contains("data-initial-file=\"org.toml\""));

    // The configuration repository has one Settings tab; the editor is its
    // explicit "Edit as code" mode rather than the default repository view.
    let owner_default = get(&harness.router, "/r/acme/_config", Some("alice-owner")).await?;
    assert_eq!(owner_default.status, StatusCode::OK);
    let owner_default_html = owner_default.text();
    assert!(!owner_default_html.contains("id=\"grit-config-app\""));
    assert!(owner_default_html.contains("class=\"repo-tabs\""));
    assert!(owner_default_html.contains("href=\"/r/acme/_config/settings\""));
    assert!(owner_default_html.contains("config.toml"));
    assert!(owner_default_html.contains("org.toml"));
    let owner_repo = get(
        &harness.router,
        "/r/acme/_config?view=repo",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(owner_repo.status, StatusCode::OK);

    let read_only_page = get(&harness.router, "/r/acme/_config", Some("alice-read")).await?;
    assert_eq!(read_only_page.status, StatusCode::OK);
    let read_only_html = read_only_page.text();
    assert!(!read_only_html.contains("grit-config-app"));
    assert!(read_only_html.contains("class=\"repo-tabs\""));
    assert!(read_only_html.contains("href=\"/r/acme/_config/settings\""));
    let read_only_editor = get(
        &harness.router,
        "/r/acme/_config/settings/code",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(read_only_editor.status, StatusCode::OK);
    assert!(read_only_editor.text().contains("grit-config-app"));

    let denied_page = get(&harness.router, "/r/acme/_config", None).await?;
    assert_eq!(denied_page.status, StatusCode::NOT_FOUND);
    let denied_html = denied_page.text();
    assert!(denied_html.contains("class=\"not-found-page\""));
    assert!(denied_html.contains(">404<"));
    assert!(denied_html.contains("寻隐者不遇"));
    let js = get(&harness.router, "/ui/app.js", None).await?;
    assert_eq!(js.status, StatusCode::OK);
    assert!(
        js.header("content-type")
            .is_some_and(|v| v.contains("javascript"))
    );
    Ok(())
}

#[tokio::test]
async fn unauthorized_pages_are_hidden_by_default_and_pedagogical_when_disabled() -> Result<()> {
    let (harness, org) = seeded_harness().await?;
    let _repo = harness.store.create_repo(
        &org,
        "secret",
        "repo-acme-secret",
        "refs/heads/main",
        &VisibilityPreset::Private,
    )?;

    let anonymous_hidden = get(&harness.router, "/r/acme/secret", None).await?;
    assert_eq!(anonymous_hidden.status, StatusCode::NOT_FOUND);
    let hidden_html = anonymous_hidden.text();
    assert!(hidden_html.contains("class=\"not-found-page\""));
    assert!(hidden_html.contains(">404<"));
    assert!(hidden_html.contains("寻隐者不遇"));
    assert!(!hidden_html.contains("Repository exists"));
    assert!(!hidden_html.contains("Could not find the action"));
    let reader_hidden = get(&harness.router, "/r/acme/secret", Some("alice-read")).await?;
    assert_eq!(reader_hidden.status, StatusCode::NOT_FOUND);
    assert!(!reader_hidden.text().contains("Could not find the action"));

    let doc = get(
        &harness.router,
        "/api/v1/orgs/_root/repos/_config/config",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(doc.status, StatusCode::OK);
    let doc_json = doc.json()?;
    let files = doc_json["files"]
        .as_array()
        .ok_or_else(|| anyhow!("files missing"))?;
    let config_file = files
        .iter()
        .find(|file| file["path"] == ROOT_CONFIG_FILE)
        .ok_or_else(|| anyhow!("root config.toml missing"))?;
    let content = config_file["content"]
        .as_str()
        .ok_or_else(|| anyhow!("root config content missing"))?;
    assert!(content.contains("hide_unauthorized_pages = true"));
    let mut root_config =
        config_files::parse_root_config(content).map_err(|error| anyhow!(error))?;
    assert!(root_config.display.hide_unauthorized_pages);
    root_config.display.hide_unauthorized_pages = false;
    let updated = config_files::render_root_config(&root_config).map_err(|error| anyhow!(error))?;
    let put = put_json(
        &harness.router,
        "/api/v1/orgs/_root/repos/_config/config",
        Some("alice-owner"),
        &json!({
            "base_commit": doc_json["head"],
            "files": [{ "path": ROOT_CONFIG_FILE, "content": updated }]
        }),
    )
    .await?;
    assert_eq!(put.status, StatusCode::OK);

    let reader_denied = get(&harness.router, "/r/acme/secret", Some("alice-read")).await?;
    assert_eq!(reader_denied.status, StatusCode::FORBIDDEN);
    let reader_html = reader_denied.text();
    assert!(reader_html.contains("Access denied"));
    assert!(reader_html.contains(
        "Could not find the action `contents:read` for acme/secret at `refs/heads/main`. Maybe you need a stronger role preset."
    ));
    let anonymous_denied = get(&harness.router, "/r/acme/secret", None).await?;
    assert_eq!(anonymous_denied.status, StatusCode::UNAUTHORIZED);
    assert!(anonymous_denied.text().contains(
        "Could not find the action `contents:read` for acme/secret at `refs/heads/main`. Maybe you need a stronger role preset."
    ));
    Ok(())
}

#[tokio::test]
async fn root_config_site_branding_drives_landing_page() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    harness.state.gitops.initialize(None).await?;

    let doc = get(
        &harness.router,
        "/api/v1/orgs/_root/repos/_config/config",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(doc.status, StatusCode::OK);
    let doc_json = doc.json()?;
    let files = doc_json["files"]
        .as_array()
        .ok_or_else(|| anyhow!("files missing"))?;
    let config_file = files
        .iter()
        .find(|file| file["path"] == ROOT_CONFIG_FILE)
        .ok_or_else(|| anyhow!("root config.toml missing"))?;
    let mut root_config = config_files::parse_root_config(
        config_file["content"]
            .as_str()
            .ok_or_else(|| anyhow!("root config content missing"))?,
    )
    .map_err(|error| anyhow!(error))?;
    assert_eq!(root_config.site.title, "grit");
    root_config.site.title = "Gritty Forge".to_string();
    root_config.site.subtitle = "Git home".to_string();
    root_config.site.description = "A custom configured forge description.".to_string();
    let updated = config_files::render_root_config(&root_config).map_err(|error| anyhow!(error))?;
    let put = put_json(
        &harness.router,
        "/api/v1/orgs/_root/repos/_config/config",
        Some("alice-owner"),
        &json!({
            "base_commit": doc_json["head"],
            "files": [{ "path": ROOT_CONFIG_FILE, "content": updated }]
        }),
    )
    .await?;
    assert_eq!(put.status, StatusCode::OK);

    let landing = get(&harness.router, "/", None).await?;
    assert_eq!(landing.status, StatusCode::OK);
    let html = landing.text();
    assert!(html.contains("<title>Organizations · Gritty Forge</title>"));
    assert!(html.contains("<a class=\"gh-brand\" href=\"/\">Gritty Forge</a>"));
    assert!(html.contains("<h1 class=\"profile-name\">Gritty Forge</h1>"));
    assert!(html.contains("<div class=\"profile-handle\">Git home</div>"));
    assert!(html.contains("<p class=\"profile-bio\">A custom configured forge description.</p>"));
    assert!(html.contains("Find an organization"));
    assert!(!html.contains("Search repositories"));
    assert!(!html.contains("class=\"gh-search\""));
    assert!(!html.contains("A minimal OIDC-first Git forge built on Enroute"));

    let config_repo = harness
        .store
        .find_repo(ROOT_ORG, CONFIG_REPO)?
        .ok_or_else(|| anyhow!("root config repo missing"))?;
    let latest = harness
        .backend
        .latest_files(&config_repo.storage_key)
        .remove(ROOT_CONFIG_FILE)
        .ok_or_else(|| anyhow!("root config file missing"))?;
    let latest = String::from_utf8(latest)?;
    assert!(latest.contains("[site]"));
    assert!(latest.contains("title = \"Gritty Forge\""));
    assert!(latest.contains("subtitle = \"Git home\""));
    assert!(latest.contains("description = \"A custom configured forge description.\""));
    Ok(())
}

#[tokio::test]
async fn repo_sidebar_order_comes_from_root_config_and_preserves_settings() -> Result<()> {
    let (harness, org) = seeded_harness().await?;
    harness.state.gitops.initialize(None).await?;
    let repo = harness.store.create_repo(
        &org,
        "widget",
        "repo-acme-widget",
        "refs/heads/main",
        &VisibilityPreset::Public,
    )?;
    let commit_id = "a".repeat(40);
    let mut files = BTreeMap::new();
    files.insert("README.md".to_string(), b"# Widget\n".to_vec());
    files.insert(
        "src/main.rs".to_string(),
        b"fn main() {\n    println!(\"hi\");\n}\n".to_vec(),
    );
    harness.backend.set_repo_commits(
        &repo.storage_key,
        vec![StoredCommit {
            id: commit_id.clone(),
            parent: None,
            message: "Initial commit".to_string(),
            author: CommitIdentity {
                name: "Alice".to_string(),
                email: "alice@example.test".to_string(),
            },
            files,
            modes: BTreeMap::new(),
        }],
    );
    harness.store.create_release(
        repo.id,
        "v1.0.0",
        "First release",
        "",
        false,
        false,
        &commit_id,
        "alice",
        "Alice",
        1_700_000_000,
    )?;

    assert_eq!(
        harness.state.gitops.repo_sidebar()?,
        RepoSidebarComponent::DEFAULT_ORDER.to_vec()
    );
    let page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    let sidebar = sidebar_fragment(&html);
    let default_headings = [
        "<h2>About</h2>",
        "<h2>Clone this repository</h2>",
        "<h2>Contributors</h2>",
        "<a href=\"/r/acme/widget/releases\">Releases</a>",
        "<h2>Languages</h2>",
        "<h2>Command line</h2>",
    ];
    let default_positions = default_headings
        .iter()
        .map(|heading| {
            sidebar
                .find(heading)
                .unwrap_or_else(|| panic!("missing default sidebar heading {heading}"))
        })
        .collect::<Vec<_>>();
    assert!(
        default_positions.windows(2).all(|pair| pair[0] < pair[1]),
        "default sidebar order incorrect: {sidebar}"
    );

    let custom = vec![
        RepoSidebarComponent::CommandLine,
        RepoSidebarComponent::Languages,
        RepoSidebarComponent::About,
    ];
    set_root_sidebar_order(&harness, custom.clone()).await?;
    assert_eq!(harness.state.gitops.repo_sidebar()?, custom);
    let page = get(&harness.router, "/r/acme/widget", None).await?;
    let html = page.text();
    let sidebar = sidebar_fragment(&html);
    let command_line = sidebar.find("<h2>Command line</h2>").expect("command line");
    let languages = sidebar.find("<h2>Languages</h2>").expect("languages");
    let about = sidebar.find("<h2>About</h2>").expect("about");
    assert!(command_line < languages && languages < about, "{sidebar}");
    assert!(!sidebar.contains("<h2>Contributors</h2>"), "{sidebar}");
    assert!(!sidebar.contains(">Releases</a>"), "{sidebar}");

    // The root settings wizard does not own the sidebar list and must preserve it.
    let doc = get(
        &harness.router,
        "/api/v1/orgs/_root/repos/_config/config",
        Some("alice-owner"),
    )
    .await?;
    let doc_json = doc.json()?;
    let head = doc_json["head"]
        .as_str()
        .ok_or_else(|| anyhow!("root head missing"))?
        .to_string();
    let saved = post_form(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-owner"),
        &form_body(&[
            ("base_commit", &head),
            ("site_title", "grit"),
            ("site_subtitle", "git forge"),
            ("site_description", "A minimal OIDC-first Git forge built on Enroute. Sign in to see private repositories."),
            ("allow_mutations", "true"),
            ("hide_underscore_repos", "true"),
            ("hide_unauthorized_pages", "true"),
        ]),
    )
    .await?;
    assert_eq!(saved.status, StatusCode::FOUND);
    assert_eq!(harness.state.gitops.repo_sidebar()?, custom);

    // Helm defaults that omit repo_sidebar must preserve the root _config list.
    let defaults = b"[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n";
    let mut headers =
        harness
            .signer
            .sign_headers_for("POST", "grit.test", "/internal/defaults", defaults)?;
    headers.insert(header::HOST, "grit.test".parse()?);
    headers.insert(header::CONTENT_TYPE, "application/toml".parse()?);
    let (status, body) = raw_request(
        &harness,
        Method::POST,
        "/internal/defaults",
        headers,
        defaults.to_vec(),
    )
    .await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(harness.state.gitops.repo_sidebar()?, custom);
    let root_repo = harness
        .store
        .find_repo(ROOT_ORG, CONFIG_REPO)?
        .ok_or_else(|| anyhow!("root config missing"))?;
    let latest = harness.backend.latest_files(&root_repo.storage_key);
    let config = config_files::parse_root_config(std::str::from_utf8(
        latest
            .get(ROOT_CONFIG_FILE)
            .ok_or_else(|| anyhow!("root config.toml missing"))?,
    )?)
    .map_err(|error| anyhow!(error))?;
    assert_eq!(config.display.repo_sidebar, custom);

    // An empty list hides every right-hand bar component.
    set_root_sidebar_order(&harness, Vec::new()).await?;
    assert!(harness.state.gitops.repo_sidebar()?.is_empty());
    let page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(sidebar_fragment(&html).trim().is_empty());

    Ok(())
}

#[tokio::test]
async fn config_push_hook_validates_and_applies_commits() -> Result<()> {
    let (harness, org) = seeded_harness().await?;
    let _ = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let commits = harness.backend.commits(&config_repo.storage_key);
    let head = commits
        .last()
        .ok_or_else(|| anyhow!("missing head"))?
        .id
        .clone();
    let widget_file = harness
        .backend
        .latest_files(&config_repo.storage_key)
        .get(&repo_file_path("widget"))
        .cloned()
        .ok_or_else(|| anyhow!("widget TOML missing"))?;
    let mut repo_file =
        config_files::parse_repo_file(&repo_file_path("widget"), &String::from_utf8(widget_file)?)
            .map_err(|error| anyhow!(error))?;
    repo_file.repo.visibility = Some("private".to_string());
    let new_content = config_files::render_repo_file(&repo_file).map_err(|error| anyhow!(error))?;
    let author = CommitIdentity {
        name: "alice".to_string(),
        email: "alice@oidc.invalid".to_string(),
    };
    let created = harness
        .backend
        .create_commit(
            &config_repo.storage_key,
            "refs/heads/main",
            Some(ExpectedOld::Commit(head.clone())),
            "Change widget visibility",
            &author,
            vec![FileChange::Put {
                path: repo_file_path("widget"),
                content: new_content.as_bytes().to_vec(),
                mode: FileMode::Regular,
            }],
        )
        .await?;

    let context = authorize_context(
        &harness,
        "/acme/_config",
        Some("alice-owner"),
        grit::proto::enroute::hook::v1alpha1::Access::Write,
    )
    .await?;
    let command = ref_command(
        "refs/heads/main",
        Some(&head),
        Some(&created.commit_id),
        false,
    );
    let pre = pre_receive(
        &harness,
        &config_repo.storage_key,
        context.clone(),
        vec![command.clone()],
    )
    .await?;
    assert_eq!(pre.judgements.len(), 1);
    assert_eq!(
        pre.judgements[0].judgement,
        grit::proto::enroute::hook::v1alpha1::Judgement::Allow as i32,
        "refused: {}",
        pre.judgements[0].reason
    );
    let post = post_receive(
        &harness,
        &config_repo.storage_key,
        context.clone(),
        vec![command],
    )
    .await?;
    assert!(
        post.messages
            .iter()
            .any(|message| message.contains("applied configuration")),
        "messages: {:?}",
        post.messages
    );
    assert_eq!(
        harness
            .store
            .find_repo("acme", "widget")?
            .ok_or_else(|| anyhow!("widget missing"))?
            .visibility,
        "private"
    );

    // A repository manager cannot edit org.toml with only repo:manage on widget.
    let head = created.commit_id.clone();
    let mut bob_manage = identity("bob", &["repo:read", "repo:manage"]);
    bob_manage.org = Some("acme".to_string());
    harness.verifier.insert("bob-manage", bob_manage);
    let widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    add_binding(
        &harness.store,
        &org,
        Some(&widget),
        "user:bob",
        Action::RepoManage,
        None,
    )?;
    let files = harness.backend.latest_files(&config_repo.storage_key);
    let mut org_file = config_files::parse_org_file(&String::from_utf8(
        files
            .get(ORG_FILE)
            .cloned()
            .ok_or_else(|| anyhow!("org.toml missing"))?,
    )?)
    .map_err(|error| anyhow!(error))?;
    org_file.org.description = "changed".to_string();
    let org_content = config_files::render_org_file(&org_file).map_err(|error| anyhow!(error))?;
    let change = harness
        .backend
        .create_commit(
            &config_repo.storage_key,
            "refs/heads/main",
            Some(ExpectedOld::Commit(head.clone())),
            "Edit org.toml",
            &author,
            vec![FileChange::Put {
                path: ORG_FILE.to_string(),
                content: org_content.as_bytes().to_vec(),
                mode: FileMode::Regular,
            }],
        )
        .await?;
    let bob_context = authorize_context(
        &harness,
        "/acme/_config",
        Some("bob-manage"),
        grit::proto::enroute::hook::v1alpha1::Access::Write,
    )
    .await?;
    let refused = pre_receive(
        &harness,
        &config_repo.storage_key,
        bob_context,
        vec![ref_command(
            "refs/heads/main",
            Some(&head),
            Some(&change.commit_id),
            false,
        )],
    )
    .await?;
    assert_eq!(
        refused.judgements[0].judgement,
        grit::proto::enroute::hook::v1alpha1::Judgement::Refuse as i32
    );
    assert!(
        refused.judgements[0].reason.contains("org.toml"),
        "reason: {}",
        refused.judgements[0].reason
    );

    // Invalid TOML must be refused in pre_receive.
    let old_head = change.commit_id.clone();
    let invalid = harness
        .backend
        .create_commit(
            &config_repo.storage_key,
            "refs/heads/main",
            Some(ExpectedOld::Commit(old_head.clone())),
            "Break widget TOML",
            &author,
            vec![FileChange::Put {
                path: repo_file_path("widget"),
                content: b"".to_vec(),
                mode: FileMode::Regular,
            }],
        )
        .await?;
    let refused = pre_receive(
        &harness,
        &config_repo.storage_key,
        context,
        vec![ref_command(
            "refs/heads/main",
            Some(&old_head),
            Some(&invalid.commit_id),
            false,
        )],
    )
    .await?;
    assert_eq!(
        refused.judgements[0].judgement,
        grit::proto::enroute::hook::v1alpha1::Judgement::Refuse as i32
    );
    assert!(!refused.judgements[0].reason.is_empty());
    Ok(())
}

#[tokio::test]
async fn root_config_force_push_is_allowed_for_an_org_manager() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    harness.state.gitops.initialize(None).await?;
    let root_repo = harness
        .store
        .find_repo(ROOT_ORG, CONFIG_REPO)?
        .ok_or_else(|| anyhow!("root config missing"))?;
    let head = harness
        .backend
        .commits(&root_repo.storage_key)
        .last()
        .map(|commit| commit.id.clone())
        .ok_or_else(|| anyhow!("root config commit missing"))?;
    let files = harness.backend.latest_files(&root_repo.storage_key);
    let config = std::str::from_utf8(
        files
            .get(ROOT_CONFIG_FILE)
            .ok_or_else(|| anyhow!("root config.toml missing"))?,
    )?;
    let rewritten = config.replace(
        "hide_underscore_repos = true",
        "hide_underscore_repos = false",
    );
    let author = CommitIdentity {
        name: "Simon Shine".to_string(),
        email: "simon@simonshine.dk".to_string(),
    };
    let rewritten_commit = harness
        .backend
        .create_commit(
            &root_repo.storage_key,
            "refs/heads/main",
            Some(ExpectedOld::Commit(head.clone())),
            "Rewrite root configuration history",
            &author,
            vec![FileChange::Put {
                path: ROOT_CONFIG_FILE.to_string(),
                content: rewritten.into_bytes(),
                mode: FileMode::Regular,
            }],
        )
        .await?;
    let context = authorize_context(
        &harness,
        "/_root/_config",
        Some("alice-owner"),
        grit::proto::enroute::hook::v1alpha1::Access::Write,
    )
    .await?;
    let response = pre_receive(
        &harness,
        &root_repo.storage_key,
        context,
        vec![ref_command(
            "refs/heads/main",
            Some(&head),
            Some(&rewritten_commit.commit_id),
            true,
        )],
    )
    .await?;
    assert_eq!(
        response.judgements[0].judgement,
        grit::proto::enroute::hook::v1alpha1::Judgement::Allow as i32,
        "{}",
        response.judgements[0].reason
    );
    Ok(())
}

#[tokio::test]
async fn helm_defaults_apply_and_mutations_gate_can_be_explicitly_enabled() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    let defaults =
        b"[gitops]\nallow_mutations = false\n\n[display]\nhide_underscore_repos = false\n";
    let mut headers =
        harness
            .signer
            .sign_headers_for("POST", "grit.test", "/internal/defaults", defaults)?;
    headers.insert(header::HOST, "grit.test".parse()?);
    headers.insert(header::CONTENT_TYPE, "application/toml".parse()?);
    let (status, body) = raw_request(
        &harness,
        Method::POST,
        "/internal/defaults",
        headers,
        defaults.to_vec(),
    )
    .await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(!harness.store.setting_bool("allow_mutations", true)?);
    assert!(!harness.store.setting_bool("hide_underscore_repos", true)?);

    let blocked = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "widget" }),
    )
    .await?;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN);

    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/orgs/acme/repos")
        .header(header::AUTHORIZATION, "Bearer alice-owner")
        .header("X-Grit-Allow-Mutations", "true")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "name": "widget" }).to_string()))?;
    let response = harness
        .router
        .clone()
        .oneshot(request)
        .await
        .map_err(|never| anyhow!("infallible: {never:?}"))?;
    assert_eq!(response.status(), StatusCode::CREATED);

    let root_repo = harness
        .store
        .find_repo(ROOT_ORG, CONFIG_REPO)?
        .ok_or_else(|| anyhow!("root config missing"))?;
    let commits = harness.backend.commits(&root_repo.storage_key);
    let last = commits
        .last()
        .ok_or_else(|| anyhow!("root commit missing"))?;
    assert_eq!(last.author.name, "helm");
    assert!(
        String::from_utf8_lossy(
            last.files
                .get(ROOT_CONFIG_FILE)
                .ok_or_else(|| anyhow!("root config file missing"))?
        )
        .contains("allow_mutations = false")
    );
    Ok(())
}

#[tokio::test]
async fn helm_defaults_commit_uses_audit_deployer_headers() -> Result<()> {
    let harness = Harness::new()?;
    let defaults =
        b"[gitops]\nallow_mutations = false\n\n[display]\nhide_underscore_repos = false\n";
    let mut headers =
        harness
            .signer
            .sign_headers_for("POST", "grit.test", "/internal/defaults", defaults)?;
    headers.insert(header::HOST, "grit.test".parse()?);
    headers.insert(header::CONTENT_TYPE, "application/toml".parse()?);
    headers.insert("x-grit-deployer-name", "simon@simonshine.dk".parse()?);
    headers.insert("x-grit-deployer-email", "simon@simonshine.dk".parse()?);
    let (status, body) = raw_request(
        &harness,
        Method::POST,
        "/internal/defaults",
        headers,
        defaults.to_vec(),
    )
    .await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let root_repo = harness
        .store
        .find_repo(ROOT_ORG, CONFIG_REPO)?
        .ok_or_else(|| anyhow!("root config missing"))?;
    let commits = harness.backend.commits(&root_repo.storage_key);
    let last = commits
        .last()
        .ok_or_else(|| anyhow!("root commit missing"))?;
    assert_eq!(last.author.name, "simon@simonshine.dk");
    assert_eq!(last.author.email, "simon@simonshine.dk");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    harness.store.upsert_profile(
        TEST_ISSUER,
        "398483154014308154",
        &ProfileRecord {
            display_name: Some("Simon Shine".to_string()),
            email: Some("simon@simonshine.dk".to_string()),
            preferred_username: Some("simon@simonshine.dk".to_string()),
            picture_url: None,
            avatar_bytes: None,
            avatar_content_type: None,
            avatar_key: None,
            fetched_at: now,
        },
    )?;
    let restored =
        b"[gitops]\nallow_mutations = false\n\n[display]\nhide_underscore_repos = true\n";
    let mut headers =
        harness
            .signer
            .sign_headers_for("POST", "grit.test", "/internal/defaults", restored)?;
    headers.insert(header::HOST, "grit.test".parse()?);
    headers.insert(header::CONTENT_TYPE, "application/toml".parse()?);
    headers.insert("x-grit-deployer-name", "simon@simonshine.dk".parse()?);
    headers.insert("x-grit-deployer-email", "simon@simonshine.dk".parse()?);
    let (status, body) = raw_request(
        &harness,
        Method::POST,
        "/internal/defaults",
        headers,
        restored.to_vec(),
    )
    .await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let commits = harness.backend.commits(&root_repo.storage_key);
    let last = commits
        .last()
        .ok_or_else(|| anyhow!("root commit missing"))?;
    assert_eq!(last.author.name, "Simon Shine");
    assert_eq!(last.author.email, "simon@simonshine.dk");
    Ok(())
}

#[tokio::test]
async fn delete_org_removes_empty_config_repo_and_updates_root_config() -> Result<()> {
    let harness = Harness::new()?;
    let old = harness.store.ensure_org("old")?;
    add_binding(
        &harness.store,
        &old,
        None,
        "user:alice",
        Action::OrgManage,
        None,
    )?;
    harness.state.gitops.ensure_org_config(&old, None).await?;
    let config_repo = harness
        .store
        .find_repo("old", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("old/_config missing"))?;

    let blocked = common::delete(&harness.router, "/api/v1/orgs/old", Some("bob-write")).await?;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN);

    let deleted = common::delete(&harness.router, "/api/v1/orgs/old", Some("alice-owner")).await?;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert!(harness.store.find_org("old")?.is_none());
    assert!(
        harness
            .backend
            .calls()
            .deleted
            .contains(&config_repo.storage_key)
    );
    let root_repo = harness
        .store
        .find_repo(ROOT_ORG, CONFIG_REPO)?
        .ok_or_else(|| anyhow!("root config missing"))?;
    let root_files = harness.backend.latest_files(&root_repo.storage_key);
    let root_orgs = std::str::from_utf8(
        root_files
            .get("orgs.toml")
            .ok_or_else(|| anyhow!("orgs.toml missing"))?,
    )?;
    assert!(!root_orgs.contains("\"old\""));
    assert!(root_orgs.contains("\"acme\"") || !root_orgs.contains('"'));

    let non_empty_org = harness.store.ensure_org("busy")?;
    add_binding(
        &harness.store,
        &non_empty_org,
        None,
        "user:alice",
        Action::OrgManage,
        None,
    )?;
    let _ = harness.store.create_repo(
        &non_empty_org,
        "widget",
        "repo-busy-widget",
        "refs/heads/main",
        &VisibilityPreset::Private,
    )?;
    let conflict =
        common::delete(&harness.router, "/api/v1/orgs/busy", Some("alice-owner")).await?;
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    assert!(harness.store.find_org("busy")?.is_some());
    Ok(())
}

#[tokio::test]
async fn initialize_seeds_config_repos_from_bootstrap_once() -> Result<()> {
    let harness = Harness::new()?;
    let bootstrap = BootstrapConfig {
        orgs: vec!["acme".to_string()],
        bindings: vec![BootstrapBinding {
            org: "acme".to_string(),
            repo: None,
            subject: "user:alice".to_string(),
            action: "org:manage".to_string(),
            ref_pattern: None,
        }],
    };
    harness.state.gitops.initialize(Some(&bootstrap)).await?;
    let org = harness
        .store
        .find_org("acme")?
        .ok_or_else(|| anyhow!("acme missing"))?;
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let root_repo = harness
        .store
        .find_repo(ROOT_ORG, CONFIG_REPO)?
        .ok_or_else(|| anyhow!("root config missing"))?;
    assert!(root_repo.hidden);
    let bindings = bindings_for(&org, &harness.store)?;
    assert!(bindings.contains(&"user:alice:org:manage".to_string()));

    // A later bootstrap run must not overwrite an edited config repository.
    let binding = harness
        .store
        .list_bindings_for_org(org.id)?
        .into_iter()
        .find(|binding| binding.subject == "user:alice")
        .ok_or_else(|| anyhow!("binding missing"))?;
    let (config_repo_before, _) = (
        config_repo.storage_key.clone(),
        root_repo.storage_key.clone(),
    );
    let commits_before = harness.backend.commits(&config_repo_before).len();
    let doc = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/_config/config",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(doc.status, StatusCode::OK);
    // Replace the binding subject so bootstrap would re-add alice if it wrongly re-seeded.
    let deleted = common::delete(
        &harness.router,
        &format!("/api/v1/orgs/acme/bindings/{}", binding.id),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let commits_after_delete = harness.backend.commits(&config_repo_before).len();
    assert_eq!(commits_after_delete, commits_before + 1);
    harness.state.gitops.initialize(Some(&bootstrap)).await?;
    let bindings = bindings_for(&org, &harness.store)?;
    ensure!(
        !bindings
            .iter()
            .any(|binding| binding == "user:alice:org:manage"),
        "bootstrap should not re-add a removed binding: {bindings:?}"
    );
    assert_eq!(
        harness.backend.commits(&config_repo_before).len(),
        commits_after_delete,
        "initialize must not create another config repo commit"
    );
    Ok(())
}

#[tokio::test]
async fn header_create_menu_only_shows_available_actions() -> Result<()> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;

    let anonymous = get(&harness.router, "/", None).await?;
    assert_eq!(anonymous.status, StatusCode::OK);
    let anonymous_html = anonymous.text();
    assert!(!anonymous_html.contains("New repository"));
    assert!(!anonymous_html.contains("New organization"));
    assert!(!anonymous_html.contains("href=\"/new\""));
    assert!(!anonymous_html.contains("href=\"/new/org\""));

    let reader = get(&harness.router, "/", Some("alice-read")).await?;
    assert_eq!(reader.status, StatusCode::OK);
    let reader_html = reader.text();
    assert!(!reader_html.contains("New repository"));
    assert!(!reader_html.contains("New organization"));
    assert!(!reader_html.contains("create-dropdown"));

    add_binding(
        &harness.store,
        &org,
        None,
        "user:alice",
        Action::RepoCreate,
        None,
    )?;
    let repository_only = get(&harness.router, "/", Some("alice-owner")).await?;
    assert_eq!(repository_only.status, StatusCode::OK);
    let repository_html = repository_only.text();
    assert!(repository_html.contains("create-dropdown"));
    assert!(repository_html.contains("href=\"/new\""));
    assert!(repository_html.contains("New repository"));
    assert!(!repository_html.contains("New organization"));
    assert!(!repository_html.contains("href=\"/new/org\""));

    add_binding(
        &harness.store,
        &org,
        None,
        "user:alice",
        Action::OrgManage,
        None,
    )?;
    let both = get(&harness.router, "/", Some("alice-owner")).await?;
    assert_eq!(both.status, StatusCode::OK);
    let both_html = both.text();
    assert!(both_html.contains("href=\"/new\""));
    assert!(both_html.contains("New repository"));
    assert!(both_html.contains("href=\"/new/org\""));
    assert!(both_html.contains("New organization"));
    Ok(())
}

#[tokio::test]
async fn new_repository_form_creates_one_config_commit_and_validates_input() -> Result<()> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    grant_org_repo_admin(&harness.store, &org, "user:alice")?;

    let anonymous = get(&harness.router, "/new?org=acme", None).await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let reader = get(&harness.router, "/new?org=acme", Some("alice-read")).await?;
    assert_eq!(reader.status, StatusCode::FORBIDDEN);

    let page = get(&harness.router, "/new?org=acme", Some("alice-owner")).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("Create a new repository"));
    assert!(html.contains("<span class=\"step-number\">1</span> General"));
    assert!(html.contains("<span class=\"step-number\">2</span> Configuration"));
    assert!(html.contains("name=\"org\""));
    assert!(html.contains("value=\"acme\" selected"));
    assert!(html.contains("name=\"name\""));
    assert!(html.contains("name=\"description\""));
    assert!(html.contains("0 / 350 characters"));
    assert!(html.contains("name=\"visibility\""));
    assert!(html.contains("value=\"public\">Public</option>"));
    assert!(html.contains("value=\"internal\">Internal</option>"));
    assert!(html.contains("value=\"private\" selected>Private</option>"));
    assert!(html.contains("name=\"default_branch\""));
    assert!(html.contains("value=\"main\""));
    assert!(html.contains(">Create repository</button>"));
    for omitted in [
        "Start with a template",
        "Add README",
        ".gitignore",
        "Choose a license",
        "Hash algorithm",
    ] {
        assert!(!html.contains(omitted), "unexpected field: {omitted}");
    }

    let request = form_body(&[
        ("org", "acme"),
        ("name", "widget"),
        ("description", "A widget repository"),
        ("visibility", "internal"),
        ("default_branch", "trunk"),
    ]);
    let created = post_form(&harness.router, "/new", Some("alice-owner"), &request).await?;
    assert_eq!(created.status, StatusCode::FOUND);
    assert_eq!(created.header("location"), Some("/r/acme/widget"));

    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let commits = harness.backend.commits(&config_repo.storage_key);
    let last = commits
        .last()
        .ok_or_else(|| anyhow!("missing config commit"))?;
    assert_eq!(last.message, "Create repository acme/widget");
    assert_eq!(last.author.name, "alice");
    assert_eq!(last.author.email, "alice@oidc.invalid");
    let files = harness.backend.latest_files(&config_repo.storage_key);
    let parsed = config_files::validate_org_files(
        &files
            .iter()
            .map(|(path, content)| Ok((path.clone(), String::from_utf8(content.clone())?)))
            .collect::<Result<BTreeMap<_, _>>>()?,
    )
    .map_err(|error| anyhow!(error))?;
    let widget = parsed
        .repos
        .get("widget")
        .ok_or_else(|| anyhow!("widget config missing"))?;
    assert_eq!(widget.description, "A widget repository");
    assert_eq!(widget.visibility, VisibilityPreset::Internal);
    assert_eq!(widget.default_branch, "refs/heads/trunk");
    let widget_record = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget record missing"))?;
    assert_eq!(
        widget.storage_key.as_deref(),
        Some(widget_record.storage_key.as_str())
    );
    assert!(
        harness
            .backend
            .commits(&widget_record.storage_key)
            .is_empty(),
        "new repository must start empty"
    );

    let commit_count = commits.len();
    let duplicate = post_form(&harness.router, "/new", Some("alice-owner"), &request).await?;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    let duplicate_html = duplicate.text();
    assert!(duplicate_html.contains("already exists"));
    assert!(duplicate_html.contains("value=\"widget\""));
    assert!(duplicate_html.contains("A widget repository"));
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commit_count
    );

    let long_description = "x".repeat(351);
    let too_long = form_body(&[
        ("org", "acme"),
        ("name", "longdesc"),
        ("description", &long_description),
        ("visibility", "public"),
        ("default_branch", "main"),
    ]);
    let too_long_response =
        post_form(&harness.router, "/new", Some("alice-owner"), &too_long).await?;
    assert_eq!(too_long_response.status, StatusCode::BAD_REQUEST);
    assert!(too_long_response.text().contains("350"));

    let bad_name = form_body(&[
        ("org", "acme"),
        ("name", "bad/name"),
        ("description", "x"),
        ("visibility", "public"),
        ("default_branch", "main"),
    ]);
    let bad_name_response =
        post_form(&harness.router, "/new", Some("alice-owner"), &bad_name).await?;
    assert_eq!(bad_name_response.status, StatusCode::BAD_REQUEST);
    assert!(
        bad_name_response
            .text()
            .contains("repository names may use")
    );

    let unauthorized = post_form(
        &harness.router,
        "/new",
        Some("alice-read"),
        &form_body(&[
            ("org", "acme"),
            ("name", "forbidden"),
            ("visibility", "public"),
            ("default_branch", "main"),
        ]),
    )
    .await?;
    assert_eq!(unauthorized.status, StatusCode::FORBIDDEN);

    let api_too_long = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "apilong", "description": long_description }),
    )
    .await?;
    assert_eq!(api_too_long.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commit_count
    );
    Ok(())
}

#[tokio::test]
async fn new_organization_form_and_api_seed_root_and_org_config() -> Result<()> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    grant_org_repo_admin(&harness.store, &org, "user:alice")?;
    harness.state.gitops.initialize(None).await?;

    let anonymous = get(&harness.router, "/new/org", None).await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let reader = get(&harness.router, "/new/org", Some("alice-read")).await?;
    assert_eq!(reader.status, StatusCode::FORBIDDEN);
    let page = get(&harness.router, "/new/org", Some("alice-owner")).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("Create a new organization"));
    assert!(html.contains("Organization name"));
    assert!(html.contains("Default repository visibility"));
    assert!(html.contains("Default repository branch"));
    assert!(html.contains("value=\"main\""));
    assert!(html.contains(">Create organization</button>"));

    // Put a template binding in _root/_config/org-template.toml.
    let root_repo = harness
        .store
        .find_repo(ROOT_ORG, CONFIG_REPO)?
        .ok_or_else(|| anyhow!("root config missing"))?;
    let root_doc = get(
        &harness.router,
        "/api/v1/orgs/_root/repos/_config/config",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(root_doc.status, StatusCode::OK);
    let root_doc_json = root_doc.json()?;
    let template_file = root_doc_json["files"]
        .as_array()
        .ok_or_else(|| anyhow!("files missing"))?
        .iter()
        .find(|file| file["path"] == "org-template.toml")
        .ok_or_else(|| anyhow!("org-template.toml missing"))?;
    let mut template = config_files::parse_org_file(
        template_file["content"]
            .as_str()
            .ok_or_else(|| anyhow!("template content missing"))?,
    )
    .map_err(|error| anyhow!(error))?;
    template.bindings.push(config_files::BindingSpec {
        subject: "group:devs".to_string(),
        action: "org:read".to_string(),
        ref_pattern: None,
    });
    let template_rendered =
        config_files::render_org_file(&template).map_err(|error| anyhow!(error))?;
    let updated_template = put_json(
        &harness.router,
        "/api/v1/orgs/_root/repos/_config/config",
        Some("alice-owner"),
        &json!({
            "base_commit": root_doc_json["head"],
            "files": [{ "path": "org-template.toml", "content": template_rendered }]
        }),
    )
    .await?;
    assert_eq!(updated_template.status, StatusCode::OK);
    let root_commits_before = harness.backend.commits(&root_repo.storage_key).len();

    let created = post_form(
        &harness.router,
        "/new/org",
        Some("alice-owner"),
        &form_body(&[
            ("name", "beta"),
            ("description", "Beta organisation"),
            ("visibility", "public"),
            ("default_branch", "develop"),
        ]),
    )
    .await?;
    assert_eq!(created.status, StatusCode::FOUND);
    assert_eq!(created.header("location"), Some("/r/beta/_config/settings"));
    let root_commits = harness.backend.commits(&root_repo.storage_key);
    assert_eq!(root_commits.len(), root_commits_before + 1);
    let root_last = root_commits
        .last()
        .ok_or_else(|| anyhow!("missing root commit"))?;
    assert_eq!(root_last.message, "Create organisation beta");
    assert_eq!(root_last.author.name, "alice");
    let root_files = harness.backend.latest_files(&root_repo.storage_key);
    let orgs_toml = String::from_utf8(
        root_files
            .get("orgs.toml")
            .cloned()
            .ok_or_else(|| anyhow!("orgs.toml missing"))?,
    )?;
    let orgs = config_files::parse_orgs_file(&orgs_toml).map_err(|error| anyhow!(error))?;
    assert_eq!(orgs.orgs, vec!["acme".to_string(), "beta".to_string()]);

    let beta = harness
        .store
        .find_org("beta")?
        .ok_or_else(|| anyhow!("beta org missing"))?;
    assert_eq!(beta.description, "Beta organisation");
    let beta_repo = harness
        .store
        .find_repo("beta", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("beta/_config missing"))?;
    let beta_commits = harness.backend.commits(&beta_repo.storage_key);
    assert_eq!(beta_commits.len(), 1);
    assert_eq!(
        beta_commits[0].message,
        "Initialize organisation configuration"
    );
    assert_eq!(beta_commits[0].author.name, "alice");
    let beta_files = harness.backend.latest_files(&beta_repo.storage_key);
    let beta_org = config_files::parse_org_file(std::str::from_utf8(
        beta_files
            .get(ORG_FILE)
            .ok_or_else(|| anyhow!("beta org.toml missing"))?,
    )?)
    .map_err(|error| anyhow!(error))?;
    assert_eq!(beta_org.org.description, "Beta organisation");
    let binding_pairs = beta_org
        .bindings
        .iter()
        .map(|binding| (binding.subject.as_str(), binding.action.as_str()))
        .collect::<Vec<_>>();
    assert!(binding_pairs.contains(&("group:devs", "org:read")));
    assert!(binding_pairs.contains(&("user:alice", "org:manage")));
    assert!(binding_pairs.contains(&("user:alice", "repo:create")));
    assert_eq!(
        beta_org.bindings.len(),
        3,
        "template and creator bindings should be deduplicated"
    );
    let beta_defaults = config_files::parse_repo_defaults(std::str::from_utf8(
        beta_files
            .get("defaults.toml")
            .ok_or_else(|| anyhow!("beta defaults.toml missing"))?,
    )?)
    .map_err(|error| anyhow!(error))?;
    assert_eq!(beta_defaults.repo.visibility.as_deref(), Some("public"));
    assert_eq!(
        beta_defaults.repo.default_branch.as_deref(),
        Some("refs/heads/develop")
    );
    assert!(beta_files.contains_key(&repo_file_path(CONFIG_REPO)));
    let store_bindings = harness.store.list_bindings_for_org(beta.id)?;
    assert!(
        store_bindings
            .iter()
            .any(|binding| { binding.subject == "user:alice" && binding.action == "org:manage" })
    );
    assert!(
        store_bindings
            .iter()
            .any(|binding| { binding.subject == "user:alice" && binding.action == "repo:create" })
    );

    let root_commits_after = harness.backend.commits(&root_repo.storage_key).len();
    let repeated_root = post_form(
        &harness.router,
        "/new/org",
        Some("alice-owner"),
        &form_body(&[
            ("name", "_root"),
            ("description", "nope"),
            ("visibility", "public"),
            ("default_branch", "main"),
        ]),
    )
    .await?;
    assert_eq!(repeated_root.status, StatusCode::BAD_REQUEST);
    assert!(repeated_root.text().contains("_root"));
    assert_eq!(
        harness.backend.commits(&root_repo.storage_key).len(),
        root_commits_after
    );
    let existing = post_form(
        &harness.router,
        "/new/org",
        Some("alice-owner"),
        &form_body(&[
            ("name", "acme"),
            ("description", "duplicate"),
            ("visibility", "public"),
            ("default_branch", "main"),
        ]),
    )
    .await?;
    assert_eq!(existing.status, StatusCode::CONFLICT);
    assert!(existing.text().contains("already exists"));
    assert_eq!(
        harness.backend.commits(&root_repo.storage_key).len(),
        root_commits_after
    );

    let api_anonymous = post_json(
        &harness.router,
        "/api/v1/orgs",
        None,
        &json!({ "name": "gamma" }),
    )
    .await?;
    assert_eq!(api_anonymous.status, StatusCode::UNAUTHORIZED);
    let api_forbidden = post_json(
        &harness.router,
        "/api/v1/orgs",
        Some("alice-read"),
        &json!({ "name": "gamma" }),
    )
    .await?;
    assert_eq!(api_forbidden.status, StatusCode::FORBIDDEN);
    let api_created = post_json(
        &harness.router,
        "/api/v1/orgs",
        Some("alice-owner"),
        &json!({
            "name": "gamma",
            "description": "Gamma",
            "visibility": "private",
            "default_branch": "main"
        }),
    )
    .await?;
    assert_eq!(api_created.status, StatusCode::CREATED);
    let api_json = api_created.json()?;
    assert_eq!(api_json["name"], "gamma");
    assert_eq!(api_json["description"], "Gamma");
    let gamma_repo = harness
        .store
        .find_repo("gamma", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("gamma/_config missing"))?;
    let gamma_files = harness.backend.latest_files(&gamma_repo.storage_key);
    let gamma_defaults = config_files::parse_repo_defaults(std::str::from_utf8(
        gamma_files
            .get("defaults.toml")
            .ok_or_else(|| anyhow!("gamma defaults missing"))?,
    )?)
    .map_err(|error| anyhow!(error))?;
    assert_eq!(gamma_defaults.repo.visibility.as_deref(), Some("private"));
    assert_eq!(
        gamma_defaults.repo.default_branch.as_deref(),
        Some("refs/heads/main")
    );
    Ok(())
}

#[tokio::test]
async fn config_settings_tab_and_org_settings_wizard_commit_atomically() -> Result<()> {
    let (harness, org) = seeded_harness().await?;
    let _ = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;

    let normal_repo_page = get(&harness.router, "/r/acme/widget", Some("alice-owner")).await?;
    assert_eq!(normal_repo_page.status, StatusCode::OK);
    let normal_html = normal_repo_page.text();
    assert!(!normal_html.contains("view=settings"));
    assert!(normal_html.contains("class=\"repo-tabs\""));
    assert!(normal_html.contains("href=\"/r/acme/widget/settings\""));
    assert!(!normal_html.contains("href=\"/r/acme/widget/rules\""));
    assert!(!normal_html.contains("class=\"repo-tab active\" href=\"/r/acme/widget/settings\""));

    let edit_page = get(
        &harness.router,
        "/r/acme/_config/settings/code",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(edit_page.status, StatusCode::OK);
    let edit_html = edit_page.text();
    assert!(edit_html.contains("href=\"/r/acme/_config/settings\""));
    assert!(edit_html.contains("id=\"grit-config-app\""));
    assert!(!edit_html.contains("> Edit</a>"));
    assert_eq!(edit_html.matches("> Settings</a>").count(), 1);
    assert!(edit_html.contains("class=\"repo-tab active\" href=\"/r/acme/_config/settings\">"));
    assert!(!edit_html.contains("class=\"repo-tab active\" href=\"/r/acme/_config?"));

    let settings_page = get(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(settings_page.status, StatusCode::OK);
    let settings_html = settings_page.text();
    assert!(settings_html.contains("class=\"repo-tab active\" href=\"/r/acme/_config/settings\""));
    assert!(settings_html.contains("action=\"/r/acme/_config/settings\""));
    assert!(settings_html.contains("Organisation description"));
    assert!(settings_html.contains("Default repository visibility"));
    assert!(settings_html.contains("Default repository branch"));
    assert!(settings_html.contains("value=\"user:alice\""));
    assert!(settings_html.contains("data-binding-section"));
    assert!(settings_html.contains("data-binding-group"));
    assert!(settings_html.contains("name=\"binding_group.0.subject\""));
    assert!(settings_html.contains("name=\"binding_group.0.action."));
    assert!(settings_html.contains("data-add-group"));
    assert!(settings_html.contains("data-new-subject-template"));
    assert!(!settings_html.contains("Show human-readable actions"));
    assert!(!settings_html.contains("binding-human-toggle"));
    assert!(!settings_html.contains("data-binding-human-toggle"));
    assert!(!settings_html.contains("binding-human-readable"));
    assert!(!settings_html.contains("action-human"));
    assert!(!settings_html.contains("show-human-actions"));
    assert!(settings_html.contains(
        "<span class=\"binding-pill-label\" tabindex=\"0\" data-tooltip=\"Can view the organisation and its repositories\" aria-label=\"org:read — Can view the organisation and its repositories\">"
    ));
    assert!(settings_html.contains("<span class=\"action-technical\">org:read</span>"));
    assert!(settings_html.contains("Can view the organisation and its repositories"));
    assert!(settings_html.contains(
        "<option value=\"contents:write\" data-human-label=\"Can push commits, branches and tags\" data-ref-scoped=\"true\">contents:write</option>"
    ));

    let read_only = get(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(read_only.status, StatusCode::OK);
    let read_only_html = read_only.text();
    assert_eq!(read_only_html.matches("settings-banner").count(), 1);
    assert!(read_only_html.contains("Read-only"));
    assert!(read_only_html.contains("disabled"));
    assert!(!read_only_html.contains("data-binding-human-toggle"));
    assert!(!read_only_html.contains("binding-human-readable"));
    assert!(!read_only_html.contains("Show human-readable actions"));
    assert!(read_only_html.contains(
        "data-tooltip=\"Can view the organisation and its repositories\" aria-label=\"org:read — Can view the organisation and its repositories\""
    ));

    let (head, before_files) = harness.state.gitops.load_files(&config_repo).await?;
    let head = head.ok_or_else(|| anyhow!("config head missing"))?;
    let config_file_before = before_files
        .get(&repo_file_path(CONFIG_REPO))
        .cloned()
        .ok_or_else(|| anyhow!("repos/_config.toml missing"))?;
    let widget_file_before = before_files
        .get(&repo_file_path("widget"))
        .cloned()
        .ok_or_else(|| anyhow!("repos/widget.toml missing"))?;
    let commits_before = harness.backend.commits(&config_repo.storage_key).len();

    let body = form_body(&[
        ("base_commit", &head),
        ("description", "Acme updated"),
        ("visibility", "private"),
        ("default_branch", "trunk"),
        ("binding_subject", "user:alice"),
        ("binding_action", "org:manage"),
        ("binding_ref_pattern", ""),
        ("binding_subject", "group:devs"),
        ("binding_action", "contents:write"),
        ("binding_ref_pattern", "refs/heads/feature/*"),
    ]);
    let saved = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &body,
    )
    .await?;
    assert_eq!(saved.status, StatusCode::FOUND);
    assert_eq!(saved.header("location"), Some("/r/acme/_config/settings"));
    let commits = harness.backend.commits(&config_repo.storage_key);
    assert_eq!(commits.len(), commits_before + 1);
    let last = commits.last().ok_or_else(|| anyhow!("missing commit"))?;
    assert_eq!(last.message, "Update organisation settings");
    assert_eq!(last.author.name, "alice");
    let files = harness.backend.latest_files(&config_repo.storage_key);
    let resolved = config_files::validate_org_files(
        &files
            .iter()
            .map(|(path, content)| Ok((path.clone(), String::from_utf8(content.clone())?)))
            .collect::<Result<BTreeMap<_, _>>>()?,
    )
    .map_err(|error| anyhow!(error))?;
    assert_eq!(resolved.description, "Acme updated");
    assert_eq!(resolved.org_bindings.len(), 2);
    assert!(
        resolved.org_bindings.iter().any(|binding| {
            binding.subject == "user:alice" && binding.action == Action::OrgManage
        })
    );
    assert!(resolved.org_bindings.iter().any(|binding| {
        binding.subject == "group:devs"
            && binding.action == Action::ContentsWrite
            && binding.ref_pattern.as_deref() == Some("refs/heads/feature/*")
    }));
    let defaults = config_files::parse_repo_defaults(std::str::from_utf8(
        files
            .get("defaults.toml")
            .ok_or_else(|| anyhow!("defaults.toml missing"))?,
    )?)
    .map_err(|error| anyhow!(error))?;
    assert_eq!(defaults.repo.visibility.as_deref(), Some("private"));
    assert_eq!(
        defaults.repo.default_branch.as_deref(),
        Some("refs/heads/trunk")
    );
    assert_eq!(
        String::from_utf8(files[&repo_file_path(CONFIG_REPO)].clone())?,
        config_file_before
    );
    assert_eq!(
        String::from_utf8(files[&repo_file_path("widget")].clone())?,
        widget_file_before
    );
    assert_eq!(
        harness
            .store
            .find_org("acme")?
            .ok_or_else(|| anyhow!("acme missing"))?
            .description,
        "Acme updated"
    );
    let org_bindings = harness.store.list_bindings_for_org(org.id)?;
    assert!(org_bindings.iter().any(|binding| {
        binding.subject == "group:devs"
            && binding.action == "contents:write"
            && binding.ref_pattern.as_deref() == Some("refs/heads/feature/*")
    }));

    let commit_count = commits.len();
    let stale = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &body,
    )
    .await?;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert!(
        stale
            .text()
            .contains("configuration changed since it was loaded")
    );
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commit_count
    );

    let (current_head, _) = harness.state.gitops.load_files(&config_repo).await?;
    let current_head = current_head.ok_or_else(|| anyhow!("head missing"))?;
    let invalid_binding = form_body(&[
        ("base_commit", &current_head),
        ("description", "Acme updated"),
        ("visibility", "private"),
        ("default_branch", "trunk"),
        ("binding_subject", "not-a-subject"),
        ("binding_action", "org:manage"),
    ]);
    let invalid_binding_response = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &invalid_binding,
    )
    .await?;
    assert_eq!(invalid_binding_response.status, StatusCode::BAD_REQUEST);
    assert!(
        invalid_binding_response
            .text()
            .contains("invalid binding subject")
    );

    let invalid_branch = form_body(&[
        ("base_commit", &current_head),
        ("description", "Acme updated"),
        ("visibility", "private"),
        ("default_branch", "bad branch"),
        ("binding_subject", "user:alice"),
        ("binding_action", "org:manage"),
    ]);
    let invalid_branch_response = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &invalid_branch,
    )
    .await?;
    assert_eq!(invalid_branch_response.status, StatusCode::BAD_REQUEST);

    let forbidden = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-read"),
        &invalid_branch,
    )
    .await?;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commit_count
    );
    Ok(())
}

#[tokio::test]
async fn org_settings_grouped_binding_form_round_trips_and_clears() -> Result<()> {
    let (harness, org) = seeded_harness().await?;
    let initial_page = get(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(initial_page.status, StatusCode::OK);
    let initial_html = initial_page.text();
    assert!(initial_html.contains("data-binding-group"));
    assert!(initial_html.contains("name=\"binding_group.0.subject\""));
    assert!(initial_html.contains("data-add-group"));
    assert!(!initial_html.contains("Show human-readable actions"));
    assert!(!initial_html.contains("data-binding-human-toggle"));
    assert!(!initial_html.contains("show-human-actions"));
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let (head, _) = harness.state.gitops.load_files(&config_repo).await?;
    let head = head.ok_or_else(|| anyhow!("config head missing"))?;
    let commits_before = harness.backend.commits(&config_repo.storage_key).len();

    let body = form_body(&[
        ("base_commit", &head),
        ("bindings_present", "1"),
        ("description", "Acme grouped"),
        ("visibility", "private"),
        ("default_branch", "trunk"),
        // Deliberately out of field order to exercise robust parsing.
        ("binding_group.1.ref.contents:write", "refs/heads/feature/*"),
        ("binding_group.1.action.contents:write", "1"),
        ("binding_group.1.subject", "group:devs"),
        ("binding_group.0.action.org:manage", "1"),
        ("binding_group.0.subject", "user:alice"),
        ("binding_group.0.action.org:read", "1"),
        ("binding_group.0.action.org:manage", "1"),
        ("binding_group.0.ref.org:read", "refs/heads/ignored"),
    ]);
    let saved = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &body,
    )
    .await?;
    assert_eq!(saved.status, StatusCode::FOUND, "{}", saved.text());
    assert_eq!(saved.header("location"), Some("/r/acme/_config/settings"));
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_before + 1
    );
    let files = harness.backend.latest_files(&config_repo.storage_key);
    let resolved = config_files::validate_org_files(
        &files
            .iter()
            .map(|(path, content)| Ok((path.clone(), String::from_utf8(content.clone())?)))
            .collect::<Result<BTreeMap<_, _>>>()?,
    )
    .map_err(|error| anyhow!(error))?;
    assert_eq!(resolved.description, "Acme grouped");
    assert_eq!(resolved.org_bindings.len(), 3);
    assert!(resolved.org_bindings.iter().any(|binding| {
        binding.subject == "user:alice"
            && binding.action == Action::OrgRead
            && binding.ref_pattern.is_none()
    }));
    assert!(resolved.org_bindings.iter().any(|binding| {
        binding.subject == "user:alice"
            && binding.action == Action::OrgManage
            && binding.ref_pattern.is_none()
    }));
    assert!(resolved.org_bindings.iter().any(|binding| {
        binding.subject == "group:devs"
            && binding.action == Action::ContentsWrite
            && binding.ref_pattern.as_deref() == Some("refs/heads/feature/*")
    }));
    let org_bindings = harness.store.list_bindings_for_org(org.id)?;
    assert!(org_bindings.iter().any(|binding| {
        binding.subject == "user:alice"
            && binding.action == "org:read"
            && binding.ref_pattern.is_none()
    }));
    assert!(org_bindings.iter().any(|binding| {
        binding.subject == "group:devs"
            && binding.action == "contents:write"
            && binding.ref_pattern.as_deref() == Some("refs/heads/feature/*")
    }));
    assert!(
        !org_bindings
            .iter()
            .any(|binding| binding.action == "org:manage" && binding.ref_pattern.is_some())
    );

    let rendered = get(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(rendered.status, StatusCode::OK);
    let html = rendered.text();
    assert!(
        html.contains("<div class=\"binding-group\" data-binding-group data-binding-index=\"0\">")
    );
    assert!(html.contains("name=\"binding_group.0.subject\" value=\"user:alice\""));
    assert!(html.contains("name=\"binding_group.0.action.org:read\""));
    assert!(html.contains("data-action=\"org:read\" data-ref-scoped=\"false\""));
    assert!(!html.contains("name=\"binding_group.0.ref.org:read\""));
    assert!(html.contains("name=\"binding_group.1.subject\" value=\"group:devs\""));
    assert!(html.contains("name=\"binding_group.1.action.contents:write\""));
    assert!(html.contains("data-action=\"contents:write\" data-ref-scoped=\"true\""));
    assert!(
        html.contains("name=\"binding_group.1.ref.contents:write\" value=\"refs/heads/feature/*\"")
    );
    assert!(html.contains("aria-label=\"Add action for user:alice\""));
    assert!(html.contains("aria-label=\"Add action for group:devs\""));
    assert!(html.contains("<span class=\"action-technical\">org:read</span>"));
    assert!(html.contains("<span class=\"action-technical\">contents:write</span>"));
    assert!(html.contains(
        "data-tooltip=\"Can view the organisation and its repositories\" aria-label=\"org:read — Can view the organisation and its repositories\""
    ));
    assert!(html.contains(
        "data-tooltip=\"Can push commits, branches and tags\" aria-label=\"contents:write — Can push commits, branches and tags\""
    ));
    assert!(!html.contains("class=\"action-human\""));
    assert!(!html.contains("data-binding-human-toggle"));
    assert!(!html.contains("show-human-actions"));
    assert!(html.contains("name=\"binding_group.__INDEX__.subject\""));
    assert!(html.contains("data-binding-index=\"__INDEX__\""));

    // A group with a subject but no action is rejected and re-rendered.
    let (head, _) = harness.state.gitops.load_files(&config_repo).await?;
    let head = head.ok_or_else(|| anyhow!("config head missing"))?;
    let commits_after_save = harness.backend.commits(&config_repo.storage_key).len();
    let needs_action = form_body(&[
        ("base_commit", &head),
        ("bindings_present", "1"),
        ("description", "Acme grouped"),
        ("visibility", "private"),
        ("default_branch", "trunk"),
        ("binding_group.0.subject", "group:empty"),
    ]);
    let rejected = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &needs_action,
    )
    .await?;
    assert_eq!(rejected.status, StatusCode::BAD_REQUEST);
    assert!(
        rejected
            .text()
            .contains("subject `group:empty` needs at least one action")
    );
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_after_save
    );

    // An empty binding form with bindings_present clears all bindings.
    let clear = form_body(&[
        ("base_commit", &head),
        ("bindings_present", "1"),
        ("description", "Acme cleared"),
        ("visibility", "private"),
        ("default_branch", "trunk"),
    ]);
    let cleared = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &clear,
    )
    .await?;
    assert_eq!(cleared.status, StatusCode::FOUND, "{}", cleared.text());
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_after_save + 1
    );
    let files = harness.backend.latest_files(&config_repo.storage_key);
    let resolved = config_files::validate_org_files(
        &files
            .iter()
            .map(|(path, content)| Ok((path.clone(), String::from_utf8(content.clone())?)))
            .collect::<Result<BTreeMap<_, _>>>()?,
    )
    .map_err(|error| anyhow!(error))?;
    assert_eq!(resolved.description, "Acme cleared");
    assert!(resolved.org_bindings.is_empty());
    assert!(harness.store.list_bindings_for_org(org.id)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn org_settings_bindings_show_cached_profile_metadata() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    let profile_subject = "398483154014308154";
    harness.store.upsert_profile(
        TEST_ISSUER,
        profile_subject,
        &ProfileRecord {
            display_name: Some("Simon Example".to_string()),
            email: Some("simon@example.test".to_string()),
            preferred_username: Some("simon".to_string()),
            picture_url: None,
            avatar_bytes: None,
            avatar_content_type: None,
            avatar_key: Some("avatar-key-1".to_string()),
            fetched_at: 1,
        },
    )?;
    let fallback_subject = "398483154014308155";
    harness.store.upsert_profile(
        TEST_ISSUER,
        fallback_subject,
        &ProfileRecord {
            display_name: Some("No Email".to_string()),
            email: Some("   ".to_string()),
            preferred_username: None,
            picture_url: None,
            avatar_bytes: None,
            avatar_content_type: None,
            avatar_key: None,
            fetched_at: 1,
        },
    )?;

    for subject in [
        format!("user:{profile_subject}"),
        format!("user:{fallback_subject}"),
    ] {
        let added = post_json(
            &harness.router,
            "/api/v1/orgs/acme/bindings",
            Some("alice-owner"),
            &json!({ "subject": subject, "action": "org:read" }),
        )
        .await?;
        assert_eq!(added.status, StatusCode::CREATED, "{}", added.text());
    }

    let page = get(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(
        html.contains("<span class=\"binding-identity-primary\">simon@example.test</span>"),
        "cached email should be the primary label"
    );
    assert!(
        html.contains("Simon Example · user:398483154014308154"),
        "full name and raw subject should render as secondary identity"
    );
    assert!(html.contains("src=\"/ui/avatar/avatar-key-1\""));
    assert!(
        html.contains("<span class=\"binding-identity-primary\">user:398483154014308155</span>"),
        "missing email should fall back to the raw user subject"
    );
    assert!(html.contains("No Email"));
    Ok(())
}

#[tokio::test]
async fn org_settings_immutable_releases_round_trip() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "existing", "visibility": "private" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED);
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let existing_repo = harness
        .store
        .find_repo("acme", "existing")?
        .ok_or_else(|| anyhow!("existing repo missing"))?;
    assert!(!existing_repo.immutable_releases);

    let unchecked_editor = "<input id=\"repo.immutable_releases\" type=\"checkbox\" name=\"repo.immutable_releases\" value=\"true\">";
    let checked_editor = "<input id=\"repo.immutable_releases\" type=\"checkbox\" name=\"repo.immutable_releases\" value=\"true\" checked>";
    let unchecked_reader = "<input id=\"repo.immutable_releases\" type=\"checkbox\" name=\"repo.immutable_releases\" value=\"true\" disabled>";

    let page = get(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("Default release immutability"));
    assert!(html.contains(
        "When enabled, published releases and their tags become immutable; drafts remain mutable."
    ));
    assert!(
        html.contains(unchecked_editor),
        "checkbox should default unchecked"
    );

    let read_only = get(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(read_only.status, StatusCode::OK);
    assert!(read_only.text().contains(unchecked_reader));

    let commits_before = harness.backend.commits(&config_repo.storage_key).len();
    let (head, _) = harness.state.gitops.load_files(&config_repo).await?;
    let head = head.ok_or_else(|| anyhow!("config head missing"))?;
    let invalid_binding = form_body(&[
        ("base_commit", &head),
        ("description", "Acme immutable"),
        ("visibility", "private"),
        ("default_branch", "trunk"),
        ("immutable_releases", "false"),
        ("immutable_releases", "true"),
        ("binding_subject", "not-a-subject"),
        ("binding_action", "org:manage"),
    ]);
    let invalid = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &invalid_binding,
    )
    .await?;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    let invalid_html = invalid.text();
    assert!(invalid_html.contains("invalid binding subject"));
    assert!(
        invalid_html.contains(checked_editor),
        "validation error should preserve submitted checkbox state"
    );
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_before
    );

    let valid = form_body(&[
        ("base_commit", &head),
        ("description", "Acme immutable"),
        ("visibility", "private"),
        ("default_branch", "trunk"),
        ("immutable_releases", "false"),
        ("immutable_releases", "true"),
    ]);
    let saved = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &valid,
    )
    .await?;
    assert_eq!(saved.status, StatusCode::FOUND);
    assert_eq!(saved.header("location"), Some("/r/acme/_config/settings"));
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_before + 1
    );
    let files = harness.backend.latest_files(&config_repo.storage_key);
    let defaults_text = std::str::from_utf8(
        files
            .get("defaults.toml")
            .ok_or_else(|| anyhow!("defaults.toml missing"))?,
    )?;
    assert!(
        defaults_text.contains("immutable_releases = true"),
        "{defaults_text}"
    );
    let defaults =
        config_files::parse_repo_defaults(defaults_text).map_err(|error| anyhow!(error))?;
    assert_eq!(defaults.repo.immutable_releases, Some(true));
    assert_eq!(
        harness
            .store
            .find_org("acme")?
            .ok_or_else(|| anyhow!("acme missing"))?
            .description,
        "Acme immutable"
    );
    assert!(
        harness
            .store
            .find_repo("acme", "existing")?
            .ok_or_else(|| anyhow!("existing repo missing"))?
            .immutable_releases
    );
    let fresh = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "fresh", "visibility": "private" }),
    )
    .await?;
    assert_eq!(fresh.status, StatusCode::CREATED);
    assert!(
        harness
            .store
            .find_repo("acme", "fresh")?
            .ok_or_else(|| anyhow!("fresh repo missing"))?
            .immutable_releases
    );
    let checked_page = get(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(checked_page.status, StatusCode::OK);
    assert!(
        checked_page.text().contains(checked_editor),
        "checkbox should reflect immutable_releases = true"
    );

    let (head, _) = harness.state.gitops.load_files(&config_repo).await?;
    let head = head.ok_or_else(|| anyhow!("config head missing"))?;
    let unchecked = form_body(&[
        ("base_commit", &head),
        ("description", "Acme mutable"),
        ("visibility", "private"),
        ("default_branch", "trunk"),
        ("immutable_releases", "false"),
    ]);
    let commits_before_uncheck = harness.backend.commits(&config_repo.storage_key).len();
    let unsaved = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &unchecked,
    )
    .await?;
    assert_eq!(unsaved.status, StatusCode::FOUND);
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_before_uncheck + 1
    );
    let files = harness.backend.latest_files(&config_repo.storage_key);
    let defaults_text = std::str::from_utf8(
        files
            .get("defaults.toml")
            .ok_or_else(|| anyhow!("defaults.toml missing"))?,
    )?;
    assert!(
        defaults_text.contains("immutable_releases = false"),
        "{defaults_text}"
    );
    let defaults =
        config_files::parse_repo_defaults(defaults_text).map_err(|error| anyhow!(error))?;
    assert_eq!(defaults.repo.immutable_releases, Some(false));
    assert!(
        !harness
            .store
            .find_repo("acme", "existing")?
            .ok_or_else(|| anyhow!("existing repo missing"))?
            .immutable_releases
    );
    assert!(
        !harness
            .store
            .find_repo("acme", "fresh")?
            .ok_or_else(|| anyhow!("fresh repo missing"))?
            .immutable_releases
    );
    let unchecked_page = get(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(unchecked_page.status, StatusCode::OK);
    assert!(unchecked_page.text().contains(unchecked_editor));
    Ok(())
}

#[tokio::test]
async fn org_settings_immutable_releases_respects_cas_rbac_and_mutation_gate() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "existing", "visibility": "private" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED);
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;
    let commits_before = harness.backend.commits(&config_repo.storage_key).len();
    let checked_editor = "<input id=\"repo.immutable_releases\" type=\"checkbox\" name=\"repo.immutable_releases\" value=\"true\" checked>";

    let stale = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &form_body(&[
            ("base_commit", "0000000000000000000000000000000000000000"),
            ("description", "Acme"),
            ("visibility", "private"),
            ("default_branch", "main"),
            ("immutable_releases", "false"),
            ("immutable_releases", "true"),
        ]),
    )
    .await?;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert!(
        stale
            .text()
            .contains("configuration changed since it was loaded")
    );
    assert!(stale.text().contains(checked_editor));
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_before
    );

    let (head, _) = harness.state.gitops.load_files(&config_repo).await?;
    let head = head.ok_or_else(|| anyhow!("config head missing"))?;
    let valid = form_body(&[
        ("base_commit", &head),
        ("description", "Acme"),
        ("visibility", "private"),
        ("default_branch", "main"),
        ("immutable_releases", "false"),
        ("immutable_releases", "true"),
    ]);
    let forbidden = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-read"),
        &valid,
    )
    .await?;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_before
    );

    harness.store.set_setting_bool("allow_mutations", false)?;
    let blocked = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &valid,
    )
    .await?;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN);
    assert!(
        blocked
            .text()
            .contains("configuration mutations are disabled")
    );
    assert_eq!(
        harness.backend.commits(&config_repo.storage_key).len(),
        commits_before
    );
    harness.store.set_setting_bool("allow_mutations", true)?;
    Ok(())
}

#[tokio::test]
async fn root_settings_wizard_commits_applies_and_gates_mutations() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    harness.state.gitops.initialize(None).await?;
    let root_repo = harness
        .store
        .find_repo(ROOT_ORG, CONFIG_REPO)?
        .ok_or_else(|| anyhow!("root config missing"))?;

    let page = get(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("class=\"repo-tab active\" href=\"/r/_root/_config/settings\""));
    assert!(html.contains("Instance settings"));
    assert!(html.contains("class=\"settings-nav-sub\" href=\"#gitops\">GitOps</a>"));
    assert!(html.contains("class=\"settings-nav-sub\" href=\"#display\">Display</a>"));
    assert!(html.contains("class=\"settings-nav-sub\" href=\"#site\">Site</a>"));
    assert!(html.contains("class=\"settings-nav-sub\" href=\"#grit-actions\">Grit Actions</a>"));
    assert!(html.contains("id=\"gitops\""));
    assert!(html.contains("id=\"display\""));
    assert!(html.contains("id=\"site\""));
    assert!(html.contains("id=\"grit-actions\""));
    assert!(html.contains("name=\"site.title\""));
    assert!(html.contains("name=\"site.subtitle\""));
    assert!(html.contains("name=\"site.description\""));
    assert!(html.contains("name=\"gitops.allow_mutations\""));
    assert!(html.contains("Allow configuration changes via API / CLI / web"));
    assert!(html.contains("When disabled, only git pushes to _config can change configuration."));
    assert!(html.contains("name=\"display.hide_underscore_repos\""));
    assert!(html.contains("name=\"display.hide_unauthorized_pages\""));
    assert!(html.contains("name=\"display.repo_sidebar\""));
    assert!(html.contains("data-ordered-list"));
    assert!(html.contains("data-move-up"));
    assert!(html.contains("data-move-down"));
    assert!(html.contains("data-component=\"about\""));
    assert!(html.contains("data-component=\"languages\""));
    assert!(html.contains("value=\"grit\""));

    let read_only = get(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(read_only.status, StatusCode::OK);
    let read_only_html = read_only.text();
    assert_eq!(read_only_html.matches("settings-banner").count(), 1);
    assert!(read_only_html.contains("Read-only"));

    let (head, before_files) = harness.state.gitops.load_files(&root_repo).await?;
    let head = head.ok_or_else(|| anyhow!("root head missing"))?;
    let orgs_before = before_files.get("orgs.toml").cloned();
    let template_before = before_files.get("org-template.toml").cloned();
    let repo_defaults_before = before_files.get("repo-defaults.toml").cloned();
    let commits_before = harness.backend.commits(&root_repo.storage_key).len();

    let body = form_body(&[
        ("base_commit", &head),
        ("site_title", "Gritty Forge"),
        ("site_subtitle", "Git home"),
        ("site_description", "A configured description"),
        ("allow_mutations", "true"),
        ("hide_underscore_repos", "false"),
        ("hide_unauthorized_pages", "false"),
    ]);
    let saved = post_form(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-owner"),
        &body,
    )
    .await?;
    assert_eq!(saved.status, StatusCode::FOUND);
    assert_eq!(saved.header("location"), Some("/r/_root/_config/settings"));
    let commits = harness.backend.commits(&root_repo.storage_key);
    assert_eq!(commits.len(), commits_before + 1);
    let last = commits
        .last()
        .ok_or_else(|| anyhow!("root commit missing"))?;
    assert_eq!(last.message, "Update root configuration settings");
    assert_eq!(last.author.name, "alice");
    let files = harness.backend.latest_files(&root_repo.storage_key);
    let config = config_files::parse_root_config(std::str::from_utf8(
        files
            .get(ROOT_CONFIG_FILE)
            .ok_or_else(|| anyhow!("config.toml missing"))?,
    )?)
    .map_err(|error| anyhow!(error))?;
    assert_eq!(config.site.title, "Gritty Forge");
    assert_eq!(config.site.subtitle, "Git home");
    assert_eq!(config.site.description, "A configured description");
    assert!(config.gitops.allow_mutations);
    assert!(!config.display.hide_underscore_repos);
    assert!(!config.display.hide_unauthorized_pages);
    assert_eq!(
        files
            .get("orgs.toml")
            .map(|value| String::from_utf8_lossy(value).into_owned()),
        orgs_before
    );
    assert_eq!(
        files
            .get("org-template.toml")
            .map(|value| String::from_utf8_lossy(value).into_owned()),
        template_before
    );
    assert_eq!(
        files
            .get("repo-defaults.toml")
            .map(|value| String::from_utf8_lossy(value).into_owned()),
        repo_defaults_before
    );
    let settings = harness.state.gitops.site_settings()?;
    assert_eq!(settings.title, "Gritty Forge");
    assert!(!harness.state.gitops.hide_underscore_repos()?);
    assert!(!harness.state.gitops.hide_unauthorized_pages()?);
    let landing = get(&harness.router, "/", None).await?;
    assert_eq!(landing.status, StatusCode::OK);
    assert!(landing.text().contains("Gritty Forge"));

    let commit_count = commits.len();
    let stale = post_form(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-owner"),
        &body,
    )
    .await?;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert!(
        stale
            .text()
            .contains("configuration changed since it was loaded")
    );
    assert_eq!(
        harness.backend.commits(&root_repo.storage_key).len(),
        commit_count
    );

    let forbidden = post_form(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-read"),
        &form_body(&[
            ("base_commit", &head),
            ("site_title", "Nope"),
            ("site_subtitle", "Nope"),
            ("site_description", "Nope"),
        ]),
    )
    .await?;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    assert_eq!(
        harness.backend.commits(&root_repo.storage_key).len(),
        commit_count
    );

    let current_head = harness
        .backend
        .commits(&root_repo.storage_key)
        .last()
        .ok_or_else(|| anyhow!("root head missing"))?
        .id
        .clone();
    let disable_mutations = form_body(&[
        ("base_commit", &current_head),
        ("site_title", "Gritty Forge"),
        ("site_subtitle", "Git home"),
        ("site_description", "A configured description"),
        ("allow_mutations", "false"),
        ("hide_underscore_repos", "false"),
        ("hide_unauthorized_pages", "false"),
    ]);
    let disabled = post_form(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-owner"),
        &disable_mutations,
    )
    .await?;
    assert_eq!(disabled.status, StatusCode::FOUND);
    assert!(!harness.state.gitops.mutations_allowed()?);
    let acme_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme config missing"))?;
    let acme_commits_before = harness.backend.commits(&acme_repo.storage_key).len();
    let blocked = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &form_body(&[
            ("base_commit", "whatever"),
            ("description", "Blocked"),
            ("visibility", "private"),
            ("default_branch", "main"),
        ]),
    )
    .await?;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN);
    assert_eq!(
        harness.backend.commits(&acme_repo.storage_key).len(),
        acme_commits_before
    );
    Ok(())
}

#[tokio::test]
async fn root_settings_wizard_reorders_and_hides_sidebar_components() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    harness.state.gitops.initialize(None).await?;
    let root_repo = harness
        .store
        .find_repo(ROOT_ORG, CONFIG_REPO)?
        .ok_or_else(|| anyhow!("root config missing"))?;

    let page = get(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("Right-hand bar components"));
    assert!(html.contains("Repository navigation tabs"));
    assert!(html.contains("name=\"display.repo_sidebar__order\""));
    assert!(html.contains("id=\"display.repo_sidebar-about\""));
    assert!(html.contains("id=\"display.repo_sidebar-clone\""));
    assert!(html.contains("id=\"display.repo_sidebar-contributors\""));
    assert!(html.contains("id=\"display.repo_sidebar-releases\""));
    assert!(html.contains("id=\"display.repo_sidebar-languages\""));
    assert!(html.contains("id=\"display.repo_sidebar-command_line\""));
    assert!(html.contains("name=\"display.repo_tabs__order\""));
    assert!(html.contains("id=\"display.repo_tabs-code\""));
    let default_order = [
        "about",
        "clone",
        "contributors",
        "releases",
        "languages",
        "command_line",
    ];
    let default_positions = default_order
        .iter()
        .map(|component| {
            html.find(&format!("data-component=\"{component}\""))
                .unwrap_or_else(|| panic!("missing component {component}"))
        })
        .collect::<Vec<_>>();
    assert!(
        default_positions.windows(2).all(|pair| pair[0] < pair[1]),
        "default ordered list order incorrect"
    );
    for component in default_order {
        assert!(
            html.contains(&format!(
                "id=\"display.repo_sidebar-{component}\" type=\"checkbox\" name=\"display.repo_sidebar\" value=\"{component}\" checked"
            )),
            "component {component} should be checked by default"
        );
    }

    let (head, _) = harness.state.gitops.load_files(&root_repo).await?;
    let head = head.ok_or_else(|| anyhow!("root head missing"))?;
    let saved = post_form(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-owner"),
        &form_body(&[
            ("base_commit", &head),
            ("display.repo_sidebar__order", "command_line"),
            ("display.repo_sidebar__order", "contributors"),
            ("display.repo_sidebar__order", "releases"),
            ("display.repo_sidebar__order", "languages"),
            ("display.repo_sidebar__order", "about"),
            ("display.repo_sidebar", "languages"),
            ("display.repo_sidebar", "command_line"),
            ("display.repo_sidebar", "about"),
        ]),
    )
    .await?;
    assert_eq!(saved.status, StatusCode::FOUND);
    assert_eq!(
        harness.state.gitops.repo_sidebar()?,
        vec![
            config_files::RepoSidebarComponent::CommandLine,
            config_files::RepoSidebarComponent::Languages,
            config_files::RepoSidebarComponent::About,
        ]
    );

    let page = get(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-owner"),
    )
    .await?;
    let html = page.text();
    let ordered = [
        "command_line",
        "languages",
        "about",
        "clone",
        "contributors",
        "releases",
    ];
    let positions = ordered
        .iter()
        .map(|component| {
            html.find(&format!("data-component=\"{component}\""))
                .unwrap_or_else(|| panic!("missing component {component}"))
        })
        .collect::<Vec<_>>();
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(html.contains(
        "id=\"display.repo_sidebar-command_line\" type=\"checkbox\" name=\"display.repo_sidebar\" value=\"command_line\" checked"
    ));
    assert!(html.contains(
        "id=\"display.repo_sidebar-contributors\" type=\"checkbox\" name=\"display.repo_sidebar\" value=\"contributors\">"
    ));

    let (head, _) = harness.state.gitops.load_files(&root_repo).await?;
    let head = head.ok_or_else(|| anyhow!("root head missing"))?;
    let hidden = post_form(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-owner"),
        &form_body(&[
            ("base_commit", &head),
            ("display.repo_sidebar__order", "about"),
            ("display.repo_sidebar__order", "contributors"),
            ("display.repo_sidebar__order", "releases"),
            ("display.repo_sidebar__order", "languages"),
            ("display.repo_sidebar__order", "command_line"),
        ]),
    )
    .await?;
    assert_eq!(hidden.status, StatusCode::FOUND);
    assert!(harness.state.gitops.repo_sidebar()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn repo_tab_order_comes_from_root_config_and_hides_omitted_tabs() -> Result<()> {
    let (harness, org) = seeded_harness().await?;
    harness.state.gitops.initialize(None).await?;
    let repo = harness.store.create_repo(
        &org,
        "widget",
        "repo-acme-widget",
        "refs/heads/main",
        &VisibilityPreset::Public,
    )?;
    let mut files = BTreeMap::new();
    files.insert("README.md".to_string(), b"# Widget\n".to_vec());
    harness.backend.set_repo_commits(
        &repo.storage_key,
        vec![StoredCommit {
            id: "a".repeat(40),
            parent: None,
            message: "Initial commit".to_string(),
            author: CommitIdentity {
                name: "Alice".to_string(),
                email: "alice@example.test".to_string(),
            },
            files,
            modes: BTreeMap::new(),
        }],
    );

    assert_eq!(
        harness.state.gitops.repo_tabs()?,
        RepoTab::DEFAULT_ORDER.to_vec()
    );
    let page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    let nav_start = html
        .find("<nav class=\"repo-tabs\" aria-label=\"Repository\">")
        .expect("repo tabs nav");
    let nav_end = html[nav_start..]
        .find("</nav>")
        .ok_or_else(|| anyhow!("repo tabs nav end"))?
        + nav_start;
    let nav = &html[nav_start..nav_end];
    let default_tabs = [
        "> Code</a>",
        "Commits <span",
        "Branches <span",
        "Tags <span",
        "> Actions <span",
        "> Releases <span",
        "> Settings</a>",
    ];
    let positions = default_tabs
        .iter()
        .map(|tab| nav.find(tab).unwrap_or_else(|| panic!("missing {tab}")))
        .collect::<Vec<_>>();
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{nav}");

    let custom = vec![RepoTab::Tags, RepoTab::Code, RepoTab::Actions];
    set_root_tab_order(&harness, custom.clone()).await?;
    assert_eq!(harness.state.gitops.repo_tabs()?, custom);
    let page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    let nav_start = html
        .find("<nav class=\"repo-tabs\" aria-label=\"Repository\">")
        .expect("repo tabs nav");
    let nav_end = html[nav_start..]
        .find("</nav>")
        .ok_or_else(|| anyhow!("repo tabs nav end"))?
        + nav_start;
    let nav = &html[nav_start..nav_end];
    let tags = nav.find("Tags <span").expect("tags tab");
    let code = nav.find("> Code</a>").expect("code tab");
    let actions = nav.find("> Actions <span").expect("actions tab");
    assert!(tags < code && code < actions, "{nav}");
    assert!(!nav.contains("Commits"));
    assert!(!nav.contains("Branches"));
    assert!(!nav.contains("Releases"));
    assert!(!nav.contains("Settings"));

    // The root settings wizard renders and applies the tab ordering list.
    let settings = get(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(settings.status, StatusCode::OK);
    let settings_html = settings.text();
    let tab_order = [
        "tags", "code", "actions", "commits", "branches", "releases", "settings",
    ];
    // Restrict to the repo tabs ordered list; sidebar rows use the same attribute.
    let tabs_list = settings_html
        .find("data-ordered-list-name=\"display.repo_tabs\"")
        .expect("repo tabs ordered list");
    let tabs_list_html = &settings_html[tabs_list..];
    let tabs_list_end = tabs_list_html
        .find("</ol>")
        .expect("repo tabs ordered list end");
    let tabs_list_html = &tabs_list_html[..tabs_list_end];
    let positions = tab_order
        .iter()
        .map(|tab| {
            tabs_list_html
                .find(&format!("data-component=\"{tab}\""))
                .unwrap_or_else(|| panic!("missing tab row {tab}"))
        })
        .collect::<Vec<_>>();
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));

    let root_repo = harness
        .store
        .find_repo(ROOT_ORG, CONFIG_REPO)?
        .ok_or_else(|| anyhow!("root config missing"))?;
    let (head, _) = harness.state.gitops.load_files(&root_repo).await?;
    let head = head.ok_or_else(|| anyhow!("root head missing"))?;
    let saved = post_form(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-owner"),
        &form_body(&[
            ("base_commit", &head),
            ("display.repo_tabs__order", "settings"),
            ("display.repo_tabs__order", "actions"),
            ("display.repo_tabs__order", "code"),
            ("display.repo_tabs__order", "commits"),
            ("display.repo_tabs__order", "branches"),
            ("display.repo_tabs__order", "tags"),
            ("display.repo_tabs__order", "releases"),
            ("display.repo_tabs", "settings"),
            ("display.repo_tabs", "code"),
        ]),
    )
    .await?;
    assert_eq!(saved.status, StatusCode::FOUND);
    assert_eq!(
        harness.state.gitops.repo_tabs()?,
        vec![RepoTab::Settings, RepoTab::Code]
    );
    Ok(())
}

#[tokio::test]
async fn actions_policy_settings_wizard_round_trips_all_scopes_and_projects() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    harness.state.gitops.initialize(None).await?;
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED);
    let widget = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    let root_repo = harness
        .store
        .find_repo(ROOT_ORG, CONFIG_REPO)?
        .ok_or_else(|| anyhow!("root config missing"))?;
    let acme_config = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme config missing"))?;

    // Default policy is built-ins only, strict fast-forward.
    let root_page = get(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(root_page.status, StatusCode::OK);
    let root_html = root_page.text();
    assert!(root_html.contains(r#"<h2 id="grit-actions">"#));
    assert!(root_html.contains(">Grit Actions</h2>"));
    assert!(root_html.contains(r#"name="actions.mode" value="builtins" checked"#));
    assert!(root_html.contains(r#"name="actions.mode" value="all""#));
    assert!(root_html.contains(r#"name="actions.mode" value="allowlist""#));
    assert!(root_html.contains(r#"name="actions.allow""#));
    assert!(root_html.contains(r#"<datalist id="actions.allow-suggestions">"#));
    assert!(root_html.contains("data-add-string-row"));
    assert!(root_html.contains(r#"name="actions.fast_forward""#));
    assert!(root_html.contains(r#"<option value="strict" selected>"#));
    assert!(root_html.contains(r#"name="actions.fast_forward_override__action""#));
    assert!(root_html.contains("data-add-fast-forward-row"));

    let root_readonly = get(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(root_readonly.status, StatusCode::OK);
    let root_readonly_html = root_readonly.text();
    assert!(root_readonly_html.contains("Read-only"));
    assert!(
        root_readonly_html.contains(r#"name="actions.mode" value="builtins" checked disabled"#)
    );
    assert!(!root_readonly_html.contains("data-add-string-row"));

    let (root_head, _) = harness.state.gitops.load_files(&root_repo).await?;
    let root_head = root_head.ok_or_else(|| anyhow!("root head missing"))?;
    let saved = post_form(
        &harness.router,
        "/r/_root/_config/settings",
        Some("alice-owner"),
        &form_body(&[
            ("base_commit", &root_head),
            ("actions.mode", "allowlist"),
            ("actions.allow__present", "1"),
            ("actions.allow", "acme/*"),
            ("actions.allow", "actions/checkout"),
            ("actions.fast_forward", "advisory"),
            ("actions.fast_forward_override__present", "1"),
            (
                "actions.fast_forward_override__action",
                "acme/actions/deploy",
            ),
            ("actions.fast_forward_override__policy", "strict"),
        ]),
    )
    .await?;
    assert_eq!(saved.status, StatusCode::FOUND);
    let root_files = harness.backend.latest_files(&root_repo.storage_key);
    let root_config = config_files::parse_root_config(std::str::from_utf8(
        root_files
            .get(ROOT_CONFIG_FILE)
            .ok_or_else(|| anyhow!("root config.toml missing"))?,
    )?)
    .map_err(|error| anyhow!(error))?;
    assert_eq!(
        root_config.actions.mode,
        config_files::ActionPolicyMode::Allowlist
    );
    assert_eq!(
        root_config.actions.allow,
        vec!["acme/*", "actions/checkout"]
    );
    assert_eq!(
        root_config.actions.fast_forward,
        config_files::FastForwardPolicy::Advisory
    );
    assert_eq!(
        root_config.actions.fast_forward_override,
        vec![config_files::FastForwardOverride {
            action: "acme/actions/deploy".to_string(),
            policy: config_files::FastForwardPolicy::Strict,
        }]
    );
    assert_eq!(harness.state.gitops.action_policy()?, root_config.actions);
    // Repositories without an org/repo override follow the root policy.
    assert_eq!(
        harness.state.gitops.repo_action_policy(widget.id)?.mode,
        config_files::ActionPolicyMode::Allowlist
    );

    // Organisation defaults wizard renders and saves repo.actions.
    let org_page = get(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(org_page.status, StatusCode::OK);
    let org_html = org_page.text();
    assert!(org_html.contains(r#"name="repo.actions.mode" value="allowlist" checked"#));
    assert!(org_html.contains(r#"name="repo.actions.allow""#));
    assert!(org_html.contains(r#"name="repo.actions.fast_forward""#));
    assert!(org_html.contains(r#"name="repo.actions.fast_forward_override__action""#));
    assert!(org_html.contains("class=\"settings-nav-sub\" href=\"#general\">General</a>"));
    assert!(org_html.contains(
        "class=\"settings-nav-sub\" href=\"#repository-defaults\">Repository defaults</a>"
    ));
    assert!(org_html.contains(
        "class=\"settings-nav-sub\" href=\"#organisation-rbac-bindings\">Organisation RBAC bindings</a>"
    ));
    assert!(org_html.contains(r##"<h2 id="general"><a class="heading-anchor" href="#general""##));
    assert!(org_html.contains(
        r##"<h2 id="repository-defaults"><a class="heading-anchor" href="#repository-defaults""##
    ));
    assert!(org_html.contains(
        r##"<h2 id="organisation-rbac-bindings"><a class="heading-anchor" href="#organisation-rbac-bindings""##
    ));
    assert!(org_html.contains("id=\"general\""));
    assert!(org_html.contains("id=\"repository-defaults\""));
    assert!(org_html.contains("id=\"organisation-rbac-bindings\""));

    let org_readonly = get(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-read"),
    )
    .await?;
    assert!(org_readonly.text().contains("Read-only"));
    assert!(org_readonly.text().contains("disabled"));

    let (org_head, _) = harness.state.gitops.load_files(&acme_config).await?;
    let org_head = org_head.ok_or_else(|| anyhow!("org head missing"))?;
    let saved = post_form(
        &harness.router,
        "/r/acme/_config/settings",
        Some("alice-owner"),
        &form_body(&[
            ("base_commit", &org_head),
            ("repo.actions.mode", "all"),
            ("repo.actions.allow__present", "1"),
            ("repo.actions.fast_forward", "advisory"),
            ("repo.actions.fast_forward_override__present", "1"),
        ]),
    )
    .await?;
    assert_eq!(saved.status, StatusCode::FOUND);
    let org_files = harness.backend.latest_files(&acme_config.storage_key);
    let defaults = config_files::parse_repo_defaults(std::str::from_utf8(
        org_files
            .get("defaults.toml")
            .ok_or_else(|| anyhow!("defaults.toml missing"))?,
    )?)
    .map_err(|error| anyhow!(error))?;
    let org_policy = defaults
        .repo
        .actions
        .ok_or_else(|| anyhow!("defaults actions missing"))?;
    assert_eq!(org_policy.mode, config_files::ActionPolicyMode::All);
    assert_eq!(
        org_policy.fast_forward,
        config_files::FastForwardPolicy::Advisory
    );
    assert_eq!(
        harness.state.gitops.repo_action_policy(widget.id)?.mode,
        config_files::ActionPolicyMode::All
    );

    // Repository settings wizard overrides the org default.
    let repo_page = get(
        &harness.router,
        "/r/acme/widget/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(repo_page.status, StatusCode::OK);
    let repo_html = repo_page.text();
    assert!(repo_html.contains(r#"name="repo.actions.mode" value="all" checked"#));
    assert!(repo_html.contains(r#"name="repo.actions.allow""#));
    assert!(repo_html.contains(r#"name="repo.actions.fast_forward""#));
    let repo_readonly = get(
        &harness.router,
        "/r/acme/widget/settings",
        Some("alice-read"),
    )
    .await?;
    assert!(repo_readonly.text().contains("Read-only"));
    assert!(repo_readonly.text().contains("disabled"));

    let (repo_head, _) = harness.state.gitops.load_files(&acme_config).await?;
    let repo_head = repo_head.ok_or_else(|| anyhow!("repo head missing"))?;
    let saved = post_form(
        &harness.router,
        "/r/acme/widget/settings",
        Some("alice-owner"),
        &form_body(&[
            ("base_commit", &repo_head),
            ("repo.actions.mode", "builtins"),
            ("repo.actions.allow__present", "1"),
            ("repo.actions.fast_forward", "strict"),
            ("repo.actions.fast_forward_override__present", "1"),
        ]),
    )
    .await?;
    assert_eq!(saved.status, StatusCode::FOUND);
    let repo_files = harness.backend.latest_files(&acme_config.storage_key);
    let repo_file = config_files::parse_repo_file(
        &repo_file_path("widget"),
        std::str::from_utf8(
            repo_files
                .get(&repo_file_path("widget"))
                .ok_or_else(|| anyhow!("widget config missing"))?,
        )?,
    )
    .map_err(|error| anyhow!(error))?;
    let repo_policy = repo_file
        .repo
        .actions
        .ok_or_else(|| anyhow!("repo actions missing"))?;
    assert_eq!(repo_policy.mode, config_files::ActionPolicyMode::Builtins);
    assert_eq!(
        repo_policy.fast_forward,
        config_files::FastForwardPolicy::Strict
    );
    assert_eq!(
        harness.state.gitops.repo_action_policy(widget.id)?.mode,
        config_files::ActionPolicyMode::Builtins
    );
    Ok(())
}

#[tokio::test]
async fn repo_settings_wizard_rules_and_code_focus() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED);
    let config_repo = harness
        .store
        .find_repo("acme", CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme/_config missing"))?;

    let repo_page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(repo_page.status, StatusCode::OK);
    let repo_html = repo_page.text();
    assert!(repo_html.contains("href=\"/r/acme/widget/settings\""));
    assert!(!repo_html.contains("href=\"/r/acme/widget/rules\""));

    let settings_page = get(
        &harness.router,
        "/r/acme/widget/settings",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(settings_page.status, StatusCode::OK);
    let html = settings_page.text();
    assert!(html.contains("class=\"repo-tab active\" href=\"/r/acme/widget/settings\""));
    assert!(html.contains("href=\"/r/acme/widget/settings/rules\""));
    assert!(html.contains("href=\"/r/acme/widget/settings/code?file=repos/widget.toml\""));
    assert!(html.contains("class=\"settings-nav-sub\" href=\"#repository\">Repository</a>"));
    assert!(html.contains(
        "class=\"settings-nav-sub\" href=\"#repository-bindings\">Repository bindings</a>"
    ));
    assert!(html.contains(r##"<h2 id="repository"><a class="heading-anchor" href="#repository""##));
    assert!(html.contains(
        r##"<h2 id="repository-bindings"><a class="heading-anchor" href="#repository-bindings""##
    ));
    assert!(html.contains("id=\"repository\""));
    assert!(html.contains("id=\"repository-bindings\""));
    assert!(html.contains("name=\"repo.description\""));
    assert!(html.contains("name=\"repo.visibility\""));
    assert!(html.contains("name=\"repo.default_branch\""));
    assert!(html.contains("name=\"repo.archived\""));
    assert!(html.contains("name=\"repo.immutable_releases\""));
    assert!(html.contains("data-wizard-code-only"));
    assert!(html.contains("Not yet editable in this form"));

    let read_only = get(
        &harness.router,
        "/r/acme/widget/settings",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(read_only.status, StatusCode::OK);
    let read_only_html = read_only.text();
    assert!(read_only_html.contains("Read-only"));
    assert!(read_only_html.contains("disabled"));

    let (head, _) = harness.state.gitops.load_files(&config_repo).await?;
    let head = head.ok_or_else(|| anyhow!("config head missing"))?;
    let saved = post_form(
        &harness.router,
        "/r/acme/widget/settings",
        Some("alice-owner"),
        &form_body(&[
            ("base_commit", &head),
            ("repo.description", "Updated widget"),
            ("repo.visibility", "internal"),
            ("repo.default_branch", "trunk"),
            ("repo.archived", "false"),
            ("repo.archived", "true"),
            ("repo.immutable_releases", "false"),
            ("repo.immutable_releases", "true"),
        ]),
    )
    .await?;
    assert_eq!(saved.status, StatusCode::FOUND);
    assert_eq!(saved.header("location"), Some("/r/acme/widget/settings"));
    let latest = harness.backend.latest_files(&config_repo.storage_key);
    let repo_file = config_files::parse_repo_file(
        &repo_file_path("widget"),
        std::str::from_utf8(
            latest
                .get(&repo_file_path("widget"))
                .ok_or_else(|| anyhow!("widget config missing"))?,
        )?,
    )
    .map_err(|error| anyhow!(error))?;
    assert_eq!(repo_file.repo.description, "Updated widget");
    assert_eq!(repo_file.repo.visibility.as_deref(), Some("internal"));
    assert_eq!(
        repo_file.repo.default_branch.as_deref(),
        Some("refs/heads/trunk")
    );
    assert_eq!(repo_file.repo.archived, Some(true));
    assert_eq!(repo_file.repo.immutable_releases, Some(true));
    let record = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("widget missing"))?;
    assert_eq!(record.visibility, "internal");
    assert_eq!(record.default_branch, "refs/heads/trunk");
    assert!(record.archived);
    assert!(record.immutable_releases);

    let code_page = get(
        &harness.router,
        "/r/acme/widget/settings/code",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(code_page.status, StatusCode::OK);
    let code_html = code_page.text();
    assert!(code_html.contains("data-org=\"acme\""));
    assert!(code_html.contains("data-repo=\"_config\""));
    assert!(code_html.contains("data-initial-file=\"repos/widget.toml\""));
    assert!(
        code_html.contains(
            "class=\"active\" href=\"/r/acme/widget/settings/code?file=repos/widget.toml\""
        )
    );
    let custom_file = get(
        &harness.router,
        "/r/acme/widget/settings/code?file=defaults.toml",
        Some("alice-owner"),
    )
    .await?;
    assert!(
        custom_file
            .text()
            .contains("data-initial-file=\"defaults.toml\"")
    );

    let old_rules = get(&harness.router, "/r/acme/widget/rules", Some("alice-owner")).await?;
    assert_eq!(old_rules.status, StatusCode::NOT_FOUND);
    let rules_page = get(
        &harness.router,
        "/r/acme/widget/settings/rules",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(rules_page.status, StatusCode::OK);
    assert!(
        rules_page
            .text()
            .contains("class=\"active\" href=\"/r/acme/widget/settings/rules\"")
    );
    Ok(())
}

#[tokio::test]
async fn global_settings_navigation_sidebar_and_header_links() -> Result<()> {
    let (harness, _org) = seeded_harness().await?;
    harness.state.gitops.initialize(None).await?;

    let landing = get(&harness.router, "/", Some("alice-owner")).await?;
    assert_eq!(landing.status, StatusCode::OK);
    let landing_html = landing.text();
    assert!(!landing_html.contains("<a class=\"profile-tab\" href=\"/settings\">Settings</a>"));
    assert!(landing_html.contains("class=\"gh-account\""));
    assert!(!landing_html.contains("class=\"gh-account\" href=\"/settings\""));
    assert!(landing_html.contains("<a class=\"btn btn-sm\" href=\"/settings\">Settings</a>"));

    let org_page = get(&harness.router, "/orgs/acme", Some("alice-owner")).await?;
    assert_eq!(org_page.status, StatusCode::OK);
    let org_html = org_page.text();
    assert!(!org_html.contains("profile-tab\" href=\"/r/acme/_config/settings\""));

    let settings = get(&harness.router, "/settings", Some("alice-owner")).await?;
    assert_eq!(settings.status, StatusCode::OK);
    let settings_html = settings.text();
    assert!(settings_html.contains("class=\"active\" href=\"/settings\""));
    assert!(settings_html.contains("Configuration"));
    assert!(settings_html.contains("href=\"/r/_root/_config/settings\">Click in menus</a>"));
    assert!(
        settings_html
            .contains("href=\"/r/_root/_config/settings/code?file=config.toml\">Edit as code</a>")
    );
    assert!(!settings_html.contains("> Repositories</a>"));
    assert!(!settings_html.contains(">Signed in<"));
    assert!(settings_html.contains("Theme preferences"));
    Ok(())
}
