mod common;

use std::collections::BTreeMap;

use anyhow::{Result, anyhow, ensure};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{
    Harness, add_binding, authorize_context, get, grant_org_repo_admin, identity, post_json,
    post_receive, pre_receive, put_json, ref_command,
};
use grit::config_files::{self, CONFIG_REPO, ORG_FILE, ROOT_CONFIG_FILE, ROOT_ORG, repo_file_path};
use grit::enroute::{CommitIdentity, ExpectedOld, FileChange, GitBackend};
use grit::model::{Action, VisibilityPreset};
use grit::store::{BootstrapBinding, BootstrapConfig};
use serde_json::json;
use tower::ServiceExt as _;

fn bindings_for(org: &grit::model::OrgRecord, store: &grit::store::Store) -> Result<Vec<String>> {
    Ok(store
        .list_bindings_for_org(org.id)?
        .into_iter()
        .map(|binding| format!("{}:{}", binding.subject, binding.action))
        .collect())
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
    assert!(
        harness
            .store
            .find_repo("acme", "widget")?
            .ok_or_else(|| anyhow!("widget missing"))?
            .archived
    );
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
        "/r/acme/_config/config",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("id=\"grit-config-app\""));
    assert!(html.contains("data-org=\"acme\""));
    assert!(html.contains("/ui/app.js"));
    assert!(html.contains("class=\"repo-header\""));
    assert!(html.contains("class=\"repo-tab active\" href=\"/r/acme/_config?view=edit\">"));
    assert!(html.contains("href=\"/r/acme/_config?ref=refs/heads/main&amp;view=repo\">"));
    assert!(html.contains(" Edit</a>"));

    // An editor defaults authorized users to the config editor, while the
    // query parameter opens the regular repository view.
    let owner_default = get(&harness.router, "/r/acme/_config", Some("alice-owner")).await?;
    assert_eq!(owner_default.status, StatusCode::OK);
    assert!(owner_default.text().contains("id=\"grit-config-app\""));
    let owner_repo = get(
        &harness.router,
        "/r/acme/_config?view=repo",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(owner_repo.status, StatusCode::OK);
    let owner_repo_html = owner_repo.text();
    assert!(!owner_repo_html.contains("grit-config-app"));
    assert!(owner_repo_html.contains("class=\"repo-tabs\""));
    assert!(owner_repo_html.contains("href=\"/r/acme/_config?view=edit\">"));
    assert!(owner_repo_html.contains("config.toml"));
    assert!(owner_repo_html.contains("org.toml"));

    // Readers who cannot modify configuration get the regular repository view
    // by default, but may still inspect the read-only editor explicitly.
    let read_only_page = get(&harness.router, "/r/acme/_config", Some("alice-read")).await?;
    assert_eq!(read_only_page.status, StatusCode::OK);
    let read_only_html = read_only_page.text();
    assert!(!read_only_html.contains("grit-config-app"));
    assert!(read_only_html.contains("class=\"repo-tabs\""));
    assert!(read_only_html.contains("href=\"/r/acme/_config?view=edit\">"));
    let read_only_editor = get(
        &harness.router,
        "/r/acme/_config?view=edit",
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
    assert!(!hidden_html.contains("Could not find the capability"));
    let reader_hidden = get(&harness.router, "/r/acme/secret", Some("alice-read")).await?;
    assert_eq!(reader_hidden.status, StatusCode::NOT_FOUND);
    assert!(
        !reader_hidden
            .text()
            .contains("Could not find the capability")
    );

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
        "Could not find the capability `contents:read` for acme/secret at `refs/heads/main`. Maybe you need a stronger role."
    ));
    let anonymous_denied = get(&harness.router, "/r/acme/secret", None).await?;
    assert_eq!(anonymous_denied.status, StatusCode::UNAUTHORIZED);
    assert!(anonymous_denied.text().contains(
        "Could not find the capability `contents:read` for acme/secret at `refs/heads/main`. Maybe you need a stronger role."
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
    assert!(html.contains("<title>Repositories · Gritty Forge</title>"));
    assert!(html.contains("<a class=\"gh-brand\" href=\"/\">Gritty Forge</a>"));
    assert!(html.contains("<h1 class=\"profile-name\">Gritty Forge</h1>"));
    assert!(html.contains("<div class=\"profile-handle\">Git home</div>"));
    assert!(html.contains("<p class=\"profile-bio\">A custom configured forge description.</p>"));
    assert!(html.contains("Find a repository"));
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
