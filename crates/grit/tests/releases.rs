mod common;

use anyhow::{Context as _, Result, anyhow};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{
    Harness, TestResponse, add_binding, delete, get, make_simple_repo, patch_json, post_json,
};
use grit::enroute::{CommitView, IdentityView, RefView};
use grit::model::{Action, VisibilityPreset};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;

async fn send_raw(
    router: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    content_type: &str,
    body: Vec<u8>,
) -> Result<TestResponse> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, content_type);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::from(body))?)
        .await
        .map_err(|never| anyhow!("router infallible: {never:?}"))?;
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok(TestResponse {
        status,
        headers,
        body,
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn ref_view(name: &str, object_id: &str) -> RefView {
    RefView {
        name: name.to_string(),
        object_id: object_id.to_string(),
        updated_at: Some(1_700_000_000),
    }
}

async fn setup_release_harness()
-> Result<(Harness, grit::model::OrgRecord, grit::model::RepoRecord)> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::ReleaseWrite,
        None,
    )?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::RefDelete,
        None,
    )?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::RepoManage,
        None,
    )?;
    Ok((harness, org, repo))
}

#[tokio::test]
async fn release_api_uploads_downloads_updates_and_enforces_release_permissions() -> Result<()> {
    let (harness, _org, _repo) = setup_release_harness().await?;
    let collection = "/api/v1/orgs/acme/repos/widget/releases";

    let created = post_json(
        &harness.router,
        collection,
        Some("alice-owner"),
        &json!({
            "tag_name": "v1.0.0",
            "title": "First release",
            "body": "# Notes\n\nHello **world**"
        }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let release = created.json()?;
    let id = release["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("id missing"))?;
    assert_eq!(release["tag_name"], "v1.0.0");
    assert_eq!(release["title"], "First release");
    assert_eq!(release["draft"], false);
    assert_eq!(release["prerelease"], false);
    assert_eq!(release["latest"], true);
    assert_eq!(release["target_commitish"], "c".repeat(40));
    assert_eq!(release["html_url"], "/r/acme/widget/releases/v1.0.0");
    assert_eq!(release["author"]["subject"], "alice");
    assert!(release["published_at"].as_i64().is_some());

    let missing_tag = post_json(
        &harness.router,
        collection,
        Some("alice-owner"),
        &json!({ "tag_name": "v9.9.9" }),
    )
    .await?;
    assert_eq!(missing_tag.status, StatusCode::BAD_REQUEST);

    let duplicate = post_json(
        &harness.router,
        collection,
        Some("alice-owner"),
        &json!({ "tag_name": "v1.0.0" }),
    )
    .await?;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);

    let no_permission = post_json(
        &harness.router,
        collection,
        Some("bob-write"),
        &json!({ "tag_name": "v1.0.0" }),
    )
    .await?;
    assert_eq!(no_permission.status, StatusCode::FORBIDDEN);

    let anonymous_create = post_json(
        &harness.router,
        collection,
        None,
        &json!({ "tag_name": "v1.0.0" }),
    )
    .await?;
    assert_eq!(anonymous_create.status, StatusCode::UNAUTHORIZED);

    let listed = get(&harness.router, collection, None).await?;
    assert_eq!(listed.status, StatusCode::OK);
    let listed_json = listed.json()?;
    assert_eq!(
        listed_json
            .as_array()
            .ok_or_else(|| anyhow!("release list not array"))?
            .len(),
        1
    );
    assert_eq!(listed_json[0]["title"], "First release");

    let by_tag = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/releases/tags/v1.0.0",
        None,
    )
    .await?;
    assert_eq!(by_tag.status, StatusCode::OK);
    assert_eq!(by_tag.json()?["id"], id);
    let missing_release = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/releases/tags/v9.9.9",
        None,
    )
    .await?;
    assert_eq!(missing_release.status, StatusCode::NOT_FOUND);

    let latest = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/releases/latest",
        None,
    )
    .await?;
    assert_eq!(latest.status, StatusCode::OK);
    assert_eq!(latest.json()?["id"], id);

    let by_id = get(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        None,
    )
    .await?;
    assert_eq!(by_id.status, StatusCode::OK);
    assert_eq!(by_id.json()?["title"], "First release");

    let asset_bytes = b"hello asset".to_vec();
    let expected_sha = hex_lower(Sha256::digest(&asset_bytes).as_slice());
    let asset_uri = format!(
        "/api/v1/orgs/acme/repos/widget/releases/{id}/assets?name=artifact.tar.gz&label=Linux"
    );
    let uploaded = send_raw(
        &harness.router,
        Method::POST,
        &asset_uri,
        Some("alice-owner"),
        "application/gzip",
        asset_bytes.clone(),
    )
    .await?;
    assert_eq!(uploaded.status, StatusCode::CREATED, "{}", uploaded.text());
    let asset = uploaded.json()?;
    let asset_id = asset["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("asset id missing"))?;
    assert_eq!(asset["name"], "artifact.tar.gz");
    assert_eq!(asset["label"], "Linux");
    assert_eq!(asset["content_type"], "application/gzip");
    assert_eq!(asset["size"], asset_bytes.len());
    assert_eq!(asset["sha256"], expected_sha);
    assert_eq!(asset["download_count"], 0);
    assert_eq!(
        asset["download_url"],
        format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets/{asset_id}/download")
    );

    let duplicate_asset = send_raw(
        &harness.router,
        Method::POST,
        &asset_uri,
        Some("alice-owner"),
        "application/gzip",
        b"other".to_vec(),
    )
    .await?;
    assert_eq!(duplicate_asset.status, StatusCode::CONFLICT);

    let no_permission_asset = send_raw(
        &harness.router,
        Method::POST,
        &uri_with_name(&asset_uri, "other.bin"),
        Some("bob-write"),
        "application/octet-stream",
        b"x".to_vec(),
    )
    .await?;
    assert_eq!(no_permission_asset.status, StatusCode::FORBIDDEN);

    let anonymous_upload = send_raw(
        &harness.router,
        Method::POST,
        &uri_with_name(&asset_uri, "other.bin"),
        None,
        "application/octet-stream",
        b"x".to_vec(),
    )
    .await?;
    assert_eq!(anonymous_upload.status, StatusCode::UNAUTHORIZED);

    let assets = get(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets"),
        None,
    )
    .await?;
    assert_eq!(assets.status, StatusCode::OK);
    assert_eq!(
        assets
            .json()?
            .as_array()
            .ok_or_else(|| anyhow!("assets not array"))?
            .len(),
        1
    );

    let download_uri =
        format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets/{asset_id}/download");
    let downloaded = get(&harness.router, &download_uri, None).await?;
    assert_eq!(downloaded.status, StatusCode::OK);
    assert_eq!(downloaded.body.as_ref(), asset_bytes.as_slice());
    assert_eq!(downloaded.header("content-type"), Some("application/gzip"));
    assert!(
        downloaded
            .header("content-disposition")
            .is_some_and(|value| value.contains("artifact.tar.gz"))
    );
    let asset_meta = get(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets/{asset_id}"),
        None,
    )
    .await?;
    assert_eq!(asset_meta.status, StatusCode::OK);
    assert_eq!(asset_meta.json()?["download_count"], 1);

    let updated = patch_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        Some("alice-owner"),
        &json!({ "title": "Renamed release", "prerelease": true }),
    )
    .await?;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.json()?["title"], "Renamed release");
    assert_eq!(updated.json()?["prerelease"], true);

    harness.backend.set_refs(
        vec![
            ref_view("refs/heads/main", &"1".repeat(40)),
            ref_view("refs/tags/v1.0.0", &"3".repeat(40)),
            ref_view("refs/tags/v2.0.0", &"4".repeat(40)),
        ],
        "refs/heads/main",
    );
    let draft = post_json(
        &harness.router,
        collection,
        Some("alice-owner"),
        &json!({ "tag_name": "v2.0.0", "title": "Draft release", "draft": true }),
    )
    .await?;
    assert_eq!(draft.status, StatusCode::CREATED);
    let draft_json = draft.json()?;
    let draft_id = draft_json["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("draft id missing"))?;
    assert_eq!(draft_json["draft"], true);
    assert!(draft_json["published_at"].is_null());
    assert_eq!(draft_json["latest"], false);

    let anonymous_list = get(&harness.router, collection, None).await?;
    assert_eq!(
        anonymous_list
            .json()?
            .as_array()
            .ok_or_else(|| anyhow!("list not array"))?
            .len(),
        1
    );
    let author_list = get(&harness.router, collection, Some("alice-owner")).await?;
    assert_eq!(
        author_list
            .json()?
            .as_array()
            .ok_or_else(|| anyhow!("list not array"))?
            .len(),
        2
    );
    let anonymous_draft = get(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{draft_id}"),
        None,
    )
    .await?;
    assert_eq!(anonymous_draft.status, StatusCode::UNAUTHORIZED);

    let published = patch_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{draft_id}"),
        Some("alice-owner"),
        &json!({ "draft": false }),
    )
    .await?;
    assert_eq!(published.status, StatusCode::OK);
    assert_eq!(published.json()?["draft"], false);
    assert_eq!(published.json()?["latest"], true);
    assert!(published.json()?["published_at"].as_i64().is_some());

    let asset_delete_uri =
        format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets/{asset_id}");
    let forbidden_delete = delete(&harness.router, &asset_delete_uri, Some("bob-write")).await?;
    assert_eq!(forbidden_delete.status, StatusCode::FORBIDDEN);
    let deleted_asset = delete(&harness.router, &asset_delete_uri, Some("alice-owner")).await?;
    assert_eq!(deleted_asset.status, StatusCode::NO_CONTENT);
    let missing_download = get(&harness.router, &download_uri, None).await?;
    assert_eq!(missing_download.status, StatusCode::NOT_FOUND);

    let delete_v2 = delete(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{draft_id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(delete_v2.status, StatusCode::NO_CONTENT);
    let refs = get(&harness.router, "/api/v1/orgs/acme/repos/widget/refs", None).await?;
    let refs_json = refs.json()?;
    assert!(
        refs_json["refs"]
            .as_array()
            .is_some_and(|refs| refs.iter().any(|r| r["name"] == "refs/tags/v2.0.0")),
        "deleting a release without cleanup_tag must keep its tag"
    );

    let delete_v1 = delete(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}?cleanup_tag=true"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(
        delete_v1.status,
        StatusCode::NO_CONTENT,
        "{}",
        delete_v1.text()
    );
    let refs = get(&harness.router, "/api/v1/orgs/acme/repos/widget/refs", None).await?;
    let refs_json = refs.json()?;
    assert!(
        refs_json["refs"]
            .as_array()
            .is_some_and(|refs| refs.iter().all(|r| r["name"] != "refs/tags/v1.0.0")),
        "cleanup_tag must delete the Git tag"
    );
    assert!(
        !harness.backend.calls().ref_updates.is_empty(),
        "cleanup_tag must call the backend ref update API"
    );
    assert_eq!(
        std::fs::read_dir(harness.state.assets.root())?.count(),
        0,
        "deleted release assets must be removed from the asset directory"
    );

    Ok(())
}

fn uri_with_name(base: &str, name: &str) -> String {
    let prefix = base.split("name=").next().unwrap_or(base);
    format!("{prefix}name={name}")
}

#[tokio::test]
async fn release_asset_upload_limit_is_enforced() -> Result<()> {
    let harness = Harness::new_with_asset_limit(8)?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::ReleaseWrite,
        None,
    )?;
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/releases",
        Some("alice-owner"),
        &json!({ "tag_name": "v1.0.0" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED);
    let id = created.json()?["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("id missing"))?;
    let uri = format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets?name=too-big.bin");
    let too_large = send_raw(
        &harness.router,
        Method::POST,
        &uri,
        Some("alice-owner"),
        "application/octet-stream",
        vec![b'x'; 9],
    )
    .await?;
    assert_eq!(too_large.status, StatusCode::PAYLOAD_TOO_LARGE);
    let exact = send_raw(
        &harness.router,
        Method::POST,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets?name=fits.bin"),
        Some("alice-owner"),
        "application/octet-stream",
        vec![b'y'; 8],
    )
    .await?;
    assert_eq!(exact.status, StatusCode::CREATED);
    assert_eq!(exact.json()?["size"], 8);
    Ok(())
}

#[tokio::test]
async fn release_notes_html_releases_toc_storage_usage_and_date_grouped_commits() -> Result<()> {
    let (harness, _org, _repo) = setup_release_harness().await?;
    let collection = "/api/v1/orgs/acme/repos/widget/releases";

    let first = post_json(
        &harness.router,
        collection,
        Some("alice-owner"),
        &json!({ "tag_name": "v1.0.0", "title": "v1.0.0", "body": "First release notes" }),
    )
    .await?;
    assert_eq!(first.status, StatusCode::CREATED);
    let first_id = first.json()?["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("first id missing"))?;

    let author = IdentityView {
        name: "Alice".to_string(),
        email: "alice@example.test".to_string(),
        timestamp: Some(1_700_000_000),
        utc_offset_seconds: 0,
    };
    harness.backend.set_commits(vec![
        CommitView {
            id: "b".repeat(40),
            parent_ids: vec!["c".repeat(40)],
            tree_id: "d".repeat(40),
            author: author.clone(),
            committer: author.clone(),
            summary: "Add release feature".to_string(),
            body: "Add release feature".to_string(),
        },
        CommitView {
            id: "c".repeat(40),
            parent_ids: Vec::new(),
            tree_id: "d".repeat(40),
            author,
            committer: IdentityView {
                name: "Alice".to_string(),
                email: "alice@example.test".to_string(),
                timestamp: Some(1_700_000_000),
                utc_offset_seconds: 0,
            },
            summary: "Initial commit".to_string(),
            body: "Initial commit".to_string(),
        },
    ]);
    harness.backend.set_refs(
        vec![
            ref_view("refs/heads/main", &"b".repeat(40)),
            ref_view("refs/tags/v1.0.0", &"3".repeat(40)),
            ref_view("refs/tags/v2.0.0", &"4".repeat(40)),
        ],
        "refs/heads/main",
    );

    let generated = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/releases/generate-notes",
        Some("alice-owner"),
        &json!({ "tag_name": "v2.0.0" }),
    )
    .await?;
    assert_eq!(generated.status, StatusCode::OK, "{}", generated.text());
    let generated_json = generated.json()?;
    let generated_body = generated_json["body"]
        .as_str()
        .ok_or_else(|| anyhow!("generated body missing"))?;
    assert!(generated_body.contains("Add release feature"));
    assert!(!generated_body.contains("Initial commit"));

    let second = post_json(
        &harness.router,
        collection,
        Some("alice-owner"),
        &json!({
            "tag_name": "v2.0.0",
            "title": "Version 2",
            "generate_release_notes": true,
            "prerelease": true
        }),
    )
    .await?;
    assert_eq!(second.status, StatusCode::CREATED, "{}", second.text());
    let second_json = second.json()?;
    let second_id = second_json["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("second id missing"))?;
    assert!(
        second_json["body"]
            .as_str()
            .is_some_and(|body| body.contains("Add release feature"))
    );

    let asset_bytes = b"release artifact".to_vec();
    let uploaded = send_raw(
        &harness.router,
        Method::POST,
        &format!(
            "/api/v1/orgs/acme/repos/widget/releases/{first_id}/assets?name=my-artifact.tar.gz&label=Linux%20build"
        ),
        Some("alice-owner"),
        "application/gzip",
        asset_bytes,
    )
    .await?;
    assert_eq!(uploaded.status, StatusCode::CREATED, "{}", uploaded.text());

    let repo_page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(repo_page.status, StatusCode::OK);
    let repo_html = repo_page.text();
    assert!(repo_html.contains("Releases <span class=\"counter\">2</span>"));
    assert!(repo_html.contains("/r/acme/widget/releases"));
    assert!(repo_html.contains("class=\"sidebar-release\""));
    assert!(repo_html.contains("sidebar-release-title"));
    assert!(repo_html.contains("v1.0.0"));
    assert!(!repo_html.contains("<code>v1.0.0</code>"));

    let releases_page = get(&harness.router, "/r/acme/widget/releases", None).await?;
    assert_eq!(
        releases_page.status,
        StatusCode::OK,
        "{}",
        releases_page.text()
    );
    let releases_html = releases_page.text();
    assert!(releases_html.contains("data-release-filter"));
    assert!(releases_html.contains("data-release-section"));
    assert!(releases_html.contains("data-release-toc"));
    assert!(releases_html.contains("class=\"release-toc-text\""));
    assert!(releases_html.contains(
        "<span class=\"release-toc-title\">v1.0.0</span></span><span class=\"badge release-badge-latest\">Latest</span>"
    ));
    assert!(releases_html.contains(&format!("id=\"release-{first_id}\"")));
    assert!(releases_html.contains(&format!("id=\"release-{second_id}\"")));
    assert!(releases_html.contains("Version 2"));
    assert!(releases_html.contains("my-artifact.tar.gz"));
    assert!(releases_html.contains("Linux build"));
    assert!(releases_html.contains("Full Changelog"));
    assert!(releases_html.contains("ref=refs/tags/v1.0.0"));
    assert!(releases_html.contains("/api/v1/orgs/acme/repos/widget/releases/"));
    assert!(!releases_html.contains("release-storage-card"));
    assert!(releases_html.contains("<h3>What's changed</h3>"));
    assert!(!releases_html.contains("What's Changed"));
    let first_start = releases_html
        .find(&format!("id=\"release-{first_id}\""))
        .expect("first release section");
    let first_end = releases_html[first_start..]
        .find("</section>")
        .map(|offset| first_start + offset)
        .expect("first release section end");
    let first_section = &releases_html[first_start..first_end];
    assert!(
        first_section
            .find("class=\"release-assets\"")
            .expect("assets markup")
            < first_section
                .find("<h3>What's changed</h3>")
                .expect("changes heading")
    );
    assert!(releases_html.contains("class=\"release-toc-tag\"><code>v2.0.0</code></span>"));
    assert!(!releases_html.contains("class=\"release-toc-tag\"><code>v1.0.0</code></span>"));
    assert!(releases_html.contains("class=\"release-commit-link\""));
    assert!(releases_html.contains("href=\"/r/acme/widget/commit/bbbbbbb\""));
    assert!(releases_html.contains("data-relative-time"));
    assert!(releases_html.contains("data-timestamp="));

    let short_commit = get(&harness.router, "/r/acme/widget/commit/bbbbbbb", None).await?;
    assert_eq!(
        short_commit.status,
        StatusCode::OK,
        "{}",
        short_commit.text()
    );
    assert!(short_commit.text().contains(&"b".repeat(40)));

    let alice_releases = get(
        &harness.router,
        "/r/acme/widget/releases",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(alice_releases.status, StatusCode::OK);
    let alice_html = alice_releases.text();
    assert!(alice_html.contains("release-storage-card"));
    assert!(alice_html.contains("storage-bar"));
    assert!(alice_html.contains("used of"));

    let dedicated = get(&harness.router, "/r/acme/widget/releases/v2.0.0", None).await?;
    assert_eq!(dedicated.status, StatusCode::OK, "{}", dedicated.text());
    let dedicated_html = dedicated.text();
    assert_eq!(dedicated_html.matches("data-release-section").count(), 1);
    assert!(dedicated_html.contains(&format!("id=\"release-{second_id}\"")));
    assert!(dedicated_html.contains("release-toc-item active"));
    assert!(dedicated_html.contains("Version 2"));
    assert!(dedicated_html.contains("<h3>What's changed</h3>"));
    assert!(dedicated_html.contains("Add release feature"));
    assert!(!dedicated_html.contains("What's Changed"));
    assert!(dedicated_html.contains("data-relative-time"));

    let commits = get(
        &harness.router,
        "/r/acme/widget/commits?ref=refs/tags/v2.0.0",
        None,
    )
    .await?;
    assert_eq!(commits.status, StatusCode::OK, "{}", commits.text());
    let commits_html = commits.text();
    assert!(commits_html.contains("commit-date-heading"));
    assert!(commits_html.contains("Commits on November 14, 2023"));
    assert!(commits_html.contains("Add release feature"));

    Ok(())
}

async fn run_cli(
    server: &str,
    token_store: &std::path::Path,
    args: Vec<String>,
) -> Result<std::process::Output> {
    let server = server.to_string();
    let token_store = token_store.to_path_buf();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_grit"))
            .arg("--server")
            .arg(&server)
            .args(&args)
            .env("GRIT_TOKEN_STORE", &token_store)
            .output()
            .with_context(|| format!("run grit {}", args.join(" ")))
    })
    .await
    .map_err(|error| anyhow!("join CLI task: {error}"))?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_release_create_upload_download_edit_delete_over_rest() -> Result<()> {
    let (harness, _org, repo) = setup_release_harness().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = format!("http://{address}");
    let router = harness.router.clone();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let directory = tempfile::tempdir()?;
    let token_path = directory.path().join("tokens.json");
    std::fs::write(
        &token_path,
        serde_json::to_vec_pretty(&json!({
            "https://idp.test": {
                "issuer": "https://idp.test",
                "client_id": "grit-cli",
                "audience": "grit",
                "access_token": "alice-owner",
                "refresh_token": null,
                "expires_at": 4_102_444_800u64,
                "token_endpoint": "http://127.0.0.1:1/token",
                "revocation_endpoint": null,
                "scopes": ["repo:read", "repo:write", "repo:maintain", "repo:manage", "repo:create", "org:read", "org:manage"]
            }
        }))?,
    )?;

    let artifact = directory.path().join("cli-artifact.tar.gz");
    std::fs::write(&artifact, b"cli artifact bytes")?;
    let file_arg = format!("{}#CLI label", artifact.display());
    let output = run_cli(
        &server,
        &token_path,
        vec![
            "release".to_string(),
            "create".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--title".to_string(),
            "CLI release".to_string(),
            "--notes".to_string(),
            "Notes from CLI".to_string(),
            "--prerelease".to_string(),
            "v1.0.0".to_string(),
            file_arg,
        ],
    )
    .await?;
    assert!(
        output.status.success(),
        "cli create failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let created: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(created["tag_name"], "v1.0.0");
    assert_eq!(created["title"], "CLI release");
    assert_eq!(created["body"], "Notes from CLI");
    assert_eq!(created["prerelease"], true);
    assert_eq!(created["draft"], false);
    assert_eq!(created["assets"].as_array().map(Vec::len), Some(1));
    assert_eq!(created["assets"][0]["name"], "cli-artifact.tar.gz");
    assert_eq!(created["assets"][0]["label"], "CLI label");
    assert_eq!(created["assets"][0]["size"], 18);
    let release_id = created["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("cli release id missing"))?;

    let output = run_cli(
        &server,
        &token_path,
        vec![
            "release".to_string(),
            "list".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
        ],
    )
    .await?;
    assert!(output.status.success());
    let listed: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(listed.as_array().map(Vec::len), Some(1));
    let output = run_cli(
        &server,
        &token_path,
        vec![
            "release".to_string(),
            "list".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--exclude-pre-releases".to_string(),
        ],
    )
    .await?;
    assert!(output.status.success());
    let filtered: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(filtered.as_array().map(Vec::len), Some(0));

    let output = run_cli(
        &server,
        &token_path,
        vec![
            "release".to_string(),
            "view".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "v1.0.0".to_string(),
        ],
    )
    .await?;
    assert!(output.status.success());
    let viewed: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(viewed["id"], release_id);

    let second = directory.path().join("cli-artifact-2.zip");
    std::fs::write(&second, b"second artifact")?;
    let output = run_cli(
        &server,
        &token_path,
        vec![
            "release".to_string(),
            "upload".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "v1.0.0".to_string(),
            second.display().to_string(),
        ],
    )
    .await?;
    assert!(
        output.status.success(),
        "cli upload failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let uploaded: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(uploaded["assets"].as_array().map(Vec::len), Some(2));

    std::fs::write(&second, b"replacement content")?;
    let output = run_cli(
        &server,
        &token_path,
        vec![
            "release".to_string(),
            "upload".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "v1.0.0".to_string(),
            second.display().to_string(),
        ],
    )
    .await?;
    assert!(!output.status.success());
    let output = run_cli(
        &server,
        &token_path,
        vec![
            "release".to_string(),
            "upload".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--clobber".to_string(),
            "v1.0.0".to_string(),
            second.display().to_string(),
        ],
    )
    .await?;
    assert!(
        output.status.success(),
        "cli clobber failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let download_dir = directory.path().join("downloads");
    let output = run_cli(
        &server,
        &token_path,
        vec![
            "release".to_string(),
            "download".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--dir".to_string(),
            download_dir.display().to_string(),
            "v1.0.0".to_string(),
        ],
    )
    .await?;
    assert!(
        output.status.success(),
        "cli download failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read(download_dir.join("cli-artifact.tar.gz"))?,
        b"cli artifact bytes"
    );
    assert_eq!(
        std::fs::read(download_dir.join("cli-artifact-2.zip"))?,
        b"replacement content"
    );

    let output = run_cli(
        &server,
        &token_path,
        vec![
            "release".to_string(),
            "edit".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--title".to_string(),
            "Edited release".to_string(),
            "--prerelease=false".to_string(),
            "v1.0.0".to_string(),
        ],
    )
    .await?;
    assert!(
        output.status.success(),
        "cli edit failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let edited: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(edited["title"], "Edited release");
    assert_eq!(edited["prerelease"], false);

    harness.backend.set_refs(
        vec![
            ref_view("refs/heads/main", &"1".repeat(40)),
            ref_view("refs/tags/v1.0.0", &"3".repeat(40)),
            ref_view("refs/tags/v2.0.0", &"4".repeat(40)),
        ],
        "refs/heads/main",
    );
    harness.store.set_repo_immutable_releases(repo.id, true)?;
    let blocked = directory.path().join("blocked.bin");
    std::fs::write(&blocked, b"blocked")?;
    let immutable_failures = vec![
        vec![
            "release".to_string(),
            "edit".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--tag".to_string(),
            "v2.0.0".to_string(),
            "v1.0.0".to_string(),
        ],
        vec![
            "release".to_string(),
            "edit".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--draft".to_string(),
            "v1.0.0".to_string(),
        ],
        vec![
            "release".to_string(),
            "upload".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "v1.0.0".to_string(),
            blocked.display().to_string(),
        ],
        vec![
            "release".to_string(),
            "delete-asset".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "v1.0.0".to_string(),
            "cli-artifact-2.zip".to_string(),
        ],
        vec![
            "release".to_string(),
            "delete".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--cleanup-tag".to_string(),
            "v1.0.0".to_string(),
        ],
    ];
    for args in immutable_failures {
        let output = run_cli(&server, &token_path, args.clone()).await?;
        assert!(
            !output.status.success(),
            "CLI immutable release action unexpectedly succeeded: {args:?}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("immutable"),
            "CLI immutable release error should mention immutability: {stderr}"
        );
    }
    harness.store.set_repo_immutable_releases(repo.id, false)?;

    let output = run_cli(
        &server,
        &token_path,
        vec![
            "release".to_string(),
            "delete-asset".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "v1.0.0".to_string(),
            "cli-artifact-2.zip".to_string(),
        ],
    )
    .await?;
    assert!(
        output.status.success(),
        "cli delete-asset failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = run_cli(
        &server,
        &token_path,
        vec![
            "release".to_string(),
            "view".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "v1.0.0".to_string(),
        ],
    )
    .await?;
    let viewed: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(viewed["assets"].as_array().map(Vec::len), Some(1));

    let output = run_cli(
        &server,
        &token_path,
        vec![
            "release".to_string(),
            "delete".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
            "--cleanup-tag".to_string(),
            "v1.0.0".to_string(),
        ],
    )
    .await?;
    assert!(
        output.status.success(),
        "cli delete failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = run_cli(
        &server,
        &token_path,
        vec![
            "release".to_string(),
            "list".to_string(),
            "--org".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widget".to_string(),
        ],
    )
    .await?;
    let listed: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(listed.as_array().map(Vec::len), Some(0));

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn release_asset_upload_above_default_json_body_limit_succeeds() -> Result<()> {
    let (harness, _org, _repo) = setup_release_harness().await?;
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/releases",
        Some("alice-owner"),
        &json!({ "tag_name": "v1.0.0" }),
    )
    .await?;
    let id = created.json()?["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("id missing"))?;
    let payload = vec![b'z'; 3 * 1024 * 1024];
    let uploaded = send_raw(
        &harness.router,
        Method::POST,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets?name=large.bin"),
        Some("alice-owner"),
        "application/octet-stream",
        payload.clone(),
    )
    .await?;
    assert_eq!(uploaded.status, StatusCode::CREATED, "{}", uploaded.text());
    let asset = uploaded.json()?;
    assert_eq!(asset["size"], payload.len());
    let asset_id = asset["id"].as_i64().ok_or_else(|| anyhow!("asset id"))?;
    let downloaded = get(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets/{asset_id}/download"),
        None,
    )
    .await?;
    assert_eq!(downloaded.status, StatusCode::OK);
    assert_eq!(downloaded.body.len(), payload.len());
    Ok(())
}

#[tokio::test]
async fn releases_support_nested_tag_names_in_api_and_html() -> Result<()> {
    let (harness, _org, _repo) = setup_release_harness().await?;
    harness.backend.set_refs(
        vec![
            ref_view("refs/heads/main", &"1".repeat(40)),
            ref_view("refs/tags/releases/v3.0.0", &"5".repeat(40)),
        ],
        "refs/heads/main",
    );
    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/releases",
        Some("alice-owner"),
        &json!({ "tag_name": "releases/v3.0.0", "title": "Nested tag" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let release = created.json()?;
    assert_eq!(release["tag_name"], "releases/v3.0.0");
    assert_eq!(
        release["html_url"],
        "/r/acme/widget/releases/releases/v3.0.0"
    );

    let by_slash = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/releases/tags/releases/v3.0.0",
        None,
    )
    .await?;
    assert_eq!(by_slash.status, StatusCode::OK, "{}", by_slash.text());
    let by_encoded = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/releases/tags/releases%2Fv3.0.0",
        None,
    )
    .await?;
    assert_eq!(by_encoded.status, StatusCode::OK, "{}", by_encoded.text());

    let page = get(
        &harness.router,
        "/r/acme/widget/releases/releases/v3.0.0",
        None,
    )
    .await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    assert!(page.text().contains("Nested tag"));
    Ok(())
}

#[tokio::test]
async fn immutable_releases_lock_published_release_assets_tag_and_deletion() -> Result<()> {
    let (harness, _org, repo) = setup_release_harness().await?;
    harness.store.set_repo_immutable_releases(repo.id, true)?;
    harness.backend.set_refs(
        vec![
            ref_view("refs/heads/main", &"1".repeat(40)),
            ref_view("refs/tags/v1.0.0", &"3".repeat(40)),
            ref_view("refs/tags/v2.0.0", &"4".repeat(40)),
            ref_view("refs/tags/v3.0.0", &"5".repeat(40)),
        ],
        "refs/heads/main",
    );
    let collection = "/api/v1/orgs/acme/repos/widget/releases";

    let draft = post_json(
        &harness.router,
        collection,
        Some("alice-owner"),
        &json!({ "tag_name": "v1.0.0", "title": "Draft before publishing", "draft": true }),
    )
    .await?;
    assert_eq!(draft.status, StatusCode::CREATED, "{}", draft.text());
    let id = draft.json()?["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("release id missing"))?;
    let asset_uri =
        format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets?name=artifact.bin");
    let uploaded = send_raw(
        &harness.router,
        Method::POST,
        &asset_uri,
        Some("alice-owner"),
        "application/octet-stream",
        b"artifact".to_vec(),
    )
    .await?;
    assert_eq!(uploaded.status, StatusCode::CREATED, "{}", uploaded.text());
    let asset_id = uploaded.json()?["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("asset id missing"))?;
    let published = patch_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        Some("alice-owner"),
        &json!({ "draft": false }),
    )
    .await?;
    assert_eq!(published.status, StatusCode::OK, "{}", published.text());
    assert_eq!(published.json()?["draft"], false);

    let blocked_upload = send_raw(
        &harness.router,
        Method::POST,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets?name=blocked.bin"),
        Some("alice-owner"),
        "application/octet-stream",
        b"blocked".to_vec(),
    )
    .await?;
    assert_eq!(
        blocked_upload.status,
        StatusCode::CONFLICT,
        "{}",
        blocked_upload.text()
    );
    let message = blocked_upload.json()?["error"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(message.contains("immutable"), "{message}");
    assert!(message.contains("immutable_releases"), "{message}");

    let blocked_asset_delete = delete(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets/{asset_id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(blocked_asset_delete.status, StatusCode::CONFLICT);
    let assets = get(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets"),
        None,
    )
    .await?;
    assert_eq!(
        assets
            .json()?
            .as_array()
            .ok_or_else(|| anyhow!("assets not array"))?
            .len(),
        1,
        "blocked deletion must keep the asset"
    );

    let blocked_retag = patch_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        Some("alice-owner"),
        &json!({ "tag_name": "v2.0.0" }),
    )
    .await?;
    assert_eq!(blocked_retag.status, StatusCode::CONFLICT);
    assert!(
        blocked_retag.json()?["error"]
            .as_str()
            .is_some_and(|message| message.contains("immutable"))
    );
    let by_id = get(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        None,
    )
    .await?;
    assert_eq!(by_id.json()?["tag_name"], "v1.0.0");

    let blocked_draft = patch_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        Some("alice-owner"),
        &json!({ "draft": true }),
    )
    .await?;
    assert_eq!(blocked_draft.status, StatusCode::CONFLICT);
    assert!(
        blocked_draft.json()?["error"]
            .as_str()
            .is_some_and(|message| message.contains("immutable"))
    );

    let metadata_edit = patch_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        Some("alice-owner"),
        &json!({
            "title": "Edited immutable release",
            "body": "Updated notes",
            "prerelease": true
        }),
    )
    .await?;
    assert_eq!(
        metadata_edit.status,
        StatusCode::OK,
        "{}",
        metadata_edit.text()
    );
    let edited = metadata_edit.json()?;
    assert_eq!(edited["title"], "Edited immutable release");
    assert_eq!(edited["body"], "Updated notes");
    assert_eq!(edited["prerelease"], true);

    let blocked_delete = delete(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(blocked_delete.status, StatusCode::CONFLICT);
    let blocked_cleanup = delete(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}?cleanup_tag=true"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(blocked_cleanup.status, StatusCode::CONFLICT);
    let refs = get(&harness.router, "/api/v1/orgs/acme/repos/widget/refs", None).await?;
    assert!(
        refs.json()?["refs"]
            .as_array()
            .is_some_and(|refs| refs.iter().any(|r| r["name"] == "refs/tags/v1.0.0")),
        "refused release deletion must keep the Git tag"
    );

    let page = get(&harness.router, "/r/acme/widget/releases", None).await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let html = page.text();
    assert!(
        html.contains(">Immutable</span>"),
        "immutable badge missing"
    );

    let draft_two = post_json(
        &harness.router,
        collection,
        Some("alice-owner"),
        &json!({ "tag_name": "v2.0.0", "title": "Mutable draft", "draft": true }),
    )
    .await?;
    assert_eq!(
        draft_two.status,
        StatusCode::CREATED,
        "{}",
        draft_two.text()
    );
    let draft_two_id = draft_two.json()?["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("draft id missing"))?;
    let draft_upload = send_raw(
        &harness.router,
        Method::POST,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{draft_two_id}/assets?name=draft.bin"),
        Some("alice-owner"),
        "application/octet-stream",
        b"draft".to_vec(),
    )
    .await?;
    assert_eq!(
        draft_upload.status,
        StatusCode::CREATED,
        "{}",
        draft_upload.text()
    );
    let draft_asset_id = draft_upload.json()?["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("draft asset id missing"))?;
    let draft_edit = patch_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{draft_two_id}"),
        Some("alice-owner"),
        &json!({
            "tag_name": "v3.0.0",
            "title": "Draft retagged",
            "body": "Draft notes",
            "prerelease": true
        }),
    )
    .await?;
    assert_eq!(draft_edit.status, StatusCode::OK, "{}", draft_edit.text());
    assert_eq!(draft_edit.json()?["tag_name"], "v3.0.0");
    let draft_delete_asset = delete(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{draft_two_id}/assets/{draft_asset_id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(draft_delete_asset.status, StatusCode::NO_CONTENT);
    let draft_delete = delete(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{draft_two_id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(draft_delete.status, StatusCode::NO_CONTENT);

    harness.store.set_repo_immutable_releases(repo.id, false)?;
    let allowed_upload = send_raw(
        &harness.router,
        Method::POST,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets?name=after-disable.bin"),
        Some("alice-owner"),
        "application/octet-stream",
        b"allowed".to_vec(),
    )
    .await?;
    assert_eq!(
        allowed_upload.status,
        StatusCode::CREATED,
        "{}",
        allowed_upload.text()
    );
    let allowed_asset_id = allowed_upload.json()?["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("allowed asset id missing"))?;
    let allowed_delete_asset = delete(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets/{allowed_asset_id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(allowed_delete_asset.status, StatusCode::NO_CONTENT);
    let allowed_delete = delete(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(allowed_delete.status, StatusCode::NO_CONTENT);

    Ok(())
}

#[tokio::test]
async fn immutable_releases_lock_published_prereleases_after_publish_while_metadata_stays_editable()
-> Result<()> {
    let (harness, _org, repo) = setup_release_harness().await?;
    harness.store.set_repo_immutable_releases(repo.id, true)?;
    harness.backend.set_refs(
        vec![
            ref_view("refs/heads/main", &"1".repeat(40)),
            ref_view("refs/tags/v1.0.0-rc.1", &"3".repeat(40)),
            ref_view("refs/tags/v2.0.0-rc.1", &"4".repeat(40)),
        ],
        "refs/heads/main",
    );
    let collection = "/api/v1/orgs/acme/repos/widget/releases";

    // A draft release, including a prerelease, is fully mutable before it is
    // published even in an immutable repository.
    let draft = post_json(
        &harness.router,
        collection,
        Some("alice-owner"),
        &json!({
            "tag_name": "v1.0.0-rc.1",
            "title": "Release candidate",
            "draft": true,
            "prerelease": true
        }),
    )
    .await?;
    assert_eq!(draft.status, StatusCode::CREATED, "{}", draft.text());
    let id = draft.json()?["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("draft id missing"))?;
    let asset_uri =
        format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets?name=rc-draft.bin");
    let draft_upload = send_raw(
        &harness.router,
        Method::POST,
        &asset_uri,
        Some("alice-owner"),
        "application/octet-stream",
        b"draft bytes".to_vec(),
    )
    .await?;
    assert_eq!(
        draft_upload.status,
        StatusCode::CREATED,
        "{}",
        draft_upload.text()
    );
    let draft_asset_id = draft_upload.json()?["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("draft asset id missing"))?;
    let draft_asset_delete = delete(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets/{draft_asset_id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(draft_asset_delete.status, StatusCode::NO_CONTENT);

    // Publishing transitions the prerelease into the locked state.
    let published = patch_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        Some("alice-owner"),
        &json!({ "draft": false }),
    )
    .await?;
    assert_eq!(published.status, StatusCode::OK, "{}", published.text());
    assert_eq!(published.json()?["prerelease"], true);
    assert!(!published.json()?["draft"].as_bool().unwrap_or(true));

    let locked_upload = send_raw(
        &harness.router,
        Method::POST,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets?name=locked.bin"),
        Some("alice-owner"),
        "application/octet-stream",
        b"locked".to_vec(),
    )
    .await?;
    assert_eq!(locked_upload.status, StatusCode::CONFLICT);
    assert!(locked_upload.text().contains("immutable"));

    // Directly creating a published prerelease also starts locked.
    let direct = post_json(
        &harness.router,
        collection,
        Some("alice-owner"),
        &json!({
            "tag_name": "v2.0.0-rc.1",
            "title": "Direct candidate",
            "prerelease": true
        }),
    )
    .await?;
    assert_eq!(direct.status, StatusCode::CREATED, "{}", direct.text());
    let direct_id = direct.json()?["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("direct id missing"))?;
    let direct_upload = send_raw(
        &harness.router,
        Method::POST,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{direct_id}/assets?name=direct.bin"),
        Some("alice-owner"),
        "application/octet-stream",
        b"direct".to_vec(),
    )
    .await?;
    assert_eq!(
        direct_upload.status,
        StatusCode::CONFLICT,
        "{}",
        direct_upload.text()
    );
    let direct_delete = delete(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{direct_id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(direct_delete.status, StatusCode::CONFLICT);

    // Metadata edits remain allowed on a published prerelease and do not
    // unlock tag, draft, asset, or deletion mutations.
    let metadata = patch_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        Some("alice-owner"),
        &json!({
            "title": "Candidate updated",
            "body": "Updated prerelease notes",
            "prerelease": false
        }),
    )
    .await?;
    assert_eq!(metadata.status, StatusCode::OK, "{}", metadata.text());
    let metadata_json = metadata.json()?;
    assert_eq!(metadata_json["title"], "Candidate updated");
    assert_eq!(metadata_json["body"], "Updated prerelease notes");
    assert_eq!(metadata_json["prerelease"], false);
    let restore_prerelease = patch_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        Some("alice-owner"),
        &json!({ "prerelease": true }),
    )
    .await?;
    assert_eq!(restore_prerelease.status, StatusCode::OK);
    assert_eq!(restore_prerelease.json()?["prerelease"], true);

    for (uri, method, payload) in [
        (
            format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets?name=still-locked.bin"),
            Method::POST,
            Some(b"still locked".to_vec()),
        ),
        (
            format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
            Method::DELETE,
            None,
        ),
        (
            format!("/api/v1/orgs/acme/repos/widget/releases/{id}?cleanup_tag=true"),
            Method::DELETE,
            None,
        ),
    ] {
        let response = send_raw(
            &harness.router,
            method,
            &uri,
            Some("alice-owner"),
            "application/octet-stream",
            payload.unwrap_or_default(),
        )
        .await?;
        assert_eq!(
            response.status,
            StatusCode::CONFLICT,
            "{uri}: {}",
            response.text()
        );
        assert!(response.text().contains("immutable"), "{}", response.text());
    }
    let retag = patch_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        Some("alice-owner"),
        &json!({ "tag_name": "v2.0.0-rc.1" }),
    )
    .await?;
    assert_eq!(retag.status, StatusCode::CONFLICT);
    let revert = patch_json(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        Some("alice-owner"),
        &json!({ "draft": true }),
    )
    .await?;
    assert_eq!(revert.status, StatusCode::CONFLICT);

    // Disabling immutability allows the previously published prerelease to be
    // mutated again.
    harness.store.set_repo_immutable_releases(repo.id, false)?;
    let unlocked_upload = send_raw(
        &harness.router,
        Method::POST,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}/assets?name=unlocked.bin"),
        Some("alice-owner"),
        "application/octet-stream",
        b"unlocked".to_vec(),
    )
    .await?;
    assert_eq!(
        unlocked_upload.status,
        StatusCode::CREATED,
        "{}",
        unlocked_upload.text()
    );
    let unlocked_delete = delete(
        &harness.router,
        &format!("/api/v1/orgs/acme/repos/widget/releases/{id}"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(unlocked_delete.status, StatusCode::NO_CONTENT);
    Ok(())
}
