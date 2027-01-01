mod common;

use std::collections::BTreeMap;

use anyhow::{Result, anyhow};
use axum::http::StatusCode;
use base64::Engine as _;
use common::{
    FAR_FUTURE, Harness, StoredCommit, TEST_ISSUER, add_binding, authorize, delete, denied, get,
    get_with_auth_header, grant_org_repo_admin, granted, identity, make_simple_repo, patch_json,
    post_json, post_receive, put_json,
};
use grit::model::{Action, VisibilityPreset};
use grit::proto::enroute::common::v1alpha1::ObjectId;
use grit::proto::enroute::hook::v1alpha1 as hook;
use grit::store::{BootstrapBinding, BootstrapConfig, StoreError};
use serde_json::{Value, json};

#[tokio::test]
async fn create_repo_requires_scope_binding_and_valid_token() -> Result<()> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    let uri = "/api/v1/orgs/acme/repos";
    let body = json!({ "name": "widget", "visibility": "public" });

    let response = post_json(&harness.router, uri, None, &body).await?;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);

    let response = post_json(&harness.router, uri, Some("wrong-aud"), &body).await?;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);

    let response = post_json(&harness.router, uri, Some("alice-owner"), &body).await?;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert!(harness.backend.calls().created.is_empty());

    add_binding(
        &harness.store,
        &org,
        None,
        "user:alice",
        Action::RepoCreate,
        None,
    )?;

    let response = post_json(&harness.router, uri, Some("alice-read"), &body).await?;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert!(harness.backend.calls().created.is_empty());

    let response = post_json(&harness.router, uri, Some("alice-owner"), &body).await?;
    assert_eq!(response.status, StatusCode::CREATED);
    let record = response.json()?;
    assert_eq!(record["org"], "acme");
    assert_eq!(record["name"], "widget");
    assert_eq!(record["visibility"], "public");
    assert_eq!(record["default_branch"], "refs/heads/main");
    let key = record["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("storage_key missing from create response"))?
        .to_string();
    assert!(key.starts_with("repo-"));
    assert_ne!(key, "repo-");

    let calls = harness.backend.calls();
    assert!(
        calls
            .created
            .iter()
            .any(|(created_key, branch)| created_key == &key && branch == "refs/heads/main"),
        "created calls did not include the new repository: {:?}",
        calls.created
    );

    let fetched = get(&harness.router, "/api/v1/orgs/acme/repos/widget", None).await?;
    assert_eq!(fetched.status, StatusCode::OK);
    let fetched_json = fetched.json()?;
    assert_eq!(fetched_json["storage_key"], key);
    assert_eq!(fetched_json["id"], record["id"]);

    let stored = harness
        .store
        .find_repo("acme", "widget")?
        .ok_or_else(|| anyhow!("repository was not stored"))?;
    assert_eq!(stored.storage_key, key);

    Ok(())
}

#[tokio::test]
async fn public_repo_is_readable_anonymously() -> Result<()> {
    let harness = Harness::new()?;
    let (_org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;

    let repo_response = get(&harness.router, "/api/v1/orgs/acme/repos/widget", None).await?;
    assert_eq!(repo_response.status, StatusCode::OK);
    assert_eq!(repo_response.json()?["storage_key"], repo.storage_key);

    let refs = get(&harness.router, "/api/v1/orgs/acme/repos/widget/refs", None).await?;
    assert_eq!(refs.status, StatusCode::OK);
    let refs_json = refs.json()?;
    assert_eq!(refs_json["default_branch"], "refs/heads/main");
    assert_eq!(
        refs_json["refs"]
            .as_array()
            .ok_or_else(|| anyhow!("refs is not an array"))?
            .len(),
        3
    );

    let tree = get(&harness.router, "/api/v1/orgs/acme/repos/widget/tree", None).await?;
    assert_eq!(tree.status, StatusCode::OK);
    assert_eq!(
        tree.json()?["entries"]
            .as_array()
            .ok_or_else(|| anyhow!("entries is not an array"))?
            .len(),
        3
    );

    Ok(())
}

#[tokio::test]
async fn private_repo_denies_anonymous_and_allows_bound_reader() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;

    for uri in [
        "/api/v1/orgs/acme/repos/widget",
        "/api/v1/orgs/acme/repos/widget/refs",
        "/api/v1/orgs/acme/repos/widget/tree",
    ] {
        let response = get(&harness.router, uri, None).await?;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "uri {uri}");
        assert!(
            response
                .header("www-authenticate")
                .is_some_and(|value| value.contains("Bearer"))
        );
    }

    let unbound = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(unbound.status, StatusCode::FORBIDDEN);

    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::ContentsRead,
        None,
    )?;

    let allowed = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(allowed.status, StatusCode::OK);
    assert_eq!(allowed.json()?["name"], "widget");
    assert_eq!(
        get(
            &harness.router,
            "/api/v1/orgs/acme/repos/widget/refs",
            Some("alice-read")
        )
        .await?
        .status,
        StatusCode::OK
    );
    assert_eq!(
        get(
            &harness.router,
            "/api/v1/orgs/acme/repos/widget/tree",
            Some("alice-read")
        )
        .await?
        .status,
        StatusCode::OK
    );

    let invalid = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget",
        Some("bogus"),
    )
    .await?;
    assert_eq!(invalid.status, StatusCode::UNAUTHORIZED);

    Ok(())
}

#[tokio::test]
async fn internal_repo_allows_any_authenticated_reader_with_scope() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "internal", VisibilityPreset::Internal)?;

    let anonymous = get(&harness.router, "/api/v1/orgs/acme/repos/internal", None).await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let authenticated = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/internal",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(authenticated.status, StatusCode::OK);

    harness.verifier.insert("no-scope", identity("alice", &[]));
    let no_scope = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/internal",
        Some("no-scope"),
    )
    .await?;
    assert_eq!(no_scope.status, StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn changing_visibility_to_private_removes_preset_and_keeps_manual_bindings() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    add_binding(
        &harness.store,
        &org,
        None,
        "user:alice",
        Action::RepoManage,
        None,
    )?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:bob",
        Action::ContentsRead,
        None,
    )?;

    assert_eq!(
        get(&harness.router, "/api/v1/orgs/acme/repos/widget", None)
            .await?
            .status,
        StatusCode::OK
    );
    assert_eq!(
        get(
            &harness.router,
            "/api/v1/orgs/acme/repos/widget",
            Some("bob-write")
        )
        .await?
        .status,
        StatusCode::OK
    );

    let updated = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/visibility",
        Some("alice-owner"),
        &json!({ "preset": "private" }),
    )
    .await?;
    assert_eq!(updated.status, StatusCode::OK);
    let updated_json = updated.json()?;
    assert_eq!(updated_json["visibility"], "private");
    assert_eq!(updated_json["storage_key"], repo.storage_key);

    let anonymous = get(&harness.router, "/api/v1/orgs/acme/repos/widget", None).await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let manual = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget",
        Some("bob-write"),
    )
    .await?;
    assert_eq!(manual.status, StatusCode::OK);

    let bindings = harness.store.list_bindings_for_repo(org.id, repo.id)?;
    assert!(
        !bindings
            .iter()
            .any(|binding| binding.origin.starts_with("preset:") || binding.subject == "anonymous"),
        "preset bindings should have been removed: {bindings:?}"
    );
    assert!(bindings.iter().any(|binding| {
        binding.subject == "user:bob"
            && binding.action == "contents:read"
            && binding.origin == "config"
    }));

    Ok(())
}

#[tokio::test]
async fn token_scope_is_a_ceiling_over_owner_bindings() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;
    add_binding(
        &harness.store,
        &org,
        None,
        "user:alice",
        Action::RepoCreate,
        None,
    )?;
    for action in [
        Action::ContentsRead,
        Action::ContentsWrite,
        Action::RefForce,
        Action::RefDelete,
        Action::RepoManage,
    ] {
        add_binding(
            &harness.store,
            &org,
            Some(&repo),
            "user:alice",
            action,
            None,
        )?;
    }

    let readable = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(readable.status, StatusCode::OK);

    let bindings_before = harness.store.list_bindings_for_repo(org.id, repo.id)?.len();
    let denied_binding = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/bindings",
        Some("alice-read"),
        &json!({ "subject": "user:bob", "action": "contents:write" }),
    )
    .await?;
    assert_eq!(denied_binding.status, StatusCode::FORBIDDEN);
    assert_eq!(
        harness.store.list_bindings_for_repo(org.id, repo.id)?.len(),
        bindings_before
    );

    let denied_visibility = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/visibility",
        Some("alice-read"),
        &json!({ "preset": "public" }),
    )
    .await?;
    assert_eq!(denied_visibility.status, StatusCode::FORBIDDEN);
    assert_eq!(
        harness
            .store
            .find_repo("acme", "widget")?
            .ok_or_else(|| anyhow!("repository disappeared"))?
            .visibility,
        "private"
    );

    let denied_create = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-read"),
        &json!({ "name": "second" }),
    )
    .await?;
    assert_eq!(denied_create.status, StatusCode::FORBIDDEN);
    assert!(harness.backend.calls().created.is_empty());

    let write_authorize = authorize(
        &harness,
        "/acme/widget",
        Some("alice-read"),
        hook::Access::Write,
    )
    .await?;
    assert_eq!(
        denied(&write_authorize)?.denial,
        hook::Denial::Forbidden as i32
    );

    let allowed_binding = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/bindings",
        Some("alice-owner"),
        &json!({ "subject": "user:bob", "action": "contents:write" }),
    )
    .await?;
    assert_eq!(allowed_binding.status, StatusCode::CREATED);
    assert_eq!(allowed_binding.json()?["origin"], "config");

    let allowed_visibility = put_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/visibility",
        Some("alice-owner"),
        &json!({ "preset": "internal" }),
    )
    .await?;
    assert_eq!(allowed_visibility.status, StatusCode::OK);
    assert_eq!(allowed_visibility.json()?["visibility"], "internal");

    Ok(())
}

#[tokio::test]
async fn api_read_endpoints_return_backend_data_and_authorize() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;

    let refs = get(&harness.router, "/api/v1/orgs/acme/repos/widget/refs", None).await?;
    assert_eq!(refs.status, StatusCode::OK);
    let refs_json = refs.json()?;
    assert_eq!(refs_json["default_branch"], "refs/heads/main");
    let names: Vec<&str> = refs_json["refs"]
        .as_array()
        .ok_or_else(|| anyhow!("refs is not an array"))?
        .iter()
        .filter_map(|reference| reference["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "refs/heads/main",
            "refs/heads/feature/login",
            "refs/tags/v1.0.0"
        ]
    );

    let commits = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/commits?ref=refs/heads/main",
        None,
    )
    .await?;
    assert_eq!(commits.status, StatusCode::OK);
    let commits_json = commits.json()?;
    let commit = &commits_json["commits"][0];
    assert_eq!(commit["id"], "c".repeat(40));
    assert_eq!(commit["summary"], "Initial commit");
    assert_eq!(commit["author"]["name"], "Alice");

    let tree = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/tree?ref=refs/heads/main",
        None,
    )
    .await?;
    assert_eq!(tree.status, StatusCode::OK);
    let tree_json = tree.json()?;
    let paths: Vec<&str> = tree_json["entries"]
        .as_array()
        .ok_or_else(|| anyhow!("entries is not an array"))?
        .iter()
        .filter_map(|entry| entry["path"].as_str())
        .collect();
    assert_eq!(paths, vec!["README.md", "index.html", "src"]);

    let blob = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/blob?ref=refs/heads/main&path=README.md",
        None,
    )
    .await?;
    assert_eq!(blob.status, StatusCode::OK);
    assert_eq!(blob.body.as_ref(), b"hello from grit\n");
    assert!(
        blob.header("content-type")
            .is_some_and(|content_type| content_type.starts_with("text/plain"))
    );

    let diff = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/diff?commit=abc",
        None,
    )
    .await?;
    assert_eq!(diff.status, StatusCode::OK);
    let diff_json = diff.json()?;
    assert_eq!(diff_json["changes"][0]["path"], "README.md");
    assert_eq!(diff_json["changes"][0]["new_object_id"], "e".repeat(40));
    assert_eq!(diff_json["truncated"], false);

    let too_large = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/blob?ref=refs/heads/main&path=too-large",
        None,
    )
    .await?;
    assert_eq!(too_large.status, StatusCode::PAYLOAD_TOO_LARGE);

    let _ = make_simple_repo(&harness.store, "secret", VisibilityPreset::Private)?;
    for uri in [
        "/api/v1/orgs/acme/repos/secret",
        "/api/v1/orgs/acme/repos/secret/refs",
        "/api/v1/orgs/acme/repos/secret/commits?ref=refs/heads/main",
        "/api/v1/orgs/acme/repos/secret/tree?ref=refs/heads/main",
        "/api/v1/orgs/acme/repos/secret/blob?ref=refs/heads/main&path=README.md",
        "/api/v1/orgs/acme/repos/secret/diff?commit=abc",
    ] {
        let response = get(&harness.router, uri, None).await?;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "uri {uri}");
        assert!(
            response
                .header("www-authenticate")
                .is_some_and(|value| value.contains("Bearer"))
        );
    }

    Ok(())
}

#[tokio::test]
async fn refs_and_revisions_filter_hidden_refs_by_binding_pattern() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "filtered", VisibilityPreset::Private)?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::ContentsRead,
        Some("refs/heads/feature/*"),
    )?;

    let refs = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/filtered/refs",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(refs.status, StatusCode::OK);
    let refs_json = refs.json()?;
    assert_eq!(refs_json["default_branch"], "");
    let visible = refs_json["refs"]
        .as_array()
        .ok_or_else(|| anyhow!("refs is not an array"))?;
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0]["name"], "refs/heads/feature/login");

    for uri in [
        "/api/v1/orgs/acme/repos/filtered/commits",
        "/api/v1/orgs/acme/repos/filtered/tree?ref=refs/heads/main",
        "/api/v1/orgs/acme/repos/filtered/blob?ref=refs/heads/main&path=README.md",
    ] {
        let response = get(&harness.router, uri, Some("alice-read")).await?;
        assert_eq!(response.status, StatusCode::FORBIDDEN, "uri {uri}");
    }

    let visible_tree = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/filtered/tree?ref=refs/heads/feature/login",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(visible_tree.status, StatusCode::OK);

    let anonymous = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/filtered/refs",
        None,
    )
    .await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    Ok(())
}

#[tokio::test]
async fn rename_delete_and_default_branch_update_repo_and_backend() -> Result<()> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    grant_org_repo_admin(&harness.store, &org, "user:alice")?;

    let created = post_json(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-owner"),
        &json!({ "name": "widget", "visibility": "public" }),
    )
    .await?;
    assert_eq!(created.status, StatusCode::CREATED);
    let created_json = created.json()?;
    let key = created_json["storage_key"]
        .as_str()
        .ok_or_else(|| anyhow!("storage_key missing"))?
        .to_string();
    let id = created_json["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("id missing"))?;
    assert!(
        harness
            .backend
            .calls()
            .created
            .iter()
            .any(|(created_key, branch)| created_key == &key && branch == "refs/heads/main"),
        "created calls did not include the new repository: {:?}",
        harness.backend.calls().created
    );

    let renamed = patch_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget",
        Some("alice-owner"),
        &json!({ "name": "gadget" }),
    )
    .await?;
    assert_eq!(renamed.status, StatusCode::OK);
    let renamed_json = renamed.json()?;
    assert_eq!(renamed_json["name"], "gadget");
    assert_eq!(renamed_json["storage_key"], key);
    assert_eq!(renamed_json["id"], id);
    assert!(harness.store.find_repo("acme", "widget")?.is_none());
    let stored = harness
        .store
        .find_repo("acme", "gadget")?
        .ok_or_else(|| anyhow!("renamed repository missing"))?;
    assert_eq!(stored.storage_key, key);
    assert_eq!(stored.id, id);

    assert_eq!(
        get(&harness.router, "/api/v1/orgs/acme/repos/widget", None)
            .await?
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&harness.router, "/api/v1/orgs/acme/repos/gadget", None)
            .await?
            .status,
        StatusCode::OK
    );

    let old_path = authorize(&harness, "/acme/widget", None, hook::Access::Read).await?;
    assert_eq!(denied(&old_path)?.denial, hook::Denial::NotFound as i32);
    let new_path = authorize(&harness, "/acme/gadget", None, hook::Access::Read).await?;
    let grant = granted(&new_path)?;
    assert_eq!(
        grant.repo.as_ref().map(|repo| repo.key.as_str()),
        Some(key.as_str())
    );
    assert_eq!(grant.actor, "anonymous");

    let patched = patch_json(
        &harness.router,
        "/api/v1/orgs/acme/repos/gadget",
        Some("alice-owner"),
        &json!({ "default_branch": "develop" }),
    )
    .await?;
    assert_eq!(patched.status, StatusCode::OK);
    assert_eq!(patched.json()?["default_branch"], "refs/heads/develop");
    assert!(
        harness
            .backend
            .calls()
            .default_branches
            .contains(&(key.clone(), "refs/heads/develop".to_string()))
    );

    let denied_delete = delete(
        &harness.router,
        "/api/v1/orgs/acme/repos/gadget",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(denied_delete.status, StatusCode::FORBIDDEN);
    assert!(harness.backend.calls().deleted.is_empty());

    let deleted = delete(
        &harness.router,
        "/api/v1/orgs/acme/repos/gadget",
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert!(deleted.body.is_empty());
    assert!(harness.backend.calls().deleted.contains(&key));
    assert!(harness.store.find_repo("acme", "gadget")?.is_none());
    assert_eq!(
        get(&harness.router, "/api/v1/orgs/acme/repos/gadget", None)
            .await?
            .status,
        StatusCode::NOT_FOUND
    );
    let after_delete = authorize(&harness, "/acme/gadget", None, hook::Access::Read).await?;
    assert_eq!(denied(&after_delete)?.denial, hook::Denial::NotFound as i32);

    Ok(())
}

#[tokio::test]
async fn bootstrap_seeds_orgs_and_bindings_idempotently() -> Result<()> {
    let harness = Harness::new()?;
    let first = BootstrapConfig {
        orgs: vec!["acme".to_string(), "beta".to_string()],
        bindings: Vec::new(),
    };
    harness.store.apply_bootstrap(&first)?;
    let orgs = harness.store.list_orgs()?;
    assert_eq!(
        orgs.iter().map(|org| org.name.as_str()).collect::<Vec<_>>(),
        vec!["acme", "beta"]
    );

    let acme = harness
        .store
        .find_org("acme")?
        .ok_or_else(|| anyhow!("acme org missing"))?;
    let widget = harness.store.create_repo(
        &acme,
        "widget",
        "repo-bootstrap-widget",
        "refs/heads/main",
        &VisibilityPreset::Private,
    )?;

    let second = BootstrapConfig {
        orgs: vec!["acme".to_string(), "beta".to_string()],
        bindings: vec![
            BootstrapBinding {
                org: "acme".to_string(),
                repo: Some("widget".to_string()),
                subject: "user:alice".to_string(),
                action: "contents:read".to_string(),
                ref_pattern: None,
            },
            BootstrapBinding {
                org: "acme".to_string(),
                repo: Some("widget".to_string()),
                subject: "user:bob".to_string(),
                action: "contents:write".to_string(),
                ref_pattern: Some("refs/heads/feature/*".to_string()),
            },
        ],
    };
    harness.store.apply_bootstrap(&second)?;
    harness.store.apply_bootstrap(&second)?;

    let bindings = harness.store.list_bindings_for_repo(acme.id, widget.id)?;
    assert_eq!(bindings.len(), 2);
    assert!(bindings.iter().all(|binding| binding.origin == "bootstrap"));
    assert!(
        bindings.iter().any(|binding| {
            binding.subject == "user:alice" && binding.action == "contents:read"
        })
    );
    assert!(bindings.iter().any(|binding| {
        binding.subject == "user:bob"
            && binding.action == "contents:write"
            && binding.ref_pattern.as_deref() == Some("refs/heads/feature/*")
    }));

    let repo_response = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(repo_response.status, StatusCode::OK);
    assert_eq!(
        repo_response.json()?["storage_key"],
        "repo-bootstrap-widget"
    );
    assert_eq!(
        get(&harness.router, "/api/v1/orgs/acme/repos/widget", None)
            .await?
            .status,
        StatusCode::UNAUTHORIZED
    );
    let repos = get(
        &harness.router,
        "/api/v1/orgs/acme/repos",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(repos.status, StatusCode::OK);
    assert_eq!(
        repos
            .json()?
            .as_array()
            .ok_or_else(|| anyhow!("repos is not an array"))?
            .len(),
        1
    );

    let missing_org = BootstrapConfig {
        orgs: Vec::new(),
        bindings: vec![BootstrapBinding {
            org: "missing".to_string(),
            repo: None,
            subject: "user:alice".to_string(),
            action: "org:read".to_string(),
            ref_pattern: None,
        }],
    };
    let missing_org_result = harness.store.apply_bootstrap(&missing_org);
    assert!(
        matches!(missing_org_result, Err(StoreError::Invalid(_))),
        "missing org should be invalid: {missing_org_result:?}"
    );

    let missing_repo = BootstrapConfig {
        orgs: vec!["acme".to_string()],
        bindings: vec![BootstrapBinding {
            org: "acme".to_string(),
            repo: Some("nope".to_string()),
            subject: "user:alice".to_string(),
            action: "contents:read".to_string(),
            ref_pattern: None,
        }],
    };
    let missing_repo_result = harness.store.apply_bootstrap(&missing_repo);
    assert!(
        matches!(missing_repo_result, Err(StoreError::Invalid(_))),
        "missing repo should be invalid: {missing_repo_result:?}"
    );

    Ok(())
}

#[tokio::test]
async fn me_reports_anonymous_or_token_claims() -> Result<()> {
    let harness = Harness::new()?;

    let anonymous = get(&harness.router, "/api/v1/me", None).await?;
    assert_eq!(anonymous.status, StatusCode::OK);
    let anonymous_json = anonymous.json()?;
    assert_eq!(anonymous_json["authenticated"], false);
    assert!(anonymous_json.get("subject").is_none());

    let alice = get(&harness.router, "/api/v1/me", Some("alice-read")).await?;
    assert_eq!(alice.status, StatusCode::OK);
    let alice_json = alice.json()?;
    assert_eq!(alice_json["authenticated"], true);
    assert_eq!(alice_json["subject"], "alice");
    assert_eq!(alice_json["issuer"], TEST_ISSUER);
    assert_eq!(alice_json["org"], "acme");
    assert_eq!(alice_json["client_id"], "grit-cli");
    assert_eq!(alice_json["jti"], "jti-alice-1");
    assert_eq!(alice_json["delegator"], Value::Null);
    assert_eq!(alice_json["expires_at"], FAR_FUTURE);
    assert!(
        alice_json["scopes"]
            .as_array()
            .ok_or_else(|| anyhow!("scopes is not an array"))?
            .iter()
            .any(|scope| scope == "repo:read")
    );

    let delegated = get(&harness.router, "/api/v1/me", Some("delegated-agent")).await?;
    assert_eq!(delegated.status, StatusCode::OK);
    let delegated_json = delegated.json()?;
    assert_eq!(delegated_json["subject"], "agent-7");
    assert_eq!(delegated_json["delegator"], "alice");

    let invalid = get(&harness.router, "/api/v1/me", Some("wrong-aud")).await?;
    assert_eq!(invalid.status, StatusCode::UNAUTHORIZED);
    assert!(
        invalid
            .header("www-authenticate")
            .is_some_and(|value| value.contains("Bearer"))
    );

    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("x:alice-read")
    );
    let basic_response = get_with_auth_header(&harness.router, "/api/v1/me", &basic).await?;
    assert_eq!(basic_response.status, StatusCode::OK);
    assert_eq!(basic_response.json()?["subject"], "alice");

    Ok(())
}

#[tokio::test]
async fn rename_org_requires_org_manage_and_moves_repository_paths() -> Result<()> {
    let harness = Harness::new()?;
    let org = harness.store.ensure_org("acme")?;
    let _repo = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    harness
        .store
        .add_binding(org.id, None, "user:alice", Action::OrgManage, None, "test")?;

    let forbidden = patch_json(
        &harness.router,
        "/api/v1/orgs/acme",
        Some("bob-write"),
        &json!({ "name": "grit" }),
    )
    .await?;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);

    let renamed = patch_json(
        &harness.router,
        "/api/v1/orgs/acme",
        Some("alice-owner"),
        &json!({ "name": "grit" }),
    )
    .await?;
    assert_eq!(renamed.status, StatusCode::OK);
    let body = renamed.json()?;
    assert_eq!(body["name"], "grit");

    let moved = get(&harness.router, "/api/v1/orgs/grit/repos/widget", None).await?;
    assert_eq!(moved.status, StatusCode::OK);
    let old = get(&harness.router, "/api/v1/orgs/acme/repos/widget", None).await?;
    assert_eq!(old.status, StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn html_repo_page_escapes_blob_content_and_respects_visibility() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    harness
        .backend
        .set_blob(b"<script>alert(\"xss\")</script>".to_vec());

    let page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.header("content-type")
            .is_some_and(|content_type| content_type.starts_with("text/html"))
    );
    let html = page.text();
    assert!(html.contains("acme/widget"));
    assert!(html.contains("README.md"));
    assert!(html.contains("Initial commit"));
    assert!(html.contains("refs/heads/main"));
    assert!(html.contains("Command line"));
    assert!(html.contains(
        "grit --server http://grit.test login --issuer https://idp.test --client-id grit-cli --audience grit --scope &#39;repo:read repo:write&#39;"
    ));
    assert!(html.contains(
        "grit --server http://grit.test login --issuer https://idp.test --client-id grit-cli --audience grit --scope &#39;repo:read&#39;"
    ));
    assert!(html.contains(
        "git config --global credential.http://grit.test.helper &#39;!grit git-credential&#39;"
    ));
    assert!(html.contains("git clone http://grit.test/acme/widget.git"));
    assert!(html.contains("grit --server http://grit.test repo show --org acme --name widget"));
    assert!(html.contains("grit --server http://grit.test refs --org acme --repo widget"));
    assert!(
        html.contains("Not signed in. <a href=\"/login?next=%2Fr%2Facme%2Fwidget\">Sign in</a>.")
    );
    assert!(html.contains("class=\"gh-header\""));
    assert!(html.contains(&format!(
        "<span class=\"gh-version\">v{}</span>",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(html.contains("<a href=\"/orgs/acme\">acme</a>"));
    assert!(html.contains("<a href=\"/r/acme/widget\">widget</a>"));
    assert!(html.contains("href=\"/login?next=%2Fr%2Facme%2Fwidget\">Sign in</a>"));
    assert!(html.contains("href=\"/ui/site.css\""));
    assert!(html.contains("class=\"repo-tabs\""));
    assert!(html.contains("class=\"readme-box\""));

    let signed_in = get(&harness.router, "/r/acme/widget", Some("alice-read")).await?;
    assert_eq!(signed_in.status, StatusCode::OK);
    let signed_html = signed_in.text();
    assert!(signed_html.contains("class=\"gh-account\""));
    assert!(signed_html.contains("href=\"/settings\""));
    assert!(signed_html.contains("href=\"/logout\">Sign out</a>"));
    assert!(signed_html.contains("Signed in as <code>alice</code>."));

    let blob_page = get(&harness.router, "/r/acme/widget?path=README.md", None).await?;
    assert_eq!(blob_page.status, StatusCode::OK);
    let blob_html = blob_page.text();
    assert!(
        blob_html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"),
        "escaped blob content missing: {blob_html}"
    );
    assert!(
        !blob_html.contains("<script>alert"),
        "raw script leaked: {blob_html}"
    );

    let too_large = get(&harness.router, "/r/acme/widget?path=too-large", None).await?;
    assert_eq!(too_large.status, StatusCode::PAYLOAD_TOO_LARGE);

    let _ = make_simple_repo(&harness.store, "secret", VisibilityPreset::Private)?;
    let homepage = get(&harness.router, "/", None).await?;
    assert_eq!(homepage.status, StatusCode::OK);
    let homepage_html = homepage.text();
    assert!(homepage_html.contains("/orgs/acme"));
    assert!(homepage_html.contains("data-org-card"));
    assert!(!homepage_html.contains("/r/acme/widget"));
    assert!(!homepage_html.contains("/r/acme/secret"));
    assert!(homepage_html.contains("class=\"profile-layout\""));
    assert!(homepage_html.contains("org-card-stats"));
    assert!(homepage_html.contains("Organizations"));
    assert!(!homepage_html.contains("Search repositories"));
    assert!(!homepage_html.contains("class=\"gh-search\""));
    assert!(!homepage_html.contains("class=\"repo-row-actions\""));
    assert!(!homepage_html.contains(">View</a>"));

    let settings = get(&harness.router, "/settings", None).await?;
    assert_eq!(settings.status, StatusCode::OK);
    let settings_html = settings.text();
    assert!(settings_html.contains("Theme preferences"));
    assert!(settings_html.contains("class=\"theme-card"));
    assert!(settings_html.contains("Light default"));
    assert!(settings_html.contains("Green on dark"));
    assert!(settings_html.contains("Purple/cyan on dark"));
    assert!(settings_html.contains("value=\"dark_green\""));
    assert!(settings_html.contains("value=\"dark_purple_cyan\""));
    assert!(settings_html.contains("id=\"theme-mode\""));
    let css = get(&harness.router, "/ui/site.css", None).await?;
    assert_eq!(css.status, StatusCode::OK);
    assert!(
        css.header("content-type")
            .is_some_and(|value| value.contains("text/css"))
    );
    let css_text = css.text();
    assert!(css_text.contains("@font-face"));
    assert!(css_text.contains("Comic Shanns Mono"));
    assert!(css_text.contains("[data-theme=\"dark_green\"]"));
    assert!(css_text.contains("[data-theme=\"dark_purple_cyan\"]"));
    assert!(!css_text.contains("cursor: help"));
    let font = get(
        &harness.router,
        "/ui/font/ComicShannsMono-Regular.ttf",
        None,
    )
    .await?;
    assert_eq!(font.status, StatusCode::OK);
    assert_eq!(font.header("content-type"), Some("font/ttf"));
    assert!(font.body.len() > 1000);
    assert_eq!(&font.body[..4], b"\x00\x01\x00\x00");
    let js = get(&harness.router, "/ui/site.js", None).await?;
    assert_eq!(js.status, StatusCode::OK);
    assert!(
        js.header("content-type")
            .is_some_and(|value| value.contains("javascript"))
    );

    let private_page = get(&harness.router, "/r/acme/secret", None).await?;
    assert_eq!(private_page.status, StatusCode::NOT_FOUND);
    let private_html = private_page.text();
    assert!(private_html.contains("class=\"not-found-page\""));
    assert!(private_html.contains(">404<"));
    assert!(private_html.contains("寻隐者不遇"));
    assert!(!private_html.contains("Access denied"));
    assert!(!private_html.contains("Could not find the action"));

    let invalid = get(&harness.router, "/r/acme/widget", Some("bogus")).await?;
    assert_eq!(invalid.status, StatusCode::UNAUTHORIZED);

    assert_eq!(
        get(&harness.router, "/r/acme/missing", None).await?.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&harness.router, "/r/missing/widget", None)
            .await?
            .status,
        StatusCode::NOT_FOUND
    );

    Ok(())
}

#[tokio::test]
async fn html_repo_page_renders_readme_markdown() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    harness.backend.set_blob(
        br#"# Title

A paragraph with *emphasis* and **strong** text and `inline()` code.

- first item
- second item

```rust
fn main() {}
```

> quoted text

[link](https://example.com/docs)

| Name | Value |
| ---- | ----: |
| one  |     1 |

~~old~~ and [x] done

- [x] task
"#
        .to_vec(),
    );

    let page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("<section id=\"readme\" class=\"readme-box\">"));
    assert!(html.contains("data-doc-tab=\"readme\""));
    assert!(html.contains(">README</button>"));
    assert!(html.contains("class=\"markdown-body\" role=\"tabpanel\""));
    assert!(html.contains("id=\"user-content-title\""));
    assert!(html.contains(
        "<a class=\"heading-anchor\" href=\"#user-content-title\" aria-label=\"Link to this heading\">#</a>Title</h1>"
    ));
    assert!(html.contains("<table>"));
    assert!(html.contains("<th>Name</th>"));
    assert!(html.contains("<td>one</td>"));
    assert!(html.contains("<del>old</del>"));
    assert!(html.contains("type=\"checkbox\""));
    assert!(html.contains("disabled=\"\""));
    assert!(html.contains("<em>emphasis</em>"));
    assert!(html.contains("<strong>strong</strong>"));
    assert!(html.contains("<code>inline()</code>"));
    assert!(html.contains("<ul>"));
    assert!(html.contains("<li>first item</li>"));
    assert!(html.contains("<li>second item</li>"));
    assert!(html.contains("<pre><code class=\"language-rust\">fn main() {}\n</code></pre>"));
    assert!(html.contains("<blockquote>"));
    assert!(html.contains("quoted text"));
    assert!(html.contains("<a href=\"https://example.com/docs\">link</a>"));

    Ok(())
}

#[tokio::test]
async fn html_repo_page_renders_markdown_blobs_with_source_and_raw_views() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    harness.backend.set_blob(
        br#"# Grit CI

Runs `workflows` with <script>alert("xss")</script>.
"#
        .to_vec(),
    );

    let page = get(
        &harness.router,
        "/r/acme/widget?ref=refs/heads/main&path=docs/cl.md",
        None,
    )
    .await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("<div class=\"markdown-body\" data-blob-panel=\"markdown\">"));
    assert!(html.contains("id=\"user-content-grit-ci\""));
    assert!(html.contains("<p>Runs <code>workflows</code> with"));
    assert!(
        html.contains(
            "<div class=\"blob-source\" data-blob-panel=\"source\" hidden><pre># Grit CI"
        )
    );
    assert!(html.contains(
        "class=\"btn btn-sm active\" data-blob-view=\"markdown\" aria-pressed=\"true\">Markdown</button>"
    ));
    assert!(html.contains(
        "class=\"btn btn-sm\" data-blob-view=\"source\" aria-pressed=\"false\">Source</button>"
    ));
    assert!(html.contains("path=docs/cl.md"));
    assert!(html.contains(">Raw</a>"));
    assert!(html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));
    assert!(!html.contains("<script>alert"));

    let non_markdown = get(
        &harness.router,
        "/r/acme/widget?ref=refs/heads/main&path=scripts/deploy.sh",
        None,
    )
    .await?;
    assert_eq!(non_markdown.status, StatusCode::OK);
    let non_markdown_html = non_markdown.text();
    assert!(!non_markdown_html.contains("data-blob-view"));
    assert!(non_markdown_html.contains("<pre># Grit CI"));

    Ok(())
}

#[tokio::test]
async fn html_repo_page_renders_mermaid_fences_and_serves_mermaid_js() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    harness.backend.set_blob(
        br#"# Diagram

```mermaid
flowchart LR
  client --> grit
```
"#
        .to_vec(),
    );

    let page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("<pre><code class=\"language-mermaid\">"));
    assert!(html.contains("client --&gt; grit"));
    assert!(html.contains("/ui/site.js"));

    let script = get(&harness.router, "/ui/mermaid.min.js", None).await?;
    assert_eq!(script.status, StatusCode::OK);
    assert!(
        script
            .header("content-type")
            .is_some_and(|value| value.contains("javascript"))
    );
    assert!(script.body.len() > 1_000_000);

    Ok(())
}

#[tokio::test]
async fn html_repo_page_sorts_dirs_before_files_alphabetically() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let entry = |path: &str, kind: &str| grit::enroute::TreeEntryView {
        path: path.to_string(),
        kind: kind.to_string(),
        object_id: "1".repeat(40),
        file_mode: "regular".to_string(),
        size: 10,
    };
    harness.backend.set_tree_entries(vec![
        entry("README.md", "blob"),
        entry("zeta", "tree"),
        entry("zeta/one.txt", "blob"),
        entry("zeta/two.txt", "blob"),
        entry("Cargo.toml", "blob"),
        entry("alpha", "tree"),
        entry("alpha/one.txt", "blob"),
        entry("alpha/two.txt", "blob"),
        entry("b.txt", "blob"),
    ]);

    let root = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(root.status, StatusCode::OK);
    let root_html = root.text();

    let order = [
        "data-name=\"alpha\"",
        "data-name=\"zeta\"",
        "data-name=\"b.txt\"",
        "data-name=\"Cargo.toml\"",
        "data-name=\"README.md\"",
    ];
    let positions = order
        .iter()
        .map(|needle| {
            root_html
                .find(needle)
                .unwrap_or_else(|| panic!("missing {needle} in {root_html}"))
        })
        .collect::<Vec<_>>();
    assert!(
        positions.windows(2).all(|window| window[0] < window[1]),
        "unexpected file order: {positions:?}"
    );

    Ok(())
}

#[tokio::test]
async fn html_repo_page_lists_subdirectories_and_navigates_to_blobs() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let entry = |path: &str, kind: &str| grit::enroute::TreeEntryView {
        path: path.to_string(),
        kind: kind.to_string(),
        object_id: "1".repeat(40),
        file_mode: "regular".to_string(),
        size: 10,
    };
    harness.backend.set_tree_entries(vec![
        entry("README.md", "blob"),
        entry("scripts", "tree"),
        entry("scripts/deploy.sh", "blob"),
        entry("scripts/test.sh", "blob"),
    ]);

    let root = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(root.status, StatusCode::OK);
    let root_html = root.text();
    assert!(root_html.contains("href=\"/r/acme/widget?ref=refs/heads/main&amp;path=scripts\""));
    assert!(root_html.contains(">scripts/</a>"));
    assert!(!root_html.contains("scripts/deploy.sh"));
    assert!(!root_html.contains("scripts/test.sh"));

    let directory = get(
        &harness.router,
        "/r/acme/widget?ref=refs/heads/main&path=scripts",
        None,
    )
    .await?;
    assert_eq!(directory.status, StatusCode::OK);
    let directory_html = directory.text();
    assert!(directory_html.contains("class=\"breadcrumb\""));
    assert!(directory_html.contains("class=\"file-row\""));
    assert!(directory_html.contains("id=\"clone-repository\""));
    assert!(directory_html.contains("<h2>Clone this repository</h2>"));
    assert!(directory_html.contains("data-select-all"));
    assert!(!directory_html.contains("Go to file"));
    assert!(
        directory_html
            .contains("href=\"/r/acme/widget?ref=refs/heads/main&amp;path=scripts/deploy.sh\"")
    );
    assert!(directory_html.contains(">deploy.sh</a>"));
    assert!(directory_html.contains("parent directory"));
    assert!(!directory_html.contains("This directory is empty"));

    let blob = get(
        &harness.router,
        "/r/acme/widget?ref=refs/heads/main&path=scripts/deploy.sh",
        None,
    )
    .await?;
    assert_eq!(blob.status, StatusCode::OK);
    let blob_html = blob.text();
    assert!(blob_html.contains("<pre>hello from grit"));
    assert!(blob_html.contains("<strong>deploy.sh</strong>"));
    assert!(blob_html.contains("parent directory"));

    let invalid = get(&harness.router, "/r/acme/widget?path=../etc", None).await?;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn html_commits_page_is_separate_and_pageable_and_uses_grit_logo() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let author = grit::enroute::IdentityView {
        name: "Alice".to_string(),
        email: "alice@example.test".to_string(),
        timestamp: Some(1_700_000_000),
        utc_offset_seconds: 0,
    };
    let commits = (0..45)
        .map(|index| grit::enroute::CommitView {
            id: format!("{:040x}", index + 1),
            parent_ids: Vec::new(),
            tree_id: "d".repeat(40),
            author: author.clone(),
            committer: author.clone(),
            summary: format!("Commit {index}"),
            body: format!("Commit {index}"),
        })
        .collect::<Vec<_>>();
    harness.backend.set_commits(commits);

    let repo_page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(repo_page.status, StatusCode::OK);
    let repo_html = repo_page.text();
    assert!(repo_html.contains("/r/acme/widget/commits?ref=refs/heads/main"));
    assert!(!repo_html.contains("Recent commits"));
    assert!(!repo_html.contains("class=\"commit-list\""));
    assert!(!repo_html.contains("class=\"commit-count\""));
    assert!(repo_html.contains("href=\"/r/acme/widget/branches\""));
    assert!(repo_html.contains("href=\"/r/acme/widget/tags\""));
    assert!(repo_html.contains("Commits <span class=\"counter\">45</span>"));
    assert!(repo_html.contains("Branches <span class=\"counter\">2</span>"));
    assert!(repo_html.contains("Tags <span class=\"counter\">1</span>"));
    assert!(repo_html.contains("id=\"clone-repository\""));
    assert!(repo_html.contains("<h2>Clone this repository</h2>"));
    assert!(repo_html.contains("data-select-all"));
    assert!(repo_html.contains("aria-label=\"Clone URL\""));
    assert!(repo_html.contains("<div class=\"dropdown-menu\"><h3>Switch ref</h3>"));
    let default_tabs = [
        "> Code</a>",
        "Commits <span class=\"counter\">45</span>",
        "Branches <span class=\"counter\">2</span>",
        "Tags <span class=\"counter\">1</span>",
        "> Actions <span class=\"counter\">0</span>",
        "> Releases <span class=\"counter\">0</span>",
        "> Settings</a>",
    ];
    let tab_positions = default_tabs
        .iter()
        .map(|tab| {
            repo_html
                .find(tab)
                .unwrap_or_else(|| panic!("missing tab {tab}"))
        })
        .collect::<Vec<_>>();
    assert!(
        tab_positions.windows(2).all(|pair| pair[0] < pair[1]),
        "default repo tab order incorrect"
    );
    assert!(!repo_html.contains("aria-label=\"Repository refs\""));
    assert!(!repo_html.contains("Go to file"));
    assert!(!repo_html.contains("Branches and tags"));
    assert!(!repo_html.contains("1 1 Branches"));
    assert!(!repo_html.contains("0 0 Tags"));
    assert!(repo_html.contains("class=\"gh-logo-img\""));
    assert!(repo_html.contains("/ui/logo/32.png"));
    assert!(repo_html.contains("rel=\"icon\""));

    let branches = get(&harness.router, "/r/acme/widget/branches", None).await?;
    assert_eq!(branches.status, StatusCode::OK);
    let branches_html = branches.text();
    assert!(branches_html.contains("Branches"));
    assert!(branches_html.contains("data-name=\"main\""));
    assert!(branches_html.contains("data-name=\"feature/login\""));
    assert!(!branches_html.contains("data-name=\"v1.0.0\""));
    let tags = get(&harness.router, "/r/acme/widget/tags", None).await?;
    assert_eq!(tags.status, StatusCode::OK);
    let tags_html = tags.text();
    assert!(tags_html.contains("1 Tag"));
    assert!(tags_html.contains("data-name=\"v1.0.0\""));
    assert!(!tags_html.contains("data-name=\"feature/login\""));

    let page_one = get(
        &harness.router,
        "/r/acme/widget/commits?ref=refs/heads/main",
        None,
    )
    .await?;
    assert_eq!(page_one.status, StatusCode::OK);
    let page_one_html = page_one.text();
    assert!(page_one_html.contains("Commits on <code>main</code>"));
    assert!(page_one_html.contains("Commit 0"));
    assert!(page_one_html.contains("Commit 19"));
    assert!(!page_one_html.contains("Commit 20"));
    assert!(page_one_html.contains("page=2"));
    assert!(page_one_html.contains("class=\"repo-tab active\" href=\"/r/acme/widget/commits"));
    assert!(page_one_html.contains("class=\"commit-page-link\" href=\"/r/acme/widget/commit/"));
    assert!(page_one_html.contains("disabled"));
    assert!(!page_one_html.contains("Go to file"));

    let page_two = get(
        &harness.router,
        "/r/acme/widget/commits?ref=refs/heads/main&page=2",
        None,
    )
    .await?;
    assert_eq!(page_two.status, StatusCode::OK);
    let page_two_html = page_two.text();
    assert!(page_two_html.contains("Commit 20"));
    assert!(page_two_html.contains("Previous"));
    assert!(page_two_html.contains("page=3"));
    assert!(!page_two_html.contains("Commit 0<"));

    let page_three = get(
        &harness.router,
        "/r/acme/widget/commits?ref=refs/heads/main&page=3",
        None,
    )
    .await?;
    assert_eq!(page_three.status, StatusCode::OK);
    let page_three_html = page_three.text();
    assert!(page_three_html.contains("Commit 44"));
    assert!(page_three_html.contains("Previous"));

    let logo = get(&harness.router, "/ui/logo/32.png", None).await?;
    assert_eq!(logo.status, StatusCode::OK);
    assert_eq!(logo.header("content-type"), Some("image/png"));
    assert_eq!(&logo.body[..4], b"\x89PNG");
    let missing_logo = get(&harness.router, "/ui/logo/999.png", None).await?;
    assert_eq!(missing_logo.status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn html_repo_page_renders_plaintext_readme_license_and_contributing_fallbacks() -> Result<()>
{
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let entry = |path: &str| grit::enroute::TreeEntryView {
        path: path.to_string(),
        kind: "blob".to_string(),
        object_id: "1".repeat(40),
        file_mode: "regular".to_string(),
        size: 10,
    };
    harness.backend.set_tree_entries(vec![
        entry("README.txt"),
        entry("LICENSE"),
        entry("CONTRIBUTING.rst"),
    ]);

    let page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    for tab in ["readme", "license", "contributing"] {
        assert!(
            html.contains(&format!("data-doc-tab=\"{tab}\"")),
            "missing {tab} tab"
        );
        assert!(html.contains(&format!("id=\"doc-panel-{tab}\"")));
    }
    assert!(html.contains(">README</button>"));
    assert!(html.contains(">LICENSE</button>"));
    assert!(html.contains(">CONTRIBUTING</button>"));
    assert_eq!(html.matches("class=\"plaintext-body\"").count(), 3);
    assert!(html.contains("<pre class=\"readme-plaintext\">hello from grit\n</pre>"));
    assert!(!html.contains("class=\"markdown-body\""));
    assert!(html.contains("path=README.txt"));
    assert!(html.contains("path=LICENSE"));
    assert!(html.contains("path=CONTRIBUTING.rst"));
    assert!(html.contains("id=\"doc-raw\""));
    Ok(())
}

#[tokio::test]
async fn html_repo_page_lists_multiple_license_variants_as_tabs() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let entry = |path: &str| grit::enroute::TreeEntryView {
        path: path.to_string(),
        kind: "blob".to_string(),
        object_id: "1".repeat(40),
        file_mode: "regular".to_string(),
        size: 10,
    };
    harness.backend.set_tree_entries(vec![
        entry("README.md"),
        entry("LICENSE-APACHE"),
        entry("LICENSE-MIT.md"),
    ]);

    let page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains(">LICENSE-APACHE</button>"));
    assert!(html.contains(">LICENSE-MIT</button>"));
    assert_eq!(html.matches("class=\"plaintext-body\"").count(), 2);
    assert!(html.contains("path=LICENSE-APACHE"));
    assert!(html.contains("path=LICENSE-MIT.md"));
    assert!(html.contains("data-doc-tab=\"license\""));
    assert!(html.contains("data-doc-tab=\"license-2\""));
    Ok(())
}

#[tokio::test]
async fn html_repo_page_prefers_markdown_primary_docs() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let entry = |path: &str| grit::enroute::TreeEntryView {
        path: path.to_string(),
        kind: "blob".to_string(),
        object_id: "1".repeat(40),
        file_mode: "regular".to_string(),
        size: 10,
    };
    harness.backend.set_tree_entries(vec![
        entry("README.md"),
        entry("README.txt"),
        entry("LICENSE.md"),
        entry("LICENSE"),
        entry("CONTRIBUTING.md"),
    ]);

    let page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert_eq!(html.matches("class=\"markdown-body\"").count(), 3);
    assert_eq!(html.matches("class=\"plaintext-body\"").count(), 0);
    assert!(html.contains("path=README.md"));
    assert!(html.contains("path=LICENSE.md"));
    assert!(html.contains("path=CONTRIBUTING.md"));
    assert!(html.contains("<p>hello from grit</p>"));
    Ok(())
}

#[tokio::test]
async fn html_repo_page_collapses_single_child_directory_chains() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let entry = |path: &str, kind: &str| grit::enroute::TreeEntryView {
        path: path.to_string(),
        kind: kind.to_string(),
        object_id: "1".repeat(40),
        file_mode: "regular".to_string(),
        size: 10,
    };
    harness.backend.set_tree_entries(vec![
        entry("README.md", "blob"),
        entry("nix", "tree"),
        entry("nix/modules", "tree"),
        entry("nix/modules/default.nix", "blob"),
        entry("multi", "tree"),
        entry("multi/a.txt", "blob"),
        entry("multi/b.txt", "blob"),
    ]);

    let root = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(root.status, StatusCode::OK);
    let root_html = root.text();
    assert!(
        root_html.contains(
            "href=\"/r/acme/widget?ref=refs/heads/main&amp;path=nix/modules/default.nix\""
        ),
        "single-child directory chain should link straight to the file: {root_html}"
    );
    assert!(root_html.contains(">nix/modules/default.nix</a>"));
    assert!(!root_html.contains(">nix/</a>"));
    assert!(!root_html.contains(">nix/modules/</a>"));
    assert!(root_html.contains(">multi/</a>"));
    assert!(!root_html.contains("multi/a.txt"));

    let directory = get(
        &harness.router,
        "/r/acme/widget?ref=refs/heads/main&path=nix/modules",
        None,
    )
    .await?;
    assert_eq!(directory.status, StatusCode::OK);
    assert!(directory.text().contains("data-name=\"default.nix\""));
    Ok(())
}

#[tokio::test]
async fn html_commit_page_shows_message_and_diff() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let commit_id = "c".repeat(40);
    let page = get(
        &harness.router,
        &format!("/r/acme/widget/commit/{commit_id}"),
        None,
    )
    .await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let html = page.text();
    assert!(html.contains("Initial commit"));
    assert!(html.contains("Body text"));
    assert!(html.contains("README.md"));
    assert!(html.contains("class=\"diff-line diff-addition\""));
    assert!(html.contains("hello from grit"));
    assert!(html.contains("1 changed file"));
    assert!(html.contains("<span class=\"diff-num\">1</span>"));
    Ok(())
}

#[tokio::test]
async fn html_landing_lists_organization_cards_with_stats() -> Result<()> {
    let harness = Harness::new()?;
    let acme = harness.store.ensure_org("acme")?;
    let beta = harness.store.ensure_org("beta")?;
    harness.store.set_org_description(acme.id, "Alpha forge")?;
    harness.store.set_org_description(beta.id, "Beta tools")?;
    let widget = harness.store.create_repo(
        &acme,
        "widget",
        "repo-acme-widget",
        "refs/heads/main",
        &VisibilityPreset::Public,
    )?;
    let _public = harness.store.create_repo(
        &acme,
        "gadget",
        "repo-acme-gadget",
        "refs/heads/main",
        &VisibilityPreset::Public,
    )?;
    let _private = harness.store.create_repo(
        &acme,
        "secret",
        "repo-acme-secret",
        "refs/heads/main",
        &VisibilityPreset::Private,
    )?;
    let _tool = harness.store.create_repo(
        &beta,
        "tool",
        "repo-beta-tool",
        "refs/heads/main",
        &VisibilityPreset::Public,
    )?;
    harness
        .store
        .set_repo_description(widget.id, "Acme widget")?;
    harness.store.replace_repo_activity(
        widget.id,
        &[
            ("a1".to_string(), 1_700_000_000, "Alice".to_string()),
            ("a2".to_string(), 1_700_000_100, "Bob".to_string()),
        ],
        None,
        1_700_000_000,
    )?;
    harness.store.replace_repo_activity(
        _public.id,
        &[
            ("b1".to_string(), 1_700_000_200, "Bob".to_string()),
            ("b2".to_string(), 1_700_000_300, "Carol".to_string()),
        ],
        None,
        1_700_000_000,
    )?;
    harness.store.replace_repo_activity(
        _private.id,
        &[("c1".to_string(), 1_700_000_400, "Dave".to_string())],
        None,
        1_700_000_000,
    )?;

    let page = get(&harness.router, "/", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("class=\"org-grid\""));
    assert!(html.contains("data-org-card data-name=\"acme\""));
    assert!(html.contains("data-org-card data-name=\"beta\""));
    assert!(html.contains("<a href=\"/orgs/acme\">acme</a>"));
    assert!(html.contains("<a href=\"/orgs/beta\">beta</a>"));
    assert!(html.contains("Alpha forge"));
    assert!(html.contains("Repositories</dt><dd>2</dd>"));
    assert!(html.contains("Contributors</dt><dd>3</dd>"));
    assert!(html.contains("Repositories</dt><dd>1</dd>"));
    assert!(html.contains("Contributors</dt><dd>0</dd>"));
    assert!(!html.contains("Public</dt>"));
    assert!(!html.contains("Releases</dt>"));
    assert!(!html.contains("secret"));
    assert!(!html.contains("/r/acme/widget"));

    let filtered = get(&harness.router, "/?q=beta", None).await?;
    assert_eq!(filtered.status, StatusCode::OK);
    let filtered_html = filtered.text();
    assert!(!filtered_html.contains("data-org-card data-name=\"acme\""));
    assert!(filtered_html.contains("data-org-card data-name=\"beta\""));

    Ok(())
}

#[tokio::test]
async fn html_org_overview_lists_readable_repositories() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;

    let page = get(&harness.router, "/orgs/acme", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("<h1 class=\"profile-name\">acme</h1>"));
    assert!(html.contains("class=\"profile-layout\""));
    assert!(html.contains("href=\"/r/acme/widget\""));
    assert!(html.contains("data-repo-row"));
    assert!(html.contains(">widget</a>"));
    assert!(!html.contains("/r/acme/_config/settings"));

    let missing = get(&harness.router, "/orgs/missing", None).await?;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert!(missing.text().contains("class=\"not-found-page\""));
    Ok(())
}

#[tokio::test]
async fn html_org_overview_has_compact_view_and_queued_languages() -> Result<()> {
    let harness = Harness::new()?;
    let (_org, widget) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let (_org, gadget) = make_simple_repo(&harness.store, "gadget", VisibilityPreset::Public)?;
    let widget_commit = "a".repeat(40);
    let gadget_commit = "b".repeat(40);
    let mut widget_files = BTreeMap::new();
    widget_files.insert(
        "src/main.rs".to_string(),
        b"fn main() {\n    println!(\"hi\");\n}\n".to_vec(),
    );
    widget_files.insert("tool.py".to_string(), b"print(1)\n".to_vec());
    harness.backend.set_repo_commits(
        &widget.storage_key,
        vec![StoredCommit {
            id: widget_commit.clone(),
            parent: None,
            message: "Initial widget".to_string(),
            author: grit::enroute::CommitIdentity {
                name: "Alice".to_string(),
                email: "alice@example.test".to_string(),
            },
            files: widget_files,
            modes: BTreeMap::new(),
        }],
    );
    let mut gadget_files = BTreeMap::new();
    gadget_files.insert("tool.py".to_string(), b"print(1)\nprint(2)\n".to_vec());
    harness.backend.set_repo_commits(
        &gadget.storage_key,
        vec![StoredCommit {
            id: gadget_commit.clone(),
            parent: None,
            message: "Initial gadget".to_string(),
            author: grit::enroute::CommitIdentity {
                name: "Alice".to_string(),
                email: "alice@example.test".to_string(),
            },
            files: gadget_files,
            modes: BTreeMap::new(),
        }],
    );

    let initial = get(&harness.router, "/orgs/acme", None).await?;
    assert_eq!(initial.status, StatusCode::OK);
    let initial_html = initial.text();
    assert!(initial_html.contains("class=\"profile-repo-row\""));
    assert!(initial_html.contains("view=compact"));
    assert!(initial_html.contains("Calculating…"));

    let widget_languages = wait_for_repo_languages(&harness, widget.id, &widget_commit).await?;
    assert_eq!(widget_languages[0].name, "Rust");
    let gadget_languages = wait_for_repo_languages(&harness, gadget.id, &gadget_commit).await?;
    assert_eq!(gadget_languages[0].name, "Python");

    let list = get(&harness.router, "/orgs/acme", None).await?;
    assert_eq!(list.status, StatusCode::OK);
    let list_html = list.text();
    assert!(list_html.contains("class=\"profile-repo-row\""));
    assert!(list_html.contains("repo-language-name\">Rust</span>"));
    assert!(list_html.contains("repo-language-name\">Python</span>"));
    assert!(!list_html.contains("100.0%"));

    let compact = get(&harness.router, "/orgs/acme?view=compact", None).await?;
    assert_eq!(compact.status, StatusCode::OK);
    let compact_html = compact.text();
    assert!(compact_html.contains("class=\"repo-compact-row\""));
    assert!(!compact_html.contains("profile-repo-row"));
    assert!(compact_html.contains("class=\"repo-compact-desc\""));
    assert!(compact_html.contains("repo-language-name\">Rust</span>"));
    assert!(compact_html.contains("repo-language-name\">Python</span>"));
    assert!(compact_html.contains("/orgs/acme?view=compact"));

    let filtered = get(&harness.router, "/orgs/acme?view=compact&q=wid", None).await?;
    assert_eq!(filtered.status, StatusCode::OK);
    let filtered_html = filtered.text();
    assert!(filtered_html.contains("repo-compact-name\" href=\"/r/acme/widget\">widget</a>"));
    assert!(!filtered_html.contains("repo-compact-name\" href=\"/r/acme/gadget\">gadget</a>"));
    assert!(filtered_html.contains("show_hidden=true&amp;q=wid&amp;view=compact"));

    Ok(())
}

#[tokio::test]
async fn html_renders_cached_oidc_avatar_and_serves_it() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let mut alice = identity("alice", &["repo:read"]);
    alice.name = Some("Ada Lovelace".to_string());
    alice.preferred_username = Some("ada".to_string());
    alice.avatar_key = Some("ada-avatar".to_string());
    harness.verifier.insert("ada-reader", alice);
    harness.store.upsert_profile(
        "https://id.example",
        "ada-subject",
        &grit::store::ProfileRecord {
            display_name: Some("Ada Lovelace".to_string()),
            email: Some("ada@example.com".to_string()),
            preferred_username: Some("ada".to_string()),
            picture_url: Some("https://id.example/avatar.png".to_string()),
            avatar_bytes: Some(b"\x89PNG\r\n\x1a\navatar".to_vec()),
            avatar_content_type: Some("image/png".to_string()),
            avatar_key: Some("ada-avatar".to_string()),
            fetched_at: 1,
        },
    )?;

    let landing = get(&harness.router, "/", Some("ada-reader")).await?;
    assert_eq!(landing.status, StatusCode::OK);
    let html = landing.text();
    assert!(html.contains("<h1 class=\"profile-name\">Ada Lovelace</h1>"));
    assert!(html.contains("<div class=\"profile-handle\">ada</div>"));
    assert!(
        html.contains(
            "class=\"gh-avatar gh-avatar-img gh-avatar-xl\" src=\"/ui/avatar/ada-avatar\""
        )
    );
    assert!(
        html.contains(
            "class=\"gh-avatar gh-avatar-img gh-avatar-sm\" src=\"/ui/avatar/ada-avatar\""
        )
    );

    let avatar = get(&harness.router, "/ui/avatar/ada-avatar", None).await?;
    assert_eq!(avatar.status, StatusCode::OK);
    assert_eq!(avatar.header("content-type"), Some("image/png"));
    assert_eq!(avatar.body.as_ref(), b"\x89PNG\r\n\x1a\navatar");
    let missing = get(&harness.router, "/ui/avatar/missing", None).await?;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let me = get(&harness.router, "/api/v1/me", Some("ada-reader")).await?;
    assert_eq!(me.status, StatusCode::OK);
    let me_json = me.json()?;
    assert_eq!(me_json["name"], "Ada Lovelace");
    assert_eq!(me_json["preferred_username"], "ada");
    Ok(())
}

#[tokio::test]
async fn html_repo_page_omits_missing_readme() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    harness.backend.set_blob_missing(true);

    let page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("acme/widget"));
    assert!(!html.contains("<h2>README.md</h2>"));
    assert!(!html.contains("id=\"readme\""));

    Ok(())
}

#[tokio::test]
async fn html_repo_page_neutralizes_readme_html_and_unsafe_links() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    harness.backend.set_blob(
        br#"# Readme

<script>alert(1)</script>

Inline <img src=x onerror=alert(1)> HTML.

[x](javascript:alert(1))

[uppercase](JaVaScRiPt:alert(2))

[data](data:text/html,<script>alert(3)</script>)

[ok](https://example.com/)
"#
        .to_vec(),
    );

    let page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(!html.contains("<script>alert"));
    assert!(!html.contains("<img src=x"));
    assert!(!html.contains("href=\"javascript:"));
    assert!(!html.contains("href=\"JaVaScRiPt:"));
    assert!(!html.contains("href=\"data:"));
    assert!(!html.to_ascii_lowercase().contains("javascript:"));
    assert!(html.contains("<a href=\"https://example.com/\">ok</a>"));

    Ok(())
}

async fn wait_for_repo_languages(
    harness: &Harness,
    repo_id: i64,
    commit_id: &str,
) -> Result<Vec<grit::model::LanguageStat>> {
    for _ in 0..200 {
        if let Some((cached_commit, languages)) = harness.store.latest_repo_languages(repo_id)?
            && cached_commit == commit_id
        {
            return Ok(languages);
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    Err(anyhow!(
        "timed out waiting for language scan of commit {commit_id}"
    ))
}

async fn wait_for_repo_activity<F>(
    harness: &Harness,
    repo_id: i64,
    check: F,
) -> Result<std::collections::HashSet<String>>
where
    F: Fn(&std::collections::HashSet<String>) -> bool,
{
    for _ in 0..400 {
        let ids = harness.store.repo_commit_ids(repo_id)?;
        if check(&ids) {
            return Ok(ids);
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    Err(anyhow!("timed out waiting for repository activity"))
}

fn stored_commit(id: &str) -> StoredCommit {
    StoredCommit {
        id: id.to_string(),
        parent: None,
        message: "Commit".to_string(),
        author: grit::enroute::CommitIdentity {
            name: "Alice".to_string(),
            email: "alice@example.test".to_string(),
        },
        files: BTreeMap::new(),
        modes: BTreeMap::new(),
    }
}

fn branch_command(old: Option<&str>, new: Option<&str>, force: bool) -> hook::RefCommand {
    hook::RefCommand {
        refname: "refs/heads/main".to_string(),
        old_object_id: old.map(|hex| ObjectId {
            hex: hex.to_string(),
        }),
        new_object_id: new.map(|hex| ObjectId {
            hex: hex.to_string(),
        }),
        force,
    }
}

#[tokio::test]
async fn repository_activity_backfills_and_renders_graphs() -> Result<()> {
    let harness = Harness::new()?;
    let (_org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let commit = "a".repeat(40);
    harness
        .backend
        .set_repo_commits(&repo.storage_key, vec![stored_commit(&commit)]);

    let _ = get(&harness.router, "/r/acme/widget", None).await?;
    let ids = wait_for_repo_activity(&harness, repo.id, |ids| ids.contains(&commit)).await?;
    assert!(ids.contains(&commit));

    let repo_page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(repo_page.status, StatusCode::OK);
    let repo_html = repo_page.text();
    assert!(repo_html.contains("class=\"activity-svg"));
    assert!(repo_html.contains("<h2>Activity</h2>"));

    let _ = get(&harness.router, "/orgs/acme", None).await?;
    let org_page = get(&harness.router, "/orgs/acme", None).await?;
    assert_eq!(org_page.status, StatusCode::OK);
    let org_html = org_page.text();
    assert!(org_html.contains("class=\"activity-panel\""));
    assert!(org_html.contains("class=\"activity-svg activity-sparkline\""));
    assert!(org_html.contains("class=\"activity-timespan\""));
    assert!(org_html.contains("class=\"activity-timespan-stick\""));
    assert!(org_html.contains("activity-axis"));
    assert!(org_html.contains("data-activity-points="));
    assert!(org_html.contains("class=\"activity-tabs\""));
    assert!(org_html.contains("data-activity-tab=\"graph\""));
    assert!(org_html.contains("data-activity-tab=\"heatmap\""));
    assert!(org_html.contains("class=\"activity-heatmap\""));
    assert!(org_html.contains("data-activity-date="));
    assert!(org_html.contains("data-activity-repos="));
    assert!(org_html.contains("&quot;name&quot;:&quot;widget&quot;"));
    Ok(())
}

#[tokio::test]
async fn html_org_overview_shows_visibility_pills_and_lowercase_hidden() -> Result<()> {
    let harness = Harness::new()?;
    let _ = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let _ = make_simple_repo(&harness.store, "_hidden", VisibilityPreset::Public)?;

    let page = get(&harness.router, "/orgs/acme?show_hidden=true", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(
        html.contains("<a href=\"/r/acme/widget\">widget</a><span class=\"badge\">public</span>")
    );
    assert!(html.contains(
        "<a href=\"/r/acme/_hidden\">_hidden</a><span class=\"badge\">public</span><span class=\"badge badge-warning\">hidden</span>"
    ));
    assert!(!html.contains("class=\"dot\""));
    assert!(!html.contains(">Hidden<"));

    let compact = get(
        &harness.router,
        "/orgs/acme?show_hidden=true&view=compact",
        None,
    )
    .await?;
    assert_eq!(compact.status, StatusCode::OK);
    let compact_html = compact.text();
    assert!(compact_html.contains(
        "<a class=\"repo-compact-name\" href=\"/r/acme/widget\">widget</a><span class=\"badge\">public</span>"
    ));
    assert!(compact_html.contains("class=\"badge badge-warning\">hidden</span>"));
    assert!(!compact_html.contains("class=\"dot\""));
    assert!(!compact_html.contains(">Hidden<"));
    Ok(())
}

#[tokio::test]
async fn force_pushed_activity_is_discarded_unless_root_setting_retains_it() -> Result<()> {
    let harness = Harness::new()?;
    let (_org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let commit_a = "a".repeat(40);
    let commit_b = "b".repeat(40);
    let commit_c = "c".repeat(40);
    harness
        .backend
        .set_repo_commits(&repo.storage_key, vec![stored_commit(&commit_a)]);
    post_receive(
        &harness,
        &repo.storage_key,
        Vec::new(),
        vec![branch_command(None, Some(&commit_a), false)],
    )
    .await?;
    wait_for_repo_activity(&harness, repo.id, |ids| ids.contains(&commit_a)).await?;

    // Default root setting is false: a force push drops commits that are no
    // longer reachable from any branch.
    harness
        .backend
        .set_repo_commits(&repo.storage_key, vec![stored_commit(&commit_b)]);
    post_receive(
        &harness,
        &repo.storage_key,
        Vec::new(),
        vec![branch_command(Some(&commit_a), Some(&commit_b), true)],
    )
    .await?;
    let ids = wait_for_repo_activity(&harness, repo.id, |ids| {
        ids.contains(&commit_b) && !ids.contains(&commit_a)
    })
    .await?;
    assert!(!ids.contains(&commit_a));

    // Opting in retains previously counted commits while adding the new tip.
    harness
        .store
        .set_setting_bool("activity_retain_force_pushed", true)?;
    harness
        .backend
        .set_repo_commits(&repo.storage_key, vec![stored_commit(&commit_c)]);
    post_receive(
        &harness,
        &repo.storage_key,
        Vec::new(),
        vec![branch_command(Some(&commit_b), Some(&commit_c), true)],
    )
    .await?;
    let ids = wait_for_repo_activity(&harness, repo.id, |ids| {
        ids.contains(&commit_b) && ids.contains(&commit_c)
    })
    .await?;
    assert!(ids.contains(&commit_b));
    assert!(ids.contains(&commit_c));
    Ok(())
}

#[tokio::test]
async fn overviews_sort_by_name_and_last_pushed() -> Result<()> {
    let harness = Harness::new()?;
    let acme = harness.store.ensure_org("acme")?;
    let beta = harness.store.ensure_org("beta")?;
    let widget = harness.store.create_repo(
        &acme,
        "widget",
        "repo-acme-widget",
        "refs/heads/main",
        &VisibilityPreset::Public,
    )?;
    let gadget = harness.store.create_repo(
        &acme,
        "gadget",
        "repo-acme-gadget",
        "refs/heads/main",
        &VisibilityPreset::Public,
    )?;
    let _tool = harness.store.create_repo(
        &beta,
        "tool",
        "repo-beta-tool",
        "refs/heads/main",
        &VisibilityPreset::Public,
    )?;
    harness
        .store
        .set_repo_last_pushed(widget.id, 1_900_000_002)?;
    harness
        .store
        .set_repo_last_pushed(gadget.id, 1_900_000_001)?;

    let page = get(&harness.router, "/", None).await?;
    let html = page.text();
    let acme_pos = html.find("data-name=\"acme\"").expect("acme card");
    let beta_pos = html.find("data-name=\"beta\"").expect("beta card");
    assert!(
        acme_pos < beta_pos,
        "last pushed desc should put acme first"
    );
    assert!(html.contains("Last pushed"));
    assert!(html.contains("Ascending"));
    assert!(html.contains("Descending"));

    let by_name = get(&harness.router, "/?sort=name&order=asc", None).await?;
    let html = by_name.text();
    let acme_pos = html.find("data-name=\"acme\"").expect("acme card");
    let beta_pos = html.find("data-name=\"beta\"").expect("beta card");
    assert!(acme_pos < beta_pos);

    let by_name_desc = get(&harness.router, "/?sort=name&order=desc", None).await?;
    let html = by_name_desc.text();
    let acme_pos = html.find("data-name=\"acme\"").expect("acme card");
    let beta_pos = html.find("data-name=\"beta\"").expect("beta card");
    assert!(beta_pos < acme_pos);

    let org_page = get(&harness.router, "/orgs/acme?sort=name&order=asc", None).await?;
    let html = org_page.text();
    let gadget_pos = html.find("href=\"/r/acme/gadget\"").expect("gadget");
    let widget_pos = html.find("href=\"/r/acme/widget\"").expect("widget");
    assert!(gadget_pos < widget_pos);

    let org_page = get(
        &harness.router,
        "/orgs/acme?sort=last_pushed&order=asc",
        None,
    )
    .await?;
    let html = org_page.text();
    let gadget_pos = html.find("href=\"/r/acme/gadget\"").expect("gadget");
    let widget_pos = html.find("href=\"/r/acme/widget\"").expect("widget");
    assert!(gadget_pos < widget_pos);
    Ok(())
}

#[tokio::test]
async fn repository_languages_refreshes_cache_in_background() -> Result<()> {
    let harness = Harness::new()?;
    let (_org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Public)?;
    let commit_a = "a".repeat(40);
    let mut files = BTreeMap::new();
    files.insert(
        "src/main.rs".to_string(),
        b"fn main() {\n    println!(\"hi\");\n}\n".to_vec(),
    );
    files.insert("src/app.rs".to_string(), b"fn app() {}\n".to_vec());
    files.insert("script.py".to_string(), b"print(1)\nprint(2)\n".to_vec());
    files.insert("image.png".to_string(), b"\x00\x01\x02".to_vec());
    harness.backend.set_repo_commits(
        &repo.storage_key,
        vec![StoredCommit {
            id: commit_a.clone(),
            parent: None,
            message: "Initial commit".to_string(),
            author: grit::enroute::CommitIdentity {
                name: "Alice".to_string(),
                email: "alice@example.test".to_string(),
            },
            files,
            modes: BTreeMap::new(),
        }],
    );

    // The first request renders before any cached distribution exists and
    // dispatches the scan in the background.
    let response = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/languages",
        None,
    )
    .await?;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.json()?["languages"], json!([]));

    let scanned = wait_for_repo_languages(&harness, repo.id, &commit_a).await?;
    assert_eq!(scanned.len(), 2);
    assert_eq!(scanned[0].name, "Rust");
    assert_eq!(scanned[0].code, 4);
    assert!((scanned[0].percentage - 66.666_666).abs() < 0.01);
    assert_eq!(scanned[1].name, "Python");
    assert_eq!(scanned[1].code, 2);

    // A newer commit is rendered from the previous cache immediately while
    // its own scan runs in the background.
    let commit_b = "b".repeat(40);
    let mut changed = BTreeMap::new();
    changed.insert("only.py".to_string(), b"print(1)\n".to_vec());
    harness.backend.set_repo_commits(
        &repo.storage_key,
        vec![StoredCommit {
            id: commit_b.clone(),
            parent: Some(commit_a.clone()),
            message: "Drop Rust".to_string(),
            author: grit::enroute::CommitIdentity {
                name: "Alice".to_string(),
                email: "alice@example.test".to_string(),
            },
            files: changed,
            modes: BTreeMap::new(),
        }],
    );

    let stale = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget/languages",
        None,
    )
    .await?;
    assert_eq!(stale.status, StatusCode::OK);
    let body = stale.json()?;
    let languages = body["languages"]
        .as_array()
        .ok_or_else(|| anyhow!("languages response is not an array"))?;
    assert_eq!(languages.len(), 2);
    assert_eq!(languages[0]["name"], "Rust");
    assert_eq!(languages[0]["code"], 4);
    let rust_percentage = languages[0]["percentage"]
        .as_f64()
        .ok_or_else(|| anyhow!("missing Rust percentage"))?;
    assert!((rust_percentage - 66.666_666).abs() < 0.01);
    assert_eq!(languages[1]["name"], "Python");
    assert_eq!(languages[1]["code"], 2);

    let refreshed = wait_for_repo_languages(&harness, repo.id, &commit_b).await?;
    assert_eq!(refreshed.len(), 1);
    assert_eq!(refreshed[0].name, "Python");
    assert_eq!(refreshed[0].code, 1);

    let page = get(&harness.router, "/r/acme/widget", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("<h2>Languages</h2>"));
    assert!(!html.contains("language-bar"));
    assert!(!html.contains("language-segment"));
    assert!(html.contains("language-name\">Python</span>"));
    assert!(html.contains(">100.0%<"));
    assert!(!html.contains("language-name\">Rust</span>"));
    assert!(!html.contains("language-name\">Other</span>"));

    Ok(())
}
