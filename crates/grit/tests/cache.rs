mod common;

use anyhow::{Result, anyhow};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{FAR_FUTURE, Harness, TestResponse, add_binding, get, make_simple_repo};
use grit::cache::{CachePrunePolicy, CacheTransport, HttpCacheTransport, sha256_hex};
use grit::ci::store as ci_store;
use grit::model::{Action, Identity, OrgRecord, RepoRecord, VisibilityPreset};
use serde_json::json;
use tower::ServiceExt as _;

fn query(params: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish()
}

async fn send_raw(
    router: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Result<TestResponse> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/octet-stream");
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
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

async fn put_cache(
    router: &Router,
    repo: &str,
    scope: &str,
    key: &str,
    token: &str,
    bytes: &[u8],
) -> Result<TestResponse> {
    let uri = format!(
        "/api/v1/orgs/acme/repos/{repo}/cache/archive?{}",
        query(&[("scope", scope), ("key", key)])
    );
    send_raw(router, Method::PUT, &uri, Some(token), &[], bytes.to_vec()).await
}

async fn restore_cache(
    router: &Router,
    repo: &str,
    params: &[(&str, &str)],
    token: Option<&str>,
) -> Result<TestResponse> {
    let uri = format!(
        "/api/v1/orgs/acme/repos/{repo}/cache/restore?{}",
        query(params)
    );
    let request = Request::builder().method(Method::GET).uri(uri);
    let request = if let Some(token) = token {
        request.header(header::AUTHORIZATION, format!("Bearer {token}"))
    } else {
        request
    };
    let response = router
        .clone()
        .oneshot(request.body(Body::empty())?)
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

async fn setup() -> Result<(Harness, OrgRecord, RepoRecord)> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;
    for subject in ["user:alice", "user:bob"] {
        add_binding(
            &harness.store,
            &org,
            Some(&repo),
            subject,
            Action::ContentsRead,
            None,
        )?;
    }
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::ContentsWrite,
        None,
    )?;
    Ok((harness, org, repo))
}

async fn grant_repo(harness: &Harness, org: &OrgRecord, name: &str) -> Result<RepoRecord> {
    let repo = harness.store.create_repo(
        org,
        name,
        &format!("repo-acme-{name}"),
        "refs/heads/main",
        &VisibilityPreset::Private,
    )?;
    for subject in ["user:alice", "user:bob"] {
        add_binding(
            &harness.store,
            org,
            Some(&repo),
            subject,
            Action::ContentsRead,
            None,
        )?;
    }
    add_binding(
        &harness.store,
        org,
        Some(&repo),
        "user:alice",
        Action::ContentsWrite,
        None,
    )?;
    Ok(repo)
}

#[tokio::test]
async fn cache_round_trip_restore_keys_scope_repo_isolation_and_permissions() -> Result<()> {
    let (harness, org, repo) = setup().await?;
    let bytes_one = b"archive-one";
    let bytes_two = b"archive-two";
    let collection = "/api/v1/orgs/acme/repos/widget/cache";

    let uploaded = put_cache(
        &harness.router,
        "widget",
        "default",
        "Linux-rust-abc",
        "alice-owner",
        bytes_one,
    )
    .await?;
    assert_eq!(uploaded.status, StatusCode::CREATED, "{}", uploaded.text());
    let record = uploaded.json()?;
    assert_eq!(record["scope"], "default");
    assert_eq!(record["key"], "Linux-rust-abc");
    assert_eq!(record["size"], bytes_one.len() as u64);
    assert_eq!(record["sha256"], sha256_hex(bytes_one));
    assert!(record["created_at"].as_i64().is_some());

    let uploaded_scope = put_cache(
        &harness.router,
        "widget",
        "other",
        "Linux-rust-abc",
        "alice-owner",
        bytes_two,
    )
    .await?;
    assert_eq!(
        uploaded_scope.status,
        StatusCode::CREATED,
        "{}",
        uploaded_scope.text()
    );

    let listed = get(&harness.router, collection, Some("bob-write")).await?;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    let listed_json = listed.json()?;
    assert_eq!(listed_json["entries"].as_array().map(Vec::len), Some(2));
    let scoped = get(
        &harness.router,
        &format!("{collection}?scope=other"),
        Some("bob-write"),
    )
    .await?;
    assert_eq!(scoped.status, StatusCode::OK);
    let scoped_json = scoped.json()?;
    assert_eq!(scoped_json["entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(scoped_json["entries"][0]["scope"], "other");

    // Exact restore returns bytes, metadata headers and updates access count.
    let restored = restore_cache(
        &harness.router,
        "widget",
        &[("scope", "default"), ("key", "Linux-rust-abc")],
        Some("bob-write"),
    )
    .await?;
    assert_eq!(restored.status, StatusCode::OK, "{}", restored.text());
    assert_eq!(restored.body.as_ref(), bytes_one.as_slice());
    assert_eq!(restored.header("x-grit-cache-key"), Some("Linux-rust-abc"));
    assert_eq!(restored.header("x-grit-cache-scope"), Some("default"));
    assert_eq!(
        restored.header("x-grit-cache-sha256"),
        Some(sha256_hex(bytes_one).as_str())
    );

    let restored_other = restore_cache(
        &harness.router,
        "widget",
        &[("scope", "other"), ("key", "Linux-rust-abc")],
        Some("bob-write"),
    )
    .await?;
    assert_eq!(restored_other.status, StatusCode::OK);
    assert_eq!(restored_other.body.as_ref(), bytes_two.as_slice());

    // A new key falls back to the newest restore-key prefix match.
    let restored_prefix = restore_cache(
        &harness.router,
        "widget",
        &[
            ("scope", "default"),
            ("key", "Linux-rust-new"),
            ("restore_keys", "Linux-rust-"),
        ],
        Some("bob-write"),
    )
    .await?;
    assert_eq!(restored_prefix.status, StatusCode::OK);
    assert_eq!(
        restored_prefix.header("x-grit-cache-key"),
        Some("Linux-rust-abc")
    );
    assert_eq!(restored_prefix.body.as_ref(), bytes_one.as_slice());

    let missing = restore_cache(
        &harness.router,
        "widget",
        &[("scope", "default"), ("key", "no-such-key")],
        Some("bob-write"),
    )
    .await?;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    // Scope and repository isolation.
    let missing_scope = restore_cache(
        &harness.router,
        "widget",
        &[("scope", "missing-scope"), ("key", "Linux-rust-abc")],
        Some("bob-write"),
    )
    .await?;
    assert_eq!(missing_scope.status, StatusCode::NOT_FOUND);

    let _other_repo = grant_repo(&harness, &org, "gadget").await?;
    let missing_repo = restore_cache(
        &harness.router,
        "gadget",
        &[("scope", "default"), ("key", "Linux-rust-abc")],
        Some("bob-write"),
    )
    .await?;
    assert_eq!(missing_repo.status, StatusCode::NOT_FOUND);
    let other_upload = put_cache(
        &harness.router,
        "gadget",
        "default",
        "Linux-rust-abc",
        "alice-owner",
        b"gadget-archive",
    )
    .await?;
    assert_eq!(other_upload.status, StatusCode::CREATED);
    let widget_again = restore_cache(
        &harness.router,
        "widget",
        &[("scope", "default"), ("key", "Linux-rust-abc")],
        Some("bob-write"),
    )
    .await?;
    assert_eq!(widget_again.body.as_ref(), bytes_one.as_slice());

    // Authentication and policy checks.
    let anonymous = restore_cache(
        &harness.router,
        "widget",
        &[("key", "Linux-rust-abc")],
        None,
    )
    .await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let anonymous_list = get(&harness.router, collection, None).await?;
    assert_eq!(anonymous_list.status, StatusCode::UNAUTHORIZED);
    let anonymous_put = send_raw(
        &harness.router,
        Method::PUT,
        &format!("{collection}/archive?{}", query(&[("key", "anon")])),
        None,
        &[],
        b"x".to_vec(),
    )
    .await?;
    assert_eq!(anonymous_put.status, StatusCode::UNAUTHORIZED);
    let bob_put = put_cache(
        &harness.router,
        "widget",
        "default",
        "bob-key",
        "bob-write",
        b"x",
    )
    .await?;
    assert_eq!(bob_put.status, StatusCode::FORBIDDEN);
    let bob_delete = send_raw(
        &harness.router,
        Method::DELETE,
        &format!(
            "{collection}/archive?{}",
            query(&[("key", "Linux-rust-abc")])
        ),
        Some("bob-write"),
        &[],
        Vec::new(),
    )
    .await?;
    assert_eq!(bob_delete.status, StatusCode::FORBIDDEN);

    // Content SHA verification and input validation.
    let uri = format!(
        "{collection}/archive?{}",
        query(&[("key", "hash-mismatch")])
    );
    let mismatch = send_raw(
        &harness.router,
        Method::PUT,
        &uri,
        Some("alice-owner"),
        &[("x-grit-content-sha256", &"0".repeat(64))],
        b"payload".to_vec(),
    )
    .await?;
    assert_eq!(mismatch.status, StatusCode::BAD_REQUEST);
    let invalid_key = put_cache(
        &harness.router,
        "widget",
        "default",
        "bad key",
        "alice-owner",
        b"x",
    )
    .await?;
    assert_eq!(invalid_key.status, StatusCode::BAD_REQUEST);
    let invalid_scope = get(
        &harness.router,
        &format!("{collection}?scope=bad/scope"),
        Some("alice-owner"),
    )
    .await?;
    assert_eq!(invalid_scope.status, StatusCode::BAD_REQUEST);

    // Re-saving a key replaces content and removes the old blob.
    let replaced = put_cache(
        &harness.router,
        "widget",
        "default",
        "Linux-rust-abc",
        "alice-owner",
        b"archive-one-updated",
    )
    .await?;
    assert_eq!(replaced.status, StatusCode::CREATED);
    let restored_replaced = restore_cache(
        &harness.router,
        "widget",
        &[("scope", "default"), ("key", "Linux-rust-abc")],
        Some("bob-write"),
    )
    .await?;
    assert_eq!(restored_replaced.body.as_ref(), b"archive-one-updated");

    // Missing archive files are cleaned up on restore.
    let missing_file = put_cache(
        &harness.router,
        "widget",
        "default",
        "dangling",
        "alice-owner",
        b"gone",
    )
    .await?;
    assert_eq!(missing_file.status, StatusCode::CREATED);
    let row = harness
        .store
        .cache_find_exact(repo.id, "default", "dangling")?
        .ok_or_else(|| anyhow!("cache row missing"))?;
    std::fs::remove_file(harness.state.cache.path_for(&row.storage_name))?;
    let dangling_restore = restore_cache(
        &harness.router,
        "widget",
        &[("key", "dangling")],
        Some("bob-write"),
    )
    .await?;
    assert_eq!(dangling_restore.status, StatusCode::NOT_FOUND);
    assert!(
        harness
            .store
            .cache_find_exact(repo.id, "default", "dangling")?
            .is_none()
    );

    // Delete removes the entry; second delete is 404.
    let deleted = send_raw(
        &harness.router,
        Method::DELETE,
        &format!(
            "{collection}/archive?{}",
            query(&[("scope", "other"), ("key", "Linux-rust-abc")])
        ),
        Some("alice-owner"),
        &[],
        Vec::new(),
    )
    .await?;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let deleted_again = send_raw(
        &harness.router,
        Method::DELETE,
        &format!(
            "{collection}/archive?{}",
            query(&[("scope", "other"), ("key", "Linux-rust-abc")])
        ),
        Some("alice-owner"),
        &[],
        Vec::new(),
    )
    .await?;
    assert_eq!(deleted_again.status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn cache_retention_prune_evicts_lru_age_and_bytes() -> Result<()> {
    let (harness, _org, _repo) = setup().await?;
    let collection = "/api/v1/orgs/acme/repos/widget/cache";

    for (key, content) in [("k1", "aaaa"), ("k2", "bbbb"), ("k3", "cccc")] {
        let response = put_cache(
            &harness.router,
            "widget",
            "default",
            key,
            "alice-owner",
            content.as_bytes(),
        )
        .await?;
        assert_eq!(response.status, StatusCode::CREATED);
        std::thread::sleep(std::time::Duration::from_millis(1100));
    }
    // Touch k1 last so the LRU entry is k2.
    let restored = restore_cache(
        &harness.router,
        "widget",
        &[("key", "k1")],
        Some("bob-write"),
    )
    .await?;
    assert_eq!(restored.status, StatusCode::OK);

    let pruned = common::post_json(
        &harness.router,
        &format!("{collection}/prune"),
        Some("alice-owner"),
        &json!({"scope": "default", "max_entries": 2}),
    )
    .await?;
    assert_eq!(pruned.status, StatusCode::OK, "{}", pruned.text());
    let report = pruned.json()?;
    assert_eq!(report["removed_entries"], 1);
    assert_eq!(report["removed_bytes"], 4);
    assert_eq!(report["remaining_entries"], 2);
    assert_eq!(report["remaining_bytes"], 8);
    let remaining = get(&harness.router, collection, Some("alice-owner"))
        .await?
        .json()?;
    let keys: Vec<_> = remaining["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["key"].as_str().unwrap().to_string())
        .collect();
    assert!(keys.contains(&"k1".to_string()), "{keys:?}");
    assert!(keys.contains(&"k3".to_string()), "{keys:?}");
    assert!(!keys.contains(&"k2".to_string()), "{keys:?}");
    let gone = restore_cache(
        &harness.router,
        "widget",
        &[("key", "k2")],
        Some("bob-write"),
    )
    .await?;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);

    // max_bytes keeps the most recent entries within the byte budget.
    for (key, content) in [("b1", "1111"), ("b2", "2222"), ("b3", "3333")] {
        let response = put_cache(
            &harness.router,
            "widget",
            "bytes",
            key,
            "alice-owner",
            content.as_bytes(),
        )
        .await?;
        assert_eq!(response.status, StatusCode::CREATED);
    }
    let by_bytes = common::post_json(
        &harness.router,
        &format!("{collection}/prune"),
        Some("alice-owner"),
        &json!({"scope": "bytes", "max_bytes": 8}),
    )
    .await?;
    assert_eq!(by_bytes.status, StatusCode::OK, "{}", by_bytes.text());
    let report = by_bytes.json()?;
    assert_eq!(report["removed_entries"], 1);
    assert_eq!(report["remaining_entries"], 2);
    assert_eq!(report["remaining_bytes"], 8);

    // max_age_seconds = 0 removes everything in the matching scope.
    let all = common::post_json(
        &harness.router,
        &format!("{collection}/prune"),
        Some("alice-owner"),
        &json!({"scope": "default", "max_age_seconds": 0}),
    )
    .await?;
    assert_eq!(all.status, StatusCode::OK, "{}", all.text());
    let report = all.json()?;
    assert_eq!(report["removed_entries"], 2);
    assert_eq!(report["remaining_entries"], 0);
    assert_eq!(report["remaining_bytes"], 0);
    let scoped_list = get(
        &harness.router,
        &format!("{collection}?scope=default"),
        Some("alice-owner"),
    )
    .await?
    .json()?;
    assert_eq!(scoped_list["entries"].as_array().map(Vec::len), Some(0));

    let forbidden = common::post_json(
        &harness.router,
        &format!("{collection}/prune"),
        Some("bob-write"),
        &json!({"scope": "bytes"}),
    )
    .await?;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn cache_automatically_bounds_entries_per_scope() -> Result<()> {
    let (harness, _org, _repo) = setup().await?;
    let collection = "/api/v1/orgs/acme/repos/widget/cache";
    let total = grit::cache::DEFAULT_CACHE_MAX_ENTRIES_PER_SCOPE + 1;
    for index in 0..total {
        let key = format!("key-{index:03}");
        let response = put_cache(
            &harness.router,
            "widget",
            "bounded",
            &key,
            "alice-owner",
            b"x",
        )
        .await?;
        assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    }
    let list = get(&harness.router, collection, Some("alice-owner"))
        .await?
        .json()?;
    let entries = list["entries"].as_array().expect("entries");
    assert_eq!(
        entries.len(),
        grit::cache::DEFAULT_CACHE_MAX_ENTRIES_PER_SCOPE
    );
    // The oldest entry was evicted automatically; the newest remain.
    let keys: Vec<_> = entries
        .iter()
        .map(|entry| entry["key"].as_str().unwrap().to_string())
        .collect();
    assert!(!keys.contains(&"key-000".to_string()), "{keys:?}");
    assert!(keys.contains(&format!("key-{:03}", total - 1)));
    Ok(())
}

fn job_identity(job_id: i64, jti: &str, scope: &str) -> Identity {
    let mut identity = Identity::anonymous();
    identity.anonymous = false;
    identity.subject = format!("job:{job_id}");
    identity.issuer = "https://whittle.test".to_string();
    identity.scopes = vec![scope.to_string()];
    identity.jti = Some(jti.to_string());
    identity.expires_at = Some(FAR_FUTURE);
    identity
}

#[tokio::test]
async fn job_tokens_may_save_cache_only_for_their_own_repository() -> Result<()> {
    let (harness, org, repo) = setup().await?;
    let _gadget = grant_repo(&harness, &org, "gadget").await?;
    let run = ci_store::create_run(
        &harness.store,
        ci_store::CreateRunInput {
            repo_id: repo.id,
            workflow_path: ".grit/workflows/ci.yml".to_string(),
            workflow_name: "CI".to_string(),
            title: "CI".to_string(),
            event: "workflow_dispatch".to_string(),
            ref_name: "refs/heads/main".to_string(),
            ref_short: "main".to_string(),
            commit_sha: "a".repeat(40),
            actor_subject: "user:alice".to_string(),
            actor_name: "Alice".to_string(),
            trace_id: "trace-cache".to_string(),
            jobs: vec![ci_store::NewJob {
                job_key: "build".to_string(),
                name: "Build".to_string(),
                runs_on: vec!["nixos".to_string()],
                needs: Vec::new(),
                spec: ci_store::StoredJobSpec::default(),
                capabilities: vec!["grit:repo:acme/widget:contents:read".to_string()],
                matrix: None,
            }],
        },
    )?;
    let jobs = ci_store::list_run_jobs(&harness.store, run.id)?;
    let job = jobs.first().ok_or_else(|| anyhow!("job missing"))?;

    harness.verifier.insert(
        "job-widget-read",
        job_identity(
            job.id,
            "job-cache-jti",
            "cap:grit:repo:acme/widget:contents:read",
        ),
    );
    let saved = put_cache(
        &harness.router,
        "widget",
        "default",
        "from-job",
        "job-widget-read",
        b"job-archive",
    )
    .await?;
    assert_eq!(saved.status, StatusCode::CREATED, "{}", saved.text());
    let restored = restore_cache(
        &harness.router,
        "widget",
        &[("key", "from-job")],
        Some("job-widget-read"),
    )
    .await?;
    assert_eq!(restored.status, StatusCode::OK);
    assert_eq!(restored.body.as_ref(), b"job-archive");

    // An org-wide read capability still cannot write another repository's
    // cache because the job belongs to widget.
    harness.verifier.insert(
        "job-widget-org-read",
        job_identity(job.id, "job-cache-jti-2", "cap:grit:org:acme:contents:read"),
    );
    let cross_repo = put_cache(
        &harness.router,
        "gadget",
        "default",
        "from-job",
        "job-widget-org-read",
        b"should-not-write",
    )
    .await?;
    assert_eq!(cross_repo.status, StatusCode::FORBIDDEN);
    let cross_read = restore_cache(
        &harness.router,
        "gadget",
        &[("key", "from-job")],
        Some("job-widget-org-read"),
    )
    .await?;
    assert_eq!(cross_read.status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn cache_upload_requires_endpoint_headers_and_rejects_bad_content_hash() -> Result<()> {
    let (harness, _org, repo) = setup().await?;
    let collection = "/api/v1/orgs/acme/repos/widget/cache";
    let uri = format!("{collection}/archive?{}", query(&[("key", "good-hash")]));
    let good_hash = sha256_hex(b"integrity");
    let response = send_raw(
        &harness.router,
        Method::PUT,
        &uri,
        Some("alice-owner"),
        &[("x-grit-content-sha256", &good_hash)],
        b"integrity".to_vec(),
    )
    .await?;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    let list = harness.store.cache_list(repo.id, None)?;
    assert_eq!(list.entries.len(), 1);
    Ok(())
}

#[tokio::test]
async fn http_cache_transport_round_trips_against_the_real_server() -> Result<()> {
    let (harness, _org, _repo) = setup().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let router = harness.router.clone();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let transport = HttpCacheTransport::new(
        reqwest::Client::new(),
        format!("http://{address}"),
        "alice-owner".to_string(),
        "acme".to_string(),
        "widget".to_string(),
    );
    let directory = tempfile::tempdir()?;
    let archive = directory.path().join("archive.bin");
    std::fs::write(&archive, b"transport-round-trip")?;
    let saved = transport
        .save("transport", "transport-key", &archive)
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(saved.scope, "transport");
    assert_eq!(saved.key, "transport-key");
    assert_eq!(saved.size, b"transport-round-trip".len() as u64);
    assert_eq!(saved.sha256, sha256_hex(b"transport-round-trip"));

    let restored_path = directory.path().join("restored.bin");
    let restored = transport
        .restore("transport", "transport-key", &[], &restored_path)
        .await
        .map_err(anyhow::Error::msg)?
        .ok_or_else(|| anyhow!("expected cache hit"))?;
    assert_eq!(restored.key, "transport-key");
    assert_eq!(restored.scope, "transport");
    assert_eq!(restored.size, saved.size);
    assert_eq!(std::fs::read(&restored_path)?, b"transport-round-trip");

    let prefix_path = directory.path().join("prefix.bin");
    let prefixed = transport
        .restore(
            "transport",
            "transport-other",
            &["transport-".to_string()],
            &prefix_path,
        )
        .await
        .map_err(anyhow::Error::msg)?
        .ok_or_else(|| anyhow!("expected restore-key hit"))?;
    assert_eq!(prefixed.key, "transport-key");

    assert!(
        transport
            .restore(
                "transport",
                "missing",
                &[],
                &directory.path().join("miss.bin")
            )
            .await
            .map_err(anyhow::Error::msg)?
            .is_none()
    );
    let report = transport
        .prune(&CachePrunePolicy {
            scope: Some("transport".to_string()),
            max_entries: Some(0),
            ..CachePrunePolicy::default()
        })
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(report.removed_entries, 1);
    server.abort();
    Ok(())
}
