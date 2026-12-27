mod common;

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use common::{Harness, TestResponse, get as get_page, make_simple_repo};
use grit::model::VisibilityPreset;
use grit::releases::DEFAULT_ASSET_MAX_BYTES;
use grit::store::Store;
use serde_json::json;
use tokio::task::JoinHandle;
use url::Url;

async fn start_mock_oidc() -> Result<(String, JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let issuer = format!("http://{address}");
    let discovery_issuer = issuer.clone();
    let router = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let issuer = discovery_issuer.clone();
                async move {
                    Json(json!({
                        "issuer": issuer,
                        "authorization_endpoint": format!("{issuer}/authorize"),
                        "token_endpoint": format!("{issuer}/token"),
                        "jwks_uri": format!("{issuer}/jwks"),
                    }))
                }
            }),
        )
        .route(
            "/token",
            post(|| async {
                Json(json!({
                    "access_token": "alice-read",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                }))
            }),
        );
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok((issuer, server))
}

async fn complete_login(router: &Router, login_uri: &str) -> Result<TestResponse> {
    let start = get_page(router, login_uri, None).await?;
    assert_eq!(
        start.status,
        StatusCode::FOUND,
        "login did not redirect: {}",
        start.text()
    );
    let location = start
        .header("location")
        .ok_or_else(|| anyhow!("login redirect has no Location header"))?;
    let authorize = Url::parse(location)?;
    let query: HashMap<_, _> = authorize.query_pairs().into_owned().collect();
    assert_eq!(query.get("client_id").map(String::as_str), Some("grit-cli"));
    assert_eq!(
        query.get("redirect_uri").map(String::as_str),
        Some("http://grit.test/auth/callback")
    );
    assert_eq!(
        query.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    let state = query
        .get("state")
        .ok_or_else(|| anyhow!("authorize request missing state"))?;
    get_page(
        router,
        &format!("/auth/callback?code=test-code&state={state}"),
        None,
    )
    .await
}

fn encode_query(value: &str) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("next", value)
        .finish()
}

#[tokio::test]
async fn oidc_login_returns_to_the_requested_repository_page() -> Result<()> {
    let (issuer, server) = start_mock_oidc().await?;
    let store = Arc::new(Store::open_in_memory()?);
    let harness = Harness::from_store_with_oidc_issuer(store, DEFAULT_ASSET_MAX_BYTES, issuer)?;
    make_simple_repo(&harness.store, "grit", VisibilityPreset::Public)?;

    let page = get_page(&harness.router, "/r/acme/grit", None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    let sign_in = "/login?next=%2Fr%2Facme%2Fgrit";
    assert!(
        html.contains(sign_in),
        "repository page did not preserve the sign-in return path: {html}"
    );

    let callback = complete_login(&harness.router, sign_in).await?;
    assert_eq!(callback.status, StatusCode::FOUND);
    assert_eq!(callback.header("location"), Some("/r/acme/grit"));
    let cookie = callback
        .header("set-cookie")
        .ok_or_else(|| anyhow!("callback did not set a session cookie"))?;
    assert!(cookie.contains("grit_session=alice-read"));

    let with_query = "/r/acme/grit?path=README.md";
    let page = get_page(&harness.router, with_query, None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let sign_in = format!("/login?{}", encode_query(with_query));
    assert!(
        page.text().contains(&sign_in),
        "repository page did not preserve the query string in the sign-in link"
    );
    let callback = complete_login(&harness.router, &sign_in).await?;
    assert_eq!(callback.status, StatusCode::FOUND);
    assert_eq!(callback.header("location"), Some(with_query));

    server.abort();
    Ok(())
}

#[tokio::test]
async fn oidc_login_defaults_to_home_and_rejects_external_redirects() -> Result<()> {
    let (issuer, server) = start_mock_oidc().await?;
    let store = Arc::new(Store::open_in_memory()?);
    let harness = Harness::from_store_with_oidc_issuer(store, DEFAULT_ASSET_MAX_BYTES, issuer)?;

    for login_uri in [
        "/login".to_string(),
        format!("/login?{}", encode_query("https://evil.example/steal")),
        format!("/login?{}", encode_query("//evil.example/steal")),
        format!("/login?{}", encode_query("/\\evil.example/steal")),
    ] {
        let callback = complete_login(&harness.router, &login_uri)
            .await
            .with_context(|| format!("login via {login_uri}"))?;
        assert_eq!(callback.status, StatusCode::FOUND);
        assert_eq!(
            callback.header("location"),
            Some("/"),
            "unsafe or absent next did not fall back to home: {login_uri}"
        );
    }

    server.abort();
    Ok(())
}
