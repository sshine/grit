use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use base64::Engine as _;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use whittle::{AppState, KeyPair, Store, Whittle};

const ISSUER: &str = "http://whittle.test";
const ADMIN: &str = "admin-secret";

fn basic_header(client_id: &str, client_secret: &str) -> String {
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{client_secret}"));
    format!("Basic {encoded}")
}

fn app() -> Router {
    app_with_limits(ADMIN, 3600, 4)
}

fn app_with_limits(admin: &str, max_ttl: u64, max_depth: u32) -> Router {
    let store = Store::open_in_memory().expect("store");
    let keys = KeyPair::from_seed([42_u8; 32]);
    let core = Whittle::new(store, keys, ISSUER.to_string(), max_ttl, max_depth);
    build_router(AppState::new(core, Some(admin.to_string())))
}

fn build_router(state: AppState) -> Router {
    whittle::build_router(state)
}

async fn send(router: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = router.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 10 * 1024 * 1024)
        .await
        .expect("body")
        .to_vec();
    (status, headers, bytes)
}

fn request(method: Method, uri: &str) -> axum::http::request::Builder {
    Request::builder().method(method).uri(uri)
}

async fn json_body(router: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let (status, _, body) = send(router, request).await;
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).expect("JSON body")
    };
    (status, value)
}

fn json_request(method: Method, uri: &str, value: &Value) -> Request<Body> {
    request(method, uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(value.to_string()))
        .expect("request")
}

fn form_body(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn form_request(uri: &str, pairs: &[(&str, &str)], auth: Option<&str>) -> Request<Body> {
    let mut builder = request(Method::POST, uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(auth) = auth {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    builder.body(Body::from(form_body(pairs))).expect("request")
}

fn schema_body() -> Value {
    json!({
        "namespace": "grit",
        "resource_types": [
            {"name": "org"},
            {"name": "repo", "parent": "org"}
        ],
        "actions": ["contents:read", "contents:write", "ref:force"],
        "constraints": [
            {"name": "ref", "kind": "glob"},
            {"name": "ticket", "kind": "string"}
        ]
    })
}

async fn create_service(
    router: &Router,
    name: &str,
    namespace: Option<&str>,
    secret: Option<&str>,
) -> (StatusCode, Value) {
    let mut body = json!({"name": name});
    if let Some(namespace) = namespace {
        body["namespace"] = json!(namespace);
    }
    if let Some(secret) = secret {
        body["client_secret"] = json!(secret);
    }
    json_body(
        router,
        request(Method::POST, "/api/v1/services")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

async fn put_schema(
    router: &Router,
    name: &str,
    secret: &str,
    schema: &Value,
) -> (StatusCode, Value) {
    json_body(
        router,
        request(Method::PUT, &format!("/api/v1/services/{name}/schema"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, basic_header(name, secret))
            .body(Body::from(schema.to_string()))
            .unwrap(),
    )
    .await
}

async fn setup_grit(router: &Router) -> String {
    let (status, created) = create_service(router, "grit", None, Some("grit-secret")).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (status, schema) = put_schema(router, "grit", "grit-secret", &schema_body()).await;
    assert_eq!(status, StatusCode::OK, "{schema}");
    "grit-secret".to_string()
}

async fn issue(router: &Router, service: &str, secret: &str, body: &Value) -> (StatusCode, Value) {
    json_body(
        router,
        request(Method::POST, "/api/v1/issue")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, basic_header(service, secret))
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

async fn issue_root(router: &Router, body: &Value) -> Value {
    let (status, response) = issue(router, "grit", "grit-secret", body).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    response
}

async fn exchange(
    router: &Router,
    auth: Option<&str>,
    pairs: &[(&str, &str)],
) -> (StatusCode, Value) {
    let (status, _, body) = send(router, form_request("/oauth/token", pairs, auth)).await;
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).expect("oauth JSON")
    };
    (status, value)
}

async fn introspect(router: &Router, token: &str) -> (StatusCode, Value) {
    let (status, _, body) = send(
        router,
        form_request(
            "/oauth/introspect",
            &[("token", token)],
            Some(&basic_header("grit", "grit-secret")),
        ),
    )
    .await;
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).expect("introspection JSON")
    };
    (status, value)
}

async fn revoke_service(router: &Router, auth: &str, token: &str) -> (StatusCode, Vec<u8>) {
    let (status, _, body) = send(
        router,
        form_request("/oauth/revoke", &[("token", token)], Some(auth)),
    )
    .await;
    (status, body)
}

fn exchange_pairs<'a>(token: &'a str, scope: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token", token),
        (
            "subject_token_type",
            "urn:ietf:params:oauth:token-type:access_token",
        ),
        ("scope", scope),
    ]
}

#[tokio::test]
async fn health_and_discovery_and_jwks_verify_token() {
    let router = app();
    let (status, _, _) = send(
        &router,
        request(Method::GET, "/healthz")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for uri in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
    ] {
        let (status, discovery) = json_body(
            &router,
            request(Method::GET, uri).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(discovery["issuer"], ISSUER);
        assert_eq!(discovery["jwks_uri"], format!("{ISSUER}/jwks"));
        assert_eq!(discovery["token_endpoint"], format!("{ISSUER}/oauth/token"));
        assert_eq!(
            discovery["introspection_endpoint"],
            format!("{ISSUER}/oauth/introspect")
        );
        assert_eq!(
            discovery["revocation_endpoint"],
            format!("{ISSUER}/oauth/revoke")
        );
        assert!(
            discovery["grant_types_supported"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value == "urn:ietf:params:oauth:grant-type:token-exchange")
        );
        let auth_methods = discovery["token_endpoint_auth_methods_supported"]
            .as_array()
            .unwrap();
        assert!(
            auth_methods
                .iter()
                .any(|value| value == "client_secret_basic")
        );
        assert!(
            auth_methods
                .iter()
                .any(|value| value == "client_secret_post")
        );
        assert_eq!(discovery["response_types_supported"], json!([]));
    }

    setup_grit(&router).await;
    let issued = issue_root(
        &router,
        &json!({
            "subject": "user:alice",
            "capabilities": ["grit:repo:acme/widget:contents:read?ref=refs/heads/main"],
            "audience": "grit"
        }),
    )
    .await;
    let token = issued["access_token"].as_str().unwrap();

    let (status, _, jwks_body) = send(
        &router,
        request(Method::GET, "/jwks").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let jwks: JwkSet = serde_json::from_slice(&jwks_body).expect("JWKS");
    assert_eq!(jwks.keys.len(), 1);
    assert_eq!(
        jwks.keys[0].common.key_id.as_deref(),
        Some(
            decode_header(token)
                .unwrap()
                .kid
                .expect("kid header")
                .as_str()
        )
    );
    let (status, _, alias_body) = send(
        &router,
        request(Method::GET, "/oauth/jwks")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let alias: JwkSet = serde_json::from_slice(&alias_body).unwrap();
    assert_eq!(alias.keys.len(), 1);

    // Verify like Grit's OidcVerifier: pick the JWK by kid, decode via JWK.
    let header = decode_header(token).unwrap();
    assert_eq!(header.alg, Algorithm::EdDSA);
    let kid = header.kid.unwrap();
    let jwk = jwks
        .keys
        .iter()
        .find(|key| key.common.key_id.as_deref() == Some(kid.as_str()))
        .unwrap();
    let key = DecodingKey::from_jwk(jwk).unwrap();
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.leeway = 0;
    validation.set_audience(&["grit"]);
    validation.set_issuer(&[ISSUER]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let decoded = decode::<Value>(token, &key, &validation).expect("token verifies via JWKS");
    let claims = decoded.claims;
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["sub"], "user:alice");
    assert_eq!(claims["aud"], json!(["grit"]));
    assert_eq!(claims["depth"], 0);
    assert_eq!(claims["issued_by"], "grit");
    assert_eq!(
        claims["capabilities"],
        json!(["grit:repo:acme/widget:contents:read?ref=refs/heads/main"])
    );
    assert!(claims["jti"].is_string());
    assert_eq!(claims["root_jti"], claims["jti"]);
}

#[tokio::test]
async fn admin_service_creation_auth_and_conflicts() {
    let router = app();

    // Admin API disabled when admin token unset.
    let store = Store::open_in_memory().unwrap();
    let keys = KeyPair::from_seed([1_u8; 32]);
    let no_admin_router = build_router(AppState::new(
        Whittle::new(store, keys, ISSUER.into(), 3600, 4),
        None,
    ));
    let (status, _) = json_body(
        &no_admin_router,
        json_request(Method::POST, "/api/v1/services", &json!({"name": "x"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Wrong or missing admin token.
    let (status, _) = json_body(
        &router,
        request(Method::POST, "/api/v1/services")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"name": "x"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Generated secret is returned once, namespace defaults to name.
    let (status, created) = create_service(&router, "generated", None, None).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["name"], "generated");
    assert_eq!(created["namespace"], "generated");
    let generated_secret = created["client_secret"].as_str().unwrap().to_string();
    assert!(!generated_secret.is_empty());

    // The generated secret authenticates via Basic and via form client_secret_post.
    let (status, _) = json_body(
        &router,
        request(Method::PUT, "/api/v1/services/generated/schema")
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                header::AUTHORIZATION,
                basic_header("generated", &generated_secret),
            )
            .body(Body::from(
                json!({
                    "namespace": "generated",
                    "resource_types": [{"name": "item"}],
                    "actions": ["read"],
                    "constraints": []
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Explicit secret is not echoed.
    let (status, created) =
        create_service(&router, "explicit", Some("custom-ns"), Some("top-secret")).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["namespace"], "custom-ns");
    assert!(created.get("client_secret").is_none());
    let (status, _) = json_body(
        &router,
        request(Method::GET, "/api/v1/services/explicit/schema")
            .header(
                header::AUTHORIZATION,
                basic_header("explicit", "top-secret"),
            )
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Duplicate service/name and namespace conflict.
    let (status, _) = create_service(&router, "explicit", None, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = create_service(&router, "other", Some("custom-ns"), None).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Reserved namespace.
    let (status, _) = create_service(&router, "delegation", None, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Delete.
    let (status, _, _) = send(
        &router,
        request(Method::DELETE, "/api/v1/services/explicit")
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = send(
        &router,
        request(Method::DELETE, "/api/v1/services/explicit")
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn schema_registration_and_root_issuance_validation() {
    let router = app();
    let (status, created) = create_service(&router, "grit", None, Some("grit-secret")).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let secret = "grit-secret".to_string();

    // Without a schema only the built-in delegation capability may be issued.
    let body = json!({
        "subject": "user:alice",
        "capabilities": ["grit:repo:acme/widget:contents:read"],
        "audience": "grit"
    });
    let (status, error) = issue(&router, "grit", &secret, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    let (status, issued) = issue(
        &router,
        "grit",
        &secret,
        &json!({
            "subject": "user:alice",
            "capabilities": ["delegation:token:*:delegate"],
            "audience": "grit"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{issued}");

    // Schema validation rejects unknown parent and duplicate types.
    for bad in [
        json!({"namespace": "grit", "resource_types": [{"name": "repo", "parent": "missing"}], "actions": ["read"], "constraints": []}),
        json!({"namespace": "wrong", "resource_types": [{"name": "repo"}], "actions": ["read"], "constraints": []}),
        json!({"namespace": "delegation", "resource_types": [{"name": "token"}], "actions": ["delegate"], "constraints": []}),
        json!({"namespace": "grit", "resource_types": [{"name": "repo"}, {"name": "repo"}], "actions": ["read"], "constraints": []}),
    ] {
        let (status, error) = put_schema(&router, "grit", &secret, &bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    }

    // Valid schema is stored and readable by the same service and admin.
    let (status, stored) = put_schema(&router, "grit", &secret, &schema_body()).await;
    assert_eq!(status, StatusCode::OK, "{stored}");
    assert_eq!(stored["namespace"], "grit");
    let (status, fetched) = json_body(
        &router,
        request(Method::GET, "/api/v1/services/grit/schema")
            .header(header::AUTHORIZATION, basic_header("grit", &secret))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched, stored);
    let (status, admin_fetched) = json_body(
        &router,
        request(Method::GET, "/api/v1/services/grit/schema")
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(admin_fetched, stored);

    // Another service may not update or read grit's schema.
    let (_, other) = create_service(&router, "other", None, Some("other-secret")).await;
    assert_eq!(other["name"], "other");
    let (status, _) = put_schema(&router, "grit", "other-secret", &schema_body()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED); // Basic credentials are for `other`, not `grit`.
    let (status, _) = json_body(
        &router,
        request(Method::PUT, "/api/v1/services/grit/schema")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, basic_header("other", "other-secret"))
            .body(Body::from(schema_body().to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Root issuance rejects unknown action/type/constraint and foreign namespace/unknown capability.
    for capability in [
        "grit:repo:acme/widget:release:write",
        "grit:widget:acme/widget:contents:read",
        "grit:repo:acme/widget:contents:read?branch=main",
        "other:repo:acme/widget:contents:read",
        "delegation:token:abc:delegate",
    ] {
        let body = json!({
            "subject": "user:alice",
            "capabilities": [capability],
            "audience": "grit"
        });
        let (status, error) = issue(&router, "grit", &secret, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{capability}: {error}");
    }

    // Missing audience is rejected; missing/empty capabilities rejected; bad credentials 401.
    let (status, _) = issue(
        &router,
        "grit",
        &secret,
        &json!({"subject": "user:alice", "capabilities": ["delegation:token:*:delegate"]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = issue(
        &router,
        "grit",
        &secret,
        &json!({"subject": "user:alice", "capabilities": [], "audience": "grit"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = issue(
        &router,
        "grit",
        "wrong-secret",
        &json!({"subject": "user:alice", "capabilities": ["delegation:token:*:delegate"], "audience": "grit"}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Valid issuance defaults TTL to 900 seconds and supports string or array audience.
    let issued = issue_root(
        &router,
        &json!({
            "subject": "user:alice",
            "capabilities": [
                "delegation:token:*:delegate",
                "grit:repo:acme/widget:contents:read?ref=refs/heads/main&ticket=T-1"
            ],
            "audience": ["grit", "other"],
            "trace_id": "trace-root"
        }),
    )
    .await;
    assert_eq!(issued["token_type"], "Bearer");
    assert_eq!(issued["expires_in"], 900);
    let scope = issued["scope"].as_str().unwrap();
    assert!(scope.contains("delegation:token:*:delegate"));
    assert!(scope.contains("grit:repo:acme/widget:contents:read?ref=refs/heads/main&ticket=T-1"));
    let (_, details) = introspect(&router, issued["access_token"].as_str().unwrap()).await;
    assert_eq!(details["active"], true);
    assert_eq!(details["aud"], json!(["grit", "other"]));
    assert_eq!(details["trace_id"], "trace-root");
    assert_eq!(details["depth"], 0);
    assert!(details["parent_jti"].is_null());
}

#[tokio::test]
async fn exchange_attenuates_lineage_and_rejects_widening() {
    let router = app();
    setup_grit(&router).await;
    let root = issue_root(
        &router,
        &json!({
            "subject": "user:alice",
            "capabilities": [
                "delegation:token:*:delegate",
                "grit:repo:acme/*:contents:read?ref=refs/heads/*",
                "grit:org:acme:contents:read"
            ],
            "audience": ["grit", "ci"],
            "trace_id": "trace-lineage",
            "actor": "user:bob"
        }),
    )
    .await;
    let root_token = root["access_token"].as_str().unwrap();
    let root_jti = root["jti"].as_str().unwrap();

    // Successful child exchange with narrower resource and constraint.
    let scope =
        "delegation:token:*:delegate grit:repo:acme/widget:contents:read?ref=refs/heads/main";
    let (status, child) = exchange(&router, None, &exchange_pairs(root_token, scope)).await;
    assert_eq!(status, StatusCode::OK, "{child}");
    assert_eq!(
        child["issued_token_type"],
        "urn:ietf:params:oauth:token-type:access_token"
    );
    assert_eq!(child["token_type"], "Bearer");
    assert_eq!(child["scope"], scope);
    assert!(child["expires_in"].as_u64().unwrap() <= 900);
    let child_token = child["access_token"].as_str().unwrap();
    let (status, details) = introspect(&router, child_token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(details["active"], true);
    assert_eq!(details["sub"], "user:alice");
    assert_eq!(details["root_jti"], root_jti);
    assert_eq!(details["parent_jti"], root["jti"]);
    assert_eq!(details["depth"], 1);
    assert_eq!(details["issued_by"], "grit");
    assert_eq!(details["trace_id"], "trace-lineage");
    assert_eq!(details["act"]["sub"], "user:bob");
    assert_eq!(details["aud"], json!(["grit", "ci"]));

    // Descendant org -> repo resource containment works on exchange.
    let (status, child_org) = exchange(
        &router,
        None,
        &exchange_pairs(
            root_token,
            "delegation:token:*:delegate grit:repo:acme/widget:contents:read",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{child_org}");

    // Nested exchange: the child can attenuate again up to the depth cap.
    let (status, grandchild) = exchange(
        &router,
        None,
        &exchange_pairs(
            child_token,
            "delegation:token:*:delegate grit:repo:acme/widget:contents:read?ref=refs/heads/main",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grandchild}");
    let (_, grandchild_details) =
        introspect(&router, grandchild["access_token"].as_str().unwrap()).await;
    assert_eq!(grandchild_details["depth"], 2);
    assert_eq!(grandchild_details["parent_jti"], details["jti"]);
    assert_eq!(grandchild_details["root_jti"], root_jti);

    // Widening attempts are rejected:
    let denied_scopes = [
        // wider resource
        "delegation:token:*:delegate grit:repo:acme/*:contents:read?ref=refs/heads/*",
        // different action
        "delegation:token:*:delegate grit:repo:acme/widget:contents:write?ref=refs/heads/main",
        // constraint dropped
        "delegation:token:*:delegate grit:repo:acme/widget:contents:read",
        // constraint widened
        "grit:repo:acme/widget:contents:read?ref=refs/*",
        // wrong constraint value
        "grit:repo:acme/widget:contents:read?ref=refs/tags/main",
        // unknown type/action
        "grit:widget:acme/widget:contents:read",
        // other namespace
        "other:repo:acme/widget:contents:read",
        // empty scope
        "",
    ];
    for denied_scope in denied_scopes {
        let (status, error) =
            exchange(&router, None, &exchange_pairs(child_token, denied_scope)).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "scope {denied_scope}: {error}"
        );
        assert!(error["error"].is_string());
        assert!(error["error_description"].is_string());
    }

    // Audience widening is rejected, subset is allowed, omission inherits.
    let mut widening = exchange_pairs(root_token, scope);
    widening.push(("audience", "grit unknown"));
    let (status, error) = exchange(&router, None, &widening).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["error"], "invalid_target");

    let mut narrowed = exchange_pairs(root_token, scope);
    narrowed.push(("audience", "grit"));
    narrowed.push(("trace_id", "ignored"));
    let (status, narrowed_child) = exchange(&router, None, &narrowed).await;
    assert_eq!(status, StatusCode::OK, "{narrowed_child}");
    let (_, narrowed_details) =
        introspect(&router, narrowed_child["access_token"].as_str().unwrap()).await;
    assert_eq!(narrowed_details["aud"], json!(["grit"]));
    assert_eq!(narrowed_details["trace_id"], "trace-lineage");

    // Child expiry is clamped to parent expiry and ttl cannot extend it.
    let short_root = issue_root(
        &router,
        &json!({
            "subject": "user:alice",
            "capabilities": ["delegation:token:*:delegate", "grit:repo:acme/widget:contents:read"],
            "audience": "grit",
            "ttl_seconds": 2
        }),
    )
    .await;
    let mut clamped = exchange_pairs(
        short_root["access_token"].as_str().unwrap(),
        "delegation:token:*:delegate grit:repo:acme/widget:contents:read",
    );
    clamped.push(("ttl_seconds", "3000"));
    let (status, clamped_child) = exchange(&router, None, &clamped).await;
    assert_eq!(status, StatusCode::OK, "{clamped_child}");
    assert!(clamped_child["expires_in"].as_u64().unwrap() <= 2);

    // Actor token is verified and recorded in `act`.
    let mut with_actor = exchange_pairs(root_token, scope);
    with_actor.push(("actor_token", child_token));
    let (status, acted_child) = exchange(&router, None, &with_actor).await;
    assert_eq!(status, StatusCode::OK, "{acted_child}");
    let (_, acted_details) =
        introspect(&router, acted_child["access_token"].as_str().unwrap()).await;
    assert_eq!(acted_details["act"]["sub"], "user:alice");
    assert_eq!(acted_details["act"]["jti"], details["jti"]);

    let mut bad_actor = exchange_pairs(root_token, scope);
    bad_actor.push(("actor_token", "not-a-token"));
    let (status, error) = exchange(&router, None, &bad_actor).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");

    // Missing delegation capability in subject token blocks exchange.
    let no_delegation = issue_root(
        &router,
        &json!({
            "subject": "user:alice",
            "capabilities": ["grit:repo:acme/widget:contents:read"],
            "audience": "grit"
        }),
    )
    .await;
    let (status, error) = exchange(
        &router,
        None,
        &exchange_pairs(
            no_delegation["access_token"].as_str().unwrap(),
            "grit:repo:acme/widget:contents:read",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");

    // Dropping delegation makes a terminal token that cannot be exchanged further.
    let (status, terminal) = exchange(
        &router,
        None,
        &exchange_pairs(
            root_token,
            "grit:repo:acme/widget:contents:read?ref=refs/heads/main",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{terminal}");
    let terminal_token = terminal["access_token"].as_str().unwrap();
    let (status, error) = exchange(
        &router,
        None,
        &exchange_pairs(
            terminal_token,
            "grit:repo:acme/widget:contents:read?ref=refs/heads/main",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert!(
        error["error_description"]
            .as_str()
            .unwrap()
            .contains("delegation")
    );

    // Token exchange requires authentication when credentials are supplied.
    let (status, error) = exchange(
        &router,
        Some(&basic_header("grit", "wrong")),
        &exchange_pairs(root_token, scope),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{error}");
    assert_eq!(error["error"], "invalid_client");

    // Authenticated client service can exchange the same token via client_secret_post.
    let mut with_client_auth = exchange_pairs(root_token, scope);
    with_client_auth.push(("client_id", "grit"));
    with_client_auth.push(("client_secret", "grit-secret"));
    let (status, via_post) = exchange(&router, None, &with_client_auth).await;
    assert_eq!(status, StatusCode::OK, "{via_post}");

    // Other grant types are not supported.
    let (status, error) = exchange(
        &router,
        None,
        &[("grant_type", "client_credentials"), ("scope", scope)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["error"], "unsupported_grant_type");
}

#[tokio::test]
async fn exchange_respects_max_depth() {
    let router = app_with_limits(ADMIN, 3600, 1);
    setup_grit(&router).await;
    let root = issue_root(
        &router,
        &json!({
            "subject": "user:alice",
            "capabilities": ["delegation:token:*:delegate", "grit:repo:acme/widget:contents:read"],
            "audience": "grit"
        }),
    )
    .await;
    let token = root["access_token"].as_str().unwrap();
    let scope = "delegation:token:*:delegate grit:repo:acme/widget:contents:read";
    let (status, child) = exchange(&router, None, &exchange_pairs(token, scope)).await;
    assert_eq!(status, StatusCode::OK, "{child}");
    let (status, error) = exchange(
        &router,
        None,
        &exchange_pairs(child["access_token"].as_str().unwrap(), scope),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert!(
        error["error_description"]
            .as_str()
            .unwrap()
            .contains("depth")
    );
}

#[tokio::test]
async fn introspection_revocation_cascade_feed_and_self_revoke() {
    let router = app();
    setup_grit(&router).await;
    let root = issue_root(
        &router,
        &json!({
            "subject": "user:alice",
            "capabilities": ["delegation:token:*:delegate", "grit:repo:acme/widget:contents:read"],
            "audience": "grit",
            "trace_id": "trace-revocation"
        }),
    )
    .await;
    let root_token = root["access_token"].as_str().unwrap();
    let root_jti = root["jti"].as_str().unwrap();

    let scope = "delegation:token:*:delegate grit:repo:acme/widget:contents:read";
    let (_, child) = exchange(&router, None, &exchange_pairs(root_token, scope)).await;
    let child_token = child["access_token"].as_str().unwrap();
    let (_, grandchild) = exchange(&router, None, &exchange_pairs(child_token, scope)).await;
    let grandchild_token = grandchild["access_token"].as_str().unwrap();
    let (_, child_details) = introspect(&router, child_token).await;
    let (_, grandchild_details) = introspect(&router, grandchild_token).await;

    // Introspection requires client authentication.
    let (status, _, body) = send(
        &router,
        form_request("/oauth/introspect", &[("token", root_token)], None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"],
        "invalid_client"
    );
    // Malformed token returns active false.
    let (_, inactive) = introspect(&router, "garbage").await;
    assert_eq!(inactive, json!({"active": false}));

    // Revoke the middle child; descendants cascade, ancestors stay active.
    let (status, body) =
        revoke_service(&router, &basic_header("grit", "grit-secret"), child_token).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());
    let (_, root_info) = introspect(&router, root_token).await;
    assert_eq!(root_info["active"], true);
    let (_, child_info) = introspect(&router, child_token).await;
    assert_eq!(child_info["active"], false);
    let (_, grandchild_info) = introspect(&router, grandchild_token).await;
    assert_eq!(grandchild_info["active"], false);

    // Revoked tokens cannot be exchanged.
    let (status, error) = exchange(&router, None, &exchange_pairs(child_token, scope)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert!(
        error["error_description"]
            .as_str()
            .unwrap()
            .contains("revoked")
    );

    // Revocation feed exposes the revoked child and grandchild.
    let (status, feed) = json_body(
        &router,
        request(Method::GET, "/api/v1/revocations?since=0")
            .header(header::AUTHORIZATION, basic_header("grit", "grit-secret"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let entries = feed.as_array().unwrap();
    assert_eq!(entries.len(), 2, "{feed}");
    assert!(
        entries
            .iter()
            .any(|entry| entry["jti"] == child_details["jti"])
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry["jti"] == grandchild_details["jti"])
    );
    assert!(entries.iter().all(|entry| entry["root_jti"] == root_jti));
    let timestamp = entries[0]["revoked_at"].as_u64().unwrap();
    let (_, later) = json_body(
        &router,
        request(
            Method::GET,
            &format!("/api/v1/revocations?since={}", timestamp + 1),
        )
        .header(header::AUTHORIZATION, basic_header("grit", "grit-secret"))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(later, json!([]));

    // Revocation feed requires service auth.
    let (status, _, _) = send(
        &router,
        request(Method::GET, "/api/v1/revocations?since=0")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Revoking the root cascades to descendants. Unknown tokens still return 200.
    let (status, _) =
        revoke_service(&router, &basic_header("grit", "grit-secret"), root_token).await;
    assert_eq!(status, StatusCode::OK);
    let (_, root_info) = introspect(&router, root_token).await;
    assert_eq!(root_info["active"], false);
    let (status, _) =
        revoke_service(&router, &basic_header("grit", "grit-secret"), "unknown").await;
    assert_eq!(status, StatusCode::OK);

    // A bearer token may revoke itself, but not another token.
    let fresh = issue_root(
        &router,
        &json!({
            "subject": "user:alice",
            "capabilities": ["delegation:token:*:delegate"],
            "audience": "grit"
        }),
    )
    .await;
    let fresh_token = fresh["access_token"].as_str().unwrap();
    let (status, _) = revoke_service(&router, &format!("Bearer {fresh_token}"), root_token).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = revoke_service(&router, &format!("Bearer {fresh_token}"), fresh_token).await;
    assert_eq!(status, StatusCode::OK);
    let (_, fresh_info) = introspect(&router, fresh_token).await;
    assert_eq!(fresh_info["active"], false);

    // A service that does not own the token's namespace or issuance is denied.
    create_service(&router, "other", None, Some("other-secret")).await;
    let foreign = issue_root(
        &router,
        &json!({
            "subject": "user:alice",
            "capabilities": ["delegation:token:*:delegate"],
            "audience": "grit"
        }),
    )
    .await;
    let (status, _) = revoke_service(
        &router,
        &basic_header("other", "other-secret"),
        foreign["access_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // No credentials at all is unauthorized.
    let (status, _, _) = send(
        &router,
        form_request(
            "/oauth/revoke",
            &[("token", foreign["access_token"].as_str().unwrap())],
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn expired_tokens_are_inactive_and_cannot_be_exchanged() {
    let router = app();
    setup_grit(&router).await;
    let root = issue_root(
        &router,
        &json!({
            "subject": "user:alice",
            "capabilities": ["delegation:token:*:delegate", "grit:repo:acme/widget:contents:read"],
            "audience": "grit",
            "ttl_seconds": 1
        }),
    )
    .await;
    let token = root["access_token"].as_str().unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let (_, details) = introspect(&router, token).await;
    assert_eq!(details["active"], false);
    let (status, error) = exchange(
        &router,
        None,
        &exchange_pairs(token, "grit:repo:acme/widget:contents:read"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
}

#[tokio::test]
async fn metrics_endpoint_exposes_counters_and_active_gauge() {
    let router = app();
    let initial = {
        let (status, headers, body) = send(
            &router,
            request(Method::GET, "/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            headers
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("text/plain; version=0.0.4")
        );
        String::from_utf8(body).unwrap()
    };
    assert!(initial.contains("whittle_issued_total 0"));
    assert!(initial.contains("whittle_tokens_active 0"));
    assert!(initial.contains("whittle_introspections_total{active=\"true\"} 0"));

    setup_grit(&router).await;
    let root = issue_root(
        &router,
        &json!({
            "subject": "user:alice",
            "capabilities": ["delegation:token:*:delegate", "grit:repo:acme/widget:contents:read"],
            "audience": "grit"
        }),
    )
    .await;
    let token = root["access_token"].as_str().unwrap();
    let (_, child) = exchange(
        &router,
        None,
        &exchange_pairs(token, "grit:repo:acme/widget:contents:read"),
    )
    .await;
    let _ = introspect(&router, token).await;
    let _ = introspect(&router, "garbage").await;
    let _ = exchange(
        &router,
        None,
        &exchange_pairs(token, "grit:repo:acme/widget:contents:write"),
    )
    .await;
    let _ = revoke_service(
        &router,
        &basic_header("grit", "grit-secret"),
        child["access_token"].as_str().unwrap(),
    )
    .await;

    let (_, _, body) = send(
        &router,
        request(Method::GET, "/metrics")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let text = String::from_utf8(body).unwrap();
    assert!(text.contains("whittle_issued_total 1"), "{text}");
    assert!(text.contains("whittle_exchanges_total 1"), "{text}");
    assert!(text.contains("whittle_exchange_denied_total 1"), "{text}");
    assert!(
        text.contains("whittle_introspections_total{active=\"true\"} 1"),
        "{text}"
    );
    assert!(
        text.contains("whittle_introspections_total{active=\"false\"} 1"),
        "{text}"
    );
    assert!(text.contains("whittle_revocations_total 1"), "{text}");
    assert!(text.contains("whittle_tokens_active 1"), "{text}");
}

#[tokio::test]
async fn bootstrap_file_loads_idempotently_and_updates_secrets() {
    let directory = tempfile::tempdir().unwrap();
    let bootstrap_path = directory.path().join("bootstrap.json");
    let database_path = directory.path().join("whittle.db");
    let key_path = directory.path().join("key.pem");

    std::fs::write(
        &bootstrap_path,
        json!({
            "services": [
                {"name": "grit", "namespace": "grit", "client_secret": "first"},
                {"name": "ci", "client_secret": "ci-secret"}
            ]
        })
        .to_string(),
    )
    .unwrap();

    let store = Store::open(&database_path).unwrap();
    let keys = KeyPair::load_or_generate(&key_path).unwrap();
    let core = Whittle::new(store, keys, ISSUER.into(), 3600, 4);
    whittle::config::load_bootstrap(&core, &bootstrap_path).unwrap();
    assert!(core.authenticate_service("grit", "first").is_ok());
    assert_eq!(
        core.authenticate_service("ci", "ci-secret")
            .unwrap()
            .namespace,
        "ci"
    );

    // Loading again with a changed secret updates it; omitting the secret keeps the existing one.
    std::fs::write(
        &bootstrap_path,
        json!({
            "services": [
                {"name": "grit", "client_secret": "second"},
                {"name": "ci"}
            ]
        })
        .to_string(),
    )
    .unwrap();
    whittle::config::load_bootstrap(&core, &bootstrap_path).unwrap();
    assert!(core.authenticate_service("grit", "second").is_ok());
    assert!(core.authenticate_service("grit", "first").is_err());
    assert!(core.authenticate_service("ci", "ci-secret").is_ok());

    // A new bootstrap service requires an explicit secret.
    std::fs::write(
        &bootstrap_path,
        json!({"services": [{"name": "fresh"}]}).to_string(),
    )
    .unwrap();
    assert!(whittle::config::load_bootstrap(&core, &bootstrap_path).is_err());

    // Key file survives reload with the same kid and DB persists across reopen.
    let kid = core.keys().kid().to_string();
    drop(core);
    let store = Store::open(&database_path).unwrap();
    let keys = KeyPair::load_or_generate(&key_path).unwrap();
    assert_eq!(keys.kid(), kid);
    assert!(store.find_service("grit").unwrap().is_some());
}

#[tokio::test]
async fn key_file_private_permissions_and_jwks_shape() {
    let directory = tempfile::tempdir().unwrap();
    let key_path = directory.path().join("whittle-key.pem");
    let key = KeyPair::load_or_generate(&key_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let jwks = key.jwks();
    assert_eq!(jwks["keys"][0]["kty"], "OKP");
    assert_eq!(jwks["keys"][0]["crv"], "Ed25519");
    assert_eq!(jwks["keys"][0]["alg"], "EdDSA");
    assert_eq!(jwks["keys"][0]["kid"], key.kid());
    assert_eq!(jwks["keys"][0]["x"], key.public_key_b64());
}

#[tokio::test]
async fn service_can_revoke_token_by_jti_and_cascade() {
    let router = app();
    setup_grit(&router).await;
    let root = issue_root(
        &router,
        &json!({
            "subject": "job:7",
            "capabilities": ["delegation:token:*:delegate", "grit:repo:acme/widget:contents:read"],
            "audience": "grit"
        }),
    )
    .await;
    let root_token = root["access_token"].as_str().unwrap();
    let root_jti = root["jti"].as_str().unwrap();
    let scope = "delegation:token:*:delegate grit:repo:acme/widget:contents:read";
    let (_, child) = exchange(&router, None, &exchange_pairs(root_token, scope)).await;
    let child_token = child["access_token"].as_str().unwrap();

    let (status, _) = json_body(
        &router,
        request(Method::POST, "/api/v1/revocations")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, basic_header("grit", "grit-secret"))
            .body(Body::from(json!({ "jti": root_jti }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, root_info) = introspect(&router, root_token).await;
    assert_eq!(root_info["active"], false);
    let (_, child_info) = introspect(&router, child_token).await;
    assert_eq!(child_info["active"], false);

    // Another service may not revoke a token outside its namespace.
    let (_, created) = create_service(&router, "other", Some("other"), Some("other-secret")).await;
    assert_eq!(created["namespace"], "other");
    let fresh = issue_root(
        &router,
        &json!({
            "subject": "job:8",
            "capabilities": ["delegation:token:*:delegate"],
            "audience": "grit"
        }),
    )
    .await;
    let fresh_jti = fresh["jti"].as_str().unwrap();
    let (status, _) = json_body(
        &router,
        request(Method::POST, "/api/v1/revocations")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, basic_header("other", "other-secret"))
            .body(Body::from(json!({ "jti": fresh_jti }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

// Unused helper retained to make header values explicit if a test needs them.
#[allow(dead_code)]
fn bearer(value: &str) -> HeaderValue {
    HeaderValue::from_str(&format!("Bearer {value}")).unwrap()
}
