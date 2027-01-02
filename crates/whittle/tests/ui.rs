use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Form, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::EncodePrivateKey as _;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use whittle::{AppState, KeyPair, OidcConfig, Store, TokenRecord, UiConfig, Whittle};

const CLIENT_SECRET: &str = "oidc-client-secret-never-render";
const REDIRECT_URL: &str = "https://whittle.shine.town/auth/callback";

#[derive(Clone)]
struct FakeOidc {
    issuer: String,
    signing: Arc<SigningKey>,
    nonce: Arc<Mutex<Option<String>>>,
    groups: Arc<Mutex<Vec<String>>>,
}

async fn fake_discovery(State(state): State<FakeOidc>) -> Json<Value> {
    Json(json!({
        "issuer": state.issuer,
        "authorization_endpoint": format!("{}/authorize", state.issuer),
        "token_endpoint": format!("{}/token", state.issuer),
        "jwks_uri": format!("{}/jwks", state.issuer),
    }))
}

async fn fake_jwks(State(state): State<FakeOidc>) -> Json<Value> {
    let public = state.signing.verifying_key().to_bytes();
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public);
    Json(json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "fake-oidc-key",
            "alg": "EdDSA",
            "use": "sig",
            "x": x,
        }]
    }))
}

async fn fake_token(
    State(state): State<FakeOidc>,
    Form(form): Form<HashMap<String, String>>,
) -> Json<Value> {
    assert_eq!(form.get("code").map(String::as_str), Some("good-code"));
    let nonce = state
        .nonce
        .lock()
        .expect("nonce lock")
        .clone()
        .expect("nonce set");
    let groups = state.groups.lock().expect("groups lock").clone();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let claims = json!({
        "iss": state.issuer,
        "aud": "whittle-client",
        "sub": "user-123",
        "name": "Simon Shine",
        "email": "simon@example.com",
        "groups": groups,
        "nonce": nonce,
        "iat": now,
        "exp": now + 600,
    });
    let der = state
        .signing
        .to_pkcs8_der()
        .expect("pkcs8")
        .as_bytes()
        .to_vec();
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("fake-oidc-key".to_string());
    let id_token = encode(&header, &claims, &EncodingKey::from_ed_der(&der)).expect("sign");
    Json(json!({
        "access_token": "provider-access-token",
        "token_type": "Bearer",
        "id_token": id_token,
    }))
}

async fn fake_oidc() -> FakeOidc {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake OIDC");
    let address = listener.local_addr().expect("fake address");
    let state = FakeOidc {
        issuer: format!("http://{address}"),
        signing: Arc::new(SigningKey::from_bytes(&[7_u8; 32])),
        nonce: Arc::new(Mutex::new(None)),
        groups: Arc::new(Mutex::new(vec!["cluster-admin".to_string()])),
    };
    let router = Router::new()
        .route("/.well-known/openid-configuration", get(fake_discovery))
        .route("/jwks", get(fake_jwks))
        .route("/token", post(fake_token))
        .with_state(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    state
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs()
}

fn record(jti: &str, parent: Option<&str>, root: &str, expires_at: u64) -> TokenRecord {
    TokenRecord {
        jti: jti.to_string(),
        parent_jti: parent.map(str::to_string),
        root_jti: root.to_string(),
        subject: "<script>alert(1)</script>".to_string(),
        audience: vec!["grit".to_string()],
        capabilities: vec![
            "grit:repo:acme/widget:contents:read".to_string(),
            "delegation:token:*:delegate".to_string(),
        ],
        scope: "delegation:token:*:delegate grit:repo:acme/widget:contents:read".to_string(),
        issued_by: "grit".to_string(),
        depth: if parent.is_some() { 1 } else { 0 },
        issued_at: now().saturating_sub(30),
        expires_at,
        revoked_at: None,
        trace_id: Some("trace-123".to_string()),
        act: None,
    }
}

struct TestApp {
    router: Router,
    oidc: FakeOidc,
}

async fn test_app() -> TestApp {
    let oidc = fake_oidc().await;
    let store = Store::open_in_memory().expect("store");
    store
        .create_service("grit", "grit", &whittle::util::hash_secret("secret"))
        .expect("service");
    store
        .put_schema(&whittle::Schema {
            namespace: "grit".to_string(),
            resource_types: vec![
                whittle::schema::ResourceType {
                    name: "org".to_string(),
                    parent: None,
                },
                whittle::schema::ResourceType {
                    name: "repo".to_string(),
                    parent: Some("org".to_string()),
                },
            ],
            actions: vec!["contents:read".to_string(), "contents:write".to_string()],
            constraints: vec![whittle::schema::ConstraintSchema {
                name: "ref".to_string(),
                kind: whittle::ConstraintKind::Glob,
            }],
        })
        .expect("schema");
    let current = now();
    let root = record("root-token", None, "root-token", current + 3600);
    let mut expired = record(
        "expired-token",
        Some("root-token"),
        "root-token",
        current - 10,
    );
    expired.subject = "expired-subject".to_string();
    let mut revoked = record(
        "revoked-token",
        Some("root-token"),
        "root-token",
        current + 3600,
    );
    revoked.revoked_at = Some(current - 5);
    revoked.subject = "revoked-subject".to_string();
    for token in [root, expired, revoked] {
        store.insert_token(&token).expect("token");
    }
    TestApp {
        router: app(store, oidc.clone()),
        oidc,
    }
}

fn app(store: Store, oidc: FakeOidc) -> Router {
    let keys = KeyPair::from_seed([9_u8; 32]);
    let core = Whittle::new(store, keys, "http://whittle.test".to_string(), 3600, 4);
    let config = OidcConfig::new(
        oidc.issuer.clone(),
        "whittle-client",
        CLIENT_SECRET,
        REDIRECT_URL,
        "groups",
        vec!["cluster-admin".to_string()],
    )
    .expect("OIDC config");
    whittle::build_router(AppState::new(core, None).with_ui(UiConfig { oidc: config }))
}

fn request(method: Method, uri: &str) -> axum::http::request::Builder {
    Request::builder().method(method).uri(uri)
}

async fn send(
    router: &Router,
    request: Request<axum::body::Body>,
) -> (StatusCode, HeaderMap, String) {
    let response = router.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body");
    (status, headers, String::from_utf8_lossy(&bytes).to_string())
}

fn header_value(headers: &HeaderMap, name: header::HeaderName) -> String {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn cookie_pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap_or("").to_string()
}

async fn sign_in(router: &Router, oidc: &FakeOidc, return_to: &str) -> String {
    let login_uri = format!(
        "/login?return_to={}",
        url::form_urlencoded::byte_serialize(return_to.as_bytes()).collect::<String>()
    );
    let (status, headers, _) = send(
        router,
        request(Method::GET, &login_uri)
            .body(axum::body::Body::empty())
            .expect("login request"),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = header_value(&headers, header::LOCATION);
    let authorization_url = url::Url::parse(&location).expect("authorization URL");
    let pairs: HashMap<String, String> = authorization_url.query_pairs().into_owned().collect();
    let nonce = pairs.get("nonce").expect("nonce").clone();
    let state = pairs.get("state").expect("state").clone();
    *oidc.nonce.lock().expect("nonce lock") = Some(nonce);
    let state_cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("whittle_oidc_state="))
        .expect("state cookie");
    assert!(state_cookie.contains("HttpOnly"));
    assert!(state_cookie.contains("Secure"));
    assert!(state_cookie.contains("SameSite=Lax"));
    let callback_uri = format!("/auth/callback?code=good-code&state={state}");
    let (status, headers, body) = send(
        router,
        request(Method::GET, &callback_uri)
            .header(header::COOKIE, cookie_pair(state_cookie))
            .body(axum::body::Body::empty())
            .expect("callback request"),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(header_value(&headers, header::LOCATION), return_to);
    let session_cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("whittle_session="))
        .expect("session cookie");
    assert!(session_cookie.contains("HttpOnly"));
    assert!(session_cookie.contains("Secure"));
    assert!(session_cookie.contains("SameSite=Lax"));
    cookie_pair(session_cookie)
}

#[tokio::test]
async fn ui_requires_oidc_session() {
    let app = test_app().await;
    let (status, headers, _) = send(
        &app.router,
        request(Method::GET, "/")
            .body(axum::body::Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        header_value(&headers, header::LOCATION),
        "/login?return_to=%2F"
    );
}

#[tokio::test]
async fn oidc_login_shows_active_and_total_totals() {
    let app = test_app().await;
    let session = sign_in(&app.router, &app.oidc, "/services").await;

    let (status, headers, body) = send(
        &app.router,
        request(Method::GET, "/")
            .header(header::COOKIE, &session)
            .body(axum::body::Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Active JWTs right now"));
    assert!(body.contains("Active JWTs right now</div><div class=\"stat-value\">1</div>"));
    assert!(body.contains("Total issued JWTs</div><div class=\"stat-value\">3</div>"));
    assert!(body.contains("Revoked</div><div class=\"stat-value\">1</div>"));
    assert!(body.contains("Expired</div><div class=\"stat-value\">1</div>"));
    assert!(body.contains("Simon Shine"));
    assert!(body.contains("cluster-admin"));
    assert!(body.contains("Service"));
    assert!(!body.contains(CLIENT_SECRET));
    assert!(!body.contains("provider-access-token"));
    assert!(!body.contains("<script>alert(1)</script>"));
    assert!(body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert_eq!(header_value(&headers, header::CACHE_CONTROL), "no-store");
    assert!(header_value(&headers, header::CONTENT_SECURITY_POLICY).contains("default-src 'none'"));
}

#[tokio::test]
async fn overview_pages_and_logout_work() {
    let app = test_app().await;
    let session = sign_in(&app.router, &app.oidc, "/services").await;
    for (uri, expected) in [
        ("/services", "Configured schema"),
        ("/services/grit", "contents:read"),
        ("/capabilities", "Built-in delegation"),
        ("/tokens", "Issued JWTs"),
        ("/tokens/root-token", "Lineage"),
        ("/revocations", "revoked-token"),
    ] {
        let (status, _, body) = send(
            &app.router,
            request(Method::GET, uri)
                .header(header::COOKIE, &session)
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert!(body.contains(expected), "{uri}: {body}");
        assert!(!body.contains(CLIENT_SECRET));
    }

    let (status, headers, _) = send(
        &app.router,
        request(Method::POST, "/logout")
            .header(header::COOKIE, &session)
            .body(axum::body::Body::empty())
            .expect("logout"),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(header_value(&headers, header::LOCATION), "/login");
    let (status, _, _) = send(
        &app.router,
        request(Method::GET, "/")
            .header(header::COOKIE, &session)
            .body(axum::body::Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn group_check_denies_unauthorized_user() {
    let app = test_app().await;
    *app.oidc.groups.lock().expect("groups lock") = vec!["viewer".to_string()];
    let (status, headers, _) = send(
        &app.router,
        request(Method::GET, "/login?return_to=%2F")
            .body(axum::body::Body::empty())
            .expect("login"),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = header_value(&headers, header::LOCATION);
    let authorization_url = url::Url::parse(&location).expect("authorization URL");
    let pairs: HashMap<String, String> = authorization_url.query_pairs().into_owned().collect();
    *app.oidc.nonce.lock().expect("nonce lock") = Some(pairs["nonce"].clone());
    let state = &pairs["state"];
    let state_cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("whittle_oidc_state="))
        .expect("state cookie");
    let (status, headers, body) = send(
        &app.router,
        request(
            Method::GET,
            &format!("/auth/callback?code=good-code&state={state}"),
        )
        .header(header::COOKIE, cookie_pair(state_cookie))
        .body(axum::body::Body::empty())
        .expect("callback"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("Access denied"));
    assert!(
        !headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| value.starts_with("whittle_session="))
    );
}
