use std::net::SocketAddr;
use std::path::PathBuf;

use std::collections::HashMap;

use axum::Json;
use axum::Router;
use axum::extract::Query;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};

const ISSUER: &str = "http://127.0.0.1:18082";
const OIDC_KID: &str = "dev-key";
const OIDC_SEED: [u8; 32] = [7; 32];
const HOOK_SEED: [u8; 32] = [11; 32];

#[derive(Parser)]
#[command(about = "Local development OIDC/JWKS helper for grit; never use in production")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the local discovery document and JWKS.
    Serve {
        #[arg(long, default_value_t = 18082)]
        port: u16,
    },
    /// Print a signed development access token.
    Token {
        #[arg(long, default_value = "alice")]
        sub: String,
        #[arg(long = "scope", value_delimiter = ' ')]
        scopes: Vec<String>,
        #[arg(long, default_value_t = 3600)]
        ttl: u64,
    },
    /// Write a CLI token-store file containing a development token.
    TokenStore {
        #[arg(long)]
        path: PathBuf,
        #[arg(long, default_value = "alice")]
        sub: String,
        #[arg(long = "scope", value_delimiter = ' ')]
        scopes: Vec<String>,
        #[arg(long, default_value_t = 3600)]
        ttl: u64,
    },
    /// Write the deterministic local hook signing key pair into a directory.
    HookKeys {
        #[arg(long)]
        dir: PathBuf,
    },
}

fn default_scopes() -> Vec<String> {
    [
        "org:read",
        "org:manage",
        "repo:create",
        "repo:manage",
        "repo:read",
        "repo:write",
        "repo:maintain",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

fn oidc_signing_key() -> SigningKey {
    SigningKey::from_bytes(&OIDC_SEED)
}

fn jwk() -> Value {
    let public = oidc_signing_key().verifying_key().to_bytes();
    json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": OIDC_KID,
            "alg": "EdDSA",
            "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(public),
        }]
    })
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn make_token(
    sub: &str,
    scopes: &[String],
    ttl: u64,
) -> Result<String, Box<dyn std::error::Error>> {
    let key = oidc_signing_key();
    let der = key.to_pkcs8_der()?.as_bytes().to_vec();
    let encoding = EncodingKey::from_ed_der(&der);
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(OIDC_KID.to_string());
    let now = unix_now();
    let scopes = if scopes.is_empty() {
        default_scopes()
    } else {
        scopes.to_vec()
    };
    let claims = json!({
        "iss": ISSUER,
        "sub": sub,
        "aud": "grit",
        "exp": now.saturating_add(ttl),
        "iat": now,
        "jti": uuid::Uuid::new_v4().to_string(),
        "client_id": "cli",
        "scope": scopes.join(" "),
        "roles": [],
        "groups": [],
    });
    Ok(encode(&header, &claims, &encoding)?)
}

fn write_hook_keys(dir: &PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(dir)?;
    let signing = SigningKey::from_bytes(&HOOK_SEED);
    let private = signing.to_pkcs8_pem(LineEnding::LF)?;
    let public = signing.verifying_key().to_public_key_pem(LineEnding::LF)?;
    std::fs::write(dir.join("hook-private.pem"), private.as_bytes())?;
    std::fs::write(dir.join("hook-public.pem"), public.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            dir.join("hook-private.pem"),
            std::fs::Permissions::from_mode(0o600),
        )?;
    }
    Ok(())
}

fn write_token_store(
    path: &PathBuf,
    sub: &str,
    scopes: &[String],
    ttl: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let token = make_token(sub, scopes, ttl)?;
    let effective_scopes = if scopes.is_empty() {
        default_scopes()
    } else {
        scopes.to_vec()
    };
    let store = json!({
        ISSUER: {
            "issuer": ISSUER,
            "client_id": "cli",
            "audience": "grit",
            "access_token": token,
            "refresh_token": null,
            "expires_at": unix_now().saturating_add(ttl),
            "token_endpoint": format!("{ISSUER}/token"),
            "revocation_endpoint": null,
            "scopes": effective_scopes,
        }
    });
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, serde_json::to_vec_pretty(&store)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

async fn authorize(Query(query): Query<HashMap<String, String>>) -> Redirect {
    let redirect_uri = query.get("redirect_uri").cloned().unwrap_or_default();
    let state = query.get("state").cloned().unwrap_or_default();
    let separator = if redirect_uri.contains('?') { '&' } else { '?' };
    Redirect::to(&format!(
        "{redirect_uri}{separator}code=dev-code&state={state}"
    ))
}

async fn token() -> impl IntoResponse {
    match make_token("alice", &[], 3600) {
        Ok(access_token) => (
            StatusCode::OK,
            Json(json!({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": 3600,
            })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("token error: {error}"),
        )
            .into_response(),
    }
}

async fn serve(port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let router = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|| async {
                Json(json!({
                    "issuer": ISSUER,
                    "jwks_uri": format!("{ISSUER}/jwks"),
                    "authorization_endpoint": format!("{ISSUER}/authorize"),
                    "token_endpoint": format!("{ISSUER}/token"),
                    "device_authorization_endpoint": format!("{ISSUER}/device"),
                    "revocation_endpoint": format!("{ISSUER}/revoke"),
                }))
            }),
        )
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .route("/jwks", get(|| async { Json(jwk()) }));
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!("local OIDC issuer listening on {ISSUER}");
    axum::serve(listener, router).await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve { port } => serve(port).await,
        Command::Token { sub, scopes, ttl } => {
            println!("{}", make_token(&sub, &scopes, ttl)?);
            Ok(())
        }
        Command::TokenStore {
            path,
            sub,
            scopes,
            ttl,
        } => {
            write_token_store(&path, &sub, &scopes, ttl)?;
            println!("wrote local token store to {}", path.display());
            Ok(())
        }
        Command::HookKeys { dir } => {
            write_hook_keys(&dir)?;
            println!("wrote local hook keys to {}", dir.display());
            Ok(())
        }
    }
}
