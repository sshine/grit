//! CLI arguments, configuration and bootstrap loading.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use clap::{Parser, Subcommand};
use serde::Deserialize;
use tracing_subscriber::EnvFilter;

use crate::core::{DEFAULT_MAX_DEPTH, DEFAULT_MAX_TTL_SECONDS, Whittle};
use crate::oidc::OidcConfig;
use crate::server::{AppState, build_router};
use crate::store::Store;
use crate::token::KeyPair;
use crate::ui::UiConfig;

/// Whittle: a stand-alone capability token issuance and attenuation service.
#[derive(Debug, Parser)]
#[command(name = "whittle", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the HTTP server.
    Serve(ServeArgs),
}

#[derive(Debug, clap::Args)]
pub struct ServeArgs {
    /// Socket address to bind.
    #[arg(long, env = "WHITTLE_BIND", default_value = "127.0.0.1:8080")]
    pub bind: SocketAddr,
    /// SQLite database path.
    #[arg(long, env = "WHITTLE_DATABASE", default_value = "whittle.db")]
    pub database: PathBuf,
    /// Issuer URL used in `iss` claims, discovery and JWKS URLs.
    #[arg(long, env = "WHITTLE_ISSUER", default_value = "http://127.0.0.1:8080")]
    pub issuer: String,
    /// PKCS#8 PEM Ed25519 signing key path (generated if absent).
    #[arg(long, env = "WHITTLE_KEY_FILE", default_value = "whittle-key.pem")]
    pub key_file: PathBuf,
    /// Bearer token protecting the admin service API. Admin API is disabled when unset.
    #[arg(long, env = "WHITTLE_ADMIN_TOKEN")]
    pub admin_token: Option<String>,
    /// JSON file describing bootstrap services.
    #[arg(long, env = "WHITTLE_BOOTSTRAP")]
    pub bootstrap: Option<PathBuf>,
    /// Log filter (for example `info` or `whittle=debug`).
    #[arg(long, env = "WHITTLE_LOG")]
    pub log: Option<String>,
    /// Maximum token lifetime in seconds.
    #[arg(
        long,
        env = "WHITTLE_MAX_TTL_SECONDS",
        default_value_t = DEFAULT_MAX_TTL_SECONDS
    )]
    pub max_ttl_seconds: u64,
    /// Maximum delegation depth.
    #[arg(
        long,
        env = "WHITTLE_MAX_DEPTH",
        default_value_t = DEFAULT_MAX_DEPTH
    )]
    pub max_depth: u32,
    /// OIDC issuer for the browser UI, for example https://zitadel.shine.town.
    #[arg(long, env = "WHITTLE_OIDC_ISSUER")]
    pub oidc_issuer: Option<String>,
    /// OIDC client id for the browser UI.
    #[arg(long, env = "WHITTLE_OIDC_CLIENT_ID")]
    pub oidc_client_id: Option<String>,
    /// OIDC client secret for the browser UI.
    #[arg(long, env = "WHITTLE_OIDC_CLIENT_SECRET")]
    pub oidc_client_secret: Option<String>,
    /// Public OIDC callback URL, for example https://whittle.shine.town/auth/callback.
    #[arg(long, env = "WHITTLE_OIDC_REDIRECT_URL")]
    pub oidc_redirect_url: Option<String>,
    /// Claim in the ID token that carries group or role names.
    #[arg(long, env = "WHITTLE_OIDC_GROUPS_CLAIM", default_value = "groups")]
    pub oidc_groups_claim: String,
    /// Comma-separated groups allowed to view the UI. Empty allows any authenticated user.
    #[arg(long, env = "WHITTLE_OIDC_ALLOWED_GROUPS", value_delimiter = ',')]
    pub oidc_allowed_groups: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct BootstrapFile {
    services: Vec<BootstrapService>,
}

#[derive(Debug, Deserialize)]
struct BootstrapService {
    name: String,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
}

/// Initialize tracing from `--log`/`WHITTLE_LOG`.
pub fn init_tracing(log: Option<&str>) {
    let filter = match log {
        Some(value) => EnvFilter::try_new(value).unwrap_or_else(|_| EnvFilter::new("info")),
        None => EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
    };
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

/// Load bootstrap services idempotently.
pub fn load_bootstrap(core: &Whittle, path: &Path) -> Result<()> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading bootstrap file {}", path.display()))?;
    let bootstrap: BootstrapFile = serde_json::from_str(&text)
        .with_context(|| format!("parsing bootstrap file {}", path.display()))?;
    for service in bootstrap.services {
        core.upsert_bootstrap_service(
            &service.name,
            service.namespace.as_deref(),
            service.client_secret.as_deref(),
        )
        .with_context(|| format!("bootstrapping service `{}`", service.name))?;
        tracing::info!(service = %service.name, "bootstrapped service");
    }
    Ok(())
}

/// Run the `whittle serve` command.
pub async fn serve(args: ServeArgs) -> Result<()> {
    init_tracing(args.log.as_deref());
    if args.issuer.trim().is_empty() {
        bail!("issuer must not be empty");
    }
    if args.max_ttl_seconds == 0 {
        bail!("max TTL must be at least one second");
    }
    let store = Store::open(&args.database)
        .with_context(|| format!("opening database {}", args.database.display()))?;
    let keys = KeyPair::load_or_generate(&args.key_file)
        .with_context(|| format!("loading signing key {}", args.key_file.display()))?;
    tracing::info!(kid = %keys.kid(), "signing key ready");
    let core = Whittle::new(
        store,
        keys,
        args.issuer.clone(),
        args.max_ttl_seconds,
        args.max_depth,
    );
    if let Some(path) = &args.bootstrap {
        load_bootstrap(&core, path)?;
    }
    if let Ok(secret) = std::env::var("WHITTLE_BOOTSTRAP_SERVICE_SECRET") {
        let secret = secret.trim();
        if !secret.is_empty() {
            let name = std::env::var("WHITTLE_BOOTSTRAP_SERVICE_NAME")
                .unwrap_or_else(|_| "grit".to_string());
            let namespace = std::env::var("WHITTLE_BOOTSTRAP_SERVICE_NAMESPACE")
                .unwrap_or_else(|_| name.clone());
            core.upsert_bootstrap_service(&name, Some(&namespace), Some(secret))
                .with_context(|| format!("bootstrapping service `{name}` from environment"))?;
            tracing::info!(service = %name, "bootstrapped service from environment");
        }
    }
    let mut state = AppState::new(core, args.admin_token.clone());
    let oidc_configured = args.oidc_issuer.is_some()
        || args.oidc_client_id.is_some()
        || args.oidc_client_secret.is_some()
        || args.oidc_redirect_url.is_some();
    if oidc_configured {
        let issuer = required_oidc(args.oidc_issuer.as_deref(), "WHITTLE_OIDC_ISSUER")?;
        let client_id = required_oidc(args.oidc_client_id.as_deref(), "WHITTLE_OIDC_CLIENT_ID")?;
        let client_secret = required_oidc(
            args.oidc_client_secret.as_deref(),
            "WHITTLE_OIDC_CLIENT_SECRET",
        )?;
        let redirect_url = required_oidc(
            args.oidc_redirect_url.as_deref(),
            "WHITTLE_OIDC_REDIRECT_URL",
        )?;
        let allowed_groups = args
            .oidc_allowed_groups
            .into_iter()
            .map(|group| group.trim().to_string())
            .filter(|group| !group.is_empty())
            .collect::<Vec<_>>();
        let oidc = OidcConfig::new(
            issuer,
            client_id,
            client_secret,
            redirect_url,
            args.oidc_groups_claim,
            allowed_groups,
        )
        .context("building OIDC HTTP client")?;
        state = state.with_ui(UiConfig { oidc });
    }
    let router = build_router(state);
    let listener = tokio::net::TcpListener::bind(args.bind)
        .await
        .with_context(|| format!("binding {}", args.bind))?;
    tracing::info!(
        bind = %args.bind,
        issuer = %args.issuer,
        database = %args.database.display(),
        admin_api = args.admin_token.is_some(),
        ui_oidc = oidc_configured,
        "whittle listening"
    );
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serving HTTP")?;
    Ok(())
}

fn required_oidc<'a>(value: Option<&'a str>, name: &str) -> Result<&'a str> {
    match value.map(str::trim) {
        Some(value) if !value.is_empty() => Ok(value),
        _ => bail!("{name} is required when the Whittle browser UI is configured"),
    }
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

/// Run the CLI.
pub async fn run() -> Result<()> {
    let cli = <Cli as Parser>::parse();
    match cli.command {
        Command::Serve(args) => serve(args).await,
    }
}
