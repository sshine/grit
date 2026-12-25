use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use clap::{Parser, Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::DecodePrivateKey as _;
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener as TokioTcpListener;
use url::Url;

use crate::config::ServerConfig;

const DEFAULT_SERVER: &str = "http://127.0.0.1:8081";
const REFRESH_THRESHOLD_SECS: u64 = 60;

#[derive(Parser, Debug)]
#[command(
    name = "grit",
    version,
    about = "A minimal OIDC-first git forge built on Enroute"
)]
struct Cli {
    /// Base URL of the grit server API.
    #[arg(long, env = "GRIT_SERVER", default_value = DEFAULT_SERVER, global = true)]
    server: String,
    /// Explicitly allow configuration mutations even when the instance root
    /// config has `gitops.allow_mutations = false`.
    #[arg(long, global = true)]
    allow_config_mutations: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Run the HTTP server.
    Serve(ServeArgs),
    /// Log in as a public OAuth client of an OIDC provider.
    Login(LoginArgs),
    /// Print a valid access token, refreshing it if necessary.
    Token(TokenArgs),
    /// Revoke the stored session and remove it.
    Logout(LogoutArgs),
    /// Git credential helper speaking the credential protocol on stdin/stdout.
    #[command(name = "git-credential")]
    GitCredential(GitCredentialArgs),
    /// Show the identity the server sees for the stored token.
    Whoami,
    /// Manage organisations.
    Org(OrgArgs),
    /// Manage configuration repositories and their defaults.
    Config(ConfigArgs),
    /// Manage repositories.
    Repo(RepoArgs),
    /// Manage policy bindings.
    Bindings(BindingsArgs),
    /// List refs in a repository.
    Refs(RefsArgs),
    /// List commits in a repository.
    Commits(CommitsArgs),
    /// List a tree in a repository.
    Tree(TreeArgs),
    /// Fetch a blob from a repository.
    Blob(BlobArgs),
    /// Fetch a commit diff from a repository.
    Diff(DiffArgs),
}

#[derive(clap::Args, Debug)]
struct ServeArgs {
    #[arg(long, env = "GRIT_BIND", default_value = "127.0.0.1:8081")]
    bind: std::net::SocketAddr,
    #[arg(long, env = "GRIT_DATABASE", default_value = "grit.db")]
    database: PathBuf,
    #[arg(long, env = "GRIT_PUBLIC_URL", default_value = "http://127.0.0.1:8081")]
    public_url: String,
    #[arg(
        long,
        env = "GRIT_HOOK_ENDPOINT_URL",
        default_value = "http://127.0.0.1:8081/api/enroute/hooks"
    )]
    hook_endpoint_url: String,
    #[arg(long, env = "GRIT_HOOK_SIGNING_KEYS")]
    hook_signing_keys: String,
    #[arg(long, env = "GRIT_OIDC_ISSUER")]
    oidc_issuer: String,
    #[arg(long, env = "GRIT_OIDC_CLIENT_ID")]
    oidc_client_id: Option<String>,
    #[arg(long, env = "GRIT_OIDC_AUDIENCE")]
    oidc_audience: String,
    #[arg(long, env = "GRIT_OIDC_JWKS_URL")]
    oidc_jwks_url: Option<String>,
    #[arg(long, env = "GRIT_OIDC_ROLES_CLAIM", default_value = "roles")]
    oidc_roles_claim: String,
    #[arg(long, env = "GRIT_OIDC_GROUPS_CLAIM", default_value = "groups")]
    oidc_groups_claim: String,
    #[arg(
        long,
        env = "GRIT_ENROUTE_URL",
        default_value = "http://127.0.0.1:50051"
    )]
    enroute_url: String,
    #[arg(long, env = "GRIT_BOOTSTRAP")]
    bootstrap: Option<PathBuf>,
    #[arg(long, env = "GRIT_DEFAULTS")]
    defaults: Option<PathBuf>,
}

impl ServeArgs {
    fn into_config(self) -> Result<ServerConfig> {
        let hook_signing_keys = self
            .hook_signing_keys
            .split(',')
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .collect::<Vec<_>>();
        if hook_signing_keys.is_empty() {
            bail!("hook signing keys must list at least one path");
        }
        let oidc_client_id = self
            .oidc_client_id
            .unwrap_or_else(|| self.oidc_audience.clone());
        Ok(ServerConfig {
            bind: self.bind,
            database: self.database,
            public_url: self.public_url,
            hook_endpoint_url: self.hook_endpoint_url,
            hook_signing_keys,
            oidc_issuer: self.oidc_issuer,
            oidc_client_id,
            oidc_audience: self.oidc_audience,
            oidc_jwks_url: self.oidc_jwks_url,
            oidc_roles_claim: self.oidc_roles_claim,
            oidc_groups_claim: self.oidc_groups_claim,
            enroute_url: self.enroute_url,
            bootstrap: self.bootstrap,
            defaults: self.defaults,
        })
    }
}

#[derive(clap::Args, Debug)]
struct LoginArgs {
    #[arg(long)]
    issuer: String,
    #[arg(long)]
    client_id: String,
    #[arg(long)]
    audience: Option<String>,
    #[arg(long = "scope")]
    scopes: Vec<String>,
    #[arg(long)]
    device: bool,
    /// Fixed loopback port for the OAuth redirect URI.
    #[arg(long, default_value_t = 18090)]
    redirect_port: u16,
}

#[derive(clap::Args, Debug)]
struct TokenArgs {
    #[arg(long)]
    issuer: Option<String>,
}

#[derive(clap::Args, Debug)]
struct LogoutArgs {
    #[arg(long)]
    issuer: Option<String>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CredentialAction {
    Get,
    Store,
    Erase,
}

#[derive(clap::Args, Debug)]
struct GitCredentialArgs {
    #[arg(value_enum)]
    action: Option<CredentialAction>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum VisibilityArg {
    Public,
    Internal,
    Private,
}

impl VisibilityArg {
    fn as_str(self) -> &'static str {
        match self {
            VisibilityArg::Public => "public",
            VisibilityArg::Internal => "internal",
            VisibilityArg::Private => "private",
        }
    }
}

#[derive(clap::Args, Debug)]
struct OrgArgs {
    #[command(subcommand)]
    command: OrgCommand,
}

#[derive(Subcommand, Debug)]
enum OrgCommand {
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        description: Option<String>,
        #[arg(long, value_enum)]
        visibility: Option<VisibilityArg>,
        #[arg(long)]
        default_branch: Option<String>,
    },
    Rename {
        #[arg(long)]
        org: String,
        #[arg(long)]
        new_name: String,
    },
    Delete {
        #[arg(long)]
        org: String,
    },
}

#[derive(clap::Args, Debug)]
struct ConfigArgs {
    #[command(subcommand)]
    command: ConfigCommand,
}

#[derive(Subcommand, Debug)]
enum ConfigCommand {
    /// Apply Helm-provided defaults to the root `_config` repository using a
    /// signed internal request.
    ApplyDefaults {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(clap::Args, Debug)]
struct RepoArgs {
    #[command(subcommand)]
    command: RepoCommand,
}

#[derive(Subcommand, Debug)]
enum RepoCommand {
    List {
        #[arg(long)]
        org: String,
        #[arg(long)]
        show_hidden: bool,
    },
    Create {
        #[arg(long)]
        org: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        description: Option<String>,
        #[arg(long, value_enum)]
        visibility: Option<VisibilityArg>,
        #[arg(long)]
        default_branch: Option<String>,
    },
    Show {
        #[arg(long)]
        org: String,
        #[arg(long)]
        name: String,
    },
    Rename {
        #[arg(long)]
        org: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        new_name: String,
    },
    Delete {
        #[arg(long)]
        org: String,
        #[arg(long)]
        name: String,
    },
    Visibility {
        #[arg(long)]
        org: String,
        #[arg(long)]
        name: String,
        #[arg(long, value_enum)]
        preset: VisibilityArg,
    },
}

#[derive(clap::Args, Debug)]
struct BindingsArgs {
    #[command(subcommand)]
    command: BindingsCommand,
}

#[derive(Subcommand, Debug)]
enum BindingsCommand {
    List {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: Option<String>,
    },
    Add {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        action: String,
        #[arg(long)]
        ref_pattern: Option<String>,
    },
    Remove {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        id: i64,
    },
}

#[derive(clap::Args, Debug)]
struct RefsArgs {
    #[arg(long)]
    org: String,
    #[arg(long)]
    repo: String,
}

#[derive(clap::Args, Debug)]
struct CommitsArgs {
    #[arg(long)]
    org: String,
    #[arg(long)]
    repo: String,
    #[arg(long = "ref")]
    rev: Option<String>,
    #[arg(long)]
    limit: Option<u32>,
    #[arg(long)]
    path: Option<String>,
}

#[derive(clap::Args, Debug)]
struct TreeArgs {
    #[arg(long)]
    org: String,
    #[arg(long)]
    repo: String,
    #[arg(long = "ref")]
    rev: Option<String>,
    #[arg(long)]
    path: Option<String>,
    #[arg(long)]
    depth: Option<u32>,
}

#[derive(clap::Args, Debug)]
struct BlobArgs {
    #[arg(long)]
    org: String,
    #[arg(long)]
    repo: String,
    #[arg(long)]
    path: String,
    #[arg(long = "ref")]
    rev: Option<String>,
}

#[derive(clap::Args, Debug)]
struct DiffArgs {
    #[arg(long)]
    org: String,
    #[arg(long)]
    repo: String,
    #[arg(long)]
    commit: String,
}

pub async fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve(args) => run_serve(args).await,
        Command::Login(args) => run_login(args).await,
        Command::Token(args) => run_token(args).await,
        Command::Logout(args) => run_logout(args).await,
        Command::GitCredential(args) => run_git_credential(args).await,
        Command::Config(args) => run_config(&cli.server, args).await,
        command => run_api(&cli.server, cli.allow_config_mutations, command).await,
    }
}

fn init_tracing() {
    let filter = std::env::var("GRIT_LOG").unwrap_or_else(|_| "info".to_string());
    let env_filter = match tracing_subscriber::EnvFilter::try_new(&filter) {
        Ok(env_filter) => env_filter,
        Err(error) => {
            eprintln!("warning: invalid GRIT_LOG filter `{filter}`: {error}; using `info`");
            tracing_subscriber::EnvFilter::new("info")
        }
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .try_init();
}

async fn run_serve(args: ServeArgs) -> Result<()> {
    init_tracing();
    let config = args.into_config()?;
    let bind = config.bind;
    let bootstrap = config.bootstrap_config().map_err(|error| anyhow!(error))?;
    let state = config
        .build_state()
        .map_err(|error| anyhow!("build server state: {error}"))?;
    let mut attempt = 0;
    loop {
        attempt += 1;
        match state.gitops.initialize(bootstrap.as_ref()).await {
            Ok(()) => break,
            Err(error)
                if attempt < 60
                    && matches!(
                        &error,
                        crate::gitops::GitOpsError::Backend(
                            crate::enroute::BackendError::Rpc(message)
                        ) if message.contains("Unavailable")
                            || message.contains("transport")
                            || message.contains("connect")
                    ) =>
            {
                tracing::debug!(%error, attempt, "waiting for Enroute before initialising config repositories");
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            Err(error) => {
                return Err(anyhow!("initialize configuration repositories: {error}"));
            }
        }
    }
    let listener = TokioTcpListener::bind(bind)
        .await
        .with_context(|| format!("bind {bind}"))?;
    let address = listener.local_addr().context("read listener address")?;
    tracing::info!(%address, "grit server listening");
    axum::serve(listener, state.router())
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serve grit")?;
    Ok(())
}

async fn shutdown_signal() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        tracing::error!(%error, "failed to install ctrl-c handler");
    }
}

#[derive(Debug, Deserialize)]
struct Discovery {
    #[serde(default)]
    authorization_endpoint: Option<String>,
    token_endpoint: String,
    #[serde(default)]
    device_authorization_endpoint: Option<String>,
    #[serde(default)]
    revocation_endpoint: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    jwks_uri: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[allow(dead_code)]
    #[serde(default)]
    token_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenErrorBody {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DeviceAuthorizationResponse {
    device_code: String,
    user_code: String,
    #[serde(default)]
    verification_uri: Option<String>,
    #[serde(default)]
    verification_uri_complete: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    interval: Option<u64>,
}

/// A single OAuth session keyed by issuer in the token store. Tokens are only
/// ever read by the CLI and never printed except by `token`/`git-credential`.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Session {
    issuer: String,
    client_id: String,
    #[serde(default)]
    audience: Option<String>,
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    expires_at: u64,
    token_endpoint: String,
    #[serde(default)]
    revocation_endpoint: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The token file is written with mode 0600 on Unix and lives at
/// `$GRIT_TOKEN_STORE`, `$XDG_CONFIG_HOME/grit/tokens.json`, or
/// `$HOME/.config/grit/tokens.json`.
fn token_store_path() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("GRIT_TOKEN_STORE")
        && !path.is_empty()
    {
        return Ok(PathBuf::from(path));
    }
    if let Some(config) = std::env::var_os("XDG_CONFIG_HOME")
        && !config.is_empty()
    {
        return Ok(PathBuf::from(config).join("grit").join("tokens.json"));
    }
    let home = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .ok_or_else(|| anyhow!("HOME is not set; set GRIT_TOKEN_STORE or XDG_CONFIG_HOME"))?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("grit")
        .join("tokens.json"))
}

fn load_sessions(path: &Path) -> Result<BTreeMap<String, Session>> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            if text.trim().is_empty() {
                return Ok(BTreeMap::new());
            }
            serde_json::from_str(&text)
                .with_context(|| format!("parse token store {}", path.display()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(error) => Err(error).with_context(|| format!("read token store {}", path.display())),
    }
}

fn write_token_file(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create token store directory {}", parent.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true).mode(0o600);
        let mut file = options
            .open(path)
            .with_context(|| format!("open token store {}", path.display()))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod token store {}", path.display()))?;
        file.write_all(data)
            .with_context(|| format!("write token store {}", path.display()))?;
        file.flush()
            .with_context(|| format!("flush token store {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let mut file = std::fs::File::create(path)
            .with_context(|| format!("open token store {}", path.display()))?;
        file.write_all(data)
            .with_context(|| format!("write token store {}", path.display()))?;
        file.flush()
            .with_context(|| format!("flush token store {}", path.display()))?;
    }
    Ok(())
}

fn save_sessions(path: &Path, sessions: &BTreeMap<String, Session>) -> Result<()> {
    let data = serde_json::to_vec_pretty(sessions).context("serialize token store")?;
    write_token_file(path, &data)
}

fn select_session_mut<'a>(
    sessions: &'a mut BTreeMap<String, Session>,
    issuer: Option<&str>,
) -> Result<&'a mut Session> {
    if let Some(issuer) = issuer {
        let key = issuer.trim_end_matches('/').to_string();
        return sessions
            .get_mut(&key)
            .ok_or_else(|| anyhow!("no stored session for issuer `{key}`; run `grit login`"));
    }
    if sessions.is_empty() {
        bail!("not logged in; run `grit login`");
    }
    if sessions.len() > 1 {
        bail!("multiple login sessions are stored; select one or run `grit logout` first");
    }
    sessions
        .values_mut()
        .next()
        .ok_or_else(|| anyhow!("not logged in; run `grit login`"))
}

struct AccessToken {
    token: String,
    refreshed: bool,
}

async fn ensure_access_token(session: &mut Session, http: &Client) -> Result<AccessToken> {
    let now = now_unix_secs();
    if !session.access_token.is_empty()
        && session.expires_at > now.saturating_add(REFRESH_THRESHOLD_SECS)
    {
        return Ok(AccessToken {
            token: session.access_token.clone(),
            refreshed: false,
        });
    }

    let Some(refresh_token) = session.refresh_token.clone() else {
        if !session.access_token.is_empty() && session.expires_at > now {
            return Ok(AccessToken {
                token: session.access_token.clone(),
                refreshed: false,
            });
        }
        bail!(
            "stored access token expired and no refresh token is available; run `grit login` again"
        );
    };

    let mut form = vec![
        ("grant_type", "refresh_token".to_string()),
        ("refresh_token", refresh_token),
        ("client_id", session.client_id.clone()),
    ];
    if let Some(audience) = session.audience.as_deref() {
        form.push(("audience", audience.to_string()));
    }
    let response = http
        .post(&session.token_endpoint)
        .form(&form)
        .send()
        .await
        .with_context(|| format!("refresh token at {}", session.token_endpoint))?;
    let token = parse_token_response(response, "token refresh").await?;
    if token.access_token.is_empty() {
        bail!("token endpoint returned an empty access token");
    }
    session.access_token = token.access_token;
    if token.refresh_token.is_some() {
        session.refresh_token = token.refresh_token;
    }
    let expires_in = token.expires_in.unwrap_or(3600);
    session.expires_at = now_unix_secs().saturating_add(expires_in);
    Ok(AccessToken {
        token: session.access_token.clone(),
        refreshed: true,
    })
}

async fn valid_access_token(http: &Client, issuer: Option<&str>) -> Result<String> {
    let path = token_store_path()?;
    let mut sessions = load_sessions(&path)?;
    let outcome = {
        let session = select_session_mut(&mut sessions, issuer)?;
        ensure_access_token(session, http).await?
    };
    if outcome.refreshed {
        save_sessions(&path, &sessions)?;
    }
    Ok(outcome.token)
}

async fn discover(http: &Client, issuer: &str) -> Result<Discovery> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let response = http
        .get(&url)
        .send()
        .await
        .with_context(|| format!("fetch OIDC discovery from {url}"))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        bail!("OIDC discovery {url} returned HTTP {status}: {body}");
    }
    response
        .json::<Discovery>()
        .await
        .with_context(|| format!("decode OIDC discovery from {url}"))
}

fn request_scopes(extra: &[String]) -> Vec<String> {
    let mut scopes = vec![
        "openid".to_string(),
        "offline_access".to_string(),
        "profile".to_string(),
        "email".to_string(),
    ];
    let mut add = |scope: String| {
        if !scope.is_empty() && !scopes.iter().any(|existing| existing == &scope) {
            scopes.push(scope);
        }
    };
    for value in extra {
        for part in value.split_whitespace() {
            add(part.to_string());
            // ZITADEL accepts requested capabilities as project-role scopes, not
            // as arbitrary OAuth scope strings. Requests without a matching role
            // are dropped by the provider.
            if part.contains(':') && !part.starts_with("urn:") {
                add(format!("urn:zitadel:iam:org:project:role:{part}"));
            }
        }
    }
    scopes
}

async fn parse_token_response(response: reqwest::Response, context: &str) -> Result<TokenResponse> {
    let status = response.status();
    let text = response
        .text()
        .await
        .with_context(|| format!("read {context} response"))?;
    if !status.is_success() {
        if let Ok(error) = serde_json::from_str::<TokenErrorBody>(&text) {
            bail!(
                "{context} failed: {} ({status}){}",
                error.error,
                error
                    .error_description
                    .as_deref()
                    .map(|description| format!(": {description}"))
                    .unwrap_or_default()
            );
        }
        bail!("{context} failed with HTTP {status}: {text}");
    }
    serde_json::from_str(&text).with_context(|| format!("decode {context} response"))
}

fn random_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

fn callback_response(
    stream: &mut std::net::TcpStream,
    status: &str,
    body: &str,
) -> std::io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

fn wait_for_callback_blocking(listener: TcpListener, expected_state: &str) -> Result<String> {
    let (mut stream, _) = listener.accept().context("accept OAuth callback")?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let mut request = String::new();
    let mut buffer = [0u8; 1024];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                request.push_str(&String::from_utf8_lossy(&buffer[..read]));
                if request.contains("\r\n\r\n") || request.len() > 64 * 1024 {
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error).context("read OAuth callback request"),
        }
    }
    let first_line = request
        .lines()
        .next()
        .ok_or_else(|| anyhow!("empty OAuth callback request"))?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts
        .next()
        .ok_or_else(|| anyhow!("malformed OAuth callback request"))?;
    if method != "GET" || !target.starts_with('/') {
        let _ = callback_response(&mut stream, "400 Bad Request", "Invalid callback request.");
        bail!("unexpected OAuth callback request");
    }
    let url =
        Url::parse(&format!("http://127.0.0.1{target}")).context("parse OAuth callback URL")?;
    let mut code = None;
    let mut returned_state = None;
    let mut auth_error = None;
    let mut error_description = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "code" => code = Some(value.into_owned()),
            "state" => returned_state = Some(value.into_owned()),
            "error" => auth_error = Some(value.into_owned()),
            "error_description" => error_description = Some(value.into_owned()),
            _ => {}
        }
    }
    if let Some(error) = auth_error {
        let _ = callback_response(&mut stream, "400 Bad Request", "Authorization failed.");
        let description = error_description
            .map(|description| format!(": {description}"))
            .unwrap_or_default();
        bail!("OAuth authorization failed: {error}{description}");
    }
    if returned_state.as_deref() != Some(expected_state) {
        let _ = callback_response(&mut stream, "400 Bad Request", "Invalid state parameter.");
        bail!("OAuth callback state does not match");
    }
    let Some(code) = code else {
        let _ = callback_response(
            &mut stream,
            "400 Bad Request",
            "Missing authorization code.",
        );
        bail!("OAuth callback is missing the authorization code");
    };
    callback_response(
        &mut stream,
        "200 OK",
        "<!doctype html><html><body><h1>Signed in</h1><p>You may close this window.</p></body></html>",
    )?;
    Ok(code)
}

async fn authorization_code_flow(
    http: &Client,
    issuer: &str,
    client_id: &str,
    audience: Option<&str>,
    scopes: &[String],
    discovery: &Discovery,
    redirect_port: u16,
) -> Result<TokenResponse> {
    let authorization_endpoint = discovery
        .authorization_endpoint
        .as_deref()
        .ok_or_else(|| anyhow!("OIDC discovery for {issuer} has no authorization_endpoint"))?;
    let listener = TcpListener::bind(("127.0.0.1", redirect_port))
        .with_context(|| format!("bind loopback callback listener on port {redirect_port}"))?;
    let port = listener
        .local_addr()
        .context("read loopback callback address")?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let state = uuid::Uuid::new_v4().to_string();
    let verifier = random_token();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    let scope = scopes.join(" ");

    let mut url = Url::parse(authorization_endpoint).context("parse authorization_endpoint")?;
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("response_type", "code");
        query.append_pair("client_id", client_id);
        query.append_pair("redirect_uri", &redirect_uri);
        query.append_pair("scope", &scope);
        query.append_pair("state", &state);
        query.append_pair("code_challenge", &challenge);
        query.append_pair("code_challenge_method", "S256");
        if let Some(audience) = audience {
            query.append_pair("audience", audience);
        }
    }

    let expected_state = state.clone();
    let callback =
        tokio::task::spawn_blocking(move || wait_for_callback_blocking(listener, &expected_state));
    println!("Open this URL in your browser:\n{url}");
    let code = callback
        .await
        .context("OAuth callback task failed")?
        .context("OAuth callback failed")?;

    let form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", client_id.to_string()),
        ("code_verifier", verifier),
    ];
    let response = http
        .post(&discovery.token_endpoint)
        .form(&form)
        .send()
        .await
        .with_context(|| {
            format!(
                "exchange authorization code at {}",
                discovery.token_endpoint
            )
        })?;
    parse_token_response(response, "authorization code exchange").await
}

async fn device_flow(
    http: &Client,
    issuer: &str,
    client_id: &str,
    audience: Option<&str>,
    scopes: &[String],
    discovery: &Discovery,
) -> Result<TokenResponse> {
    let device_endpoint = discovery
        .device_authorization_endpoint
        .as_deref()
        .ok_or_else(|| {
            anyhow!("OIDC discovery for {issuer} has no device_authorization_endpoint")
        })?;
    let scope = scopes.join(" ");
    let mut form = vec![("client_id", client_id.to_string()), ("scope", scope)];
    if let Some(audience) = audience {
        form.push(("audience", audience.to_string()));
    }
    let response = http
        .post(device_endpoint)
        .form(&form)
        .send()
        .await
        .with_context(|| format!("request device authorization at {device_endpoint}"))?;
    let status = response.status();
    let text = response
        .text()
        .await
        .context("read device authorization response")?;
    if !status.is_success() {
        if let Ok(error) = serde_json::from_str::<TokenErrorBody>(&text) {
            bail!(
                "device authorization failed: {} ({status}){}",
                error.error,
                error
                    .error_description
                    .as_deref()
                    .map(|description| format!(": {description}"))
                    .unwrap_or_default()
            );
        }
        bail!("device authorization failed with HTTP {status}: {text}");
    }
    let device: DeviceAuthorizationResponse =
        serde_json::from_str(&text).context("decode device authorization response")?;
    if device.verification_uri.is_none() && device.verification_uri_complete.is_none() {
        bail!("device authorization response has no verification URI");
    }
    if let Some(uri) = &device.verification_uri {
        println!("Open this URL in your browser: {uri}");
    }
    if let Some(uri) = &device.verification_uri_complete {
        println!("Or open this URL directly: {uri}");
    }
    println!("Enter code: {}", device.user_code);

    let expires_in = device.expires_in.unwrap_or(300);
    let deadline = Instant::now() + Duration::from_secs(expires_in);
    let mut interval = device.interval.unwrap_or(5).max(1);
    let poll_form = vec![
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:device_code".to_string(),
        ),
        ("device_code", device.device_code),
        ("client_id", client_id.to_string()),
    ];
    loop {
        if Instant::now() >= deadline {
            bail!("device authorization expired before login completed");
        }
        let response = http
            .post(&discovery.token_endpoint)
            .form(&poll_form)
            .send()
            .await
            .with_context(|| format!("poll device token at {}", discovery.token_endpoint))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .context("read device token response")?;
        if status.is_success() {
            let token: TokenResponse =
                serde_json::from_str(&text).context("decode device token response")?;
            return Ok(token);
        }
        match serde_json::from_str::<TokenErrorBody>(&text) {
            Ok(error) if error.error == "authorization_pending" => {}
            Ok(error) if error.error == "slow_down" => {
                interval = interval.saturating_add(5);
            }
            Ok(error) if error.error == "expired_token" => {
                bail!("device authorization expired");
            }
            Ok(error) => {
                let description = error
                    .error_description
                    .as_deref()
                    .map(|description| format!(": {description}"))
                    .unwrap_or_default();
                bail!(
                    "device token request failed: {}{description} ({status})",
                    error.error
                );
            }
            Err(_) => bail!("device token request failed with HTTP {status}: {text}"),
        }
        let now = Instant::now();
        if now >= deadline {
            bail!("device authorization expired before login completed");
        }
        let remaining = deadline.saturating_duration_since(now);
        let sleep_for = Duration::from_secs(interval).min(remaining);
        tokio::time::sleep(sleep_for).await;
    }
}

async fn store_login(
    issuer: &str,
    client_id: &str,
    audience: Option<&str>,
    scopes: &[String],
    discovery: &Discovery,
    token: TokenResponse,
) -> Result<()> {
    if token.access_token.is_empty() {
        bail!("token endpoint returned an empty access token");
    }
    let expires_at = now_unix_secs().saturating_add(token.expires_in.unwrap_or(3600));
    let session = Session {
        issuer: issuer.to_string(),
        client_id: client_id.to_string(),
        audience: audience.map(str::to_string),
        access_token: token.access_token,
        refresh_token: token.refresh_token,
        expires_at,
        token_endpoint: discovery.token_endpoint.clone(),
        revocation_endpoint: discovery.revocation_endpoint.clone(),
        scopes: scopes.to_vec(),
    };
    let path = token_store_path()?;
    let mut sessions = load_sessions(&path)?;
    sessions.insert(issuer.to_string(), session);
    save_sessions(&path, &sessions)?;
    println!("Logged in to {issuer}. Token stored in {}.", path.display());
    Ok(())
}

async fn run_login(args: LoginArgs) -> Result<()> {
    let issuer = args.issuer.trim_end_matches('/').to_string();
    let audience = args
        .audience
        .as_deref()
        .map(str::trim)
        .filter(|audience| !audience.is_empty())
        .map(str::to_string);
    let scopes = request_scopes(&args.scopes);
    let http = Client::new();
    let discovery = discover(&http, &issuer).await?;
    let token = if args.device {
        device_flow(
            &http,
            &issuer,
            &args.client_id,
            audience.as_deref(),
            &scopes,
            &discovery,
        )
        .await?
    } else {
        authorization_code_flow(
            &http,
            &issuer,
            &args.client_id,
            audience.as_deref(),
            &scopes,
            &discovery,
            args.redirect_port,
        )
        .await?
    };
    store_login(
        &issuer,
        &args.client_id,
        audience.as_deref(),
        &scopes,
        &discovery,
        token,
    )
    .await
}

async fn run_token(args: TokenArgs) -> Result<()> {
    let http = Client::new();
    let token = valid_access_token(&http, args.issuer.as_deref()).await?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{token}")?;
    stdout.flush()?;
    Ok(())
}

async fn revoke_token(http: &Client, endpoint: &str, client_id: &str, token: &str) -> Result<()> {
    let form = vec![
        ("token", token.to_string()),
        ("token_type_hint", "refresh_token".to_string()),
        ("client_id", client_id.to_string()),
    ];
    let response = http
        .post(endpoint)
        .form(&form)
        .send()
        .await
        .with_context(|| format!("revoke token at {endpoint}"))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        bail!("revocation endpoint returned HTTP {status}: {body}");
    }
    Ok(())
}

async fn run_logout(args: LogoutArgs) -> Result<()> {
    let path = token_store_path()?;
    let mut sessions = load_sessions(&path)?;
    if sessions.is_empty() {
        eprintln!("No stored session.");
        return Ok(());
    }
    let keys: Vec<String> = match args.issuer {
        Some(issuer) => {
            let key = issuer.trim_end_matches('/').to_string();
            if !sessions.contains_key(&key) {
                bail!("no stored session for issuer `{key}`");
            }
            vec![key]
        }
        None => sessions.keys().cloned().collect(),
    };
    let http = Client::new();
    for key in keys {
        if let Some(session) = sessions.remove(&key)
            && let (Some(endpoint), Some(refresh_token)) = (
                session.revocation_endpoint.as_deref(),
                session.refresh_token.as_deref(),
            )
            && let Err(error) =
                revoke_token(&http, endpoint, &session.client_id, refresh_token).await
        {
            eprintln!("warning: failed to revoke session for {key}: {error}");
        }
    }
    save_sessions(&path, &sessions)?;
    println!("Logged out.");
    Ok(())
}

async fn run_git_credential(args: GitCredentialArgs) -> Result<()> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .context("read git credential request")?;
    match args.action.unwrap_or(CredentialAction::Get) {
        CredentialAction::Get => {
            let http = Client::new();
            match valid_access_token(&http, None).await {
                Ok(token) => {
                    let mut stdout = std::io::stdout().lock();
                    writeln!(stdout, "username=oauth2")?;
                    writeln!(stdout, "password={token}")?;
                    stdout.flush()?;
                }
                Err(error) => {
                    // A failing helper would let Git fall through to a desktop
                    // askpass prompt. Tell Git to stop and fail the request.
                    eprintln!("grit: {error:#}; run `grit login`");
                    let mut stdout = std::io::stdout().lock();
                    writeln!(stdout, "quit=1")?;
                    stdout.flush()?;
                }
            }
        }
        CredentialAction::Store | CredentialAction::Erase => {}
    }
    Ok(())
}

fn api_url(base: &str, segments: &[&str], query: &[(&str, String)]) -> Result<Url> {
    let mut url = Url::parse(base).with_context(|| format!("invalid server URL `{base}`"))?;
    url.set_query(None);
    url.set_fragment(None);
    {
        let mut path = url
            .path_segments_mut()
            .map_err(|_| anyhow!("invalid server URL `{base}`: cannot append path"))?;
        for segment in segments {
            path.push(segment);
        }
    }
    if !query.is_empty() {
        url.query_pairs_mut()
            .extend_pairs(query.iter().map(|(key, value)| (*key, value.as_str())));
    }
    Ok(url)
}

struct ApiClient {
    http: Client,
    base: String,
    token: String,
    allow_config_mutations: bool,
}

impl ApiClient {
    async fn send(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, String)],
        body: Option<Value>,
        blob: bool,
    ) -> Result<()> {
        let url = api_url(&self.base, segments, query)?;
        let mut request = self.http.request(method, url).bearer_auth(&self.token);
        if self.allow_config_mutations {
            request = request.header("X-Grit-Allow-Mutations", "true");
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.context("send API request")?;
        let status = response.status();
        let bytes = response.bytes().await.context("read API response")?;
        if !status.is_success() {
            let body = String::from_utf8_lossy(&bytes);
            bail!("API returned HTTP {status}: {body}");
        }
        let mut stdout = std::io::stdout().lock();
        if blob {
            stdout.write_all(&bytes)?;
            stdout.flush()?;
            return Ok(());
        }
        if bytes.is_empty() {
            return Ok(());
        }
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(value) => {
                let pretty = serde_json::to_string_pretty(&value).context("format JSON")?;
                writeln!(stdout, "{pretty}")?;
            }
            Err(_) => {
                stdout.write_all(&bytes)?;
            }
        }
        stdout.flush()?;
        Ok(())
    }
}

fn binding_segments<'a>(org: &'a str, repo: Option<&'a str>) -> Vec<&'a str> {
    match repo {
        Some(repo) => vec!["api", "v1", "orgs", org, "repos", repo, "bindings"],
        None => vec!["api", "v1", "orgs", org, "bindings"],
    }
}

fn repo_segments<'a>(org: &'a str, repo: &'a str) -> Vec<&'a str> {
    vec!["api", "v1", "orgs", org, "repos", repo]
}

async fn run_api(server: &str, allow_config_mutations: bool, command: Command) -> Result<()> {
    let http = Client::new();
    let token = valid_access_token(&http, None).await?;
    let client = ApiClient {
        http,
        base: server.to_string(),
        token,
        allow_config_mutations,
    };
    match command {
        Command::Whoami => {
            client
                .send(Method::GET, &["api", "v1", "me"], &[], None, false)
                .await
        }
        Command::Org(args) => run_org(&client, args).await,
        Command::Config(_) => unreachable!("config command is handled before API login"),
        Command::Repo(args) => run_repo(&client, args).await,
        Command::Bindings(args) => run_bindings(&client, args).await,
        Command::Refs(args) => {
            let mut segments = repo_segments(&args.org, &args.repo);
            segments.push("refs");
            client.send(Method::GET, &segments, &[], None, false).await
        }
        Command::Commits(args) => {
            let mut segments = repo_segments(&args.org, &args.repo);
            segments.push("commits");
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(rev) = &args.rev {
                query.push(("ref", rev.clone()));
            }
            if let Some(limit) = args.limit {
                query.push(("limit", limit.to_string()));
            }
            if let Some(path) = &args.path {
                query.push(("path", path.clone()));
            }
            client
                .send(Method::GET, &segments, &query, None, false)
                .await
        }
        Command::Tree(args) => {
            let mut segments = repo_segments(&args.org, &args.repo);
            segments.push("tree");
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(rev) = &args.rev {
                query.push(("ref", rev.clone()));
            }
            if let Some(path) = &args.path {
                query.push(("path", path.clone()));
            }
            if let Some(depth) = args.depth {
                query.push(("depth", depth.to_string()));
            }
            client
                .send(Method::GET, &segments, &query, None, false)
                .await
        }
        Command::Blob(args) => {
            let mut segments = repo_segments(&args.org, &args.repo);
            segments.push("blob");
            let mut query: Vec<(&str, String)> = vec![("path", args.path.clone())];
            if let Some(rev) = &args.rev {
                query.push(("ref", rev.clone()));
            }
            client
                .send(Method::GET, &segments, &query, None, true)
                .await
        }
        Command::Diff(args) => {
            let mut segments = repo_segments(&args.org, &args.repo);
            segments.push("diff");
            let query = vec![("commit", args.commit.clone())];
            client
                .send(Method::GET, &segments, &query, None, false)
                .await
        }
        Command::Serve(_)
        | Command::Login(_)
        | Command::Token(_)
        | Command::Logout(_)
        | Command::GitCredential(_) => bail!("internal error: non-API command reached API client"),
    }
}

async fn run_org(client: &ApiClient, args: OrgArgs) -> Result<()> {
    match args.command {
        OrgCommand::Create {
            name,
            description,
            visibility,
            default_branch,
        } => {
            let segments = vec!["api", "v1", "orgs"];
            let mut body = Map::new();
            body.insert("name".to_string(), json!(name));
            if let Some(description) = description {
                body.insert("description".to_string(), json!(description));
            }
            if let Some(visibility) = visibility {
                body.insert("visibility".to_string(), json!(visibility.as_str()));
            }
            if let Some(default_branch) = default_branch {
                body.insert("default_branch".to_string(), json!(default_branch));
            }
            client
                .send(
                    Method::POST,
                    &segments,
                    &[],
                    Some(Value::Object(body)),
                    false,
                )
                .await
        }
        OrgCommand::Rename { org, new_name } => {
            let segments = vec!["api", "v1", "orgs", org.as_str()];
            let body = json!({ "name": new_name });
            client
                .send(Method::PATCH, &segments, &[], Some(body), false)
                .await
        }
        OrgCommand::Delete { org } => {
            let segments = vec!["api", "v1", "orgs", org.as_str()];
            client
                .send(Method::DELETE, &segments, &[], None, false)
                .await
        }
    }
}

async fn run_config(server: &str, args: ConfigArgs) -> Result<()> {
    match args.command {
        ConfigCommand::ApplyDefaults { key, file } => {
            let text = std::fs::read_to_string(&key)
                .with_context(|| format!("read signing key {}", key.display()))?;
            let signing_key = SigningKey::from_pkcs8_pem(&text)
                .with_context(|| format!("parse Ed25519 PKCS8 key {}", key.display()))?;
            let body = std::fs::read(&file)
                .with_context(|| format!("read defaults {}", file.display()))?;
            let url_text = format!("{}/internal/defaults", server.trim_end_matches('/'));
            let (authority, path) = crate::hook_sig::authority_and_path(&url_text)
                .map_err(|error| anyhow!("invalid server URL `{server}`: {error}"))?;
            let covered = crate::hook_sig::Covered {
                method: "POST",
                authority: &authority,
                path: &path,
                body: &body,
            };
            let headers = crate::hook_sig::sign_headers(&signing_key, &covered);
            let mut request = Client::new()
                .post(&url_text)
                .header("Content-Type", "application/toml")
                .body(body);
            for (name, value) in headers.iter() {
                request = request.header(name.as_str(), value.to_str()?);
            }
            let response = request
                .send()
                .await
                .with_context(|| format!("send defaults to {url_text}"))?;
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            if !status.is_success() {
                bail!("apply defaults returned HTTP {status}: {body}");
            }
            Ok(())
        }
    }
}

async fn run_repo(client: &ApiClient, args: RepoArgs) -> Result<()> {
    match args.command {
        RepoCommand::List { org, show_hidden } => {
            let segments = vec!["api", "v1", "orgs", org.as_str(), "repos"];
            let mut query = Vec::new();
            if show_hidden {
                query.push(("show_hidden", "true".to_string()));
            }
            client
                .send(Method::GET, &segments, &query, None, false)
                .await
        }
        RepoCommand::Create {
            org,
            name,
            description,
            visibility,
            default_branch,
        } => {
            let segments = vec!["api", "v1", "orgs", org.as_str(), "repos"];
            let mut body = Map::new();
            body.insert("name".to_string(), json!(name));
            if let Some(description) = description {
                body.insert("description".to_string(), json!(description));
            }
            if let Some(visibility) = visibility {
                body.insert("visibility".to_string(), json!(visibility.as_str()));
            }
            if let Some(default_branch) = default_branch {
                body.insert("default_branch".to_string(), json!(default_branch));
            }
            client
                .send(
                    Method::POST,
                    &segments,
                    &[],
                    Some(Value::Object(body)),
                    false,
                )
                .await
        }
        RepoCommand::Show { org, name } => {
            let segments = repo_segments(&org, &name);
            client.send(Method::GET, &segments, &[], None, false).await
        }
        RepoCommand::Rename {
            org,
            name,
            new_name,
        } => {
            let segments = repo_segments(&org, &name);
            let body = json!({ "name": new_name });
            client
                .send(Method::PATCH, &segments, &[], Some(body), false)
                .await
        }
        RepoCommand::Delete { org, name } => {
            let segments = repo_segments(&org, &name);
            client
                .send(Method::DELETE, &segments, &[], None, false)
                .await
        }
        RepoCommand::Visibility { org, name, preset } => {
            let mut segments = repo_segments(&org, &name);
            segments.push("visibility");
            let body = json!({ "preset": preset.as_str() });
            client
                .send(Method::PUT, &segments, &[], Some(body), false)
                .await
        }
    }
}

async fn run_bindings(client: &ApiClient, args: BindingsArgs) -> Result<()> {
    match args.command {
        BindingsCommand::List { org, repo } => {
            let segments = binding_segments(&org, repo.as_deref());
            client.send(Method::GET, &segments, &[], None, false).await
        }
        BindingsCommand::Add {
            org,
            repo,
            subject,
            action,
            ref_pattern,
        } => {
            let segments = binding_segments(&org, repo.as_deref());
            let mut body = Map::new();
            body.insert("subject".to_string(), json!(subject));
            body.insert("action".to_string(), json!(action));
            if let Some(ref_pattern) = ref_pattern {
                body.insert("ref_pattern".to_string(), json!(ref_pattern));
            }
            client
                .send(
                    Method::POST,
                    &segments,
                    &[],
                    Some(Value::Object(body)),
                    false,
                )
                .await
        }
        BindingsCommand::Remove { org, repo, id } => {
            let id = id.to_string();
            let mut segments = binding_segments(&org, repo.as_deref());
            segments.push(&id);
            client
                .send(Method::DELETE, &segments, &[], None, false)
                .await
        }
    }
}
