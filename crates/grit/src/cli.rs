use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use base64::Engine as _;
use clap::{Parser, Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::DecodePrivateKey as _;
use futures_util::StreamExt as _;
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener as TokioTcpListener;
use tokio_util::io::ReaderStream;
use url::Url;

use crate::actions::{
    ACTION_PIN_FILE, PinFile, ResolvePolicy, builtin_registry, plan_workflow, render_plan_human,
    validate_pin_file,
};
use crate::ci::store::{RunDetail, RunRecord};
use crate::config::ServerConfig;

const DEFAULT_SERVER: &str = "http://127.0.0.1:8081";
const REFRESH_THRESHOLD_SECS: u64 = 60;
const DEFAULT_CI_WAIT_INTERVAL_SECS: u64 = 2;
const CI_WAIT_EXIT_FAILURE: i32 = 1;
const CI_WAIT_EXIT_CANCELLED: i32 = 2;
const CI_WAIT_EXIT_TIMED_OUT: i32 = 3;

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
    /// Manage releases and their assets.
    Release(ReleaseArgs),
    /// Manage repository rules.
    Rules(RulesArgs),
    /// Inspect and control CI workflow runs.
    #[command(name = "ci")]
    Ci(CiArgs),
    /// Validate action pin files and dry-run workflows with Grit Actions.
    Actions(ActionsArgs),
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
    /// Maximum size of a single release asset upload in bytes.
    #[arg(
        long,
        env = "GRIT_ASSET_MAX_BYTES",
        default_value_t = crate::releases::DEFAULT_ASSET_MAX_BYTES
    )]
    asset_max_bytes: u64,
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
            asset_max_bytes: self.asset_max_bytes,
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

#[derive(Clone, Copy, Debug, ValueEnum)]
enum TemplateConfigArg {
    Copy,
    Sync,
    None,
}

impl TemplateConfigArg {
    fn as_str(self) -> &'static str {
        match self {
            TemplateConfigArg::Copy => "copy",
            TemplateConfigArg::Sync => "sync",
            TemplateConfigArg::None => "none",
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

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ValidateKindArg {
    Root,
    Org,
}

impl From<ValidateKindArg> for crate::config_validate::ConfigKind {
    fn from(value: ValidateKindArg) -> Self {
        match value {
            ValidateKindArg::Root => crate::config_validate::ConfigKind::Root,
            ValidateKindArg::Org => crate::config_validate::ConfigKind::Org,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ValidateFormat {
    Human,
    Json,
}

#[derive(clap::Args, Debug)]
struct ConfigArgs {
    #[command(subcommand)]
    command: ConfigCommand,
}

#[derive(Subcommand, Debug)]
enum ConfigCommand {
    /// Validate a root or organisation `_config` working tree with progressive diagnostics.
    Validate {
        /// Configuration directory or TOML files to validate. Defaults to `.`.
        #[arg(value_name = "PATH")]
        paths: Vec<PathBuf>,
        /// Force the configuration kind instead of auto-detecting it.
        #[arg(long, value_enum)]
        kind: Option<ValidateKindArg>,
        /// Render detailed human diagnostics or structured JSON.
        #[arg(long, value_enum, default_value = "human")]
        format: ValidateFormat,
    },
    /// Apply Helm-provided defaults to the root `_config` repository using a
    /// signed internal request.
    ApplyDefaults {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        file: PathBuf,
        /// Query this Loki gateway for the Kubernetes audit event of the
        /// authenticated user who applied the Grit Deployment, and attribute
        /// the defaults commit to that identity.
        #[arg(long, env = "GRIT_AUDIT_LOKI_URL")]
        audit_loki_url: Option<String>,
        #[arg(long, env = "GRIT_AUDIT_NAMESPACE", default_value = "grit")]
        audit_namespace: String,
        #[arg(long, env = "GRIT_AUDIT_DEPLOYMENT", default_value = "grit")]
        audit_deployment: String,
        #[arg(long, env = "GRIT_AUDIT_WAIT_SECONDS", default_value_t = 30)]
        audit_wait_seconds: u64,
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
        /// Template repository name in the same organisation.
        #[arg(long)]
        template: Option<String>,
        /// Template configuration handling: copy snapshot, live config_from
        /// sync, or none.
        #[arg(long, value_enum, default_value_t = TemplateConfigArg::Copy)]
        template_config: TemplateConfigArg,
        /// Copy the template default-branch files into an initial commit.
        #[arg(long)]
        template_content: bool,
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
    /// Transfer a repository to another organisation.
    Transfer {
        #[arg(long)]
        org: String,
        #[arg(long)]
        name: String,
        /// Destination organisation name.
        #[arg(long)]
        to_org: String,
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

#[derive(clap::Args, Debug)]
struct ReleaseArgs {
    #[command(subcommand)]
    command: ReleaseCommand,
}

#[derive(Subcommand, Debug)]
enum ReleaseCommand {
    /// Create a release for an existing Git tag.
    Create {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        tag: String,
        /// Asset files to upload; append `#label` to set a display label.
        files: Vec<String>,
        #[arg(short = 't', long)]
        title: Option<String>,
        #[arg(short = 'n', long)]
        notes: Option<String>,
        #[arg(short = 'F', long)]
        notes_file: Option<PathBuf>,
        #[arg(long)]
        generate_notes: bool,
        #[arg(short = 'd', long)]
        draft: bool,
        #[arg(short = 'p', long)]
        prerelease: bool,
    },
    /// List releases in a repository.
    List {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        #[arg(short = 'L', long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        exclude_drafts: bool,
        #[arg(long)]
        exclude_pre_releases: bool,
    },
    /// View a release, or the latest release when no tag is given.
    View {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        tag: Option<String>,
    },
    /// Edit a release.
    Edit {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        tag: String,
        #[arg(long = "tag")]
        new_tag: Option<String>,
        #[arg(short = 't', long)]
        title: Option<String>,
        #[arg(short = 'n', long)]
        notes: Option<String>,
        #[arg(short = 'F', long)]
        notes_file: Option<PathBuf>,
        #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
        draft: Option<bool>,
        #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
        prerelease: Option<bool>,
    },
    /// Upload asset files to a release.
    Upload {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        tag: String,
        files: Vec<String>,
        #[arg(long)]
        clobber: bool,
    },
    /// Delete a release (and optionally its Git tag).
    Delete {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        tag: String,
        #[arg(long)]
        cleanup_tag: bool,
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Delete an asset from a release.
    DeleteAsset {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        tag: String,
        asset: String,
    },
    /// Download assets from a release.
    Download {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        tag: Option<String>,
        #[arg(short = 'D', long)]
        dir: Option<PathBuf>,
        #[arg(short = 'p', long = "pattern")]
        patterns: Vec<String>,
        #[arg(short = 'O', long = "output")]
        output: Option<PathBuf>,
        #[arg(long)]
        clobber: bool,
    },
}

#[derive(clap::Args, Debug)]
struct RulesArgs {
    #[command(subcommand)]
    command: RulesCommand,
}

#[derive(Subcommand, Debug)]
enum RulesCommand {
    /// Print a repository's rules document as JSON.
    List {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
    },
    /// Replace a repository's rules from a local TOML file with `[[rule]]` entries.
    ///
    /// An empty file (or `rule = []`) removes the repository's rules file.
    /// Use `--clear` to remove all rules without reading a file.
    Set {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        /// Local rules TOML file, or `-` for stdin. Required unless `--clear` is used.
        #[arg(long, required_unless_present = "clear", conflicts_with = "clear")]
        file: Option<PathBuf>,
        /// Remove all rules for the repository without reading a file.
        #[arg(long)]
        clear: bool,
        /// Commit message for the `_config` repository.
        #[arg(long)]
        message: Option<String>,
    },
}

#[derive(clap::Args, Debug)]
struct ActionsArgs {
    #[command(subcommand)]
    command: ActionsCommand,
}

#[derive(Subcommand, Debug)]
enum ActionsCommand {
    /// Validate the action pin file's triple bindings, blocklist and closure.
    Validate {
        /// Action pin file to validate.
        #[arg(long, default_value = ACTION_PIN_FILE)]
        pin: PathBuf,
        /// Render detailed human diagnostics or structured JSON.
        #[arg(long, value_enum, default_value = "human")]
        format: ValidateFormat,
    },
    /// Dry-run a workflow or one job and print the execution graph tree.
    Plan {
        /// Workflow YAML path. Defaults to the sole file in .grit/workflows.
        workflow: Option<PathBuf>,
        /// Restrict planning to one job id.
        #[arg(long)]
        job: Option<String>,
        /// Action pin file. Defaults to .grit/actions.pin when it exists.
        #[arg(long)]
        pin: Option<PathBuf>,
        /// Render detailed human plan or structured JSON.
        #[arg(long, value_enum, default_value = "human")]
        format: ValidateFormat,
    },
}

#[derive(clap::Args, Debug)]
struct CiArgs {
    #[command(subcommand)]
    command: CiCommand,
}

#[derive(Subcommand, Debug)]
enum CiCommand {
    /// List workflow runs for a repository.
    List {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        event: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        workflow: Option<String>,
        #[arg(long)]
        actor: Option<String>,
    },
    /// Dispatch a workflow at a ref (requires `runner:exec`).
    Run {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        /// Workflow path, name or file stem. Omit to dispatch all manually dispatchable workflows.
        #[arg(long)]
        workflow: Option<String>,
        /// Branch, tag or full ref; defaults to the default branch.
        #[arg(long)]
        git_ref: Option<String>,
    },
    /// Show one workflow run with jobs and steps as JSON.
    View {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        run_id: i64,
    },
    /// Print a job's log lines (defaults to the first job of the run).
    Logs {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        run_id: i64,
        #[arg(long)]
        job: Option<i64>,
    },
    /// Cancel a queued or running workflow run (requires `runner:exec`).
    Cancel {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        run_id: i64,
    },
    /// Re-run all jobs of a workflow run at the same commit (requires `runner:exec`).
    Rerun {
        #[arg(long)]
        org: String,
        #[arg(long)]
        repo: String,
        run_id: i64,
    },
    /// Wait for a workflow run to finish, printing status changes and job logs.
    ///
    /// Polls until every job reaches a terminal state. Exit codes: 0 success or
    /// skipped, 1 failure, 2 cancelled, 3 timed out. Rejects fail with exit 1.
    Wait(CiWaitArgs),
    /// Run and manage a local runner that executes jobs with Podman.
    Runner(CiRunnerArgs),
}

#[derive(clap::Args, Debug)]
struct CiWaitArgs {
    #[arg(long)]
    org: String,
    #[arg(long)]
    repo: String,
    /// Workflow run id. Omit to select the newest run matching the filters.
    run_id: Option<i64>,
    /// Select the newest run for this workflow (path, name or file stem).
    #[arg(long)]
    workflow: Option<String>,
    /// Select the newest run for this branch or full ref.
    #[arg(long)]
    branch: Option<String>,
    /// Select the newest run for this commit SHA or prefix.
    #[arg(long)]
    commit: Option<String>,
    /// Seconds between status checks.
    #[arg(long, default_value_t = DEFAULT_CI_WAIT_INTERVAL_SECS)]
    interval: u64,
    /// Maximum seconds to wait before exiting with the timeout status.
    #[arg(long)]
    timeout: Option<u64>,
    /// Stream new job log lines while waiting.
    #[arg(long)]
    follow_logs: bool,
}

#[derive(clap::Args, Debug)]
struct CiRunnerArgs {
    #[command(subcommand)]
    command: CiRunnerCommand,
}

#[derive(Subcommand, Debug)]
enum CiRunnerCommand {
    /// Register a local runner and long-poll for jobs to execute with Podman.
    Start(CiRunnerStartArgs),
    /// Show local runner state and whether its process is alive.
    Status(CiRunnerStatusArgs),
    /// Stop a local runner process.
    Stop(CiRunnerStopArgs),
}

#[derive(clap::Args, Debug)]
struct CiRunnerStartArgs {
    /// Runner display name; also selects the state file.
    #[arg(long, env = "GRIT_RUNNER_NAME")]
    name: Option<String>,
    /// Label accepted by this runner; repeat or comma-separate.
    #[arg(
        long = "label",
        env = "GRIT_RUNNER_LABELS",
        value_delimiter = ',',
        action = clap::ArgAction::Append
    )]
    labels: Vec<String>,
    /// Declared capacity (this milestone executes one job at a time).
    #[arg(long, env = "GRIT_RUNNER_CAPACITY", default_value_t = 1)]
    capacity: u32,
    /// Optional declared CPU capacity for status and registration.
    #[arg(long, env = "GRIT_RUNNER_CPU")]
    cpu: Option<String>,
    /// Detach and run in the background.
    #[arg(long)]
    background: bool,
    /// Select a stored login session by issuer.
    #[arg(long)]
    issuer: Option<String>,
}

#[derive(clap::Args, Debug)]
struct CiRunnerStatusArgs {
    /// Runner display name; omit to list all recorded local runners.
    #[arg(long)]
    name: Option<String>,
}

#[derive(clap::Args, Debug)]
struct CiRunnerStopArgs {
    /// Runner display name; required when more than one runner is recorded.
    #[arg(long)]
    name: Option<String>,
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
        Command::Actions(args) => run_actions(args),
        Command::Ci(CiArgs {
            command: CiCommand::Runner(args),
        }) => run_ci_runner(&cli.server, args).await,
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
    if std::env::var("GRIT_WHITTLE_URL").is_ok() {
        let mut last_error = None;
        for attempt in 1..=20 {
            match config.register_whittle_schema().await {
                Ok(()) => {
                    last_error = None;
                    break;
                }
                Err(error) => {
                    if attempt == 20 {
                        last_error = Some(error);
                    } else {
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }
                }
            }
        }
        if let Some(error) = last_error {
            tracing::warn!(%error, "could not register Grit capability schema with Whittle");
        }
    }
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
            // ZITADEL accepts requested token scopes as project-role scopes, not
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
    async fn request_json(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<Option<Value>> {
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
        if bytes.is_empty() {
            return Ok(None);
        }
        serde_json::from_slice(&bytes)
            .with_context(|| format!("decode API response: {}", String::from_utf8_lossy(&bytes)))
            .map(Some)
    }

    async fn upload_asset(
        &self,
        org: &str,
        repo: &str,
        release_id: i64,
        path: &Path,
        label: Option<&str>,
    ) -> Result<Value> {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .ok_or_else(|| anyhow!("invalid asset file path `{}`", path.display()))?;
        let metadata = tokio::fs::metadata(path)
            .await
            .with_context(|| format!("stat asset {}", path.display()))?;
        if !metadata.is_file() {
            bail!("asset path `{}` is not a file", path.display());
        }
        let file = tokio::fs::File::open(path)
            .await
            .with_context(|| format!("open asset {}", path.display()))?;
        let stream = ReaderStream::new(file);
        let body = reqwest::Body::wrap_stream(stream);
        let id_string = release_id.to_string();
        let segments = [
            "api", "v1", "orgs", org, "repos", repo, "releases", &id_string, "assets",
        ];
        let mut query = vec![("name", name.to_string())];
        if let Some(label) = label {
            query.push(("label", label.to_string()));
        }
        let url = api_url(&self.base, &segments, &query)?;
        let mut request = self
            .http
            .post(url)
            .bearer_auth(&self.token)
            .header(reqwest::header::CONTENT_TYPE, asset_content_type(name))
            .header(reqwest::header::CONTENT_LENGTH, metadata.len())
            .body(body);
        if self.allow_config_mutations {
            request = request.header("X-Grit-Allow-Mutations", "true");
        }
        let response = request.send().await.context("upload asset")?;
        let status = response.status();
        let bytes = response.bytes().await.context("read upload response")?;
        if !status.is_success() {
            let body = String::from_utf8_lossy(&bytes);
            bail!("API returned HTTP {status}: {body}");
        }
        serde_json::from_slice(&bytes).context("decode asset upload response")
    }

    async fn open_download(&self, download_url: &str) -> Result<reqwest::Response> {
        let url = format!("{}{}", self.base.trim_end_matches('/'), download_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(&self.token)
            .send()
            .await
            .context("download asset")?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            bail!("API returned HTTP {status}: {body}");
        }
        Ok(response)
    }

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
        Command::Release(args) => run_release(&client, args).await,
        Command::Rules(args) => run_rules(&client, args).await,
        Command::Ci(args) => run_ci(&client, args).await,
        Command::Serve(_)
        | Command::Login(_)
        | Command::Token(_)
        | Command::Logout(_)
        | Command::GitCredential(_)
        | Command::Actions(_) => bail!("internal error: non-API command reached API client"),
    }
}

fn run_actions(args: ActionsArgs) -> Result<()> {
    match args.command {
        ActionsCommand::Validate { pin, format } => {
            let pins = PinFile::from_path(&pin).map_err(|message| anyhow!(message))?;
            let registry = builtin_registry();
            let policy = ResolvePolicy::default();
            let report = validate_pin_file(&registry, &pins, &policy);
            match format {
                ValidateFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                    if report.has_errors() {
                        return Err(anyhow!(
                            "action pin validation failed with {} error(s)",
                            report.error_count()
                        ));
                    }
                }
                ValidateFormat::Human => {
                    if report.has_errors() {
                        let mut stderr = std::io::stderr().lock();
                        for diagnostic in &report.diagnostics {
                            writeln!(stderr, "{}", diagnostic.render_human())?;
                        }
                        writeln!(
                            stderr,
                            "Action pin file `{}` is invalid ({} pin(s), {} error(s), {} warning(s)).",
                            pin.display(),
                            report.pins_validated,
                            report.error_count(),
                            report.warning_count()
                        )?;
                        return Err(anyhow!(
                            "action pin validation failed with {} error(s)",
                            report.error_count()
                        ));
                    }
                    let mut stdout = std::io::stdout().lock();
                    for diagnostic in &report.diagnostics {
                        writeln!(stdout, "{}", diagnostic.render_human())?;
                    }
                    writeln!(
                        stdout,
                        "Action pin file `{}` is valid ({} pin(s), {} warning(s)).",
                        pin.display(),
                        report.pins_validated,
                        report.warning_count()
                    )?;
                }
            }
            Ok(())
        }
        ActionsCommand::Plan {
            workflow,
            job,
            pin,
            format,
        } => {
            let workflow_path = match workflow {
                Some(path) => path,
                None => find_default_workflow()?,
            };
            let yaml = std::fs::read_to_string(&workflow_path)
                .with_context(|| format!("read workflow `{}`", workflow_path.display()))?;
            let pin_path = match pin {
                Some(path) => {
                    if !path.exists() {
                        bail!("action pin file `{}` does not exist", path.display());
                    }
                    Some(path)
                }
                None => {
                    let default = PathBuf::from(ACTION_PIN_FILE);
                    if default.exists() {
                        Some(default)
                    } else {
                        None
                    }
                }
            };
            let pins = match pin_path {
                Some(path) => Some(PinFile::from_path(&path).map_err(|message| anyhow!(message))?),
                None => None,
            };
            let registry = builtin_registry();
            let policy = ResolvePolicy::default();
            let workflow_label = workflow_path.display().to_string();
            let report = match plan_workflow(
                &registry,
                pins.as_ref(),
                &policy,
                &workflow_label,
                &yaml,
                job.as_deref(),
            ) {
                Ok(report) => report,
                Err(diagnostic) => {
                    eprintln!("{}", diagnostic.render_human());
                    return Err(anyhow!("actions plan failed"));
                }
            };
            match format {
                ValidateFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                ValidateFormat::Human => {
                    print!("{}", render_plan_human(&report));
                }
            }
            if report.has_errors() {
                return Err(anyhow!(
                    "actions plan failed with {} error(s)",
                    report.error_count()
                ));
            }
            Ok(())
        }
    }
}

fn find_default_workflow() -> Result<PathBuf> {
    let dir = Path::new(".grit/workflows");
    let mut candidates = Vec::new();
    if dir.is_dir() {
        for entry in std::fs::read_dir(dir)
            .with_context(|| format!("read workflow directory `{}`", dir.display()))?
        {
            let path = entry?.path();
            if path.is_file()
                && matches!(
                    path.extension().and_then(|ext| ext.to_str()),
                    Some("yml" | "yaml")
                )
            {
                candidates.push(path);
            }
        }
    }
    candidates.sort();
    match candidates.len() {
        0 => Err(anyhow!(
            "no workflow specified and `{}` contains no workflow files",
            dir.display()
        )),
        1 => Ok(candidates.remove(0)),
        _ => {
            let names: Vec<String> = candidates
                .iter()
                .map(|path| path.display().to_string())
                .collect();
            Err(anyhow!(
                "multiple workflows found; specify one: {}",
                names.join(", ")
            ))
        }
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
        ConfigCommand::Validate {
            paths,
            kind,
            format,
        } => {
            let files = collect_validate_inputs(&paths)?;
            let kind = kind
                .map(crate::config_validate::ConfigKind::from)
                .unwrap_or_else(|| crate::config_validate::detect_kind(&files));
            let report = crate::config_validate::validate_config_files(kind, &files);
            match format {
                ValidateFormat::Json => println!("{}", report.render_json()),
                ValidateFormat::Human => {
                    if report.is_valid() {
                        println!("{}", report.render_human());
                    } else {
                        eprintln!("{}", report.render_human());
                    }
                }
            }
            if !report.is_valid() {
                std::process::exit(1);
            }
            Ok(())
        }
        ConfigCommand::ApplyDefaults {
            key,
            file,
            audit_loki_url,
            audit_namespace,
            audit_deployment,
            audit_wait_seconds,
        } => {
            let text = std::fs::read_to_string(&key)
                .with_context(|| format!("read signing key {}", key.display()))?;
            let signing_key = SigningKey::from_pkcs8_pem(&text)
                .with_context(|| format!("parse Ed25519 PKCS8 key {}", key.display()))?;
            let body = std::fs::read(&file)
                .with_context(|| format!("read defaults {}", file.display()))?;
            let deployer = match audit_loki_url
                .as_deref()
                .map(str::trim)
                .filter(|url| !url.is_empty())
            {
                Some(loki_url) => {
                    let identity = crate::deployer::resolve_deployer_from_loki(
                        loki_url,
                        &audit_namespace,
                        &audit_deployment,
                        Duration::from_secs(audit_wait_seconds),
                    )
                    .await;
                    match &identity {
                        Some(identity) => eprintln!(
                            "attributing Helm defaults commit to {} <{}> from Kubernetes audit logs",
                            identity.name, identity.email
                        ),
                        None => eprintln!(
                            "warning: no Kubernetes audit-log deployer identity found for {audit_namespace}/{audit_deployment}; falling back to helm"
                        ),
                    }
                    identity
                }
                None => None,
            };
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
            if let Some(identity) = &deployer {
                request = request
                    .header(crate::deployer::DEPLOYER_NAME_HEADER, identity.name.clone())
                    .header(
                        crate::deployer::DEPLOYER_EMAIL_HEADER,
                        identity.email.clone(),
                    );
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

fn collect_validate_inputs(paths: &[PathBuf]) -> Result<BTreeMap<String, String>> {
    let input_paths = if paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        paths.to_vec()
    };
    let mut files = BTreeMap::new();
    for path in input_paths {
        let metadata =
            std::fs::metadata(&path).with_context(|| format!("read {}", path.display()))?;
        if metadata.is_dir() {
            let mut discovered = Vec::new();
            walk_config_directory(&path, &path, &mut discovered)?;
            for (relative, content) in discovered {
                files.insert(relative, content);
            }
        } else if metadata.is_file() {
            let content = std::fs::read_to_string(&path)
                .with_context(|| format!("read {}", path.display()))?;
            let key = validate_file_key(&path);
            files.insert(key, content);
        } else {
            bail!("{} is neither a file nor a directory", path.display());
        }
    }
    Ok(files)
}

fn walk_config_directory(
    root: &Path,
    directory: &Path,
    output: &mut Vec<(String, String)>,
) -> Result<()> {
    let mut entries = std::fs::read_dir(directory)
        .with_context(|| format!("read directory {}", directory.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("read directory {}", directory.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        if entry.file_name() == ".git" {
            continue;
        }
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("inspect {}", path.display()))?;
        if file_type.is_dir() {
            walk_config_directory(root, &path, output)?;
        } else if file_type.is_file()
            && path.extension().and_then(|ext| ext.to_str()) == Some("toml")
        {
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let content = std::fs::read_to_string(&path)
                .with_context(|| format!("read {}", path.display()))?;
            output.push((relative, content));
        }
    }
    Ok(())
}

fn validate_file_key(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_string();
    if let Some(parent) = path
        .parent()
        .and_then(|parent| parent.file_name())
        .and_then(|name| name.to_str())
        && parent == "repos"
    {
        return format!("repos/{name}");
    }
    name
}

fn rules_segments<'a>(org: &'a str, repo: &'a str) -> Vec<&'a str> {
    let mut segments = repo_segments(org, repo);
    segments.push("rules");
    segments
}

fn parse_rules_file_input(repo: &str, text: &str) -> Result<Vec<crate::rules::RuleSpec>> {
    let path = crate::config_files::rule_file_path(repo);
    let file: crate::rules::RuleFile =
        toml::from_str(text).map_err(|error| anyhow!("parse {path}: {error}"))?;
    if file.rules.is_empty() {
        return Ok(Vec::new());
    }
    let validated = crate::rules::parse_rule_file(&path, text).map_err(|error| anyhow!(error))?;
    Ok(validated.rules)
}

async fn run_rules(client: &ApiClient, args: RulesArgs) -> Result<()> {
    match args.command {
        RulesCommand::List { org, repo } => {
            let segments = rules_segments(&org, &repo);
            client.send(Method::GET, &segments, &[], None, false).await
        }
        RulesCommand::Set {
            org,
            repo,
            file,
            clear,
            message,
        } => {
            let rules = if clear {
                Vec::new()
            } else {
                let path =
                    file.ok_or_else(|| anyhow!("--file is required unless --clear is used"))?;
                let text = if path == Path::new("-") {
                    let mut text = String::new();
                    std::io::stdin()
                        .read_to_string(&mut text)
                        .context("read rules TOML from standard input")?;
                    text
                } else {
                    std::fs::read_to_string(&path)
                        .with_context(|| format!("read rules file {}", path.display()))?
                };
                parse_rules_file_input(&repo, &text)?
            };
            let segments = rules_segments(&org, &repo);
            let doc = client
                .request_json(Method::GET, &segments, &[], None)
                .await?
                .ok_or_else(|| anyhow!("rules document returned no body"))?;
            let base_commit = doc["base_commit"]
                .as_str()
                .or_else(|| doc["head"].as_str())
                .ok_or_else(|| anyhow!("rules document missing base_commit"))?
                .to_string();
            let mut body = Map::new();
            body.insert("base_commit".to_string(), json!(base_commit));
            if let Some(message) = message
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
            {
                body.insert("message".to_string(), json!(message));
            }
            body.insert(
                "rules".to_string(),
                serde_json::to_value(&rules).context("encode rules")?,
            );
            client
                .send(
                    Method::PUT,
                    &segments,
                    &[],
                    Some(Value::Object(body)),
                    false,
                )
                .await
        }
    }
}

fn ci_runs_segments<'a>(org: &'a str, repo: &'a str) -> Vec<&'a str> {
    vec!["api", "v1", "orgs", org, "repos", repo, "runs"]
}

async fn run_ci(client: &ApiClient, args: CiArgs) -> Result<()> {
    match args.command {
        CiCommand::List {
            org,
            repo,
            status,
            event,
            branch,
            workflow,
            actor,
        } => {
            let segments = ci_runs_segments(&org, &repo);
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(value) = status {
                query.push(("status", value));
            }
            if let Some(value) = event {
                query.push(("event", value));
            }
            if let Some(value) = branch {
                query.push(("branch", value));
            }
            if let Some(value) = workflow {
                query.push(("workflow", value));
            }
            if let Some(value) = actor {
                query.push(("actor", value));
            }
            client
                .send(Method::GET, &segments, &query, None, false)
                .await
        }
        CiCommand::Run {
            org,
            repo,
            workflow,
            git_ref,
        } => {
            let segments = ci_runs_segments(&org, &repo);
            let mut body = Map::new();
            if let Some(workflow) = workflow {
                body.insert("workflow".to_string(), json!(workflow));
            }
            if let Some(reference) = git_ref {
                body.insert("ref".to_string(), json!(reference));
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
        CiCommand::View { org, repo, run_id } => {
            let mut segments = ci_runs_segments(&org, &repo);
            let id = run_id.to_string();
            segments.push(&id);
            client.send(Method::GET, &segments, &[], None, false).await
        }
        CiCommand::Logs {
            org,
            repo,
            run_id,
            job,
        } => {
            let mut base = ci_runs_segments(&org, &repo);
            let id = run_id.to_string();
            base.push(&id);
            let job_id = match job {
                Some(job_id) => job_id,
                None => {
                    let detail = client
                        .request_json(Method::GET, &base, &[], None)
                        .await?
                        .ok_or_else(|| anyhow!("run detail returned no body"))?;
                    detail
                        .get("jobs")
                        .and_then(Value::as_array)
                        .and_then(|jobs| {
                            jobs.iter().find_map(|job| {
                                job.get("job")
                                    .and_then(|value| value.get("id"))
                                    .or_else(|| job.get("id"))
                                    .and_then(Value::as_i64)
                            })
                        })
                        .ok_or_else(|| anyhow!("run has no jobs"))?
                }
            };
            let job_id = job_id.to_string();
            let mut logs_segments = base.clone();
            logs_segments.extend(["jobs", &job_id, "logs"]);
            let response = client
                .request_json(Method::GET, &logs_segments, &[], None)
                .await?
                .ok_or_else(|| anyhow!("logs returned no body"))?;
            let mut stdout = std::io::stdout().lock();
            if let Some(logs) = response.get("logs").and_then(Value::as_array) {
                for log in logs {
                    let line = log.get("line").and_then(Value::as_str).unwrap_or_default();
                    writeln!(stdout, "{line}")?;
                }
            } else {
                let pretty = serde_json::to_string_pretty(&response)?;
                writeln!(stdout, "{pretty}")?;
            }
            Ok(())
        }
        CiCommand::Cancel { org, repo, run_id } => {
            let mut segments = ci_runs_segments(&org, &repo);
            let id = run_id.to_string();
            segments.push(&id);
            segments.push("cancel");
            client.send(Method::POST, &segments, &[], None, false).await
        }
        CiCommand::Rerun { org, repo, run_id } => {
            let mut segments = ci_runs_segments(&org, &repo);
            let id = run_id.to_string();
            segments.push(&id);
            segments.push("rerun");
            client.send(Method::POST, &segments, &[], None, false).await
        }
        CiCommand::Wait(args) => run_ci_wait(client, args).await,
        CiCommand::Runner(_) => {
            bail!("internal error: runner command is handled before API login")
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CiWaitOutcome {
    Success,
    Failure,
    Cancelled,
    TimedOut,
}

impl CiWaitOutcome {
    fn exit_code(self) -> i32 {
        match self {
            CiWaitOutcome::Success => 0,
            CiWaitOutcome::Failure => CI_WAIT_EXIT_FAILURE,
            CiWaitOutcome::Cancelled => CI_WAIT_EXIT_CANCELLED,
            CiWaitOutcome::TimedOut => CI_WAIT_EXIT_TIMED_OUT,
        }
    }
}

#[derive(Deserialize)]
struct CiRunListResponse {
    runs: Vec<RunRecord>,
}

fn ci_wait_status_outcome(status: &str) -> Result<Option<CiWaitOutcome>> {
    match status {
        "queued" | "running" => Ok(None),
        "success" | "skipped" => Ok(Some(CiWaitOutcome::Success)),
        "failure" => Ok(Some(CiWaitOutcome::Failure)),
        "cancelled" => Ok(Some(CiWaitOutcome::Cancelled)),
        "timed_out" => Ok(Some(CiWaitOutcome::TimedOut)),
        other => bail!("unknown workflow run status `{other}`"),
    }
}

/// Determine whether a run has finished. Falls back to the job statuses when
/// the run row has not been recomputed yet, matching the server's aggregation:
/// any failure or timed-out job is a failure, then cancellation, else success.
fn ci_wait_outcome(detail: &RunDetail) -> Result<Option<CiWaitOutcome>> {
    if let Some(outcome) = ci_wait_status_outcome(&detail.run.status)? {
        return Ok(Some(outcome));
    }
    if detail.jobs.is_empty() {
        return Ok(None);
    }
    let mut all_terminal = true;
    let mut failed = false;
    let mut cancelled = false;
    for job in &detail.jobs {
        match job.job.status.as_str() {
            "queued" | "running" => all_terminal = false,
            "success" | "skipped" => {}
            "failure" | "timed_out" => failed = true,
            "cancelled" => cancelled = true,
            other => bail!("unknown job status `{other}`"),
        }
    }
    if !all_terminal {
        return Ok(None);
    }
    Ok(Some(if failed {
        CiWaitOutcome::Failure
    } else if cancelled {
        CiWaitOutcome::Cancelled
    } else {
        CiWaitOutcome::Success
    }))
}

fn ci_wait_commit_matches(sha: &str, prefix: Option<&str>) -> bool {
    match prefix {
        Some(prefix) => {
            let prefix = prefix.trim();
            !prefix.is_empty()
                && sha
                    .to_ascii_lowercase()
                    .starts_with(&prefix.to_ascii_lowercase())
        }
        None => true,
    }
}

fn select_latest_ci_run(
    runs: impl IntoIterator<Item = RunRecord>,
    commit: Option<&str>,
) -> Option<RunRecord> {
    runs.into_iter()
        .filter(|run| ci_wait_commit_matches(&run.commit_sha, commit))
        .max_by_key(|run| (run.run_number, run.id))
}

fn short_commit_sha(sha: &str) -> &str {
    sha.get(..7).unwrap_or(sha)
}

async fn resolve_ci_wait_run_id(
    client: &ApiClient,
    org: &str,
    repo: &str,
    run_id: Option<i64>,
    workflow: Option<&str>,
    branch: Option<&str>,
    commit: Option<&str>,
) -> Result<i64> {
    if let Some(id) = run_id {
        if workflow.is_some() || branch.is_some() || commit.is_some() {
            bail!("a run id cannot be combined with --workflow, --branch or --commit");
        }
        return Ok(id);
    }
    if commit.is_some_and(|commit| commit.trim().is_empty()) {
        bail!("--commit must not be empty");
    }
    let segments = ci_runs_segments(org, repo);
    let mut query: Vec<(&str, String)> = Vec::new();
    if let Some(workflow) = workflow.filter(|workflow| !workflow.trim().is_empty()) {
        query.push(("workflow", workflow.to_string()));
    }
    if let Some(branch) = branch.filter(|branch| !branch.trim().is_empty()) {
        query.push(("branch", branch.to_string()));
    }
    query.push(("limit", "200".to_string()));
    let response = client
        .request_json(Method::GET, &segments, &query, None)
        .await?
        .ok_or_else(|| anyhow!("run list returned no body"))?;
    let list: CiRunListResponse =
        serde_json::from_value(response).context("decode workflow run list")?;
    let run = select_latest_ci_run(list.runs, commit)
        .ok_or_else(|| anyhow!("no workflow run matches the selection"))?;
    Ok(run.id)
}

async fn fetch_ci_run_detail(
    client: &ApiClient,
    org: &str,
    repo: &str,
    run_id: i64,
) -> Result<RunDetail> {
    let mut segments = ci_runs_segments(org, repo);
    let id = run_id.to_string();
    segments.push(&id);
    let response = client
        .request_json(Method::GET, &segments, &[], None)
        .await?
        .ok_or_else(|| anyhow!("run detail returned no body"))?;
    serde_json::from_value(response).context("decode workflow run detail")
}

async fn fetch_ci_job_log_lines(
    client: &ApiClient,
    org: &str,
    repo: &str,
    run_id: i64,
    job_id: i64,
) -> Result<Vec<String>> {
    let mut segments = ci_runs_segments(org, repo);
    let id = run_id.to_string();
    let job = job_id.to_string();
    segments.push(&id);
    segments.push("jobs");
    segments.push(&job);
    segments.push("logs");
    let response = client
        .request_json(Method::GET, &segments, &[], None)
        .await?
        .ok_or_else(|| anyhow!("job logs returned no body"))?;
    Ok(response
        .get("logs")
        .and_then(Value::as_array)
        .map(|logs| {
            logs.iter()
                .filter_map(|log| {
                    log.get("line")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .collect()
        })
        .unwrap_or_default())
}

async fn run_ci_wait(client: &ApiClient, args: CiWaitArgs) -> Result<()> {
    if args.interval == 0 {
        bail!("--interval must be at least 1 second");
    }
    if args.timeout == Some(0) {
        bail!("--timeout must be at least 1 second");
    }
    let run_id = resolve_ci_wait_run_id(
        client,
        &args.org,
        &args.repo,
        args.run_id,
        args.workflow.as_deref(),
        args.branch.as_deref(),
        args.commit.as_deref(),
    )
    .await?;
    let interval = Duration::from_secs(args.interval);
    let started = Instant::now();
    let deadline = args.timeout.map(|secs| started + Duration::from_secs(secs));
    let mut previous_statuses: BTreeMap<i64, String> = BTreeMap::new();
    let mut log_offsets: BTreeMap<i64, usize> = BTreeMap::new();
    let mut announced_run = false;
    loop {
        let detail = fetch_ci_run_detail(client, &args.org, &args.repo, run_id).await?;
        if !announced_run {
            println!(
                "run #{} {} ({}) on {}@{}",
                detail.run.id,
                detail.run.workflow_name,
                detail.run.workflow_path,
                detail.run.ref_short,
                short_commit_sha(&detail.run.commit_sha)
            );
            announced_run = true;
        }
        let mut changed = false;
        for job in &detail.jobs {
            let previous = previous_statuses.get(&job.job.id);
            if previous.map(String::as_str) != Some(job.job.status.as_str()) {
                println!(
                    "job {} ({}) [{}]: {}",
                    job.job.job_key, job.job.name, job.job.id, job.job.status
                );
                previous_statuses.insert(job.job.id, job.job.status.clone());
                changed = true;
            }
        }
        if args.follow_logs {
            for job in &detail.jobs {
                let logs =
                    fetch_ci_job_log_lines(client, &args.org, &args.repo, run_id, job.job.id)
                        .await?;
                let offset = log_offsets.get(&job.job.id).copied().unwrap_or(0);
                if offset < logs.len() {
                    let mut stdout = std::io::stdout().lock();
                    for line in logs.iter().skip(offset) {
                        writeln!(stdout, "[{}] {}", job.job.job_key, line)?;
                    }
                    stdout.flush()?;
                    log_offsets.insert(job.job.id, logs.len());
                    changed = true;
                }
            }
        }
        if let Some(outcome) = ci_wait_outcome(&detail)? {
            println!(
                "run #{} finished: {} ({}/{} jobs succeeded)",
                detail.run.id, detail.run.status, detail.run.passed_jobs, detail.run.job_count
            );
            std::io::stdout().flush()?;
            if outcome.exit_code() != 0 {
                std::process::exit(outcome.exit_code());
            }
            return Ok(());
        }
        if changed {
            std::io::stdout().flush()?;
        }
        let now = Instant::now();
        let sleep_for = match deadline {
            Some(deadline) => {
                if now >= deadline {
                    println!(
                        "run #{} still {} after {}s (wait timed out)",
                        detail.run.id,
                        detail.run.status,
                        args.timeout.unwrap_or_default()
                    );
                    std::io::stdout().flush()?;
                    std::process::exit(CiWaitOutcome::TimedOut.exit_code());
                }
                interval.min(deadline.saturating_duration_since(now))
            }
            None => interval,
        };
        tokio::time::sleep(sleep_for).await;
    }
}

struct StoredTokenProvider {
    http: Client,
    issuer: Option<String>,
}

#[async_trait]
impl crate::ci::local::AccessTokenProvider for StoredTokenProvider {
    async fn access_token(&self) -> Result<String> {
        valid_access_token(&self.http, self.issuer.as_deref()).await
    }
}

async fn run_ci_runner(server: &str, args: CiRunnerArgs) -> Result<()> {
    match args.command {
        CiRunnerCommand::Start(args) => run_ci_runner_start(server, args).await,
        CiRunnerCommand::Status(args) => run_ci_runner_status(args),
        CiRunnerCommand::Stop(args) => run_ci_runner_stop(args).await,
    }
}

fn default_runner_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "local".to_string())
}

async fn run_ci_runner_start(server: &str, args: CiRunnerStartArgs) -> Result<()> {
    init_tracing();
    let name = args.name.unwrap_or_else(default_runner_name);
    if args.capacity == 0 {
        bail!("runner capacity must be at least 1");
    }
    let labels = if args.labels.is_empty() {
        vec!["local".to_string()]
    } else {
        args.labels
            .into_iter()
            .map(|label| label.trim().to_string())
            .filter(|label| !label.is_empty())
            .collect()
    };
    if labels.is_empty() {
        bail!("runner must accept at least one non-empty --label");
    }
    if args.capacity > 1 {
        tracing::warn!(
            capacity = args.capacity,
            "local runners execute one job at a time for now; capacity is only declared"
        );
    }
    let state_path = crate::ci::local::state_file_path(&name)?;
    if let Ok(existing) = crate::ci::local::read_runner_state(&state_path)
        && crate::ci::local::is_process_alive(existing.pid)
    {
        bail!(
            "local runner `{name}` is already running (pid {}); use `grit ci runner stop --name {name}` first",
            existing.pid
        );
    }
    if args.background && std::env::var("GRIT_RUNNER_BACKGROUND_CHILD").as_deref() != Ok("1") {
        return spawn_background_runner(&name, &state_path).await;
    }
    let http = Client::new();
    let tokens = Arc::new(StoredTokenProvider {
        http: http.clone(),
        issuer: args.issuer.clone(),
    });
    let api = Arc::new(crate::ci::local::HttpRunnerApi::new(server, tokens)?);
    let runner_id = format!("local-{}", uuid::Uuid::new_v4().simple());
    let mut config =
        crate::ci::local::LocalRunnerConfig::new(server, runner_id, name.clone(), labels.clone());
    config.capacity = args.capacity;
    config.cpu = args.cpu.clone();
    crate::ci::local::register_runner(api.as_ref(), &config).await?;
    let state = crate::ci::local::RunnerState {
        runner_id: config.runner_id.clone(),
        name: name.clone(),
        server: server.to_string(),
        labels: labels.clone(),
        capacity: args.capacity,
        cpu: args.cpu.clone(),
        pid: std::process::id(),
        started_at: now_unix_secs(),
        log_file: std::env::var_os("GRIT_RUNNER_LOG_FILE").map(PathBuf::from),
    };
    crate::ci::local::write_runner_state(&state)?;
    println!(
        "local runner `{name}` registered as {} for labels [{}] on {server}",
        config.runner_id,
        labels.join(", ")
    );
    let shutdown = Arc::new(AtomicBool::new(false));
    spawn_shutdown_signal(shutdown.clone());
    let result = crate::ci::local::run_poll_loop(
        &config,
        api,
        Arc::new(crate::ci::local::TokioCommandRunner),
        shutdown,
    )
    .await;
    let _ = crate::ci::local::remove_runner_state_if_pid(&name, std::process::id());
    if result.is_ok() {
        println!("local runner `{name}` stopped");
    }
    result
}

async fn spawn_background_runner(name: &str, state_path: &Path) -> Result<()> {
    crate::ci::local::state_dir()?;
    let log_path = crate::ci::local::log_file_path(name)?;
    crate::ci::local::write_private_file(&log_path, b"")?;
    let log = std::fs::OpenOptions::new()
        .append(true)
        .open(&log_path)
        .with_context(|| format!("open runner log {}", log_path.display()))?;
    let stdout = log
        .try_clone()
        .with_context(|| format!("clone runner log {}", log_path.display()))?;
    let stderr = log
        .try_clone()
        .with_context(|| format!("clone runner log {}", log_path.display()))?;
    let exe = std::env::current_exe().context("resolve current grit executable")?;
    let mut command = std::process::Command::new(exe);
    for arg in std::env::args_os().skip(1) {
        if arg.to_str() == Some("--background") {
            continue;
        }
        command.arg(arg);
    }
    command
        .env("GRIT_RUNNER_BACKGROUND_CHILD", "1")
        .env("GRIT_RUNNER_LOG_FILE", &log_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(stdout))
        .stderr(std::process::Stdio::from(stderr));
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt as _;
        command.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = command.spawn().context("spawn background local runner")?;
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            bail!(
                "local runner exited during startup with {status}; see log {}",
                log_path.display()
            );
        }
        if let Ok(state) = crate::ci::local::read_runner_state(state_path)
            && state.pid == pid
        {
            println!(
                "local runner `{name}` started in background (pid {pid}, runner id {})",
                state.runner_id
            );
            println!("state: {}", state_path.display());
            println!("log:   {}", log_path.display());
            println!("status: grit ci runner status --name {name}");
            println!("follow: tail -f {}", log_path.display());
            println!("stop:   grit ci runner stop --name {name}");
            return Ok(());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            bail!(
                "timed out waiting for local runner state {}; see log {}",
                state_path.display(),
                log_path.display()
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn spawn_shutdown_signal(shutdown: Arc<AtomicBool>) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut terminate = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    match terminate.as_mut() {
                        Some(stream) => { stream.recv().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        shutdown.store(true, Ordering::SeqCst);
    });
}

fn runner_state_json(record: &crate::ci::local::RunnerStateRecord) -> Value {
    json!({
        "state_file": record.state_file,
        "runner_id": record.state.runner_id,
        "name": record.state.name,
        "server": record.state.server,
        "labels": record.state.labels,
        "capacity": record.state.capacity,
        "cpu": record.state.cpu,
        "pid": record.state.pid,
        "started_at": record.state.started_at,
        "log_file": record.state.log_file,
        "running": record.running(),
    })
}

fn run_ci_runner_status(args: CiRunnerStatusArgs) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    if let Some(name) = args.name {
        let path = crate::ci::local::state_file_path(&name)?;
        if !path.exists() {
            bail!(
                "no local runner named `{name}` is recorded ({})",
                path.display()
            );
        }
        let state = crate::ci::local::read_runner_state(&path)?;
        let record = crate::ci::local::RunnerStateRecord {
            state_file: path,
            state,
        };
        let value = runner_state_json(&record);
        writeln!(stdout, "{}", serde_json::to_string_pretty(&value)?)?;
    } else {
        let records = crate::ci::local::list_runner_states()?;
        let values: Vec<Value> = records.iter().map(runner_state_json).collect();
        writeln!(stdout, "{}", serde_json::to_string_pretty(&values)?)?;
    }
    stdout.flush()?;
    Ok(())
}

async fn run_ci_runner_stop(args: CiRunnerStopArgs) -> Result<()> {
    let records = if let Some(name) = args.name.as_deref() {
        let path = crate::ci::local::state_file_path(name)?;
        if !path.exists() {
            bail!(
                "no local runner named `{name}` is recorded ({})",
                path.display()
            );
        }
        let state = crate::ci::local::read_runner_state(&path)?;
        vec![crate::ci::local::RunnerStateRecord {
            state_file: path,
            state,
        }]
    } else {
        let records = crate::ci::local::list_runner_states()?;
        if records.is_empty() {
            bail!("no local runner state found");
        }
        if records.len() > 1 {
            let names: Vec<&str> = records
                .iter()
                .map(|record| record.state.name.as_str())
                .collect();
            bail!(
                "multiple local runners are recorded ({}); choose one with --name",
                names.join(", ")
            );
        }
        records
    };
    let mut results = Vec::new();
    for record in records {
        let was_running = record.running();
        if was_running {
            crate::ci::local::terminate_process(record.state.pid)
                .with_context(|| format!("stop local runner `{}`", record.state.name))?;
            let deadline = Instant::now() + Duration::from_secs(5);
            while record.running() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if record.running() {
                bail!(
                    "local runner `{}` (pid {}) did not stop within 5 seconds",
                    record.state.name,
                    record.state.pid
                );
            }
        }
        match std::fs::remove_file(&record.state_file) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("remove runner state {}", record.state_file.display())
                });
            }
        }
        results.push(json!({
            "name": record.state.name,
            "runner_id": record.state.runner_id,
            "pid": record.state.pid,
            "was_running": was_running,
            "state_file": record.state_file,
        }));
    }
    let mut stdout = std::io::stdout().lock();
    let value = if results.len() == 1 {
        results.remove(0)
    } else {
        Value::Array(results)
    };
    writeln!(stdout, "{}", serde_json::to_string_pretty(&value)?)?;
    stdout.flush()?;
    Ok(())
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
            template,
            template_config,
            template_content,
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
            if let Some(template) = template {
                body.insert(
                    "template".to_string(),
                    json!({
                        "repo": template,
                        "config": template_config.as_str(),
                        "content": template_content,
                    }),
                );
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
        RepoCommand::Transfer { org, name, to_org } => {
            let mut segments = repo_segments(&org, &name);
            segments.push("transfer");
            let body = json!({ "org": to_org });
            client
                .send(Method::POST, &segments, &[], Some(body), false)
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

fn print_json_value(value: &Value) -> Result<()> {
    let pretty = serde_json::to_string_pretty(value).context("format JSON")?;
    println!("{pretty}");
    Ok(())
}

fn release_collection_segments<'a>(org: &'a str, repo: &'a str) -> Vec<&'a str> {
    let mut segments = repo_segments(org, repo);
    segments.push("releases");
    segments
}

fn release_id_segments<'a>(org: &'a str, repo: &'a str, id: &'a str) -> Vec<&'a str> {
    let mut segments = release_collection_segments(org, repo);
    segments.push(id);
    segments
}

async fn fetch_release_by_tag(
    client: &ApiClient,
    org: &str,
    repo: &str,
    tag: &str,
) -> Result<Value> {
    let mut segments = release_collection_segments(org, repo);
    segments.push("tags");
    segments.push(tag);
    client
        .request_json(Method::GET, &segments, &[], None)
        .await?
        .ok_or_else(|| anyhow!("release for tag `{tag}` returned no body"))
}

async fn fetch_latest_release(client: &ApiClient, org: &str, repo: &str) -> Result<Value> {
    let mut segments = release_collection_segments(org, repo);
    segments.push("latest");
    client
        .request_json(Method::GET, &segments, &[], None)
        .await?
        .ok_or_else(|| anyhow!("latest release returned no body"))
}

async fn fetch_release_by_id(client: &ApiClient, org: &str, repo: &str, id: i64) -> Result<Value> {
    let id_string = id.to_string();
    let segments = release_id_segments(org, repo, &id_string);
    client
        .request_json(Method::GET, &segments, &[], None)
        .await?
        .ok_or_else(|| anyhow!("release {id} returned no body"))
}

fn parse_asset_inputs(arguments: &[String]) -> Result<Vec<(PathBuf, Option<String>)>> {
    arguments
        .iter()
        .map(|argument| {
            let (path_text, label) = match argument.find('#') {
                Some(index) if index > 0 => {
                    (&argument[..index], Some(argument[index + 1..].to_string()))
                }
                _ => (argument.as_str(), None),
            };
            if path_text.is_empty() {
                bail!("empty asset file path");
            }
            Ok((PathBuf::from(path_text), label))
        })
        .collect()
}

fn read_notes(notes: Option<String>, notes_file: Option<PathBuf>) -> Result<Option<String>> {
    let Some(path) = notes_file else {
        return Ok(notes);
    };
    if path == Path::new("-") {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .context("read release notes from standard input")?;
        return Ok(Some(text));
    }
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("read release notes {}", path.display()))?;
    Ok(Some(text))
}

fn asset_content_type(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    let extension = lower.rsplit('.').next().unwrap_or("");
    match extension {
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "tgz" => "application/x-gtar",
        "gz" => "application/gzip",
        "bz2" => "application/x-bzip2",
        "xz" => "application/x-xz",
        "js" => "application/javascript",
        "json" => "application/json",
        "txt" | "md" => "text/plain; charset=utf-8",
        "html" => "text/html; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "svg" => "image/svg+xml",
        "rpm" => "application/x-rpm",
        "deb" => "application/x-debian-package",
        _ => "application/octet-stream",
    }
}

fn wildcard_match(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let mut previous = vec![false; name.len() + 1];
    previous[0] = true;
    for token in pattern {
        let mut current = vec![false; name.len() + 1];
        if token == '*' {
            current[0] = previous[0];
            for position in 1..=name.len() {
                current[position] = previous[position] || current[position - 1];
            }
        } else {
            for position in 1..=name.len() {
                current[position] =
                    (token == '?' || token == name[position - 1]) && previous[position - 1];
            }
        }
        previous = current;
    }
    previous[name.len()]
}

async fn download_to_file(
    client: &ApiClient,
    download_url: &str,
    path: &Path,
    clobber: bool,
) -> Result<()> {
    if path.exists() && !clobber {
        bail!(
            "file `{}` already exists; use --clobber to overwrite",
            path.display()
        );
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("create directory {}", parent.display()))?;
    }
    let response = client.open_download(download_url).await?;
    let mut file = tokio::fs::File::create(path)
        .await
        .with_context(|| format!("create {}", path.display()))?;
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("read asset download chunk")?;
        file.write_all(&chunk)
            .await
            .with_context(|| format!("write {}", path.display()))?;
    }
    file.flush().await?;
    Ok(())
}

async fn run_release(client: &ApiClient, args: ReleaseArgs) -> Result<()> {
    match args.command {
        ReleaseCommand::Create {
            org,
            repo,
            tag,
            files,
            title,
            notes,
            notes_file,
            generate_notes,
            draft,
            prerelease,
        } => {
            let notes = read_notes(notes, notes_file)?;
            let assets = parse_asset_inputs(&files)?;
            let has_assets = !assets.is_empty();
            let mut body = Map::new();
            body.insert("tag_name".to_string(), json!(tag));
            if let Some(title) = title {
                body.insert("title".to_string(), json!(title));
            }
            if let Some(notes) = notes {
                body.insert("body".to_string(), json!(notes));
            }
            body.insert("draft".to_string(), json!(draft || has_assets));
            body.insert("prerelease".to_string(), json!(prerelease));
            if generate_notes {
                body.insert("generate_release_notes".to_string(), json!(true));
            }
            let segments = release_collection_segments(&org, &repo);
            let created = client
                .request_json(Method::POST, &segments, &[], Some(Value::Object(body)))
                .await?
                .ok_or_else(|| anyhow!("release creation returned no body"))?;
            let id = created["id"]
                .as_i64()
                .ok_or_else(|| anyhow!("release creation response missing id"))?;
            let id_string = id.to_string();
            let id_segments = release_id_segments(&org, &repo, &id_string);
            let finish = async {
                for (path, label) in &assets {
                    client
                        .upload_asset(&org, &repo, id, path, label.as_deref())
                        .await?;
                }
                if has_assets && !draft {
                    let published = client
                        .request_json(
                            Method::PATCH,
                            &id_segments,
                            &[],
                            Some(json!({ "draft": false })),
                        )
                        .await?
                        .ok_or_else(|| anyhow!("release publish returned no body"))?;
                    Ok::<Value, anyhow::Error>(published)
                } else {
                    fetch_release_by_id(client, &org, &repo, id).await
                }
            }
            .await;
            match finish {
                Ok(release) => print_json_value(&release),
                Err(error) => {
                    let _ = client
                        .request_json(Method::DELETE, &id_segments, &[], None)
                        .await;
                    Err(error)
                }
            }
        }
        ReleaseCommand::List {
            org,
            repo,
            limit,
            exclude_drafts,
            exclude_pre_releases,
        } => {
            let segments = release_collection_segments(&org, &repo);
            let value = client
                .request_json(Method::GET, &segments, &[], None)
                .await?
                .unwrap_or_else(|| Value::Array(Vec::new()));
            let releases = value
                .as_array()
                .ok_or_else(|| anyhow!("release list was not an array"))?
                .iter()
                .filter(|release| {
                    !(exclude_drafts && release["draft"].as_bool().unwrap_or(false))
                        && !(exclude_pre_releases
                            && release["prerelease"].as_bool().unwrap_or(false))
                })
                .take(limit)
                .cloned()
                .collect::<Vec<_>>();
            print_json_value(&Value::Array(releases))
        }
        ReleaseCommand::View { org, repo, tag } => {
            let release = match tag {
                Some(tag) => fetch_release_by_tag(client, &org, &repo, &tag).await?,
                None => fetch_latest_release(client, &org, &repo).await?,
            };
            print_json_value(&release)
        }
        ReleaseCommand::Edit {
            org,
            repo,
            tag,
            new_tag,
            title,
            notes,
            notes_file,
            draft,
            prerelease,
        } => {
            let existing = fetch_release_by_tag(client, &org, &repo, &tag).await?;
            let id = existing["id"]
                .as_i64()
                .ok_or_else(|| anyhow!("release response missing id"))?;
            let notes = read_notes(notes, notes_file)?;
            let mut body = Map::new();
            if let Some(new_tag) = new_tag {
                body.insert("tag_name".to_string(), json!(new_tag));
            }
            if let Some(title) = title {
                body.insert("title".to_string(), json!(title));
            }
            if let Some(notes) = notes {
                body.insert("body".to_string(), json!(notes));
            }
            if let Some(draft) = draft {
                body.insert("draft".to_string(), json!(draft));
            }
            if let Some(prerelease) = prerelease {
                body.insert("prerelease".to_string(), json!(prerelease));
            }
            if body.is_empty() {
                bail!("no changes specified");
            }
            let id_string = id.to_string();
            let segments = release_id_segments(&org, &repo, &id_string);
            let updated = client
                .request_json(Method::PATCH, &segments, &[], Some(Value::Object(body)))
                .await?
                .ok_or_else(|| anyhow!("release update returned no body"))?;
            print_json_value(&updated)
        }
        ReleaseCommand::Upload {
            org,
            repo,
            tag,
            files,
            clobber,
        } => {
            let existing = fetch_release_by_tag(client, &org, &repo, &tag).await?;
            let id = existing["id"]
                .as_i64()
                .ok_or_else(|| anyhow!("release response missing id"))?;
            let assets = parse_asset_inputs(&files)?;
            let mut existing_assets = BTreeMap::new();
            if let Some(list) = existing["assets"].as_array() {
                for asset in list {
                    if let (Some(name), Some(asset_id)) =
                        (asset["name"].as_str(), asset["id"].as_i64())
                    {
                        existing_assets.insert(name.to_string(), asset_id);
                    }
                }
            }
            for (path, label) in assets {
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| anyhow!("invalid asset path `{}`", path.display()))?
                    .to_string();
                let id_string = id.to_string();
                if let Some(existing_id) = existing_assets.get(&name).copied() {
                    if !clobber {
                        bail!("asset `{name}` already exists; use --clobber to replace it");
                    }
                    let mut segments = release_id_segments(&org, &repo, &id_string);
                    segments.push("assets");
                    let asset_id = existing_id.to_string();
                    segments.push(&asset_id);
                    client
                        .request_json(Method::DELETE, &segments, &[], None)
                        .await?;
                }
                client
                    .upload_asset(&org, &repo, id, &path, label.as_deref())
                    .await?;
                existing_assets.insert(name, 0);
            }
            let release = fetch_release_by_id(client, &org, &repo, id).await?;
            print_json_value(&release)
        }
        ReleaseCommand::Delete {
            org,
            repo,
            tag,
            cleanup_tag,
            yes: _,
        } => {
            let existing = fetch_release_by_tag(client, &org, &repo, &tag).await?;
            let id = existing["id"]
                .as_i64()
                .ok_or_else(|| anyhow!("release response missing id"))?;
            let id_string = id.to_string();
            let segments = release_id_segments(&org, &repo, &id_string);
            let query = if cleanup_tag {
                vec![("cleanup_tag", "true".to_string())]
            } else {
                Vec::new()
            };
            client
                .request_json(Method::DELETE, &segments, &query, None)
                .await?;
            Ok(())
        }
        ReleaseCommand::DeleteAsset {
            org,
            repo,
            tag,
            asset,
        } => {
            let existing = fetch_release_by_tag(client, &org, &repo, &tag).await?;
            let id = existing["id"]
                .as_i64()
                .ok_or_else(|| anyhow!("release response missing id"))?;
            let assets = existing["assets"]
                .as_array()
                .ok_or_else(|| anyhow!("release response missing assets"))?;
            let asset_id = assets
                .iter()
                .find(|candidate| candidate["name"].as_str() == Some(asset.as_str()))
                .and_then(|candidate| candidate["id"].as_i64())
                .ok_or_else(|| anyhow!("asset `{asset}` not found on release `{tag}`"))?;
            let id_string = id.to_string();
            let mut segments = release_id_segments(&org, &repo, &id_string);
            segments.push("assets");
            let asset_id_string = asset_id.to_string();
            segments.push(&asset_id_string);
            client
                .request_json(Method::DELETE, &segments, &[], None)
                .await?;
            Ok(())
        }
        ReleaseCommand::Download {
            org,
            repo,
            tag,
            dir,
            patterns,
            output,
            clobber,
        } => {
            let release = match tag {
                Some(tag) => fetch_release_by_tag(client, &org, &repo, &tag).await?,
                None => fetch_latest_release(client, &org, &repo).await?,
            };
            let assets = release["assets"]
                .as_array()
                .ok_or_else(|| anyhow!("release response missing assets"))?;
            let selected = assets
                .iter()
                .filter(|asset| {
                    let name = asset["name"].as_str().unwrap_or_default();
                    patterns.is_empty()
                        || patterns.iter().any(|pattern| wildcard_match(pattern, name))
                })
                .collect::<Vec<_>>();
            if selected.is_empty() {
                if assets.is_empty() {
                    bail!("no assets to download");
                }
                bail!("no assets match the file pattern");
            }
            if output.is_some() && selected.len() > 1 {
                bail!("cannot use --output with multiple assets");
            }
            for asset in selected {
                let name = asset["name"]
                    .as_str()
                    .ok_or_else(|| anyhow!("release asset missing name"))?;
                let download_url = asset["download_url"]
                    .as_str()
                    .ok_or_else(|| anyhow!("release asset `{name}` missing download_url"))?;
                if let Some(output) = &output {
                    if output == Path::new("-") {
                        let response = client.open_download(download_url).await?;
                        let mut stdout = std::io::stdout().lock();
                        let mut stream = response.bytes_stream();
                        while let Some(chunk) = stream.next().await {
                            let chunk = chunk.context("read asset download chunk")?;
                            stdout.write_all(&chunk)?;
                        }
                        stdout.flush()?;
                    } else {
                        download_to_file(client, download_url, output, clobber).await?;
                    }
                } else {
                    let directory = dir.clone().unwrap_or_else(|| PathBuf::from("."));
                    tokio::fs::create_dir_all(&directory).await?;
                    let destination = directory.join(name);
                    download_to_file(client, download_url, &destination, clobber).await?;
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci::store::JobDetail;

    fn parse_ci_command(args: &[&str]) -> CiCommand {
        let cli = Cli::try_parse_from(args).expect("parse CLI arguments");
        match cli.command {
            Command::Ci(CiArgs { command }) => command,
            other => panic!("expected ci command, got {other:?}"),
        }
    }

    fn parse_runner_command(args: &[&str]) -> CiRunnerCommand {
        let cli = Cli::try_parse_from(args).expect("parse CLI arguments");
        match cli.command {
            Command::Ci(CiArgs {
                command: CiCommand::Runner(CiRunnerArgs { command }),
            }) => command,
            other => panic!("expected ci runner command, got {other:?}"),
        }
    }

    #[test]
    fn parses_local_runner_start_flags() {
        let cli = Cli::try_parse_from([
            "grit",
            "--server",
            "https://grit.example",
            "ci",
            "runner",
            "start",
            "--name",
            "laptop",
            "--label",
            "nixos",
            "--label",
            "linux",
            "--capacity",
            "2",
            "--cpu",
            "4",
            "--background",
        ])
        .expect("parse CLI");
        assert_eq!(cli.server, "https://grit.example");
        let Command::Ci(CiArgs {
            command:
                CiCommand::Runner(CiRunnerArgs {
                    command: CiRunnerCommand::Start(args),
                }),
        }) = cli.command
        else {
            panic!("expected ci runner start");
        };
        assert_eq!(args.name.as_deref(), Some("laptop"));
        assert_eq!(args.labels, vec!["nixos", "linux"]);
        assert_eq!(args.capacity, 2);
        assert_eq!(args.cpu.as_deref(), Some("4"));
        assert!(args.background);
        assert!(args.issuer.is_none());
    }

    #[test]
    fn parses_comma_separated_labels_and_status_stop() {
        let CiRunnerCommand::Start(start) =
            parse_runner_command(&["grit", "ci", "runner", "start", "--label", "nixos,linux"])
        else {
            panic!("expected start");
        };
        assert_eq!(start.labels, vec!["nixos", "linux"]);
        assert_eq!(start.capacity, 1);
        assert!(!start.background);

        let CiRunnerCommand::Status(status) =
            parse_runner_command(&["grit", "ci", "runner", "status", "--name", "laptop"])
        else {
            panic!("expected status");
        };
        assert_eq!(status.name.as_deref(), Some("laptop"));

        let CiRunnerCommand::Stop(stop) = parse_runner_command(&["grit", "ci", "runner", "stop"])
        else {
            panic!("expected stop");
        };
        assert!(stop.name.is_none());
    }

    #[test]
    fn parses_ci_wait_run_id_and_options() {
        let CiCommand::Wait(args) = parse_ci_command(&[
            "grit",
            "ci",
            "wait",
            "--org",
            "acme",
            "--repo",
            "widget",
            "42",
            "--interval",
            "5",
            "--timeout",
            "600",
            "--follow-logs",
        ]) else {
            panic!("expected ci wait");
        };
        assert_eq!(args.org, "acme");
        assert_eq!(args.repo, "widget");
        assert_eq!(args.run_id, Some(42));
        assert!(args.workflow.is_none());
        assert!(args.branch.is_none());
        assert!(args.commit.is_none());
        assert_eq!(args.interval, 5);
        assert_eq!(args.timeout, Some(600));
        assert!(args.follow_logs);
    }

    #[test]
    fn parses_ci_wait_latest_run_filters_and_defaults() {
        let CiCommand::Wait(args) = parse_ci_command(&[
            "grit",
            "ci",
            "wait",
            "--org",
            "acme",
            "--repo",
            "widget",
            "--workflow",
            "ci.yml",
            "--branch",
            "main",
            "--commit",
            "abcdef1",
        ]) else {
            panic!("expected ci wait");
        };
        assert_eq!(args.run_id, None);
        assert_eq!(args.workflow.as_deref(), Some("ci.yml"));
        assert_eq!(args.branch.as_deref(), Some("main"));
        assert_eq!(args.commit.as_deref(), Some("abcdef1"));
        assert_eq!(args.interval, DEFAULT_CI_WAIT_INTERVAL_SECS);
        assert_eq!(args.timeout, None);
        assert!(!args.follow_logs);
    }

    #[test]
    fn ci_wait_maps_terminal_statuses_to_exit_codes() {
        assert_eq!(ci_wait_status_outcome("queued").unwrap(), None);
        assert_eq!(ci_wait_status_outcome("running").unwrap(), None);
        assert_eq!(
            ci_wait_status_outcome("success")
                .unwrap()
                .unwrap()
                .exit_code(),
            0
        );
        assert_eq!(
            ci_wait_status_outcome("skipped")
                .unwrap()
                .unwrap()
                .exit_code(),
            0
        );
        assert_eq!(
            ci_wait_status_outcome("failure")
                .unwrap()
                .unwrap()
                .exit_code(),
            CI_WAIT_EXIT_FAILURE
        );
        assert_eq!(
            ci_wait_status_outcome("cancelled")
                .unwrap()
                .unwrap()
                .exit_code(),
            CI_WAIT_EXIT_CANCELLED
        );
        assert_eq!(
            ci_wait_status_outcome("timed_out")
                .unwrap()
                .unwrap()
                .exit_code(),
            CI_WAIT_EXIT_TIMED_OUT
        );
        assert!(ci_wait_status_outcome("mystery").is_err());
    }

    fn run_detail_with_jobs(run_status: &str, job_statuses: &[&str]) -> RunDetail {
        RunDetail {
            run: RunRecord {
                status: run_status.to_string(),
                ..Default::default()
            },
            jobs: job_statuses
                .iter()
                .enumerate()
                .map(|(index, status)| JobDetail {
                    job: crate::ci::store::JobRecord {
                        id: index as i64 + 1,
                        status: (*status).to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .collect(),
        }
    }

    #[test]
    fn ci_wait_waits_for_all_jobs_to_reach_terminal_state() {
        let running = run_detail_with_jobs("running", &["success", "running"]);
        assert_eq!(ci_wait_outcome(&running).unwrap(), None);

        let failed = run_detail_with_jobs("running", &["success", "failure"]);
        assert_eq!(
            ci_wait_outcome(&failed).unwrap(),
            Some(CiWaitOutcome::Failure)
        );

        let cancelled = run_detail_with_jobs("running", &["success", "cancelled"]);
        assert_eq!(
            ci_wait_outcome(&cancelled).unwrap(),
            Some(CiWaitOutcome::Cancelled)
        );

        let succeeded = run_detail_with_jobs("running", &["success", "skipped"]);
        assert_eq!(
            ci_wait_outcome(&succeeded).unwrap(),
            Some(CiWaitOutcome::Success)
        );

        let terminal = run_detail_with_jobs("failure", &["failure"]);
        assert_eq!(
            ci_wait_outcome(&terminal).unwrap(),
            Some(CiWaitOutcome::Failure)
        );
        let unknown = run_detail_with_jobs("running", &["mystery"]);
        assert!(ci_wait_outcome(&unknown).is_err());
    }

    #[test]
    fn ci_wait_selects_latest_run_matching_commit_prefix() {
        let runs = vec![
            RunRecord {
                id: 10,
                run_number: 1,
                commit_sha: "aaaa000000000000000000000000000000000000".to_string(),
                ..Default::default()
            },
            RunRecord {
                id: 11,
                run_number: 2,
                commit_sha: "bbbb000000000000000000000000000000000000".to_string(),
                ..Default::default()
            },
            RunRecord {
                id: 12,
                run_number: 3,
                commit_sha: "aaaa111111111111111111111111111111111111".to_string(),
                ..Default::default()
            },
        ];
        let latest = select_latest_ci_run(runs.clone(), None).expect("latest run");
        assert_eq!(latest.id, 12);
        let by_commit = select_latest_ci_run(runs.clone(), Some("AAAA")).expect("by commit");
        assert_eq!(by_commit.id, 12);
        let by_short_commit =
            select_latest_ci_run(runs.clone(), Some("bbbb0000")).expect("by short commit");
        assert_eq!(by_short_commit.id, 11);
        assert!(select_latest_ci_run(runs, Some("cccc")).is_none());
        assert_eq!(short_commit_sha("abcdef0123456789"), "abcdef0");
        assert_eq!(short_commit_sha("abc"), "abc");
    }
}
