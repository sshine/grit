use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result};
use clap::Parser;
use grit::whittle::WhittleConfig;
use grit_runner::daemon::{DaemonConfig, run_daemon};

#[derive(Parser, Debug)]
#[command(name = "grit-ci", version, about = "Grit CI scheduler daemon")]
struct Cli {
    /// SQLite database shared with Grit.
    #[arg(long, env = "GRIT_DATABASE", default_value = "grit.db")]
    database: PathBuf,
    /// Namespace for created Jobs; defaults to the ServiceAccount namespace.
    #[arg(long, env = "GRIT_CI_NAMESPACE", default_value = "")]
    namespace: String,
    /// Image that provides `/usr/local/bin/grit-runner` for the init container.
    #[arg(
        long,
        env = "GRIT_RUNNER_IMAGE",
        default_value = "cr.shine.town/sshine/grit-runner:latest"
    )]
    runner_image: String,
    /// Public URL of the Grit HTTP API (used by runners).
    #[arg(long, env = "GRIT_PUBLIC_URL", default_value = "http://127.0.0.1:8081")]
    grit_url: String,
    /// Internal Whittle base URL.
    #[arg(long, env = "GRIT_WHITTLE_URL")]
    whittle_url: Option<String>,
    /// Public Whittle issuer URL (defaults to the base URL).
    #[arg(long, env = "GRIT_WHITTLE_ISSUER")]
    whittle_issuer: Option<String>,
    #[arg(long, env = "GRIT_WHITTLE_CLIENT_ID", default_value = "grit")]
    whittle_client_id: String,
    #[arg(long, env = "GRIT_WHITTLE_CLIENT_SECRET", default_value = "")]
    whittle_client_secret: String,
    #[arg(long, env = "GRIT_WHITTLE_AUDIENCE", default_value = "grit")]
    whittle_audience: String,
    #[arg(long, env = "GRIT_CI_POLL_SECONDS", default_value_t = 2)]
    poll_seconds: u64,
    /// Print Job manifests instead of calling Kubernetes.
    #[arg(long)]
    dry_run: bool,
    /// Process one tick and exit (useful with --dry-run and in tests).
    #[arg(long)]
    once: bool,
}

impl Cli {
    fn into_config(self) -> Result<DaemonConfig> {
        let base_url = self
            .whittle_url
            .context("GRIT_WHITTLE_URL or --whittle-url is required")?;
        let issuer = self.whittle_issuer.unwrap_or_else(|| base_url.clone());
        Ok(DaemonConfig {
            database: self.database,
            namespace: self.namespace,
            runner_install_image: self.runner_image,
            grit_api_url: self.grit_url,
            whittle: WhittleConfig {
                base_url: base_url.trim_end_matches('/').to_string(),
                issuer: issuer.trim_end_matches('/').to_string(),
                client_id: self.whittle_client_id,
                client_secret: self.whittle_client_secret,
                audience: self.whittle_audience,
                timeout: Duration::from_secs(10),
            },
            poll_interval: Duration::from_secs(self.poll_seconds.max(1)),
            dry_run: self.dry_run,
            once: self.once || self.dry_run,
        })
    }
}

#[tokio::main]
async fn main() {
    let filter = std::env::var("GRIT_LOG").unwrap_or_else(|_| "info".to_string());
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    let cli = Cli::parse();
    let config = match cli.into_config() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("grit-ci: {error:#}");
            std::process::exit(2);
        }
    };
    if let Err(error) = run_daemon(config).await {
        eprintln!("grit-ci: {error:#}");
        std::process::exit(1);
    }
}
