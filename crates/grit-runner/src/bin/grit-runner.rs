use clap::{Parser, Subcommand};

use grit_runner::execute::{ExecutorConfig, execute};

#[derive(Parser, Debug)]
#[command(name = "grit-runner", version, about = "In-job runner for Grit CI")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Claim the assigned job, run its steps and report logs and status.
    Execute,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let filter = std::env::var("GRIT_LOG").unwrap_or_else(|_| "info".to_string());
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    match cli.command.unwrap_or(Command::Execute) {
        Command::Execute => {
            let config = match ExecutorConfig::from_env() {
                Ok(config) => config,
                Err(error) => {
                    eprintln!("grit-runner: {error:#}");
                    std::process::exit(2);
                }
            };
            match execute(&config).await {
                Ok(0) => {}
                Ok(code) => std::process::exit(code),
                Err(error) => {
                    eprintln!("grit-runner: {error:#}");
                    std::process::exit(1);
                }
            }
        }
    }
}
