#[tokio::main]
async fn main() {
    if let Err(error) = grit::cli::run().await {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}
