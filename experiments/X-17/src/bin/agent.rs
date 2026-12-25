//! Stands for the agent: runs as the person of the session, dials the server
//! and serves its `ssh` streams.

#[tokio::main]
async fn main() {
    if let Err(error) = session_ssh::agent::run().await {
        eprintln!("agent: {error}");
        std::process::exit(1);
    }
}
