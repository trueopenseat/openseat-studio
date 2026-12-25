//! `openseat-studio-pamd`, started by its socket.

use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::names::PAMD_CONFIG_FILE;
use openseat_studio_types::pamd::Config;
use std::process::ExitCode;
use std::sync::Arc;

async fn run() -> Result<()> {
    let text = std::fs::read_to_string(PAMD_CONFIG_FILE).map_err(|e| {
        Error::new(
            ErrorCode::ConfigFileUnreadable,
            format!("{PAMD_CONFIG_FILE}: {e}."),
        )
    })?;
    let config = Config::parse(&text)?;
    let no_socket = |why: String| {
        Error::new(
            ErrorCode::InternalUnexpected,
            format!("The broker is started by its socket: {why}."),
        )
    };
    let socket = listenfd::ListenFd::from_env()
        .take_unix_listener(0)
        .map_err(|e| no_socket(e.to_string()))?
        .ok_or_else(|| no_socket("no socket was passed".into()))?;
    socket
        .set_nonblocking(true)
        .map_err(|e| no_socket(e.to_string()))?;
    let listener =
        tokio::net::UnixListener::from_std(socket).map_err(|e| no_socket(e.to_string()))?;
    openseat_studio_pamd::serve(listener, Arc::new(config)).await
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(code = error.code.as_str(), "{}", error.message);
            ExitCode::FAILURE
        }
    }
}
