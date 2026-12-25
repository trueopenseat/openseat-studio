//! `openseat-studio-helper`, started by its socket.

use openseat_studio_helper::{Helper, accounts::HostAccounts, server, units, units::Systemd};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::helper::Policy;
use openseat_studio_types::names::HELPER_CONFIG_FILE;
use std::process::ExitCode;
use std::sync::Arc;

async fn run() -> Result<()> {
    let text = std::fs::read_to_string(HELPER_CONFIG_FILE).map_err(|e| {
        Error::new(
            ErrorCode::ConfigFileUnreadable,
            format!("{HELPER_CONFIG_FILE}: {e}."),
        )
    })?;
    let helper = Helper::new(
        Policy::parse(&text)?,
        Arc::new(HostAccounts),
        Arc::new(Systemd::default()),
    );
    let no_socket = |why: String| {
        Error::new(
            ErrorCode::InternalUnexpected,
            format!("The helper is started by its socket: {why}."),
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
    server::serve(listener, Arc::new(helper)).await
}

#[tokio::main]
async fn main() -> ExitCode {
    // Not for people: an attempt of the canary runs this program again as
    // one of its accounts.
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = units::query(&arguments) {
        return code;
    }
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
