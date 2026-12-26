//! `openseat-studio-helper`, started by its socket.

use openseat_studio_helper::accounts::{self, Accounts, HostAccounts};
use openseat_studio_helper::units::{self, Systemd, containers::Podman};
use openseat_studio_helper::{Helper, server};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::helper::Policy;
use openseat_studio_types::names::HELPER_CONFIG_FILE;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

async fn run() -> Result<()> {
    let text = std::fs::read_to_string(HELPER_CONFIG_FILE).map_err(|e| {
        Error::new(
            ErrorCode::ConfigFileUnreadable,
            format!("{HELPER_CONFIG_FILE}: {e}."),
        )
    })?;
    let policy = Policy::parse(&text)?;
    // The running program, also while an upgrade replaces its file.
    let accounts = HostAccounts::new("/proc/self/exe".into(), &policy);
    let peer = accounts
        .lookup(&policy.peer_user, Instant::now() + Duration::from_secs(20))
        .await?
        .ok_or_else(|| {
            Error::new(
                ErrorCode::ConfigBadValue,
                "helper.toml: the account of peer_user does not exist.",
            )
        })?;
    let accounts = Arc::new(accounts);
    let podman = Podman::new(accounts.clone(), &policy);
    let helper = Helper::new(policy, accounts, Arc::new(Systemd::default()))
        .with_containers(Arc::new(podman));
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
    server::serve(listener, Arc::new(helper), peer.identity.uid).await
}

fn main() -> ExitCode {
    let arguments: Option<Vec<String>> = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string().ok())
        .collect();
    match arguments.as_deref() {
        Some([]) => {}
        // Not for people: an attempt of the canary runs this program again
        // as one of its accounts.
        Some(given) if let Some(code) = units::query(given) => return code,
        // Nor this: the helper asks itself, see `accounts`.
        Some([mode, name, groups @ ..]) if mode == accounts::CHILD => {
            accounts::child(name, groups);
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("openseat-studio-helper is started by its socket and takes no arguments");
            return ExitCode::from(2);
        }
    }
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .json()
        .flatten_event(true)
        .init();
    match server::to_the_end(run()) {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "the helper cannot run");
            ExitCode::FAILURE
        }
        Ok(Err(error)) => {
            tracing::error!(code = error.code.as_str(), "{}", error.message);
            ExitCode::FAILURE
        }
    }
}
