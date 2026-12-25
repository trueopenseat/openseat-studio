//! `openseat-studio serve`: the start-up order, the listeners and the end.

use crate::listener::{self, Site};
use crate::{App, lifecycle};
use openseat_studio_auth::identity::{Accounts, ChildLookup};
use openseat_studio_launch::Backends;
use openseat_studio_store::{SqliteStore, Store};
use openseat_studio_types::config::{Config, Log, check_secret_file};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::names::HELPER_SOCKET;
use openseat_studio_types::time::{Clock, SystemClock};
use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{oneshot, watch};

/// How long open requests get once the server was asked to stop.
const STOP_LIMIT: Duration = Duration::from_secs(30);

/// How often the refusals beyond the caps are summed up.
const SUMMARIES_EVERY: Duration = Duration::from_secs(30);

/// How long the agents get to take their leave.
const AGENTS_LIMIT: Duration = Duration::from_secs(10);

/// Runs the server until it is asked to end. Every mistake of the
/// configuration is in the answer.
pub async fn run(file: &Path) -> Result<(), Vec<Error>> {
    let config = Config::load(file)?;
    log(&config.log);
    for warning in config.warnings() {
        tracing::warn!("{warning}");
    }
    // Asked for first, so that a stop during the start is heard.
    let stop = stop_requested().map_err(|e| vec![e])?;
    let (app, store) = assemble(config).await?;
    let ended = drive(app, stop, None).await;
    store.close().await;
    ended.map_err(|e| vec![e])
}

/// The log as `[log]` wants it. The configuration is read before it, so what
/// is wrong with the configuration is told by the command itself.
fn log(log: &Log) {
    let filter = tracing_subscriber::EnvFilter::new(&log.level);
    let builder = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(filter);
    // One that exists already stays.
    let _ = if log.json {
        builder.json().try_init()
    } else {
        builder.try_init()
    };
}

fn stop_requested() -> Result<impl Future<Output = ()>> {
    let handler = |kind| {
        signal(kind).map_err(|e| {
            Error::new(
                ErrorCode::InternalUnexpected,
                format!("Signals cannot be handled: {e}."),
            )
        })
    };
    let mut term = handler(SignalKind::terminate())?;
    let mut int = handler(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
        tracing::info!("the server was asked to stop");
    })
}

/// Checks what the configuration names on this host, opens the store and
/// joins the parts. Nothing runs yet.
async fn assemble(config: Config) -> Result<(App, SqliteStore), Vec<Error>> {
    let mut wrong = Vec::new();
    for (key, dir) in [
        ("server.data_dir", &config.server.data_dir),
        ("server.keys_dir", &config.server.keys_dir),
    ] {
        wrong.extend(private_dir(key, dir).err());
    }
    let uid = rustix::process::geteuid().as_raw();
    for (key, file) in config.secret_files() {
        wrong.extend(check_secret_file(key, file, uid).err());
    }
    if wrong.is_empty() {
        wrong.extend(listener::tls_config(&config).err());
    }
    if !wrong.is_empty() {
        return Err(wrong);
    }

    let one = |e| vec![e];
    let config = Arc::new(config);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let store = SqliteStore::open(
        &config.store.path,
        config.store.busy_timeout.std(),
        clock.now(),
    )
    .await
    .map_err(one)?;
    let shared: Arc<dyn Store> = Arc::new(store.clone());
    let installation = shared.installation_id().await.map_err(one)?;
    let program = std::env::current_exe().map_err(|e| {
        one(Error::new(
            ErrorCode::InternalUnexpected,
            format!("The path of this program is not known: {e}."),
        ))
    })?;
    let lookup = Arc::new(ChildLookup {
        program,
        timeout: config.identity.lookup_timeout.std(),
    });
    let accounts = Accounts::new(config.clone(), shared.clone(), clock.clone(), lookup);
    let backends = Backends::from_config(&config, installation, HELPER_SOCKET.into());
    Ok((App::new(config, shared, clock, accounts, backends), store))
}

/// Makes a directory that only the Studio reads, where there is none.
fn private_dir(key: &str, dir: &Path) -> Result<()> {
    let made = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir);
    made.map_err(|e| {
        Error::new(
            ErrorCode::ConfigBadValue,
            format!("The directory of {key} cannot be made or used: {e}."),
        )
        .with("key", key)
    })
}

/// Runs the parts of `app` until `stop` completes. `listening` learns the
/// address once the server takes connections.
pub async fn drive(
    app: App,
    stop: impl Future<Output = ()>,
    listening: Option<oneshot::Sender<SocketAddr>>,
) -> Result<()> {
    let tls = listener::tls_config(&app.config)?;
    tokio::pin!(stop);
    let mut parts = tokio::task::JoinSet::new();
    let sessions = app.lifecycle.clone();
    parts.spawn(async move { ("the sessions", lifecycle::Lifecycle::run(sessions).await) });
    let (agents, events) = (app.agents.clone(), app.lifecycle.clone());
    parts.spawn(async move { ("the agents", agents.serve(events).await) });

    // The configured lengths may have changed since the last start.
    app.auth.apply_limits().await?;
    let auth = app.auth.clone();
    let summaries = tokio::spawn(async move {
        loop {
            tokio::time::sleep(SUMMARIES_EVERY).await;
            if let Err(e) = auth.write_summaries().await {
                tracing::error!("the summaries of refusals are not written: {e}");
            }
        }
    });

    let catalogue = app.catalogue.clone();
    // Asks the installed products for their versions, so that the first start
    // does not wait for it.
    let warm = tokio::spawn(async move { catalogue.warm().await });

    let address = app.config.server.listen;
    let socket = TcpListener::bind(address)
        .await
        .map_err(|e| refused(address, &e))?;
    let address = socket.local_addr().unwrap_or(address);
    tracing::info!(%address, host = app.config.server.host, "the server listens");
    // `check` reads the address of a running server from it. The lock ends with
    // the process, so a file that stayed behind says nothing.
    let _held = hold(&app.config.server.data_dir, address);
    if let Some(listening) = listening {
        let _ = listening.send(address);
    }
    let (closing, closed) = watch::channel(false);
    let site = Arc::new(Site::new(app.clone()));
    let accepting = tokio::spawn(listener::serve(site, socket, tls, closed, STOP_LIMIT));

    loop {
        tokio::select! {
            () = &mut stop => break,
            Some(ended) = parts.join_next() => match ended {
                Ok((part, Err(error))) => {
                    tracing::error!(code = error.code.as_str(), "{part} ended: {}", error.message);
                }
                Ok((part, Ok(()))) => tracing::error!("{part} ended"),
                Err(error) => tracing::error!("a part of the server ended: {error}"),
            },
        }
    }
    // No new connection, and the sockets of the sessions are closed; requests
    // that are open may end.
    let _ = closing.send(true);
    app.proxy.drain().await;
    let _ = accepting.await;
    warm.abort();
    summaries.abort();
    // What was counted since the last time would be lost with the process.
    app.auth.write_summaries().await?;
    // The agents are told, and what they still report is written.
    app.agents.shut_down();
    let _ = tokio::time::timeout(AGENTS_LIMIT, async {
        while let Some(ended) = parts.join_next().await {
            if matches!(ended, Ok(("the agents", _))) {
                break;
            }
        }
    })
    .await;
    parts.shutdown().await;
    tracing::info!("the server has stopped");
    Ok(())
}

fn refused(address: SocketAddr, cause: &std::io::Error) -> Error {
    let code = match cause.kind() {
        std::io::ErrorKind::AddrInUse => ErrorCode::ListenerAddressInUse,
        _ => ErrorCode::ConfigBadValue,
    };
    Error::new(
        code,
        format!("The server cannot listen on {address}: {cause}."),
    )
    .with("key", "server.listen")
}

/// Writes the address into `serve.lock` and keeps the file locked.
fn hold(dir: &Path, address: SocketAddr) -> Option<std::fs::File> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let held = || {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(dir.join("serve.lock"))?;
        file.try_lock()?;
        file.set_len(0)?;
        writeln!(file, "{address}")?;
        Ok::<_, std::io::Error>(file)
    };
    held()
        .inspect_err(|e| tracing::warn!("serve.lock cannot be written: {e}"))
        .ok()
}
