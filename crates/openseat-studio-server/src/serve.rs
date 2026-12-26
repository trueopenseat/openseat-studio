//! `openseat-studio serve`: the start-up order, the listeners and the end.

use crate::lifecycle::Keeper;
use crate::listener::{self, Site};
use crate::{App, keys, lifecycle};
use openseat_studio_auth::Methods;
use openseat_studio_auth::identity::{Accounts, ChildLookup};
use openseat_studio_launch::Backends;
use openseat_studio_store::{Address, AnyStore, PostgresStore, SqliteStore};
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
use tokio::task::JoinSet;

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
    tokio::pin!(stop);
    let Some((app, store)) = assemble(config, &mut stop).await? else {
        tracing::info!("the server has stopped");
        return Ok(());
    };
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

/// Lets the process open as many files as it is allowed to. The usual first
/// limit of 1024 is for programs that still use `select`.
fn more_files() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let limit = getrlimit(Resource::Nofile);
    let more = Rlimit {
        current: limit.maximum,
        maximum: limit.maximum,
    };
    if let Err(e) = setrlimit(Resource::Nofile, more) {
        tracing::warn!("the limit of open files stays at {:?}: {e}", limit.current);
    }
}

/// Checks what the configuration names on this host, opens the store and
/// joins the parts. Nothing runs yet. It gives none where `stop` completes
/// while this server waits for another one (RECN-02).
async fn assemble(
    config: Config,
    stop: impl Future<Output = ()>,
) -> Result<Option<(App, AnyStore)>, Vec<Error>> {
    let mut wrong = Vec::new();
    for (key, dir) in [
        ("server.data_dir", &config.server.data_dir),
        ("server.keys_dir", &config.server.keys_dir),
    ] {
        wrong.extend(private_dir(key, dir).err());
    }
    more_files();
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
    // The keys are made before the store, which stands for them once it is
    // there. A place that cannot be looked at may have a store.
    let database = match &config.store.url_file {
        Some(file) => Some(database(&config, file).await.map_err(one)?),
        None => None,
    };
    let made = match &database {
        Some(database) => database.exists().await.map_err(one)?,
        None => config.store.path.try_exists().unwrap_or(true),
    };
    let keys = keys::open(&config, made).map_err(one)?;
    let methods = Methods::open(&config, keys.sealer()).map_err(one)?;
    let config = Arc::new(config);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let (store, begun) = match database {
        None => {
            let store = SqliteStore::open(
                &config.store.path,
                config.store.busy_timeout.std(),
                clock.now(),
            );
            (AnyStore::Sqlite(store.await.map_err(one)?), None)
        }
        Some(database) => {
            let store = AnyStore::Postgres(Box::new(database));
            let ttl = config.lifecycle.lease_ttl.std();
            let keeper = Keeper::new(store.shared(), clock.clone(), ttl);
            match keeper.begin(stop).await {
                Ok(Some(lease)) => (store, Some((keeper, lease))),
                Ok(None) => {
                    store.close().await;
                    return Ok(None);
                }
                Err(error) => {
                    store.close().await;
                    return Err(one(error));
                }
            }
        }
    };
    let shared = store.shared();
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
    let mut app = App::new(config, shared, clock, accounts, backends);
    app.auth = app.auth.with_methods(methods);
    if let Some((keeper, lease)) = begun {
        app.lifecycle.go_on_with(keeper, lease);
    }
    Ok(Some((app, store)))
}

/// Reaches the database that `store.url_file` names. Nothing is made yet.
async fn database(config: &Config, file: &Path) -> Result<PostgresStore> {
    let address = Address::read(file)?;
    if let Some(weak) = address.warning() {
        tracing::warn!("{weak}");
    }
    PostgresStore::connect(&address, config.store.max_connections).await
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
///
/// One instance is active at a time (RECN-02). While this one does not hold
/// the lease it opens no port and no agent socket, and it waits.
pub async fn drive(
    app: App,
    stop: impl Future<Output = ()>,
    mut listening: Option<oneshot::Sender<SocketAddr>>,
) -> Result<()> {
    let tls = listener::tls_config(&app.config)?;
    // The configured lengths may have changed since the last start.
    app.auth.apply_limits().await?;
    tokio::pin!(stop);

    // They end with this value, however this function is left.
    let mut aside = JoinSet::new();
    let auth = app.auth.clone();
    aside.spawn(async move {
        loop {
            tokio::time::sleep(SUMMARIES_EVERY).await;
            if let Err(e) = auth.write_summaries().await {
                tracing::error!("the summaries of refusals are not written: {e}");
            }
        }
    });
    // Asks the installed products for their versions, so that the first start
    // does not wait for it.
    let catalogue = app.catalogue.clone();
    aside.spawn(async move { catalogue.warm().await });

    let mut sessions = JoinSet::new();
    sessions.spawn(lifecycle::Lifecycle::run(app.lifecycle.clone()));
    let mut active = app.lifecycle.active();
    let result = loop {
        tokio::select! {
            () = &mut stop => break Ok(()),
            ended = sessions.join_next() => break Err(ended_early(ended)),
            () = until(&mut active, true) => {}
        }
        let served = serve(&app, tls.clone(), &mut stop, &mut active, &mut listening);
        let served = tokio::select! {
            served = served => served,
            ended = sessions.join_next() => Err(ended_early(ended)),
        };
        match served {
            Ok(End::Asked) => break Ok(()),
            Ok(End::Lost) => tracing::warn!("the listener is closed until the lease is back"),
            Err(error) => break Err(error),
        }
    };
    // Steps that began get a while to end, and the lease is released, so that
    // the next start does not wait for it to expire.
    app.lifecycle.shut_down().await;
    // What was counted since the last time would be lost with the process.
    let summed = app.auth.write_summaries().await;
    tracing::info!("the server has stopped");
    result.and(summed)
}

/// How serving ended.
enum End {
    /// The server is to stop, and everything has taken its leave.
    Asked,
    /// Another instance may be active now, so everything is cut.
    Lost,
}

/// Serves while this instance is the active one.
async fn serve(
    app: &App,
    tls: Option<Arc<rustls::ServerConfig>>,
    stop: &mut (impl Future<Output = ()> + Unpin),
    active: &mut watch::Receiver<bool>,
    listening: &mut Option<oneshot::Sender<SocketAddr>>,
) -> Result<End> {
    let address = app.config.server.listen;
    let socket = TcpListener::bind(address)
        .await
        .map_err(|e| refused(address, &e))?;
    let address = socket.local_addr().unwrap_or(address);
    // `check` reads the address of a running server from it. The lock ends with
    // the process, so a file that stayed behind says nothing.
    let _held = hold(&app.config.server.data_dir, address);
    let (closing, closed) = watch::channel(false);
    let site = Arc::new(Site::new(app.clone()));
    // Both run as part of this function. When it ends, their connections and
    // the streams over them end too.
    let agents = app.agents.serve(app.lifecycle.clone());
    let accepting = listener::serve(site, socket, tls, closed, STOP_LIMIT);
    tokio::pin!(agents, accepting);
    tracing::info!(%address, host = app.config.server.host, "the server listens");
    if let Some(listening) = listening.take() {
        let _ = listening.send(address);
    }
    tokio::select! {
        // The agent socket is there before the first request is read.
        biased;
        ended = &mut agents => return Err(ended.err().unwrap_or_else(|| ended_early(None))),
        () = until(active, false) => return Ok(End::Lost),
        () = stop => {}
        () = &mut accepting => return Err(ended_early(None)),
    }
    tracing::info!("the server was asked to stop");
    // No new connection, and the sockets of the sessions are closed; requests
    // that are open may end, but for the answers without an end, which are
    // cut. The agents still serve them.
    let _ = closing.send(true);
    app.stopping.send_replace(true);
    tokio::select! {
        _ = async { tokio::join!(app.proxy.drain(), &mut accepting) } => {}
        _ = &mut agents => return Ok(End::Asked),
        () = until(active, false) => return Ok(End::Asked),
    }
    // The agents are told, and what they still report is written.
    app.agents.shut_down();
    if let Ok(Err(error)) = tokio::time::timeout(AGENTS_LIMIT, agents).await {
        tracing::warn!(%error, "the agent socket ended with an error");
    }
    Ok(End::Asked)
}

/// Waits until the instance is, or is no more, the active one.
async fn until(active: &mut watch::Receiver<bool>, wanted: bool) {
    // The sender lives as long as the lifecycle, which the caller holds.
    let _ = active.wait_for(|is| *is == wanted).await;
}

/// A part that runs as long as the server came to an end.
fn ended_early(ended: Option<std::result::Result<Result<()>, tokio::task::JoinError>>) -> Error {
    match ended {
        Some(Ok(Err(error))) => error,
        Some(Err(error)) => Error::new(
            ErrorCode::InternalUnexpected,
            format!("A part of the server ended: {error}."),
        ),
        _ => Error::new(
            ErrorCode::InternalUnexpected,
            "A part of the server ended before it was asked to.",
        ),
    }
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
