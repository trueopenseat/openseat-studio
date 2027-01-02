//! `openseat-studio serve`: the start-up order, the listeners and the end.

use crate::health::{self, Health};
use crate::lifecycle::Keeper;
use crate::listener::{self, Site};
use crate::telemetry::{self, Telemetry};
use crate::{App, clusters, keys, lifecycle, network_evidence};
use openseat_studio_auth::Methods;
use openseat_studio_auth::identity::{Accounts, ChildLookup};
use openseat_studio_launch::Backends;
use openseat_studio_store::{Address, AnyStore, PostgresStore, SqliteStore, Store};
use openseat_studio_types::config::{Config, Log, check_secret_file};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::names::HELPER_SOCKET;
use openseat_studio_types::time::{Clock, SystemClock};
use std::fs::TryLockError;
use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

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
    let telemetry = Telemetry::start(&config).map_err(|e| vec![e])?;
    log(&config.log, &telemetry);
    for warning in config.warnings() {
        tracing::warn!("{warning}");
    }
    // Asked for first, so that a stop during the start is heard.
    let stop = stop_requested().map_err(|e| vec![e])?;
    run_telling(config, telemetry, stop, join).await
}

/// [`run`] for a test that has backends of its own.
///
/// The health listener opens before the store is read (OPS-05), so that a
/// server that waits for another one is seen to live.
pub async fn run_with(
    config: Config,
    stop: impl Future<Output = ()>,
    join: impl FnOnce(Parts) -> Result<App>,
) -> Result<(), Vec<Error>> {
    let telemetry = Telemetry::start(&config).map_err(|e| vec![e])?;
    run_telling(config, telemetry, stop, join).await
}

/// Runs the server, and sends what is left for the collector at its end,
/// however it comes.
async fn run_telling(
    config: Config,
    telemetry: Telemetry,
    stop: impl Future<Output = ()>,
    join: impl FnOnce(Parts) -> Result<App>,
) -> Result<(), Vec<Error>> {
    let ended = run_parts(config, &telemetry, stop, join).await;
    telemetry.stop().await;
    ended
}

async fn run_parts(
    config: Config,
    telemetry: &Telemetry,
    stop: impl Future<Output = ()>,
    join: impl FnOnce(Parts) -> Result<App>,
) -> Result<(), Vec<Error>> {
    tokio::pin!(stop);
    look_at_files(&config)?;
    let one = |e| vec![e];
    let lock = lock(&config.server.data_dir).map_err(one)?;
    let address = config.server.health_listen;
    let probes = TcpListener::bind(address)
        .await
        .map_err(|e| one(refused("server.health_listen", address, &e)))?;
    let address = probes.local_addr().unwrap_or(address);
    tracing::info!(%address, "the health listener answers");
    let health = Arc::new(Health::default());
    // It ends with this value, however this function is left.
    let mut aside = JoinSet::new();
    aside.spawn(health::serve(probes, health.clone()));

    let Some((mut app, store)) = assemble(config, telemetry, &mut stop, join).await? else {
        tracing::info!("the server has stopped");
        return Ok(());
    };
    app.health = health;
    app.telemetry = telemetry.clone();
    app.lock = Some(Arc::new(lock));
    let ended = drive(app, stop, None).await;
    store.close().await;
    ended.map_err(|e| vec![e])
}

/// The log as `[log]` wants it. The configuration is read before it, so what
/// is wrong with the configuration is told by the command itself.
fn log(log: &Log, telemetry: &Telemetry) {
    telemetry::join_lines(log.request_id);
    let mut filter = log.level.clone();
    if telemetry.is_on() {
        // What the export says of itself holds the address of the collector.
        // The Studio tells itself when it fails.
        filter.push_str(",opentelemetry=off");
    }
    let filter = tracing_subscriber::EnvFilter::new(filter);
    let builder = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(filter);
    // One that exists already stays.
    let _ = if log.json {
        builder.json().finish().with(telemetry.log()).try_init()
    } else {
        builder.finish().with(telemetry.log()).try_init()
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

/// What the store gives to the rest of the server.
pub struct Parts {
    /// The configuration.
    pub config: Arc<Config>,
    /// The store.
    pub store: Arc<dyn Store>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The id of the installation.
    pub installation: InstallationId,
}

fn join(parts: Parts) -> Result<App> {
    let Parts {
        config,
        store,
        clock,
        installation,
    } = parts;
    let program = std::env::current_exe().map_err(|e| {
        Error::new(
            ErrorCode::InternalUnexpected,
            format!("The path of this program is not known: {e}."),
        )
    })?;
    let lookup = Arc::new(ChildLookup {
        program,
        timeout: config.identity.lookup_timeout.std(),
    });
    let evidence = network_evidence::of(Some(store.clone()));
    let backends = Backends::from_config(&config, installation, HELPER_SOCKET.into(), evidence);
    let accounts = Accounts::new(config.clone(), store.clone(), clock.clone(), lookup)
        .with_mapped_groups(Arc::new(clusters::Mappings(backends.clone())));
    Ok(App::new(config, store, clock, accounts, backends))
}

/// Checks what the configuration names on this host.
fn look_at_files(config: &Config) -> Result<(), Vec<Error>> {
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
        wrong.extend(listener::tls_config(config).err());
    }
    if wrong.is_empty() { Ok(()) } else { Err(wrong) }
}

/// Opens the store and joins the parts. Nothing runs yet. It gives none where
/// `stop` completes while this server waits for another one (RECN-02).
async fn assemble(
    config: Config,
    telemetry: &Telemetry,
    stop: impl Future<Output = ()>,
    join: impl FnOnce(Parts) -> Result<App>,
) -> Result<Option<(App, AnyStore)>, Vec<Error>> {
    let one = |e| vec![e];
    // The keys are made before the store, which stands for them once it is
    // there. A place that cannot be looked at may have a store.
    let database = match &config.store.url_file {
        Some(file) => Some(database(&config, file).await.map_err(one)?),
        None => None,
    };
    let made = match &database {
        // A restore that was cut is finished before anything is judged.
        Some(database) => {
            database.no_restore_stands().await.map_err(one)?;
            database.exists().await.map_err(one)?
        }
        None => config.store.path.try_exists().unwrap_or(true),
    };
    let keys = keys::open(&config, made).map_err(one)?;
    let own = keys::Own::read(&config).map_err(one)?;
    let methods = Methods::open(&config, keys.sealer()).map_err(one)?;
    let config = Arc::new(config);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let ttl = config.lifecycle.lease_ttl.std();
    if made && database.is_none() {
        agree_before(&own, &config.store.path).await.map_err(one)?;
    }
    let keeper = |store: &AnyStore| Keeper::new(store.shared(), clock.clone(), ttl).with_keys(own);
    let (store, begun) = match database {
        None => {
            let store = SqliteStore::open(
                &config.store.path,
                config.store.busy_timeout.std(),
                clock.now(),
            );
            let store = AnyStore::Sqlite(store.await.map_err(one)?);
            let keeper = keeper(&store);
            (store, (keeper, None))
        }
        Some(database) => {
            let store = AnyStore::Postgres(Box::new(database));
            let keeper = keeper(&store);
            match keeper.begin(stop).await {
                Ok(Some(held)) => (store, (keeper, Some(held))),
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
    let shared = telemetry.watched(store.shared());
    let installation = shared.installation_id().await.map_err(one)?;
    let mut app = join(Parts {
        config,
        store: shared,
        clock: clock.clone(),
        installation,
    })
    .map_err(one)?;
    app.auth = app.auth.with_methods(methods);
    let (keeper, held) = begun;
    app.lifecycle.go_on_with(keeper, held);
    Ok(Some((app, store)))
}

/// Compares the keys with those of a file before it is opened, which would
/// already bring it to the version of this program. Whatever else is wrong
/// with the file is said when it is opened.
async fn agree_before(own: &keys::Own, path: &Path) -> Result<()> {
    let Ok(store) = SqliteStore::open_for_check(path).await else {
        return Ok(());
    };
    let agreed = own.agree(&store).await;
    store.close().await;
    match agreed {
        Err(error) if error.code == ErrorCode::StoreKeysDiffer => Err(error),
        _ => Ok(()),
    }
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
pub(crate) fn private_dir(key: &str, dir: &Path) -> Result<()> {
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
    aside.spawn(clusters::watch(
        app.backends.clone(),
        app.lifecycle.active(),
    ));
    if app.telemetry.is_on() {
        let app = app.clone();
        aside.spawn(async move { app.telemetry.watch(&app).await });
    }
    aside.spawn(app.usage.clone().run());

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
    // What was counted since the last time would be lost with the process.
    // Only the holder of the lease writes, so this comes before its end.
    if let Err(e) = app.auth.write_summaries().await {
        tracing::error!("the summaries of refusals are not written: {e}");
    }
    // Steps that began get a while to end, and the lease is released, so that
    // the next start does not wait for it to expire.
    app.lifecycle.shut_down().await;
    tracing::info!("the server has stopped");
    result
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
        .map_err(|e| refused("server.listen", address, &e))?;
    let address = socket.local_addr().unwrap_or(address);
    let _shown = Shown::new(app, address);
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
    // The listeners are open, so a probe may send work from here on.
    let serving = app.health.serving(app.store.clone(), app.lifecycle.term());
    tokio::select! {
        // The agent socket is there before the first request is read.
        biased;
        ended = &mut agents => return Err(ended.err().unwrap_or_else(|| ended_early(None))),
        () = until(active, false) => {
            drop(serving);
            // The sockets and the SSH connections are tasks of their own,
            // and would hear of the end of their agent late or as a fault.
            app.proxy.restart_sockets();
            app.lost.send_replace(());
            return Ok(End::Lost);
        }
        () = stop => {}
        () = &mut accepting => return Err(ended_early(None)),
    }
    // First of all, so that nothing is sent here any more (TOPO-04).
    drop(serving);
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

fn refused(key: &str, address: SocketAddr, cause: &std::io::Error) -> Error {
    let code = match cause.kind() {
        std::io::ErrorKind::AddrInUse => ErrorCode::ListenerAddressInUse,
        _ => ErrorCode::ConfigBadValue,
    };
    Error::new(
        code,
        format!("The server cannot listen on {address}: {cause}."),
    )
    .with("key", key)
}

/// Takes the lock on the data directory, which one server uses (DL-058).
pub(crate) fn lock(dir: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let unusable = |e: std::io::Error| {
        Error::new(
            ErrorCode::ConfigBadValue,
            format!("serve.lock in {} cannot be used: {e}.", dir.display()),
        )
        .with("key", "server.data_dir")
    };
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(dir.join("serve.lock"))
        .map_err(unusable)?;
    match file.try_lock() {
        Ok(()) => {
            // The address of the server before this one.
            file.set_len(0).map_err(unusable)?;
            Ok(file)
        }
        Err(TryLockError::WouldBlock) => Err(Error::of(ErrorCode::ServerAlreadyRunning)),
        Err(TryLockError::Error(e)) => Err(unusable(e)),
    }
}

/// The address in the lock file, from which `check` learns where a running
/// server listens. The lock ends with the process, so a file that stayed
/// behind says nothing.
struct Shown(Option<Arc<std::fs::File>>);

impl Shown {
    fn new(app: &App, address: SocketAddr) -> Self {
        // Without a lock of the start this is the server of a test.
        let file = app
            .lock
            .clone()
            .or_else(|| lock(&app.config.server.data_dir).ok().map(Arc::new));
        let shown = Self(file);
        shown.write(&format!("{address}\n"));
        shown
    }

    fn write(&self, text: &str) {
        use std::os::unix::fs::FileExt;
        if let Some(file) = &self.0
            && let Err(e) = file
                .set_len(0)
                .and_then(|()| file.write_all_at(text.as_bytes(), 0))
        {
            tracing::warn!("serve.lock cannot be written: {e}");
        }
    }
}

impl Drop for Shown {
    fn drop(&mut self) {
        self.write("");
    }
}
