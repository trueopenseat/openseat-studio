//! Several servers on one store (TOPO-02 to TOPO-04): each is a process with
//! a configuration, keys and ports of its own, and so is each agent. The
//! sessions run in a backend that all the servers reach, as a cluster is.
//!
//! It needs a Postgres server: see `host/database.rs`. What belongs to
//! Kubernetes itself is not here: the probes of the kubelet, the Service in
//! front of the servers, and agents that connect by a URL.

#[path = "../../openseat-studio-server/tests/common/mod.rs"]
mod common;
#[path = "host/database.rs"]
mod database;
#[path = "several/launcher.rs"]
mod launcher;

use common::running::Jar;
use database::Database;
use futures_util::{SinkExt, StreamExt};
use launcher::{BACKEND, Shared, give};
use openseat_studio_auth::identity::{Accounts, ChildLookup};
use openseat_studio_auth::users::{By, NewUser};
use openseat_studio_auth::{Auth, Browser, SignIn};
use openseat_studio_launch::Backends;
use openseat_studio_proxy::ladder::SuffixList;
use openseat_studio_server::{App, serve};
use openseat_studio_store::AnyStore;
use openseat_studio_store::model::{AuditFilter, Page};
use openseat_studio_types::authz::Scope;
use openseat_studio_types::config::Config;
use openseat_studio_types::handle::Handle;
use openseat_studio_types::identity::{LookupAnswer, PosixIdentity, Resolution};
use openseat_studio_types::names::{
    BOOTSTRAP_ENV, BOOTSTRAP_FILE, RUNTIME_DIR_ENV, TEST_RUNTIME_ROOT,
};
use openseat_studio_types::secret::Secret;
use openseat_studio_types::ssh::{STREAM_HEADER, SUBPROTOCOL};
use openseat_studio_types::time::{Clock, SystemClock};
use rustix::process::Signal;
use serde_json::{Value, json};
use sqlx::{Connection, Executor, PgConnection};
use std::net::SocketAddr;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::{self, Message, protocol::Role};

/// The account of the sessions, where the test may choose one.
const PERSON: u32 = 1000;
const STUDIO: &str = "studio.example.org";
const SESSIONS: &str = "/api/v1/sessions";
const PASSWORD: &str = "a good password";
/// The shortest life of a lease.
const TTL: Duration = Duration::from_secs(6);
/// The longest pause of an agent between two dials that failed, and what the
/// machine of the test may need besides.
const AGENT: Duration = Duration::from_secs(40);

const CONFIG_ENV: &str = "SEVERAL_CONFIG";
const NAME_ENV: &str = "SEVERAL_NAME";
const PRODUCT_ENV: &str = "SEVERAL_PRODUCT";

/// The server, where a test starts this program again as one. It is the whole
/// of `serve` but for the backend, the name service and the list of public
/// suffixes.
#[test]
fn server_process() {
    let Some(file) = std::env::var_os(CONFIG_ENV) else {
        return;
    };
    let file = PathBuf::from(file);
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .init();
    let root = file.parent().unwrap().parent().unwrap().to_owned();
    TEST_RUNTIME_ROOT.set(root.join("s")).unwrap();
    let server = std::env::var(NAME_ENV).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let ended = runtime.block_on(async {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        let stop = async move {
            term.recv().await;
        };
        serve::run_with(Config::load(&file).unwrap(), stop, move |parts| {
            let lookup = Arc::new(ChildLookup {
                program: root.join("bin/name-service"),
                timeout: Duration::from_secs(20),
            });
            let (config, store, clock) = (parts.config, parts.store, parts.clock);
            let accounts = Accounts::new(config.clone(), store.clone(), clock.clone(), lookup);
            let mut backends = Backends::default();
            let backend = Shared {
                server,
                root: root.clone(),
                installation: parts.installation,
            };
            backends.insert(BACKEND, Arc::new(backend));
            let suffixes = SuffixList::parse("net\norg\n").unwrap();
            let app = App::with_suffixes(config, store, clock, accounts, backends, &suffixes);
            app.catalogue.assume_installed();
            Ok(app)
        })
        .await
    });
    if let Err(errors) = ended {
        for error in errors {
            eprintln!("error: {}: {}", error.code, error.message);
        }
        std::process::exit(1);
    }
    std::process::exit(0);
}

/// The agent, where a test starts this program again as one.
#[test]
fn agent_process() {
    use openseat_studio_agent::{bootstrap, logs::Ring, session};
    if std::env::var_os(BOOTSTRAP_ENV).is_none() {
        return;
    }
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .init();
    let places = bootstrap::Places::from_env().unwrap();
    let bootstrap = bootstrap::read(&places.file).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _in = runtime.enter();
    let start = session::Start {
        places,
        bootstrap,
        lines: Ring::default(),
        stops: session::Stops::new().unwrap(),
    };
    let status = runtime.block_on(session::run(start)).unwrap();
    std::process::exit(i32::from(status));
}

/// The product, where `several/ttyd` starts this program again as one: it
/// says which process it is and which request it saw, or repeats the messages
/// of a WebSocket.
#[test]
fn product() {
    use std::io::{Read, Write};
    let Ok(socket) = std::env::var(PRODUCT_ENV) else {
        return;
    };
    let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
    for stream in listener.incoming() {
        std::thread::spawn(move || {
            let mut stream = stream.unwrap();
            let (mut head, mut byte) = (Vec::new(), [0]);
            while !head.ends_with(b"\r\n\r\n") {
                if !matches!(stream.read(&mut byte), Ok(1)) {
                    return;
                }
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap();
            let key = head.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| value.trim())
            });
            let Some(key) = key else {
                let first = head.lines().next().unwrap();
                let body = format!("process {} saw {first}", std::process::id());
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                return;
            };
            let accept = tungstenite::handshake::derive_accept_key(key.as_bytes());
            write!(
                stream,
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                 Upgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .unwrap();
            let mut socket = tungstenite::WebSocket::from_raw_socket(stream, Role::Server, None);
            while let Ok(message) = socket.read() {
                if message.is_text() {
                    let _ = socket.send(message);
                }
            }
        });
    }
}

/// The way of one server to the database. It can be cut as a network is: the
/// connections stay open and carry nothing, and what was sent meanwhile
/// arrives when it is whole again.
struct Cable {
    port: u16,
    whole: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Cable {
    async fn new(to: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let whole = watch::Sender::new(true);
        let state = whole.subscribe();
        let task = tokio::spawn(async move {
            loop {
                let (near, _) = listener.accept().await.unwrap();
                let (to, mut state) = (to.clone(), state.clone());
                tokio::spawn(async move {
                    let _ = state.wait_for(|whole| *whole).await;
                    let Ok(far) = TcpStream::connect(to).await else {
                        return;
                    };
                    let (near_reads, near_writes) = near.into_split();
                    let (far_reads, far_writes) = far.into_split();
                    tokio::join!(
                        carry(near_reads, far_writes, state.clone()),
                        carry(far_reads, near_writes, state)
                    );
                });
            }
        });
        Self { port, whole, task }
    }

    fn is_whole(&self, whole: bool) {
        self.whole.send_replace(whole);
    }
}

impl Drop for Cable {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn carry(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    mut state: watch::Receiver<bool>,
) {
    let mut part = vec![0; 16 * 1024];
    while let Ok(length @ 1..) = from.read(&mut part).await {
        if state.wait_for(|whole| *whole).await.is_err()
            || to.write_all(&part[..length]).await.is_err()
        {
            return;
        }
    }
}

/// Asks the health listener of the server with this directory, which says in
/// the first lines of its log where it listens.
async fn asks(dir: &Path, path: &str) -> Option<u16> {
    let log = std::fs::read_to_string(dir.join("log")).ok()?;
    let line = log
        .lines()
        .find(|l| l.contains("the health listener answers"))?;
    let address: SocketAddr = line.rsplit("address=").next()?.trim().parse().ok()?;
    let ask = async {
        let mut stream = TcpStream::connect(address).await.ok()?;
        let request = format!("GET {path} HTTP/1.1\r\nHost: probe\r\n\r\n");
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.ok()?;
        answer.split(' ').nth(1)?.parse().ok()
    };
    let answer = tokio::time::timeout(Duration::from_secs(3), ask).await;
    answer.ok().flatten()
}

/// Looks all the time whether two servers are ready at once.
struct Witness {
    two: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Witness {
    fn new(dirs: Vec<PathBuf>) -> Self {
        let two = Arc::new(AtomicBool::new(false));
        let seen = two.clone();
        let task = tokio::spawn(async move {
            let ready = async |dir: &Path| asks(dir, "/health/ready").await == Some(200);
            loop {
                let mut first: Option<&PathBuf> = None;
                for dir in &dirs {
                    if !ready(dir).await {
                        continue;
                    }
                    // The one that was ready before may have handed over.
                    if let Some(first) = first
                        && ready(first).await
                    {
                        seen.store(true, Ordering::SeqCst);
                    }
                    first = Some(dir);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        Self { two, task }
    }
}

impl Drop for Witness {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Server {
    name: &'static str,
    dir: PathBuf,
    cable: Cable,
    child: Option<Child>,
}

impl Server {
    fn file(&self) -> PathBuf {
        self.dir.join("studio.toml")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }

    fn begin(&mut self) {
        let log = std::fs::File::create(self.dir.join("log")).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "server_process", "--nocapture"])
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env(CONFIG_ENV, self.file())
            .env(NAME_ENV, self.name)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn();
        self.child = Some(child.unwrap());
    }

    fn signal(&self, signal: Signal) {
        let pid = rustix::process::Pid::from_child(self.child.as_ref().unwrap());
        rustix::process::kill_process(pid, signal).unwrap();
    }

    /// Waits for the end of the process and gives its status.
    async fn end(&mut self) -> Option<i32> {
        let mut child = self.child.take().unwrap();
        tokio::task::spawn_blocking(move || child.wait().unwrap().code())
            .await
            .unwrap()
    }

    fn runs(&mut self) -> bool {
        let child = self.child.as_mut().unwrap();
        child.try_wait().unwrap().is_none()
    }

    /// The answer of the health listener, or none where it is closed.
    async fn asks(&self, path: &str) -> Option<u16> {
        asks(&self.dir, path).await
    }

    async fn is_ready(&self) -> bool {
        self.asks("/health/ready").await == Some(200)
    }

    /// It lives, and wants no work.
    async fn is_waiting(&self) -> bool {
        self.asks("/health/live").await == Some(200)
            && self.asks("/health/ready").await == Some(503)
            && self.address().is_none()
    }

    /// Where it serves browsers, if it does.
    fn address(&self) -> Option<SocketAddr> {
        let address = std::fs::read_to_string(self.dir.join("data/serve.lock")).ok()?;
        let address = address.trim().parse().ok()?;
        std::net::TcpStream::connect(address).ok().map(|_| address)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        if std::thread::panicking() {
            eprintln!("--- the log of {}:\n{}", self.name, self.log());
        }
    }
}

/// A session with the process of its agent.
struct Session {
    id: String,
    handle: Handle,
    agent: Child,
    log: PathBuf,
}

impl Drop for Session {
    fn drop(&mut self) {
        // In order, so that its product ends too.
        let pid = rustix::process::Pid::from_child(&self.agent);
        let _ = rustix::process::kill_process(pid, Signal::TERM);
        for _ in 0..500 {
            if !matches!(self.agent.try_wait(), Ok(None)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.agent.kill();
        let _ = self.agent.wait();
        if std::thread::panicking() {
            let log = std::fs::read_to_string(&self.log).unwrap_or_default();
            eprintln!("--- the log of an agent:\n{log}");
        }
    }
}

struct World {
    // The servers end before their database does.
    servers: Vec<Server>,
    database: Database,
    root: PathBuf,
    client: reqwest::Client,
    cookie: String,
    /// An API token for SSH.
    token: String,
    witness: Witness,
}

impl Drop for World {
    fn drop(&mut self) {
        self.servers.clear();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

async fn until(what: &str, limit: Duration, mut done: impl AsyncFnMut() -> bool) -> Duration {
    let began = Instant::now();
    while !done().await {
        assert!(began.elapsed() < limit, "it did not happen: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    began.elapsed()
}

type Socket = WebSocketStream<TcpStream>;

/// The next message that is no part of keeping the connection alive.
async fn message(socket: &mut Socket, limit: Duration) -> Option<Message> {
    let next = async {
        loop {
            match socket.next().await {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(message)) => return Some(message),
                Some(Err(_)) | None => return None,
            }
        }
    };
    tokio::time::timeout(limit, next)
        .await
        .expect("a message or the end of the socket")
}

async fn repeats(socket: &mut Socket, text: &str) {
    socket.send(Message::text(text)).await.unwrap();
    let answer = message(socket, Duration::from_secs(10)).await;
    assert_eq!(answer, Some(Message::text(text)));
}

/// Asks for a WebSocket with the first lines of its request.
async fn upgrade(address: SocketAddr, request: &str) -> Socket {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let request = format!(
        "{request}Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    WebSocketStream::from_raw_socket(stream, Role::Client, None).await
}

/// The code with which a server ends a WebSocket, and when it came. What an
/// SSH server still says before is passed over.
async fn closed(mut socket: Socket, limit: Duration) -> (u16, Instant) {
    loop {
        match message(&mut socket, limit).await {
            Some(Message::Binary(_)) => {}
            Some(Message::Close(Some(close))) => return (close.code.into(), Instant::now()),
            other => panic!("the socket ended with {other:?}"),
        }
    }
}

impl World {
    /// Three servers, of which the first serves and the others wait, and a
    /// person who is signed in.
    async fn new() -> Option<Self> {
        let database = Database::new().await?;
        // A path of a socket has few characters.
        let id = uuid::Uuid::new_v4().simple().to_string();
        let root = std::env::temp_dir().join(format!("osv-{}", &id[..12]));
        for dir in ["", "bin", "bin/accounts", "objects", "s", "home"] {
            std::fs::create_dir(root.join(dir)).unwrap();
        }
        give(&root.join("home"), 0o700);
        let here = Path::new(env!("CARGO_MANIFEST_DIR"));
        for (from, to) in [
            (here.join("tests/several/ttyd"), "ttyd"),
            (
                here.join("../openseat-studio-server/tests/common/name-service.sh"),
                "name-service",
            ),
            (std::env::current_exe().unwrap(), "program"),
        ] {
            std::os::unix::fs::symlink(from, root.join("bin").join(to)).unwrap();
        }
        let own = rustix::process::geteuid();
        let uid = if own.is_root() { PERSON } else { own.as_raw() };
        let answer = LookupAnswer::Found(PosixIdentity {
            uid,
            gid: uid,
            groups: Vec::new(),
            home: root.join("home"),
            shell: "/bin/sh".into(),
            name: "ana".into(),
        });
        let found = serde_json::to_vec(&Resolution {
            answer,
            local: true,
        });
        std::fs::write(root.join("bin/accounts/ana"), found.unwrap()).unwrap();

        let mut servers = Vec::new();
        for name in ["one", "two", "three"] {
            let dir = root.join(name);
            std::fs::create_dir(&dir).unwrap();
            let cable = Cable::new(database.address().to_owned()).await;
            let url = format!(
                "postgres://{0}:{1}@127.0.0.1:{2}/{0}?sslmode=disable",
                database.name, database.password, cable.port
            );
            let secret = dir.join("url");
            std::fs::write(&secret, url).unwrap();
            let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
            std::fs::set_permissions(&secret, mode).unwrap();
            let text = format!(
                "[server]\nhost = \"{STUDIO}\"\nlisten = \"127.0.0.1:0\"\n\
                 health_listen = \"127.0.0.1:0\"\npublic_port = 443\n\
                 trusted_proxies = [\"127.0.0.1\"]\n\
                 data_dir = \"{0}/data\"\nkeys_dir = \"{0}/keys\"\n\
                 [store]\nkind = \"postgres\"\nurl_file = \"{0}/url\"\n\
                 [agent]\nunix_socket = \"{1}/agent.sock\"\n\
                 [auth.local]\nposix_name_from = \"login_name\"\n\
                 [[backends]]\nname = \"{BACKEND}\"\nkind = \"systemd\"\ndefault = true\n\
                 [[profiles]]\nname = \"small\"\n\
                 [[presets]]\nname = \"team\"\nbase = \"host\"\n\
                 session_types = [\"terminal\"]\nresource_profiles = [\"small\"]\n\
                 [session_types]\nenabled = [\"terminal\"]\n\
                 [content]\ndomain = \"sessions.example.net\"\n\
                 [lifecycle]\nlease_ttl = \"{2}s\"\n",
                dir.display(),
                root.display(),
                TTL.as_secs()
            );
            std::fs::write(dir.join("studio.toml"), text).unwrap();
            servers.push(Server {
                name,
                dir,
                cable,
                child: None,
            });
        }
        #[allow(deprecated)] // As the server.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            // It speaks plain HTTP alone.
            .tls_certs_only([])
            .build()
            .unwrap();
        let witness = Witness::new(servers.iter().map(|s| s.dir.clone()).collect());
        let mut world = Self {
            witness,
            servers,
            database,
            root,
            client,
            cookie: String::new(),
            token: String::new(),
        };
        world.servers[0].begin();
        world.until_ready(0, Duration::from_secs(30)).await;
        (world.cookie, world.token) = world.sign_in().await;
        // The operator gives every server the same keys.
        let keys = world.servers[0].dir.join("keys");
        for server in &mut world.servers[1..] {
            let done = Command::new("cp")
                .arg("-rp")
                .args([&keys, &server.dir.join("keys")])
                .status();
            assert!(done.unwrap().success());
            server.begin();
        }
        for n in [1, 2] {
            world.until_waiting(n).await;
        }
        Some(world)
    }

    async fn until_ready(&self, n: usize, limit: Duration) -> Duration {
        let server = &self.servers[n];
        until(server.name, limit, async || server.is_ready().await).await
    }

    async fn until_waiting(&self, n: usize) {
        let limit = Duration::from_secs(20);
        let server = &self.servers[n];
        until(server.name, limit, async || server.is_waiting().await).await;
    }

    /// The one server that serves.
    async fn holder(&self, limit: Duration) -> (usize, Duration) {
        let mut found = 0;
        let took = until("another holder", limit, async || {
            for (n, server) in self.servers.iter().enumerate() {
                if server.child.is_some() && server.is_ready().await {
                    found = n;
                    return true;
                }
            }
            false
        })
        .await;
        (found, took)
    }

    /// Makes the person as the commands do, and signs them in. Gives the
    /// cookie and an API token.
    async fn sign_in(&self) -> (String, String) {
        let config = Config::load(&self.servers[0].file()).unwrap();
        let store = AnyStore::open_beside(&config.store).await.unwrap();
        let auth = Auth::new(Arc::new(config), store.shared(), Arc::new(SystemClock));
        let made = auth.create_user(NewUser::local("ana"), By::command());
        let (first, _) = made.await.unwrap().one_time.unwrap();
        let none = Browser {
            previous: None,
            next: None,
        };
        let step = auth.sign_in_local("ana", first, none, common::origin());
        let SignIn::ChangePassword { step } = step.await.unwrap() else {
            panic!("a one-time password signs in");
        };
        let password = Secret::new(PASSWORD);
        let done = auth.finish_password_change(&step, password, None, common::origin());
        let cookie = done.await.unwrap().cookie;
        let who = auth.admit_cookie(&cookie).await.unwrap();
        let scopes = [Scope::Session].into();
        let made = auth.create_token(&who, "ssh".into(), scopes, None, common::origin());
        let token = made.await.unwrap().1.expose().to_owned();
        store.close().await;
        let name = openseat_studio_types::names::SESSION_COOKIE;
        (format!("{name}={}", cookie.expose()), token)
    }

    /// The store as a command on the host of a server opens it.
    async fn beside<T>(&self, n: usize, with: impl AsyncFnOnce(&AnyStore, Arc<Config>) -> T) -> T {
        let config = Arc::new(Config::load(&self.servers[n].file()).unwrap());
        let store = AnyStore::open_beside(&config.store).await.unwrap();
        let done = with(&store, config).await;
        store.close().await;
        done
    }

    /// The sign-ins, the tokens and the last audit events of the person.
    async fn written(&self, n: usize) -> (usize, usize, Vec<String>) {
        self.beside(n, async |store, _| {
            fn all<C>() -> Page<C> {
                Page {
                    after: None,
                    limit: 200,
                }
            }
            let store = store.shared();
            let found = store.users(Some("ana".into()), None, all()).await.unwrap();
            let ana = found[0].id;
            let sign_ins = store.sign_ins(ana, SystemClock.now(), all()).await.unwrap();
            let tokens = store.tokens(ana, all()).await.unwrap();
            let events = store.audit_events(AuditFilter::default(), all()).await;
            // Those of the sessions and the lease come from the holder.
            let of_people = |kind: &String| {
                ["auth.", "token.", "user."]
                    .iter()
                    .any(|part| kind.starts_with(part))
            };
            let events = events.unwrap().into_iter();
            let events = events.map(|e| e.kind.as_str().to_owned()).filter(of_people);
            (sign_ins.len(), tokens.len(), events.collect())
        })
        .await
    }

    /// A sign-in with the right password, one with a wrong one, and a new API
    /// token, as a browser asks a server for them.
    fn writes(&self, server: SocketAddr) -> [reqwest::RequestBuilder; 3] {
        let sign_in = |password: &str| {
            self.client
                .post(format!("http://{server}/auth/sign-in"))
                .header("host", STUDIO)
                .header("origin", format!("https://{STUDIO}"))
                // As the proxy in front of the servers says it.
                .header("x-forwarded-proto", "https")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(format!(
                    "method=local&name=ana&password={}",
                    password.replace(' ', "+")
                ))
        };
        let token = self
            .request(server, "POST", "/api/v1/tokens")
            .header("content-type", "application/json")
            .body(json!({ "label": "more", "scopes": ["read"] }).to_string());
        [sign_in(PASSWORD), sign_in("a wrong password"), token]
    }

    /// The bytes of an SSH connection, as `openseat-studio ssh` carries them.
    async fn ssh(&self, n: usize, session: &Session) -> Socket {
        let address = self.servers[n].address().unwrap();
        let path = format!("{SESSIONS}/{}/ssh", session.id);
        let answer = self
            .client
            .post(format!("http://{address}{path}"))
            .header("host", STUDIO)
            .bearer_auth(&self.token)
            .send();
        let answer = answer.await.unwrap().bytes().await.unwrap();
        let answer: Value = serde_json::from_slice(&answer).unwrap();
        let stream = answer["stream_token"]
            .as_str()
            .unwrap_or_else(|| panic!("{answer}"));
        let mut socket = upgrade(
            address,
            &format!(
                "GET {path}/stream HTTP/1.1\r\nHost: {STUDIO}\r\n\
                 Authorization: Bearer {}\r\n{STREAM_HEADER}: {stream}\r\n\
                 Sec-WebSocket-Protocol: {SUBPROTOCOL}\r\n",
                self.token
            ),
        )
        .await;
        let first = message(&mut socket, Duration::from_secs(10)).await;
        let Some(Message::Binary(first)) = first else {
            panic!("no SSH server answers: {first:?}");
        };
        assert!(first.starts_with(b"SSH-2.0-"), "{first:?}");
        socket
    }

    fn request(&self, server: SocketAddr, method: &str, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method.parse().unwrap(), format!("http://{server}{path}"))
            .header("host", STUDIO)
            .header("origin", format!("https://{STUDIO}"))
            .header("cookie", &self.cookie)
    }

    async fn get(&self, n: usize, path: &str) -> Value {
        let address = self.servers[n].address().expect("a server that serves");
        let answer = self.request(address, "GET", path).send().await.unwrap();
        assert_eq!(answer.status(), 200, "{path}");
        serde_json::from_slice(&answer.bytes().await.unwrap()).unwrap()
    }

    fn start(&self, server: SocketAddr) -> reqwest::RequestBuilder {
        self.request(server, "POST", SESSIONS)
            .header("content-type", "application/json")
            .body(
                json!({
                    "session_type": "terminal",
                    "environment": { "kind": "preset", "name": "team" },
                    "resource_profile": "small",
                })
                .to_string(),
            )
    }

    /// Starts a session by the API, and its agent as the backend would.
    async fn session(&self, n: usize) -> Session {
        let address = self.servers[n].address().unwrap();
        let answer = self.start(address).send().await.unwrap();
        let status = answer.status();
        let made = answer.text().await.unwrap();
        assert_eq!(status, 202, "{made}");
        let made: Value = serde_json::from_str(&made).unwrap();
        let handle: Handle = serde_json::from_value(made["handle"].clone()).unwrap();
        let object = handle.object_name(1);
        let dir = self.root.join("s").join(object.as_str());
        let bootstrap = dir.join(BOOTSTRAP_FILE);
        until(
            "the start in the backend",
            Duration::from_secs(20),
            async || self.root.join("objects").join(object.as_str()).exists(),
        )
        .await;
        let log = self.root.join(format!("agent-{}", object.as_str()));
        let mut agent = Command::new(self.root.join("bin/program"));
        agent
            .args(["--exact", "agent_process", "--nocapture"])
            .env_clear()
            .env("PATH", format!("{}/bin:/usr/bin:/bin", self.root.display()))
            .env("HOME", self.root.join("home"))
            .env("SHELL", "/bin/sh")
            .env("LANG", "C.UTF-8")
            .env(BOOTSTRAP_ENV, bootstrap)
            .env(RUNTIME_DIR_ENV, &dir)
            .current_dir(self.root.join("home"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap());
        if rustix::process::geteuid().is_root() {
            agent.uid(PERSON).gid(PERSON);
        }
        let session = Session {
            id: made["id"].as_str().unwrap().to_owned(),
            handle,
            agent: agent.spawn().unwrap(),
            log,
        };
        until("a session that runs", Duration::from_secs(30), async || {
            let now = self.get(n, &format!("{SESSIONS}/{}", session.id)).await;
            assert_ne!(now["state"], "failed", "{now}");
            now["state"] == "running"
        })
        .await;
        session
    }

    /// Opens a session as a browser does. Gives what its product says, or the
    /// refusal, and the cookies.
    async fn visit(&self, n: usize, session: &Session) -> (Jar, String) {
        let mut jar = Jar(vec![(STUDIO.to_owned(), self.cookie.clone())]);
        let Some(address) = self.servers[n].address() else {
            return (jar, String::new());
        };
        let open = self.request(address, "POST", &format!("{SESSIONS}/{}/open", session.id));
        let answer = open.send().await.unwrap().bytes().await.unwrap();
        let answer: Value = serde_json::from_slice(&answer).unwrap();
        let Some(url) = answer["url"].as_str() else {
            return (jar, answer.to_string());
        };
        let (_, answer) = jar.go_by(address, url).await;
        (jar, answer)
    }

    /// Waits until the product of a session answers by way of a server, and
    /// gives the number of its process.
    async fn reaches(&self, n: usize, session: &Session) -> String {
        let mut process = String::new();
        until("the product", AGENT, async || {
            let (_, answer) = self.visit(n, session).await;
            let said = answer
                .split("process ")
                .nth(1)
                .and_then(|a| a.split(" saw GET /").next());
            process = said.unwrap_or_default().to_owned();
            said.is_some()
        })
        .await;
        process
    }

    /// A WebSocket of a browser to the product.
    async fn socket(&self, n: usize, session: &Session) -> Socket {
        let (jar, _) = self.visit(n, session).await;
        let host = format!("{}.sessions.example.net", session.handle);
        let address = self.servers[n].address().unwrap();
        let request = format!(
            "GET /ws HTTP/1.1\r\nHost: {host}\r\nOrigin: https://{host}\r\n{}",
            jar.header(&host)
        );
        let mut socket = upgrade(address, &request).await;
        repeats(&mut socket, "hello").await;
        socket
    }

    /// What the servers did in the backend, a line for each change.
    fn done(&self) -> Vec<String> {
        let done = std::fs::read_to_string(self.root.join("done")).unwrap_or_default();
        done.lines().map(str::to_owned).collect()
    }

    /// Every session still runs in its first generation, and none was started
    /// a second time.
    async fn untouched(&self, n: usize, sessions: &mut [Session]) {
        let two = self.witness.two.load(Ordering::SeqCst);
        assert!(!two, "two servers were ready at once");
        let all = self.get(n, SESSIONS).await;
        let all = all["items"].as_array().unwrap();
        assert_eq!(all.len(), sessions.len(), "{all:?}");
        for session in sessions {
            let now = self.get(n, &format!("{SESSIONS}/{}", session.id)).await;
            assert_eq!(now["state"], "running", "{now}");
            assert_eq!(now["generation"], 1, "{now}");
            assert!(matches!(session.agent.try_wait(), Ok(None)));
            let object = session.handle.object_name(1);
            let starts = self.done();
            let starts = starts
                .iter()
                .filter(|l| l.ends_with(&format!(" start {}", object.as_str())));
            assert_eq!(starts.count(), 1);
        }
        assert!(!self.done().iter().any(|l| l.contains(" stop ")));
    }
}

/// AT-DEPL-05-3 and AT-DEPL-05-4 as far as they go without Kubernetes: every
/// server of three is replaced, one after the other, and then the holder is
/// killed. The sessions go on, their agents come to the new holder, and
/// nothing is started twice.
#[tokio::test(flavor = "multi_thread")]
async fn at_depl_05_3_the_servers_are_replaced_one_by_one() {
    let Some(mut world) = World::new().await else {
        return;
    };
    let mut sessions = [world.session(0).await, world.session(0).await];
    let mut products = Vec::new();
    for session in &sessions {
        products.push(world.reaches(0, session).await);
    }
    assert_ne!(products[0], products[1]);

    // Those that wait first, so that the lease moves once.
    for n in [1, 2] {
        world.servers[n].signal(Signal::TERM);
        assert_eq!(world.servers[n].end().await, Some(0));
        world.servers[n].begin();
        world.until_waiting(n).await;
        assert!(world.servers[0].is_ready().await);
    }
    let socket = world.socket(0, &sessions[0]).await;
    let ssh = world.ssh(0, &sessions[0]).await;
    let asked = Instant::now();
    world.servers[0].signal(Signal::TERM);
    // The clients are told to come again, and the server wants no more work.
    let limit = Duration::from_secs(10);
    let (browser, ssh) = tokio::join!(closed(socket, limit), closed(ssh, limit));
    assert_eq!((browser.0, ssh.0), (1012, 1012));
    assert!(!world.servers[0].is_ready().await);
    assert_eq!(world.servers[0].end().await, Some(0));
    assert!(asked.elapsed() < Duration::from_secs(30));
    let (second, took) = world.holder(TTL).await;
    // A third of the life of a lease, and the time of a start.
    assert!(took < TTL / 3 + Duration::from_secs(3), "{took:?}");
    world.servers[0].begin();
    world.until_waiting(0).await;
    for (session, product) in sessions.iter().zip(&products) {
        assert_eq!(&world.reaches(second, session).await, product);
    }
    world.untouched(second, &mut sessions).await;

    // A crash releases nothing: the lease has to end by itself.
    world.servers[second].signal(Signal::KILL);
    world.servers[second].end().await;
    let (third, took) = world.holder(TTL * 3).await;
    assert_ne!(third, second);
    assert!(took < TTL + TTL / 3 + Duration::from_secs(3), "{took:?}");
    for (session, product) in sessions.iter().zip(&products) {
        assert_eq!(&world.reaches(third, session).await, product);
    }
    world.untouched(third, &mut sessions).await;
    let mut again = world.socket(third, &sessions[0]).await;
    repeats(&mut again, "still here").await;
    // A new holder starts new sessions too.
    let more = world.session(third).await;
    world.reaches(third, &more).await;
    for server in &world.servers {
        world.database.is_not_in(&server.log());
    }
}

/// AT-DEPL-05-4, the holder that is cut off: agents and browsers still reach
/// it, and the database does not. It stops serving them before anybody else
/// can have the lease, and what it had begun to write changes nothing when
/// the way is whole again.
#[tokio::test(flavor = "multi_thread")]
async fn at_depl_05_4_a_holder_that_is_cut_off_serves_and_writes_no_more() {
    let Some(mut world) = World::new().await else {
        return;
    };
    let mut sessions = [world.session(0).await];
    let product = world.reaches(0, &sessions[0]).await;
    let mut socket = world.socket(0, &sessions[0]).await;
    let ssh = world.ssh(0, &sessions[0]).await;
    let address = world.servers[0].address().unwrap();
    let done = world.done();
    let written = world.written(1).await;

    world.servers[0].cable.is_whole(false);
    let cut = Instant::now();
    // The browser goes on for now, and so does the server with a start that
    // it cannot write down.
    repeats(&mut socket, "before the end").await;
    let mut asked = send(world.writes(address));
    asked.extend(send([world.start(address)]));
    let limit = Duration::from_secs(40);
    let (browser, ssh) = tokio::join!(closed(socket, limit), closed(ssh, limit));
    assert_eq!((browser.0, ssh.0), (1012, 1012));
    let ended = browser.1.max(ssh.1) - cut;
    // Two thirds of the life of the lease, after its last renewal.
    assert!(ended < TTL * 2 / 3 + Duration::from_secs(1), "{ended:?}");
    for server in &world.servers {
        assert!(!server.is_ready().await, "{} is ready", server.name);
    }
    until("the end of its port", Duration::from_secs(2), async || {
        world.servers[0].address().is_none()
    })
    .await;
    refused(asked).await;

    let (second, _) = world.holder(TTL * 2).await;
    assert_ne!(second, 0);
    // The probe that would have it killed is content with it.
    assert_eq!(world.servers[0].asks("/health/live").await, Some(200));
    assert_eq!(world.reaches(second, &sessions[0]).await, product);
    assert_eq!(world.done(), done, "nobody changed the backend");

    // What it had sent arrives now.
    world.servers[0].cable.is_whole(true);
    until("the word that another serves", TTL * 2, async || {
        world.servers[0].log().contains("store.lease_held")
    })
    .await;
    tokio::time::sleep(TTL / 2).await;
    assert!(world.servers[0].runs());
    world.until_waiting(0).await;
    assert!(world.servers[second].is_ready().await);
    world.untouched(second, &mut sessions).await;
    assert_eq!(world.done(), done);
    assert_eq!(world.written(second).await, written);
    assert_eq!(world.reaches(second, &sessions[0]).await, product);
}

type Asked = Vec<JoinHandle<reqwest::Result<reqwest::Response>>>;

fn send<const N: usize>(requests: [reqwest::RequestBuilder; N]) -> Asked {
    requests.map(|r| tokio::spawn(r.send())).into()
}

/// None of the requests was answered with a success, and a sign-in is one
/// that goes on to a page.
async fn refused(asked: Asked) {
    for asked in asked {
        if let Ok(answer) = asked.await.unwrap() {
            let status = answer.status();
            assert!(
                status.is_client_error() || status.is_server_error(),
                "{status}"
            );
            assert!(!answer.headers().contains_key("set-cookie"));
        }
    }
}

/// AT-DEPL-05-4, a write under the old epoch: the lease went to somebody else
/// and the former holder still serves, until its next renewal. A sign-in and
/// a new token are refused, and it stops at once.
#[tokio::test(flavor = "multi_thread")]
async fn at_depl_05_4_a_write_under_an_old_epoch_changes_nothing() {
    let Some(world) = World::new().await else {
        return;
    };
    let session = world.session(0).await;
    let socket = world.socket(0, &session).await;
    let address = world.servers[0].address().unwrap();
    let written = world.written(1).await;
    // It ends at once, so that the next question of another server gets it.
    let taken = format!(
        "UPDATE openseat_studio.leases SET holder = '{}', epoch = epoch + 1, expires_at = 0",
        uuid::Uuid::now_v7()
    );
    world.database.inside(&taken).await;
    let began = Instant::now();
    refused(send(world.writes(address))).await;
    let (code, ended) = closed(socket, TTL).await;
    assert_eq!(code, 1012);
    // Before the next renewal would have said so.
    assert!(
        ended - began < Duration::from_secs(1),
        "{:?}",
        ended - began
    );
    let (holder, _) = world.holder(TTL * 2).await;
    assert_eq!(world.written(holder).await, written);
}

/// AT-DEPL-05-4, the holder that does not know that it is none any more: its
/// process stands still while another takes the lease, and requests wait at
/// its port. When it goes on, a sign-in and a new token change nothing, and
/// the command on its host still writes.
#[tokio::test(flavor = "multi_thread")]
async fn at_depl_05_4_a_former_holder_signs_nobody_in() {
    let Some(world) = World::new().await else {
        return;
    };
    let address = world.servers[0].address().unwrap();
    world.servers[0].signal(Signal::STOP);
    until("the standstill", TTL, async || {
        !world.servers[0].is_ready().await
    })
    .await;
    let asked = send(world.writes(address));
    let (second, _) = world.holder(TTL * 4).await;
    assert_ne!(second, 0);
    let written = world.written(second).await;
    // Its renewal is answered late, and all that it reads at once.
    let mut slow = PgConnection::connect(&world.database.url()).await.unwrap();
    slow.execute("BEGIN; LOCK TABLE openseat_studio.leases IN SHARE MODE")
        .await
        .unwrap();
    world.servers[0].signal(Signal::CONT);
    tokio::time::sleep(Duration::from_secs(1)).await;
    slow.close().await.unwrap();
    refused(asked).await;
    world.until_waiting(0).await;
    tokio::time::sleep(TTL / 2).await;
    assert_eq!(world.written(second).await, written);

    let command = world.beside(0, async |store, config| {
        let auth = Auth::new(config, store.shared(), Arc::new(SystemClock));
        auth.create_user(NewUser::local("bob"), By::command())
            .await
            .map(drop)
    });
    command.await.unwrap();
    // The same requests are good where the lease is. A database that stood
    // still for some seconds may have moved it once more.
    let (second, _) = world.holder(TTL * 2).await;
    let address = world.servers[second].address().unwrap();
    let mut answers = Vec::new();
    for request in world.writes(address) {
        answers.push(request.send().await.unwrap().status().as_u16());
    }
    assert_eq!(answers, [303, 401, 201]);
    let (sign_ins, tokens, _) = world.written(second).await;
    assert_eq!((sign_ins, tokens), (written.0 + 1, written.1 + 1));
    let two = world.witness.two.load(Ordering::SeqCst);
    assert!(!two, "two servers were ready at once");
}
