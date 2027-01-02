//! The server's side of the channel, a host directory and the agent as a
//! process, for the tests of the whole agent.
#![allow(dead_code)] // Each test file uses a part.

use openseat_studio_agent::channel::{
    ChannelStream, CloseCode, Mux, Role, WsByteStream, open_stream, read_control, websocket_config,
    write_control,
};
use openseat_studio_types::Handle;
use openseat_studio_types::agent::{
    AgentFrame, BootstrapFile, ChannelLimits, Credential, Hello, ServerFrame, StopOrder,
    StreamOpen, StreamTarget, Welcome,
};
use openseat_studio_types::error::Error;
use openseat_studio_types::id::{RequestId, SessionId};
use openseat_studio_types::launcher::{
    BootstrapMaterial, Bridge, Listen, Plan, Readiness, ReadinessKind,
};
use openseat_studio_types::names::{
    AGENT_PATH, AGENT_SUBPROTOCOL, BOOTSTRAP_ENV, BOOTSTRAP_FILE, PRODUCT_SOCKET, RUNTIME_DIR_ENV,
};
use openseat_studio_types::secret::{AgentSecretKind, Secret};
use openseat_studio_types::time::{Clock, SystemClock};
use openseat_studio_types::units::{Duration as Span, Size};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, WriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::time::timeout;
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

/// No step of a test takes longer on a machine that works.
pub const LIMIT: Duration = Duration::from_secs(60);
const MAX: usize = 4 << 20;

/// The accounts of a session and of somebody else. A test that is not root
/// is the person itself and has no other account.
pub const PERSON: u32 = 1000;
pub const OTHER: u32 = 65534;

pub fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

pub async fn within<F: Future>(what: &str, future: F) -> F::Output {
    match timeout(LIMIT, future).await {
        Ok(done) => done,
        Err(_) => panic!("waited too long for {what}"),
    }
}

/// Waits until a condition holds that no event tells.
pub async fn until(what: &str, mut holds: impl FnMut() -> bool) {
    within(what, async {
        while !holds() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}

/// A control group for a session, as systemd gives each unit its own.
pub struct Group(PathBuf);

impl Group {
    /// None without root, which alone can make one.
    pub fn new() -> Option<Self> {
        if !is_root() {
            return None;
        }
        let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap();
        let mount = mounts.lines().find_map(|l| {
            let mut parts = l.split(' ');
            let place = parts.nth(1)?;
            (parts.next()? == "cgroup2").then_some(place)
        });
        let id = RequestId::new().to_string();
        let dir = Path::new(mount.unwrap()).join(format!("osa-{}", &id[id.len() - 12..]));
        std::fs::create_dir(&dir).unwrap();
        Some(Self(dir))
    }

    pub fn take(&self, pid: u32) {
        std::fs::write(self.0.join("cgroup.procs"), pid.to_string()).unwrap();
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        let _ = std::fs::write(self.0.join("cgroup.kill"), "1");
        for _ in 0..100 {
            if std::fs::remove_dir(&self.0).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Whether the agents of these tests are in a control group that is not that
/// of the whole machine. Without one an agent cannot tell its listeners from
/// others, and the tests run as in a container with a loopback of its own.
fn has_group() -> bool {
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    is_root() || own.lines().any(|l| l.starts_with("0::/") && l.len() > 4)
}

/// The directories of one session, as the helper makes them.
pub struct Host {
    pub group: Option<Group>,
    root: PathBuf,
    pub dir: PathBuf,
    pub home: PathBuf,
    socket: PathBuf,
    pub material: BootstrapMaterial,
}

impl Host {
    pub fn new() -> Self {
        let id = RequestId::new().to_string();
        let root = std::env::temp_dir().join(format!("osa-{}", &id[id.len() - 12..]));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o711)).unwrap();
        let socket = root.join("agent.sock");
        let host = Self {
            group: Group::new(),
            dir: root.join("run"),
            home: root.join("home"),
            material: BootstrapMaterial {
                launch_token: AgentSecretKind::Launch.random().unwrap(),
                server_address: socket.display().to_string(),
                trust_anchor: String::new(),
                session_id: SessionId::new(),
                generation: 1,
                handle: Handle::random().unwrap(),
            },
            socket,
            root,
        };
        for dir in [&host.dir, &host.home] {
            std::fs::create_dir(dir).unwrap();
            host.give(dir, 0o700);
        }
        host.place(&BootstrapFile::from(&host.material));
        host
    }

    pub fn give(&self, path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        if is_root() {
            std::os::unix::fs::chown(path, Some(PERSON), Some(PERSON)).unwrap();
        }
    }

    pub fn place(&self, file: &BootstrapFile) {
        let new = self.dir.join("new");
        std::fs::write(&new, serde_json::to_vec(file).unwrap()).unwrap();
        self.give(&new, 0o600);
        std::fs::rename(new, self.dir.join(BOOTSTRAP_FILE)).unwrap();
    }

    pub fn product_socket(&self) -> PathBuf {
        self.dir.join(PRODUCT_SOCKET)
    }

    /// The command of the agent as the backend starts it.
    pub fn command(&self) -> Command {
        // A test of another crate has no program of the agent. Its test
        // `agent_process` is one.
        let mut command = match option_env!("CARGO_BIN_EXE_openseat-studio-agent") {
            Some(program) => std::process::Command::new(program),
            None => {
                let mut this = std::process::Command::new(std::env::current_exe().unwrap());
                this.args([
                    "--exact",
                    "agent_process",
                    "--nocapture",
                    "--test-threads=1",
                ]);
                this
            }
        };
        command
            .env_clear()
            .env("PATH", test_path())
            .env("HOME", &self.home)
            .env("SHELL", "/bin/bash")
            .env("LANG", "C.UTF-8")
            .env(BOOTSTRAP_ENV, self.dir.join(BOOTSTRAP_FILE))
            .env(RUNTIME_DIR_ENV, &self.dir)
            .current_dir(&self.home)
            .stdin(Stdio::null())
            .stderr(Stdio::piped());
        if is_root() {
            command.uid(PERSON).gid(PERSON);
        }
        command.into()
    }

    /// Starts the agent as the person.
    pub fn start(&self) -> Running {
        self.watch(self.command())
    }

    /// Starts a command that is [`Host::command`] with something more.
    pub fn watch(&self, mut command: Command) -> Running {
        let mut child = command.kill_on_drop(true).spawn().unwrap();
        if let Some(group) = &self.group {
            group.take(child.id().unwrap());
        }
        let log = Arc::new(Mutex::new(String::new()));
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let to = Arc::clone(&log);
        tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                to.lock().unwrap().push_str(&(line + "\n"));
            }
        });
        Running { child, log }
    }

    pub fn listen(&self) -> Server {
        let _ = std::fs::remove_file(&self.socket);
        let listener = UnixListener::bind(&self.socket).unwrap();
        std::fs::set_permissions(&self.socket, std::fs::Permissions::from_mode(0o666)).unwrap();
        Server { listener }
    }

    /// A plan that runs the product of these tests on the private socket.
    pub fn plan(&self, behaviour: &[(&str, &str)]) -> Plan {
        self.plan_on(Listen::Socket(self.product_socket()), behaviour)
    }

    pub fn plan_on(&self, listen: Listen, behaviour: &[(&str, &str)]) -> Plan {
        let this = std::env::current_exe().unwrap().display().to_string();
        let test = ["--exact", "product", "--nocapture", "--test-threads=1"];
        let mut env = vec![(
            "PRODUCT_LISTEN".to_owned(),
            match &listen {
                Listen::Socket(path) => path.display().to_string(),
                Listen::Port(port) => format!("127.0.0.1:{port}"),
            },
        )];
        env.extend(behaviour.iter().map(|(k, v)| ((*k).into(), (*v).into())));
        Plan {
            command: std::iter::once(this)
                .chain(test.map(String::from))
                .collect(),
            env: env.into_iter().collect(),
            cwd: self.home.clone(),
            listen: listen.clone(),
            base_path: String::new(),
            readiness: Readiness {
                kind: ReadinessKind::Http,
                target: listen,
                path: "/ready".into(),
                interval: Span::parse("50ms").unwrap(),
                timeout: Span::secs(30),
            },
            files: Vec::new(),
            stop_signal: "SIGTERM".into(),
            stop_grace: Span::secs(5),
            bridge: None::<Bridge>,
            busy_probe: None,
            session_host: "abcdefghijklmnop.content.test".into(),
            start_hooks: Vec::new(),
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Where the tests look for programs. A person who has the real products
/// elsewhere names their directory.
pub fn test_path() -> String {
    let own = std::env::var("PATH").unwrap_or_default();
    match std::env::var("OPENSEAT_STUDIO_TEST_PRODUCTS") {
        Ok(products) => format!("{products}:{own}"),
        Err(_) => own,
    }
}

/// An agent process.
pub struct Running {
    child: Child,
    log: Arc<Mutex<String>>,
}

impl Running {
    pub fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    pub fn pid(&self) -> i32 {
        i32::try_from(self.child.id().unwrap()).unwrap()
    }

    pub fn signal(&self, signal: rustix::process::Signal) {
        let pid = rustix::process::Pid::from_raw(self.pid()).unwrap();
        rustix::process::kill_process(pid, signal).unwrap();
    }

    pub async fn exit(&mut self) -> ExitStatus {
        within("the end of the agent", self.child.wait())
            .await
            .unwrap()
    }
}

impl Drop for Running {
    /// Ends the agent in order, so that a test that failed leaves nothing.
    fn drop(&mut self) {
        if self.child.id().is_none() {
            return;
        }
        self.signal(rustix::process::Signal::TERM);
        for _ in 0..500 {
            if !runs(self.pid()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The endpoint that agents dial.
pub struct Server {
    listener: UnixListener,
}

impl Server {
    /// Takes a dial and says no before the upgrade. Gives the secret.
    pub async fn refuse(&self, status: u16) -> String {
        let (mut io, _) = within("a dial", self.listener.accept()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(io.read_u8().await.unwrap());
        }
        let answer = format!("HTTP/1.1 {status} No\r\nContent-Length: 0\r\n\r\n");
        io.write_all(answer.as_bytes()).await.unwrap();
        let head = String::from_utf8(head).unwrap();
        head.split("Bearer ").nth(1).unwrap()[..51].to_owned()
    }

    /// Takes a dial to its `hello`.
    pub async fn accept(&self) -> Greeting {
        let (io, _) = within("a dial", self.listener.accept()).await.unwrap();
        greet(io, "localhost").await
    }

    /// Admits the agent of a new session and sends the plan.
    pub async fn admit(&self, plan: Plan) -> Channel {
        let greeting = self.accept().await;
        let mut channel = greeting.welcome(&welcome(true)).await;
        channel.send(ServerFrame::Plan(Box::new(plan))).await;
        channel
    }
}

/// Takes the upgrade of an agent that asks for this host, and its `hello`.
#[allow(clippy::result_large_err)] // The type is the library's.
pub async fn greet<S>(io: S, host: &str) -> Greeting
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut bearer = String::new();
    let check = |request: &Request, mut answer: Response| -> Result<Response, ErrorResponse> {
        assert_eq!(request.uri().path(), AGENT_PATH);
        let header = |name: &str| request.headers()[name].to_str().unwrap().to_owned();
        assert_eq!(header("host"), host);
        assert_eq!(header("sec-websocket-protocol"), AGENT_SUBPROTOCOL);
        header("authorization")
            .strip_prefix("Bearer ")
            .unwrap()
            .clone_into(&mut bearer);
        let protocol = AGENT_SUBPROTOCOL.parse().unwrap();
        answer
            .headers_mut()
            .insert("sec-websocket-protocol", protocol);
        Ok(answer)
    };
    let socket = accept_hdr_async_with_config(io, check, Some(websocket_config(MAX)))
        .await
        .unwrap();
    let socket = WsByteStream::new(socket, MAX);
    let code = socket.close_code();
    let (mux, mut inbound) = Mux::start(socket, Role::Studio, 600);
    let mut control = within("the control stream", inbound.recv()).await.unwrap();
    let hello = within("hello", read_control(&mut control)).await.unwrap();
    let AgentFrame::Hello(hello) = hello else {
        panic!("the first frame is {hello:?}");
    };
    Greeting {
        bearer,
        hello,
        mux,
        code,
        control,
    }
}

pub fn credential() -> Credential {
    let now = SystemClock.now();
    Credential {
        secret: AgentSecretKind::Session.random().unwrap(),
        rotate_at: now.plus(Duration::from_secs(60)),
        expires_at: now.plus(Duration::from_secs(600)),
    }
}

pub fn welcome(first: bool) -> Welcome {
    Welcome {
        protocol_version: 1,
        credential: first.then(credential),
        heartbeat_interval: Span::secs(1),
        heartbeat_misses: 10,
        activity_interval: Span::parse("100ms").unwrap(),
        ports_interval: Span::secs(1),
        log_ring_bytes: Size::mib(4),
        limits: ChannelLimits {
            max_streams: 256,
            max_frame: Size::mib(1),
            max_message: Size::mib(4),
        },
        server_time: SystemClock.now(),
        shared_loopback: has_group(),
        ssh: None,
    }
}

/// An agent that said `hello`.
pub struct Greeting {
    pub bearer: String,
    pub hello: Hello,
    mux: Mux,
    code: CloseCode,
    control: ChannelStream,
}

impl Greeting {
    /// Admits it. Heartbeats are answered from here on.
    pub async fn welcome(self, welcome: &Welcome) -> Channel {
        let (mut reader, writer) = tokio::io::split(self.control);
        let writer = Arc::new(AsyncMutex::new(writer));
        let (send, frames) = mpsc::unbounded_channel();
        let answers = Arc::clone(&writer);
        tokio::spawn(async move {
            while let Ok(frame) = read_control::<AgentFrame, _>(&mut reader).await {
                if let AgentFrame::Heartbeat(seq) = frame {
                    let ack = ServerFrame::HeartbeatAck(seq);
                    let _ = write_control(&mut *answers.lock().await, &ack).await;
                }
                if send.send(frame).is_err() {
                    return;
                }
            }
        });
        let mut channel = Channel {
            bearer: self.bearer,
            hello: self.hello,
            credential: welcome.credential.as_ref().map(|c| c.secret.clone()),
            mux: self.mux,
            code: self.code,
            writer,
            frames,
            last_seq: 0,
        };
        channel
            .send(ServerFrame::Welcome(Box::new(welcome.clone())))
            .await;
        channel
    }

    /// The two halves of the control stream, for a server that does nothing
    /// by itself. The connection stays open with them.
    pub fn into_control(self) -> (ControlReader, WriteHalf<ChannelStream>) {
        let (reader, writer) = tokio::io::split(self.control);
        (ControlReader(reader, self.mux), writer)
    }

    /// Answers with a frame other than `welcome`.
    pub async fn answer(mut self, frame: ServerFrame) {
        write_control(&mut self.control, &frame).await.unwrap();
        // Until the agent has read it and has gone.
        let _ = timeout(LIMIT, read_control::<AgentFrame, _>(&mut self.control)).await;
    }
}

/// The reading half of a control stream with its connection.
pub struct ControlReader(tokio::io::ReadHalf<ChannelStream>, Mux);

impl tokio::io::AsyncRead for ControlReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

/// A connection of an agent that was admitted.
pub struct Channel {
    pub bearer: String,
    pub hello: Hello,
    pub credential: Option<Secret>,
    pub mux: Mux,
    pub code: CloseCode,
    writer: Arc<AsyncMutex<WriteHalf<ChannelStream>>>,
    frames: mpsc::UnboundedReceiver<AgentFrame>,
    pub last_seq: u64,
}

impl Channel {
    pub async fn send(&mut self, frame: ServerFrame) {
        write_control(&mut *self.writer.lock().await, &frame)
            .await
            .unwrap();
    }

    pub async fn stop(&mut self) {
        self.send(ServerFrame::Stop(StopOrder {
            signal: "SIGTERM".into(),
            grace: Span::secs(5),
            stop_hooks: 0,
        }))
        .await;
    }

    /// The next frame that the caller looks for. The numbers of all frames
    /// are checked on the way.
    pub async fn frame<T>(&mut self, what: &str, find: impl Fn(&AgentFrame) -> Option<T>) -> T {
        within(what, async {
            loop {
                let Some(frame) = self.frames.recv().await else {
                    panic!("the connection ended before {what}");
                };
                if let Some(seq) = frame.seq() {
                    assert!(seq > self.last_seq, "{frame:?} after {}", self.last_seq);
                    self.last_seq = seq;
                }
                if let Some(found) = find(&frame) {
                    return found;
                }
            }
        })
        .await
    }

    pub async fn ready(&mut self) {
        let said = std::cell::RefCell::new(Vec::new());
        self.frame("ready", |f| match f {
            AgentFrame::Ready(_) => Some(()),
            AgentFrame::Exit(e) => {
                let said = said.borrow();
                let last: &[String] = &said[said.len().saturating_sub(20)..];
                panic!("the product ended: {e:?}\n{}", last.join("\n"))
            }
            AgentFrame::Log(l) => {
                said.borrow_mut().extend(l.lines.iter().cloned());
                None
            }
            _ => None,
        })
        .await;
    }

    /// Waits for `exit` and gives it with every log line before it.
    pub async fn exit(&mut self) -> (openseat_studio_types::agent::ExitReport, String) {
        let lines = std::cell::RefCell::new(String::new());
        let exit = self
            .frame("exit", |f| match f {
                AgentFrame::Exit(e) => Some(e.clone()),
                AgentFrame::Log(l) => {
                    lines.borrow_mut().push_str(&(l.lines.join("\n") + "\n"));
                    None
                }
                AgentFrame::Ready(_) => panic!("the product became ready"),
                _ => None,
            })
            .await;
        (exit, lines.into_inner())
    }

    /// Waits for the end of the connection.
    pub async fn ended(&mut self) -> Vec<AgentFrame> {
        within("the end of the connection", async {
            let mut rest = Vec::new();
            while let Some(frame) = self.frames.recv().await {
                rest.push(frame);
            }
            rest
        })
        .await
    }

    pub async fn open(&self, target: StreamTarget) -> Result<ChannelStream, Error> {
        self.open_as(target, RequestId::new()).await
    }

    pub async fn open_as(
        &self,
        target: StreamTarget,
        request_id: RequestId,
    ) -> Result<ChannelStream, Error> {
        let open = StreamOpen { target, request_id };
        within("a stream", open_stream(&self.mux, &open)).await
    }

    /// The word of the refusal of a stream.
    pub async fn refusal(&self, target: StreamTarget) -> String {
        let Err(error) = self.open(target).await else {
            panic!("the stream was opened");
        };
        error.detail["reason"].as_str().unwrap().to_owned()
    }

    /// Sends one request on a stream and gives the whole answer.
    pub async fn get(&self, target: StreamTarget, path: &str) -> String {
        let mut stream = self.open(target).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        read_all(&mut stream).await
    }
}

pub async fn read_all(stream: &mut ChannelStream) -> String {
    let mut bytes = Vec::new();
    within("an answer", stream.read_to_end(&mut bytes))
        .await
        .unwrap();
    String::from_utf8(bytes).unwrap()
}

/// Reads until the text has come.
pub async fn read_until(stream: &mut ChannelStream, text: &str) -> String {
    let mut seen = Vec::new();
    within(text, async {
        while !String::from_utf8_lossy(&seen).contains(text) {
            let n = stream.read_buf(&mut seen).await.unwrap();
            assert!(
                n > 0,
                "the stream ended: {:?}",
                String::from_utf8_lossy(&seen)
            );
        }
    })
    .await;
    String::from_utf8_lossy(&seen).into_owned()
}

/// The process of the product that gave an answer.
pub fn pid_of(answer: &str) -> i32 {
    let (_, rest) = answer.split_once("X-Pid: ").unwrap();
    rest.lines().next().unwrap().parse().unwrap()
}

pub fn free_port() -> u16 {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    free.local_addr().unwrap().port()
}

pub fn unix(path: &Path) -> StreamTarget {
    StreamTarget::Unix {
        path: path.to_owned(),
    }
}

/// Whether a process still runs.
pub fn runs(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|s| !s.rsplit_once(')').unwrap().1.starts_with(" Z"))
}

/// The product of the tests, which this same program is when a plan starts
/// it: a small HTTP server with the behaviour that its environment names.
/// It answers with the head of the request.
pub fn run_product() {
    let Ok(listen) = std::env::var("PRODUCT_LISTEN") else {
        return; // An ordinary run of the tests.
    };
    let set = |name: &str| std::env::var(name).ok();
    // The test harness has begun a line of its own.
    println!("\nmarked line of the product");
    eprintln!("marked error of the product");
    assert!(std::env::var_os(BOOTSTRAP_ENV).is_none());
    if let Some(file) = set("PRODUCT_LEAVES") {
        // A process that leaves its parent, its group and its session.
        let script = format!("setsid sleep 300 & echo $! > {file}");
        std::process::Command::new("sh")
            .args(["-c", &script])
            .status()
            .unwrap();
    }
    if let Some(port) = set("PRODUCT_LATE_PORT") {
        LATE_PORT.set(port.parse().unwrap()).unwrap();
    }
    if let Some(code) = set("PRODUCT_EXITS") {
        std::process::exit(code.parse().unwrap());
    }
    if set("PRODUCT_SILENT").is_some() {
        loop {
            std::thread::park();
        }
    }
    let serve = |mut io: Box<dyn ReadWrite>| {
        let mut head = Vec::new();
        let mut byte = [0];
        while !head.ends_with(b"\r\n\r\n") {
            if !matches!(io.read(&mut byte), Ok(1)) {
                return;
            }
            head.push(byte[0]);
        }
        let ill = std::path::Path::new("ill").exists() && head.starts_with(b"GET /ready");
        let status = if ill { "503 No" } else { "200 OK" };
        if head.starts_with(b"GET /page")
            && let Some(port) = LATE_PORT.get()
        {
            // As code-server does once its page has loaded.
            std::mem::forget(std::net::TcpListener::bind(("127.0.0.1", *port)).unwrap());
        }
        let answer = format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nX-Pid: {}\r\nContent-Length: {}\r\n\r\n",
            std::process::id(),
            head.len()
        );
        let _ = io
            .write_all(answer.as_bytes())
            .and_then(|()| io.write_all(&head));
    };
    if listen.starts_with('/') {
        let listener = std::os::unix::net::UnixListener::bind(&listen).unwrap();
        for io in listener.incoming() {
            serve(Box::new(io.unwrap()));
        }
    } else {
        let listener = std::net::TcpListener::bind(&listen).unwrap();
        for io in listener.incoming() {
            serve(Box::new(io.unwrap()));
        }
    }
}

static LATE_PORT: std::sync::OnceLock<u16> = std::sync::OnceLock::new();

trait ReadWrite: std::io::Read + std::io::Write {}
impl<T: std::io::Read + std::io::Write> ReadWrite for T {}

/// Connects to a socket as another account, where the test can.
pub fn connect_as_other(path: &Path) -> std::io::Result<()> {
    let script = "import socket,sys;s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1])";
    let status = std::process::Command::new("python3")
        .args(["-c", script])
        .arg(path)
        .uid(OTHER)
        .gid(OTHER)
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
}

/// A program of some account that listens and says who came.
pub struct Listening {
    child: std::process::Child,
    said: std::sync::mpsc::Receiver<String>,
    pub port: u16,
}

pub fn listen_as(uid: u32, port: u16) -> Listening {
    listen_on("127.0.0.1", uid, port, "")
}

/// `manner` has the word `shares` for a port that others may listen on too,
/// `hides` for a process whose files nobody of its account can read, and
/// `forks` for a second process with the same socket, which prints its number.
pub fn listen_on(address: &str, uid: u32, port: u16, manner: &str) -> Listening {
    let script = "import ctypes,os,socket,sys,time
s=socket.socket(socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET)
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
if 'shares' in sys.argv[3]: s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEPORT,1)
if 'hides' in sys.argv[3]: ctypes.CDLL(None).prctl(4,0)
s.bind((sys.argv[1],int(sys.argv[2])))
s.listen()
print(s.getsockname()[1],flush=True)
if 'forks' in sys.argv[3]:
    child=os.fork()
    if not child: time.sleep(600)
    print(child,flush=True)
kept=[]
while True:
    kept.append(s.accept())
    print('came',flush=True)";
    let mut child = std::process::Command::new("python3")
        .args(["-c", script, address, &port.to_string(), manner])
        .uid(uid)
        .gid(uid)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let out = std::io::BufReader::new(child.stdout.take().unwrap());
    let (tell, said) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufRead::lines(out).map_while(Result::ok) {
            let _ = tell.send(line);
        }
    });
    let port = said.recv_timeout(Duration::from_secs(10)).unwrap();
    Listening {
        child,
        said,
        port: port.parse().unwrap(),
    }
}

impl Listening {
    /// The next line of the program.
    pub fn line(&mut self) -> String {
        self.said.recv_timeout(Duration::from_secs(10)).unwrap()
    }

    /// Makes it a program of this session.
    #[must_use]
    pub fn of(self, host: &Host) -> Self {
        if let Some(group) = &host.group {
            group.take(self.child.id());
        }
        self
    }

    /// Whether somebody connected since the last time.
    pub fn was_reached(&mut self) -> bool {
        self.said.recv_timeout(Duration::from_millis(500)).is_ok()
    }

    pub fn end(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

/// A client that speaks to the product's socket without the agent.
pub async fn direct(path: &Path) -> std::io::Result<UnixStream> {
    UnixStream::connect(path).await
}
