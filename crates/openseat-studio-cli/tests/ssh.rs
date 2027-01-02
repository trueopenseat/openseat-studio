//! SSH from the computer of a person to their session: the programs of
//! OpenSSH, `openseat-studio ssh`, a whole server and the agent as a process
//! of its own.
//!
//! The launcher is the one in memory. It has no directory for a session, so
//! the product of the session is not run: the test stands between the server
//! and the agent on the control stream, and says that the product is ready.
//! The streams of SSH go through unchanged.

#[path = "../../openseat-studio-agent/tests/common/mod.rs"]
mod agent;
#[path = "../../openseat-studio-server/tests/common/mod.rs"]
mod common;

use agent::{Channel, Host, until, within};
use common::{Ask, Person, Reply, Studio, program};
use openseat_studio_agent::channel::{
    ChannelStream, Mux, Role, VERSION, WsByteStream, open_stream, read_body, read_control,
    websocket_config, write_all, write_control,
};
use openseat_studio_types::agent::{
    AgentFrame, Hello, ReadyReport, Seq, ServerFrame, StreamOpen, StreamResult, StreamTarget,
};
use openseat_studio_types::audit::{AuditEvent, Outcome};
use openseat_studio_types::authz::Scope;
use openseat_studio_types::config::{Config, Level};
use openseat_studio_types::handle::Handle;
use openseat_studio_types::id::SessionId;
use openseat_studio_types::time::Clock;
use serde_json::{Value, json};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const MAX: usize = 256 * 1024;
const ACCOUNT: &str = "ana-posix";

/// The program of the agent, where a test starts this program again as one.
#[test]
fn agent_process() {
    use openseat_studio_agent::{bootstrap, logs::Ring, session};
    if std::env::var_os(openseat_studio_types::names::BOOTSTRAP_ENV).is_none() {
        return;
    }
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .without_time()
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

/// A generation of a session with its agent.
struct Session {
    id: SessionId,
    handle: Handle,
    host: Host,
    /// The program of the agent.
    agent: agent::Running,
    /// How many streams of the kind `ssh` the server has opened.
    opened: Arc<AtomicU32>,
    way: JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.way.abort();
    }
}

/// Joins the server and the agent of a generation.
async fn connect(studio: &Studio, id: SessionId, handle: &Handle, generation: u32) -> Session {
    let object = handle.object_name(generation);
    until("the start on the host", || {
        studio.host.placed_token(&object).is_some()
    })
    .await;
    // The endpoint compares the account of the socket, which is that of this
    // test and not that of the invented host.
    let uid = std::fs::metadata("/proc/self").unwrap().uid();
    let sql = format!(
        "UPDATE session_objects SET identity = json_set(identity, '$.uid', {uid})
         WHERE session_id = '{id}'"
    );
    studio.store.seed(Box::leak(sql.into())).await.unwrap();
    let token = studio.host.placed_token(&object).unwrap();

    let request = http::Request::get("ws://localhost/api/v1/agent/connect")
        .header("Host", "localhost")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Protocol", "openseat-studio-agent.v1")
        .header("Authorization", format!("Bearer {token}"))
        .body(())
        .unwrap();
    let socket = studio.dir.join("agent.sock");
    let socket = UnixStream::connect(socket).await.unwrap();
    let config = Some(websocket_config(MAX));
    let (socket, _) = tokio_tungstenite::client_async_with_config(request, socket, config)
        .await
        .unwrap();
    let (mux, inbound) = Mux::start(WsByteStream::new(socket, MAX), Role::Agent, 256);
    let mut control = mux.open().await.unwrap();
    let started_at = studio.time.now();
    let hello = Hello {
        protocol_versions: vec![1],
        agent_version: "0.1.0".into(),
        session_id: id,
        generation,
        handle: handle.clone(),
        started_at,
        has_plan: false,
        features: Vec::new(),
    };
    say(&mut control, AgentFrame::Hello(hello)).await;
    let ServerFrame::Welcome(welcome) = read_control(&mut control).await.unwrap() else {
        panic!("the first frame is no welcome");
    };

    // The agent gets the rules that the server gave.
    let host = Host::new();
    let server = host.listen();
    let agent = host.start();
    let mut same = agent::welcome(true);
    same.ssh = welcome.ssh.clone();
    let mut channel = server.accept().await.welcome(&same).await;
    let mut seq = 0;
    if same.ssh.is_some() {
        let key = channel.frame("the host key", |f| match f {
            AgentFrame::SshHostKey(key) => Some(key.clone()),
            _ => None,
        });
        let mut key = key.await;
        seq += 1;
        key.seq = seq;
        say(&mut control, AgentFrame::SshHostKey(key)).await;
    }
    let opened = Arc::new(AtomicU32::new(0));
    let way = tokio::spawn(join(
        (mux, control),
        inbound,
        channel,
        seq,
        started_at,
        opened.clone(),
    ));
    Session {
        id,
        handle: handle.clone(),
        host,
        agent,
        opened,
        way,
    }
}

async fn say(control: &mut ChannelStream, frame: AgentFrame) {
    let _ = write_control(control, &frame).await;
}

/// Passes on what the agent tells about SSH and activity, and the streams.
async fn join(
    // The connection ends with its handle.
    (_connection, control): (Mux, ChannelStream),
    mut inbound: mpsc::UnboundedReceiver<ChannelStream>,
    mut channel: Channel,
    mut seq: u64,
    since: openseat_studio_types::time::Timestamp,
    opened: Arc<AtomicU32>,
) {
    let (mut reader, mut writer) = tokio::io::split(control);
    let mux = channel.mux.clone();
    let (send, mut frames) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok(frame) = read_control::<ServerFrame, _>(&mut reader).await {
            if send.send(frame).is_err() {
                return;
            }
        }
    });
    let mut beat = tokio::time::interval(Duration::from_secs(1));
    loop {
        seq += 1;
        let next = tokio::select! {
            frame = frames.recv() => match frame {
                Some(ServerFrame::Plan(_)) => {
                    AgentFrame::Ready(ReadyReport { seq, since, detail: String::new() })
                }
                Some(ServerFrame::Close(_)) | None => return,
                Some(_) => continue,
            },
            stream = inbound.recv() => match stream {
                Some(stream) => {
                    opened.fetch_add(1, Ordering::Relaxed);
                    tokio::spawn(pass(stream, mux.clone()));
                    continue;
                }
                None => return,
            },
            event = channel.frame("an event", |f| match f {
                AgentFrame::SshEvent(_) | AgentFrame::Activity(_) => Some(f.clone()),
                _ => None,
            }) => {
                let mut frame = event;
                match &mut frame {
                    AgentFrame::SshEvent(event) => event.seq = seq,
                    AgentFrame::Activity(report) => {
                        // Of the machine of the test, not of the session.
                        report.cgroup_cpu_ms_delta = Some(0);
                        report.seq = seq;
                    }
                    _ => {}
                }
                frame
            }
            _ = beat.tick() => AgentFrame::Heartbeat(Seq { seq }),
        };
        if write_control(&mut writer, &next).await.is_err() {
            return;
        }
    }
}

async fn pass(mut stream: ChannelStream, mux: Mux) {
    let Ok(body) = read_body(&mut stream).await else {
        return;
    };
    let open = StreamOpen::decode(&body).unwrap();
    assert!(matches!(open.target, StreamTarget::Ssh {}), "{open:?}");
    let mut inner = open_stream(&mux, &open).await.unwrap();
    let ok = StreamResult::OPEN.encode(VERSION).unwrap();
    write_all(&mut stream, &ok).await.unwrap();
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut inner).await;
}

/// A server, a person with a token, and their computer.
struct World {
    studio: Studio,
    ana: Person,
    token: String,
    computer: Computer,
}

/// A home directory with the command line, signed in.
struct Computer {
    home: PathBuf,
}

impl Drop for Computer {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// A request of a browser that shows the Studio at the address of the test.
fn browser<'a>(who: &Person, method: &'a str, path: &'a str) -> Ask<'a> {
    let mut ask = common::browser(who, method, path);
    ask.headers[1].1 = "https://127.0.0.1".into();
    ask
}

fn is_private(path: &Path) -> bool {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o077 == 0
}

impl Computer {
    fn new(studio: &Studio, token: &str) -> Self {
        let home = std::env::temp_dir().join(format!("ssh-client-{}", uuid::Uuid::new_v4()));
        let this = Self { home };
        let own = this.home.join(".config/openseat-studio");
        std::fs::create_dir_all(&own).unwrap();
        std::fs::set_permissions(&this.home, PermissionsExt::from_mode(0o700)).unwrap();
        std::fs::create_dir(this.home.join("bin")).unwrap();
        std::os::unix::fs::symlink(
            env!("CARGO_BIN_EXE_openseat-studio"),
            this.home.join("bin/openseat-studio"),
        )
        .unwrap();
        let address = format!("http://{}", studio.address);
        let profile = format!("[profiles.default]\nserver = \"{address}\"\n");
        std::fs::write(own.join("config.toml"), profile).unwrap();
        this.hold(&address, token);
        this
    }

    fn hold(&self, address: &str, token: &str) {
        let file = self.home.join(".config/openseat-studio/credentials");
        let text = format!("[servers.\"{address}\"]\ntoken = \"{token}\"\n");
        std::fs::write(&file, text).unwrap();
        std::fs::set_permissions(&file, PermissionsExt::from_mode(0o600)).unwrap();
    }

    fn known_hosts(&self) -> PathBuf {
        self.home.join(".config/openseat-studio/known_hosts")
    }

    /// The generated lines, included by the file of the person.
    fn include(&self, blocks: &[String]) {
        let ssh = self.home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::write(ssh.join("studio"), blocks.concat()).unwrap();
        let text = format!(
            "Include {0}/studio\nHost *\n SendEnv LANG LC_*\n ControlPath {0}/c-%n\n",
            ssh.display()
        );
        std::fs::write(ssh.join("config"), text).unwrap();
    }

    fn program(&self, name: &str) -> Command {
        let mut command = Command::new(name);
        command
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", format!("{}/bin:/usr/bin:/bin", self.home.display()))
            .env("LANG", "C.UTF-8")
            .env("SHELL", "/bin/sh")
            .current_dir(&self.home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    /// A program of OpenSSH. It takes the home directory from the account
    /// and not from the variable, so it is told the two files.
    fn openssh(&self, name: &str) -> Command {
        let mut command = self.program(name);
        let known = format!("UserKnownHostsFile={}", self.known_hosts().display());
        command
            .arg("-F")
            .arg(self.home.join(".ssh/config"))
            .args(["-o", &known]);
        command
    }

    async fn ssh(&self, session: &Session, options: &[&str], command: &str) -> Output {
        let mut ssh = self.openssh("ssh");
        ssh.args(options).arg(alias(session)).arg(command);
        within(command, ssh.output()).await.unwrap()
    }

    async fn run(&self, session: &Session, command: &str) -> String {
        let output = self.ssh(session, &[], command).await;
        assert!(output.status.success(), "{command}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// `openseat-studio ssh` without a client before it.
    async fn studio(&self, id: SessionId) -> (i32, String) {
        let mut command = self.program("openseat-studio");
        let output = command.args(["ssh", &id.to_string()]).output();
        let output = within("openseat-studio ssh", output).await.unwrap();
        assert!(output.stdout.is_empty(), "{output:?}");
        (
            output.status.code().unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    }

    /// The refusal that it ends with.
    async fn refused(&self, id: SessionId, code: &str) {
        let (status, said) = self.studio(id).await;
        assert_ne!(status, 0);
        assert!(said.contains(&format!("error: {code}: ")), "{said}");
    }
}

fn alias(session: &Session) -> String {
    format!("{}.openseat-studio-ssh", session.handle)
}

impl World {
    async fn new(change: impl FnOnce(&mut Config)) -> Self {
        let studio = Studio::start(|config| {
            // The address that the command line is given.
            config.server.host = "127.0.0.1".into();
            change(config);
        })
        .await;
        let ana = studio.person(ACCOUNT, false).await;
        let token = studio.token(&ana, &[Scope::Session]).await;
        let computer = Computer::new(&studio, &token);
        Self {
            studio,
            ana,
            token,
            computer,
        }
    }

    async fn state(&self, who: &Person, id: SessionId) -> String {
        let path = format!("/api/v1/sessions/{id}");
        let reply = self.studio.ask(browser(who, "GET", &path)).await;
        reply.json()["state"].as_str().unwrap_or("none").to_owned()
    }

    async fn reaches(&self, id: SessionId, state: &str) {
        within(state, async {
            while self.state(&self.ana, id).await != state {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    /// Starts a session and waits until it runs.
    async fn session(&self) -> Session {
        let body = json!({
            "session_type": "terminal",
            "environment": { "kind": "preset", "name": "team" },
            "resource_profile": "small",
        });
        let ask = browser(&self.ana, "POST", "/api/v1/sessions").with(body);
        let reply = self.studio.ask(ask).await;
        assert_eq!(reply.status, 202, "{}", reply.text);
        let started = reply.json();
        let id: SessionId = serde_json::from_value(started["id"].clone()).unwrap();
        let handle: Handle = serde_json::from_value(started["handle"].clone()).unwrap();
        let session = connect(&self.studio, id, &handle, 1).await;
        self.reaches(id, "running").await;
        session
    }

    async fn change(&self, session: SessionId, what: &str) -> Reply {
        let path = format!("/api/v1/sessions/{session}/{what}");
        self.studio.ask(browser(&self.ana, "POST", &path)).await
    }

    async fn page(&self, id: SessionId) -> String {
        let path = format!("/sessions/{id}");
        self.studio.ask(browser(&self.ana, "GET", &path)).await.text
    }

    /// The lines that the page of a session shows.
    async fn block(&self, id: SessionId) -> String {
        let page = self.page(id).await;
        let (_, rest) = page
            .split_once("<pre id=\"ssh-config\" tabindex=\"0\">")
            .unwrap_or_else(|| panic!("{page}"));
        rest.split_once("</pre>").unwrap().0.to_owned()
    }

    /// The configuration of the client for sessions.
    async fn configure(&self, sessions: &[&Session]) {
        let mut blocks = Vec::new();
        for session in sessions {
            blocks.push(self.block(session.id).await);
        }
        self.computer.include(&blocks);
    }

    async fn ask(&self, token: &str, id: SessionId) -> Reply {
        let path = format!("/api/v1/sessions/{id}/ssh");
        self.studio.ask(program(token, "POST", &path)).await
    }

    /// Waits for so many events of a kind, and gives them.
    async fn events(&self, kind: &str, count: usize) -> Vec<AuditEvent> {
        within(kind, async {
            loop {
                let events = self.studio.events(&[kind]).await;
                if events.len() >= count {
                    assert_eq!(events.len(), count, "{events:?}");
                    return events;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
    }

    /// Opens the stream by hand and gives the head of the answer.
    async fn stream(&self, id: SessionId, headers: &[(&str, &str)]) -> (String, TcpStream) {
        let mut io = TcpStream::connect(self.studio.address).await.unwrap();
        let mut head = format!(
            "GET /api/v1/sessions/{id}/ssh/stream HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        );
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        io.write_all(head.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        within("the head", async {
            while !answer.ends_with(b"\r\n\r\n") {
                answer.push(io.read_u8().await.unwrap());
            }
        })
        .await;
        let answer = String::from_utf8(answer).unwrap();
        let length = answer.lines().find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length: ")?
                .parse()
                .ok()
        });
        let mut body = vec![0; length.unwrap_or(0)];
        io.read_exact(&mut body).await.unwrap();
        (answer + &String::from_utf8(body).unwrap(), io)
    }

    async fn with_token(&self, id: SessionId, api: &str, stream: &str) -> (String, TcpStream) {
        let bearer = format!("Bearer {api}");
        let headers = [
            ("Authorization", bearer.as_str()),
            ("X-OpenSeat-Studio-Ssh-Stream", stream),
            ("Sec-WebSocket-Protocol", "openseat-studio-ssh.v1"),
        ];
        self.stream(id, &headers).await
    }
}

/// Reads the stream until the server says that it is closed.
async fn ends(io: TcpStream) {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::{Message, protocol::Role};
    let mut socket =
        tokio_tungstenite::WebSocketStream::from_raw_socket(io, Role::Client, None).await;
    let closed = async {
        while let Some(Ok(message)) = socket.next().await {
            if matches!(message, Message::Close(_)) {
                return;
            }
        }
        panic!("the stream was cut");
    };
    tokio::time::timeout(Duration::from_secs(5), closed)
        .await
        .expect("the stream ends inside 5 s");
}

fn everything(dir: &Path) -> String {
    let mut text = String::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            text += &everything(&path);
        } else if let Ok(bytes) = std::fs::read(&path) {
            text += &format!("{}\n{}\n", path.display(), String::from_utf8_lossy(&bytes));
        }
    }
    text
}

/// AT-SSHX-01-1, AT-SSHX-01-2, AT-SSHX-02-1, AT-SSHX-02-2 and AT-SSHX-02-3:
/// the lines of the page are enough for the three programs, no key of the
/// person is shown, and one connection is one event.
#[tokio::test(flavor = "multi_thread")]
async fn the_programs_of_openssh_reach_the_session() {
    let world = World::new(|_| {}).await;
    let session = world.session().await;
    world.configure(&[&session]).await;
    let computer = &world.computer;
    // A key that the client would offer to any server.
    let key = computer.home.join(".ssh/id_ed25519");
    let made = computer
        .program("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .status();
    assert!(made.await.unwrap().success());
    let before = everything(&computer.home.join(".ssh"));

    let identity = format!("IdentityFile={}", key.display());
    let options = ["-v", "-o", &identity];
    let output = computer
        .ssh(&session, &options, "echo out; echo err >&2; exit 7")
        .await;
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    assert_eq!(output.stdout, b"out\n");
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.lines().any(|l| l == "err"), "{said}");
    for word in ["Offering public key", "authenticity", "WARNING"] {
        assert!(!said.contains(word), "{word}: {said}");
    }

    // The pin is that of the event and of the page.
    let events = world.events("ssh.connected", 1).await;
    let event = &events[0];
    assert_eq!(event.outcome, Outcome::Success);
    assert_eq!(event.subject.id.as_deref(), Some(&*session.id.to_string()));
    assert_eq!(event.actor.id, Some(world.ana.id));
    assert_eq!(event.detail["ssh_user"], ACCOUNT);
    assert_eq!(event.detail["generation"], 1);
    let fingerprint = event.detail["host_key_fingerprint"].as_str().unwrap();
    assert!(world.page(session.id).await.contains(fingerprint));
    let known = computer.known_hosts();
    let line = std::fs::read_to_string(&known).unwrap();
    assert!(
        line.starts_with(&format!("{} ssh-ed25519 ", alias(&session))),
        "{line}"
    );
    assert_eq!(line.lines().count(), 1);
    assert!(is_private(&known));
    let shown = computer
        .program("ssh-keygen")
        .arg("-lf")
        .arg(&known)
        .output();
    let shown = String::from_utf8(shown.await.unwrap().stdout).unwrap();
    assert!(shown.contains(fingerprint), "{shown}");

    // A command alone, and a shell with its own directory.
    let home = session.host.home.display().to_string();
    assert_eq!(computer.run(&session, "pwd").await.trim(), home);

    // `scp` and `sftp`, there and back.
    let bytes: Vec<u8> = (0..3_000_000u32).flat_map(u32::to_le_bytes).collect();
    std::fs::write(computer.home.join("there"), &bytes).unwrap();
    let name = alias(&session);
    for (from, to) in [("there", format!("{name}:there")), ("back", String::new())] {
        let mut scp = computer.openssh("scp");
        if to.is_empty() {
            scp.args([&format!("{name}:there"), from]);
        } else {
            scp.args([from, &to]);
        }
        let output = within("scp", scp.output()).await.unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    let file = session.host.home.join("there");
    assert!(std::fs::read(&file).unwrap() == bytes);
    assert!(std::fs::read(computer.home.join("back")).unwrap() == bytes);
    let owner = std::fs::metadata(&session.host.home).unwrap().uid();
    assert_eq!(std::fs::metadata(&file).unwrap().uid(), owner);
    let mut sftp = computer.openssh("sftp");
    sftp.args(["-b", "-", &name]).stdin(Stdio::piped());
    let mut sftp = sftp.spawn().unwrap();
    let mut input = sftp.stdin.take().unwrap();
    input
        .write_all(b"put there by-sftp\nget by-sftp again\nls\n")
        .await
        .unwrap();
    drop(input);
    let output = within("sftp", sftp.wait_with_output()).await.unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(std::fs::read(computer.home.join("again")).unwrap() == bytes);

    // Forwards: to a listener of the session, and out of it.
    let listener = web_server(&session).await;
    let free = free_port().await;
    let outside = free_port().await;
    let mut ssh = computer.openssh("ssh");
    ssh.args(["-N", "-L", &format!("{free}:localhost:{}", listener.port)]);
    ssh.args(["-L", &format!("{outside}:192.0.2.1:80"), &name]);
    let mut forward = ssh.spawn().unwrap();
    until("the forward", || {
        std::net::TcpStream::connect(("127.0.0.1", free)).is_ok()
    })
    .await;
    let answer = get(free).await;
    assert!(answer.contains("200 OK"), "{answer:?}");
    assert_eq!(get(outside).await, "");
    let refused = world.events("ssh.refused", 1).await;
    assert_eq!(refused[0].detail["channel"], "direct-tcpip");
    assert_eq!(refused[0].reason.as_deref(), Some("ssh.channel_refused"));
    assert!(get(free).await.contains("200 OK"), "the connection stays");
    forward.start_kill().unwrap();
    let output = forward.wait_with_output().await.unwrap();
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("administratively prohibited"), "{said}");

    // Nothing of this listens on a network, and no secret left its place.
    assert!(listeners_of(session.agent.pid()).is_empty());
    assert_eq!(everything(&computer.home.join(".ssh")), before);
    let log = session.agent.log();
    let inside = everything(&session.host.home) + &everything(&session.host.dir) + &log;
    let audit = format!("{:?}", world.studio.events(&[]).await);
    for text in [&inside, &audit] {
        assert!(!text.contains(&world.token));
        assert!(!text.contains("PRIVATE KEY"));
    }
}

struct WebServer {
    _child: Child,
    port: u16,
}

/// A program of the person that listens in the session.
async fn web_server(session: &Session) -> WebServer {
    let port = free_port().await;
    let mut command = std::process::Command::new("python3");
    command
        .args([
            "-m",
            "http.server",
            "--bind",
            "127.0.0.1",
            &port.to_string(),
        ])
        .current_dir(&session.host.home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if agent::is_root() {
        use std::os::unix::process::CommandExt;
        command.uid(agent::PERSON).gid(agent::PERSON);
    }
    let child = Command::from(command).kill_on_drop(true).spawn().unwrap();
    until("the web server", || {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    })
    .await;
    WebServer {
        _child: child,
        port,
    }
}

async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

async fn get(port: u16) -> String {
    within("an answer", async {
        let mut io = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let _ = io.write_all(b"GET / HTTP/1.0\r\n\r\n").await;
        let mut answer = Vec::new();
        let _ = io.read_to_end(&mut answer).await;
        String::from_utf8_lossy(&answer).into_owned()
    })
    .await
}

/// The TCP sockets on which a process listens.
fn listeners_of(pid: i32) -> Vec<String> {
    let Ok(files) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        panic!("the files of {pid} cannot be read");
    };
    let sockets: Vec<String> = files
        .filter_map(|f| std::fs::read_link(f.unwrap().path()).ok())
        .filter_map(|l| {
            Some(
                l.to_str()?
                    .strip_prefix("socket:[")?
                    .trim_end_matches(']')
                    .to_owned(),
            )
        })
        .collect();
    ["tcp", "tcp6"]
        .iter()
        .flat_map(|table| {
            let text = std::fs::read_to_string(format!("/proc/net/{table}")).unwrap_or_default();
            text.lines().skip(1).map(str::to_owned).collect::<Vec<_>>()
        })
        .filter(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields[3] == "0A" && sockets.iter().any(|s| s == fields[9])
        })
        .collect()
}

/// AT-SSHX-01-3: another name than that of the account gets nothing, and the
/// log of the Studio says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_user_name_is_refused_and_recorded() {
    let world = World::new(|_| {}).await;
    let session = world.session().await;
    world.configure(&[&session]).await;
    for (n, name) in ["root", "Ana-Posix", "ana"].into_iter().enumerate() {
        let output = world.computer.ssh(&session, &["-l", name], "echo in").await;
        assert_eq!(output.status.code(), Some(255), "{output:?}");
        assert!(output.stdout.is_empty());
        let events = world.events("ssh.refused", n + 1).await;
        let event = &events[n];
        assert_eq!(event.reason.as_deref(), Some("ssh.identity_mismatch"));
        assert_eq!(event.detail["ssh_user"], name);
        assert_eq!(event.outcome, Outcome::Denied);
        assert_eq!(event.actor.id, Some(world.ana.id));
    }
    assert!(world.studio.events(&["ssh.connected"]).await.is_empty());
}

/// AT-SSHX-01-4: nobody but the owner, with one answer whatever the session
/// is, and an administrator is recorded as one who looks at it.
#[tokio::test(flavor = "multi_thread")]
async fn nobody_else_reaches_a_session() {
    let world = World::new(|_| {}).await;
    let running = world.session().await;
    let stopped = world.stopped().await;
    let deleted = world.stopped().await;
    let path = format!("/api/v1/sessions/{deleted}");
    let reply = world.studio.ask(browser(&world.ana, "DELETE", &path)).await;
    assert!(reply.status < 300, "{}", reply.text);
    let bob = world.studio.person("bob", false).await;
    let bobs = world.studio.token(&bob, &[Scope::Session]).await;
    let mut answers = Vec::new();
    for id in [running.id, stopped, deleted, SessionId::new()] {
        let reply = world.ask(&bobs, id).await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (403, "access.denied")
        );
        answers.push(reply.without_id());
    }
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    let events = world.events("ssh.refused", 4).await;
    for event in &events {
        assert_eq!(event.reason.as_deref(), Some("access.denied"));
        assert_eq!(event.actor.id, Some(bob.id));
        assert!(!event.detail.contains_key("generation"), "{event:?}");
    }

    let adm = world.studio.person("adm", true).await;
    let adms = world
        .studio
        .token(&adm, &[Scope::Session, Scope::Admin])
        .await;
    let reply = world.ask(&adms, running.id).await;
    assert_eq!(reply.code(), "access.denied");
    assert_eq!(reply.without_id(), answers[0]);
    let viewed = world.events("session.viewed", 1).await;
    assert_eq!(viewed[0].outcome, Outcome::Denied);
    assert_eq!(viewed[0].detail["requested"], "content");
    assert_eq!(world.studio.events(&["ssh.refused"]).await.len(), 4);
    // Through the client it is the same.
    let other = Computer::new(&world.studio, &bobs);
    other.refused(running.id, "access.denied").await;
    assert!(!other.known_hosts().exists());
    assert_eq!(running.opened.load(Ordering::Relaxed), 0);
}

impl World {
    /// A session that ran and was stopped.
    async fn stopped(&self) -> SessionId {
        let session = self.session().await;
        self.stop(&session).await;
        session.id
    }

    async fn stop(&self, session: &Session) {
        let reply = self.change(session.id, "stop").await;
        assert!(reply.status < 300, "{}", reply.text);
        self.reaches(session.id, "stopped").await;
    }
}

/// AT-SSHX-01-5: SSH never starts a session, and an agent that is away is
/// told apart from a session that is stopped.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_does_not_run_is_refused_by_name() {
    let world = World::new(|_| {}).await;
    let session = world.session().await;
    world.configure(&[&session]).await;
    let computer = &world.computer;
    computer.run(&session, "true").await;

    session.way.abort();
    within("the agent to be gone", async {
        while world.ask(&world.token, session.id).await.status == 200 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert_eq!(world.state(&world.ana, session.id).await, "running");
    let reply = world.ask(&world.token, session.id).await;
    assert_eq!(
        (reply.status, reply.code().as_str()),
        (503, "agent.not_connected")
    );
    computer.refused(session.id, "agent.not_connected").await;

    let stopped = world.stopped().await;
    for _ in 0..20 {
        let reply = world.ask(&world.token, stopped).await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (409, "ssh.session_not_running")
        );
    }
    computer.refused(stopped, "ssh.session_not_running").await;
    assert_eq!(world.state(&world.ana, stopped).await, "stopped");
    computer.refused(SessionId::new(), "access.denied").await;
}

/// AT-SSHX-01-6: whatever is wrong with a credential, the answer is one, and
/// a page of a browser opens nothing.
#[tokio::test(flavor = "multi_thread")]
async fn every_bad_credential_has_one_answer() {
    let world = World::new(|_| {}).await;
    let session = world.session().await;
    let other = world.session().await;
    let id = session.id;
    let (studio, ana) = (&world.studio, &world.ana);
    let revoked = studio.token(ana, &[Scope::Session]).await;
    let token_id = openseat_studio_types::secret::ApiToken::parse(&revoked)
        .unwrap()
        .id;
    let path = format!("/api/v1/tokens/{token_id}");
    let reply = studio.ask(browser(ana, "DELETE", &path)).await;
    assert!(reply.status < 300, "{}", reply.text);
    let narrow = studio.token(ana, &[Scope::Read]).await;
    let dan = studio.person("dan", false).await;
    let dans = studio.token(&dan, &[Scope::Session]).await;
    let sql = format!("UPDATE users SET disabled_at = 1 WHERE id = '{}'", dan.id);
    studio.store.seed(Box::leak(sql.into())).await.unwrap();

    let mut answers = Vec::new();
    let path = format!("/api/v1/sessions/{id}/ssh");
    let mut none = program("", "POST", &path);
    none.headers.clear();
    let mut cookie = browser(ana, "POST", &path);
    cookie.body = None;
    for ask in [
        none,
        cookie,
        program("not a token", "POST", &path),
        program(&revoked, "POST", &path),
        program(&narrow, "POST", &path),
        program(&dans, "POST", &path),
    ] {
        let reply = studio.ask(ask).await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (401, "ssh.authentication_failed")
        );
        answers.push(reply.json());
    }

    // The stream: a token that is unknown, of another session, of another
    // API token, used, and too old.
    let given = async |token: &str, id| {
        let reply = world.ask(token, id).await;
        assert_eq!(reply.status, 200, "{}", reply.text);
        reply.json()["stream_token"].as_str().unwrap().to_owned()
    };
    let second = studio.token(ana, &[Scope::Session]).await;
    let foreign = given(&world.token, other.id).await;
    let of_second = given(&second, id).await;
    let used = given(&world.token, id).await;
    let (answer, io) = world.with_token(id, &world.token, &used).await;
    assert!(answer.starts_with("HTTP/1.1 101 "), "{answer}");
    assert!(answer.contains("openseat-studio-ssh.v1"), "{answer}");
    drop(io);
    let old = given(&world.token, id).await;
    let unknown = "A".repeat(43);
    for (what, stream) in [
        ("unknown", unknown.as_str()),
        ("foreign", foreign.as_str()),
        ("of another token", of_second.as_str()),
        ("used", used.as_str()),
        ("empty", ""),
        ("old", old.as_str()),
    ] {
        if what == "old" {
            studio.time.advance(Duration::from_secs(31));
        }
        let (answer, _) = world.with_token(id, &world.token, stream).await;
        assert!(answer.starts_with("HTTP/1.1 401 "), "{what}: {answer}");
        let body: Value = serde_json::from_str(answer.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body["code"], "ssh.authentication_failed");
        answers.push(body);
    }
    for answer in &mut answers {
        answer["request_id"].take();
    }
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    assert_eq!(session.opened.load(Ordering::Relaxed), 1);

    // What a page can send: the cookie, no header of its own.
    let headers = [
        ("Cookie", ana.cookie.as_str()),
        ("Sec-WebSocket-Protocol", "openseat-studio-ssh.v1"),
    ];
    let (answer, _) = world.stream(id, &headers).await;
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
    assert!(answer.contains("request.invalid"), "{answer}");
    // Without the subprotocol the stream token is not used up.
    let fresh = given(&world.token, id).await;
    let bearer = format!("Bearer {}", world.token);
    let headers = [
        ("Authorization", bearer.as_str()),
        ("X-OpenSeat-Studio-Ssh-Stream", fresh.as_str()),
    ];
    let (answer, _) = world.stream(id, &headers).await;
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
    assert_eq!(session.opened.load(Ordering::Relaxed), 1);
    let (answer, _io) = world.with_token(id, &world.token, &fresh).await;
    assert!(answer.starts_with("HTTP/1.1 101 "), "{answer}");

    // Not signed in: nothing is asked.
    let nobody = Computer::new(studio, "x");
    std::fs::remove_file(nobody.home.join(".config/openseat-studio/credentials")).unwrap();
    let (status, said) = nobody.studio(id).await;
    assert_eq!(status, 3, "{said}");
    assert!(said.contains("openseat-studio login"), "{said}");
    let audit = format!("{:?}", studio.events(&[]).await);
    for secret in [&world.token, &used, &fresh, &revoked] {
        assert!(!audit.contains(secret.as_str()));
    }
}

/// AT-SSHX-01-7: a key that is not the pinned one ends the client, and a new
/// generation is pinned anew before any byte of SSH.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_generation_has_a_new_pin() {
    let world = World::new(|_| {}).await;
    let session = world.session().await;
    let second = world.session().await;
    world.configure(&[&session, &second]).await;
    let computer = &world.computer;
    computer.run(&session, "true").await;
    let first = std::fs::read_to_string(computer.known_hosts()).unwrap();

    // Another key under the same name, in a file that nobody corrects.
    let wrong = computer.home.join("wrong");
    let key = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    std::fs::write(&wrong, format!("{} ssh-ed25519 {key}\n", alias(&session))).unwrap();
    let mut ssh = computer.program("ssh");
    ssh.arg("-F").arg(computer.home.join(".ssh/config"));
    ssh.args(["-o", &format!("UserKnownHostsFile={}", wrong.display())]);
    let output = ssh.args([&alias(&session), "echo in"]).output();
    let output = within("ssh", output).await.unwrap();
    assert_eq!(output.status.code(), Some(255));
    assert!(output.stdout.is_empty());
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(
        said.contains("REMOTE HOST IDENTIFICATION HAS CHANGED"),
        "{said}"
    );
    assert_eq!(world.studio.events(&["ssh.connected"]).await.len(), 1);

    world.stop(&session).await;
    let reply = world.change(session.id, "resume").await;
    assert!(reply.status < 300, "{}", reply.text);
    let resumed = connect(&world.studio, session.id, &session.handle, 2).await;
    world.reaches(session.id, "running").await;
    let (one, two) = tokio::join!(
        computer.ssh(&resumed, &[], "echo one"),
        computer.ssh(&second, &[], "echo two"),
    );
    assert_eq!(one.stdout, b"one\n", "{one:?}");
    assert_eq!(two.stdout, b"two\n", "{two:?}");
    assert!(!String::from_utf8(one.stderr).unwrap().contains("CHANGED"));
    let now = std::fs::read_to_string(computer.known_hosts()).unwrap();
    assert_eq!(now.lines().count(), 2, "{now}");
    assert!(!now.contains(first.trim()), "the key is new");
    for session in [&resumed, &second] {
        assert!(now.lines().any(|l| l.starts_with(&alias(session))), "{now}");
    }
    let events = world.events("ssh.connected", 3).await;
    assert!(events.iter().any(|e| e.detail["generation"] == 2));
}

/// AT-SSHX-01-8: the first check that refuses decides.
#[tokio::test(flavor = "multi_thread")]
async fn the_order_of_the_refusals_is_fixed() {
    for (level, enabled, status, code) in [
        (Level::Path, false, 503, "ssh.ladder_refused"),
        (Level::Full, false, 403, "ssh.disabled"),
        (Level::Full, true, 401, "ssh.authentication_failed"),
    ] {
        let world = World::new(|config| {
            config.content.level = level;
            config.ssh.enabled = enabled;
        })
        .await;
        let id = SessionId::new();
        let reply = world.ask("nothing", id).await;
        assert_eq!((reply.status, reply.code().as_str()), (status, code));
        // The stream has the same order.
        let (answer, _) = world.with_token(id, "nothing", "nothing").await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{answer}"
        );
        assert!(answer.contains(code), "{answer}");
        let events = world.events("ssh.refused", 2).await;
        for event in events {
            assert_eq!(event.reason.as_deref(), Some(code));
            assert_eq!(event.actor.id, None);
        }
    }

    // Stopped, with a wrong user name: the state is told.
    let world = World::new(|_| {}).await;
    let session = world.session().await;
    world.configure(&[&session]).await;
    world.stop(&session).await;
    let output = world.computer.ssh(&session, &["-l", "root"], "true").await;
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("ssh.session_not_running"), "{said}");
}

/// AT-SSHX-01-8: where SSH is off, the agent has no SSH server and the page
/// no lines for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_turns_ssh_off() {
    let world = World::new(|config| config.ssh.enabled = false).await;
    let session = world.session().await;
    assert!(!world.page(session.id).await.contains("ProxyCommand"));
    world.computer.refused(session.id, "ssh.disabled").await;
    assert!(!world.computer.known_hosts().exists());
}

/// AT-SSHX-01-12: the number of connections has a limit, and a connection
/// ends with the right to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_ends_with_the_right_to_it() {
    let world = World::new(|config| config.ssh.max_connections_per_session = 2).await;
    let session = world.session().await;
    world.configure(&[&session]).await;
    let computer = &world.computer;
    let (studio, ana) = (&world.studio, &world.ana);
    let hold = || {
        let mut ssh = computer.openssh("ssh");
        ssh.args([&alias(&session), "echo ready; exec sleep 600"]);
        let mut child = ssh.spawn().unwrap();
        let mut out = child.stdout.take().unwrap();
        async move {
            let mut ready = [0; 6];
            within("ready", out.read_exact(&mut ready)).await.unwrap();
            (child, out)
        }
    };
    let ended = async |mut child: Child, what: &str| {
        let since = Instant::now();
        let status = within(what, child.wait()).await.unwrap();
        assert_eq!(status.code(), Some(255), "{what}");
        assert!(since.elapsed() < Duration::from_secs(5), "{what}");
    };

    let path = format!("/api/v1/sessions/{}", session.id);
    let idle = async || {
        let reply = studio.ask(browser(ana, "GET", &path)).await;
        reply.json()["last_activity_at"].as_str().map(str::to_owned)
    };
    let held = async || {
        let before = idle().await;
        studio.time.advance(Duration::from_secs(60));
        let held = hold().await;
        within("the start as input", async {
            while idle().await <= before {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        held
    };
    let one = held().await;
    let two = held().await;
    computer.refused(session.id, "ssh.limit_reached").await;
    let reply = world.ask(&world.token, session.id).await;
    assert_eq!(
        (reply.status, reply.code().as_str()),
        (429, "ssh.limit_reached")
    );
    // The place of one that ended is free at once.
    let (mut child, _) = one;
    child.start_kill().unwrap();
    child.wait().await.unwrap();
    within("a free place", async {
        while world.ask(&world.token, session.id).await.status != 200 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    // Presence is no input. The start of each command was one.
    let before = idle().await;
    studio.time.advance(Duration::from_secs(60));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(idle().await, before);

    // The credential is revoked.
    let token_id = openseat_studio_types::secret::ApiToken::parse(&world.token)
        .unwrap()
        .id;
    let revoke = format!("/api/v1/tokens/{token_id}");
    let reply = studio.ask(browser(ana, "DELETE", &revoke)).await;
    assert!(reply.status < 300, "{}", reply.text);
    ended(two.0, "the revoked token").await;
    computer
        .refused(session.id, "ssh.authentication_failed")
        .await;

    // The user is disabled by a command of the host, which says nothing to
    // the server.
    let again = studio.token(ana, &[Scope::Session]).await;
    computer.hold(&format!("http://{}", studio.address), &again);
    let three = hold().await;
    let disable = |at: &str| {
        let sql = format!(
            "UPDATE users SET disabled_at = {at} WHERE id = '{}'",
            ana.id
        );
        Box::leak(sql.into_boxed_str())
    };
    studio.store.seed(disable("1")).await.unwrap();
    ended(three.0, "the disabled user").await;
    studio.store.seed(disable("NULL")).await.unwrap();

    // The session stops.
    let four = hold().await;
    let stopped = Instant::now();
    let reply = world.change(session.id, "stop").await;
    assert!(reply.status < 300, "{}", reply.text);
    ended(four.0, "the stopped session").await;
    assert!(stopped.elapsed() < Duration::from_secs(8));
}

/// AT-SSHX-01-12: also a stream on which nobody says a word ends with the
/// right to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_stream_ends_too() {
    let world = World::new(|config| {
        config.ssh.auth_timeout = openseat_studio_types::units::Duration::secs(2);
    })
    .await;
    let session = world.session().await;
    let reply = world.ask(&world.token, session.id).await.json();
    let stream = reply["stream_token"].as_str().unwrap();
    let (answer, io) = world.with_token(session.id, &world.token, stream).await;
    assert!(answer.starts_with("HTTP/1.1 101 "), "{answer}");
    ends(io).await;
    let events = world.events("ssh.refused", 1).await;
    assert_eq!(events[0].reason.as_deref(), Some("ssh.limit_reached"));
}

/// AT-SSHX-01-15, all the way: work over SSH alone moves the last activity of
/// the session, and a connection that only sends keep-alives does not. What
/// follows from it is judged in the tests of the idle policy.
#[tokio::test(flavor = "multi_thread")]
async fn work_moves_the_last_activity_and_an_open_connection_does_not() {
    let world = World::new(|_| {}).await;
    let session = world.session().await;
    world.configure(&[&session]).await;
    let path = format!("/api/v1/sessions/{}", session.id);
    let last = async || {
        let ask = browser(&world.ana, "GET", &path);
        let reply = world.studio.ask(ask).await.json();
        reply["last_activity_at"].as_str().map(str::to_owned)
    };
    for _ in 0..3 {
        let before = last().await;
        world.studio.time.advance(Duration::from_secs(180));
        world.computer.run(&session, "true").await;
        within("the activity", async {
            while last().await <= before {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }
    let mut ssh = world.computer.openssh("ssh");
    ssh.args(["-N", "-o", "ServerAliveInterval=1", &alias(&session)]);
    let _open = ssh.spawn().unwrap();
    world.events("ssh.connected", 4).await;
    let before = last().await;
    world.studio.time.advance(Duration::from_secs(180));
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(last().await, before);
}

/// AT-SSHX-01-16: the lines of the page and a token of the scope `session` are
/// all that a computer needs, wherever its other files are.
#[tokio::test(flavor = "multi_thread")]
async fn the_lines_of_the_page_are_enough() {
    let world = World::new(|_| {}).await;
    let session = world.session().await;
    world.configure(&[&session]).await;
    let computer = &world.computer;
    let page = world.page(session.id).await;
    let (_, rest) = page
        .split_once("<pre id=\"ssh-server\" tabindex=\"0\">")
        .unwrap();
    let lines = rest.split_once("</pre>").unwrap().0.replace("&quot;", "\"");
    let shown = lines
        .strip_prefix("[profiles.default]\nserver = \"")
        .unwrap();
    let shown = shown.strip_suffix("\"\n").unwrap();
    // The test has no TLS, so only the address is another one.
    let lines = lines.replace(shown, &format!("http://{}", world.studio.address));

    let first = computer.home.join(".config/openseat-studio");
    let second = computer.home.join("elsewhere");
    std::fs::create_dir(&second).unwrap();
    std::fs::rename(first.join("credentials"), second.join("credentials")).unwrap();
    std::fs::remove_file(first.join("config.toml")).unwrap();
    for own in [&first, &second] {
        if own == &first {
            std::fs::copy(second.join("credentials"), first.join("credentials")).unwrap();
        } else {
            std::fs::remove_dir_all(&first).unwrap();
        }
        let ssh = async || {
            let mut ssh = computer.openssh("ssh");
            if own == &second {
                ssh.env("OPENSEAT_STUDIO_CONFIG_DIR", own);
            }
            ssh.args([&alias(&session), "echo well"]);
            within("ssh", ssh.output()).await.unwrap()
        };
        // Without the lines no address is guessed.
        let output = ssh().await;
        assert_eq!(output.status.code(), Some(255), "{output:?}");
        let said = String::from_utf8(output.stderr).unwrap();
        assert!(said.contains("no server is named"), "{said}");
        assert!(said.contains("config.toml"), "{said}");
        std::fs::write(own.join("config.toml"), &lines).unwrap();
        let output = ssh().await;
        assert_eq!(output.stdout, b"well\n", "{output:?}");
        let known = std::fs::read_to_string(computer.known_hosts()).unwrap();
        assert!(known.starts_with(&alias(&session)), "{known}");
        assert!(!second.join("known_hosts").exists());
    }
    let mut alone = computer.program("openseat-studio");
    alone.args(["ssh", &session.id.to_string()]);
    let output = within("the command", alone.output()).await.unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");

    let reply = world.ask(&world.token, session.id).await;
    assert_eq!(reply.json()["handle"], session.handle.as_str());
    let path = format!("/api/v1/sessions/{}/ssh", session.id);
    let mut cookie = browser(&world.ana, "POST", &path);
    cookie.body = None;
    let reply = world.studio.ask(cookie).await;
    let told = (reply.status, reply.code());
    assert_eq!(told, (401, "ssh.authentication_failed".into()));
}

/// AT-SSHX-01-17: a client that is refused without end fills no log, and a
/// person who is disabled on the host is out inside 5 s.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_refusals_and_a_disabled_user() {
    let world = World::new(|_| {}).await;
    let session = world.session().await;
    world.configure(&[&session]).await;
    let computer = &world.computer;
    let mut ssh = computer.openssh("ssh");
    // The path of the configuration is too long for a socket.
    let path = computer.home.join("c");
    let shared = path.to_str().unwrap();
    ssh.args(["-M", "-N", "-S", shared, &alias(&session)]);
    let mut held = ssh.spawn().unwrap();
    until("the shared connection", || path.exists()).await;
    for _ in 0..70 {
        let mut ssh = computer.openssh("ssh");
        ssh.args(["-S", shared, "-s", &alias(&session), "none"]);
        assert!(!ssh.output().await.unwrap().status.success());
    }
    // Everything before this connection has come when its event has.
    let mut own = computer.openssh("ssh");
    own.args(["-S", "none", &alias(&session), "true"]);
    assert!(own.output().await.unwrap().status.success());
    world.events("ssh.connected", 2).await;
    world.events("ssh.refused", 10).await;
    world.studio.time.advance(Duration::from_secs(61));
    let events = world.events("ssh.refused", 11).await;
    assert_eq!(events.last().unwrap().detail["suppressed"], 50);

    let sql = format!(
        "UPDATE users SET disabled_at = 1 WHERE id = '{}'",
        world.ana.id
    );
    let since = Instant::now();
    world
        .studio
        .store
        .seed(Box::leak(sql.into()))
        .await
        .unwrap();
    let status = within("the disabled user", held.wait()).await.unwrap();
    assert_eq!(status.code(), Some(255));
    assert!(since.elapsed() < Duration::from_secs(5));
}

/// The events of refusals have a cap for each address.
#[tokio::test(flavor = "multi_thread")]
async fn many_refusals_are_few_events() {
    let world = World::new(|_| {}).await;
    let id = SessionId::new();
    for _ in 0..14 {
        assert_eq!(world.ask("nothing", id).await.status, 401);
    }
    assert_eq!(world.events("ssh.refused", 10).await.len(), 10);
    world.studio.time.advance(Duration::from_secs(61));
    let events = world.events("ssh.refused", 11).await;
    let last = events.last().unwrap();
    assert_eq!(last.detail["suppressed"], 4);
    assert_eq!(last.actor.id, None);
    assert!(last.detail.len() == 1, "{last:?}");
}

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

/// AT-SSHX-01-7: an answer without a host key ends the command, and nothing
/// is opened.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_without_a_host_key_opens_nothing() {
    let world = World::new(|_| {}).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    let (stop, mut stopped) = oneshot::channel::<()>();
    let answers = tokio::spawn(async move {
        let mut keys = [
            json!(null),
            json!("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ"),
            json!("ssh-ed25519 AAAA"),
            json!(KEY),
        ]
        .into_iter();
        loop {
            let mut io = tokio::select! {
                io = listener.accept() => io.unwrap().0,
                _ = &mut stopped => return,
            };
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(io.read_u8().await.unwrap());
            }
            seen.lock().unwrap().push(String::from_utf8(head).unwrap());
            let mut body = json!({
                "generation": 1, "handle": "abcdefghijklmnop", "ssh_user": ACCOUNT,
                "stream_token": "A".repeat(43), "expires_at": "2030-01-01T00:00:00.000Z",
            });
            if let Some(key) = keys.next().filter(|k| !k.is_null()) {
                body["host_public_key"] = key;
            }
            let body = body.to_string();
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            io.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    let own = world.computer.home.join(".config/openseat-studio");
    let profile = format!("[profiles.default]\nserver = \"{address}\"\n");
    std::fs::write(own.join("config.toml"), profile).unwrap();
    world.computer.hold(&address, &world.token);
    for _ in 0..3 {
        world
            .computer
            .refused(SessionId::new(), "ssh.host_key_mismatch")
            .await;
    }
    // A file that cannot be written is the same, and nobody waits for it long.
    let lock = std::fs::File::create(own.join("known_hosts.lock")).unwrap();
    lock.lock().unwrap();
    world
        .computer
        .refused(SessionId::new(), "ssh.host_key_mismatch")
        .await;
    drop(lock);
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 4, "{asked:?}");
    assert!(
        asked.iter().all(|head| head.starts_with("POST ")),
        "{asked:?}"
    );
    assert!(!world.computer.known_hosts().exists());
    let _ = stop.send(());
    answers.await.unwrap();
}

/// AT-SSHX-01-18: a server that lies writes nothing on the computer of the
/// person, gets no token to another host and prints nothing that a terminal
/// obeys.
#[tokio::test(flavor = "multi_thread")]
async fn at_sshx_01_18_a_hostile_server_does_nothing_to_the_client() {
    let world = World::new(|_| {}).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let elsewhere = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let target = format!("http://{}/api", elsewhere.local_addr().unwrap());
    let good = |member: &str, value: &str| {
        let mut body = json!({
            "generation": 1, "handle": "abcdefghijklmnop", "ssh_user": ACCOUNT,
            "host_public_key": KEY,
            "stream_token": "A".repeat(43), "expires_at": "2030-01-01T00:00:00.000Z",
        });
        body[member] = value.into();
        ("200 OK", body.to_string())
    };
    let evil = "* ssh-ed25519 AAAA";
    let word = "\u{1b}]0;owned\u{7}\u{1b}[2J\u{9b}31m\r\u{202e}well";
    let refusal = json!({
        "code": format!("session.not_running{word}"), "detail": word, "request_id": word,
    });
    let bodies = [
        good("handle", &format!("abcdefghijklmnop\n{evil}")),
        good("handle", &format!("abcdefghijklmnop {evil}\n")),
        good("host_public_key", &format!("{KEY}\n{evil}")),
        good("host_public_key", &format!("{KEY} {word}\n{evil}")),
        good("stream_token", &format!("A\r\nX-More: {word}")),
        ("307 Go", String::new()),
        ("409 Conflict", refusal.to_string()),
        ("500 No", word.to_owned()),
    ];
    let own = world.computer.home.join(".config/openseat-studio");
    let profile = format!("[profiles.default]\nserver = \"{address}\"\n");
    std::fs::write(own.join("config.toml"), profile).unwrap();
    world.computer.hold(&address, &world.token);
    for (status, body) in bodies {
        let answer = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nLocation: {target}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let one = async {
            let (mut io, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(io.read_u8().await.unwrap());
            }
            io.write_all(answer.as_bytes()).await.unwrap();
            // Until the command has ended, also where it asks for more.
            let mut more = Vec::new();
            let _ = io.read_to_end(&mut more).await;
        };
        let ((code, said), ()) = tokio::join!(world.computer.studio(SessionId::new()), one);
        assert_ne!(code, 0, "{body}");
        let obeyed = |c: char| (c.is_control() && c != '\n') || c == '\u{202e}';
        assert!(!said.is_empty() && !said.contains(obeyed), "{said:?}");
        let pins = std::fs::read_to_string(world.computer.known_hosts()).unwrap_or_default();
        assert!(!pins.contains('*'), "{pins:?}");
        // The key of the answer with a wrong token is a good one.
        let pinned = body.contains("X-More");
        assert_eq!(pins.lines().count(), usize::from(pinned), "{pins:?}");
        let _ = std::fs::remove_file(world.computer.known_hosts());
    }
    let asked = tokio::time::timeout(Duration::from_millis(200), elsewhere.accept()).await;
    assert!(asked.is_err(), "the target of the redirect was asked");
}

/// AT-SSHX-02-7: the pages, the packages, the definitions and the help name no
/// desktop editor. What the check says of it is tested with the check.
#[test]
fn no_text_names_a_desktop_editor() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut shipped = std::fs::read_to_string(root.join("README.md")).unwrap();
    for part in [
        "packaging",
        "crates/openseat-studio-server/src/web",
        "crates/openseat-studio-types/definitions",
    ] {
        let found = everything(&root.join(part));
        assert!(!found.is_empty(), "{part}");
        shipped += &found;
    }
    for arguments in [&["--help"][..], &["ssh", "--help"], &["session", "--help"]] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_openseat-studio"))
            .args(arguments)
            .output()
            .unwrap();
        assert!(output.status.success());
        shipped += &String::from_utf8(output.stdout).unwrap();
    }
    let shipped = shipped.to_lowercase();
    assert!(shipped.contains("sftp") && shipped.contains("carry the bytes"));
    for name in [
        "remote-ssh",
        "remote ssh",
        "jetbrains",
        "intellij",
        "pycharm",
        "vscodium",
        "visual studio code",
        "vs code desktop",
        "desktop editor",
        " zed ",
        "winscp",
    ] {
        assert!(!shipped.contains(name), "{name}");
    }
}
