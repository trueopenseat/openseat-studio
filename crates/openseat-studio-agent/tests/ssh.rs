//! The SSH server of the agent, with the programs of OpenSSH. A port of the
//! test stands where the command line and the server are in a session: each
//! connection to it becomes a stream of the kind `ssh`.

mod common;

use common::*;
use openseat_studio_agent::channel::{Mux, open_stream};
use openseat_studio_types::agent::{
    AgentFrame, SshEvent, SshHappened, SshRules, StreamOpen, StreamTarget, Welcome,
};
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::id::RequestId;
use openseat_studio_types::time::{Clock, SystemClock, Timestamp};
use openseat_studio_types::units::Duration as Span;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};

const USER: &str = "ana-posix";

fn rules() -> SshRules {
    SshRules {
        user: USER.into(),
        agent_forwarding: false,
        allow_direct_tcpip: true,
        max_channels: 32,
        auth_timeout: Span::secs(30),
        idle_timeout: None,
    }
}

/// A session whose SSH server can be reached at a port, and a directory of
/// the client.
struct Ssh {
    host: Host,
    agent: Running,
    channel: Channel,
    port: u16,
    client: PathBuf,
}

/// Copies between a port and streams of the kind `ssh`.
async fn front(mux: Mux) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut io, _)) = listener.accept().await {
            let mux = mux.clone();
            tokio::spawn(async move {
                let open = StreamOpen {
                    target: StreamTarget::Ssh {},
                    request_id: RequestId::new(),
                };
                if let Ok(stream) = open_stream(&mux, &open).await {
                    let (mut from, mut to) = io.split();
                    let (mut back, mut forth) = tokio::io::split(stream);
                    // As the server does, the end of one side ends both.
                    tokio::select! {
                        _ = tokio::io::copy(&mut from, &mut forth) => {}
                        _ = tokio::io::copy(&mut back, &mut to) => {}
                    }
                }
            });
        }
    });
    port
}

impl Ssh {
    async fn start(change: impl FnOnce(&mut SshRules)) -> Self {
        Self::welcomed(change, |_| {}).await
    }

    async fn welcomed(change: impl FnOnce(&mut SshRules), more: impl FnOnce(&mut Welcome)) -> Self {
        let host = Host::new();
        let server = host.listen();
        let agent = host.start();
        let mut rules = rules();
        change(&mut rules);
        let mut welcome = welcome(true);
        welcome.ssh = Some(rules);
        more(&mut welcome);
        let mut channel = server.accept().await.welcome(&welcome).await;
        let key = host_key(&mut channel).await;
        let port = front(channel.mux.clone()).await;
        let client = host.home.with_file_name("client");
        std::fs::create_dir(&client).unwrap();
        // The lines of the generated block, but for the way to the session.
        let config = format!(
            "Host s\n HostName 127.0.0.1\n Port {port}\n HostKeyAlias s.openseat-studio-ssh\n \
             User {USER}\n StrictHostKeyChecking yes\n UserKnownHostsFile {dir}/known_hosts\n \
             PubkeyAuthentication no\n ForwardAgent no\n\
             Host *\n SendEnv LANG LC_*\n ControlPath {dir}/c\n BatchMode yes\n LogLevel INFO\n",
            dir = client.display()
        );
        std::fs::write(client.join("config"), config).unwrap();
        let line = format!("s.openseat-studio-ssh {key}\n");
        std::fs::write(client.join("known_hosts"), line).unwrap();
        Self {
            host,
            agent,
            channel,
            port,
            client,
        }
    }

    fn program(&self, name: &str) -> Command {
        let mut command = Command::new(name);
        command
            .arg("-F")
            .arg(self.client.join("config"))
            .env("LC_TELEPHONE", "C.UTF-8")
            .current_dir(&self.client)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    /// `ssh` with options before the host and a command after it.
    async fn ssh(&self, options: &[&str], command: &str) -> Output {
        let mut ssh = self.program("ssh");
        ssh.args(options).arg("s").arg(command);
        within(command, ssh.output()).await.unwrap()
    }

    /// The standard output of a command that ends well.
    async fn run(&self, command: &str) -> String {
        let output = self.ssh(&[], command).await;
        assert!(output.status.success(), "{command}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Opens a connection that later commands share.
    async fn share(&self) -> Child {
        let mut ssh = self.program("ssh");
        let shared = ssh.args(["-M", "-N", "s"]).spawn().unwrap();
        let path = self.client.join("c");
        until("the shared connection", || path.exists()).await;
        shared
    }

    async fn event(&mut self, event: SshHappened) -> SshEvent {
        let what = format!("the event {event:?}");
        self.channel
            .frame(&what, |f| match f {
                AgentFrame::SshEvent(e) if e.event == event => Some(e.clone()),
                _ => None,
            })
            .await
    }

    /// Every time of input that the agent tells, to the first one after this.
    async fn inputs(&mut self, after: Timestamp) -> Vec<Timestamp> {
        let mut told = Vec::new();
        while told.last().is_none_or(|t| *t < after) {
            let next = self.channel.frame("input over SSH", |f| match f {
                AgentFrame::Activity(a) => {
                    assert_eq!(a.terminal_input_at, None);
                    a.ssh_input_at
                }
                _ => None,
            });
            told.push(next.await);
        }
        told
    }

    /// Nothing between the two times was input. Something has to be after.
    async fn was_quiet(&mut self, from: Timestamp, to: Timestamp) {
        assert!(to.millis() - from.millis() > 300, "too short to be seen");
        self.run("true").await;
        let told = self.inputs(to).await;
        assert!(told.iter().all(|t| *t <= from || *t >= to), "{told:?}");
    }

    /// The next refusal, which a client was given for this.
    async fn refusal(&mut self) -> (ErrorCode, Option<String>) {
        let event = self.event(SshHappened::Refused).await;
        (event.code.unwrap(), event.channel)
    }

    /// What the agent holds, in MiB.
    fn memory(&self) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.agent.pid()));
        let status = status.unwrap();
        let line = status.lines().find_map(|l| l.strip_prefix("VmRSS:"));
        let kib: u64 = line.unwrap().trim_end_matches("kB").trim().parse().unwrap();
        kib / 1024
    }

    async fn raw(&self) -> TcpStream {
        TcpStream::connect(("127.0.0.1", self.port)).await.unwrap()
    }

    /// A program with a server that the person started in the session.
    fn listener(&self, uid: u32) -> (Listener, u16) {
        let port = free_port();
        let script = "import http.server,sys\n\
            class H(http.server.BaseHTTPRequestHandler):\n\
            \x20def do_GET(s):\n\
            \x20 s.send_response(200);s.end_headers();s.wfile.write(b'inside')\n\
            \x20def log_message(s,*a): pass\n\
            http.server.HTTPServer(('127.0.0.1',int(sys.argv[1])),H).serve_forever()";
        let mut command = std::process::Command::new("python3");
        command.args(["-c", script, &port.to_string()]);
        if is_root() {
            command.uid(uid).gid(uid);
        }
        (Listener(command.spawn().unwrap()), port)
    }
}

/// Ends with the test, also with one that fails.
struct Listener(std::process::Child);

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn host_key(channel: &mut Channel) -> String {
    channel
        .frame("the host key", |f| match f {
            AgentFrame::SshHostKey(k) => Some(k.public_key.clone()),
            _ => None,
        })
        .await
}

async fn answers(port: u16) -> String {
    let ask = async {
        let mut io = TcpStream::connect(("127.0.0.1", port)).await?;
        io.write_all(b"GET / HTTP/1.0\r\n\r\n").await?;
        let mut answer = String::new();
        io.read_to_string(&mut answer).await?;
        std::io::Result::Ok(answer)
    };
    ask.await.unwrap_or_default()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// `ssh` on a terminal of the test, with what it has shown.
struct Typed {
    pty: pty_process::Pty,
    ssh: Child,
    seen: Vec<u8>,
}

impl Typed {
    fn start(ssh: &Ssh, more: &[&str]) -> Self {
        let (pty, pts) = pty_process::open().unwrap();
        pty.resize(pty_process::Size::new(30, 100)).unwrap();
        let child = pty_process::Command::new("ssh")
            .arg("-F")
            .arg(ssh.client.join("config"))
            .args(more)
            .env("TERM", "xterm-256color")
            .kill_on_drop(true)
            .spawn(pts)
            .unwrap();
        Self {
            pty,
            ssh: child,
            seen: Vec::new(),
        }
    }

    async fn type_in(&mut self, line: &str) {
        self.pty.write_all(line.as_bytes()).await.unwrap();
    }

    /// Reads until the text has come, and forgets everything before its end.
    async fn sees(&mut self, wanted: &str) -> String {
        let read = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let at = self
                    .seen
                    .windows(wanted.len())
                    .position(|w| w == wanted.as_bytes());
                if let Some(at) = at {
                    let rest = self.seen.split_off(at + wanted.len());
                    return text(&std::mem::replace(&mut self.seen, rest));
                }
                if self.pty.read_buf(&mut self.seen).await.is_err() {
                    return format!("ended: {}", text(&self.seen));
                }
            }
        });
        let seen = read.await;
        let seen = seen.unwrap_or_else(|_| panic!("no {wanted:?} in {:?}", text(&self.seen)));
        assert!(seen.ends_with(wanted), "no {wanted:?}: {seen:?}");
        seen
    }
}

/// AT-SSHX-01-9 and AT-SSHX-02-1, the part of the agent: the login shell on a
/// terminal, its size and its variables. What is typed counts as activity over
/// SSH, and not as input of the terminal of the product.
#[tokio::test]
async fn a_shell_runs_on_a_terminal_and_is_resized() {
    let mut ssh = Ssh::start(|_| {}).await;
    let mut shell = Typed::start(&ssh, &["s"]);
    let event = ssh.event(SshHappened::Authenticated).await;
    assert_eq!(event.ssh_user.as_deref(), Some(USER));
    assert_eq!((event.code, event.channel), (None, None));
    let input = |f: &AgentFrame| match f {
        AgentFrame::Activity(a) => {
            assert_eq!(a.terminal_input_at, None);
            Some(a.ssh_input_at)
        }
        _ => None,
    };
    shell.type_in("stty size; echo $0 $TERM; pwd\n").await;
    shell.sees("30 100").await;
    let seen = shell.sees(&ssh.host.home.display().to_string()).await;
    assert!(seen.contains("-bash xterm-256color"), "{seen}");
    let typed = |f: &AgentFrame| input(f).flatten();
    ssh.channel.frame("typing as activity", typed).await;
    shell.pty.resize(pty_process::Size::new(40, 120)).unwrap();
    shell.type_in("sleep 0.5; stty size\n").await;
    shell.sees("40 120").await;
    shell
        .type_in("echo \"<$SSH_TTY|$SSH_CLIENT|$SSH_CONNECTION>\"; tty\n")
        .await;
    let seen = shell.sees("35>").await;
    let seen = if seen.contains("UNKNOWN 65535 UNKNOWN 65535>") {
        seen
    } else {
        // The first match was the echo of what was typed.
        shell.sees("65535>").await
    };
    assert!(
        seen.contains("|UNKNOWN 65535 65535|UNKNOWN 65535 UNKNOWN 65535>"),
        "{seen}"
    );
    let tty = seen.rsplit_once('<').unwrap().1;
    let tty = tty.split('|').next().unwrap();
    assert!(tty.starts_with("/dev/pts/"), "{tty}");
    shell.sees(tty).await;
    // Ctrl-C reaches the program in front.
    shell.type_in("sleep 100\n").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    shell.type_in("\x03").await;
    shell.type_in("echo st$((1+1))ll here\n").await;
    shell.sees("st2ll here").await;
    shell.type_in("exit 5\n").await;
    let status = within("the end", shell.ssh.wait()).await.unwrap();
    assert_eq!(status.code(), Some(5));
    ssh.event(SshHappened::Closed).await;
}

/// AT-SSHX-01-9 and AT-SSHX-02-1, the part of the agent: a command.
#[tokio::test]
async fn a_command_has_clean_output_and_its_status() {
    let ssh = Ssh::start(|_| {}).await;
    let output = ssh.ssh(&[], "echo out; echo err >&2; exit 7").await;
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(output.stdout, b"out\n");
    assert_eq!(output.stderr, b"err\n");
    // Nobody else waits for the children of the agent, so it must not lose one.
    for status in [0, 1, 255] {
        let output = ssh.ssh(&[], &format!("exit {status}")).await;
        assert_eq!(output.status.code(), Some(status));
    }
    assert!(!ssh.ssh(&[], "kill -TERM $$").await.status.success());

    let seen = ssh
        .run("echo \"$SSH_CLIENT|$SSH_CONNECTION|${SSH_TTY-none}|${SSH_AUTH_SOCK-none}|${LC_TELEPHONE-none}\"; pwd; id -u")
        .await;
    let home = ssh.host.home.display();
    let uid = std::fs::metadata(&ssh.host.home).unwrap().uid();
    assert_eq!(
        seen,
        format!("UNKNOWN 65535 65535|UNKNOWN 65535 UNKNOWN 65535|none|none|none\n{home}\n{uid}\n")
    );
    // No variable of the agent itself, such as the place of its secrets.
    assert!(!ssh.run("env").await.contains("BOOTSTRAP"));
    // `.bashrc` is read, as over the server of OpenSSH.
    let file = ssh.host.home.join(".bashrc");
    std::fs::write(&file, "FROM_BASHRC=yes\n").unwrap();
    ssh.host.give(&file, 0o644);
    assert_eq!(ssh.run("echo $FROM_BASHRC").await, "yes\n");
}

/// AT-SSHX-01-9 and AT-SSHX-02-2, the part of the agent: files both ways.
#[tokio::test]
async fn files_are_copied_with_scp_and_sftp() {
    let ssh = Ssh::start(|_| {}).await;
    let mut bytes = Vec::new();
    for part in 0u32..500_000 {
        bytes.extend_from_slice(&part.wrapping_mul(2_654_435_761).to_le_bytes());
    }
    let local = ssh.client.join("file");
    std::fs::write(&local, &bytes).unwrap();
    let copy = async |program: &str, from: &str, to: &str| {
        let mut command = ssh.program(program);
        command.args(["-r", "-p", from, to]);
        let output = within(program, command.output()).await.unwrap();
        assert!(output.status.success(), "{program}: {output:?}");
    };
    copy("scp", "file", "s:up").await;
    copy("scp", "s:up", "back").await;
    copy("sftp", "s:up", "again").await;
    assert_eq!(std::fs::read(ssh.client.join("back")).unwrap(), bytes);
    assert_eq!(std::fs::read(ssh.client.join("again")).unwrap(), bytes);
    let up = std::fs::metadata(ssh.host.home.join("up")).unwrap();
    let home = std::fs::metadata(&ssh.host.home).unwrap();
    assert_eq!(up.uid(), home.uid());
    assert_eq!(up.mtime(), std::fs::metadata(&local).unwrap().mtime());

    let batch = format!(
        "mkdir d\nput file d/a\nchmod 600 d/a\nrename d/a d/b\nsymlink b d/l\nls -l d\n\
         -rm d/none\n-get /proc/self/environ x\n-get /proc/self/mem x\nrm d/l\nget d/b {}\npwd\n",
        ssh.client.join("third").display()
    );
    std::fs::write(ssh.client.join("batch"), batch).unwrap();
    let mut sftp = ssh.program("sftp");
    let output = sftp.args(["-b", "batch", "s"]).output();
    let output = within("sftp", output).await.unwrap();
    assert!(output.status.success(), "{output:?}");
    let (said, errors) = (text(&output.stdout), text(&output.stderr));
    assert!(
        said.contains(&ssh.host.home.display().to_string()),
        "{said}"
    );
    assert!(said.contains("-rw-------"), "{said}");
    assert_eq!(std::fs::read(ssh.client.join("third")).unwrap(), bytes);
    // The server runs in the process of the agent, and shows nothing of it.
    assert_eq!(errors.matches("Permission denied").count(), 2, "{errors}");
    assert!(!ssh.client.join("x").metadata().is_ok_and(|m| m.len() > 0));
}

/// AT-SSHX-01-3: the name is compared as it stands, and the agent says it.
#[tokio::test]
async fn another_user_name_is_refused() {
    let mut ssh = Ssh::start(|_| {}).await;
    let long = "x".repeat(200);
    for name in ["root", "Ana-posix", "ana-posix2", &long] {
        // As a person has it, who could be asked for a password.
        let user = format!("User={name}");
        let options = ["-v", "-o", "BatchMode=no", "-o", &user];
        let output = ssh.ssh(&options, "echo in").await;
        let said = text(&output.stderr);
        assert!(!said.contains("Next authentication method"), "{said}");
        assert_eq!(output.status.code(), Some(255), "{name}");
        assert_eq!(output.stdout, b"");
        let event = ssh.event(SshHappened::Refused).await;
        assert_eq!(event.code, Some(ErrorCode::SshIdentityMismatch));
        let told = event.ssh_user.unwrap();
        assert_eq!(told, name.chars().take(64).collect::<String>());
        assert_eq!(event.channel, None);
    }
}

/// AT-SSHX-01-6: a key that the person put into the home admits nobody, and
/// no other method is offered.
#[tokio::test]
async fn no_key_and_no_password_is_taken() {
    let ssh = Ssh::start(|_| {}).await;
    let key = ssh.client.join("key");
    let mut make = std::process::Command::new("ssh-keygen");
    make.args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&key);
    assert!(make.status().unwrap().success());
    let dir = ssh.host.home.join(".ssh");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("authorized_keys");
    std::fs::copy(key.with_extension("pub"), &file).unwrap();
    ssh.host.give(&dir, 0o700);
    ssh.host.give(&file, 0o600);
    let identity = format!("IdentityFile={}", key.display());
    for user in ["User=somebody", "User=ana"] {
        let options = [
            "-v",
            "-o",
            user,
            "-o",
            "PubkeyAuthentication=yes",
            "-o",
            &identity,
        ];
        let output = ssh.ssh(&options, "echo in").await;
        assert_eq!(output.status.code(), Some(255));
        let said = text(&output.stderr);
        for method in ["password", "publickey", "keyboard-interactive", "gssapi"] {
            let offered = said
                .lines()
                .any(|l| l.contains("Authentications that can continue") && l.contains(method));
            assert!(!offered, "{said}");
        }
    }
    // With the right name no key is shown, also where the client would.
    let output = ssh
        .ssh(
            &["-v", "-o", "PubkeyAuthentication=yes", "-o", &identity],
            "true",
        )
        .await;
    assert!(output.status.success());
    let said = text(&output.stderr);
    assert!(!said.contains("Offering public key"), "{said}");
    assert!(said.contains("using \"none\""), "{said}");
}

/// AT-SSHX-01-7, the part of the agent: the key is checked, a new generation
/// has a new one, and the private half is nowhere.
#[tokio::test]
async fn the_host_key_is_checked_and_new_with_each_generation() {
    let mut ssh = Ssh::start(|_| {}).await;
    let other = Ssh::start(|_| {}).await;
    let known = |s: &Ssh| std::fs::read_to_string(s.client.join("known_hosts")).unwrap();
    assert!(known(&ssh).contains(" ssh-ed25519 AAAA"));
    assert_ne!(known(&ssh), known(&other));
    std::fs::write(ssh.client.join("known_hosts"), known(&other)).unwrap();
    let output = ssh.ssh(&[], "echo in").await;
    assert_eq!(output.status.code(), Some(255));
    let said = text(&output.stderr);
    assert!(said.contains("HOST IDENTIFICATION HAS CHANGED"), "{said}");
    // Before the sign-in.
    let event = ssh
        .channel
        .frame("an event", |f| match f {
            AgentFrame::SshEvent(e) => Some(e.event),
            _ => None,
        })
        .await;
    assert_eq!(event, SshHappened::Closed);
    assert!(!ssh.agent.log().contains("PRIVATE KEY"));
    for dir in [&ssh.host.home, &ssh.host.dir] {
        let grep = std::process::Command::new("grep")
            .args(["-rl", "PRIVATE KEY"])
            .arg(dir)
            .output()
            .unwrap();
        assert_eq!(text(&grep.stdout), "");
    }
}

/// AT-SSHX-01-10: whatever the table does not name is refused, by a kind
/// that the server hears but for a variable, and the connection goes on.
#[tokio::test]
async fn forbidden_channels_are_refused_by_name() {
    let mut ssh = Ssh::start(|_| {}).await;
    let _shared = ssh.share().await;
    ssh.event(SshHappened::Authenticated).await;
    let free = free_port();
    let sock = ssh.client.join("s.sock").display().to_string();
    let remote = format!("{free}:127.0.0.1:1");
    let cases: [(&[&str], &str); 3] = [
        (&["-O", "forward", "-R", &remote, "s"], "tcpip-forward"),
        (
            &["-O", "forward", "-R", "/tmp/never.sock:127.0.0.1:1", "s"],
            "streamlocal-forward",
        ),
        (&["-s", "s", "netconf"], "subsystem"),
    ];
    for (arguments, kind) in cases {
        let begun = Instant::now();
        let output = ssh.program("ssh").args(arguments).output();
        let output = within(kind, output).await.unwrap();
        assert!(!output.status.success(), "{kind}: {output:?}");
        assert!(begun.elapsed() < Duration::from_secs(5));
        let said = text(&output.stderr);
        assert!(!said.contains("ssh.channel_refused"), "{said}");
        let refusal = ssh.refusal().await;
        assert_eq!(
            refusal,
            (ErrorCode::SshChannelRefused, Some(kind.to_owned()))
        );
    }
    // From a socket of the client to one of the session.
    let forward = format!("{sock}:/run/dbus/system_bus_socket");
    let output = ssh
        .program("ssh")
        .args(["-O", "forward", "-L", &forward, "s"])
        .output()
        .await
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let mut io = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let _ = within("the refusal", io.read(&mut [0])).await;
    let refusal = ssh.refusal().await;
    assert_eq!(refusal.1.as_deref(), Some("direct-streamlocal"));

    assert!(TcpStream::connect(("127.0.0.1", free)).await.is_err());
    // The variables that every client of Ubuntu sends are no event, so the
    // next one is that of the display.
    assert_eq!(ssh.run("echo \"${LC_TELEPHONE-none}\"").await, "none\n");
    let output = ssh
        .ssh(
            &["-o", "SetEnv=LD_PRELOAD=/x.so"],
            "echo ${LD_PRELOAD-none}",
        )
        .await;
    assert_eq!(output.stdout, b"none\n");
    let mut display = ssh.program("ssh");
    display
        .env("DISPLAY", "127.0.0.1:77")
        .args(["-S", "none", "-Y", "s", "echo ${DISPLAY-none}"]);
    let output = within("X11", display.output()).await.unwrap();
    assert_eq!(output.stdout, b"none\n", "{output:?}");
    if which("xauth") {
        let refusal = ssh.refusal().await;
        assert_eq!(refusal.1.as_deref(), Some("x11-req"));
    }
    // A tunnel device is refused by the library, with no event.
    let output = ssh.ssh(&["-w", "any"], "echo on").await;
    assert_ne!(output.stdout, b"", "{output:?}");
    // The connection has carried it all.
    assert_eq!(ssh.run("echo well").await, "well\n");
    assert!(ssh.agent.log().contains("channel=\"env\""));
}

fn which(program: &str) -> bool {
    test_path()
        .split(':')
        .any(|dir| Path::new(dir).join(program).exists())
}

/// AT-SSHX-01-9: a client that has no terminal of its own can ask for one.
#[tokio::test]
async fn a_terminal_needs_no_name() {
    let ssh = Ssh::start(|_| {}).await;
    let mut client = ssh.program("ssh");
    client
        .env_remove("TERM")
        .args(["-tt", "s", "tty; echo $TERM"]);
    let output = within("the terminal", client.output()).await.unwrap();
    let said = text(&output.stdout);
    assert!(
        said.starts_with("/dev/pts/") && said.ends_with("\r\ndumb\r\n"),
        "{said:?}"
    );
}

/// AT-SSHX-01-9, AT-SSHX-01-11 and AT-SSHX-02-3: a port of the session is
/// reached under every name of the loopback address, and nothing else.
#[tokio::test]
async fn a_port_is_forwarded_to_the_session_only() {
    let mut ssh = Ssh::start(|_| {}).await;
    // It is no process of the session: here the account alone counts (DL-378).
    let (_inside, port) = ssh.listener(PERSON);
    until("the listener", || {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    })
    .await;
    let forward = async |ssh: &Ssh, host: &str, port: u16| {
        let to = format!("{host}:{port}");
        let mut command = ssh.program("ssh");
        let mut child = command
            .args(["-S", "none", "-W", &to, "s"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let _ = stdin.write_all(b"GET / HTTP/1.0\r\n\r\n").await;
        drop(stdin);
        let output = within(&to, child.wait_with_output()).await.unwrap();
        (text(&output.stdout), text(&output.stderr))
    };
    for name in ["localhost", "127.0.0.1", "127.9.9.9", "0.0.0.0"] {
        // The listener is on 127.0.0.1 alone, so this address has none.
        let (answer, errors) = forward(&ssh, name, port).await;
        assert_eq!(answer.contains("inside"), name != "127.9.9.9", "{errors}");
    }
    ssh.refusal().await;
    // With `-L`, and the connection stays after a refusal.
    let _shared = ssh.share().await;
    let (mine, theirs) = (free_port(), free_port());
    for spec in [
        format!("{mine}:localhost:{port}"),
        format!("{theirs}:192.0.2.1:80"),
    ] {
        let mut command = ssh.program("ssh");
        let output = command.args(["-O", "forward", "-L", &spec, "s"]).output();
        assert!(output.await.unwrap().status.success());
    }
    assert!(answers(mine).await.contains("inside"));
    assert_eq!(answers(theirs).await, "");
    let refused = (ErrorCode::SshChannelRefused, Some("direct-tcpip".into()));
    assert_eq!(ssh.refusal().await, refused);
    assert_eq!(ssh.run("echo well").await, "well\n");

    for (host, port) in [
        ("169.254.169.254", 80),
        ("10.0.0.1", 443),
        ("127.0.0.1", free_port()),
        ("[::ffff:10.0.0.1]", 80),
    ] {
        let begun = Instant::now();
        let (answer, errors) = forward(&ssh, host, port).await;
        assert_eq!(answer, "");
        assert!(errors.contains("administratively prohibited"), "{errors}");
        assert!(begun.elapsed() < Duration::from_secs(5));
        assert_eq!(ssh.refusal().await, refused);
    }
    if is_root() {
        // A listener of another account on the same loopback address.
        let (_other, port) = ssh.listener(OTHER);
        until("the listener", || {
            std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
        })
        .await;
        for host in ["localhost", "127.0.0.1", "0.0.0.0"] {
            assert_eq!(forward(&ssh, host, port).await.0, "");
            assert_eq!(ssh.refusal().await, refused);
        }
    }

    // The switch refuses it whatever listens.
    let mut off = Ssh::start(|r| r.allow_direct_tcpip = false).await;
    assert_eq!(forward(&off, "127.0.0.1", port).await.0, "");
    assert_eq!(off.refusal().await, refused);
}

/// AT-SSHX-01-11: a key agent is forwarded only where the operator allows it
/// and the client asks for it.
#[tokio::test]
async fn a_key_agent_is_forwarded_only_when_both_want_it() {
    let start_agent = |dir: &Path| {
        let sock = dir.join("agent.sock");
        let mut command = std::process::Command::new("ssh-agent");
        let agent = command.arg("-D").arg("-a").arg(&sock).stdout(Stdio::null());
        (Listener(agent.spawn().unwrap()), sock)
    };
    let ask = "echo \"${SSH_AUTH_SOCK-none}\"; ssh-add -l";
    let run = async |ssh: &Ssh, sock: &Path, more: &[&str]| {
        let mut command = ssh.program("ssh");
        command
            .env("SSH_AUTH_SOCK", sock)
            .args(more)
            .args(["s", ask]);
        within("ssh -A", command.output()).await.unwrap()
    };
    let mut off = Ssh::start(|_| {}).await;
    let (_agent, sock) = start_agent(&off.client);
    until("the key agent", || sock.exists()).await;
    let output = run(&off, &sock, &["-A"]).await;
    assert!(text(&output.stdout).starts_with("none\n"), "{output:?}");
    let refusal = off.refusal().await;
    let refused = (ErrorCode::SshChannelRefused, Some("auth-agent-req".into()));
    assert_eq!(refusal, refused);

    let on = Ssh::start(|r| r.agent_forwarding = true).await;
    let output = run(&on, &sock, &[]).await;
    assert!(text(&output.stdout).starts_with("none\n"), "{output:?}");
    let output = run(&on, &sock, &["-A"]).await;
    let said = text(&output.stdout);
    let dir = std::fs::canonicalize(&on.host.dir).unwrap();
    assert!(said.starts_with(dir.to_str().unwrap()), "{output:?}");
    assert!(said.contains("The agent has no identities."), "{output:?}");
    // What the key agent answers is no input of the person (DL-384).
    let mut on = on;
    let mut command = on.program("ssh");
    let ask = "echo on; sleep 0.5; ssh-add -l; ssh-add -l; echo; sleep 0.5; echo off";
    command
        .env("SSH_AUTH_SOCK", &sock)
        .args(["-A", "s", ask])
        .stdout(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let mut out = child.stdout.take().unwrap();
    within("on", out.read_exact(&mut [0; 3])).await.unwrap();
    let from = SystemClock.now();
    let mut said = String::new();
    within("off", out.read_to_string(&mut said)).await.unwrap();
    assert_eq!(said.matches("no identities").count(), 2, "{said}");
    on.was_quiet(from, SystemClock.now()).await;
    // Nothing of it stays.
    until("the end of the socket", || {
        std::fs::read_dir(&dir)
            .unwrap()
            .all(|e| !e.unwrap().file_name().to_string_lossy().starts_with("ssh-"))
    })
    .await;
}

/// AT-SSHX-01-15, the part of the agent: a shell, a command, a copy each way
/// and a forwarded port are input. A connection, its keep-alives, a program
/// that prints and a terminal of another size are none.
#[tokio::test]
async fn work_is_input_and_an_open_connection_is_none() {
    let mut ssh = Ssh::start(|_| {}).await;
    let mut held = ssh.program("ssh");
    held.args(["-M", "-N", "-o", "ServerAliveInterval=1", "s"]);
    let _held = held.spawn().unwrap();
    let path = ssh.client.join("c");
    until("the shared connection", || path.exists()).await;
    for _ in 0..12 {
        let input = ssh.channel.frame("activity", |f| match f {
            AgentFrame::Activity(a) => Some(a.ssh_input_at),
            _ => None,
        });
        assert_eq!(input.await, None, "an open connection is no input");
    }

    // The command counts, although it reads nothing.
    let since = SystemClock.now();
    ssh.run("true").await;
    ssh.inputs(since).await;
    std::fs::write(ssh.client.join("there"), "text").unwrap();
    for (from, to) in [("there", "s:there"), ("s:there", "back")] {
        let since = SystemClock.now();
        let mut scp = ssh.program("scp");
        let output = within("scp", scp.args([from, to]).output()).await.unwrap();
        assert!(output.status.success(), "{output:?}");
        ssh.inputs(since).await;
    }
    let (_inside, port) = ssh.listener(PERSON);
    until("the listener", || {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    })
    .await;
    let mine = free_port();
    let mut forward = ssh.program("ssh");
    let spec = format!("{mine}:localhost:{port}");
    forward.args(["-O", "forward", "-L", &spec, "s"]);
    assert!(forward.output().await.unwrap().status.success());
    let since = SystemClock.now();
    assert!(answers(mine).await.contains("inside"));
    ssh.inputs(since).await;

    // A shell in which nobody types, and a program that prints.
    let mut shell = Typed::start(&ssh, &["s"]);
    shell.type_in("echo st$((1+1))ll here\n").await;
    shell.sees("st2ll here").await;
    let mut prints = ssh.program("ssh");
    prints.args(["s", "for i in $(seq 100); do echo $i; sleep 0.1; done"]);
    let mut prints = prints.spawn().unwrap();
    let mut out = prints.stdout.take().unwrap();
    within("a line", out.read_exact(&mut [0; 2])).await.unwrap();
    let from = SystemClock.now();
    for rows in 0..12 {
        shell
            .pty
            .resize(pty_process::Size::new(30 + rows, 90))
            .unwrap();
        within("more", out.read_exact(&mut [0; 2])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    ssh.was_quiet(from, SystemClock.now()).await;
    let since = SystemClock.now();
    shell.type_in("e").await;
    ssh.inputs(since).await;
}

/// AT-SSHX-01-12: channels are counted, and one that has ended is not.
#[tokio::test]
async fn the_channels_of_a_connection_are_counted() {
    let mut ssh = Ssh::start(|r| r.max_channels = 3).await;
    let _shared = ssh.share().await;
    // They end by the program, which is where the library says nothing.
    for n in 0..60 {
        assert_eq!(ssh.run(&format!("echo {n}")).await, format!("{n}\n"));
    }
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut command = ssh.program("ssh");
        let command = command.args(["s", "echo open; cat"]).stdin(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut line = [0; 5];
        let out = child.stdout.as_mut().unwrap();
        within("a program", out.read_exact(&mut line))
            .await
            .unwrap();
        held.push(child);
    }
    let output = ssh.ssh(&["-o", "ControlMaster=no"], "echo in").await;
    // The client then tries a connection of its own, which may stand.
    let limit = (ErrorCode::SshLimitReached, None);
    assert_eq!(ssh.refusal().await, limit, "{output:?}");
    drop(held.pop().unwrap().stdin.take());
    until("a place", || true).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(ssh.run("echo again").await, "again\n");
}

/// AT-SSHX-01-12: who does not sign in is closed, also who says nothing.
#[tokio::test]
async fn a_client_that_does_not_sign_in_is_closed() {
    let mut ssh = Ssh::start(|r| r.auth_timeout = Span::secs(1)).await;
    let limit = (ErrorCode::SshLimitReached, None);
    for words in [&b""[..], b"SSH-2.0-quiet\r\n", b"not ssh at all"] {
        let begun = Instant::now();
        let mut raw = ssh.raw().await;
        raw.write_all(words).await.unwrap();
        let mut rest = Vec::new();
        let _ = within("the end", raw.read_to_end(&mut rest)).await;
        assert!(begun.elapsed() < Duration::from_secs(5));
        assert_eq!(ssh.refusal().await, limit);
    }
    // One that has signed in stays.
    assert_eq!(ssh.run("sleep 2; echo on").await, "on\n");
}

/// AT-SSHX-01-12: a packet that claims 2 GB ends its connection at once.
#[tokio::test]
async fn an_absurd_packet_ends_the_connection() {
    let ssh = Ssh::start(|_| {}).await;
    let mut raw = ssh.raw().await;
    raw.write_all(b"SSH-2.0-odd\r\n\x7f\xff\xff\xff")
        .await
        .unwrap();
    let mut rest = Vec::new();
    let _ = within("the end", raw.read_to_end(&mut rest)).await;
    assert!(rest.starts_with(b"SSH-2.0-OpenSeat-Studio\r\n"));
    assert_eq!(ssh.run("echo well").await, "well\n");
}

/// Whether there is the client that the programs of OpenSSH cannot stand in
/// for. The job on GitHub installs it.
fn has_paramiko() -> bool {
    let found = std::process::Command::new("python3")
        .args(["-W", "ignore", "-c", "import paramiko"])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !found {
        eprintln!("not run: python3-paramiko is not installed");
    }
    found
}

/// AT-SSHX-01-12: three sign-ins that fail end the connection, also with the
/// right name, for no password is one.
#[tokio::test]
async fn three_failed_sign_ins_end_the_connection() {
    if !has_paramiko() {
        return;
    }
    let mut ssh = Ssh::start(|_| {}).await;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/tries-passwords.py");
    let mut client = Command::new("python3");
    client.arg(script).args([&ssh.port.to_string(), USER]);
    let output = within("the client", client.output()).await.unwrap();
    assert_eq!(text(&output.stdout), "closed\n", "{output:?}");
    let limit = (ErrorCode::SshLimitReached, None);
    assert_eq!(ssh.refusal().await, limit);
}

/// What a client of paramiko could send, in MiB, and what the agent held
/// before it and at the most.
async fn flooded(ssh: &Ssh, script: &str) -> (u32, u64, u64) {
    ssh.run("true").await;
    let before = ssh.memory();
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(script);
    let mut client = Command::new("python3")
        .arg(script)
        .args([&ssh.port.to_string(), USER])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut out = tokio::io::BufReader::new(client.stdout.take().unwrap()).lines();
    let sending = async {
        let mut most = before;
        loop {
            tokio::select! {
                line = out.next_line() => return (line.unwrap(), most.max(ssh.memory())),
                () = tokio::time::sleep(Duration::from_millis(50)) => most = most.max(ssh.memory()),
            }
        }
    };
    // It takes most of a minute with a program that is not optimised.
    let patient = tokio::time::timeout(Duration::from_secs(300), sending);
    let (sent, most) = patient.await.expect("the client ends");
    let sent = sent.unwrap().parse().unwrap();
    eprintln!("the agent held {before} to {most} MiB while {sent} MiB came");
    (sent, before, most)
}

/// AT-SSHX-01-12: a client that sends 256 MiB without a window, to a program
/// that reads nothing, does not fill the memory of the agent.
#[tokio::test]
async fn a_client_that_ignores_the_window_fills_no_memory() {
    if !has_paramiko() {
        return;
    }
    let ssh = Ssh::start(|_| {}).await;
    let (sent, before, most) = flooded(&ssh, "ignores-the-window.py").await;
    assert!(sent > 0);
    assert!(most - before < 32, "{before} to {most} MiB after {sent}");
    assert_eq!(ssh.run("echo well").await, "well\n");
}

/// AT-SSHX-01-12 and AT-SSHX-01-18: the same with requests, which no window
/// holds back.
#[tokio::test]
async fn long_requests_fill_no_memory() {
    if !has_paramiko() {
        return;
    }
    let ssh = Ssh::start(|_| {}).await;
    let (sent, before, most) = flooded(&ssh, "sends-long-requests.py").await;
    assert!(most - before < 4, "{before} to {most} MiB after {sent}");
    assert_eq!(ssh.run("echo well").await, "well\n");
}

/// AT-SSHX-01-12: the idle limit counts what channels carry. The keep-alives
/// of the client are nothing.
#[tokio::test]
async fn an_idle_connection_is_closed_although_it_sends_keep_alives() {
    let mut ssh = Ssh::start(|r| r.idle_timeout = Some(Span::secs(2))).await;
    let begun = Instant::now();
    let output = ssh
        .ssh(
            &["-o", "ServerAliveInterval=1"],
            "for i in 1 2 3; do sleep 1; echo $i; done; sleep 100",
        )
        .await;
    assert_eq!(output.status.code(), Some(255), "{output:?}");
    assert_eq!(output.stdout, b"1\n2\n3\n");
    let took = begun.elapsed();
    assert!(took >= Duration::from_secs(5) && took < Duration::from_secs(20));
    let limit = (ErrorCode::SshLimitReached, None);
    assert_eq!(ssh.refusal().await, limit);
    ssh.event(SshHappened::Closed).await;
}

/// AT-SSHX-01-14: a program that does not read holds nobody else back.
#[tokio::test]
async fn a_program_that_does_not_read_stops_no_other_channel() {
    let ssh = Ssh::start(|_| {}).await;
    let _shared = ssh.share().await;
    let mut shell = Typed::start(&ssh, &["-tt", "s", "bash --norc"]);
    shell.type_in("echo re$((1+1))dy\n").await;
    shell.sees("re2dy").await;
    let mut deaf = ssh.program("ssh");
    let mut deaf = deaf
        .args(["s", "sleep 60"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut to = deaf.stdin.take().unwrap();
    let sending = tokio::spawn(async move {
        let part = vec![7; 1 << 20];
        for _ in 0..100 {
            if to.write_all(&part).await.is_err() {
                return;
            }
        }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!sending.is_finished(), "it holds its data back");
    let begun = Instant::now();
    shell.type_in("echo st$((1+1))ll\n").await;
    shell.sees("st2ll").await;
    assert!(begun.elapsed() < Duration::from_secs(1));
    let memory = std::fs::read_to_string(format!("/proc/{}/status", ssh.agent.pid())).unwrap();
    let kib = memory.lines().find_map(|l| l.strip_prefix("VmRSS:"));
    let kib = kib.unwrap().trim().trim_end_matches(" kB");
    let kib: u64 = kib.trim().parse().unwrap();
    assert!(kib < 64 * 1024, "the agent has {kib} KiB");
    sending.abort();

    // A reader that is slow gets everything.
    let file = ssh.client.join("big");
    std::fs::write(&file, vec![b'x'; 20 << 20]).unwrap();
    let script = format!(
        "ssh -F {} s cat < {} | (sleep 2; wc -c)",
        ssh.client.join("config").display(),
        file.display()
    );
    let mut copy = Command::new("sh");
    let output = copy.args(["-c", &script]).kill_on_drop(true).output();
    let output = within("the copy", output).await.unwrap();
    assert_eq!(text(&output.stdout).trim(), (20 << 20).to_string());
}

/// AT-SSHX-01-12: a client that opens its window in very small steps, as one
/// does whose own reader is slow, does not stop the connection.
#[tokio::test]
async fn a_reader_in_small_steps_gets_everything() {
    let ssh = Ssh::start(|_| {}).await;
    let _shared = ssh.share().await;
    let file = ssh.client.join("big");
    std::fs::write(&file, vec![b'x'; 8 << 20]).unwrap();
    let slow = "import os, time\ntime.sleep(1)\nn = 0\nwhile True:\n    \
                part = os.read(0, 512)\n    n += len(part)\n    if not part: break\nprint(n)";
    let script = format!(
        "ssh -F {} s cat < {} | python3 -c '{slow}'",
        ssh.client.join("config").display(),
        file.display()
    );
    let mut copy = Command::new("sh");
    let output = copy.args(["-c", &script]).kill_on_drop(true).output();
    let output = within("the copy", output).await.unwrap();
    assert_eq!(text(&output.stdout).trim(), (8 << 20).to_string());
}

/// AT-SSHX-01-14: what a connection gave its programs ends with it.
#[tokio::test]
async fn a_cut_connection_ends_its_programs() {
    let ssh = Ssh::start(|_| {}).await;
    let mut shell = Typed::start(&ssh, &["s"]);
    shell.type_in("echo pid=$$.\n").await;
    let mut pids = Vec::new();
    let seen = loop {
        let seen = shell.sees(".").await;
        // Not the echo of the line that was typed.
        if let Some(n) = seen.rsplit("pid=").next().and_then(|r| r.strip_suffix('.'))
            && n.parse::<i32>().is_ok()
        {
            break n.to_owned();
        }
    };
    pids.push(seen.parse::<i32>().unwrap());
    shell.type_in("sleep 1000\n").await;
    let mut noisy = ssh.program("ssh");
    let mut noisy = noisy
        .args(["s", "echo $$; exec yes"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = [0; 64];
    let out = noisy.stdout.as_mut().unwrap();
    let n = within("a line", out.read(&mut first)).await.unwrap();
    let line = text(&first[..n]);
    pids.push(line.lines().next().unwrap().parse().unwrap());
    let left = ssh
        .run("nohup sleep 1000 >/dev/null 2>&1 </dev/null & echo $!")
        .await;
    let left: i32 = left.trim().parse().unwrap();
    assert!(pids.iter().all(|p| runs(*p)), "{pids:?}");
    // The clients vanish without a word.
    shell.ssh.start_kill().unwrap();
    noisy.start_kill().unwrap();
    let begun = Instant::now();
    until("the end of the programs", || pids.iter().all(|p| !runs(*p))).await;
    assert!(begun.elapsed() < Duration::from_secs(5));
    assert!(runs(left), "a program under nohup goes on");
    assert_eq!(ssh.run("echo well").await, "well\n");
}

/// AT-SSHX-01-14: also a connection on which nothing moves any more, and one
/// that never started a program.
#[tokio::test]
async fn a_cut_connection_that_stood_still_leaves_nothing() {
    if !has_paramiko() {
        return;
    }
    let ssh = Ssh::start(|r| r.agent_forwarding = true).await;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vanishes.py");
    let vanish = async |how: &str| {
        let mut client = Command::new("python3");
        client.arg(&script).args([&ssh.port.to_string(), USER, how]);
        let output = within("the client", client.output()).await.unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    vanish("full").await;
    let pid = std::fs::read_to_string(ssh.host.home.join("pid")).unwrap();
    let pid: i32 = pid.trim().parse().unwrap();
    until("the end of the program", || !runs(pid)).await;

    vanish("forward").await;
    until("the end of the socket", || {
        std::fs::read_dir(&ssh.host.dir)
            .unwrap()
            .all(|e| !e.unwrap().file_name().to_string_lossy().starts_with("ssh-"))
    })
    .await;
    assert_eq!(ssh.run("echo well").await, "well\n");
}

/// A named pipe with nobody at its other end holds up no server of files: its
/// thread would outlive the connection.
#[tokio::test]
async fn a_named_pipe_does_not_hold_the_server_of_files() {
    if !has_paramiko() {
        return;
    }
    let ssh = Ssh::start(|_| {}).await;
    ssh.run("mkfifo pipe").await;
    let threads = || {
        std::fs::read_dir(format!("/proc/{}/task", ssh.agent.pid()))
            .unwrap()
            .count()
    };
    let before = threads();
    let mut client = Command::new("python3");
    client
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/opens-a-pipe.py"))
        .args([&ssh.port.to_string(), USER])
        .arg(ssh.host.home.join("pipe"));
    let output = within("the client", client.output()).await.unwrap();
    assert!(output.status.success(), "{output:?}");
    until("the end of the thread", || threads() <= before).await;
}

/// AT-SSHX-01-18: files that a client keeps open over SFTP are counted, for
/// each channel and for the session, and leave the agent the rest of its own.
#[tokio::test]
async fn at_sshx_01_18_the_open_files_of_sftp_are_counted() {
    if !has_paramiko() {
        return;
    }
    // As in a unit. The agent inherits it.
    let resource = rustix::process::Resource::Nofile;
    let mut limit = rustix::process::getrlimit(resource);
    limit.current = Some(8192);
    rustix::process::setrlimit(resource, limit).unwrap();
    let ssh = Ssh::start(|_| {}).await;
    ssh.run("echo well > file").await;
    let opens = |counts: &[&str]| {
        let mut client = Command::new("python3")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/opens-many-files.py"))
            .args([&ssh.port.to_string(), USER])
            .arg(ssh.host.home.join("file"))
            .args(counts)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let lines = tokio::io::BufReader::new(client.stdout.take().unwrap()).lines();
        (client, lines)
    };
    // The file is read before it is opened to write, which has no place.
    let (first, mut lines) = opens(&["1001"]);
    let line = within("the first files", lines.next_line()).await.unwrap();
    assert_eq!(line.unwrap(), "1000 5");
    let (second, mut lines) = opens(&["1001", "48"]);
    for wanted in ["1000 5", "48 5"] {
        let line = within("more files", lines.next_line()).await.unwrap();
        assert_eq!(line.unwrap(), wanted);
    }
    let shell = tokio::time::timeout(Duration::from_secs(5), ssh.run("echo well"));
    assert_eq!(shell.await.unwrap(), "well\n");
    drop((first, second));
    // Every place is free again, once the agent has seen the end of both.
    let mut said = [const { String::new() }; 3];
    within("free places", async {
        while said != ["1000 5", "1000 5", "48 0"] {
            let (_third, mut lines) = opens(&["1000", "1000", "47"]);
            for line in &mut said {
                *line = lines.next_line().await.unwrap().unwrap();
            }
        }
    })
    .await;
}

/// A stop of the session ends every connection, and the agent leaves nothing.
/// AT-SSHX-01-12, the part of the agent.
#[tokio::test]
async fn the_end_of_the_session_ends_its_connections() {
    let mut ssh = Ssh::start(|_| {}).await;
    let mut command = ssh.program("ssh");
    let mut child = command.args(["s", "echo on; sleep 1000"]).spawn().unwrap();
    let out = child.stdout.as_mut().unwrap();
    within("a line", out.read_exact(&mut [0; 3])).await.unwrap();
    ssh.channel.stop().await;
    let status = within("the end of ssh", child.wait()).await.unwrap();
    assert!(!status.success() && status.signal().is_none());
    assert!(ssh.agent.exit().await.success());
}

/// The server cannot be made to hold what a session says without end.
#[tokio::test]
async fn one_connection_reports_a_bounded_number_of_refusals() {
    let mut ssh = Ssh::start(|_| {}).await;
    let _shared = ssh.share().await;
    for _ in 0..70 {
        let mut command = ssh.program("ssh");
        let output = command.args(["-s", "s", "none"]).output().await.unwrap();
        assert!(!output.status.success());
    }
    let mut end = ssh.program("ssh");
    end.args(["-O", "exit", "s"]).output().await.unwrap();
    let mut told = 0;
    loop {
        let event = ssh
            .channel
            .frame("an event", |f| match f {
                AgentFrame::SshEvent(e) => Some(e.event),
                _ => None,
            })
            .await;
        match event {
            SshHappened::Refused => told += 1,
            SshHappened::Closed => break,
            SshHappened::Authenticated => {}
        }
    }
    assert_eq!(told, 60);
}
