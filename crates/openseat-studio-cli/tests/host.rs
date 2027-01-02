//! The built program on the host of a server: `serve`, `check`, the commands
//! that change users, and the client against the real server.
#![cfg(feature = "server")]

use openseat_studio_auth::{Auth, Browser, Origin, SignIn};
use openseat_studio_store::AnyStore;
use openseat_studio_types::authz::Scope;
use openseat_studio_types::config::Config;
use openseat_studio_types::id::{RequestId, UserId};
use openseat_studio_types::secret::Secret;
use openseat_studio_types::time::SystemClock;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[path = "host/postgres.rs"]
mod postgres;
#[path = "host/telemetry.rs"]
mod telemetry;
#[path = "host/upkeep.rs"]
mod upkeep;

struct Host {
    dir: PathBuf,
    /// The lines of `[store]`.
    store: String,
    /// What the server finds in its environment beside its own names.
    environment: Vec<(&'static str, String)>,
    server: Option<Child>,
}

impl Host {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("studio-host-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let host = Self {
            store: format!("path = \"{}/data/studio.db\"", dir.display()),
            dir,
            environment: Vec::new(),
            server: None,
        };
        host.configure("");
        host
    }

    fn file(&self) -> PathBuf {
        self.dir.join("studio.toml")
    }

    fn configure(&self, more: &str) {
        let dir = self.dir.display();
        let store = &self.store;
        let text = format!(
            "[server]\nhost = \"studio.localhost\"\nlisten = \"127.0.0.1:0\"\nhealth_listen = \"127.0.0.1:0\"\ndata_dir = \"{dir}/data\"\n\
             keys_dir = \"{dir}/keys\"\n[store]\n{store}\n\
             [agent]\nunix_socket = \"{dir}/data/agent.sock\"\n\
             [content]\ndomain = \"sessions.example.net\"\n\
             [[backends]]\nname = \"host\"\nkind = \"systemd\"\ndefault = true\n{more}"
        );
        std::fs::write(self.file(), text).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_openseat-studio"));
        command
            .args(args)
            .env_clear()
            .env("OPENSEAT_STUDIO_CONFIG", self.file())
            .env("OPENSEAT_STUDIO_CONFIG_DIR", self.dir.join("client"))
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// What a command that succeeds answers as JSON.
    fn json(&self, args: &[&str]) -> Value {
        let output = self.run(args);
        assert_eq!(status(&output), 0, "{args:?}: {}", text(&output.stderr));
        serde_json::from_slice(&output.stdout).unwrap()
    }

    /// Starts the server.
    fn begin(&mut self) {
        let log = std::fs::File::create(self.dir.join("log")).unwrap();
        let child = self
            .command(&["serve"])
            .envs(self.environment.iter().map(|(k, v)| (k, v)))
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn();
        self.server = Some(child.unwrap());
    }

    /// Starts the server and gives its address when it listens.
    fn serve(&mut self) -> String {
        self.begin();
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let address = std::fs::read_to_string(self.dir.join("data/serve.lock"));
            // The socket of the agents is the last thing that it makes. Its
            // mode comes after it: the bind takes away what the umask says,
            // and nobody can connect who may not a moment later.
            let socket = std::fs::metadata(self.dir.join("data/agent.sock"));
            let ready = socket.is_ok_and(|m| m.permissions().mode() & 0o777 == 0o666);
            if let Some(address) = address.ok().filter(|a| ready && a.ends_with('\n')) {
                return address.trim().to_owned();
            }
            let ended = self.server.as_mut().unwrap().try_wait().unwrap();
            if ended.is_some() || Instant::now() > end {
                let log = std::fs::read_to_string(self.dir.join("log")).unwrap();
                panic!("the server does not listen: {log}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The files of the server with their modes.
    fn files(&self) -> Vec<(PathBuf, u32)> {
        use std::os::unix::fs::MetadataExt;
        let mut files = Vec::new();
        for dir in ["data", "keys"] {
            let dir = self.dir.join(dir);
            files.push((dir.clone(), std::fs::metadata(&dir).unwrap().mode()));
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                files.push((entry.path(), entry.metadata().unwrap().mode()));
            }
        }
        files.sort();
        files
    }

    /// A token of a user that has a one-time password, made as the pages do.
    async fn token(&self, name: &str, password: &str, scopes: &[Scope]) -> String {
        let config = Config::load(&self.file()).unwrap();
        let store = AnyStore::open_beside(&config.store).await.unwrap();
        let shared = store.shared();
        let auth = Auth::new(Arc::new(config), shared, Arc::new(SystemClock));
        let from = Origin {
            address: [127, 0, 0, 1].into(),
            request_id: RequestId::new(),
        };
        let browser = Browser {
            previous: None,
            next: None,
        };
        let answer = auth.sign_in_local(name, Secret::new(password), browser, from);
        let SignIn::ChangePassword { step } = answer.await.unwrap() else {
            panic!("a one-time password is changed first");
        };
        let new = Secret::new("a long enough password");
        let signed_in = auth
            .finish_password_change(&step, new, None, from)
            .await
            .unwrap();
        let who = auth.admit_cookie(&signed_in.cookie).await.unwrap();
        let scopes = scopes.iter().copied().collect();
        let made = auth.create_token(&who, "test".into(), scopes, None, from);
        let (_, token) = made.await.unwrap();
        store.close().await;
        token.expose().to_owned()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        if let Some(server) = &mut self.server {
            let _ = server.kill();
            let _ = server.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Stands in front of the server as a reverse proxy does and gives it the
/// name of the Studio, which the resolver of a test host does not know.
fn named(server: String) -> String {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let mut client = BufReader::new(client.unwrap());
            let mut to = std::net::TcpStream::connect(&server).unwrap();
            let (mut head, mut length) = (String::new(), 0);
            loop {
                let mut line = String::new();
                client.read_line(&mut line).unwrap();
                let lower = line.to_ascii_lowercase();
                if let Some(value) = lower.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line.trim().is_empty() {
                    break;
                }
                if !lower.starts_with("host:") && !lower.starts_with("connection:") {
                    head.push_str(&line);
                }
            }
            let mut body = vec![0; length];
            client.read_exact(&mut body).unwrap();
            write!(
                to,
                "{head}host: studio.localhost\r\nconnection: close\r\n\r\n"
            )
            .unwrap();
            to.write_all(&body).unwrap();
            let _ = std::io::copy(&mut to, client.get_mut());
        }
    });
    address
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn status(output: &Output) -> i32 {
    output.status.code().unwrap()
}

fn probe<'r>(report: &'r Value, id: &str) -> &'r Value {
    let probes = report["probes"].as_array().unwrap();
    probes.iter().find(|p| p["id"] == id).unwrap()
}

/// AT-ADMN-04-1: a key that does not exist ends the report with its name and
/// line, and with status 1.
#[test]
fn an_unknown_key_is_named() {
    let host = Host::new();
    let file = std::fs::read_to_string(host.file()).unwrap();
    let line = file.lines().position(|l| l.starts_with("host =")).unwrap() + 1;
    std::fs::write(host.file(), file.replacen("host =", "hots =", 1)).unwrap();
    let output = host.run(&["check"]);
    assert_eq!(status(&output), 1);
    let shown = text(&output.stdout);
    for word in [
        "PROBLEM: CHK-CFG-01",
        "config.unknown_key",
        "server.hots",
        &format!("line {line}"),
    ] {
        assert!(shown.contains(word), "{word}: {shown}");
    }
    let output = host.run(&["check", "--json"]);
    assert_eq!(status(&output), 1);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["probes"].as_array().unwrap().len(), 1);
    // The server says the same and does not start.
    let output = host.run(&["serve"]);
    assert_eq!(status(&output), 1);
    assert!(text(&output.stderr).contains("config.unknown_key"));
}

/// AT-PRXY-05-2: the level without isolation needs the key that admits it.
#[test]
fn the_path_level_needs_its_flag() {
    let host = Host::new();
    let file = std::fs::read_to_string(host.file()).unwrap();
    let path = file.replace("domain = \"sessions.example.net\"", "level = \"path\"");
    std::fs::write(host.file(), &path).unwrap();
    for command in ["check", "serve"] {
        let output = host.run(&[command]);
        assert_eq!(status(&output), 1);
        let shown = text(&output.stdout) + &text(&output.stderr);
        assert!(shown.contains("config.unsafe_needs_flag"), "{shown}");
    }
}

/// A report with a problem ends with 1, and its last line counts them.
#[test]
fn a_host_that_is_not_ready_ends_with_1() {
    let host = Host::new();
    let output = host.run(&["check"]);
    assert_eq!(status(&output), 1);
    let shown = text(&output.stdout);
    let problems = shown
        .lines()
        .filter(|l| {
            let l = l.trim_start();
            l.starts_with("PROBLEM: ") || l.starts_with("NOT ATTEMPTED: ")
        })
        .count();
    let last = shown.lines().last().unwrap();
    assert_eq!(last, format!("result: {problems} problem(s) to fix"));
    // This host has no helper.
    assert!(shown.contains("CHK-LIFE-01"));
    assert!(!host.dir.join("data").exists(), "check makes nothing");
}

/// Asks the health listener, whose address is in the log, and gives the whole
/// answer. None where it is closed.
fn health(host: &Host, request: &str) -> Option<String> {
    use std::io::{Read, Write};
    let log = std::fs::read_to_string(host.dir.join("log")).ok()?;
    let line = log
        .lines()
        .find(|l| l.contains("the health listener answers"))?;
    // The log has colours where nobody took them away.
    let at = line.find("127.0.0.1:")?;
    let address = line[at..].split(|c: char| !c.is_ascii_digit() && !".:".contains(c));
    let mut stream = std::net::TcpStream::connect(address.into_iter().next()?).ok()?;
    let request = format!("{request} HTTP/1.1\r\nHost: probe\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).ok()?;
    Some(answer)
}

/// What a probe of the kind `live` or `ready` gets.
fn probed(host: &Host, kind: &str) -> Option<u16> {
    let answer = health(host, &format!("GET /health/{kind}"))?;
    answer.split(' ').nth(1)?.parse().ok()
}

/// AT-ADMN-03-4: the two paths have a listener of their own, which tells
/// nothing but the status, and the Studio listener has none of them.
#[test]
fn at_admn_03_4_the_health_listener_answers_two_questions() {
    let mut host = Host::new();
    let studio = host.serve();
    let end = Instant::now() + Duration::from_secs(5);
    while probed(&host, "ready") != Some(200) {
        assert!(Instant::now() < end, "it is not ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    for (request, status) in [
        ("GET /health/live", 200),
        ("HEAD /health/ready", 200),
        ("GET /health/ready?x=1", 200),
        ("POST /health/ready", 405),
        ("GET /health", 404),
        ("GET /health/live/", 404),
        ("GET /", 404),
        ("GET /api/v1/me", 404),
    ] {
        let answer = health(&host, request).unwrap();
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{request}: {answer}"
        );
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        assert_eq!(body, "", "{request}");
        assert!(!head.to_ascii_lowercase().contains("server:"), "{head}");
    }
    for path in ["live", "ready"] {
        let mut stream = std::net::TcpStream::connect(&studio).unwrap();
        std::io::Write::write_all(
            &mut stream,
            format!(
                "GET /health/{path} HTTP/1.1\r\nHost: studio.localhost\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let mut answer = String::new();
        std::io::Read::read_to_string(&mut stream, &mut answer).unwrap();
        assert!(!answer.starts_with("HTTP/1.1 200 "), "{answer}");
        assert!(!answer.starts_with("HTTP/1.1 503 "), "{answer}");
    }

    // Its port is taken for a second server, which says so.
    let other = Host::new();
    let log = std::fs::read_to_string(host.dir.join("log")).unwrap();
    let port = log.split("the health listener answers").nth(1).unwrap();
    let port = port.split("127.0.0.1:").nth(1).unwrap();
    let port: String = port.chars().take_while(char::is_ascii_digit).collect();
    let file = std::fs::read_to_string(other.file()).unwrap();
    let line = format!("health_listen = \"127.0.0.1:{port}\"");
    let file = file.replace("health_listen = \"127.0.0.1:0\"", &line);
    std::fs::write(other.file(), &file).unwrap();
    let output = other.run(&["serve"]);
    assert_eq!(status(&output), 1);
    let said = text(&output.stderr);
    assert!(said.contains("listener.address_in_use"), "{said}");
    let report = other.run(&["check", "--json"]);
    let report: Value = serde_json::from_slice(&report.stdout).unwrap();
    let probe = probe(&report, "CHK-CFG-04");
    assert_eq!(probe["outcome"], "problem", "{probe}");
    assert!(
        probe["message"].as_str().unwrap().contains(&port),
        "{probe}"
    );

    // Two on one port are refused before anything listens.
    let same = file.replace(
        "listen = \"127.0.0.1:0\"",
        &format!("listen = \"0.0.0.0:{port}\""),
    );
    std::fs::write(other.file(), same).unwrap();
    let said = text(&other.run(&["serve"]).stderr);
    assert!(said.contains("server.health_listen"), "{said}");
}

/// AT-DEPL-05-7 on SQLite.
#[tokio::test(flavor = "multi_thread")]
async fn at_depl_05_7_a_server_with_other_keys_never_serves_sqlite() {
    let holder = Host::new();
    let mut beside = Host::new();
    beside.store.clone_from(&holder.store);
    beside.configure("");
    keys_belong_to_the_store(holder, beside).await;
}

/// Both hosts have one store.
async fn keys_belong_to_the_store(mut holder: Host, mut beside: Host) {
    const NAMES: [&str; 3] = ["signing.key", "secret-1.key", "secret-2.key"];
    let end = |host: &mut Host| {
        let mut server = host.server.take().unwrap();
        let pid = rustix::process::Pid::from_child(&server);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        assert!(server.wait().unwrap().success());
    };
    let new_key = || {
        use base64::Engine;
        let bytes = [*uuid::Uuid::new_v4().as_bytes(); 2].concat();
        base64::engine::general_purpose::STANDARD.encode(bytes)
    };
    let place = |host: &Host, name: &str, key: &str| {
        let file = host.dir.join("keys").join(name);
        std::fs::write(&file, key).unwrap();
        std::fs::set_permissions(&file, PermissionsExt::from_mode(0o600)).unwrap();
    };
    // Served once with the keys that it made, and then with one more.
    holder.serve();
    end(&mut holder);
    place(&holder, NAMES[2], &new_key());
    holder.serve();
    let keys = NAMES.map(|n| std::fs::read_to_string(holder.dir.join("keys").join(n)).unwrap());
    for dir in ["keys", "data"] {
        let dir = beside.dir.join(dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o700)).unwrap();
    }
    let give = |host: &Host| {
        for (name, key) in NAMES.iter().zip(&keys) {
            place(host, name, key);
        }
    };
    let config = Config::load(&holder.file()).unwrap();
    // The fingerprint, and who had the lease and how often it was taken.
    let stored = async || {
        let store = AnyStore::open_beside(&config.store).await.unwrap();
        let shared = store.shared();
        let lease = shared.facts().await.unwrap().lease.unwrap();
        let line = shared.key_fingerprint().await.unwrap().unwrap();
        store.close().await;
        (line, lease.holder, lease.epoch)
    };
    let agrees = |host: &Host| {
        let output = host.run(&["check", "--json"]);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let probe = probe(&report, "CHK-CFG-06");
        assert_eq!(probe["outcome"], "ok", "{probe}");
    };
    // Gives the word of the refusal.
    let refused = |host: &Host, says: &str| {
        let output = host.run(&["check", "--json"]);
        assert_eq!(status(&output), 1);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let probe = probe(&report, "CHK-CFG-06");
        assert_eq!(probe["outcome"], "problem", "{probe}");
        let mut said = vec![probe["message"].as_str().unwrap().to_owned()];
        let output = host.run(&["serve"]);
        assert_eq!(status(&output), 1);
        said.push(text(&output.stderr));
        for said in &said {
            assert!(said.contains("store.keys_differ"), "{said}");
            assert!(said.contains(says), "{says}: {said}");
            for file in std::fs::read_dir(host.dir.join("keys")).unwrap() {
                let held = std::fs::read_to_string(file.unwrap().path()).unwrap();
                assert!(held.len() < 40 || !said.contains(held.trim()), "a key");
            }
            for key in &keys {
                assert!(!said.contains(key.trim()), "a key is shown");
            }
        }
        let word = said[0].split("write the word ").nth(1).unwrap();
        word.split(' ').next().unwrap().to_owned()
    };
    for serving in [true, false] {
        if !serving {
            end(&mut holder);
        }
        let before = stored().await;
        for (name, says) in [
            ("signing.key", "another signing.key than"),
            ("secret-1.key", "another secret-1.key than"),
            ("secret-2.key", "has no secret-2.key"),
        ] {
            give(&beside);
            if name == "secret-2.key" {
                std::fs::remove_file(beside.dir.join("keys").join(name)).unwrap();
            } else {
                place(&beside, name, &new_key());
            }
            refused(&beside, says);
        }
        assert_eq!(stored().await, before, "a refusal changes nothing");
    }

    // The operator gives the old signing key up. A wrong word opens nothing.
    give(&beside);
    place(&beside, "signing.key", &new_key());
    let word = refused(&beside, "another signing.key");
    let file = beside.dir.join("keys/replaced-keys");
    std::fs::write(&file, "0123456789abcdef\n").unwrap();
    refused(&beside, "another signing.key");
    std::fs::write(&file, format!("{word}\n")).unwrap();
    agrees(&beside);
    beside.serve();
    end(&mut beside);
    // One sealing key more needs no word.
    place(&beside, "secret-3.key", &new_key());
    agrees(&beside);
    beside.serve();
    end(&mut beside);
    // The word was for the first keys alone.
    place(&beside, "signing.key", &new_key());
    let next = refused(&beside, "another signing.key");
    assert_ne!(next, word);
    refused(&holder, "another signing.key");
}

/// AT-ADMN-04-4: two of them beside a running server, which goes on.
#[test]
fn check_runs_beside_the_server() {
    let mut host = Host::new();
    let address = host.serve();
    // The configuration names the address that the server has.
    let file = std::fs::read_to_string(host.file()).unwrap();
    std::fs::write(host.file(), file.replacen("127.0.0.1:0", &address, 1)).unwrap();
    let start = || {
        host.command(&["check", "--json"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let before = host.files();
    for one in [start(), start()] {
        let output = one.wait_with_output().unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        for id in [
            "CHK-CFG-01",
            "CHK-CFG-04",
            "CHK-CFG-06",
            "CHK-CFG-07",
            "CHK-OPS-01",
        ] {
            assert_eq!(probe(&report, id)["outcome"], "ok", "{id}: {report}");
        }
        assert_eq!(
            probe(&report, "CHK-CFG-04")["message"],
            format!("{address}: held by the running Studio")
        );
    }
    let second = host.run(&["serve"]);
    assert_eq!(status(&second), 1);
    let refused = text(&second.stderr);
    assert!(refused.contains("server.already_running"), "{refused}");
    let report = start().wait_with_output().unwrap();
    let report: Value = serde_json::from_slice(&report.stdout).unwrap();
    let message = &probe(&report, "CHK-CFG-04")["message"];
    assert_eq!(*message, format!("{address}: held by the running Studio"));
    std::net::TcpStream::connect(&address).unwrap();
    assert_eq!(host.files(), before, "check makes and changes no file");
    assert!(host.server.as_mut().unwrap().try_wait().unwrap().is_none());
}

/// AT-DEPL-01-1: the first start makes the keys, the next one uses them, and
/// a server that misses one beside its store does not start.
#[test]
fn at_depl_01_1_the_server_makes_its_keys_once() {
    let mut host = Host::new();
    let keys = |host: &Host| {
        ["secret-1.key", "signing.key"].map(|n| std::fs::read(host.dir.join("keys").join(n)).ok())
    };
    host.serve();
    let made = keys(&host);
    assert!(made.iter().all(Option::is_some));
    let in_keys = |f: &(PathBuf, u32)| f.0.parent().unwrap().ends_with("keys");
    let modes: Vec<_> = host.files().into_iter().filter(in_keys).collect();
    assert_eq!(modes.len(), 2);
    assert!(modes.iter().all(|f| f.1 & 0o7777 == 0o600), "{modes:?}");
    let mut server = host.server.take().unwrap();
    let asked = Command::new("kill").arg(server.id().to_string()).status();
    assert!(asked.unwrap().success());
    assert!(server.wait().unwrap().success());

    let signing = host.dir.join("keys/signing.key");
    std::fs::rename(&signing, host.dir.join("aside")).unwrap();
    let started = host.command(&["serve"]).stderr(Stdio::piped()).spawn();
    host.server = Some(started.unwrap());
    let end = Instant::now() + Duration::from_secs(30);
    while host.server.as_mut().unwrap().try_wait().unwrap().is_none() {
        assert!(Instant::now() < end, "it runs without its signing key");
        std::thread::sleep(Duration::from_millis(20));
    }
    let ended = host.server.take().unwrap().wait_with_output().unwrap();
    assert_eq!(status(&ended), 1);
    let said = text(&ended.stderr);
    assert!(said.contains("config.secret_file_missing"), "{said}");
    assert!(said.contains("has no signing.key"), "{said}");
    assert_eq!(keys(&host)[1], None, "no new key is made");

    std::fs::rename(host.dir.join("aside"), &signing).unwrap();
    for left in ["data/serve.lock", "data/agent.sock"] {
        let _ = std::fs::remove_file(host.dir.join(left));
    }
    host.serve();
    assert!(keys(&host) == made, "the keys stay");
}

/// CLI-06: before the first start of a server there is nothing to change, and
/// no store is made.
#[test]
fn a_user_needs_a_store() {
    let host = Host::new();
    let output = host.run(&["user", "add", "ana"]);
    assert_eq!(status(&output), 1);
    assert!(
        text(&output.stderr).contains("Start the server first"),
        "{}",
        text(&output.stderr)
    );
    assert!(!host.dir.join("data").exists());
    // A command of the host does not read as though it reached a server.
    let output = host.run(&[
        "user",
        "add",
        "ana",
        "--server",
        "https://studio.example.org",
    ]);
    assert_eq!(status(&output), 2);
}

/// HOME-04: the cleanup removes nothing without the digest of a report, and
/// never asks. The rest of it is in tests/e2e/homes.sh, with the root helper.
#[test]
fn a_cleanup_needs_the_digest_of_a_report() {
    let mut host = Host::new();
    let nobody = UserId::new().to_string();
    for args in [
        &["storage", "cleanup"][..],
        &["storage", "cleanup", "--yes"],
        &["storage", "cleanup", "--confirm"],
        &["storage", "cleanup", "--dry-run", "--confirm", "sha256:0"],
        &[
            "storage",
            "cleanup",
            "--dismiss",
            &nobody,
            "--backend",
            "host",
        ],
        &["storage", "cleanup", "--confirm", "x", "--dismiss", &nobody],
        &["storage", "cleanup", "--confirm", "x", "--backend", "host"],
    ] {
        assert_eq!(status(&host.run(args)), 2, "{args:?}");
    }
    host.serve();
    assert_eq!(status(&host.run(&["user", "add", "ana"])), 0);
    let gone = host.run(&["user", "delete", "ana", "--yes"]);
    assert!(text(&gone.stdout).contains("no home is left"), "{gone:?}");

    let report = host.json(&["--json", "storage", "cleanup", "--dry-run"]);
    assert_eq!(report["report"]["candidates"], json!([]));
    let digest = report["digest"].as_str().unwrap();
    let again = host.run(&["storage", "cleanup", "--dry-run"]);
    assert!(text(&again.stdout).contains(digest));
    let done = host.json(&["--json", "storage", "cleanup", "--confirm", digest]);
    assert_eq!(done["results"], json!([]));
    let dismiss = ["--dismiss", &nobody, "--backend", "host"];
    for (digest, more) in [("sha256:0", &[][..]), (digest, &dismiss)] {
        let args = [&["storage", "cleanup", "--confirm", digest], more].concat();
        let refused = host.run(&args);
        assert_eq!(status(&refused), 1);
        assert!(text(&refused.stderr).contains("storage.cleanup_refused"));
    }
}

/// CLI-06 and AT-INTF-05-1 against the real server: the commands of the host
/// change users beside it, and the client asks it with a token.
#[tokio::test(flavor = "multi_thread")]
async fn users_are_changed_beside_the_server_and_ask_it() {
    let mut host = Host::new();
    let server = named(host.serve());

    let made = host.json(&["user", "add", "ana", "--admin", "--json"]);
    let password = made["one_time_password"].as_str().unwrap().to_owned();
    assert_eq!(made["name"], "ana");
    assert_eq!(made["roles"], serde_json::json!(["administrator", "user"]));
    assert!(made["one_time_expires_at"].is_string());
    let output = host.run(&["user", "add", "ana"]);
    assert_eq!(status(&output), 1, "the name is taken");
    let output = host.run(&["user", "add", "bob"]);
    assert!(text(&output.stdout).contains("one-time password"));

    let token = host
        .token("ana", &password, &[Scope::Read, Scope::Admin])
        .await;
    let ask = |args: &[&str]| {
        let output = host
            .command(args)
            .args(["--server", &server, "--json"])
            .env("OPENSEAT_STUDIO_TOKEN", &token)
            .output()
            .unwrap();
        let body: Value = serde_json::from_slice(&output.stdout).unwrap_or_default();
        (status(&output), body, text(&output.stderr))
    };
    let (code, me, error) = ask(&["whoami"]);
    assert_eq!((code, &me["name"]), (0, &"ana".into()), "{error}");
    let (code, list, error) = ask(&["backend", "list"]);
    assert_eq!(
        (code, &list["items"][0]["name"]),
        (0, &"host".into()),
        "{error}"
    );
    let (code, store, error) = ask(&["admin", "store", "status"]);
    assert_eq!((code, &store["kind"]), (0, &"sqlite".into()), "{error}");
    assert_eq!(store["schema_version"], store["binary_schema_version"]);
    assert_eq!(store["pending_migrations"], serde_json::json!([]));
    assert!(store["lease_holder"].is_string());
    let (code, offline, error) = ask(&["admin", "offline", "status"]);
    assert_eq!(code, 0, "{error}");
    assert_eq!(offline["items"], serde_json::json!([]));
    assert!(offline["checked_at"].is_string());
    let (code, orphans, error) = ask(&["admin", "orphan", "list"]);
    assert_eq!(code, 0, "{error}");
    assert_eq!(orphans["items"], serde_json::json!([]));
    // AT-INTF-05-3: the scope of the token decides, and the status is 3.
    let (code, _, error) = ask(&["session", "start", "--preset", "team"]);
    assert_eq!(code, 3, "{error}");
    assert!(error.contains("auth.insufficient_scope"), "{error}");
    let (code, events, error) = ask(&["audit", "list", "--kind", "user.created"]);
    assert_eq!(code, 0, "{error}");
    let event = &events["items"][0];
    assert_eq!(event["detail"]["via"], "command", "{event}");

    // The last administrator stays one, and an unknown user is refused.
    let output = host.run(&["user", "delete", "ana", "--yes"]);
    assert!(text(&output.stderr).contains("role.last_administrator"));
    let output = host.run(&["user", "end-sessions", "nobody"]);
    assert_eq!(status(&output), 1);
    assert_eq!(status(&host.run(&["user", "end-sessions", "ana"])), 0);
    let output = host.run(&["user", "delete", "bob", "--yes"]);
    assert_eq!(status(&output), 0, "{}", text(&output.stderr));
}

/// A server that runs, with an administrator and somebody else, both with a
/// token, and the commands of the host beside it.
struct Beside {
    host: Host,
    /// Where the server listens.
    address: String,
    /// The same as the client reaches it.
    server: String,
}

/// The password that [`Host::token`] sets.
const PASSWORD: &str = "a long enough password";

impl Beside {
    async fn new(more: &str) -> (Self, [String; 2]) {
        let mut host = Host::new();
        host.configure(more);
        // The sign-in pages are asked here without TLS.
        let file = std::fs::read_to_string(host.file()).unwrap();
        let file = file.replace("[server]\n", "[server]\nallow_insecure_cookies = true\n");
        std::fs::write(host.file(), file).unwrap();
        let address = host.serve();
        let mut tokens = Vec::new();
        for (name, scopes) in [
            ("ana", &[Scope::Read, Scope::Admin][..]),
            ("bob", &[Scope::Read, Scope::Session]),
        ] {
            let mut args = vec!["user", "add", name, "--json"];
            args.extend((name == "ana").then_some("--admin"));
            let made = host.json(&args);
            let password = made["one_time_password"].as_str().unwrap();
            tokens.push(host.token(name, password, scopes).await);
        }
        let server = named(address.clone());
        let beside = Self {
            host,
            address,
            server,
        };
        (beside, tokens.try_into().unwrap())
    }

    /// Asks the server as a client with a token: the status, the answer and
    /// the error.
    fn ask(&self, token: &str, args: &[&str]) -> (i32, Value, String) {
        let output = self
            .host
            .command(args)
            .args(["--server", &self.server, "--json"])
            .env("OPENSEAT_STUDIO_TOKEN", token)
            .output()
            .unwrap();
        let body = serde_json::from_slice(&output.stdout).unwrap_or_default();
        (status(&output), body, text(&output.stderr))
    }

    /// Signs in at the page of the server: 303 with a password, 200 with a
    /// one-time password, which has to be changed first.
    fn sign_in(&self, name: &str, password: &str) -> u16 {
        use std::io::{Read, Write};
        let origin = Config::load(&self.host.file()).unwrap().studio_origin();
        let body = format!(
            "method=local&name={name}&password={}",
            password.replace(' ', "+")
        );
        let mut server = std::net::TcpStream::connect(&self.address).unwrap();
        write!(
            server,
            "POST /auth/sign-in HTTP/1.1\r\nhost: studio.localhost\r\norigin: {origin}\r\n\
             content-type: application/x-www-form-urlencoded\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut answer = String::new();
        server.read_to_string(&mut answer).unwrap();
        let (_, status) = answer.split_once(' ').unwrap();
        status[..3].parse().unwrap()
    }

    /// A command that is refused with this code.
    fn refused(&self, args: &[&str], code: &str) {
        let output = self.host.run(args);
        let error = text(&output.stderr);
        assert_eq!(status(&output), 1, "{args:?}: {error}");
        assert!(error.contains(code), "{args:?}: {error}");
    }

    /// A user as the server shows them to an administrator.
    fn shown(&self, token: &str, name: &str) -> Value {
        let (code, list, error) = self.ask(token, &["user", "list", "--name", name]);
        assert_eq!(code, 0, "{error}");
        let id = list["items"][0]["id"].as_str().unwrap();
        let (code, user, error) = self.ask(token, &["user", "get", id]);
        assert_eq!(code, 0, "{error}");
        user
    }

    /// The events of a kind, the newest first, as the server tells them.
    fn events(&self, token: &str, kind: &str) -> Vec<Value> {
        let (code, list, error) = self.ask(token, &["audit", "list", "--kind", kind]);
        assert_eq!(code, 0, "{error}");
        list["items"].as_array().unwrap().clone()
    }
}

/// CLI-06: a user who was disabled beside the running server is refused by
/// it with the token and with the password, and enabling gives back the
/// password alone.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_refuses_whom_a_command_disabled() {
    let (beside, [ana, bob]) = Beside::new("").await;
    let host = &beside.host;
    assert_eq!(beside.ask(&bob, &["whoami"]).0, 0);
    assert_eq!(beside.sign_in("bob", PASSWORD), 303);
    beside.refused(
        &["user", "disable", "ana", "--yes"],
        "role.last_administrator",
    );
    assert_eq!(status(&host.run(&["user", "disable", "bob"])), 2, "unasked");
    assert_eq!(beside.ask(&bob, &["whoami"]).0, 0);

    let user = host.json(&["user", "disable", "bob", "--yes", "--json"]);
    assert!(user["disabled_at"].is_string());
    assert_eq!(beside.ask(&bob, &["whoami"]).0, 3);
    let refused = beside.sign_in("bob", PASSWORD);
    assert!(refused >= 400, "{refused}");

    let user = host.json(&["user", "enable", "bob", "--json"]);
    assert!(user["disabled_at"].is_null());
    assert_eq!(beside.ask(&bob, &["whoami"]).0, 3, "the token stays ended");
    assert_eq!(beside.sign_in("bob", PASSWORD), 303);

    let events = beside.events(&ana, "user.disabled");
    let told: Vec<_> = events
        .iter()
        .filter(|e| e["outcome"] == "success")
        .map(|e| (&e["reason"], &e["detail"]["via"], &e["actor"]["kind"]))
        .collect();
    let told = serde_json::json!(told);
    assert_eq!(
        told,
        serde_json::json!([
            ["enabled", "command", "anonymous"],
            ["disabled", "command", "anonymous"]
        ])
    );
}

/// CLI-06, and AT-ACCS-01-3 for the command: the role decides at the next
/// request to the running server, also for a token that was made before.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_follows_a_role_that_a_command_changed() {
    let (beside, [ana, _]) = Beside::new("").await;
    let host = &beside.host;
    let remove = ["user", "role", "ana", "--remove", "administrator", "--json"];
    beside.refused(&remove, "role.last_administrator");
    let denied = beside.events(&ana, "role.assigned");
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0]["outcome"], "denied");
    assert_eq!(denied[0]["reason"], "role.last_administrator");
    assert_eq!(denied[0]["actor"]["kind"], "anonymous");
    assert_eq!(denied[0]["detail"]["via"], "command");
    let bob = host.json(&["user", "role", "bob", "--add", "administrator", "--json"]);
    assert_eq!(bob["roles"], serde_json::json!(["administrator", "user"]));

    let status_of = |token| beside.ask(token, &["admin", "store", "status"]);
    assert_eq!(status_of(&ana).0, 0);
    assert_eq!(host.json(&remove)["roles"], serde_json::json!(["user"]));
    let (code, _, error) = status_of(&ana);
    assert_eq!(code, 3, "{error}");
    assert!(error.contains("access.denied"), "{error}");
    let (code, me, error) = beside.ask(&ana, &["whoami"]);
    assert_eq!(code, 0, "{error}");
    assert_eq!(me["roles"], serde_json::json!(["user"]));
    host.json(&["user", "role", "ana", "--add", "administrator", "--json"]);
    assert_eq!(status_of(&ana).0, 0);
    // One of the two forms, and one only.
    assert_eq!(status(&host.run(&["user", "role", "ana"])), 2);
}

/// CLI-06: the name that is shown changes at the running server, and an empty
/// one removes it.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_shows_the_name_that_a_command_set() {
    let (beside, [_, bob]) = Beside::new("").await;
    let set = |text: &str| {
        let args = ["user", "set-display-name", "bob", text, "--json"];
        beside.host.json(&args)["display_name"].clone()
    };
    let shown = || beside.ask(&bob, &["whoami"]).1["display_name"].clone();
    assert_eq!(set("Bob B"), "Bob B");
    assert_eq!(shown(), "Bob B");
    let long = "x".repeat(81);
    beside.refused(
        &["user", "set-display-name", "bob", &long],
        "request.invalid",
    );
    assert_eq!(shown(), "Bob B");
    assert!(set("").is_null());
    assert!(shown().is_null());
}

/// CLI-06, SIGN-02: after a reset the running server takes the new one-time
/// password and neither the old password nor a token from before.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_takes_the_password_that_a_command_reset() {
    let (beside, [ana, bob]) = Beside::new("").await;
    assert_eq!(beside.sign_in("bob", PASSWORD), 303);
    let answer = beside
        .host
        .json(&["user", "reset-password", "bob", "--json"]);
    assert_eq!(answer["name"], "bob");
    assert!(answer["one_time_expires_at"].is_string());
    let password = answer["one_time_password"].as_str().unwrap();
    assert_eq!(beside.sign_in("bob", PASSWORD), 401);
    assert_eq!(beside.ask(&bob, &["whoami"]).0, 3);
    assert_eq!(beside.sign_in("bob", password), 200);
    let events = beside.events(&ana, "user.password_changed");
    assert_eq!(events[0]["reason"], "administrator_reset");
    assert_eq!(events[0]["detail"]["via"], "command");
    assert!(!serde_json::to_string(&events).unwrap().contains(password));
    beside.refused(&["user", "reset-password", "nobody"], "request.invalid");
}

/// CLI-06, SIGN-16: a linked name signs in at the running server, and one that
/// was unlinked does not.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_knows_the_name_that_a_command_linked() {
    let (beside, [ana, _]) = Beside::new("").await;
    let host = &beside.host;
    let link = |name: &'static str| {
        [
            "user",
            "link",
            "bob",
            "--method",
            "local",
            "--subject",
            name,
            "--json",
        ]
    };
    beside.refused(&link("ana"), "user.identity_taken");
    let bob = host.json(&link("robert"));
    let logins = bob["login_identities"].as_array().unwrap();
    assert_eq!(logins.len(), 2);
    let old = logins.iter().find(|l| l["account_key"] == "bob").unwrap();
    let old = old["id"].as_str().unwrap();
    assert_eq!(beside.shown(&ana, "bob"), bob);
    assert_eq!(beside.sign_in("robert", PASSWORD), 401, "it has none yet");

    let output = host.run(&["user", "unlink", "bob", "--identity", old]);
    assert_eq!(status(&output), 0, "{}", text(&output.stderr));
    let answer = host.json(&["user", "reset-password", "bob", "--json"]);
    let password = answer["one_time_password"].as_str().unwrap();
    assert_eq!(beside.sign_in("bob", PASSWORD), 401);
    assert_eq!(beside.sign_in("robert", password), 200);
    let events = beside.events(&ana, "user.linked");
    assert_eq!(events[0]["reason"], "unlinked");
    assert_eq!(events[1]["reason"], "linked");
    assert_eq!(events[1]["detail"]["via"], "command");
}

/// AT-ACCS-01-7 and the commands of AT-IDEN-03-7: a person of a directory is
/// made administrator before they ever signed in.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_adds_a_person_of_a_directory() {
    const DANA: &str = "ldap.example.org|c2a96ee88f5a4f3cb5b03c7a8e2a4f11";
    let keys = |dir: &std::path::Path, methods: &str| {
        format!(
            "[auth]\nmethods = [{methods}]\n[auth.ldap]\nurl = \"ldaps://ldap.example.org\"\n\
             bind_dn = \"cn=studio,dc=test\"\nbind_password_file = \"{}/password\"\n\
             user_base = \"dc=test\"\nuser_filter = \"(uid={{username}})\"\n",
            dir.display()
        )
    };
    let administrators = |host: &Host| {
        let output = host.run(&["check", "--json"]);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        probe(&report, "CHK-SIGN-12").clone()
    };
    let mut host = Host::new();
    let password = host.dir.join("password");
    std::fs::write(&password, "for the test").unwrap();
    std::fs::set_permissions(&password, PermissionsExt::from_mode(0o600)).unwrap();
    host.configure(&keys(&host.dir, "\"ldap\""));
    host.serve();
    let told = administrators(&host);
    assert_eq!(told["outcome"], "warning");
    let message = told["message"].as_str().unwrap();
    assert!(
        message.contains("openseat-studio user add --admin"),
        "{message}"
    );

    let add = |name: &'static str, subject: &'static str| {
        [
            "user",
            "add",
            name,
            "--admin",
            "--method",
            "ldap",
            "--subject",
            subject,
            "--json",
        ]
    };
    let refused = |args: &[&str], code: &str| {
        let output = host.run(args);
        assert_eq!(status(&output), 1);
        let error = text(&output.stderr);
        assert!(error.contains(code), "{error}");
    };
    // Neither is what a sign-in writes, so nobody could ever be dana.
    for subject in ["ldap.example.org", "LDAPS://Ldap.example.org:636|3366"] {
        refused(&add("dana", subject), "request.invalid");
    }
    assert_eq!(administrators(&host)["outcome"], "warning");
    let dana = host.json(&add("dana", DANA));
    assert_eq!(dana["login_identities"][0]["method"], "ldap");
    assert_eq!(dana["login_identities"][0]["account_key"], DANA);
    assert!(dana.get("one_time_password").is_none(), "{dana}");
    refused(&add("dana2", DANA), "user.identity_taken");
    assert_eq!(administrators(&host)["outcome"], "ok");

    // Another administrator reads the events at the same store.
    let made = host.json(&["user", "add", "ana", "--admin", "--json"]);
    let password = made["one_time_password"].as_str().unwrap().to_owned();
    let mut server = host.server.take().unwrap();
    // A server that is asked to end gives its lease back.
    let asked = Command::new("kill").arg(server.id().to_string()).status();
    assert!(asked.unwrap().success());
    assert!(server.wait().unwrap().success());
    for left in ["data/serve.lock", "data/agent.sock"] {
        let _ = std::fs::remove_file(host.dir.join(left));
    }
    host.configure(&keys(&host.dir, "\"local\", \"ldap\""));
    let address = host.serve();
    let token = host
        .token("ana", &password, &[Scope::Read, Scope::Admin])
        .await;
    let beside = Beside {
        host,
        server: named(address.clone()),
        address,
    };
    let events = beside.events(&token, "user.created");
    let told: Vec<_> = (events.iter())
        .filter(|e| e["actor"]["kind"] == "anonymous" && e["detail"]["via"] == "command")
        .map(|e| (e["outcome"].as_str().unwrap(), e["reason"].as_str()))
        .collect();
    assert!(
        told.contains(&("denied", Some("user.identity_taken"))),
        "{events:?}"
    );
    // That of ana and that of dana.
    let made = told.iter().filter(|t| t.0 == "success").count();
    assert_eq!(made, 2, "{events:?}");
}

/// AT-IDEN-01-8, the part of the command: it clears the pin that the running
/// server made, and the next start there makes another one. No helper is
/// here, so each start ends after its account is found.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_pins_anew_what_a_command_cleared() {
    let (beside, [ana, bob]) = Beside::new(
        "[lifecycle]\nadopt_wait = \"5s\"\n\
         [[identity.mapping]]\nmethod = \"local\"\nsubject = \"bob\"\naccount = \"nobody\"\n\
         [[profiles]]\nname = \"small\"\n\
         [[presets]]\nname = \"team\"\ntitle = \"Team\"\nbase = \"host\"\n\
         session_types = [\"terminal\"]\nresource_profiles = [\"small\"]\n\
         principals = [\"role:user\"]\n",
    )
    .await;
    let start = || {
        let (code, _, error) = beside.ask(&bob, &["session", "start", "--preset", "team"]);
        assert_ne!(code, 0, "nothing starts without a helper");
        assert!(!error.contains("identity."), "{error}");
    };
    let clear = |backend: &str, reason: &str| {
        let args = [
            "identity",
            "clear-pin",
            "bob",
            "--backend",
            backend,
            "--reason",
            reason,
            "--json",
        ];
        beside.host.run(&args)
    };
    let refused = |output: Output| {
        assert_eq!(status(&output), 1);
        let error = text(&output.stderr);
        assert!(error.contains("request.invalid"), "{error}");
    };
    refused(clear("host", "there is none yet"));
    start();
    start();
    let pinned = beside.events(&ana, "identity.pinned");
    assert_eq!(pinned.len(), 1, "the second start finds the pin");
    assert_eq!(pinned[0]["detail"]["name"], "nobody");

    refused(clear("host", ""));
    refused(clear("host", &"x".repeat(501)));
    refused(clear("other", "test"));
    assert!(beside.events(&ana, "identity.pin_cleared").is_empty());
    let pins = || beside.shown(&ana, "bob")["identity_pins"].clone();
    assert_eq!(pins()[0]["backend"], "host");
    let output = clear("host", "test");
    assert_eq!(status(&output), 0, "{}", text(&output.stderr));
    let user: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(user["name"], "bob");
    // A user without a pin has no such member.
    assert!(user["identity_pins"].is_null() && pins().is_null());
    let cleared = beside.events(&ana, "identity.pin_cleared");
    assert_eq!(cleared.len(), 1);
    assert_eq!(cleared[0]["outcome"], "success");
    assert_eq!(cleared[0]["actor"]["kind"], "anonymous");
    assert!(cleared[0]["actor"]["id"].is_null());
    let detail = &cleared[0]["detail"];
    assert_eq!(detail["via"], "command");
    assert_eq!(detail["note"], "test");
    assert_eq!(detail["uid"], pinned[0]["detail"]["uid"]);
    refused(clear("host", "again"));

    start();
    assert_eq!(beside.events(&ana, "identity.pinned").len(), 2);
}

/// RECN-07: a dry run beside the server ends with 0 also where a backend gives
/// no listing, and says so.
#[test]
fn a_dry_run_says_what_it_could_not_read() {
    let mut host = Host::new();
    let output = host.run(&["reconcile", "--dry-run"]);
    assert_eq!(status(&output), 1, "there is no store yet");
    assert!(!host.dir.join("data").exists());
    host.serve();
    let run = host.json(&["reconcile", "--dry-run", "--json"]);
    assert_eq!(run["mode"], "dry_run");
    assert_eq!(run["backends"][0]["backend"], "host");
    assert_eq!(run["backends"][0]["listing_complete"], false);
    assert!(run["backends"][0]["note"].is_string());
    let output = host.run(&["reconcile", "--dry-run", "--backend", "other"]);
    assert_eq!(status(&output), 1);
    assert!(text(&output.stderr).contains("config.bad_value"));
    assert_eq!(status(&host.run(&["reconcile"])), 2);
}

/// CLI-06: files of another account beside the store would shut out the
/// server, so only the owner of the store may change it.
#[test]
fn another_account_changes_nothing() {
    use std::os::unix::fs::{MetadataExt, chown};
    let mut host = Host::new();
    host.serve();
    let store = host.dir.join("data/studio.db");
    if chown(&store, Some(65_534), None).is_err() {
        eprintln!("not tried: only root can give a file away");
        return;
    }
    let output = host.run(&["user", "add", "ana"]);
    assert_eq!(status(&output), 2, "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("65534"));
    assert_eq!(std::fs::metadata(store).unwrap().uid(), 65_534);
}

/// HOST-04, HLPR-05: root is given up for the account of the server. The test
/// has the files with the account in a mount namespace of its own.
#[test]
fn check_as_root_goes_on_as_the_server() {
    let host = Host::new();
    let files = [
        (
            "passwd",
            "root:x:0:0:root:/root:/bin/sh\nopenseat-studio:x:4711:4712::/:/bin/false\n",
        ),
        (
            "group",
            "root:x:0:\nopenseat-studio:x:4712:\nextra:x:4713:openseat-studio\n",
        ),
    ];
    for (name, lines) in files {
        std::fs::write(host.dir.join(name), lines).unwrap();
    }
    let data = host.dir.join("data");
    for dir in [&data, &host.dir.join("keys")] {
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        if std::os::unix::fs::chown(dir, Some(4711), Some(4712)).is_err() {
            eprintln!("not tried: only root can give up root");
            return;
        }
    }
    let run = |more: &str| {
        // Whoever runs the tests may have left files open too.
        let script = format!(
            "exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-; mount --bind {0}/passwd /etc/passwd && mount --bind {0}/group /etc/group && exec {1} check --json --config {0}/studio.toml {more}",
            host.dir.display(),
            env!("CARGO_BIN_EXE_openseat-studio"),
        );
        Command::new("unshare")
            .args(["--mount", "sh", "-c", &script])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let output = run("");
    if text(&output.stderr).contains("unshare failed") {
        eprintln!("not tried: this host has no mount namespaces");
        return;
    }
    let report: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", text(&output.stderr)));
    // The directory is good for uid 4711 only, and the helper was asked.
    assert_eq!(probe(&report, "CHK-CFG-06")["outcome"], "ok", "{report}");
    let helper = probe(&report, "CHK-HOST-01").to_string();
    assert!(helper.contains("launcher.unavailable"), "{helper}");
    // What the shell has left open would go with it.
    let output = run("9</dev/null");
    assert_eq!(status(&output), 1);
    assert_eq!(text(&output.stdout), "");
    assert!(
        text(&output.stderr).contains("9>&-"),
        "{}",
        text(&output.stderr)
    );
}

/// AT-AUTH-05-3, AT-IDEN-04-1, AT-ACCS-01-5: a sign-in that breaks a rule is
/// told by its probe with the line, and the server does not start with it.
#[test]
fn a_sign_in_that_breaks_a_rule_stops_the_start() {
    let host = Host::new();
    let provider = |more: &str| {
        format!(
            "[auth]\nmethods = [\"local\", \"oidc\"]\n[auth.oidc]\n\
             issuer = \"https://idp.example.org\"\nclient_id = \"studio\"\n\
             client_secret_file = \"/nowhere\"\n{more}"
        )
    };
    let claim = |name: &str| {
        provider(&format!(
            "posix_name_from = \"attribute\"\nposix_name_claim = \"{name}\"\n"
        ))
    };
    let map = |group: &str, role: &str| {
        provider(&format!(
            "[[auth.oidc.group_map]]\ngroup = \"{group}\"\nrole = \"{role}\"\n"
        ))
    };
    let header = "[auth]\nmethods = [\"header\", \"local\"]\n[auth.header]\n\
                  proxy_secret_file = \"/nowhere\"\n";
    for (more, id, key) in [
        (header.to_owned(), "CHK-SIGN-06", "auth.methods"),
        (claim("Email"), "CHK-SIGN-10", "posix_name_claim"),
        (claim("MAIL"), "CHK-SIGN-10", "posix_name_claim"),
        (map("admins", "auditor"), "CHK-SIGN-12", "role"),
        (map("", "administrator"), "CHK-SIGN-12", "group"),
    ] {
        host.configure(&more);
        let check = host.run(&["check", "--json"]);
        assert_eq!(status(&check), 1, "{more}");
        let report: Value = serde_json::from_slice(&check.stdout).unwrap();
        let probes = report["probes"].as_array().unwrap();
        let probe = probes.iter().find(|p| p["id"] == id).unwrap();
        assert_eq!(probe["outcome"], "problem");
        let told = probe["message"].as_str().unwrap();
        for word in ["config.bad_value", key, "line "] {
            assert!(told.contains(word), "{word}: {told}");
        }
        let serve = host.run(&["serve"]);
        assert_eq!(status(&serve), 1);
        let told = text(&serve.stderr) + &text(&serve.stdout);
        assert!(
            told.contains("config.bad_value") && told.contains(key),
            "{told}"
        );
        // It got nowhere near a port.
        assert!(!host.dir.join("data/serve.lock").exists());
    }
}

/// The command that keeps a network test says what is wrong with its use, and
/// writes nothing then.
#[test]
fn a_network_test_is_recorded_for_a_cluster_alone() {
    let mut host = Host::new();
    host.serve();
    let file = host.dir.join("result");
    std::fs::write(&file, "{}\n").unwrap();
    let file = file.to_str().unwrap();
    let record = |backend, more: &[&str]| {
        let args = ["backend", "record-network-evidence", backend, "--result"];
        host.run(&[&args[..], more].concat())
    };
    // `host` is the systemd backend of this server.
    for backend in ["host", "nowhere"] {
        let output = record(backend, &[file, "--cni", "calico/3.31"]);
        assert_eq!(status(&output), 1);
        assert!(text(&output.stderr).contains("config.bad_value"));
    }
    // Nobody is there to answer a question.
    let output = record("host", &[file]);
    assert_eq!(status(&output), 2);
    assert!(text(&output.stderr).contains("--cni"));
    let output = record("host", &["/nowhere/result", "--cni", "calico/3.31"]);
    assert_eq!(status(&output), 2);
    let output = host.run(&[
        "--server",
        "https://a.example",
        "backend",
        "record-network-evidence",
        "host",
        "--result",
        file,
    ]);
    assert_eq!(status(&output), 2);
}
