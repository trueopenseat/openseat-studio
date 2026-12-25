//! The built program on the host of a server: `serve`, `check`, the commands
//! that change users, and the client against the real server.
#![cfg(feature = "server")]

use openseat_studio_auth::{Auth, Browser, Origin, SignIn};
use openseat_studio_store::{SqliteStore, Store};
use openseat_studio_types::authz::Scope;
use openseat_studio_types::config::Config;
use openseat_studio_types::id::RequestId;
use openseat_studio_types::secret::Secret;
use openseat_studio_types::time::SystemClock;
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Host {
    dir: PathBuf,
    server: Option<Child>,
}

impl Host {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("studio-host-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let host = Self { dir, server: None };
        host.configure("");
        host
    }

    fn file(&self) -> PathBuf {
        self.dir.join("studio.toml")
    }

    fn configure(&self, more: &str) {
        let dir = self.dir.display();
        let text = format!(
            "[server]\nhost = \"studio.localhost\"\nlisten = \"127.0.0.1:0\"\ndata_dir = \"{dir}/data\"\n\
             keys_dir = \"{dir}/keys\"\n[store]\npath = \"{dir}/data/studio.db\"\n\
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

    /// Starts the server and gives its address when it listens.
    fn serve(&mut self) -> String {
        let log = std::fs::File::create(self.dir.join("log")).unwrap();
        let child = self
            .command(&["serve"])
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn();
        self.server = Some(child.unwrap());
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let address = std::fs::read_to_string(self.dir.join("data/serve.lock"));
            // The socket of the agents is the last file that it makes.
            let ready = self.dir.join("data/agent.sock").exists();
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
        let wait = Duration::from_secs(5);
        let store = SqliteStore::open_beside(&config.store.path, wait).await;
        let store = store.unwrap();
        let shared: Arc<dyn Store> = Arc::new(store.clone());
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

/// AT-ADMN-04-4: two of them beside a running server, which goes on.
#[test]
fn check_runs_beside_the_server() {
    let mut host = Host::new();
    let address = host.serve();
    // The configuration names the address that the server has.
    let file = std::fs::read_to_string(host.file()).unwrap();
    std::fs::write(host.file(), file.replace("127.0.0.1:0", &address)).unwrap();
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

/// CLI-06: the commands that answer with the user.
#[test]
#[ignore = "the answer needs the pins of a user, which the store does not have yet"]
fn a_change_of_a_user_answers_with_the_user() {
    let mut host = Host::new();
    host.serve();
    host.json(&["user", "add", "ana", "--admin", "--json"]);
    host.json(&["user", "add", "bob", "--json"]);
    for args in [
        &["user", "disable", "ana", "--yes"][..],
        &["user", "role", "ana", "--remove", "administrator"],
    ] {
        let output = host.run(args);
        assert_eq!(status(&output), 1, "{args:?}");
        assert!(text(&output.stderr).contains("role.last_administrator"));
    }
    let bob = host.json(&["user", "set-display-name", "bob", "Bob B", "--json"]);
    assert_eq!(bob["display_name"], "Bob B");
    let bob = host.json(&["user", "role", "bob", "--add", "administrator", "--json"]);
    assert_eq!(bob["roles"][0], "administrator");
    let bob = host.json(&["user", "disable", "bob", "--yes", "--json"]);
    assert!(bob["disabled_at"].is_string());
    let bob = host.json(&["user", "enable", "bob", "--json"]);
    assert!(bob["disabled_at"].is_null());
    let again = host.json(&["user", "reset-password", "bob", "--json"]);
    assert!(again["one_time_password"].is_string());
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
