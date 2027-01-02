//! The built program with its state in Postgres.
//!
//! These need a server, as the tests of the store do: see `database.rs`.

use super::*;
use database::Database;
use std::os::unix::fs::PermissionsExt;

#[path = "database.rs"]
pub mod database;

/// The shortest life of a lease, so that a crash is noticed soon.
const SHORT: &str = "[lifecycle]\nlease_ttl = \"6s\"\n";

impl Database {
    /// A host of a server that keeps its state here.
    pub fn host(&self, more: &str) -> Host {
        let mut host = Host::new();
        let file = host.dir.join("store-url");
        write_secret(&file, &self.url());
        host.store = format!("kind = \"postgres\"\nurl_file = \"{}\"", file.display());
        host.configure(more);
        host
    }
}

fn write_secret(file: &std::path::Path, text: &str) {
    std::fs::write(file, text).unwrap();
    std::fs::set_permissions(file, PermissionsExt::from_mode(0o600)).unwrap();
}

fn log(host: &Host) -> String {
    std::fs::read_to_string(host.dir.join("log")).unwrap()
}

fn listens(host: &Host) -> Option<String> {
    let address = std::fs::read_to_string(host.dir.join("data/serve.lock")).ok()?;
    let address = address.trim().to_owned();
    std::net::TcpStream::connect(&address).ok().map(|_| address)
}

/// Waits for `what`, and gives how long it took.
fn until(what: &str, host: &Host, limit: u64, done: impl Fn() -> bool) -> Duration {
    let began = Instant::now();
    while !done() {
        assert!(
            began.elapsed() < Duration::from_secs(limit),
            "{what}: {}",
            log(host)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    began.elapsed()
}

fn stop(host: &mut Host, signal: rustix::process::Signal) {
    let mut server = host.server.take().unwrap();
    let pid = rustix::process::Pid::from_child(&server);
    rustix::process::kill_process(pid, signal).unwrap();
    server.wait().unwrap();
}

fn name_of(server: &str, host: &Host, token: &str) -> Option<String> {
    let output = host
        .command(&["whoami", "--server", server, "--json"])
        .env("OPENSEAT_STUDIO_TOKEN", token)
        .output()
        .unwrap();
    let body: Value = serde_json::from_slice(&output.stdout).ok()?;
    body["name"].as_str().map(str::to_owned)
}

/// The parts of AT-DEPL-05-2, AT-DEPL-05-3 and AT-DEPL-05-4 that are of the
/// store: of two servers one serves, and the other opens no port, says why
/// and takes over after a stop and after a crash. A token of the one is good
/// at the other.
#[tokio::test(flavor = "multi_thread")]
async fn at_depl_05_2_of_two_servers_one_serves_and_the_other_takes_over() {
    let Some(database) = Database::new().await else {
        return;
    };
    let mut one = database.host(SHORT);
    let first = named(one.serve());
    let made = one.json(&["user", "add", "ana", "--admin", "--json"]);
    let password = made["one_time_password"].as_str().unwrap().to_owned();
    let token = one
        .token("ana", &password, &[Scope::Read, Scope::Admin])
        .await;
    assert_eq!(name_of(&first, &one, &token).as_deref(), Some("ana"));

    // One that has other keys than the first does not make any beside the
    // store. It needs those of the first.
    let mut two = database.host(SHORT);
    let refused = two.run(&["serve"]);
    assert_eq!(status(&refused), 1);
    assert!(text(&refused.stderr).contains("config.secret_file_missing"));
    for key in ["signing.key", "secret-1.key"] {
        let key = PathBuf::from("keys").join(key);
        write_secret(
            &two.dir.join(&key),
            &std::fs::read_to_string(one.dir.join(&key)).unwrap(),
        );
    }

    two.begin();
    // It says so at once, and again after each life of a lease.
    let told = |host: &Host| log(host).matches("store.lease_held").count();
    until("the first word", &two, 10, || told(&two) == 1);
    until("the second word", &two, 12, || told(&two) == 2);
    assert!(listens(&two).is_none(), "a server that waits opens no port");
    // A probe that asks whether it lives lets it wait (TOPO-02).
    let health = |host: &Host| (probed(host, "live"), probed(host, "ready"));
    assert_eq!(health(&two), (Some(200), Some(503)));
    assert_eq!(health(&one), (Some(200), Some(200)));
    assert!(!two.dir.join("data/agent.sock").exists());
    assert_eq!(name_of(&first, &one, &token).as_deref(), Some("ana"));

    // An orderly stop gives the lease back: the next look is a third of its
    // life away at most.
    stop(&mut one, rustix::process::Signal::TERM);
    assert!(listens(&one).is_none());
    until("the takeover", &two, 5, || listens(&two).is_some());
    let second = named(listens(&two).unwrap());
    assert_eq!(name_of(&second, &two, &token).as_deref(), Some("ana"));

    // A crash does not, so the lease has to run out first.
    one.begin();
    until("the wait", &one, 10, || told(&one) == 1);
    stop(&mut two, rustix::process::Signal::KILL);
    let took = until("the second takeover", &one, 12, || listens(&one).is_some());
    assert!(took > Duration::from_secs(1), "{took:?}");
    let third = named(listens(&one).unwrap());
    assert_eq!(name_of(&third, &one, &token).as_deref(), Some("ana"));

    // A server that waits ends when it is asked to.
    two.begin();
    until("the last wait", &two, 10, || told(&two) == 1);
    stop(&mut two, rustix::process::Signal::TERM);
    assert!(log(&two).contains("the server has stopped"));
    database.is_not_in(&(log(&one) + &log(&two)));
}

/// Passes connections to an address of this machine on to the database, so
/// that it is reached over a network. `None` where the machine has none.
fn over_a_network(database: &str) -> Option<std::net::SocketAddr> {
    // Nothing is sent: the system only says which address it would send from.
    let from = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    from.connect("192.0.2.1:9").ok()?;
    let own = from.local_addr().ok().filter(|a| !a.ip().is_loopback())?;
    let listener = std::net::TcpListener::bind((own.ip(), 0)).ok()?;
    let address = listener.local_addr().ok()?;
    let database = database.to_owned();
    std::thread::spawn(move || {
        for near in listener.incoming() {
            let near = near.unwrap();
            let far = std::net::TcpStream::connect(&database).unwrap();
            let ways = [
                (near.try_clone().unwrap(), far.try_clone().unwrap()),
                (far, near),
            ];
            for (mut from, mut to) in ways {
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(std::net::Shutdown::Both);
                });
            }
        }
    });
    Some(address)
}

/// AT-DEPL-03-1: a connection over a network that is not checked in full
/// works, and the start and `check` say what is not proved.
#[tokio::test(flavor = "multi_thread")]
async fn at_depl_03_1_a_weak_connection_is_told() {
    let Some(database) = Database::new().await else {
        return;
    };
    let Some(address) = over_a_network(database.address()) else {
        eprintln!("SKIPPED, this machine has no address of a network");
        return;
    };
    let mut host = database.host("");
    let file = host.dir.join("store-url");
    let give = |mode: &str| {
        let Database { name, password, .. } = &database;
        let url = format!("postgres://{name}:{password}@{address}/{name}{mode}");
        write_secret(&file, &url);
    };
    let ca = std::env::var("OPENSEAT_TEST_POSTGRES_CA").ok();
    let mut modes = vec![("?sslmode=disable".to_owned(), "not encrypted")];
    if let Some(ca) = &ca {
        modes.extend([
            ("?sslmode=require".to_owned(), "nothing proves"),
            (
                format!("?sslmode=require&sslrootcert={ca}"),
                "gave to another host",
            ),
            (
                format!("?sslmode=verify-ca&sslrootcert={ca}"),
                "gave to another host",
            ),
        ]);
    }
    for (mode, weak) in modes {
        give(&mode);
        host.serve();
        assert!(log(&host).contains(weak), "{mode}: {}", log(&host));
        stop(&mut host, rustix::process::Signal::TERM);
        let output = host.run(&["check", "--json"]);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let probe = probe(&report, "CHK-CFG-07");
        assert_eq!(probe["outcome"], "warning", "{mode}: {probe}");
        assert!(probe["message"].as_str().unwrap().contains(weak), "{probe}");
        database.is_not_in(&(log(&host) + &report.to_string()));
    }
    // Without a mode, and with each that goes on in plain text unseen.
    for (mode, code) in [
        ("", "store.unavailable"),
        ("?sslmode=verify-full", "store.unavailable"),
        ("?sslmode=prefer", "config.bad_value"),
        ("?sslmode=allow", "config.bad_value"),
        ("?sslmood=x", "config.bad_value"),
    ] {
        give(mode);
        let output = host.run(&["serve"]);
        let said = text(&output.stderr);
        assert_eq!(status(&output), 1, "{mode}: {said}");
        assert!(said.contains(code), "{mode}: {said}");
        assert!(!said.contains("sslmood"), "{said}");
        database.is_not_in(&said);
    }
}

/// With two connections reads wait for changes, and the start and `check` say
/// so.
#[tokio::test(flavor = "multi_thread")]
async fn a_number_of_connections_that_makes_reads_wait_is_told() {
    let Some(database) = Database::new().await else {
        return;
    };
    let mut host = database.host("");
    host.store.push_str("\nmax_connections = 2");
    host.configure("");
    host.serve();
    let told = "reads wait for changes";
    assert!(log(&host).contains(told), "{}", log(&host));
    stop(&mut host, rustix::process::Signal::TERM);
    let output = host.run(&["check", "--json"]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let probe = probe(&report, "CHK-CFG-07");
    assert_eq!(probe["outcome"], "warning", "{probe}");
    assert!(probe["message"].as_str().unwrap().contains(told), "{probe}");
}

/// AT-DEPL-05-7 on Postgres.
#[tokio::test(flavor = "multi_thread")]
async fn at_depl_05_7_a_server_with_other_keys_never_serves() {
    let Some(database) = Database::new().await else {
        return;
    };
    let hosts = (database.host(SHORT), database.host(SHORT));
    keys_belong_to_the_store(hosts.0, hosts.1).await;
}

/// AT-DEPL-05-7, two first starts at one moment: they make a set of keys each. One of them serves,
/// and the other ends as soon as it can know, with a word on what to do.
#[tokio::test(flavor = "multi_thread")]
async fn at_depl_05_7_of_two_first_starts_the_one_with_other_keys_ends() {
    let Some(database) = Database::new().await else {
        return;
    };
    let mut hosts = [database.host(SHORT), database.host(SHORT)];
    for host in &mut hosts {
        host.begin();
    }
    let began = Instant::now();
    let loser = loop {
        assert!(began.elapsed() < Duration::from_secs(20), "both go on");
        let ended = hosts
            .iter_mut()
            .position(|h| h.server.as_mut().unwrap().try_wait().unwrap().is_some());
        if let Some(ended) = ended {
            break ended;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let ended = hosts[loser].server.take().unwrap().wait().unwrap();
    assert_eq!(ended.code(), Some(1));
    let said = log(&hosts[loser]);
    assert!(said.contains("store.keys_differ"), "{said}");
    assert!(
        said.contains("another secret-1.key and signing.key"),
        "{said}"
    );
    let winner = &hosts[1 - loser];
    until("the other", winner, 10, || {
        probed(winner, "ready") == Some(200)
    });

    // `check` says it beside the running server, and a start says it too.
    let report = hosts[loser].run(&["check", "--json"]);
    let report: Value = serde_json::from_slice(&report.stdout).unwrap();
    let probe = probe(&report, "CHK-CFG-06");
    assert_eq!(probe["outcome"], "problem", "{probe}");
    let output = hosts[loser].run(&["serve"]);
    assert_eq!(status(&output), 1);
    // Nothing from which a key could be found is shown or stored.
    let config = Config::load(&winner.file()).unwrap();
    let store = AnyStore::open_beside(&config.store).await.unwrap();
    let stored = store.shared().key_fingerprint().await.unwrap().unwrap();
    store.close().await;
    for host in &hosts {
        for key in ["signing.key", "secret-1.key"] {
            let key = std::fs::read_to_string(host.dir.join("keys").join(key)).unwrap();
            for shown in [&stored, &said, &log(host), &report.to_string()] {
                assert!(!shown.contains(key.trim()), "a key is shown");
            }
        }
    }

    // With the keys of the other it waits as any second server does.
    for key in ["signing.key", "secret-1.key"] {
        let key = PathBuf::from("keys").join(key);
        let text = std::fs::read_to_string(hosts[1 - loser].dir.join(&key)).unwrap();
        write_secret(&hosts[loser].dir.join(&key), &text);
    }
    hosts[loser].begin();
    let waits = &hosts[loser];
    until("the wait", waits, 10, || {
        log(waits).contains("store.lease_held")
    });
    assert_eq!(probed(waits, "live"), Some(200));
    assert_eq!(probed(waits, "ready"), Some(503));
}

/// A server whose connections end goes on with new ones. While there is no
/// database it stops serving before its lease ends, and serves again after.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_database_is_found_again() {
    let Some(database) = Database::new().await else {
        return;
    };
    let mut host = database.host(SHORT);
    let server = named(host.serve());
    let made = host.json(&["user", "add", "ana", "--admin", "--json"]);
    let password = made["one_time_password"].as_str().unwrap().to_owned();
    let token = host.token("ana", &password, &[Scope::Read]).await;

    database.cut(true).await;
    until("a new connection", &host, 5, || {
        name_of(&server, &host, &token).is_some()
    });
    assert!(!log(&host).contains("lost the lease"));

    database.cut(false).await;
    until("the end of serving", &host, 10, || listens(&host).is_none());
    assert_eq!(probed(&host, "live"), Some(200));
    assert_eq!(probed(&host, "ready"), Some(503));
    until("the reason", &host, 15, || {
        log(&host).contains("lost the lease")
    });
    assert!(host.server.as_mut().unwrap().try_wait().unwrap().is_none());
    database.cut(true).await;
    until("serving again", &host, 15, || listens(&host).is_some());
    let server = named(listens(&host).unwrap());
    assert_eq!(name_of(&server, &host, &token).as_deref(), Some("ana"));
    database.is_not_in(&log(&host));
}

/// CHK-CFG-02, CHK-CFG-07 and CHK-OPS-01, and what a start says of the same
/// mistakes. The password is in no output, argument or variable.
#[tokio::test(flavor = "multi_thread")]
async fn check_tells_what_a_start_would_find() {
    let Some(database) = Database::new().await else {
        return;
    };
    let mut host = database.host("");
    let check = |host: &Host| {
        let output = host.run(&["check", "--json"]);
        database.is_not_in(&(text(&output.stdout) + &text(&output.stderr)));
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let message = |report: &Value, id: &str| {
        let probe = probe(report, id);
        format!("{}: {}", probe["outcome"], probe["message"])
    };
    let start_fails = |host: &Host, code: &str| {
        let output = host.run(&["serve"]);
        let said = text(&output.stderr);
        assert_eq!(status(&output), 1, "{said}");
        assert!(said.contains(code), "{code}: {said}");
        database.is_not_in(&said);
    };

    let report = check(&host);
    assert_eq!(
        message(&report, "CHK-CFG-07"),
        "\"ok\": \"store postgres: will be created at first start\""
    );
    assert!(message(&report, "CHK-CFG-02").contains("secret store.url_file: ok"));
    let output = host.run(&["user", "add", "ana"]);
    assert_eq!(status(&output), 1);
    assert!(text(&output.stderr).contains("store."), "there is no store");

    host.serve();
    let server = host.server.as_ref().unwrap().id();
    for file in ["cmdline", "environ"] {
        let shown = std::fs::read(format!("/proc/{server}/{file}")).unwrap();
        database.is_not_in(&String::from_utf8_lossy(&shown));
    }
    let report = check(&host);
    assert_eq!(
        message(&report, "CHK-CFG-07"),
        "\"ok\": \"store postgres: reachable and writable\""
    );
    assert!(message(&report, "CHK-OPS-01").contains("store: postgres, schema"));
    stop(&mut host, rustix::process::Signal::TERM);
    database.is_not_in(&log(&host));

    // The wrong mode: nothing is sent.
    let file = host.dir.join("store-url");
    std::fs::set_permissions(&file, PermissionsExt::from_mode(0o640)).unwrap();
    let report = check(&host);
    assert!(message(&report, "CHK-CFG-02").starts_with("\"problem\""));
    assert!(message(&report, "CHK-CFG-07").starts_with("\"problem\""));
    start_fails(&host, "config.secret_file_mode");
    let output = host.run(&["user", "add", "ana"]);
    assert!(text(&output.stderr).contains("config.secret_file_mode"));

    // A database that answers nobody.
    write_secret(&file, &database.url());
    database.cut(false).await;
    let report = check(&host);
    assert_eq!(
        message(&report, "CHK-CFG-07"),
        "\"problem\": \"store postgres: the database did not accept a connection (store.unavailable)\""
    );
    assert!(message(&report, "CHK-OPS-01").starts_with("\"not_attempted\""));
    start_fails(&host, "store.unavailable");

    // A word that is no address.
    write_secret(
        &file,
        &format!("mysql://ana:{}@db/studio", database.password),
    );
    assert!(message(&check(&host), "CHK-CFG-07").contains("config.bad_value"));
    start_fails(&host, "config.bad_value");
}
