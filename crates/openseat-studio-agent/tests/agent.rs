//! The whole agent as a process, against the server's side of the channel.

mod common;

use common::*;
use openseat_studio_types::agent::{
    AgentFrame, BootstrapFile, CANARY_TOKEN, CanaryAttempt, CanaryMemory, CanaryReport, Close,
    ExitReason, LogRing, PortListener, PtyTarget, Rotation, ServerFrame, StreamTarget,
};
use openseat_studio_types::api::LogLineView;
use openseat_studio_types::id::RequestId;
use openseat_studio_types::launcher::{
    Bridge, BusyProbe, BusyRule, FileRule, Inject, Listen, PlanFile,
};
use openseat_studio_types::names::PRODUCT_OOM_SCORE;
use openseat_studio_types::secret::{AgentSecretKind, Secret};
use openseat_studio_types::time::{Clock, SystemClock};
use openseat_studio_types::units::Duration as Span;
use rustix::process::Signal;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// The product, when a plan of these tests starts this program. An ordinary
/// run of the tests passes it.
#[test]
fn product() {
    run_product();
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// How soon the kernel ends a process when memory runs out.
fn oom_score(pid: i32) -> i32 {
    let text = std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj")).unwrap();
    text.trim().parse().unwrap()
}

/// AT-LNCH-07-1: the agent has to outlive what it started.
fn goes_before(agent: i32, pid: i32) {
    let wanted = (oom_score(agent) + PRODUCT_OOM_SCORE).min(1000);
    assert_eq!(oom_score(pid), wanted);
}

fn log(source: LogRing) -> StreamTarget {
    StreamTarget::Log {
        source,
        tail_bytes: 1 << 20,
        follow: false,
    }
}

/// AT-SESS-11-1, AT-SESS-06-4 and AT-PRXY-04-1, the part of the agent: from
/// the dial to the end of a session.
#[tokio::test]
async fn a_session_from_its_start_to_its_stop() {
    let host = Host::new();
    let server = host.listen();
    let mut agent = host.start();
    let left = host.home.join("left");
    let mut plan = host.plan(&[("PRODUCT_LEAVES", left.to_str().unwrap())]);
    plan.files.push(PlanFile {
        path: host.dir.join("made/for/settings"),
        mode: "0640".into(),
        content: "a = 1\n".into(),
        rule: FileRule::Replace,
    });

    let greeting = server.accept().await;
    assert_eq!(greeting.bearer, host.material.launch_token.expose());
    assert_eq!(greeting.hello.session_id, host.material.session_id);
    assert_eq!(greeting.hello.generation, 1);
    assert_eq!(greeting.hello.handle, host.material.handle);
    assert_eq!(greeting.hello.protocol_versions, [1]);
    assert!(!greeting.hello.has_plan);
    let mut channel = greeting.welcome(&welcome(true)).await;
    channel.send(ServerFrame::Plan(Box::new(plan))).await;
    channel.ready().await;
    let tasks = format!("/proc/{}/task", agent.pid());
    let children: Vec<i32> = std::fs::read_dir(tasks)
        .unwrap()
        .filter_map(|t| std::fs::read_to_string(t.ok()?.path().join("children")).ok())
        .flat_map(|t| {
            t.split_whitespace()
                .map(|p| p.parse().unwrap())
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(!children.is_empty());
    children
        .iter()
        .for_each(|pid| goes_before(agent.pid(), *pid));

    let credential = host.dir.join("agent.credential");
    let secret = channel.credential.clone().unwrap();
    assert_eq!(
        std::fs::read_to_string(&credential).unwrap(),
        secret.expose()
    );
    assert_eq!(mode(&credential), 0o600);
    assert_eq!(mode(&host.product_socket()), 0o600);
    assert_eq!(mode(&host.dir.join("made/for/settings")), 0o640);
    assert_eq!(mode(&host.dir.join("made/for")), 0o700);
    if is_root() {
        assert!(connect_as_other(&host.product_socket()).is_err());
    }

    let answer = channel.get(unix(&host.product_socket()), "/x").await;
    assert!(answer.contains("GET /x HTTP/1.1"), "{answer}");

    // The output of the product is in its own ring and nowhere else.
    let mut stream = channel.open(log(LogRing::Runtime)).await.unwrap();
    let output = read_all(&mut stream).await;
    let lines: Vec<LogLineView> = output
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let stream_of = |text: &str| {
        let line = lines.iter().find(|l| l.text == text);
        line.map(|l| l.stream.as_str())
    };
    assert_eq!(stream_of("marked line of the product"), Some("stdout"));
    assert_eq!(stream_of("marked error of the product"), Some("stderr"));
    let mut stream = channel.open(log(LogRing::Agent)).await.unwrap();
    let own = read_all(&mut stream).await;
    assert!(own.contains("The product is ready"));

    // A report of the listeners, and one of the activity.
    let socket = host.product_socket();
    channel
        .frame("the socket among the listeners", |f| match f {
            AgentFrame::Ports(p) => p
                .listeners
                .iter()
                .any(|l| matches!(l, PortListener::Unix { path, .. } if *path == socket))
                .then_some(()),
            _ => None,
        })
        .await;
    channel
        .frame("a report of activity", |f| match f {
            AgentFrame::Activity(a) if a.last_stream_activity_at.is_some() => Some(()),
            _ => None,
        })
        .await;

    let left: i32 = std::fs::read_to_string(left)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(runs(left));
    channel.stop().await;
    let ended = channel.ended().await;
    assert!(
        ended.iter().any(|f| matches!(f, AgentFrame::Exit(e)
            if e.signal.as_deref() == Some("SIGTERM") && e.code.is_none() && e.reason.is_none())),
        "{ended:?}"
    );
    assert!(matches!(ended.last(), Some(AgentFrame::Close(c)) if c.code == "normal"));
    assert_eq!(agent.exit().await.code(), Some(0));
    assert!(
        !runs(left),
        "a process that left its parent outlived the stop"
    );
    assert!(!credential.exists());

    for text in [own, agent.log()] {
        assert!(!text.contains("marked"), "a line of the product: {text}");
        assert!(!text.contains("oss_ag"), "a secret: {text}");
    }
}

/// INV-AGNT-02, NT-AGNT-02a.
#[tokio::test]
async fn the_agent_does_not_run_as_root() {
    if !is_root() {
        eprintln!("skipped: only root can start a program as root");
        return;
    }
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_openseat-studio-agent"))
        .env_clear()
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(78));
}

/// AT-SESS-11-5 and AT-SESS-11-6, the part of the agent: a lost connection
/// comes back with the credential, and the product is not started again.
#[tokio::test]
async fn a_lost_connection_comes_back_and_the_product_stays() {
    let host = Host::new();
    let server = host.listen();
    let mut agent = host.start();
    let left = host.home.join("left");
    let plan = host.plan(&[("PRODUCT_LEAVES", left.to_str().unwrap())]);
    let mut channel = server.admit(plan.clone()).await;
    channel.ready().await;
    let first = std::fs::read_to_string(&left).unwrap();
    let secret = channel.credential.clone().unwrap();
    let last = channel.last_seq;
    drop(channel);

    // The server has not noticed the end of the old connection yet.
    assert_eq!(server.refuse(409).await, secret.expose());
    let greeting = server.accept().await;
    assert_eq!(greeting.bearer, secret.expose());
    assert!(greeting.hello.has_plan);
    let mut channel = greeting.welcome(&welcome(false)).await;
    channel.last_seq = last;
    channel.ready().await;
    // A second plan starts nothing.
    channel.send(ServerFrame::Plan(Box::new(plan))).await;

    let next = credential();
    channel
        .send(ServerFrame::RotateCredential(Box::new(Rotation {
            credential: next.clone(),
            valid_from: SystemClock.now(),
        })))
        .await;
    channel
        .frame("the acknowledgement", |f| {
            matches!(f, AgentFrame::CredentialAck {}).then_some(())
        })
        .await;
    assert_eq!(std::fs::read_to_string(&left).unwrap(), first);
    let file = host.dir.join("agent.credential");
    assert_eq!(std::fs::read_to_string(file).unwrap(), next.secret.expose());
    drop(channel);

    // A revoked credential ends the session at once.
    let left: i32 = first.trim().parse().unwrap();
    assert!(runs(left));
    assert_eq!(server.refuse(401).await, next.secret.expose());
    assert_eq!(agent.exit().await.code(), Some(1));
    assert!(!runs(left));
}

/// An agent that was started again uses the credential of its file.
#[tokio::test]
async fn an_agent_that_starts_again_uses_its_credential() {
    let host = Host::new();
    let server = host.listen();
    let agent = host.start();
    let mut channel = server.accept().await.welcome(&welcome(true)).await;
    channel
        .frame("a heartbeat", |f| {
            matches!(f, AgentFrame::Heartbeat(_)).then_some(())
        })
        .await;
    let secret = channel.credential.clone().unwrap();
    agent.signal(Signal::KILL);
    drop((agent, channel));
    let _agent = host.start();
    let greeting = server.accept().await;
    assert_eq!(greeting.bearer, secret.expose());
    assert!(!greeting.hello.has_plan);
}

/// AT-SESS-11-2, the part of the agent: a launch token that was replaced.
#[tokio::test]
async fn a_replaced_launch_token_is_read_again() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let old = server.refuse(401).await;
    assert_eq!(old, host.material.launch_token.expose());
    let mut file = BootstrapFile::from(&host.material);
    file.launch_token = AgentSecretKind::Launch.random().unwrap();
    // It was read at once after the refusal, so one more is spent.
    server.refuse(401).await;
    host.place(&file);
    server.refuse(401).await;
    assert_eq!(server.refuse(401).await, file.launch_token.expose());
}

/// AT-SESS-11-4, the part of the agent: refusals after the upgrade.
#[tokio::test]
async fn a_refusal_in_a_close_frame_is_final() {
    let host = Host::new();
    let server = host.listen();
    let mut agent = host.start();
    let refused = Close {
        code: "agent.wrong_session".into(),
        reason: "no".into(),
    };
    server
        .accept()
        .await
        .answer(ServerFrame::Close(refused))
        .await;
    assert_eq!(agent.exit().await.code(), Some(1));
}

/// A restart of the server: `normal` in a `close` frame is no refusal.
#[tokio::test]
async fn an_agent_comes_back_after_a_normal_close_and_after_silence() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let mut channel = server.accept().await.welcome(&welcome(true)).await;
    channel
        .send(ServerFrame::Close(Close {
            code: "normal".into(),
            reason: "restart".into(),
        }))
        .await;
    channel.ended().await;

    let mut silent = welcome(false);
    silent.heartbeat_interval = Span::parse("100ms").unwrap();
    silent.heartbeat_misses = 2;
    let greeting = server.accept().await;
    // Nobody answers the heartbeats of this one.
    let (mut reader, mut writer) = greeting.into_control();
    openseat_studio_agent::channel::write_control(
        &mut writer,
        &ServerFrame::Welcome(Box::new(silent)),
    )
    .await
    .unwrap();
    let closed = within("the close of a silent connection", async {
        loop {
            match openseat_studio_agent::channel::read_control(&mut reader).await {
                Ok(AgentFrame::Close(frame)) => return frame,
                Ok(_) => {}
                Err(error) => panic!("{error:?}"),
            }
        }
    })
    .await;
    assert_eq!(
        (closed.code.as_str(), closed.reason.contains("silent")),
        ("normal", true)
    );
    drop((reader, writer));
    server.accept().await;
}

/// AT-SESS-06-4: a product that ends before it is ready.
#[tokio::test]
async fn a_product_that_ends_is_reported_with_its_code() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let mut channel = server.admit(host.plan(&[("PRODUCT_EXITS", "7")])).await;
    let (exit, lines) = channel.exit().await;
    assert_eq!((exit.code, exit.signal, exit.reason), (Some(7), None, None));
    assert!(lines.contains("exit code 7"), "{lines}");
    assert!(!lines.contains("marked"));
    // The logs stay readable, and a new connection hears of the end again.
    let mut stream = channel.open(log(LogRing::Runtime)).await.unwrap();
    assert!(read_all(&mut stream).await.contains("marked error"));
    drop(channel);
    let mut channel = server.accept().await.welcome(&welcome(false)).await;
    assert_eq!(channel.exit().await.0.code, Some(7));
}

#[tokio::test]
async fn a_product_that_cannot_be_started_is_reported() {
    for change in ["program", "directory", "file"] {
        let host = Host::new();
        let server = host.listen();
        let _agent = host.start();
        let mut plan = host.plan(&[]);
        match change {
            "program" => plan.command = vec!["/no/such/program".into()],
            "directory" => plan.cwd = "/no/such/directory".into(),
            _ => plan.files.push(PlanFile {
                path: "/no/such/file".into(),
                mode: "0600".into(),
                content: String::new(),
                rule: FileRule::Replace,
            }),
        }
        let mut channel = server.admit(plan).await;
        let (exit, lines) = channel.exit().await;
        assert_eq!((exit.code, exit.signal, exit.reason), (None, None, None));
        assert!(lines.contains("/no/such"), "{change}: {lines}");
    }
}

/// AT-TYPE-04-3, the first two cases, and the end of the readiness time.
#[tokio::test]
async fn a_socket_that_cannot_be_served_never_becomes_ready() {
    let cases = [
        "a file",
        "a listener",
        "another owner",
        "a port in use",
        "no socket",
    ];
    for case in cases {
        let host = Host::new();
        let server = host.listen();
        let socket = host.product_socket();
        let mut plan = host.plan(&[]);
        let mut held = None;
        let mut port_held = None;
        match case {
            "a file" => std::fs::write(&socket, "kept").unwrap(),
            "a listener" => {
                held = Some(std::os::unix::net::UnixListener::bind(&socket).unwrap());
                if is_root() {
                    std::os::unix::fs::chown(&socket, Some(PERSON), None).unwrap();
                }
                // Not a second longer for a listener that stays.
                plan.readiness.timeout = Span::parse("300ms").unwrap();
            }
            "a port in use" => {
                let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let listen = Listen::Port(port.local_addr().unwrap().port());
                plan = host.plan_on(listen, &[]);
                plan.readiness.timeout = Span::parse("300ms").unwrap();
                port_held = Some(port);
            }
            "another owner" => {
                if !is_root() {
                    eprintln!("skipped: only root can give a socket to another account");
                    continue;
                }
                held = Some(std::os::unix::net::UnixListener::bind(&socket).unwrap());
                std::os::unix::fs::chown(&socket, Some(OTHER), None).unwrap();
            }
            _ => {
                plan = host.plan(&[("PRODUCT_SILENT", "1")]);
                plan.readiness.timeout = Span::parse("300ms").unwrap();
            }
        }
        let _agent = host.start();
        let mut channel = server.admit(plan).await;
        let (exit, lines) = channel.exit().await;
        assert_eq!(
            (exit.code, exit.signal, exit.reason),
            (None, None, Some(ExitReason::ReadinessTimeout)),
            "{case}: {lines}"
        );
        assert!(
            ["no socket", "a port in use"].contains(&case) || socket.exists(),
            "{case} was removed"
        );
        drop((held, port_held));
    }
}

/// AGNT-06: `not_ready` after three failures in a row and `ready` again.
#[tokio::test]
async fn a_product_that_stops_answering_is_not_ready_until_it_answers() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let mut channel = server.admit(host.plan(&[])).await;
    channel.ready().await;
    std::fs::write(host.home.join("ill"), "").unwrap();
    let detail = channel
        .frame("not_ready", |f| match f {
            AgentFrame::NotReady(r) => Some(r.detail.clone()),
            _ => None,
        })
        .await;
    assert!(detail.contains("503"), "{detail}");
    std::fs::remove_file(host.home.join("ill")).unwrap();
    channel.ready().await;
}

/// AGNT-06: a plan that carries an agent secret starts nothing.
#[tokio::test]
async fn a_plan_with_an_agent_secret_is_refused() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let secret = AgentSecretKind::Session.random().unwrap();
    let left = host.home.join("left");
    let behaviour = [
        ("PRODUCT_LEAVES", left.to_str().unwrap()),
        ("TOKEN", secret.expose()),
    ];
    let mut channel = server.admit(host.plan(&behaviour)).await;
    let frames = channel.ended().await;
    assert!(
        matches!(frames.last(), Some(AgentFrame::Close(c)) if c.code == "agent.protocol_error"),
        "{frames:?}"
    );
    let greeting = server.accept().await;
    assert!(!greeting.hello.has_plan);
    assert!(!left.exists());
}

/// AGNT-06: the backend ends the object while no server is there.
#[tokio::test]
async fn a_signal_to_the_agent_ends_the_product_in_order() {
    let host = Host::new();
    let server = host.listen();
    let mut agent = host.start();
    let left = host.home.join("left");
    let plan = host.plan(&[("PRODUCT_LEAVES", left.to_str().unwrap())]);
    let mut channel = server.admit(plan).await;
    channel.ready().await;
    let left: i32 = std::fs::read_to_string(left)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    drop((channel, server));
    agent.signal(Signal::TERM);
    assert_eq!(agent.exit().await.code(), Some(0));
    assert!(!runs(left));
    assert!(agent.log().contains("ended by SIGTERM"), "{}", agent.log());
}

/// INV-AGNT-06 with NT-AGNT-06a and NT-AGNT-06b.
#[tokio::test]
async fn streams_lead_to_the_session_and_nowhere_else() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let mut channel = server.admit(host.plan(&[])).await;
    channel.ready().await;
    let tcp = |host: &str, port| StreamTarget::Tcp {
        host: host.into(),
        port,
    };

    let mine = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = mine.local_addr().unwrap().port();
    for host in [
        "localhost",
        "10.0.0.5",
        "0.0.0.0",
        "127.0.0.2",
        "::ffff:127.0.0.1",
    ] {
        let word = channel.refusal(tcp(host, port)).await;
        assert_eq!(word, "target_not_allowed", "{host}");
    }
    if is_root() {
        // The listener is root's and the session is another account.
        assert_eq!(
            channel.refusal(tcp("127.0.0.1", port)).await,
            "target_not_allowed"
        );
    } else {
        channel.open(tcp("127.0.0.1", port)).await.unwrap();
    }
    drop(mine);
    assert_eq!(
        channel.refusal(tcp("127.0.0.1", port)).await,
        "connect_failed"
    );

    let outside = host.home.join("outside.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&outside).unwrap();
    assert_eq!(channel.refusal(unix(&outside)).await, "target_not_allowed");
    let link = host.dir.join("link.sock");
    symlink(&outside, &link).unwrap();
    assert_eq!(channel.refusal(unix(&link)).await, "target_not_allowed");
    let up = host.dir.join("../home/outside.sock");
    assert_eq!(channel.refusal(unix(&up)).await, "target_not_allowed");
    assert_eq!(
        channel.refusal(unix(Path::new("product.sock"))).await,
        "bad_target"
    );
    assert_eq!(
        channel.refusal(unix(&host.dir.join("none"))).await,
        "connect_failed"
    );
    // This server offers no SSH.
    let ssh = StreamTarget::Ssh {};
    assert_eq!(channel.refusal(ssh).await, "connect_failed");
}

/// AT-PORT-07-8, the first run at the agent: a port that changed hands leads
/// to nobody, and to the session again when it has it back.
#[tokio::test]
async fn at_port_07_8_a_port_that_changed_hands_leads_nowhere() {
    if !is_root() {
        eprintln!("skipped: only root can listen for two accounts");
        return;
    }
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let mut channel = server.admit(host.plan(&[])).await;
    channel.ready().await;
    let mut program = common::listen_as(common::PERSON, 0).of(&host);
    let port = program.port;
    let target = || StreamTarget::Tcp {
        host: "127.0.0.1".into(),
        port,
    };
    channel.open(target()).await.unwrap();
    assert!(program.was_reached());
    program.end();
    for address in ["127.0.0.1", "0.0.0.0"] {
        let mut foreign = common::listen_on(address, common::OTHER, port, "").of(&host);
        assert_eq!(channel.refusal(target()).await, "target_not_allowed");
        assert!(!foreign.was_reached(), "{address}");
        foreign.end();
    }
    let mut program = common::listen_as(common::PERSON, port).of(&host);
    channel.open(target()).await.unwrap();
    assert!(program.was_reached());
    program.end();
}

/// AT-PORT-07-9 at the agent: two sessions of one person on one host. A port
/// leads to a program of its own session alone, whoever took it over.
#[tokio::test]
async fn at_port_07_9_a_port_never_leads_to_another_session() {
    if !is_root() {
        eprintln!("skipped: only root can make control groups");
        return;
    }
    let person = common::PERSON;
    let host = Host::new();
    let other = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let mut channel = server.admit(host.plan(&[])).await;
    channel.ready().await;
    let mut program = common::listen_as(person, 0).of(&host);
    let port = program.port;
    let at = |host: &str| StreamTarget::Tcp {
        host: host.into(),
        port,
    };
    let listed = |f: &AgentFrame| match f {
        AgentFrame::Ports(p) => Some(
            p.listeners
                .iter()
                .any(|l| matches!(l, PortListener::Tcp { port: p, .. } if *p == port)),
        ),
        _ => None,
    };
    channel.open(at("127.0.0.1")).await.unwrap();
    assert!(program.was_reached());
    channel
        .frame("the port in the list", |f| listed(f).filter(|l| *l))
        .await;
    program.end();

    // Another session, and a program that the person started outside of any.
    // Not every machine has IPv6.
    let six = std::net::TcpListener::bind("[::1]:0").is_ok();
    let addresses = ["127.0.0.1", "0.0.0.0", "::"];
    for address in addresses.into_iter().take(if six { 3 } else { 2 }) {
        for outside in [false, true] {
            let mut foreign = common::listen_on(address, person, port, "");
            if !outside {
                foreign = foreign.of(&other);
            }
            for from in ["127.0.0.1", "::1"] {
                let word = channel.refusal(at(from)).await;
                let nobody = (address, from) == ("127.0.0.1", "::1");
                let want = if nobody {
                    "connect_failed"
                } else {
                    "target_not_allowed"
                };
                assert_eq!(word, want, "{address} {from} {outside}");
            }
            assert!(!foreign.was_reached(), "{address} {outside}");
            foreign.end();
        }
    }
    channel
        .frame("a list without the port", |f| listed(f).filter(|l| !*l))
        .await;

    // Either of two could answer.
    let mine = common::listen_on("127.0.0.1", person, port, "shares").of(&host);
    let theirs = common::listen_on("127.0.0.1", person, port, "shares").of(&other);
    assert_eq!(channel.refusal(at("127.0.0.1")).await, "target_not_allowed");
    theirs.end();
    channel.open(at("127.0.0.1")).await.unwrap();
    mine.end();

    // One socket that a process of each session holds.
    let mut mine = common::listen_on("127.0.0.1", person, port, "forks").of(&host);
    let child: u32 = mine.line().parse().unwrap();
    other.group.as_ref().unwrap().take(child);
    assert_eq!(channel.refusal(at("127.0.0.1")).await, "target_not_allowed");
    host.group.as_ref().unwrap().take(child);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    channel.open(at("127.0.0.1")).await.unwrap();
    let child = rustix::process::Pid::from_raw(i32::try_from(child).unwrap()).unwrap();
    rustix::process::kill_process(child, Signal::KILL).unwrap();
    mine.end();

    // Who holds it cannot be read.
    let hidden = common::listen_on("127.0.0.1", person, port, "hides").of(&host);
    assert_eq!(channel.refusal(at("127.0.0.1")).await, "target_not_allowed");
    hidden.end();
}

/// AT-SESS-11-8, the part of the agent: the limit of open streams.
#[tokio::test]
async fn a_stream_above_the_limit_is_refused() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let mut few = welcome(true);
    few.limits.max_streams = 2;
    let channel = server.accept().await.welcome(&few).await;
    let follow = || StreamTarget::Log {
        source: LogRing::Agent,
        tail_bytes: 0,
        follow: true,
    };
    let first = channel.open(follow()).await.unwrap();
    let _second = channel.open(follow()).await.unwrap();
    assert_eq!(channel.refusal(follow()).await, "limit_reached");
    // The agent may see the end of a stream after the server has opened the
    // next (X-28), so one that comes a little early waits.
    let early = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(first);
    };
    let (third, ()) = tokio::join!(channel.open(follow()), early);
    third.unwrap();
}

/// X-28: the connection carries as many streams as the server allows, though
/// the agent sets the limit of the multiplexer before it hears the number.
#[tokio::test]
async fn many_streams_are_open_at_a_time() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let mut many = welcome(true);
    many.limits.max_streams = 600;
    let mut channel = server.accept().await.welcome(&many).await;
    let mut open = Vec::new();
    for _ in 0..600 {
        let target = StreamTarget::Log {
            source: LogRing::Agent,
            tail_bytes: 0,
            follow: true,
        };
        open.push(channel.open(target).await.unwrap());
    }
    channel
        .frame("600 open streams", |f| match f {
            AgentFrame::Activity(a) if a.open_streams == 600 => Some(()),
            _ => None,
        })
        .await;
}

/// X-05: after a crash the processes of the old product answer on its socket
/// for a while. The new one starts after them and is ready by its own answer.
#[tokio::test]
async fn a_product_starts_after_the_old_one_stopped_listening() {
    let host = Host::new();
    let server = host.listen();
    let port = free_port();
    let targets = [
        (
            Listen::Socket(host.product_socket()),
            unix(&host.product_socket()),
        ),
        (
            Listen::Port(port),
            StreamTarget::Tcp {
                host: "127.0.0.1".into(),
                port,
            },
        ),
    ];
    for (listen, target) in targets {
        let agent = host.start();
        let mut channel = server.admit(host.plan_on(listen.clone(), &[])).await;
        channel.ready().await;
        let old = pid_of(&channel.get(target.clone(), "/").await);
        agent.signal(Signal::KILL);
        drop((agent, channel));
        assert!(runs(old));

        let started = host.home.join("started");
        let _ = std::fs::remove_file(&started);
        let behaviour = [("PRODUCT_LEAVES", started.to_str().unwrap())];
        let agent = host.start();
        let greeting = server.accept().await;
        assert!(!greeting.hello.has_plan);
        let mut channel = greeting.welcome(&welcome(false)).await;
        let plan = host.plan_on(listen, &behaviour);
        channel.send(ServerFrame::Plan(Box::new(plan))).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!started.exists(), "the new product was started too early");
        let old_process = rustix::process::Pid::from_raw(old).unwrap();
        rustix::process::kill_process(old_process, Signal::KILL).unwrap();
        channel.ready().await;
        assert_ne!(pid_of(&channel.get(target, "/").await), old);
        assert!(started.exists());
        channel.stop().await;
        channel.ended().await;
        drop(agent);
        let _ = std::fs::remove_file(host.dir.join("agent.credential"));
    }
}

/// X-05: code-server opened a port when its page had loaded, long after it
/// was ready. The report of the listeners tells it whenever it comes.
#[tokio::test]
async fn a_port_that_the_product_opens_later_is_reported() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let late = free_port();
    let plan = host.plan(&[("PRODUCT_LATE_PORT", &late.to_string())]);
    let mut channel = server.admit(plan).await;
    channel.ready().await;
    let is_late =
        move |l: &PortListener| matches!(l, PortListener::Tcp { port, .. } if *port == late);
    // Two reports after the readiness do not have it.
    for _ in 0..2 {
        channel
            .frame("a report without the port", |f| match f {
                AgentFrame::Ports(p) => {
                    assert!(!p.listeners.iter().any(is_late));
                    Some(())
                }
                _ => None,
            })
            .await;
    }
    channel.get(unix(&host.product_socket()), "/page").await;
    channel
        .frame("a report with the port", |f| match f {
            AgentFrame::Ports(p) if p.listeners.iter().any(is_late) => Some(()),
            _ => None,
        })
        .await;
}

/// SYSD-03: the mode of the product's socket is the agent's and not the
/// product's, and the listener behind it has to be of the account, even where
/// the file is.
#[tokio::test]
async fn a_socket_file_of_the_person_with_a_foreign_listener_is_refused() {
    if !is_root() {
        eprintln!("skipped: only root can listen for another account");
        return;
    }
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let mut channel = server.admit(host.plan(&[])).await;
    channel.ready().await;
    let foreign = host.dir.join("foreign.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&foreign).unwrap();
    assert_eq!(channel.refusal(unix(&foreign)).await, "target_not_allowed");
    std::os::unix::fs::chown(&foreign, Some(PERSON), Some(PERSON)).unwrap();
    assert_eq!(channel.refusal(unix(&foreign)).await, "target_not_allowed");

    // The same in the place of the product's own socket.
    let socket = host.product_socket();
    std::fs::rename(&foreign, &socket).unwrap();
    assert_eq!(channel.refusal(unix(&socket)).await, "target_not_allowed");
    let detail = channel
        .frame("not_ready", |f| match f {
            AgentFrame::NotReady(r) => Some(r.detail.clone()),
            _ => None,
        })
        .await;
    assert!(detail.contains("another account"), "{detail}");
}

/// The kind `pty`: a login shell, its size, and its end with the stream.
#[tokio::test]
async fn a_terminal_runs_the_login_shell() {
    let host = Host::new();
    let server = host.listen();
    let agent = host.start();
    let mut channel = server.accept().await.welcome(&welcome(true)).await;
    let id = RequestId::new();
    let open = |term: &str| {
        StreamTarget::Pty(PtyTarget::Open {
            rows: 30,
            cols: 101,
            term: term.into(),
        })
    };
    assert_eq!(channel.refusal(open("a b\n")).await, "bad_target");
    let mut stream = channel.open_as(open("xterm-256color"), id).await.unwrap();
    let ask = b"shopt -q login_shell && echo login=$? $TERM $PWD; stty size; echo pid=$$.\n";
    stream.write_all(ask).await.unwrap();
    // The terminal shows what was typed too, so the number is what tells.
    let mut seen = String::new();
    let pid: i32 = loop {
        seen += &read_until(&mut stream, "\n").await;
        let mut found = seen
            .split("pid=")
            .filter_map(|t| t.split_once('.')?.0.parse().ok());
        if let Some(pid) = found.next() {
            break pid;
        }
    };
    assert!(seen.contains("30 101"), "{seen}");
    goes_before(agent.pid(), pid);
    let home = host.home.display();
    assert!(
        seen.contains(&format!("login=0 xterm-256color {home}")),
        "{seen}"
    );

    let resize = |id| {
        StreamTarget::Pty(PtyTarget::Resize {
            resize: id,
            rows: 40,
            cols: 90,
        })
    };
    assert_eq!(
        channel.refusal(resize(RequestId::new())).await,
        "connect_failed"
    );
    channel.open(resize(id)).await.unwrap();
    stream.write_all(b"stty size\n").await.unwrap();
    read_until(&mut stream, "40 90").await;
    channel
        .frame("terminal input", |f| match f {
            AgentFrame::Activity(a) if a.open_streams == 1 => a.terminal_input_at,
            _ => None,
        })
        .await;

    drop(stream);
    until("the end of the shell", || !runs(pid)).await;
    let mut stream = channel.open(open("xterm")).await.unwrap();
    stream.write_all(b"echo la''st; exit\n").await.unwrap();
    let rest = read_all(&mut stream).await;
    assert!(rest.contains("last"), "{rest}");
}

/// AT-PRXY-04-3, the part of the agent: a product on a port with its own
/// secret, which the bridge presents and nobody else has.
#[tokio::test]
async fn the_secret_of_a_port_is_presented_by_the_bridge_alone() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let port = free_port();
    let mut plan = host.plan_on(Listen::Port(port), &[]);
    let file = host.dir.join("bridge.secret");
    plan.bridge = Some(Bridge {
        secret_file: file.clone(),
        inject: Inject::Cookie,
        cookie_name: Some("secret".into()),
    });
    plan.busy_probe = Some(BusyProbe {
        path: "/busy".into(),
        rule: BusyRule::AnyKernelBusy,
    });
    let command = plan.command.join(" ");
    let mut channel = server.admit(plan).await;
    channel.ready().await;
    assert_eq!(mode(&file), 0o600);
    let secret = std::fs::read_to_string(&file).unwrap();
    assert_eq!(secret.len(), 64);
    assert!(secret.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(!command.contains(&secret));
    let target = StreamTarget::Tcp {
        host: "127.0.0.1".into(),
        port,
    };
    let answer = channel.get(target, "/x").await;
    assert!(
        answer.contains(&format!("Cookie: secret={secret}")),
        "{answer}"
    );
    // The answer of this product is no list of kernels.
    channel
        .frame("an activity report", |f| match f {
            AgentFrame::Activity(a) => a.product_busy.is_none().then_some(()),
            _ => None,
        })
        .await;
    let mut stream = channel.open(log(LogRing::Agent)).await.unwrap();
    assert!(!read_all(&mut stream).await.contains(&secret));
    channel.stop().await;
    channel.ended().await;
    until("the removal of the secret", || !file.exists()).await;
}

/// AT-PORT-07-11 at the agent: a program of another session that takes the
/// port of the product gets no byte of the agent, which would show it the
/// secret of the bridge.
#[tokio::test]
async fn at_port_07_11_the_port_of_a_product_never_leads_to_another_session() {
    if !is_root() {
        eprintln!("skipped: only root can make control groups");
        return;
    }
    // One product ends, and one runs but does not listen yet.
    for silent in [false, true] {
        let (host, other) = (Host::new(), Host::new());
        let server = host.listen();
        let agent = host.start();
        let port = free_port();
        let behaviour: &[_] = if silent {
            &[("PRODUCT_SILENT", "1")]
        } else {
            &[]
        };
        let mut plan = host.plan_on(Listen::Port(port), behaviour);
        plan.bridge = Some(Bridge {
            secret_file: host.dir.join("bridge.secret"),
            inject: Inject::Cookie,
            cookie_name: Some("secret".into()),
        });
        plan.busy_probe = Some(BusyProbe {
            path: "/busy".into(),
            rule: BusyRule::AnyKernelBusy,
        });
        let mut channel = server.admit(plan).await;
        let product = unix(&host.product_socket());
        if silent {
            until("the start", || agent.log().contains("was started")).await;
        } else {
            channel.ready().await;
            let pid = pid_of(&channel.get(product.clone(), "/").await);
            let pid = rustix::process::Pid::from_raw(pid).unwrap();
            rustix::process::kill_process(pid, Signal::KILL).unwrap();
            channel
                .frame("the end of the product", |f| {
                    matches!(f, AgentFrame::Exit(_)).then_some(())
                })
                .await;
        }
        let mut foreign = common::listen_as(common::PERSON, port).of(&other);
        for _ in 0..5 {
            assert_eq!(channel.refusal(product.clone()).await, "target_not_allowed");
        }
        // The probes ask many times in this time.
        assert!(!foreign.was_reached(), "silent: {silent}");
        foreign.end();
        assert_eq!(channel.refusal(product).await, "connect_failed");
    }
}

/// AGNT-06, the canary mode.
#[tokio::test]
async fn a_canary_dials_nobody_and_writes_what_it_saw() {
    let host = Host::new();
    let server = host.listen();
    let mut file = BootstrapFile::from(&host.material);
    file.launch_token = Secret::new(CANARY_TOKEN);
    file.canary_memory_bytes = Some(3 << 20);
    host.place(&file);
    let agent = host.start();
    let report = host.dir.join("canary.json");
    until("canary.json", || report.exists()).await;
    assert_eq!(mode(&report), 0o600);
    let report: CanaryReport = serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    assert_eq!(report.memory, CanaryMemory::Exceeded);
    assert_eq!(report.xdg_runtime_dir, None);
    if is_root() {
        assert_eq!((report.uid, report.gid), (PERSON, PERSON));
    }
    assert!(matches!(
        report.connect,
        CanaryAttempt::Failed | CanaryAttempt::Succeeded
    ));
    assert_eq!(mode(&host.product_socket()), 0o600);
    direct(&host.product_socket()).await.unwrap();

    // Two children sleep, one of them in a session of its own.
    let children: Vec<i32> = std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| e.unwrap().file_name().to_str()?.parse().ok())
        .filter(|pid| parent_and_session(*pid).is_some_and(|(parent, _)| parent == agent.pid()))
        .collect();
    assert_eq!(children.len(), 2);
    let apart = |pid: &&i32| parent_and_session(**pid).is_some_and(|(_, s)| s == **pid);
    assert_eq!(children.iter().filter(apart).count(), 1);

    let dialled = tokio::time::timeout(Duration::from_millis(200), server.accept()).await;
    assert!(dialled.is_err(), "a canary dialled the server");
    for pid in children {
        let pid = rustix::process::Pid::from_raw(pid).unwrap();
        rustix::process::kill_process(pid, Signal::KILL).unwrap();
    }
}

fn parent_and_session(pid: i32) -> Option<(i32, i32)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    Some((fields.get(1)?.parse().ok()?, fields.get(3)?.parse().ok()?))
}
