//! The endpoint of the agents over HTTPS (AGNT-01, DL-433): on the listener
//! for everybody, under the name that `agent.url` has.

mod common;

use common::running::{SESSIONS, start_body, state, until};
use common::{Person, Studio, browser};
use openseat_studio_agent::channel::{
    ChannelStream, Inbound, Mux, Role, WsByteStream, read_control, websocket_config, write_control,
};
use openseat_studio_server::listener::{Places, Site, serve, tls_config};
use openseat_studio_store::model::AgentCredential;
use openseat_studio_store::repo::AgentCredentials;
use openseat_studio_types::agent::{AgentFrame, Hello, ReadyReport, Seq, ServerFrame, Welcome};
use openseat_studio_types::config::{Backend, Config, Endpoint, Program, Tls};
use openseat_studio_types::endpoint::AgentUrl;
use openseat_studio_types::handle::Handle;
use openseat_studio_types::id::{AgentCredentialId, SessionId};
use openseat_studio_types::launcher::BackendKind;
use openseat_studio_types::secret::{AgentSecretKind, ApiToken};
use openseat_studio_types::time::{Clock, Timestamp};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UnixStream};
use tokio::sync::watch;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::tungstenite;

/// The name of the Service in a cluster.
const SERVICE: &str = "openseat-studio.openseat-studio.svc";
const STUDIO: &str = "studio.example.org";
const PATH: &str = "/api/v1/agent/connect";
const PROTOCOL: &str = "openseat-studio-agent.v1";
const MAX: usize = 256 * 1024;

/// One certificate for both names, and agents that dial the Service.
fn by_url(config: &mut Config) {
    let dir = config.server.data_dir.clone();
    let made = rcgen::generate_simple_self_signed([STUDIO.to_owned(), SERVICE.to_owned()]).unwrap();
    let tls = Tls {
        cert: dir.join("studio.pem"),
        key_file: dir.join("studio.key"),
    };
    std::fs::write(&tls.cert, made.cert.pem()).unwrap();
    std::fs::write(&tls.key_file, made.key_pair.serialize_pem()).unwrap();
    config.agent.endpoint = Some(Endpoint {
        url: AgentUrl::parse(&format!("https://{SERVICE}:8490{PATH}")).unwrap(),
        trust_anchor_file: tls.cert.clone(),
        trust_anchor: made.cert.pem(),
    });
    config.server.tls = Some(tls);
    let backend = &mut config.backends[0];
    backend.kind = BackendKind::External;
    backend.external = Some(Program {
        executable: "/nonexistent".into(),
        args: Vec::new(),
        agent_by_url: true,
    });
}

/// A connection over TLS for a name.
async fn tls(stream: TcpStream, dir: &Path, name: &str) -> std::io::Result<TlsStream<TcpStream>> {
    let mut roots = rustls::RootCertStore::empty();
    let anchor = CertificateDer::from_pem_file(dir.join("studio.pem")).unwrap();
    roots.add(anchor).unwrap();
    #[allow(deprecated)] // As the server.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(name.to_owned()).unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    connector.connect(name, stream).await
}

/// Why a dial came to nothing.
#[derive(Debug, PartialEq, Eq)]
enum No {
    /// The status of the refusal.
    Status(u16),
    /// The connection broke, or there was none.
    Broken,
}

struct Agent {
    _mux: Mux,
    _inbound: Inbound,
    control: ChannelStream,
}

/// The upgrade over a connection, as an agent asks for it.
async fn upgrade<I>(io: I, host: &str, bearer: &str) -> Result<Agent, No>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request = http::Request::get(format!("ws://{host}{PATH}"))
        .header("Host", host)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Protocol", PROTOCOL)
        .header("Authorization", format!("Bearer {bearer}"))
        .body(())
        .unwrap();
    let config = Some(websocket_config(MAX));
    match tokio_tungstenite::client_async_with_config(request, io, config).await {
        Ok((socket, _)) => {
            let (mux, inbound) = Mux::start(WsByteStream::new(socket, MAX), Role::Agent, 256);
            let control = mux.open().await.map_err(|_| No::Broken)?;
            Ok(Agent {
                _mux: mux,
                _inbound: inbound,
                control,
            })
        }
        Err(tungstenite::Error::Http(response)) => Err(No::Status(response.status().as_u16())),
        Err(_) => Err(No::Broken),
    }
}

/// Dials the Service at an address.
async fn dial(address: SocketAddr, dir: &Path, bearer: &str) -> Result<Agent, No> {
    let stream = TcpStream::connect(address).await.map_err(|_| No::Broken)?;
    let stream = tls(stream, dir, SERVICE).await.map_err(|_| No::Broken)?;
    upgrade(stream, &format!("{SERVICE}:8490"), bearer).await
}

impl Agent {
    async fn say(&mut self, frame: AgentFrame) {
        write_control(&mut self.control, &frame).await.unwrap();
    }

    async fn next(&mut self) -> ServerFrame {
        let frame = read_control(&mut self.control);
        let frame = tokio::time::timeout(Duration::from_secs(20), frame).await;
        frame.expect("a frame in time").unwrap()
    }

    async fn hello(&mut self, id: SessionId, generation: u32, handle: &Handle, has_plan: bool) {
        let hello = Hello {
            protocol_versions: vec![1],
            agent_version: "0.1.0".into(),
            session_id: id,
            generation,
            handle: handle.clone(),
            started_at: Timestamp::from_millis(1),
            has_plan,
            features: Vec::new(),
        };
        self.say(AgentFrame::Hello(hello)).await;
    }

    async fn welcome(&mut self) -> Welcome {
        match self.next().await {
            ServerFrame::Welcome(welcome) => *welcome,
            other => panic!("no welcome: {other:?}"),
        }
    }

    async fn beat(&mut self, seq: u64) {
        self.say(AgentFrame::Heartbeat(Seq { seq })).await;
        loop {
            match self.next().await {
                ServerFrame::HeartbeatAck(ack) => return assert_eq!(ack.seq, seq),
                ServerFrame::Close(close) => panic!("closed: {}", close.code),
                _ => {}
            }
        }
    }

    async fn closed(&mut self) -> String {
        loop {
            if let ServerFrame::Close(close) = self.next().await {
                return close.code;
            }
        }
    }
}

/// A session that waits for its agent, and the launch token of it.
async fn starting(studio: &Studio, who: &Person) -> (SessionId, Handle, String) {
    let ask = browser(who, "POST", SESSIONS).with(start_body());
    let reply = studio.ask(ask).await;
    assert_eq!(reply.status, 202, "{}", reply.text);
    let started = reply.json();
    let id: SessionId = serde_json::from_value(started["id"].clone()).unwrap();
    let handle: Handle = serde_json::from_value(started["handle"].clone()).unwrap();
    let object = handle.object_name(1);
    until("the start", async || {
        studio.host.placed_token(&object).is_some()
    })
    .await;
    let token = studio.host.placed_token(&object).unwrap();
    (id, handle, token)
}

/// What the audit log says of refused agents: the reason and the address.
async fn refusals(studio: &Studio) -> Vec<(String, String)> {
    let refused = studio.events(&["agent.refused"]).await.into_iter();
    refused
        .map(|e| {
            (
                e.reason.unwrap_or_default(),
                e.source_addr.unwrap_or_default(),
            )
        })
        .collect()
}

/// AT-SESS-11-1 by a URL, and 11-2, 11-3, NT-AGNT-03a and NT-AGNT-04a.
#[tokio::test]
async fn at_sess_11_1_an_agent_comes_by_a_url() {
    let studio = Studio::start(|config| {
        by_url(config);
        // A server whose agents all dial a URL makes no socket.
        config.agent.unix_socket = "/nonexistent/agent.sock".into();
    })
    .await;
    let ana = studio.person("ana", false).await;
    let (id, handle, token) = starting(&studio, &ana).await;
    let (at, dir) = (studio.address, studio.dir.as_path());

    let mut agent = dial(at, dir, &token).await.ok().unwrap();
    agent.hello(id, 1, &handle, false).await;
    let welcome = agent.welcome().await;
    // Only the loopback of a pod is known to be its own.
    assert!(welcome.shared_loopback);
    let credential = welcome.credential.unwrap();
    assert!(matches!(agent.next().await, ServerFrame::Plan(_)));
    let since = Timestamp::from_millis(1);
    let ready = ReadyReport {
        seq: 1,
        since,
        detail: String::new(),
    };
    agent.say(AgentFrame::Ready(ready)).await;
    agent.beat(2).await;
    assert_eq!(state(&studio, &ana, id).await, "running");

    // The token was used, and there is one connection.
    assert_eq!(dial(at, dir, &token).await.err(), Some(No::Status(401)));
    let secret = credential.secret.expose();
    assert_eq!(dial(at, dir, secret).await.err(), Some(No::Status(409)));
    agent.beat(3).await;
    let from = "127.0.0.1".to_owned();
    assert_eq!(
        refusals(&studio).await,
        [
            ("agent.launch_token_invalid".to_owned(), from.clone()),
            ("agent.already_connected".to_owned(), from),
        ]
    );

    // It comes back, also through the name of the Studio host, as behind an
    // ingress.
    drop(agent);
    let began = Instant::now();
    let mut agent = loop {
        let stream = TcpStream::connect(at).await.unwrap();
        let stream = tls(stream, dir, STUDIO).await.unwrap();
        match upgrade(stream, STUDIO, secret).await {
            Ok(agent) => break agent,
            Err(No::Status(409)) if began.elapsed() < Duration::from_secs(10) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(other) => panic!("{other:?}"),
        }
    };
    agent.hello(id, 1, &handle, true).await;
    assert!(agent.welcome().await.credential.is_none());
    agent.beat(4).await;
    assert_eq!(state(&studio, &ana, id).await, "running");
    studio.stop().await;
}

/// A pod has a loopback of its own, so its agent need not look whose a
/// listener is.
#[tokio::test]
async fn a_pod_shares_its_loopback_with_nobody() {
    let studio = Studio::start(|config| {
        by_url(config);
        config.backends[0].kind = BackendKind::Kubernetes;
    })
    .await;
    let ana = studio.person("ana", false).await;
    let (id, handle, secret) = crowd(&studio, &ana, 1).await.remove(0);
    let agent = dial(studio.address, &studio.dir, &secret).await;
    let mut agent = agent.ok().unwrap();
    agent.hello(id, 1, &handle, true).await;
    assert!(!agent.welcome().await.shared_loopback);
    studio.stop().await;
}

/// The name of the Service leads to the endpoint of the agents and to nothing
/// else, and the endpoint takes no other request.
#[tokio::test]
async fn the_name_of_the_service_has_this_endpoint_only() {
    let studio = Studio::start(by_url).await;
    let ana = studio.person("ana", false).await;
    let (.., token) = starting(&studio, &ana).await;
    let ask = async |name: &str, host: &str, line: &str, more: &str| {
        let stream = TcpStream::connect(studio.address).await.unwrap();
        let stream = tls(stream, &studio.dir, name).await.unwrap();
        let head = format!("{line} HTTP/1.1\r\nHost: {host}\r\n{more}\r\n");
        common::exchange(stream, &head).await
    };
    let close = "Connection: close\r\n";
    for path in ["/", "/auth/sign-in", "/api/v1/me", "/api/v1/agent/connect/"] {
        let answer = ask(SERVICE, SERVICE, &format!("GET {path}"), close).await;
        assert!(answer.starts_with("HTTP/1.1 400 "), "{path}: {answer}");
    }
    // A connection for one name serves that name only.
    for (name, host) in [(SERVICE, STUDIO), (STUDIO, SERVICE), (SERVICE, "10.0.0.1")] {
        let answer = ask(name, host, &format!("GET {PATH}"), close).await;
        assert!(answer.starts_with("HTTP/1.1 400 "), "{name}: {answer}");
    }

    let upgrade = format!(
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: {PROTOCOL}\r\n"
    );
    let bearer = format!("Authorization: Bearer {token}\r\n");
    let get = format!("GET {PATH}");
    for (line, more, status, code) in [
        // A secret counts in its one header only.
        (
            format!("GET {PATH}?token={token}"),
            upgrade.clone(),
            401,
            "agent.launch_token_invalid",
        ),
        (
            get.clone(),
            format!("{upgrade}Cookie: token={token}\r\n"),
            401,
            "agent.launch_token_invalid",
        ),
        (
            get.clone(),
            format!("{}{bearer}", upgrade.replace(".v1", ".v9")),
            426,
            "agent.version_unsupported",
        ),
        (
            get.clone(),
            format!("Sec-WebSocket-Protocol: {PROTOCOL}\r\n{bearer}"),
            400,
            "request.invalid",
        ),
        // A page of another origin cannot use it either.
        (
            get,
            format!("{upgrade}{bearer}Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: websocket\r\n"),
            403,
            "auth.origin_refused",
        ),
    ] {
        // No answer but `101` keeps the connection open.
        let answer = ask(SERVICE, SERVICE, &line, &more).await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{answer}"
        );
        assert!(answer.contains(code), "{answer}");
    }
    let post = format!("POST {PATH}");
    let answer = ask(STUDIO, STUDIO, &post, &format!("{close}{bearer}")).await;
    assert!(!answer.starts_with("HTTP/1.1 1") && !answer.starts_with("HTTP/1.1 2"));
    studio.stop().await;
}

/// Without `agent.url` there is no endpoint on the listener for everybody.
#[tokio::test]
async fn without_a_url_the_network_has_no_endpoint() {
    let studio = Studio::start(common::with_tls).await;
    let ana = studio.person("ana", false).await;
    let (.., token) = starting(&studio, &ana).await;
    let stream = TcpStream::connect(studio.address).await.unwrap();
    let stream = tls(stream, &studio.dir, STUDIO).await.unwrap();
    let refused = upgrade(stream, STUDIO, &token).await.err().unwrap();
    assert!(matches!(refused, No::Status(400..)), "{refused:?}");
    assert_eq!(refusals(&studio).await, []);
    studio.stop().await;
}

/// INV-AGNT-01, NT-AGNT-01a and 05b: a secret counts for its own session and
/// generation, and comes the way of its backend.
#[tokio::test]
async fn a_secret_counts_for_its_own_session_and_generation() {
    let studio = Studio::start(|config| {
        by_url(config);
        // The sessions of this one are on the host and dial the socket.
        let backend = Backend {
            name: "near".into(),
            kind: BackendKind::Systemd,
            default: false,
            external: None,
            ..config.backends[0].clone()
        };
        config.backends.push(backend);
    })
    .await;
    let ana = studio.person("ana", false).await;
    let (at, dir) = (studio.address, studio.dir.as_path());
    let (a, of_a, token) = starting(&studio, &ana).await;
    let (b, of_b, _) = starting(&studio, &ana).await;
    for (id, generation, handle) in [(b, 1, &of_b), (a, 2, &of_a), (a, 1, &of_b)] {
        let mut agent = dial(at, dir, &token).await.ok().unwrap();
        agent.hello(id, generation, handle, false).await;
        assert_eq!(agent.closed().await, "agent.wrong_session");
        until("the end of the connection", async || {
            !matches!(dial(at, dir, &token).await, Err(No::Status(409)))
        })
        .await;
    }
    let api = ApiToken::random().unwrap().expose();
    let unknown = AgentSecretKind::Session.random().unwrap();
    for bearer in [api.expose(), unknown.expose(), ""] {
        assert_eq!(dial(at, dir, bearer).await.err(), Some(No::Status(401)));
    }

    // The account at the socket is that of this test, and would do.
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
    let sql = format!("UPDATE session_objects SET identity = json_set(identity, '$.uid', {uid})");
    let sql: &'static str = Box::leak(sql.into());
    studio.store.seed(sql).await.unwrap();
    let socket = async || {
        let stream = UnixStream::connect(studio.dir.join("agent.sock")).await;
        upgrade(stream.unwrap(), "localhost", &token).await
    };
    assert_eq!(socket().await.err(), Some(No::Status(403)));
    // The same session on the other backend: only the socket will do.
    let moved = "UPDATE sessions SET backend = 'near', spec = json_set(spec, '$.backend', 'near')";
    studio.store.seed(moved).await.unwrap();
    assert_eq!(dial(at, dir, &token).await.err(), Some(No::Status(403)));
    assert!(socket().await.is_ok());
    studio.stop().await;
}

/// Connections from an address of this host, as a flood has many.
async fn from(n: u8, to: SocketAddr) -> std::io::Result<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    socket.bind((Ipv4Addr::new(127, 0, 1, n), 0).into())?;
    socket.connect(to).await
}

/// One connection of the flood, which goes on for as long as the server lets
/// it. Each kind stops at another point.
async fn hold(n: usize, to: SocketAddr, dir: &Path) -> std::io::Result<()> {
    let address = u8::try_from(n % 20).unwrap() + 1;
    let mut stream = from(address, to).await?;
    if n.is_multiple_of(5) {
        // The beginning of a TLS record, or nothing at all.
        stream.write_all(&[22, 3, 1][..n % 3]).await?;
        return stream.read(&mut [0; 1]).await.map(drop);
    }
    let mut stream = tls(stream, dir, STUDIO).await?;
    let head = format!("Host: {STUDIO}\r\n");
    let request = match n % 5 {
        1 => format!("GET /auth/sign-in HTTP/1.1\r\n{head}"),
        2 => format!("GET /auth/sign-in HTTP/1.1\r\n{head}\r\n"),
        3 => format!("POST /auth/sign-in HTTP/1.1\r\n{head}Content-Length: 50\r\n\r\nlogin"),
        _ => String::new(),
    };
    stream.write_all(request.as_bytes()).await?;
    tokio::io::copy(&mut stream, &mut tokio::io::sink()).await?;
    Ok(())
}

/// A flood of connections without a secret shuts out neither agents nor the
/// sign-in page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_keeps_nobody_out() {
    let studio = Studio::start(by_url).await;
    let ana = studio.person("ana", false).await;
    let (id, handle, token) = starting(&studio, &ana).await;
    // The same server on one more port, with few places.
    let site = Site::new(studio.app.clone()).with_places(Places::new(4, 16));
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    let config = tls_config(&studio.app.config).unwrap();
    let limit = Duration::from_secs(5);
    let server = tokio::spawn(serve(Arc::new(site), socket, config, stopped, limit));

    // How long somebody needs who means it, as far as this test has seen. On a
    // busy computer that is many times longer than on an idle one.
    let (needed, need) = watch::channel(Duration::from_millis(20));
    let mut flood = tokio::task::JoinSet::new();
    for n in 0..100 {
        let (dir, need) = (studio.dir.clone(), need.clone());
        flood.spawn(async move {
            loop {
                let _ = hold(n, address, &dir).await;
                let pause = *need.borrow() * 10;
                tokio::time::sleep(pause).await;
            }
        });
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let dir = studio.dir.as_path();
    // A dial can fail in a flood, and everybody dials again.
    let mut dials = 0;
    let mut agent = loop {
        dials += 1;
        assert!(dials <= 20, "the agent is shut out");
        if let Ok(agent) = dial(address, dir, &token).await {
            break agent;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    agent.hello(id, 1, &handle, false).await;
    agent.welcome().await;
    let page = async || {
        let stream = from(200, address).await.ok()?;
        let mut stream = tls(stream, dir, STUDIO).await.ok()?;
        let request = format!(
            "GET /auth/sign-in HTTP/1.1\r\nHost: {STUDIO}\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.ok()?;
        answer.starts_with("HTTP/1.1 200 ").then_some(())
    };
    let mut pages = 0;
    for _ in 0..20 {
        let began = Instant::now();
        pages += usize::from(page().await.is_some());
        let took = began.elapsed();
        needed.send_if_modified(|need| {
            let longer = took > *need;
            *need = took.max(*need);
            longer
        });
    }
    assert!(pages >= 10, "{pages} of 20 pages");
    // An agent that is in has no place that others can take.
    agent.beat(1).await;
    assert_eq!(flood.len(), 100, "the flood went on");
    flood.shutdown().await;
    stop.send(true).unwrap();
    server.await.unwrap();
    studio.stop().await;
}

/// A connection that has asked for nothing does not hold up the end.
#[tokio::test]
async fn a_silent_connection_does_not_hold_up_the_end() {
    let studio = Studio::start(by_url).await;
    let _silent = TcpStream::connect(studio.address).await.unwrap();
    let stream = TcpStream::connect(studio.address).await.unwrap();
    let mut half = tls(stream, &studio.dir, STUDIO).await.unwrap();
    half.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    let began = Instant::now();
    studio.stop().await;
    assert!(began.elapsed() < Duration::from_secs(10));
}

/// Sessions that run, each with the secret of its agent.
async fn crowd(studio: &Studio, who: &Person, size: usize) -> Vec<(SessionId, Handle, String)> {
    let mut crowd = Vec::new();
    for _ in 0..size {
        let id = studio.running(who).await;
        let secret = AgentSecretKind::Session.random().unwrap();
        let row = AgentCredential {
            id: AgentCredentialId::new(),
            session_id: id,
            generation: 1,
            kind: AgentSecretKind::Session,
            secret_hash: secret.hash(),
            expires_at: studio.time.now().plus(Duration::from_secs(86_400)),
            used_at: None,
            revoked_at: None,
            replaced_by: None,
        };
        studio.store.add_agent_credential(row).await.unwrap();
        let session = studio.app.store.session(id).await.unwrap().unwrap();
        crowd.push((id, session.handle, secret.expose().to_owned()));
    }
    crowd
}

/// AT-DEPL-05-4, the part of the endpoint: an instance without the lease has
/// no endpoint and no agents, and whoever has the lease gets all of them back
/// inside the grace, although they come at one moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_depl_05_4_all_agents_come_back_after_a_takeover() {
    let size = std::env::var("OPENSEAT_STUDIO_TEST_CROWD");
    let size = size.map_or(100, |size| size.parse().unwrap());
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = free.local_addr().unwrap();
    drop(free);
    let studio = Studio::start(|config| {
        by_url(config);
        config.server.listen = address;
        config.lifecycle.lease_ttl = openseat_studio_types::units::Duration::secs(6);
    })
    .await;
    let ana = studio.person("ana", false).await;
    let crowd = crowd(&studio, &ana, size).await;
    let agents = &studio.app.agents;

    // Each goes on until it is in, and then until its connection ends.
    let mut tasks = tokio::task::JoinSet::new();
    for (id, handle, secret) in crowd.clone() {
        let dir = studio.dir.clone();
        tasks.spawn(async move {
            loop {
                if let Ok(mut agent) = dial(address, &dir, &secret).await {
                    agent.hello(id, 1, &handle, true).await;
                    while read_control::<ServerFrame, _>(&mut agent.control)
                        .await
                        .is_ok()
                    {}
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
    }
    let connected = || {
        crowd
            .iter()
            .filter(|(id, ..)| agents.is_connected(*id, 1))
            .count()
    };
    let all_in = async |what: &str| {
        let began = Instant::now();
        while connected() < size {
            let grace = studio.app.config.agent.reconnect_grace.std();
            assert!(began.elapsed() < grace, "{what}: {} are in", connected());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        eprintln!("{what}: {size} agents in {:?}", began.elapsed());
    };
    all_in("at first").await;

    let taken = "UPDATE leases SET epoch = epoch + 1, holder = 'other'";
    studio.store.seed(taken).await.unwrap();
    until("the listener is closed", async || {
        TcpStream::connect(address).await.is_err()
    })
    .await;
    until("every agent is cut", async || connected() == 0).await;
    // Nothing opens while another one has the lease.
    for _ in 0..20 {
        assert!(TcpStream::connect(address).await.is_err());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let gone = "UPDATE leases SET expires_at = 0";
    studio.store.seed(gone).await.unwrap();
    until("the listener is open", async || {
        TcpStream::connect(address).await.is_ok()
    })
    .await;
    all_in("after the takeover").await;
    tasks.shutdown().await;
    studio.stop().await;
}
