//! Stands in the place of the server for agents that dial a URL, to try the
//! agent in a cluster without a Studio.
//!
//!     server_stand_in make DIR NAME PORT    certificates and a bootstrap file
//!     server_stand_in serve DIR PORT [N]    with at most N handshakes a second
//!
//! It takes the launch token of DIR/bootstrap.json as it is at that moment
//! (any token where DIR/any exists) and every credential that it gave, also
//! before it was started again (DIR/given holds them), sends
//! DIR/plan.json where the agent has no plan, and prints what the agents say.
//! It reads orders from its standard input: `cut` drops all connections,
//! `leave` closes them as a server that stops, `stop` ends the sessions.

use openseat_studio_agent::channel::{
    Mux, Role, WsByteStream, read_control, websocket_config, write_control,
};
use openseat_studio_types::Handle;
use openseat_studio_types::agent::{
    AgentFrame, BootstrapFile, ChannelLimits, Close, Credential, ServerFrame, StopOrder, Welcome,
    close,
};
use openseat_studio_types::api::PROBLEM_JSON;
use openseat_studio_types::id::SessionId;
use openseat_studio_types::launcher::BootstrapMaterial;
use openseat_studio_types::names::{AGENT_PATH, AGENT_SUBPROTOCOL, BOOTSTRAP_FILE};
use openseat_studio_types::secret::{AgentSecretKind, Secret};
use openseat_studio_types::time::{Clock, SystemClock};
use openseat_studio_types::units::{Duration as Span, Size};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashSet;
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

type Failure = Box<dyn std::error::Error + Send + Sync>;
const MAX: usize = 4 << 20;
const GIVEN: &str = "given";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    Cut,
    Leave,
    Stop,
}

struct Studio {
    dir: PathBuf,
    began: Instant,
    given: Mutex<HashSet<String>>,
    live: Mutex<usize>,
    orders: broadcast::Sender<Order>,
    acceptor: TlsAcceptor,
    /// Held for the time that one handshake may cost.
    next: Mutex<Instant>,
    cost: Duration,
}

impl Studio {
    fn say(&self, what: std::fmt::Arguments<'_>) {
        println!("{:8.3} {what}", self.began.elapsed().as_secs_f64());
    }

    /// Whether the bearer is good. The secret is never printed.
    fn knows(&self, bearer: &str) -> bool {
        if AgentSecretKind::of(bearer) == Some(AgentSecretKind::Session) {
            return self.given.lock().unwrap().contains(bearer);
        }
        let now = std::fs::read_to_string(self.dir.join(BOOTSTRAP_FILE)).unwrap_or_default();
        self.dir.join("any").exists()
            || BootstrapFile::parse(&now).is_ok_and(|f| f.launch_token.expose() == bearer)
    }

    fn give(&self, credential: &str) -> std::io::Result<()> {
        let mut given = self.given.lock().unwrap();
        given.insert(credential.to_owned());
        let file = self.dir.join(GIVEN);
        let mut file = File::options().create(true).append(true).open(file)?;
        writeln!(file, "{credential}")
    }

    fn count(&self, by: isize) -> usize {
        let mut live = self.live.lock().unwrap();
        *live = live.saturating_add_signed(by);
        *live
    }

    async fn serve(&self, io: TcpStream) -> Result<(), Failure> {
        let from = io.peer_addr()?;
        if !self.cost.is_zero() {
            // By a plan and not by a sleep after each other, or a busy machine
            // makes it slower than it was asked to be.
            let turn = {
                let mut next = self.next.lock().unwrap();
                *next = (*next).max(Instant::now()) + self.cost;
                *next
            };
            tokio::time::sleep_until(turn.into()).await;
        }
        let io = match self.acceptor.accept(io).await {
            Ok(io) => io,
            Err(error) => {
                self.say(format_args!("{from} no TLS: {error}"));
                return Ok(());
            }
        };
        let tls = io.get_ref().1.protocol_version();
        let mut kind = "nothing";
        let check = |request: &Request, mut answer: Response| -> Result<Response, ErrorResponse> {
            let bearer = request.headers().get("authorization");
            let bearer = bearer.and_then(|v| v.to_str().ok()?.strip_prefix("Bearer "));
            kind = match bearer.and_then(AgentSecretKind::of) {
                Some(AgentSecretKind::Launch) => "its launch token",
                Some(AgentSecretKind::Session) => "a credential",
                None => "no secret",
            };
            if request.uri().path() == AGENT_PATH && bearer.is_some_and(|b| self.knows(b)) {
                let protocol = AGENT_SUBPROTOCOL.parse().unwrap();
                let headers = answer.headers_mut();
                headers.insert("sec-websocket-protocol", protocol);
                return Ok(answer);
            }
            let mut refused = ErrorResponse::new(None);
            *refused.status_mut() = 401.try_into().unwrap();
            let headers = refused.headers_mut();
            headers.insert("content-type", PROBLEM_JSON.parse().unwrap());
            Err(refused)
        };
        let socket = accept_hdr_async_with_config(io, check, Some(websocket_config(MAX))).await;
        let socket = match socket {
            Ok(socket) => WsByteStream::new(socket, MAX),
            Err(error) => {
                self.say(format_args!("{from} refused with {kind}: {error}"));
                return Ok(());
            }
        };
        let code = socket.close_code();
        let (mux, mut inbound) = Mux::start(socket, Role::Studio, 256);
        let mut control = inbound.recv().await.ok_or("no control stream")?;
        let AgentFrame::Hello(hello) = read_control(&mut control).await.map_err(|e| e.message)?
        else {
            return Err("no hello".into());
        };
        let who = hello.handle.to_string();
        let secret = AgentSecretKind::Session.random().map_err(|e| e.message)?;
        self.give(secret.expose())?;
        let welcome = ServerFrame::Welcome(Box::new(welcome(secret, !self.cost.is_zero())));
        write_control(&mut control, &welcome)
            .await
            .map_err(|e| e.message)?;
        let mut orders = self.orders.subscribe();
        let live = self.count(1);
        self.say(format_args!(
            "{who} is in with {kind}, {tls:?}, has_plan={}, live={live}",
            hello.has_plan
        ));
        if !hello.has_plan
            && let Ok(plan) = std::fs::read(self.dir.join("plan.json"))
        {
            let plan = ServerFrame::Plan(Box::new(serde_json::from_slice(&plan)?));
            write_control(&mut control, &plan)
                .await
                .map_err(|e| e.message)?;
        }
        let (mut reader, mut writer) = tokio::io::split(control);
        let why = loop {
            let answer = tokio::select! {
                frame = read_control::<AgentFrame, _>(&mut reader) => match frame {
                    Ok(AgentFrame::Heartbeat(seq)) => ServerFrame::HeartbeatAck(seq),
                    Ok(AgentFrame::Close(c)) => break format!("the agent closed it: {}", c.reason),
                    Ok(AgentFrame::Activity(_) | AgentFrame::Ports(_)) => continue,
                    Ok(frame) => {
                        self.say(format_args!("{who} says {frame:?}"));
                        continue;
                    }
                    Err(error) => break error.message,
                },
                order = orders.recv() => match order? {
                    Order::Cut => break "it was cut".into(),
                    Order::Leave => {
                        code.set(close::GOING_AWAY);
                        ServerFrame::Close(Close { code: "normal".into(), reason: "restart".into() })
                    }
                    Order::Stop => ServerFrame::Stop(StopOrder {
                        signal: "SIGTERM".into(),
                        grace: Span::secs(5),
                        stop_hooks: 0,
                    }),
                },
            };
            if let Err(error) = write_control(&mut writer, &answer).await {
                break error.message;
            }
        };
        drop(mux);
        let live = self.count(-1);
        self.say(format_args!("{who} is gone: {why}, live={live}"));
        Ok(())
    }
}

/// In a crowd the agents share the network of one machine. Each would read
/// its whole table of connections for the ports of its session, which takes
/// the processors from the handshakes that the trial is about.
fn welcome(secret: Secret, crowd: bool) -> Welcome {
    let now = SystemClock.now();
    Welcome {
        protocol_version: 1,
        credential: Some(Credential {
            secret,
            rotate_at: now.plus(Duration::from_secs(3600)),
            expires_at: now.plus(Duration::from_secs(86400)),
        }),
        heartbeat_interval: Span::secs(10),
        heartbeat_misses: 3,
        activity_interval: Span::secs(if crowd { 3600 } else { 30 }),
        ports_interval: Span::secs(if crowd { 3600 } else { 5 }),
        log_ring_bytes: Size::mib(4),
        limits: ChannelLimits {
            max_streams: 256,
            max_frame: Size::mib(1),
            max_message: Size::mib(4),
        },
        server_time: now,
        shared_loopback: false,
        ssh: None,
    }
}

fn make(dir: &Path, name: &str, port: &str) -> Result<(), Failure> {
    let mut params = CertificateParams::new(Vec::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate()?;
    let ca = params.self_signed(&ca_key)?;
    let key = KeyPair::generate()?;
    let cert = CertificateParams::new(vec![name.to_owned()])?.signed_by(&key, &ca, &ca_key)?;
    let material = BootstrapFile::from(&BootstrapMaterial {
        launch_token: AgentSecretKind::Launch.random().map_err(|e| e.message)?,
        server_address: format!("https://{name}:{port}{AGENT_PATH}"),
        trust_anchor: ca.pem(),
        session_id: SessionId::new(),
        generation: 1,
        handle: Handle::random().map_err(|e| e.message)?,
    });
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("cert.pem"), cert.pem())?;
    std::fs::write(dir.join("key.pem"), key.serialize_pem())?;
    std::fs::write(dir.join(BOOTSTRAP_FILE), serde_json::to_vec(&material)?)?;
    Ok(())
}

async fn serve(dir: PathBuf, port: u16, a_second: u32) -> Result<(), Failure> {
    #[allow(deprecated)] // As the agent.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs = CertificateDer::pem_file_iter(dir.join("cert.pem"))?.collect::<Result<_, _>>()?;
    let key = PrivateKeyDer::from_pem_file(dir.join("key.pem"))?;
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    let given = std::fs::read_to_string(dir.join(GIVEN)).unwrap_or_default();
    let studio = Arc::new(Studio {
        given: Mutex::new(given.lines().map(str::to_owned).collect()),
        dir,
        began: Instant::now(),
        live: Mutex::default(),
        orders: broadcast::channel(16).0,
        acceptor: TlsAcceptor::from(Arc::new(config)),
        next: Mutex::new(Instant::now()),
        cost: Duration::from_secs(1)
            .checked_div(a_second)
            .unwrap_or_default(),
    });
    let listener = TcpListener::bind(("::", port)).await?;
    studio.say(format_args!("serves"));
    let (tell, mut orders) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lines().map_while(Result::ok) {
            let _ = tell.send(line);
        }
    });
    loop {
        tokio::select! {
            io = listener.accept() => {
                let studio = Arc::clone(&studio);
                let io = io?.0;
                tokio::spawn(async move {
                    if let Err(error) = studio.serve(io).await {
                        studio.say(format_args!("a connection failed: {error}"));
                    }
                });
            }
            line = orders.recv() => {
                let order = match line.as_deref() {
                    None | Some("quit") => return Ok(()),
                    Some("cut") => Order::Cut,
                    Some("leave") => Order::Leave,
                    Some("stop") => Order::Stop,
                    Some(other) => {
                        studio.say(format_args!("no such order: {other}"));
                        continue;
                    }
                };
                studio.say(format_args!("an order"));
                let _ = studio.orders.send(order);
            }
        }
    }
}

fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["make", dir, name, port] => make(dir.as_ref(), name, port),
        ["serve", dir, port, ref rest @ ..] => {
            let a_second = rest.first().map_or(Ok(0), |n| n.parse())?;
            tokio::runtime::Runtime::new()?.block_on(serve(dir.into(), port.parse()?, a_second))
        }
        _ => Err("usage: server_stand_in make DIR NAME PORT | serve DIR PORT [N]".into()),
    }
}
