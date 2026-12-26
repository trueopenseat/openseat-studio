//! The endpoint of the server that the experiments need: the agent channel
//! with the code of the product, a WebSocket for browsers, readiness, and a
//! lease between replicas. It has no store and accepts every bearer.
//!
//! GET  /api/v1/agent/connect?id=N&hb=10&misses=3   an agent
//! GET  /ws?ping=25                                 a browser; 0 is no ping
//! GET  /ws?ping=0&mute=1                           the same, and no answer
//! GET  /healthz                                    200 only with the lease
//! GET  /stats
//! POST /traffic?percent=5&seconds=60               streams over a sample

use crate::{Failure, Options, now};
use futures_util::{SinkExt, StreamExt};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, header};
use hyper_util::rt::TokioIo;
use openseat_studio_agent::channel::{
    Mux, Role, VERSION, WsByteStream, open_stream, read_control, websocket_config, write_control,
};
use openseat_studio_types::agent::{
    AgentFrame, ChannelLimits, ServerFrame, StreamOpen, StreamTarget, Welcome, close,
};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::names::AGENT_SUBPROTOCOL;
use openseat_studio_types::time::Timestamp;
use openseat_studio_types::units::{Duration as Span, Size};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::{Instant, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role as WsRole;
use tokio_tungstenite::tungstenite::{Message, protocol::CloseFrame};

#[derive(Default)]
struct Counts {
    accepted: u64,
    refused_not_holder: u64,
    refused_already: u64,
    ended: HashMap<String, u64>,
    browsers: u64,
    peak: usize,
}

struct State {
    name: String,
    live: Mutex<HashMap<String, Mux>>,
    counts: Mutex<Counts>,
    holder: watch::Sender<bool>,
    leaving: watch::Sender<bool>,
    plan: Option<ServerFrame>,
}

type Answer = Response<Full<Bytes>>;

fn answer(status: StatusCode, text: String) -> Answer {
    let mut r = Response::new(Full::new(Bytes::from(text)));
    *r.status_mut() = status;
    r
}

fn query(req: &Request<Incoming>) -> HashMap<String, String> {
    let pairs = req
        .uri()
        .query()
        .unwrap_or("")
        .split('&')
        .filter_map(|p| p.split_once('='));
    pairs.map(|(k, v)| (k.to_owned(), v.to_owned())).collect()
}

fn number(q: &HashMap<String, String>, name: &str, default: u64) -> u64 {
    q.get(name).and_then(|t| t.parse().ok()).unwrap_or(default)
}

fn memory() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find(|l| l.starts_with("VmRSS"))
        .unwrap_or("")
        .replace('\t', " ")
}

fn switch(req: &Request<Incoming>, protocol: Option<&'static str>) -> Option<Answer> {
    let key = req.headers().get(header::SEC_WEBSOCKET_KEY)?;
    let mut r = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(
            header::SEC_WEBSOCKET_ACCEPT,
            derive_accept_key(key.as_bytes()),
        );
    if let Some(p) = protocol {
        r = r.header(header::SEC_WEBSOCKET_PROTOCOL, p);
    }
    r.body(Full::default()).ok()
}

async fn handle(state: Arc<State>, mut req: Request<Incoming>) -> Result<Answer, Failure> {
    let q = query(&req);
    let holder = *state.holder.borrow();
    Ok(match req.uri().path() {
        "/healthz" if holder => answer(StatusCode::OK, "holder\n".into()),
        "/healthz" => answer(StatusCode::SERVICE_UNAVAILABLE, "standby\n".into()),
        "/stats" => {
            let live = state.live.lock().unwrap().len();
            let c = state.counts.lock().unwrap();
            answer(
                StatusCode::OK,
                format!(
                    "{} holder={holder} live={live} peak={} accepted={} browsers={} refused_not_holder={} refused_already={} ended={:?} {}\n",
                    state.name,
                    c.peak,
                    c.accepted,
                    c.browsers,
                    c.refused_not_holder,
                    c.refused_already,
                    c.ended,
                    memory()
                ),
            )
        }
        "/traffic" => {
            let said = traffic(&state, number(&q, "percent", 5), number(&q, "seconds", 60)).await;
            answer(StatusCode::OK, said)
        }
        "/api/v1/agent/connect" => {
            if !holder {
                state.counts.lock().unwrap().refused_not_holder += 1;
                println!("{} {} agent refused, no lease", now(), state.name);
                return Ok(answer(StatusCode::SERVICE_UNAVAILABLE, "standby\n".into()));
            }
            let id = q.get("id").cloned().unwrap_or_default();
            if state.live.lock().unwrap().contains_key(&id) {
                state.counts.lock().unwrap().refused_already += 1;
                return Ok(answer(
                    StatusCode::CONFLICT,
                    "agent.already_connected\n".into(),
                ));
            }
            let offered = req.headers().get(header::SEC_WEBSOCKET_PROTOCOL);
            if offered.is_none_or(|v| v != AGENT_SUBPROTOCOL) {
                return Ok(answer(StatusCode::UPGRADE_REQUIRED, "subprotocol\n".into()));
            }
            let Some(back) = switch(&req, Some(AGENT_SUBPROTOCOL)) else {
                return Ok(answer(StatusCode::BAD_REQUEST, "no upgrade\n".into()));
            };
            let (beat, misses) = (number(&q, "hb", 10), number(&q, "misses", 3));
            let upgrade = hyper::upgrade::on(&mut req);
            tokio::spawn(async move {
                let start = Instant::now();
                let why = match upgrade.await {
                    Ok(io) => agent(&state, &id, TokioIo::new(io), beat, misses).await,
                    Err(e) => format!("upgrade: {e}"),
                };
                state.live.lock().unwrap().remove(&id);
                println!(
                    "{} {} agent {id} ended after {:.1} s: {why}",
                    now(),
                    state.name,
                    start.elapsed().as_secs_f64()
                );
                *state.counts.lock().unwrap().ended.entry(why).or_default() += 1;
            });
            back
        }
        "/ws" => {
            let Some(back) = switch(&req, None) else {
                return Ok(answer(StatusCode::BAD_REQUEST, "no upgrade\n".into()));
            };
            let (ping, mute) = (number(&q, "ping", 25), number(&q, "mute", 0) == 1);
            let upgrade = hyper::upgrade::on(&mut req);
            tokio::spawn(async move {
                if let Ok(io) = upgrade.await {
                    browser(&state, TokioIo::new(io), ping, mute).await;
                }
            });
            back
        }
        _ => answer(StatusCode::NOT_FOUND, "nothing here\n".into()),
    })
}

/// Serves one agent and says why it ended.
async fn agent(
    state: &State,
    id: &str,
    io: TokioIo<hyper::upgrade::Upgraded>,
    beat: u64,
    misses: u64,
) -> String {
    const MAX: usize = 4 << 20;
    let socket =
        WebSocketStream::from_raw_socket(io, WsRole::Server, Some(websocket_config(MAX))).await;
    let bytes = WsByteStream::new(socket, MAX);
    let code = bytes.close_code();
    code.set(close::GOING_AWAY);
    let (mux, mut inbound) = Mux::start(bytes, Role::Studio, 256);
    let window = Duration::from_secs(beat * misses);
    let Ok(Some(mut control)) = timeout(window, inbound.recv()).await else {
        return "no control stream".into();
    };
    let Ok(AgentFrame::Hello(_)) = read_control(&mut control).await else {
        return "no hello".into();
    };
    let welcome = ServerFrame::Welcome(Box::new(Welcome {
        protocol_version: VERSION,
        credential: None,
        heartbeat_interval: Span::secs(beat),
        heartbeat_misses: u32::try_from(misses).unwrap_or(3),
        activity_interval: Span::hours(24),
        ports_interval: Span::hours(24),
        log_ring_bytes: Size::mib(1),
        limits: ChannelLimits {
            max_streams: 256,
            max_frame: Size::mib(1),
            max_message: Size::mib(4),
        },
        server_time: Timestamp::from_millis((now() * 1000.0) as i64),
        shared_loopback: false,
        ssh: None,
    }));
    if write_control(&mut control, &welcome).await.is_err() {
        return "lost in the greeting".into();
    }
    if let Some(plan) = &state.plan
        && write_control(&mut control, plan).await.is_err()
    {
        return "lost at the plan".into();
    }
    {
        let mut live = state.live.lock().unwrap();
        live.insert(id.to_owned(), mux);
        let mut c = state.counts.lock().unwrap();
        c.accepted += 1;
        c.peak = c.peak.max(live.len());
    }
    let mut leaving = state.leaving.subscribe();
    loop {
        let frame = tokio::select! {
            f = timeout(window, read_control::<AgentFrame, _>(&mut control)) => f,
            () = left(&mut leaving) => {
                let _ = control.shutdown().await;
                return "the server leaves".into();
            }
        };
        match frame {
            Err(_) => return "silent".into(),
            Ok(Err(_)) => return "connection lost".into(),
            Ok(Ok(AgentFrame::Heartbeat(seq))) => {
                if write_control(&mut control, &ServerFrame::HeartbeatAck(seq))
                    .await
                    .is_err()
                {
                    return "connection lost".into();
                }
            }
            Ok(Ok(AgentFrame::Close(c))) => return format!("closed by the agent: {}", c.reason),
            Ok(Ok(other)) if state.plan.is_some() => println!("{} agent says {other:?}", now()),
            Ok(Ok(_)) => {}
        }
    }
}

async fn browser(state: &State, io: TokioIo<hyper::upgrade::Upgraded>, ping: u64, mute: bool) {
    state.counts.lock().unwrap().browsers += 1;
    let mut socket = WebSocketStream::from_raw_socket(io, WsRole::Server, None).await;
    let (start, mut pongs) = (Instant::now(), 0);
    let mut leaving = state.leaving.subscribe();
    let every = Duration::from_secs(if ping == 0 { 86400 } else { ping });
    let mut beat = tokio::time::interval_at(Instant::now() + every, every);
    let why = loop {
        tokio::select! {
            _ = beat.tick() => {
                if let Err(e) = socket.send(Message::Ping(Bytes::from_static(b"studio"))).await { break format!("ping: {e}"); }
            }
            () = left(&mut leaving) => {
                let _ = socket.close(Some(CloseFrame { code: 1012.into(), reason: "restart".into() })).await;
                break "the server leaves".into();
            }
            m = socket.next() => match m {
                Some(Ok(Message::Pong(_))) => pongs += 1,
                Some(Ok(m @ (Message::Text(_) | Message::Binary(_)))) if !mute => { let _ = socket.send(m).await; }
                Some(Ok(Message::Close(c))) => break format!("close {c:?}"),
                Some(Ok(_)) => {}
                Some(Err(e)) => break e.to_string(),
                None => break "end".into(),
            }
        }
    };
    println!(
        "{} {} browser ping={ping} ended after {:.1} s, {pongs} pongs: {why}",
        now(),
        state.name,
        start.elapsed().as_secs_f64()
    );
}

/// On a sample of the agents: one stream that carries a few kilobytes each
/// second, and beside it a new stream every second.
async fn traffic(state: &Arc<State>, percent: u64, seconds: u64) -> String {
    let sample: Vec<Mux> = {
        let live = state.live.lock().unwrap();
        let n = (live.len() as u64 * percent).div_ceil(100);
        live.values().take(n as usize).cloned().collect()
    };
    let agents = sample.len();
    let target = || StreamOpen {
        target: StreamTarget::Tcp {
            host: "127.0.0.1".into(),
            port: 7,
        },
        request_id: RequestId::new(),
    };
    let mut tasks = Vec::new();
    for mux in sample {
        tasks.push(tokio::spawn(async move {
            let (mut opened, mut failed, mut echoed, mut times) = (0u32, 0u32, 0u64, Vec::new());
            let mut steady = open_stream(&mux, &target()).await.ok();
            for _ in 0..seconds {
                let start = Instant::now();
                match timeout(Duration::from_secs(30), open_stream(&mux, &target())).await {
                    Ok(Ok(_)) => {
                        opened += 1;
                        times.push(start.elapsed().as_millis());
                    }
                    _ => failed += 1,
                }
                if let Some(s) = &mut steady {
                    let mut part = [7; 4096];
                    let ok = async {
                        s.write_all(&part).await?;
                        s.flush().await?;
                        s.read_exact(&mut part).await
                    };
                    match timeout(Duration::from_secs(30), ok).await {
                        Ok(Ok(_)) => echoed += 4096,
                        _ => {
                            steady = None;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(1).saturating_sub(start.elapsed())).await;
            }
            (opened, failed, echoed, times, steady.is_none())
        }));
    }
    let (mut opened, mut failed, mut echoed, mut times, mut broken) = (0, 0, 0, Vec::new(), 0);
    for t in tasks {
        if let Ok((o, f, e, t, b)) = t.await {
            opened += o;
            failed += f;
            echoed += e;
            times.extend(t);
            broken += u32::from(b);
        }
    }
    times.sort_unstable();
    let at = |p: usize| {
        times
            .get((times.len() * p / 100).min(times.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0)
    };
    format!(
        "traffic: {agents} agents, {opened} streams opened, {failed} failed, open p50 {} ms p99 {} ms, {echoed} bytes echoed, {broken} steady streams broken\n",
        at(50),
        at(99)
    )
}

/// A lease in a file that the replicas share: holder and end. The holder
/// renews at a third of the time, and gives it back when it leaves.
async fn lease(state: Arc<State>, path: std::path::PathBuf, ttl: f64) {
    let write = |end: f64| {
        let part = path.with_extension(&state.name);
        std::fs::write(&part, format!("{} {end}", state.name))
            .and_then(|()| std::fs::rename(&part, &path))
    };
    loop {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let (who, end) = text.split_once(' ').unwrap_or(("", "0"));
        let mine = who == state.name;
        if *state.leaving.borrow() {
            if mine {
                let _ = write(0.0);
            }
            return;
        }
        let holds =
            (mine || end.parse::<f64>().unwrap_or(0.0) < now()) && write(now() + ttl).is_ok();
        if holds != *state.holder.borrow() {
            println!(
                "{} {} {}",
                now(),
                state.name,
                if holds {
                    "takes the lease"
                } else {
                    "lost the lease"
                }
            );
            state.holder.send_replace(holds);
        }
        let mut leaving = state.leaving.subscribe();
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs_f64(ttl / 3.0)) => {}
            () = left(&mut leaving) => {}
        }
    }
}

async fn connection<S>(state: Arc<State>, io: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |r| handle(Arc::clone(&state), r));
    let _ = hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(io), service)
        .with_upgrades()
        .await;
}

pub async fn run(o: Options) -> Result<i32, Failure> {
    let plan = match o.text("plan") {
        Some(path) => Some(ServerFrame::Plan(Box::new(serde_json::from_slice(
            &std::fs::read(path)?,
        )?))),
        None => None,
    };
    let state = Arc::new(State {
        // Of this process and not of the pod: a container that starts again is a
        // new server.
        name: format!(
            "{}-{}",
            std::env::var("HOSTNAME").unwrap_or_else(|_| "server".into()),
            now() as u64 % 100_000
        ),
        live: Mutex::default(),
        counts: Mutex::default(),
        holder: watch::Sender::new(o.text("lease").is_none()),
        leaving: watch::Sender::new(false),
        plan,
    });
    let held = o.text("lease").map(|path| {
        let ttl = o.number("ttl", 30).unwrap_or(30) as f64;
        tokio::spawn(lease(Arc::clone(&state), path.into(), ttl))
    });
    if let Some(path) = o.text("unix") {
        let listener = tokio::net::UnixListener::bind(path)?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((io, _)) = listener.accept().await {
                tokio::spawn(connection(Arc::clone(&state), io));
            }
        });
    }
    let listener = TcpListener::bind(o.text("listen").unwrap_or("[::]:8490")).await?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    println!("{} {} serves", now(), state.name);
    loop {
        tokio::select! {
            io = listener.accept() => {
                let (io, _) = io?;
                let _ = io.set_nodelay(true);
                tokio::spawn(connection(Arc::clone(&state), io));
            }
            _ = term.recv() => break,
        }
    }
    // An orderly stop: not ready at once, then the connections, then the lease.
    println!(
        "{} {} leaves, {} agents live",
        now(),
        state.name,
        state.live.lock().unwrap().len()
    );
    if held.is_some() {
        state.holder.send_replace(false);
    }
    state.leaving.send_replace(true);
    for _ in 0..50 {
        if state.live.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if let Some(task) = held {
        let _ = task.await;
    }
    println!("{} {} left", now(), state.name);
    Ok(0)
}

/// Waits until the server leaves. The value of the watch is not kept.
async fn left(leaving: &mut watch::Receiver<bool>) {
    let _ = leaving.wait_for(|l| *l).await;
}
