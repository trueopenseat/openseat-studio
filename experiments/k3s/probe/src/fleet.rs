//! Many agents in one process, with the transport, the frames, the heartbeat
//! and the way back of the product.
//!
//! --url --count --ca FILE --first N --ramp PER_SECOND --hb SECONDS
//! `--hb 0` sends no heartbeat, and the server waits an hour for one.

use crate::{Failure, Options, now};
use openseat_studio_agent::channel::{
    Mux, Role, WsByteStream, read_body, read_control, websocket_config, write_all, write_control,
};
use openseat_studio_types::Handle;
use openseat_studio_types::agent::{
    AgentFrame, Hello, Seq, ServerFrame, StreamOpen, StreamResult, VERSIONS,
};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::names::AGENT_SUBPROTOCOL;
use openseat_studio_types::secret::{AgentSecretKind, random};
use openseat_studio_types::time::Timestamp;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::{Instant, MissedTickBehavior, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_tungstenite::client_async_with_config;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderValue, header};

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Where to dial. The host of the URL is looked up at each dial.
pub struct Way {
    pub url: String,
    tls: Option<TlsConnector>,
    host: String,
    port: u16,
}

impl Way {
    pub fn new(url: &str, ca: Option<&str>) -> Result<Self, Failure> {
        let (scheme, rest) = url.split_once("://").ok_or("no scheme")?;
        let authority = rest.split('/').next().unwrap_or("");
        let secure = scheme == "wss";
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse()?),
            None => (authority, if secure { 443 } else { 80 }),
        };
        let tls = if secure {
            let mut roots = RootCertStore::empty();
            for c in CertificateDer::pem_file_iter(ca.ok_or("--ca is missing")?)? {
                roots.add(c?)?;
            }
            // Without post-quantum key exchange, which costs time on an emulated processor.
            #[allow(deprecated)]
            let config = ClientConfig::builder_with_provider(Arc::new(
                tokio_rustls::rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
            Some(TlsConnector::from(Arc::new(config)))
        } else {
            None
        };
        Ok(Self {
            url: url.into(),
            tls,
            host: host.into(),
            port,
        })
    }

    pub async fn dial(&self) -> Result<Box<dyn Io>, Failure> {
        let io = TcpStream::connect((self.host.as_str(), self.port)).await?;
        io.set_nodelay(true)?;
        Ok(match &self.tls {
            Some(tls) => Box::new(
                tls.connect(ServerName::try_from(self.host.clone())?, io)
                    .await?,
            ),
            None => Box::new(io),
        })
    }
}

struct Fleet {
    way: Way,
    beat: u64,
    live: AtomicU64,
    drops: AtomicU64,
    /// When each agent came back after a loss, and how long that took.
    back: Mutex<Vec<(f64, f64)>>,
}

pub async fn run(o: Options) -> Result<i32, Failure> {
    let fleet = Arc::new(Fleet {
        way: Way::new(o.need("url")?, o.text("ca"))?,
        beat: o.number("hb", 10)?,
        live: AtomicU64::new(0),
        drops: AtomicU64::new(0),
        back: Mutex::default(),
    });
    let (first, count) = (o.number("first", 0)?, o.number("count", 1)?);
    let gap = Duration::from_millis(1000 / o.number("ramp", 5)?.max(1));
    for id in first..first + count {
        tokio::spawn(one(Arc::clone(&fleet), id));
        tokio::time::sleep(gap).await;
    }
    println!("{} all dialled", now());
    loop {
        let live = fleet.live.load(Ordering::Relaxed);
        let mut line = format!(
            "{} live {live} of {count}, drops {}",
            now(),
            fleet.drops.load(Ordering::Relaxed)
        );
        let mut back = std::mem::take(&mut *fleet.back.lock().unwrap());
        if !back.is_empty() {
            back.sort_by(|a, b| a.1.total_cmp(&b.1));
            let at = |p: usize| back[(back.len() * p / 100).min(back.len() - 1)].1;
            line += &format!(
                ", back {}: p50 {:.1} s p99 {:.1} s longest {:.1} s",
                back.len(),
                at(50),
                at(99),
                at(100)
            );
        }
        println!("{line}");
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

async fn one(fleet: Arc<Fleet>, id: u64) {
    let mut backoff = 1.0;
    let mut lost_at: Option<Instant> = None;
    loop {
        let mut stood = None;
        let mut good = false;
        let why = serve(&fleet, id, &mut stood, &mut good, lost_at).await;
        if let Some(start) = stood {
            fleet.live.fetch_sub(1, Ordering::Relaxed);
            fleet.drops.fetch_add(1, Ordering::Relaxed);
            println!(
                "{} agent {id} dropped after {:.1} s: {why}",
                now(),
                start.elapsed().as_secs_f64()
            );
            lost_at = Some(Instant::now());
        } else {
            println!("{} agent {id} not admitted: {why}", now());
        }
        if good {
            backoff = 1.0;
        }
        let part = random::<2>().map_or(1.0, |b| f64::from(u16::from_le_bytes(b)) / 65535.0);
        tokio::time::sleep(Duration::from_secs_f64(
            backoff / 2.0 + backoff * part / 2.0,
        ))
        .await;
        backoff = (backoff * 2.0_f64).min(30.0);
    }
}

async fn serve(
    fleet: &Arc<Fleet>,
    id: u64,
    stood: &mut Option<Instant>,
    good: &mut bool,
    lost_at: Option<Instant>,
) -> String {
    let greeted = timeout(Duration::from_secs(30), open(fleet, id)).await;
    let (mux, mut inbound, control, silence) = match greeted {
        Ok(Ok(all)) => all,
        Ok(Err(e)) => return e.to_string(),
        Err(_) => return "no answer in 30 s".into(),
    };
    *stood = Some(Instant::now());
    fleet.live.fetch_add(1, Ordering::Relaxed);
    if let Some(at) = lost_at {
        fleet
            .back
            .lock()
            .unwrap()
            .push((now(), at.elapsed().as_secs_f64()));
    }
    let _mux = mux;
    let (mut reader, mut writer) = tokio::io::split(control);
    let read = async {
        loop {
            match timeout(silence, read_control::<ServerFrame, _>(&mut reader)).await {
                Err(_) => return "the server is silent".to_owned(),
                Ok(Err(e)) => return e.message,
                Ok(Ok(ServerFrame::HeartbeatAck(_))) => *good = true,
                Ok(Ok(ServerFrame::Close(c))) => {
                    return format!("closed by the server: {}", c.code);
                }
                Ok(Ok(_)) => {}
            }
        }
    };
    let write = async {
        let mut beat = tokio::time::interval(Duration::from_secs(if fleet.beat == 0 {
            86400
        } else {
            fleet.beat
        }));
        beat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut seq = 0;
        loop {
            beat.tick().await;
            seq += 1;
            if write_control(&mut writer, &AgentFrame::Heartbeat(Seq { seq }))
                .await
                .is_err()
            {
                // The reader knows why.
                std::future::pending::<()>().await;
            }
        }
    };
    let streams = async {
        while let Some(stream) = inbound.recv().await {
            tokio::spawn(echo(stream));
        }
        "the connection ended".to_owned()
    };
    tokio::select! {
        why = read => why,
        why = streams => why,
        () = write => String::new(),
    }
}

/// Every target is an echo here.
async fn echo(mut stream: openseat_studio_agent::channel::ChannelStream) {
    let Ok(body) = read_body(&mut stream).await else {
        return;
    };
    let result =
        StreamOpen::decode(&body).map_or_else(StreamResult::refused, |_| StreamResult::OPEN);
    let Ok(bytes) = result.encode(VERSIONS[0]) else {
        return;
    };
    if write_all(&mut stream, &bytes).await.is_ok() {
        let (mut r, mut w) = tokio::io::split(stream);
        let _ = tokio::io::copy(&mut r, &mut w).await;
    }
}

type Greeted = (
    Mux,
    openseat_studio_agent::channel::Inbound,
    openseat_studio_agent::channel::ChannelStream,
    Duration,
);

async fn open(fleet: &Fleet, id: u64) -> Result<Greeted, Failure> {
    let io = fleet.way.dial().await?;
    let beat = if fleet.beat == 0 { 3600 } else { fleet.beat };
    let mut request = format!("{}?id={id}&hb={beat}", fleet.way.url).into_client_request()?;
    let secret = AgentSecretKind::Session.random()?;
    let headers = request.headers_mut();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::try_from(format!("Bearer {}", secret.expose()))?,
    );
    headers.insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(AGENT_SUBPROTOCOL),
    );
    let (socket, _) =
        client_async_with_config(request, io, Some(websocket_config(4 << 20))).await?;
    let (mux, inbound) = Mux::start(WsByteStream::new(socket, 64 << 10), Role::Agent, 4096);
    let mut control = mux.open().await?;
    let hello = AgentFrame::Hello(Hello {
        protocol_versions: VERSIONS.to_vec(),
        agent_version: "0.0.0".into(),
        session_id: SessionId::new(),
        generation: 1,
        handle: Handle::random()?,
        started_at: Timestamp::from_millis(0),
        has_plan: false,
        features: Vec::new(),
    });
    write_control(&mut control, &hello).await?;
    match read_control::<ServerFrame, _>(&mut control).await? {
        ServerFrame::Welcome(w) => Ok((
            mux,
            inbound,
            control,
            w.heartbeat_interval.std() * w.heartbeat_misses,
        )),
        _ => Err("no welcome".into()),
    }
}
