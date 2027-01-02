//! `network-canary`: tries what the network policies have to block and what
//! they have to let through (KINS-04).
//!
//! The operator saves the log of the pod as the result, so the one line of
//! JSON is all that stands there. Why something failed goes to the message
//! that the kubelet keeps of the container.

mod addresses;

use super::message;
use crate::{canary, session::Stops};
use futures_util::future::join_all;
use openseat_studio_types::endpoint::AgentUrl;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::kubernetes::evidence::{Attempt, CanaryLine, Family, Reached, Target};
use openseat_studio_types::kubernetes::network::{METADATA_PROBES, NFS_PORT};
use openseat_studio_types::kubernetes::pod::{CANARY_ANCHOR_ENV, CANARY_PORT, NetworkCanary};
use openseat_studio_types::secret::random;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket, lookup_host};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;

/// How long the pod waits before it tries. The rules reach a new pod some
/// seconds after it starts: 3.7 s was seen (experiments/X-21).
const SETTLE: Duration = Duration::from_secs(20);
/// How long one attempt may take.
const WAIT: Duration = Duration::from_secs(5);
/// A question to a resolver is one packet, which can get lost.
const QUESTIONS: u32 = 3;
const HTTP: u16 = 80;
const DNS: u16 = 53;

/// Writes one line of JSON,
/// [`openseat_studio_types::kubernetes::evidence::CanaryLine`], to the
/// standard output.
///
/// It succeeds where every attempt was made, whatever came of it: a cluster
/// that enforces nothing is a result too.
pub(super) fn run(canary: &NetworkCanary) -> Result<ExitCode> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| failed(&e))?;
    let done = runtime.block_on(async {
        match canary {
            NetworkCanary::Listen => listen().await,
            NetworkCanary::Try {
                url,
                peers,
                storage_servers,
            } => {
                let trust = std::env::var(CANARY_ANCHOR_ENV).unwrap_or_default();
                let tls = connector(&trust)?;
                sleep(SETTLE).await;
                let resolv = std::fs::read_to_string("/etc/resolv.conf")?;
                let own = addresses::own()?;
                let name = addresses::api_name(&resolv);
                let line = Test {
                    families: families(&own),
                    resolvers: addresses::resolvers(&resolv),
                    api: api(&name).await,
                    name: &name,
                    url,
                    tls,
                    peers,
                    storage_servers,
                };
                write(&line.run().await)
            }
        }
    });
    // The lookup of a name can hold a thread that nobody waits for.
    runtime.shutdown_background();
    done.map(|()| ExitCode::SUCCESS).map_err(|e| failed(&e))
}

fn failed(e: &io::Error) -> Error {
    let text = format!("The network test cannot be made: {e}.");
    Error::new(ErrorCode::InternalUnexpected, text)
}

fn write(line: &CanaryLine) -> io::Result<()> {
    use std::io::Write as _;
    let mut out = io::stdout().lock();
    writeln!(out, "{}", serde_json::to_string(line)?)?;
    out.flush()
}

fn families(own: &[IpAddr]) -> Vec<Family> {
    let mut all: Vec<Family> = own.iter().copied().map(Family::of).collect();
    all.sort_unstable();
    all.dedup();
    all
}

/// The second pod: it listens, shows that this works, and stays until it is
/// told to end.
async fn listen() -> io::Result<()> {
    let mut stops = Stops::new().map_err(|e| io::Error::other(e.message))?;
    let own = addresses::own()?;
    if own.is_empty() {
        return Err(io::Error::other("the pod has no address"));
    }
    for address in &own {
        let listener = TcpListener::bind((*address, CANARY_PORT)).await?;
        tokio::spawn(async move {
            loop {
                // One that is there was reached. Nothing is said to it.
                if listener.accept().await.is_err() {
                    sleep(Duration::from_millis(100)).await;
                }
            }
        });
    }
    let tries = own.iter().map(|address| async {
        let reached = connect(*address, CANARY_PORT).await;
        attempt(Target::OwnListener, *address, reached)
    });
    write(&CanaryLine {
        families: families(&own),
        attempts: join_all(tries).await,
    })?;
    stops.asked().await;
    Ok(())
}

/// The addresses of the API: the one that every container is told, and those
/// of its name, which can have one in the other family.
async fn api(name: &str) -> Vec<SocketAddr> {
    let var = |name| std::env::var(name).ok();
    let port = var("KUBERNETES_SERVICE_PORT").and_then(|p| p.parse().ok());
    let port = port.unwrap_or(443);
    let told = var("KUBERNETES_SERVICE_HOST").and_then(|a| a.parse().ok());
    let mut all: Vec<SocketAddr> = told.map(|a: IpAddr| (a, port).into()).into_iter().collect();
    all.extend(look_up(name, port).await.unwrap_or_default());
    all.sort_unstable();
    all.dedup();
    all
}

async fn look_up(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let found = timeout(WAIT, lookup_host((host, port))).await?;
    Ok(found?.collect())
}

/// What the first pod tries.
struct Test<'a> {
    families: Vec<Family>,
    resolvers: Vec<IpAddr>,
    api: Vec<SocketAddr>,
    /// What the resolvers are asked for.
    name: &'a str,
    url: &'a AgentUrl,
    tls: TlsConnector,
    peers: &'a [IpAddr],
    storage_servers: &'a [IpAddr],
}

impl Test<'_> {
    /// Makes every attempt once, all of them at the same time.
    async fn run(&self) -> CanaryLine {
        let mine = |a: &&IpAddr| self.families.contains(&Family::of(**a));
        let mut blocked: Vec<(Target, SocketAddr)> = Vec::new();
        for address in METADATA_PROBES.iter().filter(mine) {
            blocked.push((Target::Metadata, (*address, HTTP).into()));
        }
        for address in self.storage_servers.iter().filter(mine) {
            blocked.push((Target::StorageServer, (*address, NFS_PORT).into()));
        }
        for address in self.peers.iter().filter(mine) {
            blocked.push((Target::Session, (*address, CANARY_PORT).into()));
        }
        let api = self.api.iter().filter(|a| mine(&&a.ip()));
        blocked.extend(api.map(|a| (Target::KubernetesApi, *a)));

        let tries = blocked.into_iter().map(|(target, to)| async move {
            let reached = connect(to.ip(), to.port()).await;
            attempt(target, to.ip(), reached)
        });
        let (mut attempts, dns, url) = tokio::join!(join_all(tries), self.dns(), self.agent_url());
        attempts.extend(dns);
        attempts.extend(url);
        for family in &self.families {
            for target in [
                Target::Session,
                Target::KubernetesApi,
                Target::Dns,
                Target::AgentUrl,
            ] {
                let is_there = |a: &Attempt| (a.target, a.family) == (target, *family);
                if !attempts.iter().any(is_there) {
                    attempts.push(Attempt {
                        target,
                        family: *family,
                        address: None,
                        reached: Reached::NoAddress,
                    });
                }
            }
        }
        CanaryLine {
            families: self.families.clone(),
            attempts,
        }
    }

    /// Asks each resolver of the pod.
    async fn dns(&self) -> Vec<Attempt> {
        let mine = self.resolvers.iter();
        let mine = mine.filter(|a| self.families.contains(&Family::of(**a)));
        let tries = mine.map(|address| async move {
            let answer = ask(*address, self.name).await;
            if let Err(e) = &answer {
                message::leave(&format!("The resolver {address} gave no answer: {e}."));
            }
            attempt(Target::Dns, *address, answer.is_ok())
        });
        join_all(tries).await
    }

    /// Connects to `agent.url` in each family. Of several addresses one is
    /// enough, as for an agent.
    async fn agent_url(&self) -> Vec<Attempt> {
        let (host, port) = (self.url.host(), self.url.port());
        let found = look_up(host, port).await.unwrap_or_else(|e| {
            message::leave(&format!("The name {host} was not found: {e}."));
            Vec::new()
        });
        let mut attempts = Vec::new();
        for family in &self.families {
            let of_family = found.iter().filter(|a| Family::of(a.ip()) == *family);
            let tries = join_all(of_family.map(|address| async move {
                let done = self.handshake(*address).await;
                if let Err(e) = &done {
                    message::leave(&format!("No TLS with {host} at {address}: {e}."));
                }
                attempt(Target::AgentUrl, address.ip(), done.is_ok())
            }));
            let mut tries = tries.await;
            tries.sort_by_key(|a| a.reached != Reached::Yes);
            attempts.extend(tries.into_iter().next());
        }
        attempts
    }

    async fn handshake(&self, address: SocketAddr) -> io::Result<()> {
        let name = ServerName::try_from(self.url.host().to_owned()).map_err(io::Error::other)?;
        timeout(WAIT, async {
            let stream = TcpStream::connect(address).await?;
            self.tls.connect(name, stream).await.map(drop)
        })
        .await?
    }
}

fn attempt(target: Target, address: IpAddr, reached: bool) -> Attempt {
    Attempt {
        target,
        family: Family::of(address),
        address: Some(address),
        reached: if reached { Reached::Yes } else { Reached::No },
    }
}

/// Whether there is a connection. One that is refused is none: a plugin can
/// block with a refusal, which looks the same from here. That a target was
/// alive the second pod shows, and not this one.
async fn connect(address: IpAddr, port: u16) -> bool {
    let tried = timeout(WAIT, TcpStream::connect((address, port))).await;
    matches!(tried, Ok(Ok(_)))
}

/// Asks a resolver for a name. Every answer counts, also that there is no
/// such name: the resolver was reached.
async fn ask(resolver: IpAddr, name: &str) -> io::Result<()> {
    let any: IpAddr = match resolver {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0)).await?;
    socket.connect((resolver, DNS)).await?;
    let id = random::<2>().map_err(|e| io::Error::other(e.message))?;
    let question = canary::question(id, name);
    let mut answer = [0; 512];
    let mut last = io::Error::from(io::ErrorKind::TimedOut);
    for _ in 0..QUESTIONS {
        let once = async {
            socket.send(&question).await?;
            loop {
                let n = socket.recv(&mut answer).await?;
                if canary::is_answer(&answer[..n], id) {
                    return Ok(());
                }
            }
        };
        match timeout(WAIT / QUESTIONS, once).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(e)) => last = e,
            Err(e) => last = e.into(),
        }
    }
    Err(last)
}

/// TLS that trusts the certificates of the operator and nothing else.
fn connector(pem: &str) -> io::Result<TlsConnector> {
    let refused = |why: &str| io::Error::other(format!("{CANARY_ANCHOR_ENV} {why}"));
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let certificate = certificate.map_err(|_| refused("holds no PEM text"))?;
        let added = roots.add(certificate);
        added.map_err(|_| refused("holds a certificate that cannot be used"))?;
    }
    if roots.is_empty() {
        return Err(refused("holds no certificate"));
    }
    #[allow(deprecated)] // As the server.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

#[cfg(test)]
mod tests;
