//! The way to the server: a socket of this host, or a URL with TLS
//! (AGNT-01, DL-433).

use crate::product::Io;
use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use openseat_studio_types::agent::{BootstrapFile, Dial};
use openseat_studio_types::endpoint::AgentUrl;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::names::AGENT_PATH;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpStream, UnixStream};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::http::Uri;

/// How long an address of a name may be silent before the next one is tried
/// beside it.
const NEXT_ADDRESS: Duration = Duration::from_secs(1);

/// Where the agent dials.
#[derive(Clone)]
pub(crate) struct Endpoint {
    /// What the request for the WebSocket names.
    pub request: Uri,
    way: Way,
}

#[derive(Clone)]
enum Way {
    Socket(PathBuf),
    Tls(Tls),
}

#[derive(Clone)]
struct Tls {
    host: String,
    port: u16,
    name: ServerName<'static>,
    connector: TlsConnector,
}

/// The material cannot be used because of one of its members.
fn broken(member: &str, what: &str) -> Error {
    Error::new(
        ErrorCode::AgentLaunchTokenInvalid,
        format!("The bootstrap file is not valid: its member {member} {what}."),
    )
}

impl Endpoint {
    /// The place that the material names. An error names the member that no
    /// retry can repair.
    pub fn of(material: &BootstrapFile) -> Result<Self> {
        let (member, address, way) = match material.dial() {
            Some(Dial::Socket(path)) => (
                "unix_socket",
                format!("ws://localhost{AGENT_PATH}"),
                Way::Socket(path),
            ),
            Some(Dial::Url(url)) => {
                let url = AgentUrl::parse(&url).ok_or_else(|| broken("url", "is no https URL"))?;
                let name = ServerName::try_from(url.host().to_owned())
                    .map_err(|_| broken("url", "has no host that a certificate can name"))?;
                let address = url.as_str().replacen("https", "wss", 1);
                let tls = Tls {
                    host: url.host().to_owned(),
                    port: url.port(),
                    name,
                    connector: connector(&material.trust_anchor)?,
                };
                ("url", address, Way::Tls(tls))
            }
            None => return Err(broken("url", "is missing")),
        };
        let request = address
            .parse()
            .map_err(|_| broken(member, "cannot stand in a request"))?;
        Ok(Self { request, way })
    }

    /// Whether other programs can stand between the agent and the server.
    pub const fn is_remote(&self) -> bool {
        matches!(self.way, Way::Tls(_))
    }

    /// Connects. Over a URL the certificate was checked when it returns.
    ///
    /// The name is resolved anew each time, and no variable of the
    /// environment has a say.
    pub async fn connect(&self) -> io::Result<Box<dyn Io>> {
        Ok(match &self.way {
            Way::Socket(path) => Box::new(UnixStream::connect(path).await?),
            Way::Tls(tls) => {
                let addresses = tokio::net::lookup_host((&*tls.host, tls.port)).await?;
                let io = reach(addresses).await?;
                // A keystroke does not wait for the answer to the last one.
                io.set_nodelay(true)?;
                Box::new(tls.connector.connect(tls.name.clone(), io).await?)
            }
        })
    }
}

/// TLS that trusts these certificates and nothing else. Whoever built the
/// image chose its roots, so they do not count.
fn connector(trust_anchor: &str) -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    let certificates = CertificateDer::pem_slice_iter(trust_anchor.as_bytes()).flatten();
    let (good, bad) = roots.add_parsable_certificates(certificates);
    if good == 0 {
        return Err(broken("trust_anchor", "holds no certificate"));
    }
    if bad > 0 {
        tracing::warn!("{bad} certificates of the trust anchor cannot be used.");
    }
    // Deprecated for its lack of post-quantum key exchange. It is the provider
    // that the stack names, and it needs no C toolchain.
    #[expect(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::new(ErrorCode::InternalUnexpected, e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Connects to the first address that answers. One that takes the packets
/// and says nothing, as a family without a route may, would otherwise use up
/// the time of the whole attempt.
async fn reach(addresses: impl IntoIterator<Item = SocketAddr>) -> io::Result<TcpStream> {
    let mut rest = addresses.into_iter();
    let mut tries = FuturesUnordered::new();
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the name has no address");
    loop {
        let next = rest.next();
        let more = next.is_some();
        if let Some(address) = next {
            tries.push(TcpStream::connect(address));
        }
        tokio::select! {
            done = tries.next() => match done {
                Some(Ok(io)) => return Ok(io),
                Some(Err(error)) => last = error,
                None => return Err(last),
            },
            () = tokio::time::sleep(NEXT_ADDRESS), if more => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::Handle;
    use openseat_studio_types::id::SessionId;
    use openseat_studio_types::launcher::BootstrapMaterial;
    use openseat_studio_types::secret::AgentSecretKind;

    fn endpoint(address: &str) -> Result<Endpoint> {
        let key = rcgen::generate_simple_self_signed(vec!["x".into()]).unwrap();
        Endpoint::of(&BootstrapFile::from(&BootstrapMaterial {
            launch_token: AgentSecretKind::Launch.random().unwrap(),
            server_address: address.into(),
            trust_anchor: key.cert.pem(),
            session_id: SessionId::new(),
            generation: 1,
            handle: Handle::random().unwrap(),
        }))
    }

    #[test]
    fn an_https_url_is_dialled_as_wss() {
        for (url, request) in [
            ("/run/agent.sock", "ws://localhost/api/v1/agent/connect"),
            ("https://studio.svc/a", "wss://studio.svc/a"),
            ("https://10.0.0.5:8490/a", "wss://10.0.0.5:8490/a"),
            ("https://[fd43::5]:8490/a", "wss://[fd43::5]:8490/a"),
        ] {
            let endpoint = endpoint(url).unwrap_or_else(|e| panic!("{url}: {}", e.message));
            assert_eq!(endpoint.request.to_string(), request);
            assert_eq!(endpoint.is_remote(), url.starts_with("https"));
        }
        for url in ["https://studio.svc/{a}\"", "http://studio.svc/a"] {
            if let Err(error) = endpoint(url) {
                assert!(error.message.contains("url"), "{}", error.message);
            }
        }
        assert!(endpoint("http://studio.svc/a").is_err());
    }

    #[tokio::test]
    async fn an_address_that_says_nothing_does_not_hold_up_the_next() {
        let deaf = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        rustix::net::listen(&deaf, 0).unwrap();
        let deaf = (deaf.local_addr().unwrap(), deaf);
        // Its queue is full, so the kernel drops what comes.
        let _waits = std::net::TcpStream::connect(deaf.0).unwrap();
        let live = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live = (live.local_addr().unwrap(), live);
        let shut = "127.0.0.1:1".parse().unwrap();
        // The kernel itself gives up after two minutes.
        let soon = Duration::from_secs(30);
        let io = tokio::time::timeout(soon, reach([deaf.0, shut, live.0]));
        let io = io.await.expect("the next address is tried").unwrap();
        assert_eq!(io.peer_addr().unwrap(), live.0);
        let refused = reach([shut]).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(reach([]).await.unwrap_err().kind(), io::ErrorKind::NotFound);
    }
}
