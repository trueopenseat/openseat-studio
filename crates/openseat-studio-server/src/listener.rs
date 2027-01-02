// Adapted from the OpenSeat Hub, crates/openseat-hub/src/listener.rs and
// certs.rs at 4689afc401cec0114899cb0c1bb891bb3dc08c6b (Apache-2.0).

//! The one listener for browsers, clients and the agents that dial a URL: TLS
//! by server name, and each request sent by its host to the Studio, to the
//! endpoint of the agents or to the proxy of the session hosts, or refused.
//! [`places`] bounds the connections.

mod places;

pub use places::Places;
pub(crate) use places::{most_files, network};

use crate::agents::endpoint;
use crate::{App, Client, api, telemetry, web};
use axum::Router;
use axum::body::Body;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, header};
use hyper::body::{Body as _, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use openseat_studio_auth::Origin;
use openseat_studio_proxy::framing::{FramingWatch, Guarded, MAX_HEAD, check_headers};
use openseat_studio_proxy::host::normalize_host;
use openseat_studio_proxy::{
    Answer, Body as ProxyBody, LinkWarning, Peer, Refused, fetch_metadata, seal_refusal,
};
use openseat_studio_types::config::{Config, Tls};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::names::REQUEST_ID_HEADER;
use places::Place;
use rustls::ServerConfig;
use rustls::crypto::ring;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::Instrument;

/// How often the log says that there are too many connections.
const TELL_EVERY: Duration = Duration::from_secs(60);
/// What a connection that is closed inside a request body still reads, so
/// that the client sees the answer and not a reset.
const LINGER_BYTES: usize = 64 * 1024 * 1024;
const LINGER_TIME: Duration = Duration::from_secs(10);
/// How many connections may wait to be accepted. Linux takes the lower of this
/// and `net.core.somaxconn`, which is the same number by default.
const AT_THE_DOOR: i32 = 4096;
/// The most connections that linger at once. Beyond it one is just closed.
static LINGERING: Semaphore = Semaphore::const_new(256);

/// What answers the requests of every connection.
pub struct Site {
    app: App,
    router: Router,
    places: Places,
}

/// The facts of one connection.
#[derive(Clone)]
struct Connection {
    peer: SocketAddr,
    tls: bool,
    /// The name of the TLS handshake, in lower case.
    server_name: Option<String>,
    framing: FramingWatch,
}

/// Chooses the certificate by the name that the client asks for.
#[derive(Debug)]
struct ByServerName {
    studio: Arc<CertifiedKey>,
    /// What the names under the content domain end with, and their
    /// certificate.
    content: Option<(String, Arc<CertifiedKey>)>,
}

impl ResolvesServerCert for ByServerName {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().map(str::to_ascii_lowercase);
        if let (Some(name), Some((suffix, content))) = (name, &self.content)
            && name.ends_with(suffix.as_str())
        {
            return Some(content.clone());
        }
        Some(self.studio.clone())
    }
}

/// The TLS set-up of the configuration. `None` where a proxy in front ends
/// TLS.
pub fn tls_config(config: &Config) -> Result<Option<Arc<ServerConfig>>> {
    let Some(tls) = &config.server.tls else {
        return Ok(None);
    };
    let studio = certified("server", tls)?;
    let content = match (&config.content.domain, &config.content.tls) {
        (Some(domain), Some(tls)) => Some((format!(".{domain}"), certified("content", tls)?)),
        _ => None,
    };
    // Deprecated for its lack of post-quantum key exchange. It is the provider
    // that the stack names, and it needs no C toolchain.
    #[allow(deprecated)]
    let provider = ring::default_provider();
    let mut tls = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            Error::new(
                ErrorCode::InternalUnexpected,
                format!("TLS cannot be set up: {e}."),
            )
        })?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(ByServerName { studio, content }));
    // The guard reads HTTP/1 only.
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Some(Arc::new(tls)))
}

fn certified(section: &str, files: &Tls) -> Result<Arc<CertifiedKey>> {
    let wrong = |key: &str, what: String| {
        let key = format!("{section}.{key}");
        Error::new(
            ErrorCode::ConfigBadValue,
            format!("The file of {key} {what}."),
        )
        .with("key", key)
    };
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&files.cert)
        .and_then(Iterator::collect)
        .map_err(|e| {
            wrong(
                "tls_cert",
                format!("cannot be read as a certificate chain: {e}"),
            )
        })?;
    if chain.is_empty() {
        return Err(wrong("tls_cert", "holds no certificate".into()));
    }
    let key = PrivateKeyDer::from_pem_file(&files.key_file)
        .map_err(|_| wrong("tls_key_file", "holds no private key in PEM form".into()))?;
    let key = ring::sign::any_supported_type(&key).map_err(|_| {
        wrong(
            "tls_key_file",
            "holds a key of a kind that is not supported".into(),
        )
    })?;
    let certified = CertifiedKey::new(chain, key);
    certified
        .keys_match()
        .map_err(|_| wrong("tls_key_file", format!("does not fit {section}.tls_cert")))?;
    Ok(Arc::new(certified))
}

/// The client as the connection and the headers of a trusted proxy tell it.
struct Forwarded {
    address: IpAddr,
    https: bool,
    /// Whether the peer is a trusted proxy.
    trusted: bool,
}

/// Forwarded headers count only from a peer in `server.trusted_proxies`.
fn client_of(headers: &HeaderMap, peer: SocketAddr, tls: bool, trusted: &[IpAddr]) -> Forwarded {
    let is_trusted = |ip: IpAddr| {
        trusted
            .iter()
            .any(|t| t.to_canonical() == ip.to_canonical())
    };
    let peer = peer.ip().to_canonical();
    if !is_trusted(peer) {
        return Forwarded {
            address: peer,
            https: tls,
            trusted: false,
        };
    }
    let first = |name: &str| {
        let text = headers.get(name)?.to_str().ok()?;
        let text = text.split(',').next()?.trim();
        (!text.is_empty()).then(|| text.to_owned())
    };
    // The right-most address that is not itself a trusted proxy: what is
    // left of it was written by whoever sent the request. An entry that is no
    // address ends the search, because nothing beyond it can be trusted.
    let mut address = peer;
    let entries: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|v| v.to_str().unwrap_or("?").split(','))
        .collect();
    for entry in entries.iter().rev() {
        let Ok(ip) = entry.trim().parse::<IpAddr>() else {
            break;
        };
        address = ip.to_canonical();
        if !is_trusted(address) {
            break;
        }
    }
    Forwarded {
        address,
        https: first("x-forwarded-proto").map_or(tls, |p| p.eq_ignore_ascii_case("https")),
        trusted: true,
    }
}

/// The host that a request is for, or `None` where nothing says it clearly.
///
/// `Host` decides. A trusted proxy that puts the name of its upstream there
/// can name the Studio host in `X-Forwarded-Host`. That header is not proof
/// of anything else: a page of a session can set it on a request to its own
/// host, and many proxies pass it on as it came. So it never moves a request
/// away from a host that is `served`, and it never names a session host.
fn asked_host(
    headers: &HeaderMap,
    trusted: bool,
    studio: &str,
    served: impl Fn(&str) -> bool,
) -> Option<String> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return None;
    };
    let host = normalize_host(host.to_str().ok()?)?;
    if !trusted {
        return Some(host);
    }
    // Each proxy on the way may have added one. They have to agree, because
    // the first can be from the sender.
    let mut told: Option<String> = None;
    for value in headers.get_all("x-forwarded-host") {
        for name in value.to_str().ok()?.split(',') {
            let name = normalize_host(name)?;
            if told.as_ref().is_some_and(|told| *told != name) {
                return None;
            }
            told = Some(name);
        }
    }
    match told {
        Some(told) if told != host => (told == studio && !served(&host)).then_some(told),
        _ => Some(host),
    }
}

impl Site {
    /// The Studio host and the session hosts of these parts.
    #[must_use]
    pub fn new(app: App) -> Self {
        let router = web::site(app.clone(), api::routes().with_state(app.clone()));
        Self {
            app,
            router,
            places: Places::of_process(),
        }
    }

    /// With these places for connections.
    #[must_use]
    pub fn with_places(mut self, places: Places) -> Self {
        self.places = places;
        self
    }

    /// Answers one request, whatever its host.
    async fn handle(
        &self,
        request: Request<Incoming>,
        conn: Connection,
        place: &Arc<Place>,
    ) -> Response<Body> {
        let request_id = RequestId::new();
        let asked = self.app.telemetry.request(request_id, request.method());
        let answer = self.answer(request, conn, place, request_id);
        asked.answer(answer).await
    }

    async fn answer(
        &self,
        request: Request<Incoming>,
        conn: Connection,
        place: &Arc<Place>,
        request_id: RequestId,
    ) -> Response<Body> {
        let started = Instant::now();
        let method = request.method().clone();
        let page = web::wants_page(request.headers());
        let trusted = &self.app.config.server.trusted_proxies;
        let client = client_of(request.headers(), conn.peer, conn.tls, trusted);
        let studio = self.app.config.server.host.as_str();
        let host = asked_host(request.headers(), client.trusted, studio, |host| {
            host == studio || self.app.proxy.serves(host)
        });
        if host.as_deref() == Some(studio) {
            telemetry::serves();
        }
        let span = tracing::info_span!(
            "request",
            request_id = telemetry::logged(request_id),
            trace_id = telemetry::trace_id()
        );
        let answer = async {
            // After a violation nothing on the connection can be trusted.
            if let Some(violation) = conn.framing.violation() {
                return Err(Error::new(ErrorCode::RequestInvalid, violation.message()).into());
            }
            check_headers(request.headers())
                .map_err(|v| Error::new(ErrorCode::RequestInvalid, v.message()))?;
            // A connection made for one name serves that name only, so that
            // no browser uses it for another. A trusted proxy may send all
            // it has over one connection and has made this check itself. The
            // proxy of the session hosts makes it again, for everybody.
            if let Some(name) = &conn.server_name
                && !client.trusted
                && host.as_ref() != Some(name)
            {
                return Err(misdirected().into());
            }
            let config = &self.app.config;
            match &host {
                Some(host)
                    if endpoint::is_asked(config, &request) && endpoint::is_on(config, host) =>
                {
                    from_elsewhere(request.method(), request.headers())?;
                    let agents = &self.app.agents;
                    Ok(agents.answer(request, client.address, request_id).await)
                }
                Some(host) if *host == self.app.config.server.host => {
                    from_elsewhere(request.method(), request.headers())?;
                    let request = request.map(|body| awaited(body, place));
                    Ok(self.studio(request, &client, request_id).await)
                }
                Some(host) if self.app.proxy.serves(host) => {
                    let peer = Peer {
                        address: SocketAddr::new(client.address, conn.peer.port()),
                        request_id,
                        server_name: conn.server_name.clone(),
                        framing: conn.framing.clone(),
                    };
                    let request = request.map(|b| {
                        use http_body_util::BodyExt;
                        ProxyBody::new(b.map_err(Into::into))
                    });
                    match self.app.proxy.handle(peer, request).await? {
                        Answer::Response(response) => Ok(response.map(Body::new)),
                        Answer::Warning(warning) => {
                            let mut response = web::link_warning(&warning, self.app.clock.now());
                            LinkWarning::seal(response.headers_mut());
                            secure(response.headers_mut());
                            Ok(response)
                        }
                    }
                }
                _ => Err(misdirected().into()),
            }
        };
        let answer = answer.instrument(span.clone()).await;
        let mut response = answer.unwrap_or_else(|refused: Refused| {
            let mut response = if page {
                web::refusal(&self.app.config, &refused, request_id)
            } else {
                api::problem(&refused.error, request_id)
            };
            // Before the fields that every answer has.
            refused.seal(response.headers_mut());
            secure(response.headers_mut());
            // It ends the connection too: what follows on it is not trusted.
            seal_refusal(response.headers_mut());
            response
        });
        if let Ok(id) = HeaderValue::from_str(&request_id.to_string()) {
            response.headers_mut().insert(REQUEST_ID_HEADER, id);
        }
        // No path and no query: they can name what is nobody's business.
        span.in_scope(|| {
            tracing::debug!(
                %method,
                status = response.status().as_u16(),
                millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "answered"
            );
        });
        response
    }

    /// A request to the Studio host: the API and the pages.
    async fn studio(
        &self,
        mut request: Request<Body>,
        client: &Forwarded,
        request_id: RequestId,
    ) -> Response<Body> {
        request.extensions_mut().insert(request_id);
        request.extensions_mut().insert(Client {
            address: client.address,
            https: client.https,
        });
        let origin = Origin {
            address: client.address,
            request_id,
        };
        let path = request.uri().path().to_owned();
        let page = web::wants_page(request.headers());
        let headers = request.headers_mut();
        let proxied = web::sign_in_proxied(&self.app, headers, &path, client.trusted, origin).await;
        let mut response = match proxied {
            Ok(done) => {
                let answer = self.router.clone().oneshot(request).await;
                let mut response = answer.unwrap_or_else(|never| match never {});
                if let Some(done) = done {
                    web::set_session_cookie(&mut response, &self.app.config, &done);
                }
                response
            }
            Err(error) if page => web::refusal(&self.app.config, &error.into(), request_id),
            Err(error) => api::problem(&error, request_id),
        };
        secure(response.headers_mut());
        response
    }
}

/// Refuses what a page of another origin sends to the Studio host, but for a
/// person who goes there (REQP-02). A page of a session can share the site of
/// the Studio, so the browser adds the cookie of the person to its requests,
/// and the rule for `Origin` guards changes only. No cookie is read before
/// this. It is the one place for the pages, the API, the sign-in, the files and
/// the endpoint of the agents.
fn from_elsewhere(method: &Method, headers: &HeaderMap) -> Result<()> {
    fetch_metadata(method, headers, false).map_err(|_| Error::of(ErrorCode::AuthOriginRefused))
}

fn misdirected() -> Error {
    Error::new(
        ErrorCode::RequestInvalid,
        "This server does not serve the host that the request names on this connection.",
    )
}

/// The headers of every answer of the Studio host, where the answer has no
/// stricter or wider rule of its own.
fn secure(headers: &mut HeaderMap) {
    for (name, value) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        // Not `no-referrer`: with that a browser sends `Origin: null` with
        // the Studio's own forms, and the origin rule would refuse them.
        (header::REFERRER_POLICY, "same-origin"),
        (header::CACHE_CONTROL, "no-store"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'",
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        // A page of a session keeps no handle on a page of the Studio.
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
    ] {
        headers
            .entry(name)
            .or_insert(HeaderValue::from_static(value));
    }
}

/// A connection that is closed politely. A socket closed with unread bytes is
/// reset by the system, and a client that sends its whole body before it
/// reads loses the answer. So a connection that is closed inside a request
/// body reads and drops the rest, within limits, on a task of its own.
struct Lingering<I: AsyncRead + Unpin + Send + 'static> {
    io: Option<I>,
    shut: bool,
    watch: FramingWatch,
}

impl<I: AsyncRead + Unpin + Send + 'static> Lingering<I> {
    fn io(&mut self) -> std::io::Result<&mut I> {
        self.io
            .as_mut()
            .ok_or_else(|| std::io::ErrorKind::NotConnected.into())
    }
}

type Polled<T> = std::task::Poll<std::io::Result<T>>;

impl<I: AsyncRead + Unpin + Send + 'static> AsyncRead for Lingering<I> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Polled<()> {
        match self.io() {
            Ok(io) => std::pin::Pin::new(io).poll_read(cx, buf),
            Err(e) => std::task::Poll::Ready(Err(e)),
        }
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite for Lingering<I> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Polled<usize> {
        match self.io() {
            Ok(io) => std::pin::Pin::new(io).poll_write(cx, buf),
            Err(e) => std::task::Poll::Ready(Err(e)),
        }
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Polled<usize> {
        match self.io() {
            Ok(io) => std::pin::Pin::new(io).poll_write_vectored(cx, bufs),
            Err(e) => std::task::Poll::Ready(Err(e)),
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.io.as_ref().is_some_and(AsyncWrite::is_write_vectored)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Polled<()> {
        match self.io() {
            Ok(io) => std::pin::Pin::new(io).poll_flush(cx),
            Err(e) => std::task::Poll::Ready(Err(e)),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Polled<()> {
        let polled = match self.io() {
            Ok(io) => std::pin::Pin::new(io).poll_shutdown(cx),
            Err(e) => return std::task::Poll::Ready(Err(e)),
        };
        self.shut |= matches!(polled, std::task::Poll::Ready(Ok(())));
        polled
    }
}

impl<I: AsyncRead + Unpin + Send + 'static> Drop for Lingering<I> {
    fn drop(&mut self) {
        let Some(mut io) = self.io.take() else { return };
        if !self.shut || self.watch.is_opaque() || !self.watch.in_body() {
            return;
        }
        let (Ok(runtime), Ok(place)) = (
            tokio::runtime::Handle::try_current(),
            LINGERING.try_acquire(),
        ) else {
            return;
        };
        runtime.spawn(async move {
            let _place = place;
            let mut buffer = vec![0u8; 8 * 1024];
            let mut left = LINGER_BYTES;
            let drain = async {
                while left > 0 {
                    match io.read(&mut buffer).await {
                        Ok(n) if n > 0 => left = left.saturating_sub(n),
                        _ => return,
                    }
                }
            };
            let _ = tokio::time::timeout(LINGER_TIME, drain).await;
        });
    }
}

/// A body that says when it has ended or is dropped.
struct Ending {
    body: Body,
    then: Option<Box<dyn FnOnce() + Send>>,
}

impl Ending {
    fn of(body: Body, then: impl FnOnce() + Send + 'static) -> Body {
        let then: Box<dyn FnOnce() + Send> = Box::new(then);
        Body::new(Self {
            body,
            then: Some(then),
        })
    }

    fn end(&mut self) {
        if let Some(then) = self.then.take() {
            then();
        }
    }
}

impl hyper::body::Body for Ending {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        let polled = std::pin::Pin::new(&mut self.body).poll_frame(cx);
        if matches!(polled, std::task::Poll::Ready(None | Some(Err(_)))) {
            self.end();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Ending {
    fn drop(&mut self) {
        self.end();
    }
}

/// The body of a request to the Studio host. Until it is there the server
/// waits for its client, so the connection can be closed to make room. What a
/// session host gets can be large and comes from somebody who was let in.
fn awaited(body: Incoming, place: &Arc<Place>) -> Body {
    if body.is_end_stream() {
        return Body::new(body);
    }
    place.read();
    let place = place.clone();
    Ending::of(Body::new(body), move || place.resume())
}

/// Completes when the value is true, or when nobody can set it any more.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

async fn connection<I>(
    site: Arc<Site>,
    io: I,
    peer: SocketAddr,
    server_name: Option<Option<String>>,
    place: Arc<Place>,
    mut stop: watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let framing = FramingWatch::default();
    let guarded = Guarded::with_watch(
        Lingering {
            io: Some(io),
            shut: false,
            watch: framing.clone(),
        },
        framing.clone(),
    );
    let facts = Connection {
        peer,
        tls: server_name.is_some(),
        server_name: server_name.flatten().map(|n| n.to_ascii_lowercase()),
        framing: framing.clone(),
    };
    let service = service_fn(move |request: Request<Incoming>| {
        let (site, facts, framing) = (site.clone(), facts.clone(), framing.clone());
        let place = place.clone();
        async move {
            // An agent stays among those that arrive until its secret is
            // judged, and needs no place that others can fill.
            let agent = endpoint::is_asked(&site.app.config, &request) && place.is_arriving();
            if !agent && !place.open() {
                // Closed without an answer: whoever fills the places does not
                // read one.
                return Err(std::io::Error::other("too many connections"));
            }
            let response = site.handle(request, facts, &place).await;
            // An upgraded connection carries no HTTP that the guard could
            // read.
            if response.status() == http::StatusCode::SWITCHING_PROTOCOLS {
                framing.set_opaque();
                return Ok(response);
            }
            Ok(response.map(|body| Ending::of(body, move || place.wait())))
        }
    });
    let conn = http1::Builder::new()
        // The place of the connection has the time limits.
        .header_read_timeout(None)
        .half_close(false)
        // Above the limit of the guard, so that the guard refuses.
        .max_buf_size(2 * MAX_HEAD)
        .serve_connection(TokioIo::new(guarded), service)
        .with_upgrades();
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        () = stopped(&mut stop) => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

/// Accepts connections until `stop` turns true, then waits up to `limit` for
/// the open requests to end. What is open after that is cut.
pub async fn serve(
    site: Arc<Site>,
    listener: TcpListener,
    tls: Option<Arc<ServerConfig>>,
    mut stop: watch::Receiver<bool>,
    limit: Duration,
) {
    // The library asks for 128. A flood fills those at once, and the system
    // then drops everybody else before this server could make room for them.
    if let Err(e) = rustix::net::listen(&listener, AT_THE_DOOR) {
        tracing::warn!("few connections can wait to be accepted: {e}");
    }
    let acceptor = tls.map(TlsAcceptor::from);
    let mut connections = tokio::task::JoinSet::new();
    let mut told: Option<Instant> = None;
    let trusted = &site.app.config.server.trusted_proxies;
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            // Ended connections are forgotten as they end.
            Some(_) = connections.join_next() => continue,
            () = stopped(&mut stop) => break,
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(e) => {
                // Out of file descriptors, most likely: wait, do not spin.
                tracing::warn!("a connection could not be accepted: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let place = Arc::new(site.places.arrive(peer.ip(), trusted));
        if told.is_none_or(|at| at.elapsed() >= TELL_EVERY) {
            let connections = site.places.lost();
            if connections > 0 {
                told = Some(Instant::now());
                tracing::warn!(
                    connections,
                    "there were too many connections, so some were closed"
                );
            }
        }
        let _ = stream.set_nodelay(true);
        let (site, acceptor, stop) = (site.clone(), acceptor.clone(), stop.clone());
        connections.spawn(async move {
            let mut ending = stop.clone();
            let served = async {
                let place = place.clone();
                match acceptor {
                    Some(acceptor) => {
                        if let Ok(stream) = acceptor.accept(stream).await {
                            let name = stream.get_ref().1.server_name().map(str::to_owned);
                            connection(site, stream, peer, Some(name), place, stop).await;
                        }
                    }
                    None => connection(site, stream, peer, None, place, stop).await,
                }
            };
            tokio::select! {
                () = served => {}
                () = place.overdue() => {}
                // Nothing is lost with one that has asked for nothing yet.
                () = async {
                    stopped(&mut ending).await;
                    if !place.is_arriving() {
                        std::future::pending().await
                    }
                } => {}
            }
        });
    }
    drop(listener);
    let all = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(limit, all).await.is_err() {
        tracing::info!("connections that were still open after {limit:?} are cut");
        connections.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(pairs: &[(&'static str, &str)], peer: &str, trusted: &[&str]) -> Forwarded {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, value.parse().unwrap());
        }
        let trusted: Vec<IpAddr> = trusted.iter().map(|t| t.parse().unwrap()).collect();
        client_of(
            &headers,
            SocketAddr::new(peer.parse().unwrap(), 5000),
            false,
            &trusted,
        )
    }

    #[test]
    fn forwarded_headers_of_a_stranger_do_not_count() {
        let c = of(
            &[
                ("x-forwarded-for", "203.0.113.9"),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "studio.example.org"),
            ],
            "10.0.0.1",
            &["10.0.0.2"],
        );
        assert_eq!(c.address.to_string(), "10.0.0.1");
        assert!(!c.https);
    }

    #[test]
    fn a_forwarded_host_moves_no_request_between_hosts() {
        const STUDIO: &str = "studio.example.org";
        const SESSION: &str = "abc.sessions.example.net";
        const INNER: &str = "10.0.0.9:8490";
        let asked = |trusted: bool, host: &str, told: &[&str]| {
            let mut headers = HeaderMap::new();
            headers.append(header::HOST, host.parse().unwrap());
            for told in told {
                headers.append("x-forwarded-host", told.parse().unwrap());
            }
            asked_host(&headers, trusted, STUDIO, |h| h == STUDIO || h == SESSION)
        };
        for (host, told, expected) in [
            (STUDIO, &[][..], Some(STUDIO)),
            (STUDIO, &["Studio.example.org:443"], Some(STUDIO)),
            // A chain of proxies that all keep the host.
            (
                SESSION,
                &["abc.sessions.example.net, abc.sessions.example.net"],
                Some(SESSION),
            ),
            // A proxy that names its upstream in `Host`.
            (INNER, &[STUDIO], Some(STUDIO)),
            (INNER, &[STUDIO, STUDIO], Some(STUDIO)),
            // The page of a session, or somebody who wants to look like one.
            (SESSION, &[STUDIO], None),
            (STUDIO, &[SESSION], None),
            // A session host is named by `Host` only.
            (INNER, &[SESSION], None),
            // The header of the sender, and that of a proxy behind it.
            (INNER, &["studio.example.org, other.example.org"], None),
            (SESSION, &[STUDIO, SESSION], None),
            (STUDIO, &["not a name"], None),
            (STUDIO, &[""], None),
        ] {
            assert_eq!(
                asked(true, host, told).as_deref(),
                expected,
                "{host} {told:?}"
            );
        }
        // From a stranger the header is not read.
        assert_eq!(asked(false, SESSION, &[STUDIO]).as_deref(), Some(SESSION));
    }

    #[test]
    fn a_trusted_proxy_tells_the_client() {
        let trusted = ["10.0.0.1", "10.0.0.2"];
        // The left-most entry is what the client claimed. A peer that is
        // written as an IPv6 address is the same peer.
        let c = of(
            &[
                ("x-forwarded-for", "198.51.100.7, 203.0.113.9"),
                ("x-forwarded-for", "10.0.0.2"),
                ("x-forwarded-proto", "https"),
            ],
            "::ffff:10.0.0.1",
            &trusted,
        );
        assert_eq!(c.address.to_string(), "203.0.113.9");
        assert!(c.https);
        // Nothing beyond an entry that is no address is believed.
        let c = of(
            &[("x-forwarded-for", "198.51.100.7, x, 10.0.0.2")],
            "10.0.0.1",
            &trusted,
        );
        assert_eq!(c.address.to_string(), "10.0.0.2");
        let c = of(&[], "10.0.0.1", &trusted);
        assert_eq!(c.address.to_string(), "10.0.0.1");
    }
}
