// Adapted from the Hub, `crates/openseat-proxy/tests/common/mod.rs` at
// 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

//! A proxy behind a real HTTP server on a loopback port, a store in a file,
//! and a product that answers on the streams of a fake agent.

#![allow(dead_code)] // Each test file uses a part of it.

use http_body_util::{BodyExt, Full};
use openseat_studio_proxy::framing::Guarded;
use openseat_studio_proxy::host::Label;
use openseat_studio_proxy::ladder::{Ladder, SuffixList};
use openseat_studio_proxy::{
    Activity, Answer, Body, ByteStream, Changed, Channels, LinkWarning, Opening, Parts, Peer,
    Proxy, Refused, Ticket, seal_refusal,
};
use openseat_studio_store::model::AuditFilter;
use openseat_studio_store::{SqliteStore, Store};
use openseat_studio_types::agent::{StreamOpen, StreamTarget};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::id::{PortGrantId, RequestId, SessionId, SignInSessionId, UserId};
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::names::LINK_COOKIE;
use openseat_studio_types::secret::Secret;
use openseat_studio_types::session::Session;
use openseat_studio_types::sharing::{Audience, Member, link_path};
use openseat_studio_types::time::{Clock, FakeClock};
use openseat_studio_types::{Handle, Timestamp};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};

pub const DOMAIN: &str = "sessions.example.org";
pub const STUDIO: &str = "studio.example.com";
pub const NOW: Timestamp = Timestamp::from_millis(1_800_000_000_000);

// ---------------------------------------------------------------------------
// The product.

/// One request as the product received it.
#[derive(Clone, Debug)]
pub struct Seen {
    pub head: String,
    pub body: Vec<u8>,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<String> {
        let mut found = self.headers(name);
        assert!(found.len() <= 1, "{name} was sent {} times", found.len());
        found.pop()
    }

    pub fn headers(&self, name: &str) -> Vec<String> {
        self.head
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_owned())
            .collect()
    }

    pub fn request_line(&self) -> &str {
        self.head.lines().next().unwrap_or("")
    }
}

/// How the fake agent and its product behave.
#[derive(Clone, Debug, Default)]
pub struct Manner {
    /// The agent refuses each stream with this error.
    pub refuse: Option<Error>,
    /// The agent never answers.
    pub hang: bool,
    /// The socket of a real product, which then answers.
    pub socket: Option<PathBuf>,
    /// The whole answer of the product to any request, instead of its own.
    pub answer: Option<Vec<u8>>,
}

/// A fake agent with a fake product. What the product does depends on the
/// path; every other path gives `200` with `hello`, or the body sent.
#[derive(Default)]
pub struct Product {
    pub seen: Mutex<Vec<Seen>>,
    /// The streams that were asked for.
    pub opened: Mutex<Vec<(SessionId, StreamOpen)>>,
    /// The streams that are open now.
    pub open: AtomicUsize,
    pub manner: Mutex<Manner>,
}

impl Product {
    pub fn last(&self) -> Seen {
        self.seen.lock().unwrap().last().expect("a request").clone()
    }
    pub fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

pub struct Agents(pub Arc<Product>);

/// The input of people that the proxy told of.
#[derive(Default)]
pub struct Inputs(Mutex<Vec<(SessionId, u32)>>);

impl Inputs {
    /// What came since the last look.
    pub fn take(&self) -> Vec<(SessionId, u32)> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

impl Activity for Inputs {
    fn user_input(&self, session: SessionId, generation: u32) {
        self.0.lock().unwrap().push((session, generation));
    }
}

impl Channels for Agents {
    fn open(
        &self,
        session: SessionId,
        open: StreamOpen,
    ) -> BoxFuture<'_, Result<Box<dyn ByteStream>>> {
        let product = Arc::clone(&self.0);
        Box::pin(async move {
            product.opened.lock().unwrap().push((session, open));
            let manner = product.manner.lock().unwrap().clone();
            if manner.hang {
                std::future::pending::<()>().await;
            }
            if let Some(error) = manner.refuse {
                return Err(error);
            }
            if let Some(socket) = manner.socket {
                let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
                return Ok(Box::new(stream) as Box<dyn ByteStream>);
            }
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                product.open.fetch_add(1, Ordering::SeqCst);
                let _ = serve_product(theirs, &product, manner.answer).await;
                product.open.fetch_sub(1, Ordering::SeqCst);
            });
            Ok(Box::new(ours) as Box<dyn ByteStream>)
        })
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn more(stream: &mut DuplexStream, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut chunk = [0u8; 4096];
    match stream.read(&mut chunk).await? {
        0 => Err(io::ErrorKind::UnexpectedEof.into()),
        n => {
            buf.extend_from_slice(&chunk[..n]);
            Ok(())
        }
    }
}

async fn read_request(stream: &mut DuplexStream) -> io::Result<Seen> {
    let mut buf = Vec::new();
    let end = loop {
        if let Some(end) = find(&buf, b"\r\n\r\n") {
            break end + 4;
        }
        more(stream, &mut buf).await?;
    };
    let mut rest = buf.split_off(end);
    let mut seen = Seen {
        head: String::from_utf8_lossy(&buf).into_owned(),
        body: Vec::new(),
    };
    if let Some(length) = seen.header("content-length") {
        let length: usize = length.parse().unwrap();
        while rest.len() < length {
            more(stream, &mut rest).await?;
        }
        seen.body = rest;
    } else if seen.header("transfer-encoding").is_some() {
        loop {
            while find(&rest, b"\r\n").is_none() {
                more(stream, &mut rest).await?;
            }
            let line = find(&rest, b"\r\n").unwrap();
            let size = std::str::from_utf8(&rest[..line]).unwrap().trim();
            let size = usize::from_str_radix(size, 16).unwrap();
            rest.drain(..line + 2);
            while rest.len() < size + 2 {
                more(stream, &mut rest).await?;
            }
            if size == 0 {
                assert_eq!(&rest[..2], b"\r\n", "no trailer may arrive");
                break;
            }
            seen.body.extend_from_slice(&rest[..size]);
            rest.drain(..size + 2);
        }
    }
    Ok(seen)
}

async fn serve_product(
    mut stream: DuplexStream,
    product: &Product,
    answer: Option<Vec<u8>>,
) -> io::Result<()> {
    let request = read_request(&mut stream).await?;
    product.seen.lock().unwrap().push(request.clone());
    if let Some(answer) = answer {
        stream.write_all(&answer).await?;
        let mut rest = Vec::new();
        return stream.read_to_end(&mut rest).await.map(drop);
    }
    if request.header("upgrade").is_some() {
        return serve_socket(stream, &request).await;
    }
    let path = request.request_line().split(' ').nth(1).unwrap_or("/");
    match path {
        "/silent" | "/stream" => {
            if path == "/stream" {
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n",
                    )
                    .await?;
            }
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).await.map(drop)
        }
        // Sends without end and does not care who listens.
        "/flood" => {
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await?;
            let chunk = format!("4000\r\n{}\r\n", "x".repeat(0x4000));
            loop {
                stream.write_all(chunk.as_bytes()).await?;
            }
        }
        "/die-early" => Ok(()),
        "/die-late" => {
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789")
                .await
        }
        "/cookies" => {
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\
                      Set-Cookie: app=1; Domain=sessions.example.org; Path=/; HttpOnly\r\n\
                      Set-Cookie: plain=2\r\n\
                      Set-Cookie: __Host-openseat_studio_content=stolen; Path=/; Secure\r\n\
                      Cache-Control: public, max-age=60\r\n\
                      X-OpenSeat-Studio-Request-Id: forged\r\n\
                      Connection: close, X-Private\r\n\
                      X-Private: secret\r\n\
                      X-App: kept\r\n\r\nok",
                )
                .await
        }
        _ => {
            let body = match &request.body[..] {
                b"" => b"hello",
                sent => sent,
            };
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(body).await
        }
    }
}

/// Echoes messages. On `/drop` the product ends without a close frame at the
/// first message.
async fn serve_socket(mut stream: DuplexStream, request: &Seen) -> io::Result<()> {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role;
    let key = request.header("sec-websocket-key").unwrap();
    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
    let protocol = request
        .header("sec-websocket-protocol")
        .and_then(|p| p.split(',').next().map(|p| p.trim().to_owned()))
        .map_or_else(String::new, |p| format!("Sec-WebSocket-Protocol: {p}\r\n"));
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n{protocol}Set-Cookie: ws=1; Domain=example.org\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await?;
    let dies = request.request_line().contains("/drop");
    let mut socket = WebSocketStream::from_raw_socket(stream, Role::Server, None).await;
    while let Some(Ok(message)) = socket.next().await {
        if dies {
            return Ok(());
        }
        if message.is_text() || message.is_binary() {
            let _ = socket.send(message).await;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The Studio.

pub struct Studio {
    pub proxy: Arc<Proxy>,
    pub store: SqliteStore,
    pub clock: Arc<FakeClock>,
    pub product: Arc<Product>,
    pub inputs: Arc<Inputs>,
    pub addr: SocketAddr,
    /// The connections of clients that are open now.
    pub connections: Arc<AtomicUsize>,
    dir: PathBuf,
}

impl Drop for Studio {
    fn drop(&mut self) {
        if !self.dir.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

pub struct Person {
    pub id: UserId,
    pub sign_in: SignInSessionId,
}

pub struct Running {
    pub id: SessionId,
    pub handle: Handle,
}

impl Running {
    pub fn host(&self) -> String {
        format!("{}.{DOMAIN}", self.handle)
    }
    pub fn origin(&self) -> String {
        format!("https://{}", self.host())
    }
    pub fn label(&self) -> Label {
        Label::session(self.handle.clone())
    }
    pub fn port_host(&self, port: u16) -> String {
        format!("{}-p{port}.{DOMAIN}", self.handle)
    }
    pub fn port_origin(&self, port: u16) -> String {
        format!("https://{}", self.port_host(port))
    }
}

fn proof(
    person: &Person,
    shown: openseat_studio_store::model::Shown,
) -> openseat_studio_store::model::Proof {
    openseat_studio_store::model::Proof {
        user: person.id,
        shown,
        administrator: false,
    }
}

/// The usual Studio, on port 443 as the browser sees it.
pub async fn studio() -> Studio {
    studio_with("").await
}

pub async fn studio_with(content: &str) -> Studio {
    studio_at(443, content).await
}

pub async fn studio_at(port: u16, content: &str) -> Studio {
    let dir = std::env::temp_dir().join(format!("studio-proxy-{}", RequestId::new()));
    std::fs::create_dir(&dir).unwrap();
    let store = SqliteStore::open(&dir.join("studio.db"), Duration::from_secs(5), NOW)
        .await
        .unwrap();
    begin(port, content, dir, store, Arc::new(FakeClock::at(NOW))).await
}

/// The program ends and starts again with another configuration, over the same
/// store.
pub async fn restarted(mut studio: Studio, content: &str) -> Studio {
    let dir = std::mem::take(&mut studio.dir);
    begin(
        443,
        content,
        dir,
        studio.store.clone(),
        Arc::clone(&studio.clock),
    )
    .await
}

async fn begin(
    port: u16,
    content: &str,
    dir: PathBuf,
    store: SqliteStore,
    clock: Arc<FakeClock>,
) -> Studio {
    let config = Config::parse(&format!(
        "[server]\nhost = \"{STUDIO}\"\npublic_port = {port}\n[content]\ndomain = \"{DOMAIN}\"\n{content}"
    ))
    .unwrap();
    let suffixes = SuffixList::parse("com\norg\n");
    let ladder = Ladder::with(&config, suffixes.as_ref());
    let product = Arc::new(Product::default());
    let inputs = Arc::new(Inputs::default());
    let proxy = Arc::new(Proxy::new(Parts {
        config: Arc::new(config),
        store: Arc::new(store.clone()),
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        channels: Arc::new(Agents(Arc::clone(&product))),
        activity: Arc::clone(&inputs) as Arc<dyn Activity>,
        ladder,
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let open = Arc::clone(&connections);
    tokio::spawn(accept(listener, Arc::clone(&proxy), open));
    Studio {
        proxy,
        store,
        clock,
        product,
        inputs,
        addr,
        connections,
        dir,
    }
}

/// The part of the server that the proxy needs around it.
async fn accept(listener: TcpListener, proxy: Arc<Proxy>, connections: Arc<AtomicUsize>) {
    while let Ok((stream, address)) = listener.accept().await {
        let proxy = Arc::clone(&proxy);
        let connections = Arc::clone(&connections);
        tokio::spawn(async move {
            connections.fetch_add(1, Ordering::SeqCst);
            let (guarded, framing) = Guarded::new(stream);
            let watch = framing.clone();
            let handler = hyper::service::service_fn(move |request: http::Request<_>| {
                let peer = Peer {
                    address,
                    request_id: RequestId::new(),
                    server_name: None,
                    framing: framing.clone(),
                };
                let (proxy, watch) = (Arc::clone(&proxy), watch.clone());
                async move {
                    let request = request
                        .map(|body: hyper::body::Incoming| body.map_err(Into::into).boxed_unsync());
                    let id = peer.request_id;
                    let answer = proxy.handle(peer, request).await;
                    let answer = match answer {
                        Ok(Answer::Response(response)) => response,
                        Ok(Answer::Warning(warning)) => warning_page(&warning),
                        Err(refused) => refusal(&refused, id),
                    };
                    if answer.status() == http::StatusCode::SWITCHING_PROTOCOLS {
                        watch.set_opaque();
                    }
                    Ok::<_, std::convert::Infallible>(answer)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .half_close(false)
                .max_buf_size(1 << 20)
                .serve_connection(hyper_util::rt::TokioIo::new(guarded), handler)
                .with_upgrades()
                .await;
            connections.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// What the server makes of the page before a public link, as far as it
/// matters here.
fn warning_page(warning: &LinkWarning) -> http::Response<Body> {
    let body = format!("warning {warning:?}");
    let body = Full::new(body.into()).map_err(|never| match never {});
    let mut response = http::Response::new(body.boxed_unsync());
    LinkWarning::seal(response.headers_mut());
    response
}

fn refusal(refused: &Refused, id: RequestId) -> http::Response<Body> {
    let error = &refused.error;
    let body = serde_json::json!({
        "code": error.code, "message": error.message, "request_id": id,
        "own_account": refused.own_account,
    })
    .to_string();
    let body = Full::new(body.into()).map_err(|never| match never {});
    let mut response = http::Response::new(body.boxed_unsync());
    *response.status_mut() = error.http_status().try_into().unwrap();
    seal_refusal(response.headers_mut());
    refused.seal(response.headers_mut());
    if let Some(seconds) = error.retry_after {
        response.headers_mut().insert("retry-after", seconds.into());
    }
    response
}

impl Studio {
    pub async fn seed(&self, sql: String) {
        self.store
            .seed(Box::leak(sql.into_boxed_str()))
            .await
            .unwrap();
    }

    pub async fn person(&self, administrator: bool) -> Person {
        let (id, sign_in) = (UserId::new(), SignInSessionId::new());
        let (now, end) = (NOW.millis(), NOW.plus(Duration::from_secs(43_200)).millis());
        self.seed(format!(
            "INSERT INTO users (id, name, created_at, row_version) VALUES ('{id}', 'u-{id}', {now}, 1);
             INSERT INTO sign_in_sessions (id, id_hash, user_id, method, created_at, auth_time,
                 last_active_at, expires_at, groups, roles)
             VALUES ('{sign_in}', '{sign_in}', '{id}', 'local', {now}, {now}, {now}, {end}, '[]', '[]');"
        ))
        .await;
        if administrator {
            self.seed(format!(
                "INSERT INTO user_roles (user_id, role) VALUES ('{id}', 'administrator')"
            ))
            .await;
        }
        Person { id, sign_in }
    }

    pub async fn session(&self, owner: &Person) -> Running {
        let (id, handle) = (SessionId::new(), Handle::random().unwrap());
        let now = NOW.millis();
        let spec = serde_json::json!({
            "owner": owner.id, "session_type": "code-server",
            "environment": {"kind": "preset", "name": "python"},
            "resource_profile": "small", "backend": "host",
            "identity_source": "host", "home": {"kind": "user"},
        });
        self.seed(format!(
            "INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason,
                 generation, intent, intent_attempts, created_at, state_changed_at, row_version)
             VALUES ('{id}', '{}', '{spec}', 'host', '{handle}', 'running',
                 '{{\"code\":\"ready\",\"detail\":\"\"}}', 1, 'none', 0, {now}, {now}, 1)",
            owner.id
        ))
        .await;
        Running { id, handle }
    }

    pub async fn set_state(&self, session: &Running, state: &str) {
        self.seed(format!(
            "UPDATE sessions SET state = '{state}' WHERE id = '{}'",
            session.id
        ))
        .await;
    }

    /// A content cookie of a person for a session, as a `Cookie` value.
    pub async fn cookie(&self, person: &Person, session: &Running) -> String {
        let value = Secret::random().unwrap();
        let (now, end) = (NOW.millis(), NOW.plus(Duration::from_secs(43_200)).millis());
        self.seed(format!(
            "INSERT INTO content_cookies (id_hash, user_id, session_id, generation, host_form,
                 sign_in_session_id, created_at, expires_at)
             SELECT '{}', '{}', id, generation, 'session', '{}', {now}, {end}
             FROM sessions WHERE id = '{}'",
            value.hash().to_hex(),
            person.id,
            person.sign_in,
            session.id
        ))
        .await;
        format!("__Host-openseat_studio_content={}", value.expose())
    }

    /// Puts a person into these groups, and out of every other.
    pub async fn groups(&self, person: &Person, groups: &[&str]) {
        let groups = serde_json::json!(groups);
        self.seed(format!(
            "UPDATE users SET external_groups = '{groups}' WHERE id = '{}'",
            person.id
        ))
        .await;
    }

    /// Shares a port as its owner does. The secret is the credential of a
    /// public link.
    pub async fn share(
        &self,
        session: &Running,
        owner: &Person,
        port: u16,
        audience: Audience,
        principals: Vec<Member>,
        life: Option<u64>,
    ) -> (PortGrantId, Secret) {
        use openseat_studio_store::model::{GrantState, PortGrant, Shown};
        use openseat_studio_store::repo::Sharing;
        let credential = openseat_studio_types::sharing::link_credential().unwrap();
        let now = self.clock.now();
        let grant = PortGrant {
            id: PortGrantId::new(),
            session_id: session.id,
            generation: self.row(session).await.generation,
            port,
            audience,
            principals,
            expires_at: life.map(|seconds| now.plus(Duration::from_secs(seconds))),
            state: GrantState::Live,
            created_at: now,
            credential: (audience == Audience::PublicLink).then(|| credential.hash()),
        };
        let id = grant.id;
        let proof = proof(owner, Shown::SignIn(owner.sign_in));
        let shared = self.store.share_port(grant, 64, proof, vec![], now);
        shared.await.unwrap();
        self.proxy.access_changed(Changed::Session(session.id));
        (id, credential)
    }

    pub async fn revoke(&self, session: &Running, owner: &Person, grant: PortGrantId) {
        use openseat_studio_store::model::Shown;
        use openseat_studio_store::repo::Sharing;
        let proof = proof(owner, Shown::SignIn(owner.sign_in));
        let done = self
            .store
            .revoke_grant(grant, proof, vec![], self.clock.now());
        assert!(done.await.unwrap());
        self.proxy.access_changed(Changed::Session(session.id));
    }

    /// The cookie that a visitor of a link gets behind its page.
    pub async fn visitor(&self, session: &Running, port: u16, credential: &Secret) -> String {
        let reply = call("POST", &session.port_host(port), &link_path(credential))
            .header("Origin", &session.port_origin(port))
            .send(self)
            .await;
        assert_eq!(reply.status, 303, "{reply:?}");
        let value = reply.cookie(LINK_COOKIE).unwrap();
        format!("{LINK_COOKIE}={value}")
    }

    /// A content cookie of a person for the host of a port.
    pub async fn port_cookie(&self, person: &Person, session: &Running, port: u16) -> String {
        let cookie = self.cookie(person, session).await;
        let value = cookie.split_once('=').unwrap().1;
        let hash = Secret::new(value).hash().to_hex();
        self.seed(format!(
            "UPDATE content_cookies SET host_form = 'port', port = {port} WHERE id_hash = '{hash}'"
        ))
        .await;
        cookie
    }

    pub async fn row(&self, session: &Running) -> Session {
        use openseat_studio_store::repo::Sessions;
        self.store.session(session.id).await.unwrap().unwrap()
    }

    pub async fn ticket(
        &self,
        person: &Person,
        session: &Running,
        path: &str,
        challenge: &str,
    ) -> Result<Ticket> {
        self.proxy
            .ticket(Opening {
                session: &self.row(session).await,
                user: person.id,
                sign_in: person.sign_in,
                label: &session.label(),
                path,
                challenge,
                source: "127.0.0.1".parse().unwrap(),
            })
            .await
    }

    /// The audit log as `kind outcome reason`.
    pub async fn audit(&self) -> Vec<openseat_studio_types::audit::AuditEvent> {
        use openseat_studio_store::model::Page;
        let store: &dyn Store = &self.store;
        store
            .audit_events(
                AuditFilter {
                    ascending: true,
                    ..AuditFilter::default()
                },
                Page {
                    after: None,
                    limit: 100,
                },
            )
            .await
            .unwrap()
    }
}

/// The usual case: a person with a running session and its cookie.
pub async fn opened() -> (Studio, Person, Running, String) {
    let studio = studio().await;
    let person = studio.person(false).await;
    let session = studio.session(&person).await;
    let cookie = studio.cookie(&person, &session).await;
    (studio, person, session, cookie)
}

// ---------------------------------------------------------------------------
// The client.

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Whether the response ended as its framing said it would.
    pub complete: bool,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        let found = self.headers(name);
        assert!(found.len() <= 1, "{name} came twice: {found:?}");
        found.first().copied()
    }

    pub fn headers(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn code(&self) -> String {
        let json: serde_json::Value = serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&self.body)));
        json["code"].as_str().unwrap().to_owned()
    }

    /// The value of a cookie that the answer sets.
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.headers("set-cookie").into_iter().find_map(|c| {
            let (n, rest) = c.split_once('=')?;
            (n == name).then(|| rest.split(';').next().unwrap().to_owned())
        })
    }

    pub fn assert(&self, status: u16, code: &str) {
        assert_eq!((self.status, self.code().as_str()), (status, code));
        assert_eq!(self.header("location"), None);
        assert_eq!(self.header("set-cookie"), None);
        assert_eq!(self.header("cache-control"), Some("no-store"));
        assert_eq!(self.header("connection"), Some("close"));
    }
}

/// Parses everything a server sent on a connection as one response.
pub fn parse_reply(raw: &[u8]) -> Reply {
    let end = find(raw, b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no response head in {:?}", String::from_utf8_lossy(raw)));
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .expect("a status line");
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
        .collect();
    let get = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    let rest = &raw[end + 4..];
    let (body, complete) = if get("transfer-encoding").is_some() {
        let mut body = Vec::new();
        let mut at = 0;
        let mut complete = false;
        while let Some(line) = find(&rest[at..], b"\r\n") {
            let size = std::str::from_utf8(&rest[at..at + line]).unwrap().trim();
            let size = usize::from_str_radix(size, 16).unwrap();
            at += line + 2;
            if size == 0 {
                complete = true;
                break;
            }
            if rest.len() < at + size {
                body.extend_from_slice(&rest[at..]);
                break;
            }
            body.extend_from_slice(&rest[at..at + size]);
            at += size + 2;
        }
        (body, complete)
    } else if let Some(length) = get("content-length") {
        let length: usize = length.parse().unwrap();
        (rest.to_vec(), rest.len() >= length)
    } else {
        (rest.to_vec(), true)
    };
    Reply {
        status,
        headers,
        body,
        complete,
    }
}

/// Sends raw bytes and reads until the server closes the connection.
pub async fn send_raw(addr: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut raw)).await;
    raw
}

/// A request to build and send.
#[derive(Clone)]
pub struct Call {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
}

pub fn get(host: &str, target: &str) -> Call {
    call("GET", host, target)
}

pub fn call(method: &str, host: &str, target: &str) -> Call {
    Call {
        method: method.to_owned(),
        target: target.to_owned(),
        headers: vec![("Host".to_owned(), host.to_owned())],
        body: None,
    }
}

impl Call {
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// As a browser that goes to a page.
    pub fn browser(self) -> Self {
        self.header("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
            .header("Sec-Fetch-Dest", "document")
            .header("Sec-Fetch-Mode", "navigate")
    }

    pub fn cookie(self, value: &str) -> Self {
        self.header("Cookie", value)
    }

    pub fn body(mut self, body: &[u8]) -> Self {
        self.body = Some(body.to_vec());
        self
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut out = format!("{} {} HTTP/1.1\r\n", self.method, self.target);
        for (name, value) in &self.headers {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
        if let Some(body) = &self.body {
            out.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        if !self.headers.iter().any(|(n, _)| n == "Connection") {
            out.push_str("Connection: close\r\n");
        }
        out.push_str("\r\n");
        let mut out = out.into_bytes();
        out.extend_from_slice(self.body.as_deref().unwrap_or_default());
        out
    }

    pub async fn send(self, studio: &Studio) -> Reply {
        parse_reply(&send_raw(studio.addr, &self.bytes()).await)
    }
}

/// A WebSocket handshake of a page of the session itself.
pub fn upgrade(session: &Running, target: &str, cookie: &str) -> Call {
    upgrade_at(&session.host(), target, cookie)
}

/// A WebSocket handshake of a page of this host.
pub fn upgrade_at(host: &str, target: &str, cookie: &str) -> Call {
    get(host, target)
        .cookie(cookie)
        .header("Origin", &format!("https://{host}"))
        .header("Connection", "keep-alive, Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
}

/// Sends a handshake and gives the head of the answer with the connection.
pub async fn shake(studio: &Studio, call: Call) -> (Reply, TcpStream) {
    let mut stream = TcpStream::connect(studio.addr).await.unwrap();
    stream.write_all(&call.bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    (parse_reply(&head), stream)
}

/// Waits until a condition holds, for up to some seconds of real time. It
/// works with a paused clock too, and moves no clock.
pub async fn eventually(what: &str, condition: impl Fn() -> bool) {
    for _ in 0..5000 {
        if condition() {
            return;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("did not happen in time: {what}");
}

/// A paused clock that only a test moves. By itself a paused clock jumps
/// whenever the runtime waits for a socket or for the thread of the store.
pub struct Hold(Option<std::sync::mpsc::Sender<()>>);

impl Hold {
    pub fn clock() -> Self {
        tokio::time::pause();
        let (held, wait) = std::sync::mpsc::channel::<()>();
        // The clock does not jump while a blocking task runs.
        tokio::task::spawn_blocking(move || wait.recv());
        Self(Some(held))
    }

    /// Moves the clock, in steps that let every timer on the way act.
    pub async fn pass(&self, seconds: u64) {
        for _ in 0..seconds {
            tokio::time::advance(Duration::from_secs(1)).await;
            // The store answers from a thread of its own, in real time.
            for _ in 0..10 {
                tokio::task::yield_now().await;
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

/// The path of the product's socket in a request for a stream.
pub fn socket_of(open: &StreamOpen) -> String {
    match &open.target {
        StreamTarget::Unix { path } => path.display().to_string(),
        other => panic!("{other:?}"),
    }
}
