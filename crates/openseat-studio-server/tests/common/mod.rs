//! A whole server on a port of its own, with the fake launcher.
#![allow(dead_code)] // Each test file uses a part of it.

pub mod broker;
pub mod idp;
pub mod running;
pub mod visitor;

use openseat_studio_auth::identity::{Accounts, ChildLookup};
use openseat_studio_auth::users::{By, NewUser};
use openseat_studio_auth::{Browser, Origin, SignIn};
use openseat_studio_launch::Backends;
use openseat_studio_launch::fake::FakeHost;
use openseat_studio_proxy::ladder::SuffixList;
use openseat_studio_server::telemetry::Telemetry;
use openseat_studio_server::{App, Client, api, serve, web};
use openseat_studio_store::model::{AuditFilter, Page};
use openseat_studio_store::{SqliteStore, Store};
use openseat_studio_types::audit::AuditEvent;
use openseat_studio_types::authz::Scope;
use openseat_studio_types::config::{Config, Tls};
use openseat_studio_types::error::Result;
use openseat_studio_types::handle::Handle;
use openseat_studio_types::id::{RequestId, SessionId, UserId};
use openseat_studio_types::identity::{LookupAnswer, PosixIdentity, Resolution};
use openseat_studio_types::secret::Secret;
use openseat_studio_types::time::{Clock, FakeClock, SystemClock};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub struct Studio {
    pub app: App,
    pub store: SqliteStore,
    pub time: Arc<FakeClock>,
    pub host: FakeHost,
    pub dir: PathBuf,
    pub address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    server: Option<JoinHandle<Result<()>>>,
}

/// How long the server waits for the broker of a test.
pub const BROKER_TIMEOUT: Duration = Duration::from_secs(2);

/// The uid of the first person.
pub const FIRST_UID: u32 = 20_001;

impl Studio {
    /// Joins the parts and starts nothing.
    pub async fn prepare(change: impl FnOnce(&mut Config)) -> Self {
        let dir = std::env::temp_dir().join(format!("studio-{}", RequestId::new()));
        std::fs::create_dir_all(dir.join("accounts")).unwrap();
        // A program that was just written cannot always be started, because
        // the child of another test may still have it open.
        let name_service = dir.join("name-service");
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../openseat-studio-server/tests/common/name-service.sh");
        std::os::unix::fs::symlink(script, &name_service).unwrap();
        let mut config = Config::parse(
            "[server]\nhost = \"studio.example.org\"\nlisten = \"127.0.0.1:0\"\npublic_port = 443\n\
             [auth.local]\nposix_name_from = \"login_name\"\n\
             [[backends]]\nname = \"host\"\nkind = \"systemd\"\ndefault = true\n\
             [[profiles]]\nname = \"small\"\n\
             [[presets]]\nname = \"team\"\nbase = \"host\"\n\
             session_types = [\"terminal\"]\nresource_profiles = [\"small\"]\n\
             [session_types]\nenabled = [\"terminal\"]\n\
             [content]\ndomain = \"sessions.example.net\"\n",
        )
        .unwrap();
        config.server.data_dir = dir.clone();
        config.server.keys_dir = dir.join("keys");
        config.store.path = dir.join("studio.db");
        config.agent.unix_socket = dir.join("agent.sock");
        change(&mut config);
        let config = Arc::new(config);
        let time = Arc::new(FakeClock::at(SystemClock.now()));
        let clock: Arc<dyn Clock> = time.clone();
        let store = SqliteStore::open(&config.store.path, Duration::from_secs(5), clock.now())
            .await
            .unwrap();
        let telemetry = Telemetry::start(&config).unwrap();
        let shared: Arc<dyn Store> = telemetry.watched(Arc::new(store.clone()));
        let installation = shared.installation_id().await.unwrap();
        let host = FakeHost::new(time.clone());
        let mut backends = Backends::default();
        backends.insert("host", Arc::new(host.launcher("host", installation)));
        // No broker of the host is ever asked. A test starts one of its own.
        let broker = openseat_studio_auth::Broker::new(dir.join("pamd.sock"), BROKER_TIMEOUT);
        let accounts = Accounts::new(
            config.clone(),
            shared.clone(),
            clock.clone(),
            Arc::new(ChildLookup {
                program: name_service,
                timeout: Duration::from_secs(20),
            }),
        )
        .with_broker(broker.clone());
        let suffixes = SuffixList::parse("net\norg\n").unwrap();
        let mut app = App::with_suffixes(config, shared, clock, accounts, backends, &suffixes);
        app.auth = app.auth.with_broker(broker);
        app.catalogue.assume_installed();
        app.telemetry = telemetry;
        Self {
            app,
            store,
            time,
            host,
            dir,
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            stop: None,
            server: None,
        }
    }

    /// Starts the server and waits until it listens.
    pub async fn start(change: impl FnOnce(&mut Config)) -> Self {
        Self::prepare(change).await.begin().await
    }

    /// Starts what was prepared.
    pub async fn begin(self) -> Self {
        let mut studio = self;
        let (stop, stopped) = oneshot::channel::<()>();
        let (listening, listens) = oneshot::channel();
        let app = studio.app.clone();
        let stopped = async {
            let _ = stopped.await;
        };
        studio.server = Some(tokio::spawn(async move {
            serve::drive(app, stopped, Some(listening)).await
        }));
        studio.stop = Some(stop);
        studio.address = listens.await.unwrap();
        studio
    }

    /// Stops the server as a signal does, and waits for its end.
    pub async fn stop(self) {
        let store = self.store.clone();
        self.stop_only().await;
        store.close().await;
    }

    /// The same, but the store stays open.
    pub async fn stop_only(mut self) {
        let _ = self.stop.take().unwrap().send(());
        self.server.take().unwrap().await.unwrap().unwrap();
    }

    /// Sends bytes and reads until the server closes.
    pub async fn raw(&self, request: &str) -> String {
        exchange(TcpStream::connect(self.address).await.unwrap(), request).await
    }

    /// The same over TLS for a server name, with which certificate answered.
    pub async fn tls(&self, name: &str, request: &str) -> (&'static str, String) {
        use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
        let read = |file: &str| CertificateDer::from_pem_file(self.dir.join(file)).unwrap();
        let (studio, content) = (read("studio.pem"), read("content.pem"));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(studio.clone()).unwrap();
        roots.add(content.clone()).unwrap();
        #[allow(deprecated)] // As the server.
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let stream = TcpStream::connect(self.address).await.unwrap();
        let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(name.to_owned()).unwrap(), stream)
            .await
            .unwrap();
        let shown = &stream.get_ref().1.peer_certificates().unwrap()[0];
        let shown = if *shown == studio {
            "studio"
        } else {
            "content"
        };
        (shown, exchange(stream, request).await)
    }
}

impl Drop for Studio {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin, request: &str) -> String {
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut answer));
    let _ = read.await.expect("the server closes the connection");
    String::from_utf8_lossy(&answer).into_owned()
}

/// Makes the two certificates and names them.
pub fn with_tls(config: &mut Config) {
    let dir = config.server.data_dir.clone();
    let made = |file: &str, name: &str| certificate(&dir, file, name);
    config.server.tls = Some(made("studio", "studio.example.org"));
    config.content.tls = Some(made("content", "*.sessions.example.net"));
}

fn certificate(dir: &Path, file: &str, name: &str) -> Tls {
    let made = rcgen::generate_simple_self_signed([name.to_owned()]).unwrap();
    let tls = Tls {
        cert: dir.join(format!("{file}.pem")),
        key_file: dir.join(format!("{file}.key")),
    };
    std::fs::write(&tls.cert, made.cert.pem()).unwrap();
    std::fs::write(&tls.key_file, made.key_pair.serialize_pem()).unwrap();
    tls
}

/// Somebody who asks.
#[derive(Clone)]
pub struct Person {
    pub id: UserId,
    /// The `Cookie` header of their browser.
    pub cookie: String,
}

/// What a request came back with.
pub struct Reply {
    pub status: u16,
    pub headers: http::HeaderMap,
    pub text: String,
}

impl Reply {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.text).unwrap_or_else(|e| panic!("{e}: {}", self.text))
    }

    /// The error code of a refusal, whose status and headers must fit.
    pub fn code(&self) -> String {
        assert_eq!(self.headers["content-type"], "application/problem+json");
        let body = self.json();
        assert_eq!(body["status"], self.status);
        assert_eq!(body["request_id"], self.id());
        body["code"].as_str().unwrap().to_owned()
    }

    pub fn id(&self) -> &str {
        self.headers["x-openseat-studio-request-id"]
            .to_str()
            .unwrap()
    }

    /// The body with the one part taken out that differs in each answer.
    pub fn without_id(&self) -> String {
        self.text.replace(self.id(), "")
    }

    pub fn items(&self) -> Vec<serde_json::Value> {
        assert_eq!(self.status, 200, "{}", self.text);
        self.json()["items"].as_array().unwrap().clone()
    }
}

/// A request to the API.
pub struct Ask<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub headers: Vec<(&'a str, String)>,
    pub body: Option<serde_json::Value>,
}

/// A request of a browser, with the origin that a browser adds.
pub fn browser<'a>(who: &Person, method: &'a str, path: &'a str) -> Ask<'a> {
    Ask {
        method,
        path,
        headers: vec![
            ("cookie", who.cookie.clone()),
            ("origin", "https://studio.example.org".to_owned()),
        ],
        body: None,
    }
}

/// A request of a program.
pub fn program<'a>(token: &str, method: &'a str, path: &'a str) -> Ask<'a> {
    Ask {
        method,
        path,
        headers: vec![("authorization", format!("Bearer {token}"))],
        body: None,
    }
}

impl Ask<'_> {
    pub fn with(mut self, body: serde_json::Value) -> Self {
        self.body = Some(body);
        self
    }

    pub fn header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.to_owned()));
        self
    }
}

pub fn origin() -> Origin {
    Origin {
        address: [198, 51, 100, 7].into(),
        request_id: RequestId::new(),
    }
}

impl Studio {
    /// What the name service of the host says of a name from now on.
    pub fn account(&self, name: &str, uid: Option<u32>) {
        let file = self.dir.join("accounts").join(name);
        let Some(uid) = uid else {
            return std::fs::remove_file(file).unwrap();
        };
        self.account_of(name, uid, true);
    }

    /// The same for an account that a directory has.
    pub fn directory_account(&self, name: &str, uid: u32) {
        self.account_of(name, uid, false);
    }

    fn account_of(&self, name: &str, uid: u32, local: bool) {
        let file = self.dir.join("accounts").join(name);
        let answer = LookupAnswer::Found(PosixIdentity {
            uid,
            gid: uid,
            groups: Vec::new(),
            home: format!("/home/{name}").into(),
            shell: "/bin/sh".into(),
            name: name.to_owned(),
        });
        std::fs::write(
            file,
            serde_json::to_vec(&Resolution { answer, local }).unwrap(),
        )
        .unwrap();
    }

    /// Makes a user with an account on the host and signs them in.
    pub async fn person(&self, name: &str, administrator: bool) -> Person {
        let others = std::fs::read_dir(self.dir.join("accounts")).unwrap();
        self.account(
            name,
            Some(FIRST_UID + u32::try_from(others.count()).unwrap()),
        );
        let auth = &self.app.auth;
        let new = NewUser {
            administrator,
            ..NewUser::local(name)
        };
        let made = auth.create_user(new, By::command()).await.unwrap();
        let (first, _) = made.one_time.unwrap();
        let none = Browser {
            previous: None,
            next: None,
        };
        let step = match auth
            .sign_in_local(name, first, none, origin())
            .await
            .unwrap()
        {
            SignIn::ChangePassword { step } => step,
            SignIn::Done(_) => panic!("a one-time password signs in"),
        };
        let password = Secret::new("a good password");
        let done = auth.finish_password_change(&step, password, None, origin());
        let cookie = done.await.unwrap().cookie;
        Person {
            id: made.user.id,
            cookie: format!(
                "{}={}",
                openseat_studio_types::names::SESSION_COOKIE,
                cookie.expose()
            ),
        }
    }

    /// Signs somebody in once more, for another `Cookie` header.
    pub async fn sign_in(&self, name: &str) -> String {
        let none = Browser {
            previous: None,
            next: None,
        };
        let password = Secret::new("a good password");
        let done = self.app.auth.sign_in_local(name, password, none, origin());
        match done.await.unwrap() {
            SignIn::Done(done) => format!(
                "{}={}",
                openseat_studio_types::names::SESSION_COOKIE,
                done.cookie.expose()
            ),
            SignIn::ChangePassword { .. } => panic!("the password was changed before"),
        }
    }

    /// Makes a token of a person.
    pub async fn token(&self, who: &Person, scopes: &[Scope]) -> String {
        let (_, value) = who.cookie.split_once('=').unwrap();
        let admitted = self
            .app
            .auth
            .admit_cookie(&Secret::new(value))
            .await
            .unwrap();
        let scopes = scopes.iter().copied().collect();
        let made =
            self.app
                .auth
                .create_token(&admitted, "a test".to_owned(), scopes, None, origin());
        made.await.unwrap().1.expose().to_owned()
    }

    /// A session that runs, as rows. No worker knows of it.
    pub async fn running(&self, owner: &Person) -> SessionId {
        let id = SessionId::new();
        let handle = Handle::random().unwrap();
        let now = self.time.now().millis();
        let spec = serde_json::json!({
            "owner": owner.id, "session_type": "code-server",
            "environment": {"kind": "preset", "name": "python"},
            "resource_profile": "small", "backend": "host",
            "identity_source": "host", "home": {"kind": "user"},
        });
        // A test program is short, so its few statements may stay.
        let sql = Box::leak(
            format!(
                "INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason,
                     generation, intent, intent_attempts, created_at, state_changed_at, row_version)
                 VALUES ('{id}', '{}', '{spec}', 'host', '{handle}', 'running',
                     '{{\"code\":\"ready\",\"detail\":\"\"}}', 1, 'none', 0, {now}, {now}, 1)",
                owner.id
            )
            .into_boxed_str(),
        );
        self.store.seed(sql).await.unwrap();
        id
    }

    /// Asks the API or the pages without a connection between.
    pub async fn ask(&self, ask: Ask<'_>) -> Reply {
        let answer = self.answer(ask).await;
        let (status, headers) = (answer.status().as_u16(), answer.headers().clone());
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
        Reply {
            status,
            headers,
            text: String::from_utf8(body.unwrap().to_vec()).unwrap(),
        }
    }

    /// The body of an answer that goes on.
    pub async fn open(&self, ask: Ask<'_>) -> axum::body::Body {
        let answer = self.answer(ask).await;
        assert_eq!(answer.status(), 200);
        answer.into_body()
    }

    async fn answer(&self, ask: Ask<'_>) -> axum::response::Response {
        use tower::ServiceExt;
        let mut request = http::Request::builder()
            .method(ask.method)
            .uri(ask.path)
            .extension(RequestId::new())
            .extension(Client {
                address: origin().address,
                https: true,
            });
        for (name, value) in &ask.headers {
            request = request.header(*name, value);
        }
        let body = match ask.body {
            Some(body) => {
                request = request.header("content-type", "application/json");
                axum::body::Body::from(body.to_string())
            }
            None => axum::body::Body::empty(),
        };
        let api = api::routes().with_state(self.app.clone());
        let router = web::site(self.app.clone(), api);
        router.oneshot(request.body(body).unwrap()).await.unwrap()
    }

    /// The events of these kinds, or of every kind for none, in their order.
    pub async fn events(&self, kinds: &[&str]) -> Vec<AuditEvent> {
        let filter = AuditFilter {
            ascending: true,
            ..AuditFilter::default()
        };
        let page = Page {
            after: None,
            limit: 1000,
        };
        let events = self.app.store.audit_events(filter, page).await.unwrap();
        let named = |e: &AuditEvent| kinds.is_empty() || kinds.contains(&e.kind.as_str());
        events.into_iter().filter(named).collect()
    }
}
