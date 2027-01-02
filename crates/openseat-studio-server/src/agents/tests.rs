//! The endpoint against a client that speaks the side of the agent, over a
//! real socket and a real store. The lifecycle is a double that makes the
//! transitions of a connection and of `ready`.

use super::*;
use openseat_studio_agent::channel::{
    ChannelStream, Inbound, Role, VERSION, WsByteStream, read_body, read_control, websocket_config,
    write_all, write_control,
};
use openseat_studio_store::model::{
    AgentCredential, NewSession, SessionChange, SessionObject, Step,
};
use openseat_studio_store::repo::{AgentCredentials, Installation, Sessions};
use openseat_studio_store::{SqliteStore, options_for_check};
use openseat_studio_types::Handle;
use openseat_studio_types::agent::{
    Credential, Hello, ReadyReport, Seq, ServerFrame, StreamResult, StreamTarget, Welcome,
};
use openseat_studio_types::audit::{Actor, AuditKind, Outcome};
use openseat_studio_types::hooks::{Hook, HookPoint, OnFailure};
use openseat_studio_types::id::{AgentCredentialId, InstanceId, RequestId, SessionEventId, UserId};
use openseat_studio_types::identity::{IdentitySource, PosixIdentity};
use openseat_studio_types::launcher::{HomeSpec, Listen, Readiness, ReadinessKind};
use openseat_studio_types::secret::{AgentSecretKind, ApiToken, Secret};
use openseat_studio_types::session::{
    Environment, EventActor, Intent, LifecycleActor, ObjectRowStatus, Reason, SessionEvent,
    SessionSpec, SessionState, StateReason, Transition,
};
use openseat_studio_types::session_type::Cwd;
use openseat_studio_types::time::FakeClock;
use openseat_studio_types::units;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite;

const START: Timestamp = Timestamp::from_millis(1_800_000_000_000);
const MAX: usize = 256 * 1024;
const PATH: &str = "/api/v1/agent/connect";
const PROTOCOL: &str = "openseat-studio-agent.v1";

type Log = Vec<String>;

/// The lifecycle, as far as an agent sees it.
struct Double {
    store: SqliteStore,
    log: Mutex<Log>,
    plan: Mutex<Plan>,
}

impl Double {
    fn say(&self, line: String) {
        lock(&self.log).push(line);
    }
    async fn go(&self, id: SessionId, t: Transition, reason: Reason) -> Session {
        let session = self.store.session(id).await.unwrap().unwrap();
        let kind = if t.rule().actors.contains(&LifecycleActor::Agent) {
            LifecycleActor::Agent
        } else {
            t.rule().actors[0]
        };
        let change = SessionChange {
            id,
            row_version: session.row_version,
            step: Step::Transition(
                t,
                StateReason {
                    code: reason,
                    detail: String::new(),
                },
            ),
            actor: EventActor { kind, id: None },
            event_id: SessionEventId::new(),
            intent: None,
            object: None,
            end_content_access: None,
            revoke_agent: false,
            by: None,
        };
        let changed = self.store.change_session(change, Vec::new(), START).await;
        changed.unwrap().unwrap()
    }
}

impl Events for Double {
    fn connected(
        &self,
        id: SessionId,
        g: u32,
        _: Greeting,
    ) -> BoxFuture<'_, Result<(Session, Option<Plan>)>> {
        Box::pin(async move {
            self.say(format!("connected {g}"));
            let mut session = self.store.session(id).await?.unwrap();
            if session.reason.code == Reason::AgentUnreachable {
                session = self.go(id, Transition::T12, Reason::AgentReconnected).await;
            }
            // It always offers one: whether to send it is the endpoint's part.
            let plan = lock(&self.plan).clone();
            Ok((session, Some(plan)))
        })
    }
    fn welcomed(&self, _: SessionId, _: u32) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn reported(&self, id: SessionId, _: u32, frame: AgentFrame) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.say(match &frame {
                AgentFrame::Ready(r) => format!("ready {} {}", r.seq, r.detail.len()),
                other => format!("{other:?}"),
            });
            let session = self.store.session(id).await?.unwrap();
            if matches!(frame, AgentFrame::Ready(_)) && session.state == SessionState::Starting {
                self.go(id, Transition::T4, Reason::Ready).await;
            }
            Ok(())
        })
    }
    fn disconnected(&self, _: SessionId, g: u32) -> BoxFuture<'_, Result<()>> {
        self.say(format!("disconnected {g}"));
        Box::pin(async { Ok(()) })
    }
}

fn plan() -> Plan {
    Plan {
        command: vec!["/bin/true".into()],
        env: [].into(),
        cwd: "/".into(),
        listen: Listen::Port(8080),
        base_path: String::new(),
        readiness: Readiness {
            kind: ReadinessKind::Http,
            target: Listen::Port(8080),
            path: String::new(),
            interval: units::Duration::secs(1),
            timeout: units::Duration::secs(60),
        },
        files: Vec::new(),
        stop_signal: "SIGTERM".into(),
        stop_grace: units::Duration::secs(5),
        bridge: None,
        busy_probe: None,
        session_host: "s.sessions.example.net".into(),
        start_hooks: Vec::new(),
    }
}

struct Host {
    dir: PathBuf,
    store: SqliteStore,
    clock: Arc<FakeClock>,
    agents: Arc<Agents>,
    events: Arc<Double>,
    serving: JoinHandle<Result<()>>,
}

pub(crate) fn uid() -> u32 {
    std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap())
}

impl Host {
    async fn new() -> Self {
        Self::with(|_| {}).await
    }

    async fn with(change: impl FnOnce(&mut Config)) -> Self {
        let dir = std::env::temp_dir().join(format!("studio-e-{}", RequestId::new()));
        std::fs::create_dir(&dir).unwrap();
        let text = "[server]\nhost = \"studio.example.org\"\n[[backends]]\nname = \"host\"\nkind = \"systemd\"\ndefault = true\n[content]\ndomain = \"sessions.example.net\"\n";
        let mut config = Config::parse(text).unwrap();
        config.agent.unix_socket = dir.join("agent.sock");
        change(&mut config);
        let clock = Arc::new(FakeClock::at(START));
        let wait = Duration::from_secs(5);
        let store = SqliteStore::open(&dir.join("studio.db"), wait, START).await;
        let store = store.unwrap();
        store
            .take_lease(InstanceId::new(), Duration::from_secs(30), START)
            .await
            .unwrap()
            .unwrap();
        let agents = Arc::new(Agents::new(
            Arc::new(config),
            Arc::new(store.clone()),
            clock.clone(),
        ));
        let events = Arc::new(Double {
            store: store.clone(),
            log: Mutex::default(),
            plan: Mutex::new(plan()),
        });
        let mut host = Self {
            dir,
            store,
            clock,
            agents,
            events,
            serving: tokio::spawn(async { Ok(()) }),
        };
        host.serve().await;
        host
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("agent.sock")
    }

    async fn serve(&mut self) {
        let (agents, events) = (self.agents.clone(), self.events.clone());
        self.serving = tokio::spawn(async move { agents.serve(events).await });
        until(async || UnixStream::connect(self.socket()).await.is_ok()).await;
    }

    /// A session of the account of this test in the state `starting`.
    async fn session(&self) -> Session {
        self.session_of(uid()).await
    }

    async fn session_of(&self, uid: u32) -> Session {
        let (id, owner) = (SessionId::new(), UserId::new());
        let actor = EventActor {
            kind: LifecycleActor::User,
            id: Some(owner),
        };
        let handle = Handle::random().unwrap();
        let session = Session {
            id,
            handle: handle.clone(),
            spec: SessionSpec {
                owner,
                session_type: "terminal".into(),
                environment: Environment::Preset {
                    name: "plain".into(),
                },
                resource_profile: "small".into(),
                backend: "host".into(),
                identity_source: IdentitySource::Host,
                home: HomeSpec::User,
            },
            state: SessionState::Pending,
            reason: StateReason {
                code: Reason::Queued,
                detail: String::new(),
            },
            generation: 1,
            intent: Intent::Start,
            intent_at: Some(START),
            intent_actor: Some(actor),
            intent_attempts: 0,
            intent_last_error: None,
            created_at: START,
            state_changed_at: START,
            row_version: 1,
        };
        let new = NewSession {
            object: SessionObject {
                session_id: id,
                generation: 1,
                backend: "host".into(),
                object_name: handle.object_name(1),
                nonce: None,
                start_mark: None,
                needs: Vec::new(),
                status: ObjectRowStatus::Present,
                identity: Some(PosixIdentity {
                    uid,
                    gid: uid,
                    groups: Vec::new(),
                    name: "ada".into(),
                    home: "/home/ada".into(),
                    shell: "/bin/sh".into(),
                }),
                created_at: START,
                removed_at: None,
                extension: Default::default(),
            },
            event: SessionEvent {
                id: SessionEventId::new(),
                session_id: id,
                at: START,
                from_state: None,
                to_state: SessionState::Pending,
                reason: Reason::Queued,
                actor,
                generation: 1,
            },
            session,
            cap: None,
            alone: false,
            kept: None,
            by: None,
        };
        self.store
            .create_session(new, Vec::new(), START)
            .await
            .unwrap();
        self.events
            .go(id, Transition::T2, Reason::CreatingSession)
            .await
    }

    async fn secret(&self, session: &Session, kind: AgentSecretKind) -> Secret {
        let secret = kind.random().unwrap();
        let row = AgentCredential {
            id: AgentCredentialId::new(),
            session_id: session.id,
            generation: session.generation,
            kind,
            secret_hash: secret.hash(),
            expires_at: self.clock.now().plus(Duration::from_secs(900)),
            used_at: None,
            revoked_at: None,
            replaced_by: None,
        };
        self.store.add_agent_credential(row).await.unwrap();
        secret
    }

    async fn token(&self, session: &Session) -> Secret {
        self.secret(session, AgentSecretKind::Launch).await
    }

    async fn row(&self, secret: &Secret) -> AgentCredential {
        let rows = self.store.agent_credentials(secret.hash().lookup()).await;
        rows.unwrap().remove(0)
    }

    /// Dials with a bearer: the agent, or the status of the refusal.
    async fn dial(&self, bearer: &Secret) -> std::result::Result<Agent, u16> {
        dial(&self.socket(), bearer).await
    }

    async fn redial(&self, bearer: &Secret) -> Agent {
        redial(&self.socket(), bearer).await
    }

    /// The first connection of a session, with its plan and one heartbeat.
    async fn connected(&self, session: &Session) -> (Agent, Credential) {
        let mut agent = self.dial(&self.token(session).await).await.unwrap();
        agent.hello(session, false).await;
        let credential = agent.welcome().await.credential.unwrap();
        assert!(matches!(agent.next().await, ServerFrame::Plan(_)));
        agent.beat(1).await;
        (agent, credential)
    }

    async fn state(&self, session: &Session) -> (SessionState, Reason) {
        let session = self.store.session(session.id).await.unwrap().unwrap();
        (session.state, session.reason.code)
    }

    /// The reasons of the `agent.refused` events about a session.
    async fn refusals(&self, session: &Session) -> Vec<String> {
        let options = options_for_check(&self.dir.join("studio.db")).unwrap();
        let pool = sqlx::SqlitePool::connect_with(options).await.unwrap();
        let reasons = sqlx::query_scalar(
            "SELECT reason FROM audit_events WHERE kind = 'agent.refused' AND subject_id = ?
                 AND outcome = 'denied' AND actor_kind = 'anonymous' ORDER BY seq",
        )
        .bind(session.id.to_string())
        .fetch_all(&pool)
        .await
        .unwrap();
        pool.close().await;
        reasons
    }

    fn log(&self) -> Log {
        lock(&self.events.log).clone()
    }

    /// Sends a request as it stands, and gives the whole answer.
    async fn raw(&self, request: &str) -> String {
        let mut stream = UnixStream::connect(self.socket()).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        answer
    }

    /// Asks the product of a session through its channel.
    async fn fetch(&self, session: &Session, port: u16) -> String {
        let target = StreamTarget::Tcp {
            host: "127.0.0.1".into(),
            port,
        };
        let request_id = RequestId::new();
        let open = StreamOpen { target, request_id };
        let mut stream = self.agents.open(session.id, open).await.unwrap();
        stream.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        answer
    }

    async fn end(self) {
        self.agents.shut_down();
        self.serving.await.unwrap().unwrap();
        self.store.close().await;
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

/// Dials with a bearer: the agent, or the status of the refusal.
pub(crate) async fn dial(socket: &Path, bearer: &Secret) -> std::result::Result<Agent, u16> {
    let request = http::Request::get(format!("ws://localhost{PATH}"))
        .header("Host", "localhost")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Protocol", PROTOCOL)
        .header("Authorization", format!("Bearer {}", bearer.expose()))
        .body(())
        .unwrap();
    let stream = UnixStream::connect(socket).await.unwrap();
    let config = Some(websocket_config(MAX));
    let dialled = tokio_tungstenite::client_async_with_config(request, stream, config).await;
    match dialled {
        Ok((socket, response)) => {
            assert_eq!(response.headers()["sec-websocket-protocol"], PROTOCOL);
            let (mux, inbound) = Mux::start(WsByteStream::new(socket, MAX), Role::Agent, 256);
            let control = mux.open().await.unwrap();
            Ok(Agent {
                mux,
                inbound,
                control,
            })
        }
        Err(tungstenite::Error::Http(response)) => Err(response.status().as_u16()),
        Err(error) => panic!("{error}"),
    }
}

/// Dials with a bearer until the end of an older connection is seen.
pub(crate) async fn redial(socket: &Path, bearer: &Secret) -> Agent {
    for _ in 0..200 {
        match dial(socket, bearer).await {
            Ok(agent) => return agent,
            Err(409) => tokio::time::sleep(Duration::from_millis(10)).await,
            Err(status) => panic!("refused with {status}"),
        }
    }
    panic!("the older connection never ended");
}

/// Waits for something that the server does by itself.
pub(crate) async fn until(mut done: impl AsyncFnMut() -> bool) {
    for _ in 0..500 {
        if done().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("it did not happen");
}

pub(crate) struct Agent {
    mux: Mux,
    inbound: Inbound,
    control: ChannelStream,
}

impl Agent {
    pub(crate) async fn send(&mut self, frame: &AgentFrame) {
        write_control(&mut self.control, frame).await.unwrap();
    }
    pub(crate) async fn next(&mut self) -> ServerFrame {
        read_control(&mut self.control).await.unwrap()
    }
    pub(crate) async fn hello(&mut self, session: &Session, has_plan: bool) {
        let hello = Hello {
            protocol_versions: vec![1],
            agent_version: "0.1.0".into(),
            session_id: session.id,
            generation: session.generation,
            handle: session.handle.clone(),
            started_at: START,
            has_plan,
            features: Vec::new(),
        };
        self.send(&AgentFrame::Hello(hello)).await;
    }
    pub(crate) async fn welcome(&mut self) -> Welcome {
        match self.next().await {
            ServerFrame::Welcome(welcome) => *welcome,
            other => panic!("no welcome: {other:?}"),
        }
    }
    /// Sends a heartbeat. The next frame has to be its answer.
    pub(crate) async fn beat(&mut self, seq: u64) {
        self.send(&AgentFrame::Heartbeat(Seq { seq })).await;
        match self.next().await {
            ServerFrame::HeartbeatAck(ack) => assert_eq!(ack.seq, seq),
            other => panic!("no answer to a heartbeat: {other:?}"),
        }
    }
    pub(crate) async fn ready(&mut self, seq: u64, detail: &str) {
        self.send(&AgentFrame::Ready(ReadyReport {
            seq,
            since: START,
            detail: detail.into(),
        }))
        .await;
    }
    /// The code of the `close` frame, which has to be the next one.
    pub(crate) async fn closed(&mut self) -> String {
        match self.next().await {
            ServerFrame::Close(close) => close.code,
            other => panic!("no close: {other:?}"),
        }
    }
}

/// AT-SESS-11-1, over the socket. The way over a URL is of stage 4.
#[tokio::test]
async fn at_sess_11_1_from_the_launch_token_to_running() {
    let host = Host::new().await;
    let session = host.session().await;
    let token = host.token(&session).await;
    let mut agent = host.dial(&token).await.unwrap();
    agent.hello(&session, false).await;
    let welcome = agent.welcome().await;
    assert!(welcome.shared_loopback);
    let credential = welcome.credential.unwrap();
    assert_eq!(
        AgentSecretKind::of(credential.secret.expose()),
        Some(AgentSecretKind::Session)
    );
    match agent.next().await {
        ServerFrame::Plan(sent) => assert_eq!(*sent, plan()),
        other => panic!("no plan: {other:?}"),
    }
    assert!(host.agents.is_connected(session.id, 1));
    assert_eq!(host.row(&token).await.used_at, None);
    agent.ready(1, &"é".repeat(300)).await;
    agent.beat(2).await;
    assert_eq!(
        host.state(&session).await,
        (SessionState::Running, Reason::Ready)
    );
    assert_eq!(host.row(&token).await.used_at, Some(START));
    // The detail was cut to 200 characters of two bytes.
    assert_eq!(host.log(), ["connected 1", "ready 1 400"]);

    for request in [
        "GET /api/v1/sessions",
        "POST /api/v1/agent/connect",
        "GET http://localhost/api/v1/agent/connect",
        "CONNECT example.org:443",
    ] {
        let answer = host
            .raw(&format!("{request} HTTP/1.1\r\nHost: localhost\r\n\r\n"))
            .await;
        assert!(answer.starts_with("HTTP/1.1 404 "), "{request}: {answer}");
    }
    host.end().await;
}

/// AT-SESS-11-2, NT-AGNT-03a.
#[tokio::test]
async fn at_sess_11_2_a_launch_token_works_once() {
    let host = Host::new().await;
    let session = host.session().await;
    let token = host.token(&session).await;
    let mut agent = host.dial(&token).await.unwrap();
    agent.hello(&session, false).await;
    agent.welcome().await;
    agent.next().await;
    agent.beat(1).await;
    assert_eq!(host.dial(&token).await.err(), Some(401));
    drop(agent);
    until(async || !host.agents.is_connected(session.id, 1)).await;
    assert_eq!(host.dial(&token).await.err(), Some(401));
    assert_eq!(
        host.refusals(&session).await,
        ["agent.launch_token_invalid"; 2]
    );
    host.end().await;
}

/// AT-SESS-11-3, NT-AGNT-04a. Also of two that come at the same time.
#[tokio::test]
async fn at_sess_11_3_a_session_has_one_live_connection() {
    let host = Host::new().await;
    let session = host.session().await;
    let (mut agent, credential) = host.connected(&session).await;
    assert_eq!(host.dial(&credential.secret).await.err(), Some(409));
    agent.beat(2).await;
    assert_eq!(
        host.refusals(&session).await,
        ["agent.already_connected".to_owned()]
    );

    let other = host.session().await;
    let token = host.token(&other).await;
    let (a, b) = tokio::join!(host.dial(&token), host.dial(&token));
    let refused = [a.as_ref().err(), b.as_ref().err()];
    assert!(
        refused == [None, Some(&409)] || refused == [Some(&409), None],
        "{refused:?}"
    );
    host.end().await;
}

/// AT-SESS-11-4, NT-AGNT-05a.
#[tokio::test]
async fn at_sess_11_4_an_agent_secret_is_no_api_token() {
    use openseat_studio_auth::identity::{Accounts, ChildLookup};
    use tower::ServiceExt;
    let host = Host::new().await;
    let session = host.session().await;
    let (mut agent, credential) = host.connected(&session).await;
    agent.ready(2, "").await;
    agent.beat(3).await;
    assert_eq!(host.state(&session).await.0, SessionState::Running);
    let config = host.agents.shared.config.clone();
    let store: Arc<dyn Store> = Arc::new(host.store.clone());
    let lookup = Arc::new(ChildLookup {
        program: "/nonexistent".into(),
        timeout: Duration::from_secs(1),
    });
    let accounts = Accounts::new(config.clone(), store.clone(), host.clock.clone(), lookup);
    let backends = openseat_studio_launch::Backends::default();
    let app = crate::App::new(config, store, host.clock.clone(), accounts, backends);
    let request = http::Request::get("/api/v1/sessions")
        .extension(crate::Client {
            address: [198, 51, 100, 7].into(),
            https: true,
        })
        .header(
            "authorization",
            format!("Bearer {}", credential.secret.expose()),
        )
        .body(axum::body::Body::empty())
        .unwrap();
    let router = crate::api::routes().with_state(app);
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), 401);
    let body = axum::body::to_bytes(response.into_body(), MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["code"], "auth.invalid_token");
    agent.beat(4).await;
    host.end().await;
}

/// NT-AGNT-05b, and what else is no agent secret. No session is known, so
/// nothing is audited.
#[tokio::test]
async fn only_agent_secrets_are_accepted_here() {
    let host = Host::new().await;
    let session = host.session().await;
    let api = ApiToken::random().unwrap().expose();
    let unknown = AgentSecretKind::Launch.random().unwrap();
    for bearer in [&api, &unknown, &Secret::new(""), &Secret::new("canary")] {
        assert_eq!(host.dial(bearer).await.err(), Some(401));
    }
    let head = format!(
        "GET {PATH}?token={} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        host.token(&session).await.expose()
    );
    // A secret in the URL is not read, and the protocol comes first.
    let answer = host
        .raw(&format!("{head}Sec-WebSocket-Protocol: {PROTOCOL}\r\n\r\n"))
        .await;
    assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
    assert!(answer.contains("agent.launch_token_invalid"), "{answer}");
    let answer = host
        .raw(&format!(
            "{head}Sec-WebSocket-Protocol: openseat-studio-agent.v9\r\n\r\n"
        ))
        .await;
    assert!(answer.starts_with("HTTP/1.1 426 "), "{answer}");
    assert!(answer.contains("agent.version_unsupported"), "{answer}");
    assert_eq!(host.refusals(&session).await, [""; 0]);
    host.end().await;
}

/// AT-SESS-11-5, NT-AGNT-01a.
#[tokio::test]
async fn at_sess_11_5_hello_names_the_session_of_the_token() {
    let host = Host::new().await;
    let (a, b) = (host.session().await, host.session().await);
    let token = host.token(&a).await;
    let mut agent = host.dial(&token).await.unwrap();
    agent.hello(&b, false).await;
    assert_eq!(agent.closed().await, "agent.wrong_session");
    assert_eq!(host.refusals(&a).await, ["agent.wrong_session"]);
    assert_eq!(host.log(), [""; 0], "the lifecycle hears nothing");
    // The refused hello did not use the token up.
    let mut agent = host.redial(&token).await;
    agent.hello(&a, false).await;
    assert!(agent.welcome().await.credential.is_some());
    host.end().await;
}

/// AGNT-01: the uid of the peer has to be the one of the session.
#[tokio::test]
async fn another_account_is_refused_with_a_valid_secret() {
    let host = Host::new().await;
    let session = host.session_of(uid() + 1).await;
    let token = host.token(&session).await;
    assert_eq!(host.dial(&token).await.err(), Some(403));
    assert_eq!(host.refusals(&session).await, ["agent.wrong_session"]);
    host.end().await;
}

/// NT-AGNT-03b, and AGNT-02: one answer serves every cause.
#[tokio::test]
async fn an_expired_token_is_answered_as_an_unknown_one() {
    let host = Host::new().await;
    let session = host.session().await;
    let token = host.token(&session).await;
    host.clock.advance(Duration::from_secs(900));
    let unknown = AgentSecretKind::Launch.random().unwrap();
    let mut answers = Vec::new();
    for bearer in [&token, &unknown] {
        let answer = host
            .raw(&format!(
                "GET {PATH} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: {PROTOCOL}\r\nAuthorization: Bearer {}\r\n\r\n",
                bearer.expose()
            ))
            .await;
        // What differs is the id of the request, and the time of the head.
        let without: Vec<String> = answer
            .split(['\n', ','])
            .filter(|l| !l.contains("request") && !l.to_lowercase().starts_with("date:"))
            .map(str::to_owned)
            .collect();
        answers.push(without);
    }
    assert!(answers[0][0].starts_with("HTTP/1.1 401 "), "{answers:?}");
    assert_eq!(answers[0], answers[1]);
    assert_eq!(host.refusals(&session).await.len(), 1);
    host.end().await;
}

/// AT-SESS-11-6, the part of the endpoint: the silence, the end, and the
/// return with a plan. The grace and T11 belong to the lifecycle.
#[tokio::test]
async fn at_sess_11_6_a_silent_agent_is_closed_and_comes_back() {
    let host = Host::with(|config| {
        config.agent.heartbeat_interval = units::Duration::parse("100ms").unwrap();
    })
    .await;
    let session = host.session().await;
    let (mut agent, credential) = host.connected(&session).await;
    agent.ready(2, "").await;
    agent.beat(3).await;
    // Frames keep it alive beyond the three intervals.
    for seq in 4..12 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        agent.beat(seq).await;
    }
    assert_eq!(agent.closed().await, "normal");
    until(async || host.log().last().unwrap() == "disconnected 1").await;
    assert!(!host.agents.is_connected(session.id, 1));
    host.events
        .go(session.id, Transition::T11, Reason::AgentUnreachable)
        .await;

    let mut agent = host.redial(&credential.secret).await;
    agent.hello(&session, false).await;
    assert!(agent.welcome().await.credential.is_none());
    assert!(matches!(agent.next().await, ServerFrame::Plan(_)));
    assert_eq!(
        host.state(&session).await,
        (SessionState::Running, Reason::AgentReconnected)
    );
    // An agent that has its plan gets none.
    drop(agent);
    let mut agent = host.redial(&credential.secret).await;
    agent.hello(&session, true).await;
    agent.welcome().await;
    agent.beat(12).await;
    host.end().await;
}

/// AT-SESS-11-7.
#[tokio::test]
async fn at_sess_11_7_a_cut_before_welcome_does_not_spend_the_token() {
    let host = Host::new().await;
    let session = host.session().await;
    let token = host.token(&session).await;
    let mut agent = host.dial(&token).await.unwrap();
    agent.hello(&session, false).await;
    // The server has stored the first credential when it tells of the agent.
    until(async || !host.log().is_empty()).await;
    let first = host.row(&token).await.replaced_by.unwrap();
    drop(agent);

    let mut agent = host.redial(&token).await;
    agent.hello(&session, false).await;
    let credential = agent.welcome().await.credential.unwrap();
    agent.next().await;
    let second = host.row(&credential.secret).await;
    assert_ne!(second.id, first);
    assert_eq!(second.revoked_at, None);
    let options = options_for_check(&host.dir.join("studio.db")).unwrap();
    let pool = sqlx::SqlitePool::connect_with(options).await.unwrap();
    let revoked: Option<i64> =
        sqlx::query_scalar("SELECT revoked_at FROM agent_credentials WHERE id = ?")
            .bind(first.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    pool.close().await;
    assert_eq!(revoked, Some(START.millis()));
    assert_eq!(host.row(&token).await.used_at, None);
    agent.beat(1).await;
    assert_eq!(host.row(&token).await.used_at, Some(START));
    assert_eq!(host.dial(&token).await.err(), Some(401));
    host.end().await;
}

/// AT-SESS-11-8, the part of the endpoint.
#[tokio::test]
async fn at_sess_11_8_the_agent_of_a_failed_session_gets_no_plan() {
    let host = Host::new().await;
    let session = host.session().await;
    let (agent, credential) = host.connected(&session).await;
    drop(agent);
    host.events
        .go(session.id, Transition::T5, Reason::ProductExited)
        .await;
    let mut agent = host.redial(&credential.secret).await;
    agent.hello(&session, false).await;
    assert!(agent.welcome().await.credential.is_none());
    // The next frame is the answer to the heartbeat, so no plan came.
    agent.beat(2).await;
    assert!(host.agents.is_connected(session.id, 1));
    assert_eq!(
        host.state(&session).await,
        (SessionState::Failed, Reason::ProductExited)
    );
    host.end().await;
}

/// AGNT-02 step 7: the overlap, the repeat, and the use as acknowledgement.
#[tokio::test]
async fn a_credential_is_rotated_over_the_open_connection() {
    let host = Host::new().await;
    let session = host.session().await;
    let (mut agent, first) = host.connected(&session).await;
    agent.beat(2).await;
    let interval = Duration::from_secs(6 * 3600);
    let next = async |agent: &mut Agent, seq| {
        host.clock.advance(interval);
        agent.beat(seq).await;
        match agent.next().await {
            ServerFrame::RotateCredential(rotation) => rotation.credential,
            other => panic!("no rotation: {other:?}"),
        }
    };
    let lost = next(&mut agent, 3).await;
    let second = next(&mut agent, 4).await;
    assert!(host.row(&lost.secret).await.revoked_at.is_some());
    agent.send(&AgentFrame::CredentialAck {}).await;
    agent.beat(5).await;
    let ends = host.row(&first.secret).await.revoked_at.unwrap();
    assert_eq!(ends, host.clock.now().plus(Duration::from_secs(60)));

    // The third is never acknowledged, and its use says that it arrived.
    let third = next(&mut agent, 6).await;
    drop(agent);
    until(async || !host.agents.is_connected(session.id, 1)).await;
    assert_eq!(host.dial(&first.secret).await.err(), Some(401));
    let mut agent = host.redial(&third.secret).await;
    agent.hello(&session, true).await;
    agent.welcome().await;
    agent.beat(7).await;
    assert!(host.row(&second.secret).await.revoked_at.is_some());

    // One that comes back with an old secret, whose successor it never
    // acknowledged, gets another at once.
    let fourth = next(&mut agent, 8).await;
    drop(agent);
    let mut agent = host.redial(&third.secret).await;
    agent.hello(&session, true).await;
    agent.welcome().await;
    assert!(matches!(
        agent.next().await,
        ServerFrame::RotateCredential(_)
    ));
    assert!(host.row(&fourth.secret).await.revoked_at.is_some());
    host.end().await;
}

/// NT-AGNT-01b and the order of a stop: `stop`, the revocation, the close.
#[tokio::test]
async fn a_stop_is_delivered_before_the_channel_closes() {
    let host = Host::new().await;
    let session = host.session().await;
    let order = StopOrder {
        signal: "SIGTERM".into(),
        grace: units::Duration::secs(5),
        stop_hooks: 0,
    };
    let error = host.agents.stop(session.id, order.clone()).await;
    assert_eq!(error.unwrap_err().code, ErrorCode::AgentNotConnected);
    let (mut agent, credential) = host.connected(&session).await;
    host.agents.stop(session.id, order.clone()).await.unwrap();
    host.agents.revoke(session.id).await.unwrap();
    assert!(!host.agents.is_connected(session.id, 1));
    match agent.next().await {
        ServerFrame::Stop(sent) => assert_eq!(sent, order),
        other => panic!("no stop: {other:?}"),
    }
    assert_eq!(agent.closed().await, "normal");
    until(async || host.log().last().unwrap() == "disconnected 1").await;
    assert_eq!(host.dial(&credential.secret).await.err(), Some(401));
    assert_eq!(
        host.refusals(&session).await,
        ["agent.credential_revoked".to_owned()]
    );
    host.end().await;
}

/// AGNT-02: a revocation that only the store has closes the connection at
/// the next frame; one of an administrator closes it at once.
#[tokio::test]
async fn a_revocation_closes_a_live_connection() {
    let host = Host::new().await;
    let (a, b) = (host.session().await, host.session().await);
    let (mut agent, _) = host.connected(&a).await;
    host.store
        .revoke_agent_credentials(a.id, Vec::new(), START)
        .await
        .unwrap();
    agent.ready(2, "").await;
    assert_eq!(agent.closed().await, "agent.credential_revoked");
    assert_eq!(host.state(&a).await.0, SessionState::Starting);

    let (mut agent, _) = host.connected(&b).await;
    let event = NewAuditEvent::new(
        AuditKind::AgentRevoked,
        Actor::user(UserId::new()),
        Outcome::Success,
    );
    host.agents
        .revoke_by(b.id, event.about(b.id))
        .await
        .unwrap();
    assert_eq!(agent.closed().await, "agent.credential_revoked");
    host.end().await;
}

/// AGNT-03: what breaks the protocol, and what does not.
#[tokio::test]
async fn a_broken_protocol_closes_the_connection() {
    let host = Host::new().await;
    let session = host.session().await;
    let (mut agent, credential) = host.connected(&session).await;
    let frame = |json: &str| {
        let mut bytes = u32::try_from(json.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend(json.as_bytes());
        bytes
    };
    let unknown = frame(r#"{"v":1,"type":"weather","seq":2}"#);
    write_all(&mut agent.control, &unknown).await.unwrap();
    agent.beat(3).await;

    let bad = [
        frame(r#"{"v":1,"type":"weather","critical":true}"#),
        frame("no json"),
        frame(r#"{"v":1,"type":"heartbeat"}"#),
        (1u32 << 20 | 1).to_be_bytes().to_vec(),
    ];
    for bytes in bad {
        write_all(&mut agent.control, &bytes).await.unwrap();
        assert_eq!(agent.closed().await, "agent.protocol_error");
        agent = host.redial(&credential.secret).await;
        agent.hello(&session, true).await;
        agent.welcome().await;
    }
    agent.hello(&session, true).await;
    assert_eq!(agent.closed().await, "agent.protocol_error");

    let mut agent = host.redial(&credential.secret).await;
    agent.send(&AgentFrame::Heartbeat(Seq { seq: 1 })).await;
    assert_eq!(agent.closed().await, "agent.protocol_error");

    let mut agent = host.redial(&credential.secret).await;
    agent.hello(&session, true).await;
    agent.welcome().await;
    let mut second = agent.mux.open().await.unwrap();
    write_all(&mut second, b"x").await.unwrap();
    assert_eq!(agent.closed().await, "agent.protocol_error");
    host.end().await;
}

/// AGNT-03: a report is handled once, also over a reconnect of the same
/// agent process.
#[tokio::test]
async fn a_report_with_an_old_number_is_passed_over() {
    let host = Host::new().await;
    let session = host.session().await;
    let (mut agent, credential) = host.connected(&session).await;
    agent.ready(5, "").await;
    agent.ready(5, "").await;
    agent.ready(4, "").await;
    drop(agent);
    let mut agent = host.redial(&credential.secret).await;
    agent.hello(&session, true).await;
    agent.welcome().await;
    agent.ready(5, "").await;
    agent.ready(6, "").await;
    agent.beat(7).await;
    let ready: Log = host
        .log()
        .into_iter()
        .filter(|l| l.starts_with("ready"))
        .collect();
    assert_eq!(ready, ["ready 5 0", "ready 6 0"]);
    host.end().await;
}

/// AGNT-04 through [`Channels`].
#[tokio::test]
async fn data_streams_open_up_to_the_limit() {
    let host = Host::with(|config| config.agent.max_streams = 2).await;
    let session = host.session().await;
    let open = || StreamOpen {
        target: StreamTarget::Tcp {
            host: "127.0.0.1".into(),
            port: 8080,
        },
        request_id: RequestId::new(),
    };
    let channels: Arc<dyn Channels> = host.agents.clone();
    let error = channels.open(session.id, open()).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::AgentNotConnected);

    let (mut agent, _) = host.connected(&session).await;
    let echo = tokio::spawn(async move {
        while let Some(mut stream) = agent.inbound.recv().await {
            let asked = StreamOpen::decode(&read_body(&mut stream).await.unwrap()).unwrap();
            assert!(matches!(asked.target, StreamTarget::Tcp { port: 8080, .. }));
            let ok = StreamResult::OPEN.encode(VERSION).unwrap();
            write_all(&mut stream, &ok).await.unwrap();
            tokio::spawn(async move {
                let (mut from, mut to) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut from, &mut to).await;
                let _ = to.shutdown().await;
            });
        }
    });
    let mut first = channels.open(session.id, open()).await.unwrap();
    first.write_all(b"hello").await.unwrap();
    first.shutdown().await.unwrap();
    let mut back = String::new();
    first.read_to_string(&mut back).await.unwrap();
    assert_eq!(back, "hello");
    let _second = channels.open(session.id, open()).await.unwrap();
    let error = channels.open(session.id, open()).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::AgentStreamRefused);
    assert_eq!(error.detail["reason"], "limit_reached");
    drop(first);
    assert!(channels.open(session.id, open()).await.is_ok());
    host.agents.revoke(session.id).await.unwrap();
    let error = channels.open(session.id, open()).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::AgentNotConnected);
    echo.await.unwrap();
    host.end().await;
}

/// The key rule of `agent.unix_socket`, and the end of `serve` by a drop.
#[tokio::test]
async fn the_socket_belongs_to_one_live_server() {
    use std::os::unix::fs::PermissionsExt;
    let mut host = Host::new().await;
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&host.socket()), 0o666);
    let session = host.session().await;
    let (mut agent, credential) = host.connected(&session).await;

    // A second server finds a live socket and leaves it alone.
    let second = Agents::new(
        host.agents.shared.config.clone(),
        host.agents.shared.store.clone(),
        host.clock.clone(),
    );
    let waiting = second.serve(host.events.clone());
    assert!(
        tokio::time::timeout(Duration::from_millis(200), waiting)
            .await
            .is_err()
    );
    agent.beat(2).await;

    // The lease is lost: the future is dropped, and nothing is left.
    host.serving.abort();
    assert!((&mut host.serving).await.unwrap_err().is_cancelled());
    assert!(!host.socket().exists());
    until(async || !host.agents.is_connected(session.id, 1)).await;
    assert!(
        read_control::<ServerFrame, _>(&mut agent.control)
            .await
            .is_err()
    );
    assert!(!host.log().contains(&"disconnected 1".to_owned()));

    // The file of a dead process is replaced, and agents come back.
    let dead = std::os::unix::net::UnixListener::bind(host.socket()).unwrap();
    // Another test may start a program at this moment. Until its `exec` that
    // child has a copy of the listener, and a listener that is only dropped
    // goes on accepting. One that is shut down is dead in every copy.
    rustix::net::shutdown(&dead, rustix::net::Shutdown::Both).unwrap();
    drop(dead);
    assert!(host.socket().exists());
    host.serve().await;
    let mut agent = host.redial(&credential.secret).await;
    agent.hello(&session, true).await;
    agent.welcome().await;

    // An orderly end tells the agent and the lifecycle.
    host.agents.shut_down();
    assert_eq!(agent.closed().await, "normal");
    (&mut host.serving).await.unwrap().unwrap();
    assert_eq!(host.log().last().unwrap(), "disconnected 1");
    assert!(!host.socket().exists());
    host.serving = tokio::spawn(async { Ok(()) });

    // Something else at the path is an error, and stays.
    std::fs::write(host.socket(), "x").unwrap();
    assert!(second.serve(host.events.clone()).await.is_err());
    assert!(host.socket().exists());
    host.end().await;
}

/// AT-DEPL-05-4: where the lease is lost, the end of the WebSocket says 1001,
/// also while streams are open.
#[tokio::test]
async fn at_depl_05_4_an_agent_is_told_that_the_server_goes_away() {
    let mut host = Host::new().await;
    let session = host.session().await;
    // Between the two, because the channel shows no code of its end.
    let between = host.dir.join("between.sock");
    let listener = tokio::net::UnixListener::bind(&between).unwrap();
    let to = host.socket();
    let seen = tokio::spawn(async move {
        let (mut agent, _) = listener.accept().await.unwrap();
        let mut server = UnixStream::connect(to).await.unwrap();
        let (mut from_agent, mut to_agent) = agent.split();
        let (mut from_server, mut to_server) = server.split();
        let mut seen = Vec::new();
        let down = async {
            let mut part = [0; 4096];
            while let Ok(length @ 1..) = from_server.read(&mut part).await {
                seen.extend_from_slice(&part[..length]);
                if to_agent.write_all(&part[..length]).await.is_err() {
                    break;
                }
            }
        };
        tokio::select! {
            () = down => {}
            () = async {
                let _ = tokio::io::copy(&mut from_agent, &mut to_server).await;
                std::future::pending().await
            } => {}
        }
        seen
    });
    let token = host.token(&session).await;
    let mut agent = dial(&between, &token).await.unwrap();
    agent.hello(&session, false).await;
    agent.welcome().await;
    assert!(matches!(agent.next().await, ServerFrame::Plan(_)));
    agent.beat(1).await;
    let open = StreamOpen {
        target: StreamTarget::Tcp {
            host: "127.0.0.1".into(),
            port: 1,
        },
        request_id: RequestId::new(),
    };
    let accept = async {
        let mut stream = agent.inbound.recv().await.unwrap();
        read_body(&mut stream).await.unwrap();
        let ok = StreamResult::OPEN.encode(VERSION).unwrap();
        write_all(&mut stream, &ok).await.unwrap();
        stream
    };
    let (held, _stream) = tokio::join!(host.agents.open(session.id, open), accept);
    let _held = held.unwrap();

    host.serving.abort();
    assert!((&mut host.serving).await.unwrap_err().is_cancelled());
    let seen = tokio::time::timeout(Duration::from_secs(5), seen).await;
    let seen = seen.expect("the connection ends").unwrap();
    let end = seen
        .windows(2)
        .rposition(|two| two == 1001_u16.to_be_bytes());
    let end = end.expect("a code");
    // The head of a close frame without a mask, and the code is its payload.
    assert_eq!(seen[end - 2], 0x88, "{:?}", &seen[end - 2..]);
    assert_eq!(usize::from(seen[end - 1]), seen.len() - end);
    host.serving = tokio::spawn(async { Ok(()) });
    host.end().await;
}

/// AT-SESS-11-1 and the reconnect of AT-SESS-11-6 with the real agent, which
/// starts a real product. `OPENSEAT_STUDIO_TEST_AGENT` names the program of
/// the agent, `python3` has to be installed, and the test needs a control group
/// of its own: elsewhere the agent cannot tell whose port it is.
#[tokio::test]
#[ignore = "needs the program of the agent"]
async fn the_real_agent_works_against_this_endpoint() {
    use std::os::unix::fs::{PermissionsExt, chown};
    let program = std::env::var_os("OPENSEAT_STUDIO_TEST_AGENT").unwrap();
    // The agent does not run as root.
    let person = if uid() == 0 { 65534 } else { uid() };
    let mut host = Host::new().await;
    let port = {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        free.local_addr().unwrap().port()
    };
    let command = format!("python3 -m http.server {port} --bind 127.0.0.1");
    // And with a hook at each end of the product (AT-EXTN-05-2, 05-3).
    let hook = Hook {
        command: vec!["echo".into(), "from a hook".into()],
        env: [].into(),
        cwd: Cwd::Home,
        timeout: units::Duration::secs(5),
        on_failure: OnFailure::Fail,
    };
    let run = |point| HookRun::of(&hook, point, 0, hook.timeout);
    let ran = async |host: &Host, point: HookPoint| {
        let wanted = |l: &String| {
            l.contains("outcome: Succeeded")
                && l.contains("from a hook")
                && l.contains(&format!("point: \"{point}\""))
        };
        until(async || host.log().iter().any(wanted)).await;
    };
    *lock(&host.events.plan) = Plan {
        command: command.split(' ').map(str::to_owned).collect(),
        listen: Listen::Port(port),
        readiness: Readiness {
            target: Listen::Port(port),
            path: "/".into(),
            ..plan().readiness
        },
        start_hooks: vec![hook.identity(HookPoint::Start, 0)],
        ..plan()
    };
    let session = host.session_of(person).await;
    let runtime = host.dir.join("run");
    std::fs::create_dir(&runtime).unwrap();
    let file = runtime.join("bootstrap.json");
    let material = serde_json::json!({
        "launch_token": host.token(&session).await.expose(),
        "session_id": session.id,
        "generation": 1,
        "handle": session.handle,
        "trust_anchor": "",
        "unix_socket": host.socket(),
    });
    std::fs::write(&file, material.to_string()).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    for path in [&runtime, &file] {
        chown(path, Some(person), Some(person)).unwrap();
    }
    let mut command = tokio::process::Command::new(program);
    command
        .env(openseat_studio_types::names::BOOTSTRAP_ENV, &file)
        .env(openseat_studio_types::names::RUNTIME_DIR_ENV, &runtime)
        .env("HOME", &runtime)
        .kill_on_drop(true);
    if uid() == 0 {
        command.uid(person).gid(person);
    }
    let mut agent = command.spawn().unwrap();

    until(async || host.agents.is_connected(session.id, 1)).await;
    let start = host.agents.hook(session.id, 1, run(HookPoint::Start));
    start.unwrap();
    ran(&host, HookPoint::Start).await;
    until(async || host.state(&session).await.0 == SessionState::Running).await;
    assert!(
        host.fetch(&session, port)
            .await
            .starts_with("HTTP/1.0 200 ")
    );

    // The server starts again: the agent comes back by itself.
    host.serving.abort();
    let _ = (&mut host.serving).await;
    until(async || !host.agents.is_connected(session.id, 1)).await;
    host.serve().await;
    until(async || host.agents.is_connected(session.id, 1)).await;
    assert!(
        host.fetch(&session, port)
            .await
            .starts_with("HTTP/1.0 200 ")
    );

    let order = StopOrder {
        signal: "SIGTERM".into(),
        grace: units::Duration::secs(5),
        stop_hooks: 1,
    };
    host.agents.stop(session.id, order).await.unwrap();
    let stop = host.agents.hook(session.id, 1, run(HookPoint::Stop));
    stop.unwrap();
    ran(&host, HookPoint::Stop).await;
    let ended = tokio::time::timeout(Duration::from_secs(10), agent.wait()).await;
    assert!(ended.unwrap().unwrap().success());
    until(async || host.log().last().unwrap() == "disconnected 1").await;
    assert_eq!(host.refusals(&session).await, [""; 0]);
    host.end().await;
}

/// AGNT-01: the socket is open to every local uid. Whoever holds connections
/// that say nothing keeps no agent of a session out.
#[tokio::test]
async fn an_agent_comes_in_while_others_flood_the_socket() {
    let host = Host::new().await;
    let mut flood = Vec::new();
    for _ in 0..200 {
        flood.push(UnixStream::connect(host.socket()).await.unwrap());
    }
    // The end of the stream is what a connection without a place sees.
    let is_held = |stream: &UnixStream| {
        let read = stream.try_read(&mut [0; 1]);
        read.is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
    };
    until(async || flood.iter().filter(|s| is_held(s)).count() <= 64).await;
    let session = host.session().await;
    // An agent waits as long before it dials a second time.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (mut agent, _) = host.connected(&session).await;
    agent.beat(2).await;
    assert!(flood.iter().any(is_held), "the flood went on");
    host.end().await;
}

/// AGNT-02: one person has tens of thousands of uids, and all of them
/// together write few events.
#[tokio::test]
async fn the_refusals_of_many_uids_are_few_events() {
    let host = Host::new().await;
    let session = host.session().await;
    let row = host.row(&host.token(&session).await).await;
    let handshakes = handshakes::Handshakes::new(200, 200);
    handshakes.learn(&host.agents.shared).await;
    let refuse = async |uid| {
        let place = handshakes.begin(uid).unwrap();
        let peer = admission::Peer {
            carrier: admission::Carrier::Socket {
                uid,
                account: place.source,
            },
            request_id: RequestId::new(),
        };
        let code = ErrorCode::AgentWrongSession;
        admission::refuse(&host.agents.shared, &row, code, peer).await;
    };
    for uid in 4_000_000_000..4_000_000_100 {
        refuse(uid).await;
    }
    assert_eq!(host.refusals(&session).await.len(), 10);
    // They hide nothing that the account of a session does.
    refuse(uid()).await;
    assert_eq!(host.refusals(&session).await.len(), 11);
    host.end().await;
}

/// A flood of secrets over the network asks the store about a few at once, and
/// what cannot be a secret, or comes over the socket, does not wait for them.
#[tokio::test]
async fn few_secrets_of_the_network_are_looked_up_at_once() {
    let host = Host::new().await;
    let shared = host.agents.shared.clone();
    let admit = async |carrier, secret: &str| {
        let peer = admission::Peer {
            carrier,
            request_id: RequestId::new(),
        };
        let secret = Secret::new(secret);
        let admitted = admission::admit(&shared, Some(&secret), peer);
        let soon = tokio::time::timeout(Duration::from_millis(500), admitted).await;
        soon.ok().map(|admitted| admitted.err().unwrap().code)
    };
    let network = admission::Carrier::Network("192.0.2.1".parse().unwrap());
    let socket = admission::Carrier::Socket {
        uid: uid(),
        account: None,
    };
    let unknown = AgentSecretKind::Launch.random().unwrap();
    let refused = Some(ErrorCode::AgentLaunchTokenInvalid);
    assert_eq!(admit(network, unknown.expose()).await, refused);

    let mut busy = Vec::new();
    for n in 1..=turns::AT_ONCE {
        let address = format!("198.51.100.{n}").parse().unwrap();
        busy.push(shared.turns.take(address).await.unwrap());
    }
    assert_eq!(admit(network, unknown.expose()).await, None);
    assert_eq!(admit(network, "no secret").await, refused);
    assert_eq!(admit(socket, unknown.expose()).await, refused);
    drop(busy);
    assert_eq!(admit(network, unknown.expose()).await, refused);
    host.end().await;
}

/// The agents of a crowd are made known to the lifecycle some at a time, and
/// an agent that reads nothing keeps nobody waiting.
#[tokio::test]
async fn the_agents_of_a_crowd_wait_for_their_welcome() {
    let host = Host::new().await;
    let all = u32::try_from(WELCOMES_AT_ONCE).unwrap();
    let welcomes = &host.agents.shared.welcomes;
    let busy = welcomes.acquire_many(all).await.unwrap();
    let session = host.session().await;
    let mut agent = host.dial(&host.token(&session).await).await.unwrap();
    agent.hello(&session, false).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(host.log(), Log::new());
    drop(busy);
    until(async || welcomes.available_permits() == WELCOMES_AT_ONCE && !host.log().is_empty())
        .await;
    agent.welcome().await;
    drop(agent);
    host.end().await;
}

/// AT-SSHX-01-18: the events of refusals have a cap for each source, and
/// whoever has one address of IPv6 has a whole network of them.
#[tokio::test]
async fn the_refusals_of_one_network_are_few_events() {
    let host = Host::new().await;
    let refuse = async |address: String| {
        let event = NewAuditEvent::new(AuditKind::SshRefused, Actor::ANONYMOUS, Outcome::Denied)
            .because(ErrorCode::SshAuthenticationFailed)
            .from_request(RequestId::new(), Some(address));
        host.agents.ssh_refused(event).await;
    };
    for n in 1..=30 {
        refuse(format!("2001:db8::{n:x}")).await;
    }
    refuse("2001:db8:0:1::1".into()).await;
    let options = options_for_check(&host.dir.join("studio.db")).unwrap();
    let pool = sqlx::SqlitePool::connect_with(options).await.unwrap();
    let sources: Vec<String> =
        sqlx::query_scalar("SELECT source_addr FROM audit_events WHERE kind = 'ssh.refused'")
            .fetch_all(&pool)
            .await
            .unwrap();
    pool.close().await;
    let mut wanted: Vec<_> = (1..=10).map(|n| format!("2001:db8::{n:x}")).collect();
    wanted.push("2001:db8:0:1::1".into());
    assert_eq!(sources, wanted);
    host.end().await;
}
