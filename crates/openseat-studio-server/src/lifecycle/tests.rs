//! The lifecycle over a store in a directory, a host in memory and a clock
//! that the test moves. The steps of the worker and the passes are called
//! one by one, so a test decides what happens between them.

mod agent;
mod crash;
mod database;
mod extend;
mod homes;
mod hooks;
mod idle;
mod late;
mod pods;
mod ports;
mod reconcile;
mod requests;
mod review;
mod run;
mod worker;

use super::people::People;
use super::worker::{Next, Progress};
use super::*;
use openseat_studio_auth::identity::Lookup;
use openseat_studio_auth::{Admitted, Origin};
use openseat_studio_launch::external::Restart;
use openseat_studio_launch::fake::{FakeHost, FakeLauncher, ListingMode};
use openseat_studio_launch::{Launcher, LogQuery as LauncherLogs, *};
use openseat_studio_store::SqliteStore;
use openseat_studio_store::model::{
    AuditFilter, LoginIdentity, NewSignIn, SessionObject, SignInSession, SignedInWith, User,
};
use openseat_studio_store::repo::{
    AgentCredentials as _, Audit as _, Installation as _, Sessions as _, SignIns as _, Users as _,
};
use openseat_studio_types::agent::{
    AgentFrame, AgentLogSource, AgentLogStream, ExitReport, LogReport, ReadyReport,
};
use openseat_studio_types::api::StartSession;
use openseat_studio_types::audit::AuditEvent;
use openseat_studio_types::authz::{Caller, Credential};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::id::{InstanceId, LoginIdentityId, RequestId, SignInSessionId, UserId};
use openseat_studio_types::identity::{PosixIdentity, Resolution, SignInMethod};
use openseat_studio_types::secret::Secret;
use openseat_studio_types::session::{Environment, ObjectRowStatus, Transition};
use openseat_studio_types::time::FakeClock;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;
use tokio::sync::mpsc::UnboundedSender;

use crate::agents::{Events, Greeting};
use crate::catalogue::operator::Folder;

const CONFIG: &str = r#"
[server]
host = "studio.example.org"
[content]
domain = "sessions.example.net"
[session_types]
enabled = ["code-server", "terminal"]
[[backends]]
name = "local"
kind = "systemd"
default = true
[[profiles]]
name = "small"
cpu = "0.5"
memory = "2GiB"
[[presets]]
name = "team"
base = "team-host"
session_types = ["terminal"]
resource_profiles = ["small"]
"#;

/// An agent that has just started.
const NEW: Greeting = Greeting {
    has_plan: false,
    runs_hooks: true,
};

fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}

/// A backend between the lifecycle and the host. It can stop the program at
/// a chosen point and give answers that say nothing.
struct Gate {
    inner: FakeLauncher,
    script: Arc<Script>,
}

#[derive(Default)]
struct Script {
    /// The point at which the call never returns. Each call has two: before
    /// it reaches the host and after.
    stop_at: AtomicUsize,
    points: AtomicUsize,
    /// Told when that point is reached.
    reached: Notify,
    /// Lets the call at that point go on after all.
    go_on: Notify,
    /// Every status is unknown.
    unknown: AtomicBool,
    /// The next preparation of a home panics.
    panics: AtomicBool,
    /// The next listing panics.
    panics_in_a_pass: AtomicBool,
    /// Objects that are deleted stay there.
    keeps: AtomicBool,
    /// This backend never says how an object is.
    hangs: Mutex<Option<String>>,
    /// This object can be neither stopped nor deleted.
    stuck: Mutex<Option<ObjectName>>,
    /// The backend refuses this operation with this answer.
    refuses: Mutex<Option<(&'static str, Error)>>,
    /// What the backend itself says at the end of each log.
    last_word: Mutex<Option<String>>,
    /// Tells of the restart of a program of the operator.
    restarts: Mutex<Option<UnboundedSender<Restart>>>,
}

impl Script {
    fn holds(&self, object: &ObjectRef) -> Result<()> {
        if lock(&self.stuck).as_ref() == Some(&object.name) {
            return Err(Error::of(ErrorCode::LauncherStopFailed));
        }
        Ok(())
    }

    fn admits(&self, operation: &str) -> Result<()> {
        match &*lock(&self.refuses) {
            Some((refused, error)) if *refused == operation => Err(error.clone()),
            _ => Ok(()),
        }
    }

    /// Lets the program run without a stop, and forgets the points so far.
    fn free(&self) {
        self.stop_after(usize::MAX);
    }

    fn stop_after(&self, points: usize) {
        self.points.store(0, Ordering::SeqCst);
        self.stop_at.store(points, Ordering::SeqCst);
    }

    async fn point(&self) {
        if self.points.fetch_add(1, Ordering::SeqCst) == self.stop_at.load(Ordering::SeqCst) {
            self.reached.notify_one();
            self.go_on.notified().await;
        }
    }

    async fn around<T>(&self, call: impl Future<Output = T>) -> T {
        self.point().await;
        let answer = call.await;
        self.point().await;
        answer
    }
}

/// A log with the last word of the backend behind it.
struct Closing {
    printed: Box<dyn Source<LogChunk>>,
    word: Option<String>,
    at: Timestamp,
}

impl Source<LogChunk> for Closing {
    fn next(&mut self) -> BoxFuture<'_, Option<Result<LogChunk>>> {
        Box::pin(async move {
            if let Some(chunk) = self.printed.next().await {
                return Some(chunk);
            }
            self.word.take().map(|word| {
                Ok(LogChunk {
                    at: self.at,
                    stream: LogStream::System,
                    bytes: word.into_bytes(),
                })
            })
        })
    }
}

impl Launcher for Gate {
    fn kind(&self) -> BackendKind {
        Launcher::kind(&self.inner)
    }
    async fn capabilities(&self) -> Result<Capabilities> {
        Launcher::capabilities(&self.inner).await
    }
    async fn check(&self, deadline: Instant) -> Result<CheckReport> {
        Launcher::check(&self.inner, deadline).await
    }
    async fn validate(&self, request: LaunchRequest) -> Result<Validation> {
        self.script.admits("validate")?;
        Launcher::validate(&self.inner, request).await
    }
    async fn prepare_home(
        &self,
        owner: UserId,
        identity: PosixIdentity,
        home: HomeSpec,
        deadline: Instant,
    ) -> Result<HomeReady> {
        assert!(
            !self.script.panics.swap(false, Ordering::SeqCst),
            "a defect"
        );
        self.script.admits("prepare_home")?;
        let call = Launcher::prepare_home(&self.inner, owner, identity, home, deadline);
        self.script.around(call).await
    }
    async fn agent_bootstrap(
        &self,
        object: ObjectName,
        material: BootstrapMaterial,
        deadline: Instant,
    ) -> Result<Delivered> {
        let call = Launcher::agent_bootstrap(&self.inner, object, material, deadline);
        self.script.around(call).await
    }
    async fn start(
        &self,
        request: LaunchRequest,
        material: BootstrapMaterial,
        deadline: Instant,
    ) -> Result<ObjectRef> {
        self.script.admits("start")?;
        let call = Launcher::start(&self.inner, request, material, deadline);
        self.script.around(call).await
    }
    async fn stop(&self, object: ObjectRef, grace: Duration, deadline: Instant) -> Result<()> {
        self.script.holds(&object)?;
        self.script.admits("stop")?;
        let call = Launcher::stop(&self.inner, object, grace, deadline);
        self.script.around(call).await
    }
    async fn delete(&self, object: ObjectRef, deadline: Instant) -> Result<()> {
        self.script.holds(&object)?;
        if self.script.keeps.load(Ordering::SeqCst) {
            return Ok(());
        }
        let call = Launcher::delete(&self.inner, object, deadline);
        self.script.around(call).await
    }
    async fn list(&self, scope: ListScope) -> Result<Listing> {
        let panics = &self.script.panics_in_a_pass;
        assert!(!panics.swap(false, Ordering::SeqCst), "a defect");
        self.script.around(Launcher::list(&self.inner, scope)).await
    }
    async fn status(&self, object: ObjectRef) -> Result<ObjectStatus> {
        let hangs = lock(&self.script.hangs).as_ref() == Some(&object.backend);
        if hangs {
            std::future::pending::<()>().await;
        }
        let status = self
            .script
            .around(Launcher::status(&self.inner, object))
            .await;
        if self.script.unknown.load(Ordering::SeqCst) {
            return Ok(ObjectStatus::Unknown {
                why: "The test says nothing.".to_owned(),
            });
        }
        status
    }
    async fn logs(
        &self,
        object: ObjectRef,
        query: LauncherLogs,
    ) -> Result<Box<dyn Source<LogChunk>>> {
        let word = lock(&self.script.last_word).clone();
        let printed = Launcher::logs(&self.inner, object, query).await?;
        Ok(match word {
            None => printed,
            Some(word) => Box::new(Closing {
                printed,
                word: Some(word),
                // Behind every other line.
                at: Timestamp::from_millis(1_790_000_000_000),
            }),
        })
    }
    async fn events(&self, cursor: Option<String>) -> Result<Box<dyn Source<LauncherEvent>>> {
        // The stream of the fake host ends where a real one waits. Without a
        // cursor it would pass over what came between two of them.
        let cursor = cursor.or_else(|| Some("0".to_owned()));
        Launcher::events(&self.inner, cursor).await
    }
    async fn remove_home(
        &self,
        identity: PosixIdentity,
        authority: HomeRemovalAuthority,
        deadline: Instant,
    ) -> Result<()> {
        Launcher::remove_home(&self.inner, identity, authority, deadline).await
    }
}

/// The accounts of the test, and the users of the store.
struct Known {
    store: Arc<SqliteStore>,
    accounts: Arc<Mutex<HashMap<UserId, PosixIdentity>>>,
}

impl People for Known {
    fn user(&self, id: UserId) -> BoxFuture<'_, Result<Option<User>>> {
        self.store.user(id)
    }
    fn account(
        &self,
        user: UserId,
        _backend: String,
        _request: RequestId,
    ) -> BoxFuture<'_, Result<PosixIdentity>> {
        let found = lock(&self.accounts).get(&user).cloned();
        Box::pin(async move { found.ok_or_else(|| Error::of(ErrorCode::IdentityNoAccount)) })
    }
}

/// The tests ask [`Known`] and not the host.
struct Nobody;

impl Lookup for Nobody {
    fn lookup(&self, _name: String) -> BoxFuture<'_, Result<Resolution>> {
        Box::pin(async { Err(Error::of(ErrorCode::IdentityDirectoryUnavailable)) })
    }
}

impl Lifecycle {
    /// The check of the agents on every backend, one after the other.
    async fn check_contacts(&self) -> Result<()> {
        for (name, _) in self.parts.backends.iter() {
            self.check_agents(name).await?;
        }
        Ok(())
    }
}

struct World {
    dir: PathBuf,
    config: Arc<Config>,
    clock: Arc<FakeClock>,
    host: FakeHost,
    script: Arc<Script>,
    accounts: Arc<Mutex<HashMap<UserId, PosixIdentity>>>,
    store: Arc<SqliteStore>,
    life: Arc<Lifecycle>,
    ana: Admitted,
    adm: Admitted,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn open(dir: &std::path::Path, now: Timestamp) -> Arc<SqliteStore> {
    let path = dir.join("studio.db");
    Arc::new(SqliteStore::open(&path, seconds(5), now).await.unwrap())
}

impl World {
    async fn new() -> Self {
        Self::with("").await
    }

    /// A Studio with more configuration, whose lease is taken and whose first
    /// passes are done.
    async fn with(more: &str) -> Self {
        Self::tuned(more, |_| {}).await
    }

    /// The same with values that no configuration file may have.
    async fn tuned(more: &str, tune: impl FnOnce(&mut Config)) -> Self {
        let dir = std::env::temp_dir().join(format!("studio-life-{}", RequestId::new()));
        std::fs::create_dir(&dir).unwrap();
        let mut config = Config::parse(&format!("{CONFIG}{more}")).unwrap();
        config.agent.unix_socket = dir.join("agent.sock");
        tune(&mut config);
        let config = Arc::new(config);
        let clock = Arc::new(FakeClock::at(Timestamp::from_millis(1_760_000_000_000)));
        let host = FakeHost::new(clock.clone());
        let script = Arc::new(Script::default());
        script.free();
        let accounts = Arc::default();
        let store = open(&dir, clock.now()).await;
        let life = lifecycle(&config, &clock, &host, &script, &accounts, &store).await;
        let (ana, adm) = (admitted("ana", false), admitted("adm", true));
        let world = Self {
            dir,
            config,
            clock,
            host,
            script,
            accounts,
            store,
            life,
            ana,
            adm,
        };
        world.add(&world.ana.clone(), 1001).await;
        world.add(&world.adm.clone(), 1002).await;
        world.begin().await;
        world.pass().await;
        world
    }

    /// Adds a user with an account.
    async fn add(&self, who: &Admitted, uid: u32) {
        let caller = &who.caller;
        let user = User {
            id: caller.user,
            name: caller.name.clone(),
            display_name: None,
            disabled_at: None,
            external_groups: Vec::new(),
            groups_at: None,
            allocated_uid: None,
            created_at: self.clock.now(),
            row_version: 1,
            administrator: caller.administrator,
        };
        let identity = LoginIdentity {
            id: LoginIdentityId::new(),
            user_id: caller.user,
            method: SignInMethod::Local,
            account_key: caller.name.clone(),
            posix_name_proposals: Vec::new(),
            password_hash: Some("a hash".into()),
            one_time_expires_at: None,
        };
        let with = SignedInWith::Password(identity.id, "a hash".into());
        let now = self.clock.now();
        self.store
            .create_user(user, identity, None, vec![], now)
            .await
            .unwrap();
        let session = SignInSession {
            id: who.sign_in.unwrap(),
            user_id: caller.user,
            method: SignInMethod::Local,
            created_at: now,
            auth_time: now,
            last_active_at: now,
            expires_at: now.plus(seconds(365 * 24 * 3600)),
            ended_at: None,
            end_reason: None,
            groups: Vec::new(),
            roles: Default::default(),
        };
        let sign_in = NewSignIn {
            session,
            id_hash: Secret::random().unwrap().hash(),
            previous: None,
            group_administrator: false,
            most: 20,
            with,
        };
        self.store
            .create_sign_in(sign_in, vec![], now)
            .await
            .unwrap();
        lock(&self.accounts).insert(caller.user, account(&caller.name, uid));
    }

    async fn begin(&self) {
        let ttl = self.config.lifecycle.lease_ttl.std();
        let lease = self.store.take_lease(InstanceId::new(), ttl, self.now());
        assert!(lease.await.unwrap().is_some());
        self.life.begin_run().await.unwrap();
    }

    /// The program ends and starts again after this time. Nothing that it
    /// had in memory is left.
    async fn restart(&mut self, away: Duration) {
        self.clock.advance(away);
        self.store.close().await;
        self.store = open(&self.dir, self.now()).await;
        // A lease that was not released has to expire.
        self.clock.advance(self.config.lifecycle.lease_ttl.std());
        self.life = lifecycle(
            &self.config,
            &self.clock,
            &self.host,
            &self.script,
            &self.accounts,
            &self.store,
        )
        .await;
        self.begin().await;
    }

    fn now(&self) -> Timestamp {
        self.clock.now()
    }

    async fn pass(&self) -> bool {
        let complete = self.life.pass("local").await.unwrap();
        self.life
            .passed
            .send_if_modified(|p| p.insert("local".to_owned()));
        complete
    }

    /// Passes during a time, one each half minute as the default has it.
    async fn passes(&self, during: Duration) {
        let end = self.now().plus(during);
        while self.now() < end {
            self.clock.advance(end.since(self.now()).min(seconds(30)));
            self.pass().await;
        }
    }

    async fn start(&self) -> Session {
        self.life
            .start(&self.ana, request(), None, origin())
            .await
            .unwrap()
    }

    /// A session that runs, with its agent connected.
    async fn running(&self) -> Session {
        let session = self.start().await;
        self.drive(session.id).await;
        let session = self.ready(session.id).await;
        assert_eq!(session.state, SessionState::Running);
        session
    }

    async fn session(&self, id: SessionId) -> Session {
        self.store.session(id).await.unwrap().unwrap()
    }

    /// Steps until the worker has nothing to do before a time passes.
    async fn drive(&self, id: SessionId) -> Session {
        let mut progress = Progress::default();
        self.drive_with(id, &mut progress).await;
        self.session(id).await
    }

    async fn drive_with(&self, id: SessionId, progress: &mut Progress) -> Next {
        for _ in 0..50 {
            let next = self.life.step(id, progress).await.unwrap();
            if next != Next::Again {
                return next;
            }
        }
        panic!("the worker does not come to rest");
    }

    /// Steps during a time, as the worker does: when a step asks for it.
    async fn work(&self, id: SessionId, during: Duration) -> Session {
        let end = self.now().plus(during);
        let mut progress = Progress::default();
        loop {
            match self.drive_with(id, &mut progress).await {
                Next::At(at) if at <= end => {
                    let wait = at.since(self.now()).max(Duration::from_millis(1));
                    self.clock.advance(wait);
                }
                _ => break,
            }
        }
        self.clock.advance(end.since(self.now()));
        self.drive_with(id, &mut progress).await;
        self.session(id).await
    }

    async fn connect(&self, session: &Session) {
        self.life
            .connected(session.id, session.generation, NEW)
            .await
            .unwrap();
    }

    async fn say(&self, session: &Session, frame: AgentFrame) {
        self.life
            .reported(session.id, session.generation, frame)
            .await
            .unwrap();
    }

    /// The agent connects and the product is ready.
    async fn ready(&self, id: SessionId) -> Session {
        let session = self.session(id).await;
        self.connect(&session).await;
        let report = ReadyReport {
            seq: 1,
            since: self.now(),
            detail: String::new(),
        };
        self.say(&session, AgentFrame::Ready(report)).await;
        self.session(id).await
    }

    async fn events(&self, kind: AuditKind) -> Vec<AuditEvent> {
        let filter = AuditFilter {
            kinds: vec![kind],
            ascending: true,
            ..AuditFilter::default()
        };
        let page = Page {
            after: None,
            limit: 500,
        };
        self.store.audit_events(filter, page).await.unwrap()
    }

    async fn row(&self, session: &Session, generation: u32) -> SessionObject {
        let row = self.store.object(session.id, generation).await.unwrap();
        row.unwrap()
    }

    async fn sessions(&self) -> Vec<Session> {
        self.life
            .sessions_in(SessionState::ALL, None)
            .await
            .unwrap()
    }

    fn count(&self, operation: &str) -> usize {
        let operations = self.host.operations();
        operations.iter().filter(|o| **o == operation).count()
    }

    /// What the host has of this installation.
    async fn objects(&self) -> Vec<ListedObject> {
        let installation = self.store.installation_id().await.unwrap();
        // Past the gate, so that no point of it is used up.
        let host = FakeHost::launcher(&self.host, "local", installation);
        Launcher::list(&host, ListScope::Studio)
            .await
            .unwrap()
            .objects
    }

    /// Puts an object there that names a session of this installation.
    async fn plant(&self, name: &ObjectName, session_id: SessionId) -> String {
        let labels = Labels {
            installation_id: self.store.installation_id().await.unwrap(),
            session_id,
            generation: name.generation(),
        };
        self.host.plant(name, labels, None)
    }
}

async fn lifecycle(
    config: &Arc<Config>,
    clock: &Arc<FakeClock>,
    host: &FakeHost,
    script: &Arc<Script>,
    accounts: &Arc<Mutex<HashMap<UserId, PosixIdentity>>>,
    store: &Arc<SqliteStore>,
) -> Arc<Lifecycle> {
    let installation = store.installation_id().await.unwrap();
    let mut backends = Backends::default();
    *lock(&script.restarts) = Some(backends.hear_restarts());
    for backend in &config.backends {
        let gate = Gate {
            inner: host.launcher(&backend.name, installation),
            script: script.clone(),
        };
        backends.insert(&backend.name, Arc::new(gate));
    }
    // A test may put a definition of its own here.
    let types = config.agent.unix_socket.with_file_name("types");
    let products = crate::catalogue::products::Products::of_this_host();
    // And the operator's here, with what their scripts return.
    let own = config.agent.unix_socket.with_file_name("own");
    let catalogue = Catalogue::with_operator(
        config.clone(),
        types,
        products,
        Folder::of_a_test(&own),
        Arc::new(extend::Answer(own.join("answer.json"))),
    )
    // What the mirrors of this site have, where a test says so.
    .with_artefacts(config.agent.unix_socket.with_file_name("artefacts.toml"));
    catalogue.assume_installed();
    let parts = Parts {
        config: config.clone(),
        store: store.clone(),
        clock: clock.clone(),
        accounts: Accounts::new(
            config.clone(),
            store.clone(),
            clock.clone(),
            Arc::new(Nobody),
        ),
        backends,
        catalogue: Arc::new(catalogue),
        agents: Arc::new(Agents::new(config.clone(), store.clone(), clock.clone())),
    };
    let people = Known {
        store: store.clone(),
        accounts: accounts.clone(),
    };
    Arc::new(Lifecycle::over(parts, Arc::new(people)))
}

fn account(name: &str, uid: u32) -> PosixIdentity {
    PosixIdentity {
        uid,
        gid: uid,
        groups: vec![uid],
        name: name.to_owned(),
        home: PathBuf::from(format!("/home/{name}")),
        shell: PathBuf::from("/bin/bash"),
    }
}

fn admitted(name: &str, administrator: bool) -> Admitted {
    Admitted {
        caller: Caller {
            user: UserId::new(),
            name: name.to_owned(),
            groups: Vec::new(),
            administrator,
            credential: Credential::Browser {
                auth_time: Timestamp::from_millis(0),
            },
        },
        sign_in: Some(SignInSessionId::new()),
        token: None,
    }
}

fn origin() -> Origin {
    Origin {
        address: std::net::Ipv4Addr::LOCALHOST.into(),
        request_id: RequestId::new(),
    }
}

fn request() -> StartSession {
    StartSession {
        session_type: Some("terminal".to_owned()),
        environment: Environment::Preset {
            name: "team".to_owned(),
        },
        resource_profile: None,
        backend: None,
        home: None,
    }
}

fn exit(code: i32) -> AgentFrame {
    AgentFrame::Exit(ExitReport {
        seq: 2,
        code: Some(code),
        signal: None,
        reason: None,
    })
}

fn agent_line(text: &str) -> AgentFrame {
    AgentFrame::Log(LogReport {
        seq: 3,
        source: AgentLogSource::Agent,
        stream: AgentLogStream::Log,
        lines: vec![text.to_owned()],
    })
}
