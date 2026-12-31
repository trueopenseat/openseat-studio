//! What a caller of the socket cannot do, and what each operation does to
//! the host. The accounts and the units are doubles; the socket, the
//! credentials of the caller and the files are real.
//!
//! The hostile requests follow those of the Hub, in
//! `crates/openseat-helper/tests/hostile.rs` at
//! 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

use openseat_studio_helper::accounts::{Accounts, HostAccount, State};
use openseat_studio_helper::units::containers::{Containers, Root};
use openseat_studio_helper::units::{UnitSpec, Units};
use openseat_studio_helper::{Helper, server};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::{Handle, ObjectName};
use openseat_studio_types::helper::{
    Attempts, Ended, HostFacts, ImagePull, ImageState, Lines, Policy, Probe, Request,
};
use openseat_studio_types::id::{InstallationId, RequestId, SessionId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::image::ImageRef;
use openseat_studio_types::launcher::{BoxFuture, Listing, LogQuery, ObjectRef, ObjectStatus};
use openseat_studio_types::secret::AgentSecretKind;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// One change of something that was good.
type Change<T> = fn(&mut T);

/// A uid that no account of the machine has.
const ANA: u32 = 41_001;
const BEN: u32 = 41_002;
const IMAGE: &str = "registry.example/team/python:3.14";

#[derive(Default)]
struct People {
    known: Mutex<HashMap<String, HostAccount>>,
    asked: AtomicUsize,
    /// How long an answer takes.
    slow: Mutex<Duration>,
    fails: Mutex<bool>,
}

impl Accounts for People {
    fn lookup(&self, name: &str, _: Instant) -> BoxFuture<'_, Result<Option<HostAccount>>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let found = self.known.lock().unwrap().get(name).cloned();
        let (slow, fails) = (*self.slow.lock().unwrap(), *self.fails.lock().unwrap());
        Box::pin(async move {
            tokio::time::sleep(slow).await;
            if fails {
                return Err(Error::of(ErrorCode::IdentityDirectoryUnavailable));
            }
            Ok(found)
        })
    }
}

#[derive(Default)]
struct Machine {
    units: Mutex<HashMap<ObjectName, (ObjectRef, UnitSpec)>>,
    calls: Mutex<Vec<&'static str>>,
    start_fails: Mutex<bool>,
    unknown: Mutex<bool>,
    /// A delete says that it is done, and the unit goes on.
    lives_on: Mutex<bool>,
    nonces: AtomicU64,
}

impl Machine {
    fn call(&self, name: &'static str) {
        self.calls.lock().unwrap().push(name);
    }
}

fn ready<T: Send + 'static>(answer: Result<T>) -> BoxFuture<'static, Result<T>> {
    Box::pin(async move { answer })
}

impl Units for Machine {
    fn find<'a>(&'a self, spec: &'a UnitSpec) -> BoxFuture<'a, Result<Option<ObjectRef>>> {
        let units = self.units.lock().unwrap();
        ready(match units.get(&spec.object) {
            Some((_, there)) if there.labels != spec.labels => {
                Err(Error::of(ErrorCode::LauncherObjectConflict))
            }
            there => Ok(there.map(|(object, _)| object.clone())),
        })
    }
    fn start(&self, spec: UnitSpec, _: Instant) -> BoxFuture<'_, Result<ObjectRef>> {
        self.call("start");
        assert!(spec.runtime_dir.join("bootstrap.json").is_file());
        if *self.start_fails.lock().unwrap() {
            return ready(Err(Error::of(ErrorCode::LauncherStartFailed)));
        }
        let object = ObjectRef {
            backend: spec.backend.clone(),
            name: spec.object.clone(),
            nonce: format!("{:064x}", self.nonces.fetch_add(1, Ordering::SeqCst)),
        };
        let mut units = self.units.lock().unwrap();
        units.insert(spec.object.clone(), (object.clone(), spec));
        ready(Ok(object))
    }
    fn stop(&self, _: ObjectRef, _: Duration, _: Instant) -> BoxFuture<'_, Result<Ended>> {
        self.call("stop");
        ready(Ok(Ended::default()))
    }
    fn delete(&self, object: ObjectRef, _: Instant) -> BoxFuture<'_, Result<Ended>> {
        self.call("delete");
        let mut units = self.units.lock().unwrap();
        let goes = !*self.lives_on.lock().unwrap();
        if goes && units.get(&object.name).is_some_and(|(o, _)| *o == object) {
            units.remove(&object.name);
        }
        ready(Ok(Ended::default()))
    }
    fn list(&self, _: String, _: InstallationId) -> BoxFuture<'_, Result<Listing>> {
        ready(Err(Error::unfinished("The list of the double")))
    }
    fn status(&self, object: ObjectRef) -> BoxFuture<'_, Result<ObjectStatus>> {
        if *self.unknown.lock().unwrap() {
            return ready(Ok(ObjectStatus::Unknown {
                why: "the bus is gone".into(),
            }));
        }
        let units = self.units.lock().unwrap();
        let is = |o: &ObjectRef| object.nonce.is_empty() || o.nonce == object.nonce;
        let there = units.get(&object.name).is_some_and(|(o, _)| is(o));
        ready(Ok(if there {
            ObjectStatus::Creating
        } else {
            ObjectStatus::Absent
        }))
    }
    fn logs(&self, _: ObjectRef, _: LogQuery, _: Option<String>) -> BoxFuture<'_, Result<Lines>> {
        ready(Err(Error::unfinished("The log of the double")))
    }
    fn attempt(
        &self,
        _: Probe,
        a: PosixIdentity,
        b: PosixIdentity,
        _: Instant,
    ) -> BoxFuture<'_, Result<Attempts>> {
        assert_ne!(a.uid, b.uid);
        self.call("attempt");
        ready(Ok(Attempts { attempts: vec![] }))
    }
    fn facts(&self) -> BoxFuture<'_, Result<HostFacts>> {
        ready(Ok(HostFacts {
            facts: BTreeMap::new(),
        }))
    }
    fn may_linger(&self, _: PosixIdentity, _: Instant) -> BoxFuture<'_, Result<bool>> {
        ready(Ok(false))
    }
}

impl Containers for Machine {
    fn pull(
        &self,
        who: PosixIdentity,
        image: ImageRef,
        _: Option<(u32, u32)>,
        _: Instant,
    ) -> BoxFuture<'_, Result<ImagePull>> {
        assert_eq!((who.uid, image.as_str()), (ANA, IMAGE));
        self.call("pull");
        ready(Ok(ImagePull {
            state: ImageState::Pulling,
            reason: None,
        }))
    }
    fn details(&self, _: Vec<PosixIdentity>, _: Instant) -> BoxFuture<'_, Result<HostFacts>> {
        self.call("details");
        ready(Ok(HostFacts {
            facts: Default::default(),
        }))
    }
}

/// A running helper with its doubles, and a directory of its own.
struct World {
    dir: PathBuf,
    people: Arc<People>,
    machine: Arc<Machine>,
    /// The machine of the containers.
    podman: Arc<Machine>,
    /// The uid that may ask.
    server: u32,
    task: tokio::task::JoinHandle<Result<()>>,
}

impl Drop for World {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// As root this is the root helper at work. It runs so on a machine alone
/// that is said to be thrown away.
fn may_run() -> bool {
    let said = std::env::var("OPENSEAT_STUDIO_CHANGE_THIS_HOST");
    !is_root() || said.as_deref() == Ok("yes")
}

/// Whether a test that needs no root ends here. It runs without rights then.
fn left_out() -> bool {
    if !may_run() {
        eprintln!("left out: root, and no OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes");
    }
    !may_run()
}

impl World {
    async fn new(change: impl FnOnce(&mut Policy)) -> Self {
        assert!(
            may_run(),
            "refused: root, and no OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes"
        );
        static NUMBER: AtomicUsize = AtomicUsize::new(0);
        // Below a directory that root alone can write, where there is one.
        let base = if is_root() {
            PathBuf::from("/run")
        } else {
            std::env::temp_dir()
        };
        let dir = base.join(format!(
            "openseat-studio-test-{}-{}",
            std::process::id(),
            NUMBER.fetch_add(1, Ordering::SeqCst)
        ));
        for name in ["", "s", "homes", "elsewhere"] {
            let dir = dir.join(name);
            std::fs::create_dir(&dir).unwrap();
            mode(&dir, 0o755);
        }
        let mut policy = Policy {
            home_roots: vec![dir.join("homes")],
            deadline: openseat_studio_types::units::Duration::secs(2),
            ..Policy::default()
        };
        change(&mut policy);
        // The helper takes nothing from root, so a test as root asks as
        // somebody else.
        let server = match rustix::process::getuid().as_raw() {
            0 => 41_000,
            uid => uid,
        };
        let (people, machine) = (Arc::new(People::default()), Arc::new(Machine::default()));
        let podman = Arc::new(Machine::default());
        let helper = Helper::new(policy, people.clone(), machine.clone())
            .with_containers(podman.clone())
            .with_runtime_root(dir.join("s"));
        let socket = dir.join("helper.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        mode(&socket, 0o666);
        let task = tokio::spawn(server::serve(listener, Arc::new(helper), server));
        Self {
            dir,
            people,
            machine,
            podman,
            server,
            task,
        }
    }

    /// An account with a home that is as it should be.
    fn person(&self, name: &str, uid: u32) -> HostAccount {
        let home = self.dir.join("homes").join(name);
        if is_root() {
            std::fs::create_dir(&home).unwrap();
            mode(&home, 0o700);
            own(&home, uid);
        }
        let account = HostAccount {
            identity: PosixIdentity {
                uid,
                gid: uid,
                groups: vec![],
                name: name.into(),
                home,
                shell: "/bin/bash".into(),
            },
            state: State::Usable,
            in_allowed_group: false,
        };
        self.know(account.clone());
        account
    }

    fn know(&self, account: HostAccount) {
        let name = account.identity.name.clone();
        self.people.known.lock().unwrap().insert(name, account);
    }

    /// Sends bytes as a uid and gives what comes back.
    async fn send_as(&self, uid: u32, bytes: Vec<u8>) -> Vec<u8> {
        let socket = self.dir.join("helper.sock");
        tokio::task::spawn_blocking(move || {
            // The uid belongs to a thread, and this one ends with it.
            std::thread::spawn(move || {
                if rustix::process::getuid().as_raw() != uid {
                    let uid = rustix::process::Uid::from_raw(uid);
                    rustix::thread::set_thread_res_uid(uid, uid, uid).unwrap();
                }
                let mut stream = UnixStream::connect(socket).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(20)))
                    .unwrap();
                // A refused caller can find the other end closed.
                let _ = stream.write_all(&bytes);
                let mut answer = Vec::new();
                let _ = stream.read_to_end(&mut answer);
                answer
            })
            .join()
            .unwrap()
        })
        .await
        .unwrap()
    }

    async fn send(&self, body: &Value) -> Value {
        let answer = self.send_as(self.server, frame(body)).await;
        read(&answer)
    }

    /// Whether nothing was made or asked for.
    fn untouched(&self) -> bool {
        self.machine.calls.lock().unwrap().is_empty()
            && self.podman.calls.lock().unwrap().is_empty()
            && names(&self.dir.join("s")).is_empty()
    }

    fn runtime_dir(&self, request: &Value) -> PathBuf {
        let handle = request["bootstrap"]["handle"].as_str().unwrap();
        self.dir.join("s").join(format!("{handle}-g1"))
    }
}

/// What stands in a directory, without the place of the helper itself.
fn names(dir: &Path) -> Vec<String> {
    let names = std::fs::read_dir(dir).unwrap().flatten();
    names
        .map(|e| e.file_name().into_string().unwrap())
        .filter(|n| n != ".openseat-studio")
        .collect()
}

/// What the helper left in its place in a directory.
fn staged(dir: &Path) -> usize {
    let stage = dir.join(".openseat-studio");
    std::fs::read_dir(stage).map_or(0, Iterator::count)
}

fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn own(path: &Path, uid: u32) {
    std::os::unix::fs::lchown(path, Some(uid), Some(uid)).unwrap();
}

fn frame(body: &Value) -> Vec<u8> {
    raw(&serde_json::to_vec(body).unwrap())
}

fn raw(body: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(body);
    bytes
}

fn read(answer: &[u8]) -> Value {
    assert!(answer.len() > 4, "no answer");
    let body: Value = serde_json::from_slice(&answer[4..]).unwrap();
    assert_eq!(body["protocol_version"], 1);
    body
}

fn code(answer: &Value) -> &str {
    answer["error"]["code"].as_str().unwrap_or("no error")
}

fn request(op: &str, members: Value) -> Value {
    let mut body = members;
    body["op"] = op.into();
    body["protocol_version"] = 1.into();
    body["request_id"] = RequestId::new().to_string().into();
    body
}

fn start(user: &str) -> Value {
    let letters: String = RequestId::new()
        .to_string()
        .bytes()
        .rev()
        .filter(u8::is_ascii_hexdigit)
        .map(|b| char::from(b'a' + (b % 16)))
        .take(16)
        .collect();
    let handle = Handle::parse(&letters).unwrap();
    let session = SessionId::new().to_string();
    request(
        "start_session",
        json!({
            "backend": "host",
            "session_id": session,
            "generation": 1,
            "object_name": handle.object_name(1).to_string(),
            "user_name": user,
            "profile": {},
            "labels": {
                "installation_id": InstallationId::new().to_string(),
                "session_id": session,
                "generation": 1,
            },
            "needs_shell": true,
            "network": "default",
            "start_mark": "0123456789abcdef0123456789abcdef",
            "bootstrap": {
                "launch_token": AgentSecretKind::Launch.random().unwrap().expose(),
                "server_address": "/run/openseat-studio/agent.sock",
                "trust_anchor": "",
                "handle": letters,
            },
        }),
    )
}

/// The same start in a container.
fn start_container(user: &str) -> Value {
    let mut body = start(user);
    body["op"] = "start_container".into();
    body["container_mode"] = "rootless".into();
    body["image"] = IMAGE.into();
    body
}

fn pull(user: &str) -> Value {
    request(
        "pull_image",
        json!({
            "backend": "host",
            "container_mode": "rootless",
            "user_name": user,
            "image": IMAGE,
        }),
    )
}

fn delete(start: &Value, nonce: &str) -> Value {
    request(
        "delete_session",
        json!({
            "backend": "host",
            "generation": 1,
            "object_name": start["object_name"],
            "nonce": nonce,
        }),
    )
}

fn prepare(user: &str) -> Value {
    request(
        "prepare_home",
        json!({"backend": "host", "user_name": user, "home": {"kind": "user"}}),
    )
}

fn remove(user: &str, uid: u32, name: &str) -> Value {
    request(
        "remove_home",
        json!({
            "backend": "host",
            "user_name": user,
            "authority": {
                "uid": uid,
                "name": name,
                "request_id": RequestId::new().to_string(),
                "issued_at": "2026-01-01T00:00:00.000Z",
            },
        }),
    )
}

#[tokio::test]
async fn the_server_gets_an_answer_that_repeats_its_request() {
    if left_out() {
        return;
    }
    let world = World::new(|_| {}).await;
    let ping = request("ping", json!({}));
    let answer = world.send(&ping).await;
    assert_eq!(answer["request_id"], ping["request_id"]);
    assert_eq!(answer["helper_version"], env!("CARGO_PKG_VERSION"));
    // The form that the test writes is the one the server writes.
    let body = serde_json::to_vec(&start("ana")).unwrap();
    assert!(Request::decode(&body).is_ok());
}

/// AT-IDEN-02-2: no field can name what the helper decides itself.
#[tokio::test]
async fn a_request_with_a_field_too_many_or_too_few_is_refused() {
    if left_out() {
        return;
    }
    let world = World::new(|_| {}).await;
    world.person("ana", ANA);
    let secret = "osl_not-to-be-seen";
    let changes: [(&str, Change<Value>); 20] = [
        ("uid", |r| r["uid"] = 0.into()),
        ("gid", |r| r["gid"] = 0.into()),
        ("home", |r| r["home"] = "/root".into()),
        ("argv", |r| r["argv"] = json!(["/bin/sh"])),
        ("exec", |r| r["exec_start"] = "/bin/sh".into()),
        ("property", |r| r["properties"] = json!({"User": "root"})),
        ("mount", |r| r["mounts"] = json!(["/:/host"])),
        ("podman", |r| r["args"] = json!(["--privileged"])),
        ("unknown", |r| r["anything"] = Value::Null),
        ("no needs_shell", |r| {
            r.as_object_mut().unwrap().remove("needs_shell");
        }),
        ("no network", |r| {
            r.as_object_mut().unwrap().remove("network");
        }),
        ("no start_mark", |r| {
            r.as_object_mut().unwrap().remove("start_mark");
        }),
        ("start_mark newline", |r| {
            r["start_mark"] = format!("{}\n", "0".repeat(31)).into();
        }),
        ("backend", |r| r["backend"] = "../x".into()),
        ("user", |r| r["user_name"] = "../root".into()),
        ("object", |r| {
            r["object_name"] = "s-../../../etc-g1".into();
        }),
        ("other generation", |r| r["generation"] = 2.into()),
        ("other session", |r| {
            r["labels"]["session_id"] = SessionId::new().to_string().into();
        }),
        ("bootstrap newline", |r| {
            r["bootstrap"]["launch_token"] = "osl_not-to-be-seen\n".into();
        }),
        ("bootstrap member", |r| {
            r["bootstrap"]["osl_not-to-be-seen"] = 1.into();
        }),
    ];
    for (what, change) in changes {
        let mut body = start("ana");
        change(&mut body);
        let answer = world.send_as(world.server, frame(&body)).await;
        let text = String::from_utf8_lossy(&answer).into_owned();
        assert!(!text.contains(secret), "{what}: {text}");
        assert!(!text.contains("not-to-be-seen"), "{what}: {text}");
        assert_eq!(code(&read(&answer)), "helper.bad_request", "{what}");
        assert_eq!(read(&answer)["request_id"], body["request_id"], "{what}");
    }
    assert_eq!(world.people.asked.load(Ordering::SeqCst), 0);
    assert!(world.untouched());
}

/// A caller chooses an image, and nothing of how Podman runs it.
#[tokio::test]
async fn a_request_for_a_container_with_more_than_its_fields_is_refused() {
    if left_out() {
        return;
    }
    let world = World::new(|_| {}).await;
    world.person("ana", ANA);
    let changes: [(&str, Change<Value>); 14] = [
        ("args", |r| r["args"] = json!(["--privileged"])),
        ("mounts", |r| r["mounts"] = json!(["/:/host"])),
        ("root directory", |r| r["rootfs"] = "/".into()),
        ("entrypoint", |r| r["entrypoint"] = "/bin/sh".into()),
        ("user namespace", |r| r["userns"] = "host".into()),
        ("host uid", |r| r["uid"] = 0.into()),
        ("an option", |r| r["image"] = "--privileged".into()),
        ("two words", |r| {
            r["image"] = "registry.example/a:1 --privileged".into();
        }),
        ("no registry", |r| r["image"] = "python:3.14".into()),
        ("a transport", |r| r["image"] = "dir:/etc".into()),
        ("half a pair", |r| r["container_uid"] = 33.into()),
        ("root inside", |r| {
            r["container_uid"] = 0.into();
            r["container_gid"] = 0.into();
        }),
        ("an unknown mode", |r| r["container_mode"] = "root".into()),
        ("no mode", |r| {
            r.as_object_mut().unwrap().remove("container_mode");
        }),
    ];
    for (what, change) in changes {
        for mut body in [start_container("ana"), pull("ana")] {
            change(&mut body);
            let answer = world.send(&body).await;
            assert_eq!(code(&answer), "helper.bad_request", "{what}: {answer}");
        }
    }
    // The nonce of a container becomes a part of a path.
    for nonce in ["../../x", "abc", &"A".repeat(64), &"g".repeat(64)] {
        for op in ["container_status", "delete_container"] {
            let mut body = delete(&start("ana"), nonce);
            body["op"] = op.into();
            body["container_mode"] = "rootless".into();
            if op == "container_status" {
                body.as_object_mut().unwrap().remove("generation");
            }
            let answer = world.send(&body).await;
            assert_eq!(code(&answer), "helper.bad_request", "{op} {nonce}");
        }
    }
    assert!(world.untouched());
}

/// AT-LNCH-04-5: containers of root do not exist, for no request and by no
/// file.
#[tokio::test]
async fn containers_of_root_cannot_be_asked_for() {
    if left_out() {
        return;
    }
    let world = World::new(|_| {}).await;
    world.person("ana", ANA);
    for mut body in [start_container("ana"), pull("ana")] {
        body["container_mode"] = "rootful_uid".into();
        let answer = world.send(&body).await;
        assert_eq!(code(&answer), "helper.bad_request", "{answer}");
    }
    assert!(world.untouched());
}

/// An image is brought for an account that could start, and for no other.
#[tokio::test]
async fn an_image_is_brought_for_a_person_who_may_have_sessions() {
    if left_out() {
        return;
    }
    let world = World::new(|_| {}).await;
    world.person("ana", ANA);
    let mut locked = world.person("ben", BEN);
    locked.state = State::Locked;
    world.know(locked);
    assert_eq!(world.send(&pull("ana")).await["state"], "pulling");
    assert_eq!(*world.podman.calls.lock().unwrap(), ["pull"]);
    let refused = world.send(&pull("ben")).await;
    assert_eq!(code(&refused), "identity.account_locked");
    let unknown = world.send(&pull("eve")).await;
    assert_eq!(code(&unknown), "access.denied");
    assert_eq!(*world.podman.calls.lock().unwrap(), ["pull"]);
}

/// A container has what a session of the host has, and a directory more.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn a_container_is_started_replaced_and_deleted_as_a_session_is() {
    let world = World::new(|_| {}).await;
    world.person("ana", ANA);
    let first = start_container("ana");
    let dir = world.runtime_dir(&first);
    let answer = world.send(&first).await;
    assert_eq!(code(&answer), "no error", "{answer}");
    {
        let units = world.podman.units.lock().unwrap();
        let (_, spec) = units.values().next().unwrap();
        let container = spec.container.as_ref().unwrap();
        assert!(matches!(&container.root, Root::Image(i) if i.as_str() == IMAGE));
        assert!(world.machine.units.lock().unwrap().is_empty());
    }
    let facts = |name: &str| {
        let m = dir.join(name).symlink_metadata().unwrap();
        (m.uid(), m.mode() & 0o7777)
    };
    assert_eq!(facts("bootstrap.json"), (ANA, 0o600));
    assert_eq!(facts("xdg"), (ANA, 0o700));
    // The request for new material does not say of which kind it is.
    let place = request(
        "place_bootstrap",
        json!({
            "backend": "host",
            "session_id": first["session_id"],
            "generation": 1,
            "object_name": first["object_name"],
            "bootstrap": first["bootstrap"],
        }),
    );
    assert_eq!(world.send(&place).await["placement"], "placed");
    let stands = world.podman.units.lock().unwrap().values().count();
    assert_eq!(stands, 1);
    *world.podman.start_fails.lock().unwrap() = true;
    let second = start_container("ana");
    assert_eq!(code(&world.send(&second).await), "launcher.start_failed");
    assert!(!world.runtime_dir(&second).exists());
    // A home below a directory that lets nobody through is not reached.
    let homes = world.dir.join("homes");
    mode(&homes, 0o700);
    let answer = world.send(&start_container("ana")).await;
    assert_eq!(code(&answer), "launcher.start_failed");
    let text = answer.to_string();
    assert!(text.contains(&homes.display().to_string()), "{text}");
}

/// Where a unit of the name goes on, a delete is not done and its directory
/// stays, unless the unit is another one.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn a_delete_after_which_the_unit_stands_is_none() {
    let world = World::new(|_| {}).await;
    world.person("ana", ANA);
    let first = start_container("ana");
    let answer = world.send(&first).await;
    let nonce = answer["object"]["nonce"].as_str().unwrap().to_owned();
    let delete = |nonce: &str| {
        let mut delete = delete(&first, nonce);
        delete["op"] = json!("delete_container");
        delete["container_mode"] = json!("rootless");
        delete
    };
    *world.podman.lives_on.lock().unwrap() = true;
    let answer = world.send(&delete(&nonce)).await;
    assert_eq!(code(&answer), "launcher.stop_failed", "{answer}");
    assert!(world.runtime_dir(&first).exists());
    let answer = world.send(&delete(&"0f".repeat(32))).await;
    assert_eq!(code(&answer), "no error", "{answer}");
    assert!(world.runtime_dir(&first).exists());
    *world.podman.lives_on.lock().unwrap() = false;
    assert_eq!(code(&world.send(&delete(&nonce)).await), "no error");
    assert!(!world.runtime_dir(&first).exists());
}

/// AT-IDEN-02-2, AT-OPER-05: bytes that are no request.
#[tokio::test]
async fn oversize_and_malformed_requests_are_refused() {
    if left_out() {
        return;
    }
    let world = World::new(|_| {}).await;
    let mut huge = u32::MAX.to_be_bytes().to_vec();
    huge.extend_from_slice(b"{}");
    let over = u32::try_from(openseat_studio_types::frame::MAX_BODY + 1)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    let deep = [b"[".repeat(100_000), b"]".repeat(100_000)].concat();
    let ping = request("ping", json!({}));
    let mut version = ping.clone();
    version["protocol_version"] = 2.into();
    let mut operation = ping.clone();
    operation["op"] = "run_command".into();
    let mut no_id = ping.clone();
    no_id["request_id"] = "1".into();
    for (what, bytes) in [
        ("4 GiB", huge),
        ("one byte over the limit", over),
        ("not JSON", raw(b"\xff\xfe")),
        ("a list", raw(b"[]")),
        ("nothing", raw(b"")),
        ("depth", raw(&deep)),
        ("version", frame(&version)),
        ("operation", frame(&operation)),
        ("id", frame(&no_id)),
    ] {
        let answer = read(&world.send_as(world.server, bytes).await);
        assert_eq!(code(&answer), "helper.bad_request", "{what}");
    }
    // The helper goes on.
    let answer = world.send(&ping).await;
    assert_eq!(code(&answer), "no error");
}

#[tokio::test]
async fn a_caller_that_sends_nothing_or_half_is_cut_off() {
    if left_out() {
        return;
    }
    let world = World::new(|p| {
        p.deadline = openseat_studio_types::units::Duration::secs(1);
    })
    .await;
    for bytes in [vec![], vec![0, 0], vec![0, 0, 0, 9, b'{']] {
        let began = Instant::now();
        let answer = read(&world.send_as(world.server, bytes).await);
        assert_eq!(code(&answer), "helper.bad_request");
        assert_eq!(answer["request_id"], Value::Null);
        assert!(began.elapsed() >= Duration::from_millis(900));
    }
}

/// AT-IDEN-02-2: the caller is looked at before its bytes. Here nothing is
/// sent, and the refusal comes all the same and at once.
#[tokio::test]
async fn a_caller_that_is_not_the_server_is_refused_before_its_request_is_read() {
    if left_out() {
        return;
    }
    let mut world = World::new(|_| {}).await;
    world.task.abort();
    let _ = std::fs::remove_file(world.dir.join("helper.sock"));
    let listener = tokio::net::UnixListener::bind(world.dir.join("helper.sock")).unwrap();
    mode(&world.dir.join("helper.sock"), 0o666);
    let helper = Helper::new(
        Policy::default(),
        world.people.clone(),
        world.machine.clone(),
    );
    world.task = tokio::spawn(server::serve(listener, Arc::new(helper), 41_777));
    let own = rustix::process::getuid().as_raw();
    // As root this is the root peer, and another account comes after it.
    let peers = if is_root() {
        vec![0, 41_000]
    } else {
        vec![own]
    };
    for peer in peers {
        for bytes in [vec![], frame(&start("ana"))] {
            let began = Instant::now();
            let answer = read(&world.send_as(peer, bytes).await);
            assert_eq!(code(&answer), "access.denied");
            assert_eq!(answer["request_id"], Value::Null);
            assert!(began.elapsed() < Duration::from_secs(2));
        }
    }
    assert_eq!(world.people.asked.load(Ordering::SeqCst), 0);
    assert!(world.untouched());
}

#[tokio::test]
async fn a_policy_whose_peer_is_root_serves_nobody() {
    if left_out() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("openseat-studio-peer-{}", std::process::id()));
    let listener = tokio::net::UnixListener::bind(&dir).unwrap();
    let helper = Helper::new(
        Policy::default(),
        Arc::new(People::default()),
        Arc::new(Machine::default()),
    );
    let error = server::serve(listener, Arc::new(helper), 0).await;
    assert_eq!(error.unwrap_err().code, ErrorCode::ConfigBadValue);
    std::fs::remove_file(dir).unwrap();
}

/// HLPR-01: above the limit a caller waits, and not for ever.
#[tokio::test]
async fn more_requests_than_the_limit_wait_and_then_fail() {
    if left_out() {
        return;
    }
    let world = World::new(|p| {
        p.max_concurrent = 1;
        p.deadline = openseat_studio_types::units::Duration::secs(1);
    })
    .await;
    *world.people.slow.lock().unwrap() = Duration::from_millis(2500);
    let (first, second) = (prepare("ana"), request("ping", json!({})));
    let late = async {
        // The first one is in the lookup before the second one comes.
        while world.people.asked.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        world.send(&second).await
    };
    let (first, second) = tokio::join!(world.send(&first), late);
    assert_eq!(code(&first), "access.denied");
    assert_eq!(code(&second), "launcher.unavailable");
    let again = world.send(&request("ping", json!({}))).await;
    assert_eq!(code(&again), "no error");
}

/// AT-IDEN-02-3, AT-IDEN-02-4, AT-IDEN-02-5: refusals over the socket.
#[tokio::test]
async fn an_account_is_refused_by_the_first_step_that_fails() {
    if left_out() {
        return;
    }
    let world = World::new(|p| p.allowed_groups = vec!["people".into()]).await;
    let mut ana = world.person("ana", ANA);
    ana.in_allowed_group = true;
    // No home, so that every refusal before that step is seen to be earlier.
    ana.identity.home = world.dir.join("homes/none");
    let cases: [(&str, Change<HostAccount>, &str, &str, &str); 6] = [
        (
            "root",
            |a| a.identity.uid = 0,
            "identity.uid_refused",
            "uid not 0",
            "caller",
        ),
        (
            "small",
            |a| a.identity.uid = 999,
            "identity.uid_refused",
            "uid in operator range",
            "operator",
        ),
        (
            "locked",
            |a| a.state = State::Locked,
            "identity.account_locked",
            "not locked",
            "operator",
        ),
        (
            "expired",
            |a| a.state = State::Expired,
            "identity.account_expired",
            "not expired",
            "operator",
        ),
        (
            "group",
            |a| a.in_allowed_group = false,
            "identity.group_not_allowed",
            "allowed group",
            "operator",
        ),
        (
            "home",
            |_| {},
            "identity.home_missing",
            "home exists or creation permitted",
            "operator",
        ),
    ];
    for (name, change, want, step, fault) in cases {
        let mut account = ana.clone();
        account.identity.name = name.into();
        change(&mut account);
        world.know(account);
        let answer = world.send(&start(name)).await;
        assert_eq!(code(&answer), want, "{name}");
        assert_eq!(answer["error"]["detail"]["step"], step, "{name}");
        assert_eq!(answer["error"]["fault"], fault, "{name}");
        let answer = world.send(&prepare(name)).await;
        assert_eq!(code(&answer), want, "{name} for a home");
    }
    let answer = world.send(&start("nobody-here")).await;
    assert_eq!(code(&answer), "access.denied");
    assert_eq!(answer["error"]["detail"]["step"], "account exists");
    *world.people.fails.lock().unwrap() = true;
    let answer = world.send(&start("ana")).await;
    assert_eq!(code(&answer), "identity.directory_unavailable");
    assert!(world.untouched());
}

/// HLPR-03: the maxima of the policy, before any account is looked up.
#[tokio::test]
async fn limits_above_the_operators_maximum_are_refused() {
    if left_out() {
        return;
    }
    let world = World::new(|p| p.profile_max_processes = Some(100)).await;
    let mut body = start("ana");
    // Without a limit is above every maximum.
    assert_eq!(code(&world.send(&body).await), "helper.bad_request");
    body["profile"]["processes"] = 101.into();
    assert_eq!(code(&world.send(&body).await), "helper.bad_request");
    assert_eq!(world.people.asked.load(Ordering::SeqCst), 0);
    body["profile"]["processes"] = 100.into();
    assert_eq!(code(&world.send(&body).await), "access.denied");
    assert_eq!(world.people.asked.load(Ordering::SeqCst), 1);
}

/// AT-IDEN-02-8, first part.
#[tokio::test]
async fn a_home_is_not_removed_without_the_policy() {
    if left_out() {
        return;
    }
    let world = World::new(|_| {}).await;
    let ana = world.person("ana", ANA);
    let answer = world.send(&remove("ana", ANA, "ana")).await;
    assert_eq!(code(&answer), "access.denied");
    assert_eq!(world.people.asked.load(Ordering::SeqCst), 0);
    assert_eq!(ana.identity.home.exists(), is_root());
}

// From here on files change hands, which root alone can do. Nothing runs
// these by itself: they belong on a machine that can be thrown away.

/// AT-IDEN-02-1 as far as the helper itself goes, LNCH: start, repeat,
/// replace and delete.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn a_start_places_the_bootstrap_file_and_a_delete_takes_it_away() {
    let world = World::new(|_| {}).await;
    world.person("ana", ANA);
    let first = start("ana");
    let dir = world.runtime_dir(&first);
    let answer = world.send(&first).await;
    assert_eq!(code(&answer), "no error", "{answer}");
    assert_eq!(
        answer["account"],
        json!({"uid": ANA, "gid": ANA, "name": "ana"})
    );
    let nonce = answer["object"]["nonce"].as_str().unwrap().to_owned();
    let file = dir.join("bootstrap.json");
    let facts = |path: &Path| {
        let m = path.symlink_metadata().unwrap();
        (m.uid(), m.gid(), m.mode() & 0o7777)
    };
    assert_eq!(facts(&dir), (ANA, ANA, 0o700));
    assert_eq!(facts(&file), (ANA, ANA, 0o600));
    let token = |path: &Path| {
        let text = std::fs::read_to_string(path).unwrap();
        let read = openseat_studio_types::agent::BootstrapFile::parse(&text).unwrap();
        read.launch_token.expose().to_owned()
    };
    assert_eq!(
        token(&file),
        first["bootstrap"]["launch_token"].as_str().unwrap()
    );

    // The same start again: the same object with the new material.
    let mut again = first.clone();
    let fresh = AgentSecretKind::Launch.random().unwrap();
    again["bootstrap"]["launch_token"] = fresh.expose().into();
    let answer = world.send(&again).await;
    assert_eq!(answer["object"]["nonce"], nonce.as_str());
    assert_eq!(token(&file), fresh.expose());
    // Another session with the name of this object touches nothing.
    let mut other = first.clone();
    let id = SessionId::new().to_string();
    other["session_id"] = id.clone().into();
    other["labels"]["session_id"] = id.into();
    assert_eq!(code(&world.send(&other).await), "launcher.object_conflict");
    assert_eq!(token(&file), fresh.expose());

    // What the person planted in the place of the file is not followed.
    let victim = world.dir.join("elsewhere/victim");
    std::fs::write(&victim, "whole").unwrap();
    let place = |start: &Value| {
        request(
            "place_bootstrap",
            json!({
                "backend": "host",
                "session_id": start["session_id"],
                "generation": 1,
                "object_name": start["object_name"],
                "bootstrap": start["bootstrap"],
            }),
        )
    };
    std::fs::remove_file(&file).unwrap();
    symlink(&victim, &file).unwrap();
    assert_eq!(world.send(&place(&first)).await["placement"], "placed");
    assert_eq!(facts(&file), (ANA, ANA, 0o600));
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir_all(file.join("deep")).unwrap();
    symlink(world.dir.join("elsewhere"), file.join("deep/out")).unwrap();
    assert_eq!(world.send(&place(&first)).await["placement"], "placed");
    assert!(file.is_file());
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "whole");
    assert_eq!(facts(&victim), (0, 0, 0o644));
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        1,
        "a file is left"
    );

    // A delete of another incarnation leaves the directory of this one.
    assert_eq!(
        code(&world.send(&delete(&first, "other")).await),
        "no error"
    );
    assert!(file.exists());
    *world.machine.unknown.lock().unwrap() = true;
    assert_eq!(
        code(&world.send(&delete(&first, "x")).await),
        "launcher.stop_failed"
    );
    assert!(file.exists());
    *world.machine.unknown.lock().unwrap() = false;
    assert_eq!(code(&world.send(&delete(&first, &nonce)).await), "no error");
    assert!(!dir.exists());
    // AT-IDEN-02-8: and never the home.
    assert!(world.dir.join("homes/ana").is_dir());
    assert_eq!(world.send(&place(&first)).await["placement"], "absent");
    // One that is gone is deleted, and so is what it left.
    std::fs::create_dir(&dir).unwrap();
    assert_eq!(code(&world.send(&delete(&first, &nonce)).await), "no error");
    assert!(!dir.exists());
}

#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn a_failed_start_leaves_nothing_and_an_old_directory_is_not_used() {
    let world = World::new(|_| {}).await;
    world.person("ana", ANA);
    let body = start("ana");
    let dir = world.runtime_dir(&body);
    *world.machine.start_fails.lock().unwrap() = true;
    assert_eq!(code(&world.send(&body).await), "launcher.start_failed");
    assert!(!dir.exists());
    *world.machine.start_fails.lock().unwrap() = false;
    // Left by somebody else, with a link to a place outside.
    std::fs::create_dir(&dir).unwrap();
    own(&dir, BEN);
    std::fs::write(world.dir.join("elsewhere/kept"), "").unwrap();
    symlink(world.dir.join("elsewhere"), dir.join("out")).unwrap();
    assert_eq!(code(&world.send(&body).await), "no error");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    assert_eq!(dir.metadata().unwrap().uid(), ANA);
    assert!(world.dir.join("elsewhere/kept").exists());
}

/// AT-IDEN-02-2, last part: no directory above a session is another's.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn a_runtime_root_that_another_can_write_or_a_link_is_refused() {
    let world = World::new(|_| {}).await;
    world.person("ana", ANA);
    let root = world.dir.join("s");
    mode(&root, 0o777);
    assert_eq!(
        code(&world.send(&start("ana")).await),
        "launcher.start_failed"
    );
    mode(&root, 0o755);
    own(&root, ANA);
    assert_eq!(
        code(&world.send(&start("ana")).await),
        "launcher.start_failed"
    );
    std::fs::remove_dir(&root).unwrap();
    symlink(world.dir.join("elsewhere"), &root).unwrap();
    assert_eq!(
        code(&world.send(&start("ana")).await),
        "launcher.start_failed"
    );
    assert_eq!(
        std::fs::read_dir(world.dir.join("elsewhere"))
            .unwrap()
            .count(),
        0
    );
    assert!(world.machine.calls.lock().unwrap().is_empty());
}

/// AT-IDEN-02-1: two starts of one object are one unit.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn two_starts_at_once_are_one_object() {
    let world = World::new(|_| {}).await;
    world.person("ana", ANA);
    let body = start("ana");
    let answers = tokio::join!(world.send(&body), world.send(&body), world.send(&body));
    let nonce = |a: &Value| a["object"]["nonce"].as_str().unwrap().to_owned();
    assert_eq!(nonce(&answers.0), nonce(&answers.1));
    assert_eq!(nonce(&answers.0), nonce(&answers.2));
    assert_eq!(*world.machine.calls.lock().unwrap(), ["start"]);
}

/// AT-IDEN-02-5: a shell is needed where the type needs one.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn an_account_without_a_shell_starts_what_needs_none() {
    let world = World::new(|p| p.create_missing_home = true).await;
    let mut ana = world.person("ana", ANA);
    ana.identity.shell = "/usr/sbin/nologin".into();
    std::fs::remove_dir(&ana.identity.home).unwrap();
    let home = ana.identity.home.clone();
    world.know(ana);
    let mut body = start("ana");
    let answer = world.send(&body).await;
    assert_eq!(code(&answer), "access.denied");
    assert_eq!(answer["error"]["detail"]["step"], "shell usable");
    // The step before it allowed a home to be made, and none was.
    assert!(!home.exists() && world.untouched());
    body["needs_shell"] = false.into();
    assert_eq!(code(&world.send(&body).await), "no error");
}

/// AT-IDEN-02-6: nothing stands in for a home.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn a_home_that_is_not_the_persons_own_is_refused_and_stays_as_it_is() {
    let world = World::new(|_| {}).await;
    let ana = world.person("ana", ANA);
    let ben = world.person("ben", BEN);
    let home = ana.identity.home.clone();
    let try_both = async |want: &str, what: &str| {
        for body in [prepare("ana"), start("ana")] {
            let answer = world.send(&body).await;
            assert_eq!(code(&answer), want, "{what}");
            assert_eq!(answer["error"]["fault"], "operator", "{what}");
        }
    };
    let answer = world.send(&prepare("ana")).await;
    assert_eq!(answer["created"], false);
    assert_eq!(answer["path"], home.to_str().unwrap());
    for bad in [0o720, 0o702, 0o777, 0o1777] {
        mode(&home, bad);
        try_both("identity.home_not_owned", "writable by others").await;
        assert_eq!(home.metadata().unwrap().mode() & 0o7777, bad);
    }
    mode(&home, 0o755);
    own(&home, BEN);
    try_both("identity.home_not_owned", "owned by another").await;
    std::fs::remove_dir(&home).unwrap();
    try_both("identity.home_missing", "missing").await;
    assert!(home.symlink_metadata().is_err());
    std::fs::write(&home, "").unwrap();
    own(&home, ANA);
    try_both("identity.home_not_owned", "a file").await;
    std::fs::remove_file(&home).unwrap();
    symlink(&ben.identity.home, &home).unwrap();
    own(&home, ANA);
    try_both("identity.home_not_owned", "a link to another home").await;
    assert_eq!(std::fs::read_dir(&ben.identity.home).unwrap().count(), 0);
    std::fs::remove_file(&home).unwrap();
    // A link to a directory of the person is where some sites put homes.
    let real = world.dir.join("elsewhere/ana");
    std::fs::create_dir(&real).unwrap();
    own(&real, ANA);
    symlink(&real, &home).unwrap();
    assert_eq!(code(&world.send(&prepare("ana")).await), "no error");
}

/// AT-IDEN-02-7: the opt-in and its bounds.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn a_missing_home_is_made_below_a_root_and_nowhere_else() {
    let world = World::new(|p| p.create_missing_home = true).await;
    let mut ana = world.person("ana", ANA);
    let home = ana.identity.home.clone();
    std::fs::remove_dir(&home).unwrap();
    let answer = world.send(&prepare("ana")).await;
    assert_eq!(answer["created"], true, "{answer}");
    let made = home.metadata().unwrap();
    assert_eq!(
        (made.uid(), made.gid(), made.mode() & 0o7777),
        (ANA, ANA, 0o700)
    );
    assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0, "no skeleton");
    assert_eq!(world.send(&prepare("ana")).await["created"], false);

    let mut missing = async |path: PathBuf, want: &str| {
        ana.identity.home = path.clone();
        world.know(ana.clone());
        let answer = world.send(&prepare("ana")).await;
        assert_eq!(code(&answer), want, "{}", path.display());
        answer
    };
    let outside = world.dir.join("elsewhere/new");
    let answer = missing(outside.clone(), "identity.home_missing").await;
    let roots = answer["error"]["detail"]["home_roots"].as_str().unwrap();
    assert!(roots.contains("homes"));
    assert!(!outside.exists());
    let dotted = world.dir.join("homes/../elsewhere/new");
    missing(dotted, "identity.home_missing").await;
    // The directory above it is missing too, which is not made.
    missing(world.dir.join("homes/a/b"), "identity.home_missing").await;
    assert!(!world.dir.join("homes/a").exists());
    // A dangling link is not followed to make its target.
    let link = world.dir.join("homes/link");
    symlink(&outside, &link).unwrap();
    missing(link, "identity.home_missing").await;
    assert!(!outside.exists());
    // Nor is anything made in a directory that a person can change.
    let theirs = world.dir.join("homes/ben");
    std::fs::create_dir(&theirs).unwrap();
    own(&theirs, BEN);
    missing(theirs.join("x"), "identity.home_missing").await;
    symlink(world.dir.join("elsewhere"), world.dir.join("homes/way")).unwrap();
    missing(world.dir.join("homes/way/x"), "identity.home_missing").await;
    assert_eq!(std::fs::read_dir(&theirs).unwrap().count(), 0);
    assert_eq!(
        std::fs::read_dir(world.dir.join("elsewhere"))
            .unwrap()
            .count(),
        0
    );
}

/// AT-IDEN-02-8: one home, with a tree made to lead the removal out.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn removing_a_home_changes_nothing_outside_it() {
    let world = World::new(|p| p.allow_home_removal = true).await;
    let ana = world.person("ana", ANA);
    let ben = world.person("ben", BEN).identity.home;
    let home = ana.identity.home.clone();
    let victim = world.dir.join("elsewhere/victim");
    std::fs::write(&victim, "whole").unwrap();
    symlink(world.dir.join("elsewhere"), home.join("link")).unwrap();
    symlink(&home, home.join("loop")).unwrap();
    std::fs::hard_link(&victim, home.join("hard")).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        home.join("fifo"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR,
        0,
    )
    .unwrap();
    let mut deep = home.clone();
    for _ in 0..200 {
        deep.push("deep");
        std::fs::create_dir(&deep).unwrap();
    }
    std::fs::write(deep.join("file"), "").unwrap();
    mode(&deep, 0o000);

    for (body, why) in [
        (remove("ana", BEN, "ana"), "another uid"),
        (remove("ana", ANA, "ben"), "another name"),
        (remove("nobody-here", ANA, "ana"), "no account"),
    ] {
        assert_eq!(code(&world.send(&body).await), "access.denied", "{why}");
    }
    assert!(home.join("hard").exists());

    // A person who left is locked or has expired, and that is no reason.
    let mut left = ana.clone();
    left.state = State::Locked;
    world.know(left);
    let answer = world.send(&remove("ana", ANA, "ana")).await;
    assert_eq!(answer["removed"], true, "{answer}");
    assert!(!home.exists() && ben.exists());
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "whole");
    assert_eq!(
        world.send(&remove("ana", ANA, "ana")).await["removed"],
        false
    );

    // What stands at the path and is not the person's directory stays.
    symlink(&ben, &home).unwrap();
    assert_eq!(
        code(&world.send(&remove("ana", ANA, "ana")).await),
        "access.denied"
    );
    std::fs::remove_file(&home).unwrap();
    std::fs::create_dir(&home).unwrap();
    assert_eq!(
        code(&world.send(&remove("ana", ANA, "ana")).await),
        "access.denied"
    );
    assert!(home.exists() && ben.exists());
    let mut outside = ana;
    outside.identity.home = world.dir.join("elsewhere");
    world.know(outside);
    assert_eq!(
        code(&world.send(&remove("ana", ANA, "ana")).await),
        "access.denied"
    );
    assert!(victim.exists());
}

/// HOST-05: both canary accounts pass the same refusals.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn a_probe_needs_two_accounts_that_could_start() {
    let world = World::new(|_| {}).await;
    world.person("ana", ANA);
    let mut ben = world.person("ben", BEN);
    let probe = |b: &str| {
        request(
            "probe",
            json!({
                "backend": "host",
                "installation_id": InstallationId::new().to_string(),
                "canary_user_a": "ana",
                "canary_user_b": b,
                "attempts": ["stop_ends_all"],
                "profile": {},
                "network": "default",
            }),
        )
    };
    assert_eq!(code(&world.send(&probe("ana")).await), "helper.bad_request");
    ben.state = State::Expired;
    world.know(ben.clone());
    let answer = world.send(&probe("ben")).await;
    assert_eq!(code(&answer), "identity.account_expired");
    assert!(world.untouched());
    ben.state = State::Usable;
    world.know(ben);
    assert_eq!(code(&world.send(&probe("ben")).await), "no error");
    assert_eq!(*world.machine.calls.lock().unwrap(), ["attempt"]);
}

/// A person who goes on making files while their directory goes, over a
/// descriptor that they still have.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn a_directory_that_is_filled_all_the_time_goes_all_the_same() {
    let world = World::new(|p| p.allow_home_removal = true).await;
    let home = world.person("ana", ANA).identity.home;
    std::fs::create_dir(home.join("sub")).unwrap();
    own(&home.join("sub"), ANA);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fill = std::thread::spawn({
        let (stop, home) = (stop.clone(), home.clone());
        move || {
            let dirs = [home.clone(), home.join("sub")].map(|d| std::fs::File::open(d).unwrap());
            let uid = rustix::process::Uid::from_raw(ANA);
            rustix::thread::set_thread_res_uid(uid, uid, uid).unwrap();
            let mut made = 0_u64;
            for n in 0_u64.. {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                for dir in &dirs {
                    use rustix::fs::{Mode, OFlags, openat};
                    let flags = OFlags::CREATE | OFlags::WRONLY;
                    made += u64::from(openat(dir, format!("f{n}"), flags, Mode::RUSR).is_ok());
                }
            }
            made
        }
    });
    while names(&home).len() < 100 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let answer = world.send(&remove("ana", ANA, "ana")).await;
    stop.store(true, Ordering::SeqCst);
    assert!(fill.join().unwrap() > 0);
    assert_eq!(answer["removed"], true, "{answer}");
    assert!(!home.exists());
    assert_eq!(staged(&world.dir.join("homes")), 0);
}

/// A removal that stopped is taken up by the next call, though the name is
/// already gone.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn a_removal_goes_on_where_it_stopped() {
    let world = World::new(|p| p.allow_home_removal = true).await;
    let home = world.person("ana", ANA).identity.home;
    let stage = world.dir.join("homes/.openseat-studio");
    std::fs::create_dir(&stage).unwrap();
    mode(&stage, 0o700);
    std::fs::rename(&home, stage.join("gone-ana")).unwrap();
    std::fs::write(stage.join("gone-ana/file"), "").unwrap();
    let answer = world.send(&remove("ana", ANA, "ana")).await;
    assert_eq!(answer["removed"], true, "{answer}");
    assert_eq!(staged(&world.dir.join("homes")), 0);
    let answer = world.send(&remove("ana", ANA, "ana")).await;
    assert_eq!(answer["removed"], false);
}

/// Mounts a small filesystem in memory, which goes with the test directory.
fn mount(at: &Path) {
    let status = std::process::Command::new("/bin/mount")
        .args(["-t", "tmpfs", "-o", "size=64k", "tmpfs"])
        .arg(at)
        .status();
    assert!(status.unwrap().success());
}

fn unmount(at: &Path) {
    let status = std::process::Command::new("/bin/umount").arg(at).status();
    assert!(status.unwrap().success());
}

/// A mount is never undone: the delete says why it failed, all else is gone,
/// and it passes once the operator has unmounted.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn a_mount_in_a_runtime_directory_is_reported_and_stays() {
    let world = World::new(|_| {}).await;
    world.person("ana", ANA);
    let body = start("ana");
    let dir = world.runtime_dir(&body);
    let answer = world.send(&body).await;
    let nonce = answer["object"]["nonce"].as_str().unwrap().to_owned();
    let odd = std::ffi::OsStr::from_bytes(b"no\xfftext");
    let inside: [&std::ffi::OsStr; 3] = [odd, "one".as_ref(), "two words".as_ref()];
    for name in inside {
        std::fs::create_dir(dir.join(name)).unwrap();
        mount(&dir.join(name));
    }
    std::fs::write(dir.join("one/kept"), "").unwrap();
    std::fs::write(dir.join("other"), "").unwrap();
    mount(&dir);
    let refused = async || {
        let answer = world.send(&delete(&body, &nonce)).await;
        assert_eq!(code(&answer), "launcher.stop_failed");
        assert_eq!(answer["error"]["detail"]["held"], true);
        assert!(!answer.to_string().contains(world.dir.to_str().unwrap()));
    };
    refused().await;
    assert!(dir.exists());
    unmount(&dir);
    refused().await;
    refused().await;
    assert!(!dir.exists());
    let stage = world.dir.join("s/.openseat-studio");
    let left = stage.join(format!(
        "gone-{}",
        dir.file_name().unwrap().to_str().unwrap()
    ));
    assert!(left.join("one/kept").exists() && !left.join("other").exists());
    for name in inside {
        unmount(&left.join(name));
    }
    assert_eq!(code(&world.send(&delete(&body, &nonce)).await), "no error");
    assert_eq!(staged(&world.dir.join("s")), 0);
}

/// A home that is a mount, or has one inside, is refused before anything in
/// it goes.
#[tokio::test]
#[ignore = "needs root on a machine that is thrown away"]
async fn a_home_with_a_mount_is_left_whole() {
    let world = World::new(|p| p.allow_home_removal = true).await;
    let home = world.person("ana", ANA).identity.home;
    std::fs::write(home.join("kept"), "").unwrap();
    let inside = home.join("inside");
    std::fs::create_dir(&inside).unwrap();
    for at in [&inside, &home] {
        mount(at);
        own(at, ANA);
        std::fs::write(at.join("also"), "").unwrap();
        let answer = world.send(&remove("ana", ANA, "ana")).await;
        assert_eq!(code(&answer), "access.denied");
        assert!(at.join("also").exists());
        unmount(at);
        assert!(home.join("kept").exists());
    }
}
