//! The wire is tried with a real process. It is this very test program, which
//! joins its input and output to a socket, so that a test plays the backend.

use super::*;
use crate::conformance;
use crate::fake::tests::FakeSubject;
use crate::fake::{FakeHost, FakeLauncher, ListingMode};
use openseat_studio_types::frame;
use openseat_studio_types::handle::Handle;
use openseat_studio_types::id::{RequestId, SessionId};
use openseat_studio_types::secret::{AgentSecretKind, Secret};
use openseat_studio_types::time::FakeClock;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::net::Shutdown;
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};

const SOCKET: &str = "WIRE_SOCKET";
const MS: Duration = Duration::from_millis(1);

/// No test, but the process that the other tests start.
#[test]
fn the_backend() {
    let Some(socket) = std::env::var_os(SOCKET) else {
        return;
    };
    let mut to = std::os::unix::net::UnixStream::connect(socket).unwrap();
    let mut from = to.try_clone().unwrap();
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin().lock(), &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
    // Standard output is the test runner's, so the script put the wire at the
    // place of the error output. The kernel copies here, and with a pipe the
    // reading thread of the Studio would hang.
    let wire = std::io::stderr().as_fd().try_clone_to_owned().unwrap();
    let _ = std::io::copy(&mut from, &mut std::fs::File::from(wire));
    std::process::exit(7);
}

struct Place {
    dir: PathBuf,
    program: PathBuf,
    listener: Option<UnixListener>,
    restarts: Option<mpsc::UnboundedReceiver<Restart>>,
    to: mpsc::UnboundedSender<Restart>,
    times: Times,
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Times with which a test does not take long.
fn quick() -> Times {
    Times {
        hello: 5000 * MS,
        question: 5000 * MS,
        page: 5000 * MS,
        pause: 20 * MS,
        longest_pause: 80 * MS,
        events: 20 * MS,
        follow: 20 * MS,
        ..Times::default()
    }
}

fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
}

impl Place {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("studio-{}", RequestId::new()));
        std::fs::create_dir(&dir).unwrap();
        mode(&dir, 0o755);
        let socket = dir.join("wire.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let (to, restarts) = mpsc::unbounded_channel();
        let place = Self {
            program: dir.join("backend"),
            dir,
            listener: Some(listener),
            restarts: Some(restarts),
            to,
            times: quick(),
        };
        place.write(&format!(
            "exec 2>&1 >/dev/null\nexport {SOCKET}={}\nexec {} --exact external::tests::the_backend",
            socket.display(),
            std::env::current_exe().unwrap().display(),
        ));
        place
    }

    /// Makes the program a script. Another process writes it: what this one has
    /// open for writing goes along into each child that a test beside this one
    /// starts at that moment, and the kernel runs no file that is open so
    /// ("executable file busy").
    fn write(&self, script: &str) {
        let part = self.dir.join("part");
        let text = format!("#!/bin/sh\necho x >> {}\n{script}\n", self.runs().display());
        let wrote = std::process::Command::new("/bin/sh")
            .args(["-c", r#"printf %s "$1" > "$2""#, "sh", &text])
            .arg(&part)
            .status();
        assert!(wrote.unwrap().success());
        mode(&part, 0o755);
        std::fs::rename(part, &self.program).unwrap();
    }

    fn runs(&self) -> PathBuf {
        self.dir.join("runs")
    }

    /// How often the program was started.
    fn count(&self) -> usize {
        std::fs::read_to_string(self.runs()).map_or(0, |t| t.lines().count())
    }

    fn launcher(&self, installation: InstallationId, args: &[&str]) -> Arc<ExternalLauncher> {
        launcher(
            &self.program,
            Trust::of_a_test(&self.dir),
            self.times,
            self.to.clone(),
            installation,
            args,
        )
    }

    async fn accept(&self) -> Peer {
        let accept = self.listener.as_ref().unwrap().accept();
        let (stream, _) = tokio::time::timeout(Duration::from_secs(20), accept)
            .await
            .expect("the program is started")
            .unwrap();
        Peer::of(stream)
    }

    async fn restarted(&mut self) -> Restart {
        let next = self.restarts.as_mut().unwrap().recv();
        let next = tokio::time::timeout(Duration::from_secs(20), next).await;
        next.expect("a restart").unwrap()
    }
}

fn launcher(
    program: &Path,
    trust: Trust,
    times: Times,
    restarts: mpsc::UnboundedSender<Restart>,
    installation: InstallationId,
    args: &[&str],
) -> Arc<ExternalLauncher> {
    Arc::new(ExternalLauncher::new(Settings {
        backend: conformance::test_backend("host", BackendKind::External),
        program: Config {
            executable: program.to_owned(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            agent_by_url: false,
        },
        installation,
        agent_address: "/run/agent.sock".into(),
        agent_trust_anchor: String::new(),
        trust,
        times,
        restarts,
    }))
}

/// The side of the backend.
struct Peer {
    from: OwnedReadHalf,
    to: OwnedWriteHalf,
}

impl Peer {
    fn of(stream: UnixStream) -> Self {
        let (from, to) = stream.into_split();
        Self { from, to }
    }

    async fn read(&mut self) -> Option<Value> {
        read(&mut self.from).await
    }

    async fn raw(&mut self, bytes: &[u8]) {
        let _ = self.to.write_all(bytes).await;
    }

    async fn send(&mut self, value: Value) {
        self.raw(&frame::encode(&value).unwrap()).await;
    }

    /// Takes the hello of the Studio and answers it.
    async fn greet(&mut self) -> Value {
        let hello = self.read().await.unwrap();
        self.send(json!({ "contract_version": 1, "features": [] }))
            .await;
        hello
    }

    /// The next request, which has to be of this operation.
    async fn asked(&mut self, operation: &str) -> (Value, Value) {
        let mut request = self.read().await.expect("a request");
        assert_eq!(request["operation"], operation);
        (request["id"].take(), request["params"].take())
    }

    async fn answer(&mut self, id: &Value, result: Value) {
        self.send(json!({ "id": id, "result": result })).await;
    }

    /// Whether the Studio has ended the process.
    async fn is_ended(&mut self) -> bool {
        let end = async { while self.read().await.is_some() {} };
        tokio::time::timeout(Duration::from_secs(20), end)
            .await
            .is_ok()
    }
}

async fn read(from: &mut OwnedReadHalf) -> Option<Value> {
    let mut head = [0; 4];
    from.read_exact(&mut head).await.ok()?;
    let mut body = vec![0; frame::body_len(head).unwrap()];
    from.read_exact(&mut body).await.ok()?;
    Some(serde_json::from_slice(&body).unwrap())
}

/// The error of a backend that found a member which it does not know.
fn params<T: DeserializeOwned>(params: Value) -> Result<T> {
    serde_json::from_value(params).map_err(|e| {
        let text = e.to_string();
        let name = text.split('`').nth(1).unwrap_or_default().to_owned();
        Error::new(ErrorCode::LauncherUnavailable, "The params are not known.")
            .with("detail", format!("unknown_field: {name}"))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Material {
    launch_token: String,
    server_address: String,
    trust_anchor: String,
    session_id: SessionId,
    generation: u32,
    handle: Handle,
}

impl From<Material> for BootstrapMaterial {
    fn from(m: Material) -> Self {
        Self {
            launch_token: Secret::new(m.launch_token),
            server_address: m.server_address,
            trust_anchor: m.trust_anchor,
            session_id: m.session_id,
            generation: m.generation,
            handle: m.handle,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authority {
    uid: u32,
    name: String,
    owner: UserId,
    request_id: RequestId,
    issued_at: Timestamp,
}

macro_rules! members {
    ($($name:ident { $($member:ident: $ty:ty),* })*) => {
        $( #[derive(Deserialize)] #[serde(deny_unknown_fields)]
        struct $name { $($member: $ty),* } )*
    };
}

members! {
    Nothing {}
    OfRequest { request: LaunchRequest }
    OfHome { owner: UserId, identity: PosixIdentity, home: HomeSpec }
    OfMaterial { object_name: ObjectName, material: Material }
    OfStart { request: LaunchRequest, material: Material }
    OfStop { object: ObjectRef, grace: units::Duration }
    OfObject { object: ObjectRef }
    OfList { scope: ListScope, cursor: Option<String> }
    OfLogs { object: ObjectRef, query: LogQuery, cursor: Option<String> }
    OfEvents { cursor: Option<String> }
    OfRemoval { identity: PosixIdentity, authority: Authority }
}

fn json_of(value: impl Serialize) -> Result<Value> {
    Ok(serde_json::to_value(value).unwrap())
}

/// Does one operation as a good backend does, over the host in memory.
async fn work(host: &FakeLauncher, operation: &str, deadline: Instant, p: Value) -> Result<Value> {
    match operation {
        "capabilities" => {
            let Nothing {} = params(p)?;
            let mut found = Launcher::capabilities(host).await?;
            found.kind = BackendKind::External;
            json_of(found)
        }
        "check" => {
            let Nothing {} = params(p)?;
            json_of(Launcher::check(host, deadline).await?)
        }
        "validate" => {
            let p: OfRequest = params(p)?;
            json_of(Launcher::validate(host, p.request).await?)
        }
        "prepare_home" => {
            let p: OfHome = params(p)?;
            json_of(Launcher::prepare_home(host, p.owner, p.identity, p.home, deadline).await?)
        }
        "agent_bootstrap" => {
            let p: OfMaterial = params(p)?;
            let material = p.material.into();
            let done = Launcher::agent_bootstrap(host, p.object_name, material, deadline);
            json_of(done.await?)
        }
        "start" => {
            let p: OfStart = params(p)?;
            let material = p.material.into();
            json_of(Launcher::start(host, p.request, material, deadline).await?)
        }
        "stop" => {
            let p: OfStop = params(p)?;
            json_of(Launcher::stop(host, p.object, p.grace.std(), deadline).await?)
        }
        "delete" => {
            let p: OfObject = params(p)?;
            json_of(Launcher::delete(host, p.object, deadline).await?)
        }
        "list" => {
            // One object on each page.
            let p: OfList = params(p)?;
            let mut all = Launcher::list(host, p.scope).await?;
            let at: usize = p.cursor.map_or(0, |c| c.parse().unwrap());
            let next = (at + 1 < all.objects.len()).then(|| (at + 1).to_string());
            all.objects = all.objects.into_iter().skip(at).take(1).collect();
            json_of(json!({
                "objects": all.objects, "complete": all.complete, "next": next,
                "foreign": if at == 0 { all.foreign } else { 0 }, "a_later_member": 1,
            }))
        }
        "status" => {
            let p: OfObject = params(p)?;
            json_of(Launcher::status(host, p.object).await?)
        }
        "logs" => {
            // One piece on each page.
            let p: OfLogs = params(p)?;
            let mut source = Launcher::logs(host, p.object, p.query).await?;
            let at: usize = p.cursor.map_or(0, |c| c.parse().unwrap());
            let mut chunks = Vec::new();
            while let Some(chunk) = source.next().await {
                let c = chunk?;
                let bytes = URL_SAFE_NO_PAD.encode(&c.bytes);
                chunks.push(json!({ "at": c.at, "stream": c.stream, "bytes": bytes }));
            }
            let last = chunks.len();
            let page: Vec<_> = chunks.into_iter().skip(at).take(1).collect();
            let next = at + page.len();
            json_of(json!({ "chunks": page, "next": next.to_string(), "eof": next >= last }))
        }
        "events" => {
            let p: OfEvents = params(p)?;
            let mut cursor = p.cursor.unwrap_or_else(|| "0".into());
            let mut source = Launcher::events(host, Some(cursor.clone())).await?;
            let mut events = Vec::new();
            while let Some(event) = source.next().await {
                let event = event?;
                cursor.clone_from(&event.cursor);
                events.push(event);
            }
            json_of(json!({ "events": events, "cursor": cursor }))
        }
        "remove_home" => {
            let p: OfRemoval = params(p)?;
            let a = p.authority;
            let of = PosixIdentity {
                uid: a.uid,
                name: a.name,
                ..p.identity.clone()
            };
            let authority =
                HomeRemovalAuthority::for_deleted_user(&of, a.owner, a.request_id, a.issued_at);
            json_of(Launcher::remove_home(host, p.identity, authority, deadline).await?)
        }
        other => Err(Error::of(ErrorCode::LauncherUnavailable)
            .with("detail", format!("unknown_operation: {other}"))),
    }
}

/// The answer to one request, with its id.
async fn reply(host: Arc<FakeLauncher>, mut request: Value) -> Value {
    let id = request["id"].take();
    let until: Timestamp = serde_json::from_value(request["deadline"].take()).unwrap();
    let left = until.since(SystemClock.now());
    let deadline = Instant::now() + left;
    let operation = request["operation"].as_str().unwrap().to_owned();
    match work(&host, &operation, deadline, request["params"].take()).await {
        Ok(result) => json!({ "id": id, "result": result }),
        // It answers a status that it cannot give without an error.
        Err(e) if operation == "status" && !e.detail.contains_key("detail") => {
            json!({ "id": id, "result": { "variant": "Unknown", "why": e.message } })
        }
        Err(e) => {
            let detail = match e.detail.get("detail").and_then(Value::as_str) {
                Some(text) => text,
                None if e.detail.contains_key("deadline") => "deadline",
                None => "",
            };
            json!({ "id": id, "error": {
                "code": e.code, "message": e.message, "detail": detail,
            } })
        }
    }
}

/// Serves one process as a good backend. The answers come in any order.
async fn serve(mut peer: Peer, host: FakeHost) {
    let Some(hello) = peer.read().await else {
        return;
    };
    peer.send(json!({ "contract_version": 1, "features": ["of_a_later_version"], "x": 1 }))
        .await;
    let installation = serde_json::from_value(hello["installation_id"].clone()).unwrap();
    let host = Arc::new(host.launcher(hello["backend"].as_str().unwrap(), installation));
    let to = Arc::new(tokio::sync::Mutex::new(peer.to));
    while let Some(request) = read(&mut peer.from).await {
        let (host, to) = (host.clone(), to.clone());
        tokio::spawn(async move {
            let bytes = frame::encode(&reply(host, request).await).unwrap();
            let _ = to.lock().await.write_all(&bytes).await;
        });
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

/// AT-EXTN-03-4: the whole suite, over the wire, with nothing left out. Every
/// launcher of it is a process of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_extn_03_4_the_suite_passes_over_the_wire() {
    let mut place = Place::new();
    let mut subject = FakeSubject::new();
    let (listener, host) = (place.listener.take().unwrap(), subject.host.clone());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(Peer::of(stream), host.clone()));
        }
    });
    let (program, trust) = (place.program.clone(), Trust::of_a_test(&place.dir));
    let (times, to) = (place.times, place.to.clone());
    subject.way = Some((
        BackendKind::External,
        Box::new(move |id| launcher(&program, trust.clone(), times, to.clone(), id, &[])),
    ));
    let report = conformance::run_all(&subject).await;
    assert!(
        report
            .0
            .iter()
            .all(|(.., v)| *v == conformance::Verdict::Passed),
        "{report}"
    );
    assert!(place.restarts.as_mut().unwrap().try_recv().is_err());
}

/// AT-EXTN-03-4: a backend that claims too much fails the suite over the wire
/// as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_extn_03_4_a_false_claim_fails_the_suite() {
    let mut place = Place::new();
    let mut subject = FakeSubject::new();
    subject.host.violate(Protection::PeerIsolation);
    let (listener, host) = (place.listener.take().unwrap(), subject.host.clone());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(Peer::of(stream), host.clone()));
        }
    });
    let (program, trust) = (place.program.clone(), Trust::of_a_test(&place.dir));
    let (times, to) = (place.times, place.to.clone());
    subject.way = Some((
        BackendKind::External,
        Box::new(move |id| launcher(&program, trust.clone(), times, to.clone(), id, &[])),
    ));
    let verdict = conformance::run(&subject, "L16").await;
    assert!(matches!(verdict, conformance::Verdict::Failed(_)));
}

/// AT-EXTN-03-1, AT-EXTN-03-2: what the process gets: its arguments as they
/// were written, nothing of the environment of the server, another directory,
/// and a hello with the four facts that it needs.
#[tokio::test]
async fn at_extn_03_1_the_process_gets_nothing_of_the_server() {
    let place = Place::new();
    let seen = place.dir.join("seen");
    let script = std::fs::read_to_string(&place.program).unwrap();
    let (_, script) = script.split_once("\nexec").unwrap();
    place.write(&format!(
        "{{ pwd; env; ls -l /proc/$$/fd; printf '<%s>\\n' \"$@\"; }} > {}\nyes complaint | head -c 1000000 >&2\nexec{script}",
        seen.display(),
    ));
    let installation = InstallationId::new();
    let launcher = place.launcher(installation, &["a b", "$HOME", "*", ";id"]);
    assert_eq!(place.count(), 0, "it is started when it is needed");
    let asked = tokio::spawn(async move { launcher.contract_version().await });
    let mut peer = place.accept().await;
    let hello = peer.greet().await;
    assert_eq!(
        hello,
        json!({
            "contract_version": 1, "features": [], "backend": "host",
            "installation_id": installation, "agent_address": "/run/agent.sock",
            "agent_trust_anchor": "",
        })
    );
    assert_eq!(asked.await.unwrap().unwrap(), 1);
    let seen = std::fs::read_to_string(seen).unwrap();
    assert!(seen.starts_with("/\n"), "{seen}");
    assert!(seen.ends_with("<a b>\n<$HOME>\n<*>\n<;id>\n"), "{seen}");
    let names: Vec<_> = seen
        .lines()
        .filter(|l| !l.starts_with('<') && !l.contains("->"))
        .filter_map(|l| l.split_once('=').map(|(name, _)| name))
        .collect();
    // The last three are of the shell.
    let known = ["PATH", "LANG", "PWD", "SHLVL", "_", "OLDPWD"];
    assert!(names.iter().all(|n| known.contains(n)), "{names:?}");
}

/// AT-EXTN-03-1: a program that somebody else could have written, or that is
/// none, is never started, and is used as soon as it is right.
#[tokio::test]
async fn at_extn_03_1_an_untrusted_program_is_never_started() {
    let place = Place::new();
    let launcher = place.launcher(InstallationId::new(), &[]);
    let refused = async |what: &str| {
        let error = Launcher::capabilities(&*launcher).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherUnavailable, "{what}");
        assert!(error.message.contains(what), "{what}: {}", error.message);
        assert!(launcher.trusted().unwrap_err().contains(what));
        assert_eq!(place.count(), 0, "{what}");
    };
    mode(&place.program, 0o775);
    refused("backend can be written by its group or by others").await;
    mode(&place.program, 0o644);
    refused("backend cannot be executed").await;
    mode(&place.program, 0o755);
    mode(&place.dir, 0o777);
    refused("can be written by its group or by others").await;
    mode(&place.dir, 0o755);
    let kept = place.dir.join("kept");
    std::fs::rename(&place.program, &kept).unwrap();
    refused("backend cannot be read").await;
    std::fs::create_dir(&place.program).unwrap();
    refused("backend is not a file").await;
    std::fs::remove_dir(&place.program).unwrap();
    // A link is judged by the place that it stands in too.
    let open = place.dir.join("open");
    std::fs::create_dir(&open).unwrap();
    std::os::unix::fs::symlink(&kept, open.join("link")).unwrap();
    std::os::unix::fs::symlink(open.join("link"), &place.program).unwrap();
    mode(&open, 0o777);
    refused("open can be written by its group or by others").await;
    // The directory of a root that is not the account of the test.
    let of_root = Trust::of_root().program(&kept);
    if !rustix_is_root() {
        assert!(of_root.unwrap_err().contains("does not belong to root"));
    }

    mode(&open, 0o755);
    let object = object();
    let (status, ()) = tokio::join!(Launcher::status(&*launcher, object), async {
        let mut peer = place.accept().await;
        peer.greet().await;
        let (id, _) = peer.asked("status").await;
        peer.answer(&id, json!({ "variant": "Absent" })).await;
        // Until the answer was read.
        tokio::time::sleep(200 * MS).await;
    });
    assert_eq!(status.unwrap(), ObjectStatus::Absent);
}

fn rustix_is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid() == 0
}

fn object() -> ObjectRef {
    ObjectRef {
        backend: "host".into(),
        name: Handle::random().unwrap().object_name(1),
        nonce: "n-1".into(),
    }
}

/// What a good backend says about itself.
async fn able(change: impl FnOnce(&mut Value)) -> Value {
    let host = FakeHost::new(Arc::new(FakeClock::at(Timestamp::from_millis(0))));
    let host = host.launcher("host", InstallationId::new());
    let mut answer = work(&host, "capabilities", soon(), json!({}))
        .await
        .unwrap();
    change(&mut answer);
    answer
}

fn framed(body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
    [&len[..], body].concat()
}

/// A listing of one object as a page.
fn page(object: &ObjectRef, installation: InstallationId) -> Value {
    json!({
        "objects": [{
            "ref": object, "session_id": SessionId::new(), "generation": 1,
            "status": { "variant": "Unknown", "why": "" },
            "installation_id": installation, "start_mark": null, "created_at": null,
        }],
        "foreign": 0, "complete": true, "next": null,
    })
}

/// AT-EXTN-03-3: each hostile frame ends the process, every open call is
/// answered at once and none with a success, one restart is told with its
/// cause, and the next process starts from nothing and finds the objects.
#[tokio::test]
async fn at_extn_03_3_a_hostile_frame_ends_the_process() {
    // They get the ids of `capabilities`, `status` and a stop.
    type Attack = Box<dyn Fn(&[Value; 3], &Value) -> Vec<u8>>;
    let raw = |bytes: &[u8]| -> Attack {
        let bytes = bytes.to_vec();
        Box::new(move |_, _| bytes.clone())
    };
    let say = |f: fn(&[Value; 3], &Value) -> Value| -> Attack {
        Box::new(move |ids, able| frame::encode(&f(ids, able)).unwrap())
    };
    let attacks: Vec<(&str, Attack)> = vec![
        ("longer than 1 MiB", raw(&0x0010_0001_u32.to_be_bytes())),
        ("longer than 1 MiB", raw(b"Listening on port 80\n")),
        ("an empty frame", raw(&[0; 4])),
        ("not one JSON object", raw(&framed(b"\xff\xfe"))),
        ("not one JSON object", raw(&framed(b"[1]"))),
        ("not one JSON object", raw(&framed(b"{\"id\":1}{}"))),
        (
            "not one JSON object",
            raw(&framed(&b"{\"a\":".repeat(5000))),
        ),
        (
            "answers nothing",
            say(|_, _| json!({ "contract_version": 1, "features": [] })),
        ),
        (
            "is not open",
            say(|_, _| json!({ "id": 999, "result": null })),
        ),
        (
            "not one of a result and an error",
            say(|ids, _| json!({ "id": ids[2], "result": null, "error": null })),
        ),
        (
            "not one of a result and an error",
            say(|ids, _| json!({ "id": ids[2] })),
        ),
        (
            "no code of the Studio",
            say(
                |ids, _| json!({ "id": ids[2], "error": { "code": "backend.odd", "message": "" } }),
            ),
        ),
        (
            "with the code launcher.start_failed",
            say(
                |ids, _| json!({ "id": ids[2], "error": { "code": "launcher.start_failed", "message": "" } }),
            ),
        ),
        (
            "with the code launcher.unavailable",
            say(
                |ids, _| json!({ "id": ids[1], "error": { "code": "launcher.unavailable", "message": "" } }),
            ),
        ),
        (
            "answer to status is not a result",
            say(|ids, _| json!({ "id": ids[1], "result": { "variant": "Sleeping" } })),
        ),
        (
            "answer to stop is not a result",
            say(|ids, _| json!({ "id": ids[2], "result": { "done": true } })),
        ),
        (
            "answer to capabilities is not a result",
            say(|ids, able| {
                let mut able = able.clone();
                able["protections"]["a_tenth"] = able["protections"]["fs_isolation"].clone();
                json!({ "id": ids[0], "result": able })
            }),
        ),
        (
            "answer to capabilities is not a result",
            say(|ids, able| {
                let mut able = able.clone();
                able["protections"]["fs_isolation"]["established"] = "certain".into();
                json!({ "id": ids[0], "result": able })
            }),
        ),
        (
            "answer to capabilities is not a result",
            say(|ids, able| {
                let mut able = able.clone();
                able["protections"]
                    .as_object_mut()
                    .unwrap()
                    .remove("peer_isolation");
                json!({ "id": ids[0], "result": able })
            }),
        ),
        (
            "answer to capabilities is not a result",
            say(|ids, able| {
                let mut able = able.clone();
                able["kind"] = "systemd".into();
                json!({ "id": ids[0], "result": able })
            }),
        ),
        // Two answers to one request.
        (
            "is not open",
            Box::new(|ids, able| {
                let one = frame::encode(&json!({ "id": ids[0], "result": able })).unwrap();
                one.repeat(2)
            }),
        ),
    ];
    let able = able(|_| {}).await;
    let mut place = Place::new();
    let installation = InstallationId::new();
    let launcher = place.launcher(installation, &[]);
    let left = object();
    for (n, (cause, attack)) in attacks.iter().enumerate() {
        let calls = tokio::spawn({
            let (launcher, object) = (launcher.clone(), object());
            async move {
                let status = Launcher::status(&*launcher, object.clone());
                let stop = Launcher::stop(&*launcher, object, 5000 * MS, soon());
                tokio::join!(Launcher::capabilities(&*launcher), status, stop)
            }
        });
        let mut peer = place.accept().await;
        peer.greet().await;
        let mut ids = [Value::Null, Value::Null, Value::Null];
        for _ in 0..3 {
            let mut request = peer.read().await.unwrap();
            let at = match request["operation"].as_str().unwrap() {
                "capabilities" => 0,
                "status" => 1,
                _ => 2,
            };
            ids[at] = request["id"].take();
        }
        assert!(ids.iter().all(Value::is_u64));
        let began = Instant::now();
        peer.raw(&attack(&ids, &able)).await;
        assert!(peer.is_ended().await, "{n}: {cause}");
        let (capabilities, status, stop) = calls.await.unwrap();
        assert!(began.elapsed() < Duration::from_secs(4), "{n}: {cause}");
        // Only the first of two good answers is one.
        if n + 1 < attacks.len() {
            let error = capabilities.unwrap_err();
            assert_eq!(error.code, ErrorCode::LauncherUnavailable, "{cause}");
        }
        assert_eq!(stop.unwrap_err().code, ErrorCode::LauncherUnavailable);
        let ObjectStatus::Unknown { why } = status.unwrap() else {
            panic!("{n}: a status is known");
        };
        assert!(why.contains(cause), "{n}: {why} and not {cause}");

        // A half-read frame, an id or a request does not live on.
        let listing = tokio::spawn({
            let launcher = launcher.clone();
            async move {
                loop {
                    match Launcher::list(&*launcher, ListScope::Studio).await {
                        Ok(listing) => return listing,
                        Err(_) => tokio::time::sleep(5 * MS).await,
                    }
                }
            }
        });
        let mut next = place.accept().await;
        next.greet().await;
        let (id, _) = next.asked("list").await;
        assert_eq!(id, 1);
        next.answer(&id, page(&left, installation)).await;
        let listing = listing.await.unwrap();
        assert_eq!(listing.objects[0].reference, left);
        assert!(listing.complete);
        let told = place.restarted().await;
        assert_eq!((&*told.backend, told.contract_version), ("host", Some(1)));
        assert!(told.cause.contains(cause), "{n}: {}", told.cause);
        assert!(place.restarts.as_mut().unwrap().try_recv().is_err(), "{n}");

        // It ends as well, in the middle of a frame or between two, and the
        // next round has another one.
        next.raw(if n % 2 == 0 { &[0, 0] } else { &[] }).await;
        next.to.shutdown().await.unwrap();
        drop(next);
        let told = place.restarted().await;
        let how = if n % 2 == 0 {
            "middle"
        } else {
            "exit status: 7"
        };
        assert!(told.cause.contains(how), "{n}: {}", told.cause);
    }
}

/// AT-EXTN-03-3: a first frame that is no hello, none, and one of another
/// version. The last is not tried again.
#[tokio::test]
async fn at_extn_03_3_only_a_hello_opens_the_wire() {
    let mut place = Place::new();
    place.times.hello = 1000 * MS;
    let launcher = place.launcher(InstallationId::new(), &[]);
    let bad = [
        json!({ "id": 1, "result": null }),
        json!({ "contract_version": "1", "features": [] }),
        json!({ "contract_version": 1 }),
        json!({ "contract_version": 1, "features": [1] }),
        Value::Null,
    ];
    for (n, first) in bad.iter().enumerate() {
        let asked = tokio::spawn({
            let launcher = launcher.clone();
            async move { launcher.contract_version().await.unwrap_err() }
        });
        let mut peer = place.accept().await;
        peer.read().await.unwrap();
        if !first.is_null() {
            peer.send(first.clone()).await;
        }
        assert!(peer.is_ended().await);
        assert_eq!(asked.await.unwrap().code, ErrorCode::LauncherUnavailable);
        let told = place.restarted().await;
        assert_eq!(told.contract_version, None);
        let cause = if first.is_null() {
            "no hello in time"
        } else {
            "not a hello"
        };
        assert!(told.cause.contains(cause), "{n}: {}", told.cause);
    }
    let mut peer = place.accept().await;
    peer.read().await.unwrap();
    peer.send(json!({ "contract_version": 2, "features": [] }))
        .await;
    assert!(peer.is_ended().await);
    let count = place.count();
    let error = launcher.contract_version().await.unwrap_err();
    assert_eq!(error.code, ErrorCode::ExtensionVersionUnsupported);
    assert!(error.message.contains("contract_version 2"));
    let error = Launcher::capabilities(&*launcher).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    let status = Launcher::status(&*launcher, object()).await.unwrap();
    assert!(matches!(status, ObjectStatus::Unknown { .. }));
    tokio::time::sleep(300 * MS).await;
    assert_eq!(place.count(), count, "it was started again");
}

fn a_launch() -> (LaunchRequest, BootstrapMaterial) {
    let request = conformance::request(&FakeSubject::new(), InstallationId::new()).unwrap();
    let material = conformance::material(&request).unwrap();
    (request, material)
}

/// AT-EXTN-03-3: a passed deadline. One slow listing fails alone, the third
/// silent question in a row ends the process, and so does one start.
#[tokio::test]
async fn at_extn_03_3_a_passed_deadline_ends_what_it_has_to() {
    let mut place = Place::new();
    place.times.page = 300 * MS;
    place.times.question = 1500 * MS;
    let launcher = place.launcher(InstallationId::new(), &[]);
    let (request, material) = a_launch();
    let name = request.object_name.clone();
    let start = tokio::spawn({
        let launcher = launcher.clone();
        async move { Launcher::start(&*launcher, request, material, soon()).await }
    });
    let mut peer = place.accept().await;
    peer.greet().await;
    let (id, _) = peer.asked("capabilities").await;
    peer.answer(&id, able(|_| {}).await).await;
    let (start_id, _) = peer.asked("start").await;
    let listing = Launcher::list(&*launcher, ListScope::Studio).await;
    let error = listing.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    assert_eq!(error.detail["deadline"], true);
    // The late answer is dropped, and the start beside it goes on.
    let (list_id, _) = peer.asked("list").await;
    peer.answer(&list_id, json!({ "objects": "too late" }))
        .await;
    let made = json!({ "backend": "host", "name": name, "nonce": "n" });
    peer.answer(&start_id, made).await;
    assert_eq!(start.await.unwrap().unwrap().name, name);

    let silent = async || {
        let object = object();
        let status = Launcher::status(&*launcher, object).await.unwrap();
        assert!(matches!(status, ObjectStatus::Unknown { .. }), "{status:?}");
    };
    // An answer between them starts the count again.
    silent().await;
    silent().await;
    peer.asked("status").await;
    peer.asked("status").await;
    let (answer, ()) = tokio::join!(Launcher::status(&*launcher, object()), async {
        let (id, _) = peer.asked("status").await;
        peer.answer(&id, json!({ "variant": "Absent" })).await;
    });
    assert_eq!(answer.unwrap(), ObjectStatus::Absent);
    silent().await;
    silent().await;
    assert!(place.restarts.as_mut().unwrap().try_recv().is_err());
    silent().await;
    assert!(peer.is_ended().await);
    let told = place.restarted().await;
    assert!(
        told.cause.contains("3 questions in a row"),
        "{}",
        told.cause
    );

    let mut peer = place.accept().await;
    peer.greet().await;
    let (request, material) = a_launch();
    let start = async {
        launcher.contract_version().await.unwrap();
        Launcher::start(&*launcher, request, material, Instant::now() + 700 * MS).await
    };
    let beside = async {
        launcher.contract_version().await.unwrap();
        Launcher::delete(&*launcher, object(), soon()).await
    };
    let script = async {
        let able = able(|_| {}).await;
        loop {
            let mut request = peer.read().await.unwrap();
            match request["operation"].as_str().unwrap() {
                "capabilities" => peer.answer(&request["id"].take(), able.clone()).await,
                "start" => break,
                _ => {}
            }
        }
        assert!(peer.is_ended().await);
    };
    let (late, beside, ()) = tokio::join!(start, beside, script);
    let late = late.unwrap_err();
    assert_eq!(late.code, ErrorCode::LauncherStartFailed);
    assert_eq!(late.detail["deadline"], true);
    assert_eq!(beside.unwrap_err().code, ErrorCode::LauncherUnavailable);
    let told = place.restarted().await;
    assert!(told.cause.contains("start in time"), "{}", told.cause);
}

/// AT-EXTN-03-4: no answer of a backend allows what the Studio does not. A
/// launch that it says yes to is refused by what it says about itself.
#[tokio::test]
async fn at_extn_03_4_no_answer_widens_a_check() {
    let place = Place::new();
    let launcher = place.launcher(InstallationId::new(), &[]);
    let answer = able(|a| {
        let partial = json!({ "established": "partial", "evidence": "", "detail": "a part" });
        a["protections"]["private_listener"] = partial;
    })
    .await;
    let (request, material) = a_launch();
    let script = tokio::spawn(async move {
        let mut peer = place.accept().await;
        peer.greet().await;
        while let Some(mut request) = peer.read().await {
            // The launch itself never gets here.
            assert_eq!(request["operation"], "capabilities");
            peer.answer(&request["id"].take(), answer.clone()).await;
        }
        place
    });
    let found = Launcher::capabilities(&*launcher).await.unwrap();
    // It said that an attempt had shown this one.
    let network = &found.protections[&Protection::NetworkPolicy];
    assert_eq!(network.established, Established::Derived);
    let code = ErrorCode::LauncherProtectionMissing;
    let refusal = Launcher::validate(&*launcher, request.clone()).await;
    let refusal = refusal.unwrap_err();
    assert_eq!(refusal.code, code);
    assert!(refusal.message.contains("private_listener"));
    let refusal = Launcher::start(&*launcher, request, material, soon()).await;
    assert_eq!(refusal.unwrap_err().code, code);
    drop(launcher);
    let ended = tokio::time::timeout(Duration::from_secs(20), script).await;
    ended.expect("the process ends with its launcher").unwrap();
}

/// AT-EXTN-03-2: answers in another order reach their own callers, an error
/// keeps its code, its texts carry no secret, and a member that the backend
/// does not know is told by name.
#[tokio::test]
async fn at_extn_03_2_answers_find_their_callers() {
    let place = Place::new();
    let launcher = place.launcher(InstallationId::new(), &[]);
    let status = |name: ObjectRef| Launcher::status(&*launcher, name);
    let (a, b) = (object(), object());
    let secret = AgentSecretKind::Launch.random().unwrap();
    let script = async {
        let mut peer = place.accept().await;
        peer.greet().await;
        let one = peer.asked("status").await;
        let two = peer.asked("status").await;
        for (id, params) in [two, one] {
            let why = params["object"]["name"].clone();
            peer.answer(&id, json!({ "variant": "Unknown", "why": why }))
                .await;
        }
        let (id, _) = peer.asked("delete").await;
        let text = format!("the token was {}", secret.expose());
        let error = json!({ "code": "launcher.stop_failed", "message": text, "detail": text });
        peer.send(json!({ "id": id, "error": error })).await;
        for operation in ["status", "stop"] {
            let (id, _) = peer.asked(operation).await;
            let error = json!({ "code": "launcher.unavailable", "message": "no",
                "detail": "unknown_field: x" });
            peer.send(json!({ "id": id, "error": error })).await;
        }
        peer
    };
    let calls = async {
        let (one, two) = tokio::join!(status(a.clone()), status(b.clone()));
        for (answer, object) in [(one, &a), (two, &b)] {
            let why = object.name.to_string();
            assert_eq!(answer.unwrap(), ObjectStatus::Unknown { why });
        }
        let error = Launcher::delete(&*launcher, a.clone(), soon()).await;
        let error = error.unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherStopFailed);
        let text = format!("{error} {:?}", error.detail);
        assert!(!text.contains(secret.expose()), "{text}");
        let why = "unknown_field: x".to_owned();
        assert_eq!(
            status(a.clone()).await.unwrap(),
            ObjectStatus::Unknown { why: why.clone() }
        );
        let error = Launcher::stop(&*launcher, a.clone(), MS, soon()).await;
        let error = error.unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherUnavailable);
        assert_eq!(error.detail["detail"], why);
    };
    // The process lives until here.
    let (_peer, ()) = tokio::join!(script, calls);
}

/// AT-EXTN-03-2: pages are joined into one whole, and a page that is not whole
/// or does not come leaves none.
#[tokio::test]
async fn at_extn_03_2_pages_make_one_listing_and_one_log() {
    let mut place = Place::new();
    let clock = FakeClock::at(Timestamp::from_millis(1_700_000_000_000));
    let host = FakeHost::new(Arc::new(clock));
    let installation = InstallationId::new();
    let labels = |installation_id| Labels {
        installation_id,
        session_id: SessionId::new(),
        generation: 1,
    };
    let names: Vec<_> = (0..5).map(|_| object().name).collect();
    for name in &names {
        host.plant(name, labels(installation), None);
    }
    host.plant(&object().name, labels(InstallationId::new()), None);
    let launcher = place.launcher(installation, &[]);
    let listener = place.listener.take().unwrap();
    let served = host.clone();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve(Peer::of(stream), served).await;
    });
    let listing = Launcher::list(&*launcher, ListScope::Studio).await.unwrap();
    assert_eq!((listing.objects.len(), listing.foreign), (5, 1));
    assert!(listing.complete);

    let object = listing.objects[0].reference.clone();
    host.log_lines(&object.name, &["one", "two", "three"]);
    let all = async |query: LogQuery, most: usize| {
        let mut log = Launcher::logs(&*launcher, object.clone(), query)
            .await
            .unwrap();
        let mut text = String::new();
        for _ in 0..most {
            match log.next().await {
                Some(chunk) => text += str::from_utf8(&chunk.unwrap().bytes).unwrap(),
                None => return (text, log),
            }
        }
        (text, log)
    };
    let (text, _) = all(LogQuery::default(), 10).await;
    assert_eq!(text, "one\ntwo\nthree\n");
    let follow = LogQuery {
        follow: true,
        ..LogQuery::default()
    };
    let (text, mut log) = all(follow, 3).await;
    assert_eq!(text, "one\ntwo\nthree\n");
    host.log_lines(&object.name, &["one", "two", "three", "four"]);
    assert_eq!(log.next().await.unwrap().unwrap().bytes, b"four\n");
    host.vanish(&object.name);
    assert!(log.next().await.is_none(), "it ends with its object");

    let now = host.clock().now();
    let later = now.plus(Duration::from_secs(60));
    host.incomplete_listing(now, later, ListingMode::Partial);
    let listing = Launcher::list(&*launcher, ListScope::Studio).await;
    assert!(!listing.unwrap().complete);
    host.incomplete_listing(now, later, ListingMode::Error);
    let listing = Launcher::list(&*launcher, ListScope::Studio).await;
    assert_eq!(listing.unwrap_err().code, ErrorCode::LauncherUnavailable);
}

/// AT-EXTN-03-1: a program that ends at once is started again after a pause
/// that doubles, and nobody waits for it meanwhile.
#[tokio::test]
async fn a_program_that_ends_at_once_is_not_started_in_a_loop() {
    let mut place = Place::new();
    place.write("exit 1");
    place.times.pause = 100 * MS;
    place.times.longest_pause = 400 * MS;
    let launcher = place.launcher(InstallationId::new(), &[]);
    let calls = Arc::new(Mutex::new(0));
    let asking = tokio::spawn({
        let calls = calls.clone();
        async move {
            loop {
                let began = Instant::now();
                assert!(Launcher::capabilities(&*launcher).await.is_err());
                assert!(began.elapsed() < Duration::from_secs(5));
                *calls.lock().unwrap() += 1;
                tokio::time::sleep(MS).await;
            }
        }
    });
    let began = Instant::now();
    // 100, 200, 400 and 400 ms.
    for _ in 0..4 {
        let told = place.restarted().await;
        assert!(told.cause.contains("exit status: 1"), "{}", told.cause);
    }
    assert!(began.elapsed() >= 1000 * MS, "{:?}", began.elapsed());
    assert!(place.count() <= 5);
    assert!(*calls.lock().unwrap() > 10);
    asking.abort();
}
