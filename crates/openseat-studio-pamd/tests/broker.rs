//! The broker over a real socket with its real supervisor. A shell script
//! stands in the place of the process that asks PAM; the tests against PAM
//! itself are in `tests/e2e/`, on a host with the installed package.

use openseat_studio_pamd::broker::Broker;
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::pamd::{Authenticated, Config, Reply};
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

/// A socket of its own, and the task that serves it.
struct Running {
    path: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

fn start(peer: u32, config: Config, script: &str) -> Running {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("pamd-{}-{n}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    let broker = Broker {
        config,
        peer,
        supervisor: vec![
            env!("CARGO_BIN_EXE_openseat-studio-pamd").into(),
            "supervise".into(),
        ],
        checker: ["bash", "-c", script].map(OsString::from).into(),
    };
    let task = tokio::spawn(async move { broker.serve(listener).await.unwrap() });
    Running { path, task }
}

fn quick() -> Config {
    Config {
        deadline: openseat_studio_types::units::Duration::secs(2),
        ..Config::default()
    }
}

fn frame(body: &str) -> Vec<u8> {
    let mut bytes = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    bytes.extend(body.as_bytes());
    bytes
}

const PING: &str = r#"{"op":"ping"}"#;
const ASK: &str =
    r#"{"op":"authenticate","user":"ada","password":"right","client_address":"192.0.2.7"}"#;

const CHECK: &str = r#"{"op":"check_account","user":"ada"}"#;

impl Running {
    async fn send(&self, bytes: &[u8]) -> UnixStream {
        let mut stream = UnixStream::connect(&self.path).await.unwrap();
        // The broker may close before it has read all.
        let _ = stream.write_all(bytes).await;
        stream
    }

    /// Everything that the broker says to one request.
    async fn ask(&self, body: &str) -> String {
        text(self.send(&frame(body)).await).await
    }
}

async fn text(mut stream: UnixStream) -> String {
    let mut bytes = Vec::new();
    // A connection that is closed with bytes unread ends in an error.
    let _ = stream.read_to_end(&mut bytes).await;
    if bytes.is_empty() {
        return String::new();
    }
    let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
    assert_eq!(len, bytes.len() - 4, "one frame and nothing after it");
    String::from_utf8(bytes[4..].to_vec()).unwrap()
}

/// A script that says the reply and what it does before.
fn says(before: &str, reply: &Reply) -> String {
    let octal: String = (reply.encode().unwrap().iter())
        .map(|b| format!("\\{b:03o}"))
        .collect();
    format!("{before}\nprintf '{octal}'")
}

fn ada() -> Reply {
    Reply::Authenticated(Authenticated {
        uid: 1500,
        name: "ada".into(),
        gid: 1500,
        groups: vec!["ada".into(), "people".into()],
    })
}

/// A number of seconds that only the processes of one test sleep.
fn nap(test: u32) -> String {
    format!("7{}.{test}", std::process::id())
}

/// How many processes have the text in their arguments.
fn processes_with(text: &str) -> usize {
    let dirs = std::fs::read_dir("/proc").unwrap().flatten();
    dirs.filter(|d| d.file_name().to_string_lossy().parse::<u32>().is_ok())
        .filter_map(|d| std::fs::read(d.path().join("cmdline")).ok())
        .filter(|args| String::from_utf8_lossy(args).contains(text))
        .count()
}

async fn gone(text: &str) {
    let end = Instant::now() + Duration::from_secs(1);
    while processes_with(text) > 0 {
        assert!(Instant::now() < end, "a process of the request is left");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

const UNAVAILABLE: &str = r#"{"result":"identity.directory_unavailable"}"#;
const TIMEOUT: &str = r#"{"result":"auth.pam_timeout"}"#;
const PONG: &str = r#"{"result":"ok"}"#;

/// AT-AUTH-03-1, the part of the broker.
#[tokio::test]
async fn a_right_password_gives_five_members_and_not_too_soon() {
    let script = says("grep -q '\"password\":\"right\"' || exit 1", &ada());
    let broker = start(me(), quick(), &script);
    let started = Instant::now();
    let answer: serde_json::Value = serde_json::from_str(&broker.ask(ASK).await).unwrap();
    assert!(started.elapsed() >= Duration::from_millis(500));
    let expected = serde_json::json!({
        "result": "ok", "uid": 1500, "name": "ada", "gid": 1500, "groups": ["ada", "people"]
    });
    assert_eq!(answer, expected);
}

/// AT-AUTH-03-14, the part of the broker: the process that asks PAM gets the
/// name alone, and the answer is `result` alone and waits for nothing.
#[tokio::test]
async fn an_account_is_checked_without_a_password() {
    let only_the_name = r#"[ "$(tail -c +5)" = '{"account":{"user":"ada"}}' ] || exit 1"#;
    let expired = Reply::Refused(ErrorCode::IdentityAccountExpired);
    for (reply, answer) in [
        (Reply::Pong, PONG),
        (expired, r#"{"result":"identity.account_expired"}"#),
    ] {
        let broker = start(me(), quick(), &says(only_the_name, &reply));
        assert_eq!(broker.ask(CHECK).await, answer);
    }
    let broker = start(me(), quick(), "kill -SYS $$");
    assert_eq!(broker.ask(CHECK).await, UNAVAILABLE);
    let nap = nap(6);
    let broker = start(me(), quick(), &format!("sleep {nap}"));
    assert_eq!(broker.ask(CHECK).await, TIMEOUT);
    gone(&nap).await;
}

/// AT-AUTH-03-5: the list of operations is closed, and a bad frame gets no
/// answer. The broker still serves afterwards.
#[tokio::test]
async fn only_three_operations_exist() {
    let broker = start(me(), quick(), "exit 1");
    assert_eq!(broker.ask(PING).await, PONG);
    let refused = r#"{"result":"pamd.bad_request"}"#;
    assert_eq!(broker.ask(r#"{"op":"read_shadow"}"#).await, refused);
    let long = ASK.replace("ada", &"x".repeat(65));
    for bad in ["", "[]", "{}", r#"{"op":"ping","x":1}"#, "\u{0}", &long] {
        assert_eq!(broker.ask(bad).await, "", "{bad:?}");
    }
    let too_long = broker.send(&0x0010_0001_u32.to_be_bytes()).await;
    assert_eq!(text(too_long).await, "");
    assert_eq!(broker.ask(PING).await, PONG);
}

/// AT-AUTH-03-5 and AT-AUTH-03-10: whoever is not the configured peer is not
/// read at all, but root gets an answer to a ping and to nothing else.
#[tokio::test]
async fn another_peer_is_refused_and_root_may_ping() {
    let marker = std::env::temp_dir().join(format!("pamd-asked-{}", std::process::id()));
    let script = says(&format!("touch {}", marker.display()), &ada());
    let broker = start(me() + 1, quick(), &script);
    let expected = if me() == 0 { PONG } else { "" };
    assert_eq!(broker.ask(PING).await, expected);
    for other in [ASK, CHECK, r#"{"op":"read_shadow"}"#] {
        assert_eq!(broker.ask(other).await, "", "{other}");
    }
    assert!(!marker.exists(), "PAM was asked");
}

/// AT-AUTH-03-3: at the deadline the answer comes, and nothing of the
/// request is left, whatever session it moved to.
#[tokio::test]
async fn a_module_that_hangs_ends_at_the_deadline() {
    let nap = nap(1);
    let script = format!(
        "for i in 1 2 3; do
            setsid setsid bash -c 'trap \"\" TERM HUP; sleep {nap} & wait; sleep {nap}' &
        done
        sleep {nap}"
    );
    let broker = start(me(), quick(), &script);
    let started = Instant::now();
    assert_eq!(broker.ask(ASK).await, TIMEOUT);
    let took = started.elapsed();
    assert!(
        took >= Duration::from_secs(2) && took < Duration::from_secs(4),
        "{took:?}"
    );
    gone(&nap).await;
    assert_eq!(broker.ask(PING).await, PONG);
}

/// A program that a module leaves behind ends with the request, and the
/// answer does not wait for it.
#[tokio::test]
async fn what_a_module_leaves_behind_is_ended() {
    let nap = nap(2);
    let script = says(&format!("setsid sleep {nap} & sleep 0.1"), &ada());
    let broker = start(me(), quick(), &script);
    let started = Instant::now();
    assert!(broker.ask(ASK).await.contains(r#""uid":1500"#));
    assert!(started.elapsed() < Duration::from_secs(2));
    gone(&nap).await;
}

/// AT-AUTH-03-13: a process that a signal ends, and one that says nonsense.
#[tokio::test]
async fn no_result_is_no_judgement_of_the_password() {
    for script in [
        "kill -SYS $$",
        "exit 0",
        "echo hello there",
        "printf '\\0\\0\\0\\2{}'",
    ] {
        let broker = start(me(), quick(), script);
        let started = Instant::now();
        assert_eq!(broker.ask(ASK).await, UNAVAILABLE, "{script}");
        assert!(started.elapsed() >= Duration::from_millis(500), "{script}");
        assert_eq!(broker.ask(PING).await, PONG);
    }
}

/// The server closes the connection: nobody waits, so the request ends.
#[tokio::test]
async fn a_request_that_is_taken_back_ends() {
    let config = Config {
        max_concurrent: 1,
        deadline: openseat_studio_types::units::Duration::secs(15),
        ..Config::default()
    };
    let nap = nap(3);
    let broker = start(me(), config, &format!("sleep {nap}"));
    let stream = broker.send(&frame(ASK)).await;
    while processes_with(&nap) < 2 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(stream);
    gone(&nap).await;
    // Its place is free again.
    let _again = broker.send(&frame(ASK)).await;
    let end = Instant::now() + Duration::from_secs(5);
    while processes_with(&nap) < 2 {
        assert!(Instant::now() < end, "the place is not free");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The check of an account belongs to the start of a session. It finds a
/// place while sign-ins hang, and those that wait for one are not in its way.
#[tokio::test]
async fn sign_ins_leave_a_place_for_the_check() {
    let nap = nap(7);
    let script = format!(
        "grep -q account && {{ {}; exit; }}; sleep {nap}",
        says("", &Reply::Pong).trim()
    );
    let broker = start(me(), Config::default(), &script);
    let mut waiting = Vec::new();
    for _ in 0..8 {
        waiting.push(broker.send(&frame(ASK)).await);
    }
    while processes_with(&format!("sleep\0{nap}")) < 3 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let started = Instant::now();
    assert_eq!(broker.ask(CHECK).await, PONG);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(processes_with(&format!("sleep\0{nap}")), 3);
}

/// Who leaves while it waits for a place takes none.
#[tokio::test]
async fn a_request_that_waits_can_be_taken_back() {
    let config = Config {
        max_concurrent: 1,
        ..quick()
    };
    let marker = std::env::temp_dir().join(format!("pamd-ran-{}", std::process::id()));
    let broker = start(
        me(),
        config,
        &says(
            &format!("echo x >> {}; sleep 0.7", marker.display()),
            &ada(),
        ),
    );
    let first = broker.send(&frame(ASK)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(broker.send(&frame(ASK)).await);
    assert!(text(first).await.contains("1500"));
    assert!(broker.ask(ASK).await.contains("1500"));
    let ran = std::fs::read_to_string(&marker).unwrap();
    let _ = std::fs::remove_file(&marker);
    assert_eq!(ran.lines().count(), 2);
}

/// AT-AUTH-03-11: no more ask PAM at once than the limit says. A place is
/// free when nothing of the request before is left.
#[tokio::test]
async fn connections_past_the_limit_wait() {
    let config = Config {
        max_concurrent: 1,
        ..quick()
    };
    let broker = start(me(), config, &says("sleep 0.7", &ada()));
    let started = Instant::now();
    let (a, b, c) = tokio::join!(broker.ask(ASK), broker.ask(ASK), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        broker.ask(PING).await
    });
    assert!(a.contains("1500") && b.contains("1500"));
    assert_eq!(c, PONG);
    assert!(started.elapsed() >= Duration::from_millis(1400));
}

#[tokio::test]
async fn the_password_is_in_no_command_line() {
    let (nap, password) = (nap(4), format!("marker-{}", std::process::id()));
    let broker = start(me(), quick(), &says(&format!("sleep 0.3 # {nap}"), &ada()));
    let ask = ASK.replace("right", &password);
    let (answer, seen) = tokio::join!(broker.ask(&ask), async {
        while processes_with(&nap) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        processes_with(&password)
    });
    assert!(answer.contains("1500"));
    assert_eq!(seen, 0);
}

/// A frame that is not whole after 5 seconds. The clock of the test runs.
#[tokio::test(start_paused = true)]
async fn a_slow_frame_ends_the_connection() {
    let broker = start(me(), quick(), "exit 1");
    let started = tokio::time::Instant::now();
    let stream = broker.send(&frame(ASK)[..20]).await;
    assert_eq!(text(stream).await, "");
    assert_eq!(started.elapsed().as_secs(), 5);
}

/// The supervisor is not told to end, it sees that the parent is gone.
#[test]
fn a_request_ends_with_the_parent() {
    use std::io::Write;
    let nap = nap(5);
    let mut supervisor = std::process::Command::new(env!("CARGO_BIN_EXE_openseat-studio-pamd"))
        .args(["supervise", "60000", "sleep", &nap])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut to = supervisor.stdin.take().unwrap();
    to.write_all(&frame("{}")).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(supervisor.try_wait().unwrap().is_none());
    drop(to);
    assert!(supervisor.wait().unwrap().success());
    assert_eq!(processes_with(&nap), 0);
}
