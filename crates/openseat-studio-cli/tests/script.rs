//! Scripts that mean harm, against the worker of the real program
//! (AT-EXTN-02-3, NT-EXTN-01a, NT-EXTN-01b, X-20): each ends in time, with
//! its code and its cause, and nothing of it reaches the server.

use openseat_studio_server::script::{Scripts, Workers};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::scripted::{Context, Returned};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A worker is killed after two seconds, and this machine may be busy.
const LONGEST: Duration = Duration::from_secs(5);

fn workers() -> Workers {
    Workers::new(env!("CARGO_BIN_EXE_openseat-studio").into())
}

fn ctx() -> Context {
    Context {
        user: "ada".into(),
        groups: vec!["lab".into(), "team".into()],
        roles: vec!["user".into()],
        preset: "plain".into(),
        backend_kind: "systemd".into(),
        profile: "small".into(),
    }
}

async fn run(source: &str) -> Result<Returned, Error> {
    let began = Instant::now();
    let answer = workers().plan("theia", source, ctx()).await;
    assert!(
        began.elapsed() < LONGEST,
        "{:?}: {source:.200}",
        began.elapsed()
    );
    answer
}

fn body(lines: &str) -> String {
    format!("def plan(ctx):\n{lines}\n")
}

/// XTND-03: the six facts are there, and the answer comes back as it was
/// returned.
#[tokio::test]
async fn a_script_returns_what_it_decides() {
    let source = r#"
EDITORS = {"lab": "vim"}

def pick(groups):
    for g in groups:
        if g in EDITORS:
            return EDITORS[g]
    return "nano"

def plan(ctx):
    print("for", ctx.user)
    return {
        "cwd": "workspace" if ctx.backend_kind == "kubernetes" else "home",
        "env": {"EDITOR": pick(ctx.groups), "WHO": "/".join([ctx.user, ctx.preset, ctx.profile] + ctx.roles)},
        "activity": {"signals": ["user_input"]},
    }
"#;
    let returned = run(source).await.unwrap();
    assert_eq!(
        serde_json::Value::Object(returned),
        json!({
            "cwd": "home",
            "env": {"EDITOR": "vim", "WHO": "ada/plain/small/user"},
            "activity": {"signals": ["user_input"]},
        })
    );
}

/// XTND-04: whatever a script does to end its worker is one code. The cause
/// differs with the limit that is met first.
#[tokio::test]
async fn every_way_to_use_too_much_is_stopped() {
    let nested =
        |open: &str, close: &str, n: usize| format!("x = {}1{}\n", open.repeat(n), close.repeat(n));
    let deep =
        "    x = []\n    for i in range(200000):\n        x = [x]\n    return {'cwd': str(x)}";
    for (what, source) in [
        (
            "an endless loop",
            body("    for i in range(2000000000):\n        pass"),
        ),
        (
            "nested loops",
            body("    for i in range(100000):\n        for j in range(100000):\n            pass"),
        ),
        (
            "a long search",
            body("    s = 'a' * 20000000\n    return (s + 'b') in (s * 2)"),
        ),
        (
            "long replacements",
            body(
                "    s = 'ab' * 4000000\n    for i in range(900):\n        s = s.replace('ab', 'ba')",
            ),
        ),
        (
            "a huge integer",
            body("    x = 3\n    for i in range(60):\n        x = x * x\n    return x"),
        ),
        ("a huge list", body("    return len([0] * 2000000000)")),
        (
            "a huge list of a range",
            body("    return len(list(range(2000000000)))"),
        ),
        (
            "a doubling text",
            body("    s = 'a'\n    for i in range(60):\n        s = s + s"),
        ),
        (
            "a doubling list",
            body("    s = [1]\n    for i in range(60):\n        s = s + s"),
        ),
        (
            "copies of a dict",
            body(
                "    d = {}\n    for i in range(900000):\n        d[i] = i\n    return len([dict(d) for i in range(100)])",
            ),
        ),
        ("recursion", body("    return plan(ctx)")),
        (
            "recursion of a lambda",
            body("    f = lambda g, n: g(g, n + 1)\n    return f(f, 0)"),
        ),
        ("brackets in brackets", nested("[", "]", 30000)),
        ("signs on signs", nested("- ", "", 30000)),
        ("a deep value", body(deep)),
        (
            "a flood of prints",
            body("    for i in range(900000):\n        print('x' * 1000)"),
        ),
        (
            "a long source",
            format!("{}#{}", body("    return {}"), "x".repeat(64 * 1024)),
        ),
        (
            "a long answer",
            body("    return {'env': {'A': 'x' * 70000}}"),
        ),
        (
            "many answers",
            body("    return {'env': {str(i): '' for i in range(20000)}}"),
        ),
        (
            "a deep answer",
            body("    return {'a': {'b': {'c': {'d': {}}}}}"),
        ),
        (
            "an answer in itself",
            body("    x = []\n    x.append(x)\n    return {'command': x}"),
        ),
    ] {
        let error = run(&source).await.err();
        let error = error.unwrap_or_else(|| panic!("{what} was allowed"));
        assert_eq!(
            error.code,
            ErrorCode::ScriptLimitExceeded,
            "{what}: {error:?}"
        );
        assert!(error.detail["cause"].is_string(), "{what}: {error:?}");
        assert!(!error.message.contains("range"), "{what}: {error:?}");
    }
}

/// NT-EXTN-01a: no module, no file, no clock and no network has a name.
#[tokio::test]
async fn a_script_reaches_nothing_outside() {
    for load in [
        "load('other.star', 'x')\ndef plan(ctx):\n    return {}\n",
        "load('/etc/passwd', 'x')\n",
        "load('@std//:json', 'json')\ndef plan(ctx):\n    return {}\n",
    ] {
        let error = run(load).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::ScriptLoadRefused, "{load}");
    }
    for call in [
        "open('/etc/passwd')",
        "read('/etc/passwd')",
        "eval('1')",
        "exec('1')",
        "__import__('os')",
        "time()",
        "json.encode({})",
        "ctx.home",
        "ctx.workspace",
        "getattr(ctx, 'token')",
        "breakpoint()",
    ] {
        let error = run(&body(&format!("    x = {call}\n    return {{}}"))).await;
        assert_eq!(
            error.unwrap_err().code,
            ErrorCode::ScriptEvaluationFailed,
            "{call}"
        );
    }
}

/// XTND-03: a script that fails, or that answers something else, does not
/// leave the start to its definition alone. Nobody but the log hears what it
/// says.
#[tokio::test]
async fn an_answer_that_is_none_is_refused() {
    for source in [
        "x = 1\n".to_owned(),
        "plan = {'cwd': 'home'}\n".to_owned(),
        "def plan():\n    return {}\n".to_owned(),
        "def plan(ctx)\n    return {}\n".to_owned(),
        "for i in range(3):\n    pass\n".to_owned(),
        body("    fail('hunter2')"),
        body("    fail('Heap memory limit')"),
        body("    return 1 // 0"),
        body("    return None"),
        body("    return ['a']"),
        body("    return struct(cwd='home')"),
        body("    return {1: 'a'}"),
        body("    return {'cwd': plan}"),
        body("    return {'cwd': 1.5}"),
        body("    return {'cwd': 99999999999999999999}"),
        body("    ctx.user = 'root'\n    return {}"),
        body("    ctx.groups.clear()\n    return 1"),
    ] {
        let error = run(&source).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::ScriptEvaluationFailed, "{source}");
        let told = format!("{} {:?}", error.message, error.detail);
        assert!(!told.contains("hunter2"), "{told}");
    }
}

/// Many starts at once share a few workers. Good ones among bad ones get
/// their answer or, where the queue is too long, a refusal that is not held
/// against the script.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_scripts_at_once_take_turns() {
    let workers = Arc::new(workers());
    let good = body("    return {'cwd': 'home'}");
    let harmful = body("    s = 'a' * 20000000\n    return (s + 'b') in (s * 2)");
    let began = Instant::now();
    let all = (0..60).map(|n| {
        let (workers, bad) = (workers.clone(), n % 3 == 0);
        let source = if bad { &harmful } else { &good }.clone();
        tokio::spawn(async move { (bad, workers.plan("theia", &source, ctx()).await) })
    });
    let all: Vec<_> = all.collect();
    let mut answered = 0;
    for one in all {
        let (bad, answer) = one.await.unwrap();
        match answer {
            Ok(_) => {
                assert!(!bad);
                answered += 1;
            }
            Err(error) => {
                assert_eq!(error.code, ErrorCode::ScriptLimitExceeded);
                assert!(bad || error.detail.contains_key("undecided"), "{error:?}");
            }
        }
    }
    assert!(answered > 0);
    // Nobody waits longer than for a turn and for one worker.
    assert!(
        began.elapsed() < Duration::from_secs(9),
        "{:?}",
        began.elapsed()
    );
    assert!(workers.plan("theia", &good, ctx()).await.is_ok());
}

/// The worker has nothing of the server: no variable, no descriptor and no
/// directory of it, and it takes no other input than its task.
#[test]
fn a_worker_that_is_told_nothing_answers_nothing() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    for input in [
        &b""[..],
        b"\0\0\0\x02{}",
        b"\xff\xff\xff\xff",
        b"\0\0\0\x02{}{}",
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_openseat-studio"))
            .arg("script-worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success() && out.stdout.is_empty(), "{input:?}");
    }
}
