//! The client as a person runs it: the built program against a small HTTP
//! server that answers what a test tells it.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

const SESSION: &str = "01920000-0000-7000-8000-000000000001";
const USER: &str = "01920000-0000-7000-8000-000000000002";
const TOKEN: &str = "oss_AbCdEfGh_0123456789012345678901234567890123456789012";

/// What the program sent.
#[derive(Clone, Debug)]
struct Seen {
    line: String,
    authorization: Option<String>,
    body: String,
}

/// An answer: a status, a body and more header lines. Status 0 closes the
/// connection without one.
type Reply = (u16, String, &'static str);

fn ok(body: &Value) -> Reply {
    (200, body.to_string(), "")
}

fn problem(status: u16, code: &str) -> Reply {
    let body = json!({
        "type": format!("/errors/{code}"), "title": "t", "status": status, "detail": "d",
        "code": code, "fault": "caller", "request_id": SESSION, "details": {"backend": "host"},
    });
    (status, body.to_string(), "")
}

struct Studio {
    address: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    dir: PathBuf,
}

impl Studio {
    /// Answers the requests in their order, and with 418 after the last.
    fn with(replies: Vec<Reply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let kept = seen.clone();
        std::thread::spawn(move || {
            let mut replies = replies.into_iter();
            for stream in listener.incoming() {
                let next = replies.next().unwrap_or((418, String::new(), ""));
                answer(stream.unwrap(), next, &kept);
            }
        });
        let dir = std::env::temp_dir().join(format!("studio-client-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        Self { address, seen, dir }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_openseat-studio"));
        command
            .args(args)
            .env_clear()
            .env("OPENSEAT_STUDIO_CONFIG_DIR", &self.dir)
            .env("OPENSEAT_STUDIO_SERVER", &self.address)
            .stdin(Stdio::null());
        command
    }

    /// Runs with a held token.
    fn run(&self, args: &[&str]) -> Output {
        let mut command = self.command(args);
        command.env("OPENSEAT_STUDIO_TOKEN", TOKEN);
        command.output().unwrap()
    }

    /// Runs as at a terminal, where a read is shown for a person.
    fn at_a_terminal(&self, args: &[&str]) -> Output {
        let line = [&[env!("CARGO_BIN_EXE_openseat-studio")], args].concat();
        let mut command = Command::new("script");
        command
            .args(["-qec", &line.join(" "), "/dev/null"])
            .env("OPENSEAT_STUDIO_CONFIG_DIR", &self.dir)
            .env("OPENSEAT_STUDIO_SERVER", &self.address)
            .env("OPENSEAT_STUDIO_TOKEN", TOKEN)
            .stdin(Stdio::null());
        command.output().unwrap()
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn credentials(&self) -> PathBuf {
        self.dir.join("credentials")
    }
}

impl Drop for Studio {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn answer(stream: TcpStream, (status, body, headers): Reply, seen: &Mutex<Vec<Seen>>) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let (mut authorization, mut length) = (None, 0);
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).unwrap();
        let Some((name, value)) = header.trim().split_once(':') else {
            break;
        };
        match name.to_ascii_lowercase().as_str() {
            "authorization" => authorization = Some(value.trim().to_owned()),
            "content-length" => length = value.trim().parse().unwrap(),
            _ => {}
        }
    }
    let mut sent = vec![0; length];
    reader.read_exact(&mut sent).unwrap();
    // It is noted before the answer, so that a test which has the answer
    // finds the request.
    seen.lock().unwrap().push(Seen {
        line: line.trim().to_owned(),
        authorization,
        body: String::from_utf8(sent).unwrap(),
    });
    if status != 0 {
        write!(
            reader.get_mut(),
            "HTTP/1.1 {status} x\r\ncontent-length: {}\r\nconnection: close\r\n{headers}\r\n{body}",
            body.len()
        )
        .unwrap();
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn status(output: &Output) -> i32 {
    output.status.code().unwrap()
}

fn session() -> Value {
    json!({
        "id": SESSION, "handle": "abcdefghijkl2345", "owner": USER, "session_type": "terminal",
        "environment": {"kind": "preset", "name": "python"}, "resource_profile": "small",
        "backend": "host", "identity_source": "host", "home": {"kind": "user"},
        "state": "running", "reason": {"code": "ready", "detail": "", "text": "Ready."},
        "generation": 1, "intent": "none", "created_at": "2026-01-02T03:04:05.000Z",
        "state_changed_at": "2026-01-02T03:04:05.000Z",
    })
}

/// AT-INTF-05-1: a read prints the form of the API unchanged, also members
/// that this program does not know.
#[test]
fn a_read_prints_the_answer_of_the_api_unchanged() {
    let mut body = session();
    body["of_a_later_release"] = json!({"x": [1]});
    let studio = Studio::with(vec![ok(&body); 3]);
    for args in [
        &["session", "get", SESSION][..],
        &["session", "get", SESSION, "--json"],
        &["--output", "json", "session", "get", SESSION],
    ] {
        let output = studio.run(args);
        assert_eq!(status(&output), 0, "{}", text(&output.stderr));
        assert_eq!(text(&output.stdout), format!("{body}\n"));
    }
    let seen = studio.seen();
    assert_eq!(
        seen[0].line,
        format!("GET /api/v1/sessions/{SESSION} HTTP/1.1")
    );
    let bearer = format!("Bearer {TOKEN}");
    assert_eq!(seen[0].authorization, Some(bearer));
}

/// SESS-10: the owner keeps a session.
#[test]
fn a_session_is_kept() {
    let studio = Studio::with(vec![ok(&session())]);
    let output = studio.run(&["session", "keep-alive", SESSION]);
    assert_eq!(status(&output), 0, "{}", text(&output.stderr));
    let line = format!("POST /api/v1/sessions/{SESSION}/keep-alive HTTP/1.1");
    assert_eq!(studio.seen()[0].line, line);
}

/// The options of a list are the members of its query, and one page is one
/// request.
#[test]
fn a_list_sends_its_filters_and_reads_one_page() {
    let page = json!({"items": [session()], "next_cursor": "abc"});
    let studio = Studio::with(vec![ok(&page), ok(&page)]);
    let sessions = "session list --state running --state failed --session-type code-server --limit 1 --cursor a=b";
    let events = "audit list --kind session.launched --since 2026-01-02T03:04:05.000Z --order asc";
    for line in [sessions, events] {
        let output = studio.run(&line.split(' ').collect::<Vec<_>>());
        assert_eq!(status(&output), 0, "{}", text(&output.stderr));
    }
    let seen = studio.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(
        seen[0].line,
        "GET /api/v1/sessions?state=running&state=failed&session_type=code-server&cursor=a%3Db&limit=1 HTTP/1.1"
    );
    assert_eq!(
        seen[1].line,
        "GET /api/v1/audit-events?kind=session.launched&since=2026-01-02T03%3A04%3A05.000Z&order=asc HTTP/1.1"
    );
}

/// A change reports to a person unless JSON is asked for.
#[test]
fn a_change_reports_to_a_person() {
    let started = (202, session().to_string(), "");
    let studio = Studio::with(vec![started.clone(), started, (204, String::new(), "")]);
    let start = "session start --preset python --backend host";
    let start: Vec<&str> = start.split(' ').collect();
    let output = studio.run(&start);
    assert_eq!(status(&output), 0, "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains("running"));
    assert!(serde_json::from_slice::<Value>(&output.stdout).is_err());
    let output = studio.run(&[&start[..], &["--json"]].concat());
    assert_eq!(text(&output.stdout), format!("{}\n", session()));
    let sent: Value = serde_json::from_str(&studio.seen()[0].body).unwrap();
    assert_eq!(
        sent,
        json!({"environment": {"kind": "preset", "name": "python"}, "backend": "host"})
    );
    let output = studio.run(&["auth", "end-session", SESSION]);
    assert_eq!(status(&output), 0);
    let path = format!("DELETE /api/v1/sign-in-sessions/{SESSION} HTTP/1.1");
    assert_eq!(studio.seen()[2].line, path);
}

/// AT-INTF-05-3: the status of each kind of refusal, with the problem body
/// unchanged on standard error and nothing on standard output.
#[test]
fn a_refusal_keeps_its_body_and_has_its_status() {
    for (http, code, expected) in [
        (401, "auth.invalid_token", 3),
        (403, "auth.insufficient_scope", 3),
        (403, "auth.reauth_required", 3),
        (403, "access.denied", 3),
        (409, "session.limit_reached", 1),
        (500, "internal.unexpected", 1),
        (409, "of_a.later_release", 1),
    ] {
        let reply = problem(http, code);
        let studio = Studio::with(vec![reply.clone(), reply.clone()]);
        let output = studio.run(&["session", "resume", SESSION, "--json"]);
        assert_eq!(status(&output), expected, "{code}");
        assert_eq!(text(&output.stdout), "");
        let shown: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(shown, serde_json::from_str::<Value>(&reply.1).unwrap());
        let output = studio.run(&["session", "resume", SESSION]);
        let error = text(&output.stderr);
        assert!(error.contains(code), "{error}");
        assert!(error.contains("error explain"), "{error}");
        assert_eq!(text(&output.stdout), "");
        assert_eq!(studio.seen().len(), 2, "no request is repeated");
    }
}

/// CLI-04: status 4, and a change without an answer has no known outcome.
#[test]
fn a_server_that_does_not_answer_is_said_to_be_so() {
    let studio = Studio::with(vec![(0, String::new(), ""), (0, String::new(), "")]);
    let output = studio.run(&["session", "stop", SESSION]);
    assert_eq!(status(&output), 4);
    assert!(text(&output.stderr).contains("outcome is not known"));
    let output = studio.run(&["session", "get", SESSION]);
    assert_eq!(status(&output), 4);
    assert!(!text(&output.stderr).contains("outcome is not known"));
    // A port that nobody listens on. Nothing left this computer.
    let gone = TcpListener::bind("127.0.0.1:0").unwrap().local_addr();
    let output = studio
        .command(&["session", "stop", SESSION])
        .env(
            "OPENSEAT_STUDIO_SERVER",
            format!("http://{}", gone.unwrap()),
        )
        .env("OPENSEAT_STUDIO_TOKEN", TOKEN)
        .output()
        .unwrap();
    assert_eq!(status(&output), 4);
    assert!(!text(&output.stderr).contains("outcome is not known"));
    // A page of something in between is no answer of a Studio.
    let studio = Studio::with(vec![(502, "<html>".into(), "")]);
    assert_eq!(status(&studio.run(&["whoami"])), 4);
}

/// The token reaches no host but the one that was named.
#[test]
fn a_redirect_is_not_followed() {
    let other = Studio::with(vec![ok(&json!({}))]);
    let to: &'static str = Box::leak(format!("location: {}/x\r\n", other.address).into());
    let studio = Studio::with(vec![(307, String::new(), to)]);
    let output = studio.run(&["whoami"]);
    assert_eq!(status(&output), 4);
    assert!(other.seen().is_empty());
}

/// AT-INTF-05-2: without a terminal, a destructive command needs --yes and
/// sends nothing.
#[test]
fn a_destructive_command_is_not_done_without_a_yes() {
    let studio = Studio::with(vec![(204, String::new(), ""); 2]);
    for args in [
        &["session", "delete", SESSION][..],
        &["session", "force-delete", SESSION],
        &["session", "revoke-agent", SESSION],
        &["token", "revoke", "AbCdEfGh"],
        &["port", "unshare", SESSION],
        &["user", "disable", "ada"],
        &["user", "delete", "ada"],
    ] {
        let output = studio.run(args);
        assert_eq!(status(&output), 2, "{args:?}: {}", text(&output.stderr));
        assert!(text(&output.stderr).contains("--yes"), "{args:?}");
        assert_eq!(text(&output.stdout), "");
    }
    assert!(studio.seen().is_empty());
    let output = studio.run(&["session", "delete", SESSION, "--yes"]);
    assert_eq!(status(&output), 0);
    assert!(text(&output.stderr).contains(SESSION), "it is named");
    // An id that begins with a hyphen stands after two of them.
    let output = studio.run(&["token", "revoke", "--yes", "--", "-bCdEfGh"]);
    assert_eq!(status(&output), 0, "{}", text(&output.stderr));
    let seen = studio.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].line, "DELETE /api/v1/tokens/-bCdEfGh HTTP/1.1");
}

/// The link of a share is printed once, to the one who made it.
#[test]
fn a_port_is_shared_and_its_link_is_shown() {
    let link = "https://x-p8080.example.net/link/secret";
    let answer = json!({
        "id": SESSION, "session": SESSION, "generation": 1, "port": 8080,
        "audience": "public_link", "created_at": "2026-01-02T03:04:05.000Z",
        "expires_at": "2026-01-02T05:04:05.000Z", "expired": false,
        "url": "https://x-p8080.example.net/", "public_link": link,
    });
    let answers = vec![(201, answer.to_string(), ""); 2];
    let studio = Studio::with(answers);
    let share = ["port", "share", SESSION, "8080", "--audience"];
    let args = [&share[..], &["public_link", "--expires-in", "2h"]].concat();
    let output = studio.run(&args);
    assert_eq!(status(&output), 0, "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains(link));
    let args = [
        &share[..],
        &["named", "--with", "bob", "--with", "group:lab"],
    ]
    .concat();
    studio.run(&args);
    let seen = studio.seen();
    let line = format!("POST /api/v1/sessions/{SESSION}/ports/8080/grants HTTP/1.1");
    assert_eq!(seen[0].line, line);
    let body = |i: usize| serde_json::from_str::<Value>(&seen[i].body).unwrap();
    assert_eq!(
        body(0),
        json!({"audience": "public_link", "expires_in": "2h"})
    );
    assert_eq!(
        body(1),
        json!({"audience": "named", "principals": ["bob", "group:lab"]})
    );
    for wrong in ["0", "65536", "080", "x"] {
        let output = studio.run(&["port", "share", SESSION, wrong]);
        assert_eq!(status(&output), 2);
    }
    assert_eq!(studio.seen().len(), 2);
}

/// POLC-03: a denial is an answer, not a failure of the command.
#[test]
fn the_policy_is_asked_about_one_start() {
    let decision = json!({ "configured": true, "effect": "deny" });
    let studio = Studio::with(vec![ok(&decision)]);
    let output = studio.run(&["policy", "explain", "--user", "ada", "--preset", "team"]);
    assert_eq!(status(&output), 0, "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout).trim(), decision.to_string());
    let seen = &studio.seen()[0];
    assert_eq!(seen.line, "POST /api/v1/policy/explain HTTP/1.1");
    assert_eq!(
        serde_json::from_str::<Value>(&seen.body).unwrap(),
        json!({ "user": "ada", "environment": { "kind": "preset", "name": "team" } })
    );
}

/// AT-ADMN-01-4: a recorded decision is shown as it was made, and a person is
/// told where another policy is loaded now. A program gets the event alone.
#[test]
fn an_old_decision_tells_under_which_policy_it_was_made() {
    let event = |detail: Value| {
        json!({"id": SESSION, "seq": 1, "created_at": "2026-01-02T03:04:05.000Z",
            "kind": "policy.decided", "actor": {"kind": "user", "id": USER},
            "subject": {"kind": "user", "id": USER}, "outcome": "denied", "reason": null,
            "request_id": null, "source_addr": null, "detail": detail})
    };
    let decided = event(json!({"policy_digest": "sha256:aa"}));
    let loaded = |digest: &str| json!({"configured": true, "policy_version": 1, "policy_digest": digest, "rules": []});
    for (policy, says) in [
        (
            loaded("sha256:bb"),
            "another policy than the one that is loaded now",
        ),
        (loaded("sha256:aa"), "is the one that is loaded now"),
        (json!({"configured": false}), "none is loaded now"),
    ] {
        let studio = Studio::with(vec![ok(&decided), ok(&policy)]);
        let output = studio.at_a_terminal(&["audit", "get", SESSION]);
        let shown = text(&output.stdout);
        assert!(
            shown.contains("policy.decided") && shown.contains(says),
            "{shown}"
        );
        assert_eq!(studio.seen()[1].line, "GET /api/v1/policy HTTP/1.1");
    }
    // Only a decision has a policy.
    let studio = Studio::with(vec![ok(&event(json!({})))]);
    studio.at_a_terminal(&["audit", "get", SESSION]);
    assert_eq!(studio.seen().len(), 1);
    let studio = Studio::with(vec![ok(&decided)]);
    let output = studio.run(&["audit", "get", SESSION]);
    assert_eq!(text(&output.stdout).trim(), decided.to_string());
    assert_eq!(studio.seen().len(), 1);
}

#[test]
fn a_wrong_command_line_is_2_and_sends_nothing() {
    let studio = Studio::with(vec![]);
    for args in [
        &["session", "get", "not-an-id"][..],
        &["session", "list", "--state", "asleep"],
        &["session", "list", "--limit", "201"],
        &["session", "start"],
        &["session", "get", SESSION, "--owner", USER],
        &["audit", "list", "--since", "yesterday"],
        &["audit", "export", "--limit", "5"],
        &["port", "list"],
        // A command of this host does not act on another one.
        &["--server", "http://127.0.0.1:1", "check"],
        &["--profile", "work", "user", "add", "ada"],
        &["user", "role", "ada"],
        &["user", "role", "ada", "--add", "auditor"],
        &["reconcile"],
    ] {
        let output = studio.run(args);
        assert_eq!(status(&output), 2, "{args:?}: {}", text(&output.stderr));
        assert_eq!(text(&output.stdout), "");
    }
    assert!(studio.seen().is_empty());
}

/// The option goes before the variable, and the variable before the profile.
#[test]
fn the_server_is_named_and_never_guessed() {
    let a = Studio::with(vec![ok(&json!({})); 9]);
    let b = Studio::with(vec![ok(&json!({})); 9]);
    let run = |args: &[&str], server: Option<&str>, profile: Option<&str>| {
        let mut command = a.command(args);
        command.env("OPENSEAT_STUDIO_TOKEN", TOKEN);
        command.env_remove("OPENSEAT_STUDIO_SERVER");
        if let Some(server) = server {
            command.env("OPENSEAT_STUDIO_SERVER", server);
        }
        if let Some(profile) = profile {
            command.env("OPENSEAT_STUDIO_PROFILE", profile);
        }
        status(&command.output().unwrap())
    };
    let counts = || (a.seen().len(), b.seen().len());
    assert_eq!(run(&["whoami"], None, None), 2);
    let file = format!(
        "[profiles.default]\nserver = \"{}\"\n[profiles.b]\nserver = \"{}\"\n",
        a.address, b.address
    );
    std::fs::write(a.dir.join("config.toml"), file).unwrap();
    assert_eq!((run(&["whoami"], None, None), counts()), (0, (1, 0)));
    assert_eq!((run(&["whoami"], None, Some("b")), counts()), (0, (1, 1)));
    let profile = ["whoami", "--profile", "b"];
    let status = run(&profile, Some(&a.address), None);
    assert_eq!((status, counts()), (0, (1, 2)));
    let status = run(&["whoami"], Some(&a.address), Some("b"));
    assert_eq!((status, counts()), (0, (2, 2)));
    let option = ["whoami", "--server", &b.address];
    let status = run(&option, Some(&a.address), None);
    assert_eq!((status, counts()), (0, (2, 3)));
    assert_eq!(run(&["whoami", "--profile", "c"], None, None), 2);
}

/// AT-INTF-05-4: the device flow stores a private token and shows it to
/// nobody, and a sign-out revokes it.
#[test]
fn a_sign_in_keeps_a_token_and_a_sign_out_gives_it_up() {
    let device = "D".repeat(43);
    let started = json!({
        "device_code": device, "user_code": "BCDF-GHJK", "verification_uri": "http://x/auth/device",
        "verification_uri_complete": "http://x/auth/device?user_code=BCDF-GHJK",
        "expires_in": 600, "interval": 1,
    });
    let granted = json!({
        "access_token": TOKEN, "token_type": "Bearer", "expires_in": 2_592_000,
        "scope": "read session",
    });
    let me = json!({"id": USER, "name": "ada", "display_name": null, "roles": ["user"]});
    let studio = Studio::with(vec![
        ok(&started),
        ok(&granted),
        ok(&me),
        ok(&me),
        (0, String::new(), ""),
        (204, String::new(), ""),
    ]);
    let run = |args: &[&str]| studio.command(args).output().unwrap();

    let output = run(&["whoami"]);
    assert_eq!(status(&output), 3);
    assert!(text(&output.stderr).contains("openseat-studio login"));

    let output = run(&["login"]);
    assert_eq!(status(&output), 0, "{}", text(&output.stderr));
    let all = text(&output.stdout) + &text(&output.stderr);
    for shown in ["BCDF-GHJK", "ada", "read session", "expires at 20"] {
        assert!(all.contains(shown), "{shown}: {all}");
    }
    assert!(!all.contains(TOKEN) && !all.contains(&device), "{all}");
    let mode = std::fs::metadata(studio.credentials()).unwrap();
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);

    // The held token is used, and only for its own server.
    assert_eq!(status(&run(&["whoami"])), 0);
    let other = Studio::with(vec![]);
    assert_eq!(status(&run(&["whoami", "--server", &other.address])), 3);

    // A server that cannot be asked keeps the token, and so does the file.
    let file = || std::fs::read_to_string(studio.credentials()).unwrap();
    assert_eq!(status(&run(&["logout"])), 4);
    assert!(file().contains(TOKEN));
    let output = run(&["logout"]);
    assert_eq!(status(&output), 0, "{}", text(&output.stderr));
    assert!(!file().contains(TOKEN));
    assert_eq!(status(&run(&["logout"])), 3);

    let seen = studio.seen();
    assert_eq!(seen.len(), 6);
    assert_eq!(seen[0].line, "POST /auth/device/code HTTP/1.1");
    assert!(seen[0].body.starts_with("label=cli"), "{}", seen[0].body);
    assert_eq!(seen[1].line, "POST /auth/device/token HTTP/1.1");
    let grant = "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code";
    assert_eq!(
        seen[1].body,
        format!("grant_type={grant}&device_code={device}")
    );
    assert!(seen[..2].iter().all(|s| s.authorization.is_none()));
    assert_eq!(seen[5].line, "DELETE /api/v1/tokens/AbCdEfGh HTTP/1.1");
}

/// A sign-in that is refused or not answered stores nothing.
#[test]
fn a_sign_in_that_fails_stores_nothing() {
    let studio = Studio::with(vec![(0, String::new(), ""), problem(429, "auth.throttled")]);
    for expected in [4, 3] {
        let output = studio.command(&["login"]).output().unwrap();
        assert_eq!(status(&output), expected, "{}", text(&output.stderr));
        assert!(!studio.credentials().exists());
    }
    // A file that cannot be written is found before a server is asked.
    let output = studio
        .command(&["login"])
        .env("OPENSEAT_STUDIO_CONFIG_DIR", "/proc/none")
        .output()
        .unwrap();
    assert_eq!((status(&output), studio.seen().len()), (2, 2));
}

/// The token of the variable is revoked, and the variable is the caller's.
#[test]
fn a_sign_out_says_that_it_cannot_unset_a_variable() {
    let studio = Studio::with(vec![(204, String::new(), "")]);
    let output = studio.run(&["logout"]);
    assert_eq!(status(&output), 0);
    assert!(text(&output.stdout).contains("OPENSEAT_STUDIO_TOKEN"));
}

/// An export is the lines of the server, and a cut one is no success.
#[test]
fn an_export_is_printed_line_by_line() {
    let lines = "{\"seq\":1}\n{\"seq\":2}\n";
    let studio = Studio::with(vec![(200, lines.into(), "")]);
    let output = studio.run(&["audit", "export", "--seq-from", "1"]);
    assert_eq!((status(&output), &*text(&output.stdout)), (0, lines));
    assert_eq!(
        studio.seen()[0].line,
        "GET /api/v1/audit-events/export?seq_from=1 HTTP/1.1"
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let cut = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut head = [0; 4096];
        assert!(stream.read(&mut head).unwrap() > 0);
        stream
            .write_all(b"HTTP/1.1 200 x\r\ntransfer-encoding: chunked\r\n\r\n9\r\n{\"seq\":1}\r\n")
            .unwrap();
    });
    let output = studio.run(&["--server", &address, "audit", "export"]);
    cut.join().unwrap();
    assert_eq!(status(&output), 4);
    assert!(text(&output.stderr).contains("not all"));
}
