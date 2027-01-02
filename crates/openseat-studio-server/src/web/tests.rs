//! The pages over a stand-in for the API that answers with fixed resources
//! and keeps what it was asked. The cases over the real parts are in
//! `tests/`.

mod admin;
mod browser;
mod open;
mod sign_in;

use super::html::encode;
use super::{page, site};
use crate::{App, Client};
use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, Method, StatusCode, header};
use http_body_util::BodyExt;
use openseat_studio_auth::identity::{Accounts, ChildLookup};
use openseat_studio_launch::Backends;
use openseat_studio_store::{SqliteStore, Store};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::id::{RequestId, SessionId, SignInSessionId, UserId};
use openseat_studio_types::names::SESSION_COOKIE;
use openseat_studio_types::secret::Secret;
use openseat_studio_types::session::{Reason, SessionState};
use openseat_studio_types::time::{Clock, FakeClock, Timestamp};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const ORIGIN: &str = "https://studio.example.org:8490";
const NOW: &str = "2027-01-04T10:00:00.000Z";

/// A request that came to the API.
#[derive(Clone, Debug)]
struct Asked {
    method: Method,
    path: String,
    headers: HeaderMap,
    body: Value,
}

/// The stand-in: answers by method and path, without the query.
#[derive(Clone, Default)]
struct Api {
    answers: Arc<Mutex<HashMap<String, (u16, Value)>>>,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl Api {
    fn put(&self, what: &str, status: u16, body: Value) {
        let mut answers = self.answers.lock().unwrap();
        answers.insert(what.to_owned(), (status, body));
    }

    fn refuse(&self, what: &str, error: &Error) {
        let problem = openseat_studio_types::api::Problem::new(error, RequestId::new());
        self.put(what, problem.status, serde_json::to_value(problem).unwrap());
    }

    fn changes(&self) -> Vec<Asked> {
        let asked = self.asked.lock().unwrap();
        let changes = asked.iter().filter(|a| a.method != Method::GET);
        changes.cloned().collect()
    }

    fn router(&self) -> Router {
        let api = self.clone();
        Router::new().fallback(move |request: Request| {
            let api = api.clone();
            async move { api.answer(request).await }
        })
    }

    async fn answer(&self, request: Request) -> Response {
        let (head, body) = request.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let path = head.uri.path().to_owned();
        self.asked.lock().unwrap().push(Asked {
            method: head.method.clone(),
            path: head.uri.to_string(),
            headers: head.headers,
            body,
        });
        let answers = self.answers.lock().unwrap();
        match answers.get(&format!("{} {path}", head.method)) {
            Some((204, _)) => StatusCode::NO_CONTENT.into_response(),
            Some((status, body)) => {
                let status = StatusCode::from_u16(*status).unwrap();
                (status, axum::Json(body.clone())).into_response()
            }
            None => crate::api::problem(&Error::of(ErrorCode::AccessDenied), RequestId::new()),
        }
    }
}

/// The directory of a database, which goes with the last who uses it.
struct Dir(std::path::PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct World {
    dir: Arc<Dir>,
    app: App,
    clock: Arc<FakeClock>,
    /// Where a browser would find it.
    port: u16,
    router: Router,
    api: Api,
    ana: UserId,
    cookie: String,
}

/// What a page or a form was answered with.
struct Got {
    status: u16,
    headers: HeaderMap,
    text: String,
}

impl Got {
    fn location(&self) -> &str {
        assert_eq!(self.status, 303, "{}", self.text);
        self.headers[header::LOCATION].to_str().unwrap()
    }

    fn has(&self, words: &[&str]) {
        for word in words {
            assert!(self.text.contains(word), "no {word:?} in {}", self.text);
        }
    }

    fn lacks(&self, words: &[&str]) {
        for word in words {
            assert!(!self.text.contains(word), "{word:?} in {}", self.text);
        }
    }
}

async fn app(port: u16) -> (App, Arc<FakeClock>, Arc<Dir>) {
    let dir = std::env::temp_dir().join(format!("studio-web-{}", RequestId::new()));
    std::fs::create_dir(&dir).unwrap();
    let now = Timestamp::parse(NOW).unwrap();
    let time = Arc::new(FakeClock::at(now));
    let clock: Arc<dyn Clock> = time.clone();
    // The level `full` would need the Public Suffix List of the host.
    let config = format!(
        "[server]\nhost = \"studio.example.org\"\npublic_port = {port}\n[[backends]]\nname = \"host\"\nkind = \"systemd\"\ndefault = true\n[content]\ndomain = \"sessions.example.net\"\nlevel = \"subdomain\"\n"
    );
    let config = Arc::new(Config::parse(&config).unwrap());
    let file = dir.join("studio.db");
    let store = SqliteStore::open(&file, Duration::from_secs(5), now).await;
    let store: Arc<dyn Store> = Arc::new(store.unwrap());
    let lookup = Arc::new(ChildLookup {
        program: "/nonexistent".into(),
        timeout: Duration::from_secs(1),
    });
    let accounts = Accounts::new(config.clone(), store.clone(), clock.clone(), lookup);
    let app = App::new(config, store, clock, accounts, Backends::default());
    (app, time, Arc::new(Dir(dir)))
}

fn ago(seconds: i64) -> Timestamp {
    Timestamp::from_millis(Timestamp::parse(NOW).unwrap().millis() - seconds * 1000)
}

fn session(owner: UserId, handle: &str, kind: &str, state: SessionState, reason: Reason) -> Value {
    json!({
        "id": SessionId::new(), "handle": handle, "owner": owner, "session_type": kind,
        "environment": {"kind": "preset", "name": "python"}, "resource_profile": "small",
        "backend": "host", "identity_source": "host",
        "home": {"kind": "user"},
        "state": state, "reason": {"code": reason, "detail": reason.sentence(), "text": reason.sentence()},
        "generation": 3, "intent": "none", "created_at": ago(260_000),
        "state_changed_at": ago(400), "identity_name": "ana", "last_activity_at": ago(90),
    })
}

fn list(items: impl serde::Serialize) -> Value {
    json!({"items": items, "next_cursor": null})
}

impl World {
    async fn new() -> Self {
        Self::on(8490).await
    }

    async fn on(port: u16) -> Self {
        let api = Api::default();
        let ana = UserId::new();
        api.put(
            "GET /api/v1/me",
            200,
            json!({"id": ana, "name": "ana", "display_name": "Ana Lind", "roles": ["user"]}),
        );
        api.put(
            "GET /api/v1/presets",
            200,
            list([
                json!({"name": "python", "title": "Python 3.13", "session_types": ["code-server", "terminal"],
                    "resource_profiles": ["small", "large"], "default_session_type": "code-server", "default_resource_profile": "small"}),
                json!({"name": "r", "title": "R and Quarto", "session_types": ["code-server", "terminal"],
                    "resource_profiles": ["small", "large"]}),
            ]),
        );
        api.put(
            "GET /api/v1/session-types",
            200,
            list([
                json!({"name": "code-server", "title": "VS Code (code-server)", "product": "code-server", "licence": "MIT"}),
                json!({"name": "terminal", "title": "Terminal", "product": "Terminal", "licence": "Apache-2.0"}),
            ]),
        );
        api.put(
            "GET /api/v1/resource-profiles",
            200,
            list([
                json!({"name": "small", "cpu": "2", "memory": "4GiB", "processes": 512}),
                json!({"name": "large", "cpu": "8", "memory": "32GiB"}),
            ]),
        );
        api.put(
            "GET /api/v1/backends",
            200,
            list([json!({"name": "host", "kind": "systemd", "default": true})]),
        );
        let (app, clock, dir) = app(port).await;
        let router = site(app.clone(), api.router());
        Self {
            dir,
            app,
            clock,
            port,
            router,
            api,
            ana,
            cookie: "c".repeat(43),
        }
    }

    /// The address that a browser has for the Studio.
    fn origin(&self) -> String {
        format!("https://studio.example.org:{}", self.port)
    }

    fn csrf(&self) -> String {
        page::csrf(&Secret::new(&*self.cookie))
    }

    async fn send(&self, request: http::request::Builder, body: Body) -> Got {
        let client = Client {
            address: "192.0.2.7".parse().unwrap(),
            https: true,
        };
        let request = request
            .extension(client)
            .extension(RequestId::new())
            .body(body)
            .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let (head, body) = response.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        Got {
            status: head.status.as_u16(),
            headers: head.headers,
            text: String::from_utf8(body.to_vec()).unwrap(),
        }
    }

    fn request(&self, method: &str, path: &str) -> http::request::Builder {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("accept", "text/html,*/*;q=0.8");
        if self.cookie.is_empty() {
            return request;
        }
        request.header("cookie", format!("{SESSION_COOKIE}={}", self.cookie))
    }

    async fn page(&self, path: &str) -> Got {
        self.send(self.request("GET", path), Body::empty()).await
    }

    /// Sends a form as the browser of the page `from` does.
    async fn form(&self, from: &str, path: &str, members: &[(&str, &str)]) -> Got {
        let csrf = self.csrf();
        let mut all = vec![("_csrf", csrf.as_str())];
        all.extend(members);
        self.raw_form(from, path, &all).await
    }

    async fn raw_form(&self, from: &str, path: &str, members: &[(&str, &str)]) -> Got {
        let body: Vec<String> = members
            .iter()
            .map(|(name, value)| format!("{}={}", encode(name), encode(value)))
            .collect();
        let origin = self.origin();
        let request = self
            .request("POST", path)
            .header("referer", format!("{origin}{from}"))
            .header("origin", origin)
            .header("content-type", "application/x-www-form-urlencoded");
        self.send(request, Body::from(body.join("&"))).await
    }

    fn add(&self, session: &Value) -> String {
        let id = session["id"].as_str().unwrap().to_owned();
        self.api
            .put(&format!("GET /api/v1/sessions/{id}"), 200, session.clone());
        let lines = [
            ("stdout", "Preparing the home directory of ana"),
            ("stdout", "Started openseat-studio-session-kf83.service"),
            ("stderr", "warning: the extension directory is empty"),
            (
                "stdout",
                "HTTP server listening on /run/openseat-studio/s/product.sock <b>",
            ),
        ];
        let lines: Vec<Value> = lines
            .iter()
            .enumerate()
            .map(|(i, (stream, text))| {
                json!({"at": ago(300 - i as i64), "stream": stream, "text": text})
            })
            .collect();
        self.api.put(
            &format!("GET /api/v1/sessions/{id}/logs"),
            200,
            json!({"source": "startup", "generation": 3, "lines": lines, "truncated": true, "object_present": true}),
        );
        id
    }
}

/// Every state on one list.
async fn many() -> (World, Vec<Value>) {
    let world = World::new().await;
    let sessions = fill(&world);
    (world, sessions)
}

fn fill(world: &World) -> Vec<Value> {
    use SessionState as S;
    let sessions: Vec<Value> = [
        ("kf23mq2x7dpalu4e", "code-server", S::Running, Reason::Ready),
        (
            "w2c6hn5t4rbeyo3s",
            "terminal",
            S::Starting,
            Reason::WaitingForAgent,
        ),
        (
            "p7x4vd2k3mqsti5z",
            "code-server",
            S::Stopped,
            Reason::Stopped,
        ),
        (
            "h5t2ye6c6wnfad3u",
            "code-server",
            S::Failed,
            Reason::StartTimeout,
        ),
        (
            "b4r3zk7m4xguei2o",
            "terminal",
            S::Lost,
            Reason::ObjectMissing,
        ),
        (
            "d4n6qa2v5jscou7w",
            "terminal",
            S::Stopping,
            Reason::StopRequestedByUser,
        ),
    ]
    .into_iter()
    .map(|(handle, kind, state, reason)| session(world.ana, handle, kind, state, reason))
    .collect();
    for session in &sessions {
        world.add(session);
    }
    world.api.put("GET /api/v1/sessions", 200, list(&sessions));
    shares(world, &sessions[0]);
    sessions
}

/// What listens in a session, with every kind of share.
fn shares(world: &World, session: &Value) {
    let id = session["id"].as_str().unwrap();
    let grant = |n: u8, port: u16, audience: &str, end: Option<Timestamp>, expired: bool| {
        json!({"id": format!("01920000-0000-7000-8000-0000000000{n:02}"), "session": id,
            "generation": 1, "port": port, "audience": audience, "created_at": ago(100),
            "principals": [{"principal": "group:<lab>", "name": "<lab>"},
                {"principal": format!("user:{}", world.ana)}],
            "expires_at": end, "expired": expired})
    };
    let url = "https://x-p8080.sessions.example.net/";
    let ports = json!([
        {"port": 8080, "addresses": ["127.0.0.1"], "shareable": true, "audience": "public_link",
            "url": url, "grants": [grant(1, 8080, "named", None, false),
                grant(2, 8080, "public_link", Some(ago(-7000)), false)]},
        {"port": 9090, "addresses": ["127.0.0.1"], "shareable": true, "audience": "owner",
            "url": url, "grants": [grant(3, 9090, "signed_in", Some(ago(60)), true)]},
        {"path": "/run/a/product.sock", "shareable": false, "reason": "product_listener",
            "audience": "owner", "grants": []},
    ]);
    world.api.put(
        &format!("GET /api/v1/sessions/{id}/ports"),
        200,
        json!({"reported_at": ago(3), "stale": false, "ceiling": "public_link", "ports": ports}),
    );
}

/// AT-INTF-02-1 and AT-INTF-02-3: who gets in and until when is there before
/// anything is changed, an expired share has no button, and nothing of
/// another person acts on the page.
#[tokio::test]
async fn at_intf_02_1_the_page_of_the_ports() {
    let world = World::new().await;
    let sessions = fill(&world);
    let id = sessions[0]["id"].as_str().unwrap();
    let home = format!("/sessions/{id}/ports");
    let page = world.page(&home).await;
    page.has(&[
        "Shared with the group &lt;lab&gt;, a user who is gone",
        "ends when the session stops",
        "Public link",
        "is for its owner alone",
        &format!("href=\"{home}?share=8080\""),
        &format!("href=\"{home}?revoke=01920000-0000-7000-8000-000000000001\""),
        "data-live=\"30\"",
    ]);
    page.lacks(&[
        "<lab>",
        "revoke=01920000-0000-7000-8000-000000000003",
        "<form method=\"post\" action=\"/api",
    ]);
    let again = world
        .page(&format!("{home}?share=8080&audience=public_link"))
        .await;
    again.has(&[
        "the old link stops working at once",
        "name=\"_idempotency_key\"",
    ]);
    let over = world
        .page(&format!(
            "{home}?revoke=01920000-0000-7000-8000-000000000003"
        ))
        .await;
    over.has(&["/errors/sharing.grant_expired"]);
}

fn tokens(world: &World) {
    let token = |id: &str, label: &str, revoked: Option<Timestamp>| {
        json!({"id": id, "owner": world.ana, "label": label, "scopes": ["read", "session"],
            "created_at": ago(900_000), "expires_at": ago(-5_000_000), "last_used_at": ago(4000), "revoked_at": revoked})
    };
    world.api.put(
        "GET /api/v1/tokens",
        200,
        list([
            token("AAAAAAAA", "cli laptop", None),
            token("-BBBBBB_", "nightly <report>", Some(ago(7000))),
        ]),
    );
    let sign_in = |current: bool| {
        json!({"id": SignInSessionId::new(), "method": "local", "created_at": ago(9000),
            "last_active_at": ago(if current { 5 } else { 5000 }), "expires_at": ago(-500_000), "current": current})
    };
    world.api.put(
        "GET /api/v1/sign-in-sessions",
        200,
        list([sign_in(true), sign_in(false)]),
    );
}

/// AT-INTF-01-1: the own sessions, with what each state allows.
#[tokio::test]
async fn at_intf_01_1_home() {
    let (world, sessions) = many().await;
    let home = world.page("/").await;
    assert_eq!(home.status, 200);
    home.has(&[
        "Ana Lind",
        r#"<span class="role">User</span>"#,
        r#"href="/launch""#,
        r#"href="/api/v1/openapi.json""#,
    ]);
    // The list asks for the own sessions by the own id, whoever it is.
    let asked = world.api.asked.lock().unwrap().clone();
    let list = asked
        .iter()
        .find(|a| a.path.starts_with("/api/v1/sessions?"))
        .unwrap();
    assert!(list.path.contains(&format!("owner={}", world.ana)));
    assert!(!list.path.contains("state=deleted"));
    // What each of the states of `many` offers: open, resume, stop, delete.
    let offers = [
        (true, false, true, true),
        (true, false, true, true),
        (false, true, false, true),
        (false, true, true, true),
        (false, true, false, true),
        (false, false, false, true),
    ];
    for (session, (open, resume, stop, delete)) in sessions.iter().zip(offers) {
        let id = session["id"].as_str().unwrap();
        let handle = session["handle"].as_str().unwrap();
        let state = session["state"].as_str().unwrap();
        for (what, offered) in [
            (format!("/open?host={handle}&amp;path=%2F"), open),
            (format!(r#"action="/api/v1/sessions/{id}/resume""#), resume),
            (format!(r#"action="/api/v1/sessions/{id}/stop""#), stop),
            (format!("/sessions/{id}?confirm=delete"), delete),
        ] {
            assert_eq!(home.text.contains(&what), offered, "{state} {what}");
        }
    }
    // Something moves, so the list is read again.
    home.has(&["data-live="]);

    let id = sessions[0]["id"].as_str().unwrap();
    let confirm = world.page(&format!("/sessions/{id}?confirm=delete")).await;
    confirm.has(&[
        "VS Code (code-server)",
        "kf23mq2x7dpalu4e",
        r#"name="_method" value="DELETE""#,
        "Your home directory",
    ]);
    assert!(world.api.changes().is_empty());
}

/// AT-INTF-01-1: the parts of a long list.
#[tokio::test]
async fn a_long_list_has_older_sessions() {
    let world = World::new().await;
    let one = session(
        world.ana,
        "kf23mq2x7dpalu4e",
        "terminal",
        SessionState::Running,
        Reason::Ready,
    );
    let answer = json!({"items": [one], "next_cursor": "a+b"});
    world.api.put("GET /api/v1/sessions", 200, answer);
    let home = world.page("/").await;
    home.has(&[r#"href="/?cursor=a%2Bb""#]);
    home.lacks(&["data-live="]);
    world.page("/?cursor=a%2Bb").await.has(&[r#"href="/""#]);
    let asked = world.api.asked.lock().unwrap().clone();
    assert!(asked.iter().any(|a| a.path.contains("&cursor=a%2Bb")));
}

/// AT-INTF-01-2: the choices are those that the catalogue offers, and a
/// refusal shows its code and nothing of the rules.
#[tokio::test]
async fn at_intf_01_2_launch() {
    let world = World::new().await;
    let list = world.page("/launch").await;
    list.has(&["Python 3.13", "R and Quarto", "/launch?preset=python"]);
    // A preset without defaults cannot be started without a choice.
    assert_eq!(list.text.matches(r#"action="/api/v1/sessions""#).count(), 1);

    let form = world.page("/launch?preset=python").await;
    form.has(&[
        r#"name="environment.name" value="python""#,
        r#"name="session_type" value="code-server" required checked"#,
        r#"name="session_type" value="terminal" required>"#,
        r#"name="resource_profile" value="large""#,
        r#"type="hidden" name="backend" value="host""#,
        r#"name="_idempotency_key""#,
    ]);
    assert_eq!(form.text.matches(r#"name="session_type""#).count(), 2);
    let unknown = world.page("/launch?preset=secret").await;
    assert_eq!(
        unknown.status,
        Error::of(ErrorCode::PresetUnknown).http_status()
    );
    unknown.has(&["preset.unknown"]);

    let made = session(
        world.ana,
        "kf23mq2x7dpalu4e",
        "terminal",
        SessionState::Pending,
        Reason::Queued,
    );
    world.api.put("POST /api/v1/sessions", 201, made.clone());
    let members = [
        ("_idempotency_key", "k1"),
        ("environment.kind", "preset"),
        ("environment.name", "python"),
        ("session_type", "terminal"),
        ("resource_profile", "large"),
        ("backend", "host"),
    ];
    let got = world.form("/launch", "/api/v1/sessions", &members).await;
    let id = made["id"].as_str().unwrap();
    assert_eq!(got.location(), format!("/sessions/{id}"));
    let sent = world.api.changes().remove(0);
    assert_eq!(sent.headers["idempotency-key"], "k1");
    assert_eq!(sent.headers["origin"], ORIGIN);
    assert_eq!(
        sent.body,
        json!({"environment": {"kind": "preset", "name": "python"},
            "session_type": "terminal", "resource_profile": "large", "backend": "host"})
    );

    let denied = Error::of(ErrorCode::PolicyDenied);
    world.api.refuse("POST /api/v1/sessions", &denied);
    let got = world.form("/launch", "/api/v1/sessions", &members).await;
    assert_eq!(got.status, denied.http_status());
    got.has(&[
        r#"href="/errors/policy.denied""#,
        r#"<a class="btn p" href="/launch">Go back</a>"#,
    ]);
    let kind = got.headers["content-type"].to_str().unwrap();
    assert!(kind.starts_with("text/html"));
}

/// AT-INTF-01-3: an administrator sees less of a session of somebody else.
#[tokio::test]
async fn at_intf_01_3_detail() {
    let (world, sessions) = many().await;
    let id = sessions[0]["id"].as_str().unwrap();
    let own = world.page(&format!("/sessions/{id}")).await;
    own.has(&[
        "?log=startup",
        "?log=agent",
        "?log=runtime",
        "&lt;b&gt;",
        "Started openseat",
        "/open?host=",
        "?confirm=delete",
        "2 CPU",
    ]);
    own.lacks(&["belongs to someone else"]);
    // AT-SSHX-01-2: the lines for the SSH client, and what they need of it.
    let handle = sessions[0]["handle"].as_str().unwrap();
    own.has(&[
        &format!("<pre id=\"ssh-config\" tabindex=\"0\">Host {handle}.openseat-studio-ssh\n"),
        &format!("ProxyCommand openseat-studio ssh {id}\n"),
        "before every <code>Host *</code>",
        "the first value that the client finds counts",
        "shown while the session runs",
    ]);

    let adm = UserId::new();
    world.api.put(
        "GET /api/v1/me",
        200,
        json!({"id": adm, "name": "adm", "display_name": null, "roles": ["administrator", "user"]}),
    );
    let other = world.page(&format!("/sessions/{id}")).await;
    other.has(&[
        "Administrator",
        "?log=startup",
        "?log=agent",
        "belongs to someone else",
    ]);
    // Without a word of the API about its use nothing is made up.
    other.has(&["<dt>CPU</dt><dd>unknown</dd>", "not measured yet"]);
    let mut used = sessions[0].clone();
    used["resource_use"] = json!({"cpu": 1250, "memory": 340 << 20, "processes": 12,
        "source_backend": "host", "sampled_at": ago(12), "stale": false});
    world.add(&used);
    let other = world.page(&format!("/sessions/{id}")).await;
    other.has(&[
        "<dt>CPU</dt><dd>1.25</dd>",
        "<dt>Memory</dt><dd>340 MiB</dd>",
        "<dt>Processes</dt><dd>12</dd>",
        "<dt>Measured on</dt><dd>host, <time",
    ]);
    other.lacks(&[
        "?log=runtime",
        "ProxyCommand",
        "/open?host=",
        "<form method=\"post\" action=\"/api",
        "?confirm",
    ]);
    // The confirmation is no way around it.
    let confirm = world.page(&format!("/sessions/{id}?confirm=delete")).await;
    confirm.lacks(&["_method"]);
    // The output is refused by the API, and so is the page.
    let denied = Error::of(ErrorCode::AccessDenied);
    world
        .api
        .refuse(&format!("GET /api/v1/sessions/{id}/logs"), &denied);
    let runtime = world.page(&format!("/sessions/{id}?log=runtime")).await;
    assert_eq!(runtime.status, 403);
}

/// AT-SESS-10-1 and AT-SESS-10-2 on the page: which limit, when, and whether
/// the owner can put it off.
#[tokio::test]
async fn at_sess_10_1_the_page_warns() {
    let (world, sessions) = many().await;
    let mut session = sessions[0].clone();
    let id = session["id"].as_str().unwrap().to_owned();
    let path = format!("/sessions/{id}");
    let button = format!(r#"action="/api/v1/sessions/{id}/keep-alive""#);
    let api = format!("GET /api/v1/sessions/{id}");
    let idle = |more: Value| {
        let mut warning =
            json!({"policy_cause": "idle", "deadline": ago(-290), "keep_alives_left": 2});
        let more = more.as_object().unwrap().clone();
        warning.as_object_mut().unwrap().extend(more);
        warning
    };
    let exact = ago(-290).to_string();
    let cases = [
        (idle(json!({})), "It stops", "2 more times", true),
        (
            idle(json!({"keep_alives_left": 1})),
            "It stops",
            "once more",
            true,
        ),
        (
            idle(json!({"keep_alives_left": 0})),
            "It stops",
            "as often as is allowed",
            false,
        ),
        (
            idle(json!({"held_by": "cgroup_cpu"})),
            "using the processor",
            "2 more times",
            true,
        ),
        (
            idle(json!({"held_by": "kernel_busy"})),
            "is computing",
            "2 more times",
            true,
        ),
        (
            idle(json!({"warn_only": true})),
            "It is not stopped for that",
            "2 more times",
            true,
        ),
        (
            json!({"policy_cause": "lifetime", "deadline": ago(-290)}),
            "longest run time",
            "cannot be kept running",
            false,
        ),
    ];
    for (warning, what, then, offered) in cases {
        session["warnings"] = json!([warning]);
        world.api.put(&api, 200, session.clone());
        let page = world.page(&path).await;
        page.has(&["data-policy=", "in 4 minutes", &exact, what, then]);
        assert_eq!(page.text.contains(&button), offered, "{warning}");
        page.has(&[r#"data-live="30""#]);
    }
    // A page without a warning is read again too, or its reader never sees
    // the first one.
    session["warnings"] = json!([]);
    world.api.put(&api, 200, session.clone());
    let page = world.page(&path).await;
    page.has(&[r#"data-live="30""#]);
    page.lacks(&["data-policy="]);
    // Both limits stand beside each other.
    let lifetime = json!({"policy_cause": "lifetime", "deadline": ago(-1000)});
    session["warnings"] = json!([idle(json!({})), lifetime]);
    world.api.put(&api, 200, session.clone());
    world.page(&path).await.has(&[
        r#"data-policy="idle""#,
        r#"data-policy="lifetime""#,
        &button,
    ]);
    // The button leads back to the page.
    world.api.put(
        &format!("POST /api/v1/sessions/{id}/keep-alive"),
        200,
        session,
    );
    let got = world
        .form(&path, &format!("/api/v1/sessions/{id}/keep-alive"), &[])
        .await;
    assert_eq!(got.location(), path);

    // An administrator sees the warning and no button.
    world.api.put(
        "GET /api/v1/me",
        200,
        json!({"id": UserId::new(), "name": "adm", "display_name": null, "roles": ["administrator", "user"]}),
    );
    let other = world.page(&path).await;
    other.has(&[r#"data-policy="idle""#]);
    other.lacks(&["/keep-alive", "data-live", "more times"]);
}

/// AT-INTF-01-4: the forms, and the secret that is shown once.
#[tokio::test]
async fn at_intf_01_4_forms() {
    let (world, sessions) = many().await;
    tokens(&world);
    let id = sessions[0]["id"].as_str().unwrap();
    let stop = format!("/api/v1/sessions/{id}/stop");
    world
        .api
        .put(&format!("POST {stop}"), 202, sessions[5].clone());

    // Without the token, with that of another sign-in, and from elsewhere.
    let foreign = page::csrf(&Secret::new("d".repeat(43)));
    for members in [vec![], vec![("_csrf", foreign.as_str())]] {
        let got = world.raw_form("/", &stop, &members).await;
        assert_eq!(got.status, 403);
        got.has(&["/errors/request.csrf_refused"]);
    }
    let csrf = world.csrf();
    let body = format!("_csrf={csrf}");
    let kind = "application/x-www-form-urlencoded";
    for origin in [None, Some("null"), Some("https://sessions.example.net")] {
        let mut request = world.request("POST", &stop).header("content-type", kind);
        if let Some(origin) = origin {
            request = request.header("origin", origin);
        }
        let got = world.send(request, Body::from(body.clone())).await;
        assert_eq!(got.status, 403);
        got.has(&["/errors/auth.origin_refused"]);
    }
    // Another method than the three, and a form beside a token.
    let got = world.form("/", &stop, &[("_method", "GET")]).await;
    assert_eq!(got.status, 400);
    let request = world
        .request("POST", &stop)
        .header("content-type", kind)
        .header("origin", ORIGIN)
        .header("authorization", "Bearer oss_x");
    assert_eq!(world.send(request, Body::from(body)).await.status, 400);
    assert!(world.api.changes().is_empty());

    let got = world.form("/", &stop, &[]).await;
    let stopping = sessions[5]["id"].as_str().unwrap();
    assert_eq!(got.location(), format!("/sessions/{stopping}"));

    // Deleting and revoking go through `_method`.
    let delete = [("_method", "DELETE")];
    let path = format!("/api/v1/sessions/{id}");
    world.api.put(&format!("DELETE {path}"), 202, Value::Null);
    assert_eq!(world.form("/", &path, &delete).await.location(), "/");
    let confirm = world.page("/tokens?revoke=AAAAAAAA").await;
    confirm.has(&["cli laptop", r#"value="DELETE""#]);
    let token = "/api/v1/tokens/AAAAAAAA";
    world.api.put(&format!("DELETE {token}"), 204, Value::Null);
    let got = world.form("/tokens", token, &delete).await;
    assert_eq!(got.location(), "/tokens");

    // The secret stands in the answer to the form, and nowhere else.
    let secret = format!("oss_CCCCCCCC_{}", "s".repeat(43));
    let mut made = json!({"id": "CCCCCCCC", "owner": world.ana, "label": "ci", "scopes": ["read"],
        "created_at": ago(0), "expires_at": ago(-9000), "last_used_at": null, "revoked_at": null, "token": secret});
    world.api.put("POST /api/v1/tokens", 201, made.clone());
    let members = [
        ("label", "ci"),
        ("scopes", "read"),
        ("expires_in", "30d"),
        ("_idempotency_key", "k2"),
    ];
    let got = world.form("/tokens", "/api/v1/tokens", &members).await;
    assert_eq!(got.status, 200);
    assert_eq!(got.headers["cache-control"], "no-store");
    got.has(&[&secret]);
    let sent = world.api.changes().pop().unwrap();
    assert_eq!(
        sent.body,
        json!({"label": "ci", "scopes": ["read"], "expires_in": "30d"})
    );
    made.as_object_mut().unwrap().remove("token");
    world.api.put("POST /api/v1/tokens", 201, made);
    let again = world.form("/tokens", "/api/v1/tokens", &members).await;
    assert_eq!(again.status, 200);
    again.has(&["made already"]);
    let account = world.page("/tokens").await;
    account.has(&["nightly &lt;report&gt;"]);
    account.lacks(&["oss_"]);

    // An operation that wants a new sign-in leads there, past the live one.
    let old = Error::of(ErrorCode::AuthReauthRequired);
    world.api.refuse("POST /api/v1/tokens", &old);
    let got = world.form("/tokens", "/api/v1/tokens", &members).await;
    assert_eq!(got.location(), "/auth/sign-in?again=1");
    assert_eq!(world.page("/auth/sign-in").await.location(), "/");
    let again = world.page("/auth/sign-in?again=1").await;
    again.has(&["Sign in again"]);
}

/// A page needs nothing from outside, holds nothing inline, and each of its
/// fields has a label.
fn stands_alone(got: &Got, path: &str) {
    let policy = got.headers["content-security-policy"].to_str().unwrap();
    assert_eq!(
        policy,
        "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; \
         connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; \
         form-action 'self' https://*.sessions.example.net:8490",
        "{path}"
    );
    assert_eq!(got.headers["cache-control"], "no-store");
    assert_eq!(got.headers["referrer-policy"], "same-origin");
    got.has(&["<html lang=\"en\">", "<h1", "<title>"]);
    got.lacks(&["style=", "onclick", "<style", "http://", "&amp;lt;"]);
    // Every address is one of the Studio itself.
    for part in got.text.split(['<', '>']) {
        for name in ["src=\"", "href=\"", "action=\""] {
            if let Some((_, rest)) = part.split_once(name) {
                let inside = rest.starts_with(['/', '#']) && !rest.starts_with("//");
                assert!(inside, "{path}: {part}");
            }
        }
    }
    // Each field that a person fills in has its label.
    for field in got.text.split("<input ").skip(1) {
        let field = field.split('>').next().unwrap();
        if ["hidden", "radio", "checkbox"]
            .iter()
            .any(|kind| field.contains(&format!("type=\"{kind}\"")))
        {
            continue;
        }
        let id = field.split("id=\"").nth(1).unwrap();
        let id = id.split('"').next().unwrap();
        got.has(&[&format!("<label for=\"{id}\">")]);
    }
}

/// AT-INTF-01-4: no page loads anything from outside, and none has a style
/// or a script of its own that the policy would refuse.
#[tokio::test]
async fn at_intf_01_4_every_page_stands_alone() {
    let (world, sessions) = many().await;
    tokens(&world);
    let id = sessions[3]["id"].as_str().unwrap();
    for path in [
        "/".to_owned(),
        "/launch".to_owned(),
        "/launch?preset=python".to_owned(),
        format!("/sessions/{id}"),
        format!("/sessions/{id}?confirm=delete"),
        "/tokens".to_owned(),
        "/tokens?revoke=AAAAAAAA".to_owned(),
        "/auth/sign-in?again=1".to_owned(),
        "/auth/device".to_owned(),
        "/nothing".to_owned(),
    ] {
        let got = world.page(&path).await;
        stands_alone(&got, &path);
    }
    let css = world.page(super::assets::STYLES.path()).await;
    let kept = css.headers["cache-control"].to_str().unwrap();
    assert!(kept.contains("immutable"));
    css.lacks(&["url(", "@import"]);
}

/// SIGN-08: a page asks for a sign-in, a program gets a refusal, and only
/// the open page is kept.
#[tokio::test]
async fn a_stranger_is_sent_to_the_sign_in() {
    let world = World::new().await;
    world
        .api
        .refuse("GET /api/v1/me", &Error::of(ErrorCode::AuthSessionExpired));
    let got = world.page("/tokens?revoke=x").await;
    assert_eq!(got.location(), "/auth/sign-in");
    let cookie = got.headers["set-cookie"].to_str().unwrap();
    assert!(cookie.contains("Max-Age=0") && cookie.contains("Secure"));
    let request = Request::builder().uri("/tokens").header("accept", "*/*");
    let got = world.send(request, Body::empty()).await;
    assert_eq!(got.status, 401);
    assert_eq!(got.headers["content-type"], "application/problem+json");

    let kept = "/open?host=kf23mq2x7dpalu4e&path=%2Fa%3Fb%3Dc";
    let page = world
        .page(&format!("/auth/sign-in?next={}", encode(kept)))
        .await;
    let field = format!(r#"name="next" value="{}""#, kept.replace('&', "&amp;"));
    page.has(&[&field]);
    for bad in [
        "https://evil.example/",
        "//evil.example",
        "/tokens",
        "/open?host=kf23mq2x7dpalu4e&path=//evil.example",
        "/open?host=evil.example&path=/",
        "/open?host=kf23mq2x7dpalu4e&path=/&more=1",
        &format!("/open?host=kf23mq2x7dpalu4e&path=/{}", "a".repeat(4096)),
    ] {
        let page = world
            .page(&format!("/auth/sign-in?next={}", encode(bad)))
            .await;
        assert_eq!(page.status, 200);
        page.lacks(&[r#"name="next""#]);
    }
}

/// A page of a refusal for another host brings its styles with it, and its
/// links lead to the Studio.
#[tokio::test]
async fn a_refusal_elsewhere_stands_alone() {
    let (app, _, _dir) = app(8490).await;
    let error = Error::of(ErrorCode::ProxyHandoffInvalid);
    let response = super::refusal(&app.config, &error.clone().into(), RequestId::new());
    assert_eq!(response.status().as_u16(), error.http_status());
    let policy = &response.headers()["content-security-policy"];
    let policy = policy.to_str().unwrap().to_owned();
    assert!(policy.starts_with("default-src 'none'; style-src 'sha256-"));
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(text.contains(&format!("href=\"{ORIGIN}/errors/proxy.handoff_invalid\"")));
    assert!(!text.contains("<script") && !text.contains("href=\"/"));
}

#[test]
fn a_reason_is_said_once() {
    use super::sessions::why;
    assert_eq!(why("It is ready.", ""), "It is ready.");
    assert_eq!(why("It is ready.", "It is ready."), "It is ready.");
    assert_eq!(
        why("It ended.", "It ended. Status 1."),
        "It ended. Status 1."
    );
    assert_eq!(why("It ended.", "Status 1."), "It ended. Status 1.");
}
