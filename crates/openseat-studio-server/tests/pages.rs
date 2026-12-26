//! The whole way in a browser: sign in, start a session, open it, stop it and
//! resume it, against the whole server. Only the launcher is a fake, and the
//! agent of a session is a stand-in, which speaks the real channel from an
//! account of its own. The last test has the real agent with real products.
//!
//! Needs Node with Playwright and its Chromium. Without them the test fails;
//! `OPENSEAT_SKIP_BROWSER_TESTS=1` skips it and says so.

mod common;

use common::Studio;
use openseat_studio_agent::channel::{
    Inbound, Mux, Role, VERSION, WsByteStream, read_body, read_control, websocket_config,
    write_all, write_control,
};
use openseat_studio_auth::{By, NewUser};
use openseat_studio_store::model::Page;
use openseat_studio_types::agent::{
    ActivityReport, AgentFrame, Hello, ListenerRole, PortListener, PortsReport, ReadyReport, Seq,
    ServerFrame, StreamOpen, StreamResult, StreamTarget,
};
use openseat_studio_types::audit::AuditEvent;
use openseat_studio_types::config::Config;
use openseat_studio_types::handle::{Handle, ObjectName};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::names::{
    AGENT_PATH, AGENT_SUBPROTOCOL, BOOTSTRAP_ENV, RUNTIME_DIR_ENV, session_runtime_dir,
};
use openseat_studio_types::time::{Clock, SystemClock};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::convert::Infallible;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio_tungstenite::client_async_with_config;

const SKIP: &str = "OPENSEAT_SKIP_BROWSER_TESTS";
/// What the stand-in for an agent is told, when this file runs as one.
const AS_AGENT: &str = "STUDIO_TEST_AS_AGENT";
const MAX: usize = 256 * 1024;

/// AT-SESS-04-1, -2, -3 and -7 from the first sign-in to the product.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_sess_04_from_the_sign_in_to_the_product() {
    walk(false).await;
}

/// AT-SESS-04-6: with the setting of the operator the way needs no button.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_sess_04_6_the_operator_lets_sessions_resume_by_themselves() {
    walk(true).await;
}

async fn walk(auto: bool) {
    if skipped() {
        return;
    }
    let studio = studio(|config| config.content.auto_resume = auto).await;
    let new = NewUser::local("ana");
    let made = studio.app.auth.create_user(new, By::command());
    let once = made.await.unwrap().one_time.unwrap().0;
    studio.account("ana", Some(uid()));
    let input = json!({"name": "ana", "once": once.expose(), "auto": auto});
    browse(&studio, "way.cjs", input, agents(&studio, stand_in)).await;
    let page = Page {
        after: None,
        limit: 200,
    };
    let events = studio.store_events(page).await;
    let count = |kind: &str| events.iter().filter(|e| e.kind.as_str() == kind).count();
    // Each start once, although the pages ask again and again.
    let resumed = if auto { 1 } else { 2 };
    assert_eq!(count("session.launched"), 1, "{events:#?}");
    assert_eq!(count("session.resumed"), resumed, "{events:#?}");
    assert_eq!(count("session.stopped"), resumed, "{events:#?}");
    assert_eq!(count("session.deleted"), 1, "{events:#?}");
    let by_resume = events
        .iter()
        .filter(|e| e.kind.as_str() == "session.opened" && e.reason.as_deref() == Some("resume"));
    // Only what a person asked for on the page is an opening by a resume.
    let pressed = if auto { 0 } else { 2 };
    assert_eq!(by_resume.count(), pressed, "{events:#?}");
    studio.stop().await;
}

/// AT-SESS-10-1 and AT-SESS-10-2 in a browser: the warning, the button of the
/// owner, the last warning and the stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_sess_10_an_idle_session_warns_is_kept_and_stops() {
    if skipped() {
        return;
    }
    use openseat_studio_types::units::Duration as Span;
    let studio = studio(|config| {
        config.idle.idle_timeout = Some(Span::mins(10));
        config.idle.keep_alive_max_steps = 1;
        // Reports stay fresh while the test moves the time.
        config.agent.activity_interval = Span::mins(2);
    })
    .await;
    let made = studio
        .app
        .auth
        .create_user(NewUser::local("ana"), By::command());
    let once = made.await.unwrap().one_time.unwrap().0;
    studio.account("ana", Some(uid()));
    let input = json!({"name": "ana", "once": once.expose()});
    let there = async |kind: &str| {
        while studio.events(&[kind]).await.is_empty() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    // Lets time pass, with a report of the agent after it.
    let pass = async |minutes: u64| {
        studio.time.advance(Duration::from_secs(minutes * 60));
        tokio::time::sleep(Duration::from_millis(2500)).await;
        studio.app.lifecycle.judge_now().await;
    };
    let time = async {
        there("session.opened").await;
        pass(6).await;
        there("session.keep_alive_granted").await;
        pass(60).await;
        // Long enough that the browser reads the last warning.
        tokio::time::sleep(Duration::from_secs(5)).await;
        // A server that did not look for minutes would warn once more.
        loop {
            pass(1).await;
        }
    };
    let beside = async {
        tokio::select! {
            never = agents(&studio, stand_in) => never,
            () = time => unreachable!("the time goes on"),
        }
    };
    browse(&studio, "idle.cjs", input, beside).await;
    let stopped = studio.events(&["session.stopped"]).await;
    assert_eq!(stopped.len(), 1);
    assert_eq!(stopped[0].detail["policy_cause"], "idle");
    studio.stop().await;
}

/// The account of the sessions. Only root can start an agent as somebody else.
fn uid() -> u32 {
    let own = rustix::process::geteuid();
    if own.is_root() { 1234 } else { own.as_raw() }
}

fn skipped() -> bool {
    let skipped = std::env::var(SKIP).is_ok_and(|v| v == "1");
    if skipped {
        eprintln!("SKIPPED: {SKIP}=1, so nothing was checked in a browser.");
    }
    skipped
}

/// A server that a browser can reach under the names it has for itself.
async fn studio(change: impl FnOnce(&mut Config)) -> Studio {
    let port = {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        free.local_addr().unwrap().port()
    };
    let studio = Studio::start(|config| {
        common::with_tls(config);
        config.server.listen = format!("127.0.0.1:{port}").parse().unwrap();
        config.server.public_port = port;
        change(config);
    })
    .await;
    // The account of the session has to reach the socket of the agents.
    let open = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(&studio.dir, open).unwrap();
    studio
}

/// Runs a script in the browser, with something beside it, and gives what it
/// saw.
async fn browse(
    studio: &Studio,
    script: &str,
    mut input: Value,
    beside: impl Future<Output = Infallible>,
) -> Value {
    let port = studio.address.port();
    input["origin"] = format!("https://studio.example.org:{port}").into();
    input["content"] = "sessions.example.net".into();
    let browser = tokio::process::Command::new("node")
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/browser")
                .join(script),
        )
        .env("OPENSEAT_BROWSER_TEST", input.to_string())
        .kill_on_drop(true)
        .output();
    let output = tokio::select! {
        output = browser => output.unwrap_or_else(|e| {
            panic!("`node` could not be run ({e}). Install it with Playwright, or set {SKIP}=1.")
        }),
        never = beside => match never {},
    };
    let seen: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        let why = String::from_utf8_lossy(&output.stderr);
        panic!("The script gave no result; it needs Playwright, or set {SKIP}=1.\n{why}")
    });
    assert_eq!(seen["ok"], true, "{seen:#}");
    assert_eq!(seen["complaints"], json!([]), "{seen:#}");
    seen
}

/// AT-INTF-01-1 and -4 and the pages of the account over the real API: a long
/// list, a token that works until it is revoked, a second browser that is
/// signed out, and the command line that is let in or refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_intf_01_the_account_and_a_long_list() {
    if skipped() {
        return;
    }
    let studio = studio(|_| {}).await;
    let ana = studio.person("ana", false).await;
    let bo = studio.person("bo", false).await;
    for _ in 0..SESSIONS {
        studio.running(&ana).await;
        studio.time.advance(Duration::from_secs(1));
    }
    studio.running(&bo).await;
    let approved = device(&studio, "laptop").await;
    let refused = device(&studio, "<b>stranger</b>").await;
    let input = json!({
        "name": "ana", "password": "a good password", "sessions": SESSIONS,
        "approve": approved["user_code"], "refuse": refused["user_code"],
    });
    browse(&studio, "account.cjs", input, agents(&studio, stand_in)).await;

    // The command line may not ask sooner than this.
    studio.time.advance(Duration::from_secs(5));
    // The command line has its token, and it is a token of the person.
    let (status, answer) = poll(&studio, &approved).await;
    assert_eq!(status, 200, "{answer}");
    let token = answer["access_token"].as_str().unwrap();
    let request = format!(
        "GET /api/v1/me HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\n\
         Connection: close\r\n\r\n",
        host(&studio)
    );
    let (status, me) = parted(&studio.tls("studio.example.org", &request).await.1);
    assert_eq!((status, &me["name"]), (200, &json!("ana")));
    let (status, answer) = poll(&studio, &refused).await;
    assert_eq!((status, &answer["error"]), (400, &json!("access_denied")));
    studio.stop().await;
}

/// AT-INTF-02-1 to -4, AT-PORT-03-1, AT-PORT-05-2 and AT-PORT-05-4 in a
/// browser: the page of the ports, a share with a person, a public link and
/// its visitor, and the end of both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_intf_02_ports_are_shared_and_visited() {
    if skipped() {
        return;
    }
    let studio = studio(|config| {
        config.sharing.default_ceiling = openseat_studio_types::sharing::Ceiling::PublicLink;
    })
    .await;
    studio.person("ana", false).await;
    studio.person("bob", false).await;
    studio.person("adm", true).await;
    studio.account("ana", Some(uid()));
    let input = json!({"name": "ana", "password": "a good password"});
    // An hour passes once the link is over, and with it the other share.
    let time = async {
        while studio.events(&["port.unshared"]).await.is_empty() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        studio.time.advance(Duration::from_secs(3600));
        std::future::pending::<Infallible>().await
    };
    let beside = async {
        tokio::select! {
            never = agents(&studio, stand_in) => never,
            never = time => never,
        }
    };
    browse(&studio, "ports.cjs", input, beside).await;
    let events = studio.events(&["port.shared", "port.unshared"]).await;
    let told: Vec<_> = events
        .iter()
        .map(|e| (e.kind.as_str(), e.reason.as_deref()))
        .collect();
    assert_eq!(
        told,
        [
            ("port.shared", Some("sharing.principal_unknown")),
            ("port.shared", None),
            ("port.shared", None),
            ("port.unshared", None),
            ("port.unshared", Some("sharing.grant_expired")),
        ]
    );
    assert_eq!(studio.events(&["public_link.exchanged"]).await.len(), 1);
    studio.stop().await;
}

/// More than one page of them.
const SESSIONS: usize = 60;

fn host(studio: &Studio) -> String {
    format!("studio.example.org:{}", studio.address.port())
}

/// What the command line sends: a form, without a cookie.
async fn form(studio: &Studio, path: &str, body: &str) -> (u16, Value) {
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\r\n{body}",
        host(studio),
        body.len()
    );
    parted(&studio.tls("studio.example.org", &request).await.1)
}

fn parted(answer: &str) -> (u16, Value) {
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    let object = body.find('{').zip(body.rfind('}'));
    let object = object.map_or("null", |(from, to)| &body[from..=to]);
    (status, serde_json::from_str(object).unwrap())
}

async fn device(studio: &Studio, label: &str) -> Value {
    let label = label
        .replace('<', "%3C")
        .replace('>', "%3E")
        .replace('/', "%2F");
    let body = format!("scope=read&label={label}");
    let (status, answer) = form(studio, "/auth/device/code", &body).await;
    assert_eq!(status, 200, "{answer}");
    answer
}

async fn poll(studio: &Studio, started: &Value) -> (u16, Value) {
    let code = started["device_code"].as_str().unwrap();
    let grant = "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code";
    let body = format!("grant_type={grant}&device_code={code}");
    form(studio, "/auth/device/token", &body).await
}

/// AT-SESS-04-1 and -3 with the real agent, which starts the real ttyd and
/// code-server: a command typed into the terminal leaves a file, which the
/// editor shows after the terminal was stopped.
///
/// `OPENSEAT_STUDIO_TEST_AGENT` names the program of the agent and
/// `STUDIO_TEST_PATH` the search path with the products. It needs root,
/// because the directories of a session have fixed names: each agent has a
/// `/run` and a `/home` of its own, and nothing of the host changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, the program of the agent and the products"]
async fn at_sess_04_the_real_agent_with_real_products() {
    let types = ["terminal", "code-server"].map(str::to_owned);
    let studio = studio(|config| {
        config.session_types = types.to_vec();
        config.presets[0].session_types = types.to_vec();
    })
    .await;
    studio.person("ana", false).await;
    studio.account("ana", Some(uid()));
    let home = studio.dir.join("home");
    std::fs::create_dir(&home).unwrap();
    std::os::unix::fs::chown(&home, Some(uid()), Some(uid())).unwrap();
    let input = json!({"name": "ana", "password": "a good password", "home": home});
    let real = |told: &Told| real_agent(told, &home);
    browse(&studio, "products.cjs", input, agents(&studio, real)).await;
    studio.stop().await;
}

/// AT-TYPE-02-1, AT-TYPE-03-1 and AT-TYPE-05-1 with the real products: a cell
/// runs over the WebSocket, a reload keeps the kernel, a stop keeps the files,
/// another person gets nothing, no address has a secret, and no request goes
/// to another host. `STUDIO_TEST_NOTEBOOKS` names some of the types.
///
/// It needs what the test above needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, the program of the agent and the products"]
async fn at_type_02_notebooks_with_real_products() {
    let types = std::env::var("STUDIO_TEST_NOTEBOOKS");
    let types = types.unwrap_or_else(|_| "jupyterlab jupyter-notebook pluto".into());
    let types: Vec<String> = types.split_whitespace().map(str::to_owned).collect();
    let studio = studio(|config| {
        config.session_types = types.clone();
        config.presets[0].session_types = types.clone();
    })
    .await;
    studio.person("ana", false).await;
    studio.person("ben", false).await;
    studio.account("ana", Some(uid()));
    let home = studio.dir.join("home");
    std::fs::create_dir(&home).unwrap();
    std::os::unix::fs::chown(&home, Some(uid()), Some(uid())).unwrap();
    let input = json!({"name": "ana", "other": "ben", "password": "a good password",
        "home": home, "types": types});
    let real = |told: &Told| real_agent(told, &home);
    browse(&studio, "notebooks.cjs", input, agents(&studio, real)).await;
    studio.stop().await;
}

/// AT-TYPE-01-4 with the real code-server: no chat, no directory of it and no
/// request to another host, unless the operator turned the chat on. Settings
/// of the person change nothing of it. Those of a folder, which can come with
/// a repository, show the chat, but do not start the host of its agents.
///
/// It needs what the test above needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, the program of the agent and the products"]
async fn at_type_01_4_the_operator_decides_on_the_ai_chat() {
    for case in ["off", "on", "folder"] {
        let chat = case == "on";
        let types = vec!["code-server".to_owned()];
        let studio = studio(|config| {
            config.session_types = types.clone();
            config.presets[0].session_types = types;
            config.code_server_ai_chat = chat;
        })
        .await;
        studio.person("ana", false).await;
        studio.account("ana", Some(uid()));
        let home = studio.dir.join("home");
        let editor = home.join(".local/share/code-server");
        let wish = r#"{"chat.disableAIFeatures": false, "editor.tabSize": 3}"#;
        let mut settings = vec!["Machine/settings.json"];
        settings.extend((case == "on").then_some("User/settings.json"));
        let mut files: Vec<PathBuf> = settings.iter().map(|f| editor.join(f)).collect();
        files.extend((case == "folder").then(|| home.join(".vscode/settings.json")));
        for file in &files {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, wish).unwrap();
            for path in file.ancestors().take_while(|p| *p != studio.dir) {
                std::os::unix::fs::chown(path, Some(uid()), Some(uid())).unwrap();
            }
        }
        let input = json!({"name": "ana", "password": "a good password", "case": case});
        let real = |told: &Told| real_agent(told, &home);
        browse(&studio, "chat.cjs", input, agents(&studio, real)).await;
        assert_eq!(home.join(".copilot").exists(), chat, "{case}");
        // The host writes its address there when it listens on a TCP port.
        assert!(!home.join(".config/code-server/agent-host").exists());
        let read = |file: &str| -> Value {
            serde_json::from_str(&std::fs::read_to_string(editor.join(file)).unwrap()).unwrap()
        };
        let machine = read("Machine/settings.json");
        assert_eq!(machine["editor.tabSize"], 3, "{case}");
        assert_eq!(machine["chat.disableAIFeatures"], !chat, "{case}");
        // The first settings of the person are written only where none were.
        let person = read("User/settings.json");
        let expected = if chat { json!(null) } else { json!("off") };
        assert_eq!(person["telemetry.telemetryLevel"], expected, "{case}");
        studio.stop().await;
    }
}

/// The agent as the unit of a session starts it, as far as a test can.
fn real_agent(told: &Told, home: &Path) -> tokio::process::Command {
    let variable = |name| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let material = json!({
        "launch_token": told.token, "session_id": told.session, "generation": told.generation,
        "handle": told.handle, "trust_anchor": "", "unix_socket": told.socket,
    });
    // Every mount is private. The shell stays in front of the agent: it is
    // killed with `unshare`, which a program that changed its account is not,
    // and everything in its process namespace ends with it.
    let script = r#"
mount -t tmpfs tmpfs /run
mkdir /run/home
mount --rbind /home /run/home
mount -t tmpfs tmpfs /home
for old in /run/home/*/; do
  new="/home/$(basename "$old")"
  mkdir "$new"
  mount --rbind "$old" "$new"
done
mkdir -p /home/ana "$DIR"
mount --bind "$HOME_OF_ANA" /home/ana
printf %s "$MATERIAL" > "$DIR/bootstrap.json"
chmod 700 "$DIR"
chmod 600 "$DIR/bootstrap.json"
chown -R "$ID:$ID" "$DIR"
cd /home/ana
setpriv --reuid "$ID" --regid "$ID" --clear-groups --no-new-privs env -i \
  PATH="$PRODUCTS:/usr/local/bin:/usr/bin:/bin" HOME=/home/ana USER=ana SHELL=/bin/sh \
  LANG=C.UTF-8 "$FILE_NAME=$DIR/bootstrap.json" "$DIR_NAME=$DIR" "$AGENT"
exit $?
"#;
    let mut command = tokio::process::Command::new("unshare");
    command
        .args(["--mount", "--pid", "--fork", "--kill-child", "--mount-proc"])
        .args(["sh", "-ec", script])
        .env("DIR", session_runtime_dir(&told.object))
        .env("HOME_OF_ANA", home)
        .env("MATERIAL", material.to_string())
        .env("ID", uid().to_string())
        .env("PRODUCTS", variable("STUDIO_TEST_PATH"))
        .env("AGENT", variable("OPENSEAT_STUDIO_TEST_AGENT"))
        .env("FILE_NAME", BOOTSTRAP_ENV)
        .env("DIR_NAME", RUNTIME_DIR_ENV);
    command
}

impl Studio {
    async fn store_events(&self, page: Page<i64>) -> Vec<AuditEvent> {
        let all = self.app.store.audit_events(Default::default(), page);
        all.await.unwrap()
    }
}

/// What an agent is told.
struct Told {
    token: String,
    socket: PathBuf,
    session: SessionId,
    generation: u32,
    handle: Handle,
    object: ObjectName,
}

/// This program again, as the agent of a session.
fn stand_in(told: &Told) -> tokio::process::Command {
    let text = json!({
        "token": told.token, "socket": told.socket, "session": told.session,
        "generation": told.generation, "handle": told.handle,
    });
    let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "an_agent", "--nocapture"])
        .env(AS_AGENT, text.to_string())
        .stdout(Stdio::null());
    if rustix::process::geteuid().is_root() {
        command.uid(uid()).gid(uid());
    }
    command
}

/// Starts an agent for every object that gets its material, and moves the
/// clock of the server as time goes by.
async fn agents(studio: &Studio, start: impl Fn(&Told) -> tokio::process::Command) -> Infallible {
    let mut known = HashSet::new();
    let mut children = Vec::new();
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        studio.time.advance(Duration::from_millis(100));
        let live = studio.app.store.live_objects("host".into()).await;
        for (session, object) in live.unwrap().rows {
            let Some(token) = studio.host.placed_token(&object.object_name) else {
                continue;
            };
            if !known.insert(token.clone()) {
                continue;
            }
            let told = Told {
                token,
                socket: studio.dir.join("agent.sock"),
                session: session.id,
                generation: object.generation,
                handle: session.handle,
                object: object.object_name,
            };
            let mut command = start(&told);
            command.stdin(Stdio::null()).kill_on_drop(true);
            children.push(command.spawn().unwrap());
        }
    }
}

/// Not a test of its own: the test above starts this program again as the
/// agent of a session, from the account of the session.
#[tokio::test]
async fn an_agent() {
    let Ok(told) = std::env::var(AS_AGENT) else {
        return;
    };
    let told: Value = serde_json::from_str(&told).unwrap();
    let text = |name: &str| told[name].as_str().unwrap().to_owned();
    let request = http::Request::get(format!("ws://localhost{AGENT_PATH}"))
        .header("Host", "localhost")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Protocol", AGENT_SUBPROTOCOL)
        .header("Authorization", format!("Bearer {}", text("token")))
        .body(())
        .unwrap();
    let stream = UnixStream::connect(text("socket")).await.unwrap();
    let config = Some(websocket_config(MAX));
    let (socket, _) = client_async_with_config(request, stream, config)
        .await
        .unwrap();
    let (mux, inbound) = Mux::start(WsByteStream::new(socket, MAX), Role::Agent, 256);
    let mut control = mux.open().await.unwrap();
    let hello = AgentFrame::Hello(Hello {
        protocol_versions: vec![1],
        agent_version: "0.1.0".into(),
        session_id: serde_json::from_value(told["session"].clone()).unwrap(),
        generation: serde_json::from_value(told["generation"].clone()).unwrap(),
        handle: Handle::parse(&text("handle")).unwrap(),
        started_at: SystemClock.now(),
        has_plan: false,
        features: Vec::new(),
    });
    write_control(&mut control, &hello).await.unwrap();
    tokio::spawn(product(inbound));
    let mut seq = 0;
    loop {
        match read_control::<ServerFrame, _>(&mut control).await {
            Ok(ServerFrame::Plan(_)) => {
                // Long enough that a person sees the progress.
                tokio::time::sleep(Duration::from_millis(2500)).await;
                seq += 1;
                let ready = AgentFrame::Ready(ReadyReport {
                    seq,
                    since: SystemClock.now(),
                    detail: String::new(),
                });
                write_control(&mut control, &ready).await.unwrap();
            }
            Ok(ServerFrame::Welcome(_)) => {}
            Ok(ServerFrame::HookRun(_)) => panic!("no hook is configured"),
            Ok(ServerFrame::HeartbeatAck(_)) | Ok(ServerFrame::RotateCredential(_)) => {}
            Ok(ServerFrame::Stop(_) | ServerFrame::Close(_)) | Err(_) => return,
        }
        if seq > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            // It rests.
            seq += 1;
            let rests = AgentFrame::Activity(ActivityReport {
                seq,
                last_stream_activity_at: None,
                open_streams: 0,
                terminal_input_at: None,
                ssh_input_at: None,
                child_cpu_ms_delta: 0,
                established_connections: 0,
                cgroup_cpu_ms_delta: Some(0),
                product_busy: None,
            });
            if write_control(&mut control, &rests).await.is_err() {
                return;
            }
            seq += 1;
            let ports = AgentFrame::Ports(PortsReport {
                seq,
                listeners: listeners(),
            });
            if write_control(&mut control, &ports).await.is_err() {
                return;
            }
            // The session may have ended in this second.
            seq += 1;
            let beat = AgentFrame::Heartbeat(Seq { seq });
            if write_control(&mut control, &beat).await.is_err() {
                return;
            }
        }
    }
}

/// What listens in the session of the stand-in.
fn listeners() -> Vec<PortListener> {
    let program = |port| PortListener::Tcp {
        address: "127.0.0.1".parse().unwrap(),
        port,
        role: ListenerRole::Program,
    };
    let product = PortListener::Unix {
        path: "/run/session/product.sock".into(),
        role: ListenerRole::Product,
    };
    vec![program(8080), program(9090), product]
}

/// A product with one page, which says what it was asked for. A program on a
/// port has the same page under another name.
async fn product(mut inbound: Inbound) {
    while let Some(mut stream) = inbound.recv().await {
        tokio::spawn(async move {
            let open = StreamOpen::decode(&read_body(&mut stream).await.unwrap()).unwrap();
            let name = match open.target {
                StreamTarget::Tcp { port, .. } => format!("The program on {port}"),
                _ => "The product".to_owned(),
            };
            let ok = StreamResult::OPEN.encode(VERSION).unwrap();
            write_all(&mut stream, &ok).await.unwrap();
            let mut asked = Vec::new();
            while !asked.ends_with(b"\r\n\r\n") {
                let Ok(byte) = stream.read_u8().await else {
                    return;
                };
                asked.push(byte);
            }
            let asked = String::from_utf8_lossy(&asked);
            let path = asked.split(' ').nth(1).unwrap().replace('&', "&amp;");
            let page = format!(
                "<!doctype html><title>Product</title><link rel=icon href=data:,>\
                 <h1>{name}</h1><p id=path>{path}</p>"
            );
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{page}",
                page.len()
            );
            let _ = stream.write_all(answer.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
    }
}
