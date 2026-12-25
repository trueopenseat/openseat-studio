//! The whole server on a port, with the launcher in memory. A client that
//! speaks the side of the agent stands where the program of a session would.

mod common;

use common::broker::Broker;
use common::{Ask, Person, Reply, Studio, browser, program};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use openseat_studio_agent::channel::{
    ChannelStream, Mux, Role, VERSION, WsByteStream, read_body, read_control, websocket_config,
    write_all, write_control,
};
use openseat_studio_types::agent::{
    AgentFrame, Hello, ReadyReport, Seq, ServerFrame, StreamOpen, StreamResult,
};
use openseat_studio_types::audit::{AuditEvent, Outcome};
use openseat_studio_types::authz::Scope;
use openseat_studio_types::config::Level;
use openseat_studio_types::handle::Handle;
use openseat_studio_types::id::SessionId;
use openseat_studio_types::time::Clock;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::task::JoinHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role as WsRole;

const SESSIONS: &str = "/api/v1/sessions";
const MAX: usize = 256 * 1024;

/// Waits for something that the server does by itself.
async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    for _ in 0..1000 {
        if done().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("it did not happen: {what}");
}

fn start_body() -> Value {
    json!({
        "session_type": "terminal",
        "environment": { "kind": "preset", "name": "team" },
        "resource_profile": "small",
    })
}

struct Running {
    id: SessionId,
    handle: Handle,
    agent: JoinHandle<()>,
}

impl Running {
    fn path(&self, more: &str) -> String {
        format!("{SESSIONS}/{}{more}", self.id)
    }
}

async fn state(studio: &Studio, who: &Person, id: SessionId) -> String {
    let path = format!("{SESSIONS}/{id}");
    let reply = studio.ask(browser(who, "GET", &path)).await;
    match reply.status {
        200 => reply.json()["state"].as_str().unwrap().to_owned(),
        status => format!("{status}"),
    }
}

/// Takes a session from its start to `running`.
async fn run(studio: &Studio, who: &Person) -> Running {
    let ask = browser(who, "POST", SESSIONS).with(start_body());
    let reply = studio.ask(ask).await;
    assert_eq!(reply.status, 202, "{}", reply.text);
    follow(studio, who, &reply).await
}

async fn follow(studio: &Studio, who: &Person, started: &Reply) -> Running {
    let started = started.json();
    let id: SessionId = serde_json::from_value(started["id"].clone()).unwrap();
    let handle: Handle = serde_json::from_value(started["handle"].clone()).unwrap();
    let object = handle.object_name(1);
    until("the start on the host", async || {
        studio.host.placed_token(&object).is_some()
    })
    .await;
    // The endpoint compares the account of the socket, which is that of this
    // test and not that of the invented host.
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
    let sql = format!(
        "UPDATE session_objects SET identity = json_set(identity, '$.uid', {uid})
         WHERE session_id = '{id}'"
    );
    studio.store.seed(Box::leak(sql.into())).await.unwrap();
    let token = studio.host.placed_token(&object).unwrap();
    let agent = tokio::spawn(agent(studio, id, handle.clone(), &token).await);
    until("running", async || {
        state(studio, who, id).await == "running"
    })
    .await;
    Running { id, handle, agent }
}

/// The side of the agent: it is ready at once, and every data stream leads to
/// a product that says which path it was asked for.
async fn agent(
    studio: &Studio,
    id: SessionId,
    handle: Handle,
    token: &str,
) -> impl Future<Output = ()> + Send + 'static {
    let request = http::Request::get("ws://localhost/api/v1/agent/connect")
        .header("Host", "localhost")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Protocol", "openseat-studio-agent.v1")
        .header("Authorization", format!("Bearer {token}"))
        .body(())
        .unwrap();
    let stream = UnixStream::connect(studio.dir.join("agent.sock"))
        .await
        .unwrap();
    let config = Some(websocket_config(MAX));
    let (socket, _) = tokio_tungstenite::client_async_with_config(request, stream, config)
        .await
        .unwrap();
    let started_at = studio.time.now();
    async move {
        let (mux, mut inbound) = Mux::start(WsByteStream::new(socket, MAX), Role::Agent, 256);
        let mut control = mux.open().await.unwrap();
        let hello = Hello {
            protocol_versions: vec![1],
            agent_version: "0.1.0".into(),
            session_id: id,
            generation: 1,
            handle,
            started_at,
            has_plan: false,
            features: Vec::new(),
        };
        say(&mut control, AgentFrame::Hello(hello)).await;
        loop {
            tokio::select! {
                frame = read_control::<ServerFrame, _>(&mut control) => match frame {
                    Ok(ServerFrame::Plan(_)) => {
                        let ready = ReadyReport { seq: 1, since: started_at, detail: String::new() };
                        say(&mut control, AgentFrame::Ready(ready)).await;
                        say(&mut control, AgentFrame::Heartbeat(Seq { seq: 2 })).await;
                    }
                    Ok(ServerFrame::Close(_)) | Err(_) => return,
                    Ok(_) => {}
                },
                stream = inbound.recv() => match stream {
                    Some(stream) => { tokio::spawn(product(stream)); }
                    None => return,
                },
            }
        }
    }
}

async fn say(control: &mut ChannelStream, frame: AgentFrame) {
    let _ = write_control(control, &frame).await;
}

/// Answers one request with its first line and its cookies, or repeats the
/// messages of a WebSocket.
async fn product(mut stream: ChannelStream) {
    StreamOpen::decode(&read_body(&mut stream).await.unwrap()).unwrap();
    let ok = StreamResult::OPEN.encode(VERSION).unwrap();
    write_all(&mut stream, &ok).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read_u8().await {
            Ok(byte) => head.push(byte),
            Err(_) => return,
        }
    }
    let head = String::from_utf8(head).unwrap();
    let key = head.lines().find_map(|l| {
        let (name, value) = l.split_once(':')?;
        let key = name.eq_ignore_ascii_case("sec-websocket-key");
        key.then(|| value.trim())
    });
    if let Some(key) = key {
        let accept = derive_accept_key(key.as_bytes());
        let answer = format!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        write_all(&mut stream, answer.as_bytes()).await.unwrap();
        let mut socket = WebSocketStream::from_raw_socket(stream, WsRole::Server, None).await;
        while let Some(Ok(message)) = socket.next().await {
            if message.is_text() {
                let _ = socket.send(message).await;
            }
        }
        return;
    }
    let seen: String = head
        .lines()
        .filter(|l| l.starts_with("GET ") || l.to_ascii_lowercase().starts_with("cookie"))
        .collect();
    let body = format!("the product saw {seen}");
    let answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = write_all(&mut stream, answer.as_bytes()).await;
}

/// A browser: one cookie jar for each host, over real connections.
#[derive(Default)]
struct Jar(Vec<(String, String)>);

impl Jar {
    fn header(&self, host: &str) -> String {
        let cookies: Vec<_> = self
            .0
            .iter()
            .filter(|(h, _)| h == host)
            .map(|(_, c)| c.as_str())
            .collect();
        match cookies.is_empty() {
            true => String::new(),
            false => format!("Cookie: {}\r\n", cookies.join("; ")),
        }
    }

    fn keep(&mut self, host: &str, answer: &str) {
        for line in answer.split("\r\n\r\n").next().unwrap().lines() {
            if let Some(cookie) = line.strip_prefix("set-cookie: ") {
                let pair = cookie.split(';').next().unwrap();
                let name = pair.split_once('=').unwrap().0.to_owned() + "=";
                self.0.retain(|(h, c)| h != host || !c.starts_with(&name));
                if !cookie.contains("Max-Age=0") {
                    self.0.push((host.to_owned(), pair.to_owned()));
                }
            }
        }
    }

    /// Goes to an address and follows where it leads.
    async fn go(&mut self, studio: &Studio, address: &str) -> (Vec<String>, String) {
        let (mut address, mut way) = (address.to_owned(), Vec::new());
        for _ in 0..10 {
            let rest = address.strip_prefix("https://").unwrap();
            let (host, path) = rest.split_once('/').unwrap();
            way.push(format!("{host}/{}", path.split('?').next().unwrap()));
            let answer = studio
                .raw(&format!(
                    "GET /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\
                     X-Forwarded-Proto: https\r\nAccept: text/html\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n{}\r\n",
                    self.header(host)
                ))
                .await;
            self.keep(host, &answer);
            match answer.lines().find_map(|l| l.strip_prefix("location: ")) {
                Some(to) if to.starts_with('/') => address = format!("https://{host}{to}"),
                Some(to) => address = to.to_owned(),
                None => return (way, answer),
            }
        }
        panic!("the browser goes round in circles: {way:?}");
    }
}

/// From the sign-in to the deletion, over the port of the server.
#[tokio::test]
async fn a_session_from_sign_in_to_deletion() {
    // The proxy in front of the Studio ends TLS and says so.
    let studio = Studio::start(|c| c.server.trusted_proxies = vec![[127, 0, 0, 1].into()]).await;
    studio.person("ana", false).await;
    let mut jar = Jar::default();

    // Sign in.
    let form = "method=local&name=ana&password=a+good+password";
    let answer = studio
        .raw(&format!(
            "POST /auth/sign-in HTTP/1.1\r\nHost: studio.example.org\r\nConnection: close\r\n\
             Origin: https://studio.example.org\r\nX-Forwarded-Proto: https\r\nAccept: text/html\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
            form.len()
        ))
        .await;
    assert!(answer.starts_with("HTTP/1.1 303 "), "{answer}");
    jar.keep("studio.example.org", &answer);
    let me = {
        let cookie = jar.0[0].1.clone();
        let mut ana = Person {
            id: openseat_studio_types::id::UserId::new(),
            cookie,
        };
        let me = studio.ask(browser(&ana, "GET", "/api/v1/me")).await;
        ana.id = serde_json::from_value(me.json()["user"]["id"].clone()).unwrap_or(ana.id);
        ana
    };

    // Create.
    let session = run(&studio, &me).await;

    // Open: over the Studio host and back to the host of the session.
    let reply = studio
        .ask(browser(&me, "POST", &session.path("/open")))
        .await;
    assert_eq!(reply.status, 200, "{}", reply.text);
    let url = reply.json()["url"].as_str().unwrap().to_owned();
    let (way, answer) = jar.go(&studio, &url).await;
    let host = format!("{}.sessions.example.net", session.handle);
    assert!(
        answer.contains("the product saw GET / HTTP/1.1"),
        "{answer}"
    );
    assert_eq!(way.last().unwrap(), &format!("{host}/"));
    // The product gets no cookie of the Studio, and somebody else gets
    // nothing of the product.
    assert!(!answer.contains("saw GET / HTTP/1.1Cookie"), "{answer}");
    let (_, answer) = Jar::default()
        .go(&studio, &format!("https://{host}/"))
        .await;
    assert!(!answer.contains("the product saw"), "{answer}");
    assert_eq!(studio.events(&["session.opened"]).await.len(), 1);

    // Stop. The product is out of reach then.
    let reply = studio
        .ask(browser(&me, "POST", &session.path("/stop")))
        .await;
    assert_eq!(reply.status, 202, "{}", reply.text);
    until("stopped", async || {
        state(&studio, &me, session.id).await == "stopped"
    })
    .await;
    let (_, answer) = jar.go(&studio, &format!("https://{host}/")).await;
    assert!(!answer.contains("the product saw"), "{answer}");
    let reply = studio
        .ask(browser(&me, "POST", &session.path("/open")))
        .await;
    assert_eq!(reply.status, 200, "{}", reply.text);

    // Delete.
    let reply = studio.ask(browser(&me, "DELETE", &session.path(""))).await;
    assert!(reply.status < 300, "{}", reply.text);
    until("deleted", async || {
        let all = studio.ask(browser(&me, "GET", SESSIONS)).await;
        all.items().iter().all(|s| s["state"] == "deleted")
    })
    .await;
    session.agent.await.unwrap();

    let events = studio.events(&[]).await;
    let kinds: Vec<_> = events
        .iter()
        .filter(|e| e.subject.id == Some(session.id.to_string()) && e.outcome == Outcome::Success)
        .map(|e| e.kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "session.launched",
            "session.opened",
            "session.stopped",
            "session.deleted"
        ]
    );
    studio.stop().await;
}

/// AT-ACCS-02-3, AT-ACCS-03-2, AT-ACCS-03-3 and AT-ACCS-03-7, with a session
/// that really runs.
#[tokio::test]
async fn at_accs_02_3_and_03_2_3_7_owners_and_administrators_control() {
    let studio = Studio::start(|_| {}).await;
    let ana = studio.person("ana", false).await;
    let bea = studio.person("bea", true).await;
    let (first, second) = (run(&studio, &ana).await, run(&studio, &ana).await);

    // 03-3: the log of the start, but not what the product wrote.
    let path = first.path("/logs?source=startup");
    let reply = studio.ask(browser(&bea, "GET", &path)).await;
    assert_eq!(reply.status, 200, "{}", reply.text);
    let path = first.path("/logs?source=runtime");
    let reply = studio.ask(browser(&bea, "GET", &path)).await;
    assert_eq!(
        (reply.status, reply.code().as_str()),
        (403, "access.denied")
    );
    let viewed = studio.events(&["session.viewed"]).await;
    assert_eq!(viewed.len(), 2);
    assert_eq!(viewed[0].reason.as_deref(), Some("launch_log"));
    assert_eq!(viewed[0].detail["owner"], json!(ana.id));
    assert_eq!(viewed[1].outcome, Outcome::Denied);
    assert_eq!(viewed[1].detail["requested"], "product_output");
    assert!(!viewed[1].detail.contains_key("owner"));

    // 02-3: a token of the owner. 03-2: an administrator.
    let token = studio.token(&ana, &[Scope::Session]).await;
    let reply = studio
        .ask(program(&token, "POST", &first.path("/stop")))
        .await;
    assert_eq!(reply.status, 202, "{}", reply.text);
    let reply = studio
        .ask(browser(&bea, "POST", &second.path("/stop")))
        .await;
    assert_eq!(reply.status, 202, "{}", reply.text);
    for id in [first.id, second.id] {
        until("stopped", async || {
            state(&studio, &ana, id).await == "stopped"
        })
        .await;
    }
    let stopped = studio.events(&["session.stopped"]).await;
    assert_eq!(stopped.len(), 2);
    for (event, who) in stopped.iter().zip([&ana, &bea]) {
        assert_eq!(event.actor.id, Some(who.id));
        assert_eq!(event.outcome, Outcome::Success);
    }
    assert_eq!(stopped[1].detail["owner"], json!(ana.id));

    // 03-7: the home stays. The launcher contract has no call that removes
    // one, so the home of the fake host is as it was.
    let home = std::path::Path::new("/home/ana");
    studio.host.write_home(home, "work.txt");
    let reply = studio.ask(browser(&bea, "DELETE", &second.path(""))).await;
    assert!(reply.status < 300, "{}", reply.text);
    until("deleted", async || {
        !matches!(
            state(&studio, &ana, second.id).await.as_str(),
            "stopped" | "deleting"
        )
    })
    .await;
    assert!(studio.host.home(home).unwrap().contains("work.txt"));
    let deleted = studio.events(&["session.deleted"]).await;
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].actor.id, Some(bea.id));
    assert_eq!(deleted[0].detail["owner"], json!(ana.id));
    studio.stop().await;
}

/// AT-ACCS-03-4: whoever is disabled has no way in any more, and what runs
/// for them stops.
#[tokio::test]
async fn at_accs_03_4_disabling_a_user_ends_their_access() {
    let studio = Studio::start(|c| c.server.trusted_proxies = vec![[127, 0, 0, 1].into()]).await;
    let ana = studio.person("ana", false).await;
    let second = studio.sign_in("ana").await;
    let boss = studio.person("boss", true).await;
    let token = studio.token(&ana, &[Scope::Read]).await;
    let session = run(&studio, &ana).await;

    let path = format!("/api/v1/users/{}/disable", ana.id);
    let reply = studio.ask(browser(&boss, "POST", &path)).await;
    assert_eq!(reply.status, 200, "{}", reply.text);
    assert!(reply.json()["disabled_at"].is_string(), "{}", reply.text);

    let reply = studio.ask(program(&token, "GET", "/api/v1/me")).await;
    assert_eq!(
        (reply.status, reply.code().as_str()),
        (401, "auth.invalid_token")
    );
    for cookie in [&ana.cookie, &second] {
        let who = Person {
            id: ana.id,
            cookie: cookie.clone(),
        };
        let reply = studio.ask(browser(&who, "GET", "/api/v1/me")).await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (401, "auth.session_expired")
        );
    }
    until("stopped", async || {
        state(&studio, &boss, session.id).await == "stopped"
    })
    .await;

    let by_boss = |e: &AuditEvent| e.actor.id == Some(boss.id);
    let disabled = studio.events(&["user.disabled"]).await;
    assert_eq!(disabled.len(), 1);
    assert!(by_boss(&disabled[0]) && disabled[0].outcome == Outcome::Success);
    assert_eq!(disabled[0].reason.as_deref(), Some("disabled"));
    let ended = studio.events(&["sign_in_session.ended"]).await;
    assert_eq!(ended.len(), 2);
    assert!(
        ended
            .iter()
            .all(|e| e.reason.as_deref() == Some("revocation"))
    );
    let stopped = studio.events(&["session.stopped"]).await;
    assert_eq!(stopped.len(), 1);
    assert!(by_boss(&stopped[0]), "{stopped:?}");
    assert_eq!(stopped[0].subject.id, Some(session.id.to_string()));
    session.agent.await.unwrap();
    studio.stop().await;
}

/// AT-ACCS-03-5: the only administrator stays.
#[tokio::test]
async fn at_accs_03_5_the_only_administrator_cannot_be_disabled() {
    let studio = Studio::start(|_| {}).await;
    let boss = studio.person("boss", true).await;
    let path = format!("/api/v1/users/{}/disable", boss.id);
    let reply = studio.ask(browser(&boss, "POST", &path)).await;
    assert_eq!(
        (reply.status, reply.code().as_str()),
        (409, "role.last_administrator")
    );
    let told = studio.events(&["user.disabled"]).await;
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].outcome, Outcome::Denied);
    assert_eq!(told[0].reason.as_deref(), Some("role.last_administrator"));
    let again = Person {
        id: boss.id,
        cookie: studio.sign_in("boss").await,
    };
    let reply = studio.ask(browser(&again, "GET", "/api/v1/me")).await;
    assert_eq!(reply.status, 200, "{}", reply.text);
    studio.stop().await;
}

/// AT-IDEN-01-1, AT-IDEN-01-2, AT-IDEN-01-3 and AT-IDEN-03-1: a session runs
/// as the account that the host has for the person, and always as the same.
#[tokio::test]
async fn at_iden_01_1_to_3_and_03_1_a_person_keeps_their_account() {
    let studio = Studio::start(|_| {}).await;
    let ana = studio.person("ana", false).await;
    let boss = studio.person("boss", true).await;
    studio.account("ana", Some(1001));
    let start = async |who: &Person| {
        let ask = browser(who, "POST", SESSIONS).with(start_body());
        studio.ask(ask).await
    };
    let pinned = async || studio.app.store.pins(ana.id).await.unwrap();

    let first = run(&studio, &ana).await;
    let pin = pinned().await.remove(0);
    assert_eq!((pin.account.uid, pin.account.gid), (1001, 1001));
    assert_eq!(
        (pin.backend.as_str(), pin.account.name.as_str()),
        ("host", "ana")
    );

    // The name leads to another account now.
    studio.account("ana", Some(1002));
    let refused = start(&ana).await;
    assert_eq!(
        (refused.status, refused.code().as_str()),
        (403, "identity.changed")
    );
    assert_eq!(pinned().await[0].account.uid, 1001);

    // An administrator says that this is right.
    let path = format!("/api/v1/users/{}/identity-pins/host/clear", ana.id);
    let note = "the account moved to uid 1002";
    let ask = browser(&boss, "POST", &path).with(json!({ "reason": note }));
    let cleared = studio.ask(ask).await;
    assert!(cleared.status < 300, "{}", cleared.text);
    assert_eq!(start(&ana).await.status, 202);
    assert_eq!(pinned().await[0].account.uid, 1002);
    assert_eq!(state(&studio, &ana, first.id).await, "running");

    // No account, no session.
    let carl = studio.person("carl", false).await;
    studio.account("carl", None);
    let refused = start(&carl).await;
    assert_eq!(
        (refused.status, refused.code().as_str()),
        (403, "identity.no_account")
    );
    assert!(studio.app.store.pins(carl.id).await.unwrap().is_empty());

    let events = studio
        .events(&["identity.pinned", "identity.pin_cleared"])
        .await;
    let told: Vec<_> = events
        .iter()
        .map(|e| (e.kind.as_str(), e.detail["uid"].as_u64().unwrap()))
        .collect();
    assert_eq!(
        told,
        [
            ("identity.pinned", 1001),
            ("identity.pin_cleared", 1001),
            ("identity.pinned", 1002)
        ]
    );
    assert_eq!(events[1].detail["note"], note);
    let refused: Vec<_> = studio
        .events(&["session.launched"])
        .await
        .into_iter()
        .filter(|e| e.outcome == Outcome::Denied)
        .map(|e| e.reason.unwrap())
        .collect();
    assert_eq!(refused, ["identity.changed", "identity.no_account"]);
    studio.stop().await;
}

/// AT-INTF-04-3, the repeated start.
#[tokio::test]
async fn at_intf_04_3_a_repeated_start_makes_one_session() {
    let studio = Studio::start(|_| {}).await;
    let ana = studio.person("ana", false).await;
    let dora = studio.person("dora", false).await;
    let ask = |who: &Person, body: Value| -> Ask<'static> {
        browser(who, "POST", SESSIONS)
            .with(body)
            .header("idempotency-key", "one")
    };
    let (first, second) = tokio::join!(
        studio.ask(ask(&ana, start_body())),
        studio.ask(ask(&ana, start_body()))
    );
    assert_eq!((first.status, second.status), (202, 202), "{}", second.text);
    assert_eq!(first.json()["id"], second.json()["id"]);
    let mut other = start_body();
    other["resource_profile"] = json!("large");
    let reply = studio.ask(ask(&ana, other)).await;
    assert_eq!(reply.code(), "request.idempotency_conflict");
    let theirs = studio.ask(ask(&dora, start_body())).await;
    assert_eq!(theirs.status, 202, "{}", theirs.text);
    assert_ne!(theirs.json()["id"], first.json()["id"]);
    let all = studio.ask(browser(&ana, "GET", SESSIONS)).await;
    assert_eq!(all.items().len(), 1);
    studio.stop().await;
}

/// OPEN-03, REQP-02: where opening a stopped session resumes it, a person who
/// goes to it does so, and a page of another session does not.
#[tokio::test]
async fn a_page_of_another_session_cannot_resume_one() {
    let studio = Studio::start(|c| {
        c.server.trusted_proxies = vec![[127, 0, 0, 1].into()];
        // At this level the sessions share the site of the Studio, so the
        // browser sends its cookie with everything that their pages load.
        c.content.level = Level::Subdomain;
        c.content.domain = Some("sessions.example.org".to_owned());
        c.content.auto_resume = true;
    })
    .await;
    let ana = studio.person("ana", false).await;
    let session = run(&studio, &ana).await;
    let reply = studio
        .ask(browser(&ana, "POST", &session.path("/stop")))
        .await;
    assert_eq!(reply.status, 202, "{}", reply.text);
    let now = async || state(&studio, &ana, session.id).await;
    until("stopped", async || now().await == "stopped").await;

    let open = async |site: &str, mode: &str, dest: &str| {
        let request = format!(
            "GET /open?host={}&path=%2F HTTP/1.1\r\nHost: studio.example.org\r\n\
             Connection: close\r\nX-Forwarded-Proto: https\r\nAccept: text/html\r\nCookie: {}\r\n\
             Sec-Fetch-Site: {site}\r\nSec-Fetch-Mode: {mode}\r\nSec-Fetch-Dest: {dest}\r\n\r\n",
            session.handle, ana.cookie
        );
        studio.raw(&request).await
    };
    for site in ["same-site", "cross-site"] {
        for (mode, dest) in [
            ("cors", "empty"),
            ("no-cors", "empty"),
            ("no-cors", "image"),
            ("navigate", "iframe"),
        ] {
            let answer = open(site, mode, dest).await;
            assert_eq!(now().await, "stopped", "{site} {mode} {dest}");
            assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
            assert!(answer.contains("auth.origin_refused"), "{answer}");
        }
    }
    assert!(studio.events(&["session.resumed"]).await.is_empty());

    let answer = open("same-site", "navigate", "document").await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert_ne!(now().await, "stopped");
    let resumed = studio.events(&["session.resumed"]).await;
    assert_eq!(resumed.len(), 1);
    assert_eq!(resumed[0].actor.id, Some(ana.id));
    studio.stop().await;
}

/// A log that is followed has no end of its own, so a stop does not wait for
/// it. The client sees that the answer is not whole.
#[tokio::test]
async fn a_stop_does_not_wait_for_a_followed_log() {
    let studio = Studio::start(|_| {}).await;
    let ana = studio.person("ana", false).await;
    let ask = browser(&ana, "POST", SESSIONS).with(start_body());
    let started = studio.ask(ask).await.json();
    let handle: Handle = serde_json::from_value(started["handle"].clone()).unwrap();
    until("the start on the host", async || {
        studio.host.placed_token(&handle.object_name(1)).is_some()
    })
    .await;
    // No agent comes, so the session goes on starting.
    let mut stream = tokio::net::TcpStream::connect(studio.address)
        .await
        .unwrap();
    let request = format!(
        "GET {SESSIONS}/{}/logs?source=startup&follow=true HTTP/1.1\r\nHost: studio.example.org\r\n\
         Cookie: {}\r\n\r\n",
        started["id"].as_str().unwrap(),
        ana.cookie
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    while !String::from_utf8_lossy(&answer).contains("\"source\":\"startup\"") {
        assert_ne!(stream.read_buf(&mut answer).await.unwrap(), 0);
    }

    let begun = std::time::Instant::now();
    studio.stop().await;
    let took = begun.elapsed();
    assert!(took < Duration::from_secs(15), "it took {took:?}");
    let _ = stream.read_to_end(&mut answer).await;
    assert!(!answer.ends_with(b"0\r\n\r\n"), "the end looks regular");
}

/// Opens a session as a browser does, and a WebSocket to its product.
async fn socket(studio: &Studio, who: &Person, session: &Running) -> TcpStream {
    let mut jar = Jar(vec![("studio.example.org".to_owned(), who.cookie.clone())]);
    let reply = studio
        .ask(browser(who, "POST", &session.path("/open")))
        .await;
    let url = reply.json()["url"].as_str().unwrap().to_owned();
    let (_, answer) = jar.go(studio, &url).await;
    assert!(answer.contains("the product saw"), "{answer}");

    let host = format!("{}.sessions.example.net", session.handle);
    let mut stream = TcpStream::connect(studio.address).await.unwrap();
    let request = format!(
        "GET /ws HTTP/1.1\r\nHost: {host}\r\nOrigin: https://{host}\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{}\r\n",
        jar.header(&host)
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    stream
}

/// The bytes of a WebSocket are not read as HTTP. Here they look like a
/// request with a broken body. Such a connection is kept for ten seconds
/// after its end, to read the rest of the body; a WebSocket is just closed.
#[tokio::test]
async fn a_message_that_looks_like_a_bad_request_is_no_request() {
    let studio = Studio::start(|c| c.server.trusted_proxies = vec![[127, 0, 0, 1].into()]).await;
    let ana = studio.person("ana", false).await;
    let session = run(&studio, &ana).await;
    let stream = socket(&studio, &ana, &session).await;

    // One text frame. Its mask is zero, so that the text is on the wire as it
    // is.
    let text = "GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n";
    let mut frame = vec![0x81, 0x80 | u8::try_from(text.len()).unwrap(), 0, 0, 0, 0];
    frame.extend(text.as_bytes());
    let mut socket = WebSocketStream::from_raw_socket(stream, WsRole::Client, None).await;
    for _ in 0..2 {
        socket.get_mut().write_all(&frame).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match socket.next().await {
                    Some(Ok(Message::Ping(_))) => {}
                    other => return other,
                }
            }
        });
        let answer = answer.await.expect("an answer").expect("an open socket");
        assert_eq!(answer.unwrap(), Message::text(text));
    }
    socket.close(None).await.unwrap();
    while let Some(Ok(_)) = socket.next().await {}
    // The system refuses bytes for a socket that the server has closed, and
    // takes them as long as the server still reads.
    let closed = async {
        while socket.get_mut().write_all(b"x").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let closed = tokio::time::timeout(Duration::from_secs(5), closed).await;
    assert!(closed.is_ok(), "the server still reads");
    studio.stop().await;
}

/// What somebody has open ends at once with their role or their account, when
/// an administrator takes it over the API: a log that they follow, the
/// connections to their sessions, and their sign-in. Only a disabled person
/// loses the sessions and the tokens too.
#[tokio::test]
async fn a_demotion_and_a_disabling_end_what_is_open() {
    let soon = Duration::from_secs(20);
    for disabling in [false, true] {
        let studio =
            Studio::start(|c| c.server.trusted_proxies = vec![[127, 0, 0, 1].into()]).await;
        let root = studio.person("root", true).await;
        let adm = studio.person("adm", true).await;
        let ana = studio.person("ana", false).await;
        let token = studio.token(&adm, &[Scope::Read]).await;
        let session = run(&studio, &adm).await;
        let stream = socket(&studio, &adm, &session).await;
        let mut socket = WebSocketStream::from_raw_socket(stream, WsRole::Client, None).await;
        socket.send(Message::text("one")).await.unwrap();

        // It has no agent, so its start and the log of it go on.
        let ask = browser(&ana, "POST", SESSIONS).with(start_body());
        let started = studio.ask(ask).await.json();
        let log = format!(
            "{SESSIONS}/{}/logs?source=startup&follow=true",
            started["id"].as_str().unwrap()
        );
        let mut followed = studio.open(browser(&adm, "GET", &log)).await;
        let mut own = studio.open(browser(&ana, "GET", &log)).await;
        for log in [&mut followed, &mut own] {
            log.frame().await.unwrap().unwrap();
        }

        let user = format!("/api/v1/users/{}", adm.id);
        let reply = if disabling {
            let path = format!("{user}/disable");
            studio.ask(browser(&root, "POST", &path)).await
        } else {
            let path = format!("{user}/roles/administrator");
            studio.ask(browser(&root, "DELETE", &path)).await
        };
        assert!(reply.status < 300, "{}", reply.text);

        // Both are judged at an interval too, which is far longer than this.
        let cut = async { while let Some(Ok(_)) = followed.frame().await {} };
        tokio::time::timeout(soon, cut).await.expect("the log ends");
        let closed = async {
            while let Some(Ok(message)) = socket.next().await {
                if message.is_close() {
                    break;
                }
            }
        };
        let closed = tokio::time::timeout(soon, closed).await;
        closed.expect("the connection ends");
        let me = studio.ask(browser(&adm, "GET", "/api/v1/me")).await;
        assert_eq!(me.code(), "auth.session_expired");

        let mine = format!("{SESSIONS}/{}", session.id);
        let by_token = studio.ask(program(&token, "GET", &mine)).await;
        if disabling {
            assert_eq!(by_token.code(), "auth.invalid_token");
            let gone = async || state(&studio, &root, session.id).await == "stopped";
            until("stopped", gone).await;
            session.agent.await.unwrap();
            let stopped = studio.events(&["session.stopped"]).await;
            assert_eq!(stopped.len(), 1);
            assert_eq!(stopped[0].actor.id, Some(root.id));
            assert_eq!(stopped[0].detail["owner"], json!(adm.id));
        } else {
            assert_eq!(by_token.json()["state"], "running", "{}", by_token.text);
            assert!(studio.events(&["session.stopped"]).await.is_empty());
        }
        // Nobody else loses anything.
        assert_eq!(state(&studio, &ana, session.id).await, "403");
        let still = tokio::time::timeout(Duration::from_millis(200), async {
            while let Some(Ok(_)) = own.frame().await {}
        });
        assert!(still.await.is_err(), "the log of the owner goes on");
        studio.stop().await;
    }
}

/// AT-IDEN-02-9 (DL-355): the host is asked about an account of a directory
/// at each start and each resume. An account of the host itself is not.
#[tokio::test]
async fn at_iden_02_9_an_account_of_a_directory_is_asked_about() {
    let studio = Studio::start(|c| c.content.auto_resume = true).await;
    let broker = Broker::start(&studio);
    let ana = studio.person("ana", false).await;
    let ben = studio.person("ben", false).await;
    studio.directory_account("ana", 1001);
    let first = run(&studio, &ana).await;
    let second = run(&studio, &ana).await;
    let question = json!({ "op": "check_account", "user": "ana" });
    assert_eq!(broker.asked(), [question.clone(), question.clone()]);
    let ask = async |path: String| studio.ask(browser(&ana, "POST", &path)).await;
    let start = async |who: &Person| {
        let ask = browser(who, "POST", SESSIONS).with(start_body());
        studio.ask(ask).await
    };
    assert_eq!(ask(second.path("/stop")).await.status, 202);
    let is = async |session: &Running| state(&studio, &ana, session.id).await;
    until("stopped", async || is(&second).await == "stopped").await;

    let expired = "identity.account_expired";
    broker.says("check_account", "ana", json!({ "result": expired }));
    let token = studio.token(&ana, &[Scope::Read, Scope::Session]).await;
    let starts = || {
        let all = studio.host.operations();
        all.into_iter().filter(|o| *o == "start").count()
    };
    assert_eq!(starts(), 2);
    let by_browser = start(&ana).await;
    let by_token = program(&token, "POST", SESSIONS).with(start_body());
    let by_token = studio.ask(by_token).await;
    let resume = ask(second.path("/resume")).await;
    for reply in [by_browser, by_token, resume] {
        assert_eq!((reply.status, reply.code().as_str()), (403, expired));
    }
    // The page has the sentence and does not load itself again.
    broker.asked();
    let page = format!("/open?host={}&path=%2F", second.handle);
    let page = studio
        .ask(browser(&ana, "GET", &page).header("accept", "text/html"))
        .await;
    assert_eq!(page.status, 403, "{}", page.text);
    assert!(
        page.text.contains("The host account has expired."),
        "{}",
        page.text
    );
    assert_eq!(broker.asked().len(), 1);
    for asks_again in ["http-equiv", "data-live"] {
        assert!(!page.text.contains(asks_again), "{}", page.text);
    }
    assert_eq!(
        (is(&first).await, is(&second).await),
        ("running".into(), "stopped".into())
    );
    let all = studio.ask(browser(&ana, "GET", SESSIONS)).await;
    assert_eq!((all.items().len(), starts()), (2, 2));
    let events = studio
        .events(&["session.launched", "session.resumed"])
        .await;
    let refused = |outcome: Outcome, reason: &str| {
        let is = |e: &&AuditEvent| e.outcome == outcome && e.reason.as_deref() == Some(reason);
        events.iter().filter(is).count()
    };
    assert_eq!(refused(Outcome::Denied, expired), 4);

    // It is good again.
    broker.says("check_account", "ana", json!({ "result": "ok" }));
    let resumed = ask(second.path("/resume")).await;
    assert_eq!(resumed.status, 202, "{}", resumed.text);

    for (answer, status, code) in [
        (
            json!({ "result": "identity.directory_unavailable" }),
            503,
            "identity.directory_unavailable",
        ),
        (
            json!({ "result": "identity.no_account" }),
            403,
            "identity.no_account",
        ),
        (Value::Null, 503, "auth.pam_timeout"),
    ] {
        broker.says("check_account", "ana", answer);
        let reply = start(&ana).await;
        assert_eq!((reply.status, reply.code().as_str()), (status, code));
    }
    broker.stop().await;
    let reply = start(&ana).await;
    assert_eq!(
        (reply.status, reply.code().as_str()),
        (503, "auth.broker_unavailable")
    );
    let started = studio
        .ask(browser(&ben, "POST", SESSIONS).with(start_body()))
        .await;
    assert_eq!(started.status, 202, "{}", started.text);
    let events = studio.events(&["session.launched"]).await;
    let failed = events.iter().filter(|e| e.outcome == Outcome::Failed);
    let failed: Vec<_> = failed.map(|e| e.reason.as_deref().unwrap()).collect();
    assert_eq!(
        failed,
        [
            "identity.directory_unavailable",
            "auth.pam_timeout",
            "auth.broker_unavailable"
        ]
    );
    assert_eq!(studio.app.store.pins(ana.id).await.unwrap().len(), 1);
    studio.stop().await;
}

/// The check comes before the pin, so a refused start of a person who never
/// had a session writes nothing but its event.
#[tokio::test]
async fn at_iden_02_9_a_refused_start_writes_no_pin() {
    let studio = Studio::start(|_| {}).await;
    let broker = Broker::start(&studio);
    let ana = studio.person("ana", false).await;
    studio.directory_account("ana", 1001);
    broker.says(
        "check_account",
        "ana",
        json!({ "result": "identity.account_locked" }),
    );
    let reply = studio
        .ask(browser(&ana, "POST", SESSIONS).with(start_body()))
        .await;
    assert_eq!(
        (reply.status, reply.code().as_str()),
        (403, "identity.account_locked")
    );
    assert!(studio.app.store.pins(ana.id).await.unwrap().is_empty());
    assert!(studio.events(&["identity.pinned"]).await.is_empty());
    studio.stop().await;
}
