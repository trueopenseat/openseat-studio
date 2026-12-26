//! Shared ports from the API to the host of a port, over the whole server
//! (parts 45 and 46). What the proxy decides alone is tested in its crate.

mod common;

use common::idp::{Idp, with_provider};
use common::running::{Jar, Running, listens, on, run, until};
use common::visitor::Web;
use common::{Person, Reply, Studio, browser, program};
use openseat_studio_types::agent::{ListenerRole, PortListener};
use openseat_studio_types::audit::{AuditEvent, Outcome};
use openseat_studio_types::authz::Scope;
use openseat_studio_types::config::{Config, Level};
use openseat_studio_types::sharing::Ceiling;
use openseat_studio_types::time::Clock as _;
use serde_json::{Value, json};
use std::time::Duration;

struct World {
    studio: Studio,
    ana: Person,
    bob: Person,
    session: Running,
}

/// The proxy in front of the Studio ends TLS and says so, and a port may be
/// shared with everybody.
fn allowed(config: &mut Config) {
    config.server.trusted_proxies = vec![[127, 0, 0, 1].into()];
    config.sharing.default_ceiling = Ceiling::PublicLink;
}

impl World {
    /// A session of `ana` with programs on the ports 8080 and 9090, where the
    /// operator allows everything.
    async fn new() -> Self {
        Self::with(|_| {}).await
    }

    async fn with(change: impl FnOnce(&mut Config)) -> Self {
        let studio = Studio::start(|config| {
            allowed(config);
            change(config);
        })
        .await;
        Self::over(studio).await
    }

    async fn over(studio: Studio) -> Self {
        let ana = studio.person("ana", false).await;
        let bob = studio.person("bob", false).await;
        let session = run(&studio, &ana).await;
        listens(&studio, &session, vec![on(8080), on(9090)]).await;
        Self {
            studio,
            ana,
            bob,
            session,
        }
    }

    async fn share(&self, port: impl std::fmt::Display, body: Value) -> Reply {
        let path = self.session.path(&format!("/ports/{port}/grants"));
        self.studio
            .ask(browser(&self.ana, "POST", &path).with(body))
            .await
    }

    /// Shares and gives the answer.
    async fn shared(&self, port: u16, body: Value) -> Value {
        let reply = self.share(port, body).await;
        assert_eq!(reply.status, 201, "{}", reply.text);
        reply.json()
    }

    async fn refused(&self, port: impl std::fmt::Display, body: Value, status: u16, code: &str) {
        let before = self.grants().await;
        let events = self.studio.events(&["port.shared"]).await.len();
        let reply = self.share(port, body).await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (status, code),
            "{}",
            reply.text
        );
        assert_eq!(self.grants().await, before, "nothing changed");
        let after = self.studio.events(&["port.shared"]).await;
        assert_eq!(after.len(), events + 1);
        is_denied(&after[events], code);
    }

    async fn list_as(&self, who: &Person) -> Reply {
        let path = self.session.path("/ports");
        self.studio.ask(browser(who, "GET", &path)).await
    }

    async fn list(&self) -> Value {
        let reply = self.list_as(&self.ana).await;
        assert_eq!(reply.status, 200, "{}", reply.text);
        reply.json()
    }

    async fn port(&self, port: u16) -> Value {
        let list = self.list().await;
        let ports = list["ports"].as_array().unwrap();
        ports.iter().find(|p| p["port"] == port).unwrap().clone()
    }

    async fn grants(&self) -> Vec<Value> {
        let id = self.session.id;
        use openseat_studio_store::repo::Sharing;
        let grants = self.studio.store.port_grants(id, 1).await.unwrap();
        grants.iter().map(|g| json!(g.id)).collect()
    }

    async fn unshare_as(&self, who: &Person, grant: &Value) -> Reply {
        let path = format!("/api/v1/port-grants/{}", grant.as_str().unwrap());
        self.studio.ask(browser(who, "DELETE", &path)).await
    }

    fn url(&self, port: u16, path: &str) -> String {
        format!(
            "https://{}-p{port}.sessions.example.net{path}",
            self.session.handle
        )
    }

    /// A browser in which this person is signed in to the Studio.
    fn jar(&self, who: &Person) -> Jar {
        Jar(vec![("studio.example.org".to_owned(), who.cookie.clone())])
    }

    async fn visit(&self, who: &Person, url: &str) -> (Vec<String>, String) {
        self.jar(who).go(&self.studio, url).await
    }

    /// A page of the session, for its owner.
    async fn page(&self, rest: &str) -> String {
        let (id, cookie) = (self.session.id, &self.ana.cookie);
        let get = format!(
            "GET /sessions/{id}{rest} HTTP/1.1\r\nHost: studio.example.org\r\nConnection: close\r\n\
             X-Forwarded-Proto: https\r\nAccept: text/html\r\nCookie: {cookie}\r\n\r\n"
        );
        self.studio.raw(&get).await
    }

    /// The form of the page.
    async fn send(&self, port: u16, csrf: &str, members: &str) -> String {
        let (path, cookie) = (
            self.session.path(&format!("/ports/{port}/grants")),
            &self.ana.cookie,
        );
        let form = format!("_csrf={csrf}&{members}");
        let post = format!(
            "POST {path} HTTP/1.1\r\nHost: studio.example.org\r\nConnection: close\r\n\
             X-Forwarded-Proto: https\r\nOrigin: https://studio.example.org\r\nAccept: text/html\r\n\
             Cookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\n\r\n{form}",
            form.len()
        );
        self.studio.raw(&post).await
    }

    async fn groups(&self, who: &Person, groups: &[&str]) {
        let sql = format!(
            "UPDATE users SET external_groups = '{}' WHERE id = '{}'",
            json!(groups),
            who.id
        );
        self.studio.store.seed(Box::leak(sql.into())).await.unwrap();
    }
}

fn is_denied(event: &AuditEvent, code: &str) {
    assert_eq!(event.outcome, Outcome::Denied);
    assert_eq!(event.reason.as_deref(), Some(code));
    assert!(!event.detail.contains_key("port_grant"), "{event:?}");
    assert!(!event.detail.contains_key("principals"), "{event:?}");
}

fn named(who: &[&str]) -> Value {
    json!({ "audience": "named", "principals": who })
}

/// AT-PORT-01-1, AT-PORT-01-5: what listens is seen by its owner, and to see
/// it lets nobody in.
#[tokio::test]
async fn at_port_01_1_a_program_that_listens_is_the_owners() {
    let w = World::new().await;
    let port = w.port(8080).await;
    assert_eq!(
        port,
        json!({
            "port": 8080, "addresses": ["127.0.0.1"], "shareable": true,
            "audience": "owner", "url": w.url(8080, "/"), "grants": [],
        })
    );
    let (way, answer) = w.visit(&w.ana, &w.url(8080, "/docs?x=1")).await;
    assert!(answer.contains("port 8080 saw GET /docs?x=1"), "{answer}");
    assert!(
        way.iter().any(|w| w == "studio.example.org/open"),
        "{way:?}"
    );
    let (_, answer) = w.visit(&w.bob, &w.url(8080, "/")).await;
    assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
    assert!(!answer.contains(" saw GET"), "{answer}");
    w.studio.stop().await;
}

/// AT-PORT-01-2, NT-PORT-07a.
#[tokio::test]
async fn at_port_01_2_the_list_is_for_the_owner_alone() {
    let w = World::new().await;
    let adm = w.studio.person("adm", true).await;
    w.shared(8080, named(&["bob"])).await;
    let nothing = {
        let path = format!(
            "/api/v1/sessions/{}/ports",
            openseat_studio_types::id::SessionId::new()
        );
        w.studio.ask(browser(&w.bob, "GET", &path)).await
    };
    for who in [&w.bob, &adm] {
        let reply = w.list_as(who).await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (403, "access.denied")
        );
        assert_eq!(reply.without_id(), nothing.without_id());
    }
    let nobody = Person {
        cookie: "a=b".to_owned(),
        ..w.bob.clone()
    };
    assert_eq!(w.list_as(&nobody).await.status, 401);
    // The attempt of the administrator is on the record.
    let seen = w.studio.events(&["session.viewed"]).await;
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].actor.id, Some(adm.id));
    let token = w.studio.token(&w.ana, &[Scope::Read]).await;
    let path = w.session.path("/ports");
    let reply = w.studio.ask(program(&token, "GET", &path)).await;
    assert_eq!(reply.status, 200);
    w.studio.stop().await;
}

/// AT-PORT-01-3, NT-PORT-07b.
#[tokio::test]
async fn at_port_01_3_what_cannot_be_shared_says_why() {
    let w = World::new().await;
    let tcp = |address: &str, port, role| PortListener::Tcp {
        address: address.parse().unwrap(),
        port,
        role,
    };
    let unix = |path: &str, role| PortListener::Unix {
        path: path.into(),
        role,
    };
    let listeners = vec![
        on(8080),
        tcp("::1", 8080, ListenerRole::Program),
        tcp("127.0.0.1", 7001, ListenerRole::Product),
        tcp("127.0.0.1", 7002, ListenerRole::Studio),
        tcp("10.0.0.7", 7003, ListenerRole::Program),
        unix("/run/s/own/app.sock", ListenerRole::Program),
        unix("/run/s/product.sock", ListenerRole::Product),
    ];
    listens(&w.studio, &w.session, listeners).await;
    let list = w.list().await;
    let ports = list["ports"].as_array().unwrap();
    let of = |p: &Value| {
        let name = p.get("port").or(p.get("path")).unwrap().clone();
        let reason = p.get("reason").cloned().unwrap_or_default();
        assert_eq!(p["shareable"], reason.is_null(), "{p}");
        assert_eq!(p.get("url").is_some(), reason.is_null(), "{p}");
        (name, reason)
    };
    assert_eq!(
        ports.iter().map(of).collect::<Vec<_>>(),
        [
            (json!(7001), json!("product_listener")),
            (json!(7002), json!("studio_listener")),
            (json!(7003), json!("not_on_loopback")),
            (json!(8080), Value::Null),
            (json!("/run/s/own/app.sock"), json!("unix_socket")),
            (json!("/run/s/product.sock"), json!("product_listener")),
        ]
    );
    for port in [7001, 7002, 7003, 7004] {
        w.refused(port, named(&["bob"]), 422, "sharing.not_shareable")
            .await;
    }
    // A socket has no number, so no path of the API names it.
    for port in ["app.sock", "0", "08080", "65536", "+8080"] {
        w.refused(port, named(&["bob"]), 400, "request.invalid")
            .await;
    }
    w.shared(8080, named(&["bob"])).await;
    w.studio.stop().await;
}

/// AT-PORT-01-4.
#[tokio::test]
async fn at_port_01_4_a_share_is_judged_by_the_last_report() {
    let w = World::new().await;
    assert_eq!(w.list().await["stale"], false);
    let at = w.list().await["reported_at"].clone();
    w.session.agent.abort();
    until("the list is stale", async || {
        w.list().await["stale"] == true
    })
    .await;
    assert_eq!(w.list().await["reported_at"], at);
    assert_eq!(w.port(8080).await["shareable"], true, "as it was");
    w.refused(8080, named(&["bob"]), 422, "sharing.not_shareable")
        .await;
    w.studio.stop().await;

    let w = World::new().await;
    listens(&w.studio, &w.session, vec![on(9090)]).await;
    w.refused(8080, named(&["bob"]), 422, "sharing.not_shareable")
        .await;
    w.studio.stop().await;
}

/// The list needs a session that runs.
#[tokio::test]
async fn a_session_that_rests_has_no_list() {
    let w = World::new().await;
    w.shared(8080, named(&["bob"])).await;
    let stop = w.session.path("/stop");
    w.studio.ask(browser(&w.ana, "POST", &stop)).await;
    let reply = w.list_as(&w.ana).await;
    assert_eq!(
        (reply.status, reply.code().as_str()),
        (503, "agent.not_connected")
    );
    let reply = w.share(8080, named(&["bob"])).await;
    assert_eq!(reply.code(), "sharing.not_shareable");
    // The share ended with the run, and nobody can end it once more.
    let grant = &w.studio.events(&["port.shared"]).await[0].detail["port_grant"];
    let reply = w.unshare_as(&w.ana, grant).await;
    assert_eq!(
        (reply.status, reply.code().as_str()),
        (403, "access.denied")
    );
    w.studio.stop().await;
}

/// AT-PORT-03-1, AT-PORT-07-1, AT-PORT-07-6, NT-PORT-01b.
#[tokio::test]
async fn at_port_03_1_named_people_come_in_until_the_share_ends() {
    let w = World::new().await;
    let carol = w.studio.person("carol", false).await;
    w.groups(&carol, &["reviewers"]).await;
    let made = w.shared(8080, named(&["bob", "group:reviewers"])).await;
    assert_eq!(made["url"], w.url(8080, "/"));
    assert_eq!(made["audience"], "named");
    assert!(made.get("public_link").is_none());
    let port = w.port(8080).await;
    assert_eq!(port["audience"], "named");
    let grant = &port["grants"][0];
    let bob = format!("user:{}", w.bob.id);
    assert_eq!(
        grant["principals"],
        json!([
            {"principal": bob, "name": "bob"},
            {"principal": "group:reviewers", "name": "reviewers"},
        ])
    );
    assert_eq!(
        (&grant["expires_at"], &grant["expired"]),
        (&Value::Null, &json!(false))
    );

    let mut jar = w.jar(&w.bob);
    let (_, answer) = jar.go(&w.studio, &w.url(8080, "/a")).await;
    assert!(answer.contains("port 8080 saw GET /a"), "{answer}");
    let (_, answer) = w.visit(&carol, &w.url(8080, "/b")).await;
    assert!(answer.contains("port 8080 saw GET /b"), "{answer}");

    // Another program on the port is behind the same share, and no event is
    // about that. The list shows when nothing is.
    listens(&w.studio, &w.session, vec![on(9090)]).await;
    let port = w.port(8080).await;
    assert_eq!(port["reason"], "not_listening");
    assert_eq!(port["grants"][0]["id"], made["id"]);
    listens(&w.studio, &w.session, vec![on(8080)]).await;
    let (_, answer) = jar.go(&w.studio, &w.url(8080, "/a")).await;
    assert!(answer.contains("port 8080 saw"), "{answer}");

    let reply = w.unshare_as(&w.ana, &made["id"]).await;
    assert_eq!((reply.status, reply.text.as_str()), (204, ""));
    let (_, answer) = jar.go(&w.studio, &w.url(8080, "/a")).await;
    assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
    assert_eq!(w.port(8080).await["grants"], json!([]));

    let events = w.studio.events(&["port.shared", "port.unshared"]).await;
    let kinds: Vec<_> = events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["port.shared", "port.unshared"]);
    let subject = format!("{}/8080", w.session.id);
    for event in &events {
        assert_eq!(event.outcome, Outcome::Success);
        assert_eq!(event.actor.id, Some(w.ana.id));
        assert_eq!(event.subject.id.as_deref(), Some(&*subject));
        assert_eq!(event.detail["port_grant"], made["id"]);
        assert_eq!(event.detail["session"], json!(w.session.id));
        assert_eq!(event.detail["port"], 8080);
        assert_eq!(event.detail["audience"], "named");
        assert_eq!(event.detail["generation"], 1);
    }
    let who = &events[0].detail["principals"];
    assert_eq!(*who, json!([bob, "group:reviewers"]));
    w.studio.stop().await;
}

/// AT-PORT-03-3, NT-PORT-04b.
#[tokio::test]
async fn at_port_03_3_nobody_waits_for_a_name_that_does_not_exist() {
    let w = World::new().await;
    let code = "sharing.principal_unknown";
    let gone = openseat_studio_types::id::UserId::new();
    let who = ["bob", "group:ghost-team", "user:nobody", &gone.to_string()];
    let reply = w.share(8080, named(&who)).await;
    assert_eq!((reply.status, reply.code().as_str()), (422, code));
    let detail = reply.json()["detail"].as_str().unwrap().to_owned();
    for name in &who[1..] {
        assert!(detail.contains(name), "{detail}");
    }
    assert!(!detail.contains("bob"), "{detail}");
    assert!(w.grants().await.is_empty());
    let events = w.studio.events(&["port.shared"]).await;
    is_denied(&events[0], code);
    let event = serde_json::to_string(&events[0]).unwrap();
    assert!(!event.contains("ghost-team"), "{event}");
    let (_, answer) = w.visit(&w.bob, &w.url(8080, "/")).await;
    assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
    w.shared(8080, named(&["user:bob", &w.ana.id.to_string()]))
        .await;
    w.studio.stop().await;
}

/// AT-PORT-03-7, by a provider.
#[tokio::test]
async fn at_port_03_7_the_provider_leads_to_the_port_as_well() {
    let idp = Idp::start().await;
    let studio = Studio::with_methods(Some(&idp), |config| {
        let local = "[auth.local]\nposix_name_from = \"login_name\"";
        with_provider(config, idp.issuer(), local);
        allowed(config);
    })
    .await;
    let w = World::over(studio).await;
    let who = || json!({"sub": "s-9", "preferred_username": "dora"});
    let mut first = Web::new(&w.studio);
    first.sign_in(&idp, who()).await;
    let dora = first.person().await;
    w.shared(8080, named(&[&dora.id.to_string()])).await;

    let mut jar = Jar::default();
    let (_, page) = jar.go(&w.studio, &w.url(8080, "/docs?x=1")).await;
    let start = page
        .split("href=\"")
        .find(|p| p.starts_with("/auth/oidc/start"));
    let start = start.unwrap().split('"').next().unwrap();
    let start = start.replace("&amp;", "&");
    let mut web = Web::new(&w.studio);
    let to = web.get(&start).await;
    assert_eq!(to.status, 303, "{}", to.text);
    let back = idp.authorize(to.location(), who());
    let back = web.get(&back).await;
    // The callback goes on in the same way as a sign-in with a password.
    let next = format!("https://studio.example.org{}", back.location());
    let signed_in = web.person().await;
    let (_, answer) = w.jar(&signed_in).go(&w.studio, &next).await;
    assert!(
        answer.contains("port 8080 saw GET /docs?x=1"),
        "{next}: {answer}"
    );
    w.studio.stop().await;
}

/// AT-PORT-03-7, by a password.
#[tokio::test]
async fn at_port_03_7_a_signed_out_person_lands_on_the_port() {
    let w = World::new().await;
    w.shared(8080, named(&["bob"])).await;
    let mut jar = Jar::default();
    let (way, page) = jar.go(&w.studio, &w.url(8080, "/docs?x=1")).await;
    assert_eq!(way.last().unwrap(), "studio.example.org/auth/sign-in");
    let next = page.split("name=\"next\" value=\"").nth(1).unwrap();
    let next = next.split('"').next().unwrap().replace("&amp;", "&");
    let form = format!(
        "method=local&name=bob&password=a+good+password&next={}",
        next.replace('%', "%25")
            .replace('&', "%26")
            .replace('=', "%3D")
    );
    let answer = w
        .studio
        .raw(&format!(
            "POST /auth/sign-in HTTP/1.1\r\nHost: studio.example.org\r\nConnection: close\r\n\
             Origin: https://studio.example.org\r\nX-Forwarded-Proto: https\r\nAccept: text/html\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
            form.len()
        ))
        .await;
    assert!(answer.starts_with("HTTP/1.1 303 "), "{answer}");
    jar.keep("studio.example.org", &answer);
    let to = answer.lines().find_map(|l| l.strip_prefix("location: "));
    let to = to.unwrap();
    let to = match to.starts_with('/') {
        true => format!("https://studio.example.org{to}"),
        false => to.to_owned(),
    };
    let (_, answer) = jar.go(&w.studio, &to).await;
    assert!(answer.contains("port 8080 saw GET /docs?x=1"), "{answer}");
    let session = format!("https://{}.sessions.example.net/", w.session.handle);
    for elsewhere in [w.url(9090, "/"), session] {
        let (way, answer) = jar.go(&w.studio, &elsewhere).await;
        assert_eq!(way.last().unwrap(), "studio.example.org/open");
        assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
        assert!(answer.contains("access.denied"), "{answer}");
    }
    w.studio.stop().await;
}

/// AT-PORT-05-1.
#[tokio::test]
async fn at_port_05_1_a_public_link_ends_within_the_bounds() {
    let w = World::new().await;
    let before = w.studio.time.now();
    let link = |more: Value| {
        let mut body = json!({ "audience": "public_link" });
        body.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        body
    };
    let made = w.shared(8080, link(json!({}))).await;
    let end = made["expires_at"].as_str().unwrap();
    let end = openseat_studio_types::time::Timestamp::parse(end).unwrap();
    let life = end.since(before);
    let day = Duration::from_secs(24 * 3600);
    assert!(
        life >= day && life < day + Duration::from_secs(60),
        "{life:?}"
    );
    let url = made["public_link"].as_str().unwrap();
    let at = w.url(8080, "/.openseat-studio/link/oss_link_");
    let random = url.strip_prefix(&at).unwrap();
    assert_eq!(random.len(), 43, "{url}");
    let past = before.to_string();
    for wrong in [
        json!({"expires_in": "8d"}),
        json!({"expires_at": past}),
        json!({"expires_at": null}),
    ] {
        let reply = w.share(8080, link(wrong.clone())).await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (400, "request.invalid")
        );
        let detail = reply.json()["detail"].as_str().unwrap().to_owned();
        assert!(detail.contains("7d"), "{wrong}: {detail}");
    }
    let both = json!({"expires_in": "1h", "expires_at": null});
    w.refused(8080, link(both), 400, "request.invalid").await;
    // The first link and its end are as they were.
    let port = w.port(8080).await;
    assert_eq!(port["grants"][0]["id"], made["id"]);
    assert_eq!(port["grants"][0]["expires_at"], made["expires_at"]);
    let (_, page) = Jar::default().go(&w.studio, url).await;
    assert!(page.starts_with("HTTP/1.1 200 "), "{page}");
    // No other answer and no event has the credential.
    let list = w.list().await.to_string();
    let events = serde_json::to_string(&w.studio.events(&[]).await).unwrap();
    assert!(!list.contains(random) && !events.contains(random));
    assert!(!events.contains("oss_link_"));
    w.studio.stop().await;
}

/// AT-PORT-05-2, AT-PORT-05-3 and AT-PORT-05-4 over the server: the page, the
/// way on, and the fields of each answer.
#[tokio::test]
async fn at_port_05_2_a_visitor_meets_the_page_first() {
    let w = World::new().await;
    let made = w.shared(8080, json!({"audience": "public_link"})).await;
    let url = made["public_link"].as_str().unwrap();
    let mut jar = Jar::default();
    let (_, page) = jar.go(&w.studio, url).await;
    let (head, body) = page.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    for field in [
        "x-robots-tag: noindex",
        "referrer-policy: strict-origin",
        "cache-control: no-store",
        "clear-site-data: \"storage\"",
        "x-frame-options: DENY",
        "form-action 'self'",
    ] {
        assert!(head.contains(field), "{field}: {head}");
    }
    assert!(!head.contains("set-cookie"), "{head}");
    for part in ["ana", w.session.handle.as_str(), "8080", "password"] {
        assert!(body.contains(part), "{part}: {body}");
    }
    assert!(!body.contains(" saw GET") && !body.contains("<input"));
    assert!(!body.contains("oss_link_") && !body.contains("<script"));

    let (host, path) = url
        .strip_prefix("https://")
        .and_then(|u| u.split_once('/'))
        .unwrap();
    let post = format!(
        "POST /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nX-Forwarded-Proto: https\r\n\
         Origin: https://{host}\r\nAccept: text/html\r\nContent-Length: 0\r\n\r\n"
    );
    let answer = w.studio.raw(&post).await;
    assert!(answer.starts_with("HTTP/1.1 303 "), "{answer}");
    assert!(answer.contains("\r\nlocation: /\r\n"), "{answer}");
    jar.keep(host, &answer);
    let (_, answer) = jar.go(&w.studio, &w.url(8080, "/")).await;
    assert!(answer.contains("port 8080 saw GET /"), "{answer}");
    assert!(answer.contains("x-robots-tag: noindex"), "{answer}");
    let events = w.studio.events(&["public_link.exchanged"]).await;
    assert_eq!(events.len(), 1);

    // Shared again, the old link and its cookie are nothing any more.
    let again = w.shared(8080, json!({"audience": "public_link"})).await;
    assert_ne!(again["public_link"], made["public_link"]);
    let (_, answer) = jar.go(&w.studio, &w.url(8080, "/")).await;
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 404 "), "{answer}");
    assert!(head.contains("__Host-openseat_studio_port_link=; Max-Age=0"));
    assert!(head.contains("x-robots-tag: noindex"), "{head}");
    assert!(body.contains("Open with your account"), "{body}");
    assert_eq!(jar.0, [], "the cookie is gone");
    let (_, answer) = Jar::default().go(&w.studio, url).await;
    assert!(answer.starts_with("HTTP/1.1 404 "), "{answer}");
    assert!(!answer.contains("oss_link_"), "{answer}");
    w.studio.stop().await;
}

/// A disabled owner takes everybody with them: whoever holds a link, and
/// whoever is named.
#[tokio::test]
async fn at_port_07_1_the_shares_of_a_disabled_owner_admit_nobody() {
    let w = World::new().await;
    let admin = w.studio.person("root", true).await;
    w.shared(9090, named(&["bob"])).await;
    let made = w.shared(8080, json!({"audience": "public_link"})).await;
    let url = made["public_link"].as_str().unwrap();
    let (_, answer) = w.visit(&w.bob, &w.url(9090, "/")).await;
    assert!(answer.contains("port 9090 saw"), "{answer}");

    let disable = format!("/api/v1/users/{}/disable", w.ana.id);
    let reply = w.studio.ask(browser(&admin, "POST", &disable)).await;
    assert_eq!(reply.status, 200, "{}", reply.text);
    let (_, answer) = Jar::default().go(&w.studio, url).await;
    assert!(answer.starts_with("HTTP/1.1 404 "), "{answer}");
    let (_, answer) = w.visit(&w.bob, &w.url(9090, "/")).await;
    assert!(!answer.contains("saw"), "{answer}");
    w.studio.stop().await;
}

/// AT-PORT-05-10 over the server.
#[tokio::test]
async fn at_port_05_10_an_old_link_keeps_nobody_out() {
    let w = World::new().await;
    w.shared(8080, named(&["bob"])).await;
    let mut jar = w.jar(&w.bob);
    let host = w.url(8080, "");
    let host = host.strip_prefix("https://").unwrap().to_owned();
    let old = format!("__Host-openseat_studio_port_link={}", "A".repeat(43));
    jar.0.push((host, old));
    let (way, answer) = jar.go(&w.studio, &w.url(8080, "/docs?x=1")).await;
    assert_eq!(way.len(), 1, "no redirect: {way:?}");
    assert!(answer.contains("sharing.link_invalid"), "{answer}");
    let to = answer
        .split("href=\"")
        .find(|p| p.contains("/open?host="))
        .unwrap();
    let to = to.split('"').next().unwrap().replace("&amp;", "&");
    let (_, answer) = jar.go(&w.studio, &to).await;
    assert!(answer.contains("port 8080 saw GET /docs?x=1"), "{answer}");
    let (way, answer) = jar.go(&w.studio, &w.url(8080, "/")).await;
    assert!(
        way.len() == 1 && answer.contains("port 8080 saw"),
        "{answer}"
    );
    w.studio.stop().await;
}

/// AT-PORT-06-1 and AT-PORT-06-2, NT-PORT-03a.
#[tokio::test]
async fn at_port_06_1_no_share_passes_the_ceiling() {
    let w = World::with(|config| {
        config.sharing.default_ceiling = Ceiling::Owner;
        config.sharing.group_ceilings = vec![
            ("dev".to_owned(), Ceiling::PublicLink),
            ("lab".to_owned(), Ceiling::Named),
        ];
    })
    .await;
    let code = "sharing.audience_not_allowed";
    let (link, all) = (
        json!({"audience": "public_link"}),
        json!({"audience": "signed_in"}),
    );
    // In no group that the operator names.
    w.refused(8080, named(&["bob"]), 403, code).await;
    assert_eq!(w.list().await["ceiling"], "owner");
    let (_, answer) = w.visit(&w.ana, &w.url(8080, "/")).await;
    assert!(answer.contains("port 8080 saw"), "{answer}");
    // One group does not lift the other, and those of others do not count.
    w.groups(&w.ana, &["dev", "lab"]).await;
    w.groups(&w.bob, &["dev"]).await;
    for body in [&link, &all] {
        w.refused(8080, body.clone(), 403, code).await;
    }
    let events = w.studio.events(&["port.shared"]).await;
    assert_eq!(events.last().unwrap().detail["ceiling"], "named");
    w.shared(8080, named(&["bob"])).await;
    let (_, answer) = w.visit(&w.bob, &w.url(8080, "/")).await;
    assert!(answer.contains("port 8080 saw"), "{answer}");
    w.groups(&w.ana, &["dev"]).await;
    w.shared(8080, link).await;
    assert_eq!(w.port(8080).await["audience"], "public_link");
    w.studio.stop().await;
}

/// AT-PORT-06-5, the share.
#[tokio::test]
async fn at_port_06_5_sharing_that_is_off_shares_nothing() {
    let w = World::with(|c| c.sharing.default_ceiling = Ceiling::Off).await;
    let code = "sharing.audience_not_allowed";
    w.refused(8080, named(&["bob"]), 403, code).await;
    assert!(w.port(8080).await.get("url").is_none());
    let (_, answer) = w.visit(&w.ana, &w.url(8080, "/")).await;
    assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
    w.studio.stop().await;
}

/// AT-PORT-07-4, NT-PORT-05a: a resume starts without shares.
#[tokio::test]
async fn at_port_07_4_a_share_ends_with_the_run() {
    let w = World::new().await;
    let made = w.shared(8080, named(&["bob"])).await;
    let mut jar = w.jar(&w.bob);
    jar.go(&w.studio, &w.url(8080, "/")).await;
    let stop = w.session.path("/stop");
    w.studio.ask(browser(&w.ana, "POST", &stop)).await;
    until("stopped", async || {
        common::running::state(&w.studio, &w.ana, w.session.id).await == "stopped"
    })
    .await;
    let resume = w.session.path("/resume");
    let reply = w.studio.ask(browser(&w.ana, "POST", &resume)).await;
    assert_eq!(reply.status, 202, "{}", reply.text);
    let (_, answer) = jar.go(&w.studio, &w.url(8080, "/")).await;
    assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
    let reply = w.unshare_as(&w.ana, &made["id"]).await;
    assert_eq!(reply.code(), "access.denied");
    // The end of the run is the event of the stop.
    let unshared = w.studio.events(&["port.unshared"]).await;
    assert!(unshared.iter().all(|e| e.outcome == Outcome::Denied));
    w.studio.stop().await;
}

/// AT-PORT-07-1: the share of somebody else, one that nobody has, one that
/// expired and one that is over.
#[tokio::test]
async fn at_port_07_1_a_share_is_ended_by_its_owner_and_once() {
    let w = World::new().await;
    let adm = w.studio.person("adm", true).await;
    let made = w.shared(8080, named(&["bob"])).await;
    let unknown = json!(openseat_studio_types::id::PortGrantId::new());
    for who in [&w.bob, &adm] {
        let theirs = w.unshare_as(who, &made["id"]).await;
        let nothing = w.unshare_as(who, &unknown).await;
        assert_eq!(
            (theirs.status, theirs.code().as_str()),
            (403, "access.denied")
        );
        assert_eq!(theirs.without_id(), nothing.without_id());
    }
    let share = w.session.path("/ports/8080/grants");
    let reply = w
        .studio
        .ask(browser(&adm, "POST", &share).with(json!({"audience": "signed_in"})))
        .await;
    assert_eq!(
        (reply.status, reply.code().as_str()),
        (403, "access.denied")
    );
    let events = w.studio.events(&["port.shared", "port.unshared"]).await;
    assert_eq!(events.len(), 6);
    assert!(events[1..].iter().all(|e| e.outcome == Outcome::Denied));
    let token = w.studio.token(&w.ana, &[Scope::Read]).await;
    let path = format!("/api/v1/port-grants/{}", made["id"].as_str().unwrap());
    let reply = w.studio.ask(program(&token, "DELETE", &path)).await;
    assert_eq!(reply.code(), "auth.insufficient_scope");

    assert_eq!(w.unshare_as(&w.ana, &made["id"]).await.status, 204);
    let again = w.unshare_as(&w.ana, &made["id"]).await;
    assert_eq!(again.code(), "access.denied");

    // AT-INTF-02-3, the operation.
    let body = json!({"audience": "signed_in", "expires_in": "1s"});
    let short = w.shared(8080, body).await;
    w.studio.time.advance(Duration::from_secs(1));
    assert_eq!(w.port(8080).await["grants"][0]["expired"], true);
    assert_eq!(w.port(8080).await["audience"], "owner");
    let reply = w.unshare_as(&w.ana, &short["id"]).await;
    assert_eq!(
        (reply.status, reply.code().as_str()),
        (410, "sharing.grant_expired")
    );
    let events = w.studio.events(&["port.unshared"]).await;
    let last = events.last().unwrap();
    assert_eq!(last.reason.as_deref(), Some("sharing.grant_expired"));
    assert_eq!(last.detail["port_grant"], short["id"]);
    w.studio.stop().await;
}

/// AT-PORT-08-4.
#[tokio::test]
async fn at_port_08_4_without_hosts_there_is_nothing_to_share() {
    let w = World::with(|config| {
        config.content.level = Level::Path;
    })
    .await;
    let port = w.port(8080).await;
    assert_eq!(port["reason"], "proxy.ladder_refused");
    assert_eq!(port["shareable"], false);
    assert!(port.get("url").is_none());
    for body in [named(&["bob"]), json!({"audience": "public_link"})] {
        w.refused(8080, body, 503, "proxy.ladder_refused").await;
    }
    w.studio.stop().await;
}

/// AT-PORT-08-5.
#[tokio::test]
async fn at_port_08_5_the_number_of_shares_is_bounded() {
    let w = World::with(|c| c.sharing.max_grants_per_session = 2).await;
    let carol = w.studio.person("carol", false).await;
    listens(&w.studio, &w.session, vec![on(8080), on(9090), on(9091)]).await;
    w.shared(8080, named(&["bob"])).await;
    w.shared(9090, json!({"audience": "signed_in"})).await;
    w.refused(9091, named(&["bob"]), 429, "sharing.grant_limit_reached")
        .await;
    w.shared(8080, named(&["carol"])).await;
    let port = w.port(8080).await;
    assert_eq!(port["grants"].as_array().unwrap().len(), 1);
    let who = format!("user:{}", carol.id);
    assert_eq!(port["grants"][0]["principals"][0]["principal"], who);
    w.studio.stop().await;
}

/// API-03: a share that is sent again is made once, and the link stands in
/// the first answer alone.
#[tokio::test]
async fn a_repeat_makes_no_second_link() {
    let w = World::new().await;
    let path = w.session.path("/ports/8080/grants");
    let body = json!({"audience": "public_link"});
    let ask = |body: &Value| {
        browser(&w.ana, "POST", &path)
            .with(body.clone())
            .header("idempotency-key", "one")
    };
    let first = w.studio.ask(ask(&body)).await.json();
    let second = w.studio.ask(ask(&body)).await;
    assert_eq!(second.status, 201);
    let second = second.json();
    assert_eq!(first["id"], second["id"]);
    assert!(first.get("public_link").is_some());
    assert!(second.get("public_link").is_none());
    let other = w.studio.ask(ask(&json!({"audience": "signed_in"}))).await;
    assert_eq!(other.code(), "request.idempotency_conflict");
    assert_eq!(w.studio.events(&["port.shared"]).await.len(), 1);
    w.studio.stop().await;
}

/// What a share cannot be, whatever the operator allows.
#[tokio::test]
async fn a_share_has_a_shape() {
    let w = World::new().await;
    let many: Vec<String> = (0..101).map(|i| format!("u{i}")).collect();
    for body in [
        json!({"audience": "owner"}),
        json!({"audience": "everybody"}),
        json!({"audience": "named"}),
        json!({"audience": "named", "principals": many}),
        json!({"audience": "signed_in", "principals": ["bob"]}),
        json!({"audience": "signed_in", "expires_in": "0s"}),
        json!({"audience": "signed_in", "port": 9090}),
        json!({}),
    ] {
        w.refused(8080, body, 400, "request.invalid").await;
    }
    w.studio.stop().await;
}

/// AT-INTF-02-2: what the API refuses, the form of the page is refused too,
/// by the same code. The page offers no audience above the ceiling.
#[tokio::test]
async fn at_intf_02_2_the_page_has_no_rule_of_its_own() {
    let w = World::with(|config| {
        config.sharing.default_ceiling = Ceiling::Named;
        config.sharing.max_grants_per_session = 1;
    })
    .await;
    let page = w.page("/ports?share=8080").await;
    assert!(page.starts_with("HTTP/1.1 200 "), "{page}");
    assert!(page.contains("People and groups"), "{page}");
    for wider in ["Public link", "Everybody here", "public_link", "signed_in"] {
        assert!(!page.contains(wider), "{wider}");
    }
    let csrf = page.split("name=\"_csrf\" value=\"").nth(1).unwrap();
    let csrf = csrf.split('"').next().unwrap().to_owned();
    let refused = async |port: u16, members: &str, status: &str, code: &str| {
        let answer = w.send(port, &csrf, members).await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{answer}"
        );
        assert!(
            answer.contains(&format!("/errors/{code}")),
            "{code}: {answer}"
        );
    };
    let bob = "audience=named&principals=bob%0D%0A";
    let link = "audience=public_link&expires_in=1h";
    let nobody = "audience=named&principals=nobody-here";
    refused(7001, bob, "422", "sharing.not_shareable").await;
    refused(8080, link, "403", "sharing.audience_not_allowed").await;
    refused(8080, nobody, "422", "sharing.principal_unknown").await;
    assert!(w.grants().await.is_empty());
    let answer = w.send(9090, &csrf, bob).await;
    assert!(answer.starts_with("HTTP/1.1 303 "), "{answer}");
    let to = format!("location: /sessions/{}/ports\r\n", w.session.id);
    assert!(answer.contains(&to), "{answer}");
    refused(8080, bob, "429", "sharing.grant_limit_reached").await;
    assert_eq!(w.grants().await.len(), 1);
    // A form that no page of this sign-in made.
    let answer = w.send(8080, "0", bob).await;
    assert!(answer.contains("request.csrf_refused"), "{answer}");
    // An address that was typed is judged as well.
    let page = w.page("/ports?share=8080&audience=public_link").await;
    assert!(page.contains("sharing.audience_not_allowed"), "{page}");
    w.studio.stop().await;

    let w = World::with(|config| config.content.level = Level::Path).await;
    let page = w.page("/ports").await;
    assert!(page.contains("/errors/proxy.ladder_refused"), "{page}");
    assert!(!page.contains("?share="), "{page}");
    w.studio.stop().await;
}

/// The page of a session that has no list says why, and has no form.
#[tokio::test]
async fn the_page_of_a_session_that_rests_says_so() {
    let w = World::new().await;
    let stop = w.session.path("/stop");
    w.studio.ask(browser(&w.ana, "POST", &stop)).await;
    let page = w.page("/ports").await;
    assert!(page.starts_with("HTTP/1.1 200 "), "{page}");
    assert!(page.contains("No list of ports now"), "{page}");
    assert!(!page.contains("?share="), "{page}");
    w.studio.stop().await;
}
