//! Shared ports through the whole proxy (parts 45 and 46).

mod common;

use common::*;
use futures_util::StreamExt;
use openseat_studio_types::Clock as _;
use openseat_studio_types::agent::StreamTarget;
use openseat_studio_types::audit::{AuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::names::{CONTENT_COOKIE, LINK_COOKIE, STATE_COOKIE};
use openseat_studio_types::secret::Secret;
use openseat_studio_types::sharing::{Audience, Member, link_credential, link_path};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::Role;

const OPEN: &str = "[sharing]\ndefault_ceiling = \"public_link\"\n";
const PORT: u16 = 8080;

/// People and a session with two ports, where the operator allows everything.
struct Scene {
    studio: Studio,
    ana: Person,
    bob: Person,
    carol: Person,
    adm: Person,
    session: Running,
    host: String,
}

impl Scene {
    async fn new() -> Self {
        Self::with(OPEN).await
    }

    async fn with(content: &str) -> Self {
        let studio = studio_with(content).await;
        let ana = studio.person(false).await;
        let session = studio.session(&ana).await;
        Self {
            bob: studio.person(false).await,
            carol: studio.person(false).await,
            adm: studio.person(true).await,
            host: session.port_host(PORT),
            studio,
            ana,
            session,
        }
    }

    async fn cookie(&self, person: &Person) -> String {
        self.studio.port_cookie(person, &self.session, PORT).await
    }

    async fn ask(&self, cookie: &str) -> Reply {
        get(&self.host, "/x")
            .cookie(cookie)
            .send(&self.studio)
            .await
    }

    async fn share(&self, audience: Audience, who: Vec<Member>, life: Option<u64>) -> Shared {
        let (studio, session) = (&self.studio, &self.session);
        let shared = studio.share(session, &self.ana, PORT, audience, who, life);
        let (id, credential) = shared.await;
        Shared { id, credential }
    }

    /// Shares the port with one user.
    async fn with_user(&self, person: &Person) -> Shared {
        self.share(Audience::Named, vec![Member::User(person.id)], None)
            .await
    }

    async fn link(&self) -> Shared {
        self.share(Audience::PublicLink, vec![], Some(3600)).await
    }

    async fn visit(&self, credential: &Secret) -> Reply {
        let call = get(&self.host, &link_path(credential)).browser();
        call.send(&self.studio).await
    }

    fn advance(&self, seconds: u64) {
        self.studio.clock.advance(Duration::from_secs(seconds));
    }

    fn untouched(&self) {
        assert_eq!(self.studio.product.opened.lock().unwrap().len(), 0);
    }

    fn forget(&self) {
        self.studio.product.opened.lock().unwrap().clear();
    }

    async fn refusals(&self) -> Vec<AuditEvent> {
        let events = self.studio.audit().await.into_iter();
        events
            .filter(|e| e.kind.as_str() == "port.admission_refused")
            .collect()
    }
}

struct Shared {
    id: openseat_studio_types::id::PortGrantId,
    credential: Secret,
}

fn admitted(reply: &Reply) {
    assert_eq!((reply.status, &reply.body[..]), (200, &b"hello"[..]));
    assert_eq!(reply.header("x-robots-tag"), None);
}

/// The body without the id of the request.
fn told(reply: &Reply) -> (u16, String) {
    let mut body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    body["request_id"] = "".into();
    (reply.status, body.to_string())
}

/// The fields of every answer of the Studio to a visitor (AT-PORT-05-4).
fn answers_a_visitor(reply: &Reply) {
    assert_eq!(reply.header("x-robots-tag"), Some("noindex"), "{reply:?}");
    assert_eq!(reply.header("referrer-policy"), Some("strict-origin"));
    assert_eq!(reply.header("cache-control"), Some("no-store"));
}

fn refuses_a_visitor(reply: &Reply, status: u16, code: &str) {
    assert_eq!((reply.status, reply.code().as_str()), (status, code));
    assert_eq!(reply.header("location"), None);
    answers_a_visitor(reply);
}

/// The answer that takes an old cookie of a link away.
fn clears_the_cookie(reply: &Reply) {
    let cookie = reply.header("set-cookie").unwrap();
    assert!(
        cookie.starts_with(&format!("{LINK_COOKIE}=; Max-Age=0;")),
        "{cookie}"
    );
}

/// AT-PORT-01-1: the owner reaches the port over the loopback address of the
/// session, and by the cookie of this port alone.
#[tokio::test]
async fn the_owner_opens_a_port_by_its_own_cookie() {
    let s = Scene::with("").await;
    admitted(&s.ask(&s.cookie(&s.ana).await).await);
    let (session, open) = s.studio.product.opened.lock().unwrap()[0].clone();
    assert_eq!(session, s.session.id);
    let StreamTarget::Tcp { host, port } = open.target else {
        panic!("{open:?}");
    };
    assert_eq!((host.as_str(), port), ("127.0.0.1", PORT));

    s.forget();
    let of_session = s.studio.cookie(&s.ana, &s.session).await;
    s.ask(&of_session).await.assert(403, "access.denied");
    let other = s.studio.port_cookie(&s.ana, &s.session, 9090).await;
    s.ask(&other).await.assert(403, "access.denied");
    let own = s.cookie(&s.ana).await;
    let call = get(&s.session.host(), "/").cookie(&own);
    call.send(&s.studio).await.assert(403, "access.denied");
    s.untouched();
}

/// AT-PORT-01-1: a program that listens on the other loopback address alone is
/// found too, and somebody else's listener ends the search.
#[tokio::test]
async fn the_second_loopback_address_is_tried_where_nothing_listens() {
    let s = Scene::with("").await;
    let cookie = s.cookie(&s.ana).await;
    for (reason, tried) in [
        ("connect_failed", vec!["127.0.0.1", "::1"]),
        ("target_not_allowed", vec!["127.0.0.1"]),
    ] {
        s.forget();
        let error = Error::of(ErrorCode::AgentStreamRefused).with("reason", reason);
        s.studio.product.manner.lock().unwrap().refuse = Some(error);
        let reply = s.ask(&cookie).await;
        assert_eq!(reply.code(), "agent.stream_refused");
        let opened = s.studio.product.opened.lock().unwrap();
        let hosts: Vec<String> = opened
            .iter()
            .map(|(_, open)| match &open.target {
                StreamTarget::Tcp { host, .. } => host.clone(),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(hosts, tried, "{reason}");
    }
}

/// AT-PORT-01-5, AT-PORT-07-7: the audience decides what is work of the owner.
#[tokio::test]
async fn only_the_owner_as_owner_moves_the_idle_clock() {
    let s = Scene::new().await;
    let cookie = s.cookie(&s.ana).await;
    admitted(&s.ask(&cookie).await);
    assert_eq!(s.studio.inputs.take(), [(s.session.id, 1)]);
    let link = s.link().await;
    s.share(Audience::SignedIn, vec![], None).await;
    admitted(&s.ask(&s.cookie(&s.bob).await).await);
    let visitor = s.studio.visitor(&s.session, PORT, &link.credential).await;
    // It is the browser of the owner, and it came by the link.
    assert_eq!(s.ask(&visitor).await.status, 200);
    let call = upgrade_at(&s.host, "/ws", &visitor);
    let (reply, stream) = shake(&s.studio, call).await;
    assert_eq!(reply.status, 101);
    let mut socket = WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
    use futures_util::SinkExt;
    socket.send("typed".into()).await.unwrap();
    assert_eq!(socket.next().await.unwrap().unwrap(), "typed".into());
    assert_eq!(s.studio.inputs.take(), []);
}

/// AT-PORT-02-1, AT-PORT-04-2, AT-PORT-02-3.
#[tokio::test]
async fn whoever_is_not_named_gets_one_answer() {
    let s = Scene::new().await;
    let mut answers = Vec::new();
    for person in [&s.bob, &s.carol, &s.adm] {
        answers.push(told(&s.ask(&s.cookie(person).await).await));
    }
    let anonymous = |host: String| get(&host, "/x").send(&s.studio);
    answers.push(told(&anonymous(s.host.clone()).await));
    let nobody = "aaaaaaaaaaaaaaaa";
    answers.push(told(&anonymous(format!("{nobody}-p{PORT}.{DOMAIN}")).await));
    s.with_user(&s.bob).await;
    answers.push(told(&s.ask(&s.cookie(&s.carol).await).await));
    answers.push(told(&anonymous(s.host.clone()).await));
    s.share(Audience::SignedIn, vec![], None).await;
    answers.push(told(&anonymous(s.host.clone()).await));
    assert_eq!(answers[0].0, 403);
    assert!(answers[0].1.contains("access.denied"));
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    s.untouched();
    // The grant of one port is none of another.
    let other = s.studio.port_cookie(&s.bob, &s.session, 9090).await;
    let call = get(&s.session.port_host(9090), "/").cookie(&other);
    call.send(&s.studio).await.assert(403, "access.denied");
    s.untouched();
    admitted(&s.ask(&s.cookie(&s.bob).await).await);
    admitted(&s.ask(&s.cookie(&s.ana).await).await);
}

/// AT-PORT-02-2, AT-PORT-04-2, the part of the port hosts.
#[tokio::test]
async fn a_person_without_a_cookie_is_led_to_one_page() {
    let s = Scene::new().await;
    s.share(Audience::SignedIn, vec![], None).await;
    let deleted = s.studio.session(&s.ana).await;
    s.studio.set_state(&deleted, "deleted").await;
    let hosts = [
        s.host.clone(),
        s.session.port_host(9090),
        deleted.port_host(PORT),
        format!("aaaaaaaaaaaaaaaa-p{PORT}.{DOMAIN}"),
    ];
    for host in hosts {
        let reply = get(&host, "/docs?x=1").browser().send(&s.studio).await;
        assert_eq!(reply.status, 303);
        let label = host.split('.').next().unwrap();
        let state = reply.cookie(STATE_COOKIE).unwrap();
        let location = reply.header("location").unwrap();
        let start = format!("https://{STUDIO}/open?host={label}&path=%2Fdocs%3Fx%3D1&challenge=");
        assert!(location.starts_with(&start), "{location}");
        assert_eq!(location.len(), start.len() + 43);
        assert!(!location.contains(&state));
        assert_eq!(reply.headers("set-cookie").len(), 1);
    }
    let call = upgrade_at(&s.host, "/ws", "a=b");
    call.send(&s.studio).await.assert(403, "access.denied");
    s.untouched();
}

/// AT-PORT-02-4.
#[tokio::test]
async fn every_request_is_judged_and_a_foreign_page_rides_no_cookie() {
    let s = Scene::new().await;
    s.with_user(&s.bob).await;
    let cookie = s.cookie(&s.bob).await;
    let second = s.studio.session(&s.ana).await;
    admitted(&s.ask(&cookie).await);
    s.forget();
    for origin in [second.origin(), s.session.origin(), "null".to_owned()] {
        let post = call("POST", &s.host, "/x").body(b"x");
        let handshake = get(&s.host, "/ws")
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==");
        for call in [post, handshake] {
            let call = call
                .cookie(&cookie)
                .header("Origin", &origin)
                .header("Sec-Fetch-Site", "same-site");
            let reply = call.send(&s.studio).await;
            reply.assert(403, "proxy.origin_mismatch");
        }
    }
    s.untouched();
    let named_elsewhere = get(&s.host, &format!("/x?session={}&port=9090", second.id))
        .cookie(&format!("{cookie}; port=9090"))
        .header("X-Session", &second.id.to_string())
        .header("X-Forwarded-Host", &second.port_host(9090));
    admitted(&named_elsewhere.send(&s.studio).await);
    let opened = s.studio.product.opened.lock().unwrap();
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].0, s.session.id);
    assert!(matches!(
        opened[0].1.target,
        StreamTarget::Tcp { port: PORT, .. }
    ));
    // And the product sees no cookie of the Studio.
    let seen = s.studio.product.last();
    assert_eq!(seen.header("cookie").as_deref(), Some("port=9090"));
}

/// AT-PORT-03-1, AT-PORT-03-2, AT-PORT-03-4.
#[tokio::test]
async fn a_group_is_what_the_store_says_now() {
    let s = Scene::new().await;
    s.studio.groups(&s.carol, &["reviewers"]).await;
    s.studio.groups(&s.adm, &["reviewers", "others"]).await;
    let who = vec![
        Member::User(s.bob.id),
        Member::Group("reviewers".to_owned()),
    ];
    s.share(Audience::Named, who, None).await;
    let [bob, carol, adm] = [
        s.cookie(&s.bob).await,
        s.cookie(&s.carol).await,
        s.cookie(&s.adm).await,
    ];
    for cookie in [&bob, &carol, &adm] {
        admitted(&s.ask(cookie).await);
    }
    s.forget();
    s.studio.groups(&s.carol, &["others"]).await;
    s.ask(&carol).await.assert(403, "access.denied");
    let (bob_id, now) = (s.bob.id, NOW.millis());
    s.studio
        .seed(format!(
            "UPDATE users SET disabled_at = {now} WHERE id = '{bob_id}'"
        ))
        .await;
    s.ask(&bob).await.assert(403, "access.denied");
    s.untouched();
    admitted(&s.ask(&adm).await);
}

/// AT-PORT-03-5, AT-PORT-08-3: the attempt of an administrator is written.
#[tokio::test]
async fn an_administrator_is_nobody_special() {
    let s = Scene::new().await;
    let shared = s.with_user(&s.bob).await;
    let cookie = s.cookie(&s.adm).await;
    for _ in 0..12 {
        s.ask(&cookie).await.assert(403, "access.denied");
    }
    s.untouched();
    let events = s.refusals().await;
    assert_eq!(events.len(), 12, "each one is written");
    let event = &events[0];
    assert_eq!(event.actor.id, Some(s.adm.id));
    assert_eq!(event.reason.as_deref(), Some("access.denied"));
    assert_eq!(event.detail["session"], s.session.id.to_string());
    assert_eq!(event.detail["port"], PORT);
    assert!(!event.detail.contains_key("port_grant"));
    // One whose grant is judged is named with it.
    s.studio.revoke(&s.session, &s.ana, shared.id).await;
    let bob = s.cookie(&s.bob).await;
    s.ask(&bob).await.assert(403, "access.denied");
}

/// AT-PORT-03-6, AT-PORT-04-4.
#[tokio::test]
async fn a_share_ends_at_its_expiry() {
    for audience in [Audience::Named, Audience::SignedIn] {
        let s = Scene::new().await;
        let who = match audience {
            Audience::Named => vec![Member::User(s.bob.id)],
            _ => vec![],
        };
        let shared = s.share(audience, who, Some(60)).await;
        let bob = s.cookie(&s.bob).await;
        s.advance(59);
        admitted(&s.ask(&bob).await);
        get(&s.host, "/")
            .send(&s.studio)
            .await
            .assert(403, "access.denied");
        s.forget();
        s.advance(1);
        assert_eq!(s.refusals().await.len(), 0, "no event at the expiry");
        s.ask(&bob).await.assert(410, "sharing.grant_expired");
        let events = s.refusals().await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].reason.as_deref(), Some("sharing.grant_expired"));
        assert_eq!(events[0].detail["port_grant"], shared.id.to_string());
        assert_eq!(events[0].detail["audience"], audience.as_str());
        if audience == Audience::Named {
            let carol = s.cookie(&s.carol).await;
            s.ask(&carol).await.assert(403, "access.denied");
        }
        s.untouched();
        admitted(&s.ask(&s.cookie(&s.ana).await).await);
    }
}

/// AT-PORT-04-1, AT-PORT-04-3.
#[tokio::test]
async fn everybody_who_is_signed_in_is_admitted_while_they_are() {
    let s = Scene::new().await;
    s.share(Audience::SignedIn, vec![], None).await;
    let later = s.studio.person(false).await;
    for person in [&s.bob, &s.adm, &later, &s.ana] {
        admitted(&s.ask(&s.cookie(person).await).await);
    }
    s.forget();
    let (bob, carol) = (s.cookie(&s.bob).await, s.cookie(&s.carol).await);
    let now = NOW.millis();
    s.studio
        .seed(format!(
            "UPDATE users SET disabled_at = {now} WHERE id = '{}';
             UPDATE sign_in_sessions SET ended_at = {now} WHERE id = '{}'",
            s.bob.id, s.carol.sign_in
        ))
        .await;
    for cookie in [&bob, &carol] {
        s.ask(cookie).await.assert(403, "access.denied");
    }
    s.untouched();
    admitted(&s.ask(&s.cookie(&later).await).await);
}

/// AT-PORT-05-2.
#[tokio::test]
async fn the_first_visit_gets_the_page_of_the_studio() {
    let s = Scene::new().await;
    let link = s.link().await;
    let scanner = get(&s.host, &link_path(&link.credential));
    for reply in [
        s.visit(&link.credential).await,
        scanner.send(&s.studio).await,
    ] {
        assert_eq!(reply.status, 200);
        let body = String::from_utf8(reply.body.clone()).unwrap();
        assert!(body.starts_with("warning"), "{body}");
        assert!(body.contains(&format!("u-{}", s.ana.id)), "{body}");
        answers_a_visitor(&reply);
        assert_eq!(reply.header("clear-site-data"), Some("\"storage\""));
        assert_eq!(reply.header("set-cookie"), None);
    }
    s.untouched();
    assert!(s.studio.audit().await.is_empty(), "no exchange was spent");
}

/// AT-PORT-05-3, AT-PORT-05-4, AT-PORT-08-2.
#[tokio::test]
async fn going_on_gives_a_cookie_of_this_host() {
    let s = Scene::new().await;
    let link = s.link().await;
    let path = format!("{}?target=https://evil.test/", link_path(&link.credential));
    let post = |origin: &str| call("POST", &s.host, &path).header("Origin", origin);
    for origin in ["null", "https://evil.test", &s.session.origin()] {
        let reply = post(origin).send(&s.studio).await;
        refuses_a_visitor(&reply, 403, "proxy.origin_mismatch");
        assert_eq!(reply.header("set-cookie"), None);
    }
    let reply = call("POST", &s.host, &path).send(&s.studio).await;
    refuses_a_visitor(&reply, 403, "proxy.origin_mismatch");

    s.advance(600);
    let reply = post(&s.session.port_origin(PORT)).send(&s.studio).await;
    assert_eq!((reply.status, reply.header("location")), (303, Some("/")));
    answers_a_visitor(&reply);
    assert_eq!(reply.header("clear-site-data"), Some("\"storage\""));
    let set = reply.header("set-cookie").unwrap();
    let life = 3000 + 24 * 3600;
    let ends = format!("; Max-Age={life}; Path=/; Secure; HttpOnly; SameSite=Lax");
    assert!(set.ends_with(&ends), "{set}");
    let value = reply.cookie(LINK_COOKIE).unwrap();
    assert_eq!(value.len(), 43);

    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nX-Robots-Tag: all\r\n\
        X-Robots-Tag: index\r\nReferrer-Policy: unsafe-url\r\nX-App: kept\r\n\
        Set-Cookie: __Host-openseat_studio_port_link=fixed; Path=/; Secure\r\n\r\nmarked";
    s.studio.product.manner.lock().unwrap().answer = Some(answer.to_vec());
    let mine = format!("app=1; {LINK_COOKIE}={value}");
    let reply = get(&s.host, "/")
        .cookie(&mine)
        .browser()
        .send(&s.studio)
        .await;
    assert_eq!((reply.status, &reply.body[..]), (200, &b"marked"[..]));
    assert_eq!(reply.header("x-robots-tag"), Some("noindex"));
    assert_eq!(reply.header("referrer-policy"), Some("same-origin"));
    assert_eq!(reply.header("x-app"), Some("kept"));
    assert_eq!(reply.header("set-cookie"), None);
    let seen = s.studio.product.last();
    assert_eq!(seen.header("cookie").as_deref(), Some("app=1"));
    s.studio.product.manner.lock().unwrap().answer = None;
    let form = call("POST", &s.host, "/form")
        .cookie(&mine)
        .header("Origin", &s.session.port_origin(PORT))
        .body(b"a=1");
    let reply = form.send(&s.studio).await;
    assert_eq!((reply.status, &reply.body[..]), (200, &b"a=1"[..]));

    // The next visitor meets the page again.
    assert_eq!(s.visit(&link.credential).await.status, 200);
    let events = s.studio.audit().await;
    let kinds: Vec<_> = events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["public_link.exchanged"]);
    let event = &events[0];
    assert_eq!(event.detail["port_grant"], link.id.to_string());
    assert_eq!(event.detail["session"], s.session.id.to_string());
    assert_eq!(event.detail["port"], PORT);
    assert_eq!(event.detail["audience"], "public_link");
    assert!(event.detail.contains_key("expires_at"));
    let text = serde_json::to_string(event).unwrap();
    assert!(!text.contains(link.credential.expose()) && !text.contains("oss_link_"));
}

/// AT-PORT-05-5, NT-PORT-02b.
#[tokio::test]
async fn an_expired_link_says_so_to_whoever_holds_it() {
    let s = Scene::new().await;
    let link = s.link().await;
    let cookie = s.studio.visitor(&s.session, PORT, &link.credential).await;
    s.advance(3599);
    assert_eq!(s.ask(&cookie).await.status, 200);
    let hold = Hold::clock();
    let (reply, stream) = shake(&s.studio, upgrade_at(&s.host, "/ws", &cookie)).await;
    assert_eq!(reply.status, 101);
    assert_eq!(reply.header("x-robots-tag"), Some("noindex"));
    let mut socket = WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
    s.forget();
    s.advance(1);
    let end = s.studio.clock.now().to_string();
    let reply = s.ask(&cookie).await;
    refuses_a_visitor(&reply, 410, "sharing.link_expired");
    assert!(String::from_utf8_lossy(&reply.body).contains(&end));
    clears_the_cookie(&reply);
    let reply = s.visit(&link.credential).await;
    refuses_a_visitor(&reply, 410, "sharing.link_expired");
    assert!(String::from_utf8_lossy(&reply.body).contains(&end));
    assert_eq!(reply.header("set-cookie"), None);
    s.untouched();
    hold.pass(2).await;
    let closed = socket.next().await.unwrap().unwrap();
    let tokio_tungstenite::tungstenite::Message::Close(Some(frame)) = closed else {
        panic!("{closed:?}");
    };
    assert_eq!(u16::from(frame.code), 1008);
}

/// AT-PORT-05-6, AT-PORT-07-2, AT-PORT-05-8, NT-PORT-06b, NT-PORT-06d.
#[tokio::test]
async fn a_link_that_is_no_right_has_one_answer() {
    let s = Scene::new().await;
    let revoked = s.link().await;
    let old_cookie = s.studio.visitor(&s.session, PORT, &revoked.credential);
    let old_cookie = old_cookie.await;
    s.studio.revoke(&s.session, &s.ana, revoked.id).await;
    let mut answers = vec![
        told(&s.visit(&revoked.credential).await),
        told(&s.visit(&link_credential().unwrap()).await),
    ];
    let reply = s.ask(&old_cookie).await;
    refuses_a_visitor(&reply, 404, "sharing.link_invalid");
    clears_the_cookie(&reply);

    // A new share, and one more in its place.
    let replaced = s.link().await;
    let cookie = s.studio.visitor(&s.session, PORT, &replaced.credential);
    let replaced_cookie = cookie.await;
    assert_eq!(s.ask(&replaced_cookie).await.status, 200);
    let link = s.link().await;
    s.forget();
    let reply = s.ask(&replaced_cookie).await;
    refuses_a_visitor(&reply, 404, "sharing.link_invalid");
    answers.push(told(&s.visit(&replaced.credential).await));

    for path in ["x", "oss_link_", "oss_link_x/../y", "", "%6f"] {
        let path = format!("/.openseat-studio/link/{path}");
        let reply = get(&s.host, &path).browser().send(&s.studio).await;
        answers_a_visitor(&reply);
        answers.push(told(&reply));
    }
    let elsewhere = get(&s.session.port_host(9090), &link_path(&link.credential));
    let reply = elsewhere.browser().send(&s.studio).await;
    answers_a_visitor(&reply);
    answers.push(told(&reply));
    assert_eq!(answers[0].0, 404);
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");

    let cookie = s.studio.visitor(&s.session, PORT, &link.credential).await;
    let squatted = get(&s.session.port_host(9090), "/").cookie(&cookie);
    let reply = squatted.send(&s.studio).await;
    refuses_a_visitor(&reply, 404, "sharing.link_invalid");
    // It is no right to the session itself, nor to the page of its owner.
    let call = get(&s.session.host(), "/").cookie(&cookie);
    call.send(&s.studio).await.assert(403, "access.denied");
    for path in ["/.openseat-studio/other", "/.openseat-studio/link"] {
        let call = get(&s.host, path).cookie(&cookie);
        let reply = call.send(&s.studio).await;
        refuses_a_visitor(&reply, 400, "request.invalid");
    }
    let head = common::call("HEAD", &s.host, &link_path(&link.credential));
    assert_eq!(head.send(&s.studio).await.status, 400);
    s.untouched();
    assert_eq!(s.ask(&cookie).await.status, 200);
}

/// AT-PORT-05-7, NT-PORT-06c.
#[tokio::test]
async fn the_limits_stand_before_everything() {
    let limits = format!(
        "{OPEN}public_link_requests_per_minute_per_link = 6\n\
         public_link_requests_per_minute_per_source = 4\n"
    );
    let s = Scene::with(&limits).await;
    let link = s.link().await;
    for _ in 0..4 {
        assert_eq!(s.visit(&link.credential).await.status, 200);
    }
    s.advance(20);
    let live = s.visit(&link.credential).await;
    let unknown = s.visit(&link_credential().unwrap()).await;
    assert_eq!(told(&live), told(&unknown));
    for reply in [&live, &unknown] {
        refuses_a_visitor(reply, 429, "sharing.link_rate_limited");
        let wait: u64 = reply.header("retry-after").unwrap().parse().unwrap();
        assert!((1..=60).contains(&wait), "{wait}");
    }
    let forged = get(&s.host, &link_path(&link.credential))
        .header("X-Forwarded-For", "192.0.2.77")
        .header("Forwarded", "for=192.0.2.77");
    let reply = forged.send(&s.studio).await;
    refuses_a_visitor(&reply, 429, "sharing.link_rate_limited");
    // The owner is no visitor.
    admitted(&s.ask(&s.cookie(&s.ana).await).await);
    s.advance(60);
    assert_eq!(s.visit(&link.credential).await.status, 200);
}

/// AT-PORT-05-7: a link has a limit of its own, whoever uses it up.
#[tokio::test]
async fn a_link_is_limited_across_its_visitors() {
    let limits = format!("{OPEN}public_link_requests_per_minute_per_link = 3\n");
    let s = Scene::with(&limits).await;
    let link = s.link().await;
    let cookie = s.studio.visitor(&s.session, PORT, &link.credential).await;
    assert_eq!(s.ask(&cookie).await.status, 200);
    assert_eq!(s.visit(&link.credential).await.status, 200);
    let reply = s.ask(&cookie).await;
    refuses_a_visitor(&reply, 429, "sharing.link_rate_limited");
    assert_eq!(reply.header("set-cookie"), None, "the cookie is still good");
    // Another link of the session is not concerned.
    let (_, other) = s
        .studio
        .share(
            &s.session,
            &s.ana,
            9090,
            Audience::PublicLink,
            vec![],
            Some(60),
        )
        .await;
    let call = get(&s.session.port_host(9090), &link_path(&other));
    assert_eq!(call.send(&s.studio).await.status, 200);
}

/// AT-PORT-07-10: visitors leave the owner a way into the session, however
/// many sockets they hold.
#[tokio::test]
async fn at_port_07_10_visitors_cannot_take_every_stream() {
    let s = Scene::with(&format!("{OPEN}[agent]\nmax_streams = 8\n")).await;
    let link = s.link().await;
    s.with_user(&s.bob).await;
    let visitor = s.studio.visitor(&s.session, PORT, &link.credential).await;
    let (bob, ana) = (s.cookie(&s.bob).await, s.cookie(&s.ana).await);
    let own = s.studio.cookie(&s.ana, &s.session).await;
    let product = s.session.host();
    let open = || s.studio.product.open.load(Ordering::SeqCst);
    let socket = async |host: &str, cookie: &str| {
        let (reply, stream) = shake(&s.studio, upgrade_at(host, "/ws", cookie)).await;
        (reply.status, stream)
    };

    let mut held = Vec::new();
    for cookie in [&bob, &bob, &visitor, &visitor] {
        let (status, stream) = socket(&s.host, cookie).await;
        assert_eq!(status, 101);
        held.push(stream);
    }
    for cookie in [&bob, &visitor] {
        assert_eq!(socket(&s.host, cookie).await.0, 503);
        assert_eq!(s.ask(cookie).await.code(), "agent.not_connected");
    }
    let mut hers = Vec::new();
    for (host, cookie) in [(&s.host, &ana), (&product, &own)].repeat(2) {
        let (status, stream) = socket(host, cookie).await;
        assert_eq!(status, 101, "the owner is no visitor");
        hers.push(stream);
    }
    eventually("all are open", || open() == 8).await;

    drop(held.remove(0));
    eventually("the stream ends", || open() == 7).await;
    assert_eq!(socket(&s.host, &bob).await.0, 101);
}

/// AT-PORT-05-11.
#[tokio::test]
async fn at_port_05_11_a_link_gives_out_so_many_cookies() {
    let s = Scene::new().await;
    let link = s.link().await;
    let cookie = s.studio.visitor(&s.session, PORT, &link.credential).await;
    let many = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 9999)
         INSERT INTO public_link_cookies
         SELECT 'x' || i, port_grant_id, session_id, generation, port_host, created_at, expires_at
         FROM n, public_link_cookies";
    s.studio.seed(many.to_owned()).await;
    s.advance(600);
    for refused in 1..=2 {
        let path = link_path(&link.credential);
        let call = call("POST", &s.host, &path).header("Origin", &s.session.port_origin(PORT));
        let reply = call.send(&s.studio).await;
        refuses_a_visitor(&reply, 429, "sharing.link_rate_limited");
        assert_eq!(reply.header("retry-after"), Some("3000"));
        assert_eq!(reply.header("set-cookie"), None);
        let events = s.studio.audit().await.into_iter();
        let denied = events
            .filter(|e| e.kind.as_str() == "public_link.exchanged" && e.outcome == Outcome::Denied);
        assert_eq!(denied.count(), refused);
    }
    assert_eq!(s.ask(&cookie).await.status, 200);
    let again = s.link().await;
    let cookie = s.studio.visitor(&s.session, PORT, &again.credential).await;
    assert_eq!(s.ask(&cookie).await.status, 200);
}

/// AT-PORT-05-9: no worker is given to a browser on a port that was shared, by
/// whatever cookie it asks.
#[tokio::test]
async fn a_shared_port_installs_no_service_worker() {
    let s = Scene::new().await;
    let ana = s.cookie(&s.ana).await;
    let worker = |cookie: &str| {
        get(&s.host, "/sw.js")
            .cookie(cookie)
            .header("Service-Worker", "script")
            .send(&s.studio)
    };
    admitted(&worker(&ana).await);
    let link = s.link().await;
    let visitor = s.studio.visitor(&s.session, PORT, &link.credential).await;
    s.forget();
    let planted = format!("{visitor}; {ana}");
    for cookie in [&ana, &visitor, &planted] {
        let reply = worker(cookie).await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (400, "request.invalid")
        );
    }
    // It was shared, so a browser can still hold what it got then.
    s.studio.revoke(&s.session, &s.ana, link.id).await;
    assert_eq!(worker(&ana).await.status, 400);
    s.untouched();
    let new = s.link().await;
    let reply = s.visit(&new.credential).await;
    assert_eq!(reply.header("clear-site-data"), Some("\"storage\""));
}

/// AT-PORT-05-10.
#[tokio::test]
async fn an_old_link_leads_to_the_own_account() {
    let s = Scene::new().await;
    s.with_user(&s.bob).await;
    let link = s.link().await;
    let old = s.studio.visitor(&s.session, PORT, &link.credential).await;
    s.studio.revoke(&s.session, &s.ana, link.id).await;
    let dead = Secret::random().unwrap();
    for cookie in [
        old.clone(),
        format!("{old}; {CONTENT_COOKIE}={}", dead.expose()),
    ] {
        let call = get(&s.host, "/docs?x=1").cookie(&cookie).browser();
        let reply = call.send(&s.studio).await;
        refuses_a_visitor(&reply, 404, "sharing.link_invalid");
        clears_the_cookie(&reply);
        let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
        let label = s.host.split('.').next().unwrap();
        let open = format!("https://{STUDIO}/open?host={label}&path=%2Fdocs%3Fx%3D1");
        assert_eq!(body["own_account"], open);
    }
    // With a live cookie of his own the old one is not looked at.
    let bob = s.cookie(&s.bob).await;
    admitted(&s.ask(&format!("{old}; {bob}")).await);
}

/// AT-PORT-06-3, NT-PORT-03b.
#[tokio::test]
async fn a_lower_ceiling_refuses_what_was_shared() {
    let config = |ceiling: &str| {
        format!("[sharing]\ngroup_ceilings = [\"dev={ceiling}\", \"tight=owner\"]\n")
    };
    let mut s = Scene::with(&config("signed_in")).await;
    s.studio.groups(&s.ana, &["dev"]).await;
    let shared = s.share(Audience::SignedIn, vec![], None).await;
    let (bob, ana) = (s.cookie(&s.bob).await, s.cookie(&s.ana).await);
    admitted(&s.ask(&bob).await);
    // Her groups count, and those of the one who asks do not.
    s.studio.groups(&s.bob, &["tight"]).await;
    admitted(&s.ask(&bob).await);
    s.studio.groups(&s.ana, &["dev", "tight"]).await;
    let refused = "sharing.audience_not_allowed";
    s.ask(&bob).await.assert(403, refused);
    s.studio.groups(&s.ana, &["dev"]).await;
    admitted(&s.ask(&bob).await);
    s.studio = restarted(s.studio, &config("named")).await;
    s.ask(&bob).await.assert(403, refused);
    s.untouched();
    let events = s.refusals().await;
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].reason.as_deref(), Some(refused));
    assert_eq!(events[1].detail["ceiling"], "named");
    assert_eq!(events[1].detail["port_grant"], shared.id.to_string());
    admitted(&s.ask(&ana).await);
}

/// AT-PORT-06-4, NT-PORT-02a.
#[tokio::test]
async fn links_that_are_switched_off_can_come_back() {
    let mut s = Scene::new().await;
    let link = s.link().await;
    let cookie = s.studio.visitor(&s.session, PORT, &link.credential).await;
    assert_eq!(s.ask(&cookie).await.status, 200);
    s.studio = restarted(s.studio, "[sharing]\ndefault_ceiling = \"signed_in\"\n").await;
    let reply = s.ask(&cookie).await;
    refuses_a_visitor(&reply, 403, "sharing.public_disabled");
    clears_the_cookie(&reply);
    let reply = s.visit(&link.credential).await;
    refuses_a_visitor(&reply, 403, "sharing.public_disabled");
    s.untouched();
    s.studio = restarted(s.studio, OPEN).await;
    assert_eq!(s.ask(&cookie).await.status, 200);
    assert_eq!(s.visit(&link.credential).await.status, 200);
}

/// AT-PORT-06-5.
#[tokio::test]
async fn sharing_that_is_off_refuses_the_owner_too() {
    let mut s = Scene::new().await;
    s.with_user(&s.bob).await;
    let link = s.link().await;
    let cookies = [s.cookie(&s.bob).await, s.cookie(&s.ana).await];
    s.studio = restarted(s.studio, "[sharing]\ndefault_ceiling = \"off\"\n").await;
    let code = "sharing.audience_not_allowed";
    for cookie in &cookies {
        s.ask(cookie).await.assert(403, code);
    }
    refuses_a_visitor(&s.visit(&link.credential).await, 403, code);
    s.untouched();
    // The session itself is not concerned.
    let own = s.studio.cookie(&s.ana, &s.session).await;
    let call = get(&s.session.host(), "/").cookie(&own);
    assert_eq!(call.send(&s.studio).await.status, 200);
}

/// AT-PORT-07-1, AT-PORT-07-5, AT-PORT-07-6, NT-PORT-01b, NT-PORT-05b.
#[tokio::test]
async fn a_share_that_is_taken_back_ends_at_once() {
    let s = Scene::new().await;
    let named = s.with_user(&s.bob).await;
    let everybody = s.share(Audience::SignedIn, vec![], None).await;
    let [ana, bob, carol] = [
        s.cookie(&s.ana).await,
        s.cookie(&s.bob).await,
        s.cookie(&s.carol).await,
    ];
    admitted(&s.ask(&bob).await);
    s.studio.revoke(&s.session, &s.ana, named.id).await;
    // The other share still admits him.
    admitted(&s.ask(&bob).await);
    admitted(&s.ask(&carol).await);
    s.studio.revoke(&s.session, &s.ana, everybody.id).await;
    s.forget();
    s.ask(&bob).await.assert(403, "access.denied");
    s.ask(&carol).await.assert(403, "access.denied");
    s.untouched();
    admitted(&s.ask(&ana).await);

    s.with_user(&s.bob).await;
    admitted(&s.ask(&bob).await);
    s.with_user(&s.carol).await;
    s.ask(&bob).await.assert(403, "access.denied");
    admitted(&s.ask(&carol).await);
}

/// AT-PORT-07-3.
#[tokio::test]
async fn an_open_socket_ends_with_its_share() {
    let s = Scene::new().await;
    let shared = s.with_user(&s.bob).await;
    let bob = s.cookie(&s.bob).await;
    let (reply, stream) = shake(&s.studio, upgrade_at(&s.host, "/ws", &bob)).await;
    assert_eq!(reply.status, 101);
    assert_eq!(reply.header("x-robots-tag"), None);
    let mut socket = WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
    s.studio.revoke(&s.session, &s.ana, shared.id).await;
    let closed = socket.next().await.unwrap().unwrap();
    let tokio_tungstenite::tungstenite::Message::Close(Some(frame)) = closed else {
        panic!("{closed:?}");
    };
    assert_eq!(u16::from(frame.code), 1008);
    eventually("the stream ends", || {
        s.studio.product.open.load(Ordering::SeqCst) == 0
    })
    .await;
}

/// WSOK-03: where another audience admits after the first has ended, the
/// connection lives on.
#[tokio::test]
async fn a_socket_lives_by_any_audience_that_admits() {
    use futures_util::SinkExt;
    let s = Scene::new().await;
    s.share(Audience::Named, vec![Member::User(s.bob.id)], Some(10))
        .await;
    s.share(Audience::SignedIn, vec![], None).await;
    let bob = s.cookie(&s.bob).await;
    let hold = Hold::clock();
    let (_, stream) = shake(&s.studio, upgrade_at(&s.host, "/ws", &bob)).await;
    let mut socket = WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
    s.advance(11);
    hold.pass(12).await;
    socket.send("still".into()).await.unwrap();
    loop {
        let message = socket.next().await.unwrap().unwrap();
        if !message.is_ping() {
            assert_eq!(message, "still".into());
            break;
        }
    }
}

/// AT-PORT-07-4, NT-PORT-05a, the part of the requests.
#[tokio::test]
async fn a_share_of_an_earlier_generation_admits_nobody() {
    let s = Scene::new().await;
    s.with_user(&s.bob).await;
    let link = s.link().await;
    let visitor = s.studio.visitor(&s.session, PORT, &link.credential).await;
    let (bob, id) = (s.cookie(&s.bob).await, s.session.id);
    s.studio
        .seed(format!(
            "UPDATE sessions SET generation = 2 WHERE id = '{id}'"
        ))
        .await;
    s.ask(&bob).await.assert(403, "access.denied");
    s.ask(&s.cookie(&s.bob).await)
        .await
        .assert(403, "access.denied");
    refuses_a_visitor(&s.ask(&visitor).await, 404, "sharing.link_invalid");
    let reply = s.visit(&link.credential).await;
    refuses_a_visitor(&reply, 404, "sharing.link_invalid");
    s.untouched();
    s.with_user(&s.bob).await;
    admitted(&s.ask(&s.cookie(&s.bob).await).await);
}

/// AT-PORT-07-7.
#[tokio::test]
async fn one_grant_judges_each_request() {
    let mut s = Scene::new().await;
    s.with_user(&s.bob).await;
    let everybody = s.share(Audience::SignedIn, vec![], None).await;
    let link = s.link().await;
    let (bob, carol) = (s.cookie(&s.bob).await, s.cookie(&s.carol).await);
    let mut visitors = Vec::new();
    for _ in 0..2 {
        visitors.push(s.studio.visitor(&s.session, PORT, &link.credential).await);
    }
    admitted(&s.ask(&bob).await);
    admitted(&s.ask(&carol).await);
    for visitor in &visitors {
        let reply = s.ask(visitor).await;
        assert_eq!(reply.header("x-robots-tag"), Some("noindex"));
    }
    s.studio = restarted(s.studio, "[sharing]\ndefault_ceiling = \"named\"\n").await;
    s.ask(&carol)
        .await
        .assert(403, "sharing.audience_not_allowed");
    for visitor in &visitors {
        let reply = s.ask(visitor).await;
        refuses_a_visitor(&reply, 403, "sharing.public_disabled");
    }
    s.untouched();
    admitted(&s.ask(&bob).await);
    let judged: Vec<String> = s
        .refusals()
        .await
        .iter()
        .map(|e| e.detail["port_grant"].as_str().unwrap().to_owned())
        .collect();
    let (everybody, link) = (everybody.id.to_string(), link.id.to_string());
    assert_eq!(judged, [everybody, link.clone(), link]);
}

/// AT-PORT-08-1.
#[tokio::test]
async fn a_port_host_has_one_name() {
    let s = Scene::new().await;
    let handle = &s.session.handle;
    assert_eq!(s.host, format!("{handle}-p8080.{DOMAIN}"));
    for name in [
        format!("{handle}-p08080.{DOMAIN}"),
        format!("{handle}-p0.{DOMAIN}"),
        format!("{handle}-p65536.{DOMAIN}"),
        format!("{handle}-P8080.{DOMAIN}"),
        format!("x.{handle}-p8080.{DOMAIN}"),
        format!("{handle}-p8080.{DOMAIN}."),
    ] {
        let reply = get(&name, "/").send(&s.studio).await;
        reply.assert(400, "request.invalid");
    }
    s.untouched();
}

/// AT-PORT-08-3.
#[tokio::test]
async fn refusals_of_visitors_are_written_up_to_a_limit() {
    let s = Scene::new().await;
    let link = s.link().await;
    let cookie = s.studio.visitor(&s.session, PORT, &link.credential).await;
    for _ in 0..3 {
        assert_eq!(s.ask(&cookie).await.status, 200);
    }
    let hold = Hold::clock();
    let mut answers = Vec::new();
    for _ in 0..13 {
        answers.push(told(&s.visit(&link_credential().unwrap()).await));
    }
    assert!(answers.iter().all(|a| *a == answers[0]));
    let events = s.refusals().await;
    assert_eq!(events.len(), 10);
    assert_eq!(events[0].reason.as_deref(), Some("sharing.link_invalid"));
    assert_eq!(events[0].actor.id, None);
    assert_eq!(events[0].detail["session"], s.session.id.to_string());
    s.advance(60);
    hold.pass(61).await;
    let events = s.refusals().await;
    assert_eq!(events.len(), 11);
    assert_eq!(events[10].subject.id, None);
    assert_eq!(events[10].detail["suppressed"], 3);
    // Refused exchanges have a kind and a count of their own.
    for _ in 0..11 {
        let path = link_path(&link_credential().unwrap());
        let reply = call("POST", &s.host, &path).send(&s.studio).await;
        refuses_a_visitor(&reply, 404, "sharing.link_invalid");
    }
    s.studio.proxy.drain().await;
    let events = s.studio.audit().await;
    let denied: Vec<_> = events
        .iter()
        .filter(|e| e.kind.as_str() == "public_link.exchanged" && e.outcome == Outcome::Denied)
        .collect();
    assert_eq!(denied.len(), 11);
    assert_eq!(denied[10].detail["suppressed"], 1);
}

/// AT-PORT-03-7, AT-PORT-02-2, AT-PORT-06-5: whom the Studio host leads to a
/// port, and what the others hear.
#[tokio::test]
async fn the_studio_host_leads_only_those_whom_a_share_admits() {
    use openseat_studio_proxy::host::Label;
    use openseat_studio_store::repo::Users;
    let s = Scene::with("[sharing]\ndefault_ceiling = \"named\"\n").await;
    let label = Label::of_port(s.session.handle.clone(), PORT);
    let source = "192.0.2.1".parse().unwrap();
    let ask = async |who: &Person| {
        let user = s.studio.store.user(who.id).await.unwrap().unwrap();
        let request = openseat_studio_types::id::RequestId::new();
        let asked = s
            .studio
            .proxy
            .may_open_port(&label, PORT, &user, source, request);
        asked.await.map_err(|error| error.code)
    };
    assert_eq!(ask(&s.ana).await, Ok(()));
    assert_eq!(ask(&s.bob).await, Err(ErrorCode::AccessDenied));
    s.share(Audience::Named, vec![Member::User(s.bob.id)], Some(60))
        .await;
    assert_eq!(ask(&s.bob).await, Ok(()));
    assert_eq!(ask(&s.adm).await, Err(ErrorCode::AccessDenied));
    s.advance(60);
    assert_eq!(ask(&s.bob).await, Err(ErrorCode::AccessDenied));
    let reasons: Vec<_> = s
        .refusals()
        .await
        .into_iter()
        .map(|e| e.reason.unwrap())
        .collect();
    assert_eq!(
        reasons,
        ["access.denied", "access.denied", "sharing.grant_expired"]
    );
}
