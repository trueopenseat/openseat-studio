//! Answers that go on end with the right to them (WSOK-03, SIGN-08, SIGN-16):
//! a log that is followed, and an export of the audit log.
mod common;

use axum::body::Body;
use common::{Ask, Person, Studio, browser, program};
use http_body_util::BodyExt;
use openseat_studio_auth::By;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::authz::Scope;
use openseat_studio_types::id::SessionId;
use openseat_studio_types::names::UNATTENDED_HEADER;
use serde_json::{Value, json};
use std::time::Duration;

/// Longer than a judgement takes and shorter than the interval of 60 s.
const SOON: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
enum Right {
    Role,
    Account,
    SignIns,
}

struct World {
    studio: Studio,
    /// Another administrator, who makes the changes.
    root: Person,
    /// The administrator who reads the log of `ana`.
    adm: Person,
    ana: Person,
    id: SessionId,
    said: u32,
}

impl World {
    async fn new(recheck: Option<&str>) -> Self {
        let studio = Studio::prepare(|config| {
            if let Some(recheck) = recheck {
                config.content.websocket_recheck_interval =
                    openseat_studio_types::units::Duration::parse(recheck).unwrap();
            }
        })
        .await;
        let root = studio.person("root", true).await;
        let adm = studio.person("adm", true).await;
        let ana = studio.person("ana", false).await;
        let id = studio.running(&ana).await;
        let world = Self {
            studio,
            root,
            adm,
            ana,
            id,
            said: 0,
        };
        // Its start-up log goes on while it starts.
        world
            .sql(format!(
                "UPDATE sessions SET state = 'starting' WHERE id = '{id}'"
            ))
            .await;
        world
            .sql(format!(
                "INSERT INTO session_startup_log (session_id, generation, tail, truncated, updated_at)
                 VALUES ('{id}', 1, '[]', 0, 0)"
            ))
            .await;
        world
    }

    async fn sql(&self, sql: String) {
        // A test program is short, so its few statements may stay.
        self.studio.store.seed(Box::leak(sql.into())).await.unwrap();
    }

    /// Adds a line to the log.
    async fn say(&mut self) -> String {
        self.said += 1;
        let text = format!("line {}", self.said);
        let line = json!({"at": self.studio.app.clock.now(), "stream": "stderr", "text": text});
        self.sql(format!(
            "UPDATE session_startup_log SET tail = json_insert(tail, '$[#]', json('{line}'))
             WHERE session_id = '{}'",
            self.id
        ))
        .await;
        text
    }

    fn log(&self) -> String {
        format!(
            "/api/v1/sessions/{}/logs?source=startup&follow=true",
            self.id
        )
    }

    /// Follows the log and reads the facts at its head.
    async fn follow(&self, ask: Ask<'_>) -> Follow {
        let mut follow = Follow(self.studio.open(ask).await);
        let head = follow.next().await.unwrap();
        assert_eq!(head[0]["source"], "startup");
        follow
    }

    /// Takes a right from somebody, as another administrator.
    async fn take(&self, right: Right, from: &Person) {
        let (method, what) = match right {
            Right::Role => ("DELETE", "roles/administrator"),
            Right::Account => ("POST", "disable"),
            Right::SignIns => ("DELETE", "sign-in-sessions"),
        };
        let path = format!("/api/v1/users/{}/{what}", from.id);
        let reply = self.studio.ask(browser(&self.root, method, &path)).await;
        assert!(reply.status < 300, "{path}: {}", reply.text);
    }

    /// The stream still gives what is new.
    async fn goes_on(&mut self, follow: &mut Follow) {
        let text = self.say().await;
        let lines = follow.next().await.expect("the stream goes on");
        assert_eq!(lines.last().unwrap()["text"], text);
    }

    /// The stream is cut, and a line that came after the change is not in it.
    async fn is_cut(&mut self, follow: &mut Follow, why: &str) {
        self.say().await;
        assert!(follow.next().await.is_err(), "{why}");
    }
}

struct Follow(Body);

impl Follow {
    /// The JSON lines of the next part, or an error for a cut.
    async fn next(&mut self) -> Result<Vec<Value>, axum::Error> {
        let frame = tokio::time::timeout(SOON, self.0.frame()).await;
        let frame = frame.expect("a part or a cut in time");
        let data = frame.expect("a cut and no end")?.into_data().unwrap();
        let lines = std::str::from_utf8(&data).unwrap().lines();
        Ok(lines.map(|l| serde_json::from_str(l).unwrap()).collect())
    }
}

/// A right that ends takes the stream with it at once, and the change of
/// somebody else does not.
#[tokio::test]
async fn a_followed_log_ends_with_the_right_to_it() {
    for (why, right) in [
        ("demoted", Some(Right::Role)),
        ("disabled", Some(Right::Account)),
        ("signed out by somebody", Some(Right::SignIns)),
        ("signed out", None),
    ] {
        let mut world = World::new(None).await;
        let (adm, log) = (world.adm.clone(), world.log());
        let mut follow = world.follow(browser(&adm, "GET", &log)).await;
        world.goes_on(&mut follow).await;
        world.take(Right::SignIns, &world.ana).await;
        world.goes_on(&mut follow).await;

        if let Some(right) = right {
            world.take(right, &adm).await;
        } else {
            let list = browser(&adm, "GET", "/api/v1/sign-in-sessions");
            let id = world.studio.ask(list).await.items()[0]["id"].clone();
            let path = format!("/api/v1/sign-in-sessions/{}", id.as_str().unwrap());
            let reply = world.studio.ask(browser(&adm, "DELETE", &path)).await;
            assert!(reply.status < 300, "{}", reply.text);
        }
        world.is_cut(&mut follow, why).await;
    }
}

#[tokio::test]
async fn a_followed_log_ends_with_its_token() {
    let mut world = World::new(None).await;
    let (adm, log) = (world.adm.clone(), world.log());
    let token = world.studio.token(&adm, &[Scope::Read, Scope::Admin]).await;
    let other = world.studio.token(&adm, &[Scope::Read, Scope::Admin]).await;
    let mut follow = world.follow(program(&token, "GET", &log)).await;
    let mut beside = world.follow(program(&other, "GET", &log)).await;
    world.goes_on(&mut follow).await;
    beside.next().await.unwrap();

    let id = openseat_studio_types::secret::ApiToken::parse(&token)
        .unwrap()
        .id;
    let path = format!("/api/v1/tokens/{id}");
    let reply = world.studio.ask(browser(&adm, "DELETE", &path)).await;
    assert!(reply.status < 300, "{}", reply.text);
    world.is_cut(&mut follow, "revoked").await;
    beside.next().await.expect("the other token still stands");
}

/// The owner's own log ends with the sign-in too, and it stays when the
/// change is none of theirs.
#[tokio::test]
async fn the_log_of_the_owner_follows_the_same_rule() {
    let mut world = World::new(None).await;
    let (ana, adm, log) = (world.ana.clone(), world.adm.clone(), world.log());
    let mut follow = world.follow(browser(&ana, "GET", &log)).await;
    world.take(Right::Role, &adm).await;
    world.goes_on(&mut follow).await;
    world.take(Right::Account, &ana).await;
    world.is_cut(&mut follow, "disabled").await;
}

/// A change that nobody tells the server, as one of the command line beside
/// it, is found at the next check.
#[tokio::test]
async fn a_change_beside_the_server_is_found_at_the_next_check() {
    let mut world = World::new(Some("200ms")).await;
    let (adm, log) = (world.adm.clone(), world.log());
    let mut follow = world.follow(browser(&adm, "GET", &log)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    world.goes_on(&mut follow).await;
    let auth = &world.studio.app.auth;
    auth.set_administrator(adm.id, false, By::command())
        .await
        .unwrap();
    assert!(follow.next().await.is_err());
}

/// SIGN-08: nobody is at the browser of a log that only goes on, so it does
/// not keep the sign-in from ending.
#[tokio::test]
async fn a_followed_log_does_not_keep_a_sign_in_alive() {
    let mut world = World::new(Some("200ms")).await;
    let (adm, log) = (world.adm.clone(), world.log());
    let mut follow = world.follow(browser(&adm, "GET", &log)).await;
    let idle = world.studio.app.config.auth.session_idle.std();
    let nearly = idle.saturating_sub(Duration::from_secs(600));
    world.studio.time.advance(nearly);
    tokio::time::sleep(Duration::from_millis(500)).await;
    world.goes_on(&mut follow).await;
    world.studio.time.advance(Duration::from_secs(660));
    assert!(follow.next().await.is_err());
}

/// SIGN-08: a page that reads itself again is judged as any request and does
/// not keep the sign-in from ending.
#[tokio::test]
async fn an_unattended_page_does_not_keep_a_sign_in_alive() {
    let studio = Studio::prepare(|_| ()).await;
    let ana = studio.person("ana", false).await;
    let idle = studio.app.config.auth.session_idle.std();
    let step = (idle + Duration::from_secs(120)) / 4;
    let unattended = |path| {
        let mut ask = browser(&ana, "GET", path);
        ask.headers.push(("accept", "text/html".to_owned()));
        ask.headers.push((UNATTENDED_HEADER, "1".to_owned()));
        ask
    };
    let attended = |path| browser(&ana, "GET", path);
    // Without the header each of these is a use.
    for _ in 0..5 {
        studio.time.advance(step);
        assert_eq!(studio.ask(attended("/api/v1/me")).await.status, 200);
    }
    for _ in 0..3 {
        studio.time.advance(step);
        for path in ["/", "/api/v1/me", "/api/v1/sessions"] {
            assert_eq!(studio.ask(unattended(path)).await.status, 200, "{path}");
        }
    }
    studio.time.advance(step);
    let page = studio.ask(unattended("/")).await;
    assert_eq!(page.status, 303);
    assert_eq!(page.headers["location"], "/auth/sign-in");
    // It has ended for everybody.
    assert_eq!(studio.ask(attended("/api/v1/me")).await.status, 401);
}

/// An export takes as long as its reader wants.
#[tokio::test]
async fn an_export_ends_with_the_right_to_it() {
    let world = World::new(None).await;
    // More than the parts that are read ahead.
    let event = || NewAuditEvent::new(AuditKind::AuditViewed, Actor::SYSTEM, Outcome::Success);
    let events = std::iter::repeat_with(event).take(3000).collect();
    let app = &world.studio.app;
    app.store.record(events, app.clock.now()).await.unwrap();
    let adm = world.adm.clone();
    let mut export = Follow(
        world
            .studio
            .open(browser(&adm, "GET", "/api/v1/audit-events/export"))
            .await,
    );
    assert!(!export.next().await.unwrap().is_empty());
    world.take(Right::Role, &adm).await;
    assert!(export.next().await.is_err());
}
