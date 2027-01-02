//! `/open` over the real sign-in, store and proxy.

use super::{Got, ORIGIN, World};
use crate::web::open;
use axum::body::Body;
use openseat_studio_auth::NewUser;
use openseat_studio_proxy::framing::FramingWatch;
use openseat_studio_proxy::{Answer, Peer};
use openseat_studio_store::model::{NewSession, SessionChange, SessionObject, Step};
use openseat_studio_types::Handle;
use openseat_studio_types::api::SessionView;
use openseat_studio_types::audit::{Actor, Outcome};
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::id::{InstanceId, RequestId, SessionEventId, SessionId, UserId};
use openseat_studio_types::identity::IdentitySource;
use openseat_studio_types::launcher::HomeSpec;
use openseat_studio_types::session::{
    Environment, EventActor, Intent, LifecycleActor, ObjectRowStatus, Reason, Session,
    SessionEvent, SessionSpec, SessionState, StateReason, Transition,
};
use openseat_studio_types::time::Clock;
use std::time::Duration;

/// How a new session gets to a state.
fn way(state: SessionState) -> &'static [(Transition, Reason)] {
    use Reason as R;
    use Transition as T;
    const START: (Transition, Reason) = (T::T2, R::CreatingSession);
    const READY: (Transition, Reason) = (T::T4, R::Ready);
    const STOP: (Transition, Reason) = (T::T6, R::StopRequestedByUser);
    const FAIL: (Transition, Reason) = (T::T5, R::ProductExited);
    match state {
        SessionState::Pending => &[],
        SessionState::Starting => &[START],
        SessionState::Running => &[START, READY],
        SessionState::Stopping => &[START, READY, STOP],
        SessionState::Stopped => &[START, READY, STOP, (T::T8, R::Stopped)],
        SessionState::Failed => &[START, FAIL],
        SessionState::Lost => &[START, READY, (T::T13, R::ObjectMissing)],
        SessionState::Deleting => &[START, FAIL, (T::T16, R::DeleteRequested)],
        SessionState::Deleted => &[
            START,
            FAIL,
            (T::T16, R::DeleteRequested),
            (T::T17, R::Deleted),
        ],
    }
}

impl World {
    async fn go(&self, id: SessionId, t: Transition, reason: Reason) -> Session {
        let store = &self.app.store;
        let session = store.session(id).await.unwrap().unwrap();
        let actor = EventActor {
            kind: t.rule().actors[0],
            id: None,
        };
        let change = SessionChange {
            id,
            row_version: session.row_version,
            step: Step::Transition(
                t,
                StateReason {
                    code: reason,
                    detail: String::new(),
                },
            ),
            actor,
            event_id: SessionEventId::new(),
            intent: None,
            object: None,
            end_content_access: None,
            revoke_agent: false,
            by: None,
        };
        let now = self.clock.now();
        let session = store.change_session(change, Vec::new(), now).await;
        let session = session.unwrap().unwrap();
        self.shown(&session);
        session
    }

    /// The API answers as the row stands.
    fn shown(&self, session: &Session) {
        let view = serde_json::to_value(SessionView::from(session)).unwrap();
        self.add(&view);
    }

    async fn session(&self, owner: UserId, state: SessionState) -> Session {
        let now = self.clock.now();
        let lease = Duration::from_secs(3600);
        // The writes of a session need the lease. It is taken once.
        let _ = self
            .app
            .store
            .take_lease(InstanceId::new(), lease, now)
            .await;
        let (id, handle) = (SessionId::new(), Handle::random().unwrap());
        let actor = EventActor {
            kind: LifecycleActor::User,
            id: Some(owner),
        };
        let session = Session {
            id,
            handle: handle.clone(),
            spec: SessionSpec {
                owner,
                session_type: "terminal".into(),
                environment: Environment::Preset {
                    name: "python".into(),
                },
                resource_profile: "small".into(),
                backend: "host".into(),
                identity_source: IdentitySource::Host,
                home: HomeSpec::User,
            },
            state: SessionState::Pending,
            reason: StateReason {
                code: Reason::Queued,
                detail: String::new(),
            },
            generation: 1,
            intent: Intent::Start,
            intent_at: Some(now),
            intent_actor: Some(actor),
            intent_attempts: 0,
            intent_last_error: None,
            created_at: now,
            state_changed_at: now,
            row_version: 1,
        };
        let new = NewSession {
            object: SessionObject {
                session_id: id,
                generation: 1,
                backend: "host".into(),
                object_name: handle.object_name(1),
                nonce: None,
                start_mark: None,
                needs: Vec::new(),
                status: ObjectRowStatus::Present,
                identity: None,
                created_at: now,
                removed_at: None,
                extension: Default::default(),
            },
            event: SessionEvent {
                id: SessionEventId::new(),
                session_id: id,
                at: now,
                from_state: None,
                to_state: SessionState::Pending,
                reason: Reason::Queued,
                actor,
                generation: 1,
            },
            session: session.clone(),
            cap: None,
            alone: false,
            kept: None,
            by: None,
        };
        let made = self.app.store.create_session(new, Vec::new(), now).await;
        made.unwrap();
        let mut last = session;
        self.shown(&last);
        for (t, reason) in way(state) {
            last = self.go(id, *t, *reason).await;
        }
        assert_eq!(last.state, state);
        last
    }

    async fn state(&self, session: &Session) -> SessionState {
        let now = self.app.store.session(session.id).await;
        now.unwrap().unwrap().state
    }

    /// Opens a path of a session as a program does.
    async fn program_opens(&self, session: &Session) -> Got {
        let address = open::address_of(&session.handle, "/");
        let mut request = self.request("GET", &address);
        let headers = request.headers_mut().unwrap();
        headers.insert("accept", "*/*".parse().unwrap());
        self.send(request, Body::empty()).await
    }
}

impl World {
    /// Goes to an address of a session host as a browser does. It gives the
    /// next address and what is in the cookies that were set.
    async fn on_session_host(&self, address: &str, cookies: &str) -> (String, String) {
        let (host, path) = address
            .strip_prefix("https://")
            .and_then(|rest| rest.split_once('/'))
            .unwrap();
        let peer = Peer {
            address: "192.0.2.7:40000".parse().unwrap(),
            request_id: RequestId::new(),
            server_name: None,
            framing: FramingWatch::default(),
        };
        let request = http::Request::get(format!("/{path}"))
            .header("host", host)
            .header("accept", "text/html")
            .header("cookie", cookies)
            .body(Default::default())
            .unwrap();
        let answer = self.app.proxy.handle(peer, request).await.unwrap();
        let Answer::Response(answer) = answer else {
            panic!("{answer:?}")
        };
        let headers = answer.headers();
        assert!(answer.status().is_redirection(), "{answer:?}");
        let set = headers.get_all("set-cookie").iter();
        let set: Vec<&str> = set
            .map(|v| v.to_str().unwrap().split(';').next().unwrap())
            .collect();
        let to = headers["location"].to_str().unwrap().to_owned();
        (to, set.join("; "))
    }

    /// Opens an address all the way: the challenge, the ticket and the
    /// exchange. It gives where the browser ends.
    async fn opens(&self, address: &str) -> String {
        let begin = self.page(address).await.location().to_owned();
        let (back, bound) = self.on_session_host(&begin, "").await;
        let back = back.strip_prefix(ORIGIN).unwrap();
        let ticket = self.page(back).await;
        let (target, content) = self.on_session_host(ticket.location(), &bound).await;
        assert!(!content.is_empty());
        target
    }
}

fn host_of(session: &Session) -> String {
    format!(
        "https://{}.sessions.example.net:8490",
        session.handle.as_str()
    )
}

/// AT-SESS-04-1, the part of the open page: the owner alone is led to the
/// session host, by way of a challenge and with a value that works once.
#[tokio::test]
async fn at_sess_04_1_a_running_session_is_opened() {
    let ana = World::new().await.person(NewUser::local("ana")).await;
    let session = ana.session(ana.ana, SessionState::Running).await;
    ana.app.agents.pretend_connected(session.id, 1);
    let address = open::address_of(&session.handle, "/lab?a=b&c=/d");
    let begin = ana.page(&address).await;
    let to = begin.location().to_owned();
    assert!(to.starts_with(&host_of(&session)), "{to}");
    assert!(to.contains("%2Flab%3Fa%3Db%26c%3D%2Fd"), "{to}");
    // Nothing was opened yet: that is said when the ticket is used.
    assert!(ana.events("session.opened").await.is_empty());
    let target = ana.opens(&address).await;
    let there = target.strip_prefix(&host_of(&session)).unwrap_or(&target);
    assert_eq!(there, "/lab?a=b&c=/d");
    assert_eq!(ana.events("session.opened").await.len(), 1);
}

/// AT-SESS-04-2: the page of a start names state and reason, asks again by
/// itself with and without a script, and leads on when the session runs.
#[tokio::test]
async fn at_sess_04_2_a_starting_session_shows_progress() {
    let ana = World::new().await.person(NewUser::local("ana")).await;
    let session = ana.session(ana.ana, SessionState::Starting).await;
    let address = open::address_of(&session.handle, "/lab");
    let page = ana.page(&address).await;
    assert_eq!(page.status, 200);
    page.has(&[
        "Terminal is starting",
        r#"data-state="starting""#,
        "creating_session",
        Reason::CreatingSession.sentence(),
        "/lab",
        r#"data-live="2""#,
        r#"<noscript><meta http-equiv="refresh" content="3"></noscript>"#,
    ]);
    page.lacks(&["/resume"]);
    // Ready, but its agent is not here yet: a page, and no redirect.
    let session = ana.go(session.id, Transition::T4, Reason::Ready).await;
    let page = ana.page(&address).await;
    assert_eq!(page.status, 503);
    page.has(&["Try again", "agent.not_connected"]);
    ana.app.agents.pretend_connected(session.id, 1);
    let to = ana.page(&address).await;
    assert!(to.location().contains("path=%2Flab"));
    // Whoever comes back too often gets a page and not another redirect.
    let begin = to.location().to_owned();
    let (back, bound) = ana.on_session_host(&begin, "").await;
    let back = back.strip_prefix(ORIGIN).unwrap();
    let mut looped = false;
    for _ in 0..10 {
        let got = ana.page(back).await;
        if got.status == 200 {
            got.has(&["Opening does not complete", "retry=1"]);
            looped = true;
            break;
        }
        ana.on_session_host(got.location(), &bound).await;
    }
    assert!(looped, "the redirects have no end");
    // A start that takes longer than it may is not asked for for ever.
    let slow = ana.session(ana.ana, SessionState::Starting).await;
    ana.clock.advance(Duration::from_secs(3600));
    let page = ana.page(&open::address_of(&slow.handle, "/")).await;
    page.has(&["takes longer than it should", "Load again"]);
    page.lacks(&["data-live", "http-equiv"]);
}

/// AT-SESS-04-3 and -4: to open starts nothing; only the button does.
#[tokio::test]
async fn at_sess_04_3_and_4_a_resume_needs_the_button() {
    for (state, reason) in [
        (SessionState::Stopped, Reason::Stopped),
        (SessionState::Failed, Reason::ProductExited),
        (SessionState::Lost, Reason::ObjectMissing),
    ] {
        // Each on a Studio of its own, so that the events count from none.
        let ana = World::new().await.person(NewUser::local("ana")).await;
        let session = ana.session(ana.ana, state).await;
        let address = open::address_of(&session.handle, "/lab");
        let resume = format!("/api/v1/sessions/{}/resume", session.id);
        let page = ana.page(&address).await;
        assert_eq!(page.status, 200);
        page.has(&[
            &format!(r#"data-state="{}""#, state.as_str()),
            reason.as_str(),
            &reason.sentence().replace('\'', "&#39;"),
            &format!(r#"<form method="post" action="{resume}""#),
        ]);
        page.lacks(&["data-live", "http-equiv"]);
        assert_eq!(ana.state(&session).await, state);
        assert!(ana.api.changes().is_empty());

        // A refused resume stays on the page.
        let error = openseat_studio_types::error::Error::of(ErrorCode::SessionLimitReached);
        ana.api.refuse(&format!("POST {resume}"), &error);
        let got = ana.form(&address, &resume, &[]).await;
        assert_eq!(got.status, error.http_status());
        got.has(&["/errors/session.limit_reached", &resume]);
        assert!(ana.events("session.opened").await.is_empty());

        let started = ana
            .go(session.id, Transition::T15, Reason::CreatingSession)
            .await;
        let view = serde_json::to_value(SessionView::from(&started)).unwrap();
        ana.api.put(&format!("POST {resume}"), 202, view);
        let got = ana.form(&address, &resume, &[]).await;
        assert_eq!(got.location(), address);
        let opened = ana.events("session.opened").await;
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].reason.as_deref(), Some("resume"));
        // The same button on the page of the session is no opening.
        ana.form("/", &resume, &[]).await.location();
        assert_eq!(ana.events("session.opened").await.len(), 1);
    }
}

/// AT-SESS-04-5: what is on its way out offers no resume, and what is gone
/// looks like what belongs to somebody else.
#[tokio::test]
async fn at_sess_04_5_stopping_deleting_deleted_and_foreign() {
    let world = World::new().await;
    let bob = world.person(NewUser::local("bob")).await;
    let ana = world.person(NewUser::local("ana")).await;
    for state in [SessionState::Stopping, SessionState::Deleting] {
        let session = ana.session(ana.ana, state).await;
        let page = ana.page(&open::address_of(&session.handle, "/")).await;
        assert_eq!(page.status, 200);
        page.has(&[&format!(r#"data-state="{}""#, state.as_str())]);
        page.lacks(&["/resume"]);
    }
    let deleted = ana.session(ana.ana, SessionState::Deleted).await.handle;
    let foreign = ana.session(bob.ana, SessionState::Running).await.handle;
    let unknown = Handle::random().unwrap();
    let mut pages = Vec::new();
    for handle in [&deleted, &foreign, &unknown] {
        let page = ana.page(&open::address_of(handle, "/")).await;
        assert_eq!(page.status, 403);
        page.has(&["/errors/access.denied"]);
        page.lacks(&[handle.as_str(), "bob"]);
        // The id of the request is all that differs.
        let words = page.text.split(['<', '>']);
        let words: Vec<String> = words
            .filter(|w| RequestId::parse(w).is_err())
            .map(str::to_owned)
            .collect();
        pages.push(words);
    }
    assert!(pages[0] == pages[1] && pages[1] == pages[2]);
}

/// AT-SESS-04-7: only the owner opens, and a stranger signs in first and
/// comes back.
#[tokio::test]
async fn at_sess_04_7_only_the_owner_opens() {
    let world = World::new().await;
    let adm = world.person(NewUser::local_administrator("adm")).await;
    let bob = world.person(NewUser::local("bob")).await;
    let ana = world.person(NewUser::local("ana")).await;
    let session = ana.session(ana.ana, SessionState::Running).await;
    ana.app.agents.pretend_connected(session.id, 1);
    let address = open::address_of(&session.handle, "/lab");

    assert_eq!(bob.page(&address).await.status, 403);
    assert!(ana.events("session.viewed").await.is_empty());
    let got = adm.page(&address).await;
    assert_eq!(got.status, 403);
    got.has(&["/errors/access.denied"]);
    let viewed = ana.events("session.viewed").await;
    assert_eq!(viewed.len(), 1);
    assert_eq!(viewed[0].outcome, Outcome::Denied);
    assert_eq!(viewed[0].actor, Actor::user(adm.ana));

    let stranger = world.stranger();
    let got = stranger.page(&address).await;
    let sign_in = got.location().to_owned();
    assert!(sign_in.starts_with("/auth/sign-in?next=%2Fopen"));
    // An unknown handle has the same way.
    let unknown = open::address_of(&Handle::random().unwrap(), "/lab");
    let other = stranger.page(&unknown).await;
    assert_eq!(other.location().len(), sign_in.len());
    stranger.page(&sign_in).await.has(&[r#"name="next""#]);
    let password = super::sign_in::PASSWORD;
    let got = stranger
        .sign_in("ana", password, &[("next", &address)])
        .await;
    assert_eq!(got.location(), address);
}

/// AT-SESS-04-8: a program gets a problem document and never a page.
#[tokio::test]
async fn at_sess_04_8_a_program_gets_no_page() {
    let ana = World::new().await.person(NewUser::local("ana")).await;
    let problem = |got: &Got, status: u16, code: &str| {
        assert_eq!(got.status, status, "{}", got.text);
        assert_eq!(got.headers["content-type"], "application/problem+json");
        got.has(&[&format!(r#""code":"{code}""#)]);
    };
    for state in [
        SessionState::Starting,
        SessionState::Stopped,
        SessionState::Failed,
    ] {
        let session = ana.session(ana.ana, state).await;
        let got = ana.program_opens(&session).await;
        problem(&got, 409, "proxy.session_not_running");
    }
    let session = ana.session(ana.ana, SessionState::Running).await;
    let got = ana.program_opens(&session).await;
    problem(&got, 503, "agent.not_connected");
    let page = ana.page(&open::address_of(&session.handle, "/")).await;
    assert_eq!(page.status, 503);
    page.has(&["/errors/agent.not_connected", "Try again"]);
    assert_eq!(ana.state(&session).await, SessionState::Running);
    ana.app.agents.pretend_connected(session.id, 1);
    let page = ana.page(&open::address_of(&session.handle, "/")).await;
    assert!(page.location().starts_with("https://"));
    assert!(!page.location().starts_with(ORIGIN));
}
