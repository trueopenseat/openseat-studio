//! The acceptance cases of the session API, the audit log and the rules of
//! the API that need no running session. The worker of the sessions does not
//! run here; what needs it is in `whole.rs`.

mod common;

use common::{Person, Reply, Studio, browser, program};
use openseat_studio_auth::{Browser, SignIn};
use openseat_studio_types::audit::{AuditEvent, Outcome};
use openseat_studio_types::authz::Scope;
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::id::{AuditEventId, SessionId};
use openseat_studio_types::secret::Secret;
use serde_json::json;
use std::time::Duration;

const SESSIONS: &str = "/api/v1/sessions";

fn at(id: SessionId) -> String {
    format!("{SESSIONS}/{id}")
}

fn stop(id: SessionId) -> String {
    format!("{SESSIONS}/{id}/stop")
}

fn ids(reply: &Reply) -> Vec<String> {
    let mut ids: Vec<_> = reply
        .items()
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

fn is_by(event: &AuditEvent, who: &Person, outcome: Outcome, reason: Option<&str>) {
    assert_eq!(event.actor.id, Some(who.id));
    assert_eq!(event.outcome, outcome);
    assert_eq!(event.reason.as_deref(), reason);
}

#[tokio::test]
async fn at_accs_02_1_a_list_holds_the_own_sessions() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, dora) = (
        studio.person("ana", false).await,
        studio.person("dora", false).await,
    );
    let mine = studio.running(&ana).await;
    studio.running(&dora).await;
    for path in [format!("{SESSIONS}?owner={}", ana.id), SESSIONS.to_owned()] {
        let reply = studio.ask(browser(&ana, "GET", &path)).await;
        assert_eq!(ids(&reply), [mine.to_string()]);
    }
    // Another owner is no refusal and shows nothing.
    let path = format!("{SESSIONS}?owner={}", dora.id);
    assert!(ids(&studio.ask(browser(&ana, "GET", &path)).await).is_empty());
    assert!(studio.events(&["session.listed"]).await.is_empty());
}

#[tokio::test]
async fn at_accs_02_2_a_refusal_in_a_browser_reveals_nothing() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, dora) = (
        studio.person("ana", false).await,
        studio.person("dora", false).await,
    );
    let (theirs, unknown) = (studio.running(&ana).await, SessionId::new());
    let known = studio.ask(browser(&dora, "GET", &at(theirs))).await;
    let nothing = studio.ask(browser(&dora, "GET", &at(unknown))).await;
    assert_eq!(
        (known.status, known.code().as_str()),
        (403, "access.denied")
    );
    assert_eq!(known.without_id(), nothing.without_id());
    assert!(known.json().get("details").is_none());
    assert!(studio.events(&["session.viewed"]).await.is_empty());

    let known = studio.ask(browser(&dora, "POST", &stop(theirs))).await;
    let nothing = studio.ask(browser(&dora, "POST", &stop(unknown))).await;
    assert_eq!(
        (known.status, known.code().as_str()),
        (403, "access.denied")
    );
    assert_eq!(known.without_id(), nothing.without_id());
    let events = studio.events(&["session.stopped"]).await;
    assert_eq!(events.len(), 2);
    for (event, id) in events.iter().zip([theirs, unknown]) {
        is_by(event, &dora, Outcome::Denied, Some("access.denied"));
        assert_eq!(event.subject.id, Some(id.to_string()));
        assert!(!event.detail.contains_key("owner"));
    }
    let still = studio.ask(browser(&ana, "GET", &at(theirs))).await;
    assert_eq!(still.json()["state"], "running");
}

#[tokio::test]
async fn at_accs_02_4_a_read_token_stops_nothing() {
    let studio = Studio::prepare(|_| {}).await;
    let ana = studio.person("ana", false).await;
    let session = studio.running(&ana).await;
    let token = studio.token(&ana, &[Scope::Read]).await;
    let reply = studio.ask(program(&token, "POST", &stop(session))).await;
    assert_eq!(
        (reply.status, reply.code().as_str()),
        (403, "auth.insufficient_scope")
    );
    let events = studio.events(&["session.stopped"]).await;
    assert_eq!(events.len(), 1);
    is_by(
        &events[0],
        &ana,
        Outcome::Denied,
        Some("auth.insufficient_scope"),
    );
    let still = studio.ask(program(&token, "GET", &at(session))).await;
    assert_eq!(still.json()["state"], "running");
}

/// AT-ACCS-02-5 and AT-ACCS-02-6: a narrow token learns nothing about a
/// session of somebody else, also that of an administrator.
#[tokio::test]
async fn at_accs_02_5_and_6_a_narrow_token_reveals_nothing() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, bea, dora) = (
        studio.person("ana", false).await,
        studio.person("bea", true).await,
        studio.person("dora", false).await,
    );
    let (theirs, unknown) = (studio.running(&ana).await, SessionId::new());
    for who in [&bea, &dora] {
        let before = studio.events(&["session.stopped"]).await.len();
        let token = studio.token(who, &[Scope::Session]).await;
        let known = studio.ask(program(&token, "POST", &stop(theirs))).await;
        let nothing = studio.ask(program(&token, "POST", &stop(unknown))).await;
        assert_eq!(known.code(), "auth.insufficient_scope");
        assert_eq!(known.without_id(), nothing.without_id());
        let events = studio.events(&["session.stopped"]).await;
        assert_eq!(events.len(), before + 2);
        for (event, id) in events[before..].iter().zip([theirs, unknown]) {
            is_by(event, who, Outcome::Denied, Some("auth.insufficient_scope"));
            assert_eq!(event.subject.id, Some(id.to_string()));
        }
    }
    let token = studio.token(&dora, &[Scope::Read]).await;
    let known = studio.ask(program(&token, "GET", &at(theirs))).await;
    let nothing = studio.ask(program(&token, "GET", &at(unknown))).await;
    assert_eq!(known.code(), "auth.insufficient_scope");
    assert_eq!(known.without_id(), nothing.without_id());
    assert!(studio.events(&["session.viewed"]).await.is_empty());
}

#[tokio::test]
async fn at_accs_03_1_an_administrator_lists_all_sessions() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, bea, cleo) = (
        studio.person("ana", false).await,
        studio.person("bea", true).await,
        studio.person("cleo", false).await,
    );
    let mut all = Vec::new();
    for owner in [&ana, &bea, &cleo] {
        all.push(studio.running(owner).await.to_string());
    }
    all.sort();
    let reply = studio.ask(browser(&bea, "GET", SESSIONS)).await;
    assert_eq!(ids(&reply), all);
    let events = studio.events(&["session.listed"]).await;
    assert_eq!(events.len(), 1);
    is_by(&events[0], &bea, Outcome::Success, None);
    assert_eq!(events[0].subject.id, None);
}

#[tokio::test]
async fn at_accs_03_8_nobody_starts_a_session_for_another() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, bea) = (
        studio.person("ana", false).await,
        studio.person("bea", true).await,
    );
    let body = json!({ "session_type": "terminal", "owner": ana.id });
    let reply = studio.ask(browser(&bea, "POST", SESSIONS).with(body)).await;
    assert_eq!(
        (reply.status, reply.code().as_str()),
        (403, "access.denied")
    );
    assert!(ids(&studio.ask(browser(&ana, "GET", SESSIONS)).await).is_empty());
    let events = studio.events(&["session.launched"]).await;
    assert_eq!(events.len(), 1);
    is_by(&events[0], &bea, Outcome::Denied, Some("access.denied"));
    assert_eq!(events[0].subject.id, None);
}

#[tokio::test]
async fn at_accs_03_9_reads_of_an_administrator_are_audited() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, bea, cleo) = (
        studio.person("ana", false).await,
        studio.person("bea", true).await,
        studio.person("cleo", false).await,
    );
    let (of_ana, of_bea, of_cleo) = (
        studio.running(&ana).await,
        studio.running(&bea).await,
        studio.running(&cleo).await,
    );
    let own = format!("{SESSIONS}?owner={}", bea.id);
    studio.ask(browser(&bea, "GET", SESSIONS)).await.items();
    studio.ask(browser(&bea, "GET", &at(of_ana))).await;
    let reply = studio.ask(browser(&bea, "GET", &own)).await;
    assert_eq!(ids(&reply), [of_bea.to_string()]);
    studio.ask(browser(&ana, "GET", SESSIONS)).await.items();
    studio.ask(browser(&ana, "GET", &at(of_ana))).await;

    let token = studio.token(&bea, &[Scope::Read]).await;
    let unknown = SessionId::new();
    let known = studio.ask(program(&token, "GET", &at(of_cleo))).await;
    let nothing = studio.ask(program(&token, "GET", &at(unknown))).await;
    assert_eq!(known.code(), "auth.insufficient_scope");
    assert_eq!(known.without_id(), nothing.without_id());
    let reply = studio.ask(program(&token, "GET", SESSIONS)).await;
    assert_eq!(ids(&reply), [of_bea.to_string()]);

    let listed = studio.events(&["session.listed"]).await;
    assert_eq!(listed.len(), 1);
    is_by(&listed[0], &bea, Outcome::Success, None);
    let mut named: Vec<_> = listed[0].detail["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap().to_owned())
        .collect();
    named.sort();
    let mut others = [of_ana.to_string(), of_cleo.to_string()];
    others.sort();
    assert_eq!(named, others);

    let viewed = studio.events(&["session.viewed"]).await;
    assert_eq!(viewed.len(), 3);
    is_by(&viewed[0], &bea, Outcome::Success, Some("metadata"));
    assert_eq!(viewed[0].detail["owner"], json!(ana.id));
    for (event, id) in viewed[1..].iter().zip([of_cleo, unknown]) {
        is_by(
            event,
            &bea,
            Outcome::Denied,
            Some("auth.insufficient_scope"),
        );
        assert_eq!(event.subject.id, Some(id.to_string()));
        assert!(!event.detail.contains_key("owner"));
    }
}

/// The output of the product is the owner's alone; what the start of the
/// session said is for an administrator too, and the read is audited.
#[tokio::test]
async fn at_sess_06_2_and_3_an_administrator_reads_start_up_logs_only() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, adm) = (
        studio.person("ana", false).await,
        studio.person("adm", true).await,
    );
    let id = studio.running(&ana).await;
    let now = studio.app.clock.now();
    let line = json!([{"at": now, "stream": "stderr", "text": "unit started"}]);
    // A test program is short, so its few statements may stay.
    let sql = Box::leak(
        format!(
            "INSERT INTO session_startup_log (session_id, generation, tail, truncated, updated_at)
             VALUES ('{id}', 1, '{line}', 0, {})",
            now.millis()
        )
        .into_boxed_str(),
    );
    studio.store.seed(sql).await.unwrap();

    // Without a source it is the one of a running session, `runtime`.
    for query in ["?source=runtime", ""] {
        let path = format!("{}/logs{query}", at(id));
        let reply = studio.ask(browser(&adm, "GET", &path)).await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (403, "access.denied")
        );
    }
    let path = format!("{}/logs?source=startup", at(id));
    let reply = studio.ask(browser(&adm, "GET", &path)).await;
    assert_eq!(reply.status, 200, "{}", reply.text);
    assert_eq!(reply.json()["lines"][0]["text"], "unit started");
    // The read of the owner is no event.
    let own = studio.ask(browser(&ana, "GET", &path)).await;
    assert_eq!(own.json()["lines"], reply.json()["lines"]);

    let viewed = studio.events(&["session.viewed"]).await;
    assert_eq!(viewed.len(), 3);
    for event in &viewed[..2] {
        is_by(event, &adm, Outcome::Denied, Some("access.denied"));
        assert_eq!(event.detail["requested"], "product_output");
    }
    is_by(&viewed[2], &adm, Outcome::Success, Some("launch_log"));
    assert_eq!(viewed[2].detail["log_source"], "startup");
    assert_eq!(viewed[2].detail["owner"], json!(ana.id));
}

#[tokio::test]
async fn at_accs_03_10_an_unknown_id_is_refused_and_audited() {
    let studio = Studio::prepare(|_| {}).await;
    let bea = studio.person("bea", true).await;
    let unknown = SessionId::new();
    let read = studio.ask(browser(&bea, "GET", &at(unknown))).await;
    let stopped = studio.ask(browser(&bea, "POST", &stop(unknown))).await;
    for reply in [read, stopped] {
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (403, "access.denied")
        );
    }
    let events = studio.events(&["session.viewed", "session.stopped"]).await;
    assert_eq!(events.len(), 2);
    for event in &events {
        is_by(event, &bea, Outcome::Denied, Some("access.denied"));
        assert_eq!(event.subject.id, Some(unknown.to_string()));
        assert!(!event.detail.contains_key("owner"));
    }
}

#[tokio::test]
async fn at_accs_03_11_a_refused_list_of_an_administrator_is_audited() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, bea, dora) = (
        studio.person("ana", false).await,
        studio.person("bea", true).await,
        studio.person("dora", false).await,
    );
    studio.running(&ana).await;
    studio.running(&bea).await;
    let token = studio.token(&bea, &[Scope::Session]).await;
    let other = studio.token(&dora, &[Scope::Session]).await;
    let all = format!("{SESSIONS}?state=running");
    let own = format!("{SESSIONS}?owner={}", bea.id);
    for (token, path) in [(&token, all.as_str()), (&token, &own), (&other, SESSIONS)] {
        let reply = studio.ask(program(token, "GET", path)).await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (403, "auth.insufficient_scope")
        );
    }
    let events = studio.events(&["session.listed"]).await;
    assert_eq!(events.len(), 1);
    is_by(
        &events[0],
        &bea,
        Outcome::Denied,
        Some("auth.insufficient_scope"),
    );
    assert_eq!(events[0].subject.id, None);
    assert!(events[0].detail["filter"].to_string().contains("running"));
}

/// AT-ADMN-02-2: an answer that must be recorded is not given without its
/// event.
#[tokio::test]
async fn at_admn_02_2_a_read_without_its_event_is_not_answered() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, bea) = (
        studio.person("ana", false).await,
        studio.person("bea", true).await,
    );
    let session = studio.running(&ana).await;
    studio
        .store
        .seed(
            "CREATE TRIGGER full BEFORE INSERT ON audit_events
             BEGIN SELECT RAISE(ABORT, 'no room'); END;",
        )
        .await
        .unwrap();
    for path in [
        SESSIONS.to_owned(),
        at(session),
        at(SessionId::new()),
        "/api/v1/audit-events".to_owned(),
        "/api/v1/audit-events/export".to_owned(),
    ] {
        let reply = studio.ask(browser(&bea, "GET", &path)).await;
        assert!(reply.status >= 500, "{path}: {}", reply.text);
        assert!(!reply.text.contains(&session.to_string()));
        assert!(!reply.text.contains("no room"));
    }
    // What needs no event is still answered.
    let reply = studio.ask(browser(&ana, "GET", &at(session))).await;
    assert_eq!(reply.status, 200);
}

/// AT-ADMN-02-3, the part of a person who is known: each of their refusals
/// has its event.
#[tokio::test]
async fn at_admn_02_3_refusals_of_a_known_person_are_never_summed_up() {
    let studio = Studio::prepare(|_| {}).await;
    let dora = studio.person("dora", false).await;
    let path = stop(SessionId::new());
    for _ in 0..150 {
        studio.ask(browser(&dora, "POST", &path)).await;
    }
    assert_eq!(studio.events(&["session.stopped"]).await.len(), 150);
}

#[tokio::test]
async fn at_admn_02_4_the_log_is_read_filtered_and_exported() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, bea) = (
        studio.person("ana", false).await,
        studio.person("bea", true).await,
    );
    let session = SessionId::new();
    studio.ask(browser(&ana, "POST", &stop(session))).await;
    let stopped = &studio.events(&["session.stopped"]).await[0];

    for filter in [
        "kind=session.stopped".to_owned(),
        "kind=session.stopped&kind=session.deleted".to_owned(),
        format!("actor={}&outcome=denied", ana.id),
        format!("subject_kind=session&subject={session}"),
        "reason=access.denied&kind=session.stopped".to_owned(),
        format!("seq_from={0}&seq_to={0}", stopped.seq),
    ] {
        let path = format!("/api/v1/audit-events?{filter}");
        let items = studio.ask(browser(&bea, "GET", &path)).await.items();
        assert_eq!(items.len(), 1, "{filter}");
        assert_eq!(items[0]["id"], json!(stopped.id));
        let mut members: Vec<_> = items[0].as_object().unwrap().keys().collect();
        members.sort();
        assert_eq!(
            members,
            [
                "actor",
                "created_at",
                "detail",
                "id",
                "kind",
                "outcome",
                "reason",
                "request_id",
                "seq",
                "source_addr",
                "subject"
            ]
        );
    }
    assert_eq!(studio.events(&["audit.viewed"]).await.len(), 6);

    // One event, and one that does not exist.
    let path = format!("/api/v1/audit-events/{}", stopped.id);
    let reply = studio.ask(browser(&bea, "GET", &path)).await;
    assert_eq!(reply.json()["seq"], stopped.seq);
    let path = format!("/api/v1/audit-events/{}", AuditEventId::new());
    let reply = studio.ask(browser(&bea, "GET", &path)).await;
    assert_eq!(reply.code(), "access.denied");

    // Who is no administrator reads nothing, and that is in the log.
    for (path, kind) in [
        ("/api/v1/audit-events", "audit.viewed"),
        ("/api/v1/audit-events/export", "audit.exported"),
    ] {
        let reply = studio.ask(browser(&ana, "GET", path)).await;
        assert_eq!(reply.code(), "access.denied");
        let last = studio.events(&[kind]).await.pop().unwrap();
        is_by(&last, &ana, Outcome::Denied, Some("access.denied"));
    }
    let token = studio.token(&bea, &[Scope::Read]).await;
    let reply = studio
        .ask(program(&token, "GET", "/api/v1/audit-events"))
        .await;
    assert_eq!(reply.code(), "auth.insufficient_scope");

    // The export is the log up to the moment of the request, in its order.
    let reply = studio
        .ask(browser(&bea, "GET", "/api/v1/audit-events/export"))
        .await;
    let lines: Vec<AuditEvent> = reply
        .text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let exported = studio.events(&["audit.exported"]).await.pop().unwrap();
    is_by(&exported, &bea, Outcome::Success, None);
    assert_eq!(exported.detail["event_count"], lines.len());
    assert!(lines.is_sorted_by_key(|e| e.seq));
    assert_eq!(lines.last().unwrap().seq, exported.seq - 1);

    // An empty range is an empty file with its event.
    let path = "/api/v1/audit-events/export?seq_from=9000000";
    let reply = studio.ask(browser(&bea, "GET", path)).await;
    assert_eq!((reply.status, reply.text.as_str()), (200, ""));
    let exported = studio.events(&["audit.exported"]).await.pop().unwrap();
    assert_eq!(exported.detail["event_count"], 0);

    // No secret of anybody is in the log.
    let everything = studio
        .ask(browser(&bea, "GET", "/api/v1/audit-events/export"))
        .await
        .text;
    for secret in [
        token.as_str(),
        "a good password",
        ana.cookie.split_once('=').unwrap().1,
        bea.cookie.split_once('=').unwrap().1,
    ] {
        assert!(!everything.contains(secret));
    }
}

/// An export longer than what is read at once is whole.
#[tokio::test]
async fn a_long_export_is_whole() {
    let studio = Studio::prepare(|_| {}).await;
    let bea = studio.person("bea", true).await;
    studio
        .store
        .seed(
            "INSERT INTO audit_events (id, seq, created_at, kind, actor_kind, subject_kind, outcome, detail)
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2500)
             SELECT printf('01900000-0000-7000-8000-%012x', i), 1000 + i, i, 'session.stopped', 'system',
                 'session', 'success', '{}' FROM n;
             UPDATE audit_seq SET last_seq = 5000;",
        )
        .await
        .unwrap();
    let path = "/api/v1/audit-events/export?kind=session.stopped";
    let reply = studio.ask(browser(&bea, "GET", path)).await;
    assert_eq!(reply.text.lines().count(), 2500);
}

#[tokio::test]
async fn at_intf_04_2_refusals_by_name() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, bea) = (
        studio.person("ana", false).await,
        studio.person("bea", true).await,
    );
    let read = studio.token(&ana, &[Scope::Read]).await;
    let admin = studio.token(&bea, &[Scope::Admin]).await;

    // The token alone counts where both are sent.
    let both = program("wrong", "GET", SESSIONS).header("cookie", &ana.cookie);
    assert_eq!(studio.ask(both).await.code(), "auth.invalid_token");
    let two = browser(&ana, "GET", SESSIONS).header("cookie", &ana.cookie);
    assert_eq!(studio.ask(two).await.code(), "request.invalid");

    let forced = format!("{}/force-delete", at(SessionId::new()));
    for (ask, code) in [
        (program(&read, "POST", SESSIONS), "auth.insufficient_scope"),
        (program(&admin, "POST", &forced), "auth.reauth_required"),
        (
            browser(&ana, "GET", "/api/v1/sessions?token=abc"),
            "request.invalid",
        ),
        (
            browser(&ana, "GET", "/api/v1/sessions?owner=x"),
            "request.invalid",
        ),
        (
            browser(&ana, "POST", SESSIONS).with(json!({ "colour": "red" })),
            "request.invalid",
        ),
    ] {
        let (method, path) = (ask.method.to_owned(), ask.path.to_owned());
        assert_eq!(studio.ask(ask).await.code(), code, "{method} {path}");
    }

    // A change by a cookie comes from a page of the Studio.
    let mine = stop(studio.running(&ana).await);
    for origin in [None, Some("https://evil.example"), Some("null")] {
        let mut ask = browser(&ana, "POST", &mine);
        ask.headers.truncate(1);
        if let Some(origin) = origin {
            ask = ask.header("origin", origin);
        }
        assert_eq!(studio.ask(ask).await.code(), "auth.origin_refused");
    }

    // A cookie that is worth nothing is taken back.
    let gone = Person {
        cookie: ana.cookie.replace('=', "=A"),
        ..ana.clone()
    };
    let reply = studio.ask(browser(&gone, "GET", SESSIONS)).await;
    assert_eq!(reply.code(), "auth.session_expired");
    let cleared = reply.headers["set-cookie"].to_str().unwrap();
    assert!(cleared.contains("Max-Age=0"), "{cleared}");
}

#[tokio::test]
async fn at_intf_04_3_lists_go_on_where_they_stopped() {
    let studio = Studio::prepare(|_| {}).await;
    let (ana, dora) = (
        studio.person("ana", false).await,
        studio.person("dora", false).await,
    );
    let mut all = Vec::new();
    for _ in 0..53 {
        all.push(studio.running(&ana).await.to_string());
    }
    let first = studio.ask(browser(&ana, "GET", SESSIONS)).await;
    assert_eq!(first.items().len(), 50);
    let cursor = first.json()["next_cursor"].as_str().unwrap().to_owned();
    let rest = format!("{SESSIONS}?cursor={cursor}");
    let second = studio.ask(browser(&ana, "GET", &rest)).await;
    assert!(second.json()["next_cursor"].is_null());
    let mut seen = ids(&first);
    seen.extend(ids(&second));
    seen.sort();
    all.sort();
    assert_eq!(seen, all);
    let path = format!("{SESSIONS}?limit=200");
    let reply = studio.ask(browser(&ana, "GET", &path)).await;
    assert_eq!(reply.items().len(), 53);

    for bad in [
        "limit=0",
        "limit=201",
        "limit=ten",
        "color=red",
        "state=asleep",
        "cursor=abc",
        &format!("cursor={cursor}&state=running"),
        "owner=1&owner=2",
    ] {
        let path = format!("{SESSIONS}?{bad}");
        let reply = studio.ask(browser(&ana, "GET", &path)).await;
        assert_eq!(reply.code(), "request.invalid", "{bad}");
    }
    let reply = studio.ask(browser(&dora, "GET", &rest)).await;
    assert_eq!(reply.code(), "request.invalid");
    // The sign-in outlives the cursor here only because it is used between.
    for _ in 0..5 {
        let now = openseat_studio_types::time::Clock::now(&*studio.time);
        studio.time.set(now.plus(Duration::from_secs(5 * 3600)));
        studio.ask(browser(&ana, "GET", SESSIONS)).await.items();
    }
    let reply = studio.ask(browser(&ana, "GET", &rest)).await;
    assert_eq!(reply.code(), "request.invalid");
}

/// AT-INTF-04-4 and AT-ADMN-05-3: the entries are open to everybody, and an
/// unknown code is no code.
#[tokio::test]
async fn at_intf_04_4_and_admn_05_3_the_entries_are_public() {
    let studio = Studio::prepare(|_| {}).await;
    let ask = |path| common::Ask {
        method: "GET",
        path,
        headers: Vec::new(),
        body: None,
    };
    let reply = studio.ask(ask("/api/v1/errors/access.denied")).await;
    let entry = openseat_studio_types::ErrorCode::AccessDenied.entry();
    assert_eq!(reply.json(), serde_json::to_value(entry).unwrap());
    let reply = studio.ask(ask("/api/v1/errors/access.denies")).await;
    assert_eq!(reply.code(), "request.invalid");
    assert!(!reply.text.contains("denie"));
}

/// AT-INTF-04-4: what is sent as a credential comes back nowhere.
/// AT-DEPL-03-1: a zero character is in no request, whichever the database
/// is. The refusal comes before the store and is that of the request.
#[tokio::test]
async fn at_depl_03_1_a_zero_character_is_refused() {
    let studio = Studio::prepare(|_| {}).await;
    let bea = studio.person("bea", true).await;
    let said = "The request holds a character that cannot be stored.";
    let session = |name: &str| {
        json!({
            "session_type": "terminal", "resource_profile": "small",
            "environment": { "kind": "preset", "name": name },
        })
    };
    for ask in [
        browser(&bea, "GET", "/api/v1/users?name=a%00b"),
        browser(&bea, "GET", "/api/v1/audit-events?reason=a%00b"),
        browser(&bea, "POST", SESSIONS).with(session("a\0b")),
        browser(&bea, "POST", SESSIONS).with(json!({ "a\0b": 1 })),
        browser(&bea, "POST", "/api/v1/tokens")
            .with(json!({ "label": "x", "scopes": ["read", "\0"] })),
    ] {
        let path = ask.path.to_owned();
        let reply = studio.ask(ask).await;
        assert_eq!(reply.code(), "request.invalid", "{path}");
        assert_eq!(reply.json()["detail"], said, "{path}");
    }
    // The six characters of the escape themselves are a text like another.
    let ask = browser(&bea, "POST", "/api/v1/tokens")
        .with(json!({ "label": "a\\u0000b", "scopes": ["read"] }));
    assert_eq!(studio.ask(ask).await.json()["label"], "a\\u0000b");
}

#[tokio::test]
async fn at_intf_04_4_a_refused_secret_is_not_repeated() {
    let studio = Studio::prepare(|_| {}).await;
    let marker = "marker-3f1c9b";
    let reply = studio.ask(program(marker, "GET", SESSIONS)).await;
    assert_eq!(reply.code(), "auth.invalid_token");
    assert!(!reply.text.contains(marker));
    let path = format!("{SESSIONS}?token={marker}");
    let ana = studio.person("ana", false).await;
    let reply = studio.ask(browser(&ana, "GET", &path)).await;
    assert!(!reply.text.contains(marker));
    let ask = browser(&ana, "POST", SESSIONS).with(json!({ "session_type": marker, "x": marker }));
    assert!(!studio.ask(ask).await.text.contains(marker));
    let events = studio.events(&[]).await;
    assert!(events.iter().any(|e| e.kind.as_str() == "session.launched"));
    for event in events {
        assert!(!serde_json::to_string(&event).unwrap().contains(marker));
    }
}

/// What is sent in place of a token is a failure of its address, as a wrong
/// token is, and delays the passwords that come from there.
#[tokio::test]
async fn a_header_that_is_no_token_is_counted() {
    let studio = Studio::prepare(|config| config.auth.throttle_address_failures = 3).await;
    let ana = studio.person("ana", false).await;
    let token = studio.token(&ana, &[Scope::Read]).await;
    let sign_in = || {
        let password = Secret::new("a good password");
        let auth = &studio.app.auth;
        auth.sign_in_local("ana", password, Browser::default(), common::origin())
    };
    assert!(sign_in().await.is_ok());
    let good = format!("Bearer {token}");
    let twice = [good.clone(), good.clone()];
    for sent in [
        &["Basic YTpi".to_owned()][..],
        &["Bearer".to_owned()],
        &["Bearer ".to_owned()],
        &twice,
        std::slice::from_ref(&token),
    ] {
        let mut ask = program(&token, "GET", "/api/v1/me");
        ask.headers = sent.iter().map(|v| ("authorization", v.clone())).collect();
        let reply = studio.ask(ask).await;
        assert_eq!(
            (reply.status, reply.code()),
            (401, "auth.invalid_token".into())
        );
    }
    let refused = sign_in().await.err().unwrap();
    assert_eq!(refused.code, ErrorCode::AuthRateLimited);
    // A right token is never delayed.
    let reply = studio.ask(program(&token, "GET", "/api/v1/me")).await;
    assert_eq!(reply.status, 200);
}

/// AT-INTF-04-3: a refusal is kept like an answer, for 24 hours.
#[tokio::test]
async fn at_intf_04_3_a_refusal_is_replayed_for_a_day() {
    let studio = Studio::prepare(|config| config.auth.max_tokens_per_user = 1).await;
    let mut ana = studio.person("ana", false).await;
    let ask = |who: &Person, key: &str| {
        browser(who, "POST", "/api/v1/tokens")
            .with(json!({ "label": "one more", "scopes": ["read"] }))
            .header("idempotency-key", key)
    };
    let first = studio.ask(ask(&ana, "first")).await;
    assert_eq!(first.status, 201, "{}", first.text);
    let refused = studio.ask(ask(&ana, "second")).await;
    assert_eq!(
        (refused.status, refused.code()),
        (400, "request.invalid".into())
    );
    let id = first.json()["id"].as_str().unwrap().to_owned();
    let path = format!("/api/v1/tokens/{id}");
    let gone = studio.ask(browser(&ana, "DELETE", &path)).await;
    assert!(gone.status < 300, "{}", gone.text);

    // There is room now, and the first answer stands all the same.
    let again = studio.ask(ask(&ana, "second")).await;
    assert_eq!(again.without_id(), refused.without_id());

    studio.time.advance(Duration::from_secs(24 * 3600));
    let password = Secret::new("a good password");
    let auth = &studio.app.auth;
    let signed_in = auth.sign_in_local("ana", password, Browser::default(), common::origin());
    let SignIn::Done(signed_in) = signed_in.await.unwrap() else {
        panic!("no sign-in")
    };
    let (name, _) = ana.cookie.split_once('=').unwrap();
    ana.cookie = format!("{name}={}", signed_in.cookie.expose());
    let later = studio.ask(ask(&ana, "second")).await;
    assert_eq!(later.status, 201, "{}", later.text);
}

/// AT-INTF-04-3: a change that was made for an older state of a user changes
/// nothing.
#[tokio::test]
async fn at_intf_04_3_if_match_means_what_http_says() {
    let studio = Studio::prepare(|_| {}).await;
    let ana = studio.person("ana", false).await;
    let boss = studio.person("boss", true).await;
    let path = format!("/api/v1/users/{}", ana.id);
    let read = async || studio.ask(browser(&boss, "GET", &path)).await;
    let rename = async |name: &str, tags: &[&str]| {
        let body = json!({ "display_name": name });
        let mut ask = browser(&boss, "PATCH", &path).with(body);
        for tag in tags {
            ask = ask.header("if-match", tag);
        }
        studio.ask(ask).await
    };
    let tag = |reply: &Reply| reply.headers["etag"].to_str().unwrap().to_owned();

    let old = tag(&read().await);
    let first = rename("First", &[&old]).await;
    assert_eq!(first.status, 200, "{}", first.text);
    let new = tag(&first);
    assert_ne!(new, old);

    // A weak tag never fits, and neither does what is no list of tags.
    let (weak, bare) = (format!("W/{new}"), new.trim_matches('"'));
    for tags in [
        &[old.as_str()][..],
        &["\"another\""],
        &[weak.as_str()],
        &["*", new.as_str()],
        &[bare],
    ] {
        let refused = rename("Second", tags).await;
        assert_eq!(
            (refused.status, refused.code().as_str()),
            (412, "request.precondition_failed"),
            "{tags:?}"
        );
    }
    let now = read().await;
    assert_eq!(now.json()["display_name"], "First");
    assert_eq!(tag(&now), new);
    let done = studio.events(&["user.updated"]).await;
    let done = done.iter().filter(|e| e.outcome == Outcome::Success);
    assert_eq!(done.count(), 1);

    // One of a list is enough, in one field or in several.
    let list = format!("\"a, b\" , W/\"c\",{new}");
    let third = rename("Third", &[&list]).await;
    assert_eq!(third.status, 200, "{}", third.text);
    let fourth = rename("Fourth", &[&old, &tag(&third)]).await;
    assert_eq!(fourth.status, 200, "{}", fourth.text);
    // `*` holds for what exists, and without the field the last one wins.
    assert_eq!(rename("Fifth", &["*"]).await.status, 200);
    assert_eq!(rename("Sixth", &[]).await.status, 200);

    // Who does not exist gets the same answer as without the field.
    let nobody = format!("/api/v1/users/{}", openseat_studio_types::id::UserId::new());
    let mut answers = Vec::new();
    for tag in [None, Some("*"), Some(old.as_str()), Some("no tag")] {
        let mut ask = browser(&boss, "PATCH", &nobody).with(json!({ "display_name": "X" }));
        if let Some(tag) = tag {
            ask = ask.header("if-match", tag);
        }
        answers.push(studio.ask(ask).await.without_id());
    }
    answers.dedup();
    assert_eq!(answers.len(), 1, "{answers:?}");
}

/// AT-SESS-10-2 and AT-SESS-10-3 over the API: only the owner keeps a session,
/// and the refusal of everybody else tells nothing.
#[tokio::test]
async fn at_sess_10_2_only_the_owner_keeps_a_session() {
    let studio = Studio::prepare(|config| {
        config.idle.idle_timeout = Some(openseat_studio_types::units::Duration::hours(1));
    })
    .await;
    let (ana, bea, dora) = (
        studio.person("ana", false).await,
        studio.person("bea", true).await,
        studio.person("dora", false).await,
    );
    let session = studio.running(&ana).await;
    let keep = |id: SessionId| format!("{SESSIONS}/{id}/keep-alive");
    let refused = ("session.keep_alive_refused".to_owned(), 409);
    studio.app.lifecycle.judge_now().await;
    let early = studio.ask(browser(&ana, "POST", &keep(session))).await;
    assert_eq!((early.code(), early.status), refused);

    studio.time.advance(Duration::from_secs(56 * 60));
    studio.app.lifecycle.judge_now().await;
    let shown = studio.ask(browser(&ana, "GET", &at(session))).await.json();
    let warnings = &shown["warnings"];
    assert_eq!(warnings.as_array().unwrap().len(), 1, "{shown}");
    assert_eq!(warnings[0]["policy_cause"], "idle");
    // No agent said anything yet.
    assert_eq!(warnings[0]["warn_only"], true);
    assert_eq!(warnings[0]["keep_alives_left"], 3);
    for other in [&bea, &dora] {
        let known = studio.ask(browser(other, "POST", &keep(session))).await;
        assert_eq!((known.code(), known.status), refused);
        let nothing = keep(SessionId::new());
        let nothing = studio.ask(browser(other, "POST", &nothing)).await;
        assert_eq!(known.without_id(), nothing.without_id());
    }
    let token = studio.token(&ana, &[Scope::Read]).await;
    let narrow = studio.ask(program(&token, "POST", &keep(session))).await;
    assert_eq!(narrow.code(), "auth.insufficient_scope");
    let still = studio.ask(browser(&ana, "GET", &at(session))).await.json();
    assert_eq!(still["warnings"], *warnings);

    let kept = studio.ask(browser(&ana, "POST", &keep(session))).await;
    assert_eq!(kept.status, 200, "{}", kept.text);
    assert!(kept.json().get("warnings").is_none());
    let events = studio.events(&["session.keep_alive_granted"]).await;
    let granted = events.iter().filter(|e| e.outcome == Outcome::Success);
    assert_eq!((events.len(), granted.count()), (7, 1));
}
