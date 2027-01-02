use super::super::tests::{Dir, NOW, TTL};
use super::*;
use crate::model::{Extension, KeptAnswer, LoginIdentity, SessionChange, User, UserChange};
use crate::repo::{Idempotency, Installation, Users};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::id::{InstanceId, LoginIdentityId};
use openseat_studio_types::identity::{IdentitySource, SignInMethod};
use openseat_studio_types::launcher::HomeSpec;
use openseat_studio_types::session::{Environment, SessionSpec};
use std::time::Duration;

const SYSTEM: EventActor = EventActor {
    kind: LifecycleActor::System,
    id: None,
};

fn reason(code: Reason) -> StateReason {
    StateReason {
        code,
        detail: code.sentence().to_owned(),
    }
}

fn person(id: UserId) -> EventActor {
    EventActor {
        kind: LifecycleActor::User,
        id: Some(id),
    }
}

fn new_session(owner: UserId, cap: Option<u32>) -> NewSession {
    let id = SessionId::new();
    let handle = Handle::random().unwrap();
    let session = Session {
        id,
        spec: SessionSpec {
            owner,
            session_type: "terminal".into(),
            environment: Environment::Preset {
                name: "plain".into(),
            },
            resource_profile: "small".into(),
            backend: "local".into(),
            identity_source: IdentitySource::Host,
            home: HomeSpec::User,
        },
        state: SessionState::Pending,
        reason: reason(Reason::Queued),
        generation: 1,
        intent: Intent::Start,
        intent_at: Some(NOW),
        intent_actor: Some(person(owner)),
        intent_attempts: 0,
        intent_last_error: None,
        created_at: NOW,
        state_changed_at: NOW,
        row_version: 1,
        handle: handle.clone(),
    };
    NewSession {
        object: SessionObject {
            session_id: id,
            generation: 1,
            backend: "local".into(),
            object_name: handle.object_name(1),
            nonce: None,
            start_mark: Some(StartMark::random().unwrap()),
            needs: Vec::new(),
            status: ObjectRowStatus::Creating,
            identity: None,
            created_at: NOW,
            removed_at: None,
            extension: Default::default(),
        },
        event: SessionEvent {
            id: SessionEventId::new(),
            session_id: id,
            at: NOW,
            from_state: None,
            to_state: SessionState::Pending,
            reason: Reason::Queued,
            actor: person(owner),
            generation: 1,
        },
        session,
        cap,
        alone: false,
        kept: None,
        by: None,
    }
}

fn change(session: &Session, step: Step, actor: EventActor) -> SessionChange {
    SessionChange {
        id: session.id,
        row_version: session.row_version,
        step,
        actor,
        event_id: SessionEventId::new(),
        intent: None,
        object: None,
        end_content_access: None,
        revoke_agent: false,
        by: None,
    }
}

fn event(kind: AuditKind) -> Events {
    vec![NewAuditEvent::new(kind, Actor::SYSTEM, Outcome::Success)]
}

async fn count(store: &Engine, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(&store.readers())
        .await
        .unwrap()
}

async fn leased(dir: &Dir) -> Engine {
    let store = dir.open().await.unwrap();
    store
        .take_lease(InstanceId::new(), TTL, NOW)
        .await
        .unwrap()
        .unwrap();
    store
}

/// Moves a session, and fails the test where the store does not.
async fn go(
    store: &Engine,
    session: &Session,
    t: Transition,
    why: Reason,
    kind: LifecycleActor,
) -> Session {
    let actor = match kind {
        LifecycleActor::User | LifecycleActor::Administrator => EventActor {
            kind,
            id: Some(session.spec.owner),
        },
        _ => EventActor { kind, id: None },
    };
    let step = Step::Transition(t, reason(why));
    store
        .change_session(change(session, step, actor), vec![], NOW)
        .await
        .unwrap()
        .unwrap()
}

async fn created(store: &Engine, owner: UserId) -> Session {
    let new = new_session(owner, None);
    let session = new.session.clone();
    store.create_session(new, vec![], NOW).await.unwrap();
    session
}

/// OPS-05: the sessions are counted by backend and state, and by nothing else.
#[tokio::test]
async fn sessions_are_counted_by_backend_and_state() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    assert_eq!(store.session_counts().await.unwrap(), []);
    let owner = UserId::new();
    created(&store, owner).await;
    created(&store, UserId::new()).await;
    let mut other = new_session(owner, None);
    other.session.spec.backend = "other".into();
    other.object.backend = "other".into();
    store.create_session(other, vec![], NOW).await.unwrap();
    let mut counts = store.session_counts().await.unwrap();
    counts.sort();
    let pending = |name: &str, count| (name.to_owned(), SessionState::Pending, count);
    assert_eq!(counts, [pending("local", 2), pending("other", 1)]);

    // A word that no state has takes nothing from the others.
    sqlx::query("UPDATE sessions SET state = 'odd' WHERE backend = 'other'")
        .execute(&store.writer())
        .await
        .unwrap();
    for _ in 0..2 {
        assert_eq!(store.session_counts().await.unwrap(), [pending("local", 2)]);
    }
    store.close().await;
}

/// AT-SESS-02-1: what was written comes back after a restart, with its
/// object, its history and its event.
#[tokio::test]
async fn a_session_is_read_as_it_was_written() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let new = new_session(UserId::new(), None);
    store
        .create_session(new.clone(), event(AuditKind::SessionLaunched), NOW)
        .await
        .unwrap();
    store.close().await;

    let store = dir.open().await.unwrap();
    let id = new.session.id;
    assert_eq!(store.session(id).await.unwrap().unwrap(), new.session);
    let by_handle = store.session_of_handle(new.session.handle.clone()).await;
    assert_eq!(by_handle.unwrap().unwrap(), new.session);
    assert_eq!(store.objects(id).await.unwrap(), vec![new.object.clone()]);
    assert_eq!(store.session_events(id).await.unwrap(), [new.event]);
    let live = store.live_objects("local".into()).await.unwrap().rows;
    assert_eq!(live, [(new.session, new.object)]);
    assert!(
        store
            .live_objects("other".into())
            .await
            .unwrap()
            .rows
            .is_empty()
    );
    assert_eq!(count(&store, "SELECT COUNT(*) FROM audit_events").await, 1);
    assert!(store.session(SessionId::new()).await.unwrap().is_none());
    store.close().await;
}

/// AT-IDEN-06-5: where the home is for one session at a time, two starts at
/// once do not both pass, and one that failed still counts.
#[tokio::test]
async fn one_session_alone_on_a_backend() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let (ana, ben) = (UserId::new(), UserId::new());
    let on = |owner, backend: &str, alone| {
        let mut new = new_session(owner, None);
        new.session.spec.backend = backend.into();
        new.object.backend = backend.into();
        new.alone = alone;
        store.create_session(new, vec![], NOW)
    };
    on(ana, "host", false).await.unwrap();
    let (a, b) = tokio::join!(on(ana, "k8s", true), on(ana, "k8s", true));
    assert_eq!(u8::from(a.is_ok()) + u8::from(b.is_ok()), 1);
    let error = a.err().or(b.err()).unwrap();
    assert_eq!(error.code, ErrorCode::SessionLimitReached);
    assert_eq!(error.detail["backend"], "k8s");
    on(ben, "k8s", true).await.unwrap();
    on(ana, "k8s-2", true).await.unwrap();
    for (state, passes) in [
        ("failed", false),
        ("lost", false),
        ("deleting", false),
        ("stopped", true),
    ] {
        sqlx::query("UPDATE sessions SET state = $1 WHERE backend = 'k8s'")
            .bind(state)
            .execute(&store.writer())
            .await
            .unwrap();
        assert_eq!(on(ana, "k8s", true).await.is_ok(), passes, "{state}");
    }
    // A resume is a start: with another one there it is refused, alone not.
    let ben_s = {
        let filter = SessionFilter {
            owner: Some(ben),
            ..SessionFilter::default()
        };
        let page = Page {
            after: None,
            limit: 1,
        };
        store.sessions(filter, page).await.unwrap().remove(0)
    };
    let resume = |alone| {
        let reason = reason(Reason::CreatingSession);
        let mut resume = change(
            &ben_s,
            Step::Transition(Transition::T15, reason),
            person(ben),
        );
        resume.object = Some(ObjectChange {
            generation: 2,
            alone,
            ..ObjectChange::default()
        });
        store.change_session(resume, vec![], NOW)
    };
    on(ben, "k8s", true).await.unwrap();
    let error = resume(true).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::SessionLimitReached);
    sqlx::query("UPDATE sessions SET state = 'stopped' WHERE owner_id = $1")
        .bind(ben.to_string())
        .execute(&store.writer())
        .await
        .unwrap();
    assert!(resume(true).await.unwrap().is_some());
    store.close().await;
}

/// SOPS-01: two starts at once cannot both take the last place.
#[tokio::test]
async fn the_cap_holds_when_two_starts_race() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let owner = UserId::new();
    let (a, b) = tokio::join!(
        store.create_session(new_session(owner, Some(1)), vec![], NOW),
        store.create_session(new_session(owner, Some(1)), vec![], NOW),
    );
    assert_eq!(u8::from(a.is_ok()) + u8::from(b.is_ok()), 1);
    let error = a.err().or(b.err()).unwrap();
    assert_eq!(error.code, ErrorCode::SessionLimitReached);
    // The cap is one of a person, and a stopped session does not count.
    store
        .create_session(new_session(UserId::new(), Some(1)), vec![], NOW)
        .await
        .unwrap();
    sqlx::query("UPDATE sessions SET state = 'stopped'")
        .execute(&store.writer())
        .await
        .unwrap();
    store
        .create_session(new_session(owner, Some(1)), vec![], NOW)
        .await
        .unwrap();
    store.close().await;
}

/// API-03: the kept answer and the session stand or fall together, and the
/// first answer of a key stands until it expires.
#[tokio::test]
async fn a_key_starts_one_session() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let owner = UserId::new();
    let keyed = |digest: &str| {
        let mut new = new_session(owner, None);
        new.kept = Some(KeptAnswer {
            principal: owner,
            operation: "session.start".into(),
            key: "k".into(),
            request_digest: digest.into(),
            answer: serde_json::json!({"id": new.session.id}),
            expires_at: NOW.plus(Duration::from_secs(60)),
        });
        new
    };
    let first = keyed("one");
    store
        .create_session(first.clone(), vec![], NOW)
        .await
        .unwrap();
    let error = store
        .create_session(keyed("two"), vec![], NOW)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::RequestIdempotencyConflict);
    assert_eq!(count(&store, "SELECT COUNT(*) FROM sessions").await, 1);
    let kept = |now| store.kept_answer(owner, "session.start".into(), "k".into(), now);
    assert_eq!(kept(NOW).await.unwrap(), first.kept);
    assert!(!store.keep_answer(first.kept.unwrap(), NOW).await.unwrap());

    let later = NOW.plus(Duration::from_secs(60));
    assert!(kept(later).await.unwrap().is_none());
    store
        .create_session(keyed("three"), vec![], later)
        .await
        .unwrap();
    store.close().await;
}

/// LIFE-05: of two decisions on one version, one is written.
#[tokio::test]
async fn a_change_on_an_old_version_does_nothing() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let session = created(&store, UserId::new()).await;
    let step = Step::Transition(Transition::T2, reason(Reason::CreatingSession));
    let one = || {
        store.change_session(
            change(&session, step.clone(), SYSTEM),
            event(AuditKind::SessionFailed),
            NOW,
        )
    };
    let (a, b) = tokio::join!(one(), one());
    let answers = [a.unwrap(), b.unwrap()];
    assert_eq!(answers.iter().flatten().count(), 1);
    let now = store.session(session.id).await.unwrap().unwrap();
    assert_eq!(now.state, SessionState::Starting);
    assert_eq!(now.intent, Intent::Start);
    assert_eq!(now.row_version, 2);
    assert_eq!(store.session_events(session.id).await.unwrap().len(), 2);
    assert_eq!(count(&store, "SELECT COUNT(*) FROM audit_events").await, 1);
    store.close().await;
}

/// AT-SESS-05: the store asks the table itself, and a refusal writes nothing.
#[tokio::test]
async fn the_store_refuses_what_the_table_does_not_hold() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let session = created(&store, UserId::new()).await;
    for step in [
        Step::Transition(Transition::T4, reason(Reason::Ready)),
        Step::Transition(Transition::T2, reason(Reason::Ready)),
        Step::Reason(reason(Reason::PreparingHome)),
    ] {
        let refused = store
            .change_session(change(&session, step, SYSTEM), vec![], NOW)
            .await;
        assert!(refused.is_err());
    }
    assert_eq!(store.session(session.id).await.unwrap().unwrap(), session);
    assert_eq!(store.session_events(session.id).await.unwrap().len(), 1);
    store.close().await;
}

/// RECN-02: an instance whose lease another one took writes nothing.
#[tokio::test]
async fn a_lost_lease_stops_every_write() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let session = created(&store, UserId::new()).await;
    sqlx::query("UPDATE leases SET epoch = epoch + 1")
        .execute(&store.writer())
        .await
        .unwrap();
    let step = Step::Transition(Transition::T2, reason(Reason::CreatingSession));
    let codes = [
        store
            .change_session(change(&session, step, SYSTEM), vec![], NOW)
            .await
            .unwrap_err()
            .code,
        store
            .create_session(new_session(UserId::new(), None), vec![], NOW)
            .await
            .unwrap_err()
            .code,
        store
            .change_object(session.id, ObjectChange::default(), NOW)
            .await
            .unwrap_err()
            .code,
        store
            .change_findings(vec![], vec![], vec![], NOW)
            .await
            .unwrap_err()
            .code,
    ];
    assert_eq!(codes, [ErrorCode::StoreLeaseHeld; 4]);
    assert_eq!(store.session(session.id).await.unwrap().unwrap(), session);
    store.close().await;
}

/// LIFE-05: the generation, the object rows, the secrets and the tails move
/// with the transition that means them.
#[tokio::test]
async fn a_resume_starts_a_new_generation() {
    use LifecycleActor as A;
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let mut session = created(&store, UserId::new()).await;
    let id = session.id;
    let first_mark = store.object(id, 1).await.unwrap().unwrap().start_mark;
    assert!(first_mark.is_some());
    let tail = |generation| StartupLog {
        session_id: id,
        generation,
        tail: serde_json::json!([{"text": "x"}]),
        truncated: false,
        updated_at: NOW,
    };
    store.put_startup_log(tail(1)).await.unwrap();
    store
        .seed(
            "INSERT INTO agent_credentials (id, session_id, generation, kind, secret_hash, lookup, expires_at)
             SELECT 'c', id, 1, 'launch', x'00', x'00', 9 FROM sessions",
        )
        .await
        .unwrap();
    session = go(
        &store,
        &session,
        Transition::T2,
        Reason::CreatingSession,
        A::System,
    )
    .await;
    let mut present = change(&session, Step::Same, SYSTEM);
    present.object = Some(ObjectChange {
        generation: 1,
        nonce: Some("n1".into()),
        status: Some(ObjectRowStatus::Present),
        ..ObjectChange::default()
    });
    session = store
        .change_session(present, vec![], NOW)
        .await
        .unwrap()
        .unwrap();
    // A nonce that is recorded is never replaced.
    let other = ObjectChange {
        generation: 1,
        nonce: Some("n2".into()),
        start_mark: Some(StartMark::random().unwrap()),
        ..ObjectChange::default()
    };
    store.change_object(session.id, other, NOW).await.unwrap();
    session = go(
        &store,
        &session,
        Transition::T5,
        Reason::StartTimeout,
        A::System,
    )
    .await;
    assert_eq!((session.intent, session.intent_at), (Intent::None, None));

    // A replaced secret is still good for a while.
    store
        .seed("UPDATE agent_credentials SET revoked_at = 9000000000000")
        .await
        .unwrap();
    session = go(
        &store,
        &session,
        Transition::T15,
        Reason::CreatingSession,
        A::User,
    )
    .await;
    assert_eq!((session.generation, session.intent), (2, Intent::Start));
    let rows = store.objects(session.id).await.unwrap();
    assert_eq!(rows[0].nonce.as_deref(), Some("n1"));
    assert_eq!(rows[0].start_mark, first_mark);
    assert_eq!(rows[0].status, ObjectRowStatus::Stale);
    assert_eq!(rows[1].status, ObjectRowStatus::Creating);
    assert_eq!(rows[1].object_name, session.handle.object_name(2));
    let live = "SELECT COUNT(*) FROM agent_credentials
                WHERE revoked_at IS NULL OR revoked_at = 9000000000000";
    assert_eq!(count(&store, live).await, 0);

    for generation in 2..=6 {
        store.put_startup_log(tail(generation)).await.unwrap();
        session = go(
            &store,
            &session,
            Transition::T5,
            Reason::StartTimeout,
            A::System,
        )
        .await;
        session = go(
            &store,
            &session,
            Transition::T15,
            Reason::CreatingSession,
            A::User,
        )
        .await;
    }
    // Generation 7 and the four before it.
    store.put_startup_log(tail(2)).await.unwrap();
    assert!(store.startup_log(session.id, 2).await.unwrap().is_none());
    assert_eq!(
        store.startup_log(session.id, 3).await.unwrap().unwrap(),
        tail(3)
    );
    store.close().await;
}

/// HOOK-03, HOOK-04, XTND-03: what a script and the hooks of a generation
/// need is kept with it, the time of its stop hooks for good, and the next
/// generation has its own.
#[tokio::test]
async fn a_generation_keeps_its_script_and_its_hooks() {
    use LifecycleActor as A;
    use openseat_studio_types::hooks::{Hook, HookProgress, OnFailure, StartHook};
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let mut session = created(&store, UserId::new()).await;
    assert_eq!(
        store
            .object(session.id, 1)
            .await
            .unwrap()
            .unwrap()
            .extension,
        Extension::default()
    );
    let hook = Hook {
        command: vec!["true".into()],
        env: [("A".to_owned(), "b".to_owned())].into(),
        cwd: openseat_studio_types::session_type::Cwd::Home,
        timeout: openseat_studio_types::units::Duration::secs(30),
        on_failure: OnFailure::Fail,
    };
    let mut hooks = StartHook::rows(&[hook.clone(), hook]);
    let sent = |hooks: &Vec<StartHook>, at| ObjectChange {
        generation: 1,
        start_hooks: Some(hooks.clone()),
        stop_hooks_started_at: at,
        ..ObjectChange::default()
    };
    store
        .change_object(session.id, sent(&hooks, None), NOW)
        .await
        .unwrap();
    hooks[0].result = HookProgress::Sent;
    hooks[0].sent_at = Some(NOW);
    store
        .change_object(session.id, sent(&hooks, Some(NOW)), NOW)
        .await
        .unwrap();
    let later = Some(Timestamp::from_millis(NOW.millis() + 5));
    store
        .change_object(session.id, sent(&hooks, later), NOW)
        .await
        .unwrap();
    let kept = store
        .object(session.id, 1)
        .await
        .unwrap()
        .unwrap()
        .extension;
    assert_eq!(kept.start_hooks, hooks);
    assert_eq!(kept.stop_hooks_started_at, Some(NOW));

    session = go(
        &store,
        &session,
        Transition::T2,
        Reason::CreatingSession,
        A::System,
    )
    .await;
    session = go(
        &store,
        &session,
        Transition::T5,
        Reason::StartHookFailed,
        A::System,
    )
    .await;
    let mut resume = change(
        &session,
        Step::Transition(Transition::T15, reason(Reason::CreatingSession)),
        person(session.spec.owner),
    );
    let own = Extension {
        scripted: serde_json::json!({"cwd": "workspace"}).as_object().cloned(),
        start_hooks: hooks.split_off(1),
        stop_hooks_started_at: None,
    };
    resume.object = Some(ObjectChange {
        generation: 2,
        scripted: own.scripted.clone(),
        start_hooks: Some(own.start_hooks.clone()),
        ..ObjectChange::default()
    });
    session = store
        .change_session(resume, vec![], NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        store
            .object(session.id, 2)
            .await
            .unwrap()
            .unwrap()
            .extension,
        own
    );
    store.close().await;
}

/// LIFE-05: a stop and a delete mark the objects before the launcher is
/// called, and only a delete by the Studio may say that they are gone.
#[tokio::test]
async fn a_forced_delete_leaves_the_object_rows() {
    use LifecycleActor as A;
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    for (actor, left) in [
        (A::System, ObjectRowStatus::Removed),
        (A::Administrator, ObjectRowStatus::Removing),
    ] {
        let s = created(&store, UserId::new()).await;
        let log = StartupLog {
            session_id: s.id,
            generation: 1,
            tail: serde_json::json!([]),
            truncated: false,
            updated_at: NOW,
        };
        store.put_startup_log(log.clone()).await.unwrap();
        let s = go(
            &store,
            &s,
            Transition::T16,
            Reason::DeleteRequested,
            A::User,
        )
        .await;
        assert_eq!(s.intent, Intent::Delete);
        let row = store.object(s.id, 1).await.unwrap().unwrap();
        assert_eq!(row.status, ObjectRowStatus::Removing);
        let s = go(&store, &s, Transition::T17, Reason::Deleted, actor).await;
        let row = store.object(s.id, 1).await.unwrap().unwrap();
        assert_eq!(row.status, left);
        assert_eq!(row.removed_at.is_some(), actor == A::System);
        // The tail goes with the session, and a late copy does not return.
        store.put_startup_log(log).await.unwrap();
        assert!(store.startup_log(s.id, 1).await.unwrap().is_none());
    }
    store.close().await;
}

#[tokio::test]
async fn attempts_are_counted_without_a_row_of_the_history() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let s = created(&store, UserId::new()).await;
    let mut failed = change(&s, Step::Same, SYSTEM);
    failed.intent = Some(IntentChange {
        intent: Intent::Start,
        at: None,
        actor: None,
        attempts: 1,
        last_error: None,
    });
    let s = store
        .change_session(failed.clone(), vec![], NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((s.intent_attempts, s.intent_at), (1, Some(NOW)));
    assert_eq!(store.session_events(s.id).await.unwrap().len(), 1);
    // The counters of another intent do not fit the session.
    failed.row_version = s.row_version;
    failed.intent.as_mut().unwrap().intent = Intent::Delete;
    assert!(store.change_session(failed, vec![], NOW).await.is_err());
    store.close().await;
}

#[tokio::test]
async fn a_list_is_newest_first_and_filtered() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let owner = UserId::new();
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(created(&store, owner).await.id);
    }
    created(&store, UserId::new()).await;
    ids.sort_by_key(|id| std::cmp::Reverse(id.to_string()));
    let list = |filter: SessionFilter, after, limit| {
        let store = &store;
        async move {
            let page = Page { after, limit };
            let found = store.sessions(filter, page).await.unwrap();
            found.into_iter().map(|s| s.id).collect::<Vec<_>>()
        }
    };
    let mine = SessionFilter {
        owner: Some(owner),
        ..SessionFilter::default()
    };
    assert_eq!(list(mine.clone(), None, 2).await, ids[..2]);
    assert_eq!(list(mine.clone(), Some(ids[1]), 2).await, ids[2..]);
    assert_eq!(list(SessionFilter::default(), None, 9).await.len(), 4);
    let full = SessionFilter {
        states: vec![SessionState::Pending, SessionState::Failed],
        backend: Some("local".into()),
        session_type: Some("terminal".into()),
        ..mine.clone()
    };
    assert_eq!(list(full.clone(), None, 9).await, ids);
    let none = SessionFilter {
        session_type: Some("other".into()),
        ..full
    };
    assert!(list(none, None, 9).await.is_empty());
    store.close().await;
}

#[tokio::test]
async fn findings_change_with_their_events() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let finding = |listings_seen| Finding {
        key: "local/s-x-g1".into(),
        class: "orphan".into(),
        first_seen_at: NOW,
        last_seen_at: NOW,
        listings_seen,
        removing_since: None,
    };
    for seen in 1..=2 {
        store
            .change_findings(vec![finding(seen)], vec![], vec![], NOW)
            .await
            .unwrap();
        assert_eq!(store.findings().await.unwrap(), [finding(seen)]);
    }
    let gone = vec![("local/s-x-g1".into(), "orphan".into())];
    store
        .change_findings(vec![], gone, event(AuditKind::SessionOrphanRemoved), NOW)
        .await
        .unwrap();
    assert!(store.findings().await.unwrap().is_empty());
    assert_eq!(count(&store, "SELECT COUNT(*) FROM audit_events").await, 1);
    store.close().await;
}

/// DL-308: what a disabled or deleted user has is stopped or deleted with the
/// change itself, also by a command that holds no lease.
#[tokio::test]
async fn the_sessions_of_a_user_end_with_the_user() {
    use LifecycleActor as A;
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let owner = UserId::new();
    let pending = created(&store, owner).await;
    let mut starting = created(&store, owner).await;
    starting = go(
        &store,
        &starting,
        Transition::T2,
        Reason::CreatingSession,
        A::System,
    )
    .await;
    let other = created(&store, UserId::new()).await;
    let mut done = created(&store, owner).await;
    done = go(
        &store,
        &done,
        Transition::T16,
        Reason::DeleteRequested,
        A::User,
    )
    .await;

    let mut tx = store.begin().await.unwrap();
    let events = end_sessions_of(&mut tx, owner, Actor::ANONYMOUS, NOW)
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|e| e.detail["via"] == "command"));
    finish(tx, events, NOW).await.unwrap();

    let now = |s: &Session| {
        let id = s.id;
        let store = &store;
        async move { store.session(id).await.unwrap().unwrap() }
    };
    assert_eq!(now(&pending).await.state, SessionState::Deleting);
    let stopping = now(&starting).await;
    assert_eq!(
        (stopping.state, stopping.reason.code, stopping.intent),
        (
            SessionState::Stopping,
            Reason::StopRequestedByAdministrator,
            Intent::Stop
        )
    );
    assert_eq!(now(&other).await, other);
    assert_eq!(now(&done).await, done);
    store.close().await;
}

fn administrator(name: &str) -> (User, LoginIdentity) {
    let user = User {
        id: UserId::new(),
        name: name.to_owned(),
        display_name: None,
        disabled_at: None,
        external_groups: Vec::new(),
        groups_at: None,
        allocated_uid: None,
        created_at: NOW,
        row_version: 1,
        administrator: true,
    };
    let identity = LoginIdentity {
        id: LoginIdentityId::new(),
        user_id: user.id,
        method: SignInMethod::Local,
        account_key: name.to_owned(),
        posix_name_proposals: Vec::new(),
        password_hash: None,
        one_time_expires_at: None,
    };
    (user, identity)
}

/// AT-AUTH-07-7: the sessions of a user who is disabled or deleted end in
/// the transaction of that change, and a change that is refused ends none.
#[tokio::test]
async fn a_user_who_is_disabled_or_deleted_keeps_no_session() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let (ana, identity) = administrator("ana");
    store
        .create_user(
            ana.clone(),
            identity,
            None,
            event(AuditKind::UserCreated),
            NOW,
        )
        .await
        .unwrap();
    let boss = Actor::user(UserId::new());
    let by = |kind| vec![NewAuditEvent::new(kind, boss, Outcome::Success).about(ana.id)];
    let disable = || {
        let events = by(AuditKind::UserDisabled);
        store.change_user(
            ana.id,
            None,
            UserChange::Disable { mapped: false },
            None,
            events,
            NOW,
        )
    };
    let delete = || {
        store.delete_user(
            ana.id,
            boss,
            TTL.into(),
            None,
            by(AuditKind::UserDeleted),
            NOW,
        )
    };
    let state = |s: &Session| {
        let (store, id) = (&store, s.id);
        async move { store.session(id).await.unwrap().unwrap().state }
    };

    let first = created(&store, ana.id).await;
    for refused in [disable().await.map(drop), delete().await.map(drop)] {
        assert_eq!(refused.unwrap_err().code, ErrorCode::RoleLastAdministrator);
        assert_eq!(state(&first).await, SessionState::Pending);
    }

    let (root, identity) = administrator("root");
    store
        .create_user(root, identity, None, event(AuditKind::UserCreated), NOW)
        .await
        .unwrap();
    disable().await.unwrap();
    assert_eq!(state(&first).await, SessionState::Deleting);
    let second = created(&store, ana.id).await;
    let tombstone = delete().await.unwrap();
    assert_eq!(state(&second).await, SessionState::Deleting);
    let entry = &tombstone.home_cleanup[0];
    assert_eq!(entry.last_session.as_ref().unwrap().id, second.id);
    let ended = "SELECT COUNT(*) FROM audit_events
        WHERE kind = 'session.deleted' AND actor_kind = 'user'";
    assert_eq!(count(&store, ended).await, 2);
    store.close().await;
}

/// The owner is disabled between the decision to resume and its write.
/// Disabling does not touch a stopped session, so its version is the same.
#[tokio::test]
async fn a_disabled_owner_resumes_nothing() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    for name in ["ana", "root"] {
        let (user, identity) = administrator(name);
        store
            .create_user(user, identity, None, vec![], NOW)
            .await
            .unwrap();
    }
    let ana = store.user_of_identity(SignInMethod::Local, "ana".to_owned());
    let ana = ana.await.unwrap().unwrap().0.id;
    let mut session = created(&store, ana).await;
    for (t, why, kind) in [
        (
            Transition::T2,
            Reason::CreatingSession,
            LifecycleActor::System,
        ),
        (Transition::T4, Reason::Ready, LifecycleActor::Agent),
        (
            Transition::T6,
            Reason::StopRequestedByUser,
            LifecycleActor::User,
        ),
        (Transition::T8, Reason::Stopped, LifecycleActor::System),
    ] {
        session = go(&store, &session, t, why, kind).await;
    }
    store
        .change_user(
            ana,
            None,
            UserChange::Disable { mapped: false },
            None,
            vec![],
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(
        store.session(session.id).await.unwrap().unwrap(),
        session,
        "the version shows it, and this test proves nothing"
    );
    let step = Step::Transition(Transition::T15, reason(Reason::CreatingSession));
    let resume = change(&session, step, person(ana));
    let refused = store.change_session(resume, vec![], NOW).await;
    assert_eq!(refused.unwrap_err().code, ErrorCode::AccessDenied);
    assert_eq!(store.session(session.id).await.unwrap().unwrap(), session);
    store.close().await;
}

/// A row that cannot be read is left out, and a page is as long as without
/// it: a short page means the last one.
#[tokio::test]
async fn a_row_that_cannot_be_read_stops_no_other_session() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let owner = UserId::new();
    let mut ids = Vec::new();
    for _ in 0..4 {
        ids.push(created(&store, owner).await.id);
    }
    ids.sort_by_key(|id| std::cmp::Reverse(id.to_string()));
    let broken = async |sql: &'static str, id: SessionId| {
        let done = sqlx::query(sql).bind(id.to_string());
        done.execute(&store.writer()).await.unwrap();
    };
    broken(
        "UPDATE sessions SET state_reason = 'x' WHERE id = $1",
        ids[1],
    )
    .await;
    broken(
        "UPDATE session_objects SET needs = 'x' WHERE session_id = $1",
        ids[2],
    )
    .await;
    // The second look knows the rows already.
    for _ in 0..2 {
        let page = |after, limit| store.sessions(SessionFilter::default(), Page { after, limit });
        let first = page(None, 2).await.unwrap();
        assert_eq!([first[0].id, first[1].id], [ids[0], ids[2]]);
        let last = page(Some(ids[2]), 2).await.unwrap();
        assert_eq!((last.len(), last[0].id), (1, ids[3]));
        let live = store.live_objects("local".into()).await.unwrap();
        let mut found: Vec<_> = live.rows.iter().map(|(s, _)| s.id).collect();
        found.sort_by_key(|id| std::cmp::Reverse(id.to_string()));
        assert_eq!(found, [ids[0], ids[3]]);
        let left_out = [ids[1].to_string(), ids[2].to_string()];
        assert_eq!(live.unreadable, left_out.into());
    }
    store.close().await;
}

/// SOPS-04: after a restore the last generation that gave an object its name
/// stands only in the rows of the objects. The next one comes after it.
#[tokio::test]
async fn a_resume_counts_from_the_last_name_that_was_used() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let mut session = created(&store, UserId::new()).await;
    store
        .seed(
            "INSERT INTO session_objects (session_id, generation, backend, object_name, needs,
                 status, created_at, removed_at)
             SELECT id, 4, backend, 's-' || handle || '-g4', '[]', 'removed', 1, 1 FROM sessions",
        )
        .await
        .unwrap();
    for (step, why, who) in [
        (
            Transition::T3,
            Reason::PendingTimeout,
            LifecycleActor::System,
        ),
        (
            Transition::T15,
            Reason::CreatingSession,
            LifecycleActor::User,
        ),
    ] {
        session = go(&store, &session, step, why, who).await;
    }
    assert_eq!(session.generation, 5);
    let rows = store.objects(session.id).await.unwrap();
    let rows: Vec<_> = rows.iter().map(|r| (r.generation, r.status)).collect();
    assert_eq!(
        rows[1..],
        [
            (4, ObjectRowStatus::Removed),
            (5, ObjectRowStatus::Creating)
        ]
    );
    store.close().await;
}

/// DL-357: a store of a version without start marks keeps its rows, which
/// then have none, and the first mark that a row gets stays.
#[tokio::test]
async fn a_row_from_before_the_start_marks_gets_one_once() {
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let id = created(&store, UserId::new()).await.id;
    store
        .seed(
            "ALTER TABLE session_objects DROP COLUMN start_mark;
             ALTER TABLE session_objects DROP COLUMN script_result;
             DROP TABLE network_evidence;
             DROP TABLE public_link_cookies;
             DROP TABLE port_grants;
             ALTER TABLE meta DROP COLUMN key_fingerprint;
             ALTER TABLE identity_pins DROP COLUMN home_claim;
             ALTER TABLE identity_pins DROP COLUMN home_volume;
             UPDATE schema_version SET version = 1;
             DELETE FROM leases",
        )
        .await
        .unwrap();
    store.close().await;
    let store = leased(&dir).await;
    let mark = async || {
        let row = store.object(id, 1).await.unwrap();
        row.unwrap().start_mark
    };
    assert_eq!(mark().await, None);
    let marks = [(); 2].map(|()| StartMark::random().unwrap());
    for given in &marks {
        let change = ObjectChange {
            generation: 1,
            start_mark: Some(given.clone()),
            ..ObjectChange::default()
        };
        store.change_object(id, change, NOW).await.unwrap();
        assert_eq!(mark().await.as_ref(), Some(&marks[0]));
    }
    store.close().await;
}

/// AT-DEPL-04-4: while the Studio is drained nothing starts and nothing
/// resumes, and what runs goes on. The drain is over once a program of another
/// version serves the store.
#[tokio::test]
async fn a_drain_lets_nothing_start_until_another_version_serves() {
    use crate::repo::{Audit, Upkeep};
    let Some(dir) = Dir::ready() else { return };
    let store = leased(&dir).await;
    let owner = UserId::new();
    let running = created(&store, owner).await;
    let system = LifecycleActor::System;
    let running = go(
        &store,
        &running,
        Transition::T2,
        Reason::CreatingSession,
        system,
    )
    .await;
    let running = go(
        &store,
        &running,
        Transition::T4,
        Reason::Ready,
        LifecycleActor::Agent,
    )
    .await;
    assert!(store.open_drain(vec![], NOW).await.unwrap());
    assert!(!store.open_drain(vec![], NOW).await.unwrap(), "it was open");
    assert_eq!(store.facts().await.unwrap().drain_opened_at, Some(NOW));

    let refused = store.create_session(new_session(owner, None), vec![], NOW);
    assert_eq!(refused.await.unwrap_err().code, ErrorCode::SessionDraining);
    let left = store.undrained().await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].session, running.id.to_string());
    assert!(left[0].is_busy());

    let owner_asks = LifecycleActor::User;
    let stopping = go(
        &store,
        &running,
        Transition::T6,
        Reason::StopRequestedByUser,
        owner_asks,
    );
    let stopping = stopping.await;
    let stopped = go(&store, &stopping, Transition::T8, Reason::Stopped, system).await;
    assert!(store.undrained().await.unwrap().is_empty());
    let step = Step::Transition(Transition::T15, reason(Reason::CreatingSession));
    let resume = change(&stopped, step, person(owner));
    let refused = store.change_session(resume.clone(), vec![], NOW).await;
    assert_eq!(refused.unwrap_err().code, ErrorCode::SessionDraining);

    // The program that served it before starts again: the drain stays.
    let before = store.serving_version().await.unwrap();
    store.serve_by(&before, NOW).await.unwrap();
    assert!(store.facts().await.unwrap().drain_opened_at.is_some());
    store.serve_by("99.0.0", NOW).await.unwrap();
    assert_eq!(store.serving_version().await.unwrap(), "99.0.0");
    assert_eq!(store.facts().await.unwrap().drain_opened_at, None);
    let resumed = store.change_session(resume, vec![], NOW).await.unwrap();
    assert!(resumed.is_some());
    // An upgrade without a drain says nothing of one.
    store.serve_by("99.0.1", NOW).await.unwrap();
    let filter = crate::model::AuditFilter::default();
    let page = Page {
        after: None,
        limit: 10,
    };
    let events = store.audit_events(filter, page).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, AuditKind::UpgradePrepared);
    assert_eq!(events[0].reason.as_deref(), Some("drain_closed"));
    assert_eq!(events[0].actor, Actor::SYSTEM);
    store.close().await;
}
