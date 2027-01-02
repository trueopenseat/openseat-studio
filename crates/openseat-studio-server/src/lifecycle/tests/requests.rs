//! What people ask for, and what the store holds after it.

use super::*;
use openseat_studio_launch::{Established, Protection};
use openseat_studio_proxy::Resume;
use openseat_studio_store::model::UserChange;
use serde_json::json;

/// AT-SESS-01-1 and AT-STOR-03-1.
#[tokio::test]
async fn a_start_is_recorded_before_the_launcher_starts_anything() {
    let world = World::new().await;
    let path = world.dir.join("studio.db");
    let saw = move || {
        // The one session that the file holds while the launcher is called.
        let bytes = std::fs::read(&path).map_or(0, |b| b.len());
        json!(bytes > 0)
    };
    world.host.watch_store(saw);
    let session = world.start().await;

    assert_eq!(session, world.session(session.id).await);
    assert_eq!(session.state, SessionState::Pending);
    assert_eq!(session.reason.code, Reason::Queued);
    assert_eq!(
        (session.generation, session.spec.backend.as_str()),
        (1, "local")
    );
    let view = openseat_studio_types::api::SessionView::from(&session);
    let view = serde_json::to_value(view).unwrap();
    assert_eq!(view["home"], json!({ "kind": "user" }));
    let row = world.row(&session, 1).await;
    assert_eq!(row.status, ObjectRowStatus::Creating);
    assert_eq!(row.object_name, session.handle.object_name(1));
    assert_eq!(row.nonce, None);
    let before = world.host.operations();
    assert!(before.contains(&"capabilities") && before.contains(&"validate"));
    assert!(
        !before.contains(&"start"),
        "the answer came before the start"
    );

    world.drive(session.id).await;
    let records = world.host.records();
    let homes: Vec<_> = records
        .iter()
        .filter(|r| r.operation == "prepare_home")
        .collect();
    assert_eq!(homes.len(), 1);
    assert_eq!(homes[0].arguments["home"], json!({ "kind": "user" }));
    assert_eq!(homes[0].arguments["identity"]["uid"], 1001);
    let start = records.iter().find(|r| r.operation == "start").unwrap();
    assert_eq!(start.arguments["session_id"], json!(session.id));
    assert_eq!(start.store, true);
    let events = world.events(AuditKind::SessionLaunched).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome, Outcome::Success);
    assert_eq!(events[0].detail["session_type"], "terminal");
}

/// AT-SESS-01-2 and NT-SESS-01a.
#[tokio::test]
async fn a_missing_protection_refuses_the_start() {
    let world = World::new().await;
    let (missing, partial) = (Protection::FsIsolation, Established::Partial);
    world.host.claim(missing, partial, "test", "half of it");
    let refused = world
        .life
        .start(&world.ana, request(), None, origin())
        .await;
    let error = refused.unwrap_err();
    assert_eq!(error.code, ErrorCode::LauncherProtectionMissing);
    assert!(error.message.contains("fs_isolation") && error.message.contains("local"));
    assert!(world.sessions().await.is_empty());
    assert_eq!(world.count("start"), 0);
    let events = world.events(AuditKind::SessionLaunched).await;
    assert_eq!(events[0].outcome, Outcome::Denied);
    assert_eq!(events[0].subject.id, None);
}

/// A protection that disappears between the request and the start.
#[tokio::test]
async fn the_worker_judges_the_start_again() {
    let world = World::new().await;
    let session = world.start().await;
    let (missing, partial) = (Protection::FsIsolation, Established::Partial);
    world.host.claim(missing, partial, "test", "half of it");
    let session = world.drive(session.id).await;
    assert_eq!(session.state, SessionState::Failed);
    assert_eq!(session.reason.code, Reason::LaunchRefusedProtection);
    assert!(session.reason.detail.contains("fs_isolation"));
    assert_eq!(world.count("start"), 0);
}

/// AT-SESS-01-3.
#[tokio::test]
async fn the_cap_counts_what_is_neither_stopped_nor_deleted() {
    let world = World::new().await;
    let stopped = world.running().await;
    let stop = world
        .life
        .stop(&world.ana, stopped, origin())
        .await
        .unwrap();
    assert_eq!(world.drive(stop.id).await.state, SessionState::Stopped);
    world.running().await;
    let failed = world.running().await;
    world.say(&failed, exit(1)).await;
    world.start().await; // pending

    let again = || world.life.start(&world.ana, request(), None, origin());
    let error = again().await.unwrap_err();
    assert_eq!(error.code, ErrorCode::SessionLimitReached);
    assert_eq!(world.sessions().await.len(), 4);

    let failed = world.session(failed.id).await;
    assert_eq!(failed.state, SessionState::Failed);
    world
        .life
        .stop(&world.ana, failed.clone(), origin())
        .await
        .unwrap();
    world.drive(failed.id).await;
    again().await.unwrap();
    // The stopped ones would now be one too many.
    let old = world.session(stop.id).await;
    let error = world
        .life
        .resume(&world.ana, old, origin())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::SessionLimitReached);
}

/// Requests at the same moment do not pass the cap together.
#[tokio::test]
async fn two_starts_do_not_share_one_place() {
    let world = World::new().await;
    world.start().await;
    world.start().await;
    let one = || world.life.start(&world.ana, request(), None, origin());
    let (a, b, c) = tokio::join!(one(), one(), one());
    let accepted = [a, b, c].into_iter().filter(Result::is_ok).count();
    assert_eq!(accepted, 1);
    assert_eq!(world.sessions().await.len(), 3);
}

/// AT-LNCH-06-1, AT-LNCH-06-2 and AT-STOR-03-2. AT-LNCH-06-3 is a case of the
/// configuration.
#[tokio::test]
async fn a_backend_or_a_home_that_is_not_for_the_person_is_refused() {
    let world = World::with(
        r#"
[[backends]]
name = "gpu"
kind = "systemd"
allow_groups = ["ml"]
"#,
    )
    .await;
    world
        .life
        .passed
        .send_if_modified(|p| p.insert("gpu".to_owned()));
    let refused = async |request| {
        let started = world.life.start(&world.ana, request, None, origin()).await;
        started.unwrap_err().code
    };
    let gpu = StartSession {
        backend: Some("gpu".to_owned()),
        ..request()
    };
    assert_eq!(refused(gpu).await, ErrorCode::LauncherBackendNotAllowed);
    for home in [
        json!({ "kind": "project", "name": "x" }),
        json!("user"),
        json!({ "kind": "user", "path": "/x" }),
    ] {
        let other = StartSession {
            home: Some(home),
            ..request()
        };
        assert_eq!(refused(other).await, ErrorCode::SessionHomeUnsupported);
    }
    assert!(world.sessions().await.is_empty());
    assert_eq!(world.events(AuditKind::SessionLaunched).await.len(), 4);
}

/// AT-LNCH-06-2.
#[tokio::test]
async fn the_default_backend_is_one_that_the_person_may_use() {
    let world = World::with(
        r#"
[[backends]]
name = "shared"
kind = "systemd"
allow_users = ["ana"]
"#,
    )
    .await;
    // The first entry is for administrators.
    let mut config = (*world.config).clone();
    config.backends[0].allow_roles = vec!["administrator".to_owned()];
    let life = lifecycle(
        &Arc::new(config),
        &world.clock,
        &world.host,
        &world.script,
        &world.accounts,
        &world.store,
    )
    .await;
    life.begin_run().await.unwrap();
    for name in ["local", "shared"] {
        life.pass(name).await.unwrap();
        life.passed.send_if_modified(|p| p.insert(name.to_owned()));
    }
    let ben = admitted("ben", false);
    world.add(&ben, 1003).await;
    let session = life
        .start(&world.ana, request(), None, origin())
        .await
        .unwrap();
    assert_eq!(session.spec.backend, "shared");
    let refused = life.start(&ben, request(), None, origin()).await;
    assert_eq!(
        refused.unwrap_err().code,
        ErrorCode::LauncherBackendNotAllowed
    );
}

/// AT-SESS-02-1 and AT-SESS-02-2.
#[tokio::test]
async fn stop_and_resume_keep_the_home_and_make_a_new_generation() {
    let world = World::new().await;
    let session = world.running().await;
    let home = PathBuf::from("/home/ana");
    world.host.write_home(&home, "notes");
    let secret = world
        .host
        .placed_token(&session.handle.object_name(1))
        .unwrap();
    let secret = openseat_studio_types::secret::Secret::new(secret);

    let stopping = world
        .life
        .stop(&world.ana, session, origin())
        .await
        .unwrap();
    assert_eq!(stopping.state, SessionState::Stopping);
    assert_eq!(stopping.reason.code, Reason::StopRequestedByUser);
    let stopped = world.drive(stopping.id).await;
    assert_eq!(stopped.state, SessionState::Stopped);
    assert_eq!(stopped.reason, plain(Reason::Stopped));
    assert!(world.objects().await.is_empty());

    world.clock.advance(seconds(1));
    let resumed = world
        .life
        .resume(&world.ana, stopped, origin())
        .await
        .unwrap();
    assert_eq!(
        (resumed.state, resumed.generation),
        (SessionState::Starting, 2)
    );
    let old = world
        .store
        .agent_credentials(secret.hash().lookup())
        .await
        .unwrap();
    assert!(old.iter().all(|c| c.revoked_at.is_some()) && !old.is_empty());
    // An agent of the old generation is no agent any more.
    let late = world.life.connected(resumed.id, 1, NEW).await;
    assert_eq!(late.unwrap_err().code, ErrorCode::AgentCredentialRevoked);
    world.drive(resumed.id).await;
    let resumed = world.ready(resumed.id).await;
    assert_eq!(resumed.state, SessionState::Running);

    assert!(world.host.home(&home).unwrap().contains("notes"));
    let objects = world.objects().await;
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].generation, 2);
    assert_ne!(objects[0].reference.name, resumed.handle.object_name(1));
    let events = world.events(AuditKind::SessionResumed).await;
    assert_eq!(
        (events.len(), &events[0].detail["generation"]),
        (1, &json!(2))
    );
}

/// AT-SESS-02-3 and AT-SESS-11-6: a session out of reach fails, comes back
/// with its agent, and can be stopped.
#[tokio::test]
async fn a_session_out_of_reach_fails_returns_and_can_be_stopped() {
    let world = World::new().await;
    let session = world.running().await;
    let gone = || world.life.disconnected(session.id, 1);
    gone().await.unwrap();
    world.clock.advance(seconds(119));
    world.life.check_contacts().await.unwrap();
    assert_eq!(world.session(session.id).await.state, SessionState::Running);
    world.clock.advance(seconds(1));
    world.life.check_contacts().await.unwrap();
    let failed = world.session(session.id).await;
    assert_eq!(failed.reason.code, Reason::AgentUnreachable);
    assert_eq!(world.objects().await.len(), 1);

    let (back, plan) = world.life.connected(session.id, 1, NEW).await.unwrap();
    assert_eq!(back.state, SessionState::Running);
    assert_eq!(back.reason.code, Reason::AgentReconnected);
    assert!(plan.is_some(), "the agent may be a new process");
    gone().await.unwrap();
    world.clock.advance(seconds(120));
    world.life.check_contacts().await.unwrap();
    let failed = world.session(session.id).await;
    assert_eq!(failed.state, SessionState::Failed);
    world.life.stop(&world.ana, failed, origin()).await.unwrap();
    assert_eq!(world.drive(session.id).await.state, SessionState::Stopped);
    assert_eq!(world.count("stop"), 1);
}

/// AT-SESS-03-1 and NT-SESS-03a.
#[tokio::test]
async fn delete_keeps_the_home() {
    let world = World::new().await;
    let session = world.running().await;
    world.host.write_home("/home/ana".as_ref(), "keep");
    world
        .life
        .delete(&world.ana, session.clone(), origin())
        .await
        .unwrap();
    let deleting = world.session(session.id).await;
    assert_eq!(deleting.state, SessionState::Deleting);
    assert_eq!(deleting.reason.code, Reason::DeleteRequested);
    let deleted = world.drive(session.id).await;
    assert_eq!(deleted.state, SessionState::Deleted);
    assert_eq!(deleted.reason, plain(Reason::Deleted));
    let operations = world.host.operations();
    assert!(operations.contains(&"stop") && operations.contains(&"delete"));
    assert!(!operations.contains(&"remove_home"));
    assert!(
        world
            .host
            .home("/home/ana".as_ref())
            .unwrap()
            .contains("keep")
    );
    assert_eq!(world.events(AuditKind::SessionDeleted).await.len(), 1);
}

/// AT-SESS-03-2, AT-SESS-03-3 and NT-SESS-03b.
#[tokio::test]
async fn only_an_administrator_forces_a_delete_that_failed() {
    let world = World::new().await;
    let session = world.running().await;
    world.host.write_home("/home/ana".as_ref(), "keep");
    let broken = ErrorCode::LauncherStopFailed;
    world.host.fail("delete", broken, None);
    world
        .life
        .delete(&world.ana, session.clone(), origin())
        .await
        .unwrap();
    let force = async |who| {
        let now = world.session(session.id).await;
        world.life.force_delete(who, now, origin()).await
    };
    let early = force(&world.adm).await.unwrap_err();
    assert_eq!(early.code, ErrorCode::SessionOperationInProgress);

    let deleting = world.drive(session.id).await;
    assert_eq!(
        (deleting.state, deleting.intent_attempts),
        (SessionState::Deleting, 1)
    );
    assert_eq!(deleting.intent_last_error.unwrap().code, broken);
    assert!(deleting.reason.detail.contains("launcher.stop_failed"));
    // The next attempt waits, also after a look in between.
    world.drive(session.id).await;
    assert_eq!(world.count("delete"), 1);
    let still = world.work(session.id, seconds(16)).await;
    assert_eq!(still.intent_attempts, 3);

    let error = force(&world.ana).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::AccessDenied);
    assert_eq!(
        world.session(session.id).await.state,
        SessionState::Deleting
    );
    let forced = force(&world.adm).await.unwrap();
    let name = session.handle.object_name(1).to_string();
    assert_eq!(forced.leftover_objects, std::slice::from_ref(&name));
    assert_eq!(world.session(session.id).await.state, SessionState::Deleted);
    assert_eq!(world.objects().await.len(), 1);
    let events = world.events(AuditKind::SessionDeleted).await;
    let last = events.last().unwrap();
    assert_eq!(last.detail["leftover_objects"], json!([name]));
    assert_eq!(last.detail["owner"], json!(world.ana.caller.user));
    world.pass().await;
    assert_eq!(world.events(AuditKind::SessionOrphanFound).await.len(), 1);
    assert!(
        world
            .host
            .home("/home/ana".as_ref())
            .unwrap()
            .contains("keep")
    );
}

/// AT-SESS-05-1.
#[tokio::test]
async fn every_state_shows_a_reason_of_its_transition() {
    let world = World::new().await;
    let shows = async |id, transition: Transition| {
        let session = world.session(id).await;
        assert_eq!(session.state, transition.rule().to);
        assert!(transition.rule().reasons.contains(&session.reason.code));
        assert_eq!(session.reason.detail, session.reason.code.sentence());
        session
    };
    let id = world.start().await.id;
    shows(id, Transition::T1).await;
    world.life.step(id, &mut Progress::default()).await.unwrap();
    shows(id, Transition::T2).await;
    world.drive(id).await;
    world.ready(id).await;
    let session = shows(id, Transition::T4).await;
    world
        .life
        .stop(&world.ana, session, origin())
        .await
        .unwrap();
    shows(id, Transition::T6).await;
    world.drive(id).await;
    let session = shows(id, Transition::T8).await;
    world
        .life
        .resume(&world.ana, session, origin())
        .await
        .unwrap();
    shows(id, Transition::T15).await;
    world.drive(id).await;
    world.ready(id).await;
    let session = shows(id, Transition::T4).await;
    world
        .life
        .delete(&world.ana, session, origin())
        .await
        .unwrap();
    shows(id, Transition::T16).await;
    world.drive(id).await;
    shows(id, Transition::T17).await;
}

/// AT-SESS-05-4 and AT-SESS-05-5.
#[tokio::test]
async fn what_the_state_does_not_allow_is_refused_and_audited() {
    let world = World::new().await;
    let session = world.running().await;
    let stopping = world
        .life
        .stop(&world.ana, session, origin())
        .await
        .unwrap();
    let id = stopping.id;
    let error = world
        .life
        .resume(&world.ana, stopping, origin())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::SessionOperationInProgress);
    let resumed = world.events(AuditKind::SessionResumed).await;
    assert_eq!(resumed[0].outcome, Outcome::Denied);
    assert_eq!(
        resumed[0].reason.as_deref(),
        Some("session.operation_in_progress")
    );

    let stopped = world.drive(id).await;
    let history = world.store.session_events(id).await.unwrap().len();
    let error = world
        .life
        .stop(&world.ana, stopped.clone(), origin())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::SessionInvalidTransition);
    assert_eq!(world.session(id).await, stopped);
    assert_eq!(world.store.session_events(id).await.unwrap().len(), history);
    let events = world.events(AuditKind::SessionStopped).await;
    let last = events.last().unwrap();
    assert_eq!(last.outcome, Outcome::Denied);
    assert_eq!(last.reason.as_deref(), Some("session.invalid_transition"));

    // T18: a delete takes the place of a stop.
    world.clock.advance(seconds(1));
    let again = world
        .life
        .resume(&world.ana, stopped, origin())
        .await
        .unwrap();
    let stopping = world.life.stop(&world.ana, again, origin()).await.unwrap();
    world
        .life
        .delete(&world.ana, stopping, origin())
        .await
        .unwrap();
    assert_eq!(world.session(id).await.state, SessionState::Deleting);
    assert_eq!(world.drive(id).await.state, SessionState::Deleted);
}

/// A record that changed since the caller read it is decided on again.
#[tokio::test]
async fn a_request_with_an_old_record_is_judged_by_the_new_one() {
    let world = World::new().await;
    let old = world.start().await;
    world.drive(old.id).await;
    let running = world.ready(old.id).await;
    assert_ne!(old.row_version, running.row_version);
    let stopping = world.life.stop(&world.ana, old.clone(), origin()).await;
    // The caller still saw `pending`, which no stop ends.
    assert_eq!(
        stopping.unwrap_err().code,
        ErrorCode::SessionOperationInProgress
    );
    let mut stale = running.clone();
    stale.row_version = 1;
    let stopping = world.life.stop(&world.ana, stale, origin()).await.unwrap();
    assert_eq!(stopping.state, SessionState::Stopping);
    // A stop and a delete at one moment: both hold, in one order.
    let (stop, delete) = tokio::join!(
        world.life.stop(&world.adm, running.clone(), origin()),
        world.life.delete(&world.ana, running, origin()),
    );
    assert!(stop.is_err() && delete.is_ok());
}

#[tokio::test]
async fn another_person_changes_nothing_and_an_administrator_is_named() {
    let world = World::new().await;
    let session = world.running().await;
    let ben = admitted("ben", false);
    world.add(&ben, 1003).await;
    let error = world
        .life
        .stop(&ben, session.clone(), origin())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::AccessDenied);
    let error = world
        .life
        .delete(&ben, session.clone(), origin())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::AccessDenied);
    let error = world
        .life
        .resume(&world.adm, session.clone(), origin())
        .await
        .unwrap_err();
    assert_eq!(
        error.code,
        ErrorCode::AccessDenied,
        "only the owner resumes"
    );
    let stopping = world
        .life
        .stop(&world.adm, session, origin())
        .await
        .unwrap();
    assert_eq!(stopping.reason.code, Reason::StopRequestedByAdministrator);
    let events = world.events(AuditKind::SessionStopped).await;
    let last = events.last().unwrap();
    assert_eq!(last.detail["owner"], json!(world.ana.caller.user));
    assert_eq!(last.actor.id, Some(world.adm.caller.user));
}

/// SIGN-08: an administrator whose sign-in or role ended after the request
/// was admitted ends nothing of another person. The own is not judged twice.
#[tokio::test]
async fn an_ended_administrator_ends_no_session_of_another() {
    let world = World::new().await;
    let theirs = world.running().await;
    let mut own = Vec::new();
    for _ in 0..2 {
        let start = world.life.start(&world.adm, request(), None, origin());
        own.push(start.await.unwrap());
    }
    let stop = async |session: &Session| {
        let session = world.session(session.id).await;
        world.life.stop(&world.adm, session, origin()).await
    };
    let delete = async |session: &Session| {
        let session = world.session(session.id).await;
        world.life.delete(&world.adm, session, origin()).await
    };
    let force = async |session: &Session| {
        let session = world.session(session.id).await;
        world.life.force_delete(&world.adm, session, origin()).await
    };
    let role = "DELETE FROM user_roles WHERE role = 'administrator';
         UPDATE sign_in_sessions SET roles = '[]'";
    let sign_in = "UPDATE sign_in_sessions SET ended_at = 1, end_reason = 'revocation'";
    let steps = [
        (role, ErrorCode::AccessDenied),
        (sign_in, ErrorCode::AuthSessionExpired),
    ];
    for (sql, code) in steps {
        world.store.seed(sql).await.unwrap();
        assert_eq!(stop(&theirs).await.unwrap_err().code, code);
        assert_eq!(delete(&theirs).await.unwrap_err().code, code);
        let kept = world.session(theirs.id).await;
        assert_eq!(kept.state, SessionState::Running);
        for kind in [AuditKind::SessionStopped, AuditKind::SessionDeleted] {
            let events = world.events(kind).await;
            let last = events.last().unwrap();
            assert_eq!(last.outcome, Outcome::Denied);
            assert_eq!(last.reason.as_deref(), Some(code.as_str()));
        }
    }
    delete(&own[0]).await.unwrap();

    // A forced delete needs the role, also for the own session.
    delete(&own[1]).await.unwrap();
    let failed = "UPDATE sessions SET intent_attempts = 1 WHERE state = 'deleting'";
    world.store.seed(failed).await.unwrap();
    let refused = force(&own[1]).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::AuthSessionExpired);
    let kept = world.session(own[1].id).await;
    assert_eq!(kept.state, SessionState::Deleting);
}

/// SOPS-01: a start that is repeated with its key starts nothing more.
#[tokio::test]
async fn a_repeated_start_gives_the_first_session() {
    let world = World::new().await;
    let repeat = |digest: &str| {
        Some(Repeatable {
            key: "one".to_owned(),
            request_digest: digest.to_owned(),
        })
    };
    let start = |digest| {
        world
            .life
            .start(&world.ana, request(), repeat(digest), origin())
    };
    let (first, second) = tokio::join!(start("a"), start("a"));
    let (first, second) = (first.unwrap(), second.unwrap());
    assert_eq!(first.id, second.id);
    let kept = world
        .life
        .repeated(&world.ana, &repeat("a").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept.answer["id"], json!(first.id));
    assert_eq!(kept.answer["state"], "pending");
    let other = start("b").await.unwrap_err();
    assert_eq!(other.code, ErrorCode::RequestIdempotencyConflict);
    assert_eq!(world.sessions().await.len(), 1);
}

/// DL-308, NT-SESS-05a: nothing is started for a person who was disabled.
#[tokio::test]
async fn a_disabled_owner_starts_nothing() {
    let world = World::new().await;
    let session = world.start().await;
    // The change of a user ends their sessions itself. This is what remains
    // where the two came at one moment.
    world
        .store
        .seed("UPDATE users SET disabled_at = 1 WHERE name = 'ana'")
        .await
        .unwrap();
    let failed = world.drive(session.id).await;
    assert_eq!(failed.reason.code, Reason::OwnerNotPermitted);
    assert_eq!(world.count("start"), 0);
    let open = world
        .life
        .resume_for_open(session.id, RequestId::new())
        .await;
    assert_eq!(open.unwrap_err().code, ErrorCode::SessionInvalidTransition);
}

/// Disabling a user ends what they have, without a call of the lifecycle.
#[tokio::test]
async fn the_sessions_of_a_disabled_user_are_stopped() {
    let world = World::new().await;
    let running = world.running().await;
    let ana = world.ana.caller.user;
    world
        .store
        .change_user(
            ana,
            None,
            UserChange::Disable { mapped: false },
            None,
            vec![],
            world.now(),
        )
        .await
        .unwrap();
    let stopping = world.session(running.id).await;
    assert_eq!(stopping.reason.code, Reason::StopRequestedByAdministrator);
    world.life.sweep().await.unwrap();
    assert!(lock(&world.life.working).contains_key(&running.id));
    assert_eq!(world.drive(running.id).await.state, SessionState::Stopped);
    let open = world.life.resume_for_open(running.id, RequestId::new());
    assert_eq!(open.await.unwrap_err().code, ErrorCode::AccessDenied);
}

/// The part of AT-SESS-04-6 that is here: the open flow resumes a stopped
/// session for its owner, and nothing else.
#[tokio::test]
async fn the_open_flow_resumes_only_what_is_stopped() {
    let world = World::new().await;
    let session = world.running().await;
    let resume = |id| world.life.resume_for_open(id, RequestId::new());
    assert!(resume(session.id).await.is_err());
    world
        .life
        .stop(&world.ana, session.clone(), origin())
        .await
        .unwrap();
    world.drive(session.id).await;
    world.clock.advance(seconds(1));
    resume(session.id).await.unwrap();
    let session = world.session(session.id).await;
    assert_eq!(
        (session.state, session.generation),
        (SessionState::Starting, 2)
    );
    let events = world.events(AuditKind::SessionResumed).await;
    assert_eq!(events[0].actor.id, Some(world.ana.caller.user));
}

/// A person who was signed out after the request was admitted starts and
/// resumes nothing.
#[tokio::test]
async fn an_ended_sign_in_starts_no_session() {
    let world = World::new().await;
    let stopped = world.running().await;
    let stop = world.life.stop(&world.ana, stopped.clone(), origin());
    stop.await.unwrap();
    let stopped = world.drive(stopped.id).await;
    assert_eq!(stopped.state, SessionState::Stopped);
    let ana = world.ana.caller.user;
    let end = world
        .store
        .end_sign_ins(ana, "sign_out".to_owned(), None, vec![], world.now());
    assert_eq!(end.await.unwrap(), 1);
    let started = world.life.start(&world.ana, request(), None, origin());
    assert_eq!(
        started.await.unwrap_err().code,
        ErrorCode::AuthSessionExpired
    );
    let resumed = world.life.resume(&world.ana, stopped.clone(), origin());
    assert_eq!(
        resumed.await.unwrap_err().code,
        ErrorCode::AuthSessionExpired
    );
    let page = Page {
        after: None,
        limit: 10,
    };
    let all = world.store.sessions(SessionFilter::default(), page).await;
    assert_eq!(all.unwrap(), [stopped]);
}

/// SOPS-04: two resumes that both found a place take one.
#[tokio::test]
async fn two_resumes_at_one_moment_take_one_place() {
    let world = World::with("[lifecycle]\nmax_active_per_user = 1\n").await;
    let mut stopped = Vec::new();
    for _ in 0..2 {
        let session = world.running().await;
        let stop = world.life.stop(&world.ana, session, origin()).await;
        stopped.push(world.drive(stop.unwrap().id).await);
    }
    let judged = world.count("validate");
    let counting = world.life.counting.lock().await;
    let both = async {
        while world.count("validate") < judged + 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        drop(counting);
    };
    let resume = |session: &Session| world.life.resume(&world.ana, session.clone(), origin());
    let (first, second, ()) = tokio::join!(resume(&stopped[0]), resume(&stopped[1]), both);
    let mut codes: Vec<_> = [first, second]
        .into_iter()
        .map(|r| r.err().map(|e| e.code))
        .collect();
    codes.sort_by_key(Option::is_some);
    assert_eq!(codes, [None, Some(ErrorCode::SessionLimitReached)]);
}

/// SIGN-14: where the Studio gives the ids, an account of this host with the
/// same name is no answer, and nobody is asked for one.
#[tokio::test]
async fn an_allocated_identity_is_not_looked_up_on_the_host() {
    use openseat_studio_types::kubernetes::identity::IdentityMode;
    let resolve = async |mode| {
        let world = World::tuned("", |config| {
            config.backends[0].kind = BackendKind::Kubernetes;
            config.backends[0].identity_mode = mode;
        });
        let world = world.await;
        let accounts = &world.life.parts.accounts;
        let found = accounts.resolve(world.ana.caller.user, "local", RequestId::new());
        found.await
    };
    let error = resolve(IdentityMode::Directory).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::IdentityNoAccount);
    let given = resolve(IdentityMode::Allocated).await.unwrap();
    assert_eq!((given.uid, &*given.name), (2_100_000_000, "ana"));
}
