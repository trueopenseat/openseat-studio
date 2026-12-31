//! The worker with a backend that fails, and the logs.

use super::*;
use crate::lifecycle::logs::LogQuery as Query;
use openseat_studio_types::agent::{ActivityReport, ExitReason};
use openseat_studio_types::api::LogSource;

fn whole(source: LogSource, generation: Option<u32>) -> Query {
    Query {
        source,
        generation,
        tail: 1000,
        since: None,
    }
}

fn texts(view: &openseat_studio_types::api::LogView) -> Vec<&str> {
    view.lines.iter().map(|l| l.text.as_str()).collect()
}

/// AT-SESS-05-6 and NT-SESS-02a.
#[tokio::test]
async fn a_start_that_keeps_failing_ends_in_its_limit_and_never_in_lost() {
    let world = World::new().await;
    world
        .host
        .fail("start", ErrorCode::LauncherStartFailed, None);
    let session = world.start().await;
    let during = async |span| {
        let now = world.work(session.id, span).await;
        world.pass().await;
        now
    };
    let starting = during(seconds(200)).await;
    assert_eq!(starting.state, SessionState::Starting);
    assert!(world.count("start") > 1);
    during(seconds(99)).await;
    assert_eq!(
        world.session(session.id).await.state,
        SessionState::Starting
    );
    let failed = during(seconds(1)).await;
    assert_eq!(failed.state, SessionState::Failed);
    assert_eq!(failed.reason.code, Reason::StartTimeout);
    assert!(failed.reason.detail.contains("launcher.start_failed"));
    assert!(world.events(AuditKind::SessionLost).await.is_empty());
    let events = world.events(AuditKind::SessionFailed).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].detail["reason"], "start_timeout");
}

/// AT-EXTN-03-2: a request that a program of the operator does not understand
/// is not sent again.
#[tokio::test]
async fn at_extn_03_2_what_a_backend_does_not_know_is_not_repeated() {
    let unknown =
        Error::of(ErrorCode::LauncherUnavailable).with("detail", "unknown_field: needs_shell");
    let world = World::new().await;
    let session = world.start().await;
    *lock(&world.script.refuses) = Some(("start", unknown));
    let mut progress = Progress::default();
    world.drive_with(session.id, &mut progress).await;
    // It would work now, and nobody asks.
    *lock(&world.script.refuses) = None;
    let Next::At(at) = world.drive_with(session.id, &mut progress).await else {
        panic!("the start goes on");
    };
    assert_eq!(at.since(world.now()), seconds(300));
    assert_eq!(world.count("start"), 0);
    world.clock.set(at);
    world.drive_with(session.id, &mut progress).await;
    let failed = world.session(session.id).await;
    assert_eq!(failed.reason.code, Reason::StartTimeout);
    assert!(failed.reason.detail.contains("launcher.unavailable"));
}

/// AT-EXTN-03-3: a restart of a program of the operator is audited once, and
/// what the ended process could do counts no more.
#[tokio::test]
async fn at_extn_03_3_a_restart_is_audited() {
    let world = World::new().await;
    world.start().await;
    let backend = world.config.backends[0].name.clone();
    assert!(lock(&world.life.capabilities).contains_key(&backend));
    let hearing = tokio::spawn(world.life.clone().hear_restarts());
    let restart = Restart {
        backend: backend.clone(),
        contract_version: Some(1),
        cause: "it sent an empty frame".into(),
    };
    let sender = lock(&world.script.restarts).clone().unwrap();
    sender.send(restart).unwrap();
    let kind = AuditKind::BackendExternalRestarted;
    for _ in 0..500 {
        if !world.events(kind).await.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    hearing.abort();
    let events = world.events(kind).await;
    let [event] = events.as_slice() else {
        panic!("{} events", events.len());
    };
    assert_eq!(event.subject.id.as_deref(), Some(&*backend));
    assert_eq!(event.detail["contract_version"], 1);
    assert_eq!(event.detail["cause"], "it sent an empty frame");
    assert!(!lock(&world.life.capabilities).contains_key(&backend));
}

/// The pauses between the calls are the ones of LIFE-06, also when somebody
/// wakes the worker.
#[tokio::test]
async fn a_backend_that_is_away_is_asked_less_and_less() {
    let world = World::new().await;
    world
        .host
        .fail("prepare_home", ErrorCode::LauncherUnavailable, None);
    let session = world.start().await;
    let mut progress = Progress::default();
    let began = world.now();
    let mut waits = Vec::new();
    for _ in 0..5 {
        let Next::At(at) = world.drive_with(session.id, &mut progress).await else {
            panic!("the start goes on");
        };
        world.drive_with(session.id, &mut progress).await;
        waits.push(at.since(world.now()).as_secs());
        world.clock.set(at);
    }
    assert_eq!(waits, [5, 10, 20, 40, 80]);
    assert_eq!(world.count("prepare_home"), 5);
    assert!(
        world
            .life
            .signals(&world.session(session.id).await)
            .backend_unreachable
    );
    world.host.heal("prepare_home");
    world.drive_with(session.id, &mut progress).await;
    assert_eq!(world.ready(session.id).await.state, SessionState::Running);
    assert_eq!(world.now().since(began), seconds(155));
}

/// AT-SESS-05-2 (a): the process ended while the session was starting.
#[tokio::test]
async fn an_object_that_ends_at_start_fails_the_session() {
    let world = World::new().await;
    let session = world.start().await;
    world.drive(session.id).await;
    world.host.exit(&session.handle.object_name(1), 3);
    world.pass().await;
    let failed = world.drive(session.id).await;
    assert_eq!(failed.reason.code, Reason::ObjectExited);
    assert!(failed.reason.detail.contains("exit code was 3"));
    assert_eq!(world.events(AuditKind::SessionFailed).await.len(), 1);
    // The object stays until its person decides.
    assert_eq!(world.objects().await.len(), 1);
}

#[tokio::test]
async fn an_agent_that_never_connects_fails_the_start() {
    let world = World::new().await;
    let session = world.start().await;
    let waiting = world.work(session.id, seconds(100)).await;
    assert_eq!(waiting.reason.code, Reason::WaitingForAgent);
    let failed = world.work(session.id, seconds(130)).await;
    assert_eq!(failed.reason.code, Reason::AgentNeverConnected);
}

/// NT-SESS-04a and LIFE-06: no answer of the backend is never "gone", in any
/// state.
#[tokio::test]
async fn an_unknown_status_ends_no_stop_and_no_start() {
    let world = World::new().await;
    let running = world.running().await;
    let starting = world.start().await;
    world.drive(starting.id).await;
    world.script.unknown.store(true, Ordering::SeqCst);

    // A stop is not finished on it.
    world
        .life
        .stop(&world.ana, running.clone(), origin())
        .await
        .unwrap();
    let stopping = world.work(running.id, seconds(20)).await;
    assert_eq!(stopping.state, SessionState::Stopping);
    let failed = world.work(running.id, seconds(100)).await;
    assert_eq!(failed.reason.code, Reason::StopTimeout);
    assert_ne!(
        world.row(&running, 1).await.status,
        ObjectRowStatus::Removed
    );
    // A start waits for it, and its limit ends it.
    let waiting = world.session(starting.id).await;
    assert_eq!(waiting.state, SessionState::Starting);
    // A delete tries again and again.
    world
        .life
        .delete(&world.ana, failed, origin())
        .await
        .unwrap();
    let deleting = world.work(running.id, seconds(60)).await;
    assert_eq!(deleting.state, SessionState::Deleting);
    assert!(deleting.intent_attempts >= 3);

    world.script.unknown.store(false, Ordering::SeqCst);
    let deleted = world.work(running.id, seconds(300)).await;
    assert_eq!(deleted.state, SessionState::Deleted);
    assert!(world.events(AuditKind::SessionLost).await.is_empty());
}

/// A stop that finds no recorded nonce asks the backend, and believes only a
/// complete listing.
#[tokio::test]
async fn a_stop_without_a_nonce_needs_a_complete_listing() {
    for mode in [ListingMode::Partial, ListingMode::Error] {
        let world = World::new().await;
        let session = world.start().await;
        world
            .life
            .step(session.id, &mut Progress::default())
            .await
            .unwrap();
        let row = world.row(&session, 1).await;
        let labels = Labels {
            installation_id: world.store.installation_id().await.unwrap(),
            session_id: session.id,
            generation: 1,
        };
        world.host.plant(&row.object_name, labels, row.start_mark);
        let from = world.now();
        world
            .host
            .incomplete_listing(from, from.plus(seconds(30)), mode);
        let session = world.session(session.id).await;
        world
            .life
            .stop(&world.ana, session.clone(), origin())
            .await
            .unwrap();
        let stopping = world.drive(session.id).await;
        assert_eq!(stopping.state, SessionState::Stopping, "{mode:?}");
        let stopped = world.work(session.id, seconds(60)).await;
        assert_eq!(stopped.state, SessionState::Stopped, "{mode:?}");
        assert!(world.objects().await.is_empty());
    }
}

/// It is enough that the listing is complete for the person of the session.
#[tokio::test]
async fn a_stop_without_a_nonce_waits_for_its_own_person_alone() {
    for (silent, state) in [
        ("adm", SessionState::Stopped),
        ("ana", SessionState::Stopping),
    ] {
        let world = World::new().await;
        let session = world.start().await;
        world
            .life
            .step(session.id, &mut Progress::default())
            .await
            .unwrap();
        world.host.incomplete_for(silent);
        let session = world.session(session.id).await;
        world
            .life
            .stop(&world.ana, session.clone(), origin())
            .await
            .unwrap();
        assert_eq!(world.drive(session.id).await.state, state, "{silent}");
        world.host.complete_listing();
        let stopped = world.work(session.id, seconds(60)).await;
        assert_eq!(stopped.state, SessionState::Stopped, "{silent}");
    }
}

/// SOPS-03: a refusal of the backend ends the stop, and the person tries
/// again.
#[tokio::test]
async fn a_stop_that_the_backend_refuses_can_be_repeated() {
    let world = World::new().await;
    let session = world.running().await;
    world
        .host
        .fail("stop", ErrorCode::LauncherStopFailed, Some(1));
    world
        .life
        .stop(&world.ana, session.clone(), origin())
        .await
        .unwrap();
    let failed = world.drive(session.id).await;
    assert_eq!(failed.reason.code, Reason::LauncherError);
    assert!(failed.reason.detail.contains("launcher.stop_failed"));
    world.life.stop(&world.ana, failed, origin()).await.unwrap();
    assert_eq!(world.drive(session.id).await.state, SessionState::Stopped);
}

/// AT-SESS-05-3 and AT-SESS-10-5.
#[tokio::test]
async fn idleness_changes_no_state() {
    let world = World::new().await;
    let session = world.running().await;
    let quiet = |at| {
        AgentFrame::Activity(ActivityReport {
            seq: 5,
            last_stream_activity_at: Some(world.now()),
            open_streams: 0,
            terminal_input_at: at,
            ssh_input_at: None,
            child_cpu_ms_delta: 0,
            established_connections: 0,
            cgroup_cpu_ms_delta: None,
            product_busy: None,
        })
    };
    world.life.judge_idleness().await.unwrap();
    let used = world.now();
    world.say(&session, quiet(Some(used))).await;
    for _ in 0..24 {
        world.clock.advance(seconds(3600));
        world.say(&session, quiet(Some(used))).await;
        world.life.check_contacts().await.unwrap();
        world.pass().await;
    }
    let after = world.session(session.id).await;
    assert_eq!(after, session);
    let signals = world.life.signals(&after);
    assert_eq!(signals.idle_since, Some(used));
    assert!(signals.agent_connected && !signals.backend_unreachable);
    // A clock that the session sets ahead counts as now.
    world
        .say(&session, quiet(Some(world.now().plus(seconds(900)))))
        .await;
    assert_eq!(world.life.signals(&after).idle_since, Some(world.now()));
}

/// AT-SESS-06-1.
#[tokio::test]
async fn the_start_up_log_outlives_its_object() {
    let world = World::new().await;
    let session = world.start().await;
    world.drive(session.id).await;
    let name = session.handle.object_name(1);
    let ten: Vec<String> = (1..=10).map(|n| format!("line {n}")).collect();
    let ten: Vec<&str> = ten.iter().map(String::as_str).collect();
    world.host.log_lines(&name, &ten);
    world.host.exit(&name, 1);
    let failed = world.drive(session.id).await;
    assert_eq!(failed.reason.code, Reason::ObjectExited);
    let first = world
        .life
        .logs(&failed, whole(LogSource::Startup, None))
        .await
        .unwrap();
    assert!(first.object_present && first.note.is_none());

    let resumed = world
        .life
        .resume(&world.ana, failed, origin())
        .await
        .unwrap();
    world.drive(resumed.id).await;
    let resumed = world.ready(resumed.id).await;
    world.passes(seconds(360)).await;
    assert_eq!(world.objects().await.len(), 1);
    let query = whole(LogSource::Startup, Some(1));
    let view = world.life.logs(&resumed, query).await.unwrap();
    let lines = texts(&view);
    assert_eq!(lines.iter().filter(|l| l.starts_with("line ")).count(), 10);
    assert!(!view.object_present);
    assert!(view.note.unwrap().contains("does not exist any more"));
    let runtime = whole(LogSource::Runtime, Some(1));
    let runtime = world.life.logs(&resumed, runtime).await.unwrap();
    assert!(runtime.lines.is_empty() && runtime.note.is_some());

    let few = Query {
        tail: 2,
        ..whole(LogSource::Startup, Some(1))
    };
    let few = world.life.logs(&resumed, few).await.unwrap();
    assert!(few.lines.len() == 2 && few.truncated);
    for generation in [0, 3] {
        let none = whole(LogSource::Startup, Some(generation));
        let error = world.life.logs(&resumed, none).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::RequestInvalid);
    }
}

/// The part of AT-SESS-06-4 that is here: what the agent said is in the
/// stored log, with the exit code, and nobody reads the product's output
/// without the agent.
#[tokio::test]
async fn the_start_up_log_tells_how_the_product_ended() {
    let world = World::new().await;
    let session = world.start().await;
    world.drive(session.id).await;
    world.connect(&session).await;
    let secret = format!("oss_agl_{}", "k".repeat(43));
    world
        .say(&session, agent_line(&format!("starting {secret}")))
        .await;
    world.say(&session, exit(7)).await;
    let failed = world.session(session.id).await;
    assert_eq!(failed.reason.code, Reason::ProductExited);
    // What comes after the end of the start is not kept.
    world.say(&session, agent_line("late")).await;
    let view = world
        .life
        .logs(&failed, whole(LogSource::Startup, None))
        .await
        .unwrap();
    let lines = texts(&view);
    assert!(lines.contains(&"starting [masked]"));
    assert!(lines.iter().any(|l| l.contains("exit code was 7")));
    assert!(!lines.contains(&"late"));

    world.life.disconnected(session.id, 1).await.unwrap();
    let runtime = world
        .life
        .logs(&failed, whole(LogSource::Runtime, None))
        .await
        .unwrap();
    assert!(runtime.lines.is_empty() && runtime.object_present);
    assert!(runtime.note.unwrap().contains("agent"));
    world
        .host
        .log_lines(&session.handle.object_name(1), &["agent says"]);
    let agent = world
        .life
        .logs(&failed, whole(LogSource::Agent, None))
        .await
        .unwrap();
    assert_eq!(texts(&agent), ["agent says"]);
}

/// The size of the stored log, and a restart in the middle of a start.
#[tokio::test]
async fn the_start_up_log_is_cut_and_goes_on_after_a_restart() {
    let mut world = World::with("[lifecycle]\nstartup_log_bytes = \"4KiB\"\n").await;
    let session = world.start().await;
    world.drive(session.id).await;
    let name = session.handle.object_name(1);
    world.host.log_lines(&name, &["from the host"]);
    world.connect(&session).await;
    world.say(&session, agent_line("before")).await;
    world.drive(session.id).await;
    world.restart(seconds(1)).await;
    world.connect(&session).await;
    world.say(&session, agent_line("after")).await;
    world.drive(session.id).await;
    let query = whole(LogSource::Startup, None);
    let now = world.session(session.id).await;
    let view = world.life.logs(&now, query).await.unwrap();
    assert!(!view.truncated);
    let mut lines = texts(&view);
    lines.sort_unstable();
    assert_eq!(lines, ["after", "before", "from the host"]);
    world.say(&session, agent_line(&"x".repeat(4000))).await;
    world.say(&session, agent_line(&"y".repeat(90))).await;
    let view = world.life.logs(&now, query).await.unwrap();
    assert!(view.truncated);
    assert_eq!(view.lines.last().unwrap().text.len(), 90);
    let size: usize = view.lines.iter().map(|l| l.text.len() + 1).sum();
    assert!(size <= 4096);
}

#[tokio::test]
async fn a_product_that_is_never_ready_ends_the_start() {
    let world = World::new().await;
    let session = world.start().await;
    world.drive(session.id).await;
    world.connect(&session).await;
    let frame = AgentFrame::Exit(ExitReport {
        seq: 2,
        code: None,
        signal: None,
        reason: Some(ExitReason::ReadinessTimeout),
    });
    world.say(&session, frame).await;
    let failed = world.session(session.id).await;
    assert_eq!(failed.state, SessionState::Failed);
    assert_eq!(failed.reason, plain(Reason::StartTimeout));
}

/// A backend that says "deleted" is asked whether the object is gone, before
/// anybody says that the session has stopped.
#[tokio::test]
async fn an_object_that_stays_after_its_deletion_ends_no_stop() {
    let world = World::new().await;
    let session = world.running().await;
    world.script.keeps.store(true, Ordering::SeqCst);
    world
        .life
        .stop(&world.ana, session.clone(), origin())
        .await
        .unwrap();
    let failed = world.drive(session.id).await;
    assert_eq!(failed.state, SessionState::Failed);
    assert_eq!(failed.reason.code, Reason::LauncherError);
    assert_eq!(world.objects().await.len(), 1);
    let row = world.row(&session, 1).await;
    assert_ne!(row.status, ObjectRowStatus::Removed);
    world.script.keeps.store(false, Ordering::SeqCst);
    world.life.stop(&world.ana, failed, origin()).await.unwrap();
    assert_eq!(world.drive(session.id).await.state, SessionState::Stopped);
}

/// A stop that comes while a call of the start is in flight ends the start
/// after that call.
#[tokio::test]
async fn a_stop_during_a_start_begins_no_other_call_of_the_start() {
    // After the home is there.
    let world = World::new().await;
    let session = world.start().await;
    world.script.stop_after(1);
    let stop = async {
        world.script.reached.notified().await;
        let now = world.session(session.id).await;
        world.life.stop(&world.ana, now, origin()).await.unwrap();
        world.script.free();
        world.script.go_on.notify_one();
    };
    let (stopped, ()) = tokio::join!(world.drive(session.id), stop);
    assert_eq!(stopped.state, SessionState::Stopped);
    assert_eq!(world.count("prepare_home"), 1);
    assert_eq!(world.count("start"), 0);
}

/// DL-381: `start` brings the material itself. A call before it could give
/// new material to an object that `start` then refuses.
#[tokio::test]
async fn a_start_gives_its_material_to_start_alone() {
    let world = World::new().await;
    world
        .host
        .fail("start", ErrorCode::LauncherStartFailed, Some(2));
    let session = world.start().await;
    world.work(session.id, seconds(60)).await;
    assert_eq!(world.count("start"), 3);
    assert_eq!(world.count("agent_bootstrap"), 0);
    assert_eq!(
        world.host.delivered(&session.handle.object_name(1)),
        Some(1)
    );
    let running = world.ready(session.id).await;
    assert_eq!(running.state, SessionState::Running);
}

/// DL-368: the helper has no access to the store, so its refusal of an
/// account is stored here, once, with the step that refused.
#[tokio::test]
async fn a_refusal_of_the_helper_is_stored() {
    let step = Error::of(ErrorCode::IdentityUidRefused)
        .with("step", "uid in operator range")
        .with("uid_is", "below min_uid");
    let malformed = openseat_studio_types::helper::bad_request("profile");
    for (operation, error, kind) in [
        ("prepare_home", step.clone(), AuditKind::IdentityRefused),
        ("start", step, AuditKind::IdentityRefused),
        ("start", malformed, AuditKind::HelperRefused),
    ] {
        let world = World::new().await;
        *lock(&world.script.refuses) = Some((operation, error.clone()));
        let session = world.start().await;
        let failed = world.work(session.id, seconds(301)).await;
        assert_eq!(failed.state, SessionState::Failed);
        let events = world.events(kind).await;
        assert_eq!(events.len(), 1, "{operation}");
        let event = &events[0];
        assert_eq!(event.actor, Actor::user(world.ana.caller.user));
        let subject = world.ana.caller.user.to_string();
        assert_eq!(event.subject.id.as_ref(), Some(&subject));
        assert_eq!(event.outcome, Outcome::Denied);
        assert_eq!(event.reason.as_deref(), Some(error.code.as_str()));
        assert_eq!(event.detail["session"], session.id.to_string());
        assert_eq!(event.detail["backend"], "local");
        for (member, value) in &error.detail {
            assert_eq!(&event.detail[member], value);
        }
    }

    // A failure is no refusal.
    let world = World::new().await;
    let failure = Error::of(ErrorCode::LauncherUnavailable);
    *lock(&world.script.refuses) = Some(("prepare_home", failure));
    let session = world.start().await;
    world.work(session.id, seconds(301)).await;
    for kind in [AuditKind::IdentityRefused, AuditKind::HelperRefused] {
        assert!(world.events(kind).await.is_empty());
    }
}

/// DL-368: a stop or a delete that the helper refuses names no account. A
/// delete is tried again for ever, and one refusal is one event.
#[tokio::test]
async fn a_refused_end_of_a_session_is_stored_once() {
    let world = World::new().await;
    let session = world.running().await;
    let malformed = openseat_studio_types::helper::bad_request("operation");
    *lock(&world.script.refuses) = Some(("stop", malformed));
    let deleting = world.life.delete(&world.ana, session, origin()).await;
    deleting.unwrap();
    world.work(world.sessions().await[0].id, seconds(600)).await;
    let events = world.events(AuditKind::HelperRefused).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].subject.id, None);
}

/// DL-368: a home that the helper made is stored, and one that was there is
/// not.
#[tokio::test]
async fn a_home_that_was_made_is_stored() {
    let world = World::new().await;
    let session = world.running().await;
    let homes = async || world.events(AuditKind::HelperHomeCreated).await;
    let events = homes().await;
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.outcome, Outcome::Success);
    assert_eq!(event.actor, Actor::user(world.ana.caller.user));
    assert_eq!(
        serde_json::Value::Object(event.detail.clone()),
        serde_json::json!({
            "backend": "local", "session": session.id.to_string(),
            "uid": 1001, "name": "ana", "mode": "0700",
        })
    );
    let stopping = world.life.stop(&world.ana, session.clone(), origin()).await;
    stopping.unwrap();
    let stopped = world.drive(session.id).await;
    let resumed = world.life.resume(&world.ana, stopped, origin()).await;
    world.drive(resumed.unwrap().id).await;
    assert_eq!(world.count("prepare_home"), 2);
    assert_eq!(homes().await.len(), 1);
}

/// The limits of a state and the pauses last as long as they should when the
/// clock of the host is set back while they run.
#[tokio::test]
async fn a_clock_that_is_set_back_makes_no_limit_longer() {
    let world = World::new().await;
    let back = seconds(24 * 3600);
    let waits = async |id, progress: &mut Progress, during: Duration| {
        let end = world.now().plus(during);
        while let Next::At(at) = world.drive_with(id, progress).await {
            if at > end {
                break;
            }
            let wait = at.since(world.now()).max(Duration::from_millis(1));
            world.clock.advance(wait);
        }
        world.clock.set(world.now().max(end));
        world.drive_with(id, progress).await;
        world.session(id).await
    };
    // A start whose backend is away.
    world
        .host
        .fail("prepare_home", ErrorCode::LauncherUnavailable, None);
    let start = world.start().await;
    let mut progress = Progress::default();
    // The tries are at 0, 5, 15, 35, 75 and 155 seconds.
    waits(start.id, &mut progress, seconds(100)).await;
    world.clock.set(world.now().minus(back));
    let calls = world.count("prepare_home");
    let starting = waits(start.id, &mut progress, seconds(199)).await;
    assert_eq!(starting.state, SessionState::Starting);
    assert!(world.count("prepare_home") > calls);
    let failed = waits(start.id, &mut progress, seconds(1)).await;
    assert_eq!(failed.reason.code, Reason::StartTimeout);
    world.host.heal("prepare_home");

    // A stop, and a worker that begins anew after the clock was set back.
    let session = world.running().await;
    world
        .host
        .fail("stop", ErrorCode::LauncherUnavailable, None);
    world
        .life
        .stop(&world.ana, session.clone(), origin())
        .await
        .unwrap();
    world.clock.set(world.now().minus(back));
    let mut progress = Progress::default();
    let stopping = waits(session.id, &mut progress, seconds(119)).await;
    assert_eq!(stopping.state, SessionState::Stopping);
    let failed = waits(session.id, &mut progress, seconds(1)).await;
    assert_eq!(failed.reason.code, Reason::StopTimeout);
}

/// The grace of an agent that is away, and the one of an object that is
/// missing, after the clock was set back.
#[tokio::test]
async fn a_clock_that_is_set_back_makes_no_grace_longer() {
    let world = World::new().await;
    let silent = world.running().await;
    let missing = world.running().await;
    world.life.disconnected(silent.id, 1).await.unwrap();
    world.host.vanish(&missing.handle.object_name(1));
    world.pass().await;
    world.clock.set(world.now().minus(seconds(24 * 3600)));
    world.life.check_contacts().await.unwrap();
    world.pass().await;
    assert_eq!(world.session(silent.id).await, silent);
    assert_eq!(world.session(missing.id).await, missing);
    world.clock.advance(seconds(60));
    world.pass().await;
    assert_eq!(world.session(missing.id).await.state, SessionState::Lost);
    world.clock.advance(seconds(60));
    world.life.check_contacts().await.unwrap();
    let failed = world.session(silent.id).await;
    assert_eq!(failed.reason.code, Reason::AgentUnreachable);
}
