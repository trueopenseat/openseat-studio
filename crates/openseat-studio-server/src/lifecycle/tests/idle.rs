//! The idle policy (part 53).

use super::*;
use openseat_studio_proxy::Activity as _;
use openseat_studio_types::agent::ActivityReport;
use openseat_studio_types::api::PolicyCause::{Idle, Lifetime};
use openseat_studio_types::api::{PolicyCause, PolicyWarning};
use openseat_studio_types::audit::ActorKind;
use openseat_studio_types::session::Session;

const HOUR: u64 = 3600;
const TWO_HOURS: &str = "[idle]\nidle_timeout = \"2h\"";

/// What an agent sees of a session that rests, with a client connected.
fn rest() -> ActivityReport {
    ActivityReport {
        seq: 5,
        last_stream_activity_at: None,
        open_streams: 3,
        terminal_input_at: None,
        ssh_input_at: None,
        child_cpu_ms_delta: 0,
        established_connections: 2,
        cgroup_cpu_ms_delta: Some(100),
        product_busy: None,
    }
}

/// The same on a backend that cannot read the processor time.
fn untold() -> ActivityReport {
    ActivityReport {
        cgroup_cpu_ms_delta: None,
        ..rest()
    }
}

/// More than 5 % of one processor in the 30 s of a report.
fn works() -> ActivityReport {
    ActivityReport {
        cgroup_cpu_ms_delta: Some(1501),
        ..rest()
    }
}

impl World {
    async fn judge(&self) {
        self.life.judge_idleness().await.unwrap();
    }

    /// Time goes by: a report and a judgement each half minute.
    async fn go(&self, session: &Session, during: u64, report: &ActivityReport) {
        assert_eq!(during % 30, 0);
        for _ in 0..during / 30 {
            self.clock.advance(seconds(30));
            self.say(session, AgentFrame::Activity(report.clone()))
                .await;
            self.judge().await;
        }
    }

    /// A session that runs and is watched.
    async fn watched(&self) -> Session {
        let session = self.running().await;
        self.judge().await;
        session
    }

    async fn leave(&self, session: &Session) {
        let gone = self.life.disconnected(session.id, session.generation);
        gone.await.unwrap();
    }

    async fn state(&self, session: &Session) -> SessionState {
        self.session(session.id).await.state
    }

    fn warnings(&self, session: &Session) -> Vec<PolicyWarning> {
        self.life.signals(session).warnings
    }

    /// The cause and the deadline of each warning in the log.
    async fn warned(&self) -> Vec<(String, String, bool)> {
        let events = self.events(AuditKind::SessionWarned).await;
        let of = |e: &AuditEvent, name: &str| e.detail[name].as_str().unwrap().to_owned();
        events
            .iter()
            .map(|e| {
                assert_eq!(e.actor, Actor::SYSTEM);
                assert_eq!(of(e, "session_type"), "terminal");
                let only = e.detail.get("warn_only").map(|v| v.as_bool().unwrap());
                assert_ne!(only, Some(false));
                (of(e, "policy_cause"), of(e, "deadline"), only.is_some())
            })
            .collect()
    }

    /// The session was stopped once, by the policy for this cause.
    async fn stopped_by(&self, session: &Session, cause: PolicyCause) {
        let now = self.session(session.id).await;
        assert_eq!(now.state, SessionState::Stopping);
        assert_eq!(now.reason.code, Reason::StopRequestedByPolicy);
        let events = self.events(AuditKind::SessionStopped).await;
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].actor.kind, ActorKind::Policy);
        assert_eq!(events[0].detail["policy_cause"], cause.as_str());
        assert_eq!(events[0].detail["reason"], "stop_requested_by_policy");
        assert_eq!(self.drive(session.id).await.state, SessionState::Stopped);
    }

    async fn keep(&self, who: &Admitted, session: &Session) -> Result<Session> {
        self.life.keep_alive(who, session.clone(), origin()).await
    }

    /// A definition that stands for the type `terminal` from now on.
    async fn define(&mut self, change: impl FnOnce(String) -> String) {
        let types = self.dir.join("types");
        std::fs::create_dir_all(&types).unwrap();
        let text = openseat_studio_types::session_type::BUILT_IN
            .iter()
            .find(|(name, _)| *name == "terminal")
            .unwrap()
            .1;
        std::fs::write(types.join("terminal.toml"), change(text.to_owned())).unwrap();
        self.fresh().await;
        self.begin().await;
        self.pass().await;
    }
}

fn refused<T: std::fmt::Debug>(answer: Result<T>) {
    let error = answer.unwrap_err();
    assert_eq!(error.code, ErrorCode::SessionKeepAliveRefused);
    assert_eq!(error.http_status(), 409);
}

/// AT-SESS-10-1, and the first half of AT-SESS-09-3: a client that is only
/// connected keeps nothing.
#[tokio::test]
async fn at_sess_10_1_a_warning_and_then_the_stop() {
    let world = World::with(TWO_HOURS).await;
    let session = world.watched().await;
    let deadline = world.now().plus(seconds(2 * HOUR));
    let mut open = rest();
    for _ in 0..114 {
        // Its streams move all the time, by the heartbeats of the product.
        open.last_stream_activity_at = Some(world.now());
        world.go(&session, 60, &open).await;
    }
    assert_eq!(world.warnings(&session), []);
    world.go(&session, 60, &open).await;
    let warning = PolicyWarning {
        policy_cause: Idle,
        deadline,
        warn_only: false,
        held_by: None,
        keep_alives_left: Some(3),
    };
    assert_eq!(world.warnings(&session), [warning]);
    world.go(&session, 270, &open).await;
    assert_eq!(world.state(&session).await, SessionState::Running);
    assert!(world.events(AuditKind::SessionStopped).await.is_empty());
    world.go(&session, 30, &open).await;
    let once = [("idle".to_owned(), deadline.to_string(), false)];
    assert_eq!(world.warned().await, once);
    world.stopped_by(&session, Idle).await;
    // The policy is done with it.
    world.clock.advance(seconds(24 * HOUR));
    world.judge().await;
    assert_eq!(world.state(&session).await, SessionState::Stopped);
    assert_eq!(world.warnings(&world.session(session.id).await), []);
}

/// AT-SESS-09-3, the second half: input through the proxy and in a terminal
/// moves the idle clock and clears the warning.
#[tokio::test]
async fn at_sess_09_3_input_moves_the_idle_clock() {
    let world = World::with(TWO_HOURS).await;
    let session = world.watched().await;
    world.go(&session, 2 * HOUR - 60, &rest()).await;
    assert_eq!(world.warnings(&session).len(), 1);
    // Of an older generation, or of a session that nobody knows: nothing.
    world.life.user_input(session.id, session.generation + 1);
    world.life.user_input(SessionId::new(), 1);
    assert_eq!(world.warnings(&session).len(), 1);
    world.life.user_input(session.id, session.generation);
    let typed = world.now();
    let signals = world.life.signals(&session);
    assert_eq!(signals.warnings, []);
    assert_eq!(signals.last_activity_at, Some(typed));
    assert_eq!(signals.idle_since, Some(typed));

    world.go(&session, 2 * HOUR - 60, &rest()).await;
    assert_eq!(world.warnings(&session).len(), 1);
    let mut report = rest();
    report.terminal_input_at = Some(world.now().plus(seconds(20)));
    world.go(&session, 30, &report).await;
    assert_eq!(world.warnings(&session), []);
    let signals = world.life.signals(&session);
    assert_eq!(signals.last_activity_at, report.terminal_input_at);
    // The same time again is no new input.
    world.go(&session, 2 * HOUR - 60, &report).await;
    assert_eq!(world.warnings(&session).len(), 1);
    world.go(&session, 60, &report).await;
    world.stopped_by(&session, Idle).await;
    assert_eq!(world.warned().await.len(), 3);
}

/// AT-SSHX-01-15, the part of the server: work over SSH moves the idle clock
/// whatever the type hears, and without it the session is stopped.
#[tokio::test]
async fn at_sshx_01_15_work_over_ssh_counts_for_every_type() {
    let signals = |text: &str| {
        let from = text.find("\nsignals = [").unwrap();
        let to = from + text[from..].find(']').unwrap() + 1;
        text[from..to].to_owned()
    };
    for (name, text) in openseat_studio_types::session_type::BUILT_IN {
        let mut world = World::with(TWO_HOURS).await;
        world
            .define(|own| own.replace(&signals(&own), &signals(text)))
            .await;
        let session = world.watched().await;
        let mut report = rest();
        for _ in 0..12 {
            report.ssh_input_at = Some(world.now());
            world.go(&session, HOUR, &report).await;
            assert_eq!(world.warnings(&session), [], "{name}");
        }
        let signals = world.life.signals(&session);
        assert_eq!(
            signals.last_activity_at,
            Some(report.ssh_input_at.unwrap().max(session.created_at)),
            "{name}"
        );
        // From now on the connection is only open.
        world.go(&session, HOUR - 300, &report).await;
        assert_eq!(world.warnings(&session).len(), 1, "{name}");
        world.go(&session, 270, &report).await;
        assert_eq!(world.state(&session).await, SessionState::Running, "{name}");
        world.go(&session, 30, &report).await;
        world.stopped_by(&session, Idle).await;
        assert_eq!(world.warned().await.len(), 1, "{name}");
    }
}

/// Input in the first seconds counts, before anything was judged.
#[tokio::test]
async fn the_first_input_counts() {
    let world = World::with(TWO_HOURS).await;
    let session = world.running().await;
    world.clock.advance(seconds(3));
    world.life.user_input(session.id, session.generation);
    let signals = world.life.signals(&session);
    assert_eq!(signals.last_activity_at, Some(world.now()));
}

/// AT-SESS-09-1, with the busy probe of a product: silent work holds the
/// stop off for as long as it runs, and a whole warning follows it.
#[tokio::test]
async fn at_sess_09_1_silent_work_of_a_product_is_not_stopped() {
    let mut world = World::with(TWO_HOURS).await;
    world
        .define(|text| {
            text.replace(
                "\"cgroup_cpu\"]",
                "\"cgroup_cpu\", \"kernel_busy\"]\n[activity.busy_probe]\npath = \"/api/kernels\"\nrule = \"any_kernel_busy\"",
            )
        })
        .await;
    let session = world.watched().await;
    let mut busy = rest();
    busy.product_busy = Some(true);
    world.go(&session, 3 * HOUR, &busy).await;
    assert_eq!(world.state(&session).await, SessionState::Running);
    assert_eq!(world.warned().await.len(), 1);
    let held = world.warnings(&session);
    assert_eq!(held[0].held_by.as_deref(), Some("kernel_busy"));
    // Work is never the clock.
    assert_eq!(world.life.signals(&session).last_activity_at, None);

    busy.product_busy = Some(false);
    world.go(&session, 30, &busy).await;
    // The report of this half minute says that it rests.
    let again = world.warned().await;
    assert_eq!(again.len(), 2);
    assert_eq!(again[1].1, world.now().plus(seconds(300)).to_string());
    world.go(&session, 270, &busy).await;
    assert_eq!(world.state(&session).await, SessionState::Running);
    world.go(&session, 30, &busy).await;
    world.stopped_by(&session, Idle).await;
}

/// AT-SESS-09-2: the processor time of the whole session.
#[tokio::test]
async fn at_sess_09_2_a_silent_command_is_held_by_the_processor_time() {
    let world = World::with(TWO_HOURS).await;
    let session = world.watched().await;
    world.go(&session, 3 * HOUR, &works()).await;
    assert_eq!(world.state(&session).await, SessionState::Running);
    let held = &world.warnings(&session)[0];
    assert_eq!(held.held_by.as_deref(), Some("cgroup_cpu"));
    world.go(&session, 60, &rest()).await;
    assert_eq!(world.warnings(&session)[0].held_by, None);
    // It comes back within the new lead, only for one report between two
    // judgements, and holds the stop off again.
    world.clock.advance(seconds(10));
    world.say(&session, AgentFrame::Activity(works())).await;
    world.clock.advance(seconds(10));
    world.say(&session, AgentFrame::Activity(rest())).await;
    world.go(&session, 30, &rest()).await;
    assert_eq!(
        world.warnings(&session)[0].held_by.as_deref(),
        Some("cgroup_cpu")
    );
    world.go(&session, 30, &rest()).await;
    assert_eq!(world.warned().await.len(), 3);
    world.go(&session, 270, &rest()).await;
    assert_eq!(world.state(&session).await, SessionState::Running);
    world.go(&session, 30, &rest()).await;
    world.stopped_by(&session, Idle).await;
}

/// The threshold is of one processor and has to be passed.
#[tokio::test]
async fn a_little_processor_time_holds_nothing() {
    let world = World::with(TWO_HOURS).await;
    let session = world.watched().await;
    let mut report = rest();
    report.cgroup_cpu_ms_delta = Some(1500);
    report.child_cpu_ms_delta = 30_000;
    // The type has no busy state, so nobody asks for it.
    report.product_busy = Some(true);
    world.go(&session, 2 * HOUR, &report).await;
    world.stopped_by(&session, Idle).await;
}

/// AT-SESS-09-4: each limit by itself, of the preset, of the type, of all.
#[tokio::test]
async fn at_sess_09_4_each_limit_has_its_own_place() {
    let more = r#"
[[presets]]
name = "plain"
base = "team-host"
session_types = ["terminal"]
resource_profiles = ["small"]
[idle]
idle_timeout = "2h"
max_lifetime = "12h""#;
    let mut world = World::tuned(more, |config| {
        config.presets[0].max_lifetime = Some(openseat_studio_types::units::Duration::hours(3));
    })
    .await;
    let session = world.start().await;
    let limits = |world: &World, preset: &str| {
        let mut spec = session.spec.clone();
        spec.environment = Environment::Preset {
            name: preset.to_owned(),
        };
        world.life.parts.catalogue.limits(&spec, None)
    };
    let hours = |idle, lifetime| Limits {
        idle: Some(seconds(idle * HOUR)),
        lifetime: Some(seconds(lifetime * HOUR)),
    };
    assert_eq!(limits(&world, "team"), hours(2, 3));
    assert_eq!(limits(&world, "plain"), hours(2, 12));
    world
        .define(|text| format!("{text}\n[idle]\nidle_timeout = \"1h\"\n"))
        .await;
    assert_eq!(limits(&world, "team"), hours(1, 3));
    assert_eq!(limits(&world, "plain"), hours(1, 12));
}

/// AT-SESS-09-5: no signal of work is no word that nothing works.
#[tokio::test]
async fn at_sess_09_5_without_a_busy_signal_it_is_only_warned() {
    let world = World::with(TWO_HOURS).await;
    let session = world.watched().await;
    let deadline = world.now().plus(seconds(2 * HOUR));
    world.go(&session, 26 * HOUR, &untold()).await;
    assert_eq!(world.state(&session).await, SessionState::Running);
    let once = [("idle".to_owned(), deadline.to_string(), true)];
    assert_eq!(world.warned().await, once);
    let warning = &world.warnings(&session)[0];
    assert!(warning.warn_only);
    assert_eq!(warning.deadline, deadline);
    // The signal comes, and with it a whole warning before the stop.
    world.go(&session, 300, &rest()).await;
    assert!(!world.warnings(&session)[0].warn_only);
    assert_eq!(world.state(&session).await, SessionState::Running);
    world.go(&session, 30, &rest()).await;
    assert_eq!(world.warned().await.len(), 2);
    world.stopped_by(&session, Idle).await;
}

/// Reports that stopped coming say nothing any more, also when they said
/// that the session rests.
#[tokio::test]
async fn an_old_report_stops_nothing() {
    let world = World::with(TWO_HOURS).await;
    let session = world.watched().await;
    world.go(&session, 2 * HOUR - 60, &rest()).await;
    world.leave(&session).await;
    for _ in 0..240 {
        world.clock.advance(seconds(30));
        world.judge().await;
    }
    assert_eq!(world.state(&session).await, SessionState::Running);
    assert!(world.warnings(&session)[0].warn_only);
    // The agent is back.
    world.connect(&session).await;
    world.go(&session, 300, &rest()).await;
    assert_eq!(world.state(&session).await, SessionState::Running);
    world.go(&session, 30, &rest()).await;
    world.stopped_by(&session, Idle).await;
}

/// AT-SESS-09-6: a deadline that passed while the server was away stops
/// nothing, and input in one session keeps no other.
#[tokio::test]
async fn at_sess_09_6_an_outage_stops_nothing() {
    let mut world = World::with(TWO_HOURS).await;
    let first = world.watched().await;
    let second = world.running().await;
    world.go(&first, HOUR, &rest()).await;
    world.restart(seconds(24 * HOUR)).await;
    world.pass().await;
    world.judge().await;
    world.connect(&first).await;
    world.connect(&second).await;
    let back = world.now();
    assert_eq!(world.warnings(&first), []);
    for _ in 0..240 {
        world.clock.advance(seconds(30));
        world.life.user_input(second.id, second.generation);
        for session in [&first, &second] {
            assert_eq!(world.state(session).await, SessionState::Running);
            world.say(session, AgentFrame::Activity(rest())).await;
        }
        world.judge().await;
    }
    let once = [(
        "idle".to_owned(),
        back.plus(seconds(2 * HOUR)).to_string(),
        false,
    )];
    assert_eq!(world.warned().await, once);
    world.stopped_by(&first, Idle).await;
    assert_eq!(world.state(&second).await, SessionState::Running);
    assert_eq!(world.warnings(&second), []);
}

/// AT-SESS-10-2 and AT-SESS-10-3.
#[tokio::test]
async fn at_sess_10_2_the_owner_keeps_it_three_times() {
    let world = World::with("[idle]\nidle_timeout = \"2h\"\nmax_lifetime = \"12h\"").await;
    let ben = admitted("ben", false);
    world.add(&ben, 1003).await;
    let session = world.watched().await;
    // No warning stands.
    refused(world.keep(&world.ana, &session).await);
    let mut deadline = world.now().plus(seconds(2 * HOUR));
    world.go(&session, 2 * HOUR - 300, &rest()).await;
    refused(world.keep(&ben, &session).await);
    refused(world.keep(&world.adm, &session).await);
    assert_eq!(world.warnings(&session)[0].deadline, deadline);
    for left in [2, 1, 0] {
        world.keep(&world.ana, &session).await.unwrap();
        deadline = deadline.plus(seconds(HOUR));
        assert_eq!(world.warnings(&session), []);
        // Twice is not allowed: the warning is gone.
        refused(world.keep(&world.ana, &session).await);
        world.go(&session, HOUR, &rest()).await;
        let warning = &world.warnings(&session)[0];
        assert_eq!(warning.deadline, deadline);
        assert_eq!(warning.keep_alives_left, Some(left));
        let kept = world.events(AuditKind::SessionKeepAliveGranted).await;
        let kept = kept.iter().rfind(|e| e.outcome == Outcome::Success);
        let kept = &kept.unwrap().detail;
        assert_eq!(kept["keep_alive_until"], deadline.to_string());
        assert_eq!(kept["policy_cause"], "idle");
        assert_eq!(kept["session_type"], "terminal");
    }
    refused(world.keep(&world.ana, &session).await);
    let events = world.events(AuditKind::SessionKeepAliveGranted).await;
    let denied: Vec<_> = events
        .iter()
        .filter(|e| e.outcome == Outcome::Denied)
        .collect();
    assert_eq!(denied.len(), 7);
    for event in denied {
        assert_eq!(event.reason.as_deref(), Some("session.keep_alive_refused"));
        assert!(!event.detail.contains_key("keep_alive_until"));
    }
    assert_eq!(world.life.signals(&session).last_activity_at, None);
    world.go(&session, 300, &rest()).await;
    world.stopped_by(&session, Idle).await;
}

/// Activity after a grant does not shorten what the grant gave.
#[tokio::test]
async fn input_after_a_grant_takes_nothing_away() {
    let more = "[idle]\nidle_timeout = \"30m\"\nkeep_alive_step = \"5h\"";
    let world = World::with(more).await;
    let session = world.watched().await;
    world.go(&session, 1500, &rest()).await;
    world.keep(&world.ana, &session).await.unwrap();
    world.life.user_input(session.id, session.generation);
    world.go(&session, 5 * HOUR, &rest()).await;
    assert_eq!(world.state(&session).await, SessionState::Running);
    world.go(&session, 300, &rest()).await;
    world.stopped_by(&session, Idle).await;
}

/// Work held the stop off for hours. A step from the old deadline would be
/// over already.
#[tokio::test]
async fn a_grant_behind_the_deadline_counts_from_now() {
    let world = World::with(TWO_HOURS).await;
    let session = world.watched().await;
    world.go(&session, 5 * HOUR, &works()).await;
    world.keep(&world.ana, &session).await.unwrap();
    assert_eq!(world.warnings(&session), []);
    world.go(&session, HOUR - 30, &rest()).await;
    assert_eq!(world.state(&session).await, SessionState::Running);
    world.go(&session, 30, &rest()).await;
    world.stopped_by(&session, Idle).await;
}

/// The bound and the deadline of a grant outlive a restart.
#[tokio::test]
async fn a_restart_keeps_what_was_granted() {
    let more = "[idle]\nidle_timeout = \"30m\"\nkeep_alive_max_steps = 1";
    let mut world = World::with(more).await;
    let session = world.watched().await;
    world.go(&session, 1500, &rest()).await;
    let until = world.now().plus(seconds(300 + HOUR));
    world.keep(&world.ana, &session).await.unwrap();
    world.restart(seconds(20)).await;
    world.pass().await;
    world.connect(&session).await;
    world.judge().await;
    while world.now() < until.minus(seconds(330)) {
        world.go(&session, 30, &rest()).await;
        assert_eq!(world.warnings(&session), []);
    }
    world.go(&session, 60, &rest()).await;
    let warning = &world.warnings(&session)[0];
    assert_eq!(warning.deadline, until);
    assert_eq!(warning.keep_alives_left, Some(0));
    refused(world.keep(&world.ana, &session).await);
}

/// AT-SESS-10-4.
#[tokio::test]
async fn at_sess_10_4_a_lifetime_is_not_moved() {
    let world = World::with("[idle]\nidle_timeout = \"2h\"\nmax_lifetime = \"4h\"").await;
    let session = world.watched().await;
    let deadline = world.now().plus(seconds(4 * HOUR));
    world.go(&session, 2 * HOUR - 300, &rest()).await;
    world.keep(&world.ana, &session).await.unwrap();
    world.go(&session, HOUR, &rest()).await;
    world.life.user_input(session.id, session.generation);
    world.go(&session, HOUR, &works()).await;
    let warning = PolicyWarning {
        policy_cause: Lifetime,
        deadline,
        warn_only: false,
        held_by: None,
        keep_alives_left: None,
    };
    assert_eq!(world.warnings(&session), *std::slice::from_ref(&warning));
    world.life.user_input(session.id, session.generation);
    refused(world.keep(&world.ana, &session).await);
    assert_eq!(world.warnings(&session), [warning]);
    world.go(&session, 270, &works()).await;
    assert_eq!(world.state(&session).await, SessionState::Running);
    world.go(&session, 30, &works()).await;
    let warned = world.warned().await;
    let last = ("lifetime".to_owned(), deadline.to_string(), false);
    // Two of them were for the silence before the input.
    assert_eq!((warned.len(), warned.last()), (3, Some(&last)));
    world.stopped_by(&session, Lifetime).await;
}

/// A resume is a new generation with clocks and grants of its own.
#[tokio::test]
async fn a_resume_begins_anew() {
    let more = "[idle]\nidle_timeout = \"2h\"\nmax_lifetime = \"3h\"\nkeep_alive_max_steps = 1";
    let world = World::with(more).await;
    let session = world.watched().await;
    world.go(&session, 2 * HOUR - 300, &rest()).await;
    world.keep(&world.ana, &session).await.unwrap();
    world
        .life
        .stop(&world.ana, session.clone(), origin())
        .await
        .unwrap();
    let session = world.drive(session.id).await;
    world.clock.advance(seconds(HOUR));
    world
        .life
        .resume(&world.ana, session.clone(), origin())
        .await
        .unwrap();
    world.drive(session.id).await;
    let session = world.ready(session.id).await;
    world.judge().await;
    assert_eq!(world.warnings(&session), []);
    world.go(&session, 2 * HOUR - 300, &rest()).await;
    let warnings = world.warnings(&session);
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].keep_alives_left, Some(1));
}

/// AT-SESS-10-4 after an outage: the age goes on, and the person gets the
/// warning that nobody could give.
#[tokio::test]
async fn a_lifetime_that_ended_while_the_server_was_away() {
    let mut world = World::with("[idle]\nmax_lifetime = \"4h\"").await;
    let session = world.watched().await;
    world.go(&session, HOUR, &rest()).await;
    world.restart(seconds(9 * HOUR)).await;
    world.pass().await;
    world.connect(&session).await;
    world.judge().await;
    let deadline = world.now().plus(seconds(300));
    assert_eq!(world.warnings(&session)[0].deadline, deadline);
    world.go(&session, 120, &rest()).await;
    // Another restart gives no more time, and no second event.
    world.restart(seconds(10)).await;
    world.pass().await;
    world.connect(&session).await;
    world.judge().await;
    assert_eq!(world.warnings(&session)[0].deadline, deadline);
    assert_eq!(world.warned().await.len(), 1);
    let left = deadline.since(world.now());
    world.clock.advance(left - seconds(1));
    world.judge().await;
    assert_eq!(world.state(&session).await, SessionState::Running);
    world.clock.advance(seconds(1));
    world.judge().await;
    world.stopped_by(&session, Lifetime).await;
}

/// AT-SESS-10-5: without a limit nothing is warned and nothing stopped.
#[tokio::test]
async fn at_sess_10_5_no_policy_does_nothing() {
    let world = World::new().await;
    let session = world.watched().await;
    world.go(&session, 24 * HOUR, &rest()).await;
    assert_eq!(world.session(session.id).await, session);
    let signals = world.life.signals(&session);
    assert_eq!(signals.idle_since, Some(session.state_changed_at));
    assert_eq!(signals.warnings, []);
    assert!(world.warned().await.is_empty());
    refused(world.keep(&world.ana, &session).await);
}

/// AT-SESS-10-6: a short limit warns at its half.
#[tokio::test]
async fn at_sess_10_6_a_short_limit_warns_at_its_half() {
    let world = World::with("[idle]\nidle_timeout = \"8m\"").await;
    let session = world.watched().await;
    let deadline = world.now().plus(seconds(480));
    world.go(&session, 210, &rest()).await;
    assert_eq!(world.warnings(&session), []);
    world.go(&session, 30, &rest()).await;
    assert_eq!(world.warnings(&session)[0].deadline, deadline);
    world.go(&session, 210, &rest()).await;
    assert_eq!(world.state(&session).await, SessionState::Running);
    world.go(&session, 30, &rest()).await;
    world.stopped_by(&session, Idle).await;
}

/// The clock of the host is set, by a day in both directions: nothing is
/// stopped sooner, and nothing is kept longer.
#[tokio::test]
async fn a_clock_that_jumps_changes_no_deadline() {
    for back in [false, true] {
        let more = "[idle]\nidle_timeout = \"2h\"\nmax_lifetime = \"4h\"";
        let world = World::with(more).await;
        let session = world.watched().await;
        let day = seconds(24 * HOUR);
        let jump = || {
            let now = world.now();
            let to = if back { now.minus(day) } else { now.plus(day) };
            world.clock.set(to);
        };
        world.go(&session, HOUR, &rest()).await;
        jump();
        world.go(&session, HOUR - 300, &rest()).await;
        let deadline = world.now().plus(seconds(300));
        assert_eq!(world.warnings(&session)[0].deadline, deadline);
        jump();
        world.judge().await;
        assert_eq!(world.state(&session).await, SessionState::Running);
        // What people see goes with their clock.
        let deadline = world.now().plus(seconds(300));
        assert_eq!(world.warnings(&session)[0].deadline, deadline);
        // Input after the clock was set back counts all the same.
        let mut typed = rest();
        typed.terminal_input_at = Some(world.now());
        world.go(&session, 30, &typed).await;
        assert_eq!(world.warnings(&session), []);
        world.go(&session, 2 * HOUR - 60, &typed).await;
        assert_eq!(world.state(&session).await, SessionState::Running);
        assert_eq!(world.warnings(&session).len(), 1);
        // From the input on, and the lifetime from the start.
        world.go(&session, 60, &typed).await;
        world.stopped_by(&session, Idle).await;
        assert_eq!(world.warned().await.len(), 3);
    }
}

/// Nobody judged for a long time, as when the store was away.
#[tokio::test]
async fn a_deadline_that_nobody_saw_pass_is_given_again() {
    for more in ["idle_timeout", "max_lifetime"] {
        let world = World::with(&format!("[idle]\n{more} = \"2h\"")).await;
        let session = world.watched().await;
        world.go(&session, 2 * HOUR - 300, &rest()).await;
        world.clock.advance(seconds(HOUR));
        world.go(&session, 30, &rest()).await;
        assert_eq!(world.state(&session).await, SessionState::Running);
        assert_eq!(world.warned().await.len(), 2);
        world.go(&session, 270, &rest()).await;
        assert_eq!(world.state(&session).await, SessionState::Running);
        world.go(&session, 30, &rest()).await;
        assert_eq!(world.state(&session).await, SessionState::Stopping);
    }
}

/// A session that was away and came back keeps its clocks.
#[tokio::test]
async fn a_session_that_comes_back_keeps_its_input() {
    let world = World::with(TWO_HOURS).await;
    let session = world.watched().await;
    world.go(&session, 12 * HOUR, &works()).await;
    world.life.user_input(session.id, session.generation);
    let used = world.life.signals(&session).last_activity_at;
    world.leave(&session).await;
    world
        .clock
        .advance(world.config.agent.reconnect_grace.std() + seconds(1));
    world.life.check_contacts().await.unwrap();
    assert_eq!(world.state(&session).await, SessionState::Failed);
    world.judge().await;
    world.connect(&session).await;
    assert_eq!(world.state(&session).await, SessionState::Running);
    assert_eq!(world.life.signals(&session).last_activity_at, used);
    world.go(&session, HOUR, &rest()).await;
    assert_eq!(world.warnings(&session), []);
}
