//! Hooks as the server sees them (AT-EXTN-05-2, 05-3 and 05-4). The test is
//! the agent: it reads what it is told and answers what it likes.

use super::*;
use crate::agents::Order;
use crate::lifecycle::logs::LogQuery;
use openseat_studio_types::agent::{HookResult, HookRun, StopOrder};
use openseat_studio_types::api::LogSource;
use openseat_studio_types::hooks::{HookOutcome, HookPoint, HookProgress};
use openseat_studio_types::launcher::Plan;
use std::time::Instant;
use tokio::sync::mpsc::UnboundedReceiver;

const HAS_PLAN: Greeting = Greeting {
    has_plan: true,
    runs_hooks: true,
};

/// Entries of the configuration: the program and what its failure means.
fn hooks(point: &str, entries: &[(&str, &str)]) -> String {
    entries
        .iter()
        .map(|(program, on_failure)| {
            format!(
                "[[hooks.{point}]]\ncommand = [\"{program}\", \"an argument\"]\ncwd = \"home\"\n\
                 on_failure = \"{on_failure}\"\n"
            )
        })
        .collect()
}

fn version(entries: &str) -> String {
    format!("[hooks]\nhooks_version = 1\n{entries}")
}

/// An agent that the test plays.
struct Played {
    session: Session,
    orders: UnboundedReceiver<Order>,
    plan: Option<Plan>,
}

impl World {
    async fn play(&self, session: &Session, hello: Greeting) -> Played {
        let (id, generation) = (session.id, session.generation);
        let (_, plan) = self.life.connected(id, generation, hello).await.unwrap();
        let orders = self.life.parts.agents.pretend_agent(id, generation);
        self.life.welcomed(id, generation).await.unwrap();
        Played {
            session: session.clone(),
            orders,
            plan: plan.filter(|_| !hello.has_plan),
        }
    }

    async fn cut(&self, agent: Played) {
        let id = agent.session.id;
        self.life.parts.agents.pretend_gone(id);
        let gone = self.life.disconnected(id, agent.session.generation);
        gone.await.unwrap();
    }

    /// A session whose agent has just come for the first time.
    async fn begun(&self) -> Played {
        let session = self.start().await;
        let session = self.drive(session.id).await;
        assert_eq!(session.state, SessionState::Starting);
        self.play(&session, NEW).await
    }

    async fn answer(&self, agent: &Played, result: HookResult) {
        self.say(&agent.session, AgentFrame::HookResult(result))
            .await;
    }

    async fn is_ready(&self, agent: &Played) -> Session {
        let report = ReadyReport {
            seq: 1,
            since: self.now(),
            detail: String::new(),
        };
        self.say(&agent.session, AgentFrame::Ready(report)).await;
        self.session(agent.session.id).await
    }

    /// The outcome, the hook and the effect of each event.
    async fn ran(&self) -> Vec<(Outcome, String, String)> {
        let events = self.events(AuditKind::HookRan).await.into_iter();
        events
            .map(|e| {
                let detail = |name: &str| e.detail[name].as_str().unwrap().to_owned();
                assert_eq!(e.detail.len(), 3, "{:?}", e.detail);
                assert_eq!(e.actor, Actor::SYSTEM);
                assert!(detail("hook").starts_with(&format!("{}[", detail("hook_point"))));
                (e.outcome, detail("hook"), detail("on_failure"))
            })
            .collect()
    }

    async fn log(&self, session: &Session) -> String {
        let query = LogQuery {
            source: LogSource::Startup,
            generation: None,
            tail: 1000,
            since: None,
        };
        let session = self.session(session.id).await;
        let view = self.life.logs(&session, query).await.unwrap();
        let line =
            |l: openseat_studio_types::api::LogLineView| format!("{}: {}\n", l.stream, l.text);
        view.lines.into_iter().map(line).collect()
    }

    fn name(&self, point: HookPoint, index: usize) -> String {
        let hooks = &self.config.hooks;
        let list = match point {
            HookPoint::Start => &hooks.start,
            HookPoint::Stop => &hooks.stop,
        };
        list[index].identity(point, index)
    }
}

impl Played {
    /// The hook that is to run now.
    fn hook(&mut self) -> HookRun {
        match self.orders.try_recv() {
            Ok(Order::Hook(run)) => *run,
            Ok(_) => panic!("another order"),
            Err(error) => panic!("no hook: {error}"),
        }
    }

    fn is_told_nothing(&mut self) {
        assert!(self.orders.try_recv().is_err());
    }

    async fn stop(&mut self) -> StopOrder {
        match self.orders.recv().await {
            Some(Order::Stop(order)) => order,
            _ => panic!("no stop"),
        }
    }

    async fn next_hook(&mut self) -> HookRun {
        match self.orders.recv().await {
            Some(Order::Hook(run)) => *run,
            _ => panic!("no hook"),
        }
    }

    async fn is_closed(&mut self) {
        assert!(matches!(self.orders.recv().await, Some(Order::Close(_))));
    }
}

fn ended(run: &HookRun, outcome: HookOutcome, output: &str) -> HookResult {
    HookResult {
        seq: 5,
        hook_version: 1,
        point: run.point.clone(),
        index: run.index,
        digest: run.digest.clone(),
        outcome,
        exit_code: match outcome {
            HookOutcome::Succeeded => Some(0),
            HookOutcome::Failed => Some(7),
            _ => None,
        },
        signal: None,
        output: output.to_owned(),
        output_truncated: false,
        output_dropped_bytes: 0,
    }
}

/// AT-EXTN-05-2: one at a time, in the order of the configuration, and a
/// failure that only warns holds nothing up. A resume runs all of them again.
#[tokio::test]
async fn start_hooks_run_before_the_session_is_ready() {
    let world = World::with(&version(&hooks(
        "start",
        &[("one", "fail"), ("two", "warn"), ("three", "fail")],
    )))
    .await;
    let name = |n| world.name(HookPoint::Start, n);
    let mut agent = world.begun().await;
    let id = agent.session.id;
    assert_eq!(
        agent.plan.as_ref().unwrap().start_hooks,
        [name(0), name(1), name(2)]
    );
    let first = agent.hook();
    assert_eq!(first.identity(), name(0));
    assert_eq!(first.command, ["one", "an argument"]);
    assert!(first.critical);
    agent.is_told_nothing();
    // The product cannot be ready yet, whatever is said.
    assert_eq!(world.is_ready(&agent).await.state, SessionState::Starting);

    // Of a hook that was not sent, nothing is believed.
    let mut other = ended(&first, HookOutcome::Succeeded, "never sent");
    other.index = 1;
    world.answer(&agent, other).await;
    assert_eq!(world.ran().await, []);

    let mut long = ended(&first, HookOutcome::Succeeded, "line 1\nline 2\n");
    (long.output_truncated, long.output_dropped_bytes) = (true, 99);
    world.answer(&agent, long.clone()).await;
    let second = agent.hook();
    assert_eq!(second.identity(), name(1));
    // One that comes twice is written once.
    world.answer(&agent, long).await;
    agent.is_told_nothing();
    world
        .answer(
            &agent,
            ended(&second, HookOutcome::Failed, "session user root"),
        )
        .await;
    let third = agent.hook();
    world
        .answer(&agent, ended(&third, HookOutcome::Succeeded, ""))
        .await;
    agent.is_told_nothing();
    assert_eq!(world.is_ready(&agent).await.state, SessionState::Running);
    let word = str::to_owned;
    assert_eq!(
        world.ran().await,
        [
            (Outcome::Success, name(0), word("fail")),
            (Outcome::Failed, name(1), word("warn")),
            (Outcome::Success, name(2), word("fail")),
        ]
    );
    let log = world.log(&agent.session).await;
    for line in [
        format!(
            "system: The start hook {} succeeded (succeeded). Its output is cut: 99 bytes are not shown.\nstdout: line 1\nstdout: line 2\n",
            name(0)
        ),
        format!(
            "system: Warning: The start hook {} failed with the exit code 7 (failed).\nstdout: session user root\n",
            name(1)
        ),
    ] {
        assert!(log.contains(&line), "{line}: {log}");
    }
    assert!(!log.contains("never sent") && !log.contains("an argument"));

    let now = world.session(id).await;
    world.life.stop(&world.ana, now, origin()).await.unwrap();
    world.life.parts.agents.pretend_gone(id);
    let stopped = world.drive(id).await;
    let resumed = world.life.resume(&world.ana, stopped, origin()).await;
    resumed.unwrap();
    let session = world.drive(id).await;
    let mut agent = world.play(&session, NEW).await;
    assert_eq!(agent.plan.as_ref().unwrap().start_hooks.len(), 3);
    assert_eq!(agent.hook().identity(), name(0));
}

/// AT-EXTN-05-2: a failure that is the one of the start ends it, names the
/// hook and keeps the object.
#[tokio::test]
async fn a_failed_start_hook_fails_the_start() {
    for outcome in [
        HookOutcome::Failed,
        HookOutcome::TimedOut,
        HookOutcome::Refused,
    ] {
        let world = World::with(&version(&hooks(
            "start",
            &[("one", "fail"), ("two", "fail"), ("three", "fail")],
        )))
        .await;
        let mut agent = world.begun().await;
        let first = agent.hook();
        world
            .answer(&agent, ended(&first, HookOutcome::Succeeded, ""))
            .await;
        let second = agent.hook();
        world
            .answer(&agent, ended(&second, outcome, "the cause"))
            .await;
        agent.is_told_nothing();
        let failed = world.session(agent.session.id).await;
        assert_eq!(failed.state, SessionState::Failed);
        assert_eq!(failed.reason.code, Reason::StartHookFailed);
        let detail = &failed.reason.detail;
        assert!(detail.starts_with("hook.failed: "), "{detail}");
        assert!(
            detail.contains(&world.name(HookPoint::Start, 1)),
            "{detail}"
        );
        assert_eq!(
            detail.contains("time limit"),
            outcome == HookOutcome::TimedOut
        );
        assert_eq!(world.objects().await.len(), 1);
        assert!(world.log(&failed).await.contains("stdout: the cause\n"));
        assert_eq!(world.ran().await.len(), 2);
        // A late word changes nothing.
        world
            .answer(&agent, ended(&second, HookOutcome::Succeeded, ""))
            .await;
        assert_eq!(world.is_ready(&agent).await, failed);
        assert_eq!(world.ran().await.len(), 2);
    }
}

/// AT-EXTN-05-2: a restart goes on where the row says, with the hooks as they
/// were. The one that was sent is sent once more, and where no answer comes the
/// start fails, whatever the hook says.
#[tokio::test]
async fn a_restart_goes_on_with_the_hooks_of_the_start() {
    for answered in [true, false] {
        let mut world = World::with(&version(&hooks(
            "start",
            &[("one", "fail"), ("two", "warn"), ("three", "fail")],
        )))
        .await;
        let mut agent = world.begun().await;
        let id = agent.session.id;
        let first = agent.hook();
        world
            .answer(&agent, ended(&first, HookOutcome::Succeeded, ""))
            .await;
        let second = agent.hook();

        let mut config = (*world.config).clone();
        config.hooks.start.truncate(1);
        config.hooks.start[0].command = vec!["edited".into()];
        world.config = Arc::new(config);
        world.restart(seconds(1)).await;
        world.pass().await;
        let session = world.session(id).await;
        let mut agent = world.play(&session, HAS_PLAN).await;
        assert_eq!(agent.hook(), second);
        agent.is_told_nothing();
        if answered {
            world
                .answer(&agent, ended(&second, HookOutcome::Succeeded, ""))
                .await;
            let third = agent.hook();
            assert_eq!(third.command[0], "three");
            world
                .answer(&agent, ended(&third, HookOutcome::Succeeded, ""))
                .await;
            assert_eq!(world.is_ready(&agent).await.state, SessionState::Running);
            assert_eq!(world.ran().await.len(), 3);
            continue;
        }
        let wait = second.timeout.std() + world.config.agent.reconnect_grace.std();
        let before = world.work(id, wait - seconds(1)).await;
        assert_eq!(before.state, SessionState::Starting);
        let failed = world.work(id, seconds(2)).await;
        assert_eq!(failed.state, SessionState::Failed);
        assert_eq!(failed.reason.code, Reason::StartHookFailed);
        assert!(failed.reason.detail.contains(&second.identity()));
        assert_eq!(world.ran().await.len(), 2);
    }
}

/// AT-EXTN-05-2: an agent that began again cannot say how its hook ended. The
/// hook has failed, and it is not run a second time.
#[tokio::test]
async fn the_hook_of_an_agent_that_is_gone_has_failed() {
    for effect in ["warn", "fail"] {
        let world = World::with(&version(&hooks(
            "start",
            &[("one", effect), ("two", "fail")],
        )))
        .await;
        let mut agent = world.begun().await;
        let session = agent.session.clone();
        let first = agent.hook();
        world.cut(agent).await;
        let mut agent = world.play(&session, NEW).await;
        let ran = world.ran().await;
        assert_eq!(ran, [(Outcome::Failed, first.identity(), effect.into())]);
        let now = world.session(session.id).await;
        if effect == "fail" {
            assert_eq!(now.reason.code, Reason::StartHookFailed);
            assert!(agent.plan.is_none());
            agent.is_told_nothing();
            continue;
        }
        let rest = [world.name(HookPoint::Start, 1)];
        assert_eq!(agent.plan.as_ref().unwrap().start_hooks, rest);
        let second = agent.hook();
        assert_eq!(second.identity(), rest[0]);
        world
            .answer(&agent, ended(&second, HookOutcome::Succeeded, ""))
            .await;
        assert_eq!(world.is_ready(&agent).await.state, SessionState::Running);
    }
}

/// AT-EXTN-05-2: an agent that cannot run hooks gets no plan, also where only
/// a stop hook would be lost.
#[tokio::test]
async fn an_agent_without_hooks_starts_nothing() {
    for point in [HookPoint::Start, HookPoint::Stop] {
        let text = version(&hooks(point.as_str(), &[("one", "warn")]));
        let world = World::with(&text).await;
        let session = world.start().await;
        let session = world.drive(session.id).await;
        let old = Greeting {
            has_plan: false,
            runs_hooks: false,
        };
        let mut agent = world.play(&session, old).await;
        assert!(agent.plan.is_none());
        agent.is_told_nothing();
        let failed = world.session(session.id).await;
        assert_eq!(failed.state, SessionState::Failed);
        assert_eq!(failed.reason.code, Reason::StartHookFailed);
        let detail = &failed.reason.detail;
        assert!(detail.contains(&world.name(point, 0)), "{detail}");
        assert!(detail.contains("does not support hooks"), "{detail}");
        assert_eq!(world.ran().await, []);
        // Nothing was started, so nothing is to be tidied.
        world.life.stop(&world.ana, failed, origin()).await.unwrap();
        assert_eq!(world.drive(session.id).await.state, SessionState::Stopped);
        assert_eq!(world.ran().await, []);
    }
}

/// AT-EXTN-05-2: no hook makes a start longer than its limit.
#[tokio::test]
async fn the_limit_of_the_start_holds_for_its_hooks() {
    let hook = hooks("start", &[("one", "warn")]) + "timeout = \"300s\"\n";
    let world = World::tuned(&version(&hook), |config| {
        config.lifecycle.start_timeout = openseat_studio_types::units::Duration::secs(60);
    })
    .await;
    let agent = world.begun().await;
    let failed = world.work(agent.session.id, seconds(61)).await;
    assert_eq!(failed.reason.code, Reason::StartTimeout);
    let name = world.name(HookPoint::Start, 0);
    let log = world.log(&failed).await;
    assert!(
        log.contains(&format!("The start hook {name} had not ended.")),
        "{log}"
    );
    assert_eq!(world.ran().await, [(Outcome::Failed, name, "warn".into())]);
}

async fn running_with(world: &World) -> Played {
    let mut agent = world.begun().await;
    for _ in 0..world.config.hooks.start.len() {
        let run = agent.hook();
        world
            .answer(&agent, ended(&run, HookOutcome::Succeeded, ""))
            .await;
    }
    assert_eq!(world.is_ready(&agent).await.state, SessionState::Running);
    agent
}

/// AT-EXTN-05-3: the stop hooks run between the order to end and the end of the
/// connection. What they answer changes nothing, for a stop and for a delete.
#[tokio::test]
async fn stop_hooks_are_recorded_and_not_obeyed() {
    for deletes in [false, true] {
        let world = World::with(&version(&hooks(
            "stop",
            &[("one", "fail"), ("two", "warn")],
        )))
        .await;
        let mut agent = running_with(&world).await;
        let id = agent.session.id;
        let now = world.session(id).await;
        if deletes {
            world.life.delete(&world.ana, now, origin()).await.unwrap();
        } else {
            world.life.stop(&world.ana, now, origin()).await.unwrap();
        }
        let agent_part = async {
            assert_eq!(agent.stop().await.stop_hooks, 2);
            let first = agent.next_hook().await;
            assert_eq!(first.identity(), world.name(HookPoint::Stop, 0));
            agent.is_told_nothing();
            assert_eq!(world.count("stop"), 0);
            let failed = ended(&first, HookOutcome::Failed, "of the first");
            world.answer(&agent, failed.clone()).await;
            let second = agent.next_hook().await;
            // One that nobody waits for.
            world.answer(&agent, failed).await;
            world
                .answer(&agent, ended(&second, HookOutcome::TimedOut, ""))
                .await;
            agent.is_closed().await;
        };
        let (done, ()) = tokio::join!(world.drive(id), agent_part);
        let wanted = if deletes {
            SessionState::Deleted
        } else {
            SessionState::Stopped
        };
        assert_eq!(done.state, wanted);
        assert!(world.objects().await.is_empty());
        assert_eq!(
            world.ran().await,
            [
                (
                    Outcome::Failed,
                    world.name(HookPoint::Stop, 0),
                    "fail".into()
                ),
                (
                    Outcome::Failed,
                    world.name(HookPoint::Stop, 1),
                    "warn".into()
                ),
            ]
        );
        if !deletes {
            let log = world.log(&done).await;
            assert!(log.contains("stdout: of the first\n"), "{log}");
        }
    }
}

/// AT-EXTN-05-3: a hook that never ends does not turn a stop into a failed
/// one, and one without any time left is not sent.
#[tokio::test]
async fn a_stop_hook_has_the_time_of_the_stop() {
    let text = version(&hooks("stop", &[("one", "fail"), ("two", "fail")]));
    let world = World::tuned(&text, |config| {
        config.lifecycle.stop_timeout = openseat_studio_types::units::Duration::secs(32);
    })
    .await;
    let mut agent = running_with(&world).await;
    let id = agent.session.id;
    let now = world.session(id).await;
    world.life.stop(&world.ana, now, origin()).await.unwrap();
    let began = Instant::now();
    let agent_part = async {
        agent.stop().await;
        let run = agent.next_hook().await;
        assert!(run.timeout.std() <= seconds(2), "{:?}", run.timeout);
        agent.is_closed().await;
        run
    };
    let (stopped, run) = tokio::join!(world.drive(id), agent_part);
    assert_eq!(stopped.state, SessionState::Stopped);
    assert!(began.elapsed() < seconds(10));
    assert_eq!(
        world.ran().await,
        [(Outcome::Failed, run.identity(), "fail".into())]
    );
    let log = world.log(&stopped).await;
    assert!(
        log.contains("had not ended when the time of the stop was over"),
        "{log}"
    );
    assert!(
        log.contains("was not run: the stop has no time left"),
        "{log}"
    );
}

/// AT-EXTN-05-3: a second attempt sends no hook again, also after a restart.
#[tokio::test]
async fn stop_hooks_run_in_one_attempt_only() {
    for restarts in [false, true] {
        let text = version(&hooks("stop", &[("one", "fail")]));
        let mut world = World::with(&text).await;
        let mut agent = running_with(&world).await;
        let id = agent.session.id;
        let error = Error::of(ErrorCode::LauncherStopFailed);
        *lock(&world.script.refuses) = Some(("stop", error));
        let now = world.session(id).await;
        world.life.delete(&world.ana, now, origin()).await.unwrap();
        let agent_part = async {
            assert_eq!(agent.stop().await.stop_hooks, 1);
            let run = agent.next_hook().await;
            world
                .answer(&agent, ended(&run, HookOutcome::Succeeded, ""))
                .await;
            agent.is_closed().await;
        };
        let (waits, ()) = tokio::join!(world.drive(id), agent_part);
        assert_eq!(waits.state, SessionState::Deleting);
        lock(&world.script.refuses).take();
        if restarts {
            world.restart(seconds(1)).await;
        }
        let mut again = world.life.parts.agents.pretend_agent(id, 1);
        world.clock.advance(seconds(600));
        assert_eq!(world.drive(id).await.state, SessionState::Deleted);
        while let Ok(order) = again.try_recv() {
            assert!(match order {
                Order::Hook(_) => false,
                Order::Stop(stop) => stop.stop_hooks == 0,
                Order::Close(_) => true,
            });
        }
        assert_eq!(world.ran().await.len(), 1);
    }
}

/// AT-EXTN-05-3: a stop does not wait for an agent that is away or that goes
/// in the middle. The hooks have failed then.
#[tokio::test]
async fn a_stop_waits_for_no_agent() {
    for goes in [false, true] {
        let text = version(&hooks("stop", &[("one", "warn"), ("two", "warn")]));
        let world = World::with(&text).await;
        let mut agent = running_with(&world).await;
        let id = agent.session.id;
        let now = world.session(id).await;
        world.life.stop(&world.ana, now, origin()).await.unwrap();
        let began = Instant::now();
        let stopped = if goes {
            let agent_part = async {
                agent.stop().await;
                agent.next_hook().await;
                world.cut(agent).await;
            };
            tokio::join!(world.drive(id), agent_part).0
        } else {
            world.cut(agent).await;
            world.drive(id).await
        };
        assert!(began.elapsed() < seconds(5));
        assert_eq!(stopped.state, SessionState::Stopped);
        let name = |n| world.name(HookPoint::Stop, n);
        assert_eq!(
            world.ran().await,
            [
                (Outcome::Failed, name(0), "warn".into()),
                (Outcome::Failed, name(1), "warn".into())
            ]
        );
        let row = world.row(&stopped, 1).await;
        assert!(row.extension.stop_hooks_started_at.is_some());
        assert!(world.log(&stopped).await.contains("is not connected"));
    }
}

/// AT-EXTN-05-3: a stop ends the start hook that runs. The product never
/// started, so no later hook runs, of either kind.
#[tokio::test]
async fn a_stop_during_a_start_hook_runs_no_other() {
    let text =
        hooks("start", &[("one", "fail"), ("two", "fail")]) + &hooks("stop", &[("out", "fail")]);
    let world = World::with(&version(&text)).await;
    let mut agent = world.begun().await;
    let id = agent.session.id;
    let run = agent.hook();
    let now = world.session(id).await;
    world.life.stop(&world.ana, now, origin()).await.unwrap();
    let agent_part = async {
        assert_eq!(agent.stop().await.stop_hooks, 0);
        let mut result = ended(&run, HookOutcome::Failed, "so far");
        (result.exit_code, result.signal) = (None, Some("SIGTERM".into()));
        world.answer(&agent, result).await;
        agent.is_closed().await;
    };
    let (stopped, ()) = tokio::join!(world.drive(id), agent_part);
    assert_eq!(stopped.state, SessionState::Stopped);
    assert_eq!(
        world.ran().await,
        [(Outcome::Failed, run.identity(), "fail".into())]
    );
    let row = world.row(&stopped, 1).await.extension;
    assert_eq!(row.start_hooks[0].result, HookProgress::Failed);
    assert_eq!(row.start_hooks[1].result, HookProgress::Pending);
    assert_eq!(row.stop_hooks_started_at, None);
    let log = world.log(&stopped).await;
    assert!(log.contains("was ended by the signal SIGTERM"), "{log}");
    assert!(log.contains("not run: the product never started"), "{log}");
}

/// AT-EXTN-05-3: a deletion that is forced waits for no hook, and claims none.
#[tokio::test]
async fn a_forced_deletion_runs_no_hook() {
    let text = version(&hooks("stop", &[("one", "fail")]));
    let world = World::with(&text).await;
    let agent = running_with(&world).await;
    let id = agent.session.id;
    let now = world.session(id).await;
    world.life.delete(&world.ana, now, origin()).await.unwrap();
    // An attempt has failed before the hooks had their turn.
    let mut tried = change(
        &world.session(id).await,
        Step::Reason(plain(Reason::DeleteRequested)),
        SYSTEM,
    );
    tried.intent = Some(openseat_studio_store::model::IntentChange {
        intent: openseat_studio_types::session::Intent::Delete,
        at: None,
        actor: None,
        attempts: 1,
        last_error: None,
    });
    world
        .store
        .change_session(tried, vec![], world.now())
        .await
        .unwrap()
        .unwrap();
    let now = world.session(id).await;
    let forced = world.life.force_delete(&world.adm, now, origin()).await;
    assert_eq!(forced.unwrap().leftover_objects.len(), 1);
    assert_eq!(world.ran().await, []);
}

/// AT-EXTN-05-3: a product that ends by itself is followed by no hook until
/// the session is stopped. Then they run.
#[tokio::test]
async fn a_product_that_ended_has_its_hooks_at_the_stop() {
    let text = version(&hooks("stop", &[("one", "fail")]));
    let world = World::with(&text).await;
    let mut agent = running_with(&world).await;
    let id = agent.session.id;
    world.say(&agent.session, exit(3)).await;
    let failed = world.drive(id).await;
    assert_eq!(failed.state, SessionState::Failed);
    agent.is_told_nothing();
    world.life.stop(&world.ana, failed, origin()).await.unwrap();
    let agent_part = async {
        agent.stop().await;
        let run = agent.next_hook().await;
        world
            .answer(&agent, ended(&run, HookOutcome::Succeeded, ""))
            .await;
    };
    let (stopped, ()) = tokio::join!(world.drive(id), agent_part);
    assert_eq!(stopped.state, SessionState::Stopped);
    assert_eq!(world.ran().await.len(), 1);
}
