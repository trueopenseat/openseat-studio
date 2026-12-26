//! Hooks in the whole agent (AT-EXTN-05-2, 05-3 and 05-4, the part of the
//! agent). The test is the server and says which hook runs.

mod common;

use common::*;
use openseat_studio_types::agent::{
    AgentFrame, HookResult, HookRun, LogRing, SESSION_HOOKS, ServerFrame, StopOrder, StreamTarget,
};
use openseat_studio_types::hooks::{Hook, HookOutcome, HookPoint, MAX_HOOK_OUTPUT, OnFailure};
use openseat_studio_types::secret::AgentSecretKind;
use openseat_studio_types::session_type::Cwd;
use openseat_studio_types::units::Duration as Span;
use rustix::process::Signal;
use std::path::Path;
use std::time::{Duration, Instant};

/// The product, when a plan of these tests starts this program.
#[test]
fn product() {
    run_product();
}

fn hook(command: &[&str]) -> Hook {
    Hook {
        command: command.iter().map(|w| (*w).to_owned()).collect(),
        env: [].into(),
        cwd: Cwd::Home,
        timeout: Span::secs(30),
        on_failure: OnFailure::Fail,
    }
}

fn sh(script: &str) -> Hook {
    hook(&["sh", "-c", script])
}

fn names(hooks: &[Hook]) -> Vec<String> {
    hooks
        .iter()
        .enumerate()
        .map(|(n, h)| h.identity(HookPoint::Start, n))
        .collect()
}

fn run_of(hook: &Hook, point: HookPoint, index: usize) -> HookRun {
    HookRun::of(hook, point, index, hook.timeout)
}

async fn order(channel: &mut Channel, run: HookRun) {
    channel.send(ServerFrame::HookRun(Box::new(run))).await;
}

/// The next result. The product must not become ready before it.
async fn result(channel: &mut Channel) -> HookResult {
    channel
        .frame("the result of a hook", |f| match f {
            AgentFrame::HookResult(r) => Some(r.clone()),
            AgentFrame::Ready(_) => panic!("the product did not wait"),
            _ => None,
        })
        .await
}

async fn start(channel: &mut Channel, hook: &Hook, index: usize) -> HookResult {
    order(channel, run_of(hook, HookPoint::Start, index)).await;
    result(channel).await
}

async fn stop_with(channel: &mut Channel, stop_hooks: u32) {
    let order = StopOrder {
        signal: "SIGTERM".into(),
        grace: Span::secs(5),
        stop_hooks,
    };
    channel.send(ServerFrame::Stop(order)).await;
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// AT-EXTN-05-2, AT-EXTN-05-4: the hooks run in their order in the home,
/// without a shell of ours, and the product starts after the last of them.
#[tokio::test]
async fn the_product_waits_for_the_start_hooks() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let started = host.home.join("started");
    let mut plan = host.plan(&[
        ("PRODUCT_LEAVES", started.to_str().unwrap()),
        ("OF_THE_PRODUCT", "1"),
    ]);
    let mut with_env = sh("echo $OWN; env; cat; pwd; cat first; id -u");
    with_env.env = [("OWN".to_owned(), "own value".to_owned())].into();
    with_env.cwd = Cwd::Workspace;
    let hooks = [
        sh("echo first > first; test ! -e started"),
        hook(&["printf", "%s|", "a b", "*", "$HOME", ";id"]),
        with_env,
        // An operator whose hook may fail.
        Hook {
            on_failure: OnFailure::Warn,
            ..sh("exit 3")
        },
    ];
    plan.start_hooks = names(&hooks);
    let greeting = server.accept().await;
    assert_eq!(greeting.hello.features, [SESSION_HOOKS]);
    let mut channel = greeting.welcome(&welcome(true)).await;
    channel.send(ServerFrame::Plan(Box::new(plan))).await;

    let first = start(&mut channel, &hooks[0], 0).await;
    assert_eq!(first.outcome, HookOutcome::Succeeded, "{first:?}");
    assert_eq!(first.identity(), hooks[0].identity(HookPoint::Start, 0));
    let argv = start(&mut channel, &hooks[1], 1).await;
    assert_eq!(argv.output, "a b|*|$HOME|;id|");
    let env = start(&mut channel, &hooks[2], 2).await;
    assert_eq!((env.exit_code, env.signal.as_deref()), (Some(0), None));
    let home = host.home.canonicalize().unwrap();
    for has in ["own value\n", "\nfirst\n", home.to_str().unwrap()] {
        assert!(env.output.contains(has), "{has}: {}", env.output);
    }
    for never in ["BOOTSTRAP", "OF_THE_PRODUCT", "oss_ag"] {
        assert!(!env.output.contains(never), "{never}: {}", env.output);
    }
    if is_root() {
        assert!(env.output.ends_with(&format!("{PERSON}\n")));
    }
    // Asked again, it answers what it knows.
    assert_eq!(
        start(&mut channel, &hooks[0], 0).await.outcome,
        first.outcome
    );
    assert!(!started.exists());
    let warned = start(&mut channel, &hooks[3], 3).await;
    assert_eq!(
        (warned.outcome, warned.exit_code),
        (HookOutcome::Failed, Some(3))
    );
    channel.ready().await;
    assert!(started.exists());
    channel.stop().await;
    channel.ended().await;
}

/// AT-EXTN-05-2: after a failure that is the one of the start, no later hook
/// runs and the product never starts. The agent still gives its log.
#[tokio::test]
async fn a_failed_start_hook_keeps_the_product_from_starting() {
    let ends: [(Hook, HookOutcome); 4] = [
        (sh("exit 1"), HookOutcome::Failed),
        (hook(&["/no/such/program"]), HookOutcome::Failed),
        (sh("kill -9 $$"), HookOutcome::Failed),
        (
            Hook {
                timeout: Span::secs(1),
                ..sh("trap '' TERM; sleep 60 & echo $! > child; while :; do sleep 1; done")
            },
            HookOutcome::TimedOut,
        ),
    ];
    for (failing, outcome) in ends {
        let host = Host::new();
        let server = host.listen();
        let mut agent = host.start();
        let started = host.home.join("started");
        let mut plan = host.plan(&[("PRODUCT_LEAVES", started.to_str().unwrap())]);
        let hooks = [failing, sh("echo late > late")];
        plan.start_hooks = names(&hooks);
        let mut channel = server.admit(plan).await;
        let began = Instant::now();
        let failed = start(&mut channel, &hooks[0], 0).await;
        assert_eq!(failed.outcome, outcome, "{failed:?}");
        if outcome == HookOutcome::TimedOut {
            assert!(began.elapsed() < Duration::from_secs(8));
            let child: i32 = read(&host.home.join("child")).trim().parse().unwrap();
            until("the end of what the hook started", || !runs(child)).await;
        }
        let later = start(&mut channel, &hooks[1], 1).await;
        assert_eq!(later.outcome, HookOutcome::Refused);
        let log = StreamTarget::Log {
            source: LogRing::Agent,
            tail_bytes: 1 << 20,
            follow: false,
        };
        let mut log = channel.open(log).await.unwrap();
        assert!(read_all(&mut log).await.contains("start[0]"));
        assert!(!started.exists() && !host.home.join("late").exists());
        channel.stop().await;
        channel.ended().await;
        assert_eq!(agent.exit().await.code(), Some(0));
    }
}

/// AT-EXTN-05-2: over lost connections a hook runs once. One that runs is
/// answered when it ends, one that has ended from the record, and one whose
/// frame was lost is run.
#[tokio::test]
async fn a_hook_runs_once_over_a_lost_connection() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let hooks = [sh(
        "echo x >> runs; while ! test -e go; do sleep 0.05; done",
    )];
    let mut plan = host.plan(&[]);
    plan.start_hooks = names(&hooks);
    let mut channel = server.admit(plan).await;
    // An answer about a hook that the plan does not have shows that the plan
    // has arrived. A connection may be lost before the agent has read it.
    let other = start(&mut channel, &hooks[0], 1).await;
    assert_eq!(other.outcome, HookOutcome::Refused);
    // The frame of the hook itself was never sent.
    drop(channel);
    let mut channel = server.accept().await.welcome(&welcome(false)).await;
    assert!(channel.hello.has_plan);
    order(&mut channel, run_of(&hooks[0], HookPoint::Start, 0)).await;
    let runs = host.home.join("runs");
    until("the hook", || runs.exists()).await;
    drop(channel);

    let mut channel = server.accept().await.welcome(&welcome(false)).await;
    order(&mut channel, run_of(&hooks[0], HookPoint::Start, 0)).await;
    std::fs::write(host.home.join("go"), "").unwrap();
    assert_eq!(result(&mut channel).await.outcome, HookOutcome::Succeeded);
    channel.ready().await;
    order(&mut channel, run_of(&hooks[0], HookPoint::Start, 0)).await;
    assert_eq!(result(&mut channel).await.outcome, HookOutcome::Succeeded);
    assert_eq!(read(&runs), "x\n");
    channel.stop().await;
    channel.ended().await;
}

/// The plan of an agent that began again has only the hooks that are left,
/// under the numbers that they had.
#[tokio::test]
async fn the_rest_of_the_hooks_keeps_its_numbers() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let hooks = [
        sh("echo 0 >> runs"),
        sh("echo 1 >> runs"),
        sh("echo 2 >> runs"),
    ];
    let mut plan = host.plan(&[]);
    plan.start_hooks = names(&hooks).split_off(1);
    let mut channel = server.admit(plan).await;
    let done = start(&mut channel, &hooks[0], 0).await;
    assert_eq!(done.outcome, HookOutcome::Refused);
    for n in [1, 2] {
        let ran = start(&mut channel, &hooks[n], n).await;
        assert_eq!(ran.outcome, HookOutcome::Succeeded);
    }
    channel.ready().await;
    assert_eq!(read(&host.home.join("runs")), "1\n2\n");
    channel.stop().await;
    channel.ended().await;
}

/// AT-EXTN-05-4: what a hook prints is cut and made readable, and what it
/// leaves in the background goes on until the session ends.
#[tokio::test]
async fn output_is_cut_and_a_child_in_the_background_runs_on() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let hooks = [
        sh("head -c 200000 /dev/zero | tr '\\0' x; echo end >&2"),
        sh("printf 'a\\377b\\0c'"),
        sh("(while :; do echo y; sleep 0.1; done) & echo $! > child"),
    ];
    let mut plan = host.plan(&[]);
    plan.start_hooks = names(&hooks);
    let mut channel = server.admit(plan).await;
    let long = start(&mut channel, &hooks[0], 0).await;
    assert_eq!(long.output.len(), MAX_HOOK_OUTPUT);
    assert!(long.output_truncated);
    assert_eq!(long.output_dropped_bytes, 200_004 - MAX_HOOK_OUTPUT as u64);
    let odd = start(&mut channel, &hooks[1], 1).await;
    assert_eq!(odd.output, "a\u{fffd}b\u{fffd}c");
    assert!(!odd.output_truncated);
    let left = start(&mut channel, &hooks[2], 2).await;
    assert_eq!(left.outcome, HookOutcome::Succeeded);
    channel.ready().await;
    let child: i32 = read(&host.home.join("child")).trim().parse().unwrap();
    assert!(runs(child));
    channel.stop().await;
    channel.ended().await;
    assert!(!runs(child), "it outlived the session");
}

/// AT-EXTN-05-4: no other directory stands in for one that is missing.
#[tokio::test]
async fn a_missing_directory_is_a_failed_hook() {
    let host = Host::new();
    let server = host.listen();
    let _agent = host.start();
    let ran = host.dir.join("ran");
    let hooks = [sh(&format!("echo x > {}", ran.display()))];
    let mut plan = host.plan(&[]);
    plan.start_hooks = names(&hooks);
    let mut channel = server.admit(plan).await;
    std::fs::remove_dir(&host.home).unwrap();
    let failed = start(&mut channel, &hooks[0], 0).await;
    assert_eq!(
        (failed.outcome, failed.exit_code),
        (HookOutcome::Failed, None)
    );
    assert!(!ran.exists());
    channel.stop().await;
    channel.ended().await;
}

/// AT-EXTN-05-4: a frame that breaks a rule runs nothing. It is answered as it
/// came.
#[tokio::test]
async fn a_bad_frame_runs_nothing() {
    let secret = AgentSecretKind::Session.random().unwrap();
    let good = sh("echo ran > ran");
    let run = |change: &dyn Fn(&mut HookRun)| {
        let mut run = run_of(&good, HookPoint::Start, 0);
        change(&mut run);
        run
    };
    let with_secret = sh(&format!("echo {}", secret.expose()));
    // These do not use up the turn of the hook that the plan names.
    let not_named = [
        run(&|r| r.point = "middle".into()),
        run(&|r| r.index = 1),
        run(&|r| r.digest = "0".repeat(64)),
        run_of(&with_secret, HookPoint::Start, 0),
        run_of(&good, HookPoint::Stop, 0),
    ];
    // These name it, and that was its one turn.
    let named = [
        run(&|r| r.hook_version = 2),
        run(&|r| r.command.push("more".into())),
        run(&|r| r.cwd = "/etc".into()),
        run(&|r| r.on_failure = "ignore".into()),
        run(&|r| r.timeout = Span::secs(301)),
        run(&|r| r.timeout = Span::parse("10ms").unwrap()),
        run(&|r| {
            r.env.insert("TOKEN".into(), secret.expose().into());
        }),
    ];
    for bad in named {
        let host = Host::new();
        let server = host.listen();
        let agent = host.start();
        let mut plan = host.plan(&[]);
        plan.start_hooks = names(std::slice::from_ref(&good));
        let mut channel = server.admit(plan).await;
        for run in &not_named {
            order(&mut channel, run.clone()).await;
            let refused = result(&mut channel).await;
            assert_eq!(refused.outcome, HookOutcome::Refused);
            assert_eq!(refused.identity(), run.identity());
            assert_eq!((refused.exit_code, &*refused.output), (None, ""));
        }
        order(&mut channel, bad).await;
        assert_eq!(result(&mut channel).await.outcome, HookOutcome::Refused);
        order(&mut channel, run_of(&good, HookPoint::Start, 0)).await;
        assert_eq!(result(&mut channel).await.outcome, HookOutcome::Refused);
        assert!(!host.home.join("ran").exists());
        assert!(!agent.log().contains("oss_ag"));
        channel.stop().await;
        channel.ended().await;
    }
}

/// AT-EXTN-05-3: a stop hook runs after the product has ended, in its turn,
/// and the agent goes when the last one has.
#[tokio::test]
async fn stop_hooks_run_after_the_product() {
    let host = Host::new();
    let server = host.listen();
    let mut agent = host.start();
    let left = host.home.join("left");
    let plan = host.plan(&[("PRODUCT_LEAVES", left.to_str().unwrap())]);
    let mut channel = server.admit(plan).await;
    channel.ready().await;
    // The process that the product left behind is one of the session too.
    let gone = sh("test ! -e /proc/$(cat left) && echo gone");
    let early = run_of(&gone, HookPoint::Stop, 0);
    order(&mut channel, early).await;
    assert_eq!(result(&mut channel).await.outcome, HookOutcome::Refused);

    stop_with(&mut channel, 2).await;
    order(&mut channel, run_of(&gone, HookPoint::Stop, 0)).await;
    let first = result(&mut channel).await;
    assert_eq!(
        (first.outcome, &*first.output),
        (HookOutcome::Succeeded, "gone\n")
    );
    // Nothing new begins in the meantime.
    let target = unix(&host.product_socket());
    assert_eq!(channel.refusal(target).await, "connect_failed");
    let second = Hook {
        timeout: Span::secs(1),
        ..sh("sleep 60")
    };
    order(&mut channel, run_of(&second, HookPoint::Stop, 0)).await;
    assert_eq!(result(&mut channel).await.outcome, HookOutcome::Refused);
    order(&mut channel, run_of(&second, HookPoint::Stop, 1)).await;
    let second = result(&mut channel).await;
    assert_eq!(second.outcome, HookOutcome::TimedOut);
    assert_eq!(second.signal.as_deref(), Some("SIGTERM"));
    channel.ended().await;
    assert_eq!(agent.exit().await.code(), Some(0));
}

/// AT-EXTN-05-3: a stop ends the start hook that runs, and says how.
#[tokio::test]
async fn a_stop_ends_a_start_hook() {
    let host = Host::new();
    let server = host.listen();
    let mut agent = host.start();
    let started = host.home.join("started");
    let mut plan = host.plan(&[("PRODUCT_LEAVES", started.to_str().unwrap())]);
    let hooks = [sh("echo x > runs; exec sleep 60"), sh("echo late > late")];
    plan.start_hooks = names(&hooks);
    let mut channel = server.admit(plan).await;
    order(&mut channel, run_of(&hooks[0], HookPoint::Start, 0)).await;
    until("the hook", || host.home.join("runs").exists()).await;
    let began = Instant::now();
    stop_with(&mut channel, 0).await;
    let ended = result(&mut channel).await;
    assert_eq!(ended.outcome, HookOutcome::Failed);
    // Asked to end as a hook and as a process of the session.
    let signal = ended.signal.as_deref();
    assert!(matches!(signal, Some("SIGTERM" | "SIGHUP")), "{signal:?}");
    channel.ended().await;
    assert_eq!(agent.exit().await.code(), Some(0));
    assert!(began.elapsed() < Duration::from_secs(5));
    assert!(!started.exists() && !host.home.join("late").exists());
}

/// Without its server an agent does not wait for stop hooks: the backend
/// asks it to end, or the connection is lost.
#[tokio::test]
async fn a_stop_never_waits_for_hooks_that_do_not_come() {
    for lost in [false, true] {
        let host = Host::new();
        let server = host.listen();
        let mut agent = host.start();
        let mut channel = server.admit(host.plan(&[])).await;
        channel.ready().await;
        stop_with(&mut channel, 1).await;
        channel
            .frame("exit", |f| matches!(f, AgentFrame::Exit(_)).then_some(()))
            .await;
        if lost {
            drop(channel);
        } else {
            // Its first wait is over when the exit was told, or soon.
            tokio::time::sleep(Duration::from_millis(500)).await;
            agent.signal(Signal::TERM);
        }
        assert_eq!(agent.exit().await.code(), Some(0));
    }
}
