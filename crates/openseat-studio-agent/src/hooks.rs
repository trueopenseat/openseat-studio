//! The hooks of the operator (HOOK-02, HOOK-05): commands that run as the
//! person, one at a time, before the product starts and after it has ended.
//!
//! The server says which one is next. What holds here whatever it says: a
//! start hook runs at most once in the life of this process, in the order of
//! the plan, and a stop hook only after the product has gone.

use crate::link::Out;
use crate::processes::{Exit, first_to_go};
use crate::session::Agent;
use openseat_studio_types::agent::{AgentFrame, HookResult, HookRun};
use openseat_studio_types::hooks::{
    HOOKS_VERSION, HookOutcome, HookPoint, MAX_HOOK_OUTPUT, OnFailure, digest,
};
use openseat_studio_types::names::BOOTSTRAP_ENV;
use openseat_studio_types::secret::holds_agent_secret;
use rustix::process::{Pid, Signal};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::unix::pipe;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, timeout};

/// How long the processes of a hook have between the request to end and the
/// end.
const KILL_AFTER: Duration = Duration::from_secs(2);
/// How long the end of the output is waited for after the hook has ended. A
/// process that it left behind may hold the pipe for as long as it likes.
const LAST_OUTPUT: Duration = Duration::from_millis(500);

type Reports = mpsc::UnboundedSender<Out>;

/// How far the hooks of this process are.
pub(crate) struct Hooks {
    state: Mutex<State>,
    /// Whether the product may start.
    released: watch::Sender<bool>,
    /// Whether the product has ended, once the session ends: `false` where
    /// there was none.
    ended: watch::Sender<Option<bool>>,
    /// How many stop hooks are to come or run.
    left: watch::Sender<u32>,
}

#[derive(Default)]
struct State {
    /// The start hooks of the plan.
    expected: Vec<String>,
    /// How they ended, in the same order.
    results: Vec<HookResult>,
    /// Whether the next one runs now.
    running: bool,
    /// Who hears of its end: the connection that asked last.
    to: Option<Reports>,
    /// One failed whose failure is the one of the start.
    failed: bool,
    /// The next stop hook.
    stop_next: u32,
    stop_running: bool,
}

impl Default for Hooks {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            released: watch::Sender::new(false),
            ended: watch::Sender::new(None),
            left: watch::Sender::new(0),
        }
    }
}

impl Hooks {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the start hooks of the plan. The product waits for them.
    pub fn expect(&self, start: &[String]) {
        self.state().expected = start.to_vec();
        if start.is_empty() {
            self.released.send_replace(true);
        }
    }

    /// Whether the product may start, or could have.
    pub fn are_done(&self) -> bool {
        *self.released.borrow()
    }

    /// Waits until the product may start. It never may after a start hook
    /// whose failure is the one of the start.
    pub async fn done(&self) {
        let _ = self.released.subscribe().wait_for(|r| *r).await;
    }

    /// Notes how many stop hooks the server will send.
    pub fn expect_stop(&self, count: u32) {
        self.left.send_replace(count);
    }

    /// Lets the stop hooks run, and waits for the last of them.
    pub async fn finish(&self, product_ended: bool) {
        self.ended.send_replace(Some(product_ended));
        let _ = self.left.subscribe().wait_for(|n| *n == 0).await;
    }

    /// Keeps the result of the start hook that ran.
    fn keep(&self, result: HookResult, warns: bool) {
        let mut state = self.state();
        state.running = false;
        state.failed |= result.outcome != HookOutcome::Succeeded && !warns;
        if let Some(to) = state.to.take() {
            tell(&to, result.clone());
        }
        state.results.push(result);
        if !state.failed && state.results.len() == state.expected.len() {
            self.released.send_replace(true);
        }
    }

    fn stop_is_over(&self) {
        self.state().stop_running = false;
        self.left.send_modify(|n| *n = n.saturating_sub(1));
    }
}

/// The connection may be gone. The server asks again then.
fn tell(to: &Reports, result: HookResult) {
    let _ = to.send(Out::Report(AgentFrame::HookResult(result)));
}

/// A result without any output.
fn result(run: &HookRun, outcome: HookOutcome) -> HookResult {
    HookResult {
        seq: 0,
        hook_version: HOOKS_VERSION,
        point: run.point.clone(),
        index: run.index,
        digest: run.digest.clone(),
        outcome,
        exit_code: None,
        signal: None,
        output: String::new(),
        output_truncated: false,
        output_dropped_bytes: 0,
    }
}

/// Why a frame cannot be followed, whatever its turn is.
fn fault(run: &HookRun) -> Option<&'static str> {
    let secret = |t: &String| holds_agent_secret(t);
    let bounds = Duration::from_secs(1)..=Duration::from_secs(300);
    [
        (run.hook_version != HOOKS_VERSION, "its version is unknown"),
        (
            run.command.first().is_none_or(String::is_empty),
            "it has no command",
        ),
        (
            digest(&run.command) != run.digest,
            "its digest is of another command",
        ),
        (
            !["home", "workspace"].contains(&&*run.cwd),
            "its directory is unknown",
        ),
        (
            OnFailure::from_word(&run.on_failure).is_none(),
            "the effect of its failure is unknown",
        ),
        (
            !bounds.contains(&run.timeout.std()),
            "its time is out of bounds",
        ),
        (
            run.command.iter().any(secret) || run.env.values().any(secret),
            "it holds an agent secret",
        ),
    ]
    .into_iter()
    .find_map(|(wrong, why)| wrong.then_some(why))
}

/// Follows a `hook_run`: runs the hook, answers what is known of it, or
/// refuses it.
pub(crate) fn order(agent: &Arc<Agent>, run: HookRun, to: &Reports) {
    let refuse = |why: &str| {
        tracing::warn!("The hook {} is refused: {why}.", run.identity());
        tell(to, result(&run, HookOutcome::Refused));
    };
    match HookPoint::from_word(&run.point) {
        Some(HookPoint::Start) => {
            let mut state = agent.hooks.state();
            // The plan of an agent that began again lists only the rest.
            let identity = run.identity();
            let Some(at) = state.expected.iter().position(|e| *e == identity) else {
                drop(state);
                return refuse("the plan does not have it");
            };
            if let Some(known) = state.results.get(at) {
                return tell(to, known.clone());
            }
            if at != state.results.len() || state.failed {
                drop(state);
                return refuse("it is not its turn");
            }
            state.to = Some(to.clone());
            if std::mem::replace(&mut state.running, true) {
                return;
            }
            drop(state);
            let warns = run.on_failure == OnFailure::Warn.as_str();
            if let Some(why) = fault(&run) {
                tracing::warn!("The hook {} is refused: {why}.", run.identity());
                return agent.hooks.keep(result(&run, HookOutcome::Refused), warns);
            }
            let agent = Arc::clone(agent);
            tokio::spawn(async move {
                let mut ending = agent.ending.subscribe();
                let ends = async {
                    let _ = ending.wait_for(Option::is_some).await;
                };
                let result = execute(&agent, &run, ends).await;
                agent.hooks.keep(result, warns);
            });
        }
        Some(HookPoint::Stop) => {
            let mut state = agent.hooks.state();
            let turn = agent.ending.borrow().is_some()
                && run.index == state.stop_next
                && !state.stop_running
                && *agent.hooks.left.borrow() > 0;
            if !turn {
                drop(state);
                return refuse("it is not its turn");
            }
            state.stop_next += 1;
            state.stop_running = true;
            drop(state);
            if let Some(why) = fault(&run) {
                refuse(why);
                return agent.hooks.stop_is_over();
            }
            let (agent, to) = (Arc::clone(agent), to.clone());
            tokio::spawn(async move {
                let mut ended = agent.hooks.ended.subscribe();
                let ran = ended.wait_for(Option::is_some).await;
                let result = if ran.is_ok_and(|e| *e == Some(true)) {
                    execute(&agent, &run, std::future::pending()).await
                } else {
                    result(&run, HookOutcome::Refused)
                };
                tell(&to, result);
                agent.hooks.stop_is_over();
            });
        }
        None => refuse("there is no such point"),
    }
}

/// The environment of the agent as the backend gave it, without anything
/// secret, and with what the operator states.
fn environment(run: &HookRun) -> BTreeMap<OsString, OsString> {
    let stated = run.env.iter().map(|(k, v)| (k.into(), v.into()));
    let mut all: BTreeMap<OsString, OsString> = std::env::vars_os().chain(stated).collect();
    all.retain(|name, value| {
        name != BOOTSTRAP_ENV && !holds_agent_secret(&value.to_string_lossy())
    });
    all
}

/// What a hook printed: the first of it, and how much more there was.
#[derive(Default)]
struct Printed {
    kept: Vec<u8>,
    dropped: u64,
}

struct Started {
    pid: u32,
    exit: oneshot::Receiver<Exit>,
    printed: Arc<Mutex<Printed>>,
    /// Ends with the output.
    reading: tokio::task::JoinHandle<()>,
}

fn start(agent: &Agent, run: &HookRun) -> io::Result<Started> {
    let (program, args) = run
        .command
        .split_first()
        .ok_or_else(|| io::Error::other("it has no command"))?;
    // The workspace of a start from a preset is the home. There is no other
    // kind of environment yet.
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let home = home.filter(|h| h.is_dir());
    let home = home.ok_or_else(|| io::Error::other("its directory does not exist"))?;
    let (sender, mut output) = pipe::pipe()?;
    let out = sender.into_blocking_fd()?;
    let err = out.try_clone()?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .envs(environment(run))
        .current_dir(home)
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err)
        .process_group(0);
    let child = first_to_go(|| command.spawn())?;
    // Its ends of the pipe would keep the output open.
    drop(command);
    let exit = agent.children.watch(child.id());
    let printed = Arc::new(Mutex::new(Printed::default()));
    let to = Arc::clone(&printed);
    let reading = tokio::spawn(async move {
        let mut part = [0; 8192];
        // It goes on after the cap, and after the hook, so that nobody waits
        // for a full pipe.
        while let Ok(n @ 1..) = output.read(&mut part).await {
            let mut to = to.lock().unwrap_or_else(PoisonError::into_inner);
            let room = (MAX_HOOK_OUTPUT - to.kept.len()).min(n);
            to.kept.extend_from_slice(&part[..room]);
            to.dropped += (n - room) as u64;
        }
    });
    Ok(Started {
        pid: child.id(),
        exit,
        printed,
        reading,
    })
}

/// Runs a hook to its end, at the latest at its time limit or when `ends`
/// comes.
async fn execute(agent: &Agent, run: &HookRun, ends: impl Future<Output = ()>) -> HookResult {
    let identity = run.identity();
    let mut started = match start(agent, run) {
        Ok(started) => started,
        Err(error) => {
            tracing::error!("The hook {identity} cannot be started: {error}.");
            return result(run, HookOutcome::Failed);
        }
    };
    tracing::info!("The hook {identity} runs.");
    let (stopped, exit) = tokio::select! {
        exit = &mut started.exit => (None, exit.ok()),
        () = tokio::time::sleep(run.timeout.std()) => (Some(HookOutcome::TimedOut), None),
        () = ends => (Some(HookOutcome::Failed), None),
    };
    let exit = match stopped {
        Some(_) => {
            end_group(started.pid).await;
            let exit = timeout(KILL_AFTER, &mut started.exit).await;
            exit.ok().and_then(Result::ok)
        }
        None => exit,
    };
    let _ = timeout(LAST_OUTPUT, &mut started.reading).await;
    let (kept, dropped) = {
        let mut printed = started
            .printed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        (std::mem::take(&mut printed.kept), printed.dropped)
    };
    let (output, cut) = readable(&kept);
    let dropped = dropped + cut;
    let (code, signal) = exit.map_or((None, None), |e| (e.code, e.signal));
    let outcome = stopped.unwrap_or(if code == Some(0) {
        HookOutcome::Succeeded
    } else {
        HookOutcome::Failed
    });
    tracing::info!("The hook {identity} ended: {outcome}.");
    HookResult {
        exit_code: code,
        signal,
        output,
        output_truncated: dropped > 0,
        output_dropped_bytes: dropped,
        ..result(run, outcome)
    }
}

/// The output as text, with a mark in the place of what is none, and how many
/// bytes the marks have pushed out at its end.
fn readable(bytes: &[u8]) -> (String, u64) {
    let mut text = String::from_utf8_lossy(bytes).replace('\0', "\u{fffd}");
    let end = text.floor_char_boundary(MAX_HOOK_OUTPUT);
    let cut = text.len() - end;
    text.truncate(end);
    (text, cut as u64)
}

/// Asks the processes of a hook to end, and kills what is left after a while.
/// One that has left the group is not found; it ends with the session.
async fn end_group(leader: u32) {
    let group = i32::try_from(leader).ok().and_then(Pid::from_raw);
    let Some(group) = group else {
        return;
    };
    let _ = rustix::process::kill_process_group(group, Signal::TERM);
    let deadline = Instant::now() + KILL_AFTER;
    while rustix::process::test_kill_process_group(group).is_ok() {
        if Instant::now() >= deadline {
            let _ = rustix::process::kill_process_group(group, Signal::KILL);
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_no_text_is_marked_and_the_length_holds() {
        assert_eq!(readable(b"a\xffb\0"), ("a\u{fffd}b\u{fffd}".into(), 0));
        let (text, cut) = readable(&[0xff; MAX_HOOK_OUTPUT]);
        assert!(text.len() <= MAX_HOOK_OUTPUT && text.ends_with('\u{fffd}'));
        assert_eq!(cut as usize, MAX_HOOK_OUTPUT * 3 - text.len());
    }
}
