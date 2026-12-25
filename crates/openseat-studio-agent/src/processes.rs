//! The processes below the agent: who reaps them, how they are asked to end
//! and how much of the processor they use.
//!
//! The agent is the reaper of its descendants, so a process that left its
//! parent still is a child of the agent, and an end of the session reaches
//! it. All children are waited for here and nowhere else.

use openseat_shim::sweep;
use openseat_studio_types::names::PRODUCT_OOM_SCORE;
use rustix::process::{Pid, PidfdFlags, Signal, WaitOptions, WaitStatus};
use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::oneshot;
use tokio::time::Instant;

/// `/proc` counts in hundredths of a second on every machine that the Studio
/// runs on, whatever the kernel uses inside.
const MILLIS_PER_TICK: u64 = 10;

/// The signals that a definition can name.
const SIGNALS: [(&str, Signal); 31] = [
    ("SIGHUP", Signal::HUP),
    ("SIGINT", Signal::INT),
    ("SIGQUIT", Signal::QUIT),
    ("SIGILL", Signal::ILL),
    ("SIGTRAP", Signal::TRAP),
    ("SIGABRT", Signal::ABORT),
    ("SIGBUS", Signal::BUS),
    ("SIGFPE", Signal::FPE),
    ("SIGKILL", Signal::KILL),
    ("SIGUSR1", Signal::USR1),
    ("SIGSEGV", Signal::SEGV),
    ("SIGUSR2", Signal::USR2),
    ("SIGPIPE", Signal::PIPE),
    ("SIGALRM", Signal::ALARM),
    ("SIGTERM", Signal::TERM),
    ("SIGSTKFLT", Signal::STKFLT),
    ("SIGCHLD", Signal::CHILD),
    ("SIGCONT", Signal::CONT),
    ("SIGSTOP", Signal::STOP),
    ("SIGTSTP", Signal::TSTP),
    ("SIGTTIN", Signal::TTIN),
    ("SIGTTOU", Signal::TTOU),
    ("SIGURG", Signal::URG),
    ("SIGXCPU", Signal::XCPU),
    ("SIGXFSZ", Signal::XFSZ),
    ("SIGVTALRM", Signal::VTALARM),
    ("SIGPROF", Signal::PROF),
    ("SIGWINCH", Signal::WINCH),
    ("SIGIO", Signal::IO),
    ("SIGPWR", Signal::POWER),
    ("SIGSYS", Signal::SYS),
];

/// The signal of a name such as `SIGTERM`.
pub fn signal_of(name: &str) -> Option<Signal> {
    SIGNALS.iter().find(|(n, _)| *n == name).map(|(_, s)| *s)
}

/// The name of a signal by its number.
pub fn signal_name(number: i32) -> String {
    SIGNALS
        .iter()
        .find(|(_, s)| s.as_raw() == number)
        .map_or_else(|| format!("SIG{number}"), |(n, _)| (*n).to_owned())
}

/// How a process ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exit {
    /// Its exit code, where it ended by itself.
    pub code: Option<i32>,
    /// The name of the signal that ended it.
    pub signal: Option<String>,
}

impl From<WaitStatus> for Exit {
    fn from(status: WaitStatus) -> Self {
        Self {
            code: status.exit_status(),
            signal: status.terminating_signal().map(signal_name),
        }
    }
}

/// The children whose end somebody waits for.
#[derive(Default)]
pub struct Children(Mutex<HashMap<i32, oneshot::Sender<Exit>>>);

impl Children {
    /// Waits for a child that was started just now. The caller must not have
    /// awaited anything since the start: the agent has one thread, so the
    /// child cannot have been reaped before this call.
    pub fn watch(&self, pid: u32) -> oneshot::Receiver<Exit> {
        let (sender, receiver) = oneshot::channel();
        if let Ok(pid) = i32::try_from(pid) {
            self.lock().insert(pid, sender);
        }
        receiver
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<i32, oneshot::Sender<Exit>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reaps every child as it ends, for as long as the agent runs.
    pub async fn reap(&self) -> io::Result<()> {
        let mut ended = signal(SignalKind::child())?;
        loop {
            while let Ok(Some((pid, status))) = rustix::process::wait(WaitOptions::NOHANG) {
                if let Some(waiting) = self.lock().remove(&pid.as_raw_nonzero().get()) {
                    let _ = waiting.send(status.into());
                }
            }
            ended.recv().await;
        }
    }
}

/// Asks every process below the agent to end, waits, and kills what is left.
///
/// The product gets the signal of its definition. The others, such as a shell
/// that ignores `SIGTERM`, get `SIGHUP` too, which tells them that their
/// terminal is gone.
pub async fn end_all(signal: Signal, grace: Duration, product: Option<u32>) {
    let deadline = Instant::now() + grace;
    signal_descendants(signal, |_| true);
    let group = product.and_then(|p| i32::try_from(p).ok());
    signal_descendants(Signal::HUP, |pid| {
        let of = rustix::process::getpgid(Some(pid)).ok();
        group.is_none() || of.map(|p| p.as_raw_nonzero().get()) != group
    });
    while !sweep::descendants().is_empty() {
        if Instant::now() >= deadline {
            tracing::warn!("The time to end is over; the processes of the session are killed.");
            // It blocks, at most 10 s where the kernel cannot end a process.
            let _ = tokio::task::spawn_blocking(sweep::end_all).await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Signals each descendant through a descriptor of it. The second list shows
/// that the descriptor is of the process that the first one named.
fn signal_descendants(signal: Signal, wanted: impl Fn(Pid) -> bool) {
    let held: Vec<((i32, u64), Pid, OwnedFd)> = sweep::descendants()
        .into_iter()
        .filter_map(|listed| {
            let pid = Pid::from_raw(listed.0)?;
            let fd = rustix::process::pidfd_open(pid, PidfdFlags::empty()).ok()?;
            Some((listed, pid, fd))
        })
        .collect();
    let still: BTreeSet<(i32, u64)> = sweep::descendants().into_iter().collect();
    for (listed, pid, fd) in held {
        if still.contains(&listed) && wanted(pid) {
            let _ = rustix::process::pidfd_send_signal(&fd, signal);
        }
    }
}

/// The processor time of a process and everything below it, in milliseconds,
/// with the time of the children that they have waited for.
pub fn cpu_of_tree(root: u32) -> u64 {
    let Ok(root) = i32::try_from(root) else {
        return 0;
    };
    let mut times: HashMap<i32, (i32, u64)> = HashMap::new();
    for (pid, _) in sweep::descendants() {
        if let Some(row) = parent_and_ticks(pid) {
            times.insert(pid, row);
        }
    }
    let below = |mut pid: i32| {
        // A tree is never deeper than it has members.
        for _ in 0..=times.len() {
            if pid == root {
                return true;
            }
            match times.get(&pid) {
                Some((parent, _)) => pid = *parent,
                None => return false,
            }
        }
        false
    };
    let ticks: u64 = times
        .iter()
        .filter(|(pid, _)| below(**pid))
        .map(|(_, (_, ticks))| ticks)
        .sum();
    ticks * MILLIS_PER_TICK
}

fn parent_and_ticks(pid: i32) -> Option<(i32, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The name before the last bracket may hold anything.
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let ticks = fields
        .get(11..15)?
        .iter()
        .filter_map(|f| f.parse::<u64>().ok());
    Some((fields.get(1)?.parse().ok()?, ticks.sum()))
}

/// The processor time of the control group of the agent, in milliseconds.
/// `None` where it cannot be read.
pub fn cpu_of_cgroup() -> Option<u64> {
    let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = own.lines().find_map(|l| l.strip_prefix("0::/"))?;
    let stat = std::fs::read_to_string(format!("/sys/fs/cgroup/{path}/cpu.stat")).ok()?;
    let usec = stat.lines().find_map(|l| l.strip_prefix("usage_usec "))?;
    Some(usec.trim().parse::<u64>().ok()? / 1000)
}

const OOM_SCORE: &str = "/proc/self/oom_score_adj";

/// The file with the score of the agent, and the score it was started with.
static SCORE: OnceLock<Option<(File, i32)>> = OnceLock::new();

/// Opens the score of the agent. This has to come before the agent hides its
/// memory: from then on the files of it in `/proc` belong to root.
pub fn open_score() -> Option<&'static (File, i32)> {
    let open = || {
        let own = std::fs::read_to_string(OOM_SCORE).ok()?;
        let file = File::options().write(true).open(OOM_SCORE).ok()?;
        Some((file, own.trim().parse().ok()?))
    };
    SCORE.get_or_init(open).as_ref()
}

/// Starts a program of the person so that the kernel ends it, and all that it
/// starts, before the agent when the memory of the session is used up. The
/// memory of a process that was just killed still counts for a moment. The
/// kernel may then end one more, and with equal scores that can be the agent,
/// and with it the session.
///
/// The child inherits the score, so no process of it is ever without. The
/// agent has that score only while it starts one: without privileges it may
/// go back to the value that it was started with.
pub fn first_to_go<T>(start: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    static TURN: Mutex<()> = Mutex::new(());
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let set = |mut file: &File, score: i32| file.write_all(score.to_string().as_bytes());
    let raised = open_score().filter(|(file, own)| {
        let score = own.saturating_add(PRODUCT_OOM_SCORE).min(1000);
        set(file, score).is_ok()
    });
    let started = start();
    match raised {
        Some((file, own)) => {
            if let Err(e) = set(file, *own) {
                tracing::warn!("The agent is no longer spared when memory runs out: {e}");
            }
        }
        None => tracing::warn!("The agent is not spared when memory runs out."),
    }
    started
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_has_a_higher_score_and_the_agent_keeps_its_own() {
        let own = || std::fs::read_to_string(OOM_SCORE).unwrap();
        let before = own();
        let seen = first_to_go(|| {
            let output = std::process::Command::new("sh")
                .args(["-c", "sh -c 'cat /proc/self/oom_score_adj'"])
                .output()?;
            Ok(String::from_utf8(output.stdout).unwrap())
        });
        let wanted = (before.trim().parse::<i32>().unwrap() + PRODUCT_OOM_SCORE).min(1000);
        assert_eq!(seen.unwrap().trim(), wanted.to_string());
        assert_eq!(own(), before);
        // Also when the program cannot be started.
        assert!(first_to_go(|| std::process::Command::new("/no/such").spawn()).is_err());
        assert_eq!(own(), before);
    }

    #[test]
    fn signals_have_their_names() {
        assert_eq!(signal_of("SIGTERM"), Some(Signal::TERM));
        assert_eq!(signal_of("TERM"), None);
        assert_eq!(signal_name(9), "SIGKILL");
        assert_eq!(signal_name(40), "SIG40");
        for (name, signal) in SIGNALS {
            assert_eq!(signal_name(signal.as_raw()), name);
        }
    }

    #[test]
    fn the_time_of_a_tree_is_counted() {
        let mut child = std::process::Command::new("sh")
            .args([
                "-c",
                "i=0; while [ $i -lt 200000 ]; do i=$((i+1)); done; read x",
            ])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut used = 0;
        for _ in 0..200 {
            used = cpu_of_tree(child.id());
            if used > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(child.stdin.take());
        child.wait().unwrap();
        assert!(used > 0);
        assert_eq!(cpu_of_tree(u32::MAX), 0);
    }
}
