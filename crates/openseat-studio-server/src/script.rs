//! Where the script of a session type runs (XTND-04): in a process of its own
//! for each start, which has nothing of the server but what it is told and
//! which the system stops. The limits of the engine inside it stop most
//! scripts earlier, and are not counted on (experiments/X-20).

pub mod worker;

use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::frame;
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::scripted::{Context, Returned};
use rustix::process::{Pid, Signal, kill_process_group};
use serde::{Deserialize, Serialize};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout_at};

/// The longest text of a script.
pub const MAX_SOURCE: usize = 64 * 1024;
/// The longest answer of one, as JSON.
pub const MAX_RESULT: usize = 64 * 1024;
/// How deep the dicts and lists of an answer may stand in each other.
pub const MAX_DEPTH: usize = 4;
/// How much of what a script prints is logged.
const MAX_OUTPUT: usize = 64 * 1024;
/// When a worker is killed.
const DEADLINE: Duration = Duration::from_secs(2);
/// How long a start waits for its turn before that, so that both together
/// stay within the five seconds of a resolution.
const TURN: Duration = Duration::from_millis(2500);
/// How many run at once, each with 256 MiB at most.
const AT_ONCE: usize = 4;

/// The hidden command of this program that is the worker.
pub const COMMAND: &str = "script-worker";

/// What the worker is told.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Task {
    source: String,
    ctx: Context,
}

/// What it answers.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Answer {
    Returned(Returned),
    Refused {
        why: Refusal,
        /// For the log of the operator.
        what: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Refusal {
    Load,
    Evaluation,
    Steps,
    Heap,
    Stack,
    Result,
}

/// Runs a script.
pub trait Scripts: Send + Sync {
    /// What `plan(ctx)` of this script returns. `name` is the session type.
    fn plan<'a>(
        &'a self,
        name: &'a str,
        source: &'a str,
        ctx: Context,
    ) -> BoxFuture<'a, Result<Returned>>;
}

/// Runs each script in a process of this program.
pub struct Workers {
    program: PathBuf,
    turns: Semaphore,
}

impl Workers {
    /// Workers of the program at this path.
    #[must_use]
    pub fn new(program: PathBuf) -> Self {
        Self {
            program,
            turns: Semaphore::new(AT_ONCE),
        }
    }

    async fn run(&self, name: &str, source: &str, ctx: Context) -> Result<Returned> {
        if source.len() > MAX_SOURCE {
            return Err(limit(name, "source"));
        }
        let task = Task {
            source: source.to_owned(),
            ctx,
        };
        let task = frame::encode(&task).map_err(|_| limit(name, "source"))?;
        let turn = tokio::time::timeout(TURN, self.turns.acquire()).await;
        let Ok(Ok(_turn)) = turn else {
            return Err(limit(name, "turn").with("undecided", true));
        };
        let end = Instant::now() + DEADLINE;
        let failed = |e: std::io::Error| {
            tracing::error!(
                session_type = name,
                "the worker of a script does not start: {e}"
            );
            Error::of(ErrorCode::InternalUnexpected)
        };
        let mut child = Command::new(&self.program)
            .arg(COMMAND)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .map_err(failed)?;
        let pid = child.id().and_then(|id| i32::try_from(id).ok());
        let mut group = Group(pid.and_then(Pid::from_raw));
        let (stdin, stdout, stderr) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let tell = async {
            if let Some(mut stdin) = stdin {
                // A worker that has ended already says why by its end.
                let _ = stdin.write_all(&task).await;
            }
        };
        let work = async { tokio::join!(tell, answer(stdout), printed(stderr), child.wait()) };
        let done = timeout_at(end, work).await;
        let Ok(((), answer, (print, dropped), status)) = done else {
            // `group` kills it, and `child` waits for it.
            return Err(limit(name, "time"));
        };
        group.0 = None;
        if !print.is_empty() {
            let text = String::from_utf8_lossy(&print);
            tracing::info!(session_type = name, dropped, "a script printed: {text}");
        }
        match answer {
            Some(Answer::Returned(returned)) => Ok(returned),
            Some(Answer::Refused { why, what }) => {
                tracing::warn!(session_type = name, "a script was refused: {what}");
                Err(match why {
                    Refusal::Load => Error::of(ErrorCode::ScriptLoadRefused),
                    Refusal::Evaluation => Error::of(ErrorCode::ScriptEvaluationFailed),
                    Refusal::Steps => limit(name, "steps"),
                    Refusal::Heap => limit(name, "heap"),
                    Refusal::Stack => limit(name, "stack"),
                    Refusal::Result => limit(name, "result"),
                }
                .with("session_type", name))
            }
            None => {
                let xcpu = Signal::XCPU.as_raw();
                let signal = status.ok().and_then(|s| s.signal());
                let cause = if signal == Some(xcpu) {
                    "processor time"
                } else {
                    "worker ended"
                };
                tracing::warn!(
                    session_type = name,
                    ?signal,
                    "the worker of a script ended without an answer"
                );
                Err(limit(name, cause))
            }
        }
    }
}

impl Scripts for Workers {
    fn plan<'a>(
        &'a self,
        name: &'a str,
        source: &'a str,
        ctx: Context,
    ) -> BoxFuture<'a, Result<Returned>> {
        Box::pin(self.run(name, source, ctx))
    }
}

/// Every limit is one code with its cause.
pub(crate) fn limit(name: &str, cause: &str) -> Error {
    Error::of(ErrorCode::ScriptLimitExceeded)
        .with("session_type", name)
        .with("cause", cause)
}

/// The one frame of the worker. Anything else is no answer.
async fn answer(from: Option<impl AsyncRead + Unpin>) -> Option<Answer> {
    let mut from = from?;
    let mut head = [0; 4];
    from.read_exact(&mut head).await.ok()?;
    let len = frame::body_len(head).ok()?;
    let mut body = Vec::new();
    // Room for the name of the answer around it.
    let most = MAX_RESULT as u64 + 1024;
    (&mut from).take(most).read_to_end(&mut body).await.ok()?;
    (body.len() == len).then(|| frame::decode(&body).ok())?
}

/// The first part of what is printed, and how many bytes came after it. All
/// of it is read, so that a script does not wait for a reader.
async fn printed(from: Option<impl AsyncRead + Unpin>) -> (Vec<u8>, u64) {
    let mut out = Vec::new();
    let mut dropped = 0;
    if let Some(mut from) = from {
        let _ = (&mut from)
            .take(MAX_OUTPUT as u64)
            .read_to_end(&mut out)
            .await;
        dropped = tokio::io::copy(&mut from, &mut tokio::io::sink())
            .await
            .unwrap_or(0);
    }
    (out, dropped)
}

/// Ends a worker that is not waited for any more. It is told off once it has
/// ended, because its number may then be another's.
struct Group(Option<Pid>);

impl Drop for Group {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            // It fails only where nothing is left.
            let _ = kill_process_group(pid, Signal::KILL);
        }
    }
}
