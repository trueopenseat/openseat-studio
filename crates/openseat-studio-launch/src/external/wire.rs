//! One process of an external backend and the frames that go to and from it
//! (BCON-02).
//!
//! What the process says is believed only as far as its form is right. The
//! first thing that is not ends this process for good: after it nobody knows
//! where the next frame begins, or what the process has done.

use crate::trust::Trust;
use crate::*;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::frame;
use openseat_studio_types::secret::holds_agent_secret;
use openseat_studio_types::time::{Clock, SystemClock};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::process::Stdio;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

/// The one version of the wire.
pub const CONTRACT_VERSION: i64 = 1;
/// How much of the error output of one process is logged.
const MAX_STDERR: usize = 64 * 1024;
/// How many questions in a row may stay without an answer.
const MAX_MISSED: u8 = 3;
/// The longest text of an error that is passed on, in characters.
const MAX_TEXT: usize = 1000;
/// Where a backend finds the programs that it calls.
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The times of the wire.
#[derive(Clone, Copy, Debug)]
pub struct Times {
    /// For the first frame of a process.
    pub hello: Duration,
    /// For an answer that changes nothing.
    pub question: Duration,
    /// For one page of a listing.
    pub page: Duration,
    /// Before the first restart. It doubles with each one after it.
    pub pause: Duration,
    /// The longest time before a restart.
    pub longest_pause: Duration,
    /// How long a process has to work for the pause to be the first again.
    pub steady: Duration,
    /// Between two questions about events.
    pub events: Duration,
    /// Between two questions about a log that has no more for now.
    pub follow: Duration,
}

impl Default for Times {
    fn default() -> Self {
        Self {
            hello: Duration::from_secs(10),
            question: Duration::from_secs(10),
            page: Duration::from_secs(30),
            pause: Duration::from_secs(1),
            longest_pause: Duration::from_secs(30),
            steady: Duration::from_secs(60),
            events: Duration::from_secs(5),
            follow: Duration::from_secs(1),
        }
    }
}

/// One of the operations of the wire.
#[derive(Debug)]
pub(super) struct Operation {
    pub name: &'static str,
    /// The code of its passed deadline.
    pub late: ErrorCode,
    /// Whether nobody knows what happened when no answer came.
    pub changes: bool,
    /// The codes that it may answer.
    pub codes: &'static [ErrorCode],
}

/// A backend that was started once more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restart {
    /// The name of the backend.
    pub backend: String,
    /// The version that the ended process spoke, where it got that far.
    pub contract_version: Option<i64>,
    /// Why it ended.
    pub cause: String,
}

/// What is needed to start the process.
pub(super) struct Program {
    pub backend: String,
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub trust: Trust,
    /// The first frame of the Studio.
    pub hello: Value,
    pub times: Times,
    pub restarts: mpsc::UnboundedSender<Restart>,
}

impl Program {
    fn unavailable(&self, why: &str) -> Error {
        unavailable(&self.backend, why)
    }
}

fn unavailable(backend: &str, why: &str) -> Error {
    Error::new(
        ErrorCode::LauncherUnavailable,
        format!("The backend {backend} is not available: {why}."),
    )
    .with("backend", backend)
}

#[derive(Clone)]
enum Phase {
    Starting,
    Up(Arc<Incarnation>),
    /// Not now, and why.
    Down(Error),
    /// Not before the Studio starts again.
    Refused(Error),
}

/// The process of a backend: started when it is first needed, and again after
/// a while when it ends.
pub(super) struct Wire {
    program: Arc<Program>,
    phase: watch::Sender<Phase>,
    keeper: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Wire {
    fn drop(&mut self) {
        // The process goes with the task.
        if let Some(keeper) = lock(&self.keeper).take() {
            keeper.abort();
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Wire {
    pub fn new(program: Program) -> Self {
        Self {
            program: Arc::new(program),
            phase: watch::Sender::new(Phase::Starting),
            keeper: Mutex::default(),
        }
    }

    pub fn times(&self) -> &Times {
        &self.program.times
    }

    /// The process that runs now. The first caller starts it.
    pub async fn up(&self) -> Result<Arc<Incarnation>> {
        {
            let mut keeper = lock(&self.keeper);
            let refused = matches!(*self.phase.borrow(), Phase::Refused(_));
            if !refused && keeper.as_ref().is_none_or(JoinHandle::is_finished) {
                self.phase.send_replace(Phase::Starting);
                let kept = keep(self.program.clone(), self.phase.clone());
                *keeper = Some(tokio::spawn(kept));
            }
        }
        let mut phase = self.phase.subscribe();
        let found = phase.wait_for(|p| !matches!(p, Phase::Starting)).await;
        match found.map(|p| p.clone()) {
            Ok(Phase::Up(process)) => Ok(process),
            Ok(Phase::Down(error) | Phase::Refused(error)) => Err(error),
            Ok(Phase::Starting) | Err(_) => Err(self.program.unavailable("it does not start")),
        }
    }
}

/// How the life of one process ended.
struct End {
    version: Option<i64>,
    cause: String,
    /// It worked for so long that its end is no part of a series.
    steady: bool,
    /// It speaks another version, and would after a restart too.
    refused: Option<i64>,
}

/// Runs the process, one life after the other.
async fn keep(program: Arc<Program>, phase: watch::Sender<Phase>) {
    let times = program.times;
    let mut pause = times.pause;
    let mut last: Option<End> = None;
    loop {
        let path = match program.trust.program(&program.executable) {
            Ok(path) => path,
            Err(why) => {
                phase.send_replace(Phase::Down(program.unavailable(&why)));
                if last.is_none() {
                    // The next call looks again.
                    return;
                }
                tokio::time::sleep(pause).await;
                continue;
            }
        };
        if let Some(end) = last.take() {
            phase.send_replace(Phase::Starting);
            let _ = program.restarts.send(Restart {
                backend: program.backend.clone(),
                contract_version: end.version,
                cause: end.cause,
            });
        }
        let end = live(&program, &path, &phase).await;
        let backend = &program.backend;
        if let Some(version) = end.refused {
            let error = Error::new(
                ErrorCode::ExtensionVersionUnsupported,
                format!(
                    "The backend {backend} speaks the contract_version {version}, and this Studio {CONTRACT_VERSION}."
                ),
            );
            tracing::error!(backend, %error, "an external backend is not used");
            phase.send_replace(Phase::Refused(error));
            return;
        }
        phase.send_replace(Phase::Down(program.unavailable(&end.cause)));
        if end.steady {
            pause = times.pause;
        }
        tracing::warn!(
            backend,
            cause = end.cause,
            ?pause,
            "an external backend ended"
        );
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(times.longest_pause);
        last = Some(end);
    }
}

/// One process from its start to its end.
async fn live(program: &Program, path: &Path, phase: &watch::Sender<Phase>) -> End {
    let end = |version, cause: String| End {
        version,
        cause,
        steady: false,
        refused: None,
    };
    // Nothing of the environment of the server goes along, and no descriptor.
    let (streams, theirs) = match streams() {
        Ok(streams) => streams,
        Err(e) => return end(None, format!("it cannot be joined: {}", e.kind())),
    };
    let [stdin, stdout, stderr] = theirs.map(Stdio::from);
    let mut command = Command::new(path);
    command
        .args(&program.args)
        .env_clear()
        .env("PATH", PATH)
        .env("LANG", "C.UTF-8")
        .current_dir("/")
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr)
        .process_group(0)
        .kill_on_drop(true);
    let child = command.spawn();
    // Its ends would keep the streams open.
    drop(command);
    let mut child = match child {
        Ok(child) => child,
        Err(e) => return end(None, format!("it cannot be started: {}", e.kind())),
    };
    let [mut stdin, mut stdout, stderr] = streams;
    let (out, mut frames) = mpsc::unbounded_channel::<Vec<u8>>();
    // They end with this function, and the pipes with them.
    let mut around = JoinSet::new();
    around.spawn(log_errors(program.backend.clone(), stderr));
    around.spawn(async move {
        while let Some(bytes) = frames.recv().await {
            // A process that does not read is found by its deadlines.
            if stdin.write_all(&bytes).await.is_err() {
                break;
            }
        }
    });
    match frame::encode(&program.hello) {
        Ok(hello) => drop(out.send(hello)),
        Err(error) => return end(None, error.to_string()),
    }
    let answer = match timeout(program.times.hello, read(&mut stdout)).await {
        Ok(Ok(Some(answer))) => version_of(&answer),
        Ok(Ok(None)) => Err(ended(&mut child).await),
        Ok(Err(cause)) => Err(cause),
        Err(_) => Err("it sent no hello in time".into()),
    };
    let version = match answer {
        Ok(CONTRACT_VERSION) => CONTRACT_VERSION,
        Ok(other) => {
            return End {
                refused: Some(other),
                ..end(Some(other), String::new())
            };
        }
        Err(cause) => return end(None, cause),
    };
    let began = Instant::now();
    let process = Arc::new(Incarnation {
        version,
        backend: program.backend.clone(),
        out,
        calls: Mutex::default(),
        over: watch::Sender::new(None),
        capabilities: Mutex::default(),
    });
    phase.send_replace(Phase::Up(process.clone()));
    let mut over = process.over.subscribe();
    let cause = tokio::select! {
        cause = listen(&process, &mut stdout) => match cause {
            Some(cause) => cause,
            None => ended(&mut child).await,
        },
        cause = async {
            let cause = over.wait_for(Option::is_some).await;
            cause.ok().and_then(|c| c.clone()).unwrap_or_default()
        } => cause,
    };
    process.end(&cause);
    // Its objects are not its children, and nothing else of it is ended.
    let _ = child.start_kill();
    let _ = timeout(Duration::from_secs(5), child.wait()).await;
    End {
        steady: began.elapsed() >= program.times.steady,
        ..end(Some(version), cause)
    }
}

/// The input, the output and the error output of a process: our ends, and its
/// own.
///
/// They are sockets and no pipes. A program that lets the kernel copy into a
/// pipe holds the lock of the pipe while it waits for the source, and a reader
/// of the pipe then sleeps in the kernel, where nothing ends its thread. So one
/// harmless program could stop the server.
fn streams() -> std::io::Result<([UnixStream; 3], [OwnedFd; 3])> {
    let pair = || {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
        ours.set_nonblocking(true)?;
        Ok::<_, std::io::Error>((UnixStream::from_std(ours)?, OwnedFd::from(theirs)))
    };
    let (a, b, c) = (pair()?, pair()?, pair()?);
    Ok(([a.0, b.0, c.0], [a.1, b.1, c.1]))
}

/// Says how a process ended that has closed its output.
async fn ended(child: &mut tokio::process::Child) -> String {
    match timeout(Duration::from_secs(1), child.wait()).await {
        Ok(Ok(status)) => format!("it ended with {status}"),
        _ => "it closed its output".into(),
    }
}

/// Reads one frame. `None` where the stream ends between two.
async fn read(from: &mut (impl AsyncRead + Unpin)) -> Result<Option<Map<String, Value>>, String> {
    let broken = |_| "it ended in the middle of a frame".to_owned();
    let mut head = [0; 4];
    match from.read(&mut head[..1]).await {
        Ok(0) | Err(_) => return Ok(None),
        Ok(_) => {}
    }
    from.read_exact(&mut head[1..]).await.map_err(broken)?;
    let len = frame::body_len(head).map_err(|e| e.to_string())?;
    if len == 0 {
        return Err("it sent an empty frame".into());
    }
    let mut body = vec![0; len];
    from.read_exact(&mut body).await.map_err(broken)?;
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|_| "it sent a frame that is not one JSON object".into())
}

/// The version of the hello of a backend. A member that is not known says
/// nothing, and no feature is known.
fn version_of(hello: &Map<String, Value>) -> Result<i64, String> {
    let features = hello.get("features").and_then(Value::as_array);
    let version = hello.get("contract_version").and_then(Value::as_i64);
    match (version, features) {
        (Some(version), Some(names)) if names.iter().all(Value::is_string) => Ok(version),
        _ => Err("its first frame is not a hello".into()),
    }
}

/// Hands every answer to its caller. It gives what was wrong, or `None` where
/// the output ended.
async fn listen(process: &Incarnation, from: &mut (impl AsyncRead + Unpin)) -> Option<String> {
    loop {
        match read(from).await {
            Ok(Some(frame)) => {
                if let Err(cause) = process.take(frame) {
                    return Some(cause);
                }
            }
            Ok(None) => return None,
            Err(cause) => return Some(cause),
        }
    }
}

/// Logs what the process writes about itself, as far as the cap, and reads on
/// so that it never waits for a full pipe.
async fn log_errors(backend: String, mut from: impl AsyncRead + Unpin) {
    let mut left = MAX_STDERR;
    let mut line = Vec::new();
    let mut part = [0; 4096];
    let tell = |line: &mut Vec<u8>| {
        if !line.is_empty() {
            let text = clean(&String::from_utf8_lossy(line));
            tracing::warn!(backend, "the backend says: {text}");
            line.clear();
        }
    };
    while let Ok(n @ 1..) = from.read(&mut part).await {
        if left == 0 {
            continue;
        }
        let kept = n.min(left);
        left -= kept;
        for byte in &part[..kept] {
            match byte {
                b'\n' => tell(&mut line),
                byte => line.push(*byte),
            }
        }
        if left == 0 {
            tell(&mut line);
            tracing::warn!(
                backend,
                "the backend wrote more than {MAX_STDERR} bytes, and the rest is not logged"
            );
        }
    }
    tell(&mut line);
}

/// A text of a backend, as it may stand in a log or an answer.
pub(super) fn clean(text: &str) -> String {
    if holds_agent_secret(text) {
        return "(a text with a secret, which is not shown)".into();
    }
    let shown = |c: char| if c.is_control() { ' ' } else { c };
    text.chars().take(MAX_TEXT).map(shown).collect()
}

type Answer = Result<Value>;

/// One life of the process.
pub(super) struct Incarnation {
    pub version: i64,
    backend: String,
    out: mpsc::UnboundedSender<Vec<u8>>,
    calls: Mutex<Calls>,
    /// Why nothing of it counts any more.
    over: watch::Sender<Option<String>>,
    /// What it answered last. It does not outlive the process.
    pub capabilities: Mutex<Option<Capabilities>>,
}

#[derive(Default)]
struct Calls {
    last: u64,
    open: HashMap<u64, (&'static Operation, oneshot::Sender<Answer>)>,
    /// Questions that nobody waits for any more. One answer to each may
    /// still come.
    late: HashMap<u64, &'static Operation>,
    /// How many questions in a row were not answered in time.
    missed: u8,
}

/// A request that may be given up at any moment.
struct Asked<'a> {
    process: &'a Incarnation,
    id: u64,
    operation: &'static Operation,
    deadline: Instant,
}

impl Drop for Asked<'_> {
    fn drop(&mut self) {
        self.process.give_up(self);
    }
}

impl Incarnation {
    /// Asks, and waits for the answer until the deadline. A result that is
    /// not of the form that was asked for ends the process.
    pub async fn ask<T: DeserializeOwned>(
        &self,
        operation: &'static Operation,
        params: Value,
        deadline: Instant,
    ) -> Result<T> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(self.about(deadline_passed(operation.late)));
        }
        let (to, answer) = oneshot::channel();
        let asked = {
            let mut calls = lock(&self.calls);
            if let Some(cause) = &*self.over.borrow() {
                return Err(unavailable(&self.backend, cause));
            }
            let id = calls.last + 1;
            let request = json!({
                "id": id,
                "operation": operation.name,
                "deadline": SystemClock.now().plus(left),
                "params": params,
            });
            let bytes = frame::encode(&request).map_err(|e| {
                unavailable(&self.backend, &format!("a request cannot be sent, {e}"))
            })?;
            calls.last = id;
            calls.open.insert(id, (operation, to));
            // Where nobody writes any more, the end of the process is near.
            let _ = self.out.send(bytes);
            Asked {
                process: self,
                id,
                operation,
                deadline,
            }
        };
        let answer = match tokio::time::timeout_at(deadline.into(), answer).await {
            Ok(Ok(answer)) => answer?,
            Ok(Err(_)) => return Err(self.gone()),
            Err(_) => {
                drop(asked);
                return Err(self.about(deadline_passed(operation.late)));
            }
        };
        serde_json::from_value(answer)
            .map_err(|_| self.breach(&format!("its answer to {} is not a result", operation.name)))
    }

    fn about(&self, error: Error) -> Error {
        error.with("backend", self.backend.as_str())
    }

    fn gone(&self) -> Error {
        let cause = self.over.borrow().clone().unwrap_or_default();
        unavailable(&self.backend, &cause)
    }

    /// Ends the process because of something it did, and gives the error for
    /// the call that found it.
    pub fn breach(&self, cause: &str) -> Error {
        self.end(cause);
        self.gone()
    }

    /// Lets every open call fail, and every later one.
    fn end(&self, cause: &str) {
        let mut calls = lock(&self.calls);
        self.over.send_if_modified(|over| {
            let first = over.is_none();
            if first {
                *over = Some(cause.to_owned());
            }
            first
        });
        calls.open.clear();
    }

    /// Takes one frame after the hello, which has to be the one answer to a
    /// request.
    fn take(&self, mut frame: Map<String, Value>) -> Result<(), String> {
        let id = frame.get("id").and_then(Value::as_u64);
        let id = id.ok_or("it sent a frame that answers nothing")?;
        let answer = match (frame.remove("result"), frame.remove("error")) {
            (Some(result), None) => Ok(result),
            (None, Some(error)) => Err(error),
            _ => return Err("its answer has not one of a result and an error".into()),
        };
        let mut calls = lock(&self.calls);
        let (operation, to) = match (calls.open.remove(&id), calls.late.remove(&id)) {
            (Some((operation, to)), _) => (operation, Some(to)),
            (None, Some(operation)) => (operation, None),
            (None, None) => return Err("it answered a request that is not open".into()),
        };
        calls.missed = 0;
        drop(calls);
        let answer = match answer {
            Ok(result) => Ok(result),
            Err(error) => Err(self.refusal(operation, &error)?),
        };
        if let Some(to) = to {
            let _ = to.send(answer);
        }
        Ok(())
    }

    /// The error of a backend as the caller gets it: its code, and its texts.
    fn refusal(&self, operation: &Operation, error: &Value) -> Result<Error, String> {
        let code = error.get("code").cloned().unwrap_or_default();
        let code: ErrorCode =
            serde_json::from_value(code).map_err(|_| "its error has no code of the Studio")?;
        let message = error.get("message").and_then(Value::as_str);
        let message = message.ok_or("its error has no message")?;
        let detail = match error.get("detail") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(text)) => text.clone(),
            Some(other) => other.to_string(),
        };
        // Only this way does an operation without codes refuse anything.
        let not_known = code == ErrorCode::LauncherUnavailable && detail.starts_with("unknown_");
        if !operation.codes.contains(&code) && !not_known {
            return Err(format!(
                "it answered {} with the code {code}",
                operation.name
            ));
        }
        let mut told = self.about(Error::new(code, clean(message)));
        if detail == "deadline" {
            told = told.with("deadline", true);
        }
        if !detail.is_empty() {
            told = told.with("detail", clean(&detail));
        }
        Ok(told)
    }

    /// Nobody waits for the answer any more. If its time was over, that
    /// counts against the process.
    fn give_up(&self, asked: &Asked<'_>) {
        let mut calls = lock(&self.calls);
        if calls.open.remove(&asked.id).is_none() {
            return;
        }
        calls.late.insert(asked.id, asked.operation);
        // A caller with the same limit of its own may be a little faster.
        let end = asked.deadline.checked_sub(Duration::from_millis(100));
        if end.is_some_and(|end| Instant::now() < end) {
            return;
        }
        calls.missed += 1;
        let missed = calls.missed;
        drop(calls);
        let name = asked.operation.name;
        if asked.operation.changes {
            self.end(&format!("it did not answer {name} in time"));
        } else if missed >= MAX_MISSED {
            self.end(&format!("it did not answer {missed} questions in a row"));
        }
    }
}
