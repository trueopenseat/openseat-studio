//! The agent of a session as a program, from its start to its exit status.

use crate::bootstrap::{Places, Source};
use crate::logs::{Ring, Tee};
use crate::{canary, processes, session};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use std::process::ExitCode;
use std::time::Duration;
use tokio::runtime::Runtime;

/// How often the agent looks whether a canary failed.
const CANARY_POLL: Duration = Duration::from_millis(200);
/// How long a thread without work stays: longer than any session.
const KEPT: Duration = Duration::from_secs(u32::MAX as u64);

/// Is the agent until the session ends. A backend that has no other way to
/// limit the processes of the user gives the limit here.
#[must_use]
pub fn main(source: Source, max_processes: Option<u32>) -> ExitCode {
    let lines = Ring::default();
    let tee = lines.clone();
    // The backend adds the time to each line that it keeps.
    tracing_subscriber::fmt()
        .with_writer(move || Tee(tee.clone()))
        .with_ansi(false)
        .with_target(false)
        .without_time()
        .init();
    match start(source, max_processes, lines) {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            tracing::error!(code = error.code.as_str(), "{}", error.message);
            ExitCode::FAILURE
        }
    }
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::new(ErrorCode::InternalUnexpected, error.to_string())
}

fn start(source: Source, max_processes: Option<u32>, lines: Ring) -> Result<u8> {
    // Afterwards it could not be opened any more.
    let _ = processes::open_score();
    // No core dump, and no reading of the memory by another process of the
    // account. A product that the agent starts is not bound by it.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(failed)?;
    // One thread: the parts of the agent take turns, and the children are
    // reaped between them.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .thread_keep_alive(KEPT)
        .build()
        .map_err(failed)?;
    // The one thread that asks for names. A person who has started as many
    // processes as the limit allows leaves no room to make it later, and an
    // agent that lost its connection could not come back.
    runtime.spawn_blocking(|| ());
    if let Some(most) = max_processes {
        limit_processes(most.into())?;
    }
    finish(runtime, agent(source, lines))
}

/// Holds this process and all that it starts to so many processes and
/// threads of the user. Without a capability nobody raises a hard limit
/// again.
fn limit_processes(most: u64) -> Result<()> {
    let hard = getrlimit(Resource::Nproc).maximum;
    let most = Some(hard.map_or(most, |hard| hard.min(most)));
    let limit = Rlimit {
        current: most,
        maximum: most,
    };
    setrlimit(Resource::Nproc, limit).map_err(failed)
}

/// Runs to the end of the future and no longer. A question to a resolver
/// that is silent holds a thread for seconds (five with musl, more with
/// others), which the time that a backend gives for the end is not for.
fn finish<T>(runtime: Runtime, future: impl Future<Output = T>) -> T {
    let done = runtime.block_on(future);
    runtime.shutdown_background();
    done
}

async fn agent(source: Source, lines: Ring) -> Result<u8> {
    // As the first process of a container the agent is not ended by a signal
    // that it does not handle, so it handles them before anything can wait.
    let mut stops = session::Stops::new()?;
    let places = Places::from_env_as(source)?;
    let bootstrap = places.read()?;
    if !bootstrap.is_canary() {
        return session::run(session::Start {
            places,
            bootstrap,
            lines,
            stops,
        })
        .await;
    }
    // It blocks, so it has a thread, and this one waits for the stop.
    let canary = std::thread::spawn(move || canary::run(&places, &bootstrap));
    loop {
        tokio::select! {
            () = stops.asked() => return Ok(0),
            () = tokio::time::sleep(CANARY_POLL) => {}
        }
        if canary.is_finished() {
            let ended = canary
                .join()
                .map_err(|_| std::io::Error::other("it panicked"));
            return ended.flatten().map(|never| match never {}).map_err(failed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn the_end_does_not_wait_for_a_silent_resolver() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let began = Instant::now();
        let (tell, runs) = std::sync::mpsc::channel();
        finish(runtime, async {
            // As the standard library asks for a name.
            tokio::task::spawn_blocking(move || {
                tell.send(()).unwrap();
                std::thread::sleep(Duration::from_secs(20));
            });
            runs.recv().unwrap();
        });
        assert!(began.elapsed() < Duration::from_secs(10));
    }
}
