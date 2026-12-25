//! The program of the agent. It has no argument: its environment names the
//! bootstrap file and the runtime directory.

use openseat_studio_agent::logs::{Ring, Tee};
use openseat_studio_agent::{bootstrap, canary, processes, session};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use std::process::ExitCode;

/// The exit status of an agent that was started as root (`EX_CONFIG`).
const IS_ROOT: u8 = 78;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        println!("openseat-studio-agent {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    // Before anything is read: the session never runs as root (INV-AGNT-02).
    if rustix::process::geteuid().is_root() || rustix::process::getuid().is_root() {
        eprintln!("The agent does not run as root.");
        return ExitCode::from(IS_ROOT);
    }
    if let Some(done) = canary::child_main(&args) {
        return if done.is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    if !args.is_empty() {
        eprintln!("usage: openseat-studio-agent [--version]");
        return ExitCode::from(2);
    }
    let lines = Ring::default();
    let tee = lines.clone();
    // The backend adds the time to each line that it keeps.
    tracing_subscriber::fmt()
        .with_writer(move || Tee(tee.clone()))
        .with_ansi(false)
        .with_target(false)
        .without_time()
        .init();
    match run(lines) {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            tracing::error!(code = error.code.as_str(), "{}", error.message);
            ExitCode::FAILURE
        }
    }
}

fn run(lines: Ring) -> Result<u8> {
    let failed = |e: std::io::Error| Error::new(ErrorCode::InternalUnexpected, e.to_string());
    // Afterwards it could not be opened any more.
    let _ = processes::open_score();
    // No core dump, and no reading of the memory by another process of the
    // account. A product that the agent starts is not bound by it.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| failed(e.into()))?;
    let places = bootstrap::Places::from_env()?;
    let bootstrap = bootstrap::read(&places.file)?;
    if bootstrap.is_canary() {
        return canary::run(&places, &bootstrap)
            .map(|never| match never {})
            .map_err(failed);
    }
    // One thread: the parts of the agent take turns, and the children are
    // reaped between them.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failed)?
        .block_on(session::run(session::Start {
            places,
            bootstrap,
            lines,
        }))
}
