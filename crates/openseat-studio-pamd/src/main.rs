//! `openseat-studio-pamd`, started by its socket. It starts itself again for
//! the parts of a request: `supervise MILLISECONDS PROGRAM...` and `check`.
//! Neither gives a caller anything that it could not do without them.

use openseat_studio_pamd::{broker::Broker, check, open_trusted, supervisor};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::names::PAMD_CONFIG_FILE;
use openseat_studio_types::pamd::Config;
use rustix::process::{DumpableBehavior, set_dumpable_behavior};
use std::ffi::OsString;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

fn internal(what: &str) -> impl Fn(std::io::Error) -> Error {
    move |e| Error::new(ErrorCode::InternalUnexpected, format!("{what}: {e}."))
}

fn broker() -> Result<()> {
    let unreadable = |why| Error::new(ErrorCode::ConfigFileUnreadable, format!("{why}."));
    let mut text = String::new();
    open_trusted(Path::new(PAMD_CONFIG_FILE), 0)
        .map_err(unreadable)?
        .read_to_string(&mut text)
        .map_err(|e| unreadable(format!("{PAMD_CONFIG_FILE}: {e}")))?;
    let broker = Broker::new(Config::parse(&text)?)?;
    let no_socket = internal("The broker is started by its socket");
    let socket = listenfd::ListenFd::from_env()
        .take_unix_listener(0)
        .and_then(|s| s.ok_or_else(|| std::io::Error::other("no socket was passed")))
        .map_err(&no_socket)?;
    // No program of a module may inherit the socket.
    rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)
        .map_err(|e| no_socket(e.into()))?;
    socket.set_nonblocking(true).map_err(&no_socket)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(internal("The broker cannot run"))?;
    runtime.block_on(async {
        broker
            .serve(tokio::net::UnixListener::from_std(socket).map_err(&no_socket)?)
            .await
    })
}

fn supervise(args: &[OsString]) -> Result<()> {
    let wrong = || Error::new(ErrorCode::InternalUnexpected, "supervise: wrong arguments.");
    let [millis, program @ ..] = args else {
        return Err(wrong());
    };
    let millis = millis.to_str().and_then(|m| m.parse().ok());
    supervisor::run(Duration::from_millis(millis.ok_or_else(wrong)?), program)
        .map_err(internal("The supervisor"))
}

fn run() -> Result<()> {
    // The memory holds passwords: no core dump, and no look into it by
    // another process.
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|e| internal("Core dumps cannot be turned off")(e.into()))?;
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let (part, rest) = args.split_first().unzip();
    match part.and_then(|p| p.to_str()) {
        None if part.is_none() => broker(),
        Some("supervise") => supervise(rest.unwrap_or_default()),
        Some("check") => check::run().map_err(internal("The request")),
        _ => Err(Error::new(
            ErrorCode::InternalUnexpected,
            "The broker takes no arguments.",
        )),
    }
}

fn main() -> ExitCode {
    // The journal has the time.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .init();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(code = error.code.as_str(), "{}", error.message);
            ExitCode::FAILURE
        }
    }
}
