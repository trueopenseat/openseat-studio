//! The program of the agent. In a session on a host it has no argument: its
//! environment names the bootstrap file and the runtime directory. The
//! containers of a pod give it one of the commands of [`pod`].

use openseat_studio_agent::bootstrap::Source;
use openseat_studio_agent::{canary, image, pod, run};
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
    if let Some(done) = image::main(&args) {
        return done;
    }
    if let Some(done) = pod::main(&args) {
        return done;
    }
    if !args.is_empty() {
        eprintln!("usage: openseat-studio-agent [--version]");
        return ExitCode::from(2);
    }
    run::main(Source::Own, None)
}
