//! Stands in the place of the agent in a container, for the tests in
//! `real_host.rs` of the launcher. It reads what to do from the file `do` in
//! the runtime directory of the session, and says in the file `did` what came
//! of it. A canary runs as in the agent. It is a program without a library,
//! because the root of a canary is empty.

use openseat_studio_agent::{bootstrap, canary, session::Stops};
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitCode};
use std::time::Duration;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(done) = canary::child_main(&args) {
        return done.map_or(ExitCode::FAILURE, |()| ExitCode::SUCCESS);
    }
    if let Some(done) = openseat_studio_agent::image::main(&args) {
        return done;
    }
    if args == ["--version"] {
        println!("openseat-studio-agent {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(serve())
}

async fn serve() -> ExitCode {
    let mut stops = Stops::new().unwrap();
    let places = bootstrap::Places::from_env().unwrap();
    let material = bootstrap::read(&places.file).unwrap();
    let dir = places.runtime_dir.clone();
    if material.is_canary() {
        std::thread::spawn(move || canary::run(&places, &material).unwrap());
        stops.asked().await;
        return ExitCode::SUCCESS;
    }
    let socket = dir.join("product.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    println!("the stand-in is ready");
    loop {
        tokio::select! {
            () = stops.asked() => return ExitCode::SUCCESS,
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        let order = match std::fs::read_to_string(dir.join("do")) {
            Ok(order) => order,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => panic!("{e}"),
        };
        std::fs::remove_file(dir.join("do")).unwrap();
        let words: Vec<&str> = order.split_whitespace().collect();
        let did = match words[..] {
            ["exit", code] => {
                println!("it ends");
                return ExitCode::from(code.parse::<u8>().unwrap());
            }
            ["fill", bytes] => fill(bytes),
            ["crowd"] => crowd(),
            _ => fork(),
        };
        std::fs::write(dir.join("did.new"), did).unwrap();
        std::fs::rename(dir.join("did.new"), dir.join("did")).unwrap();
    }
}

fn itself(args: &[&str]) -> Command {
    let mut command = Command::new("/proc/self/exe");
    command.arg("canary-child").args(args);
    command
}

/// A child that takes so much memory, as a product would.
fn fill(bytes: &str) -> &'static str {
    let ended = itself(&["fill", bytes]).status().unwrap();
    match ended.signal() {
        Some(9) => "killed",
        _ => "it got the memory",
    }
}

/// As many children as the limit allows, which then go again.
fn crowd() -> &'static str {
    const FAR_TOO_MANY: usize = 4096;
    let mut children = Vec::new();
    let refused = loop {
        match itself(&["sleep"]).spawn() {
            Ok(child) => children.push(child),
            Err(_) => break true,
        }
        if children.len() == FAR_TOO_MANY {
            break false;
        }
    };
    // Whoever needs a thread now does not get it from the container.
    std::thread::sleep(Duration::from_secs(2));
    for child in &mut children {
        let _ = child.kill();
        let _ = child.wait();
    }
    if refused { "refused" } else { "no limit" }
}

#[allow(
    clippy::zombie_processes,
    reason = "they stay for the stop of the test"
)]
fn fork() -> &'static str {
    itself(&["sleep"]).spawn().unwrap();
    itself(&["sleep-apart"]).spawn().unwrap();
    // One whose parent is gone.
    let orphan = Command::new("/bin/sh")
        .args(["-c", "sleep 1000 & exit 0"])
        .status();
    assert!(orphan.unwrap().success());
    "forked"
}
