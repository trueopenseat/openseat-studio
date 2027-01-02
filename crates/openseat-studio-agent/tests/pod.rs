//! The commands of the containers of a pod, as the program itself. What
//! needs the paths of a pod is tried in a cluster (`tests/e2e/kubernetes-pods.py`).

use openseat_studio_types::kubernetes::evidence::{CanaryLine, Reached, Target};
use openseat_studio_types::kubernetes::pod::InitExit;
use std::io::{BufRead as _, BufReader};
use std::process::{Command, Output, Stdio};

fn agent(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_openseat-studio-agent"));
    command.args(args);
    command
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn the_installed_copy_is_the_same_program() {
    let dir = std::env::temp_dir().join(format!("studio-install-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let done = agent(&["install", dir.to_str().unwrap()]).output().unwrap();
    assert!(done.status.success(), "{}", stderr(&done));
    let of = |mut command: Command| command.arg("--version").output().unwrap().stdout;
    let copy = Command::new(dir.join("openseat-studio-agent"));
    assert_eq!(of(copy), of(agent(&[])));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn init_pod_ends_with_the_code_of_what_is_wrong() {
    let uid = (rustix::process::getuid().as_raw() + 1).to_string();
    let mut args = vec!["init-pod", "--identity-mode", "allocated", "--uid", &uid];
    args.extend(["--gid", &uid, "--groups", "", "--name", "ada"]);
    let done = agent(&args).output().unwrap();
    assert_eq!(done.status.code(), Some(InitExit::IdentityDiffers as i32));
    assert!(
        stderr(&done).contains(&format!("not {uid}")),
        "{}",
        stderr(&done)
    );
    assert!(done.stdout.is_empty());
    // Not whole: no command of a pod, and nothing is guessed.
    args.pop();
    assert_eq!(agent(&args).output().unwrap().status.code(), Some(2));
}

#[test]
fn the_pod_that_listens_says_so_in_one_line_and_ends_when_asked() {
    let start = || {
        let mut command = agent(&["network-canary", "listen"]);
        let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        match lines.next() {
            Some(line) => Some((child, line.unwrap(), lines)),
            None => {
                child.wait().unwrap();
                None
            }
        }
    };
    // The port is a fixed one, and another run of this test can have it.
    let started = (0..60).find_map(|_| {
        start().or_else(|| {
            std::thread::sleep(std::time::Duration::from_millis(500));
            None
        })
    });
    let (mut child, line, mut lines) = started.unwrap();
    let line: CanaryLine = serde_json::from_str(&line).unwrap();
    assert!(!line.families.is_empty());
    for attempt in &line.attempts {
        assert_eq!(attempt.target, Target::OwnListener);
        assert_eq!(attempt.reached, Reached::Yes, "{attempt:?}");
        let address = (attempt.address.unwrap(), 8491);
        std::net::TcpStream::connect(address).unwrap();
    }
    let pid = rustix::process::Pid::from_child(&child);
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    assert!(child.wait().unwrap().success());
    assert!(lines.next().is_none());
}

#[test]
fn a_test_without_certificates_is_not_made() {
    let args = [
        "network-canary",
        "try",
        "--url",
        "https://x.example/",
        "--peers",
        "192.0.2.1",
    ];
    let done = agent(&args).output().unwrap();
    assert_eq!(done.status.code(), Some(1));
    assert!(done.stdout.is_empty());
    assert!(stderr(&done).contains("TRUST_ANCHOR"), "{}", stderr(&done));
}
