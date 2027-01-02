//! The canary mode, in which the agent shows what an object of the backend
//! can do (AGNT-06). It dials nobody, starts no product and judges nothing.

use crate::bootstrap::Places;
use crate::files;
use openseat_studio_types::agent::{BootstrapFile, CanaryAttempt, CanaryMemory, CanaryReport};
use openseat_studio_types::names::{CANARY_FILE, PRODUCT_SOCKET};
use openseat_studio_types::secret::random;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::unix::net::UnixListener;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The first argument of a child of the canary.
const CHILD: &str = "canary-child";
const DNS_WAIT: Duration = Duration::from_secs(2);
const MEMORY_WAIT: Duration = Duration::from_secs(20);
const RESOLVERS: usize = 3;

/// Runs the canary. It returns with an error only: a canary waits for its
/// stop.
pub fn run(places: &Places, bootstrap: &BootstrapFile) -> io::Result<std::convert::Infallible> {
    let dir = &places.runtime_dir;
    let socket = dir.join(PRODUCT_SOCKET);
    let listener = UnixListener::bind(&socket)?;
    files::OwnSocket::open(&socket)?.make_private()?;
    std::thread::spawn(move || {
        for connection in listener.incoming() {
            drop(connection);
        }
    });

    let _sleepers = [child(&["sleep"])?, child(&["sleep-apart"])?];
    let report = CanaryReport {
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
        groups: rustix::process::getgroups()?
            .into_iter()
            .map(|g| g.as_raw())
            .collect(),
        xdg_runtime_dir: std::env::var("XDG_RUNTIME_DIR").ok(),
        connect: attempt(outside().is_ok()),
        resolve: attempt(resolves()),
        memory: memory(bootstrap.canary_memory_bytes.unwrap_or(0))?,
    };
    let bytes = serde_json::to_vec(&report)?;
    files::write(&dir.join(CANARY_FILE), 0o600, &bytes)?;
    tracing::info!("The canary wrote what it saw and waits for its stop.");
    loop {
        std::thread::park();
    }
}

const fn attempt(done: bool) -> CanaryAttempt {
    if done {
        CanaryAttempt::Succeeded
    } else {
        CanaryAttempt::Failed
    }
}

/// Starts this program again as one of the children.
pub(crate) fn child(args: &[&str]) -> io::Result<Child> {
    Command::new("/proc/self/exe")
        .arg(CHILD)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
}

/// Connects a socket to an address of a network that is for documents only.
/// Nothing is sent: the kernel looks for a route.
fn outside() -> io::Result<()> {
    UdpSocket::bind("0.0.0.0:0")?.connect("192.0.2.1:53")
}

/// Whether any resolver of the host answers a question.
fn resolves() -> bool {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let servers = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|a| a.trim().parse::<IpAddr>().ok())
        .take(RESOLVERS);
    let deadline = Instant::now() + DNS_WAIT;
    let asked: Vec<_> = servers.filter_map(|address| ask(address).ok()).collect();
    let mut answer = [0; 512];
    while !asked.is_empty() && Instant::now() < deadline {
        for (socket, id) in &asked {
            if let Ok(n) = socket.recv(&mut answer)
                && is_answer(&answer[..n], *id)
            {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

fn ask(server: IpAddr) -> io::Result<(UdpSocket, [u8; 2])> {
    let any: SocketAddr = if server.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0_u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(any)?;
    socket.connect((server, 53))?;
    socket.set_nonblocking(true)?;
    let id = random::<2>().map_err(|e| io::Error::other(e.message))?;
    socket.send(&question(id, "example.org"))?;
    Ok((socket, id))
}

/// One question to a resolver, with recursion: the IPv4 address of a name.
pub(crate) fn question(id: [u8; 2], name: &str) -> Vec<u8> {
    let mut out = id.to_vec();
    out.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        // The callers have names whose labels are short.
        out.push(u8::try_from(label.len()).unwrap_or(0));
        out.extend_from_slice(label.as_bytes());
    }
    out.extend_from_slice(b"\x00\x00\x01\x00\x01");
    out
}

/// Whether a resolver answered this question: with its number, and with the
/// bit that says that it is an answer.
pub(crate) fn is_answer(bytes: &[u8], id: [u8; 2]) -> bool {
    bytes.len() >= 12 && bytes[..2] == id && bytes[2] & 0x80 != 0
}

/// Starts the child that takes memory and waits for what becomes of it.
fn memory(bytes: u64) -> io::Result<CanaryMemory> {
    let mut child = child(&["fill", &bytes.to_string()])?;
    let deadline = Instant::now() + MEMORY_WAIT;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return if status.signal().is_some() {
                Ok(CanaryMemory::Killed)
            } else if status.success() {
                Ok(CanaryMemory::Exceeded)
            } else {
                Err(io::Error::other("the child that takes memory failed"))
            };
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.kill()?;
    child.wait()?;
    Ok(CanaryMemory::Held)
}

/// Runs as a child of the canary, where the arguments say so. `None` is an
/// agent of its own.
pub fn child_main(args: &[String]) -> Option<io::Result<()>> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let sleep = || loop {
        std::thread::park();
    };
    Some(match args[..] {
        [CHILD, "sleep"] => sleep(),
        [CHILD, "sleep-apart"] => match rustix::process::setsid() {
            Ok(_) => sleep(),
            Err(e) => Err(e.into()),
        },
        [CHILD, "fill", bytes] => fill(bytes.parse().unwrap_or(0)),
        _ => return None,
    })
}

fn fill(bytes: u64) -> io::Result<()> {
    std::fs::write("/proc/self/oom_score_adj", "1000")?;
    let mut held = Vec::new();
    for _ in 0..bytes.div_ceil(1 << 20) {
        // Every page is written, so the kernel has to give it.
        held.push(vec![1_u8; 1 << 20]);
    }
    std::hint::black_box(&held);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_has_the_form_of_a_resolver() {
        let asked = question([7, 9], "example.org");
        assert_eq!(asked[..12], [7, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(asked[12..], *b"\x07example\x03org\x00\x00\x01\x00\x01");
        let mut answer = asked.clone();
        assert!(!is_answer(&answer, [7, 9]));
        answer[2] |= 0x80;
        assert!(is_answer(&answer, [7, 9]));
        assert!(!is_answer(&answer, [7, 8]));
        assert!(!is_answer(&answer[..11], [7, 9]));
    }
}
