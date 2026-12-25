//! Prototype of the PAM broker: one listening socket from systemd, a peer
//! check, one supervisor and PAM child for each authentication, one answer.
use nonstick::items::{Items, ItemsMut};
use nonstick::{
    AuthnFlags, ConversationAdapter, ErrorCode, PamShared, Result as PamResult, Transaction,
    TransactionBuilder,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const FLOOR: Duration = Duration::from_millis(500);
const MIN_UID: u32 = 1000;
const MAX_UID: u32 = 59999;

#[derive(Serialize, Deserialize)]
struct Auth {
    op: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    client_address: String,
}

struct Answers(String);
impl ConversationAdapter for Answers {
    fn prompt(&self, _: impl AsRef<OsStr>) -> PamResult<OsString> {
        Err(ErrorCode::ConversationError)
    }
    fn masked_prompt(&self, _: impl AsRef<OsStr>) -> PamResult<OsString> {
        Ok(self.0.clone().into())
    }
    fn error_msg(&self, m: impl AsRef<OsStr>) {
        eprintln!("pam message dropped: {}", m.as_ref().to_string_lossy())
    }
    fn info_msg(&self, m: impl AsRef<OsStr>) {
        eprintln!("pam message dropped: {}", m.as_ref().to_string_lossy())
    }
}

fn code(e: ErrorCode, acct: bool) -> &'static str {
    use ErrorCode as E;
    match e {
        E::AccountExpired | E::PermissionDenied if acct => "identity.account_locked",
        E::NewAuthTokRequired if acct => "auth.password_expired",
        E::AuthInfoUnavailable | E::Abort | E::SystemError | E::ServiceError => {
            "identity.directory_unavailable"
        }
        _ => "auth.invalid_credentials",
    }
}

/// Runs in a process of its own, as root, and never changes its uid.
fn child() {
    if std::env::var_os("PAMD_NOT_DUMPABLE").is_some() {
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
            .expect("dumpable");
    }
    let req: Auth = serde_json::from_reader(std::io::stdin()).expect("request");
    let service = std::env::var("PAMD_SERVICE").unwrap_or("openseat-studio".into());
    let run = || -> Result<Value, (&'static str, String)> {
        let start = |e: ErrorCode| ("identity.directory_unavailable", format!("start {e:?}"));
        let mut t = TransactionBuilder::new_with_service(&service)
            .username(&req.user)
            .build(Answers(req.password.clone()).into_conversation())
            .map_err(start)?;
        t.items_mut()
            .set_remote_host(Some(OsStr::new(&req.client_address)))
            .map_err(start)?;
        t.authenticate(AuthnFlags::empty())
            .map_err(|e| (code(e, false), format!("authenticate {e:?}")))?;
        t.account_management(AuthnFlags::empty())
            .map_err(|e| (code(e, true), format!("acct_mgmt {e:?}")))?;
        let name = t
            .items()
            .user()
            .ok()
            .flatten()
            .ok_or(("identity.no_account", "no PAM_USER".to_string()))?;
        let u = uzers::get_user_by_name(&name).ok_or(("identity.no_account", "nss".to_string()))?;
        if !(MIN_UID..=MAX_UID).contains(&u.uid()) {
            return Err(("auth.not_permitted", format!("uid {}", u.uid())));
        }
        let g: Vec<String> = uzers::get_user_groups(u.name(), u.primary_group_id())
            .unwrap_or_default()
            .iter()
            .map(|g| g.name().to_string_lossy().into_owned())
            .collect();
        Ok(
            json!({"result": "ok", "uid": u.uid(), "name": u.name().to_string_lossy(), "gid": u.primary_group_id(), "groups": g}),
        )
    };
    let v = match run() {
        Ok(v) => {
            eprintln!("pam result for {}: PAM_SUCCESS", req.user);
            v
        }
        Err((c, why)) => {
            eprintln!("pam result for {}: {why}", req.user);
            json!({"result": c})
        }
    };
    println!("{v}");
}

fn frame(s: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let mut n = [0u8; 4];
    s.read_exact(&mut n)?;
    let n = u32::from_be_bytes(n) as usize;
    if n > 1 << 20 {
        return Err(std::io::Error::other("frame too long"));
    }
    let mut b = vec![0; n];
    s.read_exact(&mut b)?;
    Ok(b)
}
fn reply(s: &mut UnixStream, v: &Value) -> std::io::Result<()> {
    let b = v.to_string().into_bytes();
    s.write_all(&(b.len() as u32).to_be_bytes())?;
    s.write_all(&b)
}

fn env_ms(name: &str, default: u64) -> Duration {
    Duration::from_millis(
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default),
    )
}

/// The child of one request: reaper of everything the PAM steps start.
/// It passes the one result line on, ends every descendant and ends.
fn supervise() {
    openseat_shim::sweep::become_reaper();
    let deadline = env_ms("PAMD_DEADLINE_MS", 15_000);
    let t = Instant::now();
    let mut c = Command::new("/proc/self/exe")
        .arg("child")
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .process_group(0)
        .spawn()
        .expect("child");
    let mut status = None;
    while status.is_none() && t.elapsed() < deadline {
        status = c.try_wait().unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    if let Some(s) = status {
        // The result is a short line and is in the pipe already. A program
        // that still holds the pipe must not hold this read.
        let mut line = String::new();
        if s.success() {
            let _ = std::io::BufRead::read_line(
                &mut std::io::BufReader::new(c.stdout.take().unwrap()),
                &mut line,
            );
        }
        if line.is_empty() {
            eprintln!("child ended without a result: {s}");
        }
        println!("{}", line.trim());
    }
    let left = openseat_shim::sweep::descendants().len();
    openseat_shim::sweep::end_all();
    eprintln!(
        "sweep: {left} descendants at {} ms, {} left at {} ms",
        t.elapsed().as_millis(),
        openseat_shim::sweep::descendants().len(),
        t.elapsed().as_millis()
    );
}

/// Starts the supervisor. The second value waits for its end, so that the
/// slot of the connection stays taken until then.
fn authenticate(raw: &[u8]) -> (Value, std::process::Child) {
    let t = Instant::now();
    let mut c = Command::new("/proc/self/exe")
        .arg("supervise")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .process_group(0)
        .spawn()
        .expect("supervisor");
    let _ = c.stdin.take().unwrap().write_all(raw);
    let out = c.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = std::io::BufRead::read_line(&mut std::io::BufReader::new(out), &mut line);
        let _ = tx.send(line);
    });
    // The supervisor keeps the deadline; an end without a line is its sign.
    let deadline = env_ms("PAMD_DEADLINE_MS", 15_000);
    let v = match rx.recv_timeout(deadline) {
        Ok(l) if l.is_empty() && t.elapsed() >= deadline => json!({"result": "auth.pam_timeout"}),
        Ok(l) => {
            serde_json::from_str(&l).unwrap_or(json!({"result": "identity.directory_unavailable"}))
        }
        Err(_) => json!({"result": "auth.pam_timeout"}),
    };
    std::thread::sleep(FLOOR.saturating_sub(t.elapsed()));
    (v, c)
}

fn serve(mut s: UnixStream, peer: u32) -> std::io::Result<()> {
    let uid = rustix::net::sockopt::socket_peercred(&s)?.uid.as_raw();
    if uid != peer && uid != 0 {
        eprintln!("peer uid {uid} closed");
        return Ok(());
    }
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    let raw = frame(&mut s)?;
    let Ok(req) = serde_json::from_slice::<Auth>(&raw) else {
        return Ok(());
    };
    match req.op.as_str() {
        "ping" => reply(&mut s, &json!({"result": "ok"})),
        _ if uid == 0 => Ok(()),
        "authenticate"
            if req.user.len() <= 64
                && req.password.len() <= 512
                && req.client_address.len() <= 64 =>
        {
            let (v, mut supervisor) = authenticate(&raw);
            let sent = reply(&mut s, &v);
            drop(s);
            let _ = supervisor.wait();
            sent
        }
        "authenticate" => Ok(()),
        _ => reply(&mut s, &json!({"result": "pamd.bad_request"})),
    }
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("child") => return child(),
        Some("supervise") => return supervise(),
        _ => {}
    }
    let peer = uzers::get_user_by_name("openseat-studio")
        .expect("peer user")
        .uid();
    let l = listenfd::ListenFd::from_env()
        .take_unix_listener(0)
        .expect("socket")
        .expect("no socket from systemd");
    l.set_nonblocking(false).expect("blocking");
    let gate = std::sync::Arc::new((std::sync::Mutex::new(0u32), std::sync::Condvar::new()));
    eprintln!("broker ready: {}", {
        let f = studio_host_probes::facts("self");
        json!({"CapBnd": f["CapBnd"], "CapEff": f["CapEff"], "NoNewPrivs": f["NoNewPrivs"], "Seccomp": f["Seccomp"], "Uid": f["Uid"], "Groups": f["Groups"]})
    });
    loop {
        {
            let mut n = gate.0.lock().unwrap();
            while *n >= 4 {
                n = gate.1.wait(n).unwrap();
            }
            *n += 1;
        }
        let Ok((s, _)) = l.accept() else { continue };
        let gate = gate.clone();
        std::thread::spawn(move || {
            if let Err(e) = serve(s, peer) {
                eprintln!("connection: {e}");
            }
            *gate.0.lock().unwrap() -= 1;
            gate.1.notify_one();
        });
    }
}
