//! Whose program a listener is. The sessions of one person have one account,
//! so on a host whose loopback they share the account does not tell them
//! apart. The control group does: systemd puts every process of a session
//! below its unit, and no process of the person can leave it.

use crate::sockets::{Tables, TcpListener};
use openseat_studio_types::agent::RefusalReason;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tokio::task::spawn_blocking;

/// How long a stream believes what was seen. A page asks for many things at
/// once, and each is a stream of its own. A port that changes hands is a new
/// socket and is looked up at once.
const FRESH: Duration = Duration::from_secs(1);
/// How long one look through the processes may take. A program can open so
/// many files that it never ends.
const LOOK: Duration = Duration::from_secs(2);

/// Who holds a listening socket, as far as it was seen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Held {
    inside: bool,
    outside: bool,
}

/// What the last look through the processes found.
#[derive(Default)]
struct Seen {
    at: Option<Instant>,
    /// By the number of the socket: whether the session alone holds it, and
    /// how many looks in a row said so.
    sockets: HashMap<u64, (bool, u8)>,
}

/// Tells the listeners of this session from the others of its account.
#[derive(Clone, Default)]
pub(crate) struct Holders(Arc<Mutex<Seen>>);

impl Holders {
    /// Whether only programs of this session can answer on the address.
    pub async fn may_reach(
        &self,
        address: IpAddr,
        port: u16,
        uid: u32,
    ) -> Result<(), RefusalReason> {
        let refused = |_| RefusalReason::TargetNotAllowed;
        let tables = Tables::read().map_err(refused)?;
        let behind: Vec<_> = tables.behind(address, port).copied().collect();
        if behind.is_empty() {
            return Err(RefusalReason::ConnectFailed);
        }
        // A process that forks and ends during a look can be missed, so a
        // stream wants to see the same twice.
        let own = self.own(&behind, uid, FRESH, 2).await.map_err(refused)?;
        if own.len() == behind.len() {
            Ok(())
        } else {
            Err(RefusalReason::TargetNotAllowed)
        }
    }

    /// The listeners among these that this session alone holds. What was seen
    /// counts for the time `fresh`, and after `looks` looks.
    pub async fn own(
        &self,
        listeners: &[TcpListener],
        uid: u32,
        fresh: Duration,
        looks: u8,
    ) -> io::Result<Vec<TcpListener>> {
        let mut own: Vec<_> = listeners.iter().filter(|l| l.uid == uid).copied().collect();
        // Held during the look: many streams wait for one and do not each
        // read every process.
        let mut seen = self.0.lock().await;
        while !own.is_empty() && !seen.knows(&own, fresh, looks) {
            let mut found = spawn_blocking(move || look(uid)).await??;
            // One that was closed in the meantime is nobody's.
            for listener in &own {
                found.entry(listener.inode).or_insert(false);
            }
            seen.add(found);
        }
        own.retain(|l| matches!(seen.sockets.get(&l.inode), Some((true, _))));
        Ok(own)
    }
}

impl Seen {
    fn knows(&self, listeners: &[TcpListener], fresh: Duration, looks: u8) -> bool {
        self.at.is_some_and(|at| at.elapsed() < fresh)
            && listeners.iter().all(|l| match self.sockets.get(&l.inode) {
                Some((own, times)) => !own || *times >= looks,
                None => false,
            })
    }

    fn add(&mut self, found: HashMap<u64, bool>) {
        let before = std::mem::take(&mut self.sockets);
        let counted = found.into_iter().map(|(inode, own)| {
            let times = match before.get(&inode) {
                Some((true, times)) if own => times.saturating_add(1),
                _ => 1,
            };
            (inode, (own, times))
        });
        self.sockets = counted.collect();
        self.at = Some(Instant::now());
    }
}

/// Looks through the processes for the listeners of the account.
fn look(uid: u32) -> io::Result<HashMap<u64, bool>> {
    let mut sockets: HashMap<u64, Held> = Tables::read()?
        .listeners
        .iter()
        .filter(|l| l.uid == uid)
        .map(|l| (l.inode, Held::default()))
        .collect();
    let own = group_of(Path::new("/proc/self"));
    if let Some(unit) = own.and_then(|g| unit_of(g, std::process::id() == 1)) {
        find(uid, &unit, &mut sockets)?;
    }
    // One that nobody was seen to hold is nobody's of this session.
    let own = |held: Held| held.inside && !held.outside;
    Ok(sockets.into_iter().map(|(i, h)| (i, own(h))).collect())
}

fn find(uid: u32, unit: &str, sockets: &mut HashMap<u64, Held>) -> io::Result<()> {
    let end = Instant::now() + LOOK;
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let number = entry.file_name();
        if !number.as_encoded_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        let process = entry.path();
        // The files of a process that hides its memory are root's and closed
        // to the agent, as are those of other accounts. Such a process can
        // hold a socket of the session only if a program of the session gave
        // it away. What it holds alone was seen with nobody and is refused.
        if !fs::metadata(&process).is_ok_and(|m| m.uid() == uid) {
            continue;
        }
        let Ok(files) = fs::read_dir(process.join("fd")) else {
            continue;
        };
        for file in files {
            if Instant::now() > end {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let Some(held) = file
                .ok()
                .and_then(|f| fs::read_link(f.path()).ok())
                .and_then(|target| socket_of(target.to_str()?))
                .and_then(|inode| sockets.get_mut(&inode))
            else {
                continue;
            };
            match group_of(&process) {
                Some(group) if is_below(&group, unit) => held.inside = true,
                Some(_) => held.outside = true,
                // It ended, and holds nothing any more.
                None if !process.exists() => {}
                None => held.outside = true,
            }
        }
    }
    Ok(())
}

/// The number of a socket in the name that `/proc` gives an open file.
fn socket_of(target: &str) -> Option<u64> {
    let number = target.strip_prefix("socket:[")?.strip_suffix(']')?;
    number.parse().ok()
}

/// The control group of a process, in the one hierarchy of cgroup v2.
fn group_of(process: &Path) -> Option<String> {
    let groups = fs::read_to_string(process.join("cgroup")).ok()?;
    let group = groups.lines().find_map(|l| l.strip_prefix("0::"))?;
    Some(group.to_owned())
}

/// The unit of the session, from the group of the agent. In a container that
/// is the root, for what is above it cannot be seen. The first process has a
/// process namespace, and with it a network, of the session alone, so there
/// every group is the session's. Elsewhere the root says nothing.
fn unit_of(group: String, is_first: bool) -> Option<String> {
    match (group.as_str(), is_first) {
        ("/", true) => Some(String::new()),
        ("/", false) => None,
        _ => Some(group),
    }
}

/// Whether a group is the unit or below it. A group outside the namespace of
/// the agent begins with `/..`.
fn is_below(group: &str, unit: &str) -> bool {
    group
        .strip_prefix(unit)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        && !group.split('/').any(|part| part == "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_is_below_its_own_unit_alone() {
        let unit = "/openseat.slice/a-g1.service";
        assert!(is_below(unit, unit));
        assert!(is_below("/openseat.slice/a-g1.service/x", unit));
        for other in [
            "/openseat.slice/a-g10.service",
            "/openseat.slice/b-g1.service",
            "/openseat.slice",
            "/user.slice/user-1000.slice/session-1.scope",
            "/openseat.slice/a-g1.service (deleted)",
            "/openseat.slice/a-g1.service/../b-g1.service",
            "/",
        ] {
            assert!(!is_below(other, unit), "{other}");
        }
    }

    #[test]
    fn in_a_container_every_group_that_is_seen_is_of_the_session() {
        assert_eq!(unit_of("/".into(), false), None);
        let unit = unit_of("/".into(), true).unwrap();
        assert!(is_below("/", &unit));
        assert!(is_below("/of/a/program", &unit));
        assert!(!is_below("/../b-g1.service", &unit));
        let on_host = "/openseat.slice/a-g1.service";
        assert_eq!(unit_of(on_host.into(), true).as_deref(), Some(on_host));
    }

    #[test]
    fn a_new_socket_is_looked_up_and_an_old_one_counts_for_a_while() {
        let on = |inode| TcpListener {
            address: std::net::Ipv4Addr::LOCALHOST.into(),
            port: 80,
            uid: 1,
            inode,
        };
        let minute = Duration::from_secs(60);
        let mut seen = Seen::default();
        assert!(!seen.knows(&[on(1)], minute, 1));
        seen.add(HashMap::from([(1, true), (2, false)]));
        assert!(seen.knows(&[on(1), on(2)], minute, 1));
        assert!(!seen.knows(&[on(1)], minute, 2), "seen once");
        assert!(seen.knows(&[on(2)], minute, 2), "a refusal needs one look");
        assert!(!seen.knows(&[on(1), on(3)], minute, 1), "a new socket");
        assert!(!seen.knows(&[on(1)], Duration::ZERO, 1), "too old");
        seen.add(HashMap::from([(1, true), (2, true)]));
        assert!(seen.knows(&[on(1)], minute, 2));
        assert!(!seen.knows(&[on(2)], minute, 2), "it changed");
    }
}
