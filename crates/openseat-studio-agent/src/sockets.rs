// The reading of the TCP tables is adapted from the Hub,
// `crates/openseat-agent/src/listeners.rs` at
// 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

//! The kernel's socket tables: who listens where, and for whom.

use openseat_studio_types::agent::{ListenerRole, PortListener};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The state of a row that listens, and of one that is connected.
const LISTEN: &str = "0A";
const ESTABLISHED: &str = "01";

/// A listening TCP socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TcpListener {
    /// The address that it is bound to.
    pub address: IpAddr,
    /// Its port.
    pub port: u16,
    /// The account that owns it.
    pub uid: u32,
    /// The number of the socket, by which `/proc` names it.
    pub inode: u64,
}

/// What the tables of this network namespace say.
#[derive(Debug, Default)]
pub struct Tables {
    /// Every listener, of every account.
    pub listeners: Vec<TcpListener>,
    /// The accounts of the connected sockets.
    connected: Vec<u32>,
}

fn word(text: &str) -> Option<[u8; 4]> {
    u32::from_str_radix(text, 16).ok().map(u32::to_ne_bytes)
}

fn address(text: &str) -> Option<(IpAddr, u16)> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let address = match address.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(address)?)),
        32 => {
            let mut bytes = [0; 16];
            for i in 0..4 {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word(address.get(i * 8..i * 8 + 8)?)?);
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some((address, port))
}

impl Tables {
    /// Reads both tables. A row that cannot be understood is an error: the
    /// caller decides by what is not in the table.
    pub fn read() -> io::Result<Self> {
        let mut tables = Self::default();
        tables.add(&std::fs::read_to_string("/proc/self/net/tcp")?)?;
        match std::fs::read_to_string("/proc/self/net/tcp6") {
            Ok(text) => tables.add(&text)?,
            // A kernel without IPv6 has no such file.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(tables)
    }

    fn add(&mut self, text: &str) -> io::Result<()> {
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "a socket table is not readable");
        for line in text.lines().skip(1) {
            let columns: Vec<&str> = line.split_whitespace().collect();
            let state = *columns.get(3).ok_or_else(bad)?;
            if state != LISTEN && state != ESTABLISHED {
                continue;
            }
            let uid = columns.get(7).and_then(|c| c.parse().ok());
            let uid = uid.ok_or_else(bad)?;
            if state == LISTEN {
                let (address, port) = address(columns[1]).ok_or_else(bad)?;
                let inode = columns.get(9).and_then(|c| c.parse().ok());
                self.listeners.push(TcpListener {
                    address,
                    port,
                    uid,
                    inode: inode.ok_or_else(bad)?,
                });
            } else {
                self.connected.push(uid);
            }
        }
        Ok(())
    }

    /// The connected TCP sockets of an account.
    pub fn connected(&self, uid: u32) -> u32 {
        let count = self.connected.iter().filter(|u| **u == uid).count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// The listeners that a connection to this address could reach: the ones
    /// bound to it and to every address.
    pub fn behind(&self, target: IpAddr, port: u16) -> impl Iterator<Item = &TcpListener> {
        self.listeners.iter().filter(move |l| {
            let bound = l.address.to_canonical();
            l.port == port
                && (bound == target || l.address.is_unspecified() || bound.is_unspecified())
        })
    }
}

/// The Unix sockets that listen below the directory and belong to the
/// account.
pub fn unix_listeners(dir: &Path, uid: u32) -> io::Result<Vec<PathBuf>> {
    let mut found: Vec<PathBuf> = std::fs::read_to_string("/proc/self/net/unix")?
        .lines()
        .skip(1)
        .filter_map(listening_path)
        .filter(|p| p.starts_with(dir))
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.uid() == uid))
        .collect();
    found.sort();
    found.dedup();
    Ok(found)
}

/// The path of a row whose flags say that the socket accepts connections.
fn listening_path(line: &str) -> Option<PathBuf> {
    let mut rest = line;
    let mut flags = "";
    for column in 0..7 {
        let (word, after) = rest.trim_start().split_once(' ')?;
        if column == 3 {
            flags = word;
        }
        rest = after;
    }
    // A name that begins with `@` is an abstract socket and no file.
    (flags == "00010000" && rest.starts_with('/')).then(|| rest.into())
}

/// These listeners and the Unix sockets of the session, in one order.
pub fn described(mut tcp: Vec<TcpListener>, dir: &Path, uid: u32) -> io::Result<Vec<PortListener>> {
    tcp.sort_unstable();
    tcp.dedup_by_key(|l| (l.address, l.port));
    let tcp = tcp.into_iter().map(|l| PortListener::Tcp {
        address: l.address,
        port: l.port,
        role: ListenerRole::default(),
    });
    let unix = unix_listeners(dir, uid)?;
    let unix = unix.into_iter().map(|path| PortListener::Unix {
        path,
        role: ListenerRole::default(),
    });
    Ok(tcp.chain(unix).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 1 1 0 100 0 0 10 0\n\
   1: 00000000:1D23 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001 0 2 1 0 100 0 0 10 0\n\
   2: 0100007F:C000 0100007F:01BB 01 00000000:00000000 00:00000000 00000000  1000 0 4 1 0 100 0 0 10 0\n\
   3: 0100007F:C001 0100007F:01BB 06 00000000:00000000 00:00000000 00000000  0 0 0 3 0\n";
    const TCP6: &str = "  sl  local_address remote_address st\n\
   0: 00000000000000000000000000000000:1F91 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 1002 0 5\n\
   1: 0000000000000000FFFF00000100007F:1F92 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 1003 0 6\n";

    #[cfg(target_endian = "little")]
    #[test]
    fn the_listeners_behind_an_address_are_found() {
        let mut tables = Tables::default();
        tables.add(TCP).unwrap();
        tables.add(TCP6).unwrap();
        let behind = |address: &str, port| -> Vec<u32> {
            tables
                .behind(address.parse().unwrap(), port)
                .map(|l| l.uid)
                .collect()
        };
        assert_eq!(behind("127.0.0.1", 0x1F90), [1000]);
        assert!(behind("::1", 0x1F90).is_empty());
        assert_eq!(behind("127.0.0.1", 0x1D23), [1001], "bound to 0.0.0.0");
        assert_eq!(behind("127.0.0.1", 0x1F91), [1002], "bound to ::");
        assert_eq!(behind("::1", 0x1F91), [1002]);
        assert_eq!(behind("127.0.0.1", 0x1F92), [1003], "a mapped address");
        assert_eq!(tables.connected(1000), 1);
        assert!(tables.add("head\n 0: xx:1 y 0A a b c 1 2 3\n").is_err());
    }

    /// AT-PORT-07-8, the second run: either of two could answer. No ordinary
    /// kernel lets two accounts listen like that, so only a table shows it.
    #[cfg(target_endian = "little")]
    #[test]
    fn at_port_07_8_a_listener_on_every_address_is_behind_the_port_too() {
        let mut tables = Tables::default();
        tables.add(&TCP.replace(":1D23", ":1F90")).unwrap();
        let behind = tables.behind("127.0.0.1".parse().unwrap(), 0x1F90);
        assert_eq!(behind.map(|l| l.uid).collect::<Vec<_>>(), [1000, 1001]);
    }

    #[test]
    fn a_row_of_the_unix_table_is_read_by_its_columns() {
        let row = "0000000000000000: 00000002 00000000 00010000 0001 01 1234 /run/a b/x.sock";
        assert_eq!(listening_path(row), Some("/run/a b/x.sock".into()));
        let abstract_one = "0000000000000000: 00000002 00000000 00010000 0001 01 1234 @x";
        assert_eq!(listening_path(abstract_one), None);
        let connected = "0000000000000000: 00000003 00000000 00000000 0001 03 1234 /run/x";
        assert_eq!(listening_path(connected), None);
    }

    #[test]
    fn own_listeners_are_found() {
        let dir = crate::files::tests::TempDir::new();
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let path = dir.path().join("x.sock");
        let _unix = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let mut own = Tables::read().unwrap().listeners;
        own.retain(|l| l.uid == uid);
        let found = described(own, dir.path(), uid).unwrap();
        let port = tcp.local_addr().unwrap().port();
        assert!(found.contains(&PortListener::Tcp {
            address: "127.0.0.1".parse().unwrap(),
            port,
            role: ListenerRole::Program,
        }));
        let role = ListenerRole::Program;
        assert!(found.contains(&PortListener::Unix { path, role }));
    }
}
