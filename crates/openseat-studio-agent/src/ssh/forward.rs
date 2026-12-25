//! What a connection forwards: a listener of the session to the client, and
//! the key agent of the client into the session.

use super::{Channels, Open};
use crate::streams::reach;
use openseat_studio_types::secret::random;
use russh::server::Handle;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpStream, UnixListener};
use tokio::time::timeout;

/// How long the answer to a forwarded port may take.
const CONNECT: Duration = Duration::from_secs(9);

/// Where a `direct-tcpip` channel wants to go.
pub(super) struct Destination {
    pub host: String,
    pub port: u32,
    pub allowed: bool,
    pub shared_loopback: bool,
    pub uid: u32,
}

impl Destination {
    pub async fn connect(self) -> Result<TcpStream, String> {
        if !self.allowed {
            return Err("the configuration forbids it".into());
        }
        match timeout(CONNECT, self.dial()).await {
            Ok(dialled) => dialled,
            Err(_) => Err("the time is over".into()),
        }
    }

    async fn dial(&self) -> Result<TcpStream, String> {
        let port = u16::try_from(self.port).map_err(|_| "no such port")?;
        let mut why = "nothing listens there".to_owned();
        for address in self.addresses(port).await.map_err(|e| e.to_string())? {
            let address = on_loopback(address).ok_or("it is outside the session")?;
            match reach(address, port, self.shared_loopback, self.uid).await {
                Ok(io) => return Ok(io),
                Err(reason) => reason.as_str().clone_into(&mut why),
            }
        }
        Err(why)
    }

    async fn addresses(&self, port: u16) -> io::Result<Vec<IpAddr>> {
        let host = self.host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(vec![address]);
        }
        if host.eq_ignore_ascii_case("localhost") {
            return Ok(vec![
                Ipv4Addr::LOCALHOST.into(),
                Ipv6Addr::LOCALHOST.into(),
            ]);
        }
        let found = tokio::net::lookup_host((host, port)).await?;
        Ok(found.map(|a| a.ip()).collect())
    }
}

/// The loopback address that a connection to this address reaches, and nothing
/// where it leads out of the session. Each spelling is judged by what it is.
fn on_loopback(address: IpAddr) -> Option<IpAddr> {
    match address.to_canonical() {
        a if a.is_loopback() => Some(a),
        // The kernel connects to itself for these.
        IpAddr::V4(a) if a.is_unspecified() => Some(Ipv4Addr::LOCALHOST.into()),
        IpAddr::V6(a) if a.is_unspecified() => Some(Ipv6Addr::LOCALHOST.into()),
        _ => None,
    }
}

/// The socket of a forwarded key agent, in a directory of its own.
pub(super) struct AgentSocket(PathBuf, tokio::task::JoinHandle<()>);

impl AgentSocket {
    pub fn open(
        runtime_dir: &Path,
        handle: Handle,
        channels: Channels,
        max: usize,
    ) -> io::Result<Self> {
        let name = random::<8>().map_err(|e| io::Error::other(e.message))?;
        let dir = runtime_dir.join(format!("ssh-{:016x}", u64::from_ne_bytes(name)));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let listener = UnixListener::bind(dir.join("agent"))
            .inspect_err(|_| drop(fs::remove_dir_all(&dir)))?;
        let serve = async move {
            while let Ok((mut local, _)) = listener.accept().await {
                if channels.lock().len() >= max {
                    continue;
                }
                let (handle, channels) = (handle.clone(), channels.clone());
                tokio::spawn(async move {
                    if let Ok(channel) = handle.channel_open_agent().await {
                        let id = channel.id();
                        channels.lock().insert(id, Open::default());
                        let mut stream = channel.into_stream();
                        let _ = copy_bidirectional(&mut local, &mut stream).await;
                        channels.lock().remove(&id);
                    }
                });
            }
        };
        Ok(Self(dir, tokio::spawn(serve)))
    }

    /// The path for `SSH_AUTH_SOCK`.
    pub fn path(&self) -> PathBuf {
        self.0.join("agent")
    }
}

impl Drop for AgentSocket {
    fn drop(&mut self) {
        self.1.abort();
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AT-SSHX-01-11, the spellings of the loopback address.
    #[test]
    fn every_spelling_of_loopback_is_read_as_loopback() {
        let lands = |text: &str| on_loopback(text.parse().unwrap()).map(|a| a.to_string());
        for (text, address) in [
            ("127.0.0.1", "127.0.0.1"),
            ("127.8.9.10", "127.8.9.10"),
            ("0.0.0.0", "127.0.0.1"),
            ("::1", "::1"),
            ("::", "::1"),
            ("::ffff:127.0.0.1", "127.0.0.1"),
            ("::ffff:0.0.0.0", "127.0.0.1"),
        ] {
            assert_eq!(lands(text).as_deref(), Some(address), "{text}");
        }
        for text in ["10.0.0.1", "169.254.169.254", "fe80::1", "::ffff:10.0.0.1"] {
            assert_eq!(lands(text), None, "{text}");
        }
    }
}
