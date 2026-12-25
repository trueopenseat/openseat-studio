//! What the command line, the server and the pages agree on for SSH to a
//! session (SSH-01, SSH-02).

use crate::handle::Handle;
use crate::id::SessionId;
use crate::secret::Secret;
use crate::time::Timestamp;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// The WebSocket subprotocol of the bytes.
pub const SUBPROTOCOL: &str = "openseat-studio-ssh.v1";
/// The header with the stream token.
pub const STREAM_HEADER: &str = "X-OpenSeat-Studio-Ssh-Stream";
/// The most bytes of one message.
pub const MAX_MESSAGE: usize = 1 << 20;
/// The only type of a host key.
const KEY_TYPE: &str = "ssh-ed25519";
/// The key as SSH writes it: the length and the name of its type, then the
/// length of the 32 bytes that follow.
const KEY_HEAD: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";

/// What a refused channel or request can be called in an event.
pub const CHANNELS: &[&str] = &[
    "direct-tcpip",
    "tcpip-forward",
    "direct-streamlocal",
    "streamlocal-forward",
    "subsystem",
    "x11-req",
    "auth-agent-req",
];

/// The answer of `ssh.connect`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAnswer {
    /// The incarnation of the session.
    pub generation: u32,
    /// The name of the session in addresses. The command line knows the id
    /// alone, and [`alias`] is made of this.
    pub handle: Handle,
    /// The host key as one line. It is text here, because the command line
    /// has a code of its own for one that is no key.
    #[serde(default)]
    pub host_public_key: String,
    /// The user name to sign in with.
    pub ssh_user: String,
    /// Opens the way for the bytes, once.
    pub stream_token: Secret,
    /// When that token ends.
    pub expires_at: Timestamp,
}

/// A public host key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKey([u8; 32]);

impl HostKey {
    /// Reads `ssh-ed25519 <base64>`. Everything else is refused, also a
    /// comment or a second line.
    #[must_use]
    pub fn parse(line: &str) -> Option<Self> {
        let blob = line.strip_prefix(KEY_TYPE)?.strip_prefix(' ')?;
        let blob = STANDARD.decode(blob).ok()?;
        blob.strip_prefix(KEY_HEAD)?.try_into().ok().map(Self)
    }

    fn blob(&self) -> Vec<u8> {
        [KEY_HEAD, &self.0].concat()
    }

    /// The fingerprint as OpenSSH shows it.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let hash = Sha256::digest(self.blob());
        format!("SHA256:{}", STANDARD_NO_PAD.encode(hash))
    }
}

impl fmt::Display for HostKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{KEY_TYPE} {}", STANDARD.encode(self.blob()))
    }
}

/// The name of a session for an SSH client. No name server knows it. It is
/// one of its own for each session, so that their host keys do not meet.
#[must_use]
pub fn alias(handle: &Handle) -> String {
    format!("{handle}.openseat-studio-ssh")
}

/// A user name as a value of the client configuration. `None` for one that
/// the client could not read as it stands.
fn quoted(user: &str) -> Option<String> {
    let plain = |c: char| c.is_alphanumeric() || "._@+-".contains(c);
    if !user.is_empty() && user.chars().all(plain) {
        return Some(user.to_owned());
    }
    // A name of a directory can have a domain, a space or a dollar.
    let odd = |c: char| c.is_control() || "\"'%$#".contains(c);
    (!user.is_empty() && !user.chars().any(odd))
        .then(|| format!("\"{}\"", user.replace('\\', "\\\\")))
}

/// The lines for the SSH configuration of the owner. They hold nothing that
/// a person chose but the account name: the client runs `ProxyCommand` in a
/// shell and expands percent signs without quoting.
#[must_use]
pub fn client_block(handle: &Handle, user: &str, session: SessionId) -> Option<String> {
    let alias = alias(handle);
    let user = quoted(user)?;
    Some(format!(
        "Host {alias}
    HostName {alias}
    HostKeyAlias {alias}
    User {user}
    ProxyCommand openseat-studio ssh {session}
    StrictHostKeyChecking yes
    UserKnownHostsFile ~/.config/openseat-studio/known_hosts
    PubkeyAuthentication no
    ForwardAgent no
"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    #[test]
    fn a_host_key_is_read_in_one_form_only() {
        let key = HostKey::parse(LINE).unwrap();
        assert_eq!(key.to_string(), LINE);
        // From `ssh-keygen -l`.
        assert_eq!(
            key.fingerprint(),
            "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
        );
        for bad in [
            "",
            "ssh-ed25519",
            "ssh-ed25519 ",
            "ssh-ed25519 AAAA",
            &format!("{LINE} comment"),
            &format!("{LINE}\nother ssh-ed25519 x"),
            &format!(" {LINE}"),
            &LINE.replace("ssh-ed25519 ", "ssh-rsa "),
            &LINE.replace("AAAAC3", "AAAABB"),
        ] {
            assert_eq!(HostKey::parse(bad), None, "{bad:?}");
        }
    }

    /// AT-SSHX-01-2: the block pins the host key, shows no key of the person
    /// and holds no text that a person chose.
    #[test]
    fn the_block_of_the_client_is_strict() {
        let handle = Handle::parse("abcdefghijklmnop").unwrap();
        let id = SessionId::new();
        let block = client_block(&handle, "ana-posix", id).unwrap();
        let lines: Vec<&str> = block.lines().map(str::trim).collect();
        let command = format!("ProxyCommand openseat-studio ssh {id}");
        assert_eq!(
            lines,
            [
                "Host abcdefghijklmnop.openseat-studio-ssh",
                "HostName abcdefghijklmnop.openseat-studio-ssh",
                "HostKeyAlias abcdefghijklmnop.openseat-studio-ssh",
                "User ana-posix",
                &command,
                "StrictHostKeyChecking yes",
                "UserKnownHostsFile ~/.config/openseat-studio/known_hosts",
                "PubkeyAuthentication no",
                "ForwardAgent no",
            ]
        );
        let user = |name: &str| {
            let block = client_block(&handle, name, id)?;
            let line = block.lines().find(|l| l.contains(" User "))?;
            Some(line.trim().to_owned())
        };
        assert_eq!(user("LAB\\ana m").unwrap(), "User \"LAB\\\\ana m\"");
        for bad in ["", "a\nProxyCommand x", "a%h", "a\"b", "$(x)"] {
            assert_eq!(user(bad), None, "{bad:?}");
        }
    }
}
