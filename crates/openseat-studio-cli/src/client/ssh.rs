//! `openseat-studio ssh`: the way for the bytes of an SSH client to a
//! session. The client starts it as its `ProxyCommand` (SSH-01).
//!
//! Standard output belongs to the SSH client, so every word for the person
//! goes to standard error.

use super::files;
use super::http::{Client, Request, Socket};
use crate::output::{Failure, Result};
use openseat_studio_agent::carry::{End, carry, websocket_config};
use openseat_studio_types::error::{Error, ErrorCode};
use openseat_studio_types::handle::Handle;
use openseat_studio_types::id::SessionId;
use openseat_studio_types::secret::Secret;
use openseat_studio_types::ssh::{HostKey, STREAM_HEADER, SUBPROTOCOL, SshAnswer, alias};
use reqwest::header::HeaderValue;
use std::fs::File;
use std::path::Path;
use std::time::Duration;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::Role;

/// How long the host key may take to be pinned.
const PIN: Duration = Duration::from_secs(5);
/// How often the server is asked whether it is there.
const PING: Duration = Duration::from_secs(30);

pub async fn ssh(client: &Client, id: SessionId) -> Result<()> {
    let body = client
        .ask(Request::new("ssh.connect", &[&id.to_string()])?)
        .await?;
    let answer: SshAnswer = client.parse(&body)?;
    // The bytes of a session whose key is not known are not passed on.
    let key = HostKey::parse(&answer.host_public_key)
        .ok_or_else(|| no_pin("the answer of the server has no Ed25519 host key"))?;
    let handle = answer.handle;
    let pinning = tokio::task::spawn_blocking(move || {
        let path = files::known_hosts().map_err(|_| "no home directory is set".to_owned())?;
        pin(&path, &handle, &key).map_err(|e| format!("{}: {}", path.display(), e.kind()))
    });
    match tokio::time::timeout(PIN, pinning).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(why))) => return Err(no_pin(&why)),
        _ => {
            return Err(no_pin(
                "the file of the host keys is held by another program",
            ));
        }
    }
    let socket = open(client, id, &answer.stream_token).await?;
    let config = Some(websocket_config());
    let socket = WebSocketStream::from_raw_socket(socket, Role::Client, config).await;
    let (from, to) = (tokio::io::stdin(), tokio::io::stdout());
    let end = carry(socket, from, to, PING, std::future::pending()).await;
    if end != End::DONE {
        eprintln!("error: the connection to the session ended: {}", end.why);
    }
    // A read of standard input cannot be given up, and the runtime would
    // wait for it.
    std::process::exit(i32::from(end != End::DONE));
}

async fn open(client: &Client, id: SessionId, token: &Secret) -> Result<Socket> {
    let mut token = HeaderValue::from_str(token.expose())
        .map_err(|_| client.strange("its stream token is not one"))?;
    token.set_sensitive(true);
    let path = format!("/api/v1/sessions/{id}/ssh/stream");
    client
        .socket(&path, SUBPROTOCOL, (STREAM_HEADER, token))
        .await
}

fn no_pin(why: &str) -> Failure {
    let text = format!("The host key of the session is not pinned: {why}.");
    Error::new(ErrorCode::SshHostKeyMismatch, text).into()
}

/// Puts the host key of a session into the file that the SSH client checks
/// it with, in the place of the one of an earlier generation.
fn pin(path: &Path, handle: &Handle, key: &HostKey) -> std::io::Result<()> {
    files::make_directory(path)?;
    // Two connections that start at once must not lose the line of each
    // other. The lock is on a file that is never replaced.
    let lock = files::private(&path.with_extension("lock"), File::options().write(true))?;
    lock.lock()?;
    let old = match std::fs::read(path) {
        Ok(old) => old,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let alias = alias(handle);
    let line = format!("{alias} {key}\n");
    let mut new = Vec::with_capacity(old.len() + line.len());
    let is_ours = |line: &[u8]| {
        line.strip_prefix(alias.as_bytes())
            .is_some_and(|rest| rest.first().is_none_or(u8::is_ascii_whitespace))
    };
    for kept in old.split(|b| *b == b'\n') {
        if !kept.is_empty() && !is_ours(kept) {
            new.extend_from_slice(kept);
            new.push(b'\n');
        }
    }
    new.extend_from_slice(line.as_bytes());
    if new == old && files::is_private(path) {
        return Ok(());
    }
    files::replace(path, &new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn key(byte: u8) -> HostKey {
        use base64::Engine;
        let mut blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
        blob.extend([byte; 32]);
        let text = base64::engine::general_purpose::STANDARD.encode(blob);
        HostKey::parse(&format!("ssh-ed25519 {text}")).unwrap()
    }

    /// AT-SSHX-01-7: a pin takes the place of the one before, the others
    /// stay, and pins that are set at once are all there.
    #[test]
    fn a_pin_replaces_its_own_line_only() {
        let dir = std::env::temp_dir().join(format!("studio-pin-{}", uuid::Uuid::new_v4()));
        let path = dir.join("deeper/known_hosts");
        let (one, two) = (Handle::random().unwrap(), Handle::random().unwrap());
        pin(&path, &one, &key(1)).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&path), mode(path.parent().unwrap())), (0o600, 0o700));
        let read = || std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("# mine\nother ssh-ed25519 x\n{}", read())).unwrap();
        pin(&path, &two, &key(2)).unwrap();
        pin(&path, &one, &key(3)).unwrap();
        let line = |handle: &Handle, n| format!("{handle}.openseat-studio-ssh {}\n", key(n));
        let expected = [
            "# mine\nother ssh-ed25519 x\n",
            &line(&two, 2),
            &line(&one, 3),
        ];
        assert_eq!(read(), expected.concat());

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        pin(&path, &one, &key(3)).unwrap();
        assert_eq!(mode(&path), 0o600);

        std::thread::scope(|scope| {
            for n in 0..24 {
                let path = &path;
                scope.spawn(move || pin(path, &Handle::random().unwrap(), &key(n)).unwrap());
            }
        });
        assert_eq!(read().lines().count(), 28);
        // Nothing but the file and its lock stays.
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            2
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
