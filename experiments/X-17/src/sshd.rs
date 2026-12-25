//! The form `sshd_as_user`: one `sshd -i` for each stream.

use crate::agent::{Error, Settings};
use crate::event;
use russh::keys::ssh_key::LineEnding;
use rustix::process::{Pid, Signal, kill_process};
use std::fs;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;

const LAST_BYTES: Duration = Duration::from_secs(1);

static NUMBER: AtomicU32 = AtomicU32::new(0);

struct Files(PathBuf);

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub async fn serve<S>(settings: &Settings, program: &Path, client_key: &str, stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Err(error) = run(settings, program, client_key, stream).await {
        event("failed", &error.to_string());
    }
}

fn put(path: &Path, text: &str) -> std::io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(text.as_bytes())
}

fn prepare(settings: &Settings, client_key: &str) -> Result<Files, Error> {
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let files = Files(settings.runtime.join(format!("sshd-{number}")));
    let dir = &files.0;
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    // A parsed key cannot bring a second line or an option.
    let key = russh::keys::PublicKey::from_openssh(client_key)?.to_openssh()?;
    put(&dir.join("authorized_keys"), &format!("{key}\n"))?;
    put(
        &dir.join("host_key"),
        &settings.host_key.to_openssh(LineEnding::LF)?,
    )?;
    let forwarding = if settings.direct_tcpip { "local" } else { "no" };
    let agent = if settings.agent_forwarding {
        "yes"
    } else {
        "no"
    };
    let text = format!(
        "HostKey {dir}/host_key
AuthorizedKeysFile {dir}/authorized_keys
AllowUsers {user}
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
HostbasedAuthentication no
UsePAM no
AllowTcpForwarding {forwarding}
PermitOpen localhost:* 127.0.0.1:* [::1]:*
AllowStreamLocalForwarding no
AllowAgentForwarding {agent}
X11Forwarding no
PermitTunnel no
PermitUserEnvironment no
PermitUserRC no
PermitTTY yes
Subsystem sftp internal-sftp
MaxSessions {channels}
MaxAuthTries 3
LoginGraceTime {grace}
PidFile none
PrintMotd no
RekeyLimit {rekey}
LogLevel VERBOSE
",
        dir = dir.display(),
        user = settings.user,
        channels = settings.max_channels,
        grace = settings.auth_timeout.as_secs().max(1),
        rekey = settings.rekey_bytes,
    );
    put(&dir.join("config"), &text)?;
    Ok(files)
}

async fn run<S>(
    settings: &Settings,
    program: &Path,
    client_key: &str,
    mut stream: S,
) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let files = prepare(settings, client_key)?;
    let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
    ours.set_nonblocking(true)?;
    let mut ours = UnixStream::from_std(ours)?;
    let mut child = tokio::process::Command::new(program)
        .args(["-i", "-e", "-f"])
        .arg(files.0.join("config"))
        .stdin(Stdio::from(OwnedFd::from(theirs.try_clone()?)))
        .stdout(Stdio::from(OwnedFd::from(theirs)))
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(log) = child.stderr.take() {
        tokio::spawn(async move {
            let mut lines = BufReader::new(log).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                event("sshd", line.trim_end());
            }
        });
    }
    let pid = child.id().and_then(|p| Pid::from_raw(p.cast_signed()));
    {
        let mut copy = pin!(tokio::io::copy_bidirectional(&mut stream, &mut ours));
        let ended = tokio::select! {
            _ = &mut copy => false,
            _ = child.wait() => true,
        };
        // A server that gives up on a silent client leaves a child behind that
        // holds the stream open. What was written before still gets out.
        if ended {
            let _ = timeout(LAST_BYTES, copy).await;
        }
    }
    drop(ours);
    // Not one that has ended: its number can belong to another by now.
    if let Some(pid) = pid.filter(|_| child.id().is_some()) {
        let _ = kill_process(pid, Signal::TERM);
    }
    child.wait().await?;
    event("closed", "");
    Ok(())
}
