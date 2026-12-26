//! The streams of the kind `pty`: the login shell of the person on a
//! pseudo-terminal.

use crate::channel::ChannelStream;
use crate::processes::first_to_go;
use crate::session::Agent;
use crate::streams::{Noted, accept};
use openseat_studio_types::agent::{PtyTarget, RefusalReason};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::names::BOOTSTRAP_ENV;
use pty_process::{Command, Pty, Size};
use rustix::termios::Winsize;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::sync::PoisonError;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Child;
use tokio::time::timeout;

/// How long the last output may take after the shell has ended.
const LAST_OUTPUT: Duration = Duration::from_millis(200);

/// An open terminal with its shell.
pub(crate) struct Terminal {
    pty: Pty,
    shell: Child,
    id: RequestId,
}

/// Removes the terminal from the list of those that can be resized.
struct Listed<'a>(&'a Agent, RequestId);

impl Drop for Listed<'_> {
    fn drop(&mut self) {
        let terminals = self.0.terminals.lock();
        terminals
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.1);
    }
}

/// Whether a name can be the type of a terminal.
pub(crate) fn is_term(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-._".contains(&b))
}

/// The shell of the person, where it is there: an image does not have every
/// shell of its host.
pub(crate) fn login_shell() -> PathBuf {
    let own = std::env::var_os("SHELL").map(PathBuf::from);
    shell_of(own, |shell| shell.is_file())
}

fn shell_of(own: Option<PathBuf>, there: impl Fn(&std::path::Path) -> bool) -> PathBuf {
    own.filter(|s| s.is_absolute() && there(s))
        .or_else(|| Some(PathBuf::from("/bin/bash")).filter(|s| there(s)))
        .unwrap_or_else(|| "/bin/sh".into())
}

/// The home directory of the person.
pub(crate) fn home() -> PathBuf {
    std::env::var_os("HOME").map_or_else(|| "/".into(), PathBuf::from)
}

impl Terminal {
    /// Starts a shell on a new terminal. `None` is a terminal that got
    /// another size.
    pub fn open(
        agent: &Agent,
        target: &PtyTarget,
        id: RequestId,
    ) -> Result<Option<Self>, RefusalReason> {
        match target {
            PtyTarget::Resize { resize, rows, cols } => {
                let terminals = agent.terminals.lock();
                let terminals = terminals.unwrap_or_else(PoisonError::into_inner);
                let terminal = terminals.get(resize).ok_or(RefusalReason::ConnectFailed)?;
                let size = Winsize {
                    ws_row: *rows,
                    ws_col: *cols,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                };
                rustix::termios::tcsetwinsize(terminal, size)
                    .map_err(|_| RefusalReason::ConnectFailed)?;
                Ok(None)
            }
            PtyTarget::Open { rows, cols, term } => {
                if !is_term(term) {
                    return Err(RefusalReason::BadTarget);
                }
                let (terminal, control) = start(*rows, *cols, term, id).map_err(|error| {
                    tracing::warn!(%error, "A terminal cannot be started.");
                    RefusalReason::ConnectFailed
                })?;
                let terminals = agent.terminals.lock();
                terminals
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(id, control);
                Ok(Some(terminal))
            }
        }
    }

    /// Carries the bytes until the shell ends or the server closes the
    /// stream. The end of the terminal tells the shell with `SIGHUP`.
    pub async fn serve(self, agent: &Agent, mut stream: ChannelStream) -> io::Result<()> {
        let Self {
            mut pty,
            mut shell,
            id,
        } = self;
        let _listed = Listed(agent, id);
        accept(&mut stream).await?;
        let (mut from_shell, mut to_shell) = pty.split();
        let (mut from_server, mut to_server) = tokio::io::split(Noted(stream, agent));
        let input = async {
            let mut buffer = [0; 4096];
            loop {
                let n = from_server.read(&mut buffer).await?;
                if n == 0 {
                    return io::Result::<()>::Ok(());
                }
                agent.traffic.note_terminal_input();
                to_shell.write_all(&buffer[..n]).await?;
            }
        };
        let mut output = async || {
            let mut buffer = [0; 16 * 1024];
            // Linux answers with an error once the last process of the
            // terminal is gone.
            while let Ok(n @ 1..) = from_shell.read(&mut buffer).await {
                to_server.write_all(&buffer[..n]).await?;
                to_server.flush().await?;
            }
            io::Result::<()>::Ok(())
        };
        tokio::select! {
            done = input => done?,
            done = output() => done?,
            // An error says that the reaper of the agent was faster.
            _ = shell.wait() => {
                let _ = timeout(LAST_OUTPUT, output()).await;
            }
        }
        to_server.shutdown().await
    }
}

fn start(rows: u16, cols: u16, term: &str, id: RequestId) -> io::Result<(Terminal, OwnedFd)> {
    let (pty, pts) = pty_process::open().map_err(io::Error::other)?;
    pty.resize(Size::new(rows, cols))
        .map_err(io::Error::other)?;
    let control = pty.as_fd().try_clone_to_owned()?;
    let shell = login_shell();
    // A leading hyphen in its own name makes a shell a login shell.
    let mut name = std::ffi::OsString::from("-");
    name.push(shell.file_name().unwrap_or_default());
    let command = Command::new(&shell)
        .arg0(name)
        .env_remove(BOOTSTRAP_ENV)
        .env("TERM", term)
        .current_dir(home());
    let shell = first_to_go(|| command.spawn(pts).map_err(io::Error::other))?;
    Ok((Terminal { pty, shell, id }, control))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shell_that_an_image_does_not_have_is_replaced() {
        let of = |own: Option<&str>, there: &[&str]| {
            let found = shell_of(own.map(PathBuf::from), |s| {
                there.iter().any(|t| s.as_os_str() == *t)
            });
            found.display().to_string()
        };
        assert_eq!(
            of(Some("/usr/bin/zsh"), &["/usr/bin/zsh", "/bin/bash"]),
            "/usr/bin/zsh"
        );
        assert_eq!(of(Some("/usr/bin/zsh"), &["/bin/bash"]), "/bin/bash");
        assert_eq!(of(Some("zsh"), &["zsh"]), "/bin/sh");
        assert_eq!(of(None, &[]), "/bin/sh");
    }
}
