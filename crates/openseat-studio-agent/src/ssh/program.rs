//! The programs of a connection: the login shell of the person, or one
//! command in it, on a terminal or on pipes.

use super::{Activity, Channels, PART, pty};
use crate::processes::{Exit, first_to_go};
use crate::session::Agent;
use crate::terminal::{home, login_shell};
use openseat_studio_types::names::BOOTSTRAP_ENV;
use russh::server::{Handle, Msg};
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Sig};
use rustix::process::Pid;
use std::ffi::OsString;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;

/// How long the terminal may be silent after the end of its shell.
const LAST_OUTPUT: Duration = Duration::from_millis(200);

/// Carries what the client sends, to its end or to that of the reader.
pub(super) async fn copy_in(read: &mut ChannelReadHalf, mut to: impl AsyncWrite + Unpin) {
    while let Some(message) = read.wait().await {
        match message {
            ChannelMsg::Data { data } => {
                if to.write_all(&data).await.is_err() || to.flush().await.is_err() {
                    break;
                }
            }
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }
    let _ = to.shutdown().await;
}

/// The same for a program. It returns when the client has closed the channel.
pub(super) async fn pump_in(mut read: ChannelReadHalf, to: impl AsyncWrite + Unpin) {
    copy_in(&mut read, to).await;
    // A reader that is gone must not stop the rest of the connection.
    while read.wait().await.is_some() {}
}

/// Carries what a program writes to the client.
pub(super) async fn pump_out(
    mut from: impl AsyncRead + Unpin,
    write: &ChannelWriteHalf<Msg>,
    extended: Option<u32>,
    activity: &Activity,
) {
    let mut buffer = vec![0; PART];
    while let Ok(n @ 1..) = from.read(&mut buffer).await {
        activity.note();
        let part = buffer[..n].to_vec();
        let sent = match extended {
            None => write.data_bytes(part).await,
            Some(kind) => write.extended_data_bytes(kind, part).await,
        };
        if sent.is_err() {
            break;
        }
    }
}

/// Tells how the program ended and closes the channel. `None` is a part of
/// the agent itself that ended well.
pub(super) async fn finish(write: &ChannelWriteHalf<Msg>, ended: Option<(Exit, &Handle)>) {
    let signal = ended
        .as_ref()
        .and_then(|(e, h)| Some((e.signal.as_deref()?, h)));
    if let Some((name, handle)) = signal {
        let name = match name {
            "SIGHUP" => Sig::HUP,
            "SIGINT" => Sig::INT,
            "SIGQUIT" => Sig::QUIT,
            "SIGILL" => Sig::ILL,
            "SIGABRT" => Sig::ABRT,
            "SIGFPE" => Sig::FPE,
            "SIGKILL" => Sig::KILL,
            "SIGUSR1" => Sig::USR1,
            "SIGSEGV" => Sig::SEGV,
            "SIGPIPE" => Sig::PIPE,
            "SIGALRM" => Sig::ALRM,
            "SIGTERM" => Sig::TERM,
            // The protocol wants a domain behind a name of one's own.
            other => Sig::Custom(format!("{other}@openseat-studio")),
        };
        let _ = handle
            .exit_signal_request(write.id(), name, false, String::new(), String::new())
            .await;
    } else {
        let code = ended.and_then(|(e, _)| e.code).unwrap_or(0);
        let _ = write.exit_status(code.cast_unsigned()).await;
    }
    let _ = write.eof().await;
    let _ = write.close().await;
}

/// A program that starts on a channel.
pub(super) struct Program {
    pub agent: Arc<Agent>,
    /// Without one it is the login shell.
    pub command: Option<OsString>,
    pub agent_socket: Option<PathBuf>,
    pub handle: Handle,
    pub activity: Activity,
    /// Whether the connection has ended.
    pub gone: watch::Receiver<bool>,
    pub control: Arc<OnceLock<OwnedFd>>,
    pub group: Arc<OnceLock<Pid>>,
    pub channels: Channels,
}

impl Program {
    fn name(&self, shell: &Path) -> OsString {
        // A leading hyphen in its own name makes a shell a login shell.
        let mut name = OsString::from(if self.command.is_none() { "-" } else { "" });
        name.push(shell.file_name().unwrap_or_default());
        name
    }

    /// The variables that tell a program that it runs over SSH. bash of Debian
    /// reads `.bashrc` for a command only then. There is no address to name.
    fn environment(&self) -> Vec<(&'static str, OsString)> {
        let mut env = vec![
            ("SSH_CLIENT", "UNKNOWN 65535 65535".into()),
            ("SSH_CONNECTION", "UNKNOWN 65535 UNKNOWN 65535".into()),
        ];
        if let Some(socket) = &self.agent_socket {
            env.push(("SSH_AUTH_SOCK", socket.into()));
        }
        env
    }

    /// Notes the process group and waits for the end. Nothing may be awaited
    /// between the start and this call (see [`crate::processes::Children`]).
    fn started(&self, pid: u32) -> oneshot::Receiver<Exit> {
        if let Some(pid) = Pid::from_raw(pid.cast_signed()) {
            let _ = self.group.set(pid);
        }
        self.agent.children.watch(pid)
    }

    pub fn on_terminal(
        mut self,
        request: &pty::Request,
        read: ChannelReadHalf,
        write: ChannelWriteHalf<Msg>,
    ) -> io::Result<()> {
        let (pty, pts, control, tty) = pty::open(request)?;
        let shell = login_shell();
        let mut command = pty_process::Command::new(&shell)
            .arg0(self.name(&shell))
            .env_remove(BOOTSTRAP_ENV)
            .envs(self.environment())
            .env("TERM", &request.term)
            .env("SSH_TTY", tty)
            .current_dir(home());
        if let Some(text) = &self.command {
            command = command.arg("-c").arg(text);
        }
        let child = first_to_go(|| command.spawn(pts).map_err(io::Error::other))?;
        let mut exit = self.started(child.id().unwrap_or(0));
        let _ = self.control.set(control);
        tokio::spawn(async move {
            // The library that made it would wait for it too, once it is dropped.
            let _child = child;
            let (mut from, to) = pty.into_split();
            let mut input = tokio::spawn(pump_in(read, to));
            let mut buffer = vec![0; PART];
            let mut ended = None;
            loop {
                // After the end of the shell what is left is read, but nobody
                // waits for a program that it left behind.
                let limit = if ended.is_some() {
                    LAST_OUTPUT
                } else {
                    Duration::MAX
                };
                let n = tokio::select! {
                    // Linux answers with an error once the last process of a
                    // terminal is gone.
                    n = timeout(limit, from.read(&mut buffer)) => match n {
                        Ok(Ok(n @ 1..)) => n,
                        _ => break,
                    },
                    status = &mut exit, if ended.is_none() => {
                        ended = Some(status);
                        continue;
                    }
                    _ = &mut input => break,
                    _ = self.gone.wait_for(|gone| *gone) => break,
                };
                self.activity.note();
                if write.data_bytes(buffer[..n].to_vec()).await.is_err() {
                    break;
                }
            }
            if !input.is_finished() {
                input.abort();
                let _ = input.await;
            }
            // The last handles of the terminal: its programs get `SIGHUP`.
            drop(from);
            drop(self.control);
            self.channels.lock().remove(&write.id());
            let status = match ended {
                Some(status) => status,
                None => exit.await,
            };
            if let Ok(status) = status {
                finish(&write, Some((status, &self.handle))).await;
            }
        });
        Ok(())
    }

    pub fn on_pipes(
        mut self,
        read: ChannelReadHalf,
        write: ChannelWriteHalf<Msg>,
    ) -> io::Result<()> {
        let shell = login_shell();
        let mut command = std::process::Command::new(&shell);
        command.arg0(self.name(&shell));
        if let Some(text) = &self.command {
            command.arg("-c").arg(text);
        }
        command
            .env_remove(BOOTSTRAP_ENV)
            .env_remove("TERM")
            .envs(self.environment())
            .current_dir(home())
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Not the child of tokio, which would wait for it too.
        let mut child = first_to_go(|| command.spawn())?;
        let exit = self.started(child.id());
        let missing = || io::Error::other("a pipe is missing");
        let stdin = ChildStdin::from_std(child.stdin.take().ok_or_else(missing)?)?;
        let stdout = ChildStdout::from_std(child.stdout.take().ok_or_else(missing)?)?;
        let stderr = ChildStderr::from_std(child.stderr.take().ok_or_else(missing)?)?;
        tokio::spawn(async move {
            let mut input = tokio::spawn(pump_in(read, stdin));
            let output = async {
                tokio::join!(
                    pump_out(stdout, &write, None, &self.activity),
                    pump_out(stderr, &write, Some(1), &self.activity),
                );
            };
            // Without its reader a program ends at its next write, and without
            // its input when it reads. One that does neither goes on, as under
            // OpenSSH.
            tokio::select! {
                () = output => {}
                _ = &mut input => {}
                _ = self.gone.wait_for(|gone| *gone) => {}
            }
            input.abort();
            let status = exit.await;
            self.channels.lock().remove(&write.id());
            if let Ok(status) = status {
                finish(&write, Some((status, &self.handle))).await;
            }
        });
        Ok(())
    }
}
