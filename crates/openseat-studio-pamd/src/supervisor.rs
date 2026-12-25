//! The process between the parent and the one that asks PAM (DL-319). It
//! becomes the reaper of everything below it, so a program of a module that
//! left its process group and its session is still found and ended.

use openseat_shim::sweep;
use rustix::event::{PollFd, PollFlags, poll};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use rustix::time::Timespec;
use std::ffi::OsString;
use std::io::Write;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Passes the request on standard input to the program, whose standard
/// output is this one's. Ends the program and everything below it when the
/// program has ended, at the deadline, or when standard input is closed,
/// which is how the parent takes a request back or dies.
pub fn run(deadline: Duration, program: &[OsString]) -> std::io::Result<()> {
    let end = Instant::now() + deadline;
    sweep::become_reaper();
    let result = attend(end, program);
    sweep::end_all();
    // Only a process that the kernel holds is still here, after 10 seconds.
    for (pid, _) in sweep::descendants() {
        let name = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        tracing::error!(
            pid,
            name = name.trim(),
            "a process of a request cannot be ended"
        );
    }
    result
}

fn attend(end: Instant, program: &[OsString]) -> std::io::Result<()> {
    let body = crate::read_frame(&mut std::io::stdin().lock())?;
    let [program, args @ ..] = program else {
        return Err(std::io::Error::other("no program was named"));
    };
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .spawn()?;
    // The parent sees the end of the pipe when the program has gone.
    rustix::stdio::dup2_stdout(std::fs::File::create("/dev/null")?)?;
    if let Some(mut to) = child.stdin.take() {
        // A program that has ended already does not read. How it ended is
        // told below.
        let _ = to
            .write_all(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes())
            .and_then(|()| to.write_all(&body));
    }
    drop(body);
    match wait(&mut child, end)? {
        Some(status) if status.success() => {}
        Some(status) => {
            tracing::error!("the process that asks PAM ended without a result: {status}")
        }
        None => tracing::warn!("a request is ended before PAM answered"),
    }
    Ok(())
}

/// Waits for the end of the child, and gives up at `end` or when standard
/// input is closed.
fn wait(child: &mut Child, end: Instant) -> std::io::Result<Option<ExitStatus>> {
    let pidfd = pidfd_open(Pid::from_child(child), PidfdFlags::empty())?;
    let stdin = std::io::stdin();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let left = end.saturating_duration_since(Instant::now());
        // The parent sends nothing after the request, so whatever arrives
        // there ends it.
        let mut fds = [
            PollFd::new(&pidfd, PollFlags::IN),
            PollFd::new(&stdin, PollFlags::IN),
        ];
        let timeout = Timespec::try_from(left).map_err(std::io::Error::other)?;
        match poll(&mut fds, Some(&timeout)) {
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
            Ok(0) => return Ok(None),
            Ok(_) if fds[0].revents().is_empty() => return Ok(None),
            Ok(_) => {}
        }
    }
}
