//! Accounts of this host, as its name service gives them (SIGN-12).
//!
//! A module of the name service can block or crash, and a call cannot be
//! taken back. So whoever needs an account starts a child process, which
//! calls [`lookup`], and ends it at a limit with [`run_child`].

use crate::error::{Error, ErrorCode, Result};
use crate::identity::{LOOKUP_MAX_BYTES, LookupAnswer, PosixIdentity, Resolution};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

/// Asks the name service for an account. It can block for ever.
#[must_use]
pub fn lookup(name: &str) -> LookupAnswer {
    if name.is_empty() || name.contains('\0') {
        return LookupAnswer::NotFound;
    }
    let Some(user) = uzers::get_user_by_name(name) else {
        return absent();
    };
    let Some(found) = user.name().to_str() else {
        return LookupAnswer::Failed;
    };
    let gid = user.primary_group_id();
    let Some(groups) = uzers::get_user_groups(name, gid) else {
        return LookupAnswer::Failed;
    };
    let mut groups: Vec<u32> = groups.iter().map(uzers::Group::gid).collect();
    groups.retain(|g| *g != gid);
    groups.sort_unstable();
    groups.dedup();
    use uzers::os::unix::UserExt;
    let shell = match user.shell() {
        // An empty field of the account means this shell.
        shell if shell.as_os_str().is_empty() => "/bin/sh".into(),
        shell => shell.to_owned(),
    };
    LookupAnswer::Found(PosixIdentity {
        uid: user.uid(),
        gid,
        groups,
        name: found.to_owned(),
        home: user.home_dir().to_owned(),
        shell,
    })
}

/// Why the call before this one found nothing. glibc leaves 0 in `errno`
/// where the name service answered "no such entry", and the cause where it
/// could not answer. The crate `uzers` hides the difference, so it is read
/// here, before any other call.
#[must_use]
pub fn absent() -> LookupAnswer {
    match std::io::Error::last_os_error().raw_os_error() {
        Some(0) => LookupAnswer::NotFound,
        errno => {
            report(errno);
            LookupAnswer::Failed
        }
    }
}

/// The child has no log of its own; its parent passes this line on.
fn report(errno: Option<i32>) {
    eprintln!("the name service failed, errno {}", errno.unwrap_or(-1));
}

/// Ends a child with all that it started, unless it was waited for.
struct Group(tokio::process::Child);

impl Group {
    fn end(&self) {
        // The id is there only while the child was not waited for, so it
        // names no other process group.
        let pid = self.0.id().and_then(|id| i32::try_from(id).ok());
        if let Some(pid) = pid.and_then(rustix::process::Pid::from_raw) {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.end();
    }
}

/// Asks the name service, and says whether the account stands in the file
/// `passwd`. Where that cannot be read the answer is a failure.
#[must_use]
pub fn resolve(name: &str, passwd: &std::path::Path) -> Resolution {
    let answer = lookup(name);
    let LookupAnswer::Found(account) = &answer else {
        return Resolution {
            answer,
            local: false,
        };
    };
    match std::fs::read(passwd) {
        Ok(text) => {
            let local = text
                .split(|b| *b == b'\n')
                .any(|line| line.split(|b| *b == b':').next() == Some(account.name.as_bytes()));
            Resolution { answer, local }
        }
        Err(_) => Resolution {
            answer: LookupAnswer::Failed,
            local: false,
        },
    }
}

/// Runs a child for an answer of at most 64 KiB. No answer until `limit`, a
/// crash and a longer answer are `identity.directory_unavailable`, and
/// nothing of the child is left then.
pub async fn run_child(mut command: std::process::Command, limit: Instant) -> Result<Vec<u8>> {
    use std::os::unix::process::CommandExt;
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .process_group(0);
    let unavailable = || Error::of(ErrorCode::IdentityDirectoryUnavailable);
    let mut child = tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()
        .map(Group)
        .map_err(|_| unavailable())?;
    let answer = async {
        let mut out = Vec::new();
        let pipe = child.0.stdout.take()?;
        pipe.take(LOOKUP_MAX_BYTES as u64 + 1)
            .read_to_end(&mut out)
            .await
            .ok()?;
        if out.len() > LOOKUP_MAX_BYTES {
            return None;
        }
        child.0.wait().await.ok()?.success().then_some(out)
    };
    let answer = tokio::time::timeout_at(limit.into(), answer).await;
    if let Ok(Some(out)) = answer {
        return Ok(out);
    }
    child.end();
    // One that hangs in the kernel is left to the runtime to collect.
    let _ = tokio::time::timeout(Duration::from_secs(1), child.0.wait()).await;
    Err(unavailable())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_absent_account_is_told_from_an_account() {
        assert_eq!(
            lookup("no-such-account-of-openseat"),
            LookupAnswer::NotFound
        );
        assert_eq!(lookup(""), LookupAnswer::NotFound);
        let LookupAnswer::Found(root) = lookup("root") else {
            panic!("root is there");
        };
        assert_eq!((root.uid, root.gid), (0, 0));
        assert!(root.shell.is_absolute() && !root.groups.contains(&0));
    }

    /// The first field alone counts, and a file that cannot be read is no
    /// answer.
    #[test]
    fn an_account_is_local_where_the_file_has_it() {
        let file = std::env::temp_dir().join(format!("passwd-{}", std::process::id()));
        for (text, local) in [
            ("root:x:0:0:root:/root:/bin/sh\n", true),
            (
                "toor:x:0:0:root:/root:/bin/sh\nrootx:x:1:1::/:/bin/sh\n",
                false,
            ),
            ("", false),
        ] {
            std::fs::write(&file, text).unwrap();
            let found = resolve("root", &file);
            assert!(matches!(found.answer, LookupAnswer::Found(_)));
            assert_eq!(found.local, local, "{text}");
        }
        std::fs::remove_file(&file).unwrap();
        assert_eq!(resolve("root", &file).answer, LookupAnswer::Failed);
        let absent = resolve("no-such-account-of-openseat", &file).answer;
        assert_eq!(absent, LookupAnswer::NotFound);
    }

    fn sh(script: &str) -> std::process::Command {
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    fn within(ms: u64) -> Instant {
        Instant::now() + Duration::from_millis(ms)
    }

    #[tokio::test]
    async fn a_child_answers_or_is_unavailable() {
        assert_eq!(
            run_child(sh("printf hi"), within(5000)).await.unwrap(),
            b"hi"
        );
        for bad in [
            "printf hi; exit 3",
            "kill -9 $$",
            "exec /bin/dd if=/dev/zero bs=70000 count=1 2>/dev/null",
        ] {
            let error = run_child(sh(bad), within(5000)).await.unwrap_err();
            assert_eq!(error.code, ErrorCode::IdentityDirectoryUnavailable, "{bad}");
        }
    }

    /// AT-IDEN-01-4: a lookup that hangs is ended, with what it started.
    #[tokio::test]
    async fn nothing_is_left_of_a_child_that_hangs() {
        let mark = format!("{}", 100_000 + std::process::id());
        let began = Instant::now();
        let script = format!("/bin/sleep {mark} & exec /bin/sleep {mark}");
        let error = run_child(sh(&script), within(200)).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::IdentityDirectoryUnavailable);
        assert!(began.elapsed() < Duration::from_secs(3));
        // The grandchild is collected by init a moment after its end.
        for _ in 0..100 {
            if !runs(&mark) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("a child of the lookup still runs");
    }

    fn runs(argument: &str) -> bool {
        std::fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter_map(|p| std::fs::read(p.path().join("cmdline")).ok())
            .any(|line| {
                line.starts_with(b"/bin/sleep")
                    && line
                        .split(|b| *b == 0)
                        .any(|part| part == argument.as_bytes())
            })
    }
}
