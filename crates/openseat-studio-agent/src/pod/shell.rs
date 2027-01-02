//! The variable `SHELL` of a session pod (KUBE-03). `init-pod` writes the
//! shell into the entry of the user, by what the image has. No field of the
//! pod can hold it, because the server does not look into images.

use openseat_studio_types::error::{Error, ErrorCode, Result};
use std::ffi::OsStr;
use std::os::unix::process::CommandExt as _;
use std::process::Command;

/// Makes `SHELL` the one of the entry. Where it is another, the program
/// starts itself again in its place: only so does every part of the agent,
/// and all that it starts, see the same.
pub(super) fn set() -> Result<()> {
    let accounts = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let me = rustix::process::getuid().as_raw();
    let Some(shell) = shell_of(&accounts, me) else {
        return Ok(());
    };
    if std::env::var_os("SHELL").as_deref() == Some(OsStr::new(shell)) {
        return Ok(());
    }
    let failed = |e: std::io::Error| {
        Error::new(
            ErrorCode::InternalUnexpected,
            format!("The agent cannot start with the shell of the user: {e}."),
        )
    };
    let mut again = Command::new(std::env::current_exe().map_err(failed)?);
    // It returns only when it fails.
    Err(failed(
        again
            .args(std::env::args_os().skip(1))
            .env("SHELL", shell)
            .exec(),
    ))
}

fn shell_of(accounts: &str, uid: u32) -> Option<&str> {
    let uid = uid.to_string();
    accounts.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        let own = fields.len() == 7 && fields[2] == uid && fields[6].starts_with('/');
        own.then(|| fields[6])
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shell_is_the_one_of_the_entry() {
        let accounts = "root:x:0:0:root:/root:/bin/bash\n\
                        odd:x:7:7:\n\
                        none:x:8:8::/:\n\
                        ada:x:2100000001:2100000001:ada:/home/x:/bin/sh\n";
        assert_eq!(shell_of(accounts, 2_100_000_001), Some("/bin/sh"));
        for uid in [7, 8, 9, 21] {
            assert_eq!(shell_of(accounts, uid), None);
        }
    }
}
