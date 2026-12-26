//! Who has a user manager without a sign-in (CNTR-01).
//!
//! It runs what is in the home, also what a session wrote there, and outside
//! every session. The Studio needs it for nothing.

use super::host::{Host, Query};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::RequestId;
use openseat_studio_types::identity::PosixIdentity;
use std::path::Path;
use std::time::{Duration, Instant};

/// systemd has a file here for each such account.
const LINGER: &str = "/var/lib/systemd/linger";
/// What a process needs to make that so for its own account.
const RIGHT: &str = "org.freedesktop.login1.set-self-linger";
const TIME: Duration = Duration::from_secs(10);

/// The names of the accounts, at most so many.
pub fn names(most: usize) -> Vec<String> {
    names_in(Path::new(LINGER), most)
}

fn names_in(dir: &Path, most: usize) -> Vec<String> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let names = entries.filter_map(|e| e.file_name().into_string().ok());
    names.take(most).collect()
}

impl Host {
    /// Whether polkit lets a process of an account do it without a password.
    /// It is asked about a process that is there, so one waits for that.
    pub async fn may_linger(&self, who: &PosixIdentity, deadline: Instant) -> Result<bool> {
        let code = ErrorCode::LauncherUnavailable;
        let name = format!("openseat-studio-q-{}-linger.service", RequestId::new());
        let query = Query {
            name: name.clone(),
            who,
            argv: vec!["/usr/bin/sleep".into(), TIME.as_secs().to_string()],
        };
        let started = self.bus.start(&name, &query.properties(TIME)).await;
        started.map_err(|e| e.into_error(code))?;
        let answer = async {
            let unit = self.executed(&name, deadline).await?;
            let pid = unit.main_pid().ok_or_else(|| Error::of(code))?;
            let may = self.bus.is_allowed(RIGHT, pid, who.uid).await;
            may.map_err(|e| e.into_error(code))
        };
        let answer = answer.await;
        self.discard(&name, Instant::now() + Duration::from_secs(1))
            .await;
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_have_an_end() {
        let dir = std::env::temp_dir().join(format!("studio-linger-{}", std::process::id()));
        assert!(names_in(&dir, 9).is_empty());
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(dir.join(name), "").unwrap();
        }
        assert_eq!(names_in(&dir, 9).len(), 3);
        assert_eq!(names_in(&dir, 2).len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
