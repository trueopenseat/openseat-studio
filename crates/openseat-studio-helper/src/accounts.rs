//! Accounts of the host and the refusals about them (SIGN-12, HLPR-03).
//!
//! A lookup can block for long, so it runs in a child process with a
//! deadline: this same program with the argument [`CHILD`]. The child reads
//! the shadow entry too, and says only what follows from it, so that no
//! password hash is ever in the memory of the helper.

use openseat_studio_types::error::{Error, ErrorCode, Fault, Result};
use openseat_studio_types::helper::Policy;
use openseat_studio_types::identity::{LookupAnswer, PosixIdentity};
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::nss;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

/// The argument with which the helper starts itself for one lookup.
pub const CHILD: &str = "lookup-account";

/// Uids that no person has, whatever the policy says: with the reason that
/// stands in the refusal. The large ranges of directory providers are not
/// among them, because `max_uid` is unset for their sake (DL-132).
const RESERVED: [(u32, u32, &str); 4] = [
    (
        61_184,
        65_535,
        "reserved for dynamic users of systemd, nobody and the 16-bit end",
    ),
    (
        2_100_000_000,
        2_109_999_999,
        "in the range of allocated accounts",
    ),
    (
        2_147_483_648,
        4_294_967_294,
        "above the range that systemd supports",
    ),
    // A call that changes an owner takes this number for "leave it".
    (u32::MAX, u32::MAX, "the number that means no account"),
];

/// Whether the account may be used at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Nothing stands against it.
    Usable,
    /// Its password was locked.
    Locked,
    /// The account or its password has expired.
    Expired,
}

/// An account with what the refusals need.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostAccount {
    /// The account.
    pub identity: PosixIdentity,
    /// What its shadow entry says.
    pub state: State,
    /// Whether it is in one of the groups that the policy names.
    pub in_allowed_group: bool,
}

/// Looks accounts up.
pub trait Accounts: Send + Sync {
    /// The account of a name, and `None` where the name service says that
    /// there is none. No answer in time is `identity.directory_unavailable`.
    fn lookup(&self, name: &str, deadline: Instant) -> BoxFuture<'_, Result<Option<HostAccount>>>;
}

/// The answer of the child.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Answer {
    Found(HostAccount),
    NotFound,
    Failed,
}

/// The name service of this host.
pub struct HostAccounts {
    program: PathBuf,
    allowed_groups: Vec<String>,
}

impl HostAccounts {
    /// Asks through this program, which is the helper, for the groups of the
    /// policy.
    #[must_use]
    pub fn new(program: PathBuf, policy: &Policy) -> Self {
        Self {
            program,
            allowed_groups: policy.allowed_groups.clone(),
        }
    }
}

impl Accounts for HostAccounts {
    fn lookup(&self, name: &str, deadline: Instant) -> BoxFuture<'_, Result<Option<HostAccount>>> {
        let mut command = Command::new(&self.program);
        command.arg(CHILD).arg(name).args(&self.allowed_groups);
        Box::pin(async move {
            let answer = nss::run_child(command, deadline).await?;
            match serde_json::from_slice(&answer) {
                Ok(Answer::Found(account)) => Ok(Some(account)),
                Ok(Answer::NotFound) => Ok(None),
                Ok(Answer::Failed) | Err(_) => {
                    Err(Error::of(ErrorCode::IdentityDirectoryUnavailable))
                }
            }
        })
    }
}

/// What the child does. It prints one JSON object and may block for ever.
pub fn child(name: &str, allowed_groups: &[String]) {
    let answer = match nss::lookup(name) {
        LookupAnswer::NotFound => Answer::NotFound,
        LookupAnswer::Failed => Answer::Failed,
        LookupAnswer::Found(identity) => facts(identity, allowed_groups).unwrap_or(Answer::Failed),
    };
    // A path that is no text cannot be written, and the parent then has no
    // answer, which is a failure.
    if let Ok(text) = serde_json::to_string(&answer) {
        println!("{text}");
    }
}

fn facts(identity: PosixIdentity, allowed_groups: &[String]) -> Option<Answer> {
    let mut in_allowed_group = false;
    for name in allowed_groups {
        match uzers::get_group_by_name(name) {
            Some(group) => {
                in_allowed_group |=
                    group.gid() == identity.gid || identity.groups.contains(&group.gid());
            }
            // A group that is not there has no member.
            None if nss::absent() == LookupAnswer::NotFound => {}
            None => return None,
        }
    }
    let days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs()
        / 86_400;
    let state = match shadow_entry(&identity.name)? {
        Some(entry) => judge(&entry, i64::try_from(days).ok()?)?,
        None => State::Usable,
    };
    Some(Answer::Found(HostAccount {
        identity,
        state,
        in_allowed_group,
    }))
}

/// The shadow entry as the name service gives it to root. The outer `None`
/// is a failure.
fn shadow_entry(name: &str) -> Option<Option<String>> {
    // `getent` answers "not found" also where it may not read the file, and
    // then a locked account would pass.
    match std::fs::File::open("/etc/shadow") {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    let output = Command::new("/usr/bin/getent")
        .args(["shadow", name])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    match output.status.code() {
        Some(0) => String::from_utf8(output.stdout)
            .ok()
            .and_then(|text| text.lines().next().map(str::to_owned))
            .map(Some),
        Some(2) => Some(None),
        _ => None,
    }
}

/// Reads a shadow entry. `None` where it is not one.
fn judge(entry: &str, today: i64) -> Option<State> {
    let fields: Vec<&str> = entry.split(':').collect();
    let [_, password, changed, _, longest, _, inactive, expires, _] = fields[..] else {
        return None;
    };
    let day = |text: &str| match text {
        "" => Some(None),
        // The files write "never" as -1 too.
        text => text.parse::<i64>().ok().map(|n| (n >= 0).then_some(n)),
    };
    // `usermod -L` puts the mark before a hash. The mark alone, or before
    // "*", is an account that never had a password, and that is not locked.
    let after = password.trim_start_matches('!');
    if after.len() < password.len() && !after.is_empty() && after != "*" {
        return Some(State::Locked);
    }
    let (changed, longest, inactive, expires) =
        (day(changed)?, day(longest)?, day(inactive)?, day(expires)?);
    // One who only has to change the password is not expired: that is so
    // until the inactivity period is over, and without a period for ever. A
    // change on day 0 is how an administrator asks for a new password.
    let password_ends = match (changed, longest, inactive) {
        (Some(changed), Some(longest), Some(inactive)) if changed > 0 => {
            Some(changed.saturating_add(longest).saturating_add(inactive))
        }
        _ => None,
    };
    // The day of the expiry itself is already refused, as pam_unix does.
    if expires.is_some_and(|day| today >= day) || password_ends.is_some_and(|day| today > day) {
        return Some(State::Expired);
    }
    Some(State::Usable)
}

/// A refusal of the table in HLPR-03. The step stands in the detail and
/// marks the error as one of the table.
fn refusal(code: ErrorCode, step: &str) -> Error {
    Error::of(code)
        .with_fault(Fault::Operator)
        .with("step", step)
}

/// The first step: the name service knows no account of the name.
#[must_use]
pub fn no_account() -> Error {
    refusal(ErrorCode::AccessDenied, "account exists")
}

/// The two steps about the uid.
pub fn admit_uid(identity: &PosixIdentity, policy: &Policy) -> Result<()> {
    let refuse = |step: &str, why: &str| {
        Err(refusal(ErrorCode::IdentityUidRefused, step).with("uid_is", why))
    };
    let PosixIdentity { uid, gid, .. } = *identity;
    if uid == 0 {
        return refuse("uid not 0", "0").map_err(|e: Error| e.with_fault(Fault::Caller));
    }
    // systemd reads a user name of digits as a number, and then another
    // account would run the session.
    if identity.check().is_err() {
        return Err(refusal(ErrorCode::IdentityNoAccount, "account name usable"));
    }
    let step = "uid in operator range";
    if uid < policy.min_uid {
        return refuse(step, "below min_uid");
    }
    if policy.max_uid.is_some_and(|max| uid > max) {
        return refuse(step, "above max_uid");
    }
    let band = RESERVED
        .iter()
        .find(|(first, last, _)| (*first..=*last).contains(&uid));
    match band {
        Some((_, _, why)) => refuse(step, why),
        None if gid == u32::MAX => refuse(step, "with a group number that means no group"),
        None => Ok(()),
    }
}

/// The steps from the uid to the groups.
pub fn admit(account: &HostAccount, policy: &Policy) -> Result<()> {
    admit_uid(&account.identity, policy)?;
    match account.state {
        State::Locked => return Err(refusal(ErrorCode::IdentityAccountLocked, "not locked")),
        State::Expired => return Err(refusal(ErrorCode::IdentityAccountExpired, "not expired")),
        State::Usable => {}
    }
    if !policy.allowed_groups.is_empty() && !account.in_allowed_group {
        return Err(refusal(ErrorCode::IdentityGroupNotAllowed, "allowed group"));
    }
    Ok(())
}

/// A refusal of the step about the home.
#[must_use]
pub fn home_refused(code: ErrorCode) -> Error {
    refusal(code, "home exists or creation permitted")
}

/// The last step.
pub fn admit_shell(identity: &PosixIdentity) -> Result<()> {
    let name = identity.shell.file_name().and_then(|n| n.to_str());
    if identity.shell.is_absolute() && !matches!(name, None | Some("nologin" | "false")) {
        Ok(())
    } else {
        Err(refusal(ErrorCode::AccessDenied, "shell usable"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "$y$j9T$abc$def";

    fn account(uid: u32) -> HostAccount {
        HostAccount {
            identity: PosixIdentity {
                uid,
                gid: uid,
                groups: vec![],
                name: "ada".into(),
                home: "/home/ada".into(),
                shell: "/bin/bash".into(),
            },
            state: State::Usable,
            in_allowed_group: false,
        }
    }

    /// AT-IDEN-02-3, AT-IDEN-02-4.
    #[test]
    fn a_uid_is_refused_with_the_bound_that_refused_it() {
        let policy = Policy::default();
        let limited = Policy {
            max_uid: Some(59_999),
            ..Policy::default()
        };
        let why = |uid: u32, policy: &Policy| {
            admit(&account(uid), policy).err().map(|e| {
                assert_eq!(e.code, ErrorCode::IdentityUidRefused);
                assert_eq!(e.http_status(), 403);
                (e.fault(), e.detail["uid_is"].as_str().unwrap().to_owned())
            })
        };
        assert_eq!(why(0, &policy), Some((Fault::Caller, "0".into())));
        for (uid, part) in [
            (999, "below"),
            (61_184, "dynamic"),
            (65_534, "nobody"),
            (65_535, "16-bit"),
            (2_100_000_000, "allocated"),
            (2_109_999_999, "allocated"),
            (2_147_483_648, "systemd"),
            (u32::MAX, "no account"),
        ] {
            let (fault, text) = why(uid, &policy).expect("refused");
            assert_eq!(fault, Fault::Operator);
            assert!(text.contains(part), "{uid}: {text}");
        }
        // Accounts of a directory, far above the range of the PAM broker.
        for uid in [1000, 59_999, 70_000, 1_500_000_000, 2_000_199_999] {
            assert_eq!(why(uid, &policy), None);
        }
        assert_eq!(
            why(70_000, &limited),
            Some((Fault::Operator, "above max_uid".into()))
        );
    }

    /// AT-IDEN-02-5: the first step that fails decides.
    #[test]
    fn the_steps_come_in_their_order() {
        let grouped = Policy {
            allowed_groups: vec!["people".into()],
            ..Policy::default()
        };
        let mut bad = HostAccount {
            state: State::Locked,
            ..account(999)
        };
        let code = |a: &HostAccount| admit(a, &grouped).unwrap_err().code;
        assert_eq!(code(&bad), ErrorCode::IdentityUidRefused);
        bad.identity.uid = 1000;
        assert_eq!(code(&bad), ErrorCode::IdentityAccountLocked);
        bad.state = State::Expired;
        assert_eq!(code(&bad), ErrorCode::IdentityAccountExpired);
        bad.state = State::Usable;
        assert_eq!(code(&bad), ErrorCode::IdentityGroupNotAllowed);
        bad.in_allowed_group = true;
        assert!(admit(&bad, &grouped).is_ok());
    }

    /// SIGN-12: an account by the name of a number is another account to
    /// systemd.
    #[test]
    fn an_account_whose_name_can_be_read_as_a_uid_is_refused() {
        for name in ["1234", "0", "-1", "", "Ada", "a b", "a:b", "../a"] {
            let mut a = account(50_001);
            a.identity.name = name.into();
            let error = admit(&a, &Policy::default()).unwrap_err();
            assert_eq!(error.code, ErrorCode::IdentityNoAccount, "{name}");
            assert_eq!(error.detail["step"], "account name usable");
        }
    }

    #[test]
    fn a_session_that_needs_a_shell_gets_one() {
        let mut a = account(1000).identity;
        assert!(admit_shell(&a).is_ok());
        for shell in ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "bash"] {
            a.shell = shell.into();
            let error = admit_shell(&a).unwrap_err();
            assert_eq!(error.code, ErrorCode::AccessDenied);
            assert_eq!(error.detail["step"], "shell usable");
        }
    }

    /// AT-IDEN-02-5: an account without a password is not a locked one.
    #[test]
    fn a_shadow_entry_is_read_as_its_tools_write_it() {
        let state = |password: &str, rest: &str| judge(&format!("ada:{password}:{rest}"), 20_000);
        let forever = "19000:0:99999:7:::";
        for open in ["*", "!", "!!", "!*", "", HASH] {
            assert_eq!(state(open, forever), Some(State::Usable), "{open}");
        }
        for locked in [format!("!{HASH}"), format!("!!{HASH}")] {
            assert_eq!(state(&locked, forever), Some(State::Locked));
        }
        for (rest, want) in [
            ("19000:0:99999:7::20001:", State::Usable),
            ("19000:0:99999:7::20000:", State::Expired),
            ("19000:0:99999:7::1:", State::Expired),
            ("19000:0:99999:7::-1:", State::Usable),
            ("19910:0:90:7:::", State::Usable),
            ("19000:0:90:7:::", State::Usable),
            ("19000:0:90:7:-1::", State::Usable),
            ("19910:0:90:7:0::", State::Usable),
            ("19909:0:90:7:0::", State::Expired),
            ("0:0:90:7:30::", State::Usable),
            ("19909:0:90:7:30::", State::Usable),
            ("19879:0:90:7:30::", State::Expired),
            ("::::::", State::Usable),
        ] {
            assert_eq!(state(HASH, rest), Some(want), "{rest}");
        }
        assert_eq!(state(HASH, "x:0:90:7:::"), None);
        assert_eq!(judge("ada:*", 20_000), None);
    }

    #[test]
    fn this_host_answers() {
        let Some(Answer::Found(root)) = (match nss::lookup("root") {
            LookupAnswer::Found(identity) => facts_or_skip(identity),
            _ => None,
        }) else {
            return;
        };
        assert!(root.in_allowed_group);
    }

    /// Only root can read shadow entries; for anyone else it is a failure.
    fn facts_or_skip(identity: PosixIdentity) -> Option<Answer> {
        let answer = facts(identity, &["root".into(), "no-such-group".into()]);
        assert_eq!(answer.is_some(), rustix::process::geteuid().is_root());
        answer
    }
}
