//! The process that asks PAM: one request on standard input, one reply on
//! standard output. What a module does to this process ends with it.

use crate::pam;
use nix::unistd::{Gid, Group, User};
use openseat_studio_types::error::ErrorCode;
use openseat_studio_types::pamd::{Authenticated, Config, Reply};
use openseat_studio_types::secret::Secret;
use serde::{Deserialize, Serialize};
use std::ffi::{CString, OsStr};
use std::io::Write;
use std::os::fd::AsFd;

/// What the process is asked.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Job {
    /// Whether a password is right, and whose it is.
    SignIn {
        /// The name as typed.
        user: String,
        /// The password.
        password: Secret,
        /// Where the person comes from.
        client_address: String,
        /// Who may sign in.
        rules: Rules,
    },
    /// Whether an account is good now. The rules of `pamd.toml` are those of
    /// the sign-in and are not asked.
    Account {
        /// The name.
        user: String,
    },
}

/// The rules of `pamd.toml` that the process applies. The parent has read the
/// file, so all requests of its life follow one.
#[derive(Debug, Serialize, Deserialize)]
pub struct Rules {
    /// The lowest uid that may sign in.
    pub min_uid: u32,
    /// The highest uid that may sign in.
    pub max_uid: u32,
    /// The groups of which the account needs one. Empty for no rule.
    pub allowed_groups: Vec<String>,
}

impl Job {
    /// The job of a sign-in.
    #[must_use]
    pub fn sign_in(
        user: String,
        password: Secret,
        client_address: String,
        config: &Config,
    ) -> Self {
        Self::SignIn {
            user,
            password,
            client_address,
            rules: Rules::of(config),
        }
    }
}

impl Rules {
    fn of(config: &Config) -> Self {
        Self {
            min_uid: config.min_uid,
            max_uid: config.max_uid,
            allowed_groups: config.allowed_groups.clone(),
        }
    }

    /// Whether the account may sign in.
    fn permits(&self, account: &Authenticated) -> bool {
        (self.min_uid..=self.max_uid).contains(&account.uid)
            && (self.allowed_groups.is_empty()
                || account
                    .groups
                    .iter()
                    .any(|g| self.allowed_groups.contains(g)))
    }
}

/// The account as the name service gives it. The name may differ from the
/// one asked for: a directory can treat names without regard to case.
fn lookup(name: &OsStr) -> Result<Authenticated, (ErrorCode, String)> {
    let none = |why: &str| (ErrorCode::IdentityNoAccount, why.to_owned());
    let failed = |what: &str, e| {
        let why = format!("the name service failed on {what}: {e}");
        (ErrorCode::IdentityDirectoryUnavailable, why)
    };
    let name = name.to_str().ok_or_else(|| none("the name is not UTF-8"))?;
    let user = User::from_name(name)
        .map_err(|e| failed("the account", e))?
        .ok_or_else(|| none("the name service has no such account"))?;
    let c_name = CString::new(user.name.as_str()).map_err(|_| none("a zero byte in the name"))?;
    let ids: Vec<Gid> =
        nix::unistd::getgrouplist(&c_name, user.gid).map_err(|e| failed("the groups", e))?;
    let mut groups = Vec::with_capacity(ids.len());
    for gid in ids {
        let group = Group::from_gid(gid).map_err(|e| failed("a group", e))?;
        // A group without a name cannot be reported by name. The library
        // puts U+FFFD where a name is not UTF-8, and that is another name.
        if let Some(group) = group
            && !group.name.contains('\u{FFFD}')
            && !groups.contains(&group.name)
        {
            groups.push(group.name);
        }
    }
    Ok(Authenticated {
        uid: user.uid.as_raw(),
        name: user.name,
        gid: user.gid.as_raw(),
        groups,
    })
}

/// PAM, the lookup and the rules, in this order: only a person who gave the
/// right password learns that an account is outside the rules.
fn sign_in(user: &str, password: &Secret, client: &str, rules: &Rules) -> Reply {
    let refused = |code: ErrorCode, why: &str, account: Option<&OsStr>| {
        tracing::info!(?client, ?account, code = code.as_str(), "refused: {why}");
        Reply::Refused(code)
    };
    let name = match pam::authenticate(user, password.expose(), client) {
        Ok(name) => name,
        // The name stays out of the log: people type passwords there. The
        // modules write it to the log of the host as that host wants it.
        Err(refusal) => return refused(refusal.code, &refusal.why, None),
    };
    let account = match lookup(&name) {
        Ok(account) => account,
        Err((code, why)) => return refused(code, &why, Some(&name)),
    };
    if !rules.permits(&account) {
        let why = format!("uid {} is outside the rules of pamd.toml", account.uid);
        return refused(ErrorCode::AuthNotPermitted, &why, Some(&name));
    }
    tracing::info!(?client, account = ?account.name, uid = account.uid, "PAM_SUCCESS");
    Reply::Authenticated(account)
}

/// PAM alone. The name is one of the host and not typed, so the log has it.
fn check_account(user: &str) -> Reply {
    match pam::check_account(user) {
        Ok(result) => {
            tracing::info!(account = ?user, "the account is good: {result}");
            Reply::Pong
        }
        Err(refusal) => {
            let code = refusal.code;
            tracing::info!(account = ?user, code = code.as_str(), "the account is not good: {}", refusal.why);
            Reply::Refused(code)
        }
    }
}

/// The whole life of the process.
pub fn run() -> std::io::Result<()> {
    // The reply gets a descriptor that no program of a module inherits, and
    // what a module prints goes to the log.
    let mut reply_to = std::fs::File::from(std::io::stdout().as_fd().try_clone_to_owned()?);
    rustix::stdio::dup2_stdout(std::io::stderr())?;
    let body = crate::read_frame(&mut std::io::stdin().lock())?;
    let job: Job = openseat_studio_types::frame::decode(&body).map_err(std::io::Error::other)?;
    let reply = match &job {
        Job::SignIn {
            user,
            password,
            client_address,
            rules,
        } => sign_in(user, password, client_address, rules),
        Job::Account { user } => check_account(user),
    };
    let reply = reply
        .encode()
        .map_err(|e| std::io::Error::other(e.message))?;
    reply_to.write_all(&reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(allowed: &[&str]) -> Rules {
        let config = Config {
            allowed_groups: allowed.iter().map(|g| (*g).to_owned()).collect(),
            ..Config::default()
        };
        Rules::of(&config)
    }

    fn account(uid: u32) -> Authenticated {
        Authenticated {
            uid,
            name: "ada".into(),
            gid: 1000,
            groups: vec!["ada".into(), "people".into()],
        }
    }

    /// The rules of AT-AUTH-03-7 and -9, without a directory.
    #[test]
    fn the_uid_range_and_the_groups_are_the_rules() {
        let open = rules(&[]);
        for (uid, permitted) in [
            (0, false),
            (999, false),
            (1000, true),
            (59_999, true),
            (60_000, false),
            (200_001, false),
        ] {
            assert_eq!(open.permits(&account(uid)), permitted, "{uid}");
        }
        assert!(rules(&["other", "people"]).permits(&account(1000)));
        assert!(!rules(&["People"]).permits(&account(1000)));
        assert!(!rules(&["people"]).permits(&account(0)));
    }

    #[test]
    fn the_name_service_answers() {
        let root = lookup(OsStr::new("root")).unwrap();
        assert_eq!((root.uid, root.name.as_str()), (0, "root"));
        assert!(root.groups.contains(&"root".to_owned()));
        let (code, _) = lookup(OsStr::new("no-such-account-x")).unwrap_err();
        assert_eq!(code, ErrorCode::IdentityNoAccount);
    }
}
