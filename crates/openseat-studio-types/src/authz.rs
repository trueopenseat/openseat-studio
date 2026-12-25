//! The one function that decides every request (SIGN-16). It denies by
//! default, and a refusal about another person's session is the same as one
//! about a session that does not exist.

use crate::error::{Error, ErrorCode, Result};
use crate::id::UserId;
use crate::session::words;
use crate::time::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

words! {
    /// A role. `auditor` is a reserved word that no user can hold.
    Role {
        /// Sees every session and manages users.
        Administrator => "administrator",
        /// Everyone who signs in.
        User => "user",
    }
}

words! {
    /// What an API token may do. No scope holds another.
    Scope {
        /// Read one's own things.
        Read => "read",
        /// Start, use and end one's own sessions.
        Session => "session",
        /// Act as an administrator.
        Admin => "admin",
    }
}

/// What a caller showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credential {
    /// The cookie of a browser sign-in.
    Browser {
        /// When the person last proved who they are.
        auth_time: Timestamp,
    },
    /// An API token.
    Token {
        /// Its scopes. `admin` counts only while the owner is an
        /// administrator.
        scopes: BTreeSet<Scope>,
    },
}

/// Who makes a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// The user.
    pub user: UserId,
    /// The sign-in name.
    pub name: String,
    /// The groups of the sign-in.
    pub groups: Vec<String>,
    /// Whether the user holds the administrator role now.
    pub administrator: bool,
    /// What they showed.
    pub credential: Credential,
}

/// The longest age of a fresh sign-in, in whole seconds.
pub const FRESH_SECS: i64 = 300;

impl Caller {
    fn scope(&self, needed: Scope) -> Result<()> {
        match &self.credential {
            Credential::Browser { .. } => Ok(()),
            Credential::Token { scopes } if scopes.contains(&needed) => Ok(()),
            Credential::Token { .. } => Err(Error::of(ErrorCode::AuthInsufficientScope)),
        }
    }

    /// Whether the person signed in at most 5 minutes ago. A token never is.
    #[must_use]
    pub fn is_fresh(&self, now: Timestamp) -> bool {
        match self.credential {
            Credential::Browser { auth_time } => now.seconds() - auth_time.seconds() <= FRESH_SECS,
            Credential::Token { .. } => false,
        }
    }

    /// Whether a list may hold what belongs to other people: an
    /// administrator in a browser, or with a token that has `admin` too.
    #[must_use]
    pub fn lists_everything(&self) -> bool {
        self.administrator && self.scope(Scope::Admin).is_ok()
    }
}

/// The rule of an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Anyone, without a credential.
    Public,
    /// A user, for a catalogue or for themselves.
    Read,
    /// A list of sessions. It is filtered and not refused; see
    /// [`Caller::lists_everything`].
    ListSessions,
    /// The metadata or the launch log of a session: its owner and an
    /// administrator.
    ReadSession,
    /// The content or the output of a session, and a resume: its owner only.
    UseSession,
    /// A start, always for oneself.
    StartSession,
    /// A stop or a delete: the owner and an administrator.
    ControlSession,
    /// An act on one's own sign-in and tokens, in a browser only.
    BrowserOnly,
    /// An administrator.
    Administrator,
    /// An administrator who signed in at most 5 minutes ago.
    AdministratorFresh,
    /// A command of the server host. No request may do it.
    OperatorHost,
}

/// What a request is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// Nothing that has an owner.
    None,
    /// Something of this user.
    OwnedBy(UserId),
    /// An id that nothing has.
    Unknown,
}

/// Decides one request, after the caller is authenticated. The order is
/// scope, then ownership and role, then freshness.
pub fn authorize(caller: &Caller, access: Access, target: Target, now: Timestamp) -> Result<()> {
    let own = target == Target::OwnedBy(caller.user);
    let known = target != Target::Unknown;
    let allow = |yes: bool| {
        if yes {
            Ok(())
        } else {
            Err(Error::of(ErrorCode::AccessDenied))
        }
    };
    match access {
        Access::Public => Ok(()),
        Access::Read | Access::ListSessions => caller.scope(Scope::Read),
        Access::StartSession => caller.scope(Scope::Session),
        Access::UseSession => {
            caller.scope(Scope::Session)?;
            allow(own)
        }
        Access::ReadSession | Access::ControlSession => {
            caller.scope(match (own, access) {
                (true, Access::ReadSession) => Scope::Read,
                (true, _) => Scope::Session,
                (false, _) => Scope::Admin,
            })?;
            allow(own || (known && caller.administrator))
        }
        Access::BrowserOnly => allow(
            matches!(caller.credential, Credential::Browser { .. })
                && (own || target == Target::None),
        ),
        Access::Administrator => {
            caller.scope(Scope::Admin)?;
            allow(caller.administrator)
        }
        Access::AdministratorFresh => {
            if matches!(caller.credential, Credential::Token { .. }) {
                return Err(Error::of(ErrorCode::AuthReauthRequired));
            }
            allow(caller.administrator)?;
            if caller.is_fresh(now) {
                Ok(())
            } else {
                Err(Error::of(ErrorCode::AuthReauthRequired))
            }
        }
        Access::OperatorHost => allow(false),
    }
}

/// Why a session was seen, for the event of an administrator's read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum ReadKind {
    Metadata,
    LaunchLog,
    Content,
    ProductOutput,
}

/// Whether a read of a session is audited: only an administrator's, and only
/// of a session that is not their own (SIGN-16, refusals, rule 4).
#[must_use]
pub fn read_is_audited(caller: &Caller, target: Target) -> bool {
    caller.administrator && target != Target::OwnedBy(caller.user)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Timestamp = Timestamp::from_millis(1_000_000_000);

    fn caller(administrator: bool, scopes: Option<&[Scope]>) -> Caller {
        Caller {
            user: UserId::new(),
            name: "ada".into(),
            groups: vec![],
            administrator,
            credential: match scopes {
                None => Credential::Browser { auth_time: NOW },
                Some(s) => Credential::Token {
                    scopes: s.iter().copied().collect(),
                },
            },
        }
    }

    /// AT-ACCS-02 and AT-ACCS-03: the whole table of refusals.
    #[test]
    fn every_cell_of_the_table_holds() {
        use Access::{ControlSession as Control, ReadSession as Read};
        use Scope::{Admin, Read as R, Session};
        const OK: &str = "ok";
        const DENIED: &str = "access.denied";
        const SCOPE: &str = "auth.insufficient_scope";
        type Row = (bool, Option<&'static [Scope]>, Access, [&'static str; 3]);
        let rows: [Row; 16] = [
            (false, None, Read, [OK, DENIED, DENIED]),
            (false, None, Control, [OK, DENIED, DENIED]),
            (false, Some(&[R]), Read, [OK, SCOPE, SCOPE]),
            (false, Some(&[R]), Control, [SCOPE, SCOPE, SCOPE]),
            (false, Some(&[Session]), Read, [SCOPE, SCOPE, SCOPE]),
            (false, Some(&[Session]), Control, [OK, SCOPE, SCOPE]),
            (false, Some(&[Admin]), Read, [SCOPE, DENIED, DENIED]),
            (false, Some(&[Admin]), Control, [SCOPE, DENIED, DENIED]),
            (true, None, Read, [OK, OK, DENIED]),
            (true, None, Control, [OK, OK, DENIED]),
            (true, Some(&[R]), Read, [OK, SCOPE, SCOPE]),
            (true, Some(&[R]), Control, [SCOPE, SCOPE, SCOPE]),
            (true, Some(&[Session]), Read, [SCOPE, SCOPE, SCOPE]),
            (true, Some(&[Session]), Control, [OK, SCOPE, SCOPE]),
            (true, Some(&[Admin]), Read, [SCOPE, OK, DENIED]),
            (true, Some(&[Admin]), Control, [SCOPE, OK, DENIED]),
        ];
        for (admin, scopes, access, cells) in rows {
            let caller = caller(admin, scopes);
            let targets = [
                Target::OwnedBy(caller.user),
                Target::OwnedBy(UserId::new()),
                Target::Unknown,
            ];
            for (target, expected) in targets.into_iter().zip(cells) {
                let got = authorize(&caller, access, target, NOW)
                    .map_or_else(|e| e.code.as_str(), |()| OK);
                assert_eq!(got, expected, "{admin} {scopes:?} {access:?} {target:?}");
            }
        }
    }

    #[test]
    fn a_refusal_does_not_tell_whether_a_session_exists() {
        for admin in [false, true] {
            let c = caller(admin, None);
            let other = authorize(&c, Access::UseSession, Target::OwnedBy(UserId::new()), NOW);
            let unknown = authorize(&c, Access::UseSession, Target::Unknown, NOW);
            assert_eq!(other.unwrap_err(), unknown.unwrap_err());
        }
    }

    #[test]
    fn an_administrator_opens_only_their_own_sessions() {
        let c = caller(true, None);
        assert!(authorize(&c, Access::UseSession, Target::OwnedBy(c.user), NOW).is_ok());
        assert!(authorize(&c, Access::UseSession, Target::OwnedBy(UserId::new()), NOW).is_err());
    }

    #[test]
    fn a_fresh_operation_needs_a_browser_and_five_minutes() {
        let mut c = caller(true, None);
        let ask = |c: &Caller, now| authorize(c, Access::AdministratorFresh, Target::None, now);
        assert!(ask(&c, NOW.plus(std::time::Duration::from_millis(300_999))).is_ok());
        let late = ask(&c, NOW.plus(std::time::Duration::from_secs(301)));
        assert_eq!(late.unwrap_err().code, ErrorCode::AuthReauthRequired);
        c.administrator = false;
        assert_eq!(ask(&c, NOW).unwrap_err().code, ErrorCode::AccessDenied);
        let token = caller(true, Some(Scope::ALL));
        assert_eq!(
            ask(&token, NOW).unwrap_err().code,
            ErrorCode::AuthReauthRequired
        );
    }

    #[test]
    fn a_list_is_filtered_and_not_refused() {
        assert!(caller(true, None).lists_everything());
        assert!(!caller(false, None).lists_everything());
        assert!(!caller(true, Some(&[Scope::Read])).lists_everything());
        let token = caller(true, Some(&[Scope::Admin]));
        assert!(authorize(&token, Access::ListSessions, Target::None, NOW).is_err());
    }

    #[test]
    fn a_token_manages_no_credentials() {
        let token = caller(true, Some(Scope::ALL));
        assert!(
            authorize(
                &token,
                Access::BrowserOnly,
                Target::OwnedBy(token.user),
                NOW
            )
            .is_err()
        );
        assert!(authorize(&token, Access::OperatorHost, Target::None, NOW).is_err());
    }
}
