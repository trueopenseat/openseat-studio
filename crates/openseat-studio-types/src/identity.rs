//! The host account that a session runs as, and what a sign-in asserts
//! (DOM-03, DOM-04, SIGN-01, SIGN-12).

use crate::error::{Error, ErrorCode, Result};
use crate::names::is_account_name;
use crate::time::Timestamp;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// The one account that a session runs as.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PosixIdentity {
    /// The user id. Pinned after the first resolution.
    pub uid: u32,
    /// The primary group id. Pinned.
    pub gid: u32,
    /// The supplementary groups, read again at each launch.
    pub groups: Vec<u32>,
    /// The account name. Pinned.
    pub name: String,
    /// The home directory, read again at each launch.
    pub home: PathBuf,
    /// The login shell, read again at each launch.
    pub shell: PathBuf,
}

impl PosixIdentity {
    /// Refuses what no session may run as: uid 0, a name that is not
    /// portable, and a home or shell that is not an absolute path.
    pub fn check(&self) -> Result<()> {
        if self.uid == 0 {
            return Err(Error::of(ErrorCode::IdentityUidRefused));
        }
        if !is_account_name(&self.name) || !self.home.is_absolute() || !self.shell.is_absolute() {
            return Err(Error::of(ErrorCode::IdentityNoAccount));
        }
        Ok(())
    }

    /// What a pin holds and the helper reports.
    #[must_use]
    pub fn account(&self) -> Account {
        Account {
            uid: self.uid,
            gid: self.gid,
            name: self.name.clone(),
        }
    }
}

/// The part of an identity that never changes for an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    /// The user id.
    pub uid: u32,
    /// The primary group id.
    pub gid: u32,
    /// The account name.
    pub name: String,
}

/// Where the identity of a session comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentitySource {
    /// An account of the host, found through NSS.
    Host,
    /// A directory that the operator trusts.
    Directory,
    /// A uid from the Studio's own range.
    Allocated,
    /// The user that an image defines.
    Image,
}

/// How a person signed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum SignInMethod {
    Local,
    Oidc,
    Pam,
    Saml,
    Header,
    Ldap,
}

impl SignInMethod {
    /// The word as the configuration and the store hold it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Oidc => "oidc",
            Self::Pam => "pam",
            Self::Saml => "saml",
            Self::Header => "header",
            Self::Ldap => "ldap",
        }
    }
}

/// What a sign-in method says about a person after it accepted them. No email
/// address and no name that is shown is in it, because nobody is found by one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalIdentity {
    /// The method.
    pub method: SignInMethod,
    /// The stable key of the account at the method.
    pub account_key: String,
    /// The groups that the method reports.
    pub groups: Vec<String>,
    /// The names of a host account that it proposes, each from another place.
    pub posix_names: Vec<KeptName>,
    /// A uid that the method proposes, for a directory mode.
    pub proposed_uid: Option<u32>,
    /// The gid with it.
    pub proposed_gid: Option<u32>,
    /// When the person last proved who they are, where the method knows it.
    /// Without it the sign-in is good and not fresh (SIGN-08).
    pub auth_time: Option<Timestamp>,
}

/// The name of a host account as a claim or a header gave it (SIGN-13).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptName {
    /// The claim, the header or the attribute, and `{username}` for the name
    /// that a person typed to a directory. The value counts only while the
    /// configuration names the same one.
    pub from: String,
    /// The value as it came.
    pub value: String,
}

/// What the name service says of a name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LookupAnswer {
    /// The account.
    Found(PosixIdentity),
    /// The name service knows no such account.
    NotFound,
    /// The name service could not answer. It is never read as "not found".
    Failed,
}

/// The answer of `openseat-studio resolve-identity <name>`: one JSON object
/// of at most 64 KiB on standard output (SIGN-12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolution {
    /// The answer of the name service.
    pub answer: LookupAnswer,
    /// Whether the account stands in `/etc/passwd`. One that does not is of a
    /// directory, and only PAM knows whether it is still good (DL-355).
    pub local: bool,
}

/// The most bytes that the resolver child may write.
pub const LOOKUP_MAX_BYTES: usize = 64 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    fn ada() -> PosixIdentity {
        PosixIdentity {
            uid: 1001,
            gid: 1001,
            groups: vec![1001, 2000],
            name: "ada".into(),
            home: "/home/ada".into(),
            shell: "/bin/bash".into(),
        }
    }

    #[test]
    fn root_is_never_an_identity() {
        assert!(ada().check().is_ok());
        let root = PosixIdentity { uid: 0, ..ada() };
        assert_eq!(
            root.check().unwrap_err().code,
            ErrorCode::IdentityUidRefused
        );
        let odd = PosixIdentity {
            name: "Ada L".into(),
            ..ada()
        };
        assert_eq!(odd.check().unwrap_err().code, ErrorCode::IdentityNoAccount);
    }

    #[test]
    fn a_lookup_failure_is_not_an_absent_account() {
        let text = serde_json::to_string(&LookupAnswer::Failed).unwrap();
        assert_eq!(
            serde_json::from_str::<LookupAnswer>(&text).unwrap(),
            LookupAnswer::Failed
        );
        assert_ne!(LookupAnswer::Failed, LookupAnswer::NotFound);
    }
}
