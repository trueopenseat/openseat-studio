//! Identifiers. Every record is named by a UUIDv7 (CONV-02), and every kind
//! of record has its own type, so that one cannot be passed for another.

use crate::error::{Error, ErrorCode, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use uuid::{Uuid, Version};

/// Reads the canonical text of a UUIDv7: 36 characters, lower case.
fn parse(text: &str) -> Option<Uuid> {
    if text.len() != 36 || text.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let id = Uuid::try_parse(text).ok()?;
    (id.get_version() == Some(Version::SortRand) && id.hyphenated().to_string() == text)
        .then_some(id)
}

macro_rules! ids {
    ($( $(#[$doc:meta])* $name:ident; )*) => { $(
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Uuid);

        impl $name {
            /// A new id, ordered by the time it is made.
            #[must_use]
            #[allow(clippy::new_without_default)]
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }

            /// Reads the canonical text form and no other.
            pub fn parse(text: &str) -> Result<Self> {
                parse(text).map(Self).ok_or_else(|| {
                    Error::new(ErrorCode::RequestInvalid, "An id is not a UUIDv7 in its canonical form.")
                })
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.hyphenated().fmt(f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.0.hyphenated())
            }
        }

        impl std::str::FromStr for $name {
            type Err = Error;
            fn from_str(text: &str) -> Result<Self> {
                Self::parse(text)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                let text = std::borrow::Cow::<'de, str>::deserialize(d)?;
                Self::parse(&text).map_err(|_| serde::de::Error::custom("not a canonical UUIDv7"))
            }
        }
    )* };
}

ids! {
    /// A user of the Studio.
    UserId;
    /// One login identity of a user.
    LoginIdentityId;
    /// A sign-in session: a person who is signed in.
    SignInSessionId;
    /// A device grant of the command-line sign-in.
    DeviceGrantId;
    /// A development session.
    SessionId;
    /// The share of a port with one audience.
    PortGrantId;
    /// A launch token or a session credential of an agent.
    AgentCredentialId;
    /// A row of the state history of a session.
    SessionEventId;
    /// An audit event.
    AuditEventId;
    /// One request, from the front to the audit log.
    RequestId;
    /// One installation of the Studio.
    InstallationId;
    /// One running server process, as the holder of the lease.
    InstanceId;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_id_reads_back() {
        let id = SessionId::new();
        assert_eq!(SessionId::parse(&id.to_string()).unwrap(), id);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<SessionId>(&json).unwrap(), id);
    }

    #[test]
    fn only_the_canonical_form_of_version_7_is_read() {
        let good = SessionId::new().to_string();
        for bad in [
            good.to_uppercase(),
            good.replace('-', ""),
            format!("{{{good}}}"),
            format!("{good} "),
            Uuid::new_v4().to_string(),
            String::new(),
        ] {
            let error = SessionId::parse(&bad).unwrap_err();
            assert_eq!(error.code, ErrorCode::RequestInvalid, "{bad}");
        }
    }

    #[test]
    fn ids_made_later_sort_later() {
        let first = AuditEventId::new();
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(first < AuditEventId::new());
    }
}
