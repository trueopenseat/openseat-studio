//! Shared ports: who may reach a port of a session, and how far the operator
//! lets a share go (parts 45 and 46).

use crate::error::{Error, ErrorCode, Result};
use crate::id::UserId;
use crate::names;
use crate::secret::{Secret, is_base64url};
use crate::session::words;
use crate::units::Duration;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

words! {
    /// Who may reach a port, from the few to the many.
    Audience {
        /// The owner of the session. It needs no grant.
        Owner => "owner",
        /// The users and the groups that the grant names.
        Named => "named",
        /// Everybody who is signed in to this Studio.
        SignedIn => "signed_in",
        /// Whoever has the link.
        PublicLink => "public_link",
    }
}

words! {
    /// The widest audience that the operator allows.
    Ceiling {
        /// Nobody reaches a port host, the owner neither.
        Off => "off",
        /// The owner only.
        Owner => "owner",
        /// Up to named users and groups.
        Named => "named",
        /// Up to everybody who is signed in.
        SignedIn => "signed_in",
        /// Public links too.
        PublicLink => "public_link",
    }
}

impl Ceiling {
    /// Whether the audience is no wider than this.
    #[must_use]
    pub const fn allows(self, audience: Audience) -> bool {
        let needed = match audience {
            Audience::Owner => Self::Owner,
            Audience::Named => Self::Named,
            Audience::SignedIn => Self::SignedIn,
            Audience::PublicLink => Self::PublicLink,
        };
        self as u8 >= needed as u8
    }

    /// The refusal of a request or a share of an audience above this.
    /// `exists` is set for a link that was made before the ceiling came down.
    #[must_use]
    pub fn refusal(self, audience: Audience, exists: bool) -> Option<ErrorCode> {
        if self.allows(audience) {
            None
        } else if exists && audience == Audience::PublicLink && self != Self::Off {
            Some(ErrorCode::SharingPublicDisabled)
        } else {
            Some(ErrorCode::SharingAudienceNotAllowed)
        }
    }
}

/// `[sharing]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Sharing {
    /// For an owner in none of the groups below.
    pub default_ceiling: Ceiling,
    /// Each group once.
    pub group_ceilings: Vec<(String, Ceiling)>,
    pub max_grants_per_session: u32,
    pub link_default_expiry: Duration,
    pub link_max_expiry: Duration,
    pub requests_per_minute_per_link: u32,
    pub requests_per_minute_per_source: u32,
}

impl Sharing {
    /// The ceiling of an owner in these groups: the lowest of theirs. A
    /// ceiling is a bound, so one generous group does not lift another.
    #[must_use]
    pub fn ceiling(&self, groups: &[String]) -> Ceiling {
        self.group_ceilings
            .iter()
            .filter(|(group, _)| groups.contains(group))
            .map(|(_, ceiling)| *ceiling)
            .min()
            .unwrap_or(self.default_ceiling)
    }
}

/// One user or group of a grant. A user is held by id, so that nobody who
/// later gets a name that is free again is let in by it (DL-308).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Member {
    /// `user:<id>`.
    User(UserId),
    /// `group:<name>`.
    Group(String),
}

impl fmt::Display for Member {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User(id) => write!(f, "user:{id}"),
            Self::Group(name) => write!(f, "group:{name}"),
        }
    }
}

impl Serialize for Member {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Member {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let bad = || serde::de::Error::custom("not a member of a grant");
        match text.split_once(':') {
            Some(("user", id)) => UserId::parse(id).map(Self::User).map_err(|_| bad()),
            Some(("group", name)) if !name.is_empty() => Ok(Self::Group(name.to_owned())),
            _ => Err(bad()),
        }
    }
}

/// What the credential of a public link begins with, so that it is known
/// wherever it turns up.
pub const LINK_PREFIX: &str = "oss_link_";

/// A new credential of a public link.
pub fn link_credential() -> Result<Secret> {
    Ok(Secret::new(format!(
        "{LINK_PREFIX}{}",
        Secret::random()?.expose()
    )))
}

/// Whether the text has the form of a credential of a public link.
#[must_use]
pub fn is_link_credential(text: &str) -> bool {
    text.strip_prefix(LINK_PREFIX)
        .is_some_and(|rest| is_base64url(rest, 43))
}

/// The path of a public link on its port host.
#[must_use]
pub fn link_path(credential: &Secret) -> String {
    format!("{}{}", names::LINK_PATH, credential.expose())
}

/// Reads a port as an address writes it: 1 to 65535, with no zero before it.
pub fn parse_port(text: &str) -> Result<u16> {
    text.parse()
        .ok()
        .filter(|port: &u16| *port > 0 && port.to_string() == text)
        .ok_or_else(|| {
            Error::new(
                ErrorCode::RequestInvalid,
                "A port is a number from 1 to 65535.",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ceiling_allows_what_is_no_wider() {
        let allowed = |ceiling: Ceiling| {
            let all = Audience::ALL.iter().filter(|a| ceiling.allows(**a));
            all.count()
        };
        assert_eq!(Ceiling::ALL.iter().map(|c| allowed(*c)).max(), Some(4));
        assert_eq!(
            Ceiling::ALL.iter().map(|c| allowed(*c)).collect::<Vec<_>>(),
            [0, 1, 2, 3, 4]
        );
        let link = Audience::PublicLink;
        assert_eq!(
            Ceiling::Named.refusal(link, true),
            Some(ErrorCode::SharingPublicDisabled)
        );
        for (ceiling, exists) in [(Ceiling::Named, false), (Ceiling::Off, true)] {
            assert_eq!(
                ceiling.refusal(link, exists),
                Some(ErrorCode::SharingAudienceNotAllowed)
            );
        }
        assert_eq!(
            Ceiling::Off.refusal(Audience::Owner, true),
            Some(ErrorCode::SharingAudienceNotAllowed)
        );
    }

    /// AT-PORT-06-2: the lowest ceiling of the groups wins.
    #[test]
    fn the_lowest_ceiling_of_the_groups_counts() {
        let sharing = Sharing {
            default_ceiling: Ceiling::Owner,
            group_ceilings: vec![
                ("dev".into(), Ceiling::PublicLink),
                ("lab".into(), Ceiling::Named),
            ],
            max_grants_per_session: 64,
            link_default_expiry: Duration::parse("24h").unwrap(),
            link_max_expiry: Duration::parse("7d").unwrap(),
            requests_per_minute_per_link: 600,
            requests_per_minute_per_source: 300,
        };
        let of = |groups: &[&str]| {
            let groups: Vec<String> = groups.iter().map(|g| (*g).to_owned()).collect();
            sharing.ceiling(&groups)
        };
        assert_eq!(of(&["dev"]), Ceiling::PublicLink);
        assert_eq!(of(&["dev", "lab", "x"]), Ceiling::Named);
        assert_eq!(of(&["x"]), Ceiling::Owner);
    }

    #[test]
    fn a_member_reads_back() {
        let user = Member::User(UserId::new());
        for member in [user, Member::Group("a:b".into())] {
            let json = serde_json::to_string(&member).unwrap();
            assert_eq!(serde_json::from_str::<Member>(&json).unwrap(), member);
        }
        for bad in ["\"user:ana\"", "\"group:\"", "\"role:user\"", "\"ana\""] {
            assert!(serde_json::from_str::<Member>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_credential_has_one_form() {
        let credential = link_credential().unwrap();
        let text = credential.expose();
        assert!(is_link_credential(text) && text.len() == 52);
        assert!(link_path(&credential).ends_with(text));
        for bad in [
            "",
            "oss_link_",
            &text[1..],
            &text[..51],
            &format!("{text}x"),
        ] {
            assert!(!is_link_credential(bad), "{bad}");
        }
    }

    #[test]
    fn a_port_has_one_form() {
        assert_eq!(parse_port("8080").unwrap(), 8080);
        for bad in ["0", "080", "+80", "65536", "", "x"] {
            assert!(parse_port(bad).is_err(), "{bad}");
        }
    }
}
