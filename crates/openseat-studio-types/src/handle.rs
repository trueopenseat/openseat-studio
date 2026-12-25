//! The handle of a development session: the random label of its host name
//! (DOM-06, ORIG-01).

use crate::error::{Error, ErrorCode, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// 16 characters of `a-z2-7`, which are 80 random bits. It is not derived
/// from the session id or the owner, and it is not a secret.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Handle(String);

impl Handle {
    /// The length in characters.
    pub const LEN: usize = 16;

    /// A new random handle.
    pub fn random() -> Result<Self> {
        let bytes: [u8; 10] = crate::secret::random()?;
        let mut bits: u128 = 0;
        for byte in bytes {
            bits = (bits << 8) | u128::from(byte);
        }
        Ok(Self(
            (0..Self::LEN)
                .rev()
                .map(|i| char::from(ALPHABET[(bits >> (i * 5)) as usize & 31]))
                .collect(),
        ))
    }

    /// Reads a handle. Nothing is folded: an upper-case letter is refused.
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() == Self::LEN && text.bytes().all(|b| ALPHABET.contains(&b)) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Error::new(
                ErrorCode::RequestInvalid,
                "A session handle is not 16 characters of a-z and 2-7.",
            ))
        }
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name of the session's object for one generation:
    /// `s-<handle>-g<generation>` (LCON-02).
    #[must_use]
    pub fn object_name(&self, generation: u32) -> ObjectName {
        ObjectName(format!("s-{self}-g{generation}"))
    }
}

impl fmt::Display for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Handle({})", self.0)
    }
}

impl<'de> Deserialize<'de> for Handle {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).map_err(|_| serde::de::Error::custom("not a session handle"))
    }
}

/// The deterministic name of one session object, at most 30 characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ObjectName(String);

impl ObjectName {
    /// Reads `s-<handle>-g<generation>` and no other form.
    pub fn parse(text: &str) -> Result<Self> {
        Self::split(text)
            .map(|_| Self(text.to_owned()))
            .ok_or_else(|| Error::new(ErrorCode::RequestInvalid, "An object name is not valid."))
    }

    fn split(text: &str) -> Option<(Handle, u32)> {
        let rest = text.strip_prefix("s-")?;
        let handle = Handle::parse(rest.get(..Handle::LEN)?).ok()?;
        let digits = rest.get(Handle::LEN..)?.strip_prefix("-g")?;
        let generation: u32 = digits.parse().ok()?;
        (generation > 0 && generation.to_string() == digits && text.len() <= 30)
            .then_some((handle, generation))
    }

    /// The handle in the name.
    #[must_use]
    pub fn handle(&self) -> Handle {
        self.parts().0
    }

    /// The generation in the name.
    #[must_use]
    pub fn generation(&self) -> u32 {
        self.parts().1
    }

    fn parts(&self) -> (Handle, u32) {
        Self::split(&self.0).expect("the text was checked when the value was made")
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ObjectName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ObjectName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).map_err(|_| serde::de::Error::custom("not an object name"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_handles_have_the_form_and_differ() {
        let a = Handle::random().unwrap();
        let b = Handle::random().unwrap();
        assert_ne!(a, b);
        assert_eq!(Handle::parse(a.as_str()).unwrap(), a);
    }

    #[test]
    fn other_text_is_no_handle() {
        for bad in [
            "",
            "abcdefghijklmnop1",
            "ABCDEFGHIJKLMNOP",
            "abcdefghijklmno1",
            "abcdefghijklmno\n",
        ] {
            assert!(Handle::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn object_names_carry_handle_and_generation() {
        let handle = Handle::parse("abcdefghijklmnop").unwrap();
        let name = handle.object_name(12);
        assert_eq!(name.as_str(), "s-abcdefghijklmnop-g12");
        let back = ObjectName::parse(name.as_str()).unwrap();
        assert_eq!((back.handle(), back.generation()), (handle, 12));
        for bad in [
            "s-abcdefghijklmnop-g0",
            "s-abcdefghijklmnop-g01",
            "s-abcdefghijklmnop-g+1",
            "abcdefghijklmnop-g1",
            "s-abcdefghijklmnop-g1.service",
            "s-é",
        ] {
            assert!(ObjectName::parse(bad).is_err(), "{bad}");
        }
    }
}
