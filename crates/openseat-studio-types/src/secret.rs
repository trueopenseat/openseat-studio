//! Secrets: random values, their text forms and their stored hashes.
//!
//! A [`Secret`] has no `Display`, prints as `[hidden]` and is overwritten in
//! memory when it is dropped (INV-ERR-01).
//!
//! The random token and its hash come from `openseat-secrets` of the Hub.

use crate::error::{Error, ErrorCode, Result};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Bytes from the random source of the system.
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| no_random())?;
    Ok(bytes)
}

fn no_random() -> Error {
    Error::new(
        ErrorCode::InternalUnexpected,
        "The system gave no random bytes.",
    )
}

/// Whether the text is exactly `len` characters of the base64url alphabet.
#[must_use]
pub fn is_base64url(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| BASE64URL.contains(&b))
}

/// The SHA-256 of a secret, the only form in which the store holds one.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SecretHash([u8; 32]);

impl SecretHash {
    /// Hashes the text.
    #[must_use]
    pub fn of(text: &str) -> Self {
        Self::from_hex(&openseat_secrets::token_hash(text))
            .expect("the hash is 64 hexadecimal characters")
    }

    /// The hash as the store gave it back.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Reads 64 lower-case hexadecimal characters.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        if text.len() != 64 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(Self(out))
    }

    /// 64 lower-case hexadecimal characters.
    #[must_use]
    pub fn to_hex(self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The first 8 bytes, by which an agent credential is found (AGNT-02).
    #[must_use]
    pub fn lookup(&self) -> [u8; 8] {
        self.0[..8].try_into().expect("8 of 32 bytes")
    }

    /// Compares in constant time.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl fmt::Debug for SecretHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretHash(..)")
    }
}

/// A secret text. Read it with [`Secret::expose`], which is easy to find in
/// a review.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    /// Wraps a text.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// 32 random bytes as 43 characters of base64url.
    pub fn random() -> Result<Self> {
        openseat_secrets::random_token()
            .map(Self)
            .map_err(|_| no_random())
    }

    /// The text itself, to send it once to the party that needs it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The stored form.
    #[must_use]
    pub fn hash(&self) -> SecretHash {
        SecretHash::of(&self.0)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[hidden]")
    }
}

/// An API token: `oss_`, an id of 8 characters, `_` and a secret of 43
/// (SIGN-09).
#[derive(Clone, Debug)]
pub struct ApiToken {
    /// The part that names the token. It is not secret.
    pub id: ApiTokenId,
    /// The secret part.
    pub secret: Secret,
}

impl ApiToken {
    /// A new random token.
    pub fn random() -> Result<Self> {
        Ok(Self {
            id: ApiTokenId(URL_SAFE_NO_PAD.encode(random::<6>()?)),
            secret: Secret::random()?,
        })
    }

    /// Reads the text by position. Both parts may hold `_`, so it is never
    /// split at one.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let rest = text.strip_prefix("oss_")?;
        if rest.len() != 52 || !rest.is_ascii() || rest.as_bytes()[8] != b'_' {
            return None;
        }
        let (id, secret) = (&rest[..8], &rest[9..]);
        (is_base64url(id, 8) && is_base64url(secret, 43)).then(|| Self {
            id: ApiTokenId(id.to_owned()),
            secret: Secret::new(secret),
        })
    }

    /// The whole text, to show it once.
    #[must_use]
    pub fn expose(&self) -> Secret {
        Secret(format!("oss_{}_{}", self.id, self.secret.expose()))
    }
}

/// The 8 characters that name an API token.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ApiTokenId(String);

impl std::str::FromStr for ApiTokenId {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::parse(text)
    }
}

impl ApiTokenId {
    /// Reads 8 characters of base64url.
    pub fn parse(text: &str) -> Result<Self> {
        if is_base64url(text, 8) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Error::new(
                ErrorCode::RequestInvalid,
                "A token id is not valid.",
            ))
        }
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ApiTokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ApiTokenId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// The two secrets of an agent (AGNT-02).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentSecretKind {
    /// Used once, on the first connection.
    Launch,
    /// Used on every later connection.
    Session,
}

impl AgentSecretKind {
    /// `oss_agl_` or `oss_agc_`.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Launch => "oss_agl_",
            Self::Session => "oss_agc_",
        }
    }

    /// A new secret of the kind, prefix included.
    pub fn random(self) -> Result<Secret> {
        Ok(Secret(format!(
            "{}{}",
            self.prefix(),
            Secret::random()?.expose()
        )))
    }

    /// The kind of a well-formed agent secret, and `None` for other text.
    #[must_use]
    pub fn of(text: &str) -> Option<Self> {
        [Self::Launch, Self::Session].into_iter().find(|kind| {
            text.strip_prefix(kind.prefix())
                .is_some_and(|rest| is_base64url(rest, 43))
        })
    }
}

/// Whether the text holds something with the form of a Studio secret
/// anywhere in it. A plan with such a value is refused (AGNT-06).
#[must_use]
pub fn holds_agent_secret(text: &str) -> bool {
    ["oss_agl_", "oss_agc_"].iter().any(|prefix| {
        text.match_indices(prefix).any(|(at, _)| {
            text.as_bytes()
                .get(at + prefix.len()..at + prefix.len() + 43)
                .is_some_and(|rest| rest.iter().all(|b| BASE64URL.contains(b)))
        })
    })
}

/// Whether the text holds an API token, an agent secret or the credential of
/// a public link anywhere in it.
#[must_use]
pub fn holds_studio_secret(text: &str) -> bool {
    holds_agent_secret(text)
        || text.match_indices("oss_").any(|(at, _)| {
            let part = |len: usize| text.get(at..at + len);
            part(56).is_some_and(|t| ApiToken::parse(t).is_some())
                || part(52).is_some_and(crate::sharing::is_link_credential)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hash_is_sha256_of_the_text() {
        let hash = SecretHash::of("abc");
        assert_eq!(
            hash.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(SecretHash::from_hex(&hash.to_hex()).unwrap().matches(&hash));
        assert!(!SecretHash::of("abd").matches(&hash));
        assert!(SecretHash::from_hex(&hash.to_hex().to_uppercase()).is_none());
    }

    #[test]
    fn a_token_is_56_characters_and_reads_back() {
        let token = ApiToken::random().unwrap();
        let text = token.expose();
        assert_eq!(text.expose().len(), 56);
        let back = ApiToken::parse(text.expose()).unwrap();
        assert_eq!(back.id, token.id);
        assert!(back.secret.hash().matches(&token.secret.hash()));
    }

    #[test]
    fn a_token_is_not_split_at_an_underscore() {
        let text = format!("oss_a_b-c_d__{}", "_".repeat(43));
        let token = ApiToken::parse(&text).unwrap();
        assert_eq!(token.id.as_str(), "a_b-c_d_");
        for bad in [
            "",
            "oss_",
            &text[..55],
            &format!("{text}x"),
            &text.replace("oss_", "osx_"),
            &text.replace('-', "é"),
        ] {
            assert!(ApiToken::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn agent_secrets_are_told_apart() {
        for kind in [AgentSecretKind::Launch, AgentSecretKind::Session] {
            let secret = kind.random().unwrap();
            assert_eq!(AgentSecretKind::of(secret.expose()), Some(kind));
            assert!(holds_agent_secret(&format!("X={}!", secret.expose())));
        }
        assert_eq!(AgentSecretKind::of("canary"), None);
        assert!(!holds_agent_secret("oss_agl_short"));
    }

    #[test]
    fn a_secret_is_not_printed() {
        assert_eq!(format!("{:?}", Secret::new("marker")), "[hidden]");
        let token = ApiToken::random().unwrap();
        assert!(!format!("{token:?}").contains(token.secret.expose()));
    }

    #[test]
    fn a_studio_secret_is_found_in_the_middle_of_a_text() {
        let token = ApiToken::random().unwrap().expose();
        assert!(holds_studio_secret(&format!("é=oss_{}é", token.expose())));
        let launch = AgentSecretKind::Launch.random().unwrap();
        assert!(holds_studio_secret(&format!("x{}", launch.expose())));
        let link = crate::sharing::link_credential().unwrap();
        assert!(holds_studio_secret(&format!("x{}/", link.expose())));
        assert!(!holds_studio_secret(&token.expose()[..55]));
        assert!(!holds_studio_secret("oss_"));
    }
}
