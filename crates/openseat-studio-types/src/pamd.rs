//! The protocol of the PAM broker (SIGN-04), and its configuration file. One
//! connection carries one request and one reply in the framing of
//! [`crate::frame`].

use crate::error::{Error, ErrorCode, Result};
use crate::names;
use crate::secret::Secret;
use crate::units::Duration;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;

/// The longest user name in bytes.
pub const MAX_USER: usize = 64;
/// The longest password in bytes.
pub const MAX_PASSWORD: usize = 512;
/// The longest client address in bytes.
pub const MAX_ADDRESS: usize = 64;
/// No answer to `authenticate` is sent sooner.
pub const MIN_ANSWER: std::time::Duration = std::time::Duration::from_millis(500);
/// The time for the bytes of a request.
pub const FRAME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// A connection is closed after this time in every case.
pub const CONNECTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// A request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Is the broker there? Root may ask this and nothing else.
    Ping {},
    /// Check a password.
    Authenticate {
        /// The account name.
        user: String,
        /// The password.
        password: Secret,
        /// Where the person comes from, for the log of PAM.
        client_address: String,
    },
    /// Is this account still good? No password is part of it (DL-355).
    CheckAccount {
        /// The account name.
        user: String,
    },
}

/// Why a request is not served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The connection is closed with no answer.
    Close,
    /// The operation is unknown: `pamd.bad_request`.
    Unknown(Error),
}

impl Request {
    /// Reads the body of a request.
    pub fn decode(body: &[u8]) -> std::result::Result<Self, Refusal> {
        /// The operation alone. A `Value` of the whole body would hold the
        /// password, and nothing would overwrite it.
        #[derive(Deserialize)]
        struct Operation<'a> {
            #[serde(borrow)]
            op: Cow<'a, str>,
        }

        // A list of the values would be read as an object too.
        if body.trim_ascii_start().first() != Some(&b'{') {
            return Err(Refusal::Close);
        }
        let Operation { op } = serde_json::from_slice(body).map_err(|_| Refusal::Close)?;
        if !matches!(&*op, "ping" | "authenticate" | "check_account") {
            return Err(Refusal::Unknown(Error::of(ErrorCode::PamdBadRequest)));
        }
        let request: Self = serde_json::from_slice(body).map_err(|_| Refusal::Close)?;
        let too_long = match &request {
            Self::Ping {} => false,
            Self::Authenticate {
                user,
                password,
                client_address,
            } => {
                user.len() > MAX_USER
                    || password.expose().len() > MAX_PASSWORD
                    || client_address.len() > MAX_ADDRESS
            }
            Self::CheckAccount { user } => user.len() > MAX_USER,
        };
        if too_long {
            return Err(Refusal::Close);
        }
        Ok(request)
    }
}

/// The account of a person whose password was right.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authenticated {
    /// The uid.
    pub uid: u32,
    /// The name, as the name service gives it.
    pub name: String,
    /// The primary group.
    pub gid: u32,
    /// The names of all groups.
    pub groups: Vec<String>,
}

/// A reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// `ok` and nothing else: the answer to a ping, and to the check of an
    /// account that is good.
    Pong,
    /// The password was right.
    Authenticated(Authenticated),
    /// It was not, or something else stood in the way.
    Refused(ErrorCode),
}

impl Reply {
    /// The bytes of the frame.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let value = match self {
            Self::Pong => serde_json::json!({ "result": "ok" }),
            Self::Authenticated(a) => serde_json::json!({
                "result": "ok", "uid": a.uid, "name": a.name, "gid": a.gid, "groups": a.groups
            }),
            Self::Refused(code) => serde_json::json!({ "result": code }),
        };
        crate::frame::encode(&value).map_err(|_| {
            Error::new(
                ErrorCode::InternalUnexpected,
                "A broker reply has no frame.",
            )
        })
    }

    /// Reads the body of a reply. Anything that is no reply is a defect of
    /// the broker: `internal.unexpected`.
    pub fn decode(body: &[u8]) -> Result<Self> {
        let bad = || Error::of(ErrorCode::InternalUnexpected);
        let mut value: Value = serde_json::from_slice(body).map_err(|_| bad())?;
        let object = value.as_object_mut().ok_or_else(bad)?;
        let result = object.remove("result").ok_or_else(bad)?;
        match (result.as_str(), object.is_empty()) {
            (Some("ok"), true) => Ok(Self::Pong),
            (Some("ok"), false) => serde_json::from_value(value)
                .map(Self::Authenticated)
                .map_err(|_| bad()),
            (Some(code), true) => code.parse().map(Self::Refused).map_err(|_| bad()),
            _ => Err(bad()),
        }
    }
}

/// `/etc/openseat-studio/pamd.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// The lowest uid that may sign in.
    pub min_uid: u32,
    /// The highest uid that may sign in.
    pub max_uid: u32,
    /// The groups of which an account needs one. Empty for no rule.
    pub allowed_groups: Vec<String>,
    /// The time of one authentication.
    pub deadline: Duration,
    /// The most requests that ask PAM at once.
    pub max_concurrent: u32,
    /// The one account that may ask for an authentication.
    pub peer_user: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            min_uid: 1000,
            max_uid: 59_999,
            allowed_groups: Vec::new(),
            deadline: Duration::secs(15),
            max_concurrent: 4,
            peer_user: names::PRODUCT.to_owned(),
        }
    }
}

impl Config {
    /// Reads and checks the file.
    pub fn parse(text: &str) -> Result<Self> {
        let bad = |what: &str| Error::new(ErrorCode::ConfigBadValue, format!("pamd.toml: {what}."));
        let config: Self =
            toml::from_str(text).map_err(|e| bad(e.message().trim_end_matches('.')))?;
        if config.min_uid == 0 || config.min_uid >= config.max_uid {
            return Err(bad("min_uid has to be at least 1 and below max_uid"));
        }
        if config.deadline.millis() == 0 || config.deadline.std() >= CONNECTION_TIMEOUT {
            return Err(bad("deadline has to be above 0 and below 20s"));
        }
        if !(1..=64).contains(&config.max_concurrent) {
            return Err(bad("max_concurrent has to be 1 to 64"));
        }
        if config.peer_user.is_empty() {
            return Err(bad("peer_user is empty"));
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_read_strictly() {
        assert_eq!(
            Request::decode(br#"{"op":"ping"}"#).unwrap(),
            Request::Ping {}
        );
        assert!(matches!(
            Request::decode(br#"{"op":"open_session"}"#),
            Err(Refusal::Unknown(e)) if e.code == ErrorCode::PamdBadRequest
        ));
        let long = format!(
            r#"{{"op":"authenticate","user":"ada","password":"{}","client_address":""}}"#,
            "x".repeat(513)
        );
        let check = Request::decode(br#"{"op":"check_account","user":"ada"}"#);
        assert_eq!(check.unwrap(), Request::CheckAccount { user: "ada".into() });
        let long_name = format!(r#"{{"op":"check_account","user":"{}"}}"#, "x".repeat(65));
        for bad in [
            &br#"{"op":"check_account"}"#[..],
            br#"{"op":"check_account","user":"ada","password":"x"}"#,
            long_name.as_bytes(),
            &b"{"[..],
            b"[]",
            b"{}",
            br#"{"op":"ping","x":1}"#,
            br#"{"op":"authenticate","user":"ada"}"#,
            long.as_bytes(),
        ] {
            assert_eq!(Request::decode(bad), Err(Refusal::Close));
        }
    }

    /// Whatever JSON allows in a password arrives as it was typed.
    #[test]
    fn a_request_reads_back() {
        let request = Request::Authenticate {
            user: "ada".into(),
            password: Secret::new("a \"b\\c\u{1}\u{e9}\u{1f511}"),
            client_address: "::1".into(),
        };
        let bytes = crate::frame::encode_secret(&request).unwrap();
        assert_eq!(Request::decode(&bytes[4..]).unwrap(), request);
        // An object alone is a request, and each member stands once.
        for bad in [r#"["ping"]"#, r#"{"op":"ping","op":"ping"}"#] {
            assert_eq!(Request::decode(bad.as_bytes()), Err(Refusal::Close));
        }
    }

    #[test]
    fn a_password_is_not_printed() {
        let request = Request::decode(
            br#"{"op":"authenticate","user":"ada","password":"marker","client_address":"::1"}"#,
        );
        assert!(!format!("{request:?}").contains("marker"));
    }

    #[test]
    fn replies_read_back() {
        let person = Authenticated {
            uid: 1000,
            name: "ada".into(),
            gid: 1000,
            groups: vec!["ada".into()],
        };
        for reply in [
            Reply::Pong,
            Reply::Authenticated(person),
            Reply::Refused(ErrorCode::AuthInvalidCredentials),
        ] {
            assert_eq!(Reply::decode(&reply.encode().unwrap()[4..]).unwrap(), reply);
        }
        for bad in [
            &b"{}"[..],
            br#"{"result":"yes"}"#,
            br#"{"result":"ok","uid":1}"#,
            br#"{"result":"ok","uid":1,"name":"a","gid":1,"groups":[],"hash":"x"}"#,
        ] {
            assert_eq!(
                Reply::decode(bad).unwrap_err().code,
                ErrorCode::InternalUnexpected
            );
        }
    }

    #[test]
    fn the_file_is_strict() {
        assert_eq!(Config::parse("").unwrap(), Config::default());
        for bad in [
            "min_uid = 0",
            "min_uid = 60000",
            "max_concurrent = 65",
            "deadline = \"20s\"",
            "x = 1",
        ] {
            assert_eq!(
                Config::parse(bad).unwrap_err().code,
                ErrorCode::ConfigBadValue,
                "{bad}"
            );
        }
    }
}
