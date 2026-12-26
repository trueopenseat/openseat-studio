//! The address of the database: the one line of `store.url_file`. It holds
//! a password, so no message says anything of what stands in the file.

use openseat_studio_types::error::{Error, ErrorCode, Result};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::io::Read;
use std::path::Path;

const KEY: &str = "store.url_file";
const MOST: u64 = 64 * 1024;

/// What an address may say after its `?`. sqlx writes the value of one that
/// it does not know into the log, and `options` could undo what the store
/// sets for each connection.
const PARAMETERS: [&str; 11] = [
    "sslmode",
    "sslrootcert",
    "sslcert",
    "sslkey",
    "host",
    "hostaddr",
    "port",
    "dbname",
    "user",
    "password",
    "connect_timeout",
];

/// Where the database is and how to sign in there.
#[derive(Clone)]
pub struct Address {
    pub(super) options: PgConnectOptions,
    warning: Option<&'static str>,
}

/// It holds a password.
impl std::fmt::Debug for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Address(..)")
    }
}

fn bad(what: &str) -> Error {
    Error::new(
        ErrorCode::ConfigBadValue,
        format!("The file of {KEY} {what}."),
    )
    .with("key", KEY)
}

/// The library asks the authorities that the host knows besides the one that
/// the address names, and compares no name in these modes.
const ANY_HOST: &str = "the certificate of the database is checked, but not whether it is that \
     of this host: one that a known authority gave to another host is accepted too (sslmode \
     verify-ca, or require with sslrootcert); use verify-full";

impl Address {
    /// Reads the file that `store.url_file` names. The caller has judged who
    /// can read it.
    pub fn read(file: &Path) -> Result<Self> {
        let mut text = String::new();
        std::fs::File::open(file)
            .and_then(|file| file.take(MOST + 1).read_to_string(&mut text))
            .map_err(|_| bad("cannot be read as text"))?;
        if text.len() as u64 > MOST {
            return Err(bad("is too long"));
        }
        Self::parse(text.trim())
    }

    /// Reads an address, `postgres://user:password@host:port/database`.
    pub fn parse(url: &str) -> Result<Self> {
        if !url.starts_with("postgres://") && !url.starts_with("postgresql://") {
            return Err(bad("has to hold an address that begins with postgres://"));
        }
        let query = url.split_once('?').map_or("", |(_, query)| query);
        let mut mode = false;
        let mut root = false;
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let name = pair.split_once('=').map_or(pair, |(name, _)| name);
            if !PARAMETERS.contains(&name) {
                // Not even its name: a password with a `?` that is not
                // written as %3F would stand there.
                return Err(bad(&format!(
                    "holds an address with a parameter that is not one of {}; a `?` or a `&` in \
                     a password is written as %3F and %26",
                    PARAMETERS.join(", ")
                )));
            }
            mode |= name == "sslmode";
            root |= name == "sslrootcert";
        }
        let url = without_connect_timeout(url, query);
        let options: PgConnectOptions = url
            .parse()
            .map_err(|_| bad("does not hold a valid address of a database"))?;
        if options.get_database().is_none() {
            return Err(bad("holds an address that names no database"));
        }
        let local = options.get_socket().is_some() || is_loopback(options.get_host());
        let (chosen, warning) = match options.get_ssl_mode() {
            _ if local && !mode => (PgSslMode::Prefer, None),
            _ if !mode => (PgSslMode::VerifyFull, None),
            // These two go on in plain text where the other end wants to, and
            // nobody hears of it.
            PgSslMode::Allow | PgSslMode::Prefer if !local => {
                return Err(bad(
                    "holds an address with sslmode=allow or sslmode=prefer, which can go on \
                     without encryption unseen; use verify-full, verify-ca or require, or \
                     disable where the network is trusted",
                ));
            }
            PgSslMode::Disable if !local => (
                PgSslMode::Disable,
                Some("the connection to the database is not encrypted (sslmode=disable)"),
            ),
            // As the library of Postgres has it: an authority that is named
            // is also asked.
            PgSslMode::VerifyCa if !local => (PgSslMode::VerifyCa, Some(ANY_HOST)),
            PgSslMode::Require if root => (PgSslMode::VerifyCa, (!local).then_some(ANY_HOST)),
            PgSslMode::Require if !local => (
                PgSslMode::Require,
                Some(
                    "the connection to the database is encrypted, but nothing proves that the \
                     other end is the database (sslmode=require without sslrootcert)",
                ),
            ),
            given => (given, None),
        };
        Ok(Self {
            options: options.ssl_mode(chosen).application_name("openseat-studio"),
            warning,
        })
    }

    /// What is weak about the connection, for the log of the start and for
    /// `check`.
    #[must_use]
    pub fn warning(&self) -> Option<&'static str> {
        self.warning
    }
}

/// Other programs write it into an address. The store has its own limit.
fn without_connect_timeout(url: &str, query: &str) -> String {
    let kept: Vec<_> = query
        .split('&')
        .filter(|pair| !pair.is_empty() && !pair.starts_with("connect_timeout"))
        .collect();
    let base = url.split_once('?').map_or(url, |(base, _)| base);
    if kept.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", kept.join("&"))
    }
}

fn is_loopback(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "Pa55-word";

    fn mode(url: &str) -> PgSslMode {
        Address::parse(url).unwrap().options.get_ssl_mode()
    }

    #[test]
    fn a_connection_over_a_network_is_verified_unless_the_address_says_otherwise() {
        let far = "postgres://studio:Pa55-word@db.example.org/studio";
        assert!(matches!(mode(far), PgSslMode::VerifyFull));
        assert!(Address::parse(far).unwrap().warning().is_none());
        for (given, weak) in [
            ("verify-full", false),
            ("verify-ca", true),
            ("verify-ca&sslrootcert=/etc/ca.pem", true),
            ("verify-full&sslrootcert=/etc/ca.pem", false),
            ("require&sslrootcert=/etc/ca.pem", true),
            ("require", true),
            ("disable", true),
        ] {
            let address = Address::parse(&format!("{far}?sslmode={given}")).unwrap();
            assert_eq!(address.warning().is_some(), weak, "{given}");
        }
        for given in ["allow", "prefer"] {
            let error = Address::parse(&format!("{far}?sslmode={given}")).unwrap_err();
            assert_eq!(error.code, ErrorCode::ConfigBadValue, "{given}");
        }
        assert!(matches!(
            mode(&format!("{far}?sslmode=require&sslrootcert=/etc/ca.pem")),
            PgSslMode::VerifyCa
        ));
        for near in [
            "postgres://studio@localhost/studio",
            "postgres://studio@127.0.0.1:5433/studio",
            "postgres://studio@[::1]/studio",
            "postgres://studio@localhost/studio?host=/run/postgresql",
        ] {
            assert!(matches!(mode(near), PgSslMode::Prefer), "{near}");
            let and = if near.contains('?') { '&' } else { '?' };
            for given in ["disable", "verify-ca", "require&sslrootcert=/etc/ca.pem"] {
                let address = Address::parse(&format!("{near}{and}sslmode={given}")).unwrap();
                assert!(address.warning().is_none(), "{near}: {given}");
            }
        }
    }

    /// AT-DEPL-03-4: the address is in no message.
    #[test]
    fn a_wrong_address_is_refused_without_its_text() {
        for url in [
            "mysql://studio:Pa55-word@db/studio",
            "Pa55-word",
            "postgres://studio:Pa55-word@db:port/studio",
            "postgres://studio:Pa55-word@db",
            "postgres://studio:x?Pa55-word=1@db/studio",
            "postgres://studio:Pa55-word@db/studio?sslmode=Pa55-word",
            "postgres://studio@db/studio?passwort=Pa55-word",
            "postgres://studio@db/studio?options=-c%20search_path%3DPa55-word",
        ] {
            let error = Address::parse(url).unwrap_err();
            assert_eq!(error.code, ErrorCode::ConfigBadValue, "{url}");
            assert!(!format!("{error:?} {error}").contains(SECRET), "{url}");
        }
        let good = Address::parse("postgres://studio:Pa55-word@db/studio?connect_timeout=3");
        assert!(!format!("{:?}", good.unwrap()).contains(SECRET));
    }
}
