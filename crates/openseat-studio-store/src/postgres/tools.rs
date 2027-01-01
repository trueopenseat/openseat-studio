//! How `pg_dump` and `pg_restore` reach the database: as the Studio does, and
//! with the password in their environment, where no other account reads it.

use crate::backup::tools;
use crate::repo::unavailable;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use sqlx::ConnectOptions;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::ffi::OsString;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::Command;

/// The name that the connections of `pg_restore` have in the database.
pub(super) const RESTORES: &str = "openseat-studio pg_restore";

/// Where the systems that the Studio runs on keep the authorities that the
/// host knows. The library of Postgres reads one file and no more.
const AUTHORITIES: [&str; 3] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];

/// A file that goes when this does.
pub(super) struct Temporary(pub(super) PathBuf);

impl Temporary {
    /// A name that nobody has, for a file that is not there yet.
    pub(super) fn new(ending: &str) -> Self {
        let name = format!("openseat-studio-{}.{ending}", uuid::Uuid::new_v4());
        Self(std::env::temp_dir().join(name))
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// One of the two programs, ready to be given its arguments.
pub(super) struct Tool {
    command: Command,
    name: &'static str,
    /// The authorities, while the program runs.
    _authorities: Option<Temporary>,
}

impl Tool {
    /// Finds the program of this major version.
    pub(super) async fn new(
        name: &'static str,
        major: u32,
        options: &PgConnectOptions,
    ) -> Result<Self> {
        let program = tools::find(name, major).await?;
        let mut command = Command::new(program);
        let (environment, authorities) = environment(options)?;
        command
            .env_clear()
            .envs(environment)
            .env("PGAPPNAME", format!("openseat-studio {name}"))
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        Ok(Self {
            command,
            name,
            _authorities: authorities,
        })
    }

    pub(super) fn arguments<A: AsRef<std::ffi::OsStr>>(
        mut self,
        arguments: impl IntoIterator<Item = A>,
    ) -> Self {
        self.command.args(arguments);
        self
    }

    /// Lets it read a file that is open already.
    pub(super) fn input(mut self, file: std::fs::File) -> Self {
        self.command.stdin(Stdio::from(file));
        self
    }

    /// Runs it to its end and gives what it wrote to its standard output.
    pub(super) async fn run(mut self) -> Result<Vec<u8>> {
        self.command.stdout(Stdio::piped());
        let output = self.command.output().await.map_err(unavailable)?;
        if output.status.success() {
            return Ok(output.stdout);
        }
        // It can quote a row, so only the log gets it.
        let said = String::from_utf8_lossy(&output.stderr);
        tracing::error!(program = self.name, status = %output.status, "{}", said.trim());
        let first = said.lines().next().unwrap_or_default();
        Err(Error::new(
            ErrorCode::StoreUnavailable,
            format!("{} did not succeed: {}", self.name, first.trim()),
        ))
    }
}

/// The variables of an environment.
type Variables = Vec<(&'static str, OsString)>;

/// The variables of the library of Postgres for this address.
fn environment(options: &PgConnectOptions) -> Result<(Variables, Option<Temporary>)> {
    // Only the text of an address gives the password. The parts that could
    // not stand in one are read by themselves.
    let plain = options
        .clone()
        .host("localhost")
        .username("studio")
        .database("studio");
    let url = plain.to_url_lossy();
    let mut set: Variables = vec![
        ("LC_ALL", "C".into()),
        ("PGCONNECT_TIMEOUT", "10".into()),
        // Nothing of the account that runs this comes in between.
        ("PGPASSFILE", "/dev/null".into()),
        ("PGPORT", options.get_port().to_string().into()),
        ("PGUSER", options.get_username().into()),
        (
            "PGDATABASE",
            options.get_database().unwrap_or_default().into(),
        ),
    ];
    if let Some(password) = url.password() {
        set.push(("PGPASSWORD", decoded(password).into()));
    }
    match options.get_socket() {
        Some(socket) => set.push(("PGHOST", socket.into())),
        None => {
            let host = options.get_host();
            let bare = host.trim_start_matches('[').trim_end_matches(']');
            set.push(("PGHOST", bare.into()));
        }
    }
    let mut root = None;
    for (name, value) in url.query_pairs() {
        // The library writes the name of a file with this word before it.
        let file = value.strip_prefix("file: ").unwrap_or(&value).to_owned();
        match &*name {
            "hostaddr" => set.push(("PGHOSTADDR", file.into())),
            "sslcert" => set.push(("PGSSLCERT", file.into())),
            "sslkey" => set.push(("PGSSLKEY", file.into())),
            "sslrootcert" => root = Some(PathBuf::from(file)),
            _ => {}
        }
    }
    let (mode, verified) = match options.get_ssl_mode() {
        PgSslMode::Disable => ("disable", false),
        PgSslMode::Allow => ("allow", false),
        PgSslMode::Prefer => ("prefer", false),
        PgSslMode::Require => ("require", false),
        PgSslMode::VerifyCa => ("verify-ca", true),
        PgSslMode::VerifyFull => ("verify-full", true),
    };
    set.push(("PGSSLMODE", mode.into()));
    let authorities = if verified {
        let file = authorities(root.as_deref()).map_err(unavailable)?;
        set.push(("PGSSLROOTCERT", file.0.clone().into()));
        Some(file)
    } else {
        // A file of this account would make the mode another one.
        set.push(("PGSSLROOTCERT", "/dev/null/none".into()));
        None
    };
    Ok((set, authorities))
}

/// One file with the authorities that the Studio asks: those of the host and
/// the one that the address names.
fn authorities(named: Option<&Path>) -> std::io::Result<Temporary> {
    let host = std::env::var_os("SSL_CERT_FILE").map(PathBuf::from);
    let host = host.into_iter().chain(AUTHORITIES.map(PathBuf::from));
    let mut text = Vec::new();
    if let Some(found) = host.into_iter().find(|file| file.is_file()) {
        text = std::fs::read(found)?;
        text.push(b'\n');
    }
    if let Some(named) = named {
        text.extend(std::fs::read(named)?);
    }
    let file = Temporary::new("pem");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file.0)?
        .write_all(&text)?;
    Ok(file)
}

/// Undoes the `%` form of an address.
fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let code = (bytes[at] == b'%')
            .then(|| text.get(at + 1..at + 3))
            .flatten()
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        out.push(code.unwrap_or(bytes[at]));
        at += if code.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The argument that names the database. A plain name with a `=` in it would
/// be read as a list of settings.
pub(super) fn database(options: &PgConnectOptions) -> String {
    let name = options.get_database().unwrap_or_default();
    let quoted = name.replace('\\', "\\\\").replace('\'', "\\'");
    format!("--dbname=dbname='{quoted}'")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Address;

    fn of(url: &str) -> Vec<(&'static str, String)> {
        let address = Address::parse(url).unwrap();
        let (set, _file) = environment(&address.options).unwrap();
        set.into_iter()
            .map(|(name, value)| (name, value.into_string().unwrap()))
            .collect()
    }

    fn get<'s>(set: &'s [(&str, String)], name: &str) -> Option<&'s str> {
        let found = set.iter().find(|(n, _)| *n == name);
        found.map(|(_, value)| value.as_str())
    }

    #[test]
    fn the_programs_reach_what_the_address_says() {
        let set = of("postgres://st%40udio:p%25a%2Fs%3Fs%20%C3%A9@[::1]:5433/my%20db");
        assert_eq!(get(&set, "PGHOST"), Some("::1"));
        assert_eq!(get(&set, "PGPORT"), Some("5433"));
        assert_eq!(get(&set, "PGUSER"), Some("st@udio"));
        assert_eq!(get(&set, "PGPASSWORD"), Some("p%a/s?s é"));
        assert_eq!(get(&set, "PGDATABASE"), Some("my db"));
        assert_eq!(get(&set, "PGSSLMODE"), Some("prefer"));

        let set = of("postgres://studio@localhost/studio?host=/run/postgresql");
        assert_eq!(get(&set, "PGHOST"), Some("/run/postgresql"));
        assert_eq!(get(&set, "PGPASSWORD"), None);
    }

    /// The programs check the database as the connection of the Studio does.
    #[test]
    fn a_verified_connection_stays_verified() {
        let named = std::env::temp_dir().join(format!("studio-ca-{}", uuid::Uuid::new_v4()));
        std::fs::write(&named, "THE NAMED AUTHORITY\n").unwrap();
        let url = format!(
            "postgres://studio:x@db.example.org/studio?sslrootcert={}",
            named.display()
        );
        let address = Address::parse(&url).unwrap();
        let (set, file) = environment(&address.options).unwrap();
        let value = |name: &str| set.iter().find(|(n, _)| *n == name).unwrap().1.clone();
        assert_eq!(value("PGSSLMODE"), "verify-full");
        let bundle = PathBuf::from(value("PGSSLROOTCERT"));
        let text = std::fs::read_to_string(&bundle).unwrap();
        assert!(text.ends_with("THE NAMED AUTHORITY\n"));
        drop(file);
        assert!(!bundle.exists());
        std::fs::remove_file(named).unwrap();
    }

    #[test]
    fn a_name_of_a_database_is_no_setting() {
        let address = Address::parse("postgres://studio@localhost/host%3Dother%27x").unwrap();
        assert_eq!(
            database(&address.options),
            r"--dbname=dbname='host=other\'x'"
        );
    }
}
