//! The programs of Postgres that write and read a dump. Their major version
//! has to be the one of the database.

use openseat_studio_types::error::{Error, ErrorCode, Result};
use std::path::{Path, PathBuf};
use tokio::process::Command;

/// Where a program of this major version stands: first where the packages of
/// Debian and Ubuntu put it, then on `PATH`.
pub(crate) async fn find(name: &str, major: u32) -> Result<PathBuf> {
    let packaged = PathBuf::from(format!("/usr/lib/postgresql/{major}/bin"));
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut places = vec![packaged];
    places.extend(std::env::split_paths(&path).filter(|p| p.is_absolute()));
    find_in(&places, name, major).await
}

pub(crate) async fn find_in(places: &[PathBuf], name: &str, major: u32) -> Result<PathBuf> {
    for place in places {
        let program = place.join(name);
        if program.is_file() && major_of(&program).await == Some(major) {
            return Ok(program);
        }
    }
    Err(Error::new(
        ErrorCode::StoreUnavailable,
        format!(
            "The database is PostgreSQL {major}, and this host has no {name} of that version. \
             Install the client programs of PostgreSQL {major}."
        ),
    ))
}

/// The version that a program says: `pg_dump (PostgreSQL) 16.4`.
async fn major_of(program: &Path) -> Option<u32> {
    let mut command = Command::new(program);
    command
        .arg("--version")
        .env_clear()
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let answer = tokio::time::timeout(std::time::Duration::from_secs(5), command.output());
    let output = answer.await.ok()?.ok()?;
    let text = String::from_utf8(output.stdout).ok()?;
    let version = text.split_once("(PostgreSQL) ")?.1;
    let digits = version.split(|c: char| !c.is_ascii_digit()).next()?;
    digits.parse().ok()
}
