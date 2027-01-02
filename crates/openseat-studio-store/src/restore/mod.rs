//! Putting a backup in the place of the store (OPS-04).
//!
//! [`old_store`] and [`Look::at`] read only, and are all that a dry run needs.
//! [`Restorer`] applies: it holds the store alone from its beginning to its
//! end, and whatever ends it, a server finds one of the two stores complete,
//! or in a database a mark that keeps it away.

pub(crate) mod rows;

use crate::backup::{Backup, StoreKind};
use crate::model::DeletedUser;
use crate::{Address, PostgresStore, SqliteStore, postgres, sqlite};
use openseat_studio_types::config;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{InstallationId, SessionId};
use openseat_studio_types::time::{Clock, Timestamp};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

/// What a restore is told beside the backup.
#[derive(Clone, Debug, Default)]
pub struct Order {
    /// Whether a backend gives out numbers of the counter of uids. Without a
    /// floor such a restore needs a store that says which were given.
    pub allocates: bool,
    /// The highest uid that was ever given out, as the operator knows it.
    pub floor: Option<u32>,
    /// How many objects the restored store will not know, for the event.
    pub orphans: u32,
    /// The generations of sessions that the backends have objects of. A
    /// restored session goes on behind them.
    pub generations: Vec<(SessionId, u32)>,
}

/// What of a backup a restore ends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[allow(missing_docs)]
pub struct Counts {
    pub sign_in_sessions: i64,
    pub tokens: i64,
    pub port_grants: i64,
    /// Stored clone credentials.
    pub repository_credentials: i64,
}

/// An enabled user of a backup, for the operator to check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[allow(missing_docs)]
pub struct Account {
    pub name: String,
    /// Whether the role was given by hand.
    pub administrator: bool,
    /// The ways to sign in, as `method account-key`.
    pub login_identities: Vec<String>,
    pub local_password: bool,
}

/// What the replaced store knows that people lost after the backup was made.
/// It is read from the columns that no release changes (DATA-03).
#[derive(Clone, Debug)]
pub struct Replaced {
    pub(crate) installation: InstallationId,
    pub(crate) lease_ends: Option<Timestamp>,
    pub(crate) epoch: i64,
    pub(crate) highest_uid: i64,
    pub(crate) tombstones: Vec<DeletedUser>,
    /// The users by id, and since when each is disabled.
    pub(crate) users: HashMap<String, Option<i64>>,
    pub(crate) roles: HashSet<(String, String)>,
    /// By user, method and account key: the password and its end.
    pub(crate) identities: HashMap<(String, String, String), Password>,
    /// The credentials of agents that were revoked or replaced.
    pub(crate) agents: Vec<String>,
    /// The uids that the Studio gave, by user.
    pub(crate) uids: HashMap<String, i64>,
    pub(crate) pins: Vec<OldPin>,
    /// The last generation of each session that gave an object its name.
    pub(crate) generations: HashMap<String, i64>,
}

/// The account that a user had on a backend, and the home claim there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OldPin {
    pub(crate) user: String,
    pub(crate) backend: String,
    pub(crate) uid: i64,
    pub(crate) gid: i64,
    pub(crate) name: String,
    pub(crate) source: String,
    pub(crate) pinned_at: i64,
    pub(crate) home_claim: Option<String>,
    pub(crate) home_volume: Option<String>,
}

/// The stored hash of a password, and until when it is a one-time one.
pub(crate) type Password = (Option<String>, Option<i64>);

/// The store that a restore replaces.
#[derive(Clone, Debug)]
pub enum Old {
    /// There is none.
    Absent,
    /// It cannot be read.
    Unreadable,
    /// What it says.
    Readable(Box<Replaced>),
}

impl Old {
    /// What it says, where it can be read.
    #[must_use]
    pub fn readable(&self) -> Option<&Replaced> {
        match self {
            Self::Readable(replaced) => Some(replaced),
            _ => None,
        }
    }

    /// Whether an instance has its lease, which no restore takes away.
    #[must_use]
    pub fn is_served(&self, now: Timestamp) -> bool {
        let ends = self.readable().and_then(|replaced| replaced.lease_ends);
        ends.is_some_and(|end| end > now)
    }
}

/// What a restore has done.
#[derive(Clone, Debug, Serialize)]
#[allow(missing_docs)]
pub struct Done {
    pub ended: Counts,
    /// One line for each change that made an account as it was in the
    /// replaced store.
    pub set_back: Vec<String>,
    /// Who has another uid than the own files, which the caller tells.
    #[serde(skip)]
    pub warnings: Vec<String>,
    /// Whether the replaced store could be read.
    pub replaced_was_read: bool,
    /// Whether an enabled user has the administrator role by hand.
    pub administrator_left: bool,
    pub schema_version_from: i64,
    pub schema_version_to: i64,
    /// Where the replaced store is now.
    pub kept: Option<Kept>,
}

/// The replaced store under its new name.
#[derive(Clone, Debug, Serialize)]
#[allow(missing_docs)]
pub struct Kept {
    pub names: Vec<String>,
    /// The command that removes it.
    pub remove: String,
}

/// `restore.refused` with a sentence of its own.
pub fn refused(what: impl Into<String>) -> Error {
    Error::new(ErrorCode::RestoreRefused, what.into())
}

pub(crate) fn lease_held() -> Error {
    Error::new(
        ErrorCode::StoreLeaseHeld,
        "A server uses the store, or another restore does. Stop every instance first.",
    )
}

/// The time of a run as it stands in a name: `20261224t101530z`.
pub(crate) fn compact(now: Timestamp) -> String {
    let text = now.to_string();
    let digits = text.split('.').next().unwrap_or_default();
    let kept = digits.chars().filter(|c| !matches!(c, '-' | ':'));
    kept.collect::<String>().to_lowercase() + "z"
}

/// Reads the store that the configuration names, and changes nothing.
pub async fn old_store(config: &config::Store) -> Result<Old> {
    match &config.url_file {
        Some(file) => postgres::old_store(&Address::read(file)?).await,
        None => Ok(sqlite::old_store(&config.path).await),
    }
}

/// Refuses a backup that cannot come into this store (OPS-04). Nothing is
/// changed by then.
pub async fn judge(config: &config::Store, backup: &Backup) -> Result<()> {
    let manifest = &backup.manifest;
    sqlite::may_serve(manifest.schema_version, &manifest.min_binary_version)?;
    match (manifest.store_kind, &config.url_file) {
        (StoreKind::Sqlite, None) => Ok(()),
        (StoreKind::Postgres, None) => Err(refused(
            "The backup is of a Postgres store, and this one is SQLite.",
        )),
        (StoreKind::Sqlite, Some(_)) => {
            let own = sqlite::own_version();
            if manifest.schema_version > own {
                // Its tables are made here, by a program that knows them.
                return Err(Error::new(
                    ErrorCode::StoreSchemaNewer,
                    "The backup is newer than this program, which cannot bring it to Postgres.",
                ));
            }
            Ok(())
        }
        (StoreKind::Postgres, Some(file)) => {
            let store = PostgresStore::connect(&Address::read(file)?, 1).await?;
            let major = store.major().await;
            store.close().await;
            let (major, of) = (major?, manifest.postgres_major.unwrap_or(0));
            if of > major {
                return Err(refused(format!(
                    "The backup is of PostgreSQL {of}, and this server is PostgreSQL {major}."
                )));
            }
            Ok(())
        }
    }
}

/// Refuses a backup that may not replace this store, whoever serves it.
pub fn judge_old(old: &Old, backup: &Backup, order: &Order) -> Result<()> {
    let Some(replaced) = old.readable() else {
        if order.allocates && order.floor.is_none() {
            return Err(refused(
                "A backend gives out uids, and the store that would say which were given cannot \
                 be read. Give the highest one with --allocated-uid-floor, so that no person \
                 gets the files of another.",
            ));
        }
        return Ok(());
    };
    if replaced.installation != backup.manifest.installation_id {
        return Err(refused(
            "The backup is of another installation than the store that it would replace.",
        ));
    }
    Ok(())
}

/// A backup as this program would serve it, in memory: what a dry run asks.
/// It has the users, the sessions and what a restore ends, and no more.
pub struct Look {
    /// It answers as the restored store will.
    pub store: SqliteStore,
    /// What the restore ends.
    pub ended: Counts,
    /// The enabled users.
    pub accounts: Vec<Account>,
}

impl Look {
    /// Reads the tables of a backup, whose manifest has to say what they are.
    pub async fn at(config: &config::Store, backup: &Backup, clock: &dyn Clock) -> Result<Self> {
        let version = backup.manifest.schema_version;
        let mut store = SqliteStore::in_memory(version, clock.now()).await?;
        let read = async {
            match (backup.manifest.store_kind, &config.url_file) {
                (StoreKind::Postgres, Some(file)) => {
                    let address = Address::read(file)?;
                    let tables = postgres::rows_of_dump(&address, backup).await?;
                    store.load(&tables).await?;
                }
                _ => store.load_file(backup).await?,
            }
            store.look(clock.now()).await
        };
        match read.await {
            Ok((ended, accounts)) => Ok(Self {
                store,
                ended,
                accounts,
            }),
            Err(error) => {
                store.close().await;
                Err(error)
            }
        }
    }
}

/// What a restore does with the uids and accounts that people had.
#[derive(Clone, Debug, Default)]
pub struct Accounted {
    /// A line for each change.
    pub taken_over: Vec<String>,
    /// A sentence for each person who cannot have the uid of the own files.
    pub warnings: Vec<String>,
}

impl Look {
    /// Gives everybody the uid of the replaced store, as the restore will, so
    /// that a dry run can tell it.
    pub async fn take_accounts(&self, old: &Old) -> Result<Accounted> {
        match old.readable() {
            Some(replaced) => self.store.take_accounts(replaced).await,
            None => Ok(Accounted::default()),
        }
    }
}

/// Somebody who has the store alone. No server and no other restore can take
/// it while this lives.
pub enum Restorer {
    /// Of a file.
    Sqlite(sqlite::Restorer),
    /// Of a schema in a database.
    Postgres(Box<postgres::Restorer>),
}

impl Restorer {
    /// Takes the store. On Postgres it first undoes a restore that did not
    /// end, so that the old store is back whatever comes next.
    pub async fn begin(config: &config::Store) -> Result<Self> {
        Ok(match &config.url_file {
            Some(file) => {
                let address = Address::read(file)?;
                Self::Postgres(Box::new(postgres::Restorer::begin(&address).await?))
            }
            None => Self::Sqlite(sqlite::Restorer::begin(
                &config.path,
                config.busy_timeout.std(),
            )?),
        })
    }

    /// Puts the backup in the place of the store. After a failure the store is
    /// the one of before, unchanged.
    pub async fn run(self, backup: &Backup, order: &Order, clock: &dyn Clock) -> Result<Done> {
        match self {
            Self::Sqlite(it) => it.run(backup, order, clock).await,
            Self::Postgres(it) => it.run(backup, order, clock).await,
        }
    }
}

/// Ends the process where a test wants a restore to be cut. A program that is
/// released has no such place.
pub(crate) fn reached(step: &str) {
    #[cfg(any(test, feature = "test-support"))]
    if std::env::var("OPENSEAT_TEST_CUT_RESTORE").is_ok_and(|cut| cut == step) {
        std::process::abort();
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = step;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_stands_in_a_name() {
        let time = Timestamp::parse("2026-12-24T10:15:30.123Z").unwrap();
        assert_eq!(compact(time), "20261224t101530z");
    }
}
