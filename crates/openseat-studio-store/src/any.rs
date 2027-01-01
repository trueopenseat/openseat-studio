//! The store of the kind that the configuration names.

use crate::backup::{Backup, StoreKind, Target};
use crate::{Address, PostgresStore, SqliteStore, Store};
use openseat_studio_types::config;
use openseat_studio_types::error::Result;
use openseat_studio_types::time::Clock;
use std::path::Path;
use std::sync::Arc;

/// A store of either kind, for the parts that open and close one. The rest
/// of the program knows only [`Store`].
#[derive(Clone)]
#[allow(missing_docs)]
pub enum AnyStore {
    Sqlite(SqliteStore),
    Postgres(Box<PostgresStore>),
}

impl AnyStore {
    /// Opens the store for `check` and the dry run, which change nothing.
    /// `None` where the first start of a server will make it.
    pub async fn open_for_check(config: &config::Store) -> Result<Option<Self>> {
        match &config.url_file {
            Some(file) => {
                let store = PostgresStore::open_for_check(&Address::read(file)?).await?;
                Ok(store.map(|store| Self::Postgres(Box::new(store))))
            }
            None if config.path.exists() => {
                let store = SqliteStore::open_for_check(&config.path).await?;
                Ok(Some(Self::Sqlite(store)))
            }
            None => Ok(None),
        }
    }

    /// Opens the store for a command on the server host, which may run
    /// beside the server (DL-305).
    pub async fn open_beside(config: &config::Store) -> Result<Self> {
        match &config.url_file {
            Some(file) => PostgresStore::open_beside(&Address::read(file)?)
                .await
                .map(|store| Self::Postgres(Box::new(store))),
            None => SqliteStore::open_beside(&config.path, config.busy_timeout.std())
                .await
                .map(Self::Sqlite),
        }
    }

    /// The same for `upgrade prepare`, which also takes the store of an older
    /// release (DL-305).
    pub async fn open_for_upgrade(config: &config::Store) -> Result<Self> {
        match &config.url_file {
            Some(file) => PostgresStore::open_for_upgrade(&Address::read(file)?)
                .await
                .map(|store| Self::Postgres(Box::new(store))),
            None => SqliteStore::open_for_upgrade(&config.path, config.busy_timeout.std())
                .await
                .map(Self::Sqlite),
        }
    }

    /// Takes a snapshot of the store and makes the backup of it and of the
    /// configuration file. Nothing is recorded yet.
    pub async fn back_up(
        &self,
        target: Target,
        configuration: &Path,
        secret_files: Vec<String>,
        clock: &dyn Clock,
    ) -> Result<Backup> {
        let (kind, snapshot) = match self {
            Self::Sqlite(store) => {
                let file = target.snapshot(StoreKind::Sqlite)?;
                (StoreKind::Sqlite, store.snapshot_into(&file, clock).await?)
            }
            Self::Postgres(store) => {
                let file = target.snapshot(StoreKind::Postgres)?;
                let snapshot = store.snapshot_into(&file, clock).await?;
                (StoreKind::Postgres, snapshot)
            }
        };
        target.finish(kind, snapshot, configuration, secret_files)
    }

    /// The store for the parts of the program.
    #[must_use]
    pub fn shared(&self) -> Arc<dyn Store> {
        match self {
            Self::Sqlite(store) => Arc::new(store.clone()),
            Self::Postgres(store) => Arc::new((**store).clone()),
        }
    }

    /// Closes every connection.
    pub async fn close(&self) {
        match self {
            Self::Sqlite(store) => store.close().await,
            Self::Postgres(store) => store.close().await,
        }
    }
}
