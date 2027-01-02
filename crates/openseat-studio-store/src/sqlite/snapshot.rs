//! The snapshot of a SQLite store for a backup.

use super::{SqliteStore, close_pool, db, options_for_check};
use crate::backup::Snapshot;
use crate::repo::unavailable;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::time::Clock;
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::{Row, SqlitePool};
use std::path::Path;

impl SqliteStore {
    /// Writes one state of the store into an empty file, while others read
    /// and write on. The file is one database without a log beside it.
    pub(crate) async fn snapshot_into(&self, file: &Path, clock: &dyn Clock) -> Result<Snapshot> {
        let name = file
            .to_str()
            .ok_or_else(|| unavailable("the name of the directory is not text"))?;
        // The statement reads the state that stands when it begins.
        let created_at = clock.now();
        sqlx::query("VACUUM INTO $1")
            .bind(name)
            .execute(&self.readers)
            .await
            .map_err(db)?;
        let copy = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options_for_check(file)?)
            .await
            .map_err(db)?;
        let read = read(&copy).await;
        close_pool(&copy).await;
        let (installation_id, schema_version, min_binary_version) = read?;
        Ok(Snapshot {
            installation_id,
            schema_version,
            min_binary_version,
            created_at,
            postgres_major: None,
        })
    }
}

/// What a store says that it is: its installation, its version, and the oldest
/// program that may serve it.
pub(super) async fn read(copy: &SqlitePool) -> Result<(InstallationId, i64, String)> {
    let row = sqlx::query(
        "SELECT m.installation_id, v.version, v.min_binary_version
         FROM meta m CROSS JOIN schema_version v",
    )
    .fetch_one(copy)
    .await
    .map_err(db)?;
    let id = row.try_get("installation_id").map_err(db)?;
    Ok((
        InstallationId::parse(id).map_err(unavailable)?,
        row.try_get("version").map_err(db)?,
        row.try_get("min_binary_version").map_err(db)?,
    ))
}
