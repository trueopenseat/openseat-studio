//! The snapshot of a Postgres store for a backup.

use super::tools::Tool;
use super::{PostgresStore, SNAPSHOT, db};
use crate::backup::Snapshot;
use crate::repo::unavailable;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::time::Clock;
use sqlx::{Executor, Row};
use std::path::Path;

impl PostgresStore {
    /// Dumps one state of the store into an empty file, while others read and
    /// write on. The manifest is read in the very state that is dumped.
    pub(crate) async fn snapshot_into(&self, file: &Path, clock: &dyn Clock) -> Result<Snapshot> {
        let major = self.major().await?;
        let mut tx = self.readers().begin_with(SNAPSHOT).await.map_err(db)?;
        // It stands still while the program reads, however long that takes.
        tx.execute(
            "SET LOCAL idle_in_transaction_session_timeout TO 0; SET LOCAL statement_timeout TO 0",
        )
        .await
        .map_err(db)?;
        let state: String = sqlx::query_scalar("SELECT pg_export_snapshot()")
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        let created_at = clock.now();
        let row = sqlx::query(
            "SELECT m.installation_id, v.version, v.min_binary_version
             FROM meta m CROSS JOIN schema_version v",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        let mut to = std::ffi::OsString::from("--file=");
        to.push(file);
        Tool::new("pg_dump", major, &self.options)
            .await?
            .arguments([
                "--format=custom",
                "--schema=openseat_studio",
                "--no-password",
                &format!("--snapshot={state}"),
            ])
            .arguments([to])
            .run()
            .await?;
        drop(tx);
        let id = row.try_get("installation_id").map_err(db)?;
        Ok(Snapshot {
            installation_id: InstallationId::parse(id).map_err(unavailable)?,
            schema_version: row.try_get("version").map_err(db)?,
            min_binary_version: row.try_get("min_binary_version").map_err(db)?,
            created_at,
            postgres_major: Some(major),
        })
    }

    /// The major version of the server.
    pub(crate) async fn major(&self) -> Result<u32> {
        let number: i32 =
            sqlx::query_scalar("SELECT CAST(current_setting('server_version_num') AS INTEGER)")
                .fetch_one(&self.readers())
                .await
                .map_err(db)?;
        u32::try_from(number / 10_000).map_err(unavailable)
    }
}
