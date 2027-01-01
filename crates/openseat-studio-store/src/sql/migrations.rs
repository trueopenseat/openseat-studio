//! The one history of the schema, for both engines (DATA-03).

use super::{Migrator, Tx, begin_step, db, dialect, finish, reader};
use crate::repo::unavailable;
use openseat_studio_types::Timestamp;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::InstallationId;
use sqlx::{AssertSqlSafe, Row};

/// One step of the schema. Forward only: a file is never changed after a
/// release contains it (DATA-03).
pub(super) struct Migration {
    pub(super) version: i64,
    pub(super) sql: &'static str,
    /// Set where the step removes something that an older program needs.
    pub(super) min_binary_version: Option<&'static str>,
}

/// A step is one file for both engines. Where a part of it cannot be, that
/// part is a file for each, and `dialect` joins them.
pub(super) const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        sql: dialect::INITIAL,
        min_binary_version: Some("0.1.0"),
    },
    Migration {
        version: 2,
        sql: include_str!("../../migrations/0002_start_mark.sql"),
        min_binary_version: None,
    },
    Migration {
        version: 3,
        sql: include_str!("../../migrations/0003_sharing.sql"),
        min_binary_version: None,
    },
    Migration {
        version: KEY_FINGERPRINT,
        sql: include_str!("../../migrations/0004_key_fingerprint.sql"),
        min_binary_version: None,
    },
    Migration {
        version: 5,
        sql: include_str!("../../migrations/0005_script_result.sql"),
        min_binary_version: None,
    },
];

/// The step that gave `meta` the fingerprint of the keys.
pub(super) const KEY_FINGERPRINT: i64 = 4;

/// The version of this program.
pub(super) const PROGRAM: &str = env!("CARGO_PKG_VERSION");

/// The version of the schema that this program writes.
pub(crate) fn own_version() -> i64 {
    MIGRATIONS.last().map_or(0, |m| m.version)
}

pub(super) fn start_first() -> Error {
    Error::new(
        ErrorCode::StoreUnavailable,
        "There is no store of this version yet. Start the server first.",
    )
}

/// Whether this program may serve a store that is newer than itself
/// (DATA-03).
pub(crate) fn newer_is_served(found: i64, oldest: &str) -> Result<()> {
    if version(PROGRAM) < version(oldest) {
        return Err(Error::of(ErrorCode::StoreSchemaNewer)
            .with("store_version", found)
            .with("min_binary_version", oldest)
            .with("binary_version", PROGRAM));
    }
    Ok(())
}

/// `1.2.3` as numbers. A version of another form is the lowest.
pub(super) fn version(text: &str) -> (u64, u64, u64) {
    let mut parts = text.split(['.', '-', '+']).map(|p| p.parse().unwrap_or(0));
    let mut next = || parts.next().unwrap_or(0);
    (next(), next(), next())
}

/// Whether a command beside the server can work on the store as it is
/// (CLI-06). It never changes the schema.
pub(super) async fn judge(store: &Migrator) -> Result<()> {
    judge_as(store, false).await
}

/// The same for `upgrade prepare`, which meets a store of the release before
/// (DL-305).
pub(super) async fn judge_for_upgrade(store: &Migrator) -> Result<()> {
    judge_as(store, true).await
}

async fn judge_as(store: &Migrator, older: bool) -> Result<()> {
    let row = sqlx::query("SELECT version, min_binary_version FROM schema_version")
        .fetch_one(&reader(store))
        .await
        .map_err(db)?;
    let found: i64 = row.try_get("version").map_err(db)?;
    let oldest: String = row.try_get("min_binary_version").map_err(db)?;
    match found.cmp(&own_version()) {
        std::cmp::Ordering::Less if older => Ok(()),
        std::cmp::Ordering::Less => Err(start_first()),
        std::cmp::Ordering::Equal => Ok(()),
        std::cmp::Ordering::Greater => newer_is_served(found, &oldest),
    }
}

/// Makes the table that says which version the schema has.
pub(super) async fn mark_table(tx: &mut Tx) -> Result<()> {
    let sql = "CREATE TABLE IF NOT EXISTS schema_version (
         one INTEGER PRIMARY KEY CHECK (one = 1),
         version BIGINT NOT NULL,
         applied_at BIGINT NOT NULL,
         min_binary_version TEXT NOT NULL
     )";
    sqlx::raw_sql(AssertSqlSafe(dialect::of_step(sql)))
        .execute(&mut **tx)
        .await
        .map(drop)
        .map_err(db)
}

/// Brings the schema to the version of this program, each step in one
/// transaction with its mark, and gives the id of the installation.
pub(super) async fn migrate(store: &Migrator, now: Timestamp) -> Result<InstallationId> {
    migrate_by(MIGRATIONS, store, now).await
}

pub(super) async fn migrate_by(
    steps: &[Migration],
    store: &Migrator,
    now: Timestamp,
) -> Result<InstallationId> {
    let mut tx = begin_step(store).await?;
    mark_table(&mut tx).await?;
    let row = sqlx::query("SELECT version, min_binary_version FROM schema_version")
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    let from: i64 = row
        .as_ref()
        .map_or(Ok(0), |r| r.try_get("version"))
        .map_err(db)?;
    let known = steps.last().map_or(0, |m| m.version);
    if from > known {
        let oldest: String = row
            .map_or(Ok(String::new()), |r| r.try_get("min_binary_version"))
            .map_err(db)?;
        newer_is_served(from, &oldest)?;
        tracing::warn!(
            store = from,
            program = known,
            "the store is newer than this program"
        );
    }
    let applied = async {
        for step in steps.iter().filter(|m| m.version > from) {
            apply(store, step, now).await?;
        }
        Ok(())
    }
    .await;
    // A store that this start made has nothing that was brought anywhere.
    if from > 0 && from < known {
        let told = tell(store, from, known, &applied, now).await;
        if applied.is_ok() {
            told?;
        }
    }
    applied?;
    let id: String = sqlx::query_scalar("SELECT installation_id FROM meta")
        .fetch_one(&reader(store))
        .await
        .map_err(db)?;
    InstallationId::parse(&id).map_err(unavailable)
}

/// Writes what became of the steps. A store that failed one may not take it,
/// and then the log has it alone.
async fn tell(
    store: &Migrator,
    from: i64,
    to: i64,
    applied: &Result<()>,
    now: Timestamp,
) -> Result<()> {
    let outcome = match applied {
        Ok(()) => Outcome::Success,
        Err(_) => Outcome::Failed,
    };
    let mut event = NewAuditEvent::new(AuditKind::StoreMigrated, Actor::SYSTEM, outcome)
        .with("schema_version_from", from)
        .with("schema_version_to", to);
    if let Err(error) = applied {
        event = event.because(error.code);
    }
    finish(begin_step(store).await?, vec![event], now).await
}

async fn apply(store: &Migrator, step: &Migration, now: Timestamp) -> Result<()> {
    let mut tx = begin_step(store).await?;
    let applied = async {
        apply_in(&mut tx, step, now).await?;
        tx.commit().await
    };
    applied.await.map_err(|error| failed(step.version, error))
}

pub(super) fn failed(version: i64, error: sqlx::Error) -> Error {
    // The cause is in the log with this.
    drop(db(error));
    tracing::error!(version, "a migration failed");
    Error::of(ErrorCode::StoreMigrationFailed).with("version", version)
}

/// One step and its mark, in the transaction of the caller.
pub(super) async fn apply_in(tx: &mut Tx, step: &Migration, now: Timestamp) -> sqlx::Result<()> {
    // The text is a file of this program.
    sqlx::raw_sql(AssertSqlSafe(dialect::of_step(step.sql)))
        .execute(&mut **tx)
        .await?;
    if step.version == 1 {
        sqlx::query(
            "INSERT INTO meta (one, installation_id, created_at, serving_version)
             VALUES (1, $1, $2, $3)",
        )
        .bind(InstallationId::new().to_string())
        .bind(now.millis())
        .bind(PROGRAM)
        .execute(&mut **tx)
        .await?;
    }
    sqlx::query(
        "INSERT INTO schema_version (one, version, applied_at, min_binary_version)
         VALUES (1, $1, $2, $3)
         ON CONFLICT (one) DO UPDATE SET version = excluded.version, applied_at = excluded.applied_at,
             min_binary_version = CASE excluded.min_binary_version
                 WHEN '' THEN schema_version.min_binary_version
                 ELSE excluded.min_binary_version END",
    )
    .bind(step.version)
    .bind(now.millis())
    .bind(step.min_binary_version.unwrap_or_default())
    .execute(&mut **tx)
    .await?;
    Ok(())
}
