//! The state of the installation, for administrators.

use super::{Answer, Call, json};
use crate::{App, backup};
use openseat_studio_types::api::StoreStatus;
use openseat_studio_types::authz::Target;
use openseat_studio_types::error::{Error, Result};

/// Answers an operation of this area.
pub async fn answer(app: &App, call: Call) -> Result<Answer> {
    call.authorize(app, Target::None)?;
    call.query(&[], &[])?;
    match call.operation.id {
        "store.status" => json(&store_status(app).await?),
        "offline.status" => json(&app.catalogue.offline(app.clock.now())),
        "backup.status" => json(&backup::status(&*app.store, app.clock.now()).await?),
        "orphan.list" => json(&app.lifecycle.orphans().await?),
        "telemetry.status" => json(&app.telemetry.status(&app.config)),
        id => Err(Error::unfinished(&format!("The operation {id}"))),
    }
}

async fn store_status(app: &App) -> Result<StoreStatus> {
    let facts = app.store.facts().await?;
    let lease = facts.lease;
    Ok(StoreStatus {
        kind: app.config.store.kind().to_owned(),
        schema_version: facts.schema_version,
        binary_schema_version: facts.binary_schema_version,
        min_binary_version: facts.min_binary_version,
        lease_holder: lease.as_ref().map(|l| l.holder.to_string()),
        lease_epoch: lease.as_ref().map(|l| l.epoch),
        lease_expires_at: lease.as_ref().map(|l| l.expires_at),
        pending_migrations: (facts.schema_version + 1..=facts.binary_schema_version).collect(),
        drain_opened_at: facts.drain_opened_at,
        // SQLite has one writer and no limit that an operator sets.
        max_connections_used: app.config.store.url_file.is_some(),
    })
}
