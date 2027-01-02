//! The cleanup entries of deleted users (DATA-05, HOME-04).

use super::users::{get, identity, json, to_json, tombstone_of};
use super::{Connection, Engine, db, finish};
use crate::model::{
    AccountUse, CleanupMark, CleanupState, DeletedUser, HomeCleanup, LoginIdentity,
};
use crate::repo::{Events, HomeCleanups, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{SessionId, UserId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::BoxFuture;
use std::collections::BTreeSet;

fn refused() -> Error {
    Error::of(ErrorCode::StorageCleanupRefused)
}

/// The entries of a tombstone, inside the transaction that changes them.
async fn entries(tx: &mut Connection, user: UserId) -> Result<Vec<HomeCleanup>> {
    let row = sqlx::query("SELECT home_cleanup FROM deleted_users WHERE user_id = $1")
        .bind(user.to_string())
        .fetch_optional(tx)
        .await
        .map_err(db)?;
    row.map_or_else(|| Ok(Vec::new()), |row| json(&row, "home_cleanup"))
}

impl HomeCleanups for Engine {
    fn open_home_cleanups(&self) -> BoxFuture<'_, Result<Vec<DeletedUser>>> {
        Box::pin(async move {
            sqlx::query(
                "SELECT * FROM deleted_users WHERE home_cleanup_state <> 'complete'
                 ORDER BY user_id",
            )
            .fetch_all(&self.readers())
            .await
            .map_err(db)?
            .iter()
            .map(tombstone_of)
            .collect()
        })
    }

    fn every_login_identity(&self) -> BoxFuture<'_, Result<Vec<LoginIdentity>>> {
        Box::pin(async move {
            sqlx::query("SELECT * FROM login_identities ORDER BY id")
                .fetch_all(&self.readers())
                .await
                .map_err(db)?
                .iter()
                .map(identity)
                .collect()
        })
    }

    fn account_use(
        &self,
        user: UserId,
        uid: u32,
        name: String,
    ) -> BoxFuture<'_, Result<AccountUse>> {
        Box::pin(async move {
            let mut tx = self.snapshot().await?;
            let pinned = sqlx::query(
                "SELECT DISTINCT user_id FROM identity_pins WHERE uid = $1 OR name = $2
                 ORDER BY user_id",
            )
            .bind(i64::from(uid))
            .bind(&name)
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
            let live = sqlx::query(
                "SELECT s.id, s.owner_id, o.identity FROM sessions s
                     LEFT JOIN session_objects o ON o.session_id = s.id
                 WHERE s.state NOT IN ('stopped', 'deleted') ORDER BY s.id",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
            let mut sessions = BTreeSet::new();
            for row in &live {
                let runs_as: Option<&str> = get(row, "identity")?;
                let runs_as: Option<PosixIdentity> = runs_as
                    .map(serde_json::from_str)
                    .transpose()
                    .map_err(unavailable)?;
                let same = runs_as.is_some_and(|i| i.uid == uid || i.name == name);
                if same || get::<&str>(row, "owner_id")? == user.to_string() {
                    let id = SessionId::parse(get(row, "id")?);
                    sessions.insert(id.map_err(unavailable)?);
                }
            }
            let user_of = |row| UserId::parse(get(row, "user_id")?).map_err(unavailable);
            Ok(AccountUse {
                users: pinned.iter().map(user_of).collect::<Result<_>>()?,
                sessions: sessions.into_iter().collect(),
            })
        })
    }

    fn mark_home_cleanup(
        &self,
        user: UserId,
        backend: String,
        mark: CleanupMark,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            let mut entries = entries(&mut tx, user).await?;
            let at = entries.iter().position(|e| e.backend == backend);
            let mut made = None;
            let entry = match (at.and_then(|at| entries.get_mut(at)), &mark) {
                (Some(entry), _) => entry,
                (None, CleanupMark::Claim { deadline, .. }) => made.insert(HomeCleanup {
                    backend,
                    state: CleanupState::Pending,
                    deadline: *deadline,
                    volume: None,
                    last_session: None,
                    uid: None,
                    name: None,
                    home_is_gone: false,
                }),
                (None, CleanupMark::HomeGone) => return Err(refused()),
            };
            if entry.state == CleanupState::Complete {
                return Err(refused());
            }
            match mark {
                CleanupMark::Claim { volume, .. } => entry.volume = volume,
                CleanupMark::HomeGone => entry.home_is_gone = true,
            }
            let added = made.as_ref().map(|entry| entry.deadline.millis());
            entries.extend(made);
            // An entry that is added opens a row that was closed.
            let done = sqlx::query(
                "UPDATE deleted_users SET home_cleanup = $1,
                     home_cleanup_deadline = CASE WHEN home_cleanup_deadline < $2 THEN $2
                         ELSE home_cleanup_deadline END,
                     home_cleanup_state = CASE WHEN home_cleanup_state <> 'complete'
                         THEN home_cleanup_state ELSE $3 END
                 WHERE user_id = $4",
            )
            .bind(to_json(&entries)?)
            .bind(added.unwrap_or(0))
            .bind(if entries.len() > 1 {
                "partially_removed"
            } else {
                "pending"
            })
            .bind(user.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            if done.rows_affected() == 0 {
                return Err(refused());
            }
            finish(tx, events, now).await
        })
    }

    fn close_home_cleanup(
        &self,
        user: UserId,
        backend: String,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            let mut entries = entries(&mut tx, user).await?;
            let entry = entries
                .iter_mut()
                .find(|e| e.backend == backend && e.state != CleanupState::Complete)
                .ok_or_else(refused)?;
            entry.state = CleanupState::Complete;
            let all = entries.iter().all(|e| e.state == CleanupState::Complete);
            let state = if all { "complete" } else { "partially_removed" };
            sqlx::query(
                "UPDATE deleted_users SET home_cleanup = $1, home_cleanup_state = $2
                 WHERE user_id = $3",
            )
            .bind(to_json(&entries)?)
            .bind(state)
            .bind(user.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            finish(tx, events, now).await
        })
    }
}
