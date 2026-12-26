//! Host accounts of users.

use super::common::number;
use super::sign_ins::still_admitted;
use super::{Engine, Record, db, finish};
use crate::model::{IdentityPin, Proof};
use crate::repo::{Events, Pins, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::{Account, IdentitySource};
use openseat_studio_types::launcher::BoxFuture;
use sqlx::Row;

fn read(row: &Record) -> Result<IdentityPin> {
    let source: String = row.try_get("source").map_err(db)?;
    Ok(IdentityPin {
        user_id: UserId::parse(row.try_get("user_id").map_err(db)?).map_err(unavailable)?,
        backend: row.try_get("backend").map_err(db)?,
        account: Account {
            uid: number(row, "uid")?,
            gid: number(row, "gid")?,
            name: row.try_get("name").map_err(db)?,
        },
        source: serde_json::from_value(source.into()).map_err(unavailable)?,
        pinned_at: Timestamp::from_millis(row.try_get("pinned_at").map_err(db)?),
    })
}

fn word(source: IdentitySource) -> Result<String> {
    let value = serde_json::to_value(source).map_err(unavailable)?;
    Ok(value.as_str().unwrap_or_default().to_owned())
}

const ONE: &str = "SELECT * FROM identity_pins WHERE user_id = $1 AND backend = $2";

impl Pins for Engine {
    fn pin(&self, user: UserId, backend: String) -> BoxFuture<'_, Result<Option<IdentityPin>>> {
        Box::pin(async move {
            let row = sqlx::query(ONE)
                .bind(user.to_string())
                .bind(backend)
                .fetch_optional(&self.readers())
                .await
                .map_err(db)?;
            row.as_ref().map(read).transpose()
        })
    }

    fn pins(&self, user: UserId) -> BoxFuture<'_, Result<Vec<IdentityPin>>> {
        Box::pin(async move {
            let rows =
                sqlx::query("SELECT * FROM identity_pins WHERE user_id = $1 ORDER BY backend")
                    .bind(user.to_string())
                    .fetch_all(&self.readers())
                    .await
                    .map_err(db)?;
            rows.iter().map(read).collect()
        })
    }

    /// The events are written with a new pin alone: a pin that is confirmed
    /// changes nothing.
    fn pin_identity(
        &self,
        pin: IdentityPin,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<IdentityPin>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            let there = sqlx::query(ONE)
                .bind(pin.user_id.to_string())
                .bind(&pin.backend)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
            if let Some(row) = there {
                let there = read(&row)?;
                return if there.account == pin.account {
                    Ok(there)
                } else {
                    Err(Error::of(ErrorCode::IdentityChanged))
                };
            }
            let made = sqlx::query(
                "INSERT INTO identity_pins (user_id, backend, uid, gid, name, source, pinned_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(pin.user_id.to_string())
            .bind(&pin.backend)
            .bind(i64::from(pin.account.uid))
            .bind(i64::from(pin.account.gid))
            .bind(&pin.account.name)
            .bind(word(pin.source)?)
            .bind(pin.pinned_at.millis())
            .execute(&mut *tx)
            .await;
            match made {
                Ok(_) => {}
                // The user has no pin here, so another user has the account.
                Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                    return Err(Error::of(ErrorCode::IdentityMappingConflict));
                }
                Err(e) => return Err(db(e)),
            }
            finish(tx, events, now).await?;
            Ok(pin)
        })
    }

    fn clear_pin(
        &self,
        user: UserId,
        backend: String,
        by: Option<Proof>,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            if let Some(by) = &by {
                still_admitted(&mut tx, by, now).await?;
            }
            let gone = sqlx::query("DELETE FROM identity_pins WHERE user_id = $1 AND backend = $2")
                .bind(user.to_string())
                .bind(backend)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            if gone.rows_affected() == 0 {
                return Ok(false);
            }
            finish(tx, events, now).await?;
            Ok(true)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Dir, NOW};
    use super::*;
    use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};

    fn pin(user: UserId, backend: &str, uid: u32, name: &str) -> IdentityPin {
        IdentityPin {
            user_id: user,
            backend: backend.into(),
            account: Account {
                uid,
                gid: uid,
                name: name.into(),
            },
            source: IdentitySource::Host,
            pinned_at: NOW,
        }
    }

    fn event(kind: AuditKind) -> Events {
        vec![NewAuditEvent::new(kind, Actor::SYSTEM, Outcome::Success)]
    }

    async fn events(store: &Engine) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(&store.readers())
            .await
            .unwrap()
    }

    /// AT-IDEN-01-1, AT-IDEN-01-2, AT-IDEN-01-3, AT-IDEN-03-5.
    #[tokio::test]
    async fn an_account_belongs_to_one_user_until_it_is_cleared() {
        let Some(dir) = Dir::ready() else { return };
        let store = dir.open().await.unwrap();
        let (ana, ben) = (UserId::new(), UserId::new());
        let put = |p: IdentityPin| store.pin_identity(p, event(AuditKind::IdentityPinned), NOW);
        let first = pin(ana, "host", u32::MAX - 1, "ana");
        assert_eq!(put(first.clone()).await.unwrap(), first);
        assert_eq!(events(&store).await, 1);
        // Again is a confirmation, with the time of the first one.
        let later = IdentityPin {
            pinned_at: Timestamp::from_millis(NOW.millis() + 1),
            ..first.clone()
        };
        assert_eq!(put(later).await.unwrap(), first);
        let code = async |p| put(p).await.unwrap_err().code;
        let mut gid = first.clone();
        gid.account.gid = 7;
        for changed in [
            gid,
            pin(ana, "host", 5, "ana"),
            pin(ana, "host", u32::MAX - 1, "x"),
        ] {
            assert_eq!(code(changed).await, ErrorCode::IdentityChanged);
        }
        for taken in [
            pin(ben, "host", u32::MAX - 1, "ben"),
            pin(ben, "host", 5, "ana"),
        ] {
            assert_eq!(code(taken).await, ErrorCode::IdentityMappingConflict);
        }
        assert_eq!(events(&store).await, 1);
        assert_eq!(
            store.pin(ana, "host".into()).await.unwrap(),
            Some(first.clone())
        );
        assert_eq!(store.pin(ben, "host".into()).await.unwrap(), None);
        // Another backend is another host.
        let other = pin(ben, "far", u32::MAX - 1, "ana");
        put(other.clone()).await.unwrap();
        assert_eq!(store.pins(ben).await.unwrap(), [other]);

        let clear = |user| {
            store.clear_pin(
                user,
                "host".into(),
                None,
                event(AuditKind::IdentityPinCleared),
                NOW,
            )
        };
        assert!(!clear(ben).await.unwrap());
        assert!(clear(ana).await.unwrap());
        assert!(!clear(ana).await.unwrap());
        assert_eq!(events(&store).await, 3);
        put(pin(ben, "host", u32::MAX - 1, "ben")).await.unwrap();
        store.close().await;
    }

    #[tokio::test]
    async fn two_first_starts_at_once_make_one_pin() {
        let Some(dir) = Dir::ready() else { return };
        let store = dir.open().await.unwrap();
        let (ana, ben) = (UserId::new(), UserId::new());
        let put = |user| {
            store.pin_identity(
                pin(user, "host", 1001, "ana"),
                event(AuditKind::IdentityPinned),
                NOW,
            )
        };
        let (a, b, c) = tokio::join!(put(ana), put(ana), put(ben));
        assert_eq!(a.unwrap(), b.unwrap());
        assert_eq!(c.unwrap_err().code, ErrorCode::IdentityMappingConflict);
        assert_eq!(events(&store).await, 1);
        store.close().await;
    }
}
