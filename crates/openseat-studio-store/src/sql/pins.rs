//! Host accounts of users.

use super::common::{maybe_number, number};
use super::sign_ins::still_admitted;
use super::{Engine, Record, Tx, db, finish};
use crate::model::{Allocation, IdentityPin, Proof};
use crate::repo::{Events, Pins, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::{Account, IdentitySource};
use openseat_studio_types::kubernetes::homes::KeptHome;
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

async fn pin_of(tx: &mut Tx, user: UserId, backend: &str) -> Result<Option<IdentityPin>> {
    sqlx::query(ONE)
        .bind(user.to_string())
        .bind(backend)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?
        .as_ref()
        .map(read)
        .transpose()
}

/// Writes the pin of a user who has none there.
async fn insert(tx: &mut Tx, pin: &IdentityPin) -> Result<()> {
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
    .execute(&mut **tx)
    .await;
    match made {
        Ok(_) => Ok(()),
        // The user has no pin here, so another user has the account.
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            Err(Error::of(ErrorCode::IdentityMappingConflict))
        }
        Err(e) => Err(db(e)),
    }
}

/// The allocated uid of a user. One who is deleted in the meantime is not
/// here, and gets none.
async fn uid_of(tx: &mut Tx, user: UserId) -> Result<Option<u32>> {
    let row = sqlx::query("SELECT allocated_uid FROM users WHERE id = $1")
        .bind(user.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?
        .ok_or_else(|| Error::of(ErrorCode::AccessDenied))?;
    maybe_number(&row, "allocated_uid")
}

/// Takes the next uid of the one counter of all backends. The counter only
/// rises, so that no uid is given twice, whatever became of its user or of
/// the range in the meantime.
async fn next_uid(tx: &mut Tx, user: UserId, (min, max): (u32, u32)) -> Result<u32> {
    let highest: Option<i64> = sqlx::query_scalar("SELECT highest_uid FROM allocated_uid_counter")
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?;
    let next = highest.map_or(i64::from(min), |h| i64::from(min).max(h.saturating_add(1)));
    let uid = u32::try_from(next)
        .ok()
        .filter(|uid| *uid <= max)
        .ok_or_else(|| Error::of(ErrorCode::IdentityAllocationExhausted))?;
    sqlx::query(
        "INSERT INTO allocated_uid_counter (one, highest_uid) VALUES (1, $1)
         ON CONFLICT (one) DO UPDATE SET highest_uid = excluded.highest_uid",
    )
    .bind(next)
    .execute(&mut **tx)
    .await
    .map_err(db)?;
    sqlx::query("UPDATE users SET allocated_uid = $1, row_version = row_version + 1 WHERE id = $2")
        .bind(next)
        .bind(user.to_string())
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    Ok(uid)
}

impl Pins for Engine {
    fn kept_home(&self, user: UserId, backend: String) -> BoxFuture<'_, Result<Option<KeptHome>>> {
        Box::pin(async move {
            let row = sqlx::query(ONE)
                .bind(user.to_string())
                .bind(backend)
                .fetch_optional(&self.readers())
                .await
                .map_err(db)?;
            let Some(row) = row else { return Ok(None) };
            let claim: Option<String> = row.try_get("home_claim").map_err(db)?;
            let volume = row.try_get("home_volume").map_err(db)?;
            Ok(claim.map(|claim| KeptHome { claim, volume }))
        })
    }

    fn keep_home(
        &self,
        user: UserId,
        backend: String,
        home: KeptHome,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin_under_lease().await?;
            sqlx::query(
                "UPDATE identity_pins SET home_claim = $1, home_volume = $2
                 WHERE user_id = $3 AND backend = $4",
            )
            .bind(home.claim)
            .bind(home.volume)
            .bind(user.to_string())
            .bind(backend)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            tx.commit().await.map_err(db)
        })
    }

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
            if let Some(there) = pin_of(&mut tx, pin.user_id, &pin.backend).await? {
                return if there.account == pin.account {
                    Ok(there)
                } else {
                    Err(Error::of(ErrorCode::IdentityChanged))
                };
            }
            insert(&mut tx, &pin).await?;
            finish(tx, events, now).await?;
            Ok(pin)
        })
    }

    /// Everything that gives a uid away is in the one transaction: a uid is
    /// counted exactly where a pin has it.
    fn allocate_identity(
        &self,
        want: Allocation,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<IdentityPin>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            if let Some(there) = pin_of(&mut tx, want.user_id, &want.backend).await? {
                // A pin from before the backend was changed to this mode.
                return if there.source == IdentitySource::Allocated {
                    Ok(there)
                } else {
                    Err(Error::of(ErrorCode::IdentityChanged))
                };
            }
            let uid = match uid_of(&mut tx, want.user_id).await? {
                Some(uid) => uid,
                None => next_uid(&mut tx, want.user_id, want.range).await?,
            };
            let pin = IdentityPin {
                user_id: want.user_id,
                backend: want.backend,
                account: Account {
                    uid,
                    gid: uid,
                    name: want.name.unwrap_or_else(|| format!("u{uid}")),
                },
                source: IdentitySource::Allocated,
                pinned_at: now,
            };
            insert(&mut tx, &pin).await?;
            let events = events
                .into_iter()
                .map(|event| event.with_account(&pin.account))
                .collect();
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
            let Some(pin) = pin_of(&mut tx, user, &backend).await? else {
                return Ok(false);
            };
            sqlx::query("DELETE FROM identity_pins WHERE user_id = $1 AND backend = $2")
                .bind(user.to_string())
                .bind(backend)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            if pin.source == IdentitySource::Allocated {
                // The next start takes a new uid. Where the user has a newer
                // one already, from a backend cleared before, it stays.
                sqlx::query(
                    "UPDATE users SET allocated_uid = NULL, row_version = row_version + 1
                     WHERE id = $1 AND allocated_uid = $2",
                )
                .bind(user.to_string())
                .bind(i64::from(pin.account.uid))
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            }
            finish(tx, events, now).await?;
            Ok(true)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Dir, NOW, TTL};
    use super::*;
    use crate::model::{LoginIdentity, User};
    use crate::repo::{Installation, Users};
    use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
    use openseat_studio_types::id::{InstanceId, LoginIdentityId};
    use openseat_studio_types::identity::SignInMethod;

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

    /// The first and the last uid of these tests.
    const RANGE: (u32, u32) = (2_100_000_000, 2_100_000_002);

    async fn add_user(store: &Engine, name: &str) -> UserId {
        let user = User {
            id: UserId::new(),
            name: name.into(),
            display_name: None,
            disabled_at: None,
            external_groups: Vec::new(),
            groups_at: None,
            allocated_uid: None,
            created_at: NOW,
            row_version: 1,
            administrator: false,
        };
        let identity = LoginIdentity {
            id: LoginIdentityId::new(),
            user_id: user.id,
            method: SignInMethod::Local,
            account_key: name.into(),
            posix_name_proposals: Vec::new(),
            password_hash: None,
            one_time_expires_at: None,
        };
        let id = user.id;
        store
            .create_user(user, identity, None, vec![], NOW)
            .await
            .unwrap();
        id
    }

    fn want(user: UserId, backend: &str, name: Option<&str>) -> Allocation {
        Allocation {
            user_id: user,
            backend: backend.into(),
            name: name.map(Into::into),
            range: RANGE,
        }
    }

    async fn allocate(store: &Engine, want: Allocation) -> Result<IdentityPin> {
        store
            .allocate_identity(want, event(AuditKind::IdentityPinned), NOW)
            .await
    }

    /// HOME-02: what is known of a home stands beside the pin and goes with it,
    /// which is the word of an administrator for a new one.
    #[tokio::test]
    async fn a_home_is_known_until_the_pin_is_cleared() {
        let Some(dir) = Dir::ready() else { return };
        let store = dir.open().await.unwrap();
        store.take_lease(InstanceId::new(), TTL, NOW).await.unwrap();
        let ana = add_user(&store, "ana").await;
        let kept = || store.kept_home(ana, "k8s".into());
        let keep = |volume: Option<&str>| {
            let home = KeptHome {
                claim: "a-uid".into(),
                volume: volume.map(Into::into),
            };
            (home.clone(), store.keep_home(ana, "k8s".into(), home))
        };
        // Without a pin there is nobody to keep it for.
        keep(None).1.await.unwrap();
        assert_eq!(kept().await.unwrap(), None);
        allocate(&store, want(ana, "k8s", None)).await.unwrap();
        allocate(&store, want(ana, "k8s-2", None)).await.unwrap();
        assert_eq!(kept().await.unwrap(), None);
        for volume in [None, Some("pvc-1")] {
            let (home, done) = keep(volume);
            done.await.unwrap();
            assert_eq!(kept().await.unwrap(), Some(home));
        }
        let other = store.kept_home(ana, "k8s-2".into()).await.unwrap();
        assert_eq!(other, None);
        // A start that confirms the pin forgets nothing.
        allocate(&store, want(ana, "k8s", None)).await.unwrap();
        assert!(kept().await.unwrap().is_some());
        store
            .clear_pin(ana, "k8s".into(), None, vec![], NOW)
            .await
            .unwrap();
        allocate(&store, want(ana, "k8s", None)).await.unwrap();
        assert_eq!(kept().await.unwrap(), None);
        store.close().await;
    }

    async fn delete(store: &Engine, user: UserId) {
        let grace = std::time::Duration::from_secs(60);
        store
            .delete_user(user, Actor::ANONYMOUS, grace.into(), None, vec![], NOW)
            .await
            .unwrap();
    }

    fn numbers(pin: &IdentityPin) -> (u32, u32, &str) {
        (pin.account.uid, pin.account.gid, &pin.account.name)
    }

    /// AT-IDEN-06-1, AT-IDEN-06-3, AT-IDEN-06-4, AT-IDEN-01-5, AT-IDEN-08-4
    /// and NT-KUBE-02b.
    #[tokio::test]
    async fn an_allocated_uid_is_given_once_and_never_again() {
        let Some(dir) = Dir::ready() else { return };
        let store = dir.open().await.unwrap();
        let ana = add_user(&store, "ana").await;
        let first = allocate(&store, want(ana, "k8s", None)).await.unwrap();
        assert_eq!(
            numbers(&first),
            (2_100_000_000, 2_100_000_000, "u2100000000")
        );
        assert_eq!(first.source, IdentitySource::Allocated);
        assert_eq!(events(&store).await, 1);
        let detail: String = sqlx::query_scalar("SELECT detail FROM audit_events")
            .fetch_one(&store.readers())
            .await
            .unwrap();
        let detail: serde_json::Value = serde_json::from_str(&detail).unwrap();
        assert_eq!(
            detail,
            serde_json::json!({"uid": 2_100_000_000_u32, "gid": 2_100_000_000_u32, "name": "u2100000000"})
        );
        // The pin stands, whatever the name of the user has become.
        let again = allocate(&store, want(ana, "k8s", Some("ana"))).await;
        assert_eq!(again.unwrap(), first);
        // The number is the same in another cluster, for the volumes to agree.
        let second = allocate(&store, want(ana, "k8s-2", None)).await.unwrap();
        assert_eq!(second.account, first.account);
        assert_eq!(events(&store).await, 2);
        let user = store.user(ana).await.unwrap().unwrap();
        assert_eq!(user.allocated_uid, Some(2_100_000_000));
        assert_eq!(user.row_version, 2);

        delete(&store, ana).await;
        let gone = store.deleted_user(ana).await.unwrap().unwrap();
        assert_eq!(gone.allocated_uid, Some(2_100_000_000));
        let code = async |w| allocate(&store, w).await.unwrap_err().code;
        assert_eq!(
            code(want(ana, "k8s", None)).await,
            ErrorCode::AccessDenied,
            "a deleted user gets nothing"
        );
        // The same name is another person.
        let ana = add_user(&store, "ana").await;
        let new = allocate(&store, want(ana, "k8s", Some("ana"))).await;
        assert_eq!(
            numbers(&new.unwrap()),
            (2_100_000_001, 2_100_000_001, "ana")
        );
        let ben = add_user(&store, "ben").await;
        // A name that somebody has there takes no number.
        assert_eq!(
            code(want(ben, "k8s", Some("ana"))).await,
            ErrorCode::IdentityMappingConflict
        );
        allocate(&store, want(ben, "k8s-2", None)).await.unwrap();
        delete(&store, ben).await;
        let kai = add_user(&store, "kai").await;
        assert_eq!(
            code(want(kai, "k8s", None)).await,
            ErrorCode::IdentityAllocationExhausted
        );
        assert_eq!(store.pin(kai, "k8s".into()).await.unwrap(), None);
        assert_eq!(store.user(kai).await.unwrap().unwrap().allocated_uid, None);
        let mut wider = want(kai, "k8s", None);
        wider.range.1 += 1;
        let pin = allocate(&store, wider).await.unwrap();
        assert_eq!(pin.account.uid, 2_100_000_003);
        store.close().await;
    }

    /// AT-IDEN-06-1, the variant with two starts at once.
    #[tokio::test]
    async fn first_starts_at_once_take_one_uid_each_person() {
        let Some(dir) = Dir::ready() else { return };
        let store = dir.open().await.unwrap();
        let ana = add_user(&store, "ana").await;
        let ben = add_user(&store, "ben").await;
        let (a, b, c) = tokio::join!(
            allocate(&store, want(ana, "k8s", None)),
            allocate(&store, want(ana, "k8s", None)),
            allocate(&store, want(ben, "k8s", None)),
        );
        let (a, b, c) = (a.unwrap(), b.unwrap(), c.unwrap());
        assert_eq!(a, b);
        let mut uids = [a.account.uid, c.account.uid];
        uids.sort_unstable();
        assert_eq!(uids, [2_100_000_000, 2_100_000_001]);
        assert_eq!(events(&store).await, 2);
        store.close().await;
    }

    /// SIGN-12: clearing gives a new uid, and a pin from another mode of the
    /// backend is never read as an allocated one.
    #[tokio::test]
    async fn a_cleared_or_a_foreign_pin_gives_no_old_uid() {
        let Some(dir) = Dir::ready() else { return };
        let store = dir.open().await.unwrap();
        let ana = add_user(&store, "ana").await;
        let old = allocate(&store, want(ana, "k8s", None)).await.unwrap();
        allocate(&store, want(ana, "k8s-2", None)).await.unwrap();
        let clear = |backend: &str| {
            store.clear_pin(
                ana,
                backend.into(),
                None,
                event(AuditKind::IdentityPinCleared),
                NOW,
            )
        };
        assert!(clear("k8s").await.unwrap());
        let new = allocate(&store, want(ana, "k8s", None)).await.unwrap();
        assert_eq!(new.account.uid, old.account.uid + 1);
        // The other backend keeps its files and its pin.
        let other = store.pin(ana, "k8s-2".into()).await.unwrap().unwrap();
        assert_eq!(other.account, old.account);

        store
            .pin_identity(pin(ana, "was-host", 1001, "ana"), vec![], NOW)
            .await
            .unwrap();
        let error = allocate(&store, want(ana, "was-host", None)).await;
        assert_eq!(error.unwrap_err().code, ErrorCode::IdentityChanged);
        // The pin of a host account says nothing about the allocated uid.
        assert!(clear("was-host").await.unwrap());
        let user = store.user(ana).await.unwrap().unwrap();
        assert_eq!(user.allocated_uid, Some(new.account.uid));
        store.close().await;
    }
}
