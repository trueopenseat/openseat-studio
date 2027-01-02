//! What a restore changes in the backup before anybody serves it (OPS-04,
//! DL-307): nothing that was ended comes back to life.

use super::common::lease_of;
use super::sessions::end_sessions_of;
use super::users::{add_tombstone, erase, tombstone_of};
use super::{Connection, Record, audit, db};
use crate::repo::{Events, unavailable};
use crate::restore::rows::{Cell, Column, Kind, quoted};
use crate::restore::{Account, Accounted, Counts, OldPin, Order, Replaced};
use openseat_studio_types::Handle;
use openseat_studio_types::Timestamp;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::Result;
use openseat_studio_types::id::{InstallationId, InstanceId, SessionId, UserId};
use sqlx::{AssertSqlSafe, Row};
use std::collections::HashMap;

/// Reads what a store says of what was taken away. It names only columns that
/// every release has (DATA-03).
pub(super) async fn read_replaced(tx: &mut Connection) -> Result<Replaced> {
    let all = async |tx: &mut Connection, sql: &'static str| -> Result<Vec<Record>> {
        sqlx::query(sql).fetch_all(tx).await.map_err(db)
    };
    let id: String = sqlx::query_scalar("SELECT installation_id FROM meta")
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    let lease = all(
        tx,
        "SELECT holder, epoch, acquired_at, expires_at FROM leases",
    )
    .await?;
    let lease = lease.first().map(lease_of).transpose()?;
    let highest = highest_uid(tx).await?;
    let tombstones = all(tx, "SELECT * FROM deleted_users").await?;
    let users = all(tx, "SELECT id, disabled_at FROM users").await?;
    let roles = all(tx, "SELECT user_id, role FROM user_roles").await?;
    let identities = all(
        tx,
        "SELECT user_id, method, account_key, password_hash, one_time_expires_at
         FROM login_identities",
    )
    .await?;
    let agents: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM agent_credentials
         WHERE revoked_at IS NOT NULL OR replaced_by IS NOT NULL",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(db)?;
    let uids = all(
        tx,
        "SELECT id, allocated_uid FROM users WHERE allocated_uid IS NOT NULL",
    )
    .await?;
    let pins = all(tx, "SELECT * FROM identity_pins").await?;
    // The rows count too: a restore before this one may have left the last
    // generation there.
    let generations = all(
        tx,
        "SELECT s.id, CAST(MAX(CASE WHEN o.generation > s.generation THEN o.generation
             ELSE s.generation END) AS BIGINT)
         FROM sessions s JOIN session_objects o ON o.session_id = s.id GROUP BY s.id",
    )
    .await?;
    Ok(Replaced {
        installation: InstallationId::parse(&id).map_err(unavailable)?,
        lease_ends: lease.as_ref().map(|l| l.expires_at),
        epoch: lease.map_or(0, |l| l.epoch),
        highest_uid: highest,
        tombstones: tombstones.iter().map(tombstone_of).collect::<Result<_>>()?,
        users: users
            .iter()
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
            .collect::<sqlx::Result<_>>()
            .map_err(db)?,
        roles: roles
            .iter()
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
            .collect::<sqlx::Result<_>>()
            .map_err(db)?,
        identities: identities
            .iter()
            .map(|row| Ok((key_of(row)?, (row.try_get(3)?, row.try_get(4)?))))
            .collect::<sqlx::Result<_>>()
            .map_err(db)?,
        agents,
        uids: uids
            .iter()
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
            .collect::<sqlx::Result<_>>()
            .map_err(db)?,
        pins: pins
            .iter()
            .map(pin_of)
            .collect::<sqlx::Result<_>>()
            .map_err(db)?,
        generations: generations
            .iter()
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
            .collect::<sqlx::Result<_>>()
            .map_err(db)?,
    })
}

fn pin_of(row: &Record) -> sqlx::Result<OldPin> {
    Ok(OldPin {
        user: row.try_get("user_id")?,
        backend: row.try_get("backend")?,
        uid: row.try_get("uid")?,
        gid: row.try_get("gid")?,
        name: row.try_get("name")?,
        source: row.try_get("source")?,
        pinned_at: row.try_get("pinned_at")?,
        // A store of an older release does not have these two.
        home_claim: row.try_get("home_claim").ok().flatten(),
        home_volume: row.try_get("home_volume").ok().flatten(),
    })
}

fn key_of(row: &Record) -> sqlx::Result<(String, String, String)> {
    Ok((row.try_get(0)?, row.try_get(1)?, row.try_get(2)?))
}

async fn highest_uid(tx: &mut Connection) -> Result<i64> {
    let highest: Option<i64> = sqlx::query_scalar("SELECT highest_uid FROM allocated_uid_counter")
        .fetch_optional(tx)
        .await
        .map_err(db)?;
    Ok(highest.unwrap_or(0))
}

/// How much of what a restore ends is live.
pub(super) async fn count(tx: &mut Connection, now: Timestamp) -> Result<Counts> {
    let mut live = async |sql: &'static str| -> Result<i64> {
        sqlx::query_scalar(sql)
            .bind(now.millis())
            .fetch_one(&mut *tx)
            .await
            .map_err(db)
    };
    Ok(Counts {
        sign_in_sessions: live(
            "SELECT COUNT(*) FROM sign_in_sessions WHERE ended_at IS NULL AND expires_at > $1",
        )
        .await?,
        tokens: live(
            "SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL AND expires_at > $1",
        )
        .await?,
        port_grants: live(
            "SELECT COUNT(*) FROM port_grants
             WHERE state = 'live' AND (expires_at IS NULL OR expires_at > $1)",
        )
        .await?,
        // No table holds one yet; the test of the tables below names it when
        // there is one.
        repository_credentials: 0,
    })
}

/// The enabled users, by name.
#[allow(
    dead_code,
    reason = "a dry run asks the store in memory, which is SQLite"
)]
pub(super) async fn accounts(tx: &mut Connection) -> Result<Vec<Account>> {
    let users = sqlx::query(
        "SELECT u.id, u.name, (SELECT COUNT(*) FROM user_roles r
             WHERE r.user_id = u.id AND r.role = 'administrator') AS administrator
         FROM users u WHERE u.disabled_at IS NULL ORDER BY u.name",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(db)?;
    let identities = sqlx::query(
        "SELECT user_id, method, account_key, password_hash FROM login_identities
         ORDER BY method, account_key",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(db)?;
    let mut of: HashMap<String, (Vec<String>, bool)> = HashMap::new();
    for row in &identities {
        let (user, method, key) = key_of(row).map_err(db)?;
        let hash: Option<String> = row.try_get(3).map_err(db)?;
        let entry = of.entry(user).or_default();
        entry.0.push(format!("{method} {key}"));
        entry.1 |= hash.is_some();
    }
    let account = |row: &Record| -> sqlx::Result<Account> {
        let (login_identities, local_password) = of
            .remove(&row.try_get::<String, _>("id")?)
            .unwrap_or_default();
        Ok(Account {
            name: row.try_get("name")?,
            administrator: row.try_get::<i64, _>("administrator")? > 0,
            login_identities,
            local_password,
        })
    };
    users
        .iter()
        .map(account)
        .collect::<sqlx::Result<_>>()
        .map_err(db)
}

/// What [`apply`] did.
pub(super) struct Applied {
    pub(super) ended: Counts,
    pub(super) set_back: Vec<String>,
    pub(super) warnings: Vec<String>,
    pub(super) administrator_left: bool,
}

/// Applies the rules in the transaction of the caller, and writes
/// `restore.completed` last.
pub(super) async fn apply(
    tx: &mut Connection,
    replaced: Option<&Replaced>,
    order: &Order,
    backup: &crate::backup::Manifest,
    schema: i64,
    now: Timestamp,
) -> Result<Applied> {
    let ended = count(tx, now).await?;
    let kept = replaced.map_or(0, |r| r.highest_uid);
    let highest = highest_uid(tx)
        .await?
        .max(kept)
        .max(order.floor.map_or(0, i64::from));
    if highest > 0 {
        sqlx::query(
            "INSERT INTO allocated_uid_counter (one, highest_uid) VALUES (1, $1)
             ON CONFLICT (one) DO UPDATE SET highest_uid = excluded.highest_uid",
        )
        .bind(highest)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    }
    end_everything(tx, now).await?;
    let mut events = Vec::new();
    let mut set_back = match replaced {
        Some(replaced) => set_back(tx, replaced, &mut events, now).await?,
        None => Vec::new(),
    };
    let accounted = match replaced {
        Some(replaced) => take_accounts(tx, replaced).await?,
        None => Accounted::default(),
    };
    set_back.extend(accounted.taken_over);
    set_back.sort();
    use_up(tx, replaced, &order.generations, now).await?;
    end_lease(tx, replaced.map_or(0, |r| r.epoch)).await?;
    let administrators: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_roles r JOIN users u ON u.id = r.user_id
         WHERE r.role = 'administrator' AND u.disabled_at IS NULL",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(db)?;
    events.push(
        NewAuditEvent::new(
            AuditKind::RestoreCompleted,
            Actor::ANONYMOUS,
            Outcome::Success,
        )
        .with("via", "command")
        .with("backup_created_at", backup.created_at.to_string())
        .with("schema_version_from", backup.schema_version)
        .with("schema_version_to", schema)
        .with("orphan_count", order.orphans)
        .with("sign_in_sessions_ended", ended.sign_in_sessions)
        .with("tokens_revoked", ended.tokens)
        .with("port_grants_revoked", ended.port_grants)
        .with(
            "repository_credentials_revoked",
            ended.repository_credentials,
        )
        .with("accounts_set_back", set_back.len()),
    );
    audit::append(tx, events, now).await?;
    Ok(Applied {
        ended,
        set_back,
        warnings: accounted.warnings,
        administrator_left: administrators > 0,
    })
}

/// Ends every sign-in, token, cookie and grant. What had ended before keeps
/// its time.
async fn end_everything(tx: &mut Connection, now: Timestamp) -> Result<()> {
    for sql in [
        "UPDATE sign_in_sessions SET ended_at = $1, end_reason = 'revocation'
         WHERE ended_at IS NULL",
        "UPDATE api_tokens SET revoked_at = $1 WHERE revoked_at IS NULL",
        "UPDATE content_cookies SET revoked_at = $1, revoked_cause = 'sign_in_ended'
         WHERE revoked_at IS NULL OR revoked_at > $1",
        "UPDATE port_grants SET state = 'revoked', revoked_at = $1, credential_hash = NULL
         WHERE state = 'live'",
    ] {
        sqlx::query(sql)
            .bind(now.millis())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
    }
    for sql in [
        "DELETE FROM public_link_cookies",
        "DELETE FROM device_grants",
        "DELETE FROM flow_steps",
        "DELETE FROM idempotency_keys",
        // A later test of the network may have failed.
        "DELETE FROM network_evidence",
        "UPDATE meta SET drain_opened_at = NULL",
    ] {
        sqlx::query(sql).execute(&mut *tx).await.map_err(db)?;
    }
    Ok(())
}

/// Writes the lease as one that has ended, with a number that no server which
/// has served either store has (RECN-02).
pub(super) async fn end_lease(tx: &mut Connection, epoch: i64) -> Result<i64> {
    let own: Option<i64> = sqlx::query_scalar("SELECT epoch FROM leases")
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
    let next = own.unwrap_or(0).max(epoch) + 1;
    sqlx::query(
        "INSERT INTO leases (name, holder, epoch, acquired_at, expires_at)
         VALUES ('active_instance', $1, $2, 0, 0)
         ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, epoch = excluded.epoch,
             acquired_at = 0, expires_at = 0",
    )
    .bind(InstanceId::new().to_string())
    .bind(next)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    Ok(next)
}

/// Removes once more what people lost in the replaced store after the backup,
/// and gives a line for each change. Nothing is added.
async fn set_back(
    tx: &mut Connection,
    replaced: &Replaced,
    events: &mut Events,
    now: Timestamp,
) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    let users = sqlx::query("SELECT id, name, disabled_at FROM users ORDER BY name")
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
    let mut names = HashMap::new();
    for row in &users {
        let id: String = row.try_get("id").map_err(db)?;
        let name: String = row.try_get("name").map_err(db)?;
        let disabled: Option<i64> = row.try_get("disabled_at").map_err(db)?;
        names.insert(id, (name, disabled));
    }
    for tombstone in &replaced.tombstones {
        let id = tombstone.user_id.to_string();
        let known: Option<String> =
            sqlx::query_scalar("SELECT user_id FROM deleted_users WHERE user_id = $1")
                .bind(&id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        if known.is_some() {
            continue;
        }
        if let Some((name, _)) = names.remove(&id) {
            erase(tx, tombstone.user_id, Actor::ANONYMOUS, events, now).await?;
            lines.push(format!("{name}: deleted again"));
        }
        add_tombstone(tx, tombstone).await?;
    }
    for (id, (name, disabled)) in &names {
        if disabled.is_some() || !matches!(replaced.users.get(id), Some(Some(_))) {
            continue;
        }
        sqlx::query(
            "UPDATE users SET disabled_at = $1, row_version = row_version + 1 WHERE id = $2",
        )
        .bind(now.millis())
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let user = UserId::parse(id).map_err(unavailable)?;
        events.extend(end_sessions_of(tx, user, Actor::ANONYMOUS, now).await?);
        lines.push(format!("{name}: disabled again"));
    }
    // Of a user whom only the backup knows, nothing was taken away.
    let both = |id: &String| {
        names
            .get(id)
            .filter(|_| replaced.users.contains_key(id))
            .map(|(name, _)| name)
    };
    let roles = sqlx::query("SELECT user_id, role FROM user_roles")
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
    for row in &roles {
        let role = (
            row.try_get(0).map_err(db)?,
            row.try_get::<String, _>(1).map_err(db)?,
        );
        let Some(name) = both(&role.0).filter(|_| !replaced.roles.contains(&role)) else {
            continue;
        };
        sqlx::query("DELETE FROM user_roles WHERE user_id = $1 AND role = $2")
            .bind(&role.0)
            .bind(&role.1)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        lines.push(format!("{name}: the role {} removed again", role.1));
    }
    let identities = sqlx::query(
        "SELECT user_id, method, account_key, password_hash, one_time_expires_at, id
         FROM login_identities",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(db)?;
    for row in &identities {
        let key = key_of(row).map_err(db)?;
        let id: String = row.try_get("id").map_err(db)?;
        let Some(name) = both(&key.0) else { continue };
        let Some(password) = replaced.identities.get(&key) else {
            sqlx::query("DELETE FROM login_identities WHERE id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            lines.push(format!(
                "{name}: the sign-in {} {} removed again",
                key.1, key.2
            ));
            continue;
        };
        let own: (Option<String>, Option<i64>) =
            (row.try_get(3).map_err(db)?, row.try_get(4).map_err(db)?);
        if key.1 == "local" && own != *password {
            sqlx::query(
                "UPDATE login_identities SET password_hash = $1, one_time_expires_at = $2
                 WHERE id = $3",
            )
            .bind(&password.0)
            .bind(password.1)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            lines.push(format!(
                "{name}: the password of the replaced store taken over"
            ));
        }
    }
    for id in &replaced.agents {
        let session: Option<String> = sqlx::query_scalar(
            "UPDATE agent_credentials SET revoked_at = $1
             WHERE id = $2 AND (revoked_at IS NULL OR revoked_at > $1) RETURNING session_id",
        )
        .bind(now.millis())
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if let Some(session) = session {
            lines.push(format!(
                "session {session}: an agent credential revoked again"
            ));
        }
    }
    lines.sort();
    Ok(lines)
}

/// Gives everybody whom both stores know the uid and the accounts of the
/// replaced one, which the files in their homes have. So a uid that was given
/// after the backup stays with its person, and one that was taken away does
/// not come back.
pub(super) async fn take_accounts(tx: &mut Connection, replaced: &Replaced) -> Result<Accounted> {
    let mut done = Accounted::default();
    let users = sqlx::query("SELECT id, name, allocated_uid FROM users ORDER BY name")
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
    let mut names = HashMap::new();
    let mut changed = Vec::new();
    for row in &users {
        let id: String = row.try_get("id").map_err(db)?;
        let name: String = row.try_get("name").map_err(db)?;
        let own: Option<i64> = row.try_get("allocated_uid").map_err(db)?;
        if !replaced.users.contains_key(&id) {
            continue;
        }
        let kept = replaced.uids.get(&id).copied();
        names.insert(id.clone(), name.clone());
        if kept != own {
            changed.push((id, name, own, kept));
        }
    }
    // All go first, for one may have got what another one had.
    for (id, ..) in &changed {
        sqlx::query("UPDATE users SET allocated_uid = NULL WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
    }
    let mut without = Vec::new();
    for (id, name, own, kept) in changed {
        let Some(uid) = kept else {
            let own = own.unwrap_or_default();
            done.taken_over
                .push(format!("{name}: the uid {own} removed again"));
            continue;
        };
        let taken = sqlx::query(
            "UPDATE users SET allocated_uid = $1, row_version = row_version + 1
             WHERE id = $2 AND NOT EXISTS (SELECT 1 FROM users WHERE allocated_uid = $1)",
        )
        .bind(uid)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if taken.rows_affected() == 0 {
            done.warnings.push(format!(
                "{name} had the uid {uid}, and the backup gives it to somebody else. {name} gets \
                 another one and cannot open the own home before its files belong to that one."
            ));
            without.push(id);
            continue;
        }
        done.taken_over.push(match own {
            Some(own) => format!("{name}: the uid {uid} in the place of {own}"),
            None => format!("{name}: the uid {uid} taken over"),
        });
    }
    let own = sqlx::query("SELECT * FROM identity_pins")
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
    let own = own.iter().map(pin_of).collect::<sqlx::Result<Vec<_>>>();
    let own = own.map_err(db)?;
    let same = |a: &OldPin, b: &OldPin| {
        (&a.user, &a.backend, a.uid, a.gid, &a.name, &a.source)
            == (&b.user, &b.backend, b.uid, b.gid, &b.name, &b.source)
    };
    let told = |pin: &OldPin, what: &str| {
        let name = &names[&pin.user];
        let (account, uid, backend) = (&pin.name, pin.uid, &pin.backend);
        format!("{name}: the account {account} ({uid}) on {backend} {what}")
    };
    for pin in own.iter().filter(|pin| names.contains_key(&pin.user)) {
        sqlx::query("DELETE FROM identity_pins WHERE user_id = $1 AND backend = $2")
            .bind(&pin.user)
            .bind(&pin.backend)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        if !replaced.pins.iter().any(|kept| same(kept, pin)) {
            done.taken_over.push(told(pin, "removed again"));
        }
    }
    let of_both = |pin: &&OldPin| names.contains_key(&pin.user) && !without.contains(&pin.user);
    for pin in replaced.pins.iter().filter(of_both) {
        let made = sqlx::query(
            "INSERT INTO identity_pins (user_id, backend, uid, gid, name, source, pinned_at,
                 home_claim, home_volume)
             SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9 WHERE NOT EXISTS (
                 SELECT 1 FROM identity_pins WHERE backend = $2 AND (uid = $3 OR name = $5))",
        )
        .bind(&pin.user)
        .bind(&pin.backend)
        .bind(pin.uid)
        .bind(pin.gid)
        .bind(&pin.name)
        .bind(&pin.source)
        .bind(pin.pinned_at)
        .bind(&pin.home_claim)
        .bind(&pin.home_volume)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if made.rows_affected() == 0 {
            let what = "is somebody else's in the backup, so it is not taken over.";
            done.warnings.push(told(pin, what));
        } else if !own.iter().any(|own| same(own, pin)) {
            done.taken_over.push(told(pin, "taken over"));
        }
    }
    done.taken_over.sort();
    Ok(done)
}

/// Writes a row for the last generation of each session that gave an object
/// its name, in the replaced store or on a backend, where the backup does not
/// know it. The next start counts from there, for no name is used twice.
async fn use_up(
    tx: &mut Connection,
    replaced: Option<&Replaced>,
    seen: &[(SessionId, u32)],
    now: Timestamp,
) -> Result<()> {
    let mut last = replaced.map_or_else(HashMap::new, |r| r.generations.clone());
    for (session, generation) in seen {
        let last = last.entry(session.to_string()).or_default();
        *last = (*last).max(i64::from(*generation));
    }
    let sessions = sqlx::query(
        "SELECT s.id, s.handle, s.backend, CAST(MAX(o.generation) AS BIGINT) AS generation
         FROM sessions s JOIN session_objects o ON o.session_id = s.id
         GROUP BY s.id, s.handle, s.backend",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(db)?;
    for row in &sessions {
        let id: String = row.try_get("id").map_err(db)?;
        let own: i64 = row.try_get("generation").map_err(db)?;
        let Some(last) = last.get(&id).copied().filter(|last| *last > own) else {
            continue;
        };
        let handle = Handle::parse(row.try_get("handle").map_err(db)?).map_err(unavailable)?;
        let name = handle.object_name(u32::try_from(last).map_err(unavailable)?);
        sqlx::query(
            "INSERT INTO session_objects (session_id, generation, backend, object_name, needs,
                 status, created_at, removed_at)
             VALUES ($1, $2, $3, $4, '[]', 'removed', $5, $5)",
        )
        .bind(id)
        .bind(last)
        .bind(row.try_get::<String, _>("backend").map_err(db)?)
        .bind(name.as_str())
        .bind(now.millis())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    }
    Ok(())
}

/// Writes rows of another store into a table of the same columns.
pub(super) async fn fill(
    tx: &mut Connection,
    table: &str,
    columns: &[Column],
    rows: &[Vec<Cell>],
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut number = 0;
    let mut groups = Vec::with_capacity(rows.len());
    for _ in rows {
        let places = columns.iter().map(|column| {
            number += 1;
            match column.kind {
                Kind::Number => format!("CAST(${number} AS BIGINT)"),
                _ => format!("${number}"),
            }
        });
        groups.push(format!("({})", places.collect::<Vec<_>>().join(", ")));
    }
    let names: Vec<_> = columns.iter().map(|c| quoted(&c.name)).collect();
    let sql = format!(
        "INSERT INTO {} ({}) VALUES {}",
        quoted(table),
        names.join(", "),
        groups.join(", ")
    );
    // The names are in quotes, and every value is bound.
    let mut query = sqlx::query(AssertSqlSafe(sql)).persistent(false);
    for row in rows {
        for (cell, column) in row.iter().zip(columns) {
            query = match (cell, column.kind) {
                (Cell::Null, Kind::Number) => query.bind(None::<i64>),
                (Cell::Null, Kind::Text) => query.bind(None::<String>),
                (Cell::Null, Kind::Bytes) => query.bind(None::<Vec<u8>>),
                (Cell::Number(value), _) => query.bind(*value),
                (Cell::Text(value), _) => query.bind(value.clone()),
                (Cell::Bytes(value), _) => query.bind(value.clone()),
            };
        }
    }
    query.execute(tx).await.map(drop).map_err(db)
}

#[cfg(test)]
#[path = "restore_tests.rs"]
mod tests;
