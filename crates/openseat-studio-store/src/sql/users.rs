//! Users and their login identities.

use super::common::maybe_number;
use super::sessions::end_sessions_of;
use super::sign_ins::{end_live_sign_ins, still_admitted, use_step_in};
use super::tokens::revoke_live_tokens;
use super::{Connection, Database, Engine, Record, Tx, db, dialect, finish};
use crate::model::{
    CleanupState, DeletedUser, Grace, HomeCleanup, LastSession, LoginIdentity, NewPassword, Page,
    PasswordChange, Proof, Shown, User, UserChange,
};
use crate::repo::{Events, Users, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::audit::{Actor, ActorKind};
use openseat_studio_types::authz::Role;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{LoginIdentityId, SessionId, UserId};
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::launcher::BoxFuture;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sqlx::Row;

/// A column of a row.
pub(super) fn get<'r, T>(row: &'r Record, name: &str) -> Result<T>
where
    T: sqlx::Decode<'r, Database> + sqlx::Type<Database>,
{
    row.try_get(name).map_err(db)
}

/// A time that may be absent.
pub(super) fn time(row: &Record, name: &str) -> Result<Option<Timestamp>> {
    Ok(get::<Option<i64>>(row, name)?.map(Timestamp::from_millis))
}

/// A time that every row has.
pub(super) fn must_time(row: &Record, name: &str) -> Result<Timestamp> {
    get(row, name).map(Timestamp::from_millis)
}

/// A column with JSON text.
pub(super) fn json<T: DeserializeOwned>(row: &Record, name: &str) -> Result<T> {
    serde_json::from_str(get(row, name)?).map_err(unavailable)
}

/// The JSON text of a value.
pub(super) fn to_json<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(unavailable)
}

/// A column that holds one word of a closed set.
pub(super) fn word<T: DeserializeOwned>(row: &Record, name: &str) -> Result<T> {
    serde_json::from_value(Value::String(get(row, name)?)).map_err(unavailable)
}

/// Whether a statement failed because a unique key is taken.
pub(super) fn is_taken(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
}

macro_rules! select_user {
    ($rest:literal) => {
        concat!(
            "SELECT u.*, EXISTS (SELECT 1 FROM user_roles r
                 WHERE r.user_id = u.id AND r.role = 'administrator') AS administrator
             FROM users u ",
            $rest
        )
    };
}

fn user(row: &Record) -> Result<User> {
    Ok(User {
        id: UserId::parse(get(row, "id")?).map_err(unavailable)?,
        name: get(row, "name")?,
        display_name: get(row, "display_name")?,
        disabled_at: time(row, "disabled_at")?,
        external_groups: json(row, "external_groups")?,
        groups_at: time(row, "groups_at")?,
        allocated_uid: maybe_number(row, "allocated_uid")?,
        created_at: must_time(row, "created_at")?,
        row_version: get(row, "row_version")?,
        administrator: get(row, "administrator")?,
    })
}

/// A user, read by a connection that may be inside a transaction.
pub(super) async fn user_by_id(db_: &mut Connection, id: UserId) -> Result<Option<User>> {
    sqlx::query(select_user!("WHERE u.id = $1"))
        .bind(id.to_string())
        .fetch_optional(db_)
        .await
        .map_err(db)?
        .as_ref()
        .map(user)
        .transpose()
}

pub(super) fn identity(row: &Record) -> Result<LoginIdentity> {
    Ok(LoginIdentity {
        id: LoginIdentityId::parse(get(row, "id")?).map_err(unavailable)?,
        user_id: UserId::parse(get(row, "user_id")?).map_err(unavailable)?,
        method: word(row, "method")?,
        account_key: get(row, "account_key")?,
        posix_name_proposals: json(row, "posix_name_proposals")?,
        password_hash: get(row, "password_hash")?,
        one_time_expires_at: time(row, "one_time_expires_at")?,
    })
}

async fn add_identity(tx: &mut Connection, new: &LoginIdentity) -> Result<()> {
    sqlx::query(
        "INSERT INTO login_identities (id, user_id, method, account_key, posix_name_proposals,
             password_hash, one_time_expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(new.id.to_string())
    .bind(new.user_id.to_string())
    .bind(new.method.as_str())
    .bind(&new.account_key)
    .bind(to_json(&new.posix_name_proposals)?)
    .bind(&new.password_hash)
    .bind(new.one_time_expires_at.map(Timestamp::millis))
    .execute(tx)
    .await
    .map(drop)
    .map_err(|e| {
        if is_taken(&e) {
            Error::of(ErrorCode::UserIdentityTaken)
        } else {
            db(e)
        }
    })
}

/// The user that a change is about, or why there is none.
async fn present(tx: &mut Connection, id: UserId) -> Result<User> {
    if let Some(user) = user_by_id(&mut *tx, id).await? {
        return Ok(user);
    }
    let deleted: Option<i64> =
        sqlx::query_scalar("SELECT deleted_at FROM deleted_users WHERE user_id = $1")
            .bind(id.to_string())
            .fetch_optional(tx)
            .await
            .map_err(db)?;
    Err(match deleted {
        Some(_) => Error::of(ErrorCode::UserDeleted),
        None => Error::new(ErrorCode::RequestInvalid, "There is no such user."),
    })
}

/// Refuses a change after which no enabled user holds the role by hand
/// (SIGN-15).
async fn keep_an_administrator(tx: &mut Connection) -> Result<()> {
    let left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_roles r JOIN users u ON u.id = r.user_id
         WHERE r.role = 'administrator' AND u.disabled_at IS NULL",
    )
    .fetch_one(tx)
    .await
    .map_err(db)?;
    if left == 0 {
        return Err(Error::of(ErrorCode::RoleLastAdministrator));
    }
    Ok(())
}

/// Ends the sign-in sessions and the tokens of a user who may not go on.
async fn end_access(
    tx: &mut Connection,
    user: UserId,
    events: &mut Events,
    now: Timestamp,
) -> Result<()> {
    let cause = events.first().cloned();
    end_live_sign_ins(
        &mut *tx,
        user,
        None,
        "revocation",
        cause.as_ref(),
        events,
        now,
    )
    .await?;
    revoke_live_tokens(tx, user, "administrator", cause.as_ref(), events, now).await
}

/// Sets a password and ends what the user has. It gives the events to write.
async fn store_password(
    tx: &mut Connection,
    change: PasswordChange,
    mut events: Events,
    now: Timestamp,
) -> Result<Events> {
    if let Some(step) = change.step
        && use_step_in(&mut *tx, step, now).await?.is_none()
    {
        return Err(Error::of(ErrorCode::AuthFlowInvalid));
    }
    let row = sqlx::query(
        "SELECT i.user_id, i.password_hash, u.disabled_at FROM login_identities i
         JOIN users u ON u.id = i.user_id WHERE i.id = $1 AND i.method = 'local'",
    )
    .bind(change.identity.to_string())
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?
    .ok_or_else(|| {
        Error::new(
            ErrorCode::RequestInvalid,
            "The user has no password of the Studio.",
        )
    })?;
    let stored: Option<String> = get(&row, "password_hash")?;
    if change.expected.is_some() && change.expected != stored {
        return Err(Error::of(ErrorCode::AuthInvalidCredentials));
    }
    let user = UserId::parse(get(&row, "user_id")?).map_err(unavailable)?;
    if let Some(session) = change.keep {
        let by = Proof {
            user,
            shown: Shown::SignIn(session),
            administrator: false,
        };
        still_admitted(&mut *tx, &by, now).await?;
    }
    let NewPassword {
        hash,
        one_time_expires_at,
    } = change.password;
    let chosen = one_time_expires_at.is_none();
    if chosen && time(&row, "disabled_at")?.is_some() {
        return Err(Error::of(ErrorCode::AuthNotPermitted));
    }
    sqlx::query(
        "UPDATE login_identities SET password_hash = $1, one_time_expires_at = $2 WHERE id = $3",
    )
    .bind(hash)
    .bind(one_time_expires_at.map(Timestamp::millis))
    .bind(change.identity.to_string())
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    // A step belongs to the password that opened it.
    sqlx::query(
        "DELETE FROM flow_steps
         WHERE kind = 'password_change' AND user_id = $1 AND used_at IS NULL",
    )
    .bind(user.to_string())
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    let cause = events.first().cloned();
    end_live_sign_ins(
        &mut *tx,
        user,
        change.keep,
        "revocation",
        cause.as_ref(),
        &mut events,
        now,
    )
    .await?;
    revoke_live_tokens(
        &mut *tx,
        user,
        "password_change",
        cause.as_ref(),
        &mut events,
        now,
    )
    .await?;
    Ok(events)
}

impl Users for Engine {
    fn create_user(
        &self,
        user: User,
        identity: LoginIdentity,
        by: Option<Proof>,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            if let Some(by) = &by {
                still_admitted(&mut tx, by, now).await?;
            }
            sqlx::query(
                "INSERT INTO users (id, name, display_name, disabled_at, external_groups, groups_at,
                     allocated_uid, created_at, row_version)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(user.id.to_string())
            .bind(&user.name)
            .bind(&user.display_name)
            .bind(user.disabled_at.map(Timestamp::millis))
            .bind(to_json(&user.external_groups)?)
            .bind(user.groups_at.map(Timestamp::millis))
            .bind(user.allocated_uid.map(i64::from))
            .bind(user.created_at.millis())
            .bind(user.row_version)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                if is_taken(&e) {
                    Error::new(ErrorCode::RequestInvalid, "Another user has this name.")
                } else {
                    db(e)
                }
            })?;
            add_identity(&mut tx, &identity).await?;
            if user.administrator {
                grant(&mut tx, user.id).await?;
            }
            finish(tx, events, now).await
        })
    }

    fn user(&self, id: UserId) -> BoxFuture<'_, Result<Option<User>>> {
        Box::pin(async move {
            let mut reader = self.readers().acquire().await.map_err(db)?;
            user_by_id(&mut reader, id).await
        })
    }

    fn user_of_identity(
        &self,
        method: SignInMethod,
        account_key: String,
    ) -> BoxFuture<'_, Result<Option<(User, LoginIdentity)>>> {
        Box::pin(async move {
            let mut reader = self.snapshot().await?;
            let found = sqlx::query(
                "SELECT * FROM login_identities WHERE method = $1 AND account_key = $2",
            )
            .bind(method.as_str())
            .bind(account_key)
            .fetch_optional(&mut *reader)
            .await
            .map_err(db)?;
            let Some(found) = found.as_ref().map(identity).transpose()? else {
                return Ok(None);
            };
            let user = user_by_id(&mut reader, found.user_id).await?;
            Ok(user.map(|user| (user, found)))
        })
    }

    fn half_known(&self, method: SignInMethod, account_key: String) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            let (first, second) = account_key.split_once('|').unwrap_or((&account_key, ""));
            let found: Option<i64> = sqlx::query_scalar(dialect::HALF_OF_A_KEY)
                .bind(method.as_str())
                .bind(&account_key)
                .bind(first)
                .bind(second)
                .fetch_optional(&self.readers())
                .await
                .map_err(db)?;
            Ok(found.is_some())
        })
    }

    fn users(
        &self,
        name: Option<String>,
        disabled: Option<bool>,
        page: Page<String>,
    ) -> BoxFuture<'_, Result<Vec<User>>> {
        Box::pin(async move {
            sqlx::query(select_user!(
                "WHERE ($1 IS NULL OR u.name = $1)
                   AND ($2 IS NULL OR (u.disabled_at IS NOT NULL) = $2)
                   AND ($3 IS NULL OR u.name > $3)
                 ORDER BY u.name LIMIT $4"
            ))
            .bind(name)
            .bind(disabled)
            .bind(page.after)
            .bind(i64::from(page.limit))
            .fetch_all(&self.readers())
            .await
            .map_err(db)?
            .iter()
            .map(self::user)
            .collect()
        })
    }

    fn login_identities(&self, user: UserId) -> BoxFuture<'_, Result<Vec<LoginIdentity>>> {
        Box::pin(async move {
            sqlx::query("SELECT * FROM login_identities WHERE user_id = $1 ORDER BY id")
                .bind(user.to_string())
                .fetch_all(&self.readers())
                .await
                .map_err(db)?
                .iter()
                .map(identity)
                .collect()
        })
    }

    fn change_user(
        &self,
        id: UserId,
        row_versions: Option<Vec<i64>>,
        change: UserChange,
        by: Option<Proof>,
        mut events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<User>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            if let Some(by) = &by {
                still_admitted(&mut tx, by, now).await?;
            }
            let before = present(&mut tx, id).await?;
            if row_versions.is_some_and(|v| !v.contains(&before.row_version)) {
                return Err(Error::of(ErrorCode::RequestPreconditionFailed));
            }
            let changes = match &change {
                UserChange::DisplayName(name) => *name != before.display_name,
                UserChange::Disable { .. } => before.disabled_at.is_none(),
                UserChange::Enable => before.disabled_at.is_some(),
                UserChange::GrantAdministrator => !before.administrator,
                UserChange::RevokeAdministrator { .. } => before.administrator,
            };
            if !changes {
                return Ok(before);
            }
            let after = UserUpdate {
                display_name: match &change {
                    UserChange::DisplayName(name) => name.clone(),
                    _ => before.display_name.clone(),
                },
                disabled_at: match &change {
                    UserChange::Disable { .. } => Some(now),
                    UserChange::Enable => None,
                    _ => before.disabled_at,
                },
            };
            sqlx::query(
                "UPDATE users SET display_name = $1, disabled_at = $2, row_version = row_version + 1
                 WHERE id = $3",
            )
            .bind(after.display_name)
            .bind(after.disabled_at.map(Timestamp::millis))
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            match change {
                UserChange::Disable { mapped } => {
                    end_access(&mut tx, id, &mut events, now).await?;
                    let actor = events.first().map_or(Actor::SYSTEM, |e| e.actor);
                    events.extend(end_sessions_of(&mut tx, id, actor, now).await?);
                    if before.administrator && !mapped {
                        keep_an_administrator(&mut tx).await?;
                    }
                }
                UserChange::GrantAdministrator => {
                    grant(&mut tx, id).await?;
                    let cause = events.first().cloned();
                    end_live_sign_ins(
                        &mut tx,
                        id,
                        None,
                        "revocation",
                        cause.as_ref(),
                        &mut events,
                        now,
                    )
                    .await?;
                }
                UserChange::RevokeAdministrator { mapped } => {
                    sqlx::query("DELETE FROM user_roles WHERE user_id = $1 AND role = $2")
                        .bind(id.to_string())
                        .bind(Role::Administrator.as_str())
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?;
                    if before.disabled_at.is_none() && !mapped {
                        keep_an_administrator(&mut tx).await?;
                    }
                    let cause = events.first().cloned();
                    end_live_sign_ins(
                        &mut tx,
                        id,
                        None,
                        "revocation",
                        cause.as_ref(),
                        &mut events,
                        now,
                    )
                    .await?;
                }
                UserChange::DisplayName(_) | UserChange::Enable => {}
            }
            let after = present(&mut tx, id).await?;
            finish(tx, events, now).await?;
            Ok(after)
        })
    }

    fn link_identity(
        &self,
        identity: LoginIdentity,
        by: Option<Proof>,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            if let Some(by) = &by {
                still_admitted(&mut tx, by, now).await?;
            }
            present(&mut tx, identity.user_id).await?;
            let holder: Option<String> = sqlx::query_scalar(
                "SELECT user_id FROM login_identities WHERE method = $1 AND account_key = $2",
            )
            .bind(identity.method.as_str())
            .bind(&identity.account_key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
            match holder {
                Some(id) if id == identity.user_id.to_string() => return Ok(()),
                Some(_) => return Err(Error::of(ErrorCode::UserIdentityTaken)),
                None => {}
            }
            add_identity(&mut tx, &identity).await?;
            raise_version(&mut tx, identity.user_id).await?;
            finish(tx, events, now).await
        })
    }

    fn unlink_identity(
        &self,
        user: UserId,
        identity: LoginIdentityId,
        by: Option<Proof>,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            if let Some(by) = &by {
                still_admitted(&mut tx, by, now).await?;
            }
            present(&mut tx, user).await?;
            let gone = sqlx::query("DELETE FROM login_identities WHERE id = $1 AND user_id = $2")
                .bind(identity.to_string())
                .bind(user.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            let left: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM login_identities WHERE user_id = $1")
                    .bind(user.to_string())
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db)?;
            if gone.rows_affected() == 0 || left == 0 {
                return Err(Error::new(
                    ErrorCode::RequestInvalid,
                    "The user does not have this login identity, or has no other.",
                ));
            }
            raise_version(&mut tx, user).await?;
            finish(tx, events, now).await
        })
    }

    fn set_password(
        &self,
        change: PasswordChange,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            let events = store_password(&mut tx, change, events, now).await?;
            finish(tx, events, now).await
        })
    }

    fn reset_password(
        &self,
        identity: LoginIdentityId,
        password: NewPassword,
        by: Option<Proof>,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            if let Some(by) = &by {
                still_admitted(&mut tx, by, now).await?;
            }
            let change = PasswordChange {
                identity,
                password,
                expected: None,
                step: None,
                keep: None,
            };
            let events = store_password(&mut tx, change, events, now).await?;
            finish(tx, events, now).await
        })
    }

    fn rehash_password(
        &self,
        identity: LoginIdentityId,
        old: String,
        new: String,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let one = sqlx::query(
                "UPDATE login_identities SET password_hash = $1 WHERE id = $2 AND password_hash = $3",
            )
            .bind(new)
            .bind(identity.to_string())
            .bind(old);
            self.change_one(one).await
        })
    }

    fn delete_user(
        &self,
        id: UserId,
        actor: Actor,
        grace: Grace,
        by: Option<Proof>,
        mut events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<DeletedUser>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            if let Some(by) = &by {
                still_admitted(&mut tx, by, now).await?;
            }
            let user = present(&mut tx, id).await?;
            let tombstone = tombstone(&mut tx, &user, actor, &grace, now).await?;
            if let Some(event) = events.first_mut() {
                let state = tombstone.home_cleanup_state.clone();
                let deadline = tombstone.home_cleanup_deadline.to_string();
                event
                    .detail
                    .insert("home_cleanup_state".to_owned(), state.into());
                event
                    .detail
                    .insert("home_cleanup_deadline".to_owned(), deadline.into());
            }
            erase(&mut tx, id, actor, &mut events, now).await?;
            if user.administrator && user.disabled_at.is_none() {
                keep_an_administrator(&mut tx).await?;
            }
            add_tombstone(&mut tx, &tombstone).await?;
            finish(tx, events, now).await?;
            Ok(tombstone)
        })
    }

    fn deleted_user(&self, id: UserId) -> BoxFuture<'_, Result<Option<DeletedUser>>> {
        Box::pin(async move {
            sqlx::query("SELECT * FROM deleted_users WHERE user_id = $1")
                .bind(id.to_string())
                .fetch_optional(&self.readers())
                .await
                .map_err(db)?
                .as_ref()
                .map(tombstone_of)
                .transpose()
        })
    }
}

pub(super) fn tombstone_of(row: &Record) -> Result<DeletedUser> {
    let actor: Option<&str> = get(row, "deleting_actor_id")?;
    let actor = actor.map(UserId::parse).transpose().map_err(unavailable)?;
    Ok(DeletedUser {
        user_id: UserId::parse(get(row, "user_id")?).map_err(unavailable)?,
        name: get(row, "name")?,
        deleted_at: must_time(row, "deleted_at")?,
        deleting_actor: Actor {
            kind: word(row, "deleting_actor_kind")?,
            id: actor,
        },
        allocated_uid: maybe_number(row, "allocated_uid")?,
        home_cleanup_state: get(row, "home_cleanup_state")?,
        home_cleanup_deadline: must_time(row, "home_cleanup_deadline")?,
        home_cleanup: json(row, "home_cleanup")?,
    })
}

struct UserUpdate {
    display_name: Option<String>,
    disabled_at: Option<Timestamp>,
}

async fn grant(tx: &mut Connection, id: UserId) -> Result<()> {
    sqlx::query("INSERT INTO user_roles (user_id, role) VALUES ($1, $2)")
        .bind(id.to_string())
        .bind(Role::Administrator.as_str())
        .execute(tx)
        .await
        .map(drop)
        .map_err(db)
}

async fn raise_version(tx: &mut Tx, id: UserId) -> Result<()> {
    sqlx::query("UPDATE users SET row_version = row_version + 1 WHERE id = $1")
        .bind(id.to_string())
        .execute(&mut **tx)
        .await
        .map(drop)
        .map_err(db)
}

/// Removes a user with everything that the user could come back with
/// (DATA-05). The caller writes the tombstone.
pub(super) async fn erase(
    tx: &mut Connection,
    id: UserId,
    actor: Actor,
    events: &mut Events,
    now: Timestamp,
) -> Result<()> {
    end_access(tx, id, events, now).await?;
    events.extend(end_sessions_of(tx, id, actor, now).await?);
    for sql in [
        "DELETE FROM user_roles WHERE user_id = $1",
        "DELETE FROM login_identities WHERE user_id = $1",
        "DELETE FROM identity_pins WHERE user_id = $1",
        "DELETE FROM flow_steps WHERE user_id = $1",
        "DELETE FROM device_grants WHERE approver_id = $1",
        "DELETE FROM idempotency_keys WHERE principal_id = $1",
        "DELETE FROM users WHERE id = $1",
    ] {
        sqlx::query(sql)
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
    }
    // Every right of the user to a session host, and every right to a
    // session of the user.
    sqlx::query(
        "UPDATE content_cookies SET revoked_at = $1, revoked_cause = 'user_deleted'
         WHERE revoked_at IS NULL AND (user_id = $2
             OR session_id IN (SELECT id FROM sessions WHERE owner_id = $2))",
    )
    .bind(now.millis())
    .bind(id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    Ok(())
}

/// What stays of a user who is deleted, with one cleanup entry for each
/// backend that has a pin or a session of the user.
async fn tombstone(
    tx: &mut Connection,
    user: &User,
    actor: Actor,
    grace: &Grace,
    now: Timestamp,
) -> Result<DeletedUser> {
    let id = user.id.to_string();
    let backends: Vec<String> = sqlx::query_scalar(
        "SELECT backend FROM identity_pins WHERE user_id = $1
         UNION SELECT backend FROM sessions WHERE owner_id = $1 ORDER BY backend",
    )
    .bind(&id)
    .fetch_all(&mut *tx)
    .await
    .map_err(db)?;
    let mut entries = Vec::with_capacity(backends.len());
    for backend in backends {
        let last = sqlx::query(
            "SELECT id, state, state_changed_at FROM sessions
             WHERE owner_id = $1 AND backend = $2 ORDER BY id DESC LIMIT 1",
        )
        .bind(&id)
        .bind(&backend)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let last_session = match last {
            None => None,
            Some(row) => {
                let state: &str = get(&row, "state")?;
                let ended = matches!(state, "stopped" | "failed" | "deleted");
                let at = must_time(&row, "state_changed_at")?;
                Some(LastSession {
                    id: SessionId::parse(get(&row, "id")?).map_err(unavailable)?,
                    ended_at: ended.then_some(at),
                })
            }
        };
        // The pins go with the user, and nothing else says which account the
        // home belongs to.
        let pin =
            sqlx::query("SELECT uid, name FROM identity_pins WHERE user_id = $1 AND backend = $2")
                .bind(&id)
                .bind(&backend)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
        let (uid, name) = match &pin {
            Some(pin) => (maybe_number(pin, "uid")?, get(pin, "name")?),
            None => (None, None),
        };
        entries.push(HomeCleanup {
            state: CleanupState::Pending,
            deadline: now.plus(grace.on(&backend)),
            backend,
            volume: None,
            last_session,
            uid,
            name,
            home_is_gone: false,
        });
    }
    let deadline = entries.iter().map(|e| e.deadline).max().unwrap_or(now);
    let state = if entries.is_empty() {
        "complete"
    } else {
        "pending"
    };
    Ok(DeletedUser {
        user_id: user.id,
        name: Some(user.name.clone()),
        deleted_at: now,
        deleting_actor: actor,
        allocated_uid: user.allocated_uid,
        home_cleanup_state: state.to_owned(),
        home_cleanup_deadline: deadline,
        home_cleanup: entries,
    })
}

pub(super) async fn add_tombstone(tx: &mut Connection, new: &DeletedUser) -> Result<()> {
    let actor_kind = match new.deleting_actor.kind {
        ActorKind::Anonymous => "anonymous",
        ActorKind::Policy => "policy",
        ActorKind::System => "system",
        ActorKind::User => "user",
    };
    sqlx::query(
        "INSERT INTO deleted_users (user_id, name, deleted_at, deleting_actor_kind,
             deleting_actor_id, allocated_uid, allocated_gid, home_cleanup_state,
             home_cleanup_deadline, home_cleanup)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(new.user_id.to_string())
    .bind(&new.name)
    .bind(new.deleted_at.millis())
    .bind(actor_kind)
    .bind(new.deleting_actor.id.map(|id| id.to_string()))
    .bind(new.allocated_uid.map(i64::from))
    // The allocated gid is the allocated uid (SIGN-12).
    .bind(new.allocated_uid.map(i64::from))
    .bind(&new.home_cleanup_state)
    .bind(new.home_cleanup_deadline.millis())
    .bind(to_json(&new.home_cleanup)?)
    .execute(tx)
    .await
    .map(drop)
    .map_err(db)
}
