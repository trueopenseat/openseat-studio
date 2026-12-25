//! Rights to session hosts.

use super::{SqliteStore, db, finish};
use crate::model::{ContentAccess, ContentCookie, ContentQuery, SignInSession, User};
use crate::repo::{ContentCookies, Events, unavailable};
use openseat_studio_types::authz::Role;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::{SessionId, SignInSessionId, UserId};
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::secret::SecretHash;
use openseat_studio_types::session::{Intent, Session, SessionState};
use openseat_studio_types::{Handle, Timestamp};
use serde::de::DeserializeOwned;
use sqlx::sqlite::{SqliteConnection, SqliteRow};
use sqlx::{Row, Sqlite};

fn get<'r, T>(row: &'r SqliteRow, name: &str) -> Result<T>
where
    T: sqlx::Decode<'r, Sqlite> + sqlx::Type<Sqlite>,
{
    row.try_get(name).map_err(db)
}

fn time(row: &SqliteRow, name: &str) -> Result<Timestamp> {
    get(row, name).map(Timestamp::from_millis)
}

fn maybe_time(row: &SqliteRow, name: &str) -> Result<Option<Timestamp>> {
    Ok(get::<Option<i64>>(row, name)?.map(Timestamp::from_millis))
}

fn json<T: DeserializeOwned>(row: &SqliteRow, name: &str) -> Result<T> {
    serde_json::from_str(get(row, name)?).map_err(unavailable)
}

fn maybe_json<T: DeserializeOwned>(row: &SqliteRow, name: &str) -> Result<Option<T>> {
    get::<Option<&str>>(row, name)?
        .map(serde_json::from_str)
        .transpose()
        .map_err(unavailable)
}

/// A stored word of a closed set.
fn known<T>(found: Option<T>) -> Result<T> {
    found.ok_or_else(|| unavailable("a stored word is not known"))
}

fn cookie_of(row: &SqliteRow) -> Result<ContentCookie> {
    Ok(ContentCookie {
        id_hash: known(SecretHash::from_hex(get(row, "id_hash")?))?,
        user_id: UserId::parse(get(row, "user_id")?).map_err(unavailable)?,
        session_id: SessionId::parse(get(row, "session_id")?).map_err(unavailable)?,
        generation: get(row, "generation")?,
        sign_in_session_id: SignInSessionId::parse(get(row, "sign_in_session_id")?)
            .map_err(unavailable)?,
        created_at: time(row, "created_at")?,
        expires_at: time(row, "expires_at")?,
        revoked_at: maybe_time(row, "revoked_at")?,
        revoked_cause: get(row, "revoked_cause")?,
    })
}

fn session_of(row: &SqliteRow) -> Result<Session> {
    Ok(Session {
        id: SessionId::parse(get(row, "id")?).map_err(unavailable)?,
        handle: Handle::parse(get(row, "handle")?).map_err(unavailable)?,
        spec: json(row, "spec")?,
        state: known(SessionState::from_word(get(row, "state")?))?,
        reason: json(row, "state_reason")?,
        generation: get(row, "generation")?,
        intent: known(Intent::from_word(get(row, "intent")?))?,
        intent_at: maybe_time(row, "intent_at")?,
        intent_actor: maybe_json(row, "intent_actor")?,
        intent_attempts: get(row, "intent_attempts")?,
        intent_last_error: maybe_json(row, "intent_last_error")?,
        created_at: time(row, "created_at")?,
        state_changed_at: time(row, "state_changed_at")?,
        row_version: get(row, "row_version")?,
    })
}

fn sign_in_of(row: &SqliteRow) -> Result<SignInSession> {
    let method: &str = get(row, "method")?;
    Ok(SignInSession {
        id: SignInSessionId::parse(get(row, "id")?).map_err(unavailable)?,
        user_id: UserId::parse(get(row, "user_id")?).map_err(unavailable)?,
        method: serde_json::from_value(method.into()).map_err(unavailable)?,
        created_at: time(row, "created_at")?,
        auth_time: time(row, "auth_time")?,
        last_active_at: time(row, "last_active_at")?,
        expires_at: time(row, "expires_at")?,
        ended_at: maybe_time(row, "ended_at")?,
        end_reason: get(row, "end_reason")?,
        groups: json(row, "groups")?,
        roles: json(row, "roles")?,
    })
}

fn user_of(row: &SqliteRow) -> Result<User> {
    Ok(User {
        id: UserId::parse(get(row, "id")?).map_err(unavailable)?,
        name: get(row, "name")?,
        display_name: get(row, "display_name")?,
        disabled_at: maybe_time(row, "disabled_at")?,
        external_groups: json(row, "external_groups")?,
        groups_at: maybe_time(row, "groups_at")?,
        allocated_uid: get(row, "allocated_uid")?,
        created_at: time(row, "created_at")?,
        row_version: get(row, "row_version")?,
        administrator: get(row, "administrator")?,
    })
}

async fn row(
    tx: &mut SqliteConnection,
    sql: &'static str,
    key: String,
) -> Result<Option<SqliteRow>> {
    sqlx::query(sql)
        .bind(key)
        .fetch_optional(tx)
        .await
        .map_err(db)
}

impl SqliteStore {
    async fn access(&self, query: ContentQuery) -> Result<ContentAccess> {
        // One read transaction: the four rows are from one point in time.
        let mut tx = self.readers.begin().await.map_err(db)?;
        let session = row(
            &mut tx,
            "SELECT * FROM sessions WHERE handle = ?",
            query.handle.to_string(),
        )
        .await?
        .as_ref()
        .map(session_of)
        .transpose()?;
        let mut access = ContentAccess {
            cookie: None,
            sign_in: None,
            user: None,
            session,
        };
        let Some(hash) = query.cookie else {
            return Ok(access);
        };
        // The stage 3 forms of a cookie, for a port, are no right here.
        let found = row(
            &mut tx,
            "SELECT * FROM content_cookies WHERE id_hash = ? AND host_form = 'session'",
            hash.to_hex(),
        )
        .await?;
        let Some(cookie) = found.as_ref().map(cookie_of).transpose()? else {
            return Ok(access);
        };
        access.sign_in = row(
            &mut tx,
            "SELECT * FROM sign_in_sessions WHERE id = ?",
            cookie.sign_in_session_id.to_string(),
        )
        .await?
        .as_ref()
        .map(sign_in_of)
        .transpose()?;
        access.user = sqlx::query(
            "SELECT *, EXISTS (SELECT 1 FROM user_roles WHERE user_id = users.id AND role = ?)
                 AS administrator
             FROM users WHERE id = ?",
        )
        .bind(Role::Administrator.as_str())
        .bind(cookie.user_id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .as_ref()
        .map(user_of)
        .transpose()?;
        access.cookie = Some(cookie);
        Ok(access)
    }

    async fn keep_cookie(
        &self,
        cookie: ContentCookie,
        events: Events,
        now: Timestamp,
    ) -> Result<Option<Timestamp>> {
        let mut tx = self.begin().await?;
        let end: Option<i64> = sqlx::query_scalar(
            "SELECT expires_at FROM sign_in_sessions
             WHERE id = ? AND user_id = ? AND ended_at IS NULL AND expires_at > ?",
        )
        .bind(cookie.sign_in_session_id.to_string())
        .bind(cookie.user_id.to_string())
        .bind(now.millis())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(end) = end else { return Ok(None) };
        let end = cookie.expires_at.min(Timestamp::from_millis(end));
        sqlx::query(
            "INSERT INTO content_cookies (id_hash, user_id, session_id, generation, host_form, port,
                 sign_in_session_id, created_at, expires_at, revoked_at, revoked_cause)
             VALUES (?, ?, ?, ?, 'session', NULL, ?, ?, ?, ?, ?)",
        )
        .bind(cookie.id_hash.to_hex())
        .bind(cookie.user_id.to_string())
        .bind(cookie.session_id.to_string())
        .bind(cookie.generation)
        .bind(cookie.sign_in_session_id.to_string())
        .bind(cookie.created_at.millis())
        .bind(end.millis())
        .bind(cookie.revoked_at.map(Timestamp::millis))
        .bind(cookie.revoked_cause)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        finish(tx, events, now).await?;
        Ok(Some(end))
    }
}

impl ContentCookies for SqliteStore {
    fn create_content_cookie(
        &self,
        cookie: ContentCookie,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<Timestamp>>> {
        Box::pin(self.keep_cookie(cookie, events, now))
    }
    fn content_access(&self, query: ContentQuery) -> BoxFuture<'_, Result<ContentAccess>> {
        Box::pin(self.access(query))
    }
}
