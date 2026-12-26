//! Rights to session hosts.

use super::common::{maybe_number, number};
use super::sessions::session_of;
use super::{Connection, Database, Engine, Record, db, finish};
use crate::model::{ContentAccess, ContentCookie, ContentQuery, SignInSession, User};
use crate::repo::{ContentCookies, Events, unavailable};
use openseat_studio_types::authz::Role;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::{SessionId, SignInSessionId, UserId};
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::secret::SecretHash;
use openseat_studio_types::{Handle, Timestamp};
use serde::de::DeserializeOwned;
use sqlx::Row;

fn get<'r, T>(row: &'r Record, name: &str) -> Result<T>
where
    T: sqlx::Decode<'r, Database> + sqlx::Type<Database>,
{
    row.try_get(name).map_err(db)
}

fn time(row: &Record, name: &str) -> Result<Timestamp> {
    get(row, name).map(Timestamp::from_millis)
}

fn maybe_time(row: &Record, name: &str) -> Result<Option<Timestamp>> {
    Ok(get::<Option<i64>>(row, name)?.map(Timestamp::from_millis))
}

fn json<T: DeserializeOwned>(row: &Record, name: &str) -> Result<T> {
    serde_json::from_str(get(row, name)?).map_err(unavailable)
}

/// A stored word of a closed set.
fn known<T>(found: Option<T>) -> Result<T> {
    found.ok_or_else(|| unavailable("a stored word is not known"))
}

fn cookie_of(row: &Record) -> Result<ContentCookie> {
    Ok(ContentCookie {
        id_hash: known(SecretHash::from_hex(get(row, "id_hash")?))?,
        user_id: UserId::parse(get(row, "user_id")?).map_err(unavailable)?,
        session_id: SessionId::parse(get(row, "session_id")?).map_err(unavailable)?,
        generation: number(row, "generation")?,
        port: maybe_number(row, "port")?,
        sign_in_session_id: SignInSessionId::parse(get(row, "sign_in_session_id")?)
            .map_err(unavailable)?,
        created_at: time(row, "created_at")?,
        expires_at: time(row, "expires_at")?,
        revoked_at: maybe_time(row, "revoked_at")?,
        revoked_cause: get(row, "revoked_cause")?,
    })
}

fn sign_in_of(row: &Record) -> Result<SignInSession> {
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

fn user_of(row: &Record) -> Result<User> {
    Ok(User {
        id: UserId::parse(get(row, "id")?).map_err(unavailable)?,
        name: get(row, "name")?,
        display_name: get(row, "display_name")?,
        disabled_at: maybe_time(row, "disabled_at")?,
        external_groups: json(row, "external_groups")?,
        groups_at: maybe_time(row, "groups_at")?,
        allocated_uid: maybe_number(row, "allocated_uid")?,
        created_at: time(row, "created_at")?,
        row_version: get(row, "row_version")?,
        administrator: get(row, "administrator")?,
    })
}

async fn row(tx: &mut Connection, sql: &'static str, key: String) -> Result<Option<Record>> {
    sqlx::query(sql)
        .bind(key)
        .fetch_optional(tx)
        .await
        .map_err(db)
}

pub(super) async fn user_in(tx: &mut Connection, id: UserId) -> Result<Option<User>> {
    sqlx::query(
        "SELECT *, EXISTS (SELECT 1 FROM user_roles WHERE user_id = users.id AND role = $1)
             AS administrator
         FROM users WHERE id = $2",
    )
    .bind(Role::Administrator.as_str())
    .bind(id.to_string())
    .fetch_optional(tx)
    .await
    .map_err(db)?
    .as_ref()
    .map(user_of)
    .transpose()
}

/// The session of a handle, and what a cookie of its session host, or of the
/// host of this port, stands for. The cookie of one is none of the other.
pub(super) async fn access_in(
    tx: &mut Connection,
    handle: &Handle,
    port: Option<u16>,
    cookie: Option<SecretHash>,
) -> Result<ContentAccess> {
    let session = row(
        &mut *tx,
        "SELECT * FROM sessions WHERE handle = $1",
        handle.to_string(),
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
    let Some(hash) = cookie else {
        return Ok(access);
    };
    let found = sqlx::query(
        "SELECT * FROM content_cookies WHERE id_hash = $1 AND host_form = $2 AND port IS NOT DISTINCT FROM $3",
    )
    .bind(hash.to_hex())
    .bind(form_of(port))
    .bind(port.map(i64::from))
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?;
    let Some(cookie) = found.as_ref().map(cookie_of).transpose()? else {
        return Ok(access);
    };
    access.sign_in = row(
        &mut *tx,
        "SELECT * FROM sign_in_sessions WHERE id = $1",
        cookie.sign_in_session_id.to_string(),
    )
    .await?
    .as_ref()
    .map(sign_in_of)
    .transpose()?;
    access.user = user_in(&mut *tx, cookie.user_id).await?;
    access.cookie = Some(cookie);
    Ok(access)
}

const fn form_of(port: Option<u16>) -> &'static str {
    match port {
        None => "session",
        Some(_) => "port",
    }
}

impl Engine {
    async fn access(&self, query: ContentQuery) -> Result<ContentAccess> {
        // One read transaction: the four rows are from one point in time.
        let mut tx = self.snapshot().await?;
        access_in(&mut tx, &query.handle, None, query.cookie).await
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
             WHERE id = $1 AND user_id = $2 AND ended_at IS NULL AND expires_at > $3",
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
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(cookie.id_hash.to_hex())
        .bind(cookie.user_id.to_string())
        .bind(cookie.session_id.to_string())
        .bind(i64::from(cookie.generation))
        .bind(form_of(cookie.port))
        .bind(cookie.port.map(i64::from))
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

impl ContentCookies for Engine {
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

#[cfg(test)]
mod tests {
    use super::super::tests::{Dir, NOW};
    use super::*;
    use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
    use openseat_studio_types::secret::Secret;
    use std::time::Duration;

    const USER: &str = "01900000-0000-7000-8000-000000000001";
    const SIGN_IN: &str = "01900000-0000-7000-8000-000000000002";
    const SESSION: &str = "01900000-0000-7000-8000-000000000003";
    const HANDLE: &str = "abcdefgh234567ab";

    /// A user with a sign-in session that lives for an hour, and a session.
    async fn seeded(dir: &Dir) -> Engine {
        let store = dir.open().await.unwrap();
        let (now, end) = (NOW.millis(), NOW.plus(Duration::from_secs(3600)).millis());
        let spec = serde_json::json!({
            "owner": USER, "session_type": "code-server",
            "environment": {"kind": "preset", "name": "python"},
            "resource_profile": "small", "backend": "host",
            "identity_source": "host", "home": {"kind": "user"},
        });
        let sql = format!(
            "INSERT INTO users (id, name, created_at, row_version) VALUES ('{USER}', 'ana', {now}, 1);
             INSERT INTO sign_in_sessions (id, id_hash, user_id, method, created_at, auth_time,
                 last_active_at, expires_at, groups, roles)
             VALUES ('{SIGN_IN}', 'h', '{USER}', 'local', {now}, {now}, {now}, {end}, '[]', '[]');
             INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason,
                 generation, intent, intent_attempts, created_at, state_changed_at, row_version)
             VALUES ('{SESSION}', '{USER}', '{spec}', 'host', '{HANDLE}', 'running',
                 '{{\"code\":\"ready\",\"detail\":\"\"}}', 1, 'none', 0, {now}, {now}, 1);"
        );
        store.seed(Box::leak(sql.into_boxed_str())).await.unwrap();
        store
    }

    fn cookie(hash: SecretHash, life: u64) -> ContentCookie {
        ContentCookie {
            id_hash: hash,
            user_id: UserId::parse(USER).unwrap(),
            session_id: SessionId::parse(SESSION).unwrap(),
            generation: 1,
            port: None,
            sign_in_session_id: SignInSessionId::parse(SIGN_IN).unwrap(),
            created_at: NOW,
            expires_at: NOW.plus(Duration::from_secs(life)),
            revoked_at: None,
            revoked_cause: None,
        }
    }

    fn opened() -> Events {
        vec![NewAuditEvent::new(
            AuditKind::SessionOpened,
            Actor::SYSTEM,
            Outcome::Success,
        )]
    }

    fn query(handle: &str, cookie: Option<SecretHash>) -> ContentQuery {
        ContentQuery {
            handle: Handle::parse(handle).unwrap(),
            cookie,
        }
    }

    async fn events(store: &Engine) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(&store.readers())
            .await
            .unwrap()
    }

    /// AT-PRXY-06-7: the cookie ends with the sign-in session, or before it.
    #[tokio::test]
    async fn a_cookie_lives_no_longer_than_its_sign_in() {
        let Some(dir) = Dir::ready() else { return };
        let store = seeded(&dir).await;
        for (life, left) in [(7200, 3600), (60, 60)] {
            let hash = Secret::random().unwrap().hash();
            let end = store
                .create_content_cookie(cookie(hash, life), opened(), NOW)
                .await
                .unwrap();
            assert_eq!(end, Some(NOW.plus(Duration::from_secs(left))));
            let access = store
                .content_access(query(HANDLE, Some(hash)))
                .await
                .unwrap();
            assert_eq!(access.cookie.unwrap().expires_at, end.unwrap());
            assert_eq!(access.sign_in.unwrap().id.to_string(), SIGN_IN);
            assert_eq!(access.user.unwrap().name, "ana");
            assert_eq!(access.session.unwrap().id.to_string(), SESSION);
        }
        assert_eq!(events(&store).await, 2);
    }

    /// AT-PRXY-06-4: no cookie and no event behind a sign-out.
    #[tokio::test]
    async fn an_ended_sign_in_gives_no_cookie() {
        let Some(dir) = Dir::ready() else { return };
        let store = seeded(&dir).await;
        let hash = Secret::random().unwrap().hash();
        let late = NOW.plus(Duration::from_secs(3600));
        let end = store
            .create_content_cookie(cookie(hash, 9000), opened(), late)
            .await;
        assert_eq!(end.unwrap(), None);
        store
            .seed("UPDATE sign_in_sessions SET ended_at = 1, end_reason = 'sign_out'")
            .await
            .unwrap();
        let end = store
            .create_content_cookie(cookie(hash, 60), opened(), NOW)
            .await;
        assert_eq!(end.unwrap(), None);
        let access = store
            .content_access(query(HANDLE, Some(hash)))
            .await
            .unwrap();
        assert!(access.cookie.is_none());
        assert_eq!(events(&store).await, 0);
    }

    /// AT-PRXY-06-6: the row of a port host is no cookie of a session host.
    #[tokio::test]
    async fn what_is_not_there_is_none() {
        let Some(dir) = Dir::ready() else { return };
        let store = seeded(&dir).await;
        let hash = Secret::random().unwrap().hash();
        store
            .create_content_cookie(cookie(hash, 60), Vec::new(), NOW)
            .await
            .unwrap();
        let access = store
            .content_access(query("bbbbbbbbbbbbbbbb", Some(hash)))
            .await
            .unwrap();
        assert!(access.session.is_none() && access.cookie.is_some());
        let access = store.content_access(query(HANDLE, None)).await.unwrap();
        assert!(access.session.is_some() && access.cookie.is_none() && access.user.is_none());
        store
            .seed("UPDATE content_cookies SET host_form = 'port', port = 3000")
            .await
            .unwrap();
        let access = store
            .content_access(query(HANDLE, Some(hash)))
            .await
            .unwrap();
        assert!(access.cookie.is_none());
    }

    #[tokio::test]
    async fn the_administrator_is_known_by_the_role_of_now() {
        let Some(dir) = Dir::ready() else { return };
        let store = seeded(&dir).await;
        let hash = Secret::random().unwrap().hash();
        store
            .create_content_cookie(cookie(hash, 60), Vec::new(), NOW)
            .await
            .unwrap();
        for (sql, expected) in [
            (
                "INSERT INTO user_roles (user_id, role) SELECT id, 'user' FROM users",
                false,
            ),
            (
                "INSERT INTO user_roles (user_id, role) SELECT id, 'administrator' FROM users",
                true,
            ),
        ] {
            store.seed(sql).await.unwrap();
            let access = store
                .content_access(query(HANDLE, Some(hash)))
                .await
                .unwrap();
            assert_eq!(access.user.unwrap().administrator, expected);
        }
    }
}
