//! The shares of ports, and the visitors of public links.

use super::common::number;
use super::content_cookies::{access_in, user_in};
use super::sign_ins::still_admitted;
use super::{Connection, Database, Engine, Record, db, dialect, finish};
use crate::model::{
    GrantState, LinkCookie, LinkProof, PortAccess, PortGrant, PortQuery, Proof, StandingGrant,
};
use crate::repo::{Events, Sharing, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{PortGrantId, SessionId};
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::secret::SecretHash;
use openseat_studio_types::sharing::Audience;
use sqlx::Row;

fn get<'r, T>(row: &'r Record, name: &str) -> Result<T>
where
    T: sqlx::Decode<'r, Database> + sqlx::Type<Database>,
{
    row.try_get(name).map_err(db)
}

/// A stored word or hash that has to be one of ours.
fn known<T>(found: Option<T>) -> Result<T> {
    found.ok_or_else(|| unavailable("a stored value of a share is not known"))
}

fn grant_of(row: &Record) -> Result<PortGrant> {
    let state = match get(row, "state")? {
        "live" => GrantState::Live,
        "revoked" => GrantState::Revoked,
        "ended" => GrantState::Ended,
        _ => return Err(unavailable("a stored word of a share is not known")),
    };
    let credential: Option<&str> = get(row, "credential_hash")?;
    Ok(PortGrant {
        id: PortGrantId::parse(get(row, "id")?).map_err(unavailable)?,
        session_id: SessionId::parse(get(row, "session_id")?).map_err(unavailable)?,
        generation: number(row, "generation")?,
        port: number(row, "port")?,
        audience: known(Audience::from_word(get(row, "audience")?))?,
        principals: serde_json::from_str(get(row, "principals")?).map_err(unavailable)?,
        expires_at: get::<Option<i64>>(row, "expires_at")?.map(Timestamp::from_millis),
        state,
        created_at: Timestamp::from_millis(get(row, "created_at")?),
        credential: credential
            .map(|hash| known(SecretHash::from_hex(hash)))
            .transpose()?,
    })
}

fn link_cookie_of(row: &Record) -> Result<LinkCookie> {
    Ok(LinkCookie {
        id_hash: known(SecretHash::from_hex(get(row, "id_hash")?))?,
        grant: PortGrantId::parse(get(row, "port_grant_id")?).map_err(unavailable)?,
        session_id: SessionId::parse(get(row, "session_id")?).map_err(unavailable)?,
        generation: number(row, "generation")?,
        port_host: get(row, "port_host")?,
        created_at: Timestamp::from_millis(get(row, "created_at")?),
        expires_at: Timestamp::from_millis(get(row, "expires_at")?),
    })
}

async fn grant_by(
    tx: &mut Connection,
    sql: &'static str,
    key: String,
) -> Result<Option<PortGrant>> {
    let row = sqlx::query(sql).bind(key).fetch_optional(tx).await;
    row.map_err(db)?.as_ref().map(grant_of).transpose()
}

const BY_ID: &str = "SELECT * FROM port_grants WHERE id = $1";

/// Ends every grant of a session whose generation ends, in the transaction of
/// that change (SHAR-04). The event of the change says it.
pub(super) async fn end_grants(
    tx: &mut Connection,
    session: SessionId,
    now: Timestamp,
) -> Result<()> {
    sqlx::query("DELETE FROM public_link_cookies WHERE session_id = $1")
        .bind(session.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    sqlx::query(
        "UPDATE port_grants SET state = 'ended', revoked_at = $1
         WHERE session_id = $2 AND state = 'live'",
    )
    .bind(now.millis())
    .bind(session.to_string())
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    Ok(())
}

impl Engine {
    async fn share(
        &self,
        grant: PortGrant,
        most: u32,
        by: Proof,
        events: Events,
        now: Timestamp,
    ) -> Result<()> {
        let mut tx = self.begin().await?;
        still_admitted(&mut tx, &by, now).await?;
        let session = grant.session_id.to_string();
        // A stop that came first has ended every grant, and none may follow.
        let runs: Option<i64> = sqlx::query_scalar(
            "SELECT CAST(1 AS BIGINT) FROM sessions
             WHERE id = $1 AND owner_id = $2 AND generation = $3 AND state = 'running'",
        )
        .bind(&session)
        .bind(by.user.to_string())
        .bind(i64::from(grant.generation))
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if runs.is_none() {
            return Err(Error::of(ErrorCode::SharingNotShareable));
        }
        let (others, same): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*) FILTER (WHERE NOT (port = $1 AND audience = $2)),
                    COUNT(*) FILTER (WHERE port = $1 AND audience = $2)
             FROM port_grants
             WHERE session_id = $3 AND generation = $4 AND state = 'live'
               AND (expires_at IS NULL OR expires_at > $5)",
        )
        .bind(i64::from(grant.port))
        .bind(grant.audience.as_str())
        .bind(&session)
        .bind(i64::from(grant.generation))
        .bind(now.millis())
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        // One that takes the place of a live one adds none.
        if same == 0 && others >= i64::from(most) {
            return Err(Error::of(ErrorCode::SharingGrantLimitReached).with("most", most));
        }
        // With it go the cookies of its visitors.
        sqlx::query(
            "DELETE FROM port_grants WHERE session_id = $1 AND port = $2 AND audience = $3",
        )
        .bind(&session)
        .bind(i64::from(grant.port))
        .bind(grant.audience.as_str())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query(
            "INSERT INTO port_grants (id, session_id, generation, port, audience, principals,
                 expires_at, state, created_at, credential_hash)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'live', $8, $9)",
        )
        .bind(grant.id.to_string())
        .bind(&session)
        .bind(i64::from(grant.generation))
        .bind(i64::from(grant.port))
        .bind(grant.audience.as_str())
        .bind(serde_json::to_string(&grant.principals).map_err(unavailable)?)
        .bind(grant.expires_at.map(Timestamp::millis))
        .bind(grant.created_at.millis())
        .bind(grant.credential.map(SecretHash::to_hex))
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        finish(tx, events, now).await
    }

    async fn revoke(
        &self,
        id: PortGrantId,
        by: Proof,
        events: Events,
        now: Timestamp,
    ) -> Result<bool> {
        let mut tx = self.begin().await?;
        still_admitted(&mut tx, &by, now).await?;
        let done = sqlx::query(
            "UPDATE port_grants SET state = 'revoked', revoked_at = $1
             WHERE id = $2 AND state = 'live' AND (expires_at IS NULL OR expires_at > $1)
               AND session_id IN (SELECT id FROM sessions WHERE owner_id = $3)",
        )
        .bind(now.millis())
        .bind(id.to_string())
        .bind(by.user.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        if done == 0 {
            return Ok(false);
        }
        sqlx::query("DELETE FROM public_link_cookies WHERE port_grant_id = $1")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        finish(tx, events, now).await?;
        Ok(true)
    }

    async fn keep_link_cookie(
        &self,
        cookie: LinkCookie,
        most: u32,
        events: Events,
        now: Timestamp,
    ) -> Result<bool> {
        let mut tx = self.begin().await?;
        let held: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM public_link_cookies WHERE port_grant_id = $1 AND expires_at > $2",
        )
        .bind(cookie.grant.to_string())
        .bind(now.millis())
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        if held >= i64::from(most) {
            return Err(Error::of(ErrorCode::SharingLinkRateLimited));
        }
        let kept = sqlx::query(
            "INSERT INTO public_link_cookies
                 (id_hash, port_grant_id, session_id, generation, port_host, created_at, expires_at)
             SELECT $1, id, session_id, generation, $2, $3, expires_at FROM port_grants
             WHERE id = $4 AND state = 'live' AND audience = 'public_link' AND expires_at > $3",
        )
        .bind(cookie.id_hash.to_hex())
        .bind(cookie.port_host)
        .bind(now.millis())
        .bind(cookie.grant.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        if kept == 0 {
            return Ok(false);
        }
        finish(tx, events, now).await?;
        Ok(true)
    }

    async fn access_to_port(&self, query: PortQuery) -> Result<PortAccess> {
        // One read transaction: all rows are from one point in time.
        let mut tx = self.snapshot().await?;
        let content = access_in(&mut tx, &query.handle, Some(query.port), query.cookie).await?;
        let mut access = PortAccess {
            content,
            owner: None,
            grants: Vec::new(),
            link: None,
            link_cookie: None,
        };
        if let Some(session) = &access.content.session {
            access.owner = user_in(&mut tx, session.spec.owner).await?;
            let rows = sqlx::query(
                "SELECT * FROM port_grants WHERE session_id = $1 AND port = $2 AND generation = $3",
            )
            .bind(session.id.to_string())
            .bind(i64::from(query.port))
            .bind(i64::from(session.generation))
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
            access.grants = rows.iter().map(grant_of).collect::<Result<_>>()?;
        }
        match query.link {
            None => {}
            Some(LinkProof::Credential(hash)) => {
                let sql = "SELECT * FROM port_grants WHERE credential_hash = $1";
                access.link = grant_by(&mut tx, sql, hash.to_hex()).await?;
            }
            Some(LinkProof::Cookie(hash)) => {
                let row = sqlx::query("SELECT * FROM public_link_cookies WHERE id_hash = $1")
                    .bind(hash.to_hex())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(db)?;
                access.link_cookie = row.as_ref().map(link_cookie_of).transpose()?;
                if let Some(cookie) = &access.link_cookie {
                    access.link = grant_by(&mut tx, BY_ID, cookie.grant.to_string()).await?;
                }
            }
        }
        Ok(access)
    }
}

impl Sharing for Engine {
    fn port_grants(
        &self,
        session: SessionId,
        generation: u32,
    ) -> BoxFuture<'_, Result<Vec<PortGrant>>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT * FROM port_grants
                 WHERE session_id = $1 AND generation = $2 AND state = 'live'
                 ORDER BY port, CASE audience WHEN 'named' THEN 1 WHEN 'signed_in' THEN 2 ELSE 3 END",
            )
            .bind(session.to_string())
            .bind(i64::from(generation))
            .fetch_all(&self.readers())
            .await
            .map_err(db)?;
            rows.iter().map(grant_of).collect()
        })
    }

    fn port_grant(&self, id: PortGrantId) -> BoxFuture<'_, Result<Option<PortGrant>>> {
        Box::pin(async move {
            let mut reader = self.readers().acquire().await.map_err(db)?;
            grant_by(&mut reader, BY_ID, id.to_string()).await
        })
    }

    fn unknown_groups(&self, groups: Vec<String>) -> BoxFuture<'_, Result<Vec<String>>> {
        Box::pin(async move {
            let mut unknown = Vec::new();
            for group in groups {
                // A group is what a sign-in said of a user; there is no list
                // of its own.
                let found: Option<i64> = sqlx::query_scalar(dialect::GROUP_OF_A_USER)
                    .bind(&group)
                    .fetch_optional(&self.readers())
                    .await
                    .map_err(db)?;
                if found.is_none() {
                    unknown.push(group);
                }
            }
            Ok(unknown)
        })
    }

    fn share_port(
        &self,
        grant: PortGrant,
        most: u32,
        by: Proof,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(self.share(grant, most, by, events, now))
    }

    fn revoke_grant(
        &self,
        id: PortGrantId,
        by: Proof,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        Box::pin(self.revoke(id, by, events, now))
    }

    fn create_link_cookie(
        &self,
        cookie: LinkCookie,
        most: u32,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        Box::pin(self.keep_link_cookie(cookie, most, events, now))
    }

    fn port_access(&self, query: PortQuery) -> BoxFuture<'_, Result<PortAccess>> {
        Box::pin(self.access_to_port(query))
    }

    fn standing_grants(&self) -> BoxFuture<'_, Result<Vec<StandingGrant>>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT g.*, u.external_groups AS owner_groups
                 FROM port_grants g
                 JOIN sessions s ON s.id = g.session_id AND s.generation = g.generation
                 JOIN users u ON u.id = s.owner_id
                 WHERE g.state = 'live' AND s.state = 'running'
                 ORDER BY g.session_id, g.port, g.audience",
            )
            .fetch_all(&self.readers())
            .await
            .map_err(db)?;
            rows.iter()
                .map(|row| {
                    Ok(StandingGrant {
                        grant: grant_of(row)?,
                        owner_groups: serde_json::from_str(get(row, "owner_groups")?)
                            .map_err(unavailable)?,
                    })
                })
                .collect()
        })
    }
}

#[cfg(test)]
#[path = "sharing_tests.rs"]
mod tests;
