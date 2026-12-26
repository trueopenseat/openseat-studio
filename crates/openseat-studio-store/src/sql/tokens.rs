//! API tokens and device grants.

use super::common::number;
use super::sign_ins::{consequence, signed_in_as_administrator, still_admitted};
use super::users::{get, is_taken, json, must_time, time, to_json, user_by_id, word};
use super::{Connection, Engine, Record, db, finish};
use crate::model::{ApiTokenRow, DeviceGrant, DeviceGrantState, Page, Proof, TokenAdded, User};
use crate::repo::{Events, Tokens, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::audit::{AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::authz::Scope;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{DeviceGrantId, UserId};
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::secret::{ApiTokenId, SecretHash};

fn hash(row: &Record, name: &str) -> Result<SecretHash> {
    SecretHash::from_hex(get(row, name)?).ok_or_else(|| unavailable("a stored hash is not a hash"))
}

fn token(row: &Record) -> Result<ApiTokenRow> {
    Ok(ApiTokenRow {
        id: ApiTokenId::parse(get(row, "id")?).map_err(unavailable)?,
        user_id: UserId::parse(get(row, "user_id")?).map_err(unavailable)?,
        label: get(row, "label")?,
        scopes: json(row, "scopes")?,
        secret_hash: hash(row, "secret_hash")?,
        created_at: must_time(row, "created_at")?,
        expires_at: must_time(row, "expires_at")?,
        last_used_at: time(row, "last_used_at")?,
        revoked_at: time(row, "revoked_at")?,
    })
}

fn grant(row: &Record) -> Result<DeviceGrant> {
    let approver: Option<&str> = get(row, "approver_id")?;
    Ok(DeviceGrant {
        id: DeviceGrantId::parse(get(row, "id")?).map_err(unavailable)?,
        device_code_hash: hash(row, "device_code_hash")?,
        user_code: get(row, "user_code")?,
        scopes: json(row, "scopes")?,
        label: get(row, "label")?,
        source_address: get(row, "source_address")?,
        state: word(row, "state")?,
        approver_id: approver
            .map(UserId::parse)
            .transpose()
            .map_err(unavailable)?,
        created_at: must_time(row, "created_at")?,
        expires_at: must_time(row, "expires_at")?,
        poll_interval_secs: number(row, "poll_interval")?,
        last_poll_at: time(row, "last_poll_at")?,
    })
}

async fn count_live(reader: &mut Connection, user: UserId, now: Timestamp) -> Result<u32> {
    let live: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM api_tokens
         WHERE user_id = $1 AND revoked_at IS NULL AND expires_at / 1000 > $2",
    )
    .bind(user.to_string())
    .bind(now.seconds())
    .fetch_one(reader)
    .await
    .map_err(db)?;
    Ok(u32::try_from(live).unwrap_or(u32::MAX))
}

/// Revokes the live tokens of a user, with one event for each.
pub(super) async fn revoke_live_tokens(
    tx: &mut Connection,
    user: UserId,
    reason: &str,
    cause: Option<&NewAuditEvent>,
    events: &mut Events,
    now: Timestamp,
) -> Result<()> {
    let revoked: Vec<String> = sqlx::query_scalar(
        "UPDATE api_tokens SET revoked_at = $1
         WHERE user_id = $2 AND revoked_at IS NULL AND expires_at / 1000 > $3 RETURNING id",
    )
    .bind(now.millis())
    .bind(user.to_string())
    .bind(now.seconds())
    .fetch_all(tx)
    .await
    .map_err(db)?;
    events.extend(revoked.into_iter().map(|id| {
        consequence(AuditKind::TokenRevoked, cause)
            .about(id)
            .because(reason)
    }));
    Ok(())
}

/// Denies the device grants that a user approved and whose program did not
/// ask for its token yet, with one event for each. A pending grant belongs to
/// nobody: only an approval names a user.
pub(super) async fn deny_approved_grants(
    tx: &mut Connection,
    user: UserId,
    cause: Option<&NewAuditEvent>,
    events: &mut Events,
    now: Timestamp,
) -> Result<()> {
    let denied: Vec<String> = sqlx::query_scalar(
        "UPDATE device_grants SET state = 'denied'
         WHERE approver_id = $1 AND state = 'approved' AND expires_at / 1000 > $2 RETURNING id",
    )
    .bind(user.to_string())
    .bind(now.seconds())
    .fetch_all(tx)
    .await
    .map_err(db)?;
    events.extend(denied.into_iter().map(|id| {
        let mut event = consequence(AuditKind::DeviceGrantApproved, cause)
            .about(id)
            .because(ErrorCode::AuthDeviceDenied);
        event.outcome = Outcome::Denied;
        event
    }));
    Ok(())
}

/// Adds a token under the rules that need the transaction: the owner is
/// enabled and may hold the scopes, and has less than `most` live tokens.
async fn add_token(
    tx: &mut Connection,
    token: &ApiTokenRow,
    most: u32,
    now: Timestamp,
) -> Result<TokenAdded> {
    let owner = user_by_id(&mut *tx, token.user_id).await?;
    let Some(owner) = owner.filter(|user| user.disabled_at.is_none()) else {
        return Ok(TokenAdded::OwnerRefused);
    };
    if token.scopes.contains(&Scope::Admin)
        && !owner.administrator
        && !signed_in_as_administrator(&mut *tx, owner.id, now).await?
    {
        return Ok(TokenAdded::OwnerRefused);
    }
    if count_live(&mut *tx, token.user_id, now).await? >= most {
        return Ok(TokenAdded::CapReached);
    }
    let added = sqlx::query(
        "INSERT INTO api_tokens (id, user_id, label, scopes, secret_hash, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(token.id.as_str())
    .bind(token.user_id.to_string())
    .bind(&token.label)
    .bind(to_json(&token.scopes)?)
    .bind(token.secret_hash.to_hex())
    .bind(token.created_at.millis())
    .bind(token.expires_at.millis())
    .execute(tx)
    .await;
    match added {
        Ok(_) => Ok(TokenAdded::Added),
        Err(e) if is_taken(&e) => Ok(TokenAdded::IdTaken),
        Err(e) => Err(db(e)),
    }
}

impl Tokens for Engine {
    fn create_token(
        &self,
        token: ApiTokenRow,
        most: u32,
        by: Proof,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<TokenAdded>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            still_admitted(&mut tx, &by, now).await?;
            let added = add_token(&mut tx, &token, most, now).await?;
            if added == TokenAdded::Added {
                finish(tx, events, now).await?;
            }
            Ok(added)
        })
    }

    fn token(
        &self,
        id: ApiTokenId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<(ApiTokenRow, User, bool)>>> {
        Box::pin(async move {
            let mut reader = self.snapshot().await?;
            let row = sqlx::query("SELECT * FROM api_tokens WHERE id = $1")
                .bind(id.as_str())
                .fetch_optional(&mut *reader)
                .await
                .map_err(db)?;
            let Some(token) = row.as_ref().map(token).transpose()? else {
                return Ok(None);
            };
            let Some(owner) = user_by_id(&mut reader, token.user_id).await? else {
                return Ok(None);
            };
            let administrator = owner.administrator
                || signed_in_as_administrator(&mut reader, owner.id, now).await?;
            Ok(Some((token, owner, administrator)))
        })
    }

    fn live_tokens(&self, user: UserId, now: Timestamp) -> BoxFuture<'_, Result<u32>> {
        Box::pin(async move {
            let mut reader = self.readers().acquire().await.map_err(db)?;
            count_live(&mut reader, user, now).await
        })
    }

    fn touch_token(&self, id: ApiTokenId, at: Timestamp) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let one = sqlx::query("UPDATE api_tokens SET last_used_at = $1 WHERE id = $2")
                .bind(at.millis())
                .bind(id.as_str());
            self.change_one(one).await
        })
    }

    fn revoke_token(
        &self,
        user: UserId,
        id: ApiTokenId,
        by: Option<Proof>,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            if let Some(by) = &by {
                still_admitted(&mut tx, by, now).await?;
            }
            let done = sqlx::query(
                "UPDATE api_tokens SET revoked_at = $1
                 WHERE id = $2 AND user_id = $3 AND revoked_at IS NULL",
            )
            .bind(now.millis())
            .bind(id.as_str())
            .bind(user.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            if done.rows_affected() == 0 {
                return Ok(false);
            }
            finish(tx, events, now).await?;
            Ok(true)
        })
    }

    fn tokens(
        &self,
        user: UserId,
        page: Page<ApiTokenId>,
    ) -> BoxFuture<'_, Result<Vec<ApiTokenRow>>> {
        Box::pin(async move {
            let mut reader = self.snapshot().await?;
            let after = page.after.as_ref().map(ApiTokenId::as_str);
            let since: Option<i64> = match after {
                None => None,
                // The token of a cursor can be cleaned up between two pages.
                Some(id) => Some(
                    sqlx::query_scalar(
                        "SELECT created_at FROM api_tokens WHERE id = $1 AND user_id = $2",
                    )
                    .bind(id)
                    .bind(user.to_string())
                    .fetch_optional(&mut *reader)
                    .await
                    .map_err(db)?
                    .ok_or_else(|| {
                        Error::new(
                            ErrorCode::RequestInvalid,
                            "The cursor is not valid any more.",
                        )
                    })?,
                ),
            };
            sqlx::query(
                "SELECT * FROM api_tokens
                 WHERE user_id = $1 AND ($2 IS NULL OR created_at < $2 OR (created_at = $2 AND id > $3))
                 ORDER BY created_at DESC, id LIMIT $4",
            )
            .bind(user.to_string())
            .bind(since)
            .bind(after)
            .bind(i64::from(page.limit))
            .fetch_all(&mut *reader)
            .await
            .map_err(db)?
            .iter()
            .map(token)
            .collect()
        })
    }

    fn create_grant(
        &self,
        grant: DeviceGrant,
        most: u32,
        most_of_address: u32,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            // An expired grant gives its user code back.
            sqlx::query(
                "UPDATE device_grants SET state = 'expired', user_code = NULL
                 WHERE state = 'pending' AND expires_at / 1000 <= $1",
            )
            .bind(now.seconds())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            for (address, most) in [
                (None, most),
                (Some(grant.source_address.as_str()), most_of_address),
            ] {
                let ends: Vec<i64> = sqlx::query_scalar(
                    "SELECT expires_at FROM device_grants
                     WHERE state = 'pending' AND ($1 IS NULL OR source_address = $1)
                     ORDER BY expires_at",
                )
                .bind(address)
                .fetch_all(&mut *tx)
                .await
                .map_err(db)?;
                if ends.len() >= most as usize {
                    let wait = ends
                        .first()
                        .map_or(1, |end| end.div_euclid(1000) - now.seconds());
                    return Err(Error::of(ErrorCode::AuthRateLimited)
                        .retry_after(u64::try_from(wait).unwrap_or(1).max(1)));
                }
            }
            let added = sqlx::query(
                "INSERT INTO device_grants (id, device_code_hash, user_code, scopes, label,
                     source_address, state, created_at, expires_at, poll_interval)
                 VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8, $9)",
            )
            .bind(grant.id.to_string())
            .bind(grant.device_code_hash.to_hex())
            .bind(&grant.user_code)
            .bind(to_json(&grant.scopes)?)
            .bind(&grant.label)
            .bind(&grant.source_address)
            .bind(grant.created_at.millis())
            .bind(grant.expires_at.millis())
            .bind(i64::from(grant.poll_interval_secs))
            .execute(&mut *tx)
            .await;
            match added {
                Ok(_) => tx.commit().await.map(|()| true).map_err(db),
                Err(e) if is_taken(&e) => Ok(false),
                Err(e) => Err(db(e)),
            }
        })
    }

    fn poll_grant(
        &self,
        device_code_hash: SecretHash,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<(DeviceGrant, bool)>>> {
        Box::pin(async move {
            // A read finds what no grant has, so that a stranger who sends
            // random codes does not take the writer.
            let known: Option<i64> = sqlx::query_scalar(
                "SELECT CAST(1 AS BIGINT) FROM device_grants WHERE device_code_hash = $1",
            )
            .bind(device_code_hash.to_hex())
            .fetch_optional(&self.readers())
            .await
            .map_err(db)?;
            if known.is_none() {
                return Ok(None);
            }
            let mut tx = self.begin().await?;
            let row = sqlx::query("SELECT * FROM device_grants WHERE device_code_hash = $1")
                .bind(device_code_hash.to_hex())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
            let Some(mut found) = row.as_ref().map(grant).transpose()? else {
                return Ok(None);
            };
            let open = matches!(
                found.state,
                DeviceGrantState::Pending | DeviceGrantState::Approved
            );
            if !open || found.expires_at.seconds() <= now.seconds() {
                return Ok(Some((found, false)));
            }
            let last = found.last_poll_at.unwrap_or(found.created_at);
            let early = now.seconds() < last.seconds() + i64::from(found.poll_interval_secs);
            if early {
                found.poll_interval_secs = found.poll_interval_secs.saturating_add(5);
            }
            found.last_poll_at = Some(now);
            sqlx::query(
                "UPDATE device_grants SET last_poll_at = $1, poll_interval = $2 WHERE id = $3",
            )
            .bind(now.millis())
            .bind(i64::from(found.poll_interval_secs))
            .bind(found.id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            tx.commit().await.map_err(db)?;
            Ok(Some((found, early)))
        })
    }

    fn grant_of_code(
        &self,
        user_code: String,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<DeviceGrant>>> {
        Box::pin(async move {
            sqlx::query(
                "SELECT * FROM device_grants
                 WHERE user_code = $1 AND state = 'pending' AND expires_at / 1000 > $2",
            )
            .bind(user_code)
            .bind(now.seconds())
            .fetch_optional(&self.readers())
            .await
            .map_err(db)?
            .as_ref()
            .map(grant)
            .transpose()
        })
    }

    fn decide_grant(
        &self,
        id: DeviceGrantId,
        by: Proof,
        approve: bool,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            still_admitted(&mut tx, &by, now).await?;
            let done = sqlx::query(
                "UPDATE device_grants SET state = $1, approver_id = $2, user_code = NULL
                 WHERE id = $3 AND state = 'pending' AND expires_at / 1000 > $4",
            )
            .bind(if approve { "approved" } else { "denied" })
            .bind(by.user.to_string())
            .bind(id.to_string())
            .bind(now.seconds())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            if done.rows_affected() == 0 {
                return Ok(false);
            }
            finish(tx, events, now).await?;
            Ok(true)
        })
    }

    fn consume_grant(
        &self,
        id: DeviceGrantId,
        token: ApiTokenRow,
        most: u32,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<TokenAdded>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            let taken = sqlx::query(
                "UPDATE device_grants SET state = 'consumed'
                 WHERE id = $1 AND state = 'approved' AND approver_id = $2 AND expires_at / 1000 > $3",
            )
            .bind(id.to_string())
            .bind(token.user_id.to_string())
            .bind(now.seconds())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            if taken.rows_affected() == 0 {
                return Ok(TokenAdded::GrantGone);
            }
            let added = add_token(&mut tx, &token, most, now).await?;
            match added {
                TokenAdded::Added => finish(tx, events, now).await?,
                TokenAdded::CapReached | TokenAdded::OwnerRefused => {
                    sqlx::query("UPDATE device_grants SET state = 'denied' WHERE id = $1")
                        .bind(id.to_string())
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?;
                    tx.commit().await.map_err(db)?;
                }
                TokenAdded::IdTaken | TokenAdded::GrantGone => {}
            }
            Ok(added)
        })
    }
}
