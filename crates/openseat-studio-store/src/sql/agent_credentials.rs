//! The secrets of agents, by hash (AGNT-02).

use super::common::number;
use super::{Connection, Engine, Record, db, finish};
use crate::model::AgentCredential;
use crate::repo::{AgentCredentials, Events, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::{AgentCredentialId, SessionId};
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::secret::{AgentSecretKind, SecretHash};
use sqlx::Row;
use std::time::Duration;

/// How long a replaced credential stays valid after the agent has shown that
/// it holds the next one. It is no key of the configuration.
const OVERLAP: Duration = Duration::from_secs(60);

const fn word(kind: AgentSecretKind) -> &'static str {
    match kind {
        AgentSecretKind::Launch => "launch",
        AgentSecretKind::Session => "session",
    }
}

fn read(row: &Record) -> Result<AgentCredential> {
    let id = |text: &str| AgentCredentialId::parse(text).map_err(unavailable);
    let time = |name: &str| -> Result<Option<Timestamp>> {
        let ms: Option<i64> = row.try_get(name).map_err(db)?;
        Ok(ms.map(Timestamp::from_millis))
    };
    let hash: Vec<u8> = row.try_get("secret_hash").map_err(db)?;
    let hash: [u8; 32] = hash
        .try_into()
        .map_err(|_| unavailable("a stored hash has not 32 bytes"))?;
    let kind: String = row.try_get("kind").map_err(db)?;
    let kind = [AgentSecretKind::Launch, AgentSecretKind::Session]
        .into_iter()
        .find(|k| word(*k) == kind)
        .ok_or_else(|| unavailable("an agent secret has an unknown kind"))?;
    let replaced_by: Option<String> = row.try_get("replaced_by").map_err(db)?;
    Ok(AgentCredential {
        id: id(row.try_get("id").map_err(db)?)?,
        session_id: SessionId::parse(row.try_get("session_id").map_err(db)?)
            .map_err(unavailable)?,
        generation: number(row, "generation")?,
        kind,
        secret_hash: SecretHash::from_bytes(hash),
        expires_at: Timestamp::from_millis(row.try_get("expires_at").map_err(db)?),
        used_at: time("used_at")?,
        revoked_at: time("revoked_at")?,
        replaced_by: replaced_by.as_deref().map(id).transpose()?,
    })
}

async fn insert(tx: &mut Connection, new: &AgentCredential) -> Result<()> {
    sqlx::query(
        "INSERT INTO agent_credentials
             (id, session_id, generation, kind, secret_hash, lookup, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(new.id.to_string())
    .bind(new.session_id.to_string())
    .bind(i64::from(new.generation))
    .bind(word(new.kind))
    .bind(&new.secret_hash.as_bytes()[..])
    .bind(&new.secret_hash.lookup()[..])
    .bind(new.expires_at.millis())
    .execute(tx)
    .await
    .map(drop)
    .map_err(db)
}

/// Revokes every secret of a session that is still live, also one in its
/// overlap. A change of a session that ends its agent calls it in its own
/// transaction.
pub(super) async fn revoke_all(
    tx: &mut Connection,
    session: SessionId,
    now: Timestamp,
) -> Result<u32> {
    let done = sqlx::query(
        "UPDATE agent_credentials SET revoked_at = $1
         WHERE session_id = $2 AND (revoked_at IS NULL OR revoked_at > $1)",
    )
    .bind(now.millis())
    .bind(session.to_string())
    .execute(tx)
    .await
    .map_err(db)?;
    Ok(u32::try_from(done.rows_affected()).unwrap_or(u32::MAX))
}

impl AgentCredentials for Engine {
    fn add_agent_credential(&self, credential: AgentCredential) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin_under_lease().await?;
            // The call has no time. The revocation of a voided token is only
            // ever compared with the present, so any past time will do.
            sqlx::query(
                "UPDATE agent_credentials SET revoked_at = 0
                 WHERE session_id = $1 AND generation = $2 AND kind = 'launch'
                   AND used_at IS NULL AND revoked_at IS NULL",
            )
            .bind(credential.session_id.to_string())
            .bind(i64::from(credential.generation))
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            insert(&mut tx, &credential).await?;
            tx.commit().await.map_err(db)
        })
    }

    fn agent_credentials(&self, lookup: [u8; 8]) -> BoxFuture<'_, Result<Vec<AgentCredential>>> {
        Box::pin(async move {
            sqlx::query("SELECT * FROM agent_credentials WHERE lookup = $1")
                .bind(&lookup[..])
                .fetch_all(&self.readers())
                .await
                .map_err(db)?
                .iter()
                .map(read)
                .collect()
        })
    }

    fn first_agent_credential(
        &self,
        token: AgentCredentialId,
        credential: AgentCredential,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            let mut tx = self.begin_under_lease().await?;
            let usable = sqlx::query(
                "UPDATE agent_credentials SET replaced_by = $1
                 WHERE id = $2 AND kind = 'launch' AND session_id = $3 AND generation = $4
                   AND used_at IS NULL AND revoked_at IS NULL AND expires_at > $5",
            )
            .bind(credential.id.to_string())
            .bind(token.to_string())
            .bind(credential.session_id.to_string())
            .bind(i64::from(credential.generation))
            .bind(now.millis())
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
            if usable != 1 {
                return Ok(false);
            }
            // The token is unused, so no credential of the generation was
            // ever confirmed.
            sqlx::query(
                "UPDATE agent_credentials SET revoked_at = $1
                 WHERE session_id = $2 AND generation = $3 AND kind = 'session'
                   AND revoked_at IS NULL",
            )
            .bind(now.millis())
            .bind(credential.session_id.to_string())
            .bind(i64::from(credential.generation))
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            insert(&mut tx, &credential).await?;
            tx.commit().await.map_err(db)?;
            Ok(true)
        })
    }

    fn rotate_agent_credential(
        &self,
        old: AgentCredentialId,
        new: AgentCredential,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            let mut tx = self.begin_under_lease().await?;
            sqlx::query(
                "UPDATE agent_credentials SET revoked_at = $1
                 WHERE id = (SELECT replaced_by FROM agent_credentials WHERE id = $2)
                   AND (revoked_at IS NULL OR revoked_at > $1)",
            )
            .bind(now.millis())
            .bind(old.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            let live = sqlx::query(
                "UPDATE agent_credentials SET replaced_by = $1
                 WHERE id = $2 AND kind = 'session' AND session_id = $3 AND generation = $4
                   AND (revoked_at IS NULL OR revoked_at > $5)",
            )
            .bind(new.id.to_string())
            .bind(old.to_string())
            .bind(new.session_id.to_string())
            .bind(i64::from(new.generation))
            .bind(now.millis())
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
            if live != 1 {
                return Ok(false);
            }
            insert(&mut tx, &new).await?;
            tx.commit().await.map_err(db)?;
            Ok(true)
        })
    }

    fn confirm_agent_credential(
        &self,
        new: AgentCredentialId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin_under_lease().await?;
            // Each of the two happens once: a later use of the credential
            // moves neither time.
            for (sql, at) in [
                (
                    "UPDATE agent_credentials SET used_at = $1
                     WHERE replaced_by = $2 AND kind = 'launch' AND used_at IS NULL",
                    now,
                ),
                (
                    "UPDATE agent_credentials SET revoked_at = $1
                     WHERE replaced_by = $2 AND kind = 'session' AND revoked_at IS NULL",
                    now.plus(OVERLAP),
                ),
            ] {
                sqlx::query(sql)
                    .bind(at.millis())
                    .bind(new.to_string())
                    .execute(&mut *tx)
                    .await
                    .map_err(db)?;
            }
            tx.commit().await.map_err(db)
        })
    }

    fn revoke_agent_credentials(
        &self,
        session: SessionId,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<u32>> {
        Box::pin(async move {
            let mut tx = self.begin_under_lease().await?;
            let count = revoke_all(&mut tx, session, now).await?;
            finish(tx, events, now).await?;
            Ok(count)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Dir, NOW, TTL};
    use super::*;
    use crate::repo::Installation;
    use openseat_studio_types::error::ErrorCode;
    use openseat_studio_types::id::InstanceId;

    const DAY: Duration = Duration::from_secs(86_400);

    async fn store(dir: &Dir) -> (Engine, SessionId) {
        let store = dir.open().await.unwrap();
        store.take_lease(InstanceId::new(), TTL, NOW).await.unwrap();
        let session = SessionId::new();
        sqlx::query(
            "INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason,
                 generation, intent, intent_attempts, created_at, state_changed_at, row_version)
             VALUES ($1, '', '', '', '', '', '', 1, '', 0, 0, 0, 1)",
        )
        .bind(session.to_string())
        .execute(&store.writer())
        .await
        .unwrap();
        (store, session)
    }

    fn secret(session: SessionId, kind: AgentSecretKind) -> AgentCredential {
        AgentCredential {
            id: AgentCredentialId::new(),
            session_id: session,
            generation: 1,
            kind,
            secret_hash: kind.random().unwrap().hash(),
            expires_at: NOW.plus(DAY),
            used_at: None,
            revoked_at: None,
            replaced_by: None,
        }
    }

    async fn now_is(store: &Engine, of: &AgentCredential) -> AgentCredential {
        let rows = store.agent_credentials(of.secret_hash.lookup()).await;
        let mut rows = rows.unwrap();
        assert_eq!(rows.len(), 1);
        rows.remove(0)
    }

    /// AT-SESS-11-7 and AT-SESS-11-2 in the store: a token gives a
    /// credential again until one of them is confirmed, and then no more.
    #[tokio::test]
    async fn a_launch_token_is_used_when_its_credential_is_confirmed() {
        let Some(dir) = Dir::ready() else { return };
        let (store, session) = store(&dir).await;
        let token = secret(session, AgentSecretKind::Launch);
        store.add_agent_credential(token.clone()).await.unwrap();
        assert_eq!(now_is(&store, &token).await, token);

        let [first, second, third] = [(); 3].map(|()| secret(session, AgentSecretKind::Session));
        let give =
            |c: &AgentCredential, now| store.first_agent_credential(token.id, c.clone(), now);
        assert!(give(&first, NOW).await.unwrap());
        assert!(give(&second, NOW).await.unwrap());
        assert_eq!(now_is(&store, &first).await.revoked_at, Some(NOW));
        assert_eq!(now_is(&store, &token).await.used_at, None);
        assert!(!give(&third, token.expires_at).await.unwrap(), "expired");

        store
            .confirm_agent_credential(second.id, NOW)
            .await
            .unwrap();
        let later = NOW.plus(DAY / 2);
        store
            .confirm_agent_credential(second.id, later)
            .await
            .unwrap();
        assert_eq!(now_is(&store, &token).await.used_at, Some(NOW));
        assert!(!give(&third, NOW).await.unwrap(), "used");
        assert_eq!(now_is(&store, &second).await.revoked_at, None);
        store.close().await;
    }

    /// AGNT-02 step 1.
    #[tokio::test]
    async fn another_launch_token_voids_the_one_before() {
        let Some(dir) = Dir::ready() else { return };
        let (store, session) = store(&dir).await;
        let [old, new] = [(); 2].map(|()| secret(session, AgentSecretKind::Launch));
        store.add_agent_credential(old.clone()).await.unwrap();
        store.add_agent_credential(new.clone()).await.unwrap();
        let credential = secret(session, AgentSecretKind::Session);
        let give = |token| store.first_agent_credential(token, credential.clone(), NOW);
        assert!(!give(old.id).await.unwrap());
        assert!(give(new.id).await.unwrap());
        store.close().await;
    }

    /// AGNT-02 step 7: two live credentials at most, an overlap of 60 s from
    /// the first acknowledgement, and nothing after a revocation.
    #[tokio::test]
    async fn a_rotation_overlaps_and_is_repeated() {
        let Some(dir) = Dir::ready() else { return };
        let (store, session) = store(&dir).await;
        let token = secret(session, AgentSecretKind::Launch);
        store.add_agent_credential(token.clone()).await.unwrap();
        let [a, b, c, d] = [(); 4].map(|()| secret(session, AgentSecretKind::Session));
        assert!(
            store
                .first_agent_credential(token.id, a.clone(), NOW)
                .await
                .unwrap()
        );
        let rotate = |old: &AgentCredential, new: &AgentCredential| {
            store.rotate_agent_credential(old.id, new.clone(), NOW)
        };
        assert!(rotate(&a, &b).await.unwrap());
        assert_eq!(now_is(&store, &a).await.revoked_at, None);
        assert!(rotate(&a, &c).await.unwrap(), "the first was not confirmed");
        assert_eq!(now_is(&store, &b).await.revoked_at, Some(NOW));

        store.confirm_agent_credential(c.id, NOW).await.unwrap();
        store
            .confirm_agent_credential(c.id, NOW.plus(OVERLAP))
            .await
            .unwrap();
        let overlap = now_is(&store, &a).await.revoked_at;
        assert_eq!(overlap, Some(NOW.plus(OVERLAP)));

        let count = store.revoke_agent_credentials(session, Vec::new(), NOW);
        assert_eq!(count.await.unwrap(), 3, "the token, the old and the new");
        assert_eq!(now_is(&store, &a).await.revoked_at, Some(NOW));
        assert!(!rotate(&c, &d).await.unwrap());
        store.close().await;
    }

    /// RECN-02 rule 6.
    #[tokio::test]
    async fn without_the_lease_nothing_changes() {
        let Some(dir) = Dir::ready() else { return };
        let (store, session) = store(&dir).await;
        store.seed("DELETE FROM leases").await.unwrap();
        let token = secret(session, AgentSecretKind::Launch);
        let error = store.add_agent_credential(token).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::StoreLeaseHeld);
        let error = store
            .revoke_agent_credentials(session, Vec::new(), NOW)
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::StoreLeaseHeld);
        store.close().await;
    }
}
