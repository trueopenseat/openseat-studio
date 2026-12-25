//! Sign-in sessions, failure counters and single steps.

use super::tokens::deny_approved_grants;
use super::users::{get, json, must_time, time, to_json, user_by_id, word};
use super::{SqliteStore, db, finish};
use crate::model::{
    Counter, FlowStep, FlowStepKind, NewSignIn, Page, Proof, Shown, SignInSession, SignedInWith,
    ThrottleKind, ThrottleRule, User,
};
use crate::repo::{Events, SignIns, unavailable};
use openseat_studio_types::Timestamp;
use openseat_studio_types::audit::{AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::authz::Role;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{LoginIdentityId, SignInSessionId, UserId};
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::secret::SecretHash;
use serde_json::Value;
use sqlx::sqlite::{SqliteConnection, SqliteRow};
use std::collections::BTreeSet;
use std::time::Duration;

fn hash(text: &str) -> Result<SecretHash> {
    SecretHash::from_hex(text).ok_or_else(|| unavailable("a stored hash is not a hash"))
}

fn session(row: &SqliteRow) -> Result<SignInSession> {
    Ok(SignInSession {
        id: SignInSessionId::parse(get(row, "id")?).map_err(unavailable)?,
        user_id: UserId::parse(get(row, "user_id")?).map_err(unavailable)?,
        method: word(row, "method")?,
        created_at: must_time(row, "created_at")?,
        auth_time: must_time(row, "auth_time")?,
        last_active_at: must_time(row, "last_active_at")?,
        expires_at: must_time(row, "expires_at")?,
        ended_at: time(row, "ended_at")?,
        end_reason: get(row, "end_reason")?,
        groups: json(row, "groups")?,
        roles: json(row, "roles")?,
    })
}

/// A sign-in session by its id, also an ended one.
#[allow(dead_code)] // The rights to session hosts are read with it.
pub(super) async fn sign_in_by_id(
    reader: &mut SqliteConnection,
    id: SignInSessionId,
) -> Result<Option<SignInSession>> {
    sqlx::query("SELECT * FROM sign_in_sessions WHERE id = ?")
        .bind(id.to_string())
        .fetch_optional(reader)
        .await
        .map_err(db)?
        .as_ref()
        .map(session)
        .transpose()
}

/// An event for something that another change ended: the same actor and
/// request as that change, and no person where there is no cause.
pub(super) fn consequence(kind: AuditKind, cause: Option<&NewAuditEvent>) -> NewAuditEvent {
    let actor = cause.map_or(openseat_studio_types::audit::Actor::SYSTEM, |c| c.actor);
    let mut event = NewAuditEvent::new(kind, actor, Outcome::Success);
    if let Some(cause) = cause {
        event.request_id = cause.request_id;
        event.source_addr.clone_from(&cause.source_addr);
        if let Some(via) = cause.detail.get("via") {
            event = event.with("via", via.clone());
        }
    }
    event
}

/// Refuses a change whose requester was signed out, or lost the token or the
/// role, after the request was admitted. The transaction of the change calls
/// it before it writes.
pub(super) async fn still_admitted(
    tx: &mut SqliteConnection,
    by: &Proof,
    now: Timestamp,
) -> Result<()> {
    let (query, refusal) = match &by.shown {
        Shown::SignIn(id) => (
            sqlx::query_scalar::<_, i64>(
                "SELECT 1 FROM sign_in_sessions
                 WHERE id = ? AND user_id = ? AND ended_at IS NULL AND expires_at / 1000 > ?",
            )
            .bind(id.to_string()),
            ErrorCode::AuthSessionExpired,
        ),
        Shown::Token(id) => (
            sqlx::query_scalar::<_, i64>(
                "SELECT 1 FROM api_tokens
                 WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at / 1000 > ?",
            )
            .bind(id.to_string()),
            ErrorCode::AuthInvalidToken,
        ),
    };
    let live = query
        .bind(by.user.to_string())
        .bind(now.seconds())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
    let user = user_by_id(&mut *tx, by.user).await?;
    let user = user.filter(|user| live.is_some() && user.disabled_at.is_none());
    let user = user.ok_or_else(|| Error::of(refusal))?;
    if by.administrator
        && !user.administrator
        && !signed_in_as_administrator(tx, user.id, now).await?
    {
        return Err(Error::of(ErrorCode::AccessDenied));
    }
    Ok(())
}

/// Ends one session that is live, and the rights to session hosts that came
/// from it. `false` where it had ended already.
async fn end_one(
    tx: &mut SqliteConnection,
    id: &str,
    reason: &str,
    now: Timestamp,
) -> Result<bool> {
    let done = sqlx::query(
        "UPDATE sign_in_sessions SET ended_at = ?, end_reason = ? WHERE id = ? AND ended_at IS NULL",
    )
    .bind(now.millis())
    .bind(reason)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    if done.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query(
        "UPDATE content_cookies SET revoked_at = ?, revoked_cause = 'sign_in_ended'
         WHERE sign_in_session_id = ? AND revoked_at IS NULL",
    )
    .bind(now.millis())
    .bind(id)
    .execute(tx)
    .await
    .map_err(db)?;
    Ok(true)
}

/// Ends the live sessions of a user but `keep`, with one event for each. The
/// device grants that the user approved are denied with them, because whoever
/// ends sign-ins wants nobody to come back through one.
pub(super) async fn end_live_sign_ins(
    tx: &mut SqliteConnection,
    user: UserId,
    keep: Option<SignInSessionId>,
    reason: &str,
    cause: Option<&NewAuditEvent>,
    events: &mut Events,
    now: Timestamp,
) -> Result<u32> {
    let live: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM sign_in_sessions
         WHERE user_id = ? AND ended_at IS NULL AND expires_at / 1000 > ? ORDER BY id",
    )
    .bind(user.to_string())
    .bind(now.seconds())
    .fetch_all(&mut *tx)
    .await
    .map_err(db)?;
    let mut ended = 0;
    for id in live {
        if keep.is_some_and(|k| k.to_string() == id) {
            continue;
        }
        if end_one(&mut *tx, &id, reason, now).await? {
            ended += 1;
            events.push(
                consequence(AuditKind::SignInSessionEnded, cause)
                    .about(id)
                    .because(reason),
            );
        }
    }
    deny_approved_grants(tx, user, cause, events, now).await?;
    Ok(ended)
}

/// Whether a live sign-in session of the user holds the administrator role.
pub(super) async fn signed_in_as_administrator(
    reader: &mut SqliteConnection,
    user: UserId,
    now: Timestamp,
) -> Result<bool> {
    let roles: Vec<String> = sqlx::query_scalar(
        "SELECT roles FROM sign_in_sessions
         WHERE user_id = ? AND ended_at IS NULL AND expires_at / 1000 > ?",
    )
    .bind(user.to_string())
    .bind(now.seconds())
    .fetch_all(reader)
    .await
    .map_err(db)?;
    for roles in roles {
        let roles: BTreeSet<Role> = serde_json::from_str(&roles).map_err(unavailable)?;
        if roles.contains(&Role::Administrator) {
            return Ok(true);
        }
    }
    Ok(false)
}

const HOUR: i64 = 3600;

impl ThrottleRule {
    /// The delay after `count` failures.
    fn delay(free: u32, max_delay: u64, count: usize) -> i64 {
        let over = u32::try_from(count).unwrap_or(u32::MAX).checked_sub(free);
        let delay = over.map_or(0, |n| {
            1u64.checked_shl(n).unwrap_or(u64::MAX).min(max_delay)
        });
        i64::try_from(delay).unwrap_or(i64::MAX)
    }

    /// Drops the failures that count no more, and those above what the rule
    /// can tell apart, so that a counter never grows without end.
    fn keep(self, failures: &mut Vec<Timestamp>, now: Timestamp) {
        let window = match self {
            Self::Delay { window, .. } => window,
            Self::Cap { window, .. } => Some(window),
        };
        match (self, window) {
            (_, Some(window)) => {
                let window = i64::try_from(window).unwrap_or(i64::MAX);
                failures.retain(|at| at.seconds().saturating_add(window) > now.seconds());
            }
            (
                Self::Delay {
                    free, max_delay, ..
                },
                None,
            ) => {
                let delay = Self::delay(free, max_delay, failures.len());
                if failures
                    .last()
                    .is_some_and(|last| now.seconds() >= last.seconds() + delay + HOUR)
                {
                    failures.clear();
                }
            }
            (Self::Cap { .. }, None) => {}
        }
        // Twelve doublings reach the longest delay that a key allows.
        let most = match self {
            Self::Delay { free, .. } => free as usize + 13,
            Self::Cap { most, .. } => most as usize,
        };
        failures.drain(..failures.len().saturating_sub(most));
    }

    /// The seconds until the next attempt may be made.
    fn wait(self, failures: &[Timestamp], now: Timestamp) -> i64 {
        let left = |at: Timestamp, span: i64| {
            // A clock that was set back makes nobody wait longer than the rule.
            (at.seconds() + span - now.seconds()).clamp(0, span)
        };
        match self {
            Self::Delay {
                free, max_delay, ..
            } => failures.last().map_or(0, |last| {
                left(*last, Self::delay(free, max_delay, failures.len()))
            }),
            Self::Cap { most, window } => {
                if failures.len() < most as usize {
                    0
                } else {
                    let window = i64::try_from(window).unwrap_or(i64::MAX);
                    failures.first().map_or(0, |first| left(*first, window))
                }
            }
        }
    }
}

const fn kind_word(kind: ThrottleKind) -> &'static str {
    match kind {
        ThrottleKind::Pair => "pair",
        ThrottleKind::Address => "address",
        ThrottleKind::UserCode => "user_code",
    }
}

async fn read_failures(
    reader: &mut SqliteConnection,
    counter: &Counter,
    now: Timestamp,
) -> Result<Vec<Timestamp>> {
    let text: Option<String> =
        sqlx::query_scalar("SELECT failures FROM sign_in_throttle WHERE kind = ? AND subject = ?")
            .bind(kind_word(counter.kind))
            .bind(&counter.subject)
            .fetch_optional(reader)
            .await
            .map_err(db)?;
    let mut failures: Vec<i64> = match text {
        Some(text) => serde_json::from_str(&text).map_err(unavailable)?,
        None => Vec::new(),
    };
    failures.sort_unstable();
    let mut failures = failures.into_iter().map(Timestamp::from_millis).collect();
    counter.rule.keep(&mut failures, now);
    Ok(failures)
}

async fn write_failures(
    tx: &mut SqliteConnection,
    counter: &Counter,
    failures: &[Timestamp],
) -> Result<()> {
    let failures: Vec<i64> = failures.iter().map(|at| at.millis()).collect();
    sqlx::query(
        "INSERT INTO sign_in_throttle (kind, subject, failures) VALUES (?, ?, ?)
         ON CONFLICT (kind, subject) DO UPDATE SET failures = excluded.failures",
    )
    .bind(kind_word(counter.kind))
    .bind(&counter.subject)
    .bind(to_json(&failures)?)
    .execute(tx)
    .await
    .map(drop)
    .map_err(db)
}

fn step(row: &SqliteRow) -> Result<FlowStep> {
    let user: Option<&str> = get(row, "user_id")?;
    Ok(FlowStep {
        id_hash: hash(get(row, "id_hash")?)?,
        kind: word(row, "kind")?,
        user_id: user.map(UserId::parse).transpose().map_err(unavailable)?,
        source_address: get(row, "source_address")?,
        created_at: must_time(row, "created_at")?,
        expires_at: must_time(row, "expires_at")?,
        used_at: time(row, "used_at")?,
        values: json(row, "values")?,
    })
}

async fn add_step(tx: &mut SqliteConnection, step: &FlowStep) -> Result<()> {
    sqlx::query(
        "INSERT INTO flow_steps (id_hash, kind, user_id, source_address, created_at,
             expires_at, used_at, \"values\")
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(step.id_hash.to_hex())
    .bind(match step.kind {
        FlowStepKind::PasswordChange => "password_change",
        FlowStepKind::Handoff => "handoff",
        FlowStepKind::Oidc => "oidc",
        FlowStepKind::SshStream => "ssh_stream",
    })
    .bind(step.user_id.map(|id| id.to_string()))
    .bind(&step.source_address)
    .bind(step.created_at.millis())
    .bind(step.expires_at.millis())
    .bind(step.used_at.map(Timestamp::millis))
    .bind(to_json(&step.values)?)
    .execute(tx)
    .await
    .map(drop)
    .map_err(db)
}

/// The value of a step that is erased when the step is used (DATA-02).
const VERIFIER: &str = "verifier";

/// Uses a step inside a transaction, and gives it as it was. `None` where it
/// is used, over or unknown.
pub(super) async fn use_step_in(
    tx: &mut SqliteConnection,
    id_hash: SecretHash,
    now: Timestamp,
) -> Result<Option<FlowStep>> {
    let row = sqlx::query(
        "SELECT * FROM flow_steps WHERE id_hash = ? AND used_at IS NULL
             AND expires_at / 1000 > ?",
    )
    .bind(id_hash.to_hex())
    .bind(now.seconds())
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?;
    let Some(mut found) = row.as_ref().map(step).transpose()? else {
        return Ok(None);
    };
    let mut left = found.values.clone();
    if let Some(values) = left.as_object_mut() {
        values.remove(VERIFIER);
    }
    let used = sqlx::query(
        "UPDATE flow_steps SET used_at = ?, \"values\" = ?
         WHERE id_hash = ? AND used_at IS NULL",
    )
    .bind(now.millis())
    .bind(to_json(&left)?)
    .bind(id_hash.to_hex())
    .execute(tx)
    .await
    .map_err(db)?;
    found.used_at = Some(now);
    Ok((used.rows_affected() == 1).then_some(found))
}

/// Judges again what a person signed in with, and keeps the name that a
/// provider proposed in place of the one before.
async fn still_linked(
    tx: &mut SqliteConnection,
    session: &SignInSession,
    with: &SignedInWith,
) -> Result<()> {
    let user = session.user_id.to_string();
    let (done, refusal) = match with {
        SignedInWith::Password(identity, checked) => (
            sqlx::query(
                "SELECT 1 FROM login_identities WHERE id = ? AND user_id = ? AND password_hash = ?
                     AND one_time_expires_at IS NULL",
            )
            .bind(identity.to_string())
            .bind(user)
            .bind(checked)
            .fetch_optional(tx)
            .await
            .map_err(db)?
            .is_some(),
            ErrorCode::AuthInvalidCredentials,
        ),
        SignedInWith::External {
            account_key,
            posix_name,
            ..
        } => (
            sqlx::query(
                "UPDATE login_identities SET posix_name_proposals = ?
                 WHERE method = ? AND account_key = ? AND user_id = ?",
            )
            .bind(to_json(&posix_name.iter().collect::<Vec<_>>())?)
            .bind(session.method.as_str())
            .bind(account_key)
            .bind(user)
            .execute(tx)
            .await
            .map_err(db)?
            .rows_affected()
                == 1,
            ErrorCode::IdentityUnmapped,
        ),
    };
    done.then_some(()).ok_or_else(|| Error::of(refusal))
}

impl SignIns for SqliteStore {
    fn create_sign_in(
        &self,
        new: NewSignIn,
        mut events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<SignInSession>> {
        Box::pin(async move {
            let mut session = new.session;
            let mut tx = self.begin().await?;
            let user = user_by_id(&mut tx, session.user_id)
                .await?
                .filter(|user| user.disabled_at.is_none())
                .ok_or_else(|| Error::of(ErrorCode::AuthNotPermitted))?;
            still_linked(&mut tx, &session, &new.with).await?;
            let (uid, gid) = match new.with {
                SignedInWith::Password(..) => (None, None),
                SignedInWith::External {
                    proposed_uid,
                    proposed_gid,
                    ..
                } => (proposed_uid, proposed_gid),
            };
            session.roles = BTreeSet::from([Role::User]);
            if user.administrator || new.group_administrator {
                session.roles.insert(Role::Administrator);
            }
            session.groups.sort_unstable();
            session.groups.dedup();
            let groups = to_json(&session.groups)?;
            if let Some(event) = events.first_mut() {
                let roles: Vec<&str> = session.roles.iter().map(|r| r.as_str()).collect();
                event.detail.insert("roles".to_owned(), roles.into());
            }
            let cause = events.first().cloned();
            let ended = |id: String, reason: &str| {
                consequence(AuditKind::SignInSessionEnded, cause.as_ref())
                    .about(id)
                    .because(reason)
            };

            if let Some(previous) = new.previous {
                let row = sqlx::query(
                    "SELECT id, user_id FROM sign_in_sessions
                     WHERE id_hash = ? AND ended_at IS NULL AND expires_at / 1000 > ?",
                )
                .bind(previous.to_hex())
                .bind(now.seconds())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
                if let Some(row) = row {
                    let id: String = get(&row, "id")?;
                    let owner: &str = get(&row, "user_id")?;
                    let reason = if owner == session.user_id.to_string() {
                        "sign_out"
                    } else {
                        "revocation"
                    };
                    if end_one(&mut tx, &id, reason, now).await? {
                        events.push(ended(id, reason));
                    }
                }
            }

            let live: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM sign_in_sessions
                 WHERE user_id = ? AND ended_at IS NULL AND expires_at / 1000 > ?
                 ORDER BY last_active_at, id",
            )
            .bind(session.user_id.to_string())
            .bind(now.seconds())
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
            let over = (live.len() + 1).saturating_sub(new.most as usize);
            for id in live.into_iter().take(over) {
                if end_one(&mut tx, &id, "revocation", now).await? {
                    events.push(ended(id, "revocation"));
                }
            }

            sqlx::query(
                "INSERT INTO sign_in_sessions (id, id_hash, user_id, method, created_at, auth_time,
                     last_active_at, expires_at, proposed_uid, proposed_gid, groups, roles)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(session.id.to_string())
            .bind(new.id_hash.to_hex())
            .bind(session.user_id.to_string())
            .bind(session.method.as_str())
            .bind(session.created_at.millis())
            .bind(session.auth_time.millis())
            .bind(session.last_active_at.millis())
            .bind(session.expires_at.millis())
            .bind(uid)
            .bind(gid)
            .bind(&groups)
            .bind(to_json(&session.roles)?)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            sqlx::query("UPDATE users SET external_groups = ?, groups_at = ? WHERE id = ?")
                .bind(&groups)
                .bind(now.millis())
                .bind(session.user_id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            finish(tx, events, now).await?;
            Ok(session)
        })
    }

    fn follow_proxy(&self, session: SignInSession, now: Timestamp) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            let groups = to_json(&session.groups)?;
            let live = sqlx::query(
                "UPDATE sign_in_sessions
                 SET groups = ?, auth_time = ?, last_active_at = ?, expires_at = ?
                 WHERE id = ? AND ended_at IS NULL",
            )
            .bind(&groups)
            .bind(session.auth_time.millis())
            .bind(session.last_active_at.millis())
            .bind(session.expires_at.millis())
            .bind(session.id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            if live.rows_affected() == 1 {
                sqlx::query(
                    "UPDATE users SET external_groups = ?1, groups_at = ?2
                     WHERE id = ?3 AND external_groups <> ?1",
                )
                .bind(&groups)
                .bind(now.millis())
                .bind(session.user_id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            }
            tx.commit().await.map_err(db)
        })
    }

    fn sign_in(&self, id_hash: SecretHash) -> BoxFuture<'_, Result<Option<(SignInSession, User)>>> {
        Box::pin(async move {
            let mut reader = self.readers.begin().await.map_err(db)?;
            let row = sqlx::query("SELECT * FROM sign_in_sessions WHERE id_hash = ?")
                .bind(id_hash.to_hex())
                .fetch_optional(&mut *reader)
                .await
                .map_err(db)?;
            let Some(session) = row.as_ref().map(session).transpose()? else {
                return Ok(None);
            };
            let user = user_by_id(&mut reader, session.user_id).await?;
            Ok(user.map(|user| (session, user)))
        })
    }

    fn touch_sign_in(
        &self,
        id: SignInSessionId,
        last_active_at: Timestamp,
        expires_at: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            sqlx::query(
                "UPDATE sign_in_sessions SET last_active_at = ?1, expires_at = ?2
                 WHERE id = ?3 AND ended_at IS NULL AND last_active_at < ?1",
            )
            .bind(last_active_at.millis())
            .bind(expires_at.millis())
            .bind(id.to_string())
            .execute(&self.writer)
            .await
            .map(drop)
            .map_err(db)
        })
    }

    fn end_sign_in(
        &self,
        user: UserId,
        id: SignInSessionId,
        reason: String,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<bool>>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            let own: Option<i64> =
                sqlx::query_scalar("SELECT 1 FROM sign_in_sessions WHERE id = ? AND user_id = ?")
                    .bind(id.to_string())
                    .bind(user.to_string())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(db)?;
            if own.is_none() {
                return Ok(None);
            }
            if !end_one(&mut tx, &id.to_string(), &reason, now).await? {
                return Ok(Some(false));
            }
            finish(tx, events, now).await?;
            Ok(Some(true))
        })
    }

    fn end_sign_ins(
        &self,
        user: UserId,
        reason: String,
        by: Option<Proof>,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<u32>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            if let Some(by) = &by {
                still_admitted(&mut tx, by, now).await?;
            }
            let mut written = Events::new();
            let cause = events.first();
            let count =
                end_live_sign_ins(&mut tx, user, None, &reason, cause, &mut written, now).await?;
            finish(tx, written, now).await?;
            Ok(count)
        })
    }

    fn sign_ins(
        &self,
        user: UserId,
        now: Timestamp,
        page: Page<SignInSessionId>,
    ) -> BoxFuture<'_, Result<Vec<SignInSession>>> {
        Box::pin(async move {
            sqlx::query(
                "SELECT * FROM sign_in_sessions
                 WHERE user_id = ?1 AND ended_at IS NULL AND expires_at / 1000 > ?2
                   AND (?3 IS NULL OR id < ?3)
                 ORDER BY id DESC LIMIT ?4",
            )
            .bind(user.to_string())
            .bind(now.seconds())
            .bind(page.after.map(|id| id.to_string()))
            .bind(page.limit)
            .fetch_all(&self.readers)
            .await
            .map_err(db)?
            .iter()
            .map(session)
            .collect()
        })
    }

    fn recompute_sign_in_ends(&self, idle: Duration, max: Duration) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let millis = |span: Duration| i64::try_from(span.as_millis()).unwrap_or(i64::MAX / 4);
            sqlx::query(
                "UPDATE sign_in_sessions SET expires_at = MIN(last_active_at + ?, created_at + ?)
                 WHERE ended_at IS NULL",
            )
            .bind(millis(idle))
            .bind(millis(max))
            .execute(&self.writer)
            .await
            .map(drop)
            .map_err(db)
        })
    }

    fn reserve_attempt(
        &self,
        counters: Vec<Counter>,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<u64>>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            let mut held = Vec::new();
            let mut wait = 0;
            for counter in &counters {
                let failures = read_failures(&mut tx, counter, now).await?;
                wait = wait.max(counter.rule.wait(&failures, now));
                held.push(failures);
            }
            if wait > 0 {
                return Ok(u64::try_from(wait).ok());
            }
            for (counter, mut failures) in counters.iter().zip(held) {
                failures.push(now);
                write_failures(&mut tx, counter, &failures).await?;
            }
            tx.commit().await.map_err(db)?;
            Ok(None)
        })
    }

    fn undo_attempt(&self, counters: Vec<Counter>, at: Timestamp) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            for counter in &counters {
                let mut failures = read_failures(&mut tx, counter, at).await?;
                if let Some(place) = failures.iter().rposition(|f| *f == at) {
                    failures.remove(place);
                    write_failures(&mut tx, counter, &failures).await?;
                }
            }
            tx.commit().await.map_err(db)
        })
    }

    fn add_failure(&self, counter: Counter, at: Timestamp) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            let mut failures = read_failures(&mut tx, &counter, at).await?;
            failures.push(at);
            write_failures(&mut tx, &counter, &failures).await?;
            tx.commit().await.map_err(db)
        })
    }

    fn clear_failures(&self, kind: ThrottleKind, subject: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            sqlx::query("DELETE FROM sign_in_throttle WHERE kind = ? AND subject = ?")
                .bind(kind_word(kind))
                .bind(subject)
                .execute(&self.writer)
                .await
                .map(drop)
                .map_err(db)
        })
    }

    fn create_step(&self, step: FlowStep) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut writer = self.writer.acquire().await.map_err(db)?;
            add_step(&mut writer, &step).await
        })
    }

    fn start_flow(&self, step: FlowStep, most: u32) -> BoxFuture<'_, Result<Option<u64>>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            let now = step.created_at.seconds();
            let live: Vec<i64> = sqlx::query_scalar(
                "SELECT expires_at / 1000 FROM flow_steps
                 WHERE kind = 'oidc' AND source_address = ? AND used_at IS NULL
                   AND expires_at / 1000 > ? ORDER BY expires_at",
            )
            .bind(&step.source_address)
            .bind(now)
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
            if live.len() >= most as usize {
                let wait = live.first().map_or(1, |end| end - now);
                return Ok(Some(u64::try_from(wait).unwrap_or(1).max(1)));
            }
            add_step(&mut tx, &step).await?;
            tx.commit().await.map_err(db)?;
            Ok(None)
        })
    }

    fn open_password_change(
        &self,
        step: FlowStep,
        identity: LoginIdentityId,
        checked: String,
    ) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            let same: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM login_identities
                 WHERE id = ? AND password_hash = ? AND one_time_expires_at IS NOT NULL",
            )
            .bind(identity.to_string())
            .bind(checked)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
            if same.is_none() {
                return Ok(false);
            }
            // Only the newest change step of a user works (SIGN-02).
            sqlx::query(
                "DELETE FROM flow_steps
                 WHERE kind = 'password_change' AND user_id = ? AND used_at IS NULL",
            )
            .bind(step.user_id.map(|id| id.to_string()))
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            add_step(&mut tx, &step).await?;
            tx.commit().await.map_err(db)?;
            Ok(true)
        })
    }

    fn step(&self, id_hash: SecretHash) -> BoxFuture<'_, Result<Option<FlowStep>>> {
        Box::pin(async move {
            sqlx::query("SELECT * FROM flow_steps WHERE id_hash = ?")
                .bind(id_hash.to_hex())
                .fetch_optional(&self.readers)
                .await
                .map_err(db)?
                .as_ref()
                .map(step)
                .transpose()
        })
    }

    fn use_step(
        &self,
        id_hash: SecretHash,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<FlowStep>>> {
        Box::pin(async move {
            let mut tx = self.begin().await?;
            let used = use_step_in(&mut tx, id_hash, now).await?;
            tx.commit().await.map_err(db)?;
            Ok(used)
        })
    }

    fn note_step(&self, id_hash: SecretHash, values: Value) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            sqlx::query("UPDATE flow_steps SET \"values\" = ? WHERE id_hash = ?")
                .bind(to_json(&values)?)
                .bind(id_hash.to_hex())
                .execute(&self.writer)
                .await
                .map(drop)
                .map_err(db)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Dir, NOW};
    use super::*;
    use crate::repo::Users;
    use openseat_studio_types::identity::{KeptName, SignInMethod};
    use openseat_studio_types::secret::Secret;
    use std::time::Duration;

    const PAIR: ThrottleRule = ThrottleRule::Delay {
        free: 5,
        max_delay: 300,
        window: None,
    };

    fn at(second: i64) -> Timestamp {
        Timestamp::from_millis(second * 1000)
    }

    /// The numbers that SIGN-11 gives for the default keys.
    #[test]
    fn the_delay_doubles_from_the_fifth_failure_to_its_cap() {
        for (count, delay) in [(4, 0), (5, 1), (6, 2), (13, 256), (14, 300), (900, 300)] {
            assert_eq!(ThrottleRule::delay(5, 300, count), delay, "{count}");
        }
    }

    /// One pair can make at most 24 attempts in the first hour, 14 of them
    /// in the first 511 seconds, and 12 an hour after that.
    #[test]
    fn a_guesser_who_never_waits_too_long_gets_24_attempts_in_an_hour() {
        let mut failures = Vec::new();
        let mut made = Vec::new();
        for second in 0..7200 {
            PAIR.keep(&mut failures, at(second));
            while PAIR.wait(&failures, at(second)) == 0 {
                failures.push(at(second));
                made.push(second);
            }
        }
        let within = |from, to| made.iter().filter(|s| (from..to).contains(*s)).count();
        assert_eq!(within(0, 512), 14);
        assert_eq!(within(0, 3600), 24);
        assert_eq!(within(3600, 7200), 12);
        assert!(failures.len() <= 19);
    }

    #[test]
    fn a_pair_is_forgotten_an_hour_after_its_last_delay() {
        let mut failures = vec![at(0); 6];
        PAIR.keep(&mut failures, at(3601));
        assert_eq!(failures.len(), 6);
        PAIR.keep(&mut failures, at(3602));
        assert!(failures.is_empty());
    }

    #[test]
    fn a_clock_that_was_set_back_adds_no_wait() {
        assert_eq!(PAIR.wait(&[at(10_000); 5], at(0)), 1);
    }

    const USER: &str = "01900000-0000-7000-8000-000000000001";

    async fn with_user(dir: &Dir) -> SqliteStore {
        let store = dir.open().await.unwrap();
        let sql = format!(
            "INSERT INTO users (id, name, created_at, row_version) VALUES ('{USER}', 'ana', 0, 1);
             INSERT INTO login_identities (id, user_id, method, account_key)
             VALUES ('01900000-0000-7000-8000-000000000002', '{USER}', 'oidc', 'i|s-1');"
        );
        store.seed(Box::leak(sql.into_boxed_str())).await.unwrap();
        store
    }

    fn external(account_key: &str, posix_name: Option<&str>) -> NewSignIn {
        let kept = |value: &str| KeptName {
            from: "unix_name".into(),
            value: value.into(),
        };
        NewSignIn {
            session: SignInSession {
                id: SignInSessionId::new(),
                user_id: UserId::parse(USER).unwrap(),
                method: SignInMethod::Oidc,
                created_at: NOW,
                auth_time: NOW,
                last_active_at: NOW,
                expires_at: NOW.plus(Duration::from_secs(3600)),
                ended_at: None,
                end_reason: None,
                groups: vec!["staff".into()],
                roles: BTreeSet::new(),
            },
            id_hash: Secret::random().unwrap().hash(),
            previous: None,
            group_administrator: false,
            most: 20,
            with: SignedInWith::External {
                account_key: account_key.into(),
                posix_name: posix_name.map(kept),
                proposed_uid: None,
                proposed_gid: None,
            },
        }
    }

    /// SIGN-16: an administrator can unlink the account while its person is
    /// at the provider.
    #[tokio::test]
    async fn an_account_that_was_unlinked_meanwhile_does_not_sign_in() {
        let dir = Dir::new();
        let store = with_user(&dir).await;
        let user = UserId::parse(USER).unwrap();
        for name in [Some("ana"), None] {
            store
                .create_sign_in(external("i|s-1", name), vec![], NOW)
                .await
                .unwrap();
            let kept = &store.login_identities(user).await.unwrap()[0].posix_name_proposals;
            assert_eq!(kept.first().map(|k| k.value.as_str()), name);
            assert!(kept.len() < 2);
        }
        store.seed("DELETE FROM login_identities").await.unwrap();
        let refused = store.create_sign_in(external("i|s-1", None), vec![], NOW);
        assert_eq!(refused.await.unwrap_err().code, ErrorCode::IdentityUnmapped);
        let page = Page {
            after: None,
            limit: 20,
        };
        assert_eq!(store.sign_ins(user, NOW, page).await.unwrap().len(), 2);
    }

    /// The verifier of a flow is gone from the row as soon as it was used.
    #[tokio::test]
    async fn a_used_flow_keeps_no_verifier() {
        let dir = Dir::new();
        let store = with_user(&dir).await;
        let id_hash = Secret::random().unwrap().hash();
        let step = FlowStep {
            id_hash,
            kind: FlowStepKind::Oidc,
            user_id: None,
            source_address: "192.0.2.1".into(),
            created_at: NOW,
            expires_at: NOW.plus(Duration::from_secs(600)),
            used_at: None,
            values: serde_json::json!({ VERIFIER: "sealed", "state": "s" }),
        };
        assert_eq!(store.start_flow(step, 1).await.unwrap(), None);
        let used = store.use_step(id_hash, NOW).await.unwrap().unwrap();
        assert_eq!(used.values[VERIFIER], "sealed");
        let left: String = sqlx::query_scalar("SELECT \"values\" FROM flow_steps")
            .fetch_one(&store.writer)
            .await
            .unwrap();
        assert_eq!(left, "{\"state\":\"s\"}");
        assert!(store.use_step(id_hash, NOW).await.unwrap().is_none());
    }

    /// An ended session takes nothing from the proxy any more, and neither
    /// does its user.
    #[tokio::test]
    async fn an_ended_sign_in_follows_no_proxy() {
        let dir = Dir::new();
        let store = with_user(&dir).await;
        let mut session = store
            .create_sign_in(external("i|s-1", None), vec![], NOW)
            .await
            .unwrap();
        let user = session.user_id;
        let ended = store.end_sign_in(user, session.id, "revocation".into(), vec![], NOW);
        assert_eq!(ended.await.unwrap(), Some(true));
        session.groups = vec!["other".into()];
        store.follow_proxy(session, NOW).await.unwrap();
        let user = store.user(user).await.unwrap().unwrap();
        assert_eq!(user.external_groups, ["staff"]);
    }
}
