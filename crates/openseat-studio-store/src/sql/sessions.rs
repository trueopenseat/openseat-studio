//! Sessions, objects, history, start-up tails and findings.

use super::common::number;
use super::dialect::session_type_is;
use super::sign_ins::still_admitted;
use super::upkeep::not_draining;
use super::{Connection, Database, Engine, Record, db, finish, idempotency};
use crate::model::{
    ContentCookie, Extension, Finding, IntentChange, LiveObjects, NewSession, ObjectChange, Page,
    SessionChange, SessionFilter, SessionObject, StartupLog, Step,
};
use crate::repo::{Events, Sessions, unavailable};
use openseat_studio_types::audit::{Actor, ActorKind, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::id::{SessionEventId, SessionId, UserId};
use openseat_studio_types::launcher::{BoxFuture, StartMark};
use openseat_studio_types::session::{
    EventActor, Intent, LifecycleActor, ObjectRowStatus, Reason, Session, SessionEvent,
    SessionState, StateReason, Transition, is_starting_step,
};
use openseat_studio_types::{Handle, Timestamp};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::{QueryBuilder, Row};
use std::collections::HashMap;
use std::sync::PoisonError;

/// The start-up tails that a session keeps, the one of its generation among
/// them (DL-226).
const TAILS: i64 = 5;

const SESSION: &str = "SELECT id, spec, handle, state, state_reason, generation, intent, intent_at,
     intent_actor, intent_attempts, intent_last_error, created_at, state_changed_at, row_version
     FROM sessions WHERE ";
const OBJECT: &str =
    "SELECT session_id, generation, backend, object_name, nonce, start_mark, needs,
     status, identity, created_at, removed_at, script_result, start_hooks, stop_hooks_started_at
     FROM session_objects WHERE ";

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

fn json<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(unavailable)
}

fn from_json<T: DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(unavailable)
}

fn maybe_json<T: Serialize>(value: Option<&T>) -> Result<Option<String>> {
    value.map(json).transpose()
}

fn from_maybe_json<T: DeserializeOwned>(text: Option<&str>) -> Result<Option<T>> {
    text.map(from_json).transpose()
}

/// A stored word of a closed set.
fn known<T>(found: Option<T>) -> Result<T> {
    found.ok_or_else(|| unavailable("a stored word is not known"))
}

pub(super) fn session_of(row: &Record) -> Result<Session> {
    Ok(Session {
        id: SessionId::parse(get(row, "id")?).map_err(unavailable)?,
        handle: Handle::parse(get(row, "handle")?).map_err(unavailable)?,
        spec: from_json(get(row, "spec")?)?,
        state: known(SessionState::from_word(get(row, "state")?))?,
        reason: from_json(get(row, "state_reason")?)?,
        generation: number(row, "generation")?,
        intent: known(Intent::from_word(get(row, "intent")?))?,
        intent_at: maybe_time(row, "intent_at")?,
        intent_actor: from_maybe_json(get(row, "intent_actor")?)?,
        intent_attempts: number(row, "intent_attempts")?,
        intent_last_error: from_maybe_json(get(row, "intent_last_error")?)?,
        created_at: time(row, "created_at")?,
        state_changed_at: time(row, "state_changed_at")?,
        row_version: get(row, "row_version")?,
    })
}

fn object_of(row: &Record) -> Result<SessionObject> {
    Ok(SessionObject {
        session_id: SessionId::parse(get(row, "session_id")?).map_err(unavailable)?,
        generation: number(row, "generation")?,
        backend: get(row, "backend")?,
        object_name: ObjectName::parse(get(row, "object_name")?).map_err(unavailable)?,
        nonce: get(row, "nonce")?,
        start_mark: get::<Option<&str>>(row, "start_mark")?
            .map(StartMark::parse)
            .transpose()
            .map_err(unavailable)?,
        needs: from_json(get(row, "needs")?)?,
        status: known(ObjectRowStatus::from_word(get(row, "status")?))?,
        identity: from_maybe_json(get(row, "identity")?)?,
        created_at: time(row, "created_at")?,
        removed_at: maybe_time(row, "removed_at")?,
        extension: Extension {
            scripted: from_maybe_json(get(row, "script_result")?)?,
            start_hooks: from_json(get(row, "start_hooks")?)?,
            stop_hooks_started_at: maybe_time(row, "stop_hooks_started_at")?,
        },
    })
}

fn event_of(row: &Record) -> Result<SessionEvent> {
    let state = |name| -> Result<Option<SessionState>> {
        let word: Option<&str> = get(row, name)?;
        word.map(|w| known(SessionState::from_word(w))).transpose()
    };
    let actor: Option<&str> = get(row, "actor")?;
    Ok(SessionEvent {
        id: SessionEventId::parse(get(row, "id")?).map_err(unavailable)?,
        session_id: SessionId::parse(get(row, "session_id")?).map_err(unavailable)?,
        at: time(row, "at")?,
        from_state: state("from_state")?,
        to_state: known(state("to_state")?)?,
        reason: known(Reason::from_word(get(row, "reason")?))?,
        actor: EventActor {
            kind: known(LifecycleActor::from_word(get(row, "actor_kind")?))?,
            id: actor.map(UserId::parse).transpose().map_err(unavailable)?,
        },
        generation: number(row, "generation")?,
    })
}

fn finding_of(row: &Record) -> Result<Finding> {
    Ok(Finding {
        key: get(row, "finding_key")?,
        class: get(row, "class")?,
        first_seen_at: time(row, "first_seen_at")?,
        last_seen_at: time(row, "last_seen_at")?,
        listings_seen: number(row, "listings_seen")?,
        removing_since: maybe_time(row, "removing_since")?,
    })
}

async fn insert_object(tx: &mut Connection, object: &SessionObject) -> Result<()> {
    sqlx::query(
        "INSERT INTO session_objects (session_id, generation, backend, object_name, nonce,
             start_mark, needs, status, identity, created_at, removed_at, script_result,
             start_hooks, stop_hooks_started_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(object.session_id.to_string())
    .bind(i64::from(object.generation))
    .bind(&object.backend)
    .bind(object.object_name.as_str())
    .bind(&object.nonce)
    .bind(object.start_mark.as_ref().map(StartMark::as_str))
    .bind(json(&object.needs)?)
    .bind(object.status.as_str())
    .bind(maybe_json(object.identity.as_ref())?)
    .bind(object.created_at.millis())
    .bind(object.removed_at.map(Timestamp::millis))
    .bind(maybe_json(object.extension.scripted.as_ref())?)
    .bind(json(&object.extension.start_hooks)?)
    .bind(
        object
            .extension
            .stop_hooks_started_at
            .map(Timestamp::millis),
    )
    .execute(tx)
    .await
    .map(drop)
    .map_err(db)
}

async fn insert_event(tx: &mut Connection, event: &SessionEvent) -> Result<()> {
    sqlx::query(
        "INSERT INTO session_events (id, session_id, at, from_state, to_state, reason, actor_kind,
             actor, generation)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(event.id.to_string())
    .bind(event.session_id.to_string())
    .bind(event.at.millis())
    .bind(event.from_state.map(SessionState::as_str))
    .bind(event.to_state.as_str())
    .bind(event.reason.as_str())
    .bind(event.actor.kind.as_str())
    .bind(event.actor.id.map(|id| id.to_string()))
    .bind(i64::from(event.generation))
    .execute(tx)
    .await
    .map(drop)
    .map_err(db)
}

/// Changes the columns that are given. A nonce, a start mark and an
/// identity that are recorded stay: an object row names one incarnation for
/// ever.
async fn update_object(
    tx: &mut Connection,
    session: SessionId,
    change: &ObjectChange,
    now: Timestamp,
) -> Result<()> {
    let removed = change.status == Some(ObjectRowStatus::Removed);
    sqlx::query(
        "UPDATE session_objects SET nonce = COALESCE(nonce, $1),
             start_mark = COALESCE(start_mark, $2), needs = COALESCE($3, needs),
             status = COALESCE($4, status), identity = COALESCE(identity, $5),
             removed_at = COALESCE(removed_at, $6), start_hooks = COALESCE($7, start_hooks),
             stop_hooks_started_at = COALESCE(stop_hooks_started_at, $8)
         WHERE session_id = $9 AND generation = $10",
    )
    .bind(&change.nonce)
    .bind(change.start_mark.as_ref().map(StartMark::as_str))
    .bind(maybe_json(change.needs.as_ref())?)
    .bind(change.status.map(ObjectRowStatus::as_str))
    .bind(maybe_json(change.identity.as_ref())?)
    .bind(removed.then_some(now.millis()))
    .bind(maybe_json(change.start_hooks.as_ref())?)
    .bind(change.stop_hooks_started_at.map(Timestamp::millis))
    .bind(session.to_string())
    .bind(i64::from(change.generation))
    .execute(tx)
    .await
    .map(drop)
    .map_err(db)
}

/// Marks every object row of a session that is not removed.
async fn mark_objects(
    tx: &mut Connection,
    session: SessionId,
    status: ObjectRowStatus,
    now: Timestamp,
) -> Result<()> {
    let removed = status == ObjectRowStatus::Removed;
    sqlx::query(
        "UPDATE session_objects SET status = $1, removed_at = $2
         WHERE session_id = $3 AND status <> 'removed'",
    )
    .bind(status.as_str())
    .bind(removed.then_some(now.millis()))
    .bind(session.to_string())
    .execute(tx)
    .await
    .map(drop)
    .map_err(db)
}

async fn delete_tails(tx: &mut Connection, session: SessionId, below: i64) -> Result<()> {
    sqlx::query("DELETE FROM session_startup_log WHERE session_id = $1 AND generation < $2")
        .bind(session.to_string())
        .bind(below)
        .execute(tx)
        .await
        .map(drop)
        .map_err(db)
}

/// The intent that a transition writes. `None` leaves it as it is.
const fn intent_after(t: Transition) -> Option<Intent> {
    use Transition as T;
    match t {
        T::T1 | T::T15 => Some(Intent::Start),
        T::T6 | T::T7 => Some(Intent::Stop),
        T::T16 | T::T18 => Some(Intent::Delete),
        T::T2 => None,
        _ => Some(Intent::None),
    }
}

/// Refuses where the owner of a session has another one on its backend that is
/// not stopped. Their home is there for one at a time (HOME-02).
async fn is_alone(tx: &mut Connection, session: &Session) -> Result<()> {
    let other: Option<String> = sqlx::query_scalar(
        "SELECT id FROM sessions
         WHERE owner_id = $1 AND backend = $2 AND id <> $3
             AND state NOT IN ('stopped', 'deleted') LIMIT 1",
    )
    .bind(session.spec.owner.to_string())
    .bind(&session.spec.backend)
    .bind(session.id.to_string())
    .fetch_optional(tx)
    .await
    .map_err(db)?;
    match other {
        None => Ok(()),
        Some(_) => Err(Error::of(ErrorCode::SessionLimitReached)
            .with("limit", 1)
            .with("backend", session.spec.backend.clone())),
    }
}

/// The generation after the last one that gave an object its name. That is one
/// more than the session has, but for a restore, which brings back an older
/// generation and leaves a row for the last one (SOPS-04).
async fn next_generation(tx: &mut Connection, session: &Session) -> Result<u32> {
    let last: Option<i64> =
        sqlx::query_scalar("SELECT MAX(generation) FROM session_objects WHERE session_id = $1")
            .bind(session.id.to_string())
            .fetch_one(tx)
            .await
            .map_err(db)?;
    let last = u32::try_from(last.unwrap_or(0)).map_err(unavailable)?;
    Ok(last.max(session.generation).saturating_add(1))
}

/// Moves the record, and the rows that the transition means, as
/// [`SessionChange`] says.
async fn transition(
    tx: &mut Connection,
    session: &mut Session,
    t: Transition,
    reason: StateReason,
    change: &SessionChange,
    now: Timestamp,
) -> Result<()> {
    let to = t.apply(
        Some((session.state, session.reason.code)),
        change.actor.kind,
        reason.code,
    )?;
    if let Some(intent) = intent_after(t) {
        let running = intent != Intent::None;
        let given = change.intent.as_ref();
        session.intent = intent;
        session.intent_at = running.then(|| given.and_then(|i| i.at).unwrap_or(now));
        session.intent_actor = running.then(|| given.and_then(|i| i.actor).unwrap_or(change.actor));
        session.intent_attempts = 0;
        session.intent_last_error = None;
    }
    session.state = to;
    session.state_changed_at = now;
    session.reason = reason;
    match t {
        Transition::T6 | Transition::T7 | Transition::T16 | Transition::T18 => {
            mark_objects(tx, session.id, ObjectRowStatus::Removing, now).await?;
        }
        Transition::T8 => mark_objects(tx, session.id, ObjectRowStatus::Removed, now).await?,
        Transition::T17 => {
            if change.actor.kind == LifecycleActor::System {
                mark_objects(tx, session.id, ObjectRowStatus::Removed, now).await?;
            }
            delete_tails(tx, session.id, i64::MAX).await?;
        }
        Transition::T15 => {
            mark_objects(tx, session.id, ObjectRowStatus::Stale, now).await?;
            session.generation = next_generation(tx, session).await?;
            let new = change.object.clone().unwrap_or_default();
            let object = SessionObject {
                session_id: session.id,
                generation: session.generation,
                backend: session.spec.backend.clone(),
                object_name: session.handle.object_name(session.generation),
                nonce: None,
                start_mark: new.start_mark,
                needs: new.needs.unwrap_or_default(),
                status: ObjectRowStatus::Creating,
                identity: new.identity,
                created_at: session.intent_at.unwrap_or(now),
                removed_at: None,
                extension: Extension {
                    scripted: new.scripted,
                    start_hooks: new.start_hooks.unwrap_or_default(),
                    stop_hooks_started_at: None,
                },
            };
            insert_object(tx, &object).await?;
            delete_tails(tx, session.id, i64::from(session.generation) - TAILS + 1).await?;
        }
        _ => {}
    }
    Ok(())
}

/// Applies the step and the counters of a change that is no transition.
fn step_aside(session: &mut Session, change: &SessionChange) -> Result<()> {
    if let Step::Reason(reason) = &change.step {
        let same = reason.code == session.reason.code;
        let step = session.state == SessionState::Starting
            && is_starting_step(session.reason.code, reason.code);
        if !same && !step {
            return Err(session.state.refusal());
        }
        session.reason = reason.clone();
    }
    if let Some(IntentChange {
        intent,
        at,
        actor,
        attempts,
        last_error,
    }) = change.intent.clone()
    {
        if intent != session.intent {
            return Err(session.state.refusal());
        }
        session.intent_at = at.or(session.intent_at);
        session.intent_actor = actor.or(session.intent_actor);
        session.intent_attempts = attempts;
        session.intent_last_error = last_error;
    }
    Ok(())
}

/// Makes one change inside a transaction. `None` where the version is another
/// one; then nothing is written.
async fn change_in(
    tx: &mut Connection,
    change: SessionChange,
    now: Timestamp,
) -> Result<Option<Session>> {
    let row = QueryBuilder::new(SESSION)
        .push("id = ")
        .push_bind(change.id.to_string())
        .push(" AND row_version = ")
        .push_bind(change.row_version)
        .build()
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
    let Some(row) = row else { return Ok(None) };
    let mut session = session_of(&row)?;
    let (state, code) = (session.state, session.reason.code);
    let resumed = matches!(change.step, Step::Transition(Transition::T15, _));
    if let Some(by) = &change.by {
        still_admitted(&mut *tx, by, now).await?;
    }
    if resumed {
        not_draining(&mut *tx).await?;
        // Disabling leaves a stopped session as it is, so its version does
        // not show that the owner was disabled in the meantime.
        let disabled: Option<i64> = sqlx::query_scalar(
            "SELECT CAST(1 AS BIGINT) FROM users WHERE id = $1 AND disabled_at IS NOT NULL",
        )
        .bind(session.spec.owner.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if disabled.is_some() {
            return Err(Error::of(ErrorCode::AccessDenied));
        }
        if change.object.as_ref().is_some_and(|object| object.alone) {
            is_alone(&mut *tx, &session).await?;
        }
    }
    if let Step::Transition(t, reason) = change.step.clone() {
        transition(&mut *tx, &mut session, t, reason, &change, now).await?;
    } else {
        step_aside(&mut session, &change)?;
    }
    if let Some(object) = change.object.as_ref().filter(|_| !resumed) {
        update_object(&mut *tx, session.id, object, now).await?;
    }
    if change.revoke_agent || resumed {
        // One in its overlap has a time ahead, and ends now too.
        super::agent_credentials::revoke_all(&mut *tx, session.id, now).await?;
    }
    if let Some(cause) = &change.end_content_access {
        sqlx::query(
            "UPDATE content_cookies SET revoked_at = $1, revoked_cause = $2
                 WHERE session_id = $3 AND revoked_at IS NULL",
        )
        .bind(now.millis())
        .bind(cause)
        .bind(session.id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    }
    if change.end_content_access.is_some() || resumed {
        super::sharing::end_grants(&mut *tx, session.id, now).await?;
    }
    session.row_version += 1;
    sqlx::query(
        "UPDATE sessions SET state = $1, state_reason = $2, generation = $3, intent = $4,
                 intent_at = $5, intent_actor = $6, intent_attempts = $7, intent_last_error = $8,
                 state_changed_at = $9, row_version = $10
             WHERE id = $11",
    )
    .bind(session.state.as_str())
    .bind(json(&session.reason)?)
    .bind(i64::from(session.generation))
    .bind(session.intent.as_str())
    .bind(session.intent_at.map(Timestamp::millis))
    .bind(maybe_json(session.intent_actor.as_ref())?)
    .bind(i64::from(session.intent_attempts))
    .bind(maybe_json(session.intent_last_error.as_ref())?)
    .bind(session.state_changed_at.millis())
    .bind(session.row_version)
    .bind(session.id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    if state != session.state || code != session.reason.code {
        let event = SessionEvent {
            id: change.event_id,
            session_id: session.id,
            at: now,
            from_state: Some(state),
            to_state: session.state,
            reason: session.reason.code,
            actor: change.actor,
            generation: session.generation,
        };
        insert_event(&mut *tx, &event).await?;
    }
    Ok(Some(session))
}

/// Asks for the end of every session of a user who is disabled or deleted
/// (DL-308), inside the transaction of that change: what starts, runs or
/// failed is stopped as by an administrator, and what waits is deleted. The
/// rest goes on. The caller writes the events that it returns.
///
/// It asks for no lease, because a command on the server host does this
/// beside the server; the server's own changes see another `row_version`.
pub(super) async fn end_sessions_of(
    tx: &mut Connection,
    user: UserId,
    actor: Actor,
    now: Timestamp,
) -> Result<Events> {
    let rows = QueryBuilder::new(SESSION)
        .push("state IN ('pending', 'starting', 'running', 'failed') AND owner_id = ")
        .push_bind(user.to_string())
        .build()
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
    let mut events = Vec::new();
    for row in &rows {
        let session = session_of(row)?;
        let (t, code, kind) = match session.state {
            SessionState::Pending => (
                Transition::T16,
                Reason::DeleteRequested,
                AuditKind::SessionDeleted,
            ),
            state => (
                Transition::for_stop(state)?,
                Reason::StopRequestedByAdministrator,
                AuditKind::SessionStopped,
            ),
        };
        let mut event = NewAuditEvent::new(kind, actor, Outcome::Success).about(session.id);
        if kind == AuditKind::SessionStopped {
            event = event
                .with("generation", session.generation)
                .with("reason", code.as_str());
        }
        if actor.kind == ActorKind::Anonymous {
            event = event.with("via", "command");
        } else if actor.id != Some(user) {
            event = event.with("owner", user.to_string());
        }
        let change = SessionChange {
            id: session.id,
            row_version: session.row_version,
            step: Step::Transition(
                t,
                StateReason {
                    code,
                    detail: code.sentence().to_owned(),
                },
            ),
            actor: EventActor {
                kind: LifecycleActor::Administrator,
                id: actor.id,
            },
            event_id: SessionEventId::new(),
            intent: None,
            object: None,
            end_content_access: Some(
                if t == Transition::T16 {
                    "delete"
                } else {
                    "stop"
                }
                .into(),
            ),
            revoke_agent: t == Transition::T16,
            by: None,
        };
        change_in(tx, change, now).await?;
        events.push(event);
    }
    Ok(events)
}

/// Whether a user was disabled or deleted.
async fn owner_is_gone(tx: &mut Connection, owner: UserId) -> Result<bool> {
    let active: Option<i64> = sqlx::query_scalar(
        "SELECT CAST(1 AS BIGINT) FROM users WHERE id = $1 AND disabled_at IS NULL",
    )
    .bind(owner.to_string())
    .fetch_optional(tx)
    .await
    .map_err(db)?;
    Ok(active.is_none())
}

/// The stop of a running session by a rule and not by a person, with its
/// event.
fn policy_stop(session: &Session) -> (SessionChange, NewAuditEvent) {
    let code = Reason::StopRequestedByPolicy;
    let actor = Actor {
        kind: ActorKind::Policy,
        id: None,
    };
    let event = NewAuditEvent::new(AuditKind::SessionStopped, actor, Outcome::Success)
        .about(session.id)
        .with("generation", session.generation)
        .with("reason", code.as_str());
    let reason = StateReason {
        code,
        detail: code.sentence().to_owned(),
    };
    let stop = SessionChange {
        id: session.id,
        row_version: session.row_version,
        step: Step::Transition(Transition::T6, reason),
        actor: EventActor {
            kind: LifecycleActor::Policy,
            id: None,
        },
        event_id: SessionEventId::new(),
        intent: None,
        object: None,
        end_content_access: Some(ContentCookie::STOPPED.to_owned()),
        // The worker revokes, after the agent got its stop.
        revoke_agent: false,
        by: None,
    };
    (stop, event)
}

impl Engine {
    async fn one_session(&self, by: &'static str, value: String) -> Result<Option<Session>> {
        QueryBuilder::new(SESSION)
            .push(by)
            .push(" = ")
            .push_bind(value)
            .build()
            .fetch_optional(&self.readers())
            .await
            .map_err(db)?
            .as_ref()
            .map(session_of)
            .transpose()
    }

    async fn change(
        &self,
        change: SessionChange,
        mut events: Events,
        now: Timestamp,
    ) -> Result<Option<Session>> {
        let mut tx = self.begin_under_lease().await?;
        let found = matches!(change.step, Step::Transition(Transition::T14, _));
        let mut session = change_in(&mut tx, change, now).await?;
        if let Some(back) = session.take_if(|_| found) {
            // Disabling a user leaves a lost session as it is, so the return
            // looks at the owner, in the same transaction (DL-308).
            session = if owner_is_gone(&mut tx, back.spec.owner).await? {
                let (stop, event) = policy_stop(&back);
                events.push(event);
                change_in(&mut tx, stop, now).await?
            } else {
                Some(back)
            };
        }
        if session.is_some() {
            finish(tx, events, now).await?;
        }
        Ok(session)
    }

    async fn create(&self, new: NewSession, events: Events, now: Timestamp) -> Result<()> {
        let NewSession {
            session: s,
            object,
            event,
            cap,
            alone,
            kept,
            by,
        } = new;
        Transition::T1.apply(None, event.actor.kind, s.reason.code)?;
        let mut tx = self.begin_under_lease().await?;
        if let Some(by) = &by {
            still_admitted(&mut tx, by, now).await?;
        }
        not_draining(&mut tx).await?;
        if let Some(kept) = kept
            && !idempotency::keep(&mut tx, &kept, now).await?
        {
            return Err(Error::of(ErrorCode::RequestIdempotencyConflict));
        }
        if let Some(cap) = cap {
            let active: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sessions
                 WHERE owner_id = $1 AND state NOT IN ('stopped', 'deleted')",
            )
            .bind(s.spec.owner.to_string())
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
            if active >= i64::from(cap) {
                return Err(Error::of(ErrorCode::SessionLimitReached).with("limit", cap));
            }
        }
        if alone {
            is_alone(&mut tx, &s).await?;
        }
        sqlx::query(
            "INSERT INTO sessions (id, owner_id, spec, backend, handle, state, state_reason,
                 generation, intent, intent_at, intent_actor, intent_attempts, created_at,
                 state_changed_at, row_version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(s.id.to_string())
        .bind(s.spec.owner.to_string())
        .bind(json(&s.spec)?)
        .bind(&s.spec.backend)
        .bind(s.handle.as_str())
        .bind(s.state.as_str())
        .bind(json(&s.reason)?)
        .bind(i64::from(s.generation))
        .bind(s.intent.as_str())
        .bind(s.intent_at.map(Timestamp::millis))
        .bind(maybe_json(s.intent_actor.as_ref())?)
        .bind(i64::from(s.intent_attempts))
        .bind(s.created_at.millis())
        .bind(s.state_changed_at.millis())
        .bind(s.row_version)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        insert_object(&mut tx, &object).await?;
        insert_event(&mut tx, &event).await?;
        finish(tx, events, now).await
    }

    async fn list_sessions(
        &self,
        filter: SessionFilter,
        page: Page<SessionId>,
    ) -> Result<Vec<Session>> {
        let limit = page.limit as usize;
        let mut after = page.after.map(|id| id.to_string());
        let mut found = Vec::new();
        // A page is short only where it is the last one, so rows that are left
        // out are made up for.
        while found.len() < limit {
            let wanted = limit - found.len();
            let mut query = QueryBuilder::new(SESSION);
            query.push("1 = 1");
            if let Some(owner) = filter.owner {
                query.push(" AND owner_id = ").push_bind(owner.to_string());
            }
            if let Some(backend) = &filter.backend {
                query.push(" AND backend = ").push_bind(backend.clone());
            }
            if let Some(name) = &filter.session_type {
                session_type_is(&mut query, name);
            }
            if !filter.states.is_empty() {
                query.push(" AND state IN (");
                let mut list = query.separated(", ");
                for state in &filter.states {
                    list.push_bind(state.as_str());
                }
                query.push(")");
            }
            if let Some(after) = &after {
                query.push(" AND id < ").push_bind(after.clone());
            }
            // An id begins with its time, so its order is the order of the
            // starts.
            query
                .push(" ORDER BY id DESC LIMIT ")
                .push_bind(i64::try_from(wanted).unwrap_or(i64::MAX));
            let rows = query.build().fetch_all(&self.readers()).await.map_err(db)?;
            found.extend(
                rows.iter()
                    .filter_map(|row| self.readable(row, "id", session_of)),
            );
            match rows.last() {
                Some(last) if rows.len() == wanted => after = Some(get(last, "id")?),
                _ => break,
            }
        }
        Ok(found)
    }

    /// Reads a row of a session. One that cannot be read is told once: the
    /// server looks at its sessions every few seconds.
    fn readable<T>(
        &self,
        row: &Record,
        column: &str,
        read: impl Fn(&Record) -> Result<T>,
    ) -> Option<T> {
        // An object row that is broken does not hide its session in a list.
        let id: String = row.try_get(column).unwrap_or_default();
        let place = format!("{column} {id}");
        let mut unreadable = self
            .unreadable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if unreadable.contains(&place) {
            return None;
        }
        // The cause is in the log already.
        let value = read(row).ok();
        if value.is_none() {
            tracing::error!(
                session = id,
                "a row of this session cannot be read; it is left alone until the next start"
            );
            unreadable.insert(place);
        }
        value
    }

    async fn unremoved(&self, backend: String) -> Result<LiveObjects> {
        // Both queries see one state of the store.
        let mut tx = self.snapshot().await?;
        let sessions = QueryBuilder::new(SESSION)
            .push("id IN (SELECT session_id FROM session_objects WHERE status <> 'removed' AND backend = ")
            .push_bind(&backend)
            .push(")")
            .build()
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
        let sessions: HashMap<SessionId, Session> = sessions
            .iter()
            .filter_map(|row| self.readable(row, "id", session_of))
            .map(|s| (s.id, s))
            .collect();
        let objects = QueryBuilder::new(OBJECT)
            .push("status <> 'removed' AND backend = ")
            .push_bind(&backend)
            .push(" ORDER BY session_id, generation")
            .build()
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
        let mut live = LiveObjects::default();
        for row in &objects {
            let object = self.readable(row, "session_id", object_of);
            match object.and_then(|o| sessions.get(&o.session_id).map(|s| (s.clone(), o))) {
                Some(both) => live.rows.push(both),
                None => {
                    live.unreadable.insert(get(row, "session_id")?);
                }
            }
        }
        let LiveObjects { rows, unreadable } = &mut live;
        rows.retain(|(s, _)| !unreadable.contains(&s.id.to_string()));
        Ok(live)
    }
}

impl Sessions for Engine {
    fn create_session(
        &self,
        new: NewSession,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(self.create(new, events, now))
    }
    fn session(&self, id: SessionId) -> BoxFuture<'_, Result<Option<Session>>> {
        Box::pin(self.one_session("id", id.to_string()))
    }
    fn session_of_handle(&self, handle: Handle) -> BoxFuture<'_, Result<Option<Session>>> {
        Box::pin(self.one_session("handle", handle.as_str().to_owned()))
    }
    fn sessions(
        &self,
        filter: SessionFilter,
        page: Page<SessionId>,
    ) -> BoxFuture<'_, Result<Vec<Session>>> {
        Box::pin(self.list_sessions(filter, page))
    }
    fn session_counts(&self) -> BoxFuture<'_, Result<Vec<(String, SessionState, u64)>>> {
        Box::pin(async move {
            let rows: Vec<(String, String, i64)> = sqlx::query_as(
                "SELECT backend, state, count(*) FROM sessions GROUP BY backend, state",
            )
            .fetch_all(&self.readers())
            .await
            .map_err(db)?;
            let mut counts = Vec::new();
            for (backend, word, count) in rows {
                let Some(state) = SessionState::from_word(&word) else {
                    let mut told = self
                        .unreadable
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if told.insert(format!("state {word}")) {
                        tracing::error!(
                            state = word,
                            "sessions of an unknown state are not counted"
                        );
                    }
                    continue;
                };
                counts.push((backend, state, u64::try_from(count).map_err(unavailable)?));
            }
            Ok(counts)
        })
    }
    fn change_session(
        &self,
        change: SessionChange,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<Session>>> {
        Box::pin(self.change(change, events, now))
    }
    fn session_events(&self, id: SessionId) -> BoxFuture<'_, Result<Vec<SessionEvent>>> {
        Box::pin(async move {
            // The order of writing, because two changes can have one time.
            let rows = sqlx::query(
                "SELECT id, session_id, at, from_state, to_state, reason, actor_kind, actor,
                     generation
                 FROM session_events WHERE session_id = $1 ORDER BY rowid",
            )
            .bind(id.to_string())
            .fetch_all(&self.readers())
            .await
            .map_err(db)?;
            rows.iter().map(event_of).collect()
        })
    }
    fn object(
        &self,
        session: SessionId,
        generation: u32,
    ) -> BoxFuture<'_, Result<Option<SessionObject>>> {
        Box::pin(async move {
            QueryBuilder::new(OBJECT)
                .push("session_id = ")
                .push_bind(session.to_string())
                .push(" AND generation = ")
                .push_bind(i64::from(generation))
                .build()
                .fetch_optional(&self.readers())
                .await
                .map_err(db)?
                .as_ref()
                .map(object_of)
                .transpose()
        })
    }
    fn objects(&self, session: SessionId) -> BoxFuture<'_, Result<Vec<SessionObject>>> {
        Box::pin(async move {
            let rows = QueryBuilder::new(OBJECT)
                .push("session_id = ")
                .push_bind(session.to_string())
                .push(" ORDER BY generation")
                .build()
                .fetch_all(&self.readers())
                .await
                .map_err(db)?;
            rows.iter().map(object_of).collect()
        })
    }
    fn live_objects(&self, backend: String) -> BoxFuture<'_, Result<LiveObjects>> {
        Box::pin(self.unremoved(backend))
    }
    fn change_object(
        &self,
        session: SessionId,
        change: ObjectChange,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin_under_lease().await?;
            update_object(&mut tx, session, &change, now).await?;
            tx.commit().await.map_err(db)
        })
    }
    fn put_startup_log(&self, log: StartupLog) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin_under_lease().await?;
            // A late copy must not bring back a tail that T15 or T17 deleted.
            sqlx::query(
                "INSERT INTO session_startup_log (session_id, generation, tail, truncated, updated_at)
                 SELECT id, $2, $3, $4, $5 FROM sessions
                 WHERE id = $1 AND state <> 'deleted' AND $2 > generation - $6
                 ON CONFLICT (session_id, generation) DO UPDATE SET tail = excluded.tail,
                     truncated = excluded.truncated, updated_at = excluded.updated_at",
            )
            .bind(log.session_id.to_string())
            .bind(i64::from(log.generation))
            .bind(json(&log.tail)?)
            .bind(i64::from(log.truncated))
            .bind(log.updated_at.millis())
            .bind(TAILS)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            tx.commit().await.map_err(db)
        })
    }
    fn startup_log(
        &self,
        session: SessionId,
        generation: u32,
    ) -> BoxFuture<'_, Result<Option<StartupLog>>> {
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT tail, truncated <> 0 AS truncated, updated_at FROM session_startup_log
                 WHERE session_id = $1 AND generation = $2",
            )
            .bind(session.to_string())
            .bind(i64::from(generation))
            .fetch_optional(&self.readers())
            .await
            .map_err(db)?;
            row.map(|row| {
                Ok(StartupLog {
                    session_id: session,
                    generation,
                    tail: from_json(get(&row, "tail")?)?,
                    truncated: get(&row, "truncated")?,
                    updated_at: time(&row, "updated_at")?,
                })
            })
            .transpose()
        })
    }
    fn findings(&self) -> BoxFuture<'_, Result<Vec<Finding>>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT finding_key, class, first_seen_at, last_seen_at, listings_seen,
                     removing_since
                 FROM reconcile_findings ORDER BY class, finding_key",
            )
            .fetch_all(&self.readers())
            .await
            .map_err(db)?;
            rows.iter().map(finding_of).collect()
        })
    }
    fn change_findings(
        &self,
        put: Vec<Finding>,
        drop: Vec<(String, String)>,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut tx = self.begin_under_lease().await?;
            for finding in put {
                sqlx::query(
                    "INSERT INTO reconcile_findings (finding_key, class, first_seen_at,
                         last_seen_at, listings_seen, removing_since)
                     VALUES ($1, $2, $3, $4, $5, $6)
                     ON CONFLICT (finding_key, class) DO UPDATE SET
                         first_seen_at = excluded.first_seen_at,
                         last_seen_at = excluded.last_seen_at,
                         listings_seen = excluded.listings_seen,
                         removing_since = excluded.removing_since",
                )
                .bind(finding.key)
                .bind(finding.class)
                .bind(finding.first_seen_at.millis())
                .bind(finding.last_seen_at.millis())
                .bind(i64::from(finding.listings_seen))
                .bind(finding.removing_since.map(Timestamp::millis))
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            }
            for (key, class) in drop {
                sqlx::query("DELETE FROM reconcile_findings WHERE finding_key = $1 AND class = $2")
                    .bind(key)
                    .bind(class)
                    .execute(&mut *tx)
                    .await
                    .map_err(db)?;
            }
            finish(tx, events, now).await
        })
    }
}

#[cfg(test)]
#[path = "sessions_tests.rs"]
mod tests;
