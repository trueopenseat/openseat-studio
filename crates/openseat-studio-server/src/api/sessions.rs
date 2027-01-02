//! Sessions (SIGN-16, parts 21 and 25). This module decides who may do what
//! and writes the event of what it refuses. What the lifecycle is asked for,
//! it records itself.

use super::request::{Repeat, invalid, once};
use super::standing::Standing;
use super::{Answer, Call, json};
use crate::App;
use crate::lifecycle::{LogQuery, Repeatable};
use axum::response::Response;
use bytes::Bytes;
use openseat_studio_auth::Admitted;
use openseat_studio_proxy::host::Label;
use openseat_studio_store::model::SessionFilter;
use openseat_studio_types::api::{
    LogLineView, LogSource, LogView, OpenAnswer, SessionView, StartSession,
};
use openseat_studio_types::audit::{AuditKind, Outcome};
use openseat_studio_types::authz::{Access, ReadKind, Target, read_is_audited};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{SessionId, UserId};
use openseat_studio_types::session::{Session, SessionState};
use openseat_studio_types::usage::ResourceUse;
use serde_json::{Value, json as object};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::time::Duration;
use tokio::sync::mpsc;

/// The lines of a log without `tail`.
const TAIL: u32 = 200;
/// The most lines of one answer.
const MOST_LINES: u32 = 10_000;
/// How often a log that is followed is asked for what is new.
const FOLLOW_EVERY: Duration = Duration::from_secs(1);

/// Answers an operation of this area.
pub async fn answer(app: &App, call: Call) -> Result<Answer> {
    match call.operation.id {
        "session.list" => list(app, &call).await,
        "session.get" => get(app, &call).await,
        "session.start" => start(app, &call).await,
        "session.open" => open(app, &call).await,
        "session.logs" => logs(app, &call).await,
        "session.agent_revoke" => revoke_agent(app, &call).await,
        "session.resume" | "session.stop" | "session.delete" | "session.force_delete" => {
            control(app, &call).await
        }
        "session.keep_alive" => keep_alive(app, &call).await,
        id => Err(Error::unfinished(&format!("The operation {id}"))),
    }
}

/// The session of the path and what it is to the rules.
pub(super) async fn target(app: &App, call: &Call) -> Result<(SessionId, Option<Session>, Target)> {
    let id = call.part("id")?;
    let session = app.store.session(id).await?;
    let target = session
        .as_ref()
        .map_or(Target::Unknown, |s| Target::OwnedBy(s.spec.owner));
    Ok((id, session, target))
}

/// What the rules let through exists.
pub(super) fn known(session: Option<Session>) -> Result<Session> {
    session.ok_or_else(|| Error::of(ErrorCode::AccessDenied))
}

async fn view(app: &App, session: &Session) -> Result<SessionView> {
    let mut view = SessionView::from(session);
    let object = app.store.object(session.id, session.generation).await?;
    view.identity_name = object.and_then(|o| o.identity).map(|i| i.name);
    let signals = app.lifecycle.signals(session);
    view.last_activity_at = signals.last_activity_at;
    view.warnings = signals.warnings;
    view.resource_use = Some(usage_of(app, session));
    Ok(view)
}

/// What a session uses, by the kind of its backend.
pub(super) fn usage_of(app: &App, session: &Session) -> ResourceUse {
    let mut backends = app.config.backends.iter();
    let backend = backends.find(|b| b.name == session.spec.backend);
    app.usage.of(session, backend.map(|b| b.kind))
}

/// The names of the owners, for an administrator who sees the sessions of
/// others and whose read is written down.
async fn name_owners(app: &App, views: &mut [SessionView]) -> Result<()> {
    let mut names = BTreeMap::new();
    for view in views {
        if let Entry::Vacant(new) = names.entry(view.owner) {
            new.insert(app.store.user(view.owner).await?.map(|user| user.name));
        }
        view.owner_name = names[&view.owner].clone();
    }
    Ok(())
}

async fn list(app: &App, call: &Call) -> Result<Answer> {
    // Read before the scope is judged, because the event of a refused list
    // names its filter.
    let query = call.query(
        &["owner", "backend", "session_type", "cursor", "limit"],
        &["state"],
    );
    let owner = query
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|q| q.parse::<UserId>("owner"));
    let caller = &call.who()?.caller;
    let own = matches!(owner, Ok(Some(owner)) if owner == caller.user);
    if let Err(error) = call.authorize(app, Target::None) {
        if caller.administrator && !own {
            let mut event = call
                .event(AuditKind::SessionListed, Outcome::Denied)
                .because(error.code);
            if let (Ok(query), Ok(_)) = (&query, &owner) {
                event = event.with("filter", query.filter());
            }
            app.store.record(vec![event], app.clock.now()).await?;
        }
        return Err(error);
    }
    let (query, owner) = (query?, owner?);
    let everything = caller.lists_everything();
    let filter = SessionFilter {
        owner: if everything { owner } else { Some(caller.user) },
        states: query.words("state")?,
        backend: query.get("backend").map(str::to_owned),
        session_type: query.get("session_type").map(str::to_owned),
    };
    let paging = call.paging::<SessionId>(app, &query)?;
    // Another person's sessions are not refused, they are just not there.
    let sessions = if owner.is_some_and(|o| !everything && o != caller.user) {
        Vec::new()
    } else {
        app.store.sessions(filter, paging.page.clone()).await?
    };
    let answer = paging.list(sessions, |s| s.id, |s| s);
    if everything && !own {
        let others: Vec<_> = answer
            .items
            .iter()
            .filter(|s| s.spec.owner != caller.user)
            .map(|s| s.id)
            .collect();
        let event = call
            .event(AuditKind::SessionListed, Outcome::Success)
            .with("filter", query.filter())
            .with("sessions", object!(others));
        app.store.record(vec![event], app.clock.now()).await?;
    }
    let mut items = Vec::with_capacity(answer.items.len());
    for session in &answer.items {
        items.push(view(app, session).await?);
    }
    if everything {
        name_owners(app, &mut items).await?;
    }
    json(&object!({ "items": items, "next_cursor": answer.next_cursor }))
}

/// Writes the event of a refused read where the reader is an administrator
/// and the session is not theirs (SIGN-16, rule 4), and gives the refusal
/// back.
pub(super) async fn unread(
    app: &App,
    call: &Call,
    id: SessionId,
    target: Target,
    wanted: ReadKind,
    error: Error,
) -> Error {
    let Ok(who) = call.who() else { return error };
    if !read_is_audited(&who.caller, target) {
        return error;
    }
    let event = call
        .event(AuditKind::SessionViewed, Outcome::Denied)
        .about(id)
        .because(error.code)
        .with("requested", object!(wanted));
    match app.store.record(vec![event], app.clock.now()).await {
        Ok(()) => error,
        Err(e) => e,
    }
}

async fn get(app: &App, call: &Call) -> Result<Answer> {
    let (id, session, target) = target(app, call).await?;
    let who = match call.authorize(app, target) {
        Ok(who) => who,
        Err(e) => return Err(unread(app, call, id, target, ReadKind::Metadata, e).await),
    };
    call.query(&[], &[])?;
    let session = known(session)?;
    let mut body = view(app, &session).await?;
    if who.caller.administrator {
        name_owners(app, std::slice::from_mut(&mut body)).await?;
    }
    if read_is_audited(&who.caller, target) {
        let event = call
            .event(AuditKind::SessionViewed, Outcome::Success)
            .about(id)
            .because("metadata")
            .with("owner", session.spec.owner.to_string());
        app.store.record(vec![event], app.clock.now()).await?;
    }
    json(&body)
}

/// Writes the event of a refused change and gives the refusal back.
async fn denied(app: &App, call: &Call, subject: Option<SessionId>, error: Error) -> Error {
    let Some(kind) = call.operation.audit else {
        return error;
    };
    let outcome = if error.http_status() < 500 || !kind.outcomes().contains(&Outcome::Failed) {
        Outcome::Denied
    } else {
        Outcome::Failed
    };
    let mut event = call.event(kind, outcome).because(error.code);
    event.subject = subject.map(|id| id.to_string());
    match app.store.record(vec![event], app.clock.now()).await {
        Ok(()) => error,
        Err(e) => e,
    }
}

async fn control(app: &App, call: &Call) -> Result<Answer> {
    let (id, session, target) = target(app, call).await?;
    let checked = async {
        call.authorize(app, target)?;
        call.query(&[], &[])?;
        call.no_body().await?;
        match session {
            Some(session) => Ok(session),
            // Only a forced delete comes here with an id that nothing has.
            None => Err(Error::of(ErrorCode::AccessDenied)),
        }
    };
    let session = match checked.await {
        Ok(session) => session,
        Err(e) => return Err(denied(app, call, Some(id), e).await),
    };
    let (who, from) = (call.who()?, call.origin()?);
    let sessions = &app.lifecycle;
    let session = match call.operation.id {
        "session.resume" => sessions.resume(who, session, from).await?,
        "session.stop" => sessions.stop(who, session, from).await?,
        "session.delete" => {
            sessions.delete(who, session, from).await?;
            return Ok(Answer::Empty);
        }
        _ => return json(&sessions.force_delete(who, session, from).await?),
    };
    json(&view(app, &session).await?)
}

/// Whoever is not the owner gets one answer, also for a session that nobody
/// has, so that it tells nothing of other people's sessions.
async fn keep_alive(app: &App, call: &Call) -> Result<Answer> {
    let (id, session, target) = target(app, call).await?;
    let checked = async {
        if let Err(error) = call.authorize(app, target) {
            return Err(match error.code {
                ErrorCode::AccessDenied => Error::of(ErrorCode::SessionKeepAliveRefused),
                _ => error,
            });
        }
        call.query(&[], &[])?;
        call.no_body().await?;
        known(session)
    };
    let session = match checked.await {
        Ok(session) => session,
        Err(e) => return Err(denied(app, call, Some(id), e).await),
    };
    let (who, from) = (call.who()?, call.origin()?);
    let session = app.lifecycle.keep_alive(who, session, from).await?;
    json(&view(app, &session).await?)
}

async fn start(app: &App, call: &Call) -> Result<Answer> {
    let checked = async {
        call.authorize(app, Target::None)?;
        call.query(&[], &[])?;
        let body: Value = call.json().await?;
        // Nobody starts a session for another person. A body that names one
        // is told so (AT-ACCS-03-8).
        if let Some(owner) = body.get("owner")
            && owner.as_str() != Some(&call.who()?.caller.user.to_string())
        {
            return Err(Error::of(ErrorCode::AccessDenied));
        }
        let repeat = call.repeat(&body)?;
        let request: StartSession = serde_json::from_value(body)
            .map_err(|_| invalid("The body does not fit this operation."))?;
        Ok((request, repeat))
    };
    let (request, repeat) = match checked.await {
        Ok(checked) => checked,
        Err(e) => return Err(denied(app, call, None, e).await),
    };
    let who = call.who()?;
    let answer = once(
        app,
        call,
        repeat.clone(),
        begin(app, call, who, request, repeat),
    )
    .await?;
    Ok(Answer::Json(answer))
}

/// The lifecycle keeps the answer with the session, in one transaction.
async fn begin(
    app: &App,
    call: &Call,
    who: &Admitted,
    request: StartSession,
    repeat: Option<Repeat>,
) -> Result<(Value, Option<Value>)> {
    let repeat = repeat.map(|r| Repeatable {
        key: r.key,
        request_digest: r.digest,
    });
    let session = app
        .lifecycle
        .start(who, request, repeat, call.origin()?)
        .await?;
    let Answer::Json(view) = json(&view(app, &session).await?)? else {
        return Err(Error::of(ErrorCode::InternalUnexpected));
    };
    Ok((view, None))
}

/// Gives the address of the open page. It holds no secret, and the open page
/// judges whoever comes with it.
async fn open(app: &App, call: &Call) -> Result<Answer> {
    let (id, session, target) = target(app, call).await?;
    if let Err(e) = call.authorize(app, target) {
        return Err(unread(app, call, id, target, ReadKind::Content, e).await);
    }
    call.query(&[], &[])?;
    call.no_body().await?;
    let session = known(session)?;
    if matches!(
        session.state,
        SessionState::Deleting | SessionState::Deleted
    ) {
        return Err(session.state.refusal());
    }
    json(&OpenAnswer {
        url: app.proxy.open_address(&Label::session(session.handle), "/"),
    })
}

async fn revoke_agent(app: &App, call: &Call) -> Result<Answer> {
    let (id, session, target) = target(app, call).await?;
    let checked = async {
        call.authorize(app, target)?;
        call.query(&[], &[])?;
        call.no_body().await?;
        known(session)
    };
    let session = match checked.await {
        Ok(session) => session,
        Err(e) => return Err(denied(app, call, Some(id), e).await),
    };
    let event = call
        .event(AuditKind::AgentRevoked, Outcome::Success)
        .about(id)
        .with("owner", session.spec.owner.to_string());
    app.agents.revoke_by(id, event).await?;
    Ok(Answer::Empty)
}

async fn logs(app: &App, call: &Call) -> Result<Answer> {
    let (id, session, target) = target(app, call).await?;
    let query = call.query(&["source", "tail", "since", "follow", "generation"], &[]);
    let named = query
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|q| q.word::<LogSource>("source"));
    // The output of the product is the owner's. Without a source the state of
    // the session names one, so that is asked only once the reader may know
    // the state.
    let access = match named {
        Ok(Some(LogSource::Runtime)) => (Access::UseSession, ReadKind::ProductOutput),
        _ => (Access::ReadSession, ReadKind::LaunchLog),
    };
    let who = match call.authorize_as(app, access.0, target) {
        Ok(who) => who,
        Err(e) => return Err(unread(app, call, id, target, access.1, e).await),
    };
    let (query, named, session) = (query?, named?, known(session)?);
    let source = named.unwrap_or(match session.state {
        SessionState::Running => LogSource::Runtime,
        _ => LogSource::Startup,
    });
    if source == LogSource::Runtime
        && let Err(e) = call.authorize_as(app, Access::UseSession, target)
    {
        return Err(unread(app, call, id, target, ReadKind::ProductOutput, e).await);
    }
    let tail = query.parse::<u32>("tail")?.unwrap_or(TAIL);
    if tail > MOST_LINES {
        return Err(invalid(format!("The tail is at most {MOST_LINES} lines.")));
    }
    let follow = query.parse::<bool>("follow")?.unwrap_or(false);
    let wanted = LogQuery {
        source,
        generation: query.parse("generation")?,
        tail,
        since: query.word("since")?,
    };
    let standing = if follow {
        let access = match source {
            LogSource::Runtime => (Access::UseSession, ReadKind::ProductOutput),
            _ => access,
        };
        match Standing::of(app, call, access.0, target).await {
            Ok(standing) => Some(standing.endless()),
            Err(e) => return Err(unread(app, call, id, target, access.1, e).await),
        }
    } else {
        None
    };
    let log = app.lifecycle.logs(&session, wanted).await?;
    if read_is_audited(&who.caller, target) {
        let event = call
            .event(AuditKind::SessionViewed, Outcome::Success)
            .about(id)
            .because("launch_log")
            .with("log_source", object!(source))
            .with("owner", session.spec.owner.to_string());
        app.store.record(vec![event], app.clock.now()).await?;
    }
    if let Some(standing) = standing {
        Ok(Answer::Response(followed(
            standing,
            app.clone(),
            session,
            wanted,
            log,
        )))
    } else {
        json(&log)
    }
}

/// A log that goes on: the facts of it, and then line after line until the
/// source ends, the session is deleted, the client goes or its right ends.
fn followed(
    standing: Standing,
    app: App,
    session: Session,
    wanted: LogQuery,
    log: LogView,
) -> Response {
    let (lines, body) = mpsc::channel::<std::io::Result<Bytes>>(8);
    tokio::spawn(async move {
        let mut head = object!(log);
        if let Some(head) = head.as_object_mut() {
            head.remove("lines");
        }
        let mut seen: Vec<LogLineView> = Vec::new();
        let mut text = format!("{head}\n");
        let mut next = log;
        loop {
            for line in new_lines(&seen, &next.lines) {
                text += &format!("{}\n", object!(line));
            }
            if !text.is_empty()
                && lines
                    .send(Ok(std::mem::take(&mut text).into()))
                    .await
                    .is_err()
            {
                return;
            }
            // Asked before the lines, so that the last ones are not missed.
            if ended(&app, &session, next.source).await {
                return;
            }
            if !next.lines.is_empty() {
                seen = next.lines;
            }
            tokio::select! {
                () = tokio::time::sleep(FOLLOW_EVERY) => {}
                () = lines.closed() => return,
            }
            let all = LogQuery {
                tail: MOST_LINES,
                ..wanted
            };
            match app.lifecycle.logs(&session, all).await {
                Ok(log) => next = log,
                Err(e) => {
                    tracing::debug!("a followed log ended: {e}");
                    let _ = lines.send(Err(std::io::Error::other("cut"))).await;
                    return;
                }
            }
        }
    });
    standing.answer(body)
}

/// The lines of `now` that come after the last one of `seen`.
fn new_lines<'a>(seen: &[LogLineView], now: &'a [LogLineView]) -> &'a [LogLineView] {
    let Some(last) = seen.last() else { return now };
    // Lines can be equal, so as much of the end of `seen` as fits is looked
    // for.
    let mut from = 0;
    for end in (1..=now.len()).rev() {
        if now[end - 1] == *last {
            let same = seen
                .iter()
                .rev()
                .zip(now[..end].iter().rev())
                .all(|(a, b)| a == b);
            if same {
                from = end;
                break;
            }
        }
    }
    &now[from..]
}

/// Whether the source of a followed log has ended (LOGS, part 25).
async fn ended(app: &App, before: &Session, source: LogSource) -> bool {
    match app.store.session(before.id).await {
        Ok(Some(now)) => {
            now.generation != before.generation
                || now.state == SessionState::Deleted
                || match source {
                    LogSource::Startup => {
                        !matches!(now.state, SessionState::Pending | SessionState::Starting)
                    }
                    _ => matches!(now.state, SessionState::Stopped),
                }
        }
        _ => true,
    }
}
