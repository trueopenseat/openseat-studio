//! SSH to a session (SSH-01, SSH-02): `ssh.connect`, and the WebSocket that
//! carries the bytes. Both make the same checks in the same order, and what
//! an address of a session that is not the caller's says is always the same.
//!
//! Neither goes through the admission of the other operations: the switches
//! of the operator come before the credential, and a wrong credential has
//! one answer of its own.

use super::request::invalid;
use super::sessions::{target, unread};
use super::standing::Standing;
use super::{Answer, Call, json, problem, with_id};
use crate::App;
use crate::agents::listener::{lists, one, switching};
use crate::agents::{Line, SshStream};
use axum::extract::{Path, Request, State};
use axum::response::Response;
use bytes::Bytes;
use http::header;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use openseat_studio_agent::carry::{End, carry, websocket_config};
use openseat_studio_store::model::{FlowStep, FlowStepKind};
use openseat_studio_types::audit::{AuditKind, Outcome};
use openseat_studio_types::authz::{Access, Credential, ReadKind, Scope, Target, read_is_audited};
use openseat_studio_types::config::Level;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::ops;
use openseat_studio_types::secret::Secret;
use openseat_studio_types::session::{Session, SessionState};
use openseat_studio_types::ssh::{HostKey, STREAM_HEADER, SUBPROTOCOL, SshAnswer};
use serde_json::json as object;
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::Role;

/// The address of the bytes. It is no operation of its own.
pub(super) const STREAM: &str = "/api/v1/sessions/{id}/ssh/stream";
/// How long the checks may take.
const CHECKS: Duration = Duration::from_secs(5);
/// How long a stream token holds.
const TOKEN_LIFE: Duration = Duration::from_secs(30);
/// How often an open connection is judged. A command on the host can end a
/// right without a word to this process, and the connection has 5 s then.
const JUDGE: Duration = Duration::from_secs(3);
/// How long a client may take to go on after the `101`.
const UPGRADE: Duration = Duration::from_secs(10);

fn unauthenticated() -> Error {
    Error::of(ErrorCode::SshAuthenticationFailed)
}

/// Checks 1 and 2, the switches of the operator.
fn offered(app: &App) -> Result<()> {
    if app.config.content.level == Level::Path {
        return Err(Error::of(ErrorCode::SshLadderRefused));
    }
    if !app.config.ssh.enabled {
        return Err(Error::of(ErrorCode::SshDisabled));
    }
    Ok(())
}

/// Check 3: an API token with the scope of sessions. Whatever is wrong with
/// it, the answer is one.
async fn authenticate(app: &App, call: &mut Call) -> Result<()> {
    if !call.head.headers.contains_key(header::AUTHORIZATION) {
        return Err(unauthenticated());
    }
    let who = super::admit(app, &call.head.headers, call.origin()?).await;
    let who = who.map_err(|e| {
        if e.http_status() < 500 {
            unauthenticated()
        } else {
            e
        }
    })?;
    match &who.caller.credential {
        Credential::Token { scopes } if scopes.contains(&Scope::Session) => {}
        _ => return Err(unauthenticated()),
    }
    call.who = Some(who);
    Ok(())
}

/// A session that the caller may reach now.
struct Reached {
    session: Session,
    key: HostKey,
}

/// Checks 4 to 6: the owner, the state of the session and its agent, and the
/// number of its connections.
fn reach(app: &App, call: &Call, target: Target, found: Option<Session>) -> Result<Reached> {
    call.authorize(app, target)?;
    let session = found.ok_or_else(|| Error::of(ErrorCode::AccessDenied))?;
    if session.state != SessionState::Running {
        return Err(Error::of(ErrorCode::SshSessionNotRunning));
    }
    let key = app.agents.ssh_host_key(session.id, session.generation);
    let key = key.ok_or_else(|| Error::of(ErrorCode::AgentNotConnected))?;
    if app.agents.ssh_is_full(session.id) {
        return Err(Error::of(ErrorCode::SshLimitReached));
    }
    Ok(Reached { session, key })
}

/// Checks 1 to 6. `between` is asked after the credential and before
/// anything about the session.
async fn check(
    app: &App,
    call: &mut Call,
    between: impl AsyncFnOnce(&Call) -> Result<()>,
) -> Result<Reached> {
    let mut looked_at = None;
    let checks = async {
        offered(app)?;
        authenticate(app, call).await?;
        between(call).await?;
        let (id, session, target) = target(app, call).await?;
        let owns = target == Target::OwnedBy(call.who()?.caller.user);
        let generation = session.as_ref().filter(|_| owns).map(|s| s.generation);
        looked_at = Some((id, target, generation));
        reach(app, call, target, session)
    };
    let late = |_| Err(Error::of(ErrorCode::StoreUnavailable));
    let error = match timeout(CHECKS, checks).await.unwrap_or_else(late) {
        Ok(reached) => return Ok(reached),
        Err(error) => error,
    };
    if error.code == ErrorCode::AccessDenied
        && let Some((id, target, _)) = looked_at
        && read_is_audited(&call.who()?.caller, target)
    {
        // The attempt of an administrator is a read of another person's
        // content, as on every other way to it.
        return Err(unread(app, call, id, target, ReadKind::Content, error).await);
    }
    let generation = looked_at.and_then(|(_, _, generation)| generation);
    Err(refused(app, call, generation, error).await)
}

/// Writes the event of a refusal and gives the refusal back.
async fn refused(app: &App, call: &Call, generation: Option<u32>, error: Error) -> Error {
    let code = error.code.as_str();
    let is_refusal = code.starts_with("ssh.")
        || code.starts_with("agent.")
        || error.code == ErrorCode::AccessDenied;
    if !is_refusal {
        return error;
    }
    let mut event = call
        .event(AuditKind::SshRefused, Outcome::Denied)
        .because(error.code);
    if let Ok(id) = call.part::<SessionId>("id") {
        event = event.about(id);
    }
    if let Some(generation) = generation {
        event = event.with("generation", generation);
    }
    app.agents.ssh_refused(event).await;
    error
}

/// `ssh.connect`: what the command line needs to open the way.
pub(super) async fn connect(app: &App, mut call: Call) -> Result<Answer> {
    let Reached { session, key } = check(app, &mut call, async |_| Ok(())).await?;
    call.query(&[], &[])?;
    call.no_body().await?;
    let object = app.store.object(session.id, session.generation).await?;
    let identity = object.and_then(|o| o.identity);
    let identity = identity.ok_or_else(|| Error::of(ErrorCode::AgentNotConnected))?;
    let who = call.who()?;
    let now = app.clock.now();
    let token = Secret::random()?;
    let step = FlowStep {
        id_hash: token.hash(),
        kind: FlowStepKind::SshStream,
        user_id: Some(who.caller.user),
        source_address: call.origin()?.address.to_string(),
        created_at: now,
        expires_at: now.plus(TOKEN_LIFE),
        used_at: None,
        values: object!({
            "token": who.token,
            "session": session.id,
            "generation": session.generation,
        }),
    };
    let expires_at = step.expires_at;
    app.store.create_step(step).await?;
    json(&SshAnswer {
        generation: session.generation,
        handle: session.handle,
        host_public_key: key.to_string(),
        ssh_user: identity.name,
        stream_token: token,
        expires_at,
    })
}

/// Uses a stream token up. It is good for the API token, the person and the
/// session that it was given to. The generation is compared with that of the
/// session, once that is known.
async fn use_token(app: &App, call: &Call) -> Result<u32> {
    let shown = one(&call.head.headers, header::HeaderName::from_static(HEADER));
    let shown = Secret::new(shown.ok_or_else(unauthenticated)?);
    let step = app.store.use_step(shown.hash(), app.clock.now()).await?;
    let who = call.who()?;
    let bound = step.filter(|step| {
        step.kind == FlowStepKind::SshStream
            && step.user_id == Some(who.caller.user)
            && step.values["token"] == object!(who.token)
            && Some(&step.values["session"]) == call.path.get("id").map(|id| object!(id)).as_ref()
    });
    bound
        .and_then(|step| step.values["generation"].as_u64())
        .and_then(|generation| generation.try_into().ok())
        .ok_or_else(unauthenticated)
}

/// [`STREAM_HEADER`] as the library wants it.
const HEADER: &str = "x-openseat-studio-ssh-stream";

/// The WebSocket for the bytes.
pub(super) async fn stream(
    State(app): State<App>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {
    debug_assert!(STREAM_HEADER.eq_ignore_ascii_case(HEADER));
    let (head, _) = request.into_parts();
    let request_id = super::request_id(&head.extensions);
    let Some(operation) = ops::find("ssh.connect") else {
        return problem(&Error::of(ErrorCode::InternalUnexpected), request_id);
    };
    let call = Call::new(operation, request_id, None, path, head, Ok(Bytes::new()));
    let answer = async {
        match open(&app, call).await {
            Ok(response) => with_id(response, request_id),
            Err(error) => problem(&error, request_id),
        }
    };
    crate::telemetry::operation(operation.id, STREAM, answer).await
}

/// No page can open this way: a browser sends its cookie and cannot send
/// the two secrets as headers.
fn no_browser(call: &Call) -> Result<Response> {
    let headers = &call.head.headers;
    if headers.contains_key(header::COOKIE) && !headers.contains_key(header::AUTHORIZATION) {
        return Err(invalid("This address takes an API token and no cookie."));
    }
    if !lists(headers, header::SEC_WEBSOCKET_PROTOCOL, |p| {
        p == SUBPROTOCOL
    }) {
        return Err(invalid("This address speaks one subprotocol only."));
    }
    switching(call.head.version, headers, SUBPROTOCOL)
}

async fn open(app: &App, mut call: Call) -> Result<Response> {
    if let Err(error) = offered(app) {
        return Err(refused(app, &call, None, error).await);
    }
    let response = no_browser(&call)?;
    // From before the checks, so that no loss of the lease is missed.
    let lost = app.lost.subscribe();
    let browser = call.head.extensions.remove::<OnUpgrade>();
    let browser = browser.ok_or_else(|| invalid("This connection cannot become a WebSocket."))?;
    let mut generation = None;
    let checked = check(app, &mut call, async |call| {
        generation = Some(use_token(app, call).await?);
        Ok(())
    });
    let Reached { session, .. } = checked.await?;
    let opened = async {
        if generation != Some(session.generation) {
            return Err(unauthenticated());
        }
        let line = Line {
            user: session.spec.owner,
            address: Some(call.origin()?.address.to_string()),
        };
        let agents = &app.agents;
        agents
            .open_ssh(session.id, session.generation, call.request_id, line)
            .await
    };
    let stream = match opened.await {
        Ok(stream) => stream,
        Err(error) => return Err(refused(app, &call, Some(session.generation), error).await),
    };
    // From before the answer, so that no change is missed.
    let target = Target::OwnedBy(session.spec.owner);
    let standing = Standing::of(app, &call, Access::UseSession, target).await?;
    let app = app.clone();
    tokio::spawn(async move {
        let Ok(Ok(io)) = timeout(UPGRADE, browser).await else {
            return;
        };
        let ends = Ends {
            standing,
            session,
            lost,
        };
        run(app, ends, TokioIo::new(io), stream).await;
    });
    Ok(response)
}

/// What an open connection stands on.
struct Ends {
    standing: Standing,
    session: Session,
    /// Changes when the lease is lost.
    lost: watch::Receiver<()>,
}

async fn run(app: App, ends: Ends, io: TokioIo<hyper::upgrade::Upgraded>, stream: SshStream) {
    let socket = WebSocketStream::from_raw_socket(io, Role::Server, Some(websocket_config())).await;
    let (from, to) = tokio::io::split(stream);
    let ping = app.config.content.websocket_ping_interval.std();
    let Ends {
        standing,
        session,
        mut lost,
    } = ends;
    let stop = async {
        let mut stopping = app.stopping.subscribe();
        tokio::select! {
            // A server that may not serve any more cannot judge either.
            biased;
            _ = lost.changed() => End::RESTART,
            _ = stopping.wait_for(|stopping| *stopping) => End::RESTART,
            () = over(&app, standing, &session) => End::REVOKED,
        }
    };
    let end = carry(socket, from, to, ping, stop).await;
    tracing::info!(session = %session.id, code = end.code, "an SSH connection ended: {}", end.why);
}

/// Waits until the person may not hold the connection any more, or the
/// session is not what it was.
async fn over(app: &App, mut standing: Standing, before: &Session) {
    loop {
        standing.may_have_changed(JUDGE).await;
        if !standing.stands().await {
            return;
        }
        match app.store.session(before.id).await {
            Ok(Some(now))
                if now.generation == before.generation && now.state == SessionState::Running => {}
            // The judgement above bears with a store that does not answer.
            Err(e) if e.code == ErrorCode::StoreUnavailable => {}
            _ => return,
        }
    }
}
