//! Who may reach a session host, and what a port host shares with it. Every request and every upgrade is judged
//! here against the rows as they stand now, and a connection that lives long
//! is judged again by the same function (REQP-01, ORIG-04, WSOK-03).

use crate::Parts;
use crate::host::Label;
use crate::limit::Refusals;
use crate::link;
use crate::live::{Live, Parties, Place};
use crate::open::Completions;
use crate::port::Judged;
use crate::relay::End;
use crate::visitors::Visitors;
use openseat_studio_store::model::{ContentAccess, ContentCookie, ContentQuery};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::authz::{Access, Caller, Credential, Role, Target, authorize};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{RequestId, SessionId, SignInSessionId, UserId};
use openseat_studio_types::secret::SecretHash;
use openseat_studio_types::session::SessionState;
use openseat_studio_types::sharing::Audience;
use openseat_studio_types::{Handle, Timestamp, names};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{sleep, timeout};

/// How long the store may take for the answer to one request.
pub(crate) const STORE_DEADLINE: Duration = Duration::from_secs(5);
/// The pause before a recheck that could not read the store is tried again.
const RETRY: Duration = Duration::from_secs(5);

/// What the parts of the proxy share.
pub(crate) struct Core {
    pub parts: Parts,
    pub live: Arc<Live>,
    pub refusals: Refusals,
    pub completions: Completions,
    pub link_limits: link::Limits,
    pub link_refusals: link::Refusals,
    pub visitors: Visitors,
}

/// What a right was found by.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Right {
    /// The content cookie of a user.
    Content(SecretHash),
    /// The cookie of a visitor of a public link.
    Link(SecretHash),
}

/// A right that was found, with what it was found by, so that it can be
/// looked for again.
#[derive(Clone, Debug)]
pub(crate) struct Grant {
    pub label: Label,
    pub generation: u32,
    pub session_type: String,
    pub parties: Parties,
    /// The audience that admitted. It is the owner's on every session host.
    pub audience: Audience,
    /// A port that others could reach in this generation, now or before.
    pub was_shared: bool,
    pub right: Right,
    pub expires_at: Timestamp,
}

impl Grant {
    /// The socket of the product. It follows from the session row alone:
    /// nothing in a request can lead a stream elsewhere.
    pub(crate) fn socket(&self) -> PathBuf {
        names::session_runtime_dir(&self.label.handle().object_name(self.generation))
            .join(names::PRODUCT_SOCKET)
    }
}

#[derive(Debug)]
pub(crate) enum Verdict {
    /// Whom the host admits, while the session runs.
    Admitted(Grant),
    /// The owner, and the session is not running.
    NotRunning,
    Refused(Refusal),
}

/// A refusal, and what the audit log hears of it.
#[derive(Debug)]
pub(crate) struct Refusal {
    pub error: Error,
    pub attempt: Attempt,
    /// A person who goes to a page is led to the open page instead.
    pub leads_on: bool,
}

/// Who was refused, where the log names it.
#[derive(Debug)]
pub(crate) enum Attempt {
    Unwritten,
    /// An administrator tries to open the session of another person.
    Session(UserId, SessionId),
    /// A user asks for a port.
    Port(UserId, Box<Judged>),
    /// A visitor of a public link.
    Link(Box<Judged>),
}

impl Refusal {
    /// Nobody whom the session concerns.
    pub(crate) fn nobody() -> Self {
        Self {
            error: Error::of(ErrorCode::AccessDenied),
            attempt: Attempt::Unwritten,
            leads_on: true,
        }
    }
}

/// The person behind a content cookie.
pub(crate) struct Holder {
    pub caller: Caller,
    pub sign_in: SignInSessionId,
    pub cookie: SecretHash,
    pub expires_at: Timestamp,
    /// The cookie is a right in the present generation. Otherwise it was one
    /// until its session stopped.
    pub live: bool,
}

/// Reads who holds the cookie. `None` where it was never a right to this
/// session or is one no more, whatever the session does.
pub(crate) fn holder(access: &ContentAccess, now: Timestamp) -> Option<Holder> {
    let (Some(session), Some(cookie), Some(sign_in), Some(user)) = (
        &access.session,
        &access.cookie,
        &access.sign_in,
        &access.user,
    ) else {
        return None;
    };
    // Only a stop or a resume may stand between the cookie and its right.
    let ended_with_session = cookie
        .revoked_cause
        .as_deref()
        .is_some_and(|cause| cause == ContentCookie::STOPPED || cause == ContentCookie::RESUMED);
    let valid = (cookie.revoked_at.is_none() || ended_with_session)
        && now < cookie.expires_at
        // The roles and the groups come from the sign-in, so it must be one of
        // the person whom the cookie names.
        && sign_in.user_id == cookie.user_id
        && sign_in.ended_at.is_none()
        && now < sign_in.expires_at
        && user.disabled_at.is_none()
        && session.state != SessionState::Deleted;
    valid.then(|| Holder {
        caller: Caller {
            user: user.id,
            administrator: user.administrator || sign_in.roles.contains(&Role::Administrator),
            name: user.name.clone(),
            groups: sign_in.groups.clone(),
            credential: Credential::Browser {
                auth_time: sign_in.auth_time,
            },
        },
        sign_in: sign_in.id,
        cookie: cookie.id_hash,
        expires_at: cookie.expires_at.min(sign_in.expires_at),
        live: cookie.session_id == session.id
            && cookie.revoked_at.is_none()
            && cookie.generation == session.generation,
    })
}

/// The steps on a session host from the session to the running state, without
/// the origin.
fn judge(access: &ContentAccess, now: Timestamp) -> Verdict {
    let nobody = || Verdict::Refused(Refusal::nobody());
    let (Some(holder), Some(session), Some(cookie)) =
        (holder(access, now), &access.session, &access.cookie)
    else {
        return nobody();
    };
    let caller = &holder.caller;
    let owner = Target::OwnedBy(session.spec.owner);
    if authorize(caller, Access::UseSession, owner, now).is_err() {
        return Verdict::Refused(Refusal {
            attempt: if caller.administrator {
                Attempt::Session(caller.user, session.id)
            } else {
                Attempt::Unwritten
            },
            ..Refusal::nobody()
        });
    }
    if cookie.session_id != session.id {
        return nobody();
    }
    let running = session.state == SessionState::Running;
    if !holder.live {
        // A program that held the cookie learns that the session stopped and
        // not that it lost its access.
        return if cookie.revoked_at.is_some() && !running {
            Verdict::NotRunning
        } else {
            nobody()
        };
    }
    if !running {
        return Verdict::NotRunning;
    }
    Verdict::Admitted(Grant {
        label: Label::session(session.handle.clone()),
        generation: session.generation,
        session_type: session.spec.session_type.clone(),
        parties: Parties {
            session: session.id,
            user: Some(caller.user),
            sign_in: Some(holder.sign_in),
        },
        audience: Audience::Owner,
        was_shared: false,
        right: Right::Content(holder.cookie),
        expires_at: holder.expires_at,
    })
}

/// The time as whole milliseconds between zero and `span`, at random.
fn part_of(span: Duration) -> Duration {
    let bytes = openseat_studio_types::secret::random::<4>().unwrap_or_default();
    let part = f64::from(u32::from_be_bytes(bytes)) / f64::from(u32::MAX);
    span.mul_f64(part)
}

impl Core {
    /// Tells of the input of a person. Only the owner's counts, and only
    /// where the owner came as such and not by a share (SHAR-01).
    pub(crate) fn user_input(&self, grant: &Grant) {
        if grant.audience == Audience::Owner {
            let activity = &self.parts.activity;
            activity.user_input(grant.parties.session, grant.generation);
        }
    }

    pub(crate) fn new(parts: Parts) -> Self {
        Self {
            parts,
            visitors: Visitors::default(),
            live: Arc::default(),
            refusals: Refusals::default(),
            completions: Completions::default(),
            link_limits: link::Limits::default(),
            link_refusals: link::Refusals::default(),
        }
    }

    /// The address of a path on a session host.
    pub(crate) fn on(&self, label: &Label, path: &str) -> String {
        let config = &self.parts.config;
        let domain = config.content.domain.as_deref().unwrap_or_default();
        format!("{}{path}", config.origin(&format!("{label}.{domain}")))
    }

    pub(crate) fn now(&self) -> Timestamp {
        self.parts.clock.now()
    }

    /// The verdict about a request to a session host with this cookie. An
    /// error means that the store did not answer, and then nobody is judged.
    pub(crate) async fn session_verdict(
        &self,
        handle: &Handle,
        cookie: Option<SecretHash>,
    ) -> Result<Verdict> {
        let query = ContentQuery {
            handle: handle.clone(),
            cookie,
        };
        let access = within(self.parts.store.content_access(query)).await?;
        Ok(judge(&access, self.now()))
    }

    /// The error of a refusal, with its audit event written before.
    pub(crate) async fn refuse(
        self: &Arc<Self>,
        refusal: Refusal,
        source: IpAddr,
        request: RequestId,
    ) -> Error {
        let now = self.now();
        let event = match refusal.attempt {
            Attempt::Unwritten => None,
            Attempt::Session(user, session) => Some(
                NewAuditEvent::new(AuditKind::SessionViewed, Actor::user(user), Outcome::Denied)
                    .about(session)
                    .because(ErrorCode::AccessDenied)
                    .with("requested", "content"),
            ),
            Attempt::Port(user, judged) => {
                let kind = AuditKind::PortAdmissionRefused;
                let event = NewAuditEvent::new(kind, Actor::user(user), Outcome::Denied)
                    .because(refusal.error.code);
                Some(judged.describe(event))
            }
            Attempt::Link(judged) => {
                let kind = AuditKind::PortAdmissionRefused;
                self.note_visitor(kind, &judged, refusal.error.code, source, request)
                    .await;
                None
            }
        };
        if let Some(event) = event {
            let event = event.from_request(request, Some(source.to_string()));
            if let Err(error) = within(self.parts.store.record(vec![event], now)).await {
                return error;
            }
        }
        if refusal.error.code == ErrorCode::AccessDenied {
            return self.refusals.refuse(source, now);
        }
        refusal.error
    }

    /// Whether a right still stands, and until when.
    async fn end_of(&self, grant: &Grant) -> Result<Option<Timestamp>> {
        let verdict = match (grant.label.port(), grant.right) {
            (None, Right::Content(hash)) => {
                self.session_verdict(grant.label.handle(), Some(hash))
                    .await?
            }
            (None, Right::Link(_)) => return Ok(None),
            (Some(port), right) => self.port_right(&grant.label, port, right).await?,
        };
        Ok(match verdict {
            Verdict::Admitted(now) if now.generation == grant.generation => Some(now.expires_at),
            _ => None,
        })
    }

    /// The end of a right that still stands. A store that does not answer is
    /// asked once more, and then it is a no.
    async fn stands(&self, grant: &Grant) -> Option<Timestamp> {
        for pause in [None, Some(RETRY)] {
            if let Some(pause) = pause {
                sleep(pause).await;
            }
            match self.end_of(grant).await {
                Ok(end) => return end,
                Err(error) => tracing::warn!(%error, "a live connection could not be judged"),
            }
        }
        None
    }

    /// Whether the right stands at this moment, asked once.
    pub(crate) async fn stands_now(&self, grant: &Grant) -> Result<bool> {
        Ok(self.end_of(grant).await?.is_some())
    }

    /// Judges a live connection until it must end: first after `wait`, then
    /// at every interval, when its right expires, and whenever it is rung. The
    /// place stays with the caller, who gives it up when the connection is
    /// closed: a stopping Studio waits for that.
    pub(crate) async fn watch(&self, mut grant: Grant, place: &Place, mut wait: Duration) -> End {
        let interval = self.parts.config.content.websocket_recheck_interval.std();
        loop {
            let left = grant.expires_at.since(self.now());
            let wake = sleep(wait.min(left.max(Duration::from_millis(1))));
            tokio::select! {
                () = wake => {}
                restart = place.rung() => if restart {
                    return End::Restart;
                },
            }
            // Another audience can admit where the first has ended, and then
            // the end is another one.
            let judged = tokio::select! {
                judged = self.stands(&grant) => judged,
                // The store may not answer for long, which is why the server
                // closes its sockets.
                () = place.restarted() => return End::Restart,
            };
            match judged {
                Some(end) => grant.expires_at = end,
                None => return End::Revoked,
            }
            wait = interval;
        }
    }

    /// The time to the first recheck of a socket: anywhere in the interval,
    /// so that many sockets that came together do not ask together.
    pub(crate) fn first_recheck(&self) -> Duration {
        part_of(self.parts.config.content.websocket_recheck_interval.std())
    }
}

/// A question to the store with its deadline.
pub(crate) async fn within<T>(question: impl Future<Output = Result<T>>) -> Result<T> {
    timeout(STORE_DEADLINE, question)
        .await
        .unwrap_or_else(|_| Err(Error::of(ErrorCode::StoreUnavailable)))
}
