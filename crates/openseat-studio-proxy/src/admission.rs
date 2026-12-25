//! Who may reach a session host. Every request and every upgrade is judged
//! here against the rows as they stand now, and a connection that lives long
//! is judged again by the same function (REQP-01, ORIG-04, WSOK-03).

use crate::Parts;
use crate::host::Label;
use crate::limit::Refusals;
use crate::live::{Live, Parties, Place};
use crate::open::Completions;
use crate::relay::End;
use openseat_studio_store::model::{ContentAccess, ContentCookie, ContentQuery};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::authz::{Access, Caller, Credential, Role, Target, authorize};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{RequestId, SessionId, UserId};
use openseat_studio_types::secret::{Secret, SecretHash};
use openseat_studio_types::session::SessionState;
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
}

/// A right that was found, with what it was found by, so that it can be
/// looked for again.
#[derive(Clone, Debug)]
pub(crate) struct Grant {
    pub handle: Handle,
    pub generation: u32,
    pub session_type: String,
    pub parties: Parties,
    cookie: SecretHash,
    expires_at: Timestamp,
}

impl Grant {
    /// The socket of the product. It follows from the session row alone:
    /// nothing in a request can lead a stream elsewhere.
    pub(crate) fn socket(&self) -> PathBuf {
        names::session_runtime_dir(&self.handle.object_name(self.generation))
            .join(names::PRODUCT_SOCKET)
    }
}

#[derive(Debug)]
pub(crate) enum Verdict {
    /// The owner of a running session.
    Admitted(Grant),
    /// The owner, and the session is not running.
    NotRunning,
    /// Nobody whom the session concerns. An administrator who tries to open
    /// the session of another person is named, for the audit log.
    Refused(Option<(UserId, SessionId)>),
}

/// The steps from the session to the running state, without the origin.
fn judge(access: ContentAccess, now: Timestamp) -> Verdict {
    const NOBODY: Verdict = Verdict::Refused(None);
    let (Some(session), Some(cookie), Some(sign_in), Some(user)) =
        (access.session, access.cookie, access.sign_in, access.user)
    else {
        return NOBODY;
    };
    // Only a stop or a resume may stand between the cookie and its right.
    let ended_with_session = cookie
        .revoked_cause
        .as_deref()
        .is_some_and(|cause| cause == ContentCookie::STOPPED || cause == ContentCookie::RESUMED);
    let live = (cookie.revoked_at.is_none() || ended_with_session)
        && now < cookie.expires_at
        // The roles and the groups come from the sign-in, so it must be one of
        // the person whom the cookie names.
        && sign_in.user_id == cookie.user_id
        && sign_in.ended_at.is_none()
        && now < sign_in.expires_at
        && user.disabled_at.is_none();
    if !live || session.state == SessionState::Deleted {
        return NOBODY;
    }
    let caller = Caller {
        user: user.id,
        administrator: user.administrator || sign_in.roles.contains(&Role::Administrator),
        name: user.name,
        groups: sign_in.groups,
        credential: Credential::Browser {
            auth_time: sign_in.auth_time,
        },
    };
    let owner = Target::OwnedBy(session.spec.owner);
    if authorize(&caller, Access::UseSession, owner, now).is_err() {
        return Verdict::Refused(caller.administrator.then_some((caller.user, session.id)));
    }
    if cookie.session_id != session.id {
        return NOBODY;
    }
    let running = session.state == SessionState::Running;
    if cookie.revoked_at.is_some() || cookie.generation != session.generation {
        // A program that held the cookie learns that the session stopped and
        // not that it lost its access.
        return if ended_with_session && !running {
            Verdict::NotRunning
        } else {
            NOBODY
        };
    }
    if !running {
        return Verdict::NotRunning;
    }
    Verdict::Admitted(Grant {
        handle: session.handle,
        generation: session.generation,
        session_type: session.spec.session_type,
        parties: Parties {
            session: session.id,
            user: user.id,
            sign_in: sign_in.id,
        },
        cookie: cookie.id_hash,
        expires_at: cookie.expires_at.min(sign_in.expires_at),
    })
}

/// The time as whole milliseconds between zero and `span`, at random.
fn part_of(span: Duration) -> Duration {
    let bytes = openseat_studio_types::secret::random::<4>().unwrap_or_default();
    let part = f64::from(u32::from_be_bytes(bytes)) / f64::from(u32::MAX);
    span.mul_f64(part)
}

impl Core {
    /// Tells of input of the owner, which is the only one that a grant names.
    pub(crate) fn user_input(&self, grant: &Grant) {
        let activity = &self.parts.activity;
        activity.user_input(grant.parties.session, grant.generation);
    }

    pub(crate) fn new(parts: Parts) -> Self {
        Self {
            parts,
            live: Arc::default(),
            refusals: Refusals::default(),
            completions: Completions::default(),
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

    /// Reads and judges. An error means that the store did not answer, and
    /// then nobody is judged.
    pub(crate) async fn verdict(
        &self,
        handle: &Handle,
        cookie: Option<SecretHash>,
    ) -> Result<Verdict> {
        let query = ContentQuery {
            handle: handle.clone(),
            cookie,
        };
        let access = within(self.parts.store.content_access(query)).await?;
        Ok(judge(access, self.now()))
    }

    /// The verdict about a request with this cookie. A port host belongs to
    /// stage 3, and until then no cookie is a right to it.
    pub(crate) async fn verdict_of(&self, label: &Label, cookie: Option<&str>) -> Result<Verdict> {
        if label.port().is_some() {
            return Ok(Verdict::Refused(None));
        }
        let hash = cookie.map(|value| Secret::new(value).hash());
        self.verdict(label.handle(), hash).await
    }

    /// The refusal of a request to a session that is not the caller's, with
    /// the audit event of an administrator written before it.
    pub(crate) async fn refuse(
        &self,
        attempt: Option<(UserId, SessionId)>,
        source: IpAddr,
        request: RequestId,
    ) -> Error {
        let now = self.now();
        if let Some((user, session)) = attempt {
            let event =
                NewAuditEvent::new(AuditKind::SessionViewed, Actor::user(user), Outcome::Denied)
                    .about(session)
                    .because(ErrorCode::AccessDenied)
                    .from_request(request, Some(source.to_string()))
                    .with("requested", "content");
            if let Err(error) = within(self.parts.store.record(vec![event], now)).await {
                return error;
            }
        }
        self.refusals.refuse(source, now)
    }

    /// Whether the right still stands. A store that does not answer is asked
    /// once more, and then it is a no.
    async fn stands(&self, grant: &Grant) -> bool {
        for pause in [None, Some(RETRY)] {
            if let Some(pause) = pause {
                sleep(pause).await;
            }
            match self.verdict(&grant.handle, Some(grant.cookie)).await {
                Ok(Verdict::Admitted(now)) => return now.generation == grant.generation,
                Ok(_) => return false,
                Err(error) => tracing::warn!(%error, "a live connection could not be judged"),
            }
        }
        false
    }

    /// Whether the right stands at this moment, asked once.
    pub(crate) async fn stands_now(&self, grant: &Grant) -> Result<bool> {
        let verdict = self.verdict(&grant.handle, Some(grant.cookie)).await?;
        Ok(matches!(verdict, Verdict::Admitted(now) if now.generation == grant.generation))
    }

    /// Judges a live connection until it must end: first after `wait`, then
    /// at every interval, when its right expires, and whenever it is rung. The
    /// place stays with the caller, who gives it up when the connection is
    /// closed: a stopping Studio waits for that.
    pub(crate) async fn watch(&self, grant: Grant, place: &Place, mut wait: Duration) -> End {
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
            if !self.stands(&grant).await {
                return End::Revoked;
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
