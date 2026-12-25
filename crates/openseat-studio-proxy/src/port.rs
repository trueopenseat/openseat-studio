//! Who may reach a port host (SHAR-05, LINK-02). One audience is found for
//! each request, against the rows as they stand now, and it decides alone.

use crate::admission::{Attempt, Core, Grant, Holder, Refusal, Right, Verdict, holder, within};
use crate::host::Label;
use crate::link::Note;
use crate::live::Parties;
use openseat_studio_store::model::{GrantState, LinkProof, PortAccess, PortGrant, PortQuery, User};
use openseat_studio_types::Timestamp;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{PortGrantId, RequestId, SessionId};
use openseat_studio_types::secret::{Secret, SecretHash};
use openseat_studio_types::session::{Session, SessionState};
use openseat_studio_types::sharing::{Audience, Ceiling, Member};
use std::net::IpAddr;
use std::sync::Arc;

type Judgement<T> = std::result::Result<T, Refusal>;

/// By what a request to a port was judged, for the event about its refusal.
#[derive(Clone, Debug)]
pub(crate) struct Judged {
    pub port: u16,
    pub session: Option<SessionId>,
    pub grant: Option<PortGrantId>,
    pub audience: Option<Audience>,
    pub ceiling: Option<Ceiling>,
}

impl Judged {
    /// Writes into an event what was judged. No credential is here to write.
    pub(crate) fn describe(&self, event: NewAuditEvent) -> NewAuditEvent {
        let mut event = event.with("port", self.port);
        if let Some(session) = self.session {
            event = event
                .about(format_args!("{session}/{}", self.port))
                .with("session", session.to_string());
        }
        if let Some(audience) = self.audience {
            event = event.with("audience", audience.as_str());
        }
        if let Some(ceiling) = self.ceiling {
            event = event.with("ceiling", ceiling.as_str());
        }
        if let Some(grant) = self.grant {
            event = event.with("port_grant", grant.to_string());
        }
        event
    }
}

/// A public link that lets a visitor in now.
pub(crate) struct OpenLink {
    pub session: Session,
    pub grant: PortGrant,
    /// The name of the owner as the Studio shows it.
    pub owner: String,
}

/// Whether a grant names this user. The groups are those that the Studio
/// knows of the user now, and no copy from an earlier time.
fn names(grant: &PortGrant, user: &User) -> bool {
    match grant.audience {
        Audience::Named => grant.principals.iter().any(|member| match member {
            Member::User(id) => *id == user.id,
            Member::Group(name) => user.external_groups.contains(name),
        }),
        Audience::SignedIn => true,
        Audience::Owner | Audience::PublicLink => false,
    }
}

/// Why no audience admits a user: the refusal of the first that names them.
struct NotAdmitted {
    code: ErrorCode,
    audience: Option<Audience>,
    grant: Option<PortGrantId>,
}

/// The audience that admits a user of the Studio, and when that ends.
fn audience_of(
    user: &User,
    session: &Session,
    grants: &[PortGrant],
    ceiling: Ceiling,
    now: Timestamp,
) -> std::result::Result<(Audience, Option<Timestamp>), NotAdmitted> {
    let mut first = None;
    if session.spec.owner == user.id {
        match ceiling.refusal(Audience::Owner, true) {
            None => return Ok((Audience::Owner, None)),
            Some(code) => {
                first = Some(NotAdmitted {
                    code,
                    audience: Some(Audience::Owner),
                    grant: None,
                });
            }
        }
    }
    for audience in [Audience::Named, Audience::SignedIn] {
        let grant = grants
            .iter()
            .find(|g| g.audience == audience && g.state == GrantState::Live && names(g, user));
        let Some(grant) = grant else { continue };
        let expired = || {
            let expired = grant.is_expired(now);
            expired.then_some(ErrorCode::SharingGrantExpired)
        };
        match ceiling.refusal(audience, true).or_else(expired) {
            None => return Ok((audience, grant.expires_at)),
            Some(code) => {
                first.get_or_insert(NotAdmitted {
                    code,
                    audience: Some(audience),
                    grant: Some(grant.id),
                });
            }
        }
    }
    Err(first.unwrap_or(NotAdmitted {
        code: ErrorCode::AccessDenied,
        audience: None,
        grant: None,
    }))
}

/// A refusal in the words of the one who is refused.
fn told(code: ErrorCode, audience: Option<Audience>) -> Error {
    match (code, audience) {
        (ErrorCode::SharingAudienceNotAllowed, Some(Audience::Owner)) => Error::new(
            code,
            "The operator of this Studio has switched off opening the ports of a session.",
        ),
        (ErrorCode::SharingAudienceNotAllowed, _) => Error::new(
            code,
            "The operator of this Studio does not allow this share any more.",
        ),
        _ => Error::of(code),
    }
}

/// The session and the grant behind the proof of a visitor, where the grant is
/// live and belongs to this very port. Every way in which the proof can be
/// wrong has the one answer `None`.
fn resolve<'a>(access: &'a PortAccess, label: &Label) -> Option<(&'a Session, &'a PortGrant)> {
    let session = access.content.session.as_ref()?;
    let grant = access.link.as_ref()?;
    let is_of_port = grant.session_id == session.id
        && grant.generation == session.generation
        && Some(grant.port) == label.port()
        && grant.audience == Audience::PublicLink
        && grant.state == GrantState::Live
        && session.state != SessionState::Deleted;
    let is_of_host = access.link_cookie.as_ref().is_none_or(|cookie| {
        cookie.session_id == session.id
            && cookie.generation == session.generation
            && cookie.port_host == label.to_string()
    });
    (is_of_port && is_of_host).then_some((session, grant))
}

fn not_running() -> Refusal {
    Refusal {
        error: Error::of(ErrorCode::ProxySessionNotRunning),
        attempt: Attempt::Unwritten,
        leads_on: false,
    }
}

impl Core {
    fn ceiling_of(&self, access: &PortAccess) -> Ceiling {
        let sharing = &self.parts.config.sharing;
        let owner = access.owner.as_ref();
        owner.map_or(Ceiling::Off, |o| sharing.ceiling(&o.external_groups))
    }

    async fn port_access(
        &self,
        label: &Label,
        port: u16,
        cookie: Option<SecretHash>,
        link: Option<LinkProof>,
    ) -> Result<PortAccess> {
        let query = PortQuery {
            handle: label.handle().clone(),
            port,
            cookie,
            link,
        };
        within(self.parts.store.port_access(query)).await
    }

    /// The verdict about a request to a port host with these cookies, and
    /// whether it was judged as one by a public link.
    ///
    /// It is one of a user where its content cookie is live, or where it has
    /// no cookie of a link. A user who is refused and has such a cookie too is
    /// judged once more, by that.
    pub(crate) async fn port_verdict(
        &self,
        label: &Label,
        port: u16,
        content: Option<&str>,
        link: Option<&str>,
        source: IpAddr,
    ) -> Result<(Verdict, bool)> {
        let hash = |value: &str| Secret::new(value).hash();
        let link = link.map(|value| LinkProof::Cookie(hash(value)));
        if content.is_none()
            && link.is_some()
            && let Err(refusal) = self.count_source(port, source)
        {
            return Ok((Verdict::Refused(refusal), true));
        }
        let access = self
            .port_access(label, port, content.map(hash), link)
            .await?;
        let holder = holder(&access.content, self.now());
        if link.is_none() || holder.as_ref().is_some_and(|h| h.live) {
            let verdict = self.judge_user(label, port, &access, holder);
            if link.is_none() || !matches!(verdict, Verdict::Refused(_)) {
                return Ok((verdict, false));
            }
        }
        if content.is_some()
            && let Err(refusal) = self.count_source(port, source)
        {
            return Ok((Verdict::Refused(refusal), true));
        }
        let verdict = self.judge_link(label, port, &access);
        Ok((verdict.unwrap_or_else(Verdict::Refused), true))
    }

    /// The verdict about a right that admitted before. It counts nothing.
    pub(crate) async fn port_right(
        &self,
        label: &Label,
        port: u16,
        right: Right,
    ) -> Result<Verdict> {
        match right {
            Right::Content(hash) => {
                let access = self.port_access(label, port, Some(hash), None).await?;
                let holder = holder(&access.content, self.now());
                Ok(self.judge_user(label, port, &access, holder))
            }
            Right::Link(hash) => {
                let link = Some(LinkProof::Cookie(hash));
                let access = self.port_access(label, port, None, link).await?;
                let verdict = self
                    .judge_visitor(label, port, &access, false)
                    .and_then(|open| link_grant(label, &access, open));
                Ok(verdict.map_or_else(Verdict::Refused, Verdict::Admitted))
            }
        }
    }

    /// Whether the Studio host may lead this user to the port. The owner is
    /// told what stands in the way. Everybody else gets one answer.
    pub(crate) async fn may_open_port(
        self: &Arc<Self>,
        label: &Label,
        port: u16,
        user: &User,
        source: IpAddr,
        request: RequestId,
    ) -> Result<()> {
        let access = self.port_access(label, port, None, None).await?;
        let refusal = match &access.content.session {
            Some(session) if session.state != SessionState::Deleted => {
                match self.judge_known(user, session, port, &access) {
                    Ok(_) => return Ok(()),
                    Err(refusal) => refusal,
                }
            }
            _ => Refusal::nobody(),
        };
        let is_owner = access.owner.is_some_and(|owner| owner.id == user.id);
        let error = self.refuse(refusal, source, request).await;
        // A store that did not write the event is no answer to hide.
        let hidden = matches!(
            error.code,
            ErrorCode::SharingAudienceNotAllowed | ErrorCode::SharingGrantExpired
        );
        Err(if hidden && !is_owner {
            self.refusals.refuse(source, self.now())
        } else {
            error
        })
    }

    fn judge_known(
        &self,
        user: &User,
        session: &Session,
        port: u16,
        access: &PortAccess,
    ) -> Judgement<(Audience, Option<Timestamp>)> {
        let ceiling = self.ceiling_of(access);
        audience_of(user, session, &access.grants, ceiling, self.now()).map_err(|not| Refusal {
            error: told(not.code, not.audience),
            attempt: Attempt::Port(
                user.id,
                Box::new(Judged {
                    port,
                    session: Some(session.id),
                    grant: not.grant,
                    audience: not.audience,
                    ceiling: Some(ceiling),
                }),
            ),
            leads_on: false,
        })
    }

    fn judge_user(
        &self,
        label: &Label,
        port: u16,
        access: &PortAccess,
        holder: Option<Holder>,
    ) -> Verdict {
        let nobody = || Verdict::Refused(Refusal::nobody());
        let (Some(holder), Some(session), Some(user)) =
            (holder, &access.content.session, &access.content.user)
        else {
            return nobody();
        };
        let is_owner = session.spec.owner == user.id;
        let running = session.state == SessionState::Running;
        if !holder.live {
            // Only the owner learns that the session has stopped.
            return if is_owner && !running {
                Verdict::NotRunning
            } else {
                nobody()
            };
        }
        let (audience, end) = match self.judge_known(user, session, port, access) {
            Ok(admitted) => admitted,
            Err(refusal) => return Verdict::Refused(refusal),
        };
        if !running {
            return if is_owner {
                Verdict::NotRunning
            } else {
                Verdict::Refused(not_running())
            };
        }
        Verdict::Admitted(Grant {
            label: label.clone(),
            generation: session.generation,
            session_type: session.spec.session_type.clone(),
            parties: Parties {
                session: session.id,
                user: Some(user.id),
                sign_in: Some(holder.sign_in),
            },
            audience,
            was_shared: !access.grants.is_empty(),
            right: Right::Content(holder.cookie),
            expires_at: end.map_or(holder.expires_at, |end| end.min(holder.expires_at)),
        })
    }

    fn judge_link(&self, label: &Label, port: u16, access: &PortAccess) -> Judgement<Verdict> {
        let open = self.judge_visitor(label, port, access, true)?;
        link_grant(label, access, open).map(Verdict::Admitted)
    }

    /// Judges the credential or the cookie of a visitor, for whom the request
    /// is counted.
    fn judge_visitor(
        &self,
        label: &Label,
        port: u16,
        access: &PortAccess,
        counted: bool,
    ) -> Judgement<OpenLink> {
        let mut judged = Judged {
            port,
            session: access.content.session.as_ref().map(|s| s.id),
            grant: None,
            audience: Some(Audience::PublicLink),
            ceiling: None,
        };
        let refused = |error, judged| Refusal {
            error,
            attempt: Attempt::Link(Box::new(judged)),
            leads_on: false,
        };
        let Some((session, grant)) = resolve(access, label) else {
            return Err(refused(Error::of(ErrorCode::SharingLinkInvalid), judged));
        };
        let ceiling = self.ceiling_of(access);
        judged.grant = Some(grant.id);
        judged.ceiling = Some(ceiling);
        let now = self.now();
        let most = self.parts.config.sharing.requests_per_minute_per_link;
        if counted && let Err(error) = self.link_limits.link(grant.id, most, now) {
            return Err(refused(error, judged));
        }
        if grant.is_expired(now) {
            let end = grant.expires_at.unwrap_or(now);
            let error = Error::new(
                ErrorCode::SharingLinkExpired,
                format!("This link expired at {end}."),
            );
            return Err(refused(error, judged));
        }
        if let Some(code) = ceiling.refusal(Audience::PublicLink, true) {
            return Err(refused(told(code, judged.audience), judged));
        }
        if session.state != SessionState::Running {
            return Err(not_running());
        }
        let owner = access.owner.as_ref();
        Ok(OpenLink {
            session: session.clone(),
            grant: grant.clone(),
            owner: owner
                .map(|o| o.display_name.as_ref().unwrap_or(&o.name).clone())
                .unwrap_or_default(),
        })
    }

    /// Judges the credential in the address of a link. One that has not the
    /// form of any is counted and answered like one that nobody has.
    pub(crate) async fn credential_verdict(
        &self,
        label: &Label,
        port: u16,
        credential: Option<SecretHash>,
        source: IpAddr,
    ) -> Result<Judgement<OpenLink>> {
        if let Err(refusal) = self.count_source(port, source) {
            return Ok(Err(refusal));
        }
        let link = credential.map(LinkProof::Credential);
        let access = self.port_access(label, port, None, link).await?;
        Ok(self.judge_visitor(label, port, &access, true))
    }

    /// Counts a request by a link before anything of it is looked up.
    fn count_source(&self, port: u16, source: IpAddr) -> Judgement<()> {
        let most = self.parts.config.sharing.requests_per_minute_per_source;
        let counted = self.link_limits.source(source, most, self.now());
        counted.map_err(|error| Refusal {
            error,
            attempt: Attempt::Link(Box::new(Judged {
                port,
                session: None,
                grant: None,
                audience: Some(Audience::PublicLink),
                ceiling: None,
            })),
            leads_on: false,
        })
    }

    /// Writes the refusal of a visitor, or counts it. Anybody can cause such
    /// refusals, so a log that fails takes nothing from the answer.
    pub(crate) async fn note_visitor(
        self: &Arc<Self>,
        kind: AuditKind,
        judged: &Judged,
        code: ErrorCode,
        source: IpAddr,
        request: RequestId,
    ) {
        let now = self.now();
        match self.link_refusals.note(source, kind, now) {
            Note::Write => {
                let event = NewAuditEvent::new(kind, Actor::ANONYMOUS, Outcome::Denied)
                    .because(code)
                    .from_request(request, Some(source.to_string()));
                self.write(vec![judged.describe(event)]).await;
            }
            Note::Counted => {}
            Note::CountDueIn(left) => {
                let core = Arc::clone(self);
                tokio::spawn(async move {
                    tokio::time::sleep(left).await;
                    core.write_counts(false).await;
                });
            }
        }
    }

    /// Writes how many refusals of visitors were not written.
    pub(crate) async fn write_counts(&self, all: bool) {
        let events = self.link_refusals.counts(self.now(), all);
        if !events.is_empty() {
            self.write(events).await;
        }
    }

    async fn write(&self, events: Vec<NewAuditEvent>) {
        if let Err(error) = within(self.parts.store.record(events, self.now())).await {
            tracing::warn!(%error, "the refusals of public links were not written");
        }
    }
}

/// The right of a visitor. It has no user, so nothing but its port and its
/// cookie can be asked of it.
fn link_grant(label: &Label, access: &PortAccess, open: OpenLink) -> Judgement<Grant> {
    let cookie = access.link_cookie.as_ref();
    let (Some(cookie), Some(end)) = (cookie, open.grant.expires_at) else {
        return Err(Refusal {
            error: Error::of(ErrorCode::SharingLinkInvalid),
            attempt: Attempt::Unwritten,
            leads_on: false,
        });
    };
    Ok(Grant {
        label: label.clone(),
        generation: open.session.generation,
        session_type: open.session.spec.session_type,
        parties: Parties {
            session: open.session.id,
            user: None,
            sign_in: None,
        },
        audience: Audience::PublicLink,
        was_shared: true,
        right: Right::Link(cookie.id_hash),
        expires_at: end.min(cookie.expires_at),
    })
}
