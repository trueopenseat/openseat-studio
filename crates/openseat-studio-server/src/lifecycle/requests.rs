//! What people ask of their sessions (part 21). Every decision is audited:
//! an accepted one in the transaction that makes it, a refused one by itself.

use super::{Lifecycle, Repeatable, by, change, plain};
use crate::catalogue::{Named, Person, is_undecided};
use openseat_studio_auth::{Admitted, Origin};
use openseat_studio_launch::{Capabilities, DynLauncher, Protection};
use openseat_studio_proxy::Resume;
use openseat_studio_store::model::{
    ContentCookie, Extension, IntentChange, KeptAnswer, NewSession, ObjectChange, Page, Proof,
    SessionChange, SessionFilter, SessionObject, Step,
};
use openseat_studio_types::api::{ForceDeleted, SessionView, StartSession};
use openseat_studio_types::audit::{Actor, ActorKind, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::Handle;
use openseat_studio_types::hooks::StartHook;
use openseat_studio_types::id::{RequestId, SessionEventId, SessionId, UserId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::launcher::{
    BackendKind, BoxFuture, Labels, LaunchRequest, NetworkRule, StartMark,
};
use openseat_studio_types::policy::Decision;
use openseat_studio_types::scripted::Returned;
use openseat_studio_types::session::{
    Environment, EventActor, Intent, LifecycleActor, ObjectRowStatus, Reason, Session,
    SessionEvent, SessionSpec, SessionState, Transition,
};
use std::time::Duration;

/// How long the answer of a start is kept for its key (part 71).
const KEEP_ANSWER: Duration = Duration::from_secs(24 * 60 * 60);
/// How often a decision is made again after another writer was faster.
const TRIES: u32 = 16;

/// Who asks for a change of a session.
struct Asker {
    actor: Actor,
    administrator: bool,
    /// The request and the address that it came from.
    request: Option<(RequestId, Option<String>)>,
    /// What the store judges again where an administrator acts.
    proof: Option<Proof>,
}

impl Asker {
    fn person(who: &Admitted, from: Origin) -> Result<Self> {
        let caller = &who.caller;
        Ok(Self {
            actor: Actor::user(caller.user),
            administrator: caller.administrator,
            request: Some((from.request_id, Some(from.address.to_string()))),
            proof: Some(who.proof(true)?),
        })
    }

    /// The part in which the asker acts on this session. An administrator is
    /// the owner of their own sessions.
    fn part(&self, owner: UserId) -> Result<EventActor> {
        let kind = match self.actor.kind {
            ActorKind::Policy => return Ok(by(LifecycleActor::Policy)),
            ActorKind::User if self.actor.id == Some(owner) => LifecycleActor::User,
            ActorKind::User if self.administrator => LifecycleActor::Administrator,
            _ => return Err(Error::of(ErrorCode::AccessDenied)),
        };
        Ok(EventActor {
            kind,
            id: self.actor.id,
        })
    }

    fn event(&self, kind: AuditKind, outcome: Outcome) -> NewAuditEvent {
        let event = NewAuditEvent::new(kind, self.actor, outcome);
        match self.request.clone() {
            Some((id, address)) => event.from_request(id, address),
            None => event,
        }
    }

    /// The event of a decision about a session, with the owner where they
    /// are another person.
    fn event_of(&self, kind: AuditKind, outcome: Outcome, session: &Session) -> NewAuditEvent {
        let event = self.event(kind, outcome).about(session.id);
        let owned = matches!(kind, AuditKind::SessionDeleted | AuditKind::SessionStopped);
        if owned && self.actor.id != Some(session.spec.owner) && self.actor.kind == ActorKind::User
        {
            event.with("owner", session.spec.owner.to_string())
        } else {
            event
        }
    }
}

/// The states of the sessions that a limit counts.
fn active_states() -> Vec<SessionState> {
    let all = SessionState::ALL.iter().copied();
    all.filter(|s| s.counts_towards_cap()).collect()
}

/// How a refusal is audited: `failed` where the Studio could not decide.
fn outcome_of(error: &Error) -> Outcome {
    let undecided = is_undecided(error)
        || matches!(
            error.code,
            ErrorCode::AuthBrokerUnavailable
                | ErrorCode::AuthPamTimeout
                | ErrorCode::IdentityDirectoryUnavailable
                | ErrorCode::LauncherUnavailable
                | ErrorCode::StoreUnavailable
                | ErrorCode::StoreLeaseHeld
                | ErrorCode::InternalUnexpected
        );
    if undecided {
        Outcome::Failed
    } else {
        Outcome::Denied
    }
}

fn with_names(mut event: NewAuditEvent, named: &Named) -> NewAuditEvent {
    event = event.with("preset", named.preset.clone());
    if let Some(name) = &named.session_type {
        event = event.with("session_type", name.clone());
    }
    if let Some(name) = &named.resource_profile {
        event = event.with("profile", name.clone());
    }
    event
}

/// What an event tells of a decision of the policy (POLC-03): the rules by
/// their ids, and no fact.
pub(crate) fn with_decision(event: NewAuditEvent, decision: &Decision) -> NewAuditEvent {
    event
        .with("effect", decision.effect())
        .with("reason_code", decision.reason.as_str())
        .with("determining_rules", decision.rules.clone())
        .with("policy_digest", decision.digest.as_str())
}

fn names_of(session: &Session) -> Named {
    let Environment::Preset { name } = &session.spec.environment;
    Named {
        session_type: Some(session.spec.session_type.clone()),
        preset: name.clone(),
        resource_profile: Some(session.spec.resource_profile.clone()),
    }
}

impl Lifecycle {
    /// Records a start (SOPS-01). Sessions are driven after the answer.
    pub async fn start(
        &self,
        who: &Admitted,
        request: StartSession,
        repeat: Option<Repeatable>,
        from: Origin,
    ) -> Result<Session> {
        let error = match self.begin(who, &request, repeat.as_ref(), from).await {
            Ok(session) => return Ok(session),
            Err(error) => error,
        };
        if error.code == ErrorCode::RequestIdempotencyConflict
            && let Some(repeat) = &repeat
            && let Some(kept) = self.repeated(who, repeat).await?
            && kept.request_digest == repeat.request_digest
            && let Some(id) = kept.answer.get("id").and_then(|id| id.as_str())
            && let Some(session) = self.parts.store.session(SessionId::parse(id)?).await?
        {
            // The same request was faster. This one started nothing.
            return Ok(session);
        }
        let event = Asker::person(who, from)?
            .event(AuditKind::SessionLaunched, outcome_of(&error))
            .because(error.code)
            .with("generation", 1);
        let event = with_names(event, &self.parts.catalogue.named(&request));
        self.record_with_refusals(event).await?;
        Err(error)
    }

    async fn begin(
        &self,
        who: &Admitted,
        request: &StartSession,
        repeat: Option<&Repeatable>,
        from: Origin,
    ) -> Result<Session> {
        let caller = &who.caller;
        self.first_passes().await?;
        let catalogue = &self.parts.catalogue;
        let backend = &catalogue
            .backend(caller.into(), request.backend.as_deref())?
            .name;
        let identity = self
            .people
            .account(caller.user, backend.clone(), from.request_id)
            .await?;
        self.is_alone(caller.user, backend, None).await?;
        let spec = catalogue.resolve(caller, request).await?;
        let returned = catalogue.script(caller.into(), &spec).await?;
        self.has_room(caller.user, None).await?;

        // The backend judges the request with the id and the mark that the
        // rows will have.
        let now = self.now();
        let mark = StartMark::random()?;
        let actor = EventActor {
            kind: LifecycleActor::User,
            id: Some(caller.user),
        };
        let session = Session {
            id: SessionId::new(),
            handle: Handle::random()?,
            spec,
            state: SessionState::Pending,
            reason: plain(Reason::Queued),
            generation: 1,
            intent: Intent::Start,
            intent_at: Some(now),
            intent_actor: Some(actor),
            intent_attempts: 0,
            intent_last_error: None,
            created_at: now,
            state_changed_at: now,
            row_version: 1,
        };
        let launch = self
            .launch_request(&session, 1, mark.clone(), &identity, returned.as_ref())
            .await?;
        let needs = self.judge(&launch, &session.spec.backend, false).await?;
        let asker = Asker::person(who, from)?;
        let decided = self.permitted(&asker, caller.into(), &session.spec, None);
        let decided = decided.await?.map(|event| event.about(session.id));

        let kept = match repeat {
            Some(repeat) => {
                let mut view = SessionView::from(&session);
                view.identity_name = Some(identity.name.clone());
                Some(KeptAnswer {
                    principal: caller.user,
                    operation: "session.start".to_owned(),
                    key: repeat.key.clone(),
                    request_digest: repeat.request_digest.clone(),
                    answer: serde_json::to_value(view)
                        .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?,
                    expires_at: now.plus(KEEP_ANSWER),
                })
            }
            None => None,
        };
        let new = NewSession {
            object: SessionObject {
                session_id: session.id,
                generation: 1,
                backend: session.spec.backend.clone(),
                object_name: launch.object_name,
                nonce: None,
                start_mark: Some(mark),
                needs,
                status: ObjectRowStatus::Creating,
                identity: Some(identity),
                created_at: now,
                removed_at: None,
                extension: Extension {
                    scripted: returned,
                    start_hooks: StartHook::rows(&self.parts.config.hooks.start),
                    stop_hooks_started_at: None,
                },
            },
            event: SessionEvent {
                id: SessionEventId::new(),
                session_id: session.id,
                at: now,
                from_state: None,
                to_state: SessionState::Pending,
                reason: Reason::Queued,
                actor,
                generation: 1,
            },
            session: session.clone(),
            cap: self.parts.config.lifecycle.max_active_per_user,
            alone: self.has_one_home_at_a_time(&session.spec.backend),
            kept,
            by: Some(who.proof(false)?),
        };
        let event = asker
            .event(AuditKind::SessionLaunched, Outcome::Success)
            .about(session.id)
            .with("generation", 1);
        let event = with_names(event, &names_of(&session));
        let events = decided.iter().cloned().chain([event]).collect();
        let counting = self.counting.lock().await;
        let created = self.parts.store.create_session(new, events, now).await;
        drop(counting);
        if let Err(error) = self.watched(created) {
            self.still_decided(decided).await?;
            return Err(error);
        }
        self.nudge(session.id);
        Ok(session)
    }

    /// Asks the launch policy, which decides after every other check and can
    /// only refuse (POLC-02). It gives the event of a permit, which goes into
    /// the transaction of the launch; none where no policy stands.
    async fn permitted(
        &self,
        asker: &Asker,
        who: Person<'_>,
        spec: &SessionSpec,
        session: Option<SessionId>,
    ) -> Result<Option<NewAuditEvent>> {
        let Some(policy) = &self.parts.config.policy else {
            return Ok(None);
        };
        let decision = policy.decide(self.parts.catalogue.facts(who, spec).as_ref());
        let outcome = if decision.permits() {
            Outcome::Success
        } else {
            Outcome::Denied
        };
        let mut event = asker.event(AuditKind::PolicyDecided, outcome);
        if let Some(id) = session {
            event = event.about(id);
        }
        let event = with_decision(event, &decision);
        if decision.permits() {
            return Ok(Some(event));
        }
        // The person learns that a policy refused, and not which rule.
        let error =
            Error::of(ErrorCode::PolicyDenied).with("reason_code", decision.reason.as_str());
        let event = event.because(decision.reason);
        self.parts.store.record(vec![event], self.now()).await?;
        Err(error)
    }

    /// Records a permit whose launch was refused by the store: what the
    /// policy said stays true.
    async fn still_decided(&self, decided: Option<NewAuditEvent>) -> Result<()> {
        match decided {
            Some(event) => self.parts.store.record(vec![event], self.now()).await,
            None => Ok(()),
        }
    }

    /// Records a refused start, with the refused definitions that nobody has
    /// told of yet.
    async fn record_with_refusals(&self, event: NewAuditEvent) -> Result<()> {
        let mut events = self.parts.catalogue.take_refusals();
        events.push(event);
        self.parts.store.record(events, self.now()).await
    }

    /// Waits until every backend had its first pass, and at most
    /// `lifecycle.adopt_wait` from the lease on (RECN-06).
    async fn first_passes(&self) -> Result<()> {
        let since = self
            .active_since()
            .ok_or_else(|| Error::of(ErrorCode::StoreLeaseHeld))?;
        let until = since.plus(self.parts.config.lifecycle.adopt_wait.std());
        let mut passed = self.passed.subscribe();
        let all = passed.wait_for(|p| self.hints.keys().all(|name| p.contains(name)));
        // No longer than the whole of it, also after the clock was set back.
        let whole = self.parts.config.lifecycle.adopt_wait.std();
        let left = until.since(self.now()).min(whole);
        let _ = tokio::time::timeout(left, all).await;
        Ok(())
    }

    /// Refuses where the owner has as many sessions as they may (SOPS-01).
    async fn has_room(&self, owner: UserId, but: Option<SessionId>) -> Result<()> {
        let Some(most) = self.parts.config.lifecycle.max_active_per_user else {
            return Ok(());
        };
        let filter = SessionFilter {
            owner: Some(owner),
            states: active_states(),
            ..SessionFilter::default()
        };
        let page = Page {
            after: None,
            limit: most.saturating_add(1),
        };
        let found = self.parts.store.sessions(filter, page).await?;
        let count = found.iter().filter(|s| Some(s.id) != but).count();
        if u32::try_from(count).unwrap_or(u32::MAX) < most {
            Ok(())
        } else {
            Err(Error::of(ErrorCode::SessionLimitReached))
        }
    }

    /// Whether a second session of a person is refused on a backend: their home is
    /// a claim that one node has (HOME-02).
    fn has_one_home_at_a_time(&self, backend: &str) -> bool {
        self.entry(backend).is_some_and(|b| {
            b.kind == BackendKind::Kubernetes && b.identity_mode == IdentityMode::Allocated
        })
    }

    /// Refuses there where the owner has another session that is not stopped
    /// (KUBE-05, step 3). The store asks again when it writes the start.
    async fn is_alone(&self, owner: UserId, backend: &str, but: Option<SessionId>) -> Result<()> {
        if !self.has_one_home_at_a_time(backend) {
            return Ok(());
        }
        let filter = SessionFilter {
            owner: Some(owner),
            states: active_states(),
            backend: Some(backend.to_owned()),
            ..SessionFilter::default()
        };
        let page = Page {
            after: None,
            limit: 2,
        };
        let found = self.parts.store.sessions(filter, page).await?;
        if found.iter().all(|s| Some(s.id) == but) {
            return Ok(());
        }
        Err(Error::of(ErrorCode::SessionLimitReached)
            .with("limit", 1)
            .with("backend", backend))
    }

    /// The request of a generation, as every call of it carries it.
    pub(super) async fn launch_request(
        &self,
        session: &Session,
        generation: u32,
        start_mark: StartMark,
        identity: &PosixIdentity,
        returned: Option<&Returned>,
    ) -> Result<LaunchRequest> {
        let object_name = session.handle.object_name(generation);
        let host = self.session_host(&session.handle);
        let launch =
            self.parts
                .catalogue
                .launch(&session.spec, &object_name, identity, &host, returned)?;
        Ok(LaunchRequest {
            session_id: session.id,
            generation,
            handle: session.handle.clone(),
            object_name,
            start_mark,
            owner: session.spec.owner,
            identity: identity.clone(),
            base: launch.base,
            plan: launch.plan,
            profile: launch.profile,
            home: session.spec.home,
            labels: Labels {
                installation_id: self.installation().await?,
                session_id: session.id,
                generation,
            },
            network: NetworkRule::Default,
            needs_shell: launch.needs_shell,
            container_ids: None,
            requirements: Vec::new(),
        })
    }

    /// Asks the backend whether it gives what the launch needs, and returns
    /// the needs. An answer about capabilities is kept for a while, and not
    /// believed when it would refuse.
    pub(super) async fn judge(
        &self,
        request: &LaunchRequest,
        backend: &str,
        fresh: bool,
    ) -> Result<Vec<Protection>> {
        let answer = async {
            let launcher = self.parts.backends.get(backend)?;
            let needs = request.needs(backend)?;
            let kept = if fresh { None } else { self.kept(backend) };
            if kept.is_none_or(|c| c.admit(backend, &needs).is_err()) {
                self.capabilities_of(backend, &*launcher)
                    .await?
                    .admit(backend, &needs)?;
            }
            super::ask(launcher.validate(request.clone())).await
        };
        let answer = answer.await;
        match &answer {
            Ok(_) => self.note_backend(backend, true),
            Err(e) if e.code == ErrorCode::LauncherUnavailable => {
                self.note_backend(backend, false);
            }
            Err(_) => {}
        }
        answer.map(|v| v.needs)
    }

    fn kept(&self, backend: &str) -> Option<Capabilities> {
        let ttl = self.parts.config.lifecycle.capabilities_ttl.std();
        let now = self.now();
        super::lock(&self.capabilities)
            .get(backend)
            .filter(|(at, _)| *at <= now && now < at.plus(ttl))
            .map(|(_, c)| c.clone())
    }

    async fn capabilities_of(
        &self,
        backend: &str,
        launcher: &dyn DynLauncher,
    ) -> Result<Capabilities> {
        let found = super::ask(launcher.capabilities()).await?;
        found.check()?;
        let kept = (self.now(), found.clone());
        super::lock(&self.capabilities).insert(backend.to_owned(), kept);
        Ok(found)
    }

    /// The kept answer of a start that is repeated.
    pub async fn repeated(
        &self,
        who: &Admitted,
        repeat: &Repeatable,
    ) -> Result<Option<KeptAnswer>> {
        let (user, key) = (who.caller.user, repeat.key.clone());
        self.parts
            .store
            .kept_answer(user, "session.start".to_owned(), key, self.now())
            .await
    }

    /// Records a resume, which only the owner may ask for (SOPS-04).
    pub async fn resume(&self, who: &Admitted, session: Session, from: Origin) -> Result<Session> {
        let asker = Asker::person(who, from)?;
        let by = Some(who.proof(false)?);
        self.resume_as(asker, (&who.caller).into(), session, from.request_id, by)
            .await
    }

    async fn resume_as(
        &self,
        asker: Asker,
        who: Person<'_>,
        session: Session,
        request: RequestId,
        by: Option<Proof>,
    ) -> Result<Session> {
        let id = session.id;
        let event = |outcome, session: &Session, generation: u32| {
            let event = asker
                .event(AuditKind::SessionResumed, outcome)
                .about(id)
                .with("generation", generation);
            with_names(event, &names_of(session))
        };
        let mut now = session;
        let mut tries = 0;
        let mut generation;
        let error = loop {
            generation = self.next_generation(&now).await?;
            let next = Next {
                session: &now,
                generation,
                event: Event(event(Outcome::Success, &now, generation)),
            };
            match self.renew(&asker, who, next, request, by.clone()).await {
                Ok(Some(session)) => {
                    // A connection of the old generation ends at its next
                    // frame; its secrets are revoked already.
                    self.nudge(id);
                    return Ok(session);
                }
                Ok(None) if tries < TRIES => {
                    tries += 1;
                    now = self.current(id).await?;
                }
                Ok(None) => break Error::of(ErrorCode::SessionOperationInProgress),
                Err(error) => break error,
            }
        };
        let event = event(outcome_of(&error), &now, generation).because(error.code);
        self.record_with_refusals(event).await?;
        Err(error)
    }

    /// The generation that the store gives to a resume: one after the last
    /// that gave an object its name (SOPS-04).
    async fn next_generation(&self, session: &Session) -> Result<u32> {
        let rows = self.parts.store.objects(session.id).await?;
        let last = rows.iter().map(|row| row.generation).max();
        Ok(last.unwrap_or(0).max(session.generation).saturating_add(1))
    }

    /// The seven checks of a resume and its transaction.
    async fn renew(
        &self,
        asker: &Asker,
        who: Person<'_>,
        next: Next<'_>,
        request: RequestId,
        by: Option<Proof>,
    ) -> Result<Option<Session>> {
        let Next {
            session,
            generation,
            event,
        } = next;
        let actor = asker.part(session.spec.owner)?;
        if actor.kind != LifecycleActor::User {
            return Err(Error::of(ErrorCode::AccessDenied));
        }
        Transition::for_resume(session.state)?;
        self.first_passes().await?;
        let backend = &session.spec.backend;
        self.parts.catalogue.backend(who, Some(backend))?;
        let identity = self
            .people
            .account(session.spec.owner, backend.clone(), request)
            .await?;
        self.is_alone(session.spec.owner, backend, Some(session.id))
            .await?;
        self.parts.catalogue.recheck(who, &session.spec).await?;
        let returned = self.parts.catalogue.script(who, &session.spec).await?;
        self.has_room(session.spec.owner, Some(session.id)).await?;
        let intent_at = self.now();
        let mark = StartMark::random()?;
        let launch = self
            .launch_request(
                session,
                generation,
                mark.clone(),
                &identity,
                returned.as_ref(),
            )
            .await?;
        let needs = self.judge(&launch, backend, false).await?;
        let decided = self.permitted(asker, who, &session.spec, Some(session.id));
        let decided = decided.await?;

        let step = Step::Transition(Transition::T15, plain(Reason::CreatingSession));
        let mut resume = change(session, step, actor);
        resume.intent = Some(IntentChange {
            intent: Intent::Start,
            at: Some(intent_at),
            actor: Some(actor),
            attempts: 0,
            last_error: None,
        });
        resume.object = Some(ObjectChange {
            generation,
            start_mark: Some(mark),
            needs: Some(needs),
            identity: Some(identity),
            scripted: returned,
            start_hooks: Some(StartHook::rows(&self.parts.config.hooks.start)),
            alone: self.has_one_home_at_a_time(backend),
            ..ObjectChange::default()
        });
        resume.end_content_access = Some(ContentCookie::RESUMED.to_owned());
        resume.revoke_agent = true;
        resume.by = by;
        let counting = self.counting.lock().await;
        let events = decided.iter().cloned().chain([event.0]).collect();
        let resumed = async {
            self.has_room(session.spec.owner, Some(session.id)).await?;
            self.write(session, resume, events).await
        };
        let resumed = resumed.await;
        drop(counting);
        if resumed.is_err() {
            self.still_decided(decided).await?;
        }
        resumed
    }

    /// The session after a write that came too late. A record that is gone
    /// was deleted.
    async fn current(&self, id: SessionId) -> Result<Session> {
        self.parts
            .store
            .session(id)
            .await?
            .ok_or_else(|| Error::of(ErrorCode::AccessDenied))
    }

    /// Records a stop, by the owner or an administrator (SOPS-03).
    pub async fn stop(&self, who: &Admitted, session: Session, from: Origin) -> Result<Session> {
        self.stop_as(&Asker::person(who, from)?, session).await
    }

    async fn stop_as(&self, asker: &Asker, session: Session) -> Result<Session> {
        let kind = AuditKind::SessionStopped;
        self.decide(asker, kind, session, |session| {
            let actor = asker.part(session.spec.owner)?;
            let reason = match actor.kind {
                LifecycleActor::User => Reason::StopRequestedByUser,
                LifecycleActor::Policy => Reason::StopRequestedByPolicy,
                _ => Reason::StopRequestedByAdministrator,
            };
            let step = Step::Transition(Transition::for_stop(session.state)?, plain(reason));
            let mut stop = change(session, step, actor);
            stop.end_content_access = Some(ContentCookie::STOPPED.to_owned());
            let event = asker
                .event_of(kind, Outcome::Success, session)
                .with("generation", session.generation)
                .with("reason", reason.as_str());
            Ok((stop, event))
        })
        .await
    }

    /// Records a deletion, by the owner or an administrator (SOPS-06). The
    /// home stays.
    pub async fn delete(&self, who: &Admitted, session: Session, from: Origin) -> Result<()> {
        let asker = Asker::person(who, from)?;
        let kind = AuditKind::SessionDeleted;
        self.decide(&asker, kind, session, |session| {
            let actor = asker.part(session.spec.owner)?;
            let step = Step::Transition(
                Transition::for_delete(session.state)?,
                plain(Reason::DeleteRequested),
            );
            let mut delete = change(session, step, actor);
            delete.end_content_access = Some("delete".to_owned());
            Ok((delete, asker.event_of(kind, Outcome::Success, session)))
        })
        .await
        .map(drop)
    }

    /// Makes the record of a session a tombstone whose deletion has failed
    /// at least once, and says which objects may remain. No backend is
    /// called: one that keeps failing is why somebody asks for this.
    pub async fn force_delete(
        &self,
        who: &Admitted,
        session: Session,
        from: Origin,
    ) -> Result<ForceDeleted> {
        let asker = Asker::person(who, from)?;
        let kind = AuditKind::SessionDeleted;
        let id = session.id;
        let leftover: Vec<String> = self
            .parts
            .store
            .objects(id)
            .await?
            .into_iter()
            .filter(|o| o.status != ObjectRowStatus::Removed)
            .map(|o| o.object_name.to_string())
            .collect();
        let actor = EventActor {
            kind: LifecycleActor::Administrator,
            id: asker.actor.id,
        };
        let deleting = session.clone();
        let session = self
            .decide(&asker, kind, session, |session| {
                if !asker.administrator {
                    return Err(Error::of(ErrorCode::AccessDenied));
                }
                if session.state != SessionState::Deleting || session.intent_attempts == 0 {
                    return Err(session.state.refusal());
                }
                let step = Step::Transition(Transition::T17, plain(Reason::Deleted));
                let mut forced = change(session, step, actor);
                forced.end_content_access = Some("delete".to_owned());
                forced.revoke_agent = true;
                let event = asker
                    .event_of(kind, Outcome::Success, session)
                    .with("leftover_objects", leftover.clone());
                Ok((forced, event))
            })
            .await?;
        self.note_forced(&deleting).await?;
        // The agent may still be connected. Its secrets are revoked, and this
        // closes the channel.
        if let Err(error) = self.parts.agents.revoke(id).await {
            tracing::warn!(%error, session = %id, "the agent of a deleted session was not told");
        }
        self.forget(id);
        Ok(ForceDeleted {
            session: SessionView::from(&session),
            leftover_objects: leftover,
        })
    }

    /// Makes the change that `plan` finds for the record as it is, and makes
    /// it again on the new record where another writer was faster. A refusal
    /// changes nothing and is audited.
    async fn decide(
        &self,
        asker: &Asker,
        kind: AuditKind,
        mut session: Session,
        plan: impl Fn(&Session) -> Result<(SessionChange, NewAuditEvent)> + Send + Sync,
    ) -> Result<Session> {
        let mut tries = 0;
        let error = loop {
            let (mut change, event) = match plan(&session) {
                Ok(planned) => planned,
                Err(error) => break error,
            };
            // What people end of their own is not judged a second time
            // (SIGN-08).
            if change.actor.kind == LifecycleActor::Administrator {
                change.by.clone_from(&asker.proof);
            }
            match self.write(&session, change, vec![event]).await {
                Ok(Some(session)) => {
                    self.nudge(session.id);
                    return Ok(session);
                }
                Ok(None) if tries < TRIES => {
                    tries += 1;
                    session = self.current(session.id).await?;
                }
                Ok(None) => break Error::of(ErrorCode::SessionOperationInProgress),
                Err(error) => break error,
            }
        };
        let mut event = asker
            .event_of(kind, outcome_of(&error), &session)
            .because(error.code);
        if kind == AuditKind::SessionStopped {
            event = event.with("generation", session.generation);
        }
        self.parts.store.record(vec![event], self.now()).await?;
        Err(error)
    }
}

/// The event of a success, which goes into its transaction.
struct Event(NewAuditEvent);

/// What a resume makes of a session.
struct Next<'a> {
    session: &'a Session,
    /// The generation that it gets.
    generation: u32,
    event: Event,
}

impl Resume for Lifecycle {
    fn resume_for_open(&self, session: SessionId, request: RequestId) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let session = self.current(session).await?;
            // A session that failed or was lost shows its page (OPEN-03).
            if session.state != SessionState::Stopped {
                return Err(session.state.refusal());
            }
            let owner = self.people.user(session.spec.owner).await?;
            let Some(owner) = owner.filter(|u| u.disabled_at.is_none()) else {
                return Err(Error::of(ErrorCode::AccessDenied));
            };
            let asker = Asker {
                actor: Actor::user(owner.id),
                administrator: owner.administrator,
                request: Some((request, None)),
                proof: None,
            };
            let who = Person {
                name: &owner.name,
                groups: &owner.external_groups,
                administrator: owner.administrator,
            };
            self.resume_as(asker, who, session, request, None)
                .await
                .map(drop)
        })
    }
}
