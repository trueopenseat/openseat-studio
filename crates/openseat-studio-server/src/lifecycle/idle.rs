//! What a policy does to a running session (part 53): the two clocks, the
//! warning before a stop, the signals that hold a stop off, and the owner's
//! word to keep the session.
//!
//! All spans are counted on a clock that never jumps, so that setting the
//! time of the host stops nobody's work and keeps none longer. Times of the
//! wall clock are only for people and for the audit log. Nothing of this is
//! stored but the events: after a restart the warnings and the extensions of
//! a generation are read back from them.

use super::{Lifecycle, change, plain};
use openseat_studio_auth::{Admitted, Origin};
use openseat_studio_proxy::Activity;
use openseat_studio_store::model::{AuditFilter, ContentCookie, Page, Step};
use openseat_studio_types::agent::ActivityReport;
use openseat_studio_types::api::{PolicyCause, PolicyWarning};
use openseat_studio_types::audit::{
    Actor, AuditEvent, AuditKind, NewAuditEvent, Outcome, SubjectKind,
};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::SessionId;
use openseat_studio_types::scripted::Returned;
use openseat_studio_types::session::{
    EventActor, LifecycleActor, Reason, Session, SessionState, Transition,
};
use openseat_studio_types::session_type::Signal;
use openseat_studio_types::time::Timestamp;
use std::time::Duration;

/// How often the sessions are judged. The bound is 60 s.
pub(super) const LADDER: Duration = Duration::from_secs(10);
/// The bound, and the most that a warning may come late and keep its
/// deadline.
const BOUND: i64 = 60_000;
/// Two deadlines that differ by less are one: they were computed at two
/// moments.
const SAME: i64 = 2_000;

/// Milliseconds of the clock that never jumps. Before its start they are
/// negative.
type Steady = i64;

const POLICY: Actor = Actor {
    kind: openseat_studio_types::audit::ActorKind::Policy,
    id: None,
};

/// The limits of a session, each from the first place that has one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    /// The longest silence.
    pub idle: Option<Duration>,
    /// The longest life of a generation.
    pub lifetime: Option<Duration>,
}

/// How long before a limit the warning comes.
#[must_use]
pub fn lead_of(limit: Duration, lead: Duration) -> Duration {
    if limit < lead * 2 { limit / 2 } else { lead }
}

/// What the busy signals say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Work {
    Busy(&'static str),
    Quiet,
    /// Nothing tells, so nobody may conclude that the session rests.
    Untold,
}

/// A warning that stands.
#[derive(Clone, Copy, Debug)]
struct Warning {
    /// When the stop falls if nothing changes.
    deadline: Steady,
    /// The same on the wall clock, as the audit log has it.
    told: Timestamp,
    stage: Stage,
    /// The signal that would hold the stop off now.
    held_by: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The first warning of its deadline.
    Lead,
    /// A new lead after the session was at work or could not be judged. Work
    /// that comes back within it holds the stop off again.
    Again,
    /// The limit is reached and the session works.
    Held,
    /// The session has no busy signal: it is never stopped for idleness.
    WarnOnly,
}

/// Which signals the definition of the type names. No other one counts.
#[derive(Clone, Copy, Debug, Default)]
struct Heard {
    user_input: bool,
    terminal_input: bool,
    /// The name of the busy state of the product.
    busy: Option<&'static str>,
    cpu: bool,
}

impl Heard {
    fn of(signals: &[Signal]) -> Self {
        let has = |signal| signals.contains(&signal);
        Self {
            user_input: has(Signal::UserInput),
            terminal_input: has(Signal::TerminalInput),
            busy: if has(Signal::KernelBusy) {
                Some("kernel_busy")
            } else {
                has(Signal::ProductBusy).then_some("product_busy")
            },
            cpu: has(Signal::CgroupCpu),
        }
    }
}

/// What is known of one generation.
#[derive(Clone, Debug)]
pub(super) struct Watched {
    heard: Heard,
    /// What the script of the type returned for this generation.
    scripted: Option<Returned>,
    generation: u32,
    /// When the generation began.
    start: Steady,
    /// The latest input. Never before this instance took the lease.
    active: Steady,
    /// The same for people, and `None` while there was no input.
    active_at: Option<Timestamp>,
    /// How often the owner extended the deadline, and until when.
    grants: u32,
    kept: Option<Steady>,
    idle: Option<Warning>,
    lifetime: Option<Warning>,
    /// When the last activity frame came, and what it said.
    frame: Option<(Steady, Work)>,
    /// A frame said busy since the last judgement.
    was_busy: Option<&'static str>,
    /// The latest input in a terminal and over SSH, as the agent told it.
    terminal_input: Option<Timestamp>,
    ssh_input: Option<Timestamp>,
    judged: Steady,
    /// The warnings that the audit log had when this instance first looked.
    past: Option<Vec<(PolicyCause, Timestamp, bool)>>,
}

impl Watched {
    fn input(&mut self, at: Steady, told: Timestamp) {
        self.active_at = self.active_at.max(Some(told));
        if at > self.active {
            self.active = at;
            self.idle = None;
        }
    }

    fn work(&self, now: Steady, interval: i64) -> Work {
        match self.frame {
            Some((at, work)) if now - at < interval * 2 => work,
            _ => Work::Untold,
        }
    }
}

fn millis(span: Duration) -> i64 {
    i64::try_from(span.as_millis()).unwrap_or(i64::MAX / 4)
}

/// A new warning. Where most of the lead is over already, it gives the whole
/// lead from now, because nobody is stopped without one.
fn warn(cause: PolicyCause, limit: Steady, now: Steady, lead: i64, stage: Stage) -> Verdict {
    let deadline = if limit - now >= lead - BOUND.min(lead / 2) {
        limit
    } else {
        now + lead
    };
    Verdict::Warn {
        cause,
        deadline,
        stage,
    }
}

/// A moment of the steady clock on the wall clock.
fn on_wall(at: Steady, now: Steady, wall: Timestamp) -> Timestamp {
    Timestamp::from_millis(wall.millis().saturating_add(at - now))
}

/// What a judgement of one session has to do.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Nothing,
    Warn {
        cause: PolicyCause,
        deadline: Steady,
        stage: Stage,
    },
    Stop(PolicyCause),
}

impl Lifecycle {
    /// The time of the clock that never jumps.
    pub(super) fn steady(&self) -> Steady {
        millis(self.parts.clock.elapsed())
    }

    /// The limits of a session: preset over type over `[idle]`, each by
    /// itself.
    fn limits(&self, session: &Session) -> Limits {
        let returned = self.known(session.id, session.generation, |w| w.scripted.clone());
        let returned = returned.flatten();
        self.parts
            .catalogue
            .limits(&session.spec, returned.as_ref())
    }

    /// Judges every running session. One that cannot be judged does not keep
    /// the others from it.
    pub(super) async fn judge_idleness(&self) -> Result<()> {
        // Before they run, sessions are only looked at, so that their age is
        // known by the steady clock from early on.
        let states = [
            SessionState::Pending,
            SessionState::Starting,
            SessionState::Running,
        ];
        let sessions = self.sessions_in(&states, None).await?;
        for session in sessions {
            if let Err(error) = self.look_at(&session).await {
                tracing::warn!(%error, session = %session.id, "the idle policy failed for a session");
            }
        }
        Ok(())
    }

    /// Judges now what the server would judge within seconds.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn judge_now(&self) {
        if let Err(error) = self.judge_idleness().await {
            panic!("the sessions cannot be read: {error}");
        }
    }

    async fn look_at(&self, session: &Session) -> Result<()> {
        self.begin_watch(session).await?;
        if session.state == SessionState::Running {
            self.judge_one(session).await?;
        }
        Ok(())
    }

    /// Begins to watch a generation. What is known of it stays while it is
    /// lost or failed, because it can come back.
    pub(super) async fn begin_watch(&self, session: &Session) -> Result<()> {
        if self.known(session.id, session.generation, |_| ()).is_some() {
            return Ok(());
        }
        let store = &self.parts.store;
        let object = store.object(session.id, session.generation).await?;
        let created = object.as_ref().map_or(session.created_at, |o| o.created_at);
        let scripted = object.and_then(|o| o.extension.scripted);
        let catalogue = &self.parts.catalogue;
        let signals = catalogue.signals(&session.spec.session_type, scripted.as_ref());
        let (now, wall) = (self.steady(), self.now());
        let mut memory = self.memory();
        let began = memory.began;
        let age = (wall.millis() - created.millis()).max(0);
        let mut start = now - age;
        if self.active_since().is_some_and(|since| created >= since) {
            // It began in this run, whatever the wall clock did since.
            start = start.max(began);
        }
        let watched = Watched {
            heard: Heard::of(&signals),
            scripted,
            generation: session.generation,
            start,
            active: start.max(began),
            active_at: None,
            grants: 0,
            kept: None,
            idle: None,
            lifetime: None,
            frame: None,
            was_busy: None,
            terminal_input: None,
            ssh_input: None,
            judged: now,
            past: None,
        };
        memory.idle.insert(session.id, watched);
        Ok(())
    }

    /// Does something with what is known of a generation.
    fn known<T>(
        &self,
        id: SessionId,
        generation: u32,
        f: impl FnOnce(&mut Watched) -> T,
    ) -> Option<T> {
        let mut memory = self.memory();
        let watched = memory.idle.get_mut(&id)?;
        (watched.generation == generation).then(|| f(watched))
    }

    async fn judge_one(&self, session: &Session) -> Result<()> {
        let limits = self.limits(session);
        if limits == Limits::default() {
            return Ok(());
        }
        // One at a time with the owner, who may just be keeping it.
        let _one = self.ladder.lock().await;
        self.recall(session).await?;
        let (id, generation) = (session.id, session.generation);
        for cause in [PolicyCause::Lifetime, PolicyCause::Idle] {
            let limit = match cause {
                PolicyCause::Lifetime => limits.lifetime,
                PolicyCause::Idle => limits.idle,
            };
            let Some(limit) = limit else { continue };
            let now = self.steady();
            let verdict = self.known(id, generation, |w| self.verdict(w, cause, limit, now));
            match verdict {
                None | Some(Verdict::Nothing) => {}
                Some(Verdict::Warn {
                    cause,
                    deadline,
                    stage,
                }) => self.warn(session, cause, deadline, stage).await?,
                Some(Verdict::Stop(cause)) => return self.expire(session, cause).await,
            }
        }
        let now = self.steady();
        self.known(id, generation, |w| w.judged = now);
        Ok(())
    }

    /// One step of the ladder for one clock. It writes nothing.
    fn verdict(
        &self,
        w: &mut Watched,
        cause: PolicyCause,
        limit: Duration,
        now: Steady,
    ) -> Verdict {
        let lead = millis(lead_of(limit, self.parts.config.idle.warning_lead.std()));
        let limit = millis(limit);
        let interval = millis(self.parts.config.agent.activity_interval.std());
        // Nobody judged for a while: the store was away, or the session was
        // lost and came back. A deadline of that time stops nothing.
        let was_away = |deadline: Steady| now - w.judged > BOUND * 2 && deadline <= now;
        if cause == PolicyCause::Lifetime {
            let deadline = w.start.saturating_add(limit);
            return match w.lifetime {
                None if now >= deadline - lead => warn(cause, deadline, now, lead, Stage::Lead),
                Some(warning) if was_away(warning.deadline) => {
                    warn(cause, now, now, lead, Stage::Again)
                }
                Some(warning) if now >= warning.deadline => Verdict::Stop(cause),
                _ => Verdict::Nothing,
            };
        }
        let work = w.work(now, interval);
        let deadline = w
            .active
            .saturating_add(limit)
            .max(w.kept.unwrap_or(i64::MIN));
        let again = warn(cause, deadline, now, lead, Stage::Again);
        let was_busy = w.was_busy.take();
        let Some(warning) = &w.idle else {
            if now < deadline - lead {
                return Verdict::Nothing;
            }
            let stage = match work {
                Work::Untold => Stage::WarnOnly,
                _ => Stage::Lead,
            };
            return warn(cause, deadline, now, lead, stage);
        };
        let mut next = *warning;
        let seen = match (work, was_busy) {
            (Work::Quiet, Some(what)) => Work::Busy(what),
            _ => work,
        };
        next.held_by = match seen {
            Work::Busy(what) => Some(what),
            _ => None,
        };
        let verdict = match (warning.stage, seen) {
            (_, Work::Untold) => {
                next.stage = Stage::WarnOnly;
                Verdict::Nothing
            }
            // It can be judged now, and the old warning told of no stop.
            (Stage::WarnOnly, Work::Quiet) => again,
            (Stage::WarnOnly | Stage::Again | Stage::Held, Work::Busy(_)) => {
                next.stage = Stage::Held;
                Verdict::Nothing
            }
            (Stage::Lead, Work::Busy(_)) => {
                if now >= warning.deadline {
                    next.stage = Stage::Held;
                }
                Verdict::Nothing
            }
            (Stage::Held, Work::Quiet) => again,
            (Stage::Lead | Stage::Again, Work::Quiet) if now < warning.deadline => Verdict::Nothing,
            (Stage::Lead | Stage::Again, Work::Quiet) if was_away(warning.deadline) => again,
            (Stage::Lead | Stage::Again, Work::Quiet) => Verdict::Stop(cause),
        };
        w.idle = Some(next);
        verdict
    }

    /// Records a warning and lets it stand. One that the log has already is
    /// not written a second time.
    async fn warn(
        &self,
        session: &Session,
        cause: PolicyCause,
        deadline: Steady,
        stage: Stage,
    ) -> Result<()> {
        let (id, generation) = (session.id, session.generation);
        let (now, wall) = (self.steady(), self.now());
        let interval = millis(self.parts.config.agent.activity_interval.std());
        let warn_only = stage == Stage::WarnOnly;
        let mut warning = Warning {
            deadline,
            told: on_wall(deadline, now, wall),
            stage,
            held_by: None,
        };
        let known = self.known(id, generation, |w| {
            if cause == PolicyCause::Idle
                && let Work::Busy(what) = w.work(now, interval)
            {
                warning.held_by = Some(what);
            }
            let past = w.past.as_ref()?.iter();
            past.filter(|(c, _, only)| (*c, *only) == (cause, warn_only))
                .map(|(_, at, _)| *at)
                .find(|at| (at.millis() - warning.told.millis()).abs() <= SAME)
        });
        if known.flatten().is_none() {
            let mut event =
                NewAuditEvent::new(AuditKind::SessionWarned, Actor::SYSTEM, Outcome::Success)
                    .about(id)
                    .with("policy_cause", cause.as_str())
                    .with("deadline", warning.told.to_string())
                    .with("session_type", session.spec.session_type.clone());
            if warn_only {
                event = event.with("warn_only", true);
            }
            self.parts.store.record(vec![event], wall).await?;
        }
        self.known(id, generation, |w| match cause {
            PolicyCause::Lifetime => w.lifetime = Some(warning),
            // Input that came meanwhile has cleared it.
            PolicyCause::Idle if w.active >= now => {}
            PolicyCause::Idle => w.idle = Some(warning),
        });
        Ok(())
    }

    /// Stops a session as its owner would, once. Where the record changed
    /// meanwhile, the next judgement decides on the new one. A stop that
    /// fails later leaves the session `failed`, which no policy touches.
    async fn expire(&self, session: &Session, cause: PolicyCause) -> Result<()> {
        let reason = Reason::StopRequestedByPolicy;
        let actor = EventActor {
            kind: LifecycleActor::Policy,
            id: None,
        };
        let step = Step::Transition(Transition::for_stop(session.state)?, plain(reason));
        let mut stop = change(session, step, actor);
        stop.end_content_access = Some(ContentCookie::STOPPED.to_owned());
        let event = NewAuditEvent::new(AuditKind::SessionStopped, POLICY, Outcome::Success)
            .about(session.id)
            .with("generation", session.generation)
            .with("reason", reason.as_str())
            .with("policy_cause", cause.as_str());
        if self.write(session, stop, vec![event]).await?.is_some() {
            self.nudge(session.id);
        }
        Ok(())
    }

    /// Reads once what earlier runs did to this generation.
    async fn recall(&self, session: &Session) -> Result<()> {
        let (id, generation) = (session.id, session.generation);
        if self.known(id, generation, |w| w.past.is_some()) != Some(false) {
            return Ok(());
        }
        let began = [AuditKind::SessionLaunched, AuditKind::SessionResumed];
        let mut filter = AuditFilter {
            kinds: [&began[..], &[AuditKind::SessionKeepAliveGranted]].concat(),
            subject_kind: Some(SubjectKind::Session),
            subject: Some(id.to_string()),
            outcome: Some(Outcome::Success),
            ..AuditFilter::default()
        };
        // The newest come first. What lies before the start of the
        // generation is of an older one.
        let mut grants: Vec<AuditEvent> = Vec::new();
        let mut from = None;
        let mut after = None;
        'pages: loop {
            let page = Page { after, limit: 200 };
            let events = self.parts.store.audit_events(filter.clone(), page).await?;
            let full = events.len() == 200;
            after = events.last().map(|e| e.seq);
            for event in events {
                if began.contains(&event.kind) {
                    from = Some(event.seq);
                    break 'pages;
                }
                grants.push(event);
            }
            if !full {
                break;
            }
        }
        filter.kinds = vec![AuditKind::SessionWarned];
        filter.seq_from = from;
        // Only the last ones can still stand.
        let page = Page {
            after: None,
            limit: 20,
        };
        let warned = self.parts.store.audit_events(filter, page).await?;
        let time = |event: &AuditEvent, name: &str| {
            let text = event.detail.get(name)?.as_str()?;
            Timestamp::parse(text).ok()
        };
        let past = warned
            .iter()
            .filter_map(|event| {
                let cause = match event.detail.get("policy_cause")?.as_str()? {
                    "lifetime" => PolicyCause::Lifetime,
                    _ => PolicyCause::Idle,
                };
                let only = event.detail.contains_key("warn_only");
                Some((cause, time(event, "deadline")?, only))
            })
            .collect::<Vec<_>>();
        let until = grants
            .iter()
            .filter_map(|event| time(event, "keep_alive_until"))
            .max();

        let limits = self.limits(session);
        let config = &self.parts.config.idle;
        let (now, wall) = (self.steady(), self.now());
        self.known(id, generation, |w| {
            w.grants = u32::try_from(grants.len()).unwrap_or(u32::MAX);
            // The most that a grant can have left, if the clock was set back.
            let most = millis(config.keep_alive_step.std())
                .saturating_add(millis(config.warning_lead.std()));
            w.kept = until.map(|at| now + (at.millis() - wall.millis()).min(most));
            // A lifetime whose end was told of stands as it was told, so that
            // a restart gives no more time. Where the end came while nobody
            // was here, the warning is given again. The silence always counts
            // anew.
            let end = limits.lifetime.and_then(|limit| {
                let lead = millis(lead_of(limit, config.warning_lead.std()));
                let end = w.start.saturating_add(millis(limit));
                past.iter()
                    .filter(|(cause, ..)| *cause == PolicyCause::Lifetime)
                    .map(|(_, told, _)| (now + (told.millis() - wall.millis()), *told))
                    .find(|(at, _)| *at > now && *at <= now + lead + SAME && at + SAME >= end)
            });
            w.lifetime = end.map(|(deadline, told)| Warning {
                deadline,
                told,
                stage: Stage::Lead,
                held_by: None,
            });
            w.past = Some(past);
        });
        Ok(())
    }

    /// Takes what the agent says of the work in a session. It says no
    /// verdict, and what it leaves out is unknown.
    pub(super) fn note_report(&self, id: SessionId, generation: u32, report: &ActivityReport) {
        let (now, wall) = (self.steady(), self.now());
        let interval = millis(self.parts.config.agent.activity_interval.std());
        let limit = u64::from(self.parts.config.idle.cpu_busy_percent);
        let mut memory = self.memory();
        if memory.connected.get(&id) != Some(&generation) {
            return;
        }
        let Some(w) = memory
            .idle
            .get_mut(&id)
            .filter(|w| w.generation == generation)
        else {
            return;
        };
        let busy = w.heard.busy.zip(report.product_busy);
        let cpu = report.cgroup_cpu_ms_delta.filter(|_| w.heard.cpu);
        // Of one processor, over the interval of the reports.
        let heavy = cpu.is_some_and(|ms| {
            let interval = u64::try_from(interval).unwrap_or(1);
            ms.saturating_mul(100) > limit.saturating_mul(interval)
        });
        let work = match (busy, cpu) {
            (Some((what, true)), _) => Work::Busy(what),
            _ if heavy => Work::Busy("cgroup_cpu"),
            (None, None) => Work::Untold,
            _ => Work::Quiet,
        };
        let typed = report.terminal_input_at.filter(|_| w.heard.terminal_input);
        w.frame = Some((now, work));
        if let Work::Busy(what) = work {
            w.was_busy = Some(what);
        }
        // Whoever works over SSH works, whatever the type names (DL-384).
        let ssh = report.ssh_input_at;
        let known = [(typed, &mut w.terminal_input), (ssh, &mut w.ssh_input)];
        let new = known.map(|(told, known)| {
            let at = told.filter(|at| *known != Some(*at))?;
            Some((at, known.replace(at)))
        });
        for (at, before) in new.into_iter().flatten() {
            // The time comes from the wall clock of the session. A new one
            // means input since the report before, however the clock stands.
            let mut ago = (wall.millis() - at.millis()).max(0);
            if before.is_some() {
                ago = ago.min(interval);
            }
            let told = Timestamp::from_millis(wall.millis() - ago);
            w.input(now - ago, told);
        }
    }

    /// When the person last worked in this generation, as far as this run of
    /// the server knows.
    pub(super) fn last_activity(&self, session: &Session) -> Option<Timestamp> {
        self.known(session.id, session.generation, |w| w.active_at)
            .flatten()
    }

    /// The warnings that stand, the next one first.
    pub(super) fn warnings(&self, session: &Session) -> Vec<PolicyWarning> {
        if session.state != SessionState::Running {
            return Vec::new();
        }
        let (now, wall) = (self.steady(), self.now());
        let most = self.parts.config.idle.keep_alive_max_steps;
        let warnings = self.known(session.id, session.generation, |w| {
            let of = |cause, warning: &Warning| {
                // Where the clock of the host was set, the time that people
                // see has to follow.
                let moved = on_wall(warning.deadline, now, wall);
                let same = (moved.millis() - warning.told.millis()).abs() <= SAME;
                let idle = cause == PolicyCause::Idle;
                PolicyWarning {
                    policy_cause: cause,
                    deadline: if same { warning.told } else { moved },
                    warn_only: warning.stage == Stage::WarnOnly,
                    held_by: warning.held_by.map(str::to_owned),
                    keep_alives_left: idle.then(|| most.saturating_sub(w.grants)),
                }
            };
            let idle = w.idle.iter().map(|i| of(PolicyCause::Idle, i));
            let lifetime = w.lifetime.iter().map(|l| of(PolicyCause::Lifetime, l));
            idle.chain(lifetime).collect::<Vec<_>>()
        });
        let mut warnings = warnings.unwrap_or_default();
        warnings.sort_by_key(|w| w.deadline);
        warnings
    }

    /// Extends the idle deadline of a session, which only its owner may ask
    /// for and only against an idle warning. A lifetime is never extended.
    pub async fn keep_alive(
        &self,
        who: &Admitted,
        session: Session,
        from: Origin,
    ) -> Result<Session> {
        let id = session.id;
        let event = |outcome| {
            NewAuditEvent::new(
                AuditKind::SessionKeepAliveGranted,
                Actor::user(who.caller.user),
                outcome,
            )
            .about(id)
            .with("policy_cause", PolicyCause::Idle.as_str())
            .with("session_type", session.spec.session_type.clone())
            .from_request(from.request_id, Some(from.address.to_string()))
        };
        // No judgement stops the session while this is decided.
        let _one = self.ladder.lock().await;
        let decided = async {
            let refused = || Error::of(ErrorCode::SessionKeepAliveRefused);
            let now = self.parts.store.session(id).await?.ok_or_else(refused)?;
            if now.spec.owner != who.caller.user {
                return Err(refused());
            }
            if now.state != SessionState::Running {
                return Err(now.state.refusal());
            }
            let config = &self.parts.config.idle;
            let steady = self.steady();
            let until = self.known(id, now.generation, |w| {
                let warning = w.idle.filter(|_| w.grants < config.keep_alive_max_steps)?;
                // Where the deadline is over and work held the stop off, the
                // step counts from now, or it could give nothing.
                let from = warning.deadline.max(steady);
                Some(from.saturating_add(millis(config.keep_alive_step.std())))
            });
            Ok((now, until.flatten().ok_or_else(refused)?))
        };
        let (session, until) = match decided.await {
            Ok(decided) => decided,
            Err(error) => {
                let refusal = event(Outcome::Denied).because(error.code);
                self.parts.store.record(vec![refusal], self.now()).await?;
                return Err(error);
            }
        };
        let told = on_wall(until, self.steady(), self.now());
        let granted = event(Outcome::Success).with("keep_alive_until", told.to_string());
        self.parts.store.record(vec![granted], self.now()).await?;
        self.known(id, session.generation, |w| {
            w.grants += 1;
            w.kept = w.kept.max(Some(until));
            w.idle = None;
        });
        Ok(session)
    }
}

impl Activity for Lifecycle {
    fn user_input(&self, session: SessionId, generation: u32) {
        let (now, wall) = (self.steady(), self.now());
        self.known(session, generation, |w| {
            if w.heard.user_input {
                w.input(now, wall);
            }
        });
    }
}
