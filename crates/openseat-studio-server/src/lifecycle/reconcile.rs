//! The reconcile pass (part 24). It compares what a backend has with what
//! the store wants, and moves the one toward the other.
//!
//! Only a complete listing says that something is gone. An error, a partial
//! listing and an unknown status change nothing but one signal. A listing
//! can say for which accounts alone it is not complete: then nothing changes
//! for these, and the others do not wait for them. And a pass
//! touches only objects that carry the mark of this installation; it writes
//! what it is about to do before it does it.

use super::worker::{made_for, reference};
use super::{Lifecycle, SYSTEM, ask, by, change, every_session, plain};
use openseat_studio_store::Store;
use openseat_studio_store::model::{Finding, ObjectChange, SessionObject, Step};
use openseat_studio_types::api::{ForeignCount, Orphan, OrphanList};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::id::{InstallationId, SessionId};
use openseat_studio_types::launcher::{ListScope, ListedObject, Listing, ObjectRef, ObjectStatus};
use openseat_studio_types::session::{
    LifecycleActor, ObjectRowStatus, Reason, Session, SessionState, Transition,
};
use openseat_studio_types::time::Timestamp;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// How many complete listings have to show a condition before it is acted on.
const LISTINGS: u32 = 2;
/// How long one removal of a pass may take.
const DELETE_LIMIT: Duration = Duration::from_secs(60);

/// What a record or an object is to a pass, in the order of the check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Class {
    Adopt,
    AdoptThenFail,
    MarkLost,
    ResumeIntent,
    ContinueIntent,
    Complete,
    GarbageCollect,
    Orphan,
}

impl Class {
    /// The word of the catalogue, which a finding is stored with.
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Adopt => "adopt",
            Self::AdoptThenFail => "adopt_then_fail",
            Self::MarkLost => "mark_lost",
            Self::ResumeIntent => "resume_intent",
            Self::ContinueIntent => "continue_intent",
            Self::Complete => "complete",
            Self::GarbageCollect => "garbage_collect",
            Self::Orphan => "orphan",
        }
    }
}

/// One thing that a pass found.
#[derive(Clone, Debug)]
pub(super) struct Found {
    pub(super) class: Class,
    /// The record, which an orphan does not have.
    pub(super) record: Option<Session>,
    pub(super) row: Option<SessionObject>,
    pub(super) object: Option<ListedObject>,
}

impl Found {
    /// Whether the object came to be when its session had been ended already:
    /// a start was cut, and the backend carried its request out later. The
    /// session wants nothing of it, and its secrets are revoked, so it goes
    /// without the grace of an orphan. The start mark says that it is ours.
    pub(super) fn is_late(&self) -> bool {
        match (self.class, &self.record, &self.row) {
            (Class::Orphan, _, row) => row.is_some(),
            (Class::GarbageCollect, Some(record), Some(row)) => row.generation == record.generation,
            _ => false,
        }
    }

    /// What a finding of it is stored under. Everything after the name of the
    /// backend is free of slashes, and the session of an orphan is kept for
    /// the event of its removal, when there is no label left to read.
    fn key(&self, backend: &str) -> String {
        match (&self.object, &self.record) {
            (Some(o), _) if matches!(self.class, Class::Orphan | Class::GarbageCollect) => {
                let (name, nonce) = (&o.reference.name, &o.reference.nonce);
                format!("{backend}/{name}/{nonce}/{}", o.session_id)
            }
            (_, Some(s)) => format!("{backend}/{}/{}", s.id, s.generation),
            _ => backend.to_owned(),
        }
    }

    pub(super) fn id(&self, backend: &str) -> FindingId {
        (self.key(backend), self.class.as_str().to_owned())
    }
}

/// The key and the class of a finding. One object can have a finding of an old
/// generation and then become an orphan, which is another finding.
pub(super) type FindingId = (String, String);

/// The object and the session of the key of an orphan.
fn orphan_of(key: &str) -> Option<(ObjectRef, &str)> {
    let mut parts = key.rsplitn(3, '/');
    let (session, nonce, rest) = (parts.next()?, parts.next()?, parts.next()?);
    let (backend, name) = rest.rsplit_once('/')?;
    let object = ObjectRef {
        backend: backend.to_owned(),
        name: ObjectName::parse(name).ok()?,
        nonce: nonce.to_owned(),
    };
    Some((object, session))
}

/// What a backend has and what the store wants of it, read in this order: a
/// row is written before its object is made, so every listed object of a
/// session has its row by the time the rows are read.
pub(super) struct Picture {
    listing: Listing,
    /// The sessions of the backend, but for those that hold no object.
    records: Vec<Session>,
    rows: Vec<(Session, SessionObject)>,
    /// The rows of objects that a backend had confirmed to be gone, and that
    /// are in the listing.
    late: Vec<SessionObject>,
    /// The sessions of which the store has a row that cannot be read. What
    /// they want is not known, so a pass leaves them and their objects alone.
    unreadable: HashSet<String>,
    /// The sessions about whose person the listing does not know everything.
    /// What is not in it can be there, so nothing of them ends or goes.
    unsure: HashSet<SessionId>,
}

/// Whether an object was made by the start of a row, and has its name.
fn is_of(row: &SessionObject, object: &ListedObject) -> bool {
    row.session_id == object.session_id
        && row.object_name == object.reference.name
        && row.backend == object.reference.backend
        && made_for(row, object)
}

impl Picture {
    pub(super) async fn read(store: &dyn Store, backend: &str, listing: Listing) -> Result<Self> {
        const RECORDS: [SessionState; 7] = [
            SessionState::Pending,
            SessionState::Starting,
            SessionState::Running,
            SessionState::Stopping,
            SessionState::Failed,
            SessionState::Lost,
            SessionState::Deleting,
        ];
        let mut records = every_session(store, &RECORDS, Some(backend)).await?;
        let live = store.live_objects(backend.to_owned()).await?;
        records.retain(|s| !live.unreadable.contains(&s.id.to_string()));
        // One without an account can be of anybody.
        let sure = |row: &SessionObject| {
            listing.is_complete_for(row.identity.as_ref().map(|i| i.name.as_str()))
        };
        let of_rows = live.rows.iter().filter(|(_, row)| !sure(row));
        let mut unsure: HashSet<SessionId> = of_rows.map(|(s, _)| s.id).collect();
        if !listing.complete {
            let known: HashSet<SessionId> = live.rows.iter().map(|(s, _)| s.id).collect();
            unsure.extend(records.iter().map(|s| s.id).filter(|s| !known.contains(s)));
        }
        let mut late = Vec::new();
        for object in &listing.objects {
            if live.rows.iter().any(|(_, row)| is_of(row, object)) {
                continue;
            }
            let row = store.object(object.session_id, object.generation).await;
            // One that cannot be read says nothing of its object.
            late.extend(
                row.ok()
                    .flatten()
                    .filter(|row| row.status == ObjectRowStatus::Removed && is_of(row, object)),
            );
        }
        Ok(Self {
            listing,
            records,
            rows: live.rows,
            late,
            unreadable: live.unreadable,
            unsure,
        })
    }

    /// The row of an object. The labels alone never make an object ours: its
    /// nonce does, and before the nonce is known its derived name does if it
    /// has the start mark of the row.
    fn row_of(&self, object: &ListedObject) -> Option<&(Session, SessionObject)> {
        let name = &object.reference.name;
        self.rows.iter().find(|(_, row)| {
            row.object_name == *name
                && match &row.nonce {
                    Some(nonce) => *nonce == object.reference.nonce,
                    None => {
                        let of_name = |o: &&ListedObject| o.reference.name == *name;
                        object.session_id == row.session_id
                            && made_for(row, object)
                            && self.listing.objects.iter().filter(of_name).count() == 1
                    }
                }
        })
    }

    /// Gives every record and object its class. The second number is of the
    /// objects of other installations, which nothing here ever touches.
    pub(super) fn classify(&self, installation: InstallationId) -> (Vec<Found>, u32) {
        let mut found = Vec::new();
        let mut foreign = self.listing.foreign;
        let mut of_record: HashMap<SessionId, Vec<(&ListedObject, &SessionObject)>> =
            HashMap::new();
        for object in &self.listing.objects {
            if object.installation_id != installation {
                foreign = foreign.saturating_add(1);
                continue;
            }
            if self.unreadable.contains(&object.session_id.to_string()) {
                continue;
            }
            match self.row_of(object) {
                Some((session, row))
                    if !matches!(session.state, SessionState::Stopped | SessionState::Deleted) =>
                {
                    of_record.entry(session.id).or_default().push((object, row));
                }
                _ => found.push(Found {
                    class: Class::Orphan,
                    record: None,
                    row: self.late.iter().find(|row| is_of(row, object)).cloned(),
                    object: Some(object.clone()),
                }),
            }
        }
        for record in &self.records {
            let objects = of_record.remove(&record.id).unwrap_or_default();
            let unsure = self.unsure.contains(&record.id);
            if record.intent == openseat_studio_types::session::Intent::None && !unsure {
                for (object, row) in &objects {
                    // Where a stop gave up, its person has decided already.
                    let was_stopped = record.state == SessionState::Failed
                        && row.status == ObjectRowStatus::Removing;
                    if row.generation < record.generation || was_stopped {
                        found.push(Found {
                            class: Class::GarbageCollect,
                            record: Some(record.clone()),
                            row: Some((*row).clone()),
                            object: Some((*object).clone()),
                        });
                    }
                }
            }
            let current = objects
                .iter()
                .find(|(_, row)| row.generation == record.generation);
            let class = match (record.state, current.map(|(o, _)| &o.status)) {
                (SessionState::Pending | SessionState::Starting, _) => Class::ResumeIntent,
                (SessionState::Stopping | SessionState::Deleting, _) if objects.is_empty() => {
                    Class::Complete
                }
                (SessionState::Stopping | SessionState::Deleting, _) => Class::ContinueIntent,
                (
                    SessionState::Running | SessionState::Lost,
                    Some(ObjectStatus::Creating | ObjectStatus::Running { .. }),
                ) => Class::Adopt,
                (SessionState::Running, Some(ObjectStatus::Exited { .. })) => Class::AdoptThenFail,
                (SessionState::Running, None) => Class::MarkLost,
                // A failed session keeps its object until its person decides.
                _ => continue,
            };
            if unsure && matches!(class, Class::MarkLost | Class::AdoptThenFail) {
                continue;
            }
            let object = current.or(objects.first().filter(|_| class == Class::ContinueIntent));
            found.push(Found {
                class,
                record: Some(record.clone()),
                row: object.map(|(_, row)| (*row).clone()),
                object: object.map(|(o, _)| (*o).clone()),
            });
        }
        found.sort_by_key(|f| f.class);
        (found, foreign)
    }

    /// The rows of old generations whose object no listing shows any more.
    /// The backend took them away, or a removal ended before it was noted.
    fn vanished(&self) -> impl Iterator<Item = &SessionObject> {
        self.rows.iter().filter_map(|(session, row)| {
            let settled = matches!(
                session.state,
                SessionState::Running | SessionState::Failed | SessionState::Lost
            ) && !self.unsure.contains(&session.id);
            let listed = self
                .listing
                .objects
                .iter()
                .any(|o| o.reference.name == row.object_name);
            (settled && row.generation < session.generation && !listed).then_some(row)
        })
    }

    /// Whether a finding is of a session that the listing is unsure about.
    /// Its key names the session.
    fn is_unsure(&self, key: &str) -> bool {
        let mut parts = key.split('/');
        !self.unsure.is_empty()
            && parts.any(|p| SessionId::parse(p).is_ok_and(|id| self.unsure.contains(&id)))
    }
}

/// The findings of one backend during a pass.
struct Findings {
    before: HashMap<FindingId, Finding>,
    /// The ones whose condition holds now.
    held: HashSet<FindingId>,
    now: Timestamp,
}

impl Findings {
    /// The finding as this pass leaves it.
    fn seen(&mut self, found: &Found, backend: &str) -> Finding {
        let id = found.id(backend);
        let mut finding = self.before.get(&id).cloned().unwrap_or_else(|| Finding {
            key: id.0.clone(),
            class: id.1.clone(),
            first_seen_at: self.now,
            last_seen_at: self.now,
            listings_seen: 0,
            removing_since: None,
        });
        // The clock may have been set back since. The grace begins again then,
        // and lasts no longer than it should.
        finding.first_seen_at = finding.first_seen_at.min(self.now);
        finding.last_seen_at = self.now;
        finding.listings_seen = finding.listings_seen.saturating_add(1);
        self.held.insert(id);
        finding
    }
}

impl Lifecycle {
    /// The objects that no session owns, as the last passes found them, and
    /// how many objects belong to other installations.
    pub async fn orphans(&self) -> Result<OrphanList> {
        let config = &self.parts.config.lifecycle;
        let (foreign, seen) = {
            let memory = self.memory();
            let seen: Vec<_> = memory.seen.values().cloned().collect();
            (memory.foreign.clone(), seen)
        };
        let mut items: Vec<Orphan> = self
            .parts
            .store
            .findings()
            .await?
            .iter()
            .chain(&seen)
            .filter(|f| f.class == Class::Orphan.as_str())
            .filter_map(|finding| {
                let (object, session) = orphan_of(&finding.key)?;
                Some(Orphan {
                    backend: object.backend,
                    object: object.name.to_string(),
                    session_id: SessionId::parse(session).ok(),
                    first_seen_at: finding.first_seen_at,
                    removable_at: config
                        .remove_orphans
                        .then(|| finding.first_seen_at.plus(config.orphan_grace.std())),
                })
            })
            .collect();
        items.sort_by(|a, b| (&a.backend, &a.object).cmp(&(&b.backend, &b.object)));
        items.dedup_by(|a, b| (&a.backend, &a.object) == (&b.backend, &b.object));
        let foreign = foreign
            .into_iter()
            .map(|(backend, count)| ForeignCount { backend, count })
            .collect();
        Ok(OrphanList { items, foreign })
    }

    /// The status of the object of a row. Without a nonce nobody can say
    /// which object is meant.
    pub(super) async fn status_of(&self, row: &SessionObject) -> Result<ObjectStatus> {
        let Some(nonce) = row.nonce.clone() else {
            return Ok(ObjectStatus::Unknown {
                why: "The object has not been recorded yet.".to_owned(),
            });
        };
        self.status_at(reference(row, nonce)).await
    }

    pub(super) async fn status_at(&self, object: ObjectRef) -> Result<ObjectStatus> {
        let backend = object.backend.clone();
        let answer = match self.parts.backends.get(&backend) {
            Ok(launcher) => ask(launcher.status(object)).await,
            Err(error) => Err(error),
        };
        if matches!(answer, Err(_) | Ok(ObjectStatus::Unknown { .. })) {
            self.note_backend(&backend, false);
        }
        answer
    }

    /// One pass over one backend. It says whether the listing was complete.
    pub(super) async fn pass(&self, backend: &str) -> Result<bool> {
        let Some(since) = self.active_since() else {
            return Ok(false);
        };
        let listing = match self.parts.backends.get(backend) {
            Ok(launcher) => ask(launcher.list(ListScope::Studio)).await,
            Err(error) => Err(error),
        };
        let listing = match listing {
            Ok(listing) if listing.complete => listing,
            Ok(listing) if !listing.incomplete_for.is_empty() => {
                let accounts = listing.incomplete_for.join(", ");
                tracing::warn!(
                    backend,
                    accounts,
                    "the containers of some accounts are not known"
                );
                listing
            }
            other => {
                let cause = other.err().map_or("the listing is not complete", |e| {
                    tracing::debug!(%e, backend, "a listing failed");
                    e.code.as_str()
                });
                tracing::warn!(backend, cause, "a backend could not be listed");
                self.note_backend(backend, false);
                return Ok(false);
            }
        };
        let complete = listing.complete;
        let picture = Picture::read(&*self.parts.store, backend, listing).await?;
        let (found, foreign) = picture.classify(self.installation().await?);
        self.note_backend(backend, true);
        self.memory().foreign.insert(backend.to_owned(), foreign);
        if self.parts.config.lifecycle.reconcile_dry_run {
            self.only_tell(backend, &picture, &found, foreign);
            return Ok(complete);
        }

        let prefix = format!("{backend}/");
        let stored = self.parts.store.findings().await?;
        let mut findings = Findings {
            before: stored
                .into_iter()
                .filter(|f| f.key.starts_with(&prefix))
                .map(|f| ((f.key.clone(), f.class.clone()), f))
                .collect(),
            held: HashSet::new(),
            now: self.now(),
        };
        // Who is missing from this pass is taken over by a later one.
        let first = if complete {
            self.memory().listed.insert(backend.to_owned())
        } else {
            !self.memory().listed.contains(backend)
        };
        for one in &found {
            let acted = match one.class {
                Class::ResumeIntent | Class::ContinueIntent | Class::Complete => {
                    if let Some(session) = one.record.as_ref().filter(|s| !self.is_held(s)) {
                        self.nudge(session.id);
                    }
                    Ok(())
                }
                Class::Adopt => self.adopt(one, first).await,
                Class::AdoptThenFail => self.adopt_then_fail(one, first).await,
                Class::MarkLost => self.mark_lost(one, backend, since, &mut findings).await,
                Class::GarbageCollect => self.collect(one, backend, &mut findings).await,
                Class::Orphan => self.orphan(one, backend, &mut findings).await,
            };
            if let Err(error) = acted {
                if error.code == ErrorCode::StoreLeaseHeld {
                    return Err(error);
                }
                // The next pass tries again. The others are not kept waiting.
                tracing::warn!(%error, backend, class = one.class.as_str(), "a finding was not dealt with");
            }
        }
        for row in picture.vanished() {
            self.note_removed(row).await?;
        }
        self.end_findings(findings, &picture).await?;
        tracing::debug!(
            backend,
            found = found.len(),
            foreign,
            "a reconcile pass ended"
        );
        Ok(complete)
    }

    /// The first complete pass of a run takes over what ran before it.
    fn is_carried(&self, id: SessionId, first: bool) -> bool {
        first && self.memory().carried.contains(&id)
    }

    fn adopted(session: &Session, outcome: Outcome) -> NewAuditEvent {
        NewAuditEvent::new(AuditKind::SessionAdopted, Actor::SYSTEM, outcome)
            .about(session.id)
            .with("generation", session.generation)
    }

    /// Records the object of a row that a crash left without its nonce.
    async fn recognise(&self, found: &Found) -> Result<()> {
        let (Some(row), Some(object)) = (&found.row, &found.object) else {
            return Ok(());
        };
        if row.nonce.is_some() {
            return Ok(());
        }
        let known = ObjectChange {
            generation: row.generation,
            nonce: Some(object.reference.nonce.clone()),
            status: (row.status == ObjectRowStatus::Creating).then_some(ObjectRowStatus::Present),
            ..ObjectChange::default()
        };
        let store = &self.parts.store;
        self.watched(store.change_object(row.session_id, known, self.now()).await)
    }

    async fn adopt(&self, found: &Found, first: bool) -> Result<()> {
        let Some(session) = &found.record else {
            return Ok(());
        };
        self.recognise(found).await?;
        if self.is_carried(session.id, first) {
            let event = Self::adopted(session, Outcome::Success);
            self.parts.store.record(vec![event], self.now()).await?;
            self.memory().carried.remove(&session.id);
        }
        if session.state == SessionState::Lost && self.signals(session).agent_connected {
            let step = Step::Transition(Transition::T14, plain(Reason::ObjectFound));
            self.write(session, change(session, step, SYSTEM), vec![])
                .await?;
        }
        Ok(())
    }

    async fn adopt_then_fail(&self, found: &Found, first: bool) -> Result<()> {
        let (Some(session), Some(object)) = (&found.record, &found.object) else {
            return Ok(());
        };
        self.recognise(found).await?;
        let mut events = Vec::new();
        if self.is_carried(session.id, first) {
            events.push(Self::adopted(session, Outcome::Failed));
        }
        let reason = match (&object.status, &found.row) {
            (ObjectStatus::Exited { code, signal, .. }, Some(row)) => {
                // The row may be from before its nonce was known.
                let row = SessionObject {
                    nonce: Some(object.reference.nonce.clone()),
                    ..row.clone()
                };
                self.end_of(&row, *code, *signal).await
            }
            _ => return Ok(()),
        };
        let step = Step::Transition(Transition::T10, reason);
        let failed = change(session, step, by(LifecycleActor::Launcher));
        self.write(session, failed, events).await?;
        self.memory().carried.remove(&session.id);
        Ok(())
    }

    async fn keep(&self, finding: Finding, events: Vec<NewAuditEvent>) -> Result<()> {
        let now = finding.last_seen_at;
        let store = &self.parts.store;
        self.watched(
            store
                .change_findings(vec![finding], vec![], events, now)
                .await,
        )
    }

    async fn drop_finding(&self, finding: Finding, events: Vec<NewAuditEvent>) -> Result<()> {
        let gone = vec![(finding.key, finding.class)];
        let store = &self.parts.store;
        self.watched(
            store
                .change_findings(vec![], gone, events, self.now())
                .await,
        )
    }

    async fn mark_lost(
        &self,
        found: &Found,
        backend: &str,
        since: Timestamp,
        findings: &mut Findings,
    ) -> Result<()> {
        let Some(session) = &found.record else {
            return Ok(());
        };
        let finding = findings.seen(found, backend);
        let grace = self.parts.config.lifecycle.lost_grace.std();
        // A start of this run in the future is one before the clock was set
        // back.
        let since = Some(since).filter(|s| *s <= findings.now);
        let due = since.map_or(finding.first_seen_at, |s| s.max(finding.first_seen_at));
        let due = due.plus(grace);
        if finding.listings_seen < LISTINGS || findings.now < due {
            return self.keep(finding, vec![]).await;
        }
        let step = Step::Transition(Transition::T13, plain(Reason::ObjectMissing));
        self.write(session, change(session, step, SYSTEM), vec![])
            .await?;
        // Whether it was written or the session has moved on, the finding of
        // a running session has ended.
        self.drop_finding(finding, vec![]).await
    }

    /// The last look at an object before it is removed. An answer that is no
    /// answer keeps it.
    async fn may_remove(&self, object: &ListedObject) -> Result<bool> {
        let status = self.status_at(object.reference.clone()).await?;
        Ok(!matches!(status, ObjectStatus::Unknown { .. }))
    }

    async fn remove(&self, object: &ListedObject) -> Result<()> {
        object.reference.require_nonce()?;
        let launcher = self.parts.backends.get(&object.reference.backend)?;
        launcher
            .delete(object.reference.clone(), Instant::now() + DELETE_LIMIT)
            .await?;
        match self.status_at(object.reference.clone()).await? {
            ObjectStatus::Absent => Ok(()),
            _ => Err(Error::of(ErrorCode::LauncherStopFailed)),
        }
    }

    /// Removes an object of an old generation after its grace.
    async fn collect(&self, found: &Found, backend: &str, findings: &mut Findings) -> Result<()> {
        let (Some(session), Some(row), Some(object)) = (&found.record, &found.row, &found.object)
        else {
            return Ok(());
        };
        self.recognise(found).await?;
        let finding = findings.seen(found, backend);
        self.keep(finding.clone(), vec![]).await?;
        let grace = self.parts.config.lifecycle.gc_grace.std();
        let waits = !found.is_late() && findings.now < finding.first_seen_at.plus(grace);
        if finding.listings_seen < LISTINGS || waits || !self.may_remove(object).await? {
            return Ok(());
        }
        let store = &self.parts.store;
        let still = store.session(session.id).await?.is_some_and(|s| {
            if found.is_late() {
                return s.generation == row.generation && s.state == SessionState::Failed;
            }
            s.generation > row.generation
                && matches!(
                    s.state,
                    SessionState::Running | SessionState::Failed | SessionState::Lost
                )
        });
        if !still {
            return Ok(());
        }
        let removing = ObjectChange {
            generation: row.generation,
            status: Some(ObjectRowStatus::Removing),
            ..ObjectChange::default()
        };
        self.watched(store.change_object(session.id, removing, self.now()).await)?;
        self.remove(object).await?;
        self.note_removed(row).await?;
        self.drop_finding(finding, vec![]).await
    }

    async fn note_removed(&self, row: &SessionObject) -> Result<()> {
        let removed = ObjectChange {
            generation: row.generation,
            status: Some(ObjectRowStatus::Removed),
            ..ObjectChange::default()
        };
        let store = &self.parts.store;
        self.watched(
            store
                .change_object(row.session_id, removed, self.now())
                .await,
        )
    }

    async fn orphan(&self, found: &Found, backend: &str, findings: &mut Findings) -> Result<()> {
        let Some(object) = &found.object else {
            return Ok(());
        };
        let known = findings.before.contains_key(&found.id(backend));
        // A session may have ended between the listing and the reading of
        // its rows. Then the object is gone and nothing is reported.
        if !known && self.status_at(object.reference.clone()).await? == ObjectStatus::Absent {
            return Ok(());
        }
        let mut finding = findings.seen(found, backend);
        let event = |kind, outcome| {
            NewAuditEvent::new(kind, Actor::SYSTEM, outcome)
                .about(object.session_id)
                .with("object", object.reference.name.as_str())
                .with("backend", backend)
        };
        let events = if known {
            vec![]
        } else {
            tracing::warn!(backend, object = %object.reference.name, "an object belongs to no session");
            vec![event(AuditKind::SessionOrphanFound, Outcome::Success)]
        };
        self.keep(finding.clone(), events).await?;

        let config = &self.parts.config.lifecycle;
        let may_go = found.is_late()
            || config.remove_orphans
                && findings.now >= finding.first_seen_at.plus(config.orphan_grace.std());
        if !may_go || finding.listings_seen < LISTINGS || !self.may_remove(object).await? {
            return Ok(());
        }
        let again = finding.removing_since.is_some();
        if !again {
            finding.removing_since = Some(self.now());
            self.keep(finding.clone(), vec![]).await?;
        }
        match self.remove(object).await {
            Ok(()) => {
                let removed = event(AuditKind::SessionOrphanRemoved, Outcome::Success);
                self.drop_finding(finding, vec![removed]).await
            }
            Err(error) if again => Err(error),
            Err(error) => {
                // Only the first failure is audited, or a broken backend
                // would fill the log.
                let failed =
                    event(AuditKind::SessionOrphanRemoved, Outcome::Failed).because(error.code);
                self.keep(finding, vec![failed]).await?;
                Err(error)
            }
        }
    }

    /// Ends the findings whose condition no longer holds. An orphan that was
    /// being removed and is gone was removed, by a run that did not get to
    /// say so.
    async fn end_findings(&self, findings: Findings, picture: &Picture) -> Result<()> {
        let mut gone = Vec::new();
        let mut events = Vec::new();
        for (id, finding) in findings.before {
            if findings.held.contains(&id) || picture.is_unsure(&id.0) {
                continue;
            }
            let orphan = orphan_of(&id.0).filter(|_| id.1 == Class::Orphan.as_str());
            // Whose an orphan is nobody knows, so it is asked for by itself
            // where the listing does not have everything.
            if let Some((object, _)) = orphan.as_ref().filter(|_| !picture.listing.complete)
                && !matches!(
                    self.status_at(object.clone()).await,
                    Ok(ObjectStatus::Absent)
                )
            {
                continue;
            }
            if finding.removing_since.is_some()
                && let Some((object, session)) = orphan
            {
                let event = NewAuditEvent::new(
                    AuditKind::SessionOrphanRemoved,
                    Actor::SYSTEM,
                    Outcome::Success,
                );
                events.push(
                    event
                        .about(session)
                        .with("object", object.name.as_str())
                        .with("backend", object.backend),
                );
            }
            gone.push(id);
        }
        if gone.is_empty() {
            return Ok(());
        }
        let store = &self.parts.store;
        self.watched(
            store
                .change_findings(vec![], gone, events, self.now())
                .await,
        )
    }

    /// The pass of the mode `dry_run`: it writes to the log what it would do,
    /// and keeps the time of each finding in memory.
    fn only_tell(&self, backend: &str, picture: &Picture, found: &[Found], foreign: u32) {
        let now = self.now();
        let mut memory = self.memory();
        let mut findings = Findings {
            before: std::mem::take(&mut memory.seen),
            held: HashSet::new(),
            now,
        };
        let mut seen: HashMap<FindingId, Finding> = HashMap::new();
        for one in found {
            let finding = findings.seen(one, backend);
            let told =
                super::dry_run::describe(one, Some(&finding), &self.parts.config.lifecycle, now);
            tracing::info!(
                backend,
                class = one.class.as_str(),
                action = told.action,
                session = ?told.session.map(|s| s.to_string()),
                object = told.object.as_deref(),
                "a dry pass: {}",
                told.why,
            );
            seen.insert(one.id(backend), finding);
        }
        let prefix = format!("{backend}/");
        seen.extend(
            findings
                .before
                .into_iter()
                .filter(|((key, _), _)| !key.starts_with(&prefix) || picture.is_unsure(key)),
        );
        memory.seen = seen;
        tracing::info!(backend, found = found.len(), foreign, "a dry pass ended");
    }
}
