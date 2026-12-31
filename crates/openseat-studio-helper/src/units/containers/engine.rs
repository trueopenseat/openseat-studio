//! What is done with the containers of sessions: start, stop, listing and
//! status (CNTR-01, CNTR-05, LCON-06).

use super::super::bus::{Phase, Refusal, Unit};
use super::super::host::{Host, POLL, blocking, conflict, ended, failed, group_of, processes};
use super::super::{UnitSpec, template};
use super::ask::{Asking, Call, Info, Inspected, Record};
use super::holder::Holders;
use super::owners::{Owned, Owners};
use super::places::{Kind, Place, Places};
use super::ranges::Ranges;
use super::{ContainerSpec, command, holder, ranges, storage};
use crate::accounts::{self, Accounts};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::helper::{Ended, Policy};
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::{
    ListedObject, Listing, NetworkRule, ObjectRef, ObjectStatus, StartMark, deadline_passed,
};
use openseat_studio_types::names;
use rustix::io::Errno;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

/// The time at the end of a start that is kept for its cleaning up.
const CLEAN_UP: Duration = Duration::from_secs(8);
/// How long an earlier start of the same launch may take to have a container.
const SETTLE: Duration = Duration::from_secs(30);
/// The time of a question about containers. The rest of the ten seconds is
/// for its end: a listing that is not whole is better than none.
const QUESTION: Duration = Duration::from_secs(8);
/// How long Podman may take to write how a container ended.
const RECORDED: Duration = Duration::from_secs(3);
/// How long a stop waits after the grace for Podman to say so itself.
const PODMAN_STOP: Duration = Duration::from_secs(10);
/// The time at the end of a stop in which the unit is ended, whatever Podman
/// does.
const BY_FORCE: Duration = Duration::from_secs(5);
/// Persons who are asked at once.
const PERSONS: usize = 8;
/// How long one of them can hold up a listing.
const ONE_PERSON: Duration = Duration::from_secs(5);
/// How long the look at the layers of a person may take.
const LAYERS: Duration = Duration::from_secs(5);
/// The groups in a unit that are looked at. The person can make more.
const GROUPS: usize = 4096;
const UNITS: &str = "openseat-studio-c-*";
const PAYLOAD: &str = "libpod-payload-";

pub struct Engine {
    pub host: Host,
    pub accounts: Arc<dyn Accounts>,
    policy: Policy,
    pub holders: Holders,
    owners: Owners,
    pub places: Places,
    /// The persons who did not answer the last listing. They are asked last
    /// in the next one.
    silent: Mutex<HashSet<u32>>,
}

/// The container that a unit holds, as the kernel shows it.
struct Payload {
    id: String,
    group: PathBuf,
}

impl Payload {
    fn runs(&self) -> bool {
        has_process(&self.group)
    }
}

/// Whether a process is in a group or below it: a product can make groups of
/// its own in its container. Only a group that is gone surely has none.
///
/// The control group of a unit belongs to the person, who can make groups in
/// it and move their processes among them. They cannot leave it, so nothing
/// but the group of the whole unit tells that nothing is left.
fn has_process(group: &Path) -> bool {
    match std::fs::read_to_string(group.join("cgroup.events")) {
        Ok(events) => !events.lines().any(|l| l == "populated 0"),
        Err(e) => {
            let gone = [Errno::NOENT, Errno::NODEV, Errno::NOTDIR];
            !gone
                .iter()
                .any(|g| e.raw_os_error() == Some(g.raw_os_error()))
        }
    }
}

/// The id in the name of a group that Podman makes for a container.
fn id_in(name: &str) -> Option<&str> {
    let id = name.strip_prefix(PAYLOAD)?;
    let digit = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    (id.len() == 64 && id.bytes().all(digit)).then_some(id)
}

/// The container of a unit, once Podman has made it: the one with this id,
/// and without an id one that has a process.
fn payload(unit: &Unit, id: Option<&str>) -> Option<Payload> {
    let of = |group: &Path, id: &str| Payload {
        id: id.to_owned(),
        group: group.join(format!("{PAYLOAD}{id}")),
    };
    let group = group_of(unit)?;
    if let Some(id) = id {
        return Some(of(&group, id)).filter(Payload::runs);
    }
    let entries = std::fs::read_dir(&group).ok()?;
    entries.flatten().take(GROUPS).find_map(|entry| {
        let name = entry.file_name().into_string().ok()?;
        Some(of(&group, id_in(&name)?)).filter(Payload::runs)
    })
}

/// Whether a unit has a process, in any group below it.
fn is_populated(unit: &Unit) -> bool {
    group_of(unit).is_some_and(|g| has_process(&g))
}

/// Whether a unit ended and nothing of it is left.
pub fn is_over(unit: &Unit) -> bool {
    unit.phase() == Phase::Ended && !is_populated(unit)
}

fn began(unit: &Unit) -> Timestamp {
    unit.time("ActiveEnterTimestamp")
        .unwrap_or(Timestamp::from_millis(0))
}

fn nothing() -> Ended {
    Ended {
        code: None,
        signal: None,
    }
}

/// Whether a person can have containers here. It asks Podman nothing, and it
/// is judged before anything is made for them.
pub async fn ready(host: &Host, who: &PosixIdentity, code: ErrorCode) -> Result<Ranges> {
    who.check()?;
    host.supported().await?;
    if !Path::new(command::PODMAN).exists() {
        return Err(Error::new(
            code,
            "The host has no Podman. Install the package podman.",
        ));
    }
    if std::fs::metadata("/sys/fs/cgroup/cgroup.controllers").is_err() {
        return Err(Error::new(
            code,
            "The host does not use control groups of version 2, which containers need.",
        ));
    }
    let people = blocking(move || {
        storage::people(Path::new(names::CONTAINER_STORAGE_ROOT)).map_err(|e| {
            tracing::error!(error = %e, "the container storages cannot be listed");
            Error::new(
                code,
                "The container storages of this host cannot be listed.",
            )
        })
    });
    let people = people.await?;
    for (name, fault) in &people.faults {
        // The uid of one who has an entry on this host is known all the same.
        tracing::warn!(name, why = fault.why, "a storage cannot be looked at");
    }
    let ranges = ranges::of(who, &people.known).await?;
    let owner = who.clone();
    blocking(move || {
        storage::check(&storage::place(&owner.name), &owner).map_err(|f| f.into_error(code))
    })
    .await?;
    Ok(ranges)
}

impl Engine {
    pub fn new(accounts: Arc<dyn Accounts>, policy: Policy) -> Self {
        Self {
            host: Host::default(),
            accounts,
            places: Places::new(&policy),
            policy,
            holders: Holders::default(),
            owners: Owners::new(Path::new(names::CONTAINER_OWNERS_DIR)),
            silent: Mutex::default(),
        }
    }

    pub fn ask(&self, call: Call) -> Asking<'_> {
        Asking::new(&self.host, &self.holders, call)
    }

    /// The object that an earlier start of the same launch made.
    pub async fn find(&self, spec: &UnitSpec) -> Result<Option<ObjectRef>> {
        let code = ErrorCode::LauncherStartFailed;
        let _place = self.places.enter(Kind::Changes, spec.identity.uid)?;
        let ask = self.ask(Call::new(Instant::now() + SETTLE, code));
        if let Some(object) = self.standing(spec, &ask).await? {
            return Ok(Some(object));
        }
        ready(&self.host, &spec.identity, code).await?;
        Ok(None)
    }

    fn reference(spec: &UnitSpec, nonce: String) -> ObjectRef {
        ObjectRef {
            backend: spec.backend.clone(),
            name: spec.object.clone(),
            nonce,
        }
    }

    /// Writes down which container an object is, and only then tells it.
    async fn noted(&self, spec: &UnitSpec, nonce: String) -> Result<ObjectRef> {
        let owned = Owned::of(spec, Some(nonce.clone()));
        self.owners
            .write(&owned, ErrorCode::LauncherStartFailed)
            .await?;
        Ok(Self::reference(spec, nonce))
    }

    /// The object of the unit that has the name. One that is of another
    /// start is a conflict. One of the same start that has no container yet
    /// is waited for: a second client would find the name taken.
    async fn standing(&self, spec: &UnitSpec, ask: &Asking<'_>) -> Result<Option<ObjectRef>> {
        let name = names::container_unit(&spec.object);
        let code = ErrorCode::LauncherStartFailed;
        let start_failed = |e: Refusal| e.into_error(code);
        let owned = self.owners.read(&spec.object, code).await?;
        if owned.as_ref().is_some_and(|o| o.uid != spec.identity.uid) {
            return Err(conflict(&spec.object));
        }
        let owned = owned.filter(|o| o.start_mark.as_ref() == Some(&spec.start_mark));
        let known = owned.and_then(|o| o.nonce);
        loop {
            let Some(unit) = self.host.bus.unit(&name).await.map_err(start_failed)? else {
                return Ok(None);
            };
            let marks = template::marks_of(&unit, command::PODMAN);
            if !marks.is_some_and(|m| m.are_of(spec)) {
                return Err(conflict(&spec.object));
            }
            let is_over = is_over(&unit);
            if let Some(nonce) = known.as_ref().filter(|_| !is_over) {
                return Ok(Some(Self::reference(spec, nonce.clone())));
            }
            if let Some(payload) = payload(&unit, None) {
                return self.noted(spec, payload.id).await.map(Some);
            }
            if is_over {
                let records = ask.records(&spec.identity).await?;
                let container = names::session_container(&spec.object);
                let record = records.into_iter().find(|r| r.has_name(&container));
                if let Some(record) = record.filter(|r| !never_ran(r)) {
                    return self.noted(spec, record.id).await.map(Some);
                }
                // What an earlier start could not clear away.
                self.host.discard(&name, ask.call.deadline).await;
                return Ok(None);
            }
            if Instant::now() >= ask.call.deadline {
                return Err(ask.late());
            }
            tokio::time::sleep(POLL).await;
        }
    }

    pub async fn start(&self, spec: &UnitSpec, deadline: Instant) -> Result<ObjectRef> {
        let code = ErrorCode::LauncherStartFailed;
        let container = spec
            .container
            .as_ref()
            .ok_or_else(|| Error::of(ErrorCode::InternalUnexpected))?;
        let who = &spec.identity;
        let _place = self.places.enter(Kind::Changes, who.uid)?;
        let limit = deadline
            .checked_sub(CLEAN_UP)
            .filter(|l| *l > Instant::now())
            .ok_or_else(|| deadline_passed(code))?;
        let _turn = tokio::time::timeout_at(limit.into(), self.holders.turns.take(who.uid))
            .await
            .map_err(|_| deadline_passed(code))?;
        let call = Call::new(limit, code);
        let ask = self.ask(call).with_turn();
        if let Some(object) = self.standing(spec, &ask).await? {
            return Ok(object);
        }
        let ranges = ready(&self.host, who, code).await?;
        if spec.network == NetworkRule::Default && !Path::new(command::PASTA).exists() {
            return Err(failed(
                "The host has no pasta, which gives a container its network. Install the package \
                 passt.",
            ));
        }
        // The first question to Podman, and also whether the name is free.
        let name = names::session_container(&spec.object);
        let records = ask.records(who).await?;
        if let Some(record) = records.iter().find(|r| r.has_name(&name)) {
            if !is_of(record, spec) {
                return Err(conflict(&spec.object));
            }
            if !never_ran(record) {
                return self.noted(spec, record.id.clone()).await;
            }
            // An earlier try of this start that ended before the container
            // ran. Its unit is gone.
            remove(&ask, who, &record.id).await?;
        }
        judge(&ask.info(who).await?, who, &ranges).await?;
        let unit = names::container_unit(&spec.object);
        // Before the unit, so that nothing ever runs of which nobody knows
        // whose it is.
        self.owners.write(&Owned::of(spec, None), code).await?;
        let mut made = false;
        let started = self.launch(spec, container, &unit, &ask, &mut made).await;
        if started.is_err() {
            let ask = self.ask(call.until(deadline)).with_turn();
            // What could not be cleared away is still somebody's.
            if !made || self.clear(spec, &unit, &ask).await {
                // One that stays is dropped by a later listing.
                let _ = self.owners.forget(&spec.object, code).await;
            }
        } else if started.is_ok()
            && let Err(e) = ask.hold(who).await
        {
            // The session runs without it, and the next request repairs it.
            tracing::warn!(
                uid = who.uid,
                code = e.code.as_str(),
                "nothing holds the namespace"
            );
        }
        started
    }

    async fn launch(
        &self,
        spec: &UnitSpec,
        container: &ContainerSpec,
        unit: &str,
        ask: &Asking<'_>,
        made: &mut bool,
    ) -> Result<ObjectRef> {
        let code = ErrorCode::LauncherStartFailed;
        match self
            .host
            .bus
            .start(unit, &command::launch(spec, container))
            .await
        {
            Ok(()) => *made = true,
            Err(Refusal::Exists) => return Err(conflict(&spec.object)),
            Err(e) => {
                // Without an answer the unit can be there all the same.
                *made = matches!(e, Refusal::Unreachable(_));
                return Err(e.into_error(code));
            }
        }
        let begun = self.host.executed(unit, ask.call.deadline).await?;
        if let Some(group) = group_of(&begun) {
            command::bound_groups(&group)?;
        }
        // systemd calls the unit active long before the container runs.
        loop {
            let found = self.host.bus.unit(unit).await;
            let found = found.map_err(|e| e.into_error(code))?;
            let Some(found) = found.filter(|u| u.phase() != Phase::Ended) else {
                return Err(self.client_ended(spec, unit).await);
            };
            if let Some(payload) = payload(&found, None) {
                // Between the two the container can end, or Podman be busy
                // with it. The unit then says more at the next look.
                match ask.inspect(&spec.identity, &payload.id).await {
                    Ok(is) if is.state.status == "running" => {
                        check(&found, &is, spec)?;
                        tracing::info!(
                            session_id = %spec.labels.session_id,
                            mode = "rootless",
                            "a container runs; inside it the address of the host leads to the \
                             container itself"
                        );
                        return self.noted(spec, payload.id).await;
                    }
                    Ok(is) => tracing::debug!(status = is.state.status, "not running yet"),
                    Err(e) => {
                        tracing::warn!(code = e.code.as_str(), "a container is not known yet")
                    }
                }
            }
            if Instant::now() >= ask.call.deadline {
                return Err(ask.late());
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// The error of a client that ended before its container ran: the status
    /// and the last words of it. The number does not tell the cause.
    async fn client_ended(&self, spec: &UnitSpec, name: &str) -> Error {
        let unit = self.host.bus.unit(name).await.ok().flatten();
        let (status, words) = match &unit {
            Some(unit) => (unit.ended().0, self.host.last_words(name, unit).await),
            None => (None, Vec::new()),
        };
        tracing::error!(status, ?words, "podman ended before the container ran");
        if words.iter().any(|w| w.contains("no space left on device")) {
            let path = storage::place(&spec.identity.name).display().to_string();
            return failed(format!("The container storage {path} is full.")).with("path", path);
        }
        failed("The container did not start: Podman ended before it ran.")
            .with("exit_status", status)
            .with("podman", words)
    }

    /// Removes what a failed start made, and nothing that it did not make.
    /// The answer says whether nothing of it is left. Podman finds the
    /// container by the name and the mark of the start, so that no answer
    /// about others is needed for it.
    async fn clear(&self, spec: &UnitSpec, unit: &str, ask: &Asking<'_>) -> bool {
        self.host.discard(unit, ask.call.deadline).await;
        let name = names::session_container(&spec.object);
        let mark = spec.start_mark.as_str();
        let args = [
            "rm",
            "--force",
            "--time=0",
            "--ignore",
            &format!("--filter=name=^{name}$"),
            &format!("--filter=label={}={mark}", names::LABEL_START_MARK),
        ];
        let removed = ask.podman(&spec.identity, &args.map(String::from)).await;
        if !removed.is_ok_and(|answer| answer.status == Some(0)) {
            tracing::warn!(container = name, "a container that failed to start stays");
            return false;
        }
        matches!(self.host.bus.unit(unit).await, Ok(None))
    }

    /// An account that has this number still.
    pub async fn account(&self, name: &str, uid: u32, code: ErrorCode) -> Result<PosixIdentity> {
        let gone = "The account of a container storage is not there.";
        let found = self.account_now(name, uid).await?;
        found.ok_or_else(|| Error::new(code, gone).with("account", name.to_owned()))
    }

    async fn account_now(&self, name: &str, uid: u32) -> Result<Option<PosixIdentity>> {
        let limit = Instant::now() + Duration::from_secs(5);
        let account = self.accounts.lookup(name, limit).await?;
        let Some(identity) = account.map(|a| a.identity).filter(|i| i.uid == uid) else {
            return Ok(None);
        };
        accounts::admit_uid(&identity, &self.policy)?;
        Ok(Some(identity))
    }

    /// The person who has an object. Where the account is gone nobody can be
    /// asked, until its storage is gone too: then no container is left, and
    /// the answer is `None`.
    async fn person_of(&self, owned: &Owned, code: ErrorCode) -> Result<Option<PosixIdentity>> {
        if let Some(who) = self.account_now(&owned.user_name, owned.uid).await? {
            return Ok(Some(who));
        }
        let dir = storage::place(&owned.user_name);
        if blocking(move || Ok(storage::is_missing(&dir))).await? {
            return Ok(None);
        }
        Err(
            Error::new(code, "The account of a container storage is not there.")
                .with("account", owned.user_name.clone()),
        )
    }

    /// The unit of an object, where it is one of ours.
    async fn unit_of(&self, object: &ObjectName, code: ErrorCode) -> Result<Option<Unit>> {
        let unit = self.host.bus.unit(&names::container_unit(object)).await;
        let unit = unit.map_err(|e| e.into_error(code))?;
        Ok(unit.filter(|u| template::marks_of(u, command::PODMAN).is_some()))
    }

    /// The object that a request means, and `None` where it is not here. What
    /// root wrote down says whose it is and which container, and for a unit
    /// from before that the unit does. No storage has a say in it.
    async fn found(&self, object: &ObjectRef, code: ErrorCode) -> Result<Option<Found>> {
        let unit = self.unit_of(&object.name, code).await?;
        let written = self.owners.read(&object.name, code).await?;
        let is_written = written.is_some();
        let owned = written.or_else(|| Owned::from_unit(&object.name, unit.as_ref()?));
        let owned = owned.filter(|o| o.is(object));
        Ok(owned.map(|owned| Found {
            unit,
            owned,
            is_written,
        }))
    }

    /// What Podman has about an object. Its person alone is asked.
    async fn record(&self, owned: &Owned, call: Call) -> Result<Option<Record>> {
        let Some(who) = self.person_of(owned, call.code).await? else {
            return Ok(None);
        };
        let records = self.ask(call).records(&who).await?;
        Ok(records.into_iter().find(|r| is_record_of(r, owned)))
    }

    pub async fn stop(
        &self,
        object: &ObjectRef,
        grace: Duration,
        deadline: Instant,
    ) -> Result<Ended> {
        object.require_nonce()?;
        let call = Call::new(deadline, ErrorCode::LauncherStopFailed);
        let Some(found) = self.found(object, call.code).await? else {
            return Ok(nothing());
        };
        let _place = self.places.enter(Kind::Changes, found.owned.uid)?;
        self.end(object, &found, grace, call).await
    }

    /// Ends everything of an object that runs. The unit is what ends it, so
    /// Podman is only asked to do it more gently, and how it ended.
    async fn end(
        &self,
        object: &ObjectRef,
        found: &Found,
        grace: Duration,
        call: Call,
    ) -> Result<Ended> {
        let Call { deadline, code, .. } = call;
        let owned = &found.owned;
        let who = self.person_of(owned, code).await;
        if let Some(unit) = found.unit.as_ref().filter(|u| !is_over(u)) {
            if !found.is_written {
                self.owners.write(owned, code).await?;
            }
            if let Ok(Some(who)) = &who {
                let forced = deadline.checked_sub(BY_FORCE).unwrap_or(deadline);
                let limit = Instant::now() + grace + PODMAN_STOP;
                let args = [
                    "stop",
                    "--ignore",
                    &format!("--time={}", grace.as_secs()),
                    owned.nonce.as_ref().unwrap_or(&object.nonce),
                ];
                let ask = self.ask(call.until(limit.min(forced)));
                // It returns success also for a container that lives on.
                if let Err(e) = ask.podman(who, &args.map(String::from)).await {
                    tracing::warn!(code = e.code.as_str(), "podman did not stop a container");
                }
            }
            let name = names::container_unit(&object.name);
            let grace = Duration::from_secs(1);
            self.end_unit(&name, group_of(unit).as_deref(), grace, deadline)
                .await?;
        }
        // Only the record says how the agent ended. Without it the end is
        // as sure.
        let record = match who {
            Ok(Some(_)) => {
                let limit = deadline.min(Instant::now() + QUESTION);
                self.record(owned, call.until(limit)).await
            }
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        };
        let code = record.unwrap_or_else(|e| {
            tracing::warn!(code = e.code.as_str(), "nobody says how a container ended");
            None
        });
        Ok(Ended {
            code: code.and_then(|r| r.code()),
            signal: None,
        })
    }

    /// Ends a unit with everything in it, and proves that nothing is left.
    async fn end_unit(
        &self,
        name: &str,
        group: Option<&Path>,
        grace: Duration,
        deadline: Instant,
    ) -> Result<()> {
        let stop_failed = |e: Refusal| e.into_error(ErrorCode::LauncherStopFailed);
        let left = || group.is_some_and(has_process);
        let mut asked = false;
        let mut kill_at = Instant::now() + grace;
        let mut killed = false;
        loop {
            let unit = self.host.bus.unit(name).await.map_err(stop_failed)?;
            if unit.as_ref().is_none_or(is_over) && !left() {
                return Ok(());
            }
            let act = if !asked {
                asked = true;
                self.host.bus.stop(name).await
            } else if !killed && Instant::now() >= kill_at {
                // systemd refuses this while a process of the container is
                // half gone. What counts is that none is left.
                killed = self.host.bus.kill(name).await.is_ok();
                kill_at = Instant::now() + Duration::from_millis(500);
                Ok(())
            } else {
                Ok(())
            };
            match act {
                Ok(()) | Err(Refusal::NoUnit) => {}
                Err(e) => return Err(stop_failed(e)),
            }
            if Instant::now() >= deadline {
                let left = group.map(processes).unwrap_or_default();
                tracing::warn!(unit = name, ?left, "processes did not end at a stop");
                return Err(Error::new(
                    ErrorCode::LauncherStopFailed,
                    "Processes of the session did not end in time.",
                )
                .with("processes", left)
                .with("deadline", true));
            }
            tokio::time::sleep(POLL).await;
        }
    }

    pub async fn delete(&self, object: &ObjectRef, deadline: Instant) -> Result<Ended> {
        object.require_nonce()?;
        let code = ErrorCode::LauncherStopFailed;
        let call = Call::new(deadline, code);
        let Some(found) = self.found(object, code).await? else {
            return Ok(nothing());
        };
        let _place = self.places.enter(Kind::Changes, found.owned.uid)?;
        let ended = self.end(object, &found, Duration::ZERO, call).await?;
        if let Some(who) = self.person_of(&found.owned, code).await? {
            let id = found.owned.nonce.as_ref().unwrap_or(&object.nonce);
            remove(&self.ask(call), &who, id).await?;
        }
        if found.unit.is_some() {
            let name = names::container_unit(&object.name);
            self.host.discard(&name, deadline).await;
        }
        if self.unit_of(&object.name, code).await?.is_some() {
            return Err(Error::new(code, "The unit of the session is still there."));
        }
        // It was seen to be gone.
        self.owners.forget(&object.name, code).await?;
        Ok(ended)
    }

    pub async fn status(&self, object: &ObjectRef) -> ObjectStatus {
        let code = ErrorCode::LauncherUnavailable;
        self.status_now(object, code).await.unwrap_or_else(|e| {
            tracing::warn!(code = e.code.as_str(), object = %object.name, "a status is not known");
            ObjectStatus::Unknown { why: e.message }
        })
    }

    async fn status_now(&self, object: &ObjectRef, code: ErrorCode) -> Result<ObjectStatus> {
        let Some(Found {
            mut unit, owned, ..
        }) = self.found(object, code).await?
        else {
            return Ok(ObjectStatus::Absent);
        };
        let named = Some(&object.nonce).filter(|n| !n.is_empty());
        let nonce = owned.nonce.as_ref().or(named);
        let until = Instant::now() + RECORDED;
        // As long as the unit has a process, what Podman says does not count.
        while let Some(live) = unit.as_ref().filter(|u| !is_over(u)) {
            let phase = live.phase();
            if phase == Phase::Ended {
                return Ok(half_ended());
            }
            let running = ObjectStatus::Running { since: began(live) };
            if payload(live, nonce.map(String::as_str)).is_some() {
                return Ok(running);
            }
            if nonce.is_none() || phase == Phase::Starting {
                return Ok(ObjectStatus::Creating);
            }
            // The last process of the container is gone before Podman has
            // written how it ended, and until then its unit goes on.
            if Instant::now() >= until {
                return Ok(running);
            }
            tokio::time::sleep(POLL).await;
            unit = self.unit_of(&object.name, code).await?;
        }
        let of_unit = unit.as_ref().map(|unit| ObjectStatus::Exited {
            at: over_at(unit),
            code: None,
            signal: None,
        });
        // The answer about a name is of the unit alone.
        if named.is_none() {
            return Ok(of_unit.unwrap_or(ObjectStatus::Absent));
        }
        let _place = self.places.enter(Kind::Reads, owned.uid)?;
        let call = Call::reading(Instant::now() + QUESTION);
        Ok(match self.record(&owned, call).await? {
            Some(record) => exited(&record, unit.as_ref()),
            None => of_unit.unwrap_or(ObjectStatus::Absent),
        })
    }

    /// The control group of a container that runs.
    pub async fn group(&self, object: &ObjectRef) -> std::result::Result<Option<PathBuf>, Refusal> {
        let name = names::container_unit(&object.name);
        let unit = self.host.bus.unit(&name).await?;
        let running = unit.and_then(|u| payload(&u, Some(&object.nonce)));
        Ok(running.map(|p| p.group))
    }

    /// What Podman has for the persons who have an object, each asked for
    /// themselves. The one who does not answer has a time limit, so that the
    /// others are asked too.
    async fn answers(self: &Arc<Self>, owned: &[Owned]) -> Answers {
        let mut persons = HashMap::new();
        for one in owned {
            persons.entry(person(one)).or_insert_with(|| one.clone());
        }
        let silent = std::mem::take(&mut *self.silent());
        let mut persons: Vec<Owned> = persons.into_values().collect();
        persons.sort_by_key(|p| (silent.contains(&p.uid), p.uid));
        let limit = Instant::now() + QUESTION;
        let places = Arc::new(tokio::sync::Semaphore::new(PERSONS));
        let mut asked = JoinSet::new();
        for one in persons {
            let (engine, places) = (self.clone(), places.clone());
            asked.spawn(async move {
                let _place = places.acquire_owned().await;
                let limit = limit.min(Instant::now() + ONE_PERSON);
                let call = Call::reading(limit);
                let answer = async {
                    match engine.person_of(&one, call.code).await? {
                        Some(who) => engine.ask(call).records(&who).await,
                        None => Ok(Vec::new()),
                    }
                };
                // A question ends by itself a little after its limit.
                let end = limit + Duration::from_millis(500);
                let answer = tokio::time::timeout_at(end.into(), answer).await;
                (
                    one,
                    answer.unwrap_or_else(|_| Err(deadline_passed(call.code))),
                )
            });
        }
        let mut answers = Answers::new();
        while let Some(answer) = asked.join_next().await {
            // One that is missing is taken as no answer.
            let Ok((one, answer)) = answer else { continue };
            if let Err(e) = &answer {
                let (name, uid, code) = (&one.user_name, one.uid, e.code.as_str());
                tracing::warn!(name, uid, code, why = e.message, "a person does not answer");
                self.silent().insert(uid);
            }
            answers.insert(person(&one), answer);
        }
        answers
    }

    fn silent(&self) -> std::sync::MutexGuard<'_, HashSet<u32>> {
        self.silent.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every object, whoever has it. Which there are is what root wrote down,
    /// so one who does not answer makes nothing of the others uncertain.
    async fn objects(&self, code: ErrorCode) -> Result<(Vec<Owned>, u32)> {
        let names = self.host.bus.names(UNITS).await;
        let names = names.map_err(|e| e.into_error(code))?;
        // After the units, for it is written before a unit is started.
        let mut all = self.owners.all(code).await?;
        let mut foreign = 0;
        for name in names {
            let Some(object) = names::object_of_container_unit(&name) else {
                continue;
            };
            if all.iter().any(|o| o.object == object) {
                continue;
            }
            let unit = self.host.bus.unit(&name).await;
            let Some(unit) = unit.map_err(|e| e.into_error(code))? else {
                continue;
            };
            // From before root wrote it down.
            if let Some(owned) = Owned::from_unit(&object, &unit) {
                self.owners.write(&owned, code).await?;
                all.push(owned);
            } else {
                foreign += 1;
            }
        }
        Ok((all, foreign))
    }

    pub async fn list(
        self: &Arc<Self>,
        backend: &str,
        installation: InstallationId,
    ) -> Result<Listing> {
        let code = ErrorCode::LauncherUnavailable;
        self.host.forget_questions().await;
        let (all, foreign) = self.objects(code).await?;
        let answers = self.answers(&all).await;
        let mut listing = Listing {
            objects: Vec::new(),
            complete: true,
            foreign,
            incomplete_for: Vec::new(),
        };
        for owned in &all {
            let is_ours = owned.installation == installation && owned.backend == backend;
            let answer = answers.get(&person(owned)).and_then(|a| a.as_ref().ok());
            let record = answer.and_then(|a| a.iter().find(|r| is_record_of(r, owned)));
            let status = self.listed(owned, answer.is_some(), record).await?;
            if (answer.is_none() || is_ours && matches!(status, Listed::NotKnown))
                && !listing.incomplete_for.contains(&owned.user_name)
            {
                listing.incomplete_for.push(owned.user_name.clone());
            }
            if owned.installation != installation {
                listing.foreign += u32::from(!matches!(status, Listed::Gone));
                continue;
            }
            let nonce = owned.nonce.as_ref().or(record.map(|r| &r.id));
            if let (true, Listed::There(status), Some(nonce)) = (is_ours, status, nonce) {
                listing.objects.push(ListedObject {
                    reference: ObjectRef {
                        backend: owned.backend.clone(),
                        name: owned.object.clone(),
                        nonce: nonce.clone(),
                    },
                    session_id: owned.session,
                    generation: owned.object.generation(),
                    status,
                    installation_id: owned.installation,
                    start_mark: owned.start_mark.clone(),
                    created_at: record.and_then(Record::created_at),
                });
            }
        }
        listing.foreign += self.strays(&all, &answers, code).await?;
        listing.complete = listing.incomplete_for.is_empty();
        Ok(listing)
    }

    /// Containers with our label that root knows nothing of. A person can
    /// make them, so they are counted and are nobody's object.
    async fn strays(&self, all: &[Owned], answers: &Answers, code: ErrorCode) -> Result<u32> {
        let mut count = 0;
        for ((uid, _), records) in answers {
            for record in records.iter().flatten().filter(|r| r.is_ours()) {
                let mut own = all.iter().filter(|o| o.uid == *uid);
                if own.any(|o| is_record_of(record, o)) {
                    continue;
                }
                // It can be of a start since.
                let object = record.object();
                if let Some(object) = &object
                    && let Some(owned) = self.owners.read(object, code).await?
                    && owned.uid == *uid
                    && !all.contains(&owned)
                {
                    continue;
                }
                let object = object.map(|o| o.to_string());
                tracing::warn!(
                    uid,
                    object,
                    "a container with the label of the Studio is unknown"
                );
                count += 1;
            }
        }
        Ok(count)
    }

    /// What a listing says of one object.
    async fn listed(
        &self,
        owned: &Owned,
        answered: bool,
        record: Option<&Record>,
    ) -> Result<Listed> {
        let unit = self
            .unit_of(&owned.object, ErrorCode::LauncherUnavailable)
            .await?;
        if let Some(live) = unit.as_ref().filter(|u| !is_over(u)) {
            return Ok(match (&owned.nonce, record) {
                _ if live.phase() == Phase::Ended => Listed::There(half_ended()),
                (Some(_), _) => Listed::There(ObjectStatus::Running { since: began(live) }),
                (None, Some(_)) => Listed::There(ObjectStatus::Creating),
                // A start that has no container yet.
                (None, None) => Listed::NotKnown,
            });
        }
        Ok(match (record, &unit, &owned.nonce) {
            (Some(record), Some(_), _) if never_ran(record) => {
                Listed::There(ObjectStatus::Creating)
            }
            (Some(record), unit, _) => Listed::There(exited(record, unit.as_ref())),
            (None, _, Some(_)) if !answered => Listed::There(ObjectStatus::Unknown {
                why: "The Podman of the account does not answer.".into(),
            }),
            (None, _, None) if !answered => Listed::NotKnown,
            (None, Some(unit), Some(_)) => Listed::There(ObjectStatus::Exited {
                at: over_at(unit),
                code: None,
                signal: None,
            }),
            // Neither a container nor a session: a start that is about to
            // make one, or nothing any more.
            _ if self.forget(owned).await? => Listed::Gone,
            _ => Listed::NotKnown,
        })
    }

    /// Drops an object that neither systemd nor its person has. A start for
    /// the person has their turn from before it writes the object down, so
    /// one that is about to make a unit keeps it.
    async fn forget(&self, owned: &Owned) -> Result<bool> {
        let code = ErrorCode::LauncherUnavailable;
        let turn = self.holders.turns.take(owned.uid);
        let Ok(_turn) = tokio::time::timeout(Duration::from_millis(1), turn).await else {
            return Ok(false);
        };
        match self.owners.read(&owned.object, code).await? {
            None => return Ok(true),
            Some(now) if now != *owned => return Ok(false),
            Some(_) => {}
        }
        match self.unit_of(&owned.object, code).await? {
            Some(unit) if !is_over(&unit) => return Ok(false),
            Some(_) => {
                let limit = Instant::now() + Duration::from_secs(1);
                let name = names::container_unit(&owned.object);
                self.host.discard(&name, limit).await;
            }
            None => {}
        }
        self.owners.forget(&owned.object, code).await?;
        Ok(true)
    }

    /// The container of an object, for its log: whose it is, its id, and the
    /// place of the request.
    pub async fn container_of(
        &self,
        object: &ObjectRef,
        call: Call,
    ) -> Result<Option<(PosixIdentity, String, Place)>> {
        let Some(Found { owned, .. }) = self.found(object, call.code).await? else {
            return Ok(None);
        };
        let place = self.places.enter(Kind::Reads, owned.uid)?;
        let Some(record) = self.record(&owned, call).await? else {
            return Ok(None);
        };
        let who = self.person_of(&owned, call.code).await?;
        Ok(who.map(|who| (who, record.id, place)))
    }
}

/// An object that is here.
struct Found {
    unit: Option<Unit>,
    owned: Owned,
    /// Whether root wrote it down. The unit alone says it otherwise.
    is_written: bool,
}

/// What Podman has for each person, by the uid and the name.
type Answers = HashMap<(u32, String), Result<Vec<Record>>>;

fn person(owned: &Owned) -> (u32, String) {
    (owned.uid, owned.user_name.clone())
}

/// What a listing has about an object.
enum Listed {
    There(ObjectStatus),
    /// It may be there, or come.
    NotKnown,
    Gone,
}

fn half_ended() -> ObjectStatus {
    ObjectStatus::Unknown {
        why: "The unit ended and processes of it are left.".into(),
    }
}

/// Whether a record in the storage of its person is of an object.
fn is_record_of(record: &Record, owned: &Owned) -> bool {
    match &owned.nonce {
        Some(nonce) => record.id == *nonce,
        // Nobody saw it run. The start left its mark on it.
        None => {
            let mark = owned.start_mark.as_ref().map(StartMark::as_str);
            record.is_ours()
                && record.has_name(&names::session_container(&owned.object))
                && record.label(names::LABEL_START_MARK) == mark
        }
    }
}

/// Removes a container, whatever Podman thinks of its state. Everything of
/// it that could run has ended before.
async fn remove(ask: &Asking<'_>, who: &PosixIdentity, id: &str) -> Result<()> {
    let args = ["rm", "--force", "--time=0", "--ignore", id].map(String::from);
    let answer = ask.podman(who, &args).await?;
    if answer.status == Some(0) {
        return Ok(());
    }
    Err(ask.refused("rm", &answer))
}

/// Whether the container ended, or was left, before its program ran.
fn never_ran(record: &Record) -> bool {
    matches!(
        record.state.as_str(),
        "created" | "initialized" | "configured"
    )
}

fn over_at(unit: &Unit) -> Timestamp {
    unit.time("ExecMainExitTimestamp")
        .or_else(|| unit.time("InactiveEnterTimestamp"))
        .unwrap_or(Timestamp::from_millis(0))
}

fn exited(record: &Record, unit: Option<&Unit>) -> ObjectStatus {
    let seen = record.code().is_some() && record.exited_at > 0;
    ObjectStatus::Exited {
        at: if seen {
            Timestamp::from_millis(record.exited_at.saturating_mul(1000))
        } else {
            unit.filter(|u| ended(u))
                .map_or(Timestamp::from_millis(0), over_at)
        },
        code: record.code(),
        signal: None,
    }
}

/// Whether a container was made by the start of a spec.
fn is_of(record: &Record, spec: &UnitSpec) -> bool {
    command::labels(spec)
        .iter()
        .all(|(name, value)| record.label(name) == Some(value))
}

/// Compares what Podman works with against what the person has. Podman keeps
/// what its first command found, whatever changed since.
pub async fn judge(info: &Info, who: &PosixIdentity, ranges: &Ranges) -> Result<()> {
    let refuse = |why: String| {
        Err(failed(format!(
            "Podman cannot run sessions for {}: {why}.",
            who.name
        ))
        .with("account", who.name.clone()))
    };
    if !info.host.security.rootless {
        return refuse("it does not run rootless".into());
    }
    let restart = format!("systemctl stop {}", holder::unit_name(who.uid));
    for (kind, found, own, ranges) in [
        ("uid", &info.host.id_mappings.uidmap, who.uid, &ranges.uids),
        ("gid", &info.host.id_mappings.gidmap, who.gid, &ranges.gids),
    ] {
        let mut found: Vec<(u32, u32)> = found
            .iter()
            .flatten()
            .map(|m| (m.host_id, m.size))
            .collect();
        let mut wanted: Vec<(u32, u32)> = ranges.iter().map(|r| (r.first, r.count)).collect();
        wanted.push((own, 1));
        found.sort_unstable();
        wanted.sort_unstable();
        if found != wanted {
            return refuse(format!(
                "it has the {kind} ranges {found:?} and the host gives {wanted:?}. With no \
                 container of the account running, an operator runs: {restart}"
            ));
        }
    }
    let store = &info.store;
    let (root, run_root) = (storage::place(&who.name), holder::run_root(who.uid));
    if Path::new(&store.run_root) != run_root || Path::new(&store.graph_root) != root {
        return refuse(format!(
            "its storage is {} with {} and not {} with {}",
            store.graph_root,
            store.run_root,
            root.display(),
            run_root.display()
        ));
    }
    if store.graph_driver_name != "overlay" {
        return refuse(format!(
            "its storage driver is {} and not overlay",
            store.graph_driver_name
        ));
    }
    if info.host.network_backend != "netavark" {
        return refuse(format!(
            "its network backend is {:?} and not netavark (/etc/containers/containers.conf)",
            info.host.network_backend
        ));
    }
    let (owner, ranges) = (who.clone(), ranges.clone());
    let look = blocking(move || {
        storage::check_owners(&root, &owner, &ranges)
            .map_err(|f| f.into_error(ErrorCode::LauncherStartFailed))
    });
    tokio::time::timeout(LAYERS, look)
        .await
        .unwrap_or_else(|_| refuse("its storage does not answer".into()))
}

/// Compares a running container with what was asked for.
fn check(unit: &Unit, is: &Inspected, spec: &UnitSpec) -> Result<()> {
    let wrong = |what: &str| {
        tracing::error!(what, "a container is not what was asked for");
        Err(
            failed("The container is not what was asked for, so it was ended.")
                .with("readback", what),
        )
    };
    if is.name != names::session_container(&spec.object) {
        return wrong("name");
    }
    let has = is.config.labels.clone().unwrap_or_default();
    let mut labels = command::labels(spec).into_iter();
    if !labels.all(|(name, value)| has.get(name) == Some(&value)) {
        return wrong("labels");
    }
    let mode = &is.host_config.network_mode;
    let network = match spec.network {
        NetworkRule::Default => mode.starts_with("pasta"),
        NetworkRule::DenyAll | NetworkRule::AllowList => mode == "none",
    };
    if !network {
        return wrong("network");
    }
    if is.host_config.log_config.r#type != "k8s-file" {
        return wrong("log driver");
    }
    let of_unit = unit.text("ControlGroup");
    let group = std::fs::read_to_string(format!("/proc/{}/cgroup", is.state.pid));
    if let Ok(group) = group {
        let group = group.trim_end().strip_prefix("0::").unwrap_or_default();
        let below = group.strip_prefix(of_unit).unwrap_or_default();
        if of_unit.len() < 2 || !below.starts_with(&format!("/{PAYLOAD}{}", is.id)) {
            return wrong("control group");
        }
        let status = PathBuf::from(format!("/proc/{}/status", is.state.pid));
        // The groups of the person are not carried into a container.
        let alone = PosixIdentity {
            groups: Vec::new(),
            ..spec.identity.clone()
        };
        template::check_process(&status, &alone)?;
    }
    template::check_limits(unit, &spec.resources)?;
    if let Some(group) = group_of(unit) {
        template::check_group(&group, &spec.resources)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::super::template::tests::spec;
    use super::*;

    /// Only a group that is not there, or that the kernel calls empty, has
    /// no process.
    #[test]
    fn a_group_that_cannot_be_read_is_not_empty() {
        let group = std::env::temp_dir().join(format!("studio-group-{}", std::process::id()));
        assert!(!has_process(&group));
        std::fs::create_dir_all(&group).unwrap();
        let events = group.join("cgroup.events");
        std::fs::write(&events, "populated 1\nfrozen 0\n").unwrap();
        assert!(has_process(&group));
        std::fs::write(&events, "populated 0\nfrozen 0\n").unwrap();
        assert!(!has_process(&group));
        std::fs::remove_file(&events).unwrap();
        std::fs::create_dir(&events).unwrap();
        assert!(has_process(&group));
        std::fs::remove_dir_all(&group).unwrap();
    }

    #[test]
    fn the_name_of_a_group_has_the_id_of_a_container() {
        let id = "0123456789abcdef".repeat(4);
        assert_eq!(id_in(&format!("{PAYLOAD}{id}")), Some(id.as_str()));
        let others = [
            format!("{PAYLOAD}{}", "x".repeat(64)),
            format!("{PAYLOAD}{}", "A".repeat(64)),
            format!("{PAYLOAD}{}", "a".repeat(63)),
            "runtime".into(),
        ];
        for other in others {
            assert_eq!(id_in(&other), None, "{other}");
        }
    }

    /// The id decides, once it is known. Before that the mark of the start
    /// does, for the name alone can be of anything.
    #[test]
    fn a_record_is_of_an_object_by_its_id_or_by_its_mark() {
        let spec = spec();
        let labels = command::labels(&spec).map(|(name, value)| (name.to_owned(), value));
        let record = Record {
            id: "aa".into(),
            name: names::session_container(&spec.object),
            labels: labels.into(),
            ..Record::default()
        };
        let owned = |nonce: Option<&str>| Owned::of(&spec, nonce.map(str::to_owned));
        assert!(is_record_of(&record, &owned(Some("aa"))));
        assert!(!is_record_of(&record, &owned(Some("bb"))));
        assert!(is_record_of(&record, &owned(None)));
        let mut other = record.clone();
        other
            .labels
            .insert(names::LABEL_START_MARK.into(), "0".repeat(32));
        assert!(!is_record_of(&other, &owned(None)));
        other = record;
        other.name.push('0');
        assert!(!is_record_of(&other, &owned(None)));
    }
}
