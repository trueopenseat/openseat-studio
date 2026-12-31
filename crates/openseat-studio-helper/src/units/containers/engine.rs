//! What is done with the containers of sessions: start, stop, listing and
//! status (CNTR-01, CNTR-05, LCON-06).

use super::super::bus::{Phase, Refusal, Unit};
use super::super::host::{Host, POLL, blocking, conflict, ended, failed, group_of, processes};
use super::super::{UnitSpec, template};
use super::ask::{Asking, Call, Info, Inspected, Record};
use super::holder::Holders;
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
use std::path::{Path, PathBuf};
use std::sync::Arc;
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
/// Persons who are asked at once.
const PERSONS: usize = 8;
const UNITS: &str = "openseat-studio-c-*";
const PAYLOAD: &str = "libpod-payload-";

pub struct Engine {
    pub host: Host,
    accounts: Arc<dyn Accounts>,
    policy: Policy,
    pub holders: Holders,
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
/// its own in its container.
fn has_process(group: &Path) -> bool {
    let populated = std::fs::read_to_string(group.join("cgroup.events")).unwrap_or_default();
    populated.lines().any(|l| l == "populated 1")
}

/// The containers below the unit. There is one, once Podman has made it.
fn payload(unit: &Unit) -> Option<Payload> {
    let group = group_of(unit)?;
    let entries = std::fs::read_dir(&group).ok()?;
    entries.flatten().find_map(|entry| {
        let name = entry.file_name().into_string().ok()?;
        let id = name.strip_prefix(PAYLOAD)?.to_owned();
        (id.len() == 64).then(|| Payload {
            id,
            group: entry.path(),
        })
    })
}

/// Whether anything of a unit is left, in any group below it.
fn is_over(unit: &Unit) -> bool {
    unit.phase() == Phase::Ended && group_of(unit).is_none_or(|g| !has_process(&g))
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
    let people = blocking(|| {
        let people = storage::people(Path::new(names::CONTAINER_STORAGE_ROOT));
        Ok(people.unwrap_or_default())
    });
    let ranges = ranges::of(who, &people.await?).await?;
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
            policy,
            holders: Holders::default(),
        }
    }

    pub fn ask(&self, call: Call) -> Asking<'_> {
        Asking::new(&self.host, &self.holders, call)
    }

    /// The object that an earlier start of the same launch made.
    pub async fn find(&self, spec: &UnitSpec) -> Result<Option<ObjectRef>> {
        let code = ErrorCode::LauncherStartFailed;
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

    /// The object of the unit that has the name. One that is of another
    /// start is a conflict. One of the same start that has no container yet
    /// is waited for: a second client would find the name taken.
    async fn standing(&self, spec: &UnitSpec, ask: &Asking<'_>) -> Result<Option<ObjectRef>> {
        let name = names::container_unit(&spec.object);
        let start_failed = |e: Refusal| e.into_error(ErrorCode::LauncherStartFailed);
        loop {
            let Some(unit) = self.host.bus.unit(&name).await.map_err(start_failed)? else {
                return Ok(None);
            };
            let marks = template::marks_of(&unit, command::PODMAN);
            if !marks.is_some_and(|m| m.are_of(spec)) {
                return Err(conflict(&spec.object));
            }
            if let Some(payload) = payload(&unit).filter(Payload::runs) {
                return Ok(Some(Self::reference(spec, payload.id)));
            }
            if is_over(&unit) {
                let records = ask.records(&spec.identity).await?;
                let container = names::session_container(&spec.object);
                let record = records.into_iter().find(|r| r.has_name(&container));
                if let Some(record) = record.filter(|r| !never_ran(r)) {
                    return Ok(Some(Self::reference(spec, record.id)));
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
                return Ok(Self::reference(spec, record.id.clone()));
            }
            // An earlier try of this start that ended before the container
            // ran. Its unit is gone.
            remove(&ask, who, &record.id).await?;
        }
        judge(&ask.info(who).await?, who, &ranges)?;
        let unit = names::container_unit(&spec.object);
        let mut made = false;
        let started = self.launch(spec, container, &unit, &ask, &mut made).await;
        if started.is_err() && made {
            let ask = self.ask(call.until(deadline)).with_turn();
            self.clear(spec, &unit, &ask).await;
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
            if let Some(payload) = payload(&found).filter(Payload::runs) {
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
                        return Ok(Self::reference(spec, payload.id));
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
    async fn clear(&self, spec: &UnitSpec, unit: &str, ask: &Asking<'_>) {
        self.host.discard(unit, ask.call.deadline).await;
        let name = names::session_container(&spec.object);
        let left = match ask.records(&spec.identity).await {
            Ok(records) => records.into_iter().find(|r| r.has_name(&name)),
            Err(_) => return,
        };
        if let Some(record) = left.filter(|r| is_of(r, spec))
            && remove(ask, &spec.identity, &record.id).await.is_err()
        {
            tracing::warn!(container = name, "a container that failed to start stays");
        }
    }

    /// The account that a unit runs as. Its number is in the unit, and its
    /// name with it.
    async fn owner(&self, unit: &Unit, code: ErrorCode) -> Result<PosixIdentity> {
        let of = |text: &str| text.strip_prefix("USER=").map(str::to_owned);
        let name = unit.texts("Environment").into_iter().find_map(of);
        let uid = unit.text("User").parse().ok();
        match name.zip(uid) {
            Some((name, uid)) => self.account(&name, uid, code).await,
            None => Err(Error::new(code, "The unit does not say whose it is.")),
        }
    }

    /// An account that has this number still.
    pub async fn account(&self, name: &str, uid: u32, code: ErrorCode) -> Result<PosixIdentity> {
        let limit = Instant::now() + Duration::from_secs(5);
        let account = self.accounts.lookup(name, limit).await?;
        let identity = account
            .map(|a| a.identity)
            .filter(|i| i.uid == uid)
            .ok_or_else(|| Error::new(code, "The account of a container storage is not there."))?;
        accounts::admit_uid(&identity, &self.policy)?;
        Ok(identity)
    }

    /// Everybody who can have containers of the Studio, with whether that is
    /// all. One without a container in their storage is left out.
    async fn persons(&self) -> Result<(Vec<PosixIdentity>, bool)> {
        let people = blocking(|| {
            let root = Path::new(names::CONTAINER_STORAGE_ROOT);
            let people = storage::people(root).map_err(|e| {
                tracing::error!(error = %e, "the container storages cannot be listed");
                Error::of(ErrorCode::LauncherUnavailable)
            })?;
            let used = people
                .into_iter()
                .filter(|(name, ..)| storage::may_have_containers(&storage::place(name)));
            Ok(used.collect::<Vec<_>>())
        });
        let mut persons = Vec::new();
        let mut complete = true;
        for (name, uid, _) in people.await? {
            match self
                .account(&name, uid, ErrorCode::LauncherUnavailable)
                .await
            {
                Ok(who) => persons.push(who),
                Err(e) => {
                    tracing::warn!(
                        name,
                        uid,
                        code = e.code.as_str(),
                        "a person cannot be asked"
                    );
                    complete = false;
                }
            }
        }
        Ok((persons, complete))
    }

    /// What Podman knows about containers, person by person.
    async fn everything(
        self: &Arc<Self>,
        call: Call,
    ) -> Result<(Vec<(PosixIdentity, Record)>, bool)> {
        let (persons, mut complete) = self.persons().await?;
        let places = Arc::new(tokio::sync::Semaphore::new(PERSONS));
        let mut asked = JoinSet::new();
        for who in persons {
            let (engine, places) = (self.clone(), places.clone());
            asked.spawn(async move {
                let _place = places.acquire_owned().await;
                let records = engine.records_of(&who, call).await;
                (who, records)
            });
        }
        let mut all = Vec::new();
        while let Some(answer) = asked.join_next().await {
            match answer {
                Ok((who, Ok(records))) => {
                    all.extend(records.into_iter().map(|r| (who.clone(), r)));
                }
                Ok((who, Err(e))) => {
                    tracing::warn!(
                        uid = who.uid,
                        code = e.code.as_str(),
                        "a person was not asked"
                    );
                    complete = false;
                }
                Err(_) => complete = false,
            }
        }
        Ok((all, complete))
    }

    async fn records_of(&self, who: &PosixIdentity, call: Call) -> Result<Vec<Record>> {
        self.ask(call).records(who).await
    }

    /// The unit and the record of one incarnation. Its unit says whose it
    /// is; without one everybody is asked, and where somebody did not answer
    /// the record may be there.
    async fn incarnation(self: &Arc<Self>, object: &ObjectRef, call: Call) -> Result<Incarnation> {
        let code = call.code;
        let name = names::container_unit(&object.name);
        let unit = self.host.bus.unit(&name).await;
        let unit = unit.map_err(|e| e.into_error(code))?;
        let marks = unit
            .as_ref()
            .and_then(|u| template::marks_of(u, command::PODMAN));
        let unit = unit.filter(|_| marks.is_some_and(|m| m.backend == object.backend));
        let mut found = Incarnation { unit, record: None };
        if let Some(unit) = &found.unit {
            let who = self.owner(unit, code).await?;
            let records = self.records_of(&who, call).await?;
            let container = names::session_container(&object.name);
            let is_free = !records.iter().any(|r| r.has_name(&container));
            if let Some(record) = records.into_iter().find(|r| r.id == object.nonce) {
                found.record = Some((who, record));
                return Ok(found);
            }
            // A repair of the storage took the record away. What is left of
            // the unit goes with the object.
            if is_free && is_over(unit) {
                return Ok(found);
            }
            if payload(unit).is_some_and(|p| p.id == object.nonce) {
                return Err(Error::new(
                    code,
                    "Podman does not know the container of the unit.",
                ));
            }
            // The unit is of another incarnation.
            return Ok(Incarnation::default());
        }
        let (all, complete) = self.everything(call).await?;
        let container = names::session_container(&object.name);
        found.record = all
            .into_iter()
            .find(|(_, r)| r.id == object.nonce && r.has_name(&container) && r.is_ours());
        if found.record.is_none() && !complete {
            return Err(Error::new(
                code,
                "Not every account could be asked for its containers.",
            ));
        }
        Ok(found)
    }

    pub async fn stop(
        self: &Arc<Self>,
        object: &ObjectRef,
        grace: Duration,
        deadline: Instant,
    ) -> Result<Ended> {
        let call = Call::new(deadline, ErrorCode::LauncherStopFailed);
        self.stop_in(object, grace, call).await
    }

    async fn stop_in(
        self: &Arc<Self>,
        object: &ObjectRef,
        grace: Duration,
        call: Call,
    ) -> Result<Ended> {
        object.require_nonce()?;
        let Call { deadline, code, .. } = call;
        let name = names::container_unit(&object.name);
        // The unit is what ends the session, so it is stopped also where
        // Podman does not answer.
        let running = self.host.bus.unit(&name).await;
        let running = running.map_err(|e| e.into_error(code))?.filter(|u| {
            template::marks_of(u, command::PODMAN).is_some_and(|m| m.backend == object.backend)
                && payload(u).is_some_and(|p| p.id == object.nonce)
        });
        let Some(unit) = running else {
            let found = self.incarnation(object, call).await?;
            let Some((who, record)) = &found.record else {
                return Ok(nothing());
            };
            if found.unit.is_some() {
                self.end_unit(&name, None, Duration::ZERO, deadline).await?;
            }
            let _ = who;
            return Ok(Ended {
                code: record.code(),
                signal: None,
            });
        };
        let group = group_of(&unit);
        let owner = self.owner(&unit, code).await;
        if let Ok(who) = &owner {
            let ask = self.ask(call.until((Instant::now() + grace + PODMAN_STOP).min(deadline)));
            let args = [
                "stop",
                "--ignore",
                &format!("--time={}", grace.as_secs()),
                &object.nonce,
            ];
            // It returns success also for a container that lives on.
            if let Err(e) = ask.podman(who, &args.map(String::from)).await {
                tracing::warn!(code = e.code.as_str(), "podman did not stop a container");
            }
        }
        self.end_unit(&name, group.as_deref(), Duration::from_secs(1), deadline)
            .await?;
        // Only the record says how the agent ended.
        let ended = match owner {
            Ok(who) => self.records_of(&who, call).await,
            Err(e) => Err(e),
        };
        let code = ended
            .ok()
            .and_then(|all| all.into_iter().find(|r| r.id == object.nonce)?.code());
        Ok(Ended { code, signal: None })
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

    pub async fn delete(self: &Arc<Self>, object: &ObjectRef, deadline: Instant) -> Result<Ended> {
        let call = Call::new(deadline, ErrorCode::LauncherStopFailed);
        let ended = self.stop_in(object, Duration::ZERO, call).await?;
        let found = self.incarnation(object, call).await?;
        if let Some((who, record)) = &found.record {
            let ask = self.ask(call);
            remove(&ask, who, &record.id).await?;
        }
        if found.unit.is_some() {
            let name = names::container_unit(&object.name);
            self.host.discard(&name, deadline).await;
        }
        Ok(ended)
    }

    pub async fn status(self: &Arc<Self>, object: &ObjectRef) -> ObjectStatus {
        let unknown = |why: &str| ObjectStatus::Unknown { why: why.into() };
        let name = names::container_unit(&object.name);
        let unit = match self.host.bus.unit(&name).await {
            Ok(unit) => unit,
            Err(e) => {
                tracing::warn!(error = ?e, "the status of a unit is not known");
                return unknown("The service manager of the host does not answer.");
            }
        };
        let marks = unit
            .as_ref()
            .and_then(|u| template::marks_of(u, command::PODMAN));
        let unit = unit.filter(|_| marks.is_some_and(|m| m.backend == object.backend));
        if let Some(unit) = &unit {
            let runs = payload(unit).filter(Payload::runs);
            let since = || {
                unit.time("ActiveEnterTimestamp")
                    .unwrap_or(Timestamp::from_millis(0))
            };
            if let Some(payload) = runs {
                // The kernel shows it, so Podman is not asked.
                if unit.phase() == Phase::Ended {
                    return unknown("The unit ended and processes of it are left.");
                }
                if object.nonce.is_empty() || payload.id == object.nonce {
                    return ObjectStatus::Running { since: since() };
                }
                return ObjectStatus::Absent;
            }
            if object.nonce.is_empty() {
                return match is_over(unit) {
                    true => ObjectStatus::Exited {
                        at: over_at(unit),
                        code: None,
                        signal: None,
                    },
                    false => ObjectStatus::Creating,
                };
            }
        } else if object.nonce.is_empty() {
            return ObjectStatus::Absent;
        }
        let asked = Instant::now();
        let call = Call::reading(asked + QUESTION);
        loop {
            let found = match self.incarnation(object, call).await {
                Ok(found) => found,
                Err(e) => return unknown(&e.message),
            };
            let Some((_, record)) = &found.record else {
                return ObjectStatus::Absent;
            };
            // The last process is gone before Podman has written how it
            // ended, and until then its unit goes on.
            let is_written = record.code().is_some() || found.unit.as_ref().is_none_or(is_over);
            if is_written || asked.elapsed() >= RECORDED {
                return exited(record, found.unit.as_ref());
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// The control group of a container that runs.
    pub async fn group(&self, object: &ObjectRef) -> std::result::Result<Option<PathBuf>, Refusal> {
        let name = names::container_unit(&object.name);
        let unit = self.host.bus.unit(&name).await?;
        let running = unit.as_ref().and_then(payload);
        let running = running.filter(|p| p.runs() && p.id == object.nonce);
        Ok(running.map(|p| p.group))
    }

    pub async fn list(
        self: &Arc<Self>,
        backend: &str,
        installation: InstallationId,
    ) -> Result<Listing> {
        let code = ErrorCode::LauncherUnavailable;
        let unavailable = |e: Refusal| e.into_error(code);
        self.host.forget_questions().await;
        // The units first: a start that ends in between has a record then.
        let mut starting = Vec::new();
        for name in self.host.bus.names(UNITS).await.map_err(unavailable)? {
            if let Some(object) = names::object_of_container_unit(&name) {
                starting.push((name, object));
            }
        }
        let (all, complete) = self
            .everything(Call::reading(Instant::now() + QUESTION))
            .await?;
        let mut listing = Listing {
            objects: Vec::new(),
            complete,
            foreign: 0,
        };
        for (_, record) in all.iter().filter(|(_, r)| r.is_ours()) {
            starting.retain(|(_, object)| record.object().as_ref() != Some(object));
            let Some((mut listed, owner)) = listed(record) else {
                listing.foreign += 1;
                continue;
            };
            if listed.installation_id != installation {
                listing.foreign += 1;
                continue;
            }
            if owner != backend {
                continue;
            }
            let unit = names::container_unit(&listed.reference.name);
            let unit = self.host.bus.unit(&unit).await.map_err(unavailable)?;
            let running = unit.as_ref().and_then(payload);
            let running = running.filter(|p| p.runs() && p.id == record.id);
            listed.status = match (&unit, running) {
                (Some(unit), Some(_)) if unit.phase() == Phase::Ended => ObjectStatus::Unknown {
                    why: "The unit ended and processes of it are left.".into(),
                },
                (Some(unit), Some(_)) => ObjectStatus::Running {
                    since: unit
                        .time("ActiveEnterTimestamp")
                        .unwrap_or(Timestamp::from_millis(0)),
                },
                _ if never_ran(record) && unit.is_some() => ObjectStatus::Creating,
                _ => exited(record, unit.as_ref()),
            };
            listing.objects.push(listed);
        }
        // A client without a container: its start goes on, or it failed and
        // nobody cleared it away.
        for (name, object) in starting {
            let Some(unit) = self.host.bus.unit(&name).await.map_err(unavailable)? else {
                continue;
            };
            let Some(marks) = template::marks_of(&unit, command::PODMAN) else {
                listing.foreign += 1;
                continue;
            };
            if marks.installation != installation || marks.backend != backend {
                continue;
            }
            tracing::debug!(object = %object, "a start has no container yet");
            listing.complete = false;
        }
        Ok(listing)
    }

    /// Whose container it is, for its log.
    pub async fn record_of(
        self: &Arc<Self>,
        object: &ObjectRef,
        deadline: Instant,
    ) -> Result<Option<(PosixIdentity, Record)>> {
        Ok(self
            .incarnation(object, Call::reading(deadline))
            .await?
            .record)
    }
}

/// What there is of one incarnation.
#[derive(Default)]
struct Incarnation {
    unit: Option<Unit>,
    record: Option<(PosixIdentity, Record)>,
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

/// A record of ours as an entry of a listing, with its backend. `None` where
/// its labels do not say what it is.
fn listed(record: &Record) -> Option<(ListedObject, String)> {
    let object: ObjectName = record.object()?;
    let generation = record.label(names::LABEL_GENERATION)?.parse().ok()?;
    if generation != object.generation() {
        return None;
    }
    let backend = record.label(names::LABEL_BACKEND)?.to_owned();
    let mark = record.label(names::LABEL_START_MARK);
    let listed = ListedObject {
        session_id: record.label(names::LABEL_SESSION)?.parse().ok()?,
        generation,
        status: ObjectStatus::Creating,
        installation_id: record.label(names::LABEL_INSTALLATION)?.parse().ok()?,
        start_mark: mark.and_then(|m| StartMark::parse(m).ok()),
        created_at: record.created_at(),
        reference: ObjectRef {
            backend: backend.clone(),
            name: object,
            nonce: record.id.clone(),
        },
    };
    Some((listed, backend))
}

/// Compares what Podman works with against what the person has. Podman keeps
/// what its first command found, whatever changed since.
pub fn judge(info: &Info, who: &PosixIdentity, ranges: &Ranges) -> Result<()> {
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
    storage::check_owners(&root.join("overlay"), who, ranges)
        .map_err(|f| f.into_error(ErrorCode::LauncherStartFailed))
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
