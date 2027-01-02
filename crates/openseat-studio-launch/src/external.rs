//! Sessions through a program of the operator (part 63). The Studio starts
//! the program and speaks to it in frames; what runs where is the program's
//! matter.
//!
//! Whoever installs such a program trusts it with the rights of the server.
//! What stands here keeps the Studio from believing what does not hold
//! together, and nothing that it answers adds to what the Studio allows.

#[cfg(all(test, feature = "test-support"))]
mod tests;
mod wire;

pub use wire::{CONTRACT_VERSION, Restart, Times};

use crate::trust::Trust;
use crate::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openseat_studio_types::config::{Backend, Program as Config};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::time::{Clock, SystemClock, Timestamp};
use openseat_studio_types::units;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::PoisonError;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
pub(crate) use wire::clean;
use wire::{Incarnation, Operation, Program, Wire};

/// The most bytes of one piece of a log.
const MAX_CHUNK: usize = 64 * 1024;
/// The most pages of one listing. With full pages that is a million objects.
const MAX_PAGES: usize = 1000;

macro_rules! operations {
    ($( $const:ident = $name:literal, $late:ident, $changes:literal, [$($code:ident),*]; )*) => {
        $( static $const: Operation = Operation {
            name: $name,
            late: ErrorCode::$late,
            changes: $changes,
            codes: &[$(ErrorCode::$code),*],
        }; )*
    };
}

// The name, the code of a passed deadline, whether it changes something, and
// the codes that it may answer.
operations! {
    CAPABILITIES = "capabilities", LauncherUnavailable, false, [LauncherUnavailable];
    CHECK = "check", LauncherUnavailable, true, [LauncherUnavailable];
    VALIDATE = "validate", LauncherUnavailable, false,
        [LauncherProtectionMissing, LauncherUnavailable];
    PREPARE_HOME = "prepare_home", LauncherStartFailed, true,
        [SessionHomeUnsupported, LauncherStartFailed, LauncherUnavailable];
    AGENT_BOOTSTRAP = "agent_bootstrap", LauncherStartFailed, true,
        [LauncherStartFailed, LauncherUnavailable];
    START = "start", LauncherStartFailed, true,
        [LauncherProtectionMissing, LauncherObjectConflict, LauncherStartFailed,
         LauncherUnavailable];
    STOP = "stop", LauncherStopFailed, true, [LauncherStopFailed, LauncherUnavailable];
    DELETE = "delete", LauncherStopFailed, true, [LauncherStopFailed, LauncherUnavailable];
    LIST = "list", LauncherUnavailable, false, [LauncherUnavailable];
    STATUS = "status", LauncherUnavailable, false, [];
    LOGS = "logs", LauncherUnavailable, false, [LauncherUnavailable];
    EVENTS = "events", LauncherUnavailable, false, [LauncherUnavailable];
    REMOVE_HOME = "remove_home", LauncherStopFailed, true,
        [AccessDenied, LauncherStopFailed, LauncherUnavailable];
}

/// The backend of the kind `external`.
pub struct ExternalLauncher {
    backend: String,
    installation: InstallationId,
    executable: PathBuf,
    trust: Trust,
    wire: Wire,
}

/// What a backend of this kind is made of.
pub struct Settings {
    /// Its entry in the configuration.
    pub backend: Backend,
    /// Its program.
    pub program: Config,
    /// The installation.
    pub installation: InstallationId,
    /// Where its agents dial.
    pub agent_address: String,
    /// The certificate authority for a URL.
    pub agent_trust_anchor: String,
    /// Who may have written the program.
    pub trust: Trust,
    /// The times of the wire.
    pub times: Times,
    /// Who hears of its restarts.
    pub restarts: mpsc::UnboundedSender<Restart>,
}

impl ExternalLauncher {
    /// A backend. Its program is started when it is first needed.
    #[must_use]
    pub fn new(settings: Settings) -> Self {
        let name = settings.backend.name;
        let hello = json!({
            "contract_version": CONTRACT_VERSION,
            "features": [],
            "backend": name,
            "installation_id": settings.installation,
            "agent_address": settings.agent_address,
            "agent_trust_anchor": settings.agent_trust_anchor,
        });
        Self {
            backend: name.clone(),
            installation: settings.installation,
            executable: settings.program.executable.clone(),
            trust: settings.trust.clone(),
            wire: Wire::new(Program {
                backend: name,
                executable: settings.program.executable,
                args: settings.program.args,
                trust: settings.trust,
                hello,
                times: settings.times,
                restarts: settings.restarts,
            }),
        }
    }

    /// The name of the backend.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.backend
    }

    /// The path of the program.
    #[must_use]
    pub fn executable(&self) -> &Path {
        &self.executable
    }

    /// Why the program is not started, if it is not.
    pub fn trusted(&self) -> Result<(), String> {
        self.trust.program(&self.executable).map(drop)
    }

    /// The version that its program speaks. It is started for that.
    pub async fn contract_version(&self) -> Result<i64> {
        Ok(self.wire.up().await?.version)
    }

    /// The running process. A version that this Studio does not speak is a
    /// matter for `check`; a session only finds the backend not available.
    async fn up(&self) -> Result<Arc<Incarnation>> {
        self.wire.up().await.map_err(|error| match error.code {
            ErrorCode::ExtensionVersionUnsupported => {
                Error::new(ErrorCode::LauncherUnavailable, error.message)
                    .with("backend", self.backend.as_str())
            }
            _ => error,
        })
    }

    fn soon(&self) -> Instant {
        Instant::now() + self.wire.times().question
    }

    async fn capabilities_of(&self, process: &Incarnation) -> Result<Capabilities> {
        let mut found: Capabilities = process.ask(&CAPABILITIES, json!({}), self.soon()).await?;
        if found.kind != BackendKind::External || found.check().is_err() {
            return Err(process.breach("its answer to capabilities is not a result"));
        }
        // No attempt can show this one, so no word of a backend does.
        if let Some(network) = found.protections.get_mut(&Protection::NetworkPolicy)
            && network.established == Established::Tested
        {
            network.established = Established::Derived;
        }
        for state in found.protections.values_mut() {
            state.evidence = clean(&state.evidence);
            state.detail = clean(&state.detail);
        }
        let mut kept = process
            .capabilities
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *kept = Some(found.clone());
        Ok(found)
    }

    /// Refuses a launch that this very process cannot protect, whatever it
    /// says about the launch and whatever one before it could.
    async fn admit(
        &self,
        process: &Incarnation,
        request: &LaunchRequest,
    ) -> Result<Vec<Protection>> {
        let needs = request.needs(&self.backend)?;
        let kept = process
            .capabilities
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let found = match kept {
            Some(found) => found,
            None => self.capabilities_of(process).await?,
        };
        found.admit(&self.backend, &needs)?;
        Ok(needs)
    }

    async fn status_of(&self, process: &Incarnation, object: &ObjectRef) -> Result<ObjectStatus> {
        let params = json!({ "object": object });
        let status = process.ask(&STATUS, params, self.soon()).await?;
        Ok(match status {
            ObjectStatus::Unknown { why } => ObjectStatus::Unknown { why: clean(&why) },
            status => status,
        })
    }
}

fn bootstrap(material: &BootstrapMaterial) -> Value {
    json!({
        "launch_token": material.launch_token.expose(),
        "server_address": material.server_address,
        "trust_anchor": material.trust_anchor,
        "session_id": material.session_id,
        "generation": material.generation,
        "handle": material.handle,
    })
}

/// One page of a listing.
#[derive(Deserialize)]
struct ListPage {
    objects: Vec<ListedObject>,
    foreign: u32,
    complete: bool,
    /// Its absence is no last page.
    #[serde(deserialize_with = "stated")]
    next: Option<String>,
}

/// A member that may be null and has to be there.
fn stated<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::deserialize(d)
}

#[derive(Deserialize)]
struct LogPage {
    chunks: Vec<WireChunk>,
    next: String,
    eof: bool,
}

/// A piece of a log, with its bytes as base64url.
#[derive(Deserialize)]
struct WireChunk {
    at: Timestamp,
    stream: LogStream,
    bytes: String,
}

#[derive(Deserialize)]
struct EventPage {
    events: Vec<LauncherEvent>,
    cursor: String,
}

impl Launcher for ExternalLauncher {
    fn kind(&self) -> BackendKind {
        BackendKind::External
    }

    async fn capabilities(&self) -> Result<Capabilities> {
        let process = self.up().await?;
        self.capabilities_of(&process).await
    }

    async fn check(&self, deadline: Instant) -> Result<CheckReport> {
        let process = self.up().await?;
        let mut report: CheckReport = process.ask(&CHECK, json!({}), deadline).await?;
        for result in &mut report.results {
            result.text = clean(&result.text);
            result.fix = clean(&result.fix);
        }
        Ok(report)
    }

    async fn validate(&self, request: LaunchRequest) -> Result<Validation> {
        let process = self.up().await?;
        let needs = self.admit(&process, &request).await?;
        let params = json!({ "request": request });
        let answer: Validation = process.ask(&VALIDATE, params, self.soon()).await?;
        // The Studio says what a launch needs. The answer cannot leave out
        // anything of it.
        Ok(Validation {
            needs,
            notes: answer.notes.iter().map(|n| clean(n)).collect(),
        })
    }

    async fn prepare_home(
        &self,
        owner: UserId,
        identity: PosixIdentity,
        home: HomeSpec,
        deadline: Instant,
    ) -> Result<HomeReady> {
        let process = self.up().await?;
        let params = json!({ "owner": owner, "identity": identity, "home": home });
        process.ask(&PREPARE_HOME, params, deadline).await
    }

    async fn agent_bootstrap(
        &self,
        object: ObjectName,
        material: BootstrapMaterial,
        deadline: Instant,
    ) -> Result<Delivered> {
        let process = self.up().await?;
        let params = json!({ "object_name": object, "material": bootstrap(&material) });
        let done: Delivered = process.ask(&AGENT_BOOTSTRAP, params, deadline).await?;
        if done.object_name != object || done.generation != material.generation {
            return Err(process.breach("it placed the material of another session"));
        }
        Ok(done)
    }

    async fn start(
        &self,
        request: LaunchRequest,
        material: BootstrapMaterial,
        deadline: Instant,
    ) -> Result<ObjectRef> {
        if Instant::now() >= deadline {
            return Err(deadline_passed(START.late));
        }
        let process = self.up().await?;
        self.admit(&process, &request).await?;
        let params = json!({ "request": request, "material": bootstrap(&material) });
        let object: ObjectRef = process.ask(&START, params, deadline).await?;
        if object.backend != self.backend
            || object.name != request.object_name
            || object.nonce.is_empty()
        {
            return Err(process.breach("it started another object than it was asked for"));
        }
        Ok(object)
    }

    async fn stop(&self, object: ObjectRef, grace: Duration, deadline: Instant) -> Result<()> {
        object.require_nonce()?;
        let process = self.up().await?;
        let grace = units::Duration::shortest(u64::try_from(grace.as_millis()).unwrap_or(u64::MAX));
        let params = json!({ "object": object, "grace": grace });
        process.ask(&STOP, params, deadline).await
    }

    async fn delete(&self, object: ObjectRef, deadline: Instant) -> Result<()> {
        object.require_nonce()?;
        let process = self.up().await?;
        let params = json!({ "object": object });
        process.ask(&DELETE, params, deadline).await
    }

    async fn list(&self, scope: ListScope) -> Result<Listing> {
        let process = self.up().await?;
        let mut whole = Listing {
            objects: Vec::new(),
            complete: true,
            foreign: 0,
            incomplete_for: Vec::new(),
        };
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut params = json!({ "scope": scope });
            if let Some(cursor) = &cursor {
                params["cursor"] = cursor.as_str().into();
            }
            let deadline = Instant::now() + self.wire.times().page;
            let page: ListPage = process.ask(&LIST, params, deadline).await?;
            whole.complete &= page.complete;
            whole.foreign = whole.foreign.saturating_add(page.foreign);
            for object in page.objects {
                if object.reference.backend != self.backend || object.reference.nonce.is_empty() {
                    return Err(process.breach("it listed an object that is not its own"));
                }
                // Asked for ours alone, it is not believed about others.
                if object.installation_id == self.installation {
                    whole.objects.push(object);
                } else {
                    whole.foreign = whole.foreign.saturating_add(1);
                }
            }
            match page.next {
                None => return Ok(whole),
                next if next == cursor => {
                    return Err(process.breach("its listing does not go on"));
                }
                next => cursor = next,
            }
        }
        Err(process.breach("its listing has no end"))
    }

    /// What cannot be asked is not known. It is never absent.
    async fn status(&self, object: ObjectRef) -> Result<ObjectStatus> {
        let answer = async {
            let process = self.up().await?;
            self.status_of(&process, &object).await
        };
        Ok(answer.await.unwrap_or_else(|error| {
            let detail = error.detail.get("detail").and_then(Value::as_str);
            ObjectStatus::Unknown {
                why: detail.map_or(error.message, str::to_owned),
            }
        }))
    }

    async fn logs(&self, object: ObjectRef, query: LogQuery) -> Result<Box<dyn Source<LogChunk>>> {
        let process = self.up().await?;
        let follow = query.follow && self.capabilities_of(&process).await?.logs_follow;
        let times = *self.wire.times();
        let mut log = Log {
            params: json!({ "object": object, "query": query }),
            process,
            chunks: VecDeque::new(),
            follow: follow.then_some(times.follow),
            question: times.question,
            until: SystemClock.now(),
            ended: false,
        };
        log.fetch().await?;
        Ok(Box::new(log))
    }

    async fn events(&self, cursor: Option<String>) -> Result<Box<dyn Source<LauncherEvent>>> {
        let process = self.up().await?;
        let given = self.capabilities_of(&process).await?.events;
        let times = self.wire.times();
        let mut events = Events {
            backend: self.backend.clone(),
            process,
            cursor,
            events: VecDeque::new(),
            pause: given.then_some(times.events),
            question: times.question,
        };
        if given {
            // At once, so that what happens after this call is not missed.
            events.fetch().await?;
        }
        Ok(Box::new(events))
    }

    async fn remove_home(
        &self,
        identity: PosixIdentity,
        authority: HomeRemovalAuthority,
        deadline: Instant,
    ) -> Result<()> {
        authority.check(&identity)?;
        let process = self.up().await?;
        let params = json!({
            "identity": identity,
            "authority": {
                "uid": authority.uid(),
                "name": authority.name(),
                "owner": authority.owner(),
                "request_id": authority.request_id(),
                "issued_at": authority.issued_at(),
            },
        });
        process.ask(&REMOVE_HOME, params, deadline).await
    }
}

/// A log in pages. A place in it is known to one process alone, so the log
/// ends with an error when that process ends.
struct Log {
    process: Arc<Incarnation>,
    /// The next question.
    params: Value,
    chunks: VecDeque<LogChunk>,
    /// How long to wait at the end, where the log is followed.
    follow: Option<Duration>,
    question: Duration,
    /// Without following, what is newer than the question is left out: a
    /// session that writes without a pause would never let the log end.
    until: Timestamp,
    ended: bool,
}

impl Log {
    /// Asks for the next page. It says whether there may be more at once.
    async fn fetch(&mut self) -> Result<bool> {
        let deadline = Instant::now() + self.question;
        let page: LogPage = self
            .process
            .ask(&LOGS, self.params.clone(), deadline)
            .await?;
        for chunk in page.chunks {
            let bytes = URL_SAFE_NO_PAD.decode(&chunk.bytes);
            let Some(bytes) = bytes.ok().filter(|b| b.len() <= MAX_CHUNK) else {
                return Err(self.process.breach("it sent a piece of a log that is none"));
            };
            self.chunks.push_back(LogChunk {
                at: chunk.at,
                stream: chunk.stream,
                bytes,
            });
        }
        self.params["cursor"] = page.next.into();
        let more = !page.eof && !self.chunks.is_empty();
        if self.follow.is_none() {
            let late = self.chunks.back().is_some_and(|c| c.at > self.until);
            self.ended = !more || late;
        }
        Ok(more)
    }

    /// Whether nothing can be added any more.
    async fn gone(&self) -> bool {
        let params = json!({ "object": self.params["object"] });
        let deadline = Instant::now() + self.question;
        let answer = self.process.ask(&STATUS, params, deadline).await;
        matches!(answer, Ok(ObjectStatus::Absent))
    }
}

impl Source<LogChunk> for Log {
    fn next(&mut self) -> BoxFuture<'_, Option<Result<LogChunk>>> {
        Box::pin(async move {
            loop {
                if let Some(chunk) = self.chunks.pop_front() {
                    return Some(Ok(chunk));
                }
                if self.ended {
                    return None;
                }
                if let Err(error) = self.fetch().await {
                    self.ended = true;
                    return Some(Err(error));
                }
                if let Some(pause) = self.follow
                    && self.chunks.is_empty()
                {
                    if self.gone().await {
                        self.ended = true;
                        return None;
                    }
                    tokio::time::sleep(pause).await;
                }
            }
        })
    }
}

/// The events in pages, asked for again and again.
struct Events {
    backend: String,
    process: Arc<Incarnation>,
    cursor: Option<String>,
    events: VecDeque<LauncherEvent>,
    /// The time between two questions. `None`: there are no events.
    pause: Option<Duration>,
    question: Duration,
}

impl Events {
    async fn fetch(&mut self) -> Result<()> {
        let params = match &self.cursor {
            Some(cursor) => json!({ "cursor": cursor }),
            None => json!({}),
        };
        let deadline = Instant::now() + self.question;
        let page: EventPage = self.process.ask(&EVENTS, params, deadline).await?;
        self.cursor = Some(page.cursor);
        for mut event in page.events {
            event.detail = clean(&event.detail);
            event.object.backend.clone_from(&self.backend);
            self.events.push_back(event);
        }
        Ok(())
    }
}

impl Source<LauncherEvent> for Events {
    fn next(&mut self) -> BoxFuture<'_, Option<Result<LauncherEvent>>> {
        Box::pin(async move {
            loop {
                if let Some(event) = self.events.pop_front() {
                    return Some(Ok(event));
                }
                tokio::time::sleep(self.pause?).await;
                if let Err(error) = self.fetch().await {
                    self.pause = None;
                    return Some(Err(error));
                }
            }
        })
    }
}
