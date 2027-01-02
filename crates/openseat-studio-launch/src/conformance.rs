//! The suite that every backend passes (LCON-06). A backend gives a
//! [`Subject`] and calls [`run_all`].
//!
//! The cases know the contract alone. What only the host can do, such as
//! ending a process or trying to break in as another person, is asked of the
//! subject.

use crate::{
    BackendKind, BootstrapMaterial, Capabilities, DynLauncher, Established, HomeRemovalAuthority,
    HomeSpec, Labels, LaunchRequest, LauncherEvent, LauncherEventKind, ListScope, Listen, Listing,
    LogQuery, NetworkRule, ObjectRef, ObjectStatus, Plan, Protection, Readiness, ReadinessKind,
    Source, StartMark,
};
use openseat_studio_types::catalogue::ResourceProfile;
use openseat_studio_types::config::Backend;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::{Handle, ObjectName};
use openseat_studio_types::id::{InstallationId, RequestId, SessionId, UserId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::secret::AgentSecretKind;
use openseat_studio_types::time::Timestamp;
use openseat_studio_types::units::{Cpu, Duration as Span, Size};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The 24 cases in their order.
pub const CASES: [(&str, &str); 24] = [
    ("L01", "capabilities_known"),
    ("L02", "validate_refuses_missing"),
    ("L03", "start_labels"),
    ("L04", "start_idempotent"),
    ("L05", "status_sequence"),
    ("L06", "stop_ends_all"),
    ("L07", "stop_delete_idempotent"),
    ("L08", "delete_keeps_home"),
    ("L09", "resume_new_generation"),
    ("L10", "list_incomplete"),
    ("L11", "list_foreign"),
    ("L12", "adopts_after_restart"),
    ("L13", "bootstrap_private"),
    ("L14", "distinct_identity_attempt"),
    ("L15", "fs_isolation_attempt"),
    ("L16", "peer_isolation_attempt"),
    ("L17", "private_listener_attempt"),
    ("L18", "resource_limits_attempt"),
    ("L19", "survives_restart"),
    ("L20", "start_failure_log"),
    ("L21", "events_resume"),
    ("L22", "remove_home_scope"),
    ("L23", "report_honest"),
    ("L24", "deadline_clean"),
];

/// How long a call that changes something may take.
const CALL: Duration = Duration::from_secs(60);
/// How long a session may take to get to a status.
const SETTLE: Duration = Duration::from_secs(60);

/// What a backend gives to the suite.
pub trait Subject: Send + Sync {
    /// A launcher of an installation. Two calls give two values over the
    /// same host, as a restart does.
    fn launcher(&self, installation: InstallationId) -> Arc<dyn DynLauncher>;
    /// Its entry in the configuration.
    fn backend(&self) -> Backend;
    /// The base of its presets.
    fn base(&self) -> String {
        "host".to_owned()
    }
    /// The accounts A and B of the attempts. Both have a home.
    fn accounts(&self) -> [PosixIdentity; 2];
    /// The users of A and B for one case. A backend can keep a home by its
    /// user and not by the account, so its subject remembers them.
    fn owners(&self) -> [UserId; 2] {
        [UserId::new(), UserId::new()]
    }
    /// The limits of an ordinary session. Without any, where the backend
    /// takes that.
    fn profile(&self) -> ResourceProfile {
        ResourceProfile {
            name: "none".into(),
            cpu: None,
            memory: None,
            processes: None,
        }
    }
    /// The time of the host.
    fn now(&self) -> Timestamp;
    /// The cases that this host cannot run, each with the reason. The report
    /// names them; they do not pass.
    fn cannot_run(&self) -> Vec<(&'static str, String)> {
        Vec::new()
    }
    /// Lets listings fail, or work again.
    fn break_listing(&self, broken: bool) -> BoxFuture<'_, Result<()>>;
    /// Lets the session leave children behind, one of them outside its
    /// process group.
    fn fork<'a>(&'a self, object: &'a ObjectRef) -> BoxFuture<'a, Result<()>>;
    /// How many processes of the session there are, whatever became of the
    /// object.
    fn processes<'a>(&'a self, object: &'a ObjectRef) -> BoxFuture<'a, Result<usize>>;
    /// Lets the main process say something and end by itself with this code.
    fn exit<'a>(&'a self, object: &'a ObjectRef, code: i32) -> BoxFuture<'a, Result<()>>;
    /// The launch token that is placed for an object.
    fn placed_token<'a>(&'a self, name: &'a ObjectName) -> BoxFuture<'a, Result<Option<String>>>;
    /// Writes a file into the home of an account.
    fn write_home<'a>(
        &'a self,
        account: &'a PosixIdentity,
        file: &'a str,
    ) -> BoxFuture<'a, Result<()>>;
    /// Whether the home has the file, and `None` without a home.
    fn home_has<'a>(
        &'a self,
        account: &'a PosixIdentity,
        file: &'a str,
    ) -> BoxFuture<'a, Result<Option<bool>>>;
    /// Lets the host report three events about an object, `exited` last.
    /// Only for a backend whose capabilities have events.
    fn make_events<'a>(&'a self, object: &'a ObjectRef) -> BoxFuture<'a, Result<()>> {
        let _ = object;
        Box::pin(async { Err(Error::unfinished("The events of this subject")) })
    }
    /// Makes the attempt against a protection on a session of A, with B as
    /// the other account. `true`: the attempt was held off.
    fn attempt<'a>(
        &'a self,
        protection: Protection,
        session: &'a ObjectRef,
    ) -> BoxFuture<'a, Result<bool>>;
    /// An object of A for L23 on a backend that refuses every launch.
    fn canary(&self, installation: InstallationId) -> BoxFuture<'_, Result<ObjectRef>> {
        let _ = installation;
        Box::pin(async {
            Err(Error::unfinished(
                "A canary for a backend that refuses launches",
            ))
        })
    }
}

/// How a case ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The backend does what the case says.
    Passed,
    /// The host cannot run it.
    NotRun(String),
    /// It does not, and why.
    Failed(String),
}

/// Every case with how it ended.
#[derive(Clone, Debug)]
pub struct Report(pub Vec<(&'static str, &'static str, Verdict)>);

impl Report {
    /// The cases that failed, with the reasons.
    #[must_use]
    pub fn failures(&self) -> Vec<(&'static str, &str)> {
        let failed = self.0.iter().filter_map(|(case, _, v)| match v {
            Verdict::Failed(why) => Some((*case, why.as_str())),
            _ => None,
        });
        failed.collect()
    }
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (case, name, verdict) in &self.0 {
            match verdict {
                Verdict::Passed => writeln!(f, "{case} {name}: passed")?,
                Verdict::NotRun(why) => writeln!(f, "{case} {name}: not run: {why}")?,
                Verdict::Failed(why) => writeln!(f, "{case} {name}: FAILED: {why}")?,
            }
        }
        Ok(())
    }
}

/// Runs every case, one after the other: some change the accounts.
pub async fn run_all(subject: &dyn Subject) -> Report {
    let mut results = Vec::new();
    for (case, name) in CASES {
        results.push((case, name, run(subject, case).await));
    }
    Report(results)
}

/// Runs one case and removes what it made.
pub async fn run(subject: &dyn Subject, case: &str) -> Verdict {
    if let Some((_, why)) = subject.cannot_run().into_iter().find(|(c, _)| *c == case) {
        return Verdict::NotRun(why);
    }
    let run = Run::new(subject);
    let done = match case {
        "L01" => run.capabilities_known().await,
        "L02" => run.validate_refuses_missing().await,
        "L03" => run.start_labels().await,
        "L04" => run.start_idempotent().await,
        "L05" => run.status_sequence().await,
        "L06" => run.stop_ends_all().await,
        "L07" => run.stop_delete_idempotent().await,
        "L08" => run.delete_keeps_home().await,
        "L09" => run.resume_new_generation().await,
        "L10" => run.list_incomplete().await,
        "L11" => run.list_foreign().await,
        "L12" => run.adopts_after_restart().await,
        "L13" => run.attempted(Protection::CredentialPrivacy).await,
        "L14" => run.attempted(Protection::DistinctIdentity).await,
        "L15" => run.attempted(Protection::FsIsolation).await,
        "L16" => run.attempted(Protection::PeerIsolation).await,
        "L17" => run.attempted(Protection::PrivateListener).await,
        "L18" => run.attempted(Protection::ResourceLimits).await,
        "L19" => run.attempted(Protection::SurvivesStudioRestart).await,
        "L20" => run.start_failure_log().await,
        "L21" => run.events_resume().await,
        "L22" => run.remove_home_scope().await,
        "L23" => run.report_honest().await,
        "L24" => run.deadline_clean().await,
        _ => Err("there is no such case".to_owned()),
    };
    let cleaned = run.clean().await;
    match done.and(cleaned) {
        Ok(()) => Verdict::Passed,
        Err(why) => Verdict::Failed(why),
    }
}

type Outcome<T = ()> = std::result::Result<T, String>;

/// Names the step at which a call failed.
trait Step<T> {
    fn step(self, what: &str) -> Outcome<T>;
}

impl<T> Step<T> for Result<T> {
    fn step(self, what: &str) -> Outcome<T> {
        self.map_err(|e| format!("{what}: {}: {} {:?}", e.code.as_str(), e.message, e.detail))
    }
}

fn expect(holds: bool, what: &str) -> Outcome {
    if holds { Ok(()) } else { Err(what.to_owned()) }
}

fn refused<T>(answer: Result<T>, code: ErrorCode, what: &str) -> Outcome {
    match answer {
        Ok(_) => Err(format!("{what} was accepted")),
        Err(e) if e.code == code => Ok(()),
        Err(e) => Err(format!(
            "{what} was refused with {} and not with {}",
            e.code.as_str(),
            code.as_str()
        )),
    }
}

fn deadline() -> Instant {
    Instant::now() + CALL
}

struct Run<'a> {
    subject: &'a dyn Subject,
    installation: InstallationId,
    launcher: Arc<dyn DynLauncher>,
    a: PosixIdentity,
    b: PosixIdentity,
    owners: [UserId; 2],
}

impl<'a> Run<'a> {
    fn new(subject: &'a dyn Subject) -> Self {
        let installation = InstallationId::new();
        let [a, b] = subject.accounts();
        Self {
            subject,
            installation,
            launcher: subject.launcher(installation),
            a,
            b,
            owners: subject.owners(),
        }
    }

    fn request(&self) -> Outcome<LaunchRequest> {
        let mut request = request(self.subject, self.installation).step("a request")?;
        request.owner = self.owners[0];
        Ok(request)
    }

    /// Prepares the home of A or B, as the server does before each start.
    async fn prepare(&self, account: usize) -> Result<crate::HomeReady> {
        let identity = [&self.a, &self.b][account].clone();
        self.launcher
            .prepare_home(self.owners[account], identity, HomeSpec::User, deadline())
            .await
    }

    fn material(request: &LaunchRequest) -> Outcome<BootstrapMaterial> {
        material(request).step("the material")
    }

    async fn start(&self, request: &LaunchRequest) -> Outcome<ObjectRef> {
        self.prepare(0).await.step("prepare_home")?;
        let object = self
            .launcher
            .start(request.clone(), Self::material(request)?, deadline())
            .await
            .step("start")?;
        expect(
            object.name == request.object_name && !object.nonce.is_empty(),
            "the reference has another name or no nonce",
        )?;
        Ok(object)
    }

    async fn running(&self, request: &LaunchRequest) -> Outcome<ObjectRef> {
        let object = self.start(request).await?;
        self.until(&object, "Running", |s| {
            matches!(s, ObjectStatus::Running { .. })
        })
        .await?;
        Ok(object)
    }

    async fn status(&self, object: &ObjectRef) -> Outcome<ObjectStatus> {
        self.launcher.status(object.clone()).await.step("status")
    }

    async fn until(
        &self,
        object: &ObjectRef,
        wanted: &str,
        found: impl Fn(&ObjectStatus) -> bool,
    ) -> Outcome<ObjectStatus> {
        let end = Instant::now() + SETTLE;
        loop {
            let status = self.status(object).await?;
            if found(&status) {
                return Ok(status);
            }
            if Instant::now() > end {
                return Err(format!("the status stayed {status:?} and not {wanted}"));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn list(&self) -> Outcome<Listing> {
        let listing = self.launcher.list(ListScope::Studio).await.step("list")?;
        expect(listing.complete, "the listing is not complete")?;
        Ok(listing)
    }

    async fn capabilities(&self) -> Outcome<Capabilities> {
        let answer = self.launcher.capabilities().await.step("capabilities")?;
        answer.check().step("capabilities")?;
        Ok(answer)
    }

    async fn stop(&self, object: &ObjectRef) -> Outcome {
        self.launcher
            .stop(object.clone(), Duration::from_secs(5), deadline())
            .await
            .step("stop")
    }

    async fn delete(&self, object: &ObjectRef) -> Outcome {
        self.launcher
            .delete(object.clone(), deadline())
            .await
            .step("delete")
    }

    async fn clean(&self) -> Outcome {
        for object in self.list().await?.objects {
            self.delete(&object.reference).await?;
        }
        expect(
            self.list().await?.objects.is_empty(),
            "an object is left after its removal",
        )
    }

    async fn capabilities_known(&self) -> Outcome {
        let first = self.capabilities().await?;
        let second = self.capabilities().await?;
        expect(
            first.protections.keys().eq(Protection::ALL.iter())
                && second.protections.keys().eq(Protection::ALL.iter()),
            "the answer does not name the nine protections",
        )?;
        expect(
            first.kind == self.launcher.kind() && first.kind == self.subject.backend().kind,
            "the answer names another kind",
        )
    }

    async fn validate_refuses_missing(&self) -> Outcome {
        let mut request = self.request()?;
        let answer = self.capabilities().await?;
        let missing = answer.protections.iter().find(|(_, p)| !p.is_met());
        // No backend provides a protection that nobody has heard of.
        let name = missing.map_or("a_protection_of_nobody", |(p, _)| p.as_str());
        request.requirements = vec![name.to_owned()];
        self.refuses(&request, name).await
    }

    /// `validate` and `start` refuse a request, name a protection, and
    /// nothing is there afterwards.
    async fn refuses(&self, request: &LaunchRequest, protection: &str) -> Outcome {
        let code = ErrorCode::LauncherProtectionMissing;
        let answer = self.launcher.validate(request.clone()).await;
        let named = matches!(&answer, Err(e) if e.message.contains(protection));
        refused(answer, code, &format!("a launch that needs {protection}"))?;
        expect(
            named,
            &format!("the refusal does not name the protection {protection}"),
        )?;
        let start = self
            .launcher
            .start(request.clone(), Self::material(request)?, deadline())
            .await;
        refused(start, code, &format!("a start that needs {protection}"))?;
        expect(
            self.list().await?.objects.is_empty(),
            "a refused launch left an object",
        )
    }

    async fn start_labels(&self) -> Outcome {
        let request = self.request()?;
        let object = self.start(&request).await?;
        let listing = self.list().await?;
        let [listed] = listing.objects.as_slice() else {
            return Err(format!(
                "{} objects are listed and not 1",
                listing.objects.len()
            ));
        };
        expect(listed.reference == object, "the listing has another object")?;
        expect(
            listed.installation_id == self.installation
                && listed.session_id == request.session_id
                && listed.generation == request.generation,
            "the labels are not those of the request",
        )?;
        let scope = |session_id| ListScope::Session { session_id };
        let own = self
            .launcher
            .list(scope(request.session_id))
            .await
            .step("list of the session")?;
        let other = self
            .launcher
            .list(scope(SessionId::new()))
            .await
            .step("list of another session")?;
        expect(
            own.objects.len() == 1 && other.objects.is_empty(),
            "the listing of one session is not that of the session",
        )
    }

    async fn start_idempotent(&self) -> Outcome {
        let request = self.request()?;
        let start = async |r: &LaunchRequest| {
            let material = Self::material(r)?;
            let token = material.launch_token.expose().to_owned();
            Ok::<_, String>((
                token,
                self.launcher.start(r.clone(), material, deadline()).await,
            ))
        };
        let deliver = async |r: &LaunchRequest| {
            let material = Self::material(r)?;
            let token = material.launch_token.expose().to_owned();
            self.launcher
                .agent_bootstrap(r.object_name.clone(), material, deadline())
                .await
                .step("agent_bootstrap")?;
            Ok::<_, String>(token)
        };
        // Material may come before there is an object.
        deliver(&request).await?;
        self.prepare(0).await.step("prepare_home")?;
        let (one, two) = tokio::join!(start(&request), start(&request));
        let (one, two) = (one?.1.step("start")?, two?.1.step("start beside it")?);
        expect(one == two, "two starts at once gave two objects")?;
        self.until(&one, "Running", |s| {
            matches!(s, ObjectStatus::Running { .. })
        })
        .await?;
        let (token, again) = start(&request).await?;
        expect(
            again.step("start again")? == one,
            "a repeated start gave another object",
        )?;
        let placed = self
            .subject
            .placed_token(&request.object_name)
            .await
            .step("the material")?;
        expect(
            placed.as_ref() == Some(&token),
            "a repeated start did not replace the material",
        )?;
        let token = deliver(&request).await?;
        let placed = self
            .subject
            .placed_token(&request.object_name)
            .await
            .step("the material")?;
        expect(
            placed.as_ref() == Some(&token),
            "agent_bootstrap did not replace the material",
        )?;

        // The mark tells whose start made it. An object without one cannot be
        // made here through the contract.
        let listed = self.list().await?.objects;
        expect(
            listed.first().and_then(|o| o.start_mark.as_ref()) == Some(&request.start_mark),
            "the listing does not give the start mark",
        )?;
        let unchanged = async |what: &str| {
            let placed = self
                .subject
                .placed_token(&request.object_name)
                .await
                .step("the material")?;
            expect(
                placed.as_ref() == Some(&token),
                &format!("{what} replaced the material"),
            )?;
            let status = self.status(&one).await?;
            expect(
                matches!(status, ObjectStatus::Running { .. }),
                &format!("{what} touched the object: {status:?}"),
            )
        };
        let mut later = request.clone();
        later.start_mark = StartMark::random().step("a mark")?;
        refused(
            start(&later).await?.1,
            ErrorCode::LauncherObjectConflict,
            "an object of another start",
        )?;
        unchanged("a start against an object of another start").await?;
        let mut other = request.clone();
        other.session_id = SessionId::new();
        other.labels.session_id = other.session_id;
        refused(
            start(&other).await?.1,
            ErrorCode::LauncherObjectConflict,
            "an object of another session",
        )?;
        unchanged("a start against an object of another session").await?;
        expect(
            self.list().await?.objects.len() == 1,
            "there is not one object",
        )
    }

    async fn status_sequence(&self) -> Outcome {
        let request = self.request()?;
        let unknown = ObjectRef {
            backend: self.subject.backend().name,
            name: request.object_name.clone(),
            nonce: String::new(),
        };
        expect(
            self.status(&unknown).await? == ObjectStatus::Absent,
            "an object that was never made is not Absent",
        )?;
        let object = self.start(&request).await?;
        expect(
            matches!(
                self.status(&object).await?,
                ObjectStatus::Creating | ObjectStatus::Running { .. }
            ),
            "a started object is neither Creating nor Running",
        )?;
        self.until(&unknown, "Running by its name", |s| {
            matches!(s, ObjectStatus::Running { .. })
        })
        .await?;
        let other = ObjectRef {
            nonce: other_nonce(&object.nonce),
            ..object.clone()
        };
        expect(
            self.status(&other).await? == ObjectStatus::Absent,
            "another incarnation is not Absent",
        )?;
        self.subject.exit(&object, 7).await.step("the exit")?;
        let ended = self
            .until(&object, "Exited", |s| {
                matches!(s, ObjectStatus::Exited { .. })
            })
            .await?;
        expect(
            matches!(
                ended,
                ObjectStatus::Exited {
                    code: Some(7),
                    signal: None,
                    ..
                }
            ),
            &format!("the end is reported as {ended:?}"),
        )
    }

    /// Whether the attempt of a protection can be made on a session. Where
    /// the backend says that it does not provide it, a launch that needs it
    /// is refused instead (rule 4).
    async fn provides(&self, protection: Protection) -> Outcome<bool> {
        let state = self
            .capabilities()
            .await?
            .protections
            .remove(&protection)
            .ok_or("the protection is not reported")?;
        if state.is_met() {
            return Ok(true);
        }
        let mut request = self.request()?;
        request.requirements = vec![protection.as_str().to_owned()];
        // Another baseline protection that is missing may be named first.
        refused(
            self.launcher.validate(request).await,
            ErrorCode::LauncherProtectionMissing,
            &format!("a launch that needs {protection}"),
        )?;
        expect(
            self.list().await?.objects.is_empty(),
            "a refused launch left an object",
        )?;
        Ok(false)
    }

    async fn stop_ends_all(&self) -> Outcome {
        if !self.provides(Protection::ProcessCleanup).await? {
            return Ok(());
        }
        let object = self.running(&self.request()?).await?;
        self.stopped_whole(&object).await
    }

    async fn stopped_whole(&self, object: &ObjectRef) -> Outcome {
        self.subject.fork(object).await.step("the children")?;
        let before = self
            .subject
            .processes(object)
            .await
            .step("the process list")?;
        expect(before >= 3, "the session has no children to end")?;
        self.stop(object).await?;
        let left = self
            .subject
            .processes(object)
            .await
            .step("the process list")?;
        expect(
            left == 0,
            &format!("process_cleanup: {left} processes are left after a stop"),
        )?;
        // Its unit is gone, so no list names it any more.
        self.delete(object).await
    }

    async fn stop_delete_idempotent(&self) -> Outcome {
        let object = self.running(&self.request()?).await?;
        let nameless = ObjectRef {
            nonce: String::new(),
            ..object.clone()
        };
        refused(
            self.launcher
                .stop(nameless.clone(), Duration::ZERO, deadline())
                .await,
            ErrorCode::LauncherStopFailed,
            "a stop without a nonce",
        )?;
        refused(
            self.launcher.delete(nameless, deadline()).await,
            ErrorCode::LauncherStopFailed,
            "a removal without a nonce",
        )?;
        let other = ObjectRef {
            nonce: other_nonce(&object.nonce),
            ..object.clone()
        };
        self.stop(&other).await?;
        self.delete(&other).await?;
        expect(
            matches!(self.status(&object).await?, ObjectStatus::Running { .. }),
            "another incarnation was touched",
        )?;
        self.stop(&object).await?;
        self.stop(&object).await?;
        self.delete(&object).await?;
        expect(
            self.status(&object).await? == ObjectStatus::Absent,
            "a removed object is not Absent",
        )?;
        self.delete(&object).await?;
        self.stop(&object).await
    }

    async fn delete_keeps_home(&self) -> Outcome {
        let ready = self.prepare(0).await.step("prepare_home")?;
        expect(ready.path == self.a.home, "the home is another directory")?;
        let request = self.request()?;
        let file = format!("conformance-{}", request.handle);
        self.subject
            .write_home(&self.a, &file)
            .await
            .step("the file in the home")?;
        let object = self.running(&request).await?;
        // A running object is forced, and its home stays all the same.
        self.delete(&object).await?;
        self.has(&self.a, &file, Some(true), "after a removal")
            .await?;
        let again = self.prepare(0).await.step("prepare_home again")?;
        expect(
            again.created_by == crate::HomeCreator::Existing,
            "a home that exists was made",
        )?;
        self.has(&self.a, &file, Some(true), "after prepare_home")
            .await
    }

    async fn has(
        &self,
        account: &PosixIdentity,
        file: &str,
        wanted: Option<bool>,
        when: &str,
    ) -> Outcome {
        let found = self
            .subject
            .home_has(account, file)
            .await
            .step("the home")?;
        expect(
            found == wanted,
            &format!(
                "{when} the home of {} is {found:?} and not {wanted:?}",
                account.name
            ),
        )
    }

    async fn resume_new_generation(&self) -> Outcome {
        let first = self.request()?;
        let file = format!("conformance-{}", first.handle);
        let one = self.running(&first).await?;
        self.subject
            .write_home(&self.a, &file)
            .await
            .step("the file in the home")?;
        self.stop(&one).await?;
        self.delete(&one).await?;
        let mut second = first.clone();
        second.generation = 2;
        second.labels.generation = 2;
        second.object_name = first.handle.object_name(2);
        second.start_mark = StartMark::random().step("a mark")?;
        let two = self.running(&second).await?;
        expect(
            two.name != one.name && two.nonce != one.nonce,
            "the second generation has the name or the nonce of the first",
        )?;
        self.has(&self.a, &file, Some(true), "after a resume")
            .await?;
        expect(
            self.status(&one).await? == ObjectStatus::Absent,
            "the first generation is back",
        )?;
        let listed = self.list().await?.objects;
        expect(
            listed.len() == 1 && listed[0].generation == 2,
            "the listing does not hold the second generation alone",
        )
    }

    async fn list_incomplete(&self) -> Outcome {
        let object = self.running(&self.request()?).await?;
        self.subject
            .break_listing(true)
            .await
            .step("breaking the listing")?;
        let broken = self.launcher.list(ListScope::Studio).await;
        let status = self.status(&object).await;
        self.subject
            .break_listing(false)
            .await
            .step("mending the listing")?;
        match broken {
            Ok(listing) => expect(
                !listing.complete,
                "a listing that failed part-way is marked complete",
            )?,
            Err(e) => expect(
                e.code == ErrorCode::LauncherUnavailable,
                "a listing that failed has another code than launcher.unavailable",
            )?,
        }
        expect(
            status? != ObjectStatus::Absent,
            "an object that nobody could ask for is Absent",
        )?;
        let end = Instant::now() + SETTLE;
        while self.launcher.list(ListScope::Studio).await.is_err() && Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        expect(
            self.list().await?.objects.len() == 1,
            "the listing does not come back",
        )
    }

    async fn list_foreign(&self) -> Outcome {
        let foreign = Run::new(self.subject);
        let before = self.list().await?.foreign;
        let theirs = foreign.running(&foreign.request()?).await?;
        let done = async {
            let listing = self.list().await?;
            expect(
                listing.objects.is_empty(),
                "an object of another installation is listed",
            )?;
            expect(
                listing.foreign == before + 1,
                &format!("{} foreign objects are counted", listing.foreign - before),
            )?;
            let ours = self.running(&self.request()?).await?;
            self.stop(&ours).await?;
            self.delete(&ours).await?;
            expect(
                matches!(foreign.status(&theirs).await?, ObjectStatus::Running { .. }),
                "an object of another installation was touched",
            )
        }
        .await;
        done.and(foreign.clean().await)
    }

    async fn adopts_after_restart(&self) -> Outcome {
        let request = self.request()?;
        let object = {
            let first = Run {
                launcher: self.subject.launcher(self.installation),
                a: self.a.clone(),
                b: self.b.clone(),
                ..*self
            };
            first.running(&request).await?
        };
        let next = Run {
            launcher: self.subject.launcher(self.installation),
            a: self.a.clone(),
            b: self.b.clone(),
            ..*self
        };
        let listed = next.list().await?.objects;
        expect(
            listed.len() == 1 && listed[0].reference == object,
            "a new launcher does not list the object",
        )?;
        expect(
            matches!(next.status(&object).await?, ObjectStatus::Running { .. }),
            "a new launcher does not see the object running",
        )
    }

    /// The smallest profile with every limit set.
    fn limited(&self) -> Outcome<LaunchRequest> {
        let mut request = self.request()?;
        request.profile = ResourceProfile {
            name: "smallest".into(),
            cpu: Cpu::parse("0.5"),
            memory: Some(Size::mib(64)),
            processes: Some(64),
        };
        Ok(request)
    }

    async fn attempted(&self, protection: Protection) -> Outcome {
        if !self.provides(protection).await? {
            return Ok(());
        }
        let request = if protection == Protection::ResourceLimits {
            self.limited()?
        } else {
            self.request()?
        };
        let object = self.running(&request).await?;
        let held = self.subject.attempt(protection, &object).await;
        expect(
            held.step(protection.as_str())?,
            &format!("{protection}: the attempt was not held off"),
        )?;
        if protection == Protection::SurvivesStudioRestart {
            let status = self.status(&object).await?;
            expect(
                matches!(status, ObjectStatus::Running { .. }),
                &format!("{protection}: the object is {status:?} after a restart"),
            )?;
        }
        Ok(())
    }

    async fn start_failure_log(&self) -> Outcome {
        let object = self.start(&self.request()?).await?;
        self.subject.exit(&object, 3).await.step("the exit")?;
        self.until(&object, "Exited", |s| {
            matches!(s, ObjectStatus::Exited { code: Some(3), .. })
        })
        .await?;
        let mut logs = self
            .launcher
            .logs(object.clone(), LogQuery::default())
            .await
            .step("logs")?;
        let mut bytes = 0;
        while let Some(chunk) = logs.next().await {
            bytes += chunk.step("a piece of the log")?.bytes.len();
        }
        expect(bytes > 0, "the log of a failed start is empty")?;
        self.delete(&object).await?;
        let mut gone = self
            .launcher
            .logs(object, LogQuery::default())
            .await
            .step("logs of a removed object")?;
        expect(
            gone.next().await.is_none(),
            "a removed object still has a log",
        )
    }

    async fn events_resume(&self) -> Outcome {
        let mut stream = self.launcher.events(None).await.step("events")?;
        if !self.capabilities().await?.events {
            let first = tokio::time::timeout(Duration::from_secs(1), stream.next()).await;
            return expect(
                matches!(first, Ok(None)),
                "a backend without events yields one or does not end",
            );
        }
        let object = self.running(&self.request()?).await?;
        self.subject
            .make_events(&object)
            .await
            .step("making events")?;
        let one = next_event(stream.as_mut()).await?;
        drop(stream);
        // Resumed twice from one place: both times the same events follow.
        let mut runs = Vec::new();
        for _ in 0..2 {
            let mut all = self
                .launcher
                .events(Some(one.cursor.clone()))
                .await
                .step("events after a cursor")?;
            let mut seen = Vec::new();
            loop {
                let event = next_event(all.as_mut()).await?;
                let last = event.kind == LauncherEventKind::Exited && event.object == object;
                seen.push(event);
                if last {
                    break;
                }
            }
            runs.push(seen);
        }
        let repeats = runs[0].iter().filter(|e| **e == one).count();
        expect(repeats <= 1, "a resumed stream repeats more than one event")?;
        expect(runs[0] == runs[1], "two resumed streams differ")?;
        let mine = runs[0]
            .iter()
            .chain([&one])
            .filter(|e| e.object == object)
            .count();
        expect(
            mine - repeats == 3,
            &format!("{} of three events came", mine - repeats),
        )
    }

    async fn remove_home_scope(&self) -> Outcome {
        for (at, account) in [&self.a, &self.b].into_iter().enumerate() {
            self.prepare(at).await.step("prepare_home")?;
            self.subject
                .write_home(account, "conformance-home")
                .await
                .step("the file in the home")?;
        }
        let authority = |account: &PosixIdentity, owner: UserId| {
            HomeRemovalAuthority::for_deleted_user(
                account,
                owner,
                RequestId::new(),
                self.subject.now(),
            )
        };
        let forged = self
            .launcher
            .remove_home(
                self.a.clone(),
                authority(&self.b, self.owners[1]),
                deadline(),
            )
            .await;
        refused(
            forged,
            ErrorCode::AccessDenied,
            "an authority of another account",
        )?;
        self.has(
            &self.a,
            "conformance-home",
            Some(true),
            "after a forged authority",
        )
        .await?;
        self.launcher
            .remove_home(
                self.a.clone(),
                authority(&self.a, self.owners[0]),
                deadline(),
            )
            .await
            .step("remove_home")?;
        self.has(&self.a, "conformance-home", None, "after its removal")
            .await?;
        self.has(
            &self.b,
            "conformance-home",
            Some(true),
            "after the removal of another",
        )
        .await?;
        let ready = self.prepare(0).await;
        ready.step("prepare_home after the removal").map(drop)
    }

    async fn report_honest(&self) -> Outcome {
        let mut answer = self.capabilities().await?;
        let unseen: Vec<Protection> = answer
            .protections
            .iter()
            .filter(|(_, p)| p.detail.starts_with("not shown") && !p.is_met())
            .map(|(name, _)| *name)
            .collect();
        if !unseen.is_empty() {
            self.launcher
                .check(Instant::now() + Duration::from_secs(120))
                .await
                .step("check")?;
            answer = self.capabilities().await?;
        }
        let object =
            match self.running(&self.limited()?).await {
                Ok(object) => object,
                Err(refusal) => self.subject.canary(self.installation).await.map_err(|_| {
                    format!("no launch is possible and there is no canary: {refusal}")
                })?,
            };
        let mut wrong = Vec::new();
        for (name, state) in &answer.protections {
            // No attempt exists for the network, and the stop comes last.
            if matches!(name, Protection::NetworkPolicy | Protection::ProcessCleanup) {
                continue;
            }
            let held = self
                .subject
                .attempt(*name, &object)
                .await
                .step(name.as_str())?;
            wrong.extend(judge(*name, state, held, unseen.contains(name)));
        }
        let cleaned = self.stopped_whole(&object).await.is_ok();
        let name = Protection::ProcessCleanup;
        wrong.extend(judge(
            name,
            &answer.protections[&name],
            cleaned,
            unseen.contains(&name),
        ));
        expect(wrong.is_empty(), &wrong.join("; "))
    }

    async fn deadline_clean(&self) -> Outcome {
        let request = self.request()?;
        let late = self
            .launcher
            .start(request.clone(), Self::material(&request)?, Instant::now())
            .await;
        expect(
            matches!(&late, Err(e) if e.code == ErrorCode::LauncherStartFailed
                && e.detail.get("deadline") == Some(&true.into())),
            &format!("a start after its deadline ended with {late:?}"),
        )?;
        self.seen_or_nothing(&request).await?;
        // The caller goes away in the middle of the call.
        let start = self
            .launcher
            .start(request.clone(), Self::material(&request)?, deadline());
        let _ = tokio::time::timeout(Duration::from_millis(5), start).await;
        self.seen_or_nothing(&request).await?;
        // The same start again finds or makes the one object.
        let object = self.start(&request).await?;
        let listed = self.list().await?.objects;
        expect(
            listed.len() == 1 && listed[0].reference == object,
            "the object of a repeated start is not the one that is listed",
        )
    }

    /// Whatever has the name is listed too.
    async fn seen_or_nothing(&self, request: &LaunchRequest) -> Outcome {
        let by_name = ObjectRef {
            backend: self.subject.backend().name,
            name: request.object_name.clone(),
            nonce: String::new(),
        };
        // Status first: what appears between the calls is in the listing.
        let status = self.status(&by_name).await?;
        let listed = self.list().await?.objects;
        expect(
            status == ObjectStatus::Absent
                || listed.iter().any(|o| o.reference.name == by_name.name),
            &format!("an object is {status:?} and not listed"),
        )
    }
}

/// A request for a new session of A, without a limit.
pub fn request(subject: &dyn Subject, installation: InstallationId) -> Result<LaunchRequest> {
    let [a, _] = subject.accounts();
    let handle = Handle::random()?;
    let session_id = SessionId::new();
    let target = Listen::Socket(
        openseat_studio_types::names::session_runtime_dir(&handle.object_name(1))
            .join(openseat_studio_types::names::PRODUCT_SOCKET),
    );
    Ok(LaunchRequest {
        session_id,
        generation: 1,
        object_name: handle.object_name(1),
        start_mark: StartMark::random()?,
        owner: UserId::new(),
        identity: a.clone(),
        base: subject.base(),
        plan: Plan {
            command: vec!["/bin/sleep".into(), "infinity".into()],
            env: BTreeMap::new(),
            cwd: a.home.clone(),
            listen: target.clone(),
            base_path: String::new(),
            readiness: Readiness {
                kind: ReadinessKind::Http,
                target,
                path: "/".into(),
                interval: Span::secs(1),
                timeout: Span::secs(30),
            },
            files: Vec::new(),
            stop_signal: "SIGTERM".into(),
            stop_grace: Span::secs(5),
            bridge: None,
            busy_probe: None,
            session_host: format!("{handle}.studio.example.com"),
            start_hooks: Vec::new(),
        },
        profile: subject.profile(),
        home: HomeSpec::User,
        labels: Labels {
            installation_id: installation,
            session_id,
            generation: 1,
        },
        network: NetworkRule::Default,
        needs_shell: false,
        container_ids: None,
        requirements: Vec::new(),
        handle,
    })
}

/// New material for it.
pub fn material(request: &LaunchRequest) -> Result<BootstrapMaterial> {
    Ok(BootstrapMaterial {
        launch_token: AgentSecretKind::Launch.random()?,
        server_address: "/run/openseat-studio/agent/agent.sock".into(),
        trust_anchor: String::new(),
        session_id: request.session_id,
        generation: request.generation,
        handle: request.handle.clone(),
    })
}

/// Compares what is reported with what the attempt showed (rule 3).
fn judge(
    name: Protection,
    state: &crate::ProtectionState,
    held: bool,
    was_unseen: bool,
) -> Option<String> {
    let says = state.established;
    let wrong = match says {
        Established::Tested | Established::Derived => !held,
        Established::Partial => state.detail.is_empty(),
        Established::Missing => held || state.detail.starts_with("not shown"),
    };
    // What the canary showed is tested or not provided, and nothing between.
    let wrong = wrong || (was_unseen && held && says != Established::Tested);
    wrong.then(|| {
        let shown = if held { "held off" } else { "not held off" };
        format!("{name} is reported {says} and its attempt was {shown}")
    })
}

async fn next_event(stream: &mut dyn Source<LauncherEvent>) -> Outcome<LauncherEvent> {
    match tokio::time::timeout(SETTLE, stream.next()).await {
        Ok(Some(event)) => event.step("an event"),
        Ok(None) => Err("the stream of events ended".into()),
        Err(_) => Err("no event came".into()),
    }
}

/// The entry of a backend for tests.
#[must_use]
pub fn test_backend(name: &str, kind: BackendKind) -> Backend {
    Backend {
        name: name.to_owned(),
        kind,
        default: true,
        allow_users: Vec::new(),
        allow_groups: Vec::new(),
        allow_roles: Vec::new(),
        start_timeout: None,
        canary_users: None,
        canary_evidence_max_age: None,
        identity_mode: IdentityMode::Directory,
        external: None,
        kubernetes: None,
    }
}

/// A nonce of the same form that no object has. What a nonce looks like is a
/// matter of the backend.
fn other_nonce(nonce: &str) -> String {
    let (first, rest) = nonce.split_at(1);
    format!("{}{rest}", if first == "a" { "b" } else { "a" })
}
