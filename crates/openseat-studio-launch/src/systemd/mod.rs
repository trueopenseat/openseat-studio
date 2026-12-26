//! Sessions as systemd units of the person's own account (part 31). The root
//! helper starts them; this side has no right that the server has not.
//!
//! The unit has `Type=exec`: the call that starts a unit only queues a job,
//! and a start is a start once the unit has left `activating`.

mod check;
mod client;
pub(crate) mod logs;
mod protections;

pub use client::HelperClient;

use crate::*;
use openseat_studio_types::config::Backend;
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::helper::{self, Evidence};
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::{Account, PosixIdentity};
use openseat_studio_types::names;
use openseat_studio_types::time::{Clock, SystemClock};
use openseat_studio_types::units;
use protections::Judged;
use std::time::{Duration, Instant};

/// The time for a question that changes nothing.
const QUESTION: Duration = Duration::from_secs(12);
/// More than any evidence file has.
const MAX_EVIDENCE: u64 = 1024 * 1024;

/// The backend of the kind `systemd`.
pub struct SystemdLauncher {
    backend: Backend,
    pub(crate) installation: InstallationId,
    pub(crate) helper: HelperClient,
    agent_socket: PathBuf,
    evidence_file: PathBuf,
    /// Set where this is the common part of a backend with containers.
    pub(crate) container_mode: Option<ContainerMode>,
}

pub(crate) fn soon() -> Instant {
    Instant::now() + QUESTION
}

/// The answer of a call must be about the account that the session is for.
pub(crate) fn same_account(identity: &PosixIdentity, found: &Account) -> Result<()> {
    if identity.account() == *found {
        Ok(())
    } else {
        Err(Error::of(ErrorCode::IdentityChanged))
    }
}

pub(crate) fn bootstrap(material: BootstrapMaterial) -> helper::Bootstrap {
    helper::Bootstrap {
        launch_token: material.launch_token,
        server_address: material.server_address,
        trust_anchor: material.trust_anchor,
        handle: material.handle,
    }
}

impl SystemdLauncher {
    /// A backend that asks this helper. The agents dial the socket.
    #[must_use]
    pub fn new(
        backend: Backend,
        installation: InstallationId,
        helper: HelperClient,
        agent_socket: PathBuf,
    ) -> Self {
        Self {
            evidence_file: names::evidence_file(&backend.name),
            backend,
            installation,
            helper,
            agent_socket,
            container_mode: None,
        }
    }

    pub(crate) fn name(&self) -> String {
        self.backend.name.clone()
    }

    pub(crate) async fn judged(&self) -> Result<Judged> {
        // With the accounts Podman would be asked too, which is for `check`.
        let accounts = self.backend.canary_users.clone();
        let accounts = accounts.filter(|_| self.container_mode.is_none()).unzip();
        let ask = helper::CheckHost {
            backend: self.name(),
            canary_user_a: accounts.0,
            canary_user_b: accounts.1,
            container_mode: self.container_mode,
        };
        let facts = self
            .helper
            .call(ask, soon(), ErrorCode::LauncherUnavailable)
            .await?;
        protections::judge(
            &self.backend.name,
            self.backend.kind,
            &facts,
            self.evidence().await.as_ref(),
            self.backend.canary_evidence_max_age,
            SystemClock.now(),
        )
    }

    /// What the canary showed. A file that cannot be read shows nothing.
    async fn evidence(&self) -> Option<Evidence> {
        use tokio::io::AsyncReadExt;
        let file = tokio::fs::File::open(&self.evidence_file).await.ok()?;
        let mut text = Vec::new();
        file.take(MAX_EVIDENCE).read_to_end(&mut text).await.ok()?;
        serde_json::from_slice(&text)
            .inspect_err(|_| tracing::warn!("the evidence of the canary cannot be read"))
            .ok()
    }

    fn admissible(request: &LaunchRequest) -> Result<()> {
        request.plan.check()?;
        if request.container_ids.is_some() {
            return Err(Error::new(
                ErrorCode::LauncherStartFailed,
                "A session of this backend has the ids of the account and no others.",
            ));
        }
        Ok(())
    }

    async fn end(&self, object: ObjectRef, deadline: Instant) -> Result<()> {
        let ask = helper::DeleteSession {
            backend: self.name(),
            generation: object.name.generation(),
            object_name: object.name,
            nonce: object.nonce,
        };
        let code = ErrorCode::LauncherStopFailed;
        self.helper.call(ask, deadline, code).await.map(drop)
    }
}

impl Launcher for SystemdLauncher {
    fn kind(&self) -> BackendKind {
        BackendKind::Systemd
    }

    async fn capabilities(&self) -> Result<Capabilities> {
        Ok(self.judged().await?.capabilities)
    }

    async fn check(&self, deadline: Instant) -> Result<CheckReport> {
        Ok(self.probes(deadline).await)
    }

    async fn validate(&self, request: LaunchRequest) -> Result<Validation> {
        Self::admissible(&request)?;
        self.judged().await?.admit(&self.backend.name, &request)
    }

    async fn prepare_home(
        &self,
        _: UserId,
        identity: PosixIdentity,
        home: HomeSpec,
        deadline: Instant,
    ) -> Result<HomeReady> {
        let ask = helper::PrepareHome {
            backend: self.name(),
            user_name: identity.name.clone(),
            home,
        };
        let code = ErrorCode::LauncherStartFailed;
        let ready = self.helper.call(ask, deadline, code).await?;
        same_account(&identity, &ready.account)?;
        Ok(HomeReady {
            path: ready.path,
            created_by: if ready.created {
                HomeCreator::Launcher
            } else {
                HomeCreator::Existing
            },
        })
    }

    async fn agent_bootstrap(
        &self,
        object: ObjectName,
        material: BootstrapMaterial,
        deadline: Instant,
    ) -> Result<Delivered> {
        let generation = material.generation;
        let ask = helper::PlaceBootstrap {
            backend: self.name(),
            session_id: material.session_id,
            generation,
            object_name: object.clone(),
            bootstrap: bootstrap(material),
        };
        let code = ErrorCode::LauncherStartFailed;
        // `absent` is no fault: without a unit there is no place for the
        // material, and the start that follows brings it.
        self.helper.call(ask, deadline, code).await?;
        Ok(Delivered {
            object_name: object,
            generation,
            at: SystemClock.now(),
        })
    }

    async fn start(
        &self,
        request: LaunchRequest,
        material: BootstrapMaterial,
        deadline: Instant,
    ) -> Result<ObjectRef> {
        let code = ErrorCode::LauncherStartFailed;
        if Instant::now() >= deadline {
            return Err(deadline_passed(code));
        }
        Self::admissible(&request)?;
        self.judged().await?.admit(&self.backend.name, &request)?;
        let ask = helper::StartSession {
            backend: self.name(),
            session_id: request.session_id,
            generation: request.generation,
            object_name: request.object_name,
            user_name: request.identity.name.clone(),
            profile: (&request.profile).into(),
            labels: request.labels,
            needs_shell: request.needs_shell,
            network: request.network,
            start_mark: request.start_mark,
            bootstrap: bootstrap(material),
        };
        let started = self.helper.call(ask, deadline, code).await?;
        if let Err(changed) = same_account(&request.identity, &started.account) {
            // It runs as somebody else than was asked for.
            let limit = Instant::now() + Duration::from_secs(42);
            if let Err(e) = self.end(started.object, limit).await {
                tracing::error!(code = e.code.as_str(), "a unit of a changed account stays");
            }
            return Err(changed);
        }
        Ok(started.object)
    }

    async fn stop(&self, object: ObjectRef, grace: Duration, deadline: Instant) -> Result<()> {
        object.require_nonce()?;
        let ask = helper::StopSession {
            backend: self.name(),
            generation: object.name.generation(),
            object_name: object.name,
            nonce: object.nonce,
            // Whole seconds, and never less than was asked for.
            grace: units::Duration::secs(grace.as_millis().div_ceil(1000).min(30) as u64),
        };
        let code = ErrorCode::LauncherStopFailed;
        self.helper.call(ask, deadline, code).await.map(drop)
    }

    async fn delete(&self, object: ObjectRef, deadline: Instant) -> Result<()> {
        object.require_nonce()?;
        self.end(object, deadline).await
    }

    async fn list(&self, scope: ListScope) -> Result<Listing> {
        let ask = helper::ListSessions {
            backend: self.name(),
            installation_id: self.installation,
        };
        let code = ErrorCode::LauncherUnavailable;
        let mut listing = self.helper.call(ask, soon(), code).await?;
        if let ListScope::Session { session_id } = scope {
            listing.objects.retain(|o| o.session_id == session_id);
        }
        Ok(listing)
    }

    async fn status(&self, object: ObjectRef) -> Result<ObjectStatus> {
        let answer = self.helper.status(None, object).await;
        // What cannot be asked is not known. It is never absent.
        Ok(match answer {
            Ok(status) => status,
            Err(e) => ObjectStatus::Unknown { why: e.message },
        })
    }

    async fn logs(&self, object: ObjectRef, query: LogQuery) -> Result<Box<dyn Source<LogChunk>>> {
        let pages = logs::Pages::open(self.helper.clone(), None, object, query).await?;
        Ok(Box::new(pages))
    }

    /// systemd reports no events to the helper; the listing tells everything.
    async fn events(&self, _cursor: Option<String>) -> Result<Box<dyn Source<LauncherEvent>>> {
        struct Nothing;
        impl Source<LauncherEvent> for Nothing {
            fn next(&mut self) -> BoxFuture<'_, Option<Result<LauncherEvent>>> {
                Box::pin(async { None })
            }
        }
        Ok(Box::new(Nothing))
    }

    async fn remove_home(
        &self,
        identity: PosixIdentity,
        authority: HomeRemovalAuthority,
        deadline: Instant,
    ) -> Result<()> {
        authority.check(&identity)?;
        let ask = helper::RemoveHome {
            backend: self.name(),
            user_name: identity.name,
            authority: helper::Authority {
                uid: authority.uid(),
                name: authority.name().to_owned(),
                request_id: authority.request_id(),
                issued_at: authority.issued_at(),
            },
        };
        let code = ErrorCode::LauncherUnavailable;
        self.helper.call(ask, deadline, code).await.map(drop)
    }
}

#[cfg(all(test, feature = "test-support"))]
pub(crate) mod tests {
    use super::*;
    use crate::conformance;
    use crate::fake::tests::FakeSubject;
    use openseat_studio_types::Timestamp;
    use openseat_studio_types::helper::{Operation, Request, fact};
    use openseat_studio_types::id::RequestId;
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A directory that goes with this value.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("studio-{}", RequestId::new()));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// What a scripted helper was asked.
    pub type Asked = Arc<Mutex<Vec<Operation>>>;

    /// A helper that answers by the script.
    fn helper(
        script: impl Fn(&Operation) -> Result<Value> + Send + Sync + 'static,
    ) -> (Arc<dyn DynLauncher>, Asked) {
        let (launcher, asked) = scripted(BackendKind::Systemd, script);
        (Arc::new(launcher), asked)
    }

    /// The launcher of a kind over such a helper.
    pub fn scripted(
        kind: BackendKind,
        script: impl Fn(&Operation) -> Result<Value> + Send + Sync + 'static,
    ) -> (SystemdLauncher, Asked) {
        let dir = ScratchDir::new();
        let path = dir.0.join("helper.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let evidence_file = dir.0.join("evidence.json");
        let asked = Asked::default();
        let seen = asked.clone();
        tokio::spawn(async move {
            // It goes with the runtime of the test.
            let _dir = dir;
            while let Ok((mut stream, _)) = listener.accept().await {
                let len = stream.read_u32().await.unwrap();
                let mut body = vec![0; len as usize];
                stream.read_exact(&mut body).await.unwrap();
                let request = Request::decode(&body).unwrap();
                seen.lock().unwrap().push(request.operation.clone());
                let answer = script(&request.operation);
                let reply = helper::encode_reply(Some(request.id), &answer).unwrap();
                stream.write_all(&reply).await.unwrap();
            }
        });
        let mut launcher = SystemdLauncher::new(
            conformance::test_backend("host", kind),
            InstallationId::new(),
            HelperClient::new(path),
            "/nonexistent/agent.sock".into(),
        );
        // A canary that has shown everything on this host.
        let entries = helper::Attempt::ALL.map(|attempt| helper::EvidenceEntry {
            protection: attempt.protection(),
            attempt,
            passed: true,
            detail: "seen".into(),
            at: Timestamp::from_millis(0),
            facts: serde_json::from_value(facts()["facts"].clone()).unwrap(),
        });
        let evidence = Evidence {
            backend: "host".into(),
            kind,
            entries: entries.into(),
        };
        launcher.evidence_file = evidence_file;
        let text = serde_json::to_vec(&evidence).unwrap();
        std::fs::write(&launcher.evidence_file, text).unwrap();
        (launcher, asked)
    }

    pub fn facts() -> Value {
        json!({"facts": {
            fact::SYSTEMD_VERSION: "255.4", fact::CGROUP_VERSION: 2,
            fact::CONTROLLERS: ["cpu", "memory", "pids"],
            fact::PODMAN_VERSION: "4.9.3",
        }})
    }

    pub fn wanted() -> (LaunchRequest, BootstrapMaterial) {
        let subject = FakeSubject::new();
        let request = conformance::request(&subject, InstallationId::new()).unwrap();
        let material = conformance::material(&request).unwrap();
        (request, material)
    }

    pub fn object(request: &LaunchRequest) -> ObjectRef {
        ObjectRef {
            backend: "host".into(),
            name: request.object_name.clone(),
            nonce: "a".repeat(32),
        }
    }

    pub fn later() -> Instant {
        Instant::now() + Duration::from_secs(20)
    }

    pub fn names(asked: &Asked) -> Vec<&'static str> {
        asked.lock().unwrap().iter().map(Operation::name).collect()
    }

    /// A unit that came up as another account is no session: it is removed
    /// and the start is refused.
    #[tokio::test]
    async fn a_unit_of_another_account_is_ended() {
        let (request, material) = wanted();
        let reply = object(&request);
        let mut account = request.identity.account();
        account.uid += 1;
        let (launcher, asked) = helper(move |operation| {
            Ok(match operation {
                Operation::CheckHost(_) => facts(),
                Operation::StartSession(_) => json!({"object": reply, "account": account}),
                Operation::DeleteSession(o) => {
                    assert_eq!(o.nonce, reply.nonce);
                    json!({"exit": null})
                }
                other => panic!("{}", other.name()),
            })
        });
        let error = launcher
            .start(request, material, later())
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::IdentityChanged);
        let made = ["check_host", "start_session", "delete_session"];
        assert_eq!(names(&asked), made);
    }

    /// With no PAM session the helper alone judges an account, and what it
    /// says is what the person and the operator read.
    #[tokio::test]
    async fn a_refusal_of_the_account_keeps_its_code() {
        for code in [
            ErrorCode::IdentityAccountExpired,
            ErrorCode::IdentityAccountLocked,
            ErrorCode::IdentityGroupNotAllowed,
            ErrorCode::IdentityHomeNotOwned,
            ErrorCode::IdentityUidRefused,
            ErrorCode::IdentityDirectoryUnavailable,
        ] {
            let (launcher, _) = helper(move |operation| match operation {
                Operation::CheckHost(_) => Ok(facts()),
                _ => Err(Error::of(code).with("resolved", true)),
            });
            let (request, material) = wanted();
            let identity = request.identity.clone();
            let home = launcher
                .prepare_home(UserId::new(), identity, request.home, later())
                .await;
            let start = launcher.start(request, material, later()).await;
            for error in [home.unwrap_err(), start.unwrap_err()] {
                assert_eq!(error.code, code);
                assert_eq!(error.message, Error::of(code).message);
                assert_eq!(error.detail["resolved"], true);
            }
        }
    }

    /// NT-LNCH-05a: what the host does not provide is refused before the
    /// helper is asked to make anything.
    #[tokio::test]
    async fn nt_lnch_05a_a_refused_launch_makes_nothing() {
        let (mut request, material) = wanted();
        request.network = NetworkRule::AllowList;
        let (launcher, asked) = helper(|_| Ok(facts()));
        let error = launcher
            .start(request, material, later())
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherProtectionMissing);
        assert_eq!(names(&asked), ["check_host"]);
    }

    #[tokio::test]
    async fn a_question_without_an_answer_is_unknown_and_never_absent() {
        let (request, _) = wanted();
        let (launcher, _) = helper(|_| Err(Error::of(ErrorCode::LauncherUnavailable)));
        let status = launcher.status(object(&request)).await.unwrap();
        assert!(matches!(status, ObjectStatus::Unknown { .. }));
        let session_id = request.session_id;
        let listing = launcher.list(ListScope::Session { session_id }).await;
        assert_eq!(listing.unwrap_err().code, ErrorCode::LauncherUnavailable);
        let error = launcher.capabilities().await.unwrap_err();
        assert_eq!(error.code, ErrorCode::LauncherUnavailable);
    }

    /// The helper has at most 30 seconds of grace and wants whole ones.
    #[tokio::test]
    async fn a_stop_names_the_incarnation_and_the_grace() {
        let (request, _) = wanted();
        let (launcher, asked) = helper(|_| Ok(json!({"exit": null})));
        let object = object(&request);
        for (millis, seconds) in [(1, 1), (10_000, 10), (90_000, 30)] {
            let grace = Duration::from_millis(millis);
            launcher.stop(object.clone(), grace, later()).await.unwrap();
            let last = asked.lock().unwrap().pop();
            let Some(Operation::StopSession(sent)) = last else {
                panic!()
            };
            assert_eq!(sent.grace, units::Duration::secs(seconds));
            assert_eq!(sent.nonce, object.nonce);
        }
        let nameless = ObjectRef {
            nonce: String::new(),
            ..object
        };
        assert!(launcher.delete(nameless, later()).await.is_err());
        assert!(names(&asked).is_empty());
    }

    /// Every page continues at the cursor of the one before.
    #[tokio::test]
    async fn a_log_is_read_to_its_end_page_by_page() {
        let (request, _) = wanted();
        let line = |n| json!({"at": "2026-01-01T00:00:00.000Z", "stream": "stdout", "text": n});
        let (launcher, asked) = helper(move |operation| {
            let Operation::SessionLogs(o) = operation else {
                panic!()
            };
            Ok(match o.cursor.as_deref() {
                None => json!({"lines": [line("one"), line("two")], "cursor": "c1"}),
                Some("c1") => json!({"lines": [line("three")], "cursor": "c2"}),
                _ => json!({"lines": [], "cursor": "c2"}),
            })
        });
        let query = LogQuery {
            since: None,
            tail: Some(10),
            follow: false,
        };
        let mut pages = launcher.logs(object(&request), query).await.unwrap();
        let mut text = Vec::new();
        while let Some(chunk) = pages.next().await {
            text.extend(chunk.unwrap().bytes);
        }
        assert_eq!(text, b"one\ntwo\nthree\n");
        let asked = asked.lock().unwrap();
        let tails = asked.iter().map(|o| match o {
            Operation::SessionLogs(o) => o.tail,
            _ => None,
        });
        assert_eq!(tails.collect::<Vec<_>>(), [Some(10), None, None]);
    }
}
