//! Sessions in containers of the person's own rootless Podman (part 32).
//!
//! The root helper runs Podman as the person, in a unit of the host. So what
//! this backend shares with the one of units is taken from it: the client of
//! the helper, the homes, the material of the agent, and the judging of the
//! protections by facts and evidence.

use crate::systemd::{SystemdLauncher, bootstrap, logs, same_account, soon};
use crate::*;
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::helper::{self, ImageState};
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::image::ImageRef;
use openseat_studio_types::units;
use std::time::{Duration, Instant};

/// How often the launcher asks for an image that a job brings.
const AGAIN: Duration = Duration::from_secs(2);
/// The time for the removal of a container that was not to be.
const REMOVAL: Duration = Duration::from_secs(42);

/// The backend of the kind `container`.
pub struct ContainerLauncher {
    common: SystemdLauncher,
    mode: ContainerMode,
}

/// What a launch says about its container.
struct Wanted {
    image: ImageRef,
    uid: Option<u32>,
    gid: Option<u32>,
}

fn refused(why: impl Into<String>) -> Error {
    Error::new(ErrorCode::LauncherStartFailed, why)
}

fn admissible(request: &LaunchRequest) -> Result<Wanted> {
    request.plan.check()?;
    let image = ImageRef::parse(&request.base).ok_or_else(|| {
        refused(format!(
            "{:?} does not name an image with its registry.",
            request.base
        ))
    })?;
    let ids = request.container_ids;
    let (uid, gid) = ids.map_or((None, None), |ids| (ids.uid, ids.gid));
    if uid.is_some() != gid.is_some() {
        return Err(refused(
            "The ids inside a container are set together or not at all.",
        ));
    }
    Ok(Wanted { image, uid, gid })
}

impl ContainerLauncher {
    /// A backend that shares these parts.
    #[must_use]
    pub fn over(mut common: SystemdLauncher) -> Self {
        let mode = ContainerMode::Rootless;
        common.container_mode = Some(mode);
        Self { common, mode }
    }

    /// Waits until the person has the image. A job of the host brings it and
    /// goes on after the end of the wait, so a later start finds it.
    async fn image(&self, who: &str, wanted: &Wanted, deadline: Instant) -> Result<()> {
        let code = ErrorCode::LauncherStartFailed;
        if wanted.image.is_id() {
            // The one of a repository session. Its build brought it.
            return Ok(());
        }
        loop {
            let ask = helper::PullImage {
                backend: self.common.name(),
                container_mode: self.mode,
                user_name: who.to_owned(),
                image: wanted.image.clone(),
                container_uid: wanted.uid,
                container_gid: wanted.gid,
            };
            let answer = self.common.helper.call(ask, deadline, code).await?;
            match answer.state {
                ImageState::Present => return Ok(()),
                ImageState::Failed => {
                    let reason = answer.reason.unwrap_or_default();
                    if reason == helper::NOT_IN_REGISTRY {
                        return Err(Error::new(
                            ErrorCode::OfflineArtefactMissing,
                            format!(
                                "The image {} is not in its registry {}.",
                                wanted.image,
                                wanted.image.registry()
                            ),
                        )
                        .with("kind", "image")
                        .with("artefact", wanted.image.as_str())
                        .with("mirror", wanted.image.registry()));
                    }
                    return Err(refused(format!(
                        "The image {} could not be brought: {reason}.",
                        wanted.image
                    ))
                    .with("image", wanted.image.as_str())
                    .with("reason", reason));
                }
                ImageState::Pulling => {}
            }
            let next = Instant::now() + AGAIN;
            if next >= deadline {
                return Err(Error::new(
                    code,
                    format!(
                        "The image {} is still being brought. Start the session again in a while.",
                        wanted.image
                    ),
                )
                .with("deadline", true)
                .with("image", wanted.image.as_str()));
            }
            tokio::time::sleep_until(next.into()).await;
        }
    }

    async fn end(&self, object: ObjectRef, deadline: Instant) -> Result<()> {
        let ask = helper::DeleteContainer {
            backend: self.common.name(),
            container_mode: self.mode,
            generation: object.name.generation(),
            object_name: object.name,
            nonce: object.nonce,
        };
        let code = ErrorCode::LauncherStopFailed;
        self.common.helper.call(ask, deadline, code).await.map(drop)
    }
}

impl Launcher for ContainerLauncher {
    fn kind(&self) -> BackendKind {
        BackendKind::Container
    }

    async fn capabilities(&self) -> Result<Capabilities> {
        Launcher::capabilities(&self.common).await
    }

    async fn check(&self, deadline: Instant) -> Result<CheckReport> {
        Launcher::check(&self.common, deadline).await
    }

    async fn validate(&self, request: LaunchRequest) -> Result<Validation> {
        admissible(&request)?;
        let judged = self.common.judged().await?;
        judged.admit(&self.common.name(), &request)
    }

    async fn prepare_home(
        &self,
        owner: UserId,
        identity: PosixIdentity,
        home: HomeSpec,
        deadline: Instant,
    ) -> Result<HomeReady> {
        Launcher::prepare_home(&self.common, owner, identity, home, deadline).await
    }

    async fn agent_bootstrap(
        &self,
        object: ObjectName,
        material: BootstrapMaterial,
        deadline: Instant,
    ) -> Result<Delivered> {
        Launcher::agent_bootstrap(&self.common, object, material, deadline).await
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
        let wanted = admissible(&request)?;
        let judged = self.common.judged().await?;
        judged.admit(&self.common.name(), &request)?;
        self.image(&request.identity.name, &wanted, deadline)
            .await?;
        let ask = helper::StartContainer {
            backend: self.common.name(),
            container_mode: self.mode,
            session_id: request.session_id,
            generation: request.generation,
            object_name: request.object_name,
            user_name: request.identity.name.clone(),
            image: wanted.image,
            container_uid: wanted.uid,
            container_gid: wanted.gid,
            profile: (&request.profile).into(),
            labels: request.labels,
            needs_shell: request.needs_shell,
            network: request.network,
            start_mark: request.start_mark,
            bootstrap: bootstrap(material),
        };
        let started = self.common.helper.call(ask, deadline, code).await?;
        if let Err(changed) = same_account(&request.identity, &started.account) {
            // It runs as somebody else than was asked for.
            let limit = Instant::now() + REMOVAL;
            if let Err(e) = self.end(started.object, limit).await {
                tracing::error!(
                    code = e.code.as_str(),
                    "a container of a changed account stays"
                );
            }
            return Err(changed);
        }
        Ok(started.object)
    }

    async fn stop(&self, object: ObjectRef, grace: Duration, deadline: Instant) -> Result<()> {
        object.require_nonce()?;
        let ask = helper::StopContainer {
            backend: self.common.name(),
            container_mode: self.mode,
            generation: object.name.generation(),
            object_name: object.name,
            nonce: object.nonce,
            // Whole seconds, and never less than was asked for.
            grace: units::Duration::secs(grace.as_millis().div_ceil(1000).min(30) as u64),
        };
        let code = ErrorCode::LauncherStopFailed;
        self.common.helper.call(ask, deadline, code).await.map(drop)
    }

    async fn delete(&self, object: ObjectRef, deadline: Instant) -> Result<()> {
        object.require_nonce()?;
        self.end(object, deadline).await
    }

    async fn list(&self, scope: ListScope) -> Result<Listing> {
        let ask = helper::ListContainers {
            backend: self.common.name(),
            container_mode: self.mode,
            installation_id: self.common.installation,
        };
        let code = ErrorCode::LauncherUnavailable;
        let mut listing = self.common.helper.call(ask, soon(), code).await?;
        if let ListScope::Session { session_id } = scope {
            listing.objects.retain(|o| o.session_id == session_id);
        }
        Ok(listing)
    }

    async fn status(&self, object: ObjectRef) -> Result<ObjectStatus> {
        let answer = self.common.helper.status(Some(self.mode), object).await;
        // What cannot be asked is not known. It is never absent.
        Ok(answer.unwrap_or_else(|e| ObjectStatus::Unknown { why: e.message }))
    }

    async fn logs(&self, object: ObjectRef, query: LogQuery) -> Result<Box<dyn Source<LogChunk>>> {
        let helper = self.common.helper.clone();
        let pages = logs::Pages::open(helper, Some(self.mode), object, query).await?;
        Ok(Box::new(pages))
    }

    async fn events(&self, cursor: Option<String>) -> Result<Box<dyn Source<LauncherEvent>>> {
        Launcher::events(&self.common, cursor).await
    }

    async fn remove_home(
        &self,
        identity: PosixIdentity,
        authority: HomeRemovalAuthority,
        deadline: Instant,
    ) -> Result<()> {
        Launcher::remove_home(&self.common, identity, authority, deadline).await
    }
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::*;
    use crate::systemd::tests::{Asked, facts, later, names, object, scripted, wanted};
    use openseat_studio_types::helper::Operation;
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    const IMAGE: &str = "registry.example/python:3.14";

    fn launcher(
        script: impl Fn(&Operation) -> Result<Value> + Send + Sync + 'static,
    ) -> (Arc<dyn DynLauncher>, Asked) {
        let (units, asked) = scripted(BackendKind::Container, script);
        (Arc::new(ContainerLauncher::over(units)), asked)
    }

    fn launch() -> (LaunchRequest, BootstrapMaterial) {
        let (mut request, material) = wanted();
        request.base = IMAGE.into();
        (request, material)
    }

    /// AT-LNCH-04-2: a start waits for the image, and what does not come in
    /// time is brought all the same.
    #[tokio::test]
    async fn at_lnch_04_2_a_start_waits_until_the_person_has_the_image() {
        let (request, material) = launch();
        let (reply, account) = (object(&request), request.identity.account());
        let answers = Mutex::new(vec!["present", "pulling"]);
        let (launcher, asked) = launcher(move |operation| {
            Ok(match operation {
                Operation::CheckHost(o) => {
                    assert_eq!(o.container_mode, Some(ContainerMode::Rootless));
                    facts()
                }
                Operation::PullImage(o) => {
                    assert_eq!(o.image.as_str(), IMAGE);
                    json!({"state": answers.lock().unwrap().pop().unwrap()})
                }
                Operation::StartContainer(o) => {
                    assert_eq!(o.image.as_str(), IMAGE);
                    json!({"object": reply, "account": account})
                }
                other => panic!("{}", other.name()),
            })
        });
        let started = launcher.start(request, material, later()).await;
        assert_eq!(started.unwrap().nonce.len(), 32);
        assert_eq!(
            names(&asked),
            ["check_host", "pull_image", "pull_image", "start_container"]
        );
    }

    #[tokio::test]
    async fn an_image_that_does_not_come_starts_nothing() {
        let answers = [
            (
                json!({"state": "failed", "reason": "no such manifest"}),
                "no such manifest",
            ),
            (json!({"state": "pulling"}), "still being brought"),
        ];
        for (answer, words) in answers {
            let (request, material) = launch();
            let (launcher, asked) = launcher(move |operation| {
                Ok(match operation {
                    Operation::CheckHost(_) => facts(),
                    _ => answer.clone(),
                })
            });
            let limit = Instant::now() + Duration::from_secs(1);
            let error = launcher.start(request, material, limit).await.unwrap_err();
            assert_eq!(error.code, ErrorCode::LauncherStartFailed);
            assert!(error.message.contains(words), "{}", error.message);
            assert!(error.message.contains(IMAGE));
            assert_eq!(names(&asked), ["check_host", "pull_image"]);
        }
    }

    /// AT-DEPL-07-2: the list named an image that the registry does not have.
    /// Another try would not find it either.
    #[tokio::test]
    async fn at_depl_07_2_an_image_that_the_registry_lacks_is_named() {
        let (request, material) = launch();
        let (launcher, _) = launcher(|operation| {
            Ok(match operation {
                Operation::CheckHost(_) => facts(),
                _ => json!({"state": "failed", "reason": helper::NOT_IN_REGISTRY}),
            })
        });
        let error = launcher.start(request, material, later()).await;
        let error = error.unwrap_err();
        assert_eq!(error.code, ErrorCode::OfflineArtefactMissing);
        assert_eq!(error.detail["artefact"], IMAGE);
        assert!(error.message.contains(IMAGE));
    }

    /// The image of a repository session is an id, which no registry has.
    #[tokio::test]
    async fn an_image_id_is_not_brought() {
        let (mut request, material) = launch();
        request.base = format!("sha256:{}", "a".repeat(64));
        let (reply, account) = (object(&request), request.identity.account());
        let (launcher, asked) = launcher(move |operation| {
            Ok(match operation {
                Operation::CheckHost(_) => facts(),
                _ => json!({"object": reply, "account": account}),
            })
        });
        launcher.start(request, material, later()).await.unwrap();
        assert_eq!(names(&asked), ["check_host", "start_container"]);
    }

    /// AT-LNCH-04-6 (the refusals), NT-LNCH-05a: nothing is asked to be made.
    #[tokio::test]
    async fn a_launch_that_a_container_cannot_have_makes_nothing() {
        let changes: [fn(&mut LaunchRequest); 4] = [
            |r| r.base = "host".into(),
            |r| r.base = "--privileged".into(),
            |r| {
                r.container_ids = Some(ContainerIds {
                    uid: Some(33),
                    gid: None,
                });
            },
            |r| r.network = NetworkRule::AllowList,
        ];
        for change in changes {
            let (mut request, material) = launch();
            change(&mut request);
            let (launcher, asked) = launcher(|_| Ok(facts()));
            assert!(launcher.validate(request.clone()).await.is_err());
            assert!(launcher.start(request, material, later()).await.is_err());
            assert!(names(&asked).iter().all(|n| *n == "check_host"));
        }
    }

    #[tokio::test]
    async fn a_container_of_another_account_is_removed() {
        let (request, material) = launch();
        let mut reply = object(&request);
        reply.nonce = "a".repeat(64);
        let mut account = request.identity.account();
        account.uid += 1;
        let (launcher, asked) = launcher(move |operation| {
            Ok(match operation {
                Operation::CheckHost(_) => facts(),
                Operation::PullImage(_) => json!({"state": "present"}),
                Operation::StartContainer(_) => json!({"object": reply, "account": account}),
                _ => json!({"exit": null}),
            })
        });
        let error = launcher.start(request, material, later()).await;
        assert_eq!(error.unwrap_err().code, ErrorCode::IdentityChanged);
        assert_eq!(names(&asked).last(), Some(&"delete_container"));
    }
}
