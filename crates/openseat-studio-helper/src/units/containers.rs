//! Sessions in containers of rootless Podman (part 32).
//!
//! A system unit runs the client of Podman as the person, and the container
//! lives in the control group of that unit. So the unit gives the limits and
//! the end, and what runs is read from the control group. Podman is asked
//! for the record alone: the id, the labels, the log and the exit status. It
//! can call a container `running` that ended with its unit.

mod ask;
mod command;
mod engine;
mod facts;
mod holder;
mod image;
mod log;
mod owners;
mod places;
mod ranges;
mod storage;

use super::Units;
use super::canary::{self, Place};
use super::whole;
use crate::accounts::Accounts;
pub(crate) use engine::Engine;
use openseat_studio_types::error::Result;
use openseat_studio_types::helper::{Attempts, Ended, HostFacts, ImagePull, Lines, Policy, Probe};
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::image::ImageRef;
use openseat_studio_types::launcher::{BoxFuture, Listing, LogQuery, ObjectRef, ObjectStatus};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The files that a container starts from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Root {
    /// An image, which every session has.
    Image(ImageRef),
    /// An empty directory. It is enough for the agent alone, so the canary
    /// needs no image.
    Empty(std::path::PathBuf),
}

/// What a container has beside what every session has.
#[derive(Clone, Debug)]
pub struct ContainerSpec {
    /// What it starts from.
    pub root: Root,
    /// The uid and the gid that the person has inside. Without them it is
    /// their own.
    pub ids: Option<(u32, u32)>,
}

/// A runtime for containers, which are units as far as a session goes.
///
/// A status without a nonce answers from the unit alone: whether something
/// of the name still uses its directory.
pub trait Containers: Units {
    /// Whether a session of the account can start from an image. A job
    /// brings an image that is not there.
    fn pull(
        &self,
        who: PosixIdentity,
        image: ImageRef,
        ids: Option<(u32, u32)>,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<ImagePull>>;

    /// What `check` tells about this host and its people beside the facts
    /// on which a launch rests. An account of the canary is asked more.
    fn details(
        &self,
        canary: Vec<PosixIdentity>,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<HostFacts>>;
}

/// The rootless Podman of the persons of this host.
#[derive(Clone)]
pub struct Podman(Arc<Engine>);

impl Podman {
    /// Over the accounts of this host.
    #[must_use]
    pub fn new(accounts: Arc<dyn Accounts>, policy: &Policy) -> Self {
        Self(Arc::new(Engine::new(accounts, policy.clone())))
    }
}

impl Containers for Podman {
    fn pull(
        &self,
        who: PosixIdentity,
        image: ImageRef,
        ids: Option<(u32, u32)>,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<ImagePull>> {
        let engine = self.0.clone();
        whole(async move { engine.pull(&who, &image, ids, deadline).await })
    }
    fn details(
        &self,
        canary: Vec<PosixIdentity>,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<HostFacts>> {
        let engine = self.0.clone();
        whole(async move { engine.details(canary, deadline).await })
    }
}

impl Units for Podman {
    fn find<'a>(&'a self, spec: &'a super::UnitSpec) -> BoxFuture<'a, Result<Option<ObjectRef>>> {
        Box::pin(self.0.find(spec))
    }
    fn start(&self, spec: super::UnitSpec, deadline: Instant) -> BoxFuture<'_, Result<ObjectRef>> {
        let engine = self.0.clone();
        whole(async move { engine.start(&spec, deadline).await })
    }
    fn stop(
        &self,
        object: ObjectRef,
        grace: Duration,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<Ended>> {
        let engine = self.0.clone();
        whole(async move { engine.stop(&object, grace, deadline).await })
    }
    fn delete(&self, object: ObjectRef, deadline: Instant) -> BoxFuture<'_, Result<Ended>> {
        let engine = self.0.clone();
        whole(async move { engine.delete(&object, deadline).await })
    }
    fn list(
        &self,
        backend: String,
        installation: InstallationId,
    ) -> BoxFuture<'_, Result<Listing>> {
        let engine = self.0.clone();
        whole(async move { engine.list(&backend, installation).await })
    }
    fn status(&self, object: ObjectRef) -> BoxFuture<'_, Result<ObjectStatus>> {
        let engine = self.0.clone();
        whole(async move { Ok(engine.status(&object).await) })
    }
    fn logs(
        &self,
        object: ObjectRef,
        query: LogQuery,
        cursor: Option<String>,
    ) -> BoxFuture<'_, Result<Lines>> {
        let engine = self.0.clone();
        whole(async move { engine.logs(&object, &query, cursor.as_deref()).await })
    }
    fn attempt(
        &self,
        probe: Probe,
        a: PosixIdentity,
        b: PosixIdentity,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<Attempts>> {
        let engine = self.0.clone();
        whole(
            async move { canary::attempt(&Place::Containers(engine), &probe, &a, &b, deadline).await },
        )
    }
    fn facts(&self) -> BoxFuture<'_, Result<HostFacts>> {
        Box::pin(self.0.facts())
    }
    fn may_linger(&self, who: PosixIdentity, deadline: Instant) -> BoxFuture<'_, Result<bool>> {
        let engine = self.0.clone();
        whole(async move { engine.host.may_linger(&who, deadline).await })
    }
}
