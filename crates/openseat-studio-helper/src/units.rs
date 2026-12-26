//! Session units over the bus of systemd (part 31).
//!
//! The call that starts a unit only queues a job. Units therefore have
//! `Type=exec`, and [`Units::start`] answers when the unit has left
//! `activating`; an exit status from 200 to 243 names the step of the set-up
//! that failed. One stop can spend `TimeoutStopSec` more than once, so
//! [`Units::stop`] answers in time that the unit still stops.

mod bus;
mod canary;
pub mod containers;
mod evidence;
mod facts;
mod host;
mod journal;
pub(crate) mod linger;
mod remove;
mod template;

pub use canary::{QUERY, query};
use containers::ContainerSpec;

use host::Host;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::helper::{Attempts, Ended, HostFacts, Lines, Probe, Resources};
use openseat_studio_types::id::InstallationId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::{
    BoxFuture, Labels, Listing, LogQuery, NetworkRule, ObjectRef, ObjectStatus, StartMark,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// What a session does not reach by default: link-local addresses and the
/// metadata services of clouds (SYSD-04, DL-324). It is no network policy.
pub const DENIED_ADDRESSES: [&str; 6] = [
    "169.254.0.0/16",
    "fe80::/10",
    "fd00:ec2::254/128",
    "fd00:ec2::23/128",
    "168.63.129.16/32",
    "100.100.100.200/32",
];

/// Everything that a session unit is made from.
#[derive(Clone, Debug)]
pub struct UnitSpec {
    /// The backend, for the reference.
    pub backend: String,
    /// The name.
    pub object: ObjectName,
    /// The account.
    pub identity: PosixIdentity,
    /// The limits.
    pub resources: Resources,
    /// The labels.
    pub labels: Labels,
    /// The outbound rule.
    pub network: NetworkRule,
    /// The runtime directory, which exists.
    pub runtime_dir: PathBuf,
    /// The mark of the start: an object with another one is another object.
    pub start_mark: StartMark,
    /// What it runs from, where it is a container.
    pub container: Option<ContainerSpec>,
}

/// The systemd of a host.
pub trait Units: Send + Sync {
    /// The unit that an earlier start of the same launch made. A unit that
    /// has the name and is another one is `launcher.object_conflict`.
    /// Nothing is placed or made for a launch before this was asked.
    fn find<'a>(&'a self, spec: &'a UnitSpec) -> BoxFuture<'a, Result<Option<ObjectRef>>>;
    /// Starts a unit, or gives the one that [`Units::find`] would. An error
    /// leaves no unit behind.
    fn start(&self, spec: UnitSpec, deadline: Instant) -> BoxFuture<'_, Result<ObjectRef>>;
    /// Asks for an end, and forces it after the grace.
    fn stop(
        &self,
        object: ObjectRef,
        grace: Duration,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<Ended>>;
    /// Ends the unit and forgets it.
    fn delete(&self, object: ObjectRef, deadline: Instant) -> BoxFuture<'_, Result<Ended>>;
    /// The units of an installation.
    fn list(&self, backend: String, installation: InstallationId)
    -> BoxFuture<'_, Result<Listing>>;
    /// The status of one unit.
    fn status(&self, object: ObjectRef) -> BoxFuture<'_, Result<ObjectStatus>>;
    /// Its lines in the journal.
    fn logs(
        &self,
        object: ObjectRef,
        query: LogQuery,
        cursor: Option<String>,
    ) -> BoxFuture<'_, Result<Lines>>;
    /// Starts a canary as `a`, makes the attempts with `b` as the other
    /// account, removes the canary and keeps the evidence of what passed.
    /// Both accounts have passed the same refusals as for a launch.
    fn attempt(
        &self,
        probe: Probe,
        a: PosixIdentity,
        b: PosixIdentity,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<Attempts>>;
    /// What the host has.
    fn facts(&self) -> BoxFuture<'_, Result<HostFacts>>;
    /// Whether a process of an account can start its user manager for good
    /// without a password.
    fn may_linger(&self, who: PosixIdentity, deadline: Instant) -> BoxFuture<'_, Result<bool>>;
}

/// The systemd that runs this host.
///
/// What changes a unit runs in a task of its own: a caller that goes away
/// does not leave a start or a stop half done.
#[derive(Clone, Default)]
pub struct Systemd(Arc<Host>);

impl Units for Systemd {
    fn find<'a>(&'a self, spec: &'a UnitSpec) -> BoxFuture<'a, Result<Option<ObjectRef>>> {
        Box::pin(self.0.find(spec))
    }
    fn start(&self, spec: UnitSpec, deadline: Instant) -> BoxFuture<'_, Result<ObjectRef>> {
        let host = self.0.clone();
        whole(async move { host.start(&spec, deadline).await })
    }
    fn stop(
        &self,
        object: ObjectRef,
        grace: Duration,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<Ended>> {
        let host = self.0.clone();
        whole(async move { host.stop(&object, grace, deadline).await })
    }
    fn delete(&self, object: ObjectRef, deadline: Instant) -> BoxFuture<'_, Result<Ended>> {
        let host = self.0.clone();
        whole(async move { host.delete(&object, deadline).await })
    }
    fn list(
        &self,
        backend: String,
        installation: InstallationId,
    ) -> BoxFuture<'_, Result<Listing>> {
        Box::pin(async move { self.0.list(&backend, installation).await })
    }
    fn status(&self, object: ObjectRef) -> BoxFuture<'_, Result<ObjectStatus>> {
        Box::pin(async move { Ok(self.0.status(&object).await) })
    }
    fn logs(
        &self,
        object: ObjectRef,
        query: LogQuery,
        cursor: Option<String>,
    ) -> BoxFuture<'_, Result<Lines>> {
        Box::pin(async move { self.0.logs(&object, &query, cursor).await })
    }
    fn attempt(
        &self,
        probe: Probe,
        a: PosixIdentity,
        b: PosixIdentity,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<Attempts>> {
        let host = self.0.clone();
        whole(async move {
            canary::attempt(&canary::Place::Units(host), &probe, &a, &b, deadline).await
        })
    }
    fn facts(&self) -> BoxFuture<'_, Result<HostFacts>> {
        Box::pin(self.0.facts())
    }
    fn may_linger(&self, who: PosixIdentity, deadline: Instant) -> BoxFuture<'_, Result<bool>> {
        let host = self.0.clone();
        whole(async move { host.may_linger(&who, deadline).await })
    }
}

/// Runs to its end, whether or not anybody waits.
fn whole<T: Send + 'static>(
    act: impl Future<Output = Result<T>> + Send + 'static,
) -> BoxFuture<'static, Result<T>> {
    let task = tokio::spawn(act);
    Box::pin(async move {
        task.await
            .unwrap_or_else(|_| Err(Error::of(ErrorCode::InternalUnexpected)))
    })
}
