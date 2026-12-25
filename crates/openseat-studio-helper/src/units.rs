//! Session units over the bus of systemd (part 31).
//!
//! The call that starts a unit only queues a job. Units therefore have
//! `Type=exec`, and [`Units::start`] answers when the unit has left
//! `activating`; an exit status from 200 to 243 names the step of the set-up
//! that failed. One stop can spend `TimeoutStopSec` more than once, so
//! [`Units::stop`] answers in time that the unit still stops.

use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::handle::ObjectName;
use openseat_studio_types::helper::{Attempts, Ended, HostFacts, Lines, Probe, Resources};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::{
    BoxFuture, Labels, Listing, LogQuery, NetworkRule, ObjectRef, ObjectStatus,
};
use openseat_studio_types::{Timestamp, id::InstallationId};
use std::path::PathBuf;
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
    /// When the start was first recorded: an older object is another one.
    pub intent_at: Timestamp,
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
}

/// The systemd that runs this host.
pub struct Systemd;

fn later<T>(what: &'static str) -> BoxFuture<'static, Result<T>> {
    Box::pin(async move { Err(Error::unfinished(what)) })
}

impl Units for Systemd {
    fn find<'a>(&'a self, _: &'a UnitSpec) -> BoxFuture<'a, Result<Option<ObjectRef>>> {
        later("The search for a unit")
    }
    fn start(&self, _: UnitSpec, _: Instant) -> BoxFuture<'_, Result<ObjectRef>> {
        later("The start of a unit")
    }
    fn stop(&self, _: ObjectRef, _: Duration, _: Instant) -> BoxFuture<'_, Result<Ended>> {
        later("The stop of a unit")
    }
    fn delete(&self, _: ObjectRef, _: Instant) -> BoxFuture<'_, Result<Ended>> {
        later("The removal of a unit")
    }
    fn list(&self, _: String, _: InstallationId) -> BoxFuture<'_, Result<Listing>> {
        later("The list of units")
    }
    fn status(&self, _: ObjectRef) -> BoxFuture<'_, Result<ObjectStatus>> {
        later("The status of a unit")
    }
    fn logs(&self, _: ObjectRef, _: LogQuery, _: Option<String>) -> BoxFuture<'_, Result<Lines>> {
        later("The log of a unit")
    }
    fn attempt(
        &self,
        _: Probe,
        _: PosixIdentity,
        _: PosixIdentity,
        _: Instant,
    ) -> BoxFuture<'_, Result<Attempts>> {
        later("The attempt of a canary")
    }
    fn facts(&self) -> BoxFuture<'_, Result<HostFacts>> {
        later("The facts of the host")
    }
}
