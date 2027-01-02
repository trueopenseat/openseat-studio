//! What the operator recorded of the network test of a cluster (KINS-04).
//!
//! Nobody can see from outside whether a cluster enforces its policies. The
//! operator runs two pods that try it, and this keeps what they wrote, with
//! what the cluster was at that time: a record counts only where the cluster
//! is still the same.

use openseat_studio_launch::kubernetes::{KubernetesLauncher, NoEvidence, StoredEvidence};
use openseat_studio_store::Store;
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{RequestId, UserId};
use openseat_studio_types::kubernetes::evidence::{NetworkEvidence, TestResult};
use openseat_studio_types::kubernetes::homes::KeptHome;
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::time::Clock;
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long the cluster may take to say what it is now.
const QUESTION: Duration = Duration::from_secs(10);
/// The most characters of the name and the version of a plugin.
const CNI: usize = 128;

/// The records of a store.
struct Kept(Arc<dyn Store>);

impl StoredEvidence for Kept {
    fn newest<'a>(&'a self, backend: &'a str) -> BoxFuture<'a, Result<Option<NetworkEvidence>>> {
        self.0.network_evidence(backend.to_owned())
    }

    fn home<'a>(
        &'a self,
        backend: &'a str,
        owner: UserId,
    ) -> BoxFuture<'a, Result<Option<KeptHome>>> {
        self.0.kept_home(owner, backend.to_owned())
    }

    fn keep_home<'a>(
        &'a self,
        backend: &'a str,
        owner: UserId,
        home: KeptHome,
    ) -> BoxFuture<'a, Result<()>> {
        self.0.keep_home(owner, backend.to_owned(), home)
    }
}

/// The records of a store, for the backends that are clusters. `None` is a
/// store that is not there yet.
#[must_use]
pub fn of(store: Option<Arc<dyn Store>>) -> Arc<dyn StoredEvidence> {
    match store {
        Some(store) => Arc::new(Kept(store)),
        None => Arc::new(NoEvidence),
    }
}

/// What was recorded, and what it is worth.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Recorded {
    /// The backend.
    pub backend: String,
    /// What is kept.
    pub evidence: NetworkEvidence,
    /// Why the test does not show that the policies are enforced. `None`: it
    /// does.
    pub failure: Option<String>,
}

/// Keeps the result of a test in the place of the one before it. A file that
/// leaves an attempt out changes nothing. One that shows an open way is kept,
/// because it is the newest that anybody knows.
///
/// Every end of it is in the audit log: `denied` where the input cannot be
/// used, and `failed` where the cluster gave no answer.
pub async fn record(
    store: &dyn Store,
    clock: &dyn Clock,
    launcher: &KubernetesLauncher,
    file: &str,
    cni: &str,
) -> Result<Recorded> {
    let backend = launcher.name();
    let event = |outcome| {
        NewAuditEvent::new(
            AuditKind::BackendNetworkEvidenceRecorded,
            Actor::ANONYMOUS,
            outcome,
        )
        .about(backend)
        .from_request(RequestId::new(), None)
        .with("backend", backend)
        .with("via", "command")
    };
    let evidence = match judge(clock, launcher, file, cni).await {
        Ok(evidence) => evidence,
        Err(error) => {
            let outcome = if error.code == ErrorCode::ConfigBadValue {
                Outcome::Denied
            } else {
                Outcome::Failed
            };
            let event = event(outcome).because(error.code);
            store.record(vec![event], clock.now()).await?;
            return Err(error);
        }
    };
    let failure = evidence.result.failure();
    let word = if failure.is_none() {
        "passed"
    } else {
        "failed"
    };
    let event = event(Outcome::Success)
        .with("enforcement", word)
        .with("network_policy_digest", evidence.policy_digest.clone());
    store
        .record_network_evidence(
            backend.to_owned(),
            evidence.clone(),
            vec![event],
            clock.now(),
        )
        .await?;
    Ok(Recorded {
        backend: backend.to_owned(),
        evidence,
        failure,
    })
}

/// Reads the input, and then what the cluster is now.
async fn judge(
    clock: &dyn Clock,
    launcher: &KubernetesLauncher,
    file: &str,
    cni: &str,
) -> Result<NetworkEvidence> {
    let cni = plugin(cni)?;
    let result = TestResult::parse(file, launcher.config().storage_servers())?;
    let facts = launcher.network_facts(Instant::now() + QUESTION).await?;
    let Some(cluster_id) = facts.cluster_id else {
        let namespace = &launcher.config().session_namespace;
        return Err(Error::new(
            ErrorCode::LauncherUnavailable,
            format!(
                "The Studio cannot read the namespace {namespace}, so the record could not say which \
                 cluster it is of. Apply the Role of packaging/kubernetes again."
            ),
        )
        .with("backend", launcher.name()));
    };
    Ok(NetworkEvidence {
        at: clock.now(),
        result,
        cluster_id,
        cluster_version: facts.cluster_version,
        cni,
        policy_digest: facts.policy_digest,
    })
}

/// The plugin and its version, such as `calico/3.31`.
fn plugin(text: &str) -> Result<String> {
    let is_good = text.len() <= CNI
        && text.bytes().all(|b| b.is_ascii_graphic())
        && text
            .split_once('/')
            .is_some_and(|(name, version)| !name.is_empty() && !version.is_empty());
    if is_good {
        return Ok(text.to_owned());
    }
    Err(Error::new(
        ErrorCode::ConfigBadValue,
        "The network plugin has to be given as NAME/VERSION, such as calico/3.31.",
    )
    .with("key", "cni"))
}

#[cfg(test)]
mod tests;
