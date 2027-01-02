//! The probes of `check` that ask the cluster (KINS-06, KUBE-06, HOME-05).
//! Those that read the configuration and the store alone are in the server.
//!
//! What a probe could not see it says, and it never passes for it: the
//! default Role keeps the Studio from reading its own rights, the bindings of
//! accounts and the storage class, and that is no fault.

mod account;
mod boundary;
mod namespace;
mod networks;
mod reach;
mod rights;
mod route;
mod storage;

#[cfg(all(test, feature = "test-support"))]
mod tests;

use super::{KubernetesLauncher, client};
use crate::external::clean;
use crate::*;
use kube::api::{Api, ListParams};
use std::time::{Duration, Instant};

/// The deadline of each of the probes of [`cluster`].
const PROBE: Duration = Duration::from_secs(10);
/// How many objects one answer has. Some clusters have thousands of bindings.
const PAGE: u32 = 500;
/// The probe that says whether there is an answer at all.
const REACH: &str = "CHK-KUBE-01";
/// What to do about an answer that did not come.
const SEE_REACH: &str = "see CHK-KUBE-01, and run the command again";

/// How much one finding counts. The worst one is the outcome of its probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Weight {
    Ok,
    Warning,
    /// The Studio may not look, and that is how it should be.
    NotPermitted,
    /// Nothing is known.
    NotRun,
    Problem,
}

/// What one probe found: a line for each thing that it looked at.
#[derive(Debug, Default)]
struct Findings {
    seen: Vec<(Weight, String)>,
    fixes: Vec<(Weight, String)>,
}

impl Findings {
    fn add(&mut self, weight: Weight, text: impl Into<String>) {
        self.seen.push((weight, text.into()));
    }

    fn ok(&mut self, text: impl Into<String>) {
        self.add(Weight::Ok, text);
    }

    fn warning(&mut self, text: impl Into<String>) {
        self.add(Weight::Warning, text);
    }

    fn with_fix(&mut self, weight: Weight, text: impl Into<String>, fix: impl Into<String>) {
        let fix = (weight, fix.into());
        if !self.fixes.contains(&fix) {
            self.fixes.push(fix);
        }
        self.add(weight, text);
    }

    fn not_permitted(&mut self, text: impl Into<String>, fix: impl Into<String>) {
        self.with_fix(Weight::NotPermitted, text, fix);
    }

    fn not_run(&mut self, text: impl Into<String>, fix: impl Into<String>) {
        self.with_fix(Weight::NotRun, text, fix);
    }

    fn problem(&mut self, text: impl Into<String>, fix: impl Into<String>) {
        self.with_fix(Weight::Problem, text, fix);
    }

    fn has_problem(&self) -> bool {
        self.seen.iter().any(|(w, _)| *w == Weight::Problem)
    }

    /// The one line of the report. The worst finding comes first.
    fn result(mut self, chk: &str, backend: &str) -> ProbeResult {
        self.seen
            .sort_by_key(|(weight, _)| std::cmp::Reverse(*weight));
        let worst = self.seen.first().map_or(Weight::NotRun, |(w, _)| *w);
        let (outcome, reason) = match worst {
            Weight::Ok => (ProbeOutcome::Ok, None),
            Weight::Warning => (ProbeOutcome::Warning, None),
            Weight::NotPermitted => (ProbeOutcome::NotAttempted, Some(ProbeReason::NotPermitted)),
            Weight::NotRun => (ProbeOutcome::NotAttempted, Some(ProbeReason::NotRun)),
            Weight::Problem => (ProbeOutcome::Problem, None),
        };
        let texts: Vec<String> = self.seen.into_iter().map(|(_, text)| text).collect();
        let fixes = self.fixes.into_iter().filter(|(w, _)| *w == worst);
        let fixes: Vec<String> = fixes.map(|(_, fix)| fix).collect();
        ProbeResult {
            chk: chk.to_owned(),
            outcome,
            reason,
            text: clean(&format!("backend {backend}: {}", texts.join("; "))),
            fix: clean(&fixes.join("; ")),
        }
    }
}

/// The message of an error with its code, as a report shows it.
fn told(error: &Error) -> String {
    format!("{} ({})", error.message.trim_end_matches('.'), error.code)
}

fn is_late(error: &Error) -> bool {
    error.detail.get("deadline").is_some_and(|d| d == true)
}

/// Runs one probe to its deadline. One that could not ask is no fault of what
/// it is about, unless it is the probe of the way itself.
async fn run_one(
    launcher: &KubernetesLauncher,
    chk: &str,
    limit: Duration,
    probe: impl Future<Output = Result<Findings>>,
) -> ProbeResult {
    let mut out = Findings::default();
    // On the heap: the six run at once, and their states are large.
    match tokio::time::timeout(limit, Box::pin(probe)).await {
        Ok(Ok(found)) => out = found,
        Ok(Err(error)) if !is_late(&error) => {
            if chk == REACH {
                out.problem(told(&error), reach::FIX);
            } else {
                out.not_run(format!("not seen: {}", told(&error)), SEE_REACH);
            }
        }
        _ => {
            let limit = limit.as_secs();
            out.problem(
                format!("the cluster did not answer within the {limit} seconds of this probe"),
                "look at the API server and the way to it, and run the command again",
            );
        }
    }
    out.result(chk, launcher.name())
}

/// CHK-LIFE-03 and CHK-LIFE-04, which every launcher gives.
pub(super) async fn run(launcher: &KubernetesLauncher, deadline: Instant) -> Result<CheckReport> {
    let route = route::probe(launcher, deadline).await;
    let canary = ProbeResult {
        chk: "CHK-LIFE-04".into(),
        outcome: ProbeOutcome::NotAttempted,
        reason: Some(ProbeReason::NotApplicable),
        text: format!(
            "backend {}: a cluster has no canary accounts; the network test of the operator \
             (CHK-KUBE-04) shows the network policy alone",
            launcher.name()
        ),
        fix: String::new(),
    };
    Ok(CheckReport {
        backend: launcher.name().to_owned(),
        results: vec![route, canary],
    })
}

/// CHK-KUBE-01 to CHK-KUBE-06, one result for each. A probe that fails does
/// not keep the others from running.
pub(super) async fn cluster(launcher: &KubernetesLauncher) -> Vec<ProbeResult> {
    let deadline = Instant::now() + PROBE;
    let (reach, namespace, rights, networks, boundary, storage) = tokio::join!(
        run_one(launcher, REACH, PROBE, reach::probe(launcher, deadline)),
        run_one(
            launcher,
            "CHK-KUBE-02",
            PROBE,
            namespace::probe(launcher, deadline)
        ),
        run_one(
            launcher,
            "CHK-KUBE-03",
            PROBE,
            rights::probe(launcher, deadline)
        ),
        run_one(
            launcher,
            "CHK-KUBE-04",
            PROBE,
            networks::probe(launcher, deadline)
        ),
        run_one(
            launcher,
            "CHK-KUBE-05",
            boundary::LIMIT,
            boundary::probe(launcher)
        ),
        run_one(
            launcher,
            "CHK-KUBE-06",
            PROBE,
            storage::probe(launcher, deadline)
        ),
    );
    vec![reach, namespace, rights, networks, boundary, storage]
}

/// What a question gives that the Role may not allow.
enum Seen<T> {
    Here(T),
    Absent,
    Refused,
}

async fn ask<T>(
    launcher: &KubernetesLauncher,
    question: impl Future<Output = kube::Result<T>>,
) -> Result<Seen<T>> {
    match question.await {
        Ok(object) => Ok(Seen::Here(object)),
        Err(kube::Error::Api(status)) if status.code == 404 => Ok(Seen::Absent),
        Err(kube::Error::Api(status)) if status.code == 403 => Ok(Seen::Refused),
        Err(error) => {
            let late = ErrorCode::LauncherUnavailable;
            Err(client::unavailable(launcher.name(), &error, late))
        }
    }
}

/// Every object of a kind, page by page. The deadline of the client ends it.
async fn all<K>(api: Api<K>, labels: &str) -> kube::Result<Vec<K>>
where
    K: Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    let mut out = Vec::new();
    let mut page = ListParams::default().limit(PAGE).labels(labels);
    loop {
        let list = api.list(&page).await?;
        out.extend(list.items);
        match list.metadata.continue_.filter(|c| !c.is_empty()) {
            Some(token) => page = page.continue_token(&token),
            None => return Ok(out),
        }
    }
}
