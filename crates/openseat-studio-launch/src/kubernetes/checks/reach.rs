//! CHK-KUBE-01: the API answers, the cluster is new enough, and its clock is
//! that of the Studio. Where the clocks differ, a new pod can seem to be from
//! before its start was written down, and such a start fails.

use super::Findings;
use crate::kubernetes::{KubernetesLauncher, client};
use http_body_util::BodyExt;
use k8s_openapi::jiff::fmt::rfc2822::DateTimeParser;
use kube::client::Body;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::kubernetes::evidence::minor_version;
use openseat_studio_types::kubernetes::names::OLDEST_CLUSTER;
use openseat_studio_types::time::Timestamp;
use std::time::{Duration, Instant};

pub(super) const FIX: &str = "look at kubeconfig_file and kube_context of the backend, at the way to the API server and \
     at the account that the Studio has there";
/// How far the clocks may differ.
const CLOCKS: Duration = Duration::from_secs(2);

pub(super) async fn probe(launcher: &KubernetesLauncher, deadline: Instant) -> Result<Findings> {
    let late = ErrorCode::LauncherUnavailable;
    let failed = |e: &kube::Error| client::unavailable(launcher.name(), e, late);
    let connected = client::connect(launcher, deadline).await?;
    let question = http::Request::get("/version")
        .body(Body::empty())
        .map_err(|e| Error::new(ErrorCode::InternalUnexpected, e.to_string()))?;
    let clock = &launcher.settings.clock;
    let before = clock.now();
    let answer = connected.send(question).await.map_err(|e| failed(&e))?;
    let after = clock.now();
    let (head, body) = answer.into_parts();
    let body = body.collect().await.map_err(|e| failed(&e))?.to_bytes();
    let mut out = Findings::default();
    if !head.status.is_success() {
        let code = head.status.as_u16();
        out.problem(
            format!("the cluster answers the question for its version with the status {code}"),
            FIX,
        );
        return Ok(out);
    }
    version(&body, &mut out);
    let date = head.headers.get(http::header::DATE);
    clocks(
        date.and_then(|d| d.to_str().ok()),
        (before, after),
        &mut out,
    );
    Ok(out)
}

fn version(body: &[u8], out: &mut Findings) {
    let answer: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let of = |name: &str| answer[name].as_str().unwrap_or("").to_owned();
    let whole = match of("gitVersion") {
        whole if whole.is_empty() => format!("{}.{}", of("major"), of("minor")),
        whole => whole,
    };
    let (major, minor) = OLDEST_CLUSTER;
    let code = ErrorCode::KubernetesClusterTooOld;
    let fix = format!("bring the cluster to Kubernetes {major}.{minor} or newer");
    match minor_version(&whole) {
        None => out.problem(
            format!(
                "the cluster does not say its version, and the Studio needs {major}.{minor} or newer ({code})"
            ),
            FIX,
        ),
        Some(found) if found < OLDEST_CLUSTER => out.problem(
            format!(
                "the cluster has the version {whole}, and the Studio needs {major}.{minor} or newer ({code})"
            ),
            fix,
        ),
        Some(_) => out.ok(format!("the API answers, with the version {whole}")),
    }
}

/// Compares the clocks. The header has whole seconds, and the answer was
/// written at some moment between the two times.
fn clocks(date: Option<&str>, (before, after): (Timestamp, Timestamp), out: &mut Findings) {
    let read = date.and_then(|d| DateTimeParser::new().parse_timestamp(d).ok());
    let Some(there) = read.map(|d| Timestamp::from_millis(d.as_millisecond())) else {
        out.warning("the clock of the cluster is not compared: the answer has no date");
        return;
    };
    let (ahead, behind) = (before.since(there), there.since(after));
    if ahead <= CLOCKS + Duration::from_secs(1) && behind <= CLOCKS {
        out.ok("the clocks agree");
        return;
    }
    let (by, way) = if behind > CLOCKS {
        (behind, "behind")
    } else {
        (ahead, "ahead of")
    };
    out.warning(format!(
        "the clock of the Studio is {} seconds {way} that of the cluster, and starts can fail by that",
        by.as_secs()
    ));
}

#[cfg(test)]
mod tests {
    use super::super::Weight;
    use super::*;

    fn weight(date: Option<&str>, after: u64) -> (Weight, String) {
        // 10:00:00 on the first day of 2027.
        let at = Timestamp::parse("2027-01-01T10:00:00.000Z").unwrap();
        let mut out = Findings::default();
        clocks(date, (at, at.plus(Duration::from_secs(after))), &mut out);
        out.seen.remove(0)
    }

    #[test]
    fn clocks_that_differ_by_more_than_two_seconds_are_a_warning() {
        let of = |time: &str| weight(Some(&format!("Fri, 01 Jan 2027 {time} GMT")), 0).0;
        for good in ["10:00:00", "10:00:02", "09:59:57"] {
            assert_eq!(of(good), Weight::Ok, "{good}");
        }
        for bad in ["10:00:03", "09:59:56", "11:00:00"] {
            assert_eq!(of(bad), Weight::Warning, "{bad}");
        }
        // An answer that took its time shows less.
        let slow = weight(Some("Fri, 01 Jan 2027 10:00:05 GMT"), 4);
        assert_eq!(slow.0, Weight::Ok);
        let (_, text) = weight(Some("Fri, 01 Jan 2027 10:01:00 GMT"), 0);
        assert!(text.contains("60 seconds behind"), "{text}");
    }

    #[test]
    fn a_clock_that_was_not_seen_is_told() {
        for date in [None, Some("yesterday")] {
            assert_eq!(weight(date, 0).0, Weight::Warning);
        }
    }
}
