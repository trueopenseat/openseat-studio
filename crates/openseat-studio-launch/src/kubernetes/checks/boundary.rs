//! CHK-KUBE-05: the admission boundary of directory mode (KUBE-04).

use super::Findings;
use crate::kubernetes::{KubernetesLauncher, admission};
use openseat_studio_types::error::{ErrorCode, Result};
use std::time::{Duration, Instant};

/// What the whole of it may take. Each question has ten seconds, and a fault
/// is looked at again for up to 90, because the cluster learns of a changed
/// policy late.
pub(super) const LIMIT: Duration = Duration::from_secs(120);

const FIX: &str = "apply packaging/kubernetes/directory again, take the rights of the named holders away or name \
     them in operator_subjects, and never delete the policy or its binding";

pub(super) async fn probe(launcher: &KubernetesLauncher) -> Result<Findings> {
    let mut out = Findings::default();
    let Some(found) = admission::examine(launcher, Instant::now() + LIMIT).await? else {
        out.ok(
            "identity_mode is allocated, which has no admission boundary: the Studio gives each \
             person an id of their own",
        );
        return Ok(out);
    };
    let code = ErrorCode::KubernetesAdmissionBoundaryBroken;
    for what in found.broken {
        out.problem(format!("{what} ({code})"), FIX);
    }
    if !out.has_problem() {
        out.ok(
            "the admission policy, its binding and the owner mapping are in place, the right dry-run \
             pod was admitted and each wrong one was denied",
        );
    }
    if !found.exempt.is_empty() {
        let holders = found.exempt.join(", ");
        out.ok(format!("trusted beside the Studio: {holders}"));
    }
    for note in found.notes {
        out.ok(note);
    }
    Ok(out)
}
