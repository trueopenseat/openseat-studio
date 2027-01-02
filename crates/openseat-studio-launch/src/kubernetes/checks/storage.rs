//! CHK-KUBE-06: where the homes are (HOME-02, HOME-03, HOME-05).

use super::{Findings, Seen, all, ask};
use crate::kubernetes::claims::amount;
use crate::kubernetes::{KubernetesLauncher, client};
use k8s_openapi::api::core::v1::PersistentVolumeClaim;
use k8s_openapi::api::storage::v1::StorageClass;
use kube::api::Api;
use openseat_studio_types::config::Homes;
use openseat_studio_types::error::{ErrorCode, Result};
use openseat_studio_types::id::UserId;
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::kubernetes::names::{LABEL_USER, home_claim};
use openseat_studio_types::kubernetes::pod::{LOCAL_STATE_ENV, local_state};
use openseat_studio_types::kubernetes::quantity::Quantity;
use openseat_studio_types::names::LABEL_INSTALLATION;
use std::time::Instant;

/// How the name of every home claim begins.
const PREFIX: &str = "openseat-studio-home-";
/// How many claims one finding names.
const NAMED: usize = 10;

pub(super) async fn probe(launcher: &KubernetesLauncher, deadline: Instant) -> Result<Findings> {
    let client = client::connect(launcher, deadline).await?;
    let mut out = Findings::default();
    match &launcher.config().homes {
        Homes::Allocated {
            storage_class,
            claim_size,
        } => {
            let classes: Api<StorageClass> = Api::all(client.clone());
            let claims: Api<PersistentVolumeClaim> = Api::default_namespaced(client);
            let (class, claims) = tokio::try_join!(
                ask(launcher, classes.get(storage_class)),
                ask(launcher, all(claims, "")),
            )?;
            of_class(class, storage_class, &mut out);
            match claims {
                Seen::Here(claims) => of_claims(launcher, &claims, claim_size, &mut out),
                _ => out.not_run(
                    "not seen: the Studio may not list the home claims",
                    "see CHK-KUBE-03",
                ),
            }
        }
        Homes::Directory { claim, .. } => {
            let claims: Api<PersistentVolumeClaim> = Api::default_namespaced(client);
            of_shared(ask(launcher, claims.get(claim)).await?, claim, &mut out);
        }
    }
    Ok(out)
}

fn of_class(class: Seen<StorageClass>, name: &str, out: &mut Findings) {
    const KEEPS: &str = "set storage_class to a class with reclaimPolicy: Retain; another one deletes a home with its claim";
    let code = ErrorCode::ConfigBadValue;
    let class = match class {
        Seen::Here(class) => class,
        Seen::Absent => {
            return out.problem(
                format!("the storage class {name} is not there ({code})"),
                KEEPS,
            );
        }
        Seen::Refused => {
            return out.warning(format!(
                "unverified: the Studio may not read the storage class {name}, so nothing here shows \
                 that it keeps a volume whose claim is gone; kubectl get storageclass {name} shows it, \
                 and a ClusterRole with get storageclasses lets this probe read it, as \
                 packaging/kubernetes/storage-readback has it"
            ));
        }
    };
    // What the API takes for each where nothing is written.
    let reclaim = class.reclaim_policy.as_deref().unwrap_or("Delete");
    let binding = class.volume_binding_mode.as_deref().unwrap_or("Immediate");
    let grows = class.allow_volume_expansion.unwrap_or(false);
    let text = format!(
        "the storage class {name} has the provisioner {}, the binding mode {binding} and the reclaim \
         policy {reclaim}, and its volumes {}",
        class.provisioner,
        if grows { "can grow" } else { "cannot grow" }
    );
    if reclaim == "Retain" {
        out.ok(text);
    } else {
        out.problem(format!("{text} ({code})"), KEEPS);
    }
}

/// The size that was asked for.
fn size(of: &PersistentVolumeClaim) -> Option<Quantity> {
    amount(of.spec.as_ref()?.resources.as_ref()?.requests.as_ref())
}

/// Judges the claims of this installation, and those that have such a name
/// and no whole labels: nobody would find the home in them.
fn of_claims(
    launcher: &KubernetesLauncher,
    claims: &[PersistentVolumeClaim],
    wanted: &Quantity,
    out: &mut Findings,
) {
    let own = launcher.settings.installation.to_string();
    let (mut good, mut others) = (0, 0);
    let (mut unlabelled, mut small) = (Vec::new(), Vec::new());
    for claim in claims {
        let name = claim.metadata.name.as_deref().unwrap_or_default();
        let label = |key: &str| {
            let labels = claim.metadata.labels.as_ref();
            labels.and_then(|l| l.get(key)).map(String::as_str)
        };
        let of = label(LABEL_INSTALLATION);
        let user = label(LABEL_USER).and_then(|u| UserId::parse(u).ok());
        let is_whole = user.is_some_and(|u| home_claim(u) == name);
        match of {
            Some(of) if of != own => others += 1,
            Some(_) if is_whole => {
                good += 1;
                if size(claim).is_none_or(|has| has.bytes() < wanted.bytes()) {
                    small.push(name);
                }
            }
            _ if of.is_some() || name.starts_with(PREFIX) => unlabelled.push(name),
            _ => {}
        }
    }
    let named = |names: &[&str]| {
        let more = names.len().saturating_sub(NAMED);
        let shown = names[..names.len() - more].join(", ");
        if more == 0 {
            shown
        } else {
            format!("{shown} and {more} more")
        }
    };
    if !unlabelled.is_empty() {
        out.warning(format!(
            "no home of this installation by its labels {LABEL_INSTALLATION} and {LABEL_USER}, or not \
             by its name: {}",
            named(&unlabelled)
        ));
    }
    if !small.is_empty() {
        out.warning(format!(
            "smaller than home_claim_size {wanted}, because the class refused the growth or nobody \
             started a session since: {}",
            named(&small)
        ));
    }
    if others > 0 {
        out.ok(format!("{others} claims belong to another installation"));
    }
    out.ok(format!("{good} home claims have their labels"));
    out.ok(format!(
        "the state of a product is on the same claim beside the home ({LOCAL_STATE_ENV}, {}) and stays",
        local_state(IdentityMode::Allocated)
    ));
}

pub(super) fn of_shared(found: Seen<PersistentVolumeClaim>, name: &str, out: &mut Findings) {
    let fix =
        "make the claim with everybody's homes in the session namespace, or set shared_home_claim";
    let claim = match found {
        Seen::Here(claim) => claim,
        Seen::Absent => {
            return out.problem(
                format!(
                    "the home claim {name} is not there ({})",
                    ErrorCode::IdentityHomeMissing
                ),
                fix,
            );
        }
        Seen::Refused => {
            return out.not_run(
                format!("not seen: the Studio may not read the home claim {name}"),
                "see CHK-KUBE-03",
            );
        }
    };
    let phase = claim.status.as_ref().and_then(|s| s.phase.as_deref());
    if claim.metadata.deletion_timestamp.is_some() {
        out.problem(format!("the home claim {name} is being deleted"), fix);
    } else if phase == Some("Lost") {
        out.problem(format!("the home claim {name} has lost its volume"), fix);
    } else if phase == Some("Bound") {
        out.ok(format!("the home claim {name} is there and has its volume"));
    } else {
        out.warning(format!(
            "the home claim {name} has no volume yet, so no session starts until it has one"
        ));
    }
    out.ok("fsGroup is unset on every session pod, so the cluster changes the owner of no file");
    out.ok(format!(
        "the state of a product is not on the shared storage but in the pod ({LOCAL_STATE_ENV}, {}), \
         and goes with it, as everything outside the home does",
        local_state(IdentityMode::Directory)
    ));
}
