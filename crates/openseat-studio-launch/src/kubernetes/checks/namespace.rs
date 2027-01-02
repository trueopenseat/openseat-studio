//! CHK-KUBE-02: the session namespace, the account of the session pods and
//! the profile that the cluster holds each pod against.

use super::account::{Bound, Reach, account, accounts_of};
use super::{Findings, Seen, all, ask};
use crate::kubernetes::{KubernetesLauncher, client};
use k8s_openapi::api::core::v1::{Namespace, ServiceAccount};
use k8s_openapi::api::rbac::v1::{ClusterRoleBinding, RoleBinding};
use kube::api::Api;
use openseat_studio_types::error::{ErrorCode, Result};
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::kubernetes::names::{
    CONTROL_ROLE, POD_SECURITY_LABELS, POD_SECURITY_LEVEL,
};
use std::time::Instant;

/// A label or an annotation of a namespace by which a service mesh takes it.
struct Mesh {
    key: &'static str,
    is_on: fn(&str) -> bool,
    /// What stands behind the key in the command that turns it off.
    off: &'static str,
    whose: &'static str,
}

/// From the Hub, `injection_labels` in `crates/openseat-exec/src/kubernetes/check.rs`
/// at 489131b37549fe6f0b7360abc048ff3f370f41a9 (Apache-2.0, see NOTICE). The
/// ambient mode of Istio changes no pod, so nothing else shows it.
const MESHES: [Mesh; 6] = [
    Mesh {
        key: "istio-injection",
        is_on: |v| v == "enabled",
        off: "=disabled",
        whose: "the injection of Istio",
    },
    Mesh {
        key: "istio.io/rev",
        is_on: |_| true,
        off: "-",
        whose: "the injection of a revision of Istio",
    },
    Mesh {
        key: "istio.io/dataplane-mode",
        is_on: |v| v != "none",
        off: "=none",
        whose: "the ambient mode of Istio",
    },
    Mesh {
        key: "linkerd.io/inject",
        is_on: |v| v != "disabled",
        off: "=disabled",
        whose: "the injection of Linkerd",
    },
    Mesh {
        key: "kuma.io/sidecar-injection",
        is_on: |v| v == "enabled" || v == "true",
        off: "=disabled",
        whose: "the injection of Kuma",
    },
    Mesh {
        key: "consul.hashicorp.com/connect-inject",
        is_on: |v| v == "true",
        off: "=false",
        whose: "the injection of Consul",
    },
];

pub(super) async fn probe(launcher: &KubernetesLauncher, deadline: Instant) -> Result<Findings> {
    let client = client::connect(launcher, deadline).await?;
    let name = launcher.config().session_namespace.as_str();
    let session = launcher.config().session_service_account.as_str();
    let spaces: Api<Namespace> = Api::all(client.clone());
    let accounts: Api<ServiceAccount> = Api::namespaced(client.clone(), name);
    // Those of every namespace: a right elsewhere is one too.
    let here: Api<RoleBinding> = Api::all(client.clone());
    let everywhere: Api<ClusterRoleBinding> = Api::all(client);
    let (space, found, here, everywhere) = tokio::try_join!(
        ask(launcher, spaces.get(name)),
        ask(launcher, accounts.get(session)),
        ask(launcher, all(here, "")),
        ask(launcher, all(everywhere, "")),
    )?;
    let mut out = Findings::default();
    let mode = launcher.config().identity_mode();
    of_namespace(space, name, mode, &mut out);
    match found {
        Seen::Here(_) => out.ok(format!("the account {session} is there")),
        Seen::Refused => out.warning(format!(
            "unverified: the Studio may not read whether the account {session} is there"
        )),
        Seen::Absent => out.problem(
            format!("the account {session} is not in the namespace {name}, so no pod can start"),
            "apply the manifests of packaging/kubernetes again, or set session_service_account",
        ),
    }
    let both = match (here, everywhere) {
        (Seen::Here(here), Seen::Here(everywhere)) => {
            let here = here.into_iter().map(Bound::from);
            Some(here.chain(everywhere.into_iter().map(Bound::from)))
        }
        _ => None,
    };
    match both {
        None => out.warning(format!(
            "unverified: the Studio may not read whether the account {session} has role bindings; \
             packaging/kubernetes/can-i.sh looks at its rights"
        )),
        Some(all) => of_bindings(all, name, session, &mut out),
    }
    Ok(out)
}

fn of_namespace(space: Seen<Namespace>, name: &str, mode: IdentityMode, out: &mut Findings) {
    let space = match space {
        Seen::Here(space) => space,
        Seen::Absent => {
            return out.problem(
                format!("the session namespace {name} is not there"),
                "apply the manifests of packaging/kubernetes, or set session_namespace",
            );
        }
        Seen::Refused => {
            return out.warning(format!(
                "unverified: the namespace {name} cannot be read: it is not there, or the Role \
                 {CONTROL_ROLE} lacks the verb get for it, so nobody knows whether the profile \
                 {POD_SECURITY_LEVEL} holds ({})",
                ErrorCode::KubernetesRoleInsufficient
            ));
        }
    };
    if space.metadata.deletion_timestamp.is_some() {
        out.problem(
            format!("the session namespace {name} is being deleted, with the homes in it"),
            "find out who deletes it, and take a copy of the homes",
        );
    }
    // The server and `check` refuse a configuration in which they are one.
    out.ok(format!(
        "the session namespace {name} is there and is not that of the Studio"
    ));
    let label = |key: &str| {
        let labels = space.metadata.labels.as_ref();
        labels.and_then(|l| l.get(key)).map(String::as_str)
    };
    for (place, verb, marks) in [
        ("label", "label", &space.metadata.labels),
        ("annotation", "annotate", &space.metadata.annotations),
    ] {
        let value = |key: &str| marks.as_ref()?.get(key);
        let on = MESHES.iter().filter_map(|mesh| {
            let value = value(mesh.key).filter(|value| (mesh.is_on)(value.as_str()))?;
            Some((mesh, value))
        });
        for (
            Mesh {
                key, off, whose, ..
            },
            value,
        ) in on
        {
            out.problem(
                format!(
                    "its {place} {key}: {value} turns {whose} on, which changes the pods of the \
                     sessions or takes their traffic"
                ),
                format!("kubectl {verb} namespace {name} {key}{off} --overwrite"),
            );
        }
    }
    let [enforce, told @ ..] = POD_SECURITY_LABELS;
    if label(enforce) == Some(POD_SECURITY_LEVEL) {
        out.ok(format!("it enforces the profile {POD_SECURITY_LEVEL}"));
    } else {
        let is = label(enforce).unwrap_or("absent");
        let text = format!(
            "it does not enforce the profile {POD_SECURITY_LEVEL}: its label {enforce} is {is}"
        );
        match mode {
            IdentityMode::Allocated => out.warning(text),
            // The admission boundary leans on the profile there (KUBE-04).
            IdentityMode::Directory => out.problem(
                format!("{text} ({})", ErrorCode::KubernetesAdmissionBoundaryBroken),
                format!(
                    "kubectl label namespace {name} {enforce}={POD_SECURITY_LEVEL} --overwrite"
                ),
            ),
        }
    }
    for key in told
        .into_iter()
        .filter(|k| label(k) != Some(POD_SECURITY_LEVEL))
    {
        let is = label(key).unwrap_or("absent");
        out.warning(format!(
            "its label {key} is {is} and not {POD_SECURITY_LEVEL}"
        ));
    }
}

fn of_bindings(
    all: impl Iterator<Item = Bound>,
    namespace: &str,
    session: &str,
    out: &mut Findings,
) {
    let user = account(namespace, session);
    let groups = [accounts_of(namespace)];
    let mut is_free = true;
    for bound in all {
        let role = &bound.role.name;
        match bound.reaches(&user, &groups) {
            None => {}
            Some(Reach::Everybody) if bound.is_of_the_cluster() => {}
            Some(Reach::Everybody) => {
                is_free = false;
                out.warning(format!(
                    "{} gives {role} to every account of the cluster, that of the sessions too",
                    bound.name
                ));
            }
            Some(Reach::Itself) => {
                is_free = false;
                out.problem(
                    format!("{} gives {role} to the account {session}", bound.name),
                    "take the binding away: a session needs no right in the cluster",
                );
            }
        }
    }
    if is_free {
        out.ok(format!("the account {session} has no role bindings"));
    }
}
