//! CHK-KUBE-04: the network policies that select session pods, and what the
//! network test of the operator showed (KINS-04). The same judgement stops a
//! launch, and this tells more of it.

use super::Findings;
use crate::kubernetes::network::{self, Network};
use crate::kubernetes::{KubernetesLauncher, client};
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, ListParams};
use openseat_studio_types::config::Homes;
use openseat_studio_types::error::{ErrorCode, Result};
use openseat_studio_types::kubernetes::evidence::{Family, NetworkEvidence, Reached, Target};
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::kubernetes::network::NFS_PORT;
use openseat_studio_types::names::{LABEL_MANAGED_BY, PRODUCT};
use openseat_studio_types::time::Timestamp;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// How many pods are asked for their addresses. All have the same families.
const PODS: u32 = 100;
/// How long a server of the homes may take to answer.
const ANSWER: Duration = Duration::from_secs(3);

pub(super) async fn probe(launcher: &KubernetesLauncher, deadline: Instant) -> Result<Findings> {
    let client = client::connect(launcher, deadline).await?;
    let pods: Api<Pod> = Api::default_namespaced(client);
    let (network, families) =
        tokio::try_join!(network::read(launcher, deadline), families(launcher, &pods),)?;
    let mut out = Findings::default();
    let code = ErrorCode::KubernetesNetworkPolicyUnverified;
    if let Some(fault) = network.fault() {
        out.problem(
            format!("{fault} ({code})"),
            "take the other policies away and apply the manifests of packaging/kubernetes again; \
             what sessions are to reach belongs into egress_destinations",
        );
    }
    let told = told(&network);
    if !told.is_empty() {
        out.ok(told);
    }
    let doubt = network.doubt.or_else(|| {
        let record = network.record.as_ref()?;
        untested(record, &families)
    });
    if let Some(doubt) = doubt {
        let text =
            format!("nothing shows that the cluster enforces the policies: {doubt} ({code})");
        if network::is_accepted(launcher) {
            out.warning(format!(
                "{text}; allow_insecure_unverified_network_policy accepts it"
            ));
        } else {
            out.problem(text, again(launcher));
        }
    }
    if let (Some(record), Homes::Directory { servers, .. }) =
        (&network.record, &launcher.config().homes)
    {
        let families = &record.result.families;
        let tried = servers
            .iter()
            .filter(|s| families.contains(&Family::of(**s)));
        let tried: Vec<_> = tried.map(|s| SocketAddr::from((*s, NFS_PORT))).collect();
        control(&tried, &mut out).await;
    }
    if let Some(record) = &network.record {
        out.ok(of_record(record, launcher.settings.clock.now()));
    }
    Ok(out)
}

/// Looks whether each server of the homes answers the Studio, which no rule
/// keeps from it. One that answers nobody looks to the network test like one
/// that a rule closes. The Hub asks for such a control too, `net_verdict` in
/// `crates/openseat-exec/src/kubernetes/protect.rs` at
/// 489131b37549fe6f0b7360abc048ff3f370f41a9.
pub(super) async fn control(servers: &[SocketAddr], out: &mut Findings) {
    let tries: Vec<_> = servers
        .iter()
        .map(|server| tokio::spawn(tokio::time::timeout(ANSWER, TcpStream::connect(*server))))
        .collect();
    let mut silent = Vec::new();
    for (server, answer) in servers.iter().zip(tries) {
        if !matches!(answer.await, Ok(Ok(Ok(_)))) {
            silent.push(server.to_string());
        }
    }
    if !silent.is_empty() {
        out.warning(format!(
            "nothing answers the Studio itself at {} of shared_home_servers, so that no session \
             reached it shows no rule: look at the address, and make the network test while the \
             server answers. With a firewall that closes the servers to all pods this is as it \
             should be",
            silent.join(", ")
        ));
    }
}

/// How the operator makes the test. Directory mode admits no pod without a
/// person of the mapping.
fn again(launcher: &KubernetesLauncher) -> String {
    let user = match launcher.config().identity_mode() {
        IdentityMode::Allocated => "",
        IdentityMode::Directory => " USER-ID",
    };
    format!(
        "sh packaging/kubernetes/network-test.sh {} PLUGIN/VERSION{user} runs the network test and \
         records it",
        launcher.name()
    )
}

/// The policies of the Studio that are there, with what only the operator
/// knows of them: nothing else can judge where those lead.
fn told(network: &Network) -> String {
    let of = |one: &network::Owned| match &one.way {
        None => one.name.clone(),
        Some(way) => format!("{} to {way}", one.name),
    };
    let all: Vec<String> = network.owned.iter().map(of).collect();
    if all.is_empty() {
        return String::new();
    }
    format!("policies of the Studio: {}", all.join(", "))
}

/// The address families of the session pods that are there now.
async fn families(launcher: &KubernetesLauncher, pods: &Api<Pod>) -> Result<BTreeSet<Family>> {
    let page = ListParams::default()
        .limit(PODS)
        .labels(&format!("{LABEL_MANAGED_BY}={PRODUCT}"));
    let late = ErrorCode::LauncherUnavailable;
    let list = pods.list(&page).await;
    let list = list.map_err(|e| client::unavailable(launcher.name(), &e, late))?;
    let addresses = list.items.into_iter().filter_map(|p| p.status?.pod_ips);
    let addresses = addresses.flatten().filter_map(|a| a.ip.parse().ok());
    Ok(addresses.map(Family::of).collect())
}

/// A family that session pods have now and the pods of the test had not.
fn untested(record: &NetworkEvidence, now: &BTreeSet<Family>) -> Option<String> {
    let new = now.iter().find(|f| !record.result.families.contains(f))?;
    Some(format!(
        "session pods have addresses of {new}, and the network test was made without them"
    ))
}

/// The record in words, family by family. What was not tried is told too.
fn of_record(record: &NetworkEvidence, now: Timestamp) -> String {
    let days = now.since(record.at).as_secs() / 86_400;
    let of_family = |family: &Family| {
        let list = |reached: Reached| {
            let mine = record.result.attempts.iter();
            let mine = mine.filter(|a| (a.family, a.reached) == (*family, reached));
            let names: BTreeSet<&str> = mine.map(|a| a.target.as_str()).collect();
            let names: Vec<&str> = names.into_iter().collect();
            if names.is_empty() {
                "nothing".to_owned()
            } else {
                names.join(", ")
            }
        };
        format!(
            "over {family} it reached {}, did not reach {}, and found no address for {}",
            list(Reached::Yes),
            list(Reached::No),
            list(Reached::NoAddress)
        )
    };
    let families: Vec<String> = record.result.families.iter().map(of_family).collect();
    let without = Family::ALL
        .iter()
        .filter(|f| !record.result.families.contains(f));
    let without = without.map(|f| format!("the pods had no address of {f}"));
    let told: Vec<String> = families.into_iter().chain(without).collect();
    let servers = record.result.attempts.iter();
    let servers = servers
        .filter(|a| a.target == Target::StorageServer)
        .count();
    format!(
        "the network test was recorded {days} days ago and made with the plugin {} (as the \
         operator said; another plugin since then is not seen here), the version {} of the cluster \
         and {servers} servers of homes; {}",
        record.cni,
        record.cluster_version,
        told.join("; ")
    )
}
