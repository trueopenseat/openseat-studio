//! The keys of a backend of the kind `kubernetes` (KUBE-06, KINS-06,
//! HOME-05).

use super::Backend;
use super::reader::Document;
use crate::error::ErrorCode;
use crate::image::ImageRef;
use crate::kubernetes::identity::{IdentityMode, Subject};
use crate::kubernetes::names::is_label_name;
use crate::kubernetes::network::{Cidr, Forbidden, forbidden};
use crate::kubernetes::quantity::Quantity;
use crate::units::Duration;
use std::net::IpAddr;
use std::path::PathBuf;

/// A cluster and the namespace of its sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kubernetes {
    /// Where the pods, the home claims and the network policies are.
    pub session_namespace: String,
    /// The account that each pod names. It has no rights.
    pub session_service_account: String,
    /// `None` is the cluster that the Studio runs in.
    pub kubeconfig_file: Option<PathBuf>,
    /// `None` is the context that the file names itself.
    pub kube_context: Option<String>,
    /// `allow_insecure_skip_tls_verify`.
    pub skip_tls_verify: bool,
    /// What a session may reach beside the resolver and the Studio.
    pub egress_destinations: Vec<Cidr>,
    /// Public addresses of the cluster itself.
    pub cluster_cidrs: Vec<Cidr>,
    /// `allow_insecure_unverified_network_policy`.
    pub unverified_network_policy: bool,
    /// The image with the agent, by its digest.
    pub agent_image: ImageRef,
    /// The most that each container writes outside its volumes.
    pub ephemeral_storage_limit: Quantity,
    /// Whether `supplementalGroupsPolicy` is `Strict` in allocated mode. In
    /// directory mode it always is.
    pub require_supplemental_groups_policy: bool,
    /// A profile of AppArmor on the nodes, which have a label with its name.
    /// `None` is that of the runtime.
    pub apparmor_profile: Option<String>,
    /// How long the home of a deleted user is kept from the cleanup.
    pub home_cleanup_grace_period: Duration,
    /// Where the homes are, which goes with the identity mode.
    pub homes: Homes,
}

/// The homes of a backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Homes {
    /// A claim for each user, for ids that the Studio gave.
    Allocated {
        /// The storage class of a new claim.
        storage_class: String,
        /// Its size.
        claim_size: Quantity,
    },
    /// One claim with everybody's homes, for the ids of the directory.
    Directory {
        /// Its name.
        claim: String,
        /// The servers behind it, which no session may reach.
        servers: Vec<IpAddr>,
        /// Who else may make pods or write the owner mapping.
        operator_subjects: Vec<Subject>,
        /// Whether the storage takes pods with a user namespace.
        user_namespaces: bool,
    },
}

impl Kubernetes {
    /// The mode that its homes go with.
    #[must_use]
    pub const fn identity_mode(&self) -> IdentityMode {
        match self.homes {
            Homes::Allocated { .. } => IdentityMode::Allocated,
            Homes::Directory { .. } => IdentityMode::Directory,
        }
    }

    /// The servers with everybody's homes, which are none in allocated mode.
    #[must_use]
    pub fn storage_servers(&self) -> &[IpAddr] {
        match &self.homes {
            Homes::Allocated { .. } => &[],
            Homes::Directory { servers, .. } => servers,
        }
    }

    /// Whether a default route is open and nothing says which public
    /// addresses the cluster has.
    #[must_use]
    pub fn may_reach_the_cluster(&self) -> bool {
        let open = |c: &Cidr| c.is_default_route();
        self.cluster_cidrs.is_empty() && self.egress_destinations.iter().any(open)
    }
}

/// Keys that are for one mode alone.
const OF_ALLOCATED: [&str; 2] = ["storage_class", "home_claim_size"];
const OF_DIRECTORY: [&str; 2] = ["shared_home_claim", "shared_home_servers"];

/// What stands in for a value that was refused. No configuration comes of it.
fn no_image() -> ImageRef {
    ImageRef::parse("registry.invalid/none").unwrap_or_else(|| unreachable!("a good reference"))
}

pub(super) fn read(d: &mut Document<'_>, entry: &str) -> Kubernetes {
    let at = |key: &str| format!("{entry}.{key}");
    let directory = d.text(&at("identity_mode")) == IdentityMode::Directory.as_str();
    let (own, others, mode) = if directory {
        (&OF_DIRECTORY[..], OF_ALLOCATED, "directory")
    } else {
        (&OF_ALLOCATED[..1], OF_DIRECTORY, "allocated")
    };
    for key in ["session_namespace", "agent_image"].iter().chain(own) {
        if !d.is_set(&at(key)) {
            d.refuse(ErrorCode::ConfigMissingKey, &at(key), "is missing");
        }
    }
    for key in others {
        if d.is_set(&at(key)) {
            let what = format!("has no meaning with identity_mode = \"{mode}\"; remove it");
            d.wrong(&at(key), &what);
        }
    }
    let quantity = |d: &Document<'_>, key: &str| {
        let text = d.text(&at(key));
        // A wrong one was reported by the walk.
        Quantity::parse(&text).or_else(|| Quantity::parse("10Gi"))
    };
    let cidrs = |d: &Document<'_>, key: &str| -> Vec<Cidr> {
        let texts = d.texts(&at(key));
        texts.iter().filter_map(|t| Cidr::parse(t)).collect()
    };
    let subjects: Vec<_> = d
        .texts(&at("operator_subjects"))
        .iter()
        .filter_map(|t| Subject::parse(t))
        .collect();
    let user_namespaces = d.flag(&at("directory_user_namespaces"));
    let unverified = d.flag(&at("allow_insecure_unverified_network_policy"));
    let homes = if directory {
        let servers = d.texts(&at("shared_home_servers"));
        if unverified {
            d.wrong(
                &at("allow_insecure_unverified_network_policy"),
                "cannot be true with identity_mode = \"directory\": the network policies keep each session from the server with everybody's homes",
            );
        }
        Homes::Directory {
            claim: d.text(&at("shared_home_claim")),
            servers: servers.iter().filter_map(|t| t.parse().ok()).collect(),
            operator_subjects: subjects,
            user_namespaces,
        }
    } else {
        for (key, is_used) in [
            ("operator_subjects", !subjects.is_empty()),
            ("directory_user_namespaces", user_namespaces),
        ] {
            if is_used {
                d.wrong(&at(key), "is for identity_mode = \"directory\" only");
            }
        }
        Homes::Allocated {
            storage_class: d.text(&at("storage_class")),
            claim_size: quantity(d, "home_claim_size").unwrap_or_else(|| unreachable!("a number")),
        }
    };
    let context = at("kube_context");
    if d.is_set(&context) && !d.is_set(&at("kubeconfig_file")) {
        d.wrong(&context, "needs kubeconfig_file beside it");
    }
    let apparmor = at("apparmor_profile");
    let apparmor_profile = d.opt_text(&apparmor);
    if apparmor_profile
        .as_ref()
        .is_some_and(|p| p == "unconfined" || !is_label_name(p))
    {
        d.wrong(
            &apparmor,
            "has to name a profile with up to 63 letters, digits, \"-\", \"_\" and \".\", because \
             its name is in the label of the nodes that have it, and \"unconfined\" is none",
        );
    }
    let kube = Kubernetes {
        session_namespace: d.text(&at("session_namespace")),
        session_service_account: d.text(&at("session_service_account")),
        kubeconfig_file: d.opt_path(&at("kubeconfig_file")),
        kube_context: d.opt_text(&context),
        skip_tls_verify: d.flag(&at("allow_insecure_skip_tls_verify")),
        egress_destinations: cidrs(d, "egress_destinations"),
        cluster_cidrs: cidrs(d, "cluster_cidrs"),
        unverified_network_policy: unverified,
        agent_image: ImageRef::parse(&d.text(&at("agent_image"))).unwrap_or_else(no_image),
        ephemeral_storage_limit: quantity(d, "ephemeral_storage_limit")
            .unwrap_or_else(|| unreachable!("a number")),
        require_supplemental_groups_policy: d.flag(&at("require_supplemental_groups_policy")),
        apparmor_profile,
        home_cleanup_grace_period: d.span(&at("home_cleanup_grace_period")),
        homes,
    };
    let reaches = |entry: &Cidr| Some((*entry, forbidden(entry, kube.storage_servers())?));
    if let Some((entry, why)) = kube.egress_destinations.iter().find_map(reaches) {
        let why = match why {
            Forbidden::Metadata => "metadata addresses of a cloud",
            Forbidden::StorageServer => "an address of shared_home_servers",
        };
        let what = format!("has the entry \"{entry}\", which reaches {why}");
        d.wrong(&at("egress_destinations"), &what);
    }
    kube
}

/// Refuses a namespace that a second backend would keep home claims in: both
/// would mean one claim by the name of a user (HOME-02).
pub(super) fn one_namespace_each(d: &mut Document<'_>, backends: &[Backend]) {
    let mut seen: Vec<&str> = Vec::new();
    for (n, backend) in (1..).zip(backends) {
        let allocated = backend
            .kubernetes
            .as_ref()
            .filter(|k| k.identity_mode() == IdentityMode::Allocated);
        let Some(kube) = allocated.filter(|k| !k.session_namespace.is_empty()) else {
            continue;
        };
        if seen.contains(&kube.session_namespace.as_str()) {
            d.wrong(
                &format!("backends[{n}].session_namespace"),
                "is that of another backend with identity_mode = \"allocated\" too",
            );
        }
        seen.push(&kube.session_namespace);
    }
}
