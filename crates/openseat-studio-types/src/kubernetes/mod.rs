//! What the parts of the Kubernetes backend agree on: the server, the
//! launcher, the agent in the pod, and the manifests that the operator
//! installs (KUBE, KINS, TOPO, HOME).
//!
//! Every name that a manifest and the code share stands in [`names`],
//! [`pod`], [`network`] or [`role`] and nowhere else. The test
//! `tests/kubernetes_manifests.rs` of the launch crate holds
//! `packaging/kubernetes` equal to them. No type here needs the client
//! library, so the agent and the command of a person stay free of it.

pub mod admission;
pub mod evidence;
pub mod homes;
pub mod identity;
pub mod names;
pub mod network;
pub mod pod;
pub mod quantity;
pub mod role;
