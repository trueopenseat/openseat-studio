//! Directory mode (KUBE-02, KUBE-04): each session has the uid and the groups
//! that the person has everywhere, and all homes lie on one claim. The uid is
//! then what separates people, so nothing starts unless the cluster itself is
//! seen to refuse a pod with another one.
//!
//! Nothing here opens the way to the cluster. [`super::admission`] does, and
//! keeps what the dry runs found.

pub(super) mod boundary;
pub(super) mod dry_run;
pub(super) mod evidence;
pub(super) mod holders;
pub(super) mod mapping;
pub(super) mod pod;

#[cfg(test)]
mod cluster_test;
#[cfg(test)]
pub(super) mod tests;
