//! Which ids a session pod may have (KUBE-02, KUBE-04).

use crate::identity::PosixIdentity;
use crate::session::words;
use serde::{Deserialize, Serialize};

words! {
    /// Where a backend takes the ids of its sessions from.
    IdentityMode {
        /// The Studio gives each user a uid of its own range.
        Allocated => "allocated",
        /// The ids are those of the directory of the operator.
        Directory => "directory",
    }
}

/// A subject of the cluster that the operator lets make pods or write the
/// owner mapping beside the Studio (KINS-05).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Subject {
    /// A user, by the name that the cluster knows.
    User(String),
    /// A group.
    Group(String),
    /// A service account.
    ServiceAccount {
        /// Its namespace.
        namespace: String,
        /// Its name.
        name: String,
    },
}

impl Subject {
    /// Reads `user:<name>`, `group:<name>` or
    /// `serviceaccount:<namespace>/<name>`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (kind, name) = text.split_once(':')?;
        if name.is_empty() || name.contains(|c: char| c.is_control() || c.is_whitespace()) {
            return None;
        }
        match kind {
            "user" => Some(Self::User(name.to_owned())),
            "group" => Some(Self::Group(name.to_owned())),
            "serviceaccount" => {
                let (namespace, name) = name.split_once('/')?;
                let good =
                    super::names::is_namespace(namespace) && super::names::is_object_name(name);
                good.then(|| Self::ServiceAccount {
                    namespace: namespace.to_owned(),
                    name: name.to_owned(),
                })
            }
            _ => None,
        }
    }
}

impl std::fmt::Display for Subject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User(name) => write!(f, "user:{name}"),
            Self::Group(name) => write!(f, "group:{name}"),
            Self::ServiceAccount { namespace, name } => {
                write!(f, "serviceaccount:{namespace}/{name}")
            }
        }
    }
}

/// The supplementary groups in the one order that is compared: ascending,
/// none twice, and without the primary one.
#[must_use]
pub fn supplementary(identity: &PosixIdentity) -> Vec<u32> {
    let mut groups = identity.groups.clone();
    groups.retain(|g| *g != identity.gid);
    groups.sort_unstable();
    groups.dedup();
    groups
}

/// The value of one user in the owner mapping. The admission policy makes
/// this text anew out of the pod and wants it to be equal, so there is one form:
/// no white space, and the groups ascending.
#[must_use]
pub fn mapping_entry(uid: u32, gid: u32, fs_group: Option<u32>, groups: &[u32]) -> String {
    let mut groups = groups.to_vec();
    groups.sort_unstable();
    let groups: Vec<String> = groups.iter().map(u32::to_string).collect();
    let fs_group = fs_group.map_or_else(|| "null".to_owned(), |g| g.to_string());
    format!(
        r#"{{"uid":{uid},"gid":{gid},"fs_group":{fs_group},"supplementary_groups":[{}]}}"#,
        groups.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_subject_reads_back() {
        for good in [
            "user:ops@example.com",
            "group:system:operators",
            "serviceaccount:tools/syncer",
        ] {
            assert_eq!(Subject::parse(good).unwrap().to_string(), good);
        }
        for bad in [
            "",
            "ops",
            "user:",
            "user:a b",
            "role:x",
            "serviceaccount:tools",
            "serviceaccount:/x",
            "serviceaccount:A/x",
            "serviceaccount:a/b/c",
        ] {
            assert_eq!(Subject::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_entry_of_the_mapping_has_one_form() {
        assert_eq!(
            mapping_entry(20001, 20001, None, &[30002, 30001]),
            r#"{"uid":20001,"gid":20001,"fs_group":null,"supplementary_groups":[30001,30002]}"#
        );
        assert_eq!(
            mapping_entry(7, 8, Some(9), &[]),
            r#"{"uid":7,"gid":8,"fs_group":9,"supplementary_groups":[]}"#
        );
    }

    #[test]
    fn the_primary_group_is_not_a_supplementary_one() {
        let ada = PosixIdentity {
            uid: 7,
            gid: 8,
            groups: vec![12, 8, 10, 12],
            name: "ada".into(),
            home: "/home/ada".into(),
            shell: "/bin/sh".into(),
        };
        assert_eq!(supplementary(&ada), [10, 12]);
    }
}
