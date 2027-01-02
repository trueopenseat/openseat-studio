//! The owner mapping (KUBE-04): which ids each user has, as somebody else
//! than the Studio wrote it down.

use k8s_openapi::api::core::v1::ConfigMap;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::kubernetes::identity::{mapping_entry, supplementary};
use openseat_studio_types::kubernetes::names::{OWNER_MAPPING, SHARED_HOME_KEY};
use serde::Deserialize;
use std::collections::BTreeMap;

/// The mapping at one moment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::kubernetes) struct Mapping {
    /// Its `resourceVersion`, which the policy repeats.
    pub version: String,
    entries: BTreeMap<String, String>,
}

/// The value of one user.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    uid: u32,
    gid: u32,
    fs_group: Option<u32>,
    supplementary_groups: Vec<u32>,
}

/// A user of the mapping with the ids that a pod of theirs has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::kubernetes) struct Mapped {
    pub owner: UserId,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

/// Reads a value, which has one form only: the policy compares texts.
fn read(text: &str) -> Option<Entry> {
    let entry: Entry = serde_json::from_str(text).ok()?;
    let groups = &entry.supplementary_groups;
    let one_form = mapping_entry(entry.uid, entry.gid, entry.fs_group, groups) == text;
    (one_form && entry.uid != 0 && entry.gid != 0).then_some(entry)
}

impl Mapping {
    pub fn of(object: ConfigMap) -> Self {
        Self {
            version: object.metadata.resource_version.unwrap_or_default(),
            entries: object.data.unwrap_or_default(),
        }
    }

    /// The claim with everybody's homes, as the policy knows it.
    pub fn claim(&self) -> Option<&str> {
        self.entries.get(SHARED_HOME_KEY).map(String::as_str)
    }

    /// The users in the order of their ids, without those of whom no pod
    /// could be admitted. The key with the claim is none.
    pub fn people(&self) -> impl Iterator<Item = Mapped> + '_ {
        self.entries.iter().filter_map(|(key, value)| {
            let owner = UserId::parse(key).ok()?;
            let entry = read(value).filter(|e| e.fs_group.is_none())?;
            Some(Mapped {
                owner,
                uid: entry.uid,
                gid: entry.gid,
                groups: entry.supplementary_groups,
            })
        })
    }

    /// The groups of a user whose sign-in gives none (SIGN-12, the route with
    /// numbers in the claims).
    pub fn groups(&self, owner: UserId) -> Result<Vec<u32>> {
        let entry = self.entries.get(&owner.to_string());
        match entry.map(|text| read(text)) {
            Some(Some(entry)) => Ok(entry.supplementary_groups),
            Some(None) => Err(conflict("The entry of this user", "cannot be read", None)),
            None => Err(conflict("This user", "has no entry", None)),
        }
    }

    /// Refuses a launch as somebody else than the mapping says. The answer
    /// has the entry that would fit, for the operator who writes it.
    pub fn judge(&self, owner: UserId, identity: &PosixIdentity) -> Result<()> {
        let groups = supplementary(identity);
        let wanted = mapping_entry(identity.uid, identity.gid, None, &groups);
        match self.entries.get(&owner.to_string()) {
            Some(entry) if *entry == wanted => Ok(()),
            Some(_) => Err(conflict(
                "The entry of this user",
                "is not the one of their account",
                Some(wanted),
            )),
            None => Err(conflict("This user", "has no entry", Some(wanted))),
        }
    }
}

fn conflict(who: &str, what: &str, wanted: Option<String>) -> Error {
    let error = Error::new(
        ErrorCode::IdentityMappingConflict,
        format!("{who} {what} in the owner mapping of the cluster, which its operator writes."),
    )
    .with("mapping", OWNER_MAPPING);
    match wanted {
        Some(entry) => error.with("expected", entry),
        None => error,
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{ada, mapping, user};
    use super::*;

    fn with(change: impl FnOnce(&mut BTreeMap<String, String>)) -> Mapping {
        let mut mapping = Mapping::of(mapping("7"));
        change(&mut mapping.entries);
        mapping
    }

    #[test]
    fn the_key_with_the_claim_is_no_person() {
        let mapping = with(|_| {});
        assert_eq!(mapping.claim(), Some("homes"));
        assert_eq!(mapping.version, "7");
        let people: Vec<_> = mapping.people().map(|p| (p.owner, p.uid)).collect();
        assert_eq!(people, [(user(1), 1001), (user(2), 1002)]);
    }

    /// The policy denies every pod of such a user, so none can serve a probe.
    #[test]
    fn an_entry_of_another_form_is_nobody() {
        for bad in [
            "",
            "{}",
            r#"{"uid":0,"gid":7,"fs_group":null,"supplementary_groups":[]}"#,
            r#"{"uid":7,"gid":0,"fs_group":null,"supplementary_groups":[]}"#,
            r#"{"uid":7,"gid":7,"fs_group":9,"supplementary_groups":[]}"#,
            r#"{"uid":7,"gid":7,"fs_group":null,"supplementary_groups":[2,1]}"#,
            r#"{"uid":7, "gid":7,"fs_group":null,"supplementary_groups":[]}"#,
            r#"{"gid":7,"uid":7,"fs_group":null,"supplementary_groups":[]}"#,
            r#"{"uid":7,"gid":7,"fs_group":null,"supplementary_groups":[],"name":"x"}"#,
        ] {
            let mapping = with(|e| {
                e.insert(user(1).to_string(), bad.into());
            });
            let people: Vec<_> = mapping.people().map(|p| p.uid).collect();
            assert_eq!(people, [1002], "{bad}");
        }
    }

    /// AT-IDEN-07-6: no entry, another uid, a further group, another order.
    #[test]
    fn at_iden_07_6_a_mapping_that_disagrees_refuses() {
        let good = r#"{"uid":1001,"gid":1001,"fs_group":null,"supplementary_groups":[27,100]}"#;
        assert_eq!(with(|_| {}).judge(user(1), &ada()), Ok(()));
        let others = [
            None,
            Some(r#"{"uid":1002,"gid":1001,"fs_group":null,"supplementary_groups":[27,100]}"#),
            Some(r#"{"uid":1001,"gid":1001,"fs_group":null,"supplementary_groups":[27,100,101]}"#),
            Some(r#"{"gid":1001,"uid":1001,"fs_group":null,"supplementary_groups":[27,100]}"#),
            Some(r#"{"uid":1001,"gid":1001,"fs_group":1001,"supplementary_groups":[27,100]}"#),
        ];
        for other in others {
            let mapping = with(|e| {
                e.remove(&user(1).to_string());
                e.extend(other.map(|o| (user(1).to_string(), o.to_owned())));
            });
            let error = mapping.judge(user(1), &ada()).unwrap_err();
            assert_eq!(error.code, ErrorCode::IdentityMappingConflict, "{other:?}");
            assert_eq!(error.detail["expected"], good);
        }
    }

    #[test]
    fn the_groups_of_a_user_are_those_of_the_entry() {
        let mapping = with(|e| {
            e.insert(user(2).to_string(), "nonsense".into());
        });
        assert_eq!(mapping.groups(user(1)).unwrap(), [27, 100]);
        for other in [user(2), user(3)] {
            let error = mapping.groups(other).unwrap_err();
            assert_eq!(error.code, ErrorCode::IdentityMappingConflict);
        }
    }
}
