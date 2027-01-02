//! What directory mode needs of the record of the network test beyond what
//! every backend needs (DL-434, HOME-03). A program that reaches the server
//! of the homes can say there that it is somebody else, and no admission
//! policy sees that.

use openseat_studio_types::kubernetes::evidence::{
    Attempt, Family, NetworkEvidence, Reached, Target,
};
use std::net::IpAddr;

/// Why the record does not show that the sessions are kept from each server
/// of the homes. The digest of the policies does not see a server that the
/// operator added to the configuration after the test.
pub(in crate::kubernetes) fn untried(
    record: &NetworkEvidence,
    servers: &[IpAddr],
) -> Option<String> {
    let server = servers.iter().find(|s| !was_blocked(record, **s))?;
    Some(format!(
        "the network test did not show that the server {server} of shared_home_servers is out of reach"
    ))
}

fn was_blocked(record: &NetworkEvidence, server: IpAddr) -> bool {
    let result = &record.result;
    // Without an address of this family no pod can call it.
    if !result.families.contains(&Family::of(server)) {
        return true;
    }
    let of_it = |a: &&Attempt| (a.target, a.address) == (Target::StorageServer, Some(server));
    let mut tries = result.attempts.iter().filter(of_it).peekable();
    tries.peek().is_some() && tries.all(|a| a.reached == Reached::No)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::kubernetes::evidence::TestResult;
    use openseat_studio_types::time::Timestamp;

    /// AT-IDEN-07-9, the part of the record.
    #[test]
    fn at_iden_07_9_every_server_of_the_homes_was_tried_and_not_reached() {
        let address = |text: &str| -> IpAddr { text.parse().unwrap() };
        let (server, other) = (address("10.20.0.5"), address("10.20.0.6"));
        let attempt = |target, reached, address| Attempt {
            target,
            family: Family::V4,
            address,
            reached,
        };
        let mut record = NetworkEvidence {
            at: Timestamp::from_millis(1_800_000_000_000),
            result: TestResult {
                families: vec![Family::V4],
                attempts: vec![
                    attempt(Target::KubernetesApi, Reached::No, Some(other)),
                    attempt(Target::StorageServer, Reached::No, Some(server)),
                ],
            },
            cluster_id: "one".into(),
            cluster_version: "v1.33.13+k3s2".into(),
            cni: "calico/3.31".into(),
            policy_digest: "sha256:00".into(),
        };
        assert_eq!(untried(&record, &[]), None);
        assert_eq!(untried(&record, &[server]), None);
        // A pod without IPv6 reaches no server there.
        assert_eq!(untried(&record, &[server, address("2001:db8::5")]), None);
        assert!(
            untried(&record, &[server, other])
                .unwrap()
                .contains("10.20.0.6")
        );
        let again = attempt(Target::StorageServer, Reached::Yes, Some(server));
        record.result.attempts.push(again);
        assert!(untried(&record, &[server]).is_some());
    }
}
