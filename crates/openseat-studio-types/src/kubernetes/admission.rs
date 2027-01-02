//! What the admission policy of directory mode and the server have to agree
//! on (KUBE-04). The manifest is held against it by a test.

/// The parts of a pod that the policy judges, and the operations on them. A
/// deletion is never judged.
pub const JUDGED: [(&str, [&str; 2]); 2] = [
    ("pods", ["CREATE", "UPDATE"]),
    ("pods/ephemeralcontainers", ["CREATE", "UPDATE"]),
];

/// The words before the version of the mapping, with which a message about
/// the identity of a pod ends.
pub const MAPPING_VERSION: &str = "the mapping of the version ";

/// The `resourceVersion` of the mapping by which the policy judged, out of
/// its message. It differs from that of the mapping where the API server
/// goes on with an old one (DL-423).
#[must_use]
pub fn judged_version(message: &str) -> Option<&str> {
    let (_, version) = message.rsplit_once(MAPPING_VERSION)?;
    let good = |c: char| c.is_ascii_alphanumeric();
    (!version.is_empty() && version.chars().all(good)).then_some(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_ends_with_the_version() {
        let message = "ValidatingAdmissionPolicy 'x' with binding 'x-y' denied request: \
                       the ids are not those of the owner in the mapping of the version 3354";
        assert_eq!(judged_version(message), Some("3354"));
        for bad in [
            "",
            "the ids are not those of the owner",
            "the mapping of the version ",
            "the mapping of the version 33 54",
            "the mapping of the version 3354.",
        ] {
            assert_eq!(judged_version(bad), None, "{bad}");
        }
    }
}
