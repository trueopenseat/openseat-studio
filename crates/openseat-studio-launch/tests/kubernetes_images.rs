//! `packaging/images` says what the programs say: where a pod looks for the
//! agent, and which versions of the products a session type takes.

use openseat_studio_types::kubernetes::pod::AGENT_IN_IMAGE;
use openseat_studio_types::names::AGENT_PROGRAM;
use openseat_studio_types::session_type::{DEFINITIONS_DIR, Definition};
use std::path::PathBuf;

/// The instructions of an image, each on one line.
fn instructions(image: &str) -> Vec<String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/images")
        .join(image)
        .join("Containerfile");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    let whole = lines.join("\n").replace("\\\n", " ");
    let one = |l: &str| l.split_whitespace().collect::<Vec<_>>().join(" ");
    whole.lines().map(one).filter(|l| !l.is_empty()).collect()
}

/// What follows an instruction, each time that it is there.
fn all<'t>(image: &'t [String], instruction: &str) -> Vec<&'t str> {
    let of = |l: &'t String| l.strip_prefix(instruction)?.strip_prefix(' ');
    image.iter().filter_map(of).collect()
}

#[test]
fn every_base_is_pinned_by_its_digest() {
    for name in ["agent", "studio", "session"] {
        let image = instructions(name);
        let bases = all(&image, "FROM");
        assert!(!bases.is_empty(), "{name}");
        for base in bases {
            let reference = base.split(' ').next().unwrap();
            let digest = reference.split_once("@sha256:").map(|(_, d)| d);
            assert!(
                reference == "scratch" || digest.is_some_and(|d| d.len() == 64),
                "{name}: {base}"
            );
        }
    }
}

#[test]
fn no_image_runs_as_root() {
    for name in ["agent", "studio", "session"] {
        let image = instructions(name);
        let user = *all(&image, "USER").last().expect(name);
        // A kubelet cannot judge a name, and refuses it under runAsNonRoot.
        let (uid, gid) = user.split_once(':').expect(name);
        assert!(uid.parse::<u32>().unwrap() > 0, "{name}");
        assert!(gid.parse::<u32>().unwrap() > 0, "{name}");
    }
}

#[test]
fn the_image_of_the_agent_has_it_where_a_pod_looks_and_no_base() {
    let image = instructions("agent");
    assert_eq!(all(&image, "FROM"), ["scratch"]);
    let to = |l: &&str| l.split(' ').next_back() == Some(AGENT_IN_IMAGE);
    assert_eq!(all(&image, "COPY").iter().filter(|l| to(l)).count(), 1);
    let entry = format!("[\"{AGENT_IN_IMAGE}\"]");
    assert_eq!(all(&image, "ENTRYPOINT"), [entry]);
    assert!(all(&image, "RUN").is_empty());
}

#[test]
fn the_image_of_the_server_has_the_session_types_and_no_agent() {
    let image = instructions("studio");
    assert_eq!(*all(&image, "FROM").last().unwrap(), "scratch");
    let text = image.join("\n");
    assert!(text.contains(DEFINITIONS_DIR));
    assert!(!text.contains(AGENT_PROGRAM));
}

#[test]
fn the_example_has_the_versions_that_the_session_types_were_checked_with() {
    let image = instructions("session");
    let arguments = all(&image, "ARG");
    for (argument, product) in [("CODE_SERVER", "code-server"), ("TTYD", "ttyd")] {
        let built_in = Definition::built_in().unwrap();
        let of = built_in.iter().find(|d| d.product == product).unwrap();
        let wanted = format!("{argument}={}", of.version.pinned);
        assert!(arguments.contains(&wanted.as_str()), "{wanted}");
    }
}
