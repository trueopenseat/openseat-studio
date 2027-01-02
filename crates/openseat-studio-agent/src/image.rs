//! The job that brings an image into the storage of a person (HLPR-05). The
//! root helper starts it as the person, with the environment of Podman. It
//! is a command of the agent, because the agent is on every host and runs in
//! every image.

use openseat_studio_types::helper::NOT_IN_REGISTRY;
use openseat_studio_types::image::ImageRef;
use openseat_studio_types::names::{AGENT_PROGRAM, READY_IMAGE, podman_options};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, ExitCode, ExitStatus, Stdio};

const COMMAND: &str = "pull-image";
const PODMAN: &str = "/usr/bin/podman";

/// What the job is told: the image, the name that it gets when it is ready,
/// and how the person is mapped in the session.
#[derive(Debug, PartialEq, Eq)]
struct Job {
    image: ImageRef,
    ready: String,
    namespace: String,
    user: String,
    /// The storage of the person and the directory for what is not kept.
    root: PathBuf,
    run_root: PathBuf,
}

/// The arguments come from the root helper. They are read here all the same:
/// what is no such value does not become an option of Podman.
fn read(args: &[String]) -> Option<Job> {
    let [image, ready, namespace, user, root, run_root] = args else {
        return None;
    };
    let key = ready.strip_prefix(READY_IMAGE)?.strip_prefix(':')?;
    let ids = |text: &str, between: &str| {
        let (uid, gid) = text.split_once(between)?;
        Some((uid.parse::<u32>().ok()?, gid.parse::<u32>().ok()?))
    };
    let mapped = namespace.strip_prefix("keep-id:uid=");
    let good = key.len() == 16
        && key.bytes().all(|b| b.is_ascii_hexdigit())
        && (namespace == "keep-id" || mapped.is_some_and(|m| ids(m, ",gid=").is_some()))
        && ids(user, ":").is_some()
        && root.starts_with('/')
        && run_root.starts_with('/');
    let image = ImageRef::parse(image).filter(|i| !i.is_id() && good)?;
    Some(Job {
        image,
        ready: ready.clone(),
        namespace: namespace.clone(),
        user: user.clone(),
        root: root.into(),
        run_root: run_root.into(),
    })
}

/// The commands, in their order. The second makes the copy of the layers
/// that the mapping of the person needs, which can take minutes and does not
/// fit into a start. The third says that all of it was done.
fn commands(job: &Job) -> [Vec<String>; 3] {
    let image = job.image.to_string();
    let run = [
        "run",
        "--rm",
        "--pull=never",
        "--cgroups=split",
        "--network=none",
        "--log-driver=none",
        "--image-volume=ignore",
        "--no-healthcheck",
        "--systemd=false",
        "--workdir=/",
    ];
    let mut run: Vec<String> = run.map(String::from).into();
    run.extend([
        format!("--userns={}", job.namespace),
        format!("--user={}", job.user),
        format!("--mount=type=bind,src={AGENT_PROGRAM},dst={AGENT_PROGRAM},ro"),
        format!("--entrypoint={AGENT_PROGRAM}"),
        image.clone(),
        "--version".into(),
    ]);
    [
        vec!["pull".into(), "--quiet".into(), image.clone()],
        run,
        vec!["tag".into(), image, job.ready.clone()],
    ]
}

/// Whether Podman says with this line that the registry has no such image. It
/// ends every failure with the same status.
fn says_missing(line: &str) -> bool {
    line.trim_end().ends_with(": manifest unknown")
}

/// Runs Podman, and hands on what it says. The second value is whether the
/// registry did not have the image.
fn run(mut podman: Command) -> std::io::Result<(ExitStatus, bool)> {
    let mut child = podman
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut is_missing = false;
    if let Some(said) = child.stderr.take() {
        for line in BufReader::new(said).split(b'\n') {
            let line = line?;
            let line = String::from_utf8_lossy(&line);
            is_missing |= says_missing(&line);
            eprintln!("{line}");
        }
    }
    Ok((child.wait()?, is_missing))
}

/// Does the job where the arguments ask for it. What Podman says goes to the
/// journal of the unit.
pub fn main(args: &[String]) -> Option<ExitCode> {
    let (first, rest) = args.split_first()?;
    if first != COMMAND {
        return None;
    }
    let Some(job) = read(rest) else {
        eprintln!("{COMMAND}: not the arguments of the root helper");
        return Some(ExitCode::from(2));
    };
    for args in commands(&job) {
        let mut podman = Command::new(PODMAN);
        podman
            .arg("--log-level=error")
            .args(podman_options(&job.root, &job.run_root))
            .args(&args);
        match run(podman) {
            Ok((status, _)) if status.success() => {}
            Ok((_, is_missing)) => {
                // The helper takes the last line for the reason.
                if is_missing {
                    eprintln!("{NOT_IN_REGISTRY}");
                }
                return Some(ExitCode::FAILURE);
            }
            Err(e) => {
                eprintln!("{PODMAN} cannot be run: {e}");
                return Some(ExitCode::FAILURE);
            }
        }
    }
    Some(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    const READY: &str = "localhost/openseat-studio-ready:0123456789abcdef";

    fn job(words: &[&str]) -> Vec<String> {
        args(&[words, &["/a", "/b"]].concat())
    }

    #[test]
    fn the_job_takes_what_the_helper_makes_and_nothing_else() {
        let image = "registry.example/a:1";
        assert!(read(&job(&[image, READY, "keep-id", "1000:1000"])).is_some());
        assert!(read(&job(&[image, READY, "keep-id:uid=33,gid=33", "33:33"])).is_some());
        for bad in [
            vec![image, READY, "keep-id"],
            vec!["--all", READY, "keep-id", "1:1"],
            vec![image, "localhost/other:0123456789abcdef", "keep-id", "1:1"],
            vec![image, READY, "host", "1:1"],
            vec![image, READY, "keep-id:uid=33", "1:1"],
            vec![image, READY, "keep-id", "root"],
        ] {
            assert_eq!(read(&job(&bad)), None, "{bad:?}");
        }
        let words = [image, READY, "keep-id", "1:1", "a", "/b"];
        assert_eq!(read(&args(&words)), None);
        assert!(main(&args(&["--version"])).is_none());
        assert!(main(&args(&[COMMAND, "--all"])).is_some());
    }

    /// AT-DEPL-07-2: the two answers of Podman 4.9, and of a shell in its place.
    #[test]
    fn a_registry_without_the_image_is_told_from_one_that_fails() {
        let missing = "Error: initializing source docker://registry.example/a@sha256:00: reading manifest sha256:00 in registry.example/a: manifest unknown";
        let down = "Error: initializing source docker://registry.example/a@sha256:00: pinging container registry registry.example: connection refused";
        for (said, expected) in [(missing, true), (down, false)] {
            assert_eq!(says_missing(said), expected);
            let mut shell = Command::new("/bin/sh");
            shell.args(["-c", "echo \"$1\" >&2; exit 125", "sh", said]);
            let (status, is_missing) = run(shell).unwrap();
            assert_eq!((status.code(), is_missing), (Some(125), expected));
        }
    }

    #[test]
    fn the_first_container_has_the_mapping_and_no_network() {
        let words = job(&["registry.example/a:1", READY, "keep-id", "1000:1000"]);
        let [pull, run, tag] = commands(&read(&words).unwrap());
        assert_eq!(pull.last().unwrap(), "registry.example/a:1");
        for word in [
            "--rm",
            "--network=none",
            "--userns=keep-id",
            "--cgroups=split",
        ] {
            assert!(run.iter().any(|a| a == word), "{word}");
        }
        assert_eq!(run.last().unwrap(), "--version");
        assert_eq!(tag[2], READY);
    }
}
