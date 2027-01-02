//! What stands in a session pod, and how the server speaks to the agent in it
//! by arguments (KUBE-01, KUBE-03).

use super::identity::{IdentityMode, supplementary};
use crate::endpoint::AgentUrl;
use crate::identity::PosixIdentity;
use crate::names::{AGENT_PROGRAM, RUNTIME_ROOT, is_account_name};
use std::net::IpAddr;
use std::path::PathBuf;

/// The container that brings the agent, from `agent_image`.
pub const INSTALL_CONTAINER: &str = "install-agent";
/// The container that checks the ids and the home, from the session image.
pub const INIT_CONTAINER: &str = "init-pod";
/// The container with the session.
pub const SESSION_CONTAINER: &str = "session";

/// What stands first where the last line of a log says that the cluster ended
/// the pod, and not its program.
pub const ENDED_BY_CLUSTER: &str =
    "the cluster ended the pod, and the session can be started again: ";
/// The same where the program got more than it may have.
pub const ENDED_BY_LIMIT: &str = "the session used more than its limit: ";

/// Where the program stands in the agent image.
pub const AGENT_IN_IMAGE: &str = "/openseat-studio-agent";

/// A volume of the pod that is no claim and no Secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scratch {
    /// Its name.
    pub name: &'static str,
    /// Where it is mounted.
    pub path: &'static str,
    /// Its limit. `None` is the one of `ephemeral_storage_limit`.
    pub size: Option<&'static str>,
    /// Whether it is in memory.
    pub in_memory: bool,
}

/// The program of the agent, which `install-agent` writes and the other
/// containers only read.
pub const AGENT_VOLUME: Scratch = Scratch {
    name: "agent",
    path: "/usr/lib/openseat-studio",
    size: Some("128Mi"),
    in_memory: false,
};
/// The files `passwd` and `group`. `init-pod` writes them here, and the
/// session has them as [`IDENTITY_FILES`], one by one and read-only.
pub const IDENTITY_VOLUME: Scratch = Scratch {
    name: "identity",
    path: "/run/openseat-studio-identity",
    size: Some("16Mi"),
    in_memory: false,
};
/// The parent of the runtime directory.
pub const RUN_VOLUME: Scratch = Scratch {
    name: "run",
    path: RUNTIME_ROOT,
    size: Some("16Mi"),
    in_memory: true,
};
/// The directory for everybody's scratch files.
pub const TMP_VOLUME: Scratch = Scratch {
    name: "tmp",
    path: "/tmp",
    size: None,
    in_memory: false,
};
/// State of editors that must not lie on NFS, in directory mode only.
pub const STATE_VOLUME: Scratch = Scratch {
    name: "state",
    path: "/run/openseat-studio-state",
    size: None,
    in_memory: false,
};

/// Each file of [`IDENTITY_VOLUME`], and the file of the image that it covers.
pub const IDENTITY_FILES: [(&str, &str); 2] = [("passwd", "/etc/passwd"), ("group", "/etc/group")];

/// The volume with the home claim.
pub const HOME_VOLUME: &str = "home";
/// Where the home claim is mounted. The home is a directory in it.
pub const HOME_MOUNT: &str = "/home/openseat-studio";
/// The state directory of an allocated session, on the claim beside the home.
pub const ALLOCATED_STATE: &str = "/home/openseat-studio/state";

/// The volume with the bootstrap Secret.
pub const BOOTSTRAP_VOLUME: &str = "bootstrap";
/// Where the Secret is mounted, as a whole directory. Only then does a new
/// token reach a pod that runs.
pub const BOOTSTRAP_MOUNT: &str = "/run/openseat-studio-bootstrap";
/// The mode of its files.
pub const BOOTSTRAP_MODE: i32 = 0o444;

/// Stands in the plan for the shell of the person. The server cannot look into
/// an image, so the agent puts there what `init-pod` wrote into the account.
/// No file has this path.
pub const ACCOUNT_SHELL: &str = "/usr/lib/openseat-studio/shell-of-the-account";

/// In an allocated session the mount of the claim, never the home itself.
pub const HOME_VOLUME_ENV: &str = "OPENSEAT_STUDIO_HOME_VOLUME";
/// In every session the directory for state that must not lie on NFS.
pub const LOCAL_STATE_ENV: &str = "OPENSEAT_STUDIO_LOCAL_STATE";

/// The home in a pod. That of the directory describes other hosts.
#[must_use]
pub fn home(mode: IdentityMode, account: &str) -> PathBuf {
    let directory = match mode {
        IdentityMode::Allocated => "home",
        IdentityMode::Directory => account,
    };
    PathBuf::from(HOME_MOUNT).join(directory)
}

/// The directory of [`LOCAL_STATE_ENV`].
#[must_use]
pub const fn local_state(mode: IdentityMode) -> &'static str {
    match mode {
        IdentityMode::Allocated => ALLOCATED_STATE,
        IdentityMode::Directory => STATE_VOLUME.path,
    }
}

/// With what `init-pod` ends. The server reads the number back from the pod
/// (KUBE-05, step 9), and the text of the end says more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum InitExit {
    /// The home does not exist.
    HomeMissing = 10,
    /// The home is not a directory, has another owner or a mode that is too
    /// wide, or the claim cannot be written.
    HomeNotOwned = 11,
    /// The process has other ids than it was told.
    IdentityDiffers = 12,
    /// The image has no shell and the session needs one.
    NoShell = 13,
    /// The node does not let one process signal another.
    SignalRefused = 14,
}

impl InitExit {
    /// Reads an exit code.
    #[must_use]
    pub const fn from_code(code: i32) -> Option<Self> {
        Some(match code {
            10 => Self::HomeMissing,
            11 => Self::HomeNotOwned,
            12 => Self::IdentityDiffers,
            13 => Self::NoShell,
            14 => Self::SignalRefused,
            _ => return None,
        })
    }
}

/// The word that starts each program of the pod.
const INSTALL: &str = "install";
const INIT_POD: &str = "init-pod";
const RUN: &str = "run";
const PROBE: &str = "probe";
const CANARY: &str = "network-canary";

/// The command of [`INSTALL_CONTAINER`].
#[must_use]
pub fn install_command() -> Vec<String> {
    [AGENT_IN_IMAGE, INSTALL, AGENT_VOLUME.path]
        .map(str::to_owned)
        .into()
}

/// What `init-pod` is told: who the session is to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitPod {
    /// Whether it makes the home.
    pub mode: IdentityMode,
    /// The uid.
    pub uid: u32,
    /// The gid. In allocated mode it is the group of the volumes too.
    pub gid: u32,
    /// The supplementary groups, ascending and without the gid.
    pub groups: Vec<u32>,
    /// The name of the account.
    pub name: String,
    /// Whether an image without a shell is refused.
    pub needs_shell: bool,
}

impl InitPod {
    /// For an identity that was resolved.
    #[must_use]
    pub fn of(mode: IdentityMode, identity: &PosixIdentity, needs_shell: bool) -> Self {
        Self {
            mode,
            uid: identity.uid,
            gid: identity.gid,
            groups: supplementary(identity),
            name: identity.name.clone(),
            needs_shell,
        }
    }

    /// The home that it makes ready.
    #[must_use]
    pub fn home(&self) -> PathBuf {
        home(self.mode, &self.name)
    }

    /// The command of [`INIT_CONTAINER`].
    #[must_use]
    pub fn command(&self) -> Vec<String> {
        let groups: Vec<_> = self.groups.iter().map(u32::to_string).collect();
        let mut out: Vec<String> = [
            AGENT_PROGRAM,
            INIT_POD,
            "--identity-mode",
            self.mode.as_str(),
            "--uid",
            &self.uid.to_string(),
            "--gid",
            &self.gid.to_string(),
            "--groups",
            &groups.join(","),
            "--name",
            &self.name,
        ]
        .map(str::to_owned)
        .into();
        if self.needs_shell {
            out.push("--needs-shell".into());
        }
        out
    }

    /// Reads the arguments behind the word `init-pod`, in any order.
    fn parse(args: &[String]) -> Option<Self> {
        let mut flags = Flags(args);
        let groups = flags.value("--groups")?;
        let groups = match groups.as_str() {
            "" => Vec::new(),
            list => list
                .split(',')
                .map(|g| g.parse().ok())
                .collect::<Option<_>>()?,
        };
        let asked = Self {
            mode: IdentityMode::from_word(&flags.value("--identity-mode")?)?,
            uid: flags.value("--uid")?.parse().ok()?,
            gid: flags.value("--gid")?.parse().ok()?,
            groups,
            name: flags.value("--name")?,
            needs_shell: flags.has("--needs-shell"),
        };
        let known = |a: &String| a == "--needs-shell" || !a.starts_with("--");
        let count = 10 + usize::from(asked.needs_shell);
        let one_each = args.len() == count && args.iter().filter(|a| !known(a)).count() == 5;
        (one_each && asked.uid != 0 && asked.gid != 0 && is_account_name(&asked.name))
            .then_some(asked)
    }
}

/// Arguments of the form `--name value`.
struct Flags<'a>(&'a [String]);

impl Flags<'_> {
    fn has(&self, name: &str) -> bool {
        self.0.iter().any(|a| a == name)
    }

    fn value(&mut self, name: &str) -> Option<String> {
        let at = self.0.iter().position(|a| a == name)?;
        self.0.get(at + 1).cloned()
    }
}

/// The command of [`SESSION_CONTAINER`]. The process limit stands here,
/// because a pod has no field for it.
#[must_use]
pub fn session_command(max_processes: Option<u32>) -> Vec<String> {
    let mut out: Vec<String> = [AGENT_PROGRAM, RUN, "--bootstrap-from-secret"]
        .map(str::to_owned)
        .into();
    if let Some(limit) = max_processes {
        out.extend(["--max-processes".to_owned(), limit.to_string()]);
    }
    out
}

/// What a probe of the kubelet asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// Whether the agent runs.
    Startup,
    /// Whether it is connected to the Studio.
    Readiness,
}

impl Probe {
    /// The command of the probe.
    #[must_use]
    pub fn command(self) -> Vec<String> {
        let what = match self {
            Self::Startup => "startup",
            Self::Readiness => "readiness",
        };
        [AGENT_PROGRAM, PROBE, what].map(str::to_owned).into()
    }
}

/// The port on which the second canary pod listens.
pub const CANARY_PORT: u16 = 8491;
/// The variable with the certificates for [`NetworkCanary::Try`], as PEM text.
/// It is no secret. A pod of directory mode can mount no file with them.
pub const CANARY_ANCHOR_ENV: &str = "OPENSEAT_STUDIO_CANARY_TRUST_ANCHOR";

/// What a pod of the network test does (KINS-04). Each writes one
/// [`super::evidence::CanaryLine`] into its log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkCanary {
    /// Listen on [`CANARY_PORT`] at every address of the pod, show that this
    /// works from inside, and stay.
    Listen,
    /// Make every attempt once.
    Try {
        /// `agent.url`.
        url: AgentUrl,
        /// Every address of the pod that listens.
        peers: Vec<IpAddr>,
        /// `shared_home_servers`, for directory mode.
        storage_servers: Vec<IpAddr>,
    },
}

impl NetworkCanary {
    /// The command of the pod.
    #[must_use]
    pub fn command(&self) -> Vec<String> {
        let list = |addresses: &[IpAddr]| {
            let texts: Vec<_> = addresses.iter().map(IpAddr::to_string).collect();
            texts.join(",")
        };
        let mut out = vec![AGENT_IN_IMAGE.to_owned(), CANARY.to_owned()];
        match self {
            Self::Listen => out.push("listen".into()),
            Self::Try {
                url,
                peers,
                storage_servers,
            } => {
                out.extend(["try", "--url", url.as_str(), "--peers"].map(str::to_owned));
                out.push(list(peers));
                if !storage_servers.is_empty() {
                    out.extend(["--storage-servers".into(), list(storage_servers)]);
                }
            }
        }
        out
    }

    fn parse(args: &[&str]) -> Option<Self> {
        let list = |text: &str| -> Option<Vec<IpAddr>> {
            text.split(',').map(|a| a.parse().ok()).collect()
        };
        let (url, peers, storage_servers) = match args {
            ["listen"] => return Some(Self::Listen),
            ["try", "--url", url, "--peers", peers] => (url, peers, Vec::new()),
            [
                "try",
                "--url",
                url,
                "--peers",
                peers,
                "--storage-servers",
                servers,
            ] => (url, peers, list(servers)?),
            _ => return None,
        };
        Some(Self::Try {
            url: AgentUrl::parse(url)?,
            peers: list(peers)?,
            storage_servers,
        })
    }
}

/// What the agent of a pod is started for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PodCommand {
    /// Copy the program into this directory.
    Install(PathBuf),
    /// Make the pod ready for its session.
    InitPod(InitPod),
    /// Be the agent of the session.
    Run {
        /// The most processes that the user may have.
        max_processes: Option<u32>,
    },
    /// Answer a probe.
    Probe(Probe),
    /// Be a pod of the network test.
    NetworkCanary(NetworkCanary),
}

impl PodCommand {
    /// Reads the arguments behind the name of the program. `None` where they
    /// are none of these, or not whole.
    #[must_use]
    pub fn parse(args: &[String]) -> Option<Self> {
        let (word, rest) = args.split_first()?;
        let texts: Vec<&str> = rest.iter().map(String::as_str).collect();
        match (word.as_str(), texts.as_slice()) {
            (INSTALL, [to]) if to.starts_with('/') => Some(Self::Install(to.into())),
            (INIT_POD, _) => InitPod::parse(rest).map(Self::InitPod),
            (RUN, ["--bootstrap-from-secret"]) => Some(Self::Run {
                max_processes: None,
            }),
            (RUN, ["--bootstrap-from-secret", "--max-processes", n]) => Some(Self::Run {
                max_processes: Some(n.parse().ok().filter(|n| *n > 0)?),
            }),
            (CANARY, args) => NetworkCanary::parse(args).map(Self::NetworkCanary),
            (PROBE, ["startup"]) => Some(Self::Probe(Probe::Startup)),
            (PROBE, ["readiness"]) => Some(Self::Probe(Probe::Readiness)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ada(groups: &[u32]) -> PosixIdentity {
        PosixIdentity {
            uid: 20001,
            gid: 20002,
            groups: groups.into(),
            name: "ada".into(),
            home: "/home/ada".into(),
            shell: "/bin/zsh".into(),
        }
    }

    /// What the server writes into the pod is what the agent reads.
    #[test]
    fn every_command_of_the_pod_reads_back() {
        let read = |command: Vec<String>, program: &str| {
            assert_eq!(command[0], program);
            PodCommand::parse(&command[1..]).unwrap_or_else(|| panic!("{command:?}"))
        };
        assert_eq!(
            read(install_command(), AGENT_IN_IMAGE),
            PodCommand::Install(AGENT_VOLUME.path.into())
        );
        for (mode, groups, needs_shell) in [
            (IdentityMode::Allocated, &[][..], false),
            (IdentityMode::Directory, &[30002, 20002, 30001], true),
        ] {
            let init = InitPod::of(mode, &ada(groups), needs_shell);
            assert_eq!(
                read(init.command(), AGENT_PROGRAM),
                PodCommand::InitPod(init)
            );
        }
        for max_processes in [None, Some(256)] {
            assert_eq!(
                read(session_command(max_processes), AGENT_PROGRAM),
                PodCommand::Run { max_processes }
            );
        }
        for probe in [Probe::Startup, Probe::Readiness] {
            assert_eq!(
                read(probe.command(), AGENT_PROGRAM),
                PodCommand::Probe(probe)
            );
        }
        let canary = |storage_servers: Vec<IpAddr>| NetworkCanary::Try {
            url: AgentUrl::parse("https://studio.example.com/x").unwrap(),
            peers: vec!["10.42.0.9".parse().unwrap(), "fd42::9".parse().unwrap()],
            storage_servers,
        };
        for canary in [
            NetworkCanary::Listen,
            canary(vec![]),
            canary(vec!["10.20.0.5".parse().unwrap()]),
        ] {
            assert_eq!(
                read(canary.command(), AGENT_IN_IMAGE),
                PodCommand::NetworkCanary(canary)
            );
        }
        assert_eq!(
            AGENT_PROGRAM,
            format!("{}/openseat-studio-agent", AGENT_VOLUME.path)
        );
    }

    #[test]
    fn a_command_that_is_not_whole_is_none() {
        let good = InitPod::of(IdentityMode::Directory, &ada(&[]), false).command()[1..].join(" ");
        assert!(good.contains("--groups  --name ada"), "{good}");
        for bad in [
            "",
            "install",
            "install usr/lib",
            "install /a /b",
            "run",
            "run --bootstrap-from-secret --max-processes 0",
            "run --bootstrap-from-secret --max-processes x",
            "probe",
            "probe liveness",
            "shell",
            "network-canary",
            "network-canary try",
            "network-canary try --url http://x/ --peers 10.0.0.1",
            "network-canary try --url https://x/ --peers ",
            &good.replace("20001", "0"),
            &good.replace("20002", "0"),
            &good.replace("ada", "../x"),
            &good.replace("directory", "host"),
            &format!("{good} --uid 5"),
            &format!("{good} extra"),
            &good.replace("--groups ", "--groups 1,x"),
            &good.replace(" --name ada", ""),
        ] {
            let args: Vec<String> = bad.split(' ').map(str::to_owned).collect();
            assert_eq!(PodCommand::parse(&args), None, "{bad}");
        }
    }

    #[test]
    fn the_home_is_below_the_claim_in_both_modes() {
        let of = |mode| InitPod::of(mode, &ada(&[]), false).home();
        assert_eq!(
            of(IdentityMode::Allocated).to_str(),
            Some("/home/openseat-studio/home")
        );
        assert_eq!(
            of(IdentityMode::Directory).to_str(),
            Some("/home/openseat-studio/ada")
        );
    }

    #[test]
    fn an_exit_code_reads_back() {
        for exit in [
            InitExit::HomeMissing,
            InitExit::HomeNotOwned,
            InitExit::IdentityDiffers,
            InitExit::NoShell,
            InitExit::SignalRefused,
        ] {
            assert_eq!(InitExit::from_code(exit as i32), Some(exit));
        }
        assert_eq!(InitExit::from_code(0), None);
        assert_eq!(InitExit::from_code(15), None);
    }
}
