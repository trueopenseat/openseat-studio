//! The agent in a pod of Kubernetes: what its containers are started with
//! (KUBE-01, KUBE-03, KINS-04). The words and arguments stand in
//! [`openseat_studio_types::kubernetes::pod`], where the server takes them
//! from too.

mod init;
mod install;
mod message;
mod network_canary;
pub(crate) mod probe;
mod shell;

use crate::bootstrap::Source;
use crate::run;
use openseat_studio_types::kubernetes::pod::PodCommand;
use std::process::ExitCode;

/// Does what the arguments say. `None` where they are not for a pod.
///
/// The text of a failure goes to the log of the container and to the message
/// that the kubelet keeps of it.
#[must_use]
pub fn main(args: &[String]) -> Option<ExitCode> {
    let done = match PodCommand::parse(args)? {
        PodCommand::Install(directory) => install::run(&directory),
        PodCommand::InitPod(asked) => init::run(&asked),
        PodCommand::Run { max_processes } => {
            shell::set().map(|()| run::main(Source::Secret, max_processes))
        }
        PodCommand::Probe(probe) => probe::run(probe),
        PodCommand::NetworkCanary(canary) => network_canary::run(&canary),
    };
    Some(done.unwrap_or_else(|error| {
        message::say(&error.message);
        ExitCode::FAILURE
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_words_of_a_pod_are_taken() {
        let of = |text: &str| {
            let args: Vec<_> = text.split_whitespace().map(str::to_owned).collect();
            main(&args)
        };
        for other in ["", "--version", "shell", "install"] {
            assert!(of(other).is_none(), "{other}");
        }
        // Here is no pod.
        assert_eq!(of("probe startup"), Some(ExitCode::FAILURE));
    }
}
