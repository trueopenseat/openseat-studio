//! The two probes of this backend: the way of an agent to the server, and
//! the canary (BKND-02, HOST-05).

use super::SystemdLauncher;
use crate::*;
use openseat_studio_types::helper::{Attempt, AttemptOutcome, Attempts, Probe, Resources};
use openseat_studio_types::names;
use openseat_studio_types::units::{Cpu, Size};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

const AGENT: &str = "CHK-LIFE-03";
const CANARY: &str = "CHK-LIFE-04";
const VERSION_WAIT: Duration = Duration::from_secs(5);

fn result(chk: &str, outcome: ProbeOutcome, text: String, fix: &str) -> ProbeResult {
    ProbeResult {
        chk: chk.to_owned(),
        outcome,
        reason: (outcome == ProbeOutcome::NotAttempted).then_some(ProbeReason::NotRun),
        text,
        fix: fix.to_owned(),
    }
}

/// The smallest profile with every limit. The agent needs little; the limit
/// of the memory is what the canary goes over.
fn smallest() -> Resources {
    Resources {
        cpu: Cpu::parse("0.5"),
        memory: Some(Size::mib(64)),
        processes: Some(64),
    }
}

impl SystemdLauncher {
    pub(super) async fn probes(&self, deadline: Instant) -> CheckReport {
        CheckReport {
            backend: self.backend.name.clone(),
            results: vec![self.agent_route().await, self.canary(deadline).await],
        }
    }

    async fn agent_route(&self) -> ProbeResult {
        let name = &self.backend.name;
        let problem = |what: String, fix: &str| {
            let text = format!("backend {name}: {what}");
            result(AGENT, ProbeOutcome::Problem, text, fix)
        };
        let Some(version) = agent_version().await else {
            let what = format!("the agent {} does not run", names::AGENT_PROGRAM);
            return problem(what, "Install the package openseat-studio again.");
        };
        if let Err(what) = self.route().await {
            let fix = "Start openseat-studio, and leave its agent socket as the package makes it.";
            return problem(format!("agent {version}, {what}"), fix);
        }
        let own = env!("CARGO_PKG_VERSION");
        if version != own {
            let text = format!("backend {name}: agent {version} beside the server {own}, route ok");
            let fix = "Install the agent and the server from one package.";
            return result(AGENT, ProbeOutcome::Warning, text, fix);
        }
        let text = format!("backend {name}: agent {version}, route ok");
        result(AGENT, ProbeOutcome::Ok, text, "")
    }

    /// Whether a session could reach the server: every account may connect
    /// to the socket, and somebody answers.
    async fn route(&self) -> std::result::Result<(), String> {
        let socket = &self.agent_socket;
        let shown = socket.display();
        let found = tokio::fs::symlink_metadata(socket)
            .await
            .map_err(|_| format!("there is no agent socket {shown}"))?;
        let dir = match socket.parent() {
            Some(dir) => tokio::fs::metadata(dir).await.ok(),
            None => None,
        };
        if !found.file_type().is_socket() || found.mode() & 0o777 != 0o666 {
            return Err(format!("{shown} is not a socket of the mode 0666"));
        }
        // Whoever may write the directory can put another socket there.
        if dir.is_none_or(|d| d.uid() != found.uid() || d.mode() & 0o022 != 0) {
            return Err(format!(
                "the directory of {shown} is not the server's alone"
            ));
        }
        let connect = tokio::net::UnixStream::connect(socket);
        match tokio::time::timeout(VERSION_WAIT, connect).await {
            Ok(Ok(_)) => Ok(()),
            _ => Err(format!("nobody answers on {shown}")),
        }
    }

    async fn canary(&self, deadline: Instant) -> ProbeResult {
        let name = &self.backend.name;
        let Some((a, b)) = self.backend.canary_users.clone() else {
            let text = format!("backend {name}: no canary accounts are configured");
            let fix = "Set backends[].canary_user_a and backends[].canary_user_b to two \
                       accounts of the host that are for this alone.";
            return result(CANARY, ProbeOutcome::NotAttempted, text, fix);
        };
        // The one that is left out is derived and has no attempt.
        let attempts = Attempt::ALL
            .into_iter()
            .filter(|a| *a != Attempt::SurvivesRestart);
        let ask = Probe {
            backend: name.clone(),
            installation_id: self.installation,
            canary_user_a: a,
            canary_user_b: b,
            attempts: attempts.collect(),
            profile: smallest(),
            network: NetworkRule::DenyAll,
            container_mode: self.container_mode,
        };
        let code = ErrorCode::LauncherStartFailed;
        judge(name, self.helper.call(ask, deadline, code).await)
    }
}

fn judge(name: &str, answer: Result<Attempts>) -> ProbeResult {
    let problem = |text: String, fix: &str| {
        let text = format!("backend {name}: {text}");
        result(CANARY, ProbeOutcome::Problem, text, fix)
    };
    match answer {
        Err(e) if e.code == ErrorCode::LauncherUnavailable => result(
            CANARY,
            ProbeOutcome::NotAttempted,
            format!("backend {name}: {}", e.message),
            "Start openseat-studio-helper.socket.",
        ),
        Err(e) => problem(
            format!("the canary failed with {}: {}", e.code.as_str(), e.message),
            "Read the journal of openseat-studio-helper, and run the command again.",
        ),
        Ok(answer) => {
            let failed: Vec<String> = answer
                .attempts
                .iter()
                .filter(|a| a.outcome != AttemptOutcome::Passed)
                .map(|a| format!("{}: {}", a.attempt.protection(), a.detail))
                .collect();
            if failed.is_empty() {
                let text = format!("backend {name}: canary created and removed");
                result(CANARY, ProbeOutcome::Ok, text, "")
            } else {
                problem(
                    failed.join("; "),
                    "This host does not hold these protections. Start no sessions on it before \
                     the cause is found.",
                )
            }
        }
    }
}

/// The version that the installed agent says it has. This runs with the
/// rights of the server and never as root.
async fn agent_version() -> Option<String> {
    let mut child = tokio::process::Command::new(names::AGENT_PROGRAM)
        .arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let mut text = String::new();
    let out = child.stdout.take()?;
    let read = async {
        out.take(200).read_to_string(&mut text).await.ok()?;
        child.wait().await.ok()
    };
    let ended = tokio::time::timeout(VERSION_WAIT, read).await.ok()??;
    let version = text.trim().strip_prefix("openseat-studio-agent ")?;
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+');
    (ended.success() && !version.is_empty() && version.chars().all(plain))
        .then(|| version.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::helper::Attempted;

    #[test]
    fn a_canary_is_ok_only_with_every_attempt_passed() {
        let answer = |outcome| {
            Ok(Attempts {
                attempts: vec![Attempted {
                    attempt: Attempt::PeerIsolationAttempt,
                    outcome,
                    detail: "seen".into(),
                    reason: None,
                }],
            })
        };
        let passed = judge("host", answer(AttemptOutcome::Passed));
        assert_eq!(passed.outcome, ProbeOutcome::Ok);
        for outcome in [AttemptOutcome::Failed, AttemptOutcome::NotMade] {
            let failed = judge("host", answer(outcome));
            assert_eq!(failed.outcome, ProbeOutcome::Problem);
            assert!(failed.text.contains("peer_isolation"));
        }
        for (code, outcome) in [
            (ErrorCode::LauncherUnavailable, ProbeOutcome::NotAttempted),
            (ErrorCode::LauncherStartFailed, ProbeOutcome::Problem),
            (ErrorCode::LauncherStopFailed, ProbeOutcome::Problem),
        ] {
            let judged = judge("host", Err(Error::of(code)));
            assert_eq!(judged.outcome, outcome);
            assert!(!judged.fix.is_empty());
        }
    }

    /// AT-LNCH-07-6.
    #[tokio::test]
    async fn without_canary_accounts_nothing_is_attempted() {
        let backend = crate::conformance::test_backend("host", BackendKind::Systemd);
        let nowhere = PathBuf::from("/nonexistent/helper.sock");
        let launcher = SystemdLauncher::new(
            backend,
            InstallationId::new(),
            super::super::HelperClient::new(nowhere.clone()),
            nowhere,
        );
        let probe = launcher.canary(Instant::now() + VERSION_WAIT).await;
        assert_eq!(probe.outcome, ProbeOutcome::NotAttempted);
        assert!(probe.fix.contains("canary_user_a") && probe.fix.contains("canary_user_b"));
        assert!(launcher.route().await.is_err());
    }
}
