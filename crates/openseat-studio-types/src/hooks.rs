//! Hooks: commands of the operator that run inside a session as the person,
//! before the product starts and after it has ended (HOOK-01). Only the
//! configuration names one, and nothing of the server runs it.

use crate::session::words;
use crate::session_type::Cwd;
use crate::time::Timestamp;
use crate::units::Duration;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The version of `[hooks]` and of the frames that this build knows.
pub const HOOKS_VERSION: u32 = 1;

/// How much of the output of a hook is kept.
pub const MAX_HOOK_OUTPUT: usize = 64 * 1024;

words! {
    /// When a hook runs.
    HookPoint {
        /// After the plan has come and before the product starts.
        Start => "start",
        /// After the product has ended.
        Stop => "stop",
    }
}

words! {
    /// What a failed hook means.
    OnFailure {
        /// The start fails. At a stop it is only told as such.
        Fail => "fail",
        /// It is written down and nothing else.
        Warn => "warn",
    }
}

words! {
    /// How a hook ended.
    HookOutcome {
        /// With status 0.
        Succeeded => "succeeded",
        /// With another status, by a signal, or not started at all.
        Failed => "failed",
        /// It was ended at its time limit.
        TimedOut => "timed_out",
        /// The agent did not run it.
        Refused => "refused",
    }
}

/// One entry of `[[hooks.start]]` or `[[hooks.stop]]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hook {
    /// The program and its arguments. No shell reads them.
    pub command: Vec<String>,
    /// More variables of the environment.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Where it runs.
    pub cwd: Cwd,
    /// How long it may take.
    pub timeout: Duration,
    /// What its failure means.
    pub on_failure: OnFailure,
}

impl Hook {
    /// The one name of a hook: its point, its place and what it runs, without
    /// a word of the command.
    #[must_use]
    pub fn identity(&self, point: HookPoint, index: usize) -> String {
        identity(point, index, &digest(&self.command))
    }
}

words! {
    /// How far the start hook of a generation is.
    HookProgress {
        /// It was not sent.
        Pending => "pending",
        /// It was sent, and nothing was heard.
        Sent => "sent",
        /// It ended with status 0.
        Succeeded => "succeeded",
        /// It ended otherwise, or nobody can tell any more.
        Failed => "failed",
    }
}

/// A start hook in the object row of its generation, which stays as it was
/// when the start began, whatever the configuration says later (HOOK-03).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartHook {
    /// [`Hook::identity`].
    pub identity: String,
    /// What runs.
    #[serde(flatten)]
    pub hook: Hook,
    /// How far it is.
    pub result: HookProgress,
    /// When it was sent.
    #[serde(default)]
    pub sent_at: Option<Timestamp>,
}

impl StartHook {
    /// The rows of a new generation.
    #[must_use]
    pub fn rows(hooks: &[Hook]) -> Vec<Self> {
        let row = |(n, hook): (usize, &Hook)| Self {
            identity: hook.identity(HookPoint::Start, n),
            hook: hook.clone(),
            result: HookProgress::Pending,
            sent_at: None,
        };
        hooks.iter().enumerate().map(row).collect()
    }
}

/// The hooks of the configuration, each list in its order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hooks {
    /// The version that the file states.
    pub version: Option<u32>,
    /// Before the product.
    pub start: Vec<Hook>,
    /// After it.
    pub stop: Vec<Hook>,
}

impl Hooks {
    /// Whether there is none at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.start.is_empty() && self.stop.is_empty()
    }
}

/// `start[0] sha256:<digest>`.
#[must_use]
pub fn identity(point: HookPoint, index: usize, digest: &str) -> String {
    format!("{point}[{index}] sha256:{digest}")
}

/// The SHA-256 of a command, in which no two commands look alike: each word
/// has its length before it.
#[must_use]
pub fn digest(command: &[String]) -> String {
    let mut hash = Sha256::new();
    for word in command {
        hash.update(format!("{}:", word.len()));
        hash.update(word);
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn two_commands_never_have_one_digest() {
        let digest = |words: &[&str]| {
            let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
            super::digest(&words)
        };
        // sha256 of "4:true"
        assert_eq!(
            digest(&["true"]),
            "03efd5e077d6d0767fe3d16e71ee0d5ddd5da60a7819de9bb151c20b0ffcab08"
        );
        assert_ne!(digest(&["a", "b"]), digest(&["ab"]));
        assert_ne!(digest(&["a", ""]), digest(&["a"]));
        assert_ne!(digest(&["a1:b"]), digest(&["a", "b"]));
    }
}
