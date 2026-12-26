//! The file that keeps what the canary showed (HOST-05). Root alone can
//! write its directory, so no other program can make evidence for itself.

use super::host::blocking;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::helper::{
    AttemptOutcome, Attempted, Evidence, EvidenceEntry, HostFacts, fact,
};
use openseat_studio_types::launcher::BackendKind;
use openseat_studio_types::names;
use openseat_studio_types::time::{Clock, SystemClock};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

/// Two probes can end at once.
static WRITING: Mutex<()> = Mutex::new(());

/// Keeps the results of the attempts that were made.
pub async fn keep(
    backend: &str,
    kind: BackendKind,
    attempts: &[Attempted],
    facts: &HostFacts,
) -> Result<()> {
    let at = SystemClock.now();
    let judged: std::collections::BTreeMap<_, _> = fact::judged(kind)
        .iter()
        .map(|name| {
            let value = facts.facts.get(*name).cloned().unwrap_or_default();
            ((*name).to_owned(), value)
        })
        .collect();
    let made = attempts
        .iter()
        .filter(|a| a.outcome != AttemptOutcome::NotMade);
    let entries: Vec<EvidenceEntry> = made
        .map(|a| EvidenceEntry {
            protection: a.attempt.protection(),
            attempt: a.attempt,
            passed: a.outcome == AttemptOutcome::Passed,
            detail: a.detail.clone(),
            at,
            facts: judged.clone(),
        })
        .collect();
    let backend = backend.to_owned();
    blocking(move || {
        write(Path::new(names::EVIDENCE_DIR), &backend, kind, &entries).map_err(|e| {
            tracing::error!(error = %e, "the evidence of the canary was not written");
            Error::new(
                ErrorCode::LauncherUnavailable,
                "The evidence of the canary could not be written.",
            )
        })?;
        for entry in entries.iter().filter(|e| e.passed) {
            tracing::info!(
                kind = "helper.canary_evidence_written",
                backend,
                protection = entry.protection.as_str(),
                attempt = ?entry.attempt,
                "evidence was written"
            );
        }
        Ok(())
    })
    .await
}

/// Replaces the entries of the same attempts and leaves the others.
fn write(
    dir: &Path,
    backend: &str,
    kind: BackendKind,
    entries: &[EvidenceEntry],
) -> std::io::Result<()> {
    let _one = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
    let found = std::fs::symlink_metadata(dir)?;
    let own = rustix::process::geteuid().as_raw();
    if !found.is_dir() || found.uid() != own || found.mode() & 0o022 != 0 {
        return Err(std::io::Error::other("the directory is not root's alone"));
    }
    let file = dir.join(format!("{backend}.json"));
    let known = std::fs::read(&file).ok();
    let mut evidence = known
        .and_then(|text| serde_json::from_slice::<Evidence>(&text).ok())
        .filter(|e| e.backend == backend && e.kind == kind)
        .unwrap_or_else(|| Evidence {
            backend: backend.to_owned(),
            kind,
            entries: Vec::new(),
        });
    evidence
        .entries
        .retain(|old| !entries.iter().any(|new| new.attempt == old.attempt));
    evidence.entries.extend_from_slice(entries);
    evidence.entries.sort_by_key(|e| e.attempt);

    let fresh = dir.join(format!(".{backend}.new"));
    let _ = std::fs::remove_file(&fresh);
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&fresh)?;
    out.write_all(&serde_json::to_vec_pretty(&evidence)?)?;
    // Whatever the umask is: every account may read it.
    out.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    out.sync_all()?;
    std::fs::rename(&fresh, &file)?;
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::helper::Attempt;
    use openseat_studio_types::time::Timestamp;

    #[test]
    fn a_new_result_replaces_the_old_one_of_its_attempt_alone() {
        let dir = std::env::temp_dir().join(format!("studio-evidence-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let entry = |attempt: Attempt, passed, ms| EvidenceEntry {
            protection: attempt.protection(),
            attempt,
            passed,
            detail: String::new(),
            at: Timestamp::from_millis(ms),
            facts: Default::default(),
        };
        let read = || {
            let text = std::fs::read(dir.join("host.json")).unwrap();
            serde_json::from_slice::<Evidence>(&text).unwrap()
        };
        let (peer, stop) = (Attempt::PeerIsolationAttempt, Attempt::StopEndsAll);
        write(
            &dir,
            "host",
            BackendKind::Systemd,
            &[entry(peer, true, 1), entry(stop, true, 1)],
        )
        .unwrap();
        write(&dir, "host", BackendKind::Systemd, &[entry(peer, false, 2)]).unwrap();
        assert_eq!(
            read().entries,
            [entry(stop, true, 1), entry(peer, false, 2)]
        );
        let mode = std::fs::metadata(dir.join("host.json")).unwrap().mode();
        assert_eq!(mode & 0o777, 0o644);

        // A broken file is evidence of nothing.
        std::fs::write(dir.join("host.json"), "{").unwrap();
        write(&dir, "host", BackendKind::Systemd, &[entry(stop, true, 3)]).unwrap();
        assert_eq!(read().entries, [entry(stop, true, 3)]);

        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o777))
            .unwrap();
        assert!(write(&dir, "host", BackendKind::Systemd, &[]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
