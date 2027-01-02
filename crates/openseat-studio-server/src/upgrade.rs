//! `upgrade prepare` (OPS-04), run from the program of the new release while
//! the one before still serves.

use crate::backup::{self, Halt, event, event_of};
use openseat_studio_store::AnyStore;
use openseat_studio_store::backup::Backup;
use openseat_studio_store::model::Undrained;
use openseat_studio_types::audit::{AuditKind, Outcome};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{ErrorCode, Result};
use openseat_studio_types::launcher::BackendKind;
use openseat_studio_types::time::Clock;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// The backends for which the specification holds the upgrade half of X-01 as
/// passed. `tests/e2e/upgrade.sh` tries it; a backend enters here when the
/// register of the specification says so, and not before.
const ESTABLISHED: &[BackendKind] = &[];

/// What is asked of the command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Neither flag was given, which is enough to open the window.
    Nothing,
    /// Prepare with a backup in this directory.
    Backup(PathBuf),
    /// Prepare without one.
    NoBackup,
    /// Close the window without an upgrade.
    EndDrain,
}

/// What an upgrade does to the sessions that run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Survival {
    /// They go on.
    Untouched,
    /// It is not established for a backend, so all are stopped before.
    DrainAndStop,
}

impl Survival {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Untouched => "untouched",
            Self::DrainAndStop => "drain_and_stop",
        }
    }

    fn of(config: &Config) -> Self {
        let known = |kind| ESTABLISHED.contains(kind);
        if config.backends.iter().all(|b| known(&b.kind)) {
            Self::Untouched
        } else {
            Self::DrainAndStop
        }
    }
}

/// What the command has done.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Step {
    /// The window is open. Nothing is prepared yet.
    DrainOpened,
    DrainClosed,
    /// There was no window to close.
    NoDrain,
    /// Sessions are not drained, and nothing was prepared.
    NotDrained,
    Prepared,
}

/// The way back from the new release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Rollback {
    PreviousBinary,
    RestoreFromBackup,
}

/// What the command tells.
#[derive(Clone, Debug, Serialize)]
#[allow(missing_docs)]
pub struct Prepared {
    pub step: Step,
    pub from_version: String,
    pub to_version: &'static str,
    pub session_survival: Survival,
    /// The backends for which nothing is claimed.
    pub not_established: Vec<String>,
    pub rollback: Rollback,
    /// The sessions that are not drained yet.
    pub sessions: Vec<Undrained>,
    #[serde(skip)]
    pub backup: Option<Backup>,
}

/// Prepares an upgrade, in the steps that the position of this installation
/// needs. It applies no migration.
pub async fn prepare(
    config: &Config,
    file: &Path,
    store: &AnyStore,
    ask: Ask,
    clock: &dyn Clock,
) -> Result<Prepared, Halt> {
    prepare_as(config, file, store, ask, clock, Survival::of(config)).await
}

async fn prepare_as(
    config: &Config,
    file: &Path,
    store: &AnyStore,
    ask: Ask,
    clock: &dyn Clock,
    survival: Survival,
) -> Result<Prepared, Halt> {
    let shared = store.shared();
    let now = clock.now();
    let told = |outcome| {
        event(AuditKind::UpgradePrepared, outcome).with("session_survival", survival.as_str())
    };
    let backends = config.backends.iter();
    let mut prepared = Prepared {
        step: Step::Prepared,
        from_version: shared.serving_version().await?,
        to_version: env!("CARGO_PKG_VERSION"),
        session_survival: survival,
        not_established: backends
            .filter(|b| !ESTABLISHED.contains(&b.kind))
            .map(|b| b.name.clone())
            .collect(),
        rollback: if shared.rolls_back().await? {
            Rollback::PreviousBinary
        } else {
            Rollback::RestoreFromBackup
        },
        sessions: Vec::new(),
        backup: None,
    };
    if ask == Ask::EndDrain {
        let closed = told(Outcome::Success).because("drain_closed");
        prepared.step = if shared.close_drain(vec![closed], now).await? {
            Step::DrainClosed
        } else {
            Step::NoDrain
        };
        return Ok(prepared);
    }
    if survival == Survival::DrainAndStop {
        let opened = told(Outcome::Success).because("drain_opened");
        let opened = shared.open_drain(vec![opened], now).await?;
        // They are read after the window is open, so that none is missed.
        prepared.sessions = shared.undrained().await?;
        if opened {
            prepared.step = Step::DrainOpened;
            return Ok(prepared);
        }
    }
    let directory = match ask {
        Ask::Backup(directory) => Some(directory),
        Ask::NoBackup => None,
        Ask::Nothing | Ask::EndDrain => {
            return Err(Halt::Usage(
                "say whether to make a backup before the upgrade: --backup <directory> or --no-backup"
                    .to_owned(),
            ));
        }
    };
    // `backup_taken` is true where there is a backup and false where nobody
    // wanted one. An attempt that came to none says neither.
    if prepared.sessions.iter().any(Undrained::is_busy) {
        let mut denied = told(Outcome::Denied).because(ErrorCode::SessionDraining);
        if directory.is_none() {
            denied = denied.with("backup_taken", false);
        }
        shared.record(vec![denied], now).await?;
        prepared.step = Step::NotDrained;
        return Ok(prepared);
    }
    if let Some(directory) = &directory {
        match backup::create(config, file, store, directory, clock).await {
            Ok(backup) => prepared.backup = Some(backup),
            Err(halt) => {
                if let Some(error) = halt.error() {
                    let failed = event_of(AuditKind::UpgradePrepared, error)
                        .with("session_survival", survival.as_str());
                    let _ = shared.record(vec![failed], clock.now()).await;
                }
                return Err(halt);
            }
        }
    }
    let done = told(Outcome::Success).with("backup_taken", directory.is_some());
    shared.record(vec![done], clock.now()).await?;
    Ok(prepared)
}

#[cfg(test)]
mod tests;
