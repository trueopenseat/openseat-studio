//! `backup create`, `backup.status` and the probe of the last backup
//! (OPS-03).

use crate::check::report::{Area, Probe, with_code};
use openseat_studio_store::backup::{Backup, BackupRecord, Standing, Target, is_inside};
use openseat_studio_store::{AnyStore, Store};
use openseat_studio_types::api::{BackupStatus, LastBackup};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::config::{Config, check_secret_file};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::time::{Clock, Timestamp};
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::Semaphore;

/// How long somebody waits until the files of a backup are read.
const READ_LIMIT: Duration = Duration::from_secs(10);

/// To read a backup keeps a processor and a disk busy, so one is read at a
/// time, however many ask.
static READING: Semaphore = Semaphore::const_new(1);

/// Why a procedure of the server host did not do its work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Halt {
    /// A refusal or a failure with a code.
    Error(Error),
    /// The directory cannot be used. That is asking wrongly, and is audited
    /// with the code.
    Directory(Error),
    /// It was asked for wrongly.
    Usage(String),
}

impl Halt {
    /// What the audit log says of it, where something was tried.
    pub(crate) fn error(&self) -> Option<&Error> {
        match self {
            Self::Error(error) | Self::Directory(error) => Some(error),
            Self::Usage(_) => None,
        }
    }
}

impl From<Error> for Halt {
    fn from(error: Error) -> Self {
        Self::Error(error)
    }
}

/// Writes the causes of a failure to standard error, for a command: the words
/// of `pg_restore` for example.
pub fn log_causes() {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(tracing_subscriber::EnvFilter::new("warn,sqlx=off"))
        .try_init();
}

/// An event of a command on the server host, where nobody is signed in.
pub(crate) fn event(kind: AuditKind, outcome: Outcome) -> NewAuditEvent {
    NewAuditEvent::new(kind, Actor::ANONYMOUS, outcome).with("via", "command")
}

/// The event of a command that did not do its work.
pub(crate) fn event_of(kind: AuditKind, error: &Error) -> NewAuditEvent {
    let refused = [
        ErrorCode::BackupInvalid,
        ErrorCode::RestoreRefused,
        ErrorCode::StoreSchemaNewer,
        ErrorCode::StoreLeaseHeld,
    ];
    let outcome = if refused.contains(&error.code) {
        Outcome::Denied
    } else {
        Outcome::Failed
    };
    event(kind, outcome).because(error.code)
}

/// Backs up the store that is open and the configuration in `file` into a
/// directory that is not there yet or is empty. Sessions go on meanwhile.
pub async fn create(
    config: &Config,
    file: &Path,
    store: &AnyStore,
    directory: &Path,
    clock: &dyn Clock,
) -> Result<Backup, Halt> {
    let shared = store.shared();
    let kind = AuditKind::BackupCreated;
    let made = async {
        let target = target(config, directory)?;
        let secrets = config.secret_files();
        let secrets = secrets.iter().map(|(_, file)| file.display().to_string());
        let made = store.back_up(target, file, secrets.collect(), clock);
        Ok(made.await?)
    };
    let backup = match made.await {
        Ok(backup) => backup,
        Err(halt) => {
            let halt: Halt = halt;
            if let Some(error) = halt.error() {
                // Where the event cannot be written, the error says so.
                let event = event_of(kind, error);
                let _ = shared.record(vec![event], clock.now()).await;
            }
            return Err(halt);
        }
    };
    let record = backup.record();
    let done = event(kind, Outcome::Success)
        .with("store_kind", record.store_kind.as_str())
        .with("schema_version", record.schema_version)
        .with("manifest_checksum", record.manifest_checksum.as_str());
    shared
        .record_backup(record, vec![done], clock.now())
        .await?;
    Ok(backup)
}

/// Makes the directory of a backup, where one may be.
fn target(config: &Config, directory: &Path) -> Result<Target, Halt> {
    let name = directory.display();
    // Together with the keys it would open every sealed value.
    if is_inside(directory, &config.server.keys_dir) {
        return Err(Halt::Directory(Error::new(
            ErrorCode::BackupInvalid,
            format!("{name} is in the directory of the keys, from which a backup is kept apart"),
        )));
    }
    Target::make(directory).map_err(|error| {
        if error.kind() == ErrorKind::DirectoryNotEmpty {
            return Halt::Error(Error::new(
                ErrorCode::BackupInvalid,
                format!("{name} is not empty. A backup is made in a new directory."),
            ));
        }
        Halt::Directory(Error::new(
            ErrorCode::StoreUnavailable,
            format!("{name} cannot be used for a backup: {error}"),
        ))
    })
}

/// The last backup that the store knows, and whether it is still whole. It
/// reads all of its files.
pub async fn status(store: &dyn Store, now: Timestamp) -> Result<BackupStatus> {
    let Some(record) = store.last_backup().await? else {
        return Ok(BackupStatus { backup: None });
    };
    let standing = standing(&record).await?;
    Ok(BackupStatus {
        backup: Some(LastBackup {
            created_at: record.created_at,
            age_seconds: now.since(record.created_at).as_secs(),
            store_kind: record.store_kind,
            schema_version: record.schema_version,
            manifest_checksum: record.manifest_checksum,
            verified: standing == Some(Standing::Verified),
        }),
    })
}

/// Sets its word when nobody waits any more.
struct Stop(Arc<AtomicBool>);

impl Drop for Stop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// How a backup stands, and nothing where that takes longer than
/// [`READ_LIMIT`]. The reading ends with whoever asked.
async fn standing(record: &BackupRecord) -> Result<Option<Standing>> {
    standing_within(READ_LIMIT, record).await
}

async fn standing_within(limit: Duration, record: &BackupRecord) -> Result<Option<Standing>> {
    let stop = Stop(Arc::default());
    let (record, stopped) = (record.clone(), Arc::clone(&stop.0));
    let read = async {
        let turn = READING.acquire().await;
        // The turn ends with the thread, which can outlive this by a moment.
        tokio::task::spawn_blocking(move || {
            let _turn = turn;
            record.standing_unless(&stopped)
        })
        .await
    };
    match tokio::time::timeout(limit, read).await {
        Ok(Ok(standing)) => Ok(Some(standing)),
        Ok(Err(_)) => Err(Error::of(ErrorCode::InternalUnexpected)),
        Err(_) => Ok(None),
    }
}

/// CHK-OPS-05: the last backup is whole and not forgotten, and what it does
/// not hold is here.
pub(crate) async fn probe(
    config: &Config,
    store: &Result<Option<std::sync::Arc<dyn Store>>>,
    uid: u32,
    now: Timestamp,
) -> Probe {
    const ID: &str = "CHK-OPS-05";
    const AREA: Area = Area::Operations;
    const FIX: &str = "run `openseat-studio backup create <directory>` on this host";
    let not_run = |error: &Error| {
        let line = format!("backup: {}", with_code(error));
        Probe::not_run(ID, AREA, line, "see CHK-CFG-07")
    };
    let last = match store {
        Ok(Some(store)) => store.last_backup().await,
        Ok(None) => Ok(None),
        Err(error) => Err(error.clone()),
    };
    let record = match last {
        Ok(Some(record)) => record,
        Ok(None) => return Probe::warning(ID, AREA, format!("backup: none is recorded; {FIX}")),
        Err(error) => return not_run(&error),
    };
    let age = age(now.since(record.created_at));
    let problem = |line: String, fix: &str| Probe::problem(ID, AREA, line, fix);
    let verified = match standing(&record).await {
        Ok(Some(Standing::Verified)) => format!("last manifest verified, age {age}"),
        Ok(Some(Standing::Away)) => {
            format!("not verified again: directory not on this host, age {age}")
        }
        Ok(Some(Standing::Differs)) => {
            return problem(
                format!(
                    "backup: {} is not what was recorded, age {age} ({})",
                    record.directory.display(),
                    ErrorCode::BackupInvalid
                ),
                "repair the directory from another copy, or make a new backup",
            );
        }
        Err(error) => return not_run(&error),
        Ok(None) => {
            return Probe::not_run(
                ID,
                AREA,
                format!(
                    "backup: {} could not be read in {} s, age {age}",
                    record.directory.display(),
                    READ_LIMIT.as_secs()
                ),
                "run check again when the disk is less busy",
            );
        }
    };
    let missing: Vec<&str> = config
        .secret_files()
        .into_iter()
        .filter(|(key, file)| {
            let checked = check_secret_file(key, file, uid);
            checked.is_err_and(|e| e.code == ErrorCode::ConfigSecretFileMissing)
        })
        .map(|(key, _)| key)
        .collect();
    if missing.is_empty() {
        let line = format!("backup: {verified}, secret files listed by name and present");
        return Probe::ok(ID, AREA, line);
    }
    problem(
        format!(
            "backup: {verified}, but the files of {} are not here ({})",
            missing.join(", "),
            ErrorCode::ConfigSecretFileMissing
        ),
        "put the secret files back that the configuration names: no backup holds them",
    )
}

/// An age in the two largest units that say something.
fn age(age: Duration) -> String {
    let minutes = age.as_secs() / 60;
    let (days, hours, minutes) = (minutes / 1440, minutes / 60 % 24, minutes % 60);
    match (days, hours) {
        (0, 0) => format!("{minutes}m"),
        (0, _) => format!("{hours}h {minutes}m"),
        _ => format!("{days}d {hours}h"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A backup that takes long is not read on for nobody, and who waits for
    /// one that somebody else reads does not wait for ever.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_backup_is_read_while_somebody_waits() {
        let directory = std::env::temp_dir().join(format!("studio-long-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let sum = format!("sha256:{}", "0".repeat(64));
        let manifest = serde_json::json!({
            "installation_id": openseat_studio_types::id::InstallationId::new(),
            "schema_version": 5,
            "min_binary_version": "0.1.0",
            "created_at": Timestamp::from_millis(1),
            "store_kind": "sqlite",
            "snapshot_checksum": sum,
            "configuration_checksum": sum,
            "secret_files": [],
        });
        std::fs::write(directory.join("manifest.json"), manifest.to_string()).unwrap();
        // It has no blocks on the disk, and takes minutes to read.
        let long = std::fs::File::create(directory.join("store.db")).unwrap();
        long.set_len(1 << 38).unwrap();
        let record = BackupRecord {
            directory: directory.clone(),
            created_at: Timestamp::from_millis(1),
            store_kind: "sqlite".into(),
            schema_version: 5,
            manifest_checksum: sum,
        };
        let until = async |free: usize| {
            let end = std::time::Instant::now() + Duration::from_secs(5);
            while READING.available_permits() != free {
                assert!(std::time::Instant::now() < end, "{free}");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let asked = tokio::spawn({
            let record = record.clone();
            async move { standing(&record).await }
        });
        until(0).await;
        asked.abort();
        until(1).await;

        let short = Duration::from_millis(100);
        assert_eq!(standing_within(short, &record).await, Ok(None));
        until(1).await;
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn an_age_is_short() {
        let of = |minutes: u64| age(Duration::from_secs(minutes * 60));
        assert_eq!(of(0), "0m");
        assert_eq!(of(125), "2h 5m");
        assert_eq!(of(3 * 1440 + 61), "3d 1h");
    }
}
