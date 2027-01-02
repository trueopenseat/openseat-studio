//! `restore --dry-run` and `restore --confirm` (OPS-04).

use crate::backup::{Halt, event_of};
use crate::lifecycle::{Class, dry_run};
use crate::{keys, serve};
use openseat_studio_launch::Backends;
use openseat_studio_store::backup::Backup;
use openseat_studio_store::restore::{
    Account, Counts, Done, Look, Old, Order, Restorer, judge, judge_old, old_store, refused,
};
use openseat_studio_store::{AnyStore, Store};
use openseat_studio_types::Timestamp;
use openseat_studio_types::audit::AuditKind;
use openseat_studio_types::config::{Config, check_secret_file};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::launcher::BackendKind;
use openseat_studio_types::names::HELPER_SOCKET;
use openseat_studio_types::time::Clock;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// The report of a dry run.
#[derive(Clone, Debug, Serialize)]
#[allow(missing_docs)]
pub struct Report {
    /// Always `dry_run`.
    pub mode: &'static str,
    pub directory: PathBuf,
    /// What the apply has to be told.
    pub manifest_checksum: String,
    pub created_at: Timestamp,
    pub store_kind: &'static str,
    pub schema_version: i64,
    /// The store that would be replaced: `none`, `unreadable` or `readable`.
    pub replaced_store: &'static str,
    /// What the apply would end.
    pub ended: Counts,
    /// Objects of the backends that the restored store would not know. No
    /// restore deletes one.
    pub orphans: Vec<Orphan>,
    /// The enabled users, for the operator to check.
    pub accounts: Vec<Account>,
    pub warnings: Vec<String>,
}

/// An object that the restored store would not know.
#[derive(Clone, Debug, Serialize)]
#[allow(missing_docs)]
pub struct Orphan {
    pub backend: String,
    pub object: Option<String>,
}

/// What an apply has done.
#[derive(Clone, Debug, Serialize)]
#[allow(missing_docs)]
pub struct Restored {
    pub directory: PathBuf,
    pub manifest_checksum: String,
    #[serde(flatten)]
    pub done: Done,
    pub orphans: Vec<Orphan>,
    /// The accounts to check, where no store said what people lost after the
    /// backup: it was lost, or could not be read.
    pub accounts: Vec<Account>,
    pub warnings: Vec<String>,
}

/// What the command names of the store that it replaces.
#[must_use]
pub fn place(config: &Config) -> String {
    match &config.store.url_file {
        Some(file) => format!("the database that {} names", file.display()),
        None => config.store.path.display().to_string(),
    }
}

/// Whether a backend gives out numbers of the counter of uids.
fn allocates(config: &Config) -> bool {
    config
        .backends
        .iter()
        .any(|b| b.kind == BackendKind::Kubernetes)
}

/// Asks the backends for the objects that the restored store will not know.
async fn orphans(
    config: &Config,
    backup: &Backup,
    store: &dyn Store,
    clock: &dyn Clock,
    warnings: &mut Vec<String>,
) -> Result<Vec<Orphan>> {
    let installation = backup.manifest.installation_id;
    let backends = Backends::from_config(config, installation, HELPER_SOCKET.into());
    let run = dry_run(config, store, clock, &backends, None).await?;
    let mut orphans = Vec::new();
    for backend in run.backends {
        if let Some(note) = &backend.note {
            warnings.push(format!(
                "Of the backend {} not every object is known: {note}",
                backend.backend
            ));
        }
        let found = backend.findings.into_iter();
        orphans.extend(found.filter(|f| f.class == Class::Orphan).map(|f| Orphan {
            backend: backend.backend.clone(),
            object: f.object,
        }));
    }
    Ok(orphans)
}

/// Says what an apply would do. It changes nothing and writes no event.
pub async fn dry(
    config: &Config,
    directory: &Path,
    floor: Option<u32>,
    clock: &dyn Clock,
) -> Result<Report> {
    let backup = read(directory).await?;
    judge(&config.store, &backup).await?;
    let old = old_store(&config.store).await?;
    let mut warnings = Vec::new();
    if allocates(config) && floor.is_none() && old.readable().is_none() {
        warnings.push(
            "A backend gives out uids, and no store here says which were given. The apply needs \
             the highest one with --allocated-uid-floor."
                .to_owned(),
        );
    }
    // What is missing is told above, so that the rest is told too.
    judge_old(&old, &backup, Order::default())?;
    let now = clock.now();
    if old.is_served(now) {
        warnings
            .push("A server uses the store now. Stop every instance before the apply.".to_owned());
    }
    let interval = config.agent.credential_rotate_interval;
    if now.since(backup.manifest.created_at) > interval.std() {
        warnings.push(format!(
            "The backup is older than agent.credential_rotate_interval ({interval}). A session \
             whose agent has another credential since then becomes failed when the agent connects."
        ));
    }
    let look = Look::at(&config.store, &backup, clock).await?;
    let orphans = orphans(config, &backup, &look.store, clock, &mut warnings).await;
    look.store.close().await;
    let manifest = &backup.manifest;
    Ok(Report {
        mode: "dry_run",
        manifest_checksum: backup.checksum.clone(),
        created_at: manifest.created_at,
        store_kind: manifest.store_kind.as_str(),
        schema_version: manifest.schema_version,
        replaced_store: match old {
            Old::Absent => "none",
            Old::Unreadable => "unreadable",
            Old::Readable(_) => "readable",
        },
        ended: look.ended,
        orphans: orphans?,
        accounts: look.accounts,
        warnings,
        directory: backup.directory,
    })
}

/// Puts a backup in the place of the store. `confirm` is the checksum that
/// the dry run has printed. A refusal and a failure leave the store as it
/// was, with an event where it can take one.
pub async fn apply(
    config: &Config,
    directory: &Path,
    confirm: Option<&str>,
    floor: Option<u32>,
    clock: &dyn Clock,
) -> Result<Restored, Halt> {
    let restored = replace(config, directory, confirm, floor, clock).await;
    if let Err(error) = &restored
        && let Ok(store) = AnyStore::open_for_upgrade(&config.store).await
    {
        let event = event_of(AuditKind::RestoreCompleted, error);
        let _ = store.shared().record(vec![event], clock.now()).await;
        store.close().await;
    }
    restored.map_err(Halt::from)
}

async fn replace(
    config: &Config,
    directory: &Path,
    confirm: Option<&str>,
    floor: Option<u32>,
    clock: &dyn Clock,
) -> Result<Restored> {
    let Some(confirm) = confirm else {
        return Err(refused(
            "Nothing was confirmed. Run it with --dry-run first, and give the checksum that it prints with --confirm.",
        ));
    };
    // The lock of the server and that of the store: on SQLite both have to
    // be free, and a database has one of its own beside them.
    serve::private_dir("server.data_dir", &config.server.data_dir)?;
    let _lock = serve::lock(&config.server.data_dir).map_err(|error| match error.code {
        ErrorCode::ServerAlreadyRunning => Error::new(
            ErrorCode::StoreLeaseHeld,
            "A server runs on this host, or another restore does. Stop every instance first.",
        ),
        _ => error,
    })?;
    // It undoes a restore that was cut before anything is judged.
    let restorer = Restorer::begin(&config.store).await?;
    let backup = read(directory).await?;
    if confirm != backup.checksum {
        return Err(refused(
            "The checksum is not the one of this backup. Run it with --dry-run, read the report, and give the checksum that it prints.",
        ));
    }
    judge(&config.store, &backup).await?;
    let mut warnings = Vec::new();
    let look = Look::at(&config.store, &backup, clock).await?;
    let orphans = orphans(config, &backup, &look.store, clock, &mut warnings).await;
    look.store.close().await;
    let orphans = orphans?;
    let order = Order {
        allocates: allocates(config),
        floor,
        orphans: u32::try_from(orphans.len()).unwrap_or(u32::MAX),
    };
    let done = restorer.run(&backup, order, clock).await?;
    if !done.administrator_left && !config.auth.maps_administrators() {
        warnings.push(
            "No enabled user is an administrator. Before the start, make one with \
             `openseat-studio user role <user> --add administrator` or \
             `openseat-studio user add <name> --admin`."
                .to_owned(),
        );
    }
    warnings.extend(missing_files(config));
    // A lost store and a new host look the same from here.
    let accounts = if done.replaced_was_read {
        Vec::new()
    } else {
        look.accounts
    };
    Ok(Restored {
        directory: backup.directory,
        manifest_checksum: backup.checksum,
        done,
        orphans,
        accounts,
        warnings,
    })
}

/// Names what no backup holds and the first start needs.
fn missing_files(config: &Config) -> Vec<String> {
    let uid = rustix::process::geteuid().as_raw();
    let secrets = config.secret_files();
    let mut missing: Vec<String> = secrets
        .into_iter()
        .filter(|(key, file)| check_secret_file(key, file, uid).is_err())
        .map(|(key, file)| format!("The file {} of {key} is not usable.", file.display()))
        .collect();
    if let Err(error) = keys::check(config, true) {
        missing.push(format!(
            "The keys are missing, and the server does not start without them: put the files \
             that belong to the backup into {}, each with the mode 0600. {}",
            config.server.keys_dir.display(),
            error.message
        ));
    }
    missing
}

/// Reads and hashes a backup beside the runtime.
async fn read(directory: &Path) -> Result<Backup> {
    let directory = std::path::absolute(directory).unwrap_or_else(|_| directory.to_owned());
    tokio::task::spawn_blocking(move || Backup::read(&directory))
        .await
        .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?
}
