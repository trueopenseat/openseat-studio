//! The commands that keep the state of the Studio over a lost disk and over
//! an upgrade: `backup create`, `restore` and `upgrade prepare` (OPS-03,
//! OPS-04).

use super::{ConfigFile, Studio, configured, owned_by_this_account};
use crate::output::{Failure, Form, Result, clean, confirm, facts, opt, say, say_json, table};
use openseat_studio_server::backup::{self, Halt};
use openseat_studio_server::restore::{self, Orphan, Report, Restored};
use openseat_studio_server::upgrade::{self, Ask, Prepared, Rollback, Step, Survival};
use openseat_studio_store::AnyStore;
use openseat_studio_store::backup::Backup as Made;
use openseat_studio_store::restore::{Account, Counts};
use openseat_studio_types::names::CONFIG_FILE;
use openseat_studio_types::time::SystemClock;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(clap::Subcommand)]
pub enum Backup {
    /// Make a backup of the state in a new directory. [backup.create]
    Create {
        /// The directory. It is made, or is empty.
        directory: PathBuf,
        #[command(flatten)]
        file: ConfigFile,
    },
}

#[derive(clap::Subcommand)]
pub enum Command {
    /// Put a backup in the place of the state, with every server stopped. [restore.dry_run, restore.apply]
    Restore {
        /// The directory of the backup.
        directory: PathBuf,
        /// Say what the restore would do, and change nothing.
        #[arg(long, conflicts_with = "confirm")]
        dry_run: bool,
        /// Do it. The value is the checksum that the dry run printed.
        #[arg(long, value_name = "CHECKSUM", num_args = 0..=1, default_missing_value = "")]
        confirm: Option<String>,
        /// The highest uid that was ever given out, where the old state is lost.
        #[arg(long, value_name = "NUMBER")]
        allocated_uid_floor: Option<u32>,
        #[command(flatten)]
        file: ConfigFile,
    },
    /// Get ready for another version of the Studio.
    #[command(subcommand)]
    Upgrade(Upgrade),
}

#[derive(clap::Subcommand)]
pub enum Upgrade {
    /// Prepare the upgrade, with the program of the new version. [upgrade.prepare]
    #[command(group = clap::ArgGroup::new("how"))]
    Prepare {
        /// Make a backup in this new directory first.
        #[arg(long, group = "how", value_name = "DIRECTORY")]
        backup: Option<PathBuf>,
        /// Go without a backup.
        #[arg(long, group = "how")]
        no_backup: bool,
        /// Give the upgrade up and let sessions start again.
        #[arg(long, group = "how")]
        end_drain: bool,
        #[command(flatten)]
        file: ConfigFile,
    },
}

impl From<Halt> for Failure {
    fn from(halt: Halt) -> Self {
        match halt {
            Halt::Error(error) => error.into(),
            Halt::Directory(error) => Self::Usage(error.message),
            Halt::Usage(what) => Self::Usage(what),
        }
    }
}

pub async fn backup(command: Backup, json: bool) -> Result<()> {
    let form = if json { Form::Json } else { Form::Human };
    let Backup::Create { directory, file } = command;
    tell_causes(form);
    let studio = Studio::open(&file).await?;
    let config = &studio.config;
    let made = backup::create(
        config,
        &file.config,
        &studio.opened,
        &directory,
        &SystemClock,
    );
    let made = made.await;
    studio.opened.close().await;
    let made = made?;
    match form {
        Form::Json => say_json(&summary(&made))?,
        Form::Human => say(&backup_text(&made)),
    }
    Ok(())
}

pub async fn run(command: Command, form: Form) -> Result<()> {
    tell_causes(form);
    match command {
        Command::Restore {
            directory,
            dry_run,
            confirm: given,
            allocated_uid_floor: floor,
            file,
        } => {
            let config = configured(&file)?;
            if dry_run {
                let report = restore::dry(&config, &directory, floor, &SystemClock).await?;
                match form {
                    Form::Json => say_json(&report)?,
                    Form::Human => say(&report_text(&report, &file, floor)),
                }
                return Ok(());
            }
            owned_by_this_account(&config, true)?;
            // The checksum is the answer, so nothing is asked.
            let what = format!(
                "restore {} in the place of {}",
                directory.display(),
                restore::place(&config)
            );
            confirm(&what, &[], true)?;
            let given = given.as_deref();
            let restored = restore::apply(&config, &directory, given, floor, &SystemClock).await?;
            match form {
                Form::Json => say_json(&restored)?,
                Form::Human => say(&restored_text(&restored)),
            }
            Ok(())
        }
        Command::Upgrade(Upgrade::Prepare {
            backup,
            no_backup,
            end_drain,
            file,
        }) => {
            let ask = match (backup, no_backup, end_drain) {
                (Some(directory), ..) => Ask::Backup(directory),
                (_, true, _) => Ask::NoBackup,
                (.., true) => Ask::EndDrain,
                _ => Ask::Nothing,
            };
            let config = configured(&file)?;
            owned_by_this_account(&config, false)?;
            let store = AnyStore::open_for_upgrade(&config.store).await?;
            let done = upgrade::prepare(&config, &file.config, &store, ask, &SystemClock).await;
            store.close().await;
            let done = done?;
            match form {
                Form::Json => {
                    let mut value = json!(done);
                    value["backup"] = done.backup.as_ref().map_or(Value::Null, summary);
                    say_json(&value)?;
                }
                Form::Human => say(&prepared_text(&done)),
            }
            if done.step == Step::NotDrained {
                return Err(Failure::Reported);
            }
            Ok(())
        }
    }
}

/// Lets a person see why a program of the database or a file failed, which
/// the error says only in general.
fn tell_causes(form: Form) {
    if form == Form::Human {
        backup::log_causes();
    }
}

fn summary(made: &Made) -> Value {
    let manifest = &made.manifest;
    let mut value = json!({
        "directory": made.directory,
        "created_at": manifest.created_at,
        "store_kind": manifest.store_kind,
        "schema_version": manifest.schema_version,
        "manifest_checksum": made.checksum,
        "secret_files": manifest.secret_files,
    });
    if let Some(included) = manifest.cluster_globals_included {
        value["cluster_globals_included"] = included.into();
    }
    value
}

fn backup_text(made: &Made) -> String {
    let manifest = &made.manifest;
    let mut text = facts(&[
        ("backup", made.directory.display().to_string()),
        ("state of", manifest.created_at.to_string()),
        ("store", manifest.store_kind.as_str().to_owned()),
        ("schema", manifest.schema_version.to_string()),
        ("manifest", made.checksum.clone()),
    ]);
    text.push_str("\n\nIt has everybody's records and password hashes: keep it where only you can read it.\nIt does not have the homes of people, images, extensions, or these files, which you keep apart from it:");
    text.push_str("\n  the keys in server.keys_dir");
    for file in &manifest.secret_files {
        text.push_str(&format!("\n  {}", clean(file)));
    }
    if manifest.cluster_globals_included == Some(false) {
        text.push_str("\n  the roles of the database server");
    }
    text
}

fn ended(counts: &Counts) -> [(&'static str, String); 4] {
    [
        ("sign-ins ended", counts.sign_in_sessions.to_string()),
        ("tokens revoked", counts.tokens.to_string()),
        ("shared ports revoked", counts.port_grants.to_string()),
        (
            "clone credentials revoked",
            counts.repository_credentials.to_string(),
        ),
    ]
}

fn orphans(found: &[Orphan]) -> String {
    let mut text = format!(
        "\n\nobjects that the restored state does not know, which stay: {}",
        found.len()
    );
    for one in found {
        let object = opt(one.object.as_ref());
        text.push_str(&format!(
            "\n  {} on {}",
            clean(&object),
            clean(&one.backend)
        ));
    }
    if !found.is_empty() {
        // The restored state has no credential of their agents.
        text.push_str("\nThey are not deleted, but their programs end when the server starts.");
    }
    text
}

fn accounts(found: &[Account]) -> String {
    let rows: Vec<Vec<String>> = found
        .iter()
        .map(|a| {
            vec![
                a.name.clone(),
                if a.administrator { "yes" } else { "no" }.to_owned(),
                if a.local_password { "yes" } else { "no" }.to_owned(),
                a.login_identities.join(", "),
            ]
        })
        .collect();
    let headers = ["USER", "ADMINISTRATOR", "PASSWORD", "SIGNS IN AS"];
    table(&headers, &rows)
}

fn warnings(found: &[String]) -> String {
    found
        .iter()
        .map(|one| format!("\n\nwarning: {}", clean(one)))
        .collect()
}

/// What nobody can take away again but the operator.
const AGAIN: &str = "Whatever was done after the backup has to be done again: a user deleted or disabled, a role or a way to sign in taken away, a password changed (the commands `openseat-studio user`, before the start), and an agent revoked (`openseat-studio session revoke-agent`, after it).";

/// A word of a command for a shell.
fn quoted(word: &Path) -> String {
    format!("'{}'", word.display().to_string().replace('\'', "'\\''"))
}

fn report_text(report: &Report, file: &ConfigFile, floor: Option<u32>) -> String {
    let mut rows = vec![
        ("backup", report.directory.display().to_string()),
        ("state of", report.created_at.to_string()),
        ("store", report.store_kind.to_owned()),
        ("schema", report.schema_version.to_string()),
        ("store that is replaced", report.replaced_store.to_owned()),
    ];
    rows.extend(ended(&report.ended));
    let mut text = facts(&rows);
    text.push_str(&orphans(&report.orphans));
    if !report.taken_over.is_empty() {
        text.push_str("\n\nuids that the apply takes from the replaced store:");
        for line in &report.taken_over {
            text.push_str(&format!("\n  {}", clean(line)));
        }
    }
    text.push_str("\n\naccounts to check:\n");
    text.push_str(&accounts(&report.accounts));
    match report.replaced_store {
        "readable" => {}
        "none" => text.push_str(&format!(
            "\nNo store is here to say what was done after the backup. {AGAIN}"
        )),
        _ => text.push_str(&format!("\nThe store here cannot be read. {AGAIN}")),
    }
    text.push_str(&warnings(&report.warnings));
    // The same words as here, or it would be another restore.
    let mut command = format!(
        "openseat-studio restore {} --confirm {}",
        quoted(&report.directory),
        report.manifest_checksum
    );
    if let Some(floor) = floor {
        command.push_str(&format!(" --allocated-uid-floor {floor}"));
    }
    if file.config != Path::new(CONFIG_FILE) {
        let config = std::path::absolute(&file.config);
        let config = config.unwrap_or_else(|_| file.config.clone());
        command.push_str(&format!(" --config {}", quoted(&config)));
    }
    text.push_str(&format!(
        "\n\nNothing was changed. With every server stopped, this does it:\n  {}",
        clean(&command)
    ));
    text
}

fn restored_text(restored: &Restored) -> String {
    let done = &restored.done;
    let mut rows = vec![(
        "schema",
        format!(
            "{}, from {}",
            done.schema_version_to, done.schema_version_from
        ),
    )];
    rows.extend(ended(&done.ended));
    let mut text = format!(
        "restored {}\n",
        clean(&restored.directory.display().to_string())
    );
    text.push_str(&facts(&rows));
    text.push_str(&orphans(&restored.orphans));
    if done.replaced_was_read {
        text.push_str(&format!(
            "\n\nmade as it was in the replaced store: {}",
            done.set_back.len()
        ));
        for line in &done.set_back {
            text.push_str(&format!("\n  {}", clean(line)));
        }
    } else {
        text.push_str(match &done.kept {
            Some(_) => "\n\nThe replaced store could not be read.",
            None => "\n\nNo store was here to say what was done after the backup.",
        });
        text.push_str(" These can sign in again:\n");
        text.push_str(&accounts(&restored.accounts));
        text.push_str(&format!("\n{AGAIN}"));
    }
    if let Some(kept) = &done.kept {
        text.push_str("\n\nThe replaced store is kept as");
        for name in &kept.names {
            text.push_str(&format!("\n  {}", clean(name)));
        }
        text.push_str(&format!(
            "\nWhen you do not need it any more, this removes it:\n  {}",
            clean(&kept.remove)
        ));
    }
    text.push_str(&warnings(&restored.warnings));
    text
}

fn prepared_text(done: &Prepared) -> String {
    let same = done.from_version == done.to_version;
    let mut text = format!("upgrade from {} to {}", done.from_version, done.to_version);
    if same {
        text.push_str(
            "\nThat is the same version: run this command with the program of the new one.",
        );
    }
    text.push_str(match done.rollback {
        Rollback::PreviousBinary => {
            "\nway back: the program of the version before works with the state that the new one leaves"
        }
        Rollback::RestoreFromBackup => {
            "\nway back: only a backup from before the upgrade, because the version before cannot use the state that the new one leaves"
        }
    });
    match done.session_survival {
        Survival::Untouched => text.push_str("\nsessions: they go on over the upgrade"),
        Survival::DrainAndStop => text.push_str(&format!(
            "\nsessions: all are stopped before the upgrade, because it is not established [NOT TRIED X-01] that they go on over it on {}",
            clean(&done.not_established.join(", "))
        )),
    }
    if let Some(made) = &done.backup {
        text.push_str(&format!("\n\n{}", backup_text(made)));
    }
    if !done.sessions.is_empty() {
        let rows: Vec<Vec<String>> = done
            .sessions
            .iter()
            .map(|s| {
                vec![
                    s.session.clone(),
                    s.owner.clone().unwrap_or_else(|| s.owner_id.clone()),
                    s.backend.clone(),
                    s.state.clone(),
                ]
            })
            .collect();
        let headers = ["SESSION", "OWNER", "BACKEND", "STATE"];
        text.push_str(&format!("\n\n{}", table(&headers, &rows)));
    }
    text.push_str(match done.step {
        Step::DrainOpened => {
            "\n\nNo session starts from now on. Nothing else was done and no backup was made. Have the sessions stopped, then run this command again with --backup <directory> or --no-backup. --end-drain gives the upgrade up."
        }
        Step::DrainClosed => "\n\nSessions can start again.",
        Step::NoDrain => "\n\nNo window was open. Nothing was changed.",
        Step::NotDrained => {
            "\n\nNothing was prepared: these sessions are not stopped yet. Have them stopped and run this command again."
        }
        Step::Prepared => "\n\nPrepared. Install the new version now.",
    });
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DL-217: who restores learns before it that work is lost.
    #[test]
    fn an_orphan_is_told_to_end() {
        let one = Orphan {
            backend: "host".into(),
            object: Some("s-abc-g1".into()),
        };
        let text = orphans(&[one]);
        assert!(text.contains("s-abc-g1 on host"), "{text}");
        assert!(text.contains("their programs end"), "{text}");
        assert!(!orphans(&[]).contains("their programs end"));
    }
}
