use super::*;
use std::os::unix::fs::MetadataExt;

/// A directory of its own, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("studio-backup-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    /// A finished backup with some bytes as its snapshot.
    fn backup(&self) -> Backup {
        let configuration = self.0.join("source.toml");
        std::fs::write(&configuration, "[server]\n").unwrap();
        let target = Target::make(&self.0.join("backup")).unwrap();
        let place = target.snapshot(StoreKind::Sqlite).unwrap();
        std::fs::write(place, b"rows").unwrap();
        let snapshot = Snapshot {
            installation_id: InstallationId::new(),
            schema_version: 5,
            min_binary_version: "0.1.0".into(),
            created_at: Timestamp::from_millis(1_000_000),
            postgres_major: None,
        };
        let secrets = vec!["/etc/studio/tls.key".to_owned()];
        target
            .finish(StoreKind::Sqlite, snapshot, &configuration, secrets)
            .unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn code(dir: &Path) -> ErrorCode {
    Backup::read(dir).unwrap_err().code
}

#[test]
fn a_backup_is_three_files_that_nobody_else_reads() {
    let dir = Dir::new();
    let backup = dir.backup();
    let mode = |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o777;
    assert_eq!(mode(&backup.directory), 0o700);
    let mut names = Vec::new();
    for entry in std::fs::read_dir(&backup.directory).unwrap() {
        let entry = entry.unwrap();
        assert_eq!(mode(&entry.path()), 0o600);
        names.push(entry.file_name().into_string().unwrap());
    }
    names.sort();
    assert_eq!(names, ["manifest.json", "store.db", "studio.toml"]);
    assert_eq!(
        backup.manifest.snapshot_checksum,
        // sha256 of "rows".
        checksum_of(&backup.snapshot()).unwrap()
    );
    assert_eq!(backup.checksum.len(), "sha256:".len() + 64);
    assert_eq!(backup.record().standing(), Standing::Verified);
}

/// The checksum is over the members and not over how the file is laid out.
#[test]
fn the_checksum_of_the_manifest_is_canonical() {
    let members = serde_json::json!({"b": 1, "a": [true, null], "c": {"z": "x", "y": 2}});
    // printf '%s' '{"a":[true,null],"b":1,"c":{"y":2,"z":"x"}}' | sha256sum
    let expected = written(
        Sha256::new().chain_update(br#"{"a":[true,null],"b":1,"c":{"y":2,"z":"x"}}"#.as_slice()),
    );
    assert_eq!(canonical(&members).unwrap(), expected);
    let dir = Dir::new();
    let backup = dir.backup();
    let file = backup.directory.join(MANIFEST);
    let value: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    std::fs::write(&file, value.to_string()).unwrap();
    assert_eq!(
        Backup::read(&backup.directory).unwrap().checksum,
        backup.checksum
    );
}

/// AT-DEPL-04-1: what is not whole is `backup.invalid`.
#[test]
fn a_backup_that_was_changed_is_invalid() {
    let dir = Dir::new();
    let backup = dir.backup();
    let at = |name: &str| backup.directory.join(name);
    for name in ["store.db", CONFIGURATION, MANIFEST] {
        let before = std::fs::read(at(name)).unwrap();
        std::fs::write(at(name), b"other").unwrap();
        assert_eq!(code(&backup.directory), ErrorCode::BackupInvalid, "{name}");
        std::fs::remove_file(at(name)).unwrap();
        assert_eq!(code(&backup.directory), ErrorCode::BackupInvalid, "{name}");
        std::os::unix::fs::symlink("/dev/zero", at(name)).unwrap();
        assert_eq!(code(&backup.directory), ErrorCode::BackupInvalid, "{name}");
        std::fs::remove_file(at(name)).unwrap();
        std::fs::write(at(name), before).unwrap();
        assert!(Backup::read(&backup.directory).is_ok());
    }
    std::fs::write(at("signing.key"), b"secret").unwrap();
    let error = Backup::read(&backup.directory).unwrap_err();
    assert_eq!(error.code, ErrorCode::BackupInvalid);
    assert!(error.message.contains("signing.key"));
    assert_eq!(backup.record().standing(), Standing::Differs);
    std::fs::remove_dir_all(&backup.directory).unwrap();
    assert_eq!(backup.record().standing(), Standing::Away);
}

#[test]
fn an_unfinished_backup_leaves_nothing_and_a_full_directory_is_refused() {
    let dir = Dir::new();
    let place = dir.0.join("new");
    let target = Target::make(&place).unwrap();
    target.snapshot(StoreKind::Postgres).unwrap();
    drop(target);
    assert!(!place.exists());

    std::fs::create_dir(&place).unwrap();
    drop(Target::make(&place).unwrap());
    assert!(place.exists(), "it was there before");
    std::fs::write(place.join("store.db"), b"mine").unwrap();
    let error = Target::make(&place).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::DirectoryNotEmpty);
    assert_eq!(std::fs::read(place.join("store.db")).unwrap(), b"mine");
}

#[test]
fn a_directory_is_inside_by_its_real_place() {
    let dir = Dir::new();
    let keys = dir.0.join("keys");
    std::fs::create_dir(&keys).unwrap();
    std::os::unix::fs::symlink(&keys, dir.0.join("link")).unwrap();
    assert!(is_inside(&keys.join("backup"), &keys));
    assert!(is_inside(&dir.0.join("link/backup"), &keys));
    assert!(!is_inside(&dir.0.join("backup"), &keys));
    assert!(!is_inside(&dir.0.join("keys2"), &keys));
    // A name without a directory is one of the directory of this process.
    let here = std::env::current_dir().unwrap();
    assert!(is_inside(Path::new("backup"), &here));
    assert!(is_inside(Path::new("./new/backup"), &here));
    assert!(!is_inside(Path::new("backup"), &keys));
}

/// AT-DEPL-04-2: a program of another version is no use.
#[tokio::test]
async fn the_programs_are_of_the_version_of_the_server() {
    let dir = Dir::new();
    let program = |place: &str, version: &str| {
        let place = dir.0.join(place);
        std::fs::create_dir(&place).unwrap();
        let file = place.join("pg_dump");
        std::fs::write(
            &file,
            format!("#!/bin/sh\necho 'pg_dump (PostgreSQL) {version}'\n"),
        )
        .unwrap();
        std::fs::set_permissions(&file, Permissions::from_mode(0o755)).unwrap();
        place
    };
    let places = [
        program("a", "15.7 (Debian 15.7-1)"),
        program("b", "17beta1"),
    ];
    let found = tools::find_in(&places, "pg_dump", 17).await.unwrap();
    assert_eq!(found, dir.0.join("b/pg_dump"));
    let error = tools::find_in(&places, "pg_dump", 16).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::StoreUnavailable);
    assert!(error.message.contains("PostgreSQL 16"));
}
