//! The keys of the server in `server.keys_dir`: one for signing and one or
//! more that seal what the store must be able to read back.
//!
//! The first start makes them, before it makes the store. So where there is a
//! store there were keys, and one that is missing is lost or its directory is
//! not the right one. A new key in its place would hide that and make what
//! the old one sealed unreadable, so nothing is made then.
//!
//! The files are those of the Hub's `openseat-secrets`: 32 random bytes in
//! base64, `signing.key` and `secret-<n>.key`. Its messages tell what the
//! operator of a Hub has to do, so only the cause is taken from them.

use openseat_secrets::Keys;
use openseat_studio_types::config::{Config, check_secret_file};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const KEY: &str = "server.keys_dir";
const SIGNING: &str = "signing.key";

/// The keys of this installation, made if this is its first start. The
/// directory has to be there. `store` says whether there is a store already.
pub fn open(config: &Config, store: bool) -> Result<Keys> {
    let dir = &config.server.keys_dir;
    match look(config, store)? {
        State::Complete => Keys::load(dir).map_err(|e| unusable(dir, &e)),
        State::New => {
            // Of two servers that start at once, each writes what the other
            // has not written yet, and both read the same files.
            let keys = Keys::load_or_create(dir).map_err(|e| unusable(dir, &e))?;
            tracing::info!(dir = %dir.display(), "the keys of this installation were made");
            Ok(keys)
        }
    }
}

/// What a start would refuse about the keys. Makes nothing.
pub fn check(config: &Config, store: bool) -> Result<()> {
    match look(config, store)? {
        State::Complete => {
            let dir = &config.server.keys_dir;
            Keys::load(dir).map(drop).map_err(|e| unusable(dir, &e))
        }
        State::New => Ok(()),
    }
}

enum State {
    Complete,
    /// Some or all are missing and there is no store yet.
    New,
}

fn look(config: &Config, store: bool) -> Result<State> {
    let dir = &config.server.keys_dir;
    let files = key_files(dir)?;
    let uid = rustix::process::geteuid().as_raw();
    for file in &files {
        check_secret_file(KEY, file, uid)
            .map_err(|e| refused(e.code, format!("{}: {}", file.display(), e.message)))?;
    }
    let signing = files.iter().any(|f| f.ends_with(SIGNING));
    // Every other file is one of the sealing keys.
    let missing = match (signing, files.len() > usize::from(signing)) {
        (true, true) => return Ok(State::Complete),
        _ if !store => return Ok(State::New),
        (false, true) => SIGNING,
        (true, false) => "secret-<n>.key",
        (false, false) => "signing.key and secret-<n>.key",
    };
    Err(refused(
        ErrorCode::ConfigSecretFileMissing,
        format!(
            "{} has no {missing}, but there is a store that was made with keys. Put the files \
             back, or correct {KEY}. A new key is not made, because what the old one sealed \
             would be lost. If it is lost already, write a file with 32 random bytes in base64 \
             in its place, with the mode 0600.",
            dir.display()
        ),
    ))
}

/// The files with the name of a key.
fn key_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let unreadable = |e: std::io::Error| {
        refused(
            ErrorCode::ConfigBadValue,
            format!("{} cannot be read: {e}.", dir.display()),
        )
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(unreadable(e)),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(unreadable)?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name == SIGNING || (name.starts_with("secret-") && name.ends_with(".key")) {
            files.push(entry.path());
        }
    }
    Ok(files)
}

fn unusable(dir: &Path, error: &openseat_secrets::Error) -> Error {
    let what = match error {
        openseat_secrets::Error::KeyFile { path, message } => {
            let cause = message.split(';').next().unwrap_or_default();
            format!("{}: {cause}.", path.display())
        }
        other => format!("{}: {other}.", dir.display()),
    };
    refused(ErrorCode::ConfigBadValue, what)
}

fn refused(code: ErrorCode, message: String) -> Error {
    Error::new(code, message).with("key", KEY)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openseat_studio_types::id::RequestId;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    struct Place(PathBuf);

    impl Place {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("studio-keys-{}", RequestId::new()));
            for dir in [&dir, &dir.join("data"), &dir.join("keys")] {
                std::fs::create_dir(dir).unwrap();
                mode(dir, 0o700);
            }
            Self(dir)
        }

        fn config(&self) -> Config {
            let dir = self.0.display();
            Config::parse(&format!(
                "[server]\nhost = \"studio.example.com\"\ndata_dir = \"{dir}/data\"\n\
                 keys_dir = \"{dir}/keys\"\n[store]\npath = \"{dir}/data/studio.db\"\n\
                 [content]\ndomain = \"content.example.org\"\n"
            ))
            .unwrap()
        }

        fn key(&self, name: &str) -> PathBuf {
            self.0.join("keys").join(name)
        }

        fn make_store(&self) {
            std::fs::write(self.0.join("data/studio.db"), "a store").unwrap();
        }

        fn has_store(&self) -> bool {
            self.0.join("data/studio.db").exists()
        }

        fn open(&self) -> Result<Keys> {
            open(&self.config(), self.has_store())
        }

        fn check(&self) -> Result<()> {
            check(&self.config(), self.has_store())
        }

        /// The names in the directory with what is in them.
        fn files(&self) -> BTreeMap<String, Vec<u8>> {
            let files = std::fs::read_dir(self.0.join("keys")).unwrap();
            files
                .map(|f| {
                    let f = f.unwrap();
                    let name = f.file_name().into_string().unwrap();
                    (name, std::fs::read(f.path()).unwrap())
                })
                .collect()
        }

        /// Both refuse with `code`, name `word`, and change nothing.
        fn is_refused(&self, code: ErrorCode, word: &str) {
            let before = self.files();
            for error in [self.check(), self.open().map(drop)] {
                let error = error.unwrap_err();
                assert_eq!(error.code, code, "{error:?}");
                assert!(error.message.contains(word), "{word}: {}", error.message);
                assert!(!error.message.contains("Hub"), "{}", error.message);
                for held in before.values().filter(|v| v.len() > 20) {
                    let held = String::from_utf8_lossy(held);
                    assert!(!error.message.contains(held.trim()), "a key is shown");
                }
            }
            assert!(before == self.files(), "the files changed");
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// AT-DEPL-01-1: the first start makes the keys, and the next ones use
    /// them. `check` makes none.
    #[test]
    fn at_depl_01_1_the_first_start_makes_the_keys() {
        let place = Place::new();
        place.check().unwrap();
        assert!(place.files().is_empty());

        let first = place.open().unwrap();
        let made = place.files();
        assert_eq!(
            made.keys().collect::<Vec<_>>(),
            ["secret-1.key", "signing.key"]
        );
        assert!(made["secret-1.key"] != made["signing.key"]);
        for name in made.keys() {
            let meta = place.key(name).metadata().unwrap();
            assert_eq!(meta.permissions().mode() & 0o7777, 0o600, "{name}");
        }

        place.make_store();
        let second = place.open().unwrap();
        assert!(first.likeness() == second.likeness());
        place.check().unwrap();
        assert!(made == place.files());
    }

    /// A start that ended before it had a store is made up for.
    #[test]
    fn a_first_start_that_was_cut_off_is_completed() {
        let place = Place::new();
        place.open().unwrap();
        let sealing = std::fs::read(place.key("secret-1.key")).unwrap();
        std::fs::remove_file(place.key("signing.key")).unwrap();
        place.check().unwrap();
        place.open().unwrap();
        assert_eq!(place.files().len(), 2);
        assert!(place.files()["secret-1.key"] == sealing);
    }

    #[test]
    fn no_key_is_made_beside_a_store() {
        for gone in [
            &["signing.key"][..],
            &["secret-1.key"],
            &["signing.key", "secret-1.key"],
        ] {
            let place = Place::new();
            place.open().unwrap();
            place.make_store();
            for name in gone {
                std::fs::remove_file(place.key(name)).unwrap();
            }
            let word = if gone[0] == "signing.key" {
                "has no signing.key"
            } else {
                "has no secret-<n>.key"
            };
            place.is_refused(ErrorCode::ConfigSecretFileMissing, word);
        }
        // Another directory than the right one, which is not there.
        let place = Place::new();
        place.make_store();
        std::fs::remove_dir(place.0.join("keys")).unwrap();
        let error = place.open().unwrap_err();
        assert_eq!(error.code, ErrorCode::ConfigSecretFileMissing);
    }

    #[test]
    fn a_key_that_others_can_use_is_refused() {
        for name in ["signing.key", "secret-1.key"] {
            for bits in [0o640, 0o604, 0o660] {
                let place = Place::new();
                place.open().unwrap();
                mode(&place.key(name), bits);
                place.is_refused(ErrorCode::ConfigSecretFileMode, name);
            }
        }
        let place = Place::new();
        place.open().unwrap();
        mode(&place.0.join("keys"), 0o770);
        place.is_refused(ErrorCode::ConfigBadValue, "group or others");
    }

    #[test]
    fn a_file_that_holds_no_key_is_refused() {
        let place = Place::new();
        place.open().unwrap();
        std::fs::write(place.key("signing.key"), "c2hvcnQ=\n").unwrap();
        place.is_refused(ErrorCode::ConfigBadValue, "does not hold a key");

        let place = Place::new();
        place.open().unwrap();
        std::fs::rename(place.key("signing.key"), place.0.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(place.0.join("elsewhere"), place.key("signing.key")).unwrap();
        place.is_refused(ErrorCode::ConfigBadValue, "symbolic link");
    }

    #[test]
    fn servers_that_start_at_once_have_the_same_keys() {
        for _ in 0..20 {
            let place = Place::new();
            let start = std::sync::Barrier::new(8);
            let config = place.config();
            let seen: Vec<_> = std::thread::scope(|scope| {
                let started: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            open(&config, false).unwrap().likeness()
                        })
                    })
                    .collect();
                started.into_iter().map(|s| s.join().unwrap()).collect()
            });
            assert!(seen.iter().all(|s| *s == seen[0]));
            assert_eq!(place.files().len(), 2, "no other file stays");
        }
    }
}
