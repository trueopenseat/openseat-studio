//! `install`: brings the program into the volume that the session container
//! reads it from.

use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::names::AGENT_PROGRAM;
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::ExitCode;

/// This very program, also where its file was replaced meanwhile.
const MYSELF: &str = "/proc/self/exe";

/// Copies this very program into the directory.
pub(super) fn run(directory: &Path) -> Result<ExitCode> {
    let name = Path::new(AGENT_PROGRAM).file_name().unwrap_or_default();
    let to = directory.join(name);
    copy(Path::new(MYSELF), &to).map_err(|e| {
        let text = format!("The agent cannot be copied to {}: {e}.", to.display());
        Error::new(ErrorCode::InternalUnexpected, text)
    })?;
    Ok(ExitCode::SUCCESS)
}

/// Copies a program so that nobody ever sees a part of it. A kubelet can run
/// an init container again, so one that is there is replaced.
fn copy(from: &Path, to: &Path) -> io::Result<()> {
    let part = to.with_extension("new");
    match std::fs::remove_file(&part) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let copied = (|| {
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&part)?;
        io::copy(&mut std::fs::File::open(from)?, &mut out)?;
        // Every uid of a session runs it, and nobody writes it.
        out.set_permissions(std::fs::Permissions::from_mode(0o555))?;
        std::fs::rename(&part, to)
    })();
    if copied.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    copied
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::tests::TempDir;
    use std::os::unix::fs::{MetadataExt, symlink};

    #[test]
    fn the_program_is_copied_whole_again_and_again() {
        let dir = TempDir::new();
        let to = dir.path().join("openseat-studio-agent");
        for _ in 0..2 {
            run(dir.path()).unwrap();
            assert_eq!(std::fs::metadata(&to).unwrap().mode() & 0o7777, 0o555);
            assert_eq!(
                std::fs::metadata(&to).unwrap().len(),
                std::fs::metadata(MYSELF).unwrap().len()
            );
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn a_link_is_replaced_and_not_followed() {
        let dir = TempDir::new();
        let other = dir.path().join("other");
        std::fs::write(&other, "mine").unwrap();
        for name in ["openseat-studio-agent", "openseat-studio-agent.new"] {
            symlink(&other, dir.path().join(name)).unwrap();
        }
        run(dir.path()).unwrap();
        assert_eq!(std::fs::read(&other).unwrap(), b"mine");
        assert!(!dir.path().join("openseat-studio-agent").is_symlink());
    }

    #[test]
    fn a_failure_names_the_place_and_leaves_nothing() {
        let dir = TempDir::new();
        let error = run(&dir.path().join("absent")).unwrap_err();
        assert!(error.message.contains("absent/openseat-studio-agent"));
        let to = dir.path().join("x");
        assert!(copy(&dir.path().join("absent"), &to).is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
