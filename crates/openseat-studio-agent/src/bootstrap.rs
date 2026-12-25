//! The bootstrap file (AGNT-02).

use openseat_studio_types::agent::BootstrapFile;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::names::BOOTSTRAP_FILE;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const MAX: u64 = 64 * 1024;

/// Reads the material from the runtime directory of the generation. A file
/// that is a link, belongs to somebody else or that others may read is
/// refused.
pub fn read(runtime_dir: &Path) -> Result<BootstrapFile> {
    let refuse = |what: String| {
        Error::new(
            ErrorCode::AgentLaunchTokenInvalid,
            format!("{BOOTSTRAP_FILE}: {what}."),
        )
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(runtime_dir.join(BOOTSTRAP_FILE))
        .map_err(|e| refuse(e.to_string()))?;
    let facts = file.metadata().map_err(|e| refuse(e.to_string()))?;
    let me = rustix::process::geteuid().as_raw();
    if !facts.is_file() || facts.uid() != me || facts.mode() & 0o077 != 0 {
        return Err(refuse("its owner or its mode is wrong".into()));
    }
    let mut text = String::new();
    file.take(MAX)
        .read_to_string(&mut text)
        .map_err(|e| refuse(e.to_string()))?;
    BootstrapFile::parse(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn a_file_that_others_may_read_or_a_link_is_refused() {
        let dir = std::env::temp_dir().join(format!(
            "studio-{}",
            openseat_studio_types::id::RequestId::new()
        ));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join(BOOTSTRAP_FILE);
        std::fs::write(&file, "{}").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read(&dir).err().unwrap().message.contains("mode"));
        std::fs::rename(&file, dir.join("other")).unwrap();
        symlink(dir.join("other"), &file).unwrap();
        assert!(read(&dir).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
