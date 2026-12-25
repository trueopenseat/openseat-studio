//! Files and directories in places that a person can write. Every step goes
//! through a directory that is already open and follows no link (HLPR-05).

use openseat_studio_types::agent::BootstrapFile;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::helper::{HomePrepared, HomeRemoved, Placement};
use openseat_studio_types::identity::PosixIdentity;
use std::path::{Path, PathBuf};

/// Makes the runtime directory of a generation, for the account alone.
pub fn make_runtime_dir(dir: &Path, owner: &PosixIdentity) -> Result<()> {
    let _ = (dir, owner);
    Err(Error::unfinished("The runtime directory of a session"))
}

/// Writes the bootstrap file, or replaces it.
pub fn place_bootstrap(
    dir: &Path,
    owner: &PosixIdentity,
    material: &BootstrapFile,
) -> Result<Placement> {
    let _ = (dir, owner, material);
    Err(Error::unfinished("The bootstrap file"))
}

/// Removes the runtime directory with what is in it.
pub fn remove_runtime_dir(dir: &Path) -> Result<()> {
    let _ = dir;
    Err(Error::unfinished("The removal of a runtime directory"))
}

/// Finds the home, or makes it below one of `roots`.
pub fn prepare_home(
    owner: &PosixIdentity,
    roots: &[PathBuf],
    create: bool,
) -> Result<HomePrepared> {
    let _ = (owner, roots, create);
    Err(Error::unfinished("The home directory"))
}

/// Removes the home of a deleted user below one of `roots`.
pub fn remove_home(owner: &PosixIdentity, roots: &[PathBuf]) -> Result<HomeRemoved> {
    let _ = (owner, roots);
    Err(Error::unfinished("The removal of a home directory"))
}
