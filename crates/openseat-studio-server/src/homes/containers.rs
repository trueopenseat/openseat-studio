//! The container storage of a deleted user on this host (HOME-04, CNTR-03).
//!
//! The Studio never removes it: it belongs to the person and to their
//! subordinate ids, and the operator takes it away. The report names it while
//! it is there, also after the home is gone.

use super::{Act, Action, Around, Candidate, Class, Cleanup, End, Row, refused};
use openseat_studio_store::model::{DeletedUser, HomeCleanup};
use openseat_studio_types::audit::Outcome;
use openseat_studio_types::error::Result;
use openseat_studio_types::names::is_account_name;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// What a look at the directory of a person says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Look {
    /// It is there and belongs to the account.
    Theirs,
    /// Nothing is there, or what belongs to somebody else.
    Gone,
    /// The host did not say.
    Unknown,
}

/// The parent lets everybody through and nobody list, so the Studio sees the
/// directory itself and not what is in it.
async fn look(path: &Path, uid: u32) -> Look {
    match tokio::fs::symlink_metadata(path).await {
        Ok(there) if there.uid() == uid => Look::Theirs,
        Ok(_) => Look::Gone,
        Err(error) if error.kind() == ErrorKind::NotFound => Look::Gone,
        Err(error) => {
            tracing::warn!(%error, "cannot look for a container storage");
            Look::Unknown
        }
    }
}

impl Cleanup {
    /// The path of the storage of an account. A name that is none of the
    /// Studio's form has no storage.
    fn storage_of(&self, name: &str) -> Option<PathBuf> {
        is_account_name(name).then(|| self.storage_root.join(name))
    }

    /// Whether the account can have a storage that is still there.
    pub(super) async fn may_have_storage(&self, name: &str, uid: u32) -> bool {
        match self.storage_of(name) {
            Some(path) => look(&path, uid).await != Look::Gone,
            None => false,
        }
    }

    /// The row of the storage, where there is one. Once the home is gone the
    /// row stays until it is confirmed, whether the directory is there or not:
    /// so the digest of a report still holds after the operator has removed
    /// the directory.
    pub(super) async fn container_storage(
        &self,
        mut row: Candidate,
        user: &DeletedUser,
        entry: &HomeCleanup,
        around: &Around,
    ) -> Result<Option<Row>> {
        let is_last = entry.home_is_gone;
        row.class = Some(Class::ContainerStorage);
        "unmeasured: only its owner can read it".clone_into(&mut row.size);
        let path = entry.name.as_deref().and_then(|name| self.storage_of(name));
        let (Some(path), Some(uid), Some(name)) = (path, entry.uid, entry.name.as_deref()) else {
            let why = "The Studio no longer knows which account the user had.";
            return Ok(is_last.then(|| row.refused(why)));
        };
        let seen = look(&path, uid).await;
        if seen == Look::Gone && !is_last {
            return Ok(None);
        }
        row.object = Some(path.display().to_string());
        row.references = self.references(user, uid, name, around).await?;
        if seen == Look::Unknown {
            return Ok(Some(
                row.refused("This host does not say whether it is there."),
            ));
        }
        if !row.references.is_empty() {
            return Ok(Some(row.refused("Something still uses the account.")));
        }
        if self.clock.now() < entry.deadline {
            row.action = Action::NotYet;
            return Ok(Some((row, None)));
        }
        row.action = Action::OperatorRemoves;
        row.why = Some("Remove this directory as root. The Studio does not.".to_owned());
        Ok(Some((
            row,
            Some(Act::ContainerStorage { path, uid, is_last }),
        )))
    }

    /// The operator says that the storage is gone, and the Studio looks.
    pub(super) async fn confirm_storage(
        &self,
        candidate: &Candidate,
        path: &Path,
        uid: u32,
        is_last: bool,
    ) -> Result<End> {
        if look(path, uid).await != Look::Gone {
            let error = refused("It is still there. Remove it as root, then make a new report.");
            return self.kept(candidate, error).await;
        }
        let event = self.about(candidate, Outcome::Success);
        if is_last {
            self.close(candidate, vec![event]).await?;
        } else {
            self.write(event).await?;
        }
        Ok(End::Gone(None))
    }
}
