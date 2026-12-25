//! What an administrator does with users, on a page, over the API and with
//! the commands of the server host (SIGN-02, SIGN-15, SIGN-16).

use crate::Auth;
use openseat_studio_store::model::{NewPassword, User};
use openseat_studio_types::audit::Actor;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::id::{RequestId, UserId};
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::secret::Secret;

/// Who changes a user. A command of the host has no person and no request.
#[derive(Clone, Debug)]
pub struct By {
    /// The actor of the event.
    pub actor: Actor,
    /// The request.
    pub request_id: Option<RequestId>,
}

/// Hashes a password that meets the rules. It waits for a slot, because the
/// work takes much memory.
pub async fn hash_password(password: &Secret, one_time: bool) -> Result<NewPassword> {
    let _ = (password, one_time);
    Err(Error::unfinished("The hash of a password"))
}

impl Auth {
    /// Makes a user, with a one-time password for the method `local`.
    pub async fn create_user(
        &self,
        name: &str,
        method: SignInMethod,
        account_key: &str,
        administrator: bool,
        by: By,
    ) -> Result<(User, Option<Secret>)> {
        let _ = (name, method, account_key, administrator, by);
        Err(Error::unfinished("The creation of a user"))
    }

    /// Disables a user: the sign-ins, tokens and open connections end, and
    /// the sessions are asked to stop by the caller.
    pub async fn disable_user(&self, user: UserId, by: By) -> Result<User> {
        let _ = (user, by);
        Err(Error::unfinished("The disabling of a user"))
    }

    /// Enables a user again.
    pub async fn enable_user(&self, user: UserId, by: By) -> Result<User> {
        let _ = (user, by);
        Err(Error::unfinished("The enabling of a user"))
    }

    /// Gives the administrator role or takes it. The last enabled
    /// administrator keeps it.
    pub async fn set_administrator(
        &self,
        user: UserId,
        administrator: bool,
        by: By,
    ) -> Result<User> {
        let _ = (user, administrator, by);
        Err(Error::unfinished("The administrator role"))
    }

    /// Sets a new one-time password and gives it.
    pub async fn reset_password(&self, user: UserId, by: By) -> Result<Secret> {
        let _ = (user, by);
        Err(Error::unfinished("The reset of a password"))
    }

    /// Deletes a user whose sessions are gone.
    pub async fn delete_user(&self, user: UserId, by: By) -> Result<()> {
        let _ = (user, by);
        Err(Error::unfinished("The deletion of a user"))
    }
}
