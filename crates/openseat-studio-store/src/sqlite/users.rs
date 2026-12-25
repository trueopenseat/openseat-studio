//! Users, their login identities and their tombstones.

use super::{SqliteStore, later};
use crate::model::{DeletedUser, LoginIdentity, NewPassword, Page, User, UserChange};
use crate::repo::{Events, Users};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::{LoginIdentityId, SignInSessionId, UserId};
use openseat_studio_types::identity::SignInMethod;
use openseat_studio_types::launcher::BoxFuture;

impl Users for SqliteStore {
    fn create_user(
        &self,
        user: User,
        identity: LoginIdentity,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (user, identity, events, now);
        later("Users::create_user")
    }
    fn user(&self, id: UserId) -> BoxFuture<'_, Result<Option<User>>> {
        let _ = (id,);
        later("Users::user")
    }
    fn user_of_identity(
        &self,
        method: SignInMethod,
        account_key: String,
    ) -> BoxFuture<'_, Result<Option<(User, LoginIdentity)>>> {
        let _ = (method, account_key);
        later("Users::user_of_identity")
    }
    fn users(
        &self,
        name: Option<String>,
        disabled: Option<bool>,
        page: Page<String>,
    ) -> BoxFuture<'_, Result<Vec<User>>> {
        let _ = (name, disabled, page);
        later("Users::users")
    }
    fn login_identities(&self, user: UserId) -> BoxFuture<'_, Result<Vec<LoginIdentity>>> {
        let _ = (user,);
        later("Users::login_identities")
    }
    fn change_user(
        &self,
        id: UserId,
        row_version: Option<i64>,
        change: UserChange,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<User>> {
        let _ = (id, row_version, change, events, now);
        later("Users::change_user")
    }
    fn link_identity(
        &self,
        identity: LoginIdentity,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (identity, events, now);
        later("Users::link_identity")
    }
    fn unlink_identity(
        &self,
        user: UserId,
        identity: LoginIdentityId,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (user, identity, events, now);
        later("Users::unlink_identity")
    }
    fn set_password(
        &self,
        identity: LoginIdentityId,
        password: NewPassword,
        keep: Option<SignInSessionId>,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (identity, password, keep, events, now);
        later("Users::set_password")
    }
    fn delete_user(
        &self,
        tombstone: DeletedUser,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (tombstone, events, now);
        later("Users::delete_user")
    }
    fn deleted_user(&self, id: UserId) -> BoxFuture<'_, Result<Option<DeletedUser>>> {
        let _ = (id,);
        later("Users::deleted_user")
    }
}
