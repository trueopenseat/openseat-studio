//! What the lifecycle asks about people. It is a trait so that its tests
//! need neither accounts on the host nor a sign-in.

use openseat_studio_auth::identity::Accounts;
use openseat_studio_store::Store;
use openseat_studio_store::model::User;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::{RequestId, UserId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::launcher::BoxFuture;
use std::sync::Arc;

/// What the lifecycle has to know about a person.
pub trait People: Send + Sync {
    /// The user as the store has them now, and nothing for a deleted one.
    fn user(&self, id: UserId) -> BoxFuture<'_, Result<Option<User>>>;
    /// The account of a user on a backend, held against their pin.
    fn account(
        &self,
        user: UserId,
        backend: String,
        request: RequestId,
    ) -> BoxFuture<'_, Result<PosixIdentity>>;
}

pub(super) struct Directory {
    pub(super) accounts: Accounts,
    pub(super) store: Arc<dyn Store>,
}

impl People for Directory {
    fn user(&self, id: UserId) -> BoxFuture<'_, Result<Option<User>>> {
        self.store.user(id)
    }
    fn account(
        &self,
        user: UserId,
        backend: String,
        request: RequestId,
    ) -> BoxFuture<'_, Result<PosixIdentity>> {
        Box::pin(async move { self.accounts.resolve(user, &backend, request).await })
    }
}
