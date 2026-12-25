//! Host accounts of users.

use super::{SqliteStore, later};
use crate::model::IdentityPin;
use crate::repo::{Events, Pins};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::UserId;
use openseat_studio_types::launcher::BoxFuture;

impl Pins for SqliteStore {
    fn pin(&self, user: UserId, backend: String) -> BoxFuture<'_, Result<Option<IdentityPin>>> {
        let _ = (user, backend);
        later("Pins::pin")
    }
    fn pins(&self, user: UserId) -> BoxFuture<'_, Result<Vec<IdentityPin>>> {
        let _ = (user,);
        later("Pins::pins")
    }
    fn pin_identity(
        &self,
        pin: IdentityPin,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<IdentityPin>> {
        let _ = (pin, events, now);
        later("Pins::pin_identity")
    }
    fn clear_pin(
        &self,
        user: UserId,
        backend: String,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        let _ = (user, backend, events, now);
        later("Pins::clear_pin")
    }
}
