//! API tokens and device grants.

use super::{SqliteStore, later};
use crate::model::{ApiTokenRow, DeviceGrant, Page, User};
use crate::repo::{Events, Tokens};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::{DeviceGrantId, UserId};
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::secret::{ApiTokenId, SecretHash};

impl Tokens for SqliteStore {
    fn create_token(
        &self,
        token: ApiTokenRow,
        most: u32,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (token, most, events, now);
        later("Tokens::create_token")
    }
    fn token(&self, id: ApiTokenId) -> BoxFuture<'_, Result<Option<(ApiTokenRow, User)>>> {
        let _ = (id,);
        later("Tokens::token")
    }
    fn touch_token(&self, id: ApiTokenId, at: Timestamp) -> BoxFuture<'_, Result<()>> {
        let _ = (id, at);
        later("Tokens::touch_token")
    }
    fn revoke_token(
        &self,
        user: UserId,
        id: ApiTokenId,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        let _ = (user, id, events, now);
        later("Tokens::revoke_token")
    }
    fn tokens(
        &self,
        user: UserId,
        page: Page<ApiTokenId>,
    ) -> BoxFuture<'_, Result<Vec<ApiTokenRow>>> {
        let _ = (user, page);
        later("Tokens::tokens")
    }
    fn create_grant(
        &self,
        grant: DeviceGrant,
        most: u32,
        most_of_address: u32,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (grant, most, most_of_address, now);
        later("Tokens::create_grant")
    }
    fn grant_of_device(
        &self,
        device_code_hash: SecretHash,
    ) -> BoxFuture<'_, Result<Option<DeviceGrant>>> {
        let _ = (device_code_hash,);
        later("Tokens::grant_of_device")
    }
    fn grant_of_code(
        &self,
        user_code: String,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<DeviceGrant>>> {
        let _ = (user_code, now);
        later("Tokens::grant_of_code")
    }
    fn decide_grant(
        &self,
        id: DeviceGrantId,
        approver: UserId,
        approve: bool,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        let _ = (id, approver, approve, events, now);
        later("Tokens::decide_grant")
    }
    fn note_poll(
        &self,
        id: DeviceGrantId,
        at: Timestamp,
        interval_secs: u32,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (id, at, interval_secs);
        later("Tokens::note_poll")
    }
    fn consume_grant(
        &self,
        id: DeviceGrantId,
        token: ApiTokenRow,
        most: u32,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        let _ = (id, token, most, events, now);
        later("Tokens::consume_grant")
    }
}
