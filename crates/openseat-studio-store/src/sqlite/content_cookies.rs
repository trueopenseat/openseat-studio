//! Rights to session hosts.

use super::{SqliteStore, later};
use crate::model::ContentCookie;
use crate::model::{ContentAccess, ContentQuery};
use crate::repo::{ContentCookies, Events};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::Result;
use openseat_studio_types::launcher::BoxFuture;

impl ContentCookies for SqliteStore {
    fn create_content_cookie(
        &self,
        cookie: ContentCookie,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (cookie, events, now);
        later("ContentCookies::create_content_cookie")
    }
    fn content_access(&self, query: ContentQuery) -> BoxFuture<'_, Result<ContentAccess>> {
        let _ = (query,);
        later("ContentCookies::content_access")
    }
}
