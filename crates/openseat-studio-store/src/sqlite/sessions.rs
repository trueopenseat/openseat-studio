//! Sessions, objects, history, start-up tails and findings.

use super::{SqliteStore, later};
use crate::model::{
    Finding, NewSession, ObjectChange, Page, SessionChange, SessionFilter, SessionObject,
    StartupLog,
};
use crate::repo::{Events, Sessions};
use openseat_studio_types::error::Result;
use openseat_studio_types::id::SessionId;
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::session::{Session, SessionEvent};
use openseat_studio_types::{Handle, Timestamp};

impl Sessions for SqliteStore {
    fn create_session(
        &self,
        new: NewSession,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (new, events, now);
        later("Sessions::create_session")
    }
    fn session(&self, id: SessionId) -> BoxFuture<'_, Result<Option<Session>>> {
        let _ = (id,);
        later("Sessions::session")
    }
    fn session_of_handle(&self, handle: Handle) -> BoxFuture<'_, Result<Option<Session>>> {
        let _ = (handle,);
        later("Sessions::session_of_handle")
    }
    fn sessions(
        &self,
        filter: SessionFilter,
        page: Page<SessionId>,
    ) -> BoxFuture<'_, Result<Vec<Session>>> {
        let _ = (filter, page);
        later("Sessions::sessions")
    }
    fn change_session(
        &self,
        change: SessionChange,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<Session>>> {
        let _ = (change, events, now);
        later("Sessions::change_session")
    }
    fn session_events(&self, id: SessionId) -> BoxFuture<'_, Result<Vec<SessionEvent>>> {
        let _ = (id,);
        later("Sessions::session_events")
    }
    fn object(
        &self,
        session: SessionId,
        generation: u32,
    ) -> BoxFuture<'_, Result<Option<SessionObject>>> {
        let _ = (session, generation);
        later("Sessions::object")
    }
    fn objects(&self, session: SessionId) -> BoxFuture<'_, Result<Vec<SessionObject>>> {
        let _ = (session,);
        later("Sessions::objects")
    }
    fn live_objects(
        &self,
        backend: String,
    ) -> BoxFuture<'_, Result<Vec<(Session, SessionObject)>>> {
        let _ = (backend,);
        later("Sessions::live_objects")
    }
    fn change_object(
        &self,
        session: SessionId,
        change: ObjectChange,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (session, change, now);
        later("Sessions::change_object")
    }
    fn put_startup_log(&self, log: StartupLog) -> BoxFuture<'_, Result<()>> {
        let _ = (log,);
        later("Sessions::put_startup_log")
    }
    fn startup_log(
        &self,
        session: SessionId,
        generation: u32,
    ) -> BoxFuture<'_, Result<Option<StartupLog>>> {
        let _ = (session, generation);
        later("Sessions::startup_log")
    }
    fn findings(&self) -> BoxFuture<'_, Result<Vec<Finding>>> {
        later("Sessions::findings")
    }
    fn put_findings(&self, findings: Vec<Finding>) -> BoxFuture<'_, Result<()>> {
        let _ = (findings,);
        later("Sessions::put_findings")
    }
    fn drop_findings(&self, keys: Vec<(String, String)>) -> BoxFuture<'_, Result<()>> {
        let _ = (keys,);
        later("Sessions::drop_findings")
    }
}
