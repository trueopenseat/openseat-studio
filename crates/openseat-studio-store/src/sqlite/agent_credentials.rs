//! Secrets of agents.

use super::{SqliteStore, later};
use crate::model::AgentCredential;
use crate::repo::{AgentCredentials, Events};
use openseat_studio_types::Timestamp;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::{AgentCredentialId, SessionId};
use openseat_studio_types::launcher::BoxFuture;

impl AgentCredentials for SqliteStore {
    fn add_agent_credential(&self, credential: AgentCredential) -> BoxFuture<'_, Result<()>> {
        let _ = (credential,);
        later("AgentCredentials::add_agent_credential")
    }
    fn agent_credentials(&self, lookup: [u8; 8]) -> BoxFuture<'_, Result<Vec<AgentCredential>>> {
        let _ = (lookup,);
        later("AgentCredentials::agent_credentials")
    }
    fn use_launch_token(
        &self,
        token: AgentCredentialId,
        credential: AgentCredential,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        let _ = (token, credential, events, now);
        later("AgentCredentials::use_launch_token")
    }
    fn rotate_agent_credential(
        &self,
        old: AgentCredentialId,
        new: AgentCredential,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool>> {
        let _ = (old, new, now);
        later("AgentCredentials::rotate_agent_credential")
    }
    fn confirm_agent_credential(
        &self,
        new: AgentCredentialId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<()>> {
        let _ = (new, now);
        later("AgentCredentials::confirm_agent_credential")
    }
    fn revoke_agent_credentials(
        &self,
        session: SessionId,
        events: Events,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<u32>> {
        let _ = (session, events, now);
        later("AgentCredentials::revoke_agent_credentials")
    }
}
