//! From a user to the account that their sessions run as (SIGN-12, SIGN-13,
//! SIGN-14). The Studio makes no account.

use openseat_studio_store::Store;
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::id::{RequestId, UserId};
use openseat_studio_types::identity::{LookupAnswer, PosixIdentity};
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::time::Clock;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Asks the name service for an account.
pub trait Lookup: Send + Sync {
    /// The account of a name. No answer in time is
    /// `identity.directory_unavailable`.
    fn lookup(&self, name: String) -> BoxFuture<'_, Result<LookupAnswer>>;
}

/// The lookup in a child process, `openseat-studio resolve-identity <name>`,
/// which is ended at the limit.
#[derive(Clone, Debug)]
pub struct ChildLookup {
    /// The program.
    pub program: PathBuf,
    /// The time that it has.
    pub timeout: Duration,
}

impl Lookup for ChildLookup {
    fn lookup(&self, name: String) -> BoxFuture<'_, Result<LookupAnswer>> {
        let _ = name;
        Box::pin(async { Err(Error::unfinished("The lookup of an account")) })
    }
}

/// What the child does: it asks the name service, and may block.
pub fn lookup_here(name: &str) -> LookupAnswer {
    tracing::error!(name, "the lookup of an account is not implemented yet");
    LookupAnswer::Failed
}

/// Finds and pins the account of a user.
#[derive(Clone)]
pub struct Accounts {
    #[allow(dead_code)] // `resolve` uses all of them.
    config: Arc<Config>,
    #[allow(dead_code)]
    store: Arc<dyn Store>,
    #[allow(dead_code)]
    clock: Arc<dyn Clock>,
    #[allow(dead_code)]
    lookup: Arc<dyn Lookup>,
}

impl Accounts {
    /// Over these parts.
    #[must_use]
    pub const fn new(
        config: Arc<Config>,
        store: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
        lookup: Arc<dyn Lookup>,
    ) -> Self {
        Self {
            config,
            store,
            clock,
            lookup,
        }
    }

    /// The identity for a start on a backend. The first one is pinned, and
    /// another uid than the pinned one is `identity.changed`.
    pub async fn resolve(
        &self,
        user: UserId,
        backend: &str,
        request_id: RequestId,
    ) -> Result<PosixIdentity> {
        let _ = (user, backend, request_id);
        Err(Error::unfinished("The account of a user"))
    }
}
