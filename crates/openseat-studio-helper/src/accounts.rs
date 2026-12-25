//! Accounts of the host, as the name service gives them. A lookup can block
//! for long, so it runs in a child process with a deadline (SIGN-12).

use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::identity::{LookupAnswer, PosixIdentity};
use openseat_studio_types::launcher::BoxFuture;
use std::time::Instant;

/// Looks accounts up.
pub trait Accounts: Send + Sync {
    /// The account of a name. No answer in time is
    /// `identity.directory_unavailable`, never "no such account".
    fn lookup(&self, name: &str, deadline: Instant) -> BoxFuture<'_, Result<LookupAnswer>>;
}

/// The name service of this host.
pub struct HostAccounts;

impl Accounts for HostAccounts {
    fn lookup(&self, name: &str, deadline: Instant) -> BoxFuture<'_, Result<LookupAnswer>> {
        let _ = (name, deadline);
        Box::pin(async { Err(Error::unfinished("The lookup of an account")) })
    }
}

/// The refusals of SIGN-12 for an account that exists, in their order, under
/// the limits of the policy.
pub fn admit(
    identity: &PosixIdentity,
    needs_shell: bool,
    policy: &openseat_studio_types::helper::Policy,
) -> Result<()> {
    let _ = (identity, needs_shell, policy);
    Err(Error::unfinished("The check of an account"))
}
