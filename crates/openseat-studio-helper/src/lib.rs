//! The root helper (part 30). It has a fixed list of operations, trusts no
//! field of a request and looks every account up itself.
//!
//! [`server`] speaks the protocol, [`Helper`] decides, [`accounts`] asks the
//! name service, [`files`] works in directories of other people, and
//! [`units`] speaks to systemd.

#![warn(missing_docs)]

pub mod accounts;
pub mod files;
pub mod server;
pub mod units;

use accounts::Accounts;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::helper::{Operation, Policy, Pong};
use serde_json::Value;
use std::sync::Arc;
use units::Units;

/// Serves the operations under a policy.
pub struct Helper {
    policy: Policy,
    #[allow(dead_code)] // The operations use both.
    accounts: Arc<dyn Accounts>,
    #[allow(dead_code)]
    units: Arc<dyn Units>,
}

impl Helper {
    /// A helper over these parts.
    #[must_use]
    pub const fn new(policy: Policy, accounts: Arc<dyn Accounts>, units: Arc<dyn Units>) -> Self {
        Self {
            policy,
            accounts,
            units,
        }
    }

    /// The policy.
    #[must_use]
    pub const fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Does one operation and gives the members of the answer. The request
    /// was read and checked against its form; against the policy and the
    /// host it is checked here.
    pub async fn answer(&self, operation: Operation) -> Result<Value> {
        match operation {
            Operation::Ping(_) => {
                let pong = Pong {
                    helper_version: env!("CARGO_PKG_VERSION").to_owned(),
                };
                serde_json::to_value(pong).map_err(|_| Error::unfinished("The answer to a ping"))
            }
            other => Err(Error::unfinished(&format!(
                "The operation {} of the helper",
                other.name()
            ))),
        }
    }
}
