//! Who a person is: the sign-in with a password of the Studio, with an
//! account of the host or of a directory, through a provider or behind an
//! authenticating proxy, sign-in sessions, API tokens, the device flow, and
//! the host account of a user.
//!
//! [`Auth`] is what the server holds. Every method decides against the
//! current rows of the store.

#![warn(missing_docs)]

mod broker;
mod external;
pub mod identity;
mod ldap;
mod oidc;
mod pam;
mod password;
mod provider;
mod sign_in;
mod throttle;
mod tokens;
pub mod users;

pub use broker::Broker;
pub use external::{
    Departure, Methods, Return, client_secret, kept_name, not_listed, probe_provider, proxy_secret,
};
pub use ldap::{check_directory, probe_directory};
pub use provider::{CANNOT_CONFIRM, Failed};
pub use tokens::device_error_word;
pub use users::{By, Made, NewUser};

use openseat_studio_store::Store;
use openseat_studio_store::model::{Proof, Shown, SignInSession};
use openseat_studio_types::audit::NewAuditEvent;
use openseat_studio_types::authz::Caller;
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{RequestId, SignInSessionId};
use openseat_studio_types::secret::{ApiTokenId, Secret};
use openseat_studio_types::time::Clock;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

/// Where a request comes from, for limits and events.
#[derive(Clone, Copy, Debug)]
pub struct Origin {
    /// The address of the client, behind the trusted proxies.
    pub address: std::net::IpAddr,
    /// The id of the request.
    pub request_id: RequestId,
}

impl Origin {
    /// Names the request and its address in an event.
    #[must_use]
    pub fn of(self, event: NewAuditEvent) -> NewAuditEvent {
        event.from_request(self.request_id, Some(self.address.to_string()))
    }
}

/// What the browser of a sign-in brings with it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Browser<'a> {
    /// The sign-in cookie that it still had. That session ends.
    pub previous: Option<&'a Secret>,
    /// The kept address (SIGN-08), which the caller checked. It decides
    /// nothing here.
    pub next: Option<&'a str>,
}

/// The end of a sign-in with the right password.
#[derive(Debug)]
pub enum SignIn {
    /// The person is signed in.
    Done(SignedIn),
    /// It was a one-time password: the person chooses a new one first.
    ChangePassword {
        /// The value of the flow cookie. It works for 10 minutes, once.
        step: Secret,
    },
}

/// A sign-in that was just made.
#[derive(Debug)]
pub struct SignedIn {
    /// The row.
    pub session: SignInSession,
    /// The value of the cookie. It is shown once.
    pub cookie: Secret,
    /// The kept address. The caller checks it again before it is used.
    pub next: Option<String>,
}

/// What a request showed, and who it is.
#[derive(Clone, Debug)]
pub struct Admitted {
    /// The person with their rights.
    pub caller: Caller,
    /// The sign-in session, for a browser.
    pub sign_in: Option<SignInSessionId>,
    /// The token, for a program.
    pub token: Option<ApiTokenId>,
}

impl Admitted {
    /// What the store judges again in the transaction of a change.
    /// `administrator` says whether the change needs that role.
    pub fn proof(&self, administrator: bool) -> Result<Proof> {
        let shown = match (&self.sign_in, &self.token) {
            (Some(id), _) => Shown::SignIn(*id),
            (None, Some(id)) => Shown::Token(id.clone()),
            (None, None) => return Err(Error::of(ErrorCode::InternalUnexpected)),
        };
        Ok(Proof {
            user: self.caller.user,
            shown,
            administrator,
        })
    }
}

/// What the device flow gives to the program that starts it.
#[derive(Debug)]
pub struct DeviceStart {
    /// The secret of the program.
    pub device_code: Secret,
    /// What the person types.
    pub user_code: String,
    /// How long both hold.
    pub expires_in: Duration,
    /// The time between two questions.
    pub interval: Duration,
}

/// Sign-in, sign-in sessions and tokens.
#[derive(Clone)]
pub struct Auth {
    config: Arc<Config>,
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    /// One slot computes one password hash at a time.
    slots: Arc<Semaphore>,
    refusals: Arc<throttle::Refusals>,
    warnings: Arc<throttle::Warnings>,
    /// What the methods beside `local` need, where the server gave it.
    methods: Option<Arc<Methods>>,
    /// Asks the host about its accounts.
    broker: Broker,
    #[cfg(test)]
    slots_taken: Arc<std::sync::atomic::AtomicUsize>,
}

impl Auth {
    /// Over a configuration, a store and a clock.
    #[must_use]
    pub fn new(config: Arc<Config>, store: Arc<dyn Store>, clock: Arc<dyn Clock>) -> Self {
        password::prepare();
        let broker = Broker::of_this_host(&config);
        let slots = Arc::new(Semaphore::new(config.auth.hash_slots as usize));
        Self {
            config,
            store,
            clock,
            slots,
            refusals: Arc::default(),
            warnings: Arc::default(),
            methods: None,
            broker,
            #[cfg(test)]
            slots_taken: Arc::default(),
        }
    }

    /// With another broker than the one of this host, for a test.
    #[must_use]
    pub fn with_broker(mut self, broker: Broker) -> Self {
        self.broker = broker;
        self
    }

    /// How many password hashes were begun. A test counts with it.
    #[cfg(test)]
    #[must_use]
    pub fn hashes(&self) -> usize {
        self.slots_taken.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests;
