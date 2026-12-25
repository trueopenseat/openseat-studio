//! Who a person is: the sign-in with a password of the Studio, sign-in
//! sessions, API tokens, the device flow, and the host account of a user.
//!
//! [`Auth`] is what the server holds. Every method decides against the
//! current rows of the store.

#![warn(missing_docs)]

pub mod identity;
pub mod users;

use openseat_studio_store::Store;
use openseat_studio_store::model::{ApiTokenRow, DeviceGrant, SignInSession};
use openseat_studio_types::authz::{Caller, Scope};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::id::{RequestId, SignInSessionId, UserId};
use openseat_studio_types::identity::ExternalIdentity;
use openseat_studio_types::secret::{ApiTokenId, Secret};
use openseat_studio_types::time::Clock;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

/// Where a request comes from, for limits and events.
#[derive(Clone, Copy, Debug)]
pub struct Origin {
    /// The address of the client, behind the trusted proxies.
    pub address: std::net::IpAddr,
    /// The id of the request.
    pub request_id: RequestId,
}

/// A sign-in that was just made.
#[derive(Debug)]
pub struct SignedIn {
    /// The row.
    pub session: SignInSession,
    /// The value of the cookie. It is shown once.
    pub cookie: Secret,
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
    #[allow(dead_code)] // The methods use all three.
    config: Arc<Config>,
    #[allow(dead_code)]
    store: Arc<dyn Store>,
    #[allow(dead_code)]
    clock: Arc<dyn Clock>,
}

fn later<T>(what: &str) -> Result<T> {
    Err(Error::unfinished(what))
}

impl Auth {
    /// Over a configuration, a store and a clock.
    #[must_use]
    pub const fn new(config: Arc<Config>, store: Arc<dyn Store>, clock: Arc<dyn Clock>) -> Self {
        Self {
            config,
            store,
            clock,
        }
    }

    /// Signs in with a password of the Studio (SIGN-01, SIGN-02). A name that
    /// does not exist costs the same work as a wrong password.
    pub async fn sign_in_local(
        &self,
        name: &str,
        password: Secret,
        origin: Origin,
    ) -> Result<SignedIn> {
        let _ = (name, password, origin);
        later("The sign-in with a password")
    }

    /// Signs in whom another method accepted, and makes the user where the
    /// rules of the method allow it. Stage 2 calls it.
    pub async fn sign_in_external(
        &self,
        identity: ExternalIdentity,
        origin: Origin,
    ) -> Result<SignedIn> {
        let _ = (identity, origin);
        later("The sign-in with another method")
    }

    /// Who holds a sign-in cookie. It moves the end of the session.
    pub async fn admit_cookie(&self, cookie: &Secret) -> Result<Admitted> {
        let _ = cookie;
        later("The check of a sign-in cookie")
    }

    /// Who holds an API token.
    pub async fn admit_token(&self, token: &Secret) -> Result<Admitted> {
        let _ = token;
        later("The check of an API token")
    }

    /// Ends one sign-in session of a user.
    pub async fn end_sign_in(
        &self,
        user: UserId,
        session: SignInSessionId,
        origin: Origin,
    ) -> Result<()> {
        let _ = (user, session, origin);
        later("The end of a sign-in session")
    }

    /// Changes the own password and ends the other sign-ins and the tokens.
    pub async fn change_password(
        &self,
        by: &Admitted,
        old: Secret,
        new: Secret,
        origin: Origin,
    ) -> Result<()> {
        let _ = (by, old, new, origin);
        later("The change of a password")
    }

    /// Makes an API token. Its value is in the answer and nowhere else.
    pub async fn create_token(
        &self,
        by: &Admitted,
        label: String,
        scopes: BTreeSet<Scope>,
        life: Option<Duration>,
        origin: Origin,
    ) -> Result<(ApiTokenRow, Secret)> {
        let _ = (by, label, scopes, life, origin);
        later("The creation of a token")
    }

    /// Revokes a token of a user.
    pub async fn revoke_token(
        &self,
        user: UserId,
        token: ApiTokenId,
        origin: Origin,
    ) -> Result<()> {
        let _ = (user, token, origin);
        later("The revocation of a token")
    }

    /// Starts the device flow (SIGN-10).
    pub async fn start_device(
        &self,
        scopes: BTreeSet<Scope>,
        label: String,
        origin: Origin,
    ) -> Result<DeviceStart> {
        let _ = (scopes, label, origin);
        later("The start of the device flow")
    }

    /// The grant that a person typed the code of. Wrong codes are counted.
    pub async fn device_of_code(
        &self,
        by: &Admitted,
        user_code: &str,
        origin: Origin,
    ) -> Result<DeviceGrant> {
        let _ = (by, user_code, origin);
        later("The code of the device flow")
    }

    /// Approves or denies a grant.
    pub async fn decide_device(
        &self,
        by: &Admitted,
        user_code: &str,
        approve: bool,
        origin: Origin,
    ) -> Result<()> {
        let _ = (by, user_code, approve, origin);
        later("The decision of the device flow")
    }

    /// The question of the waiting program: its token, or one of the codes
    /// `auth.device_pending`, `auth.slow_down`, `auth.device_denied` and
    /// `auth.device_expired`.
    pub async fn poll_device(
        &self,
        device_code: &Secret,
        origin: Origin,
    ) -> Result<(ApiTokenRow, Secret)> {
        let _ = (device_code, origin);
        later("The answer of the device flow")
    }
}
