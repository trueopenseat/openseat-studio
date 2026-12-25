//! The sign-in with an account of the host (SIGN-04). The host judges the
//! password; what an account may do here is the Studio's.

use crate::sign_in::{attempt, outcome_of};
use crate::{Auth, Browser, Origin, SignedIn};
use openseat_studio_store::model::ThrottleKind;
use openseat_studio_types::audit::Actor;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::identity::{ExternalIdentity, SignInMethod};
use openseat_studio_types::pamd::{Authenticated, MAX_PASSWORD, MAX_USER};
use openseat_studio_types::secret::Secret;

/// The name in an account key `<uid>|<name>`.
pub(crate) fn name_of_key(key: &str) -> &str {
    key.split_once('|').map_or("", |(_, name)| name)
}

impl Auth {
    /// Signs in with the name and the password of a host account.
    pub async fn sign_in_pam(
        &self,
        name: &str,
        password: Secret,
        browser: Browser<'_>,
        origin: Origin,
    ) -> Result<SignedIn> {
        if self.config.auth.pam.is_none() {
            return Err(crate::external::not_listed());
        }
        let auth = self.clone();
        let name = name.to_owned();
        let previous = browser.previous.cloned();
        let next = browser.next.map(str::to_owned);
        // PAM may take seconds. An attempt whose browser goes away meanwhile
        // still ends, with its count and its event.
        let attempt = tokio::spawn(async move {
            let browser = Browser {
                previous: previous.as_ref(),
                next: next.as_deref(),
            };
            auth.attempt_pam(name, password, browser, origin).await
        });
        attempt
            .await
            .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?
    }

    async fn attempt_pam(
        &self,
        name: String,
        password: Secret,
        browser: Browser<'_>,
        origin: Origin,
    ) -> Result<SignedIn> {
        let mut actor = Actor::ANONYMOUS;
        let identity = async {
            let account = self.judged_by_host(name, password, origin).await?;
            let identity = ExternalIdentity {
                method: SignInMethod::Pam,
                account_key: format!("{}|{}", account.uid, account.name),
                groups: account.groups,
                posix_name: None,
                proposed_uid: None,
                proposed_gid: None,
            };
            let key = &identity.account_key;
            let holder = self
                .store
                .user_of_identity(identity.method, key.clone())
                .await?;
            if let Some((user, _)) = holder {
                actor = Actor::user(user.id);
            }
            // A name that has another uid now may be another person. An
            // administrator says who it is, by the links of the user.
            if self.store.half_known(identity.method, key.clone()).await? {
                return Err(Error::of(ErrorCode::IdentityChanged));
            }
            Ok(identity)
        };
        match identity.await {
            // It writes the event of whatever follows.
            Ok(identity) => self.sign_in_external(identity, browser, origin).await,
            Err(error) => {
                let event = attempt(actor, outcome_of(&error), origin).because(error.code);
                self.record_refusal(event, origin).await?;
                Err(error)
            }
        }
    }

    /// Steps 1 to 11 of SIGN-04, with the bookkeeping of the counters.
    async fn judged_by_host(
        &self,
        name: String,
        password: Secret,
        origin: Origin,
    ) -> Result<Authenticated> {
        if name.len() > MAX_USER || password.expose().len() > MAX_PASSWORD {
            return Err(Error::new(
                ErrorCode::RequestInvalid,
                format!(
                    "A name has at most {MAX_USER} bytes and a password at most {MAX_PASSWORD}."
                ),
            ));
        }
        let now = self.clock.now();
        // Many directories take a name in any case, so all of them are one.
        let counters =
            self.password_counters(SignInMethod::Pam, &name.to_ascii_lowercase(), origin);
        self.reserve(&counters, now).await?;
        if name.is_empty() || password.expose().is_empty() {
            return Err(Error::of(ErrorCode::AuthInvalidCredentials));
        }
        let address = origin.address.to_canonical().to_string();
        let result = self.broker.authenticate(name, password, address).await;
        if !matches!(&result, Err(e) if e.code == ErrorCode::AuthInvalidCredentials) {
            self.store.undo_attempt(counters.clone(), now).await?;
        }
        if result.is_ok()
            && let Some(pair) = counters.into_iter().find(|c| c.kind == ThrottleKind::Pair)
        {
            self.store.clear_failures(pair.kind, pair.subject).await?;
        }
        result
    }
}
