//! The sign-in with a password that the directory of an organisation judges
//! (SIGN-07).

mod connection;
mod directory;
mod roots;
mod text;

pub(crate) use directory::Directory;

use crate::external::{Methods, not_listed};
use crate::password::check_length;
use crate::provider::Failed;
use crate::sign_in::{attempt, outcome_of};
use crate::{Auth, Browser, Origin, SignedIn};
use openseat_studio_types::audit::Actor;
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::identity::{ExternalIdentity, SignInMethod};
use openseat_studio_types::secret::Secret;
use openseat_studio_types::time::Timestamp;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// The most bytes of a name.
const MAX_NAME: usize = 256;
/// A wrong password is not answered sooner than this after the request came.
/// A name that nobody has costs one connection less, and that must not show.
const LEAST: Duration = Duration::from_millis(500);

/// Whether the files and the filters of `[auth.ldap]` can be used. It asks
/// nobody.
pub fn check_directory(config: &Config) -> Result<()> {
    let ldap = config.auth.ldap.as_ref().ok_or_else(not_listed)?;
    Directory::open(ldap).map(drop)
}

/// Asks the directory for what a sign-in needs: a connection, its
/// certificate, the bind of the service account and the searches.
/// The outer error is one of the configuration.
pub async fn probe_directory(config: &Config) -> Result<std::result::Result<(), Failed>> {
    let ldap = config.auth.ldap.as_ref().ok_or_else(not_listed)?;
    let directory = Directory::open(ldap)?;
    let probe = tokio::spawn(async move { directory.probe().await });
    // The library can panic on an answer that is not LDAP.
    let broken = || crate::provider::unusable("the directory", "its answer is no LDAP");
    Ok(probe.await.unwrap_or_else(|_| Err(broken())))
}

/// The name as it is counted. Most directories read a name as the same one with
/// capitals, with letters of the full width and with more spaces (RFC 4518).
/// They know more spellings than these, and the counter of the entry has them.
fn counted_name(name: &str) -> String {
    let narrow = |c: char| match c {
        '\u{ff01}'..='\u{ff5e}' => {
            char::from_u32(u32::from(c) - 0xff01 + u32::from('!')).unwrap_or(c)
        }
        _ => c,
    };
    let name: String = name
        .chars()
        .map(narrow)
        // Some small letters have one capital, as the two forms of sigma.
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect();
    let words: Vec<_> = name.split_whitespace().collect();
    words.join(" ")
}

/// Does what the library does, which can panic on an answer that is not LDAP.
async fn guarded<T: Send + 'static>(
    asked: impl Future<Output = Result<T>> + Send + 'static,
) -> Result<T> {
    tokio::spawn(asked).await.unwrap_or_else(|_| {
        tracing::warn!("the directory gave an answer that is no LDAP");
        Err(Error::of(ErrorCode::IdentityDirectoryUnavailable))
    })
}

impl Auth {
    /// Signs in with a name and a password of the directory.
    pub async fn sign_in_ldap(
        &self,
        name: &str,
        password: Secret,
        browser: Browser<'_>,
        origin: Origin,
    ) -> Result<SignedIn> {
        let came = Instant::now();
        if self.methods.as_ref().is_none_or(|m| m.ldap.is_none()) {
            return Err(not_listed());
        }
        let auth = self.clone();
        let name = name.to_owned();
        let previous = browser.previous.cloned();
        let next = browser.next.map(str::to_owned);
        // A directory may take seconds. An attempt whose browser goes away
        // meanwhile still ends, with its count and its event.
        let attempt = tokio::spawn(async move {
            let browser = Browser {
                previous: previous.as_ref(),
                next: next.as_deref(),
            };
            auth.attempt_ldap(name, password, browser, origin, came)
                .await
        });
        attempt
            .await
            .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?
    }

    async fn attempt_ldap(
        &self,
        name: String,
        password: Secret,
        browser: Browser<'_>,
        origin: Origin,
        came: Instant,
    ) -> Result<SignedIn> {
        let mut actor = Actor::ANONYMOUS;
        match self
            .judged_by_directory(name, password, origin, came, &mut actor)
            .await
        {
            // It writes the event of whatever follows.
            Ok(identity) => self.sign_in_external(identity, browser, origin).await,
            Err(error) => {
                let event = attempt(actor, outcome_of(&error), origin).because(error.code);
                self.record_refusal(event, origin).await?;
                Err(error)
            }
        }
    }

    async fn judged_by_directory(
        &self,
        name: String,
        password: Secret,
        origin: Origin,
        came: Instant,
        actor: &mut Actor,
    ) -> Result<ExternalIdentity> {
        check_length(&password)?;
        if name.len() > MAX_NAME {
            return Err(Error::new(
                ErrorCode::RequestInvalid,
                format!("A name has at most {MAX_NAME} bytes."),
            ));
        }
        let methods = self.methods.clone().ok_or_else(not_listed)?;
        let now = self.clock.now();
        let counters = self.password_counters(SignInMethod::Ldap, &counted_name(&name), origin);
        let judge = async {
            let wrong = || Error::of(ErrorCode::AuthInvalidCredentials);
            // A bind without a password is an anonymous one and succeeds.
            if name.is_empty() || password.expose().is_empty() {
                return Err(wrong());
            }
            let result = self
                .judged_entry(methods, name, password, origin, now, actor)
                .await;
            if matches!(&result, Err(e) if e.code == ErrorCode::AuthInvalidCredentials) {
                tokio::time::sleep_until(came + LEAST).await;
            }
            result
        };
        self.count_attempt(counters, now, judge).await
    }

    /// Finds the entry of a name and judges the password. The guesses at the
    /// entry are counted too, whatever spelling or other name led to it. They
    /// count from the same moment, so that a wait for the name is also one for
    /// its entry.
    async fn judged_entry(
        &self,
        methods: Arc<Methods>,
        name: String,
        password: Secret,
        origin: Origin,
        now: Timestamp,
        actor: &mut Actor,
    ) -> Result<ExternalIdentity> {
        let (asked, typed) = (methods.clone(), name.clone());
        let found = guarded(async move {
            let directory = asked.ldap.as_ref().ok_or_else(not_listed)?;
            directory.find(&typed).await
        });
        let found = found.await?;
        let account_key = found.account_key.clone();
        // No name is counted with a capital, so this is the counter of none.
        let entry = format!("DN {}", found.dn);
        let counter = self.pair_counter(SignInMethod::Ldap, &entry, origin);
        let clock = self.clock.clone();
        let judge = guarded(async move {
            let directory = methods.ldap.as_ref().ok_or_else(not_listed)?;
            // The groups may be searched long after the password was checked.
            let at = clock.now();
            let mut identity = directory.judge(found, &name, &password).await?;
            identity.auth_time = Some(at);
            Ok(identity)
        });
        let result = self.count_attempt(vec![counter], now, judge);
        let result = result.await.map_err(|error| match error.code {
            // Another answer would tell that the person exists, because names
            // that nobody has share no counter.
            ErrorCode::AuthRateLimited => {
                tracing::info!(
                    "guesses at one entry under several names: a password was not tried"
                );
                Error::of(ErrorCode::AuthInvalidCredentials)
            }
            _ => error,
        });
        if let (Err(_), Some(key)) = (&result, account_key) {
            let holder = self.store.user_of_identity(SignInMethod::Ldap, key).await?;
            if let Some((user, _)) = holder {
                *actor = Actor::user(user.id);
            }
        }
        result
    }
}
