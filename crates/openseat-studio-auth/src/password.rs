// Adapted from the Hub, `crates/openseat-auth/src/local.rs` at
// 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

//! Argon2id hashes of passwords, and what a password must look like
//! (SIGN-02).

use crate::Auth;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use openseat_studio_store::model::NewPassword;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::secret::{Secret, random};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::sync::OwnedSemaphorePermit;

/// A longer password is refused, so that a hash has a bounded cost.
const MAX_BYTES: usize = 1024;
/// How long a request waits for a slot.
const SLOT_WAIT: Duration = Duration::from_secs(10);
/// How long a one-time password can be used.
pub(crate) const ONE_TIME_LIFE: Duration = Duration::from_secs(24 * 3600);

/// The constants of SIGN-02: 19 MiB, two iterations, one lane.
const PARAMS: (u32, u32, u32) = (19_456, 2, 1);

/// What an unknown name is checked against. It is a hash of random bytes
/// that nobody knows, made once with the constants of every other hash.
static DUMMY: LazyLock<Option<String>> = LazyLock::new(|| hash(&Secret::random().ok()?).ok());

/// Makes the dummy hash, so that the first unknown name does not pay for it.
pub(crate) fn prepare() {
    LazyLock::force(&DUMMY);
}

fn failed(cause: impl std::fmt::Display) -> Error {
    tracing::error!(%cause, "a password could not be hashed");
    Error::of(ErrorCode::InternalUnexpected)
}

fn argon2() -> Result<Argon2<'static>> {
    let (memory, iterations, lanes) = PARAMS;
    let params = Params::new(memory, iterations, lanes, None).map_err(failed)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn hash(password: &Secret) -> Result<String> {
    let salt = SaltString::encode_b64(&random::<16>()?).map_err(failed)?;
    argon2()?
        .hash_password(password.expose().as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(failed)
}

/// The cost is the one that stands in the hash.
fn verify(password: &Secret, stored: &str) -> bool {
    PasswordHash::new(stored).is_ok_and(|parsed| {
        Argon2::default()
            .verify_password(password.expose().as_bytes(), &parsed)
            .is_ok()
    })
}

/// Whether a stored hash was made with other constants than today's.
pub(crate) fn is_outdated(stored: &str) -> bool {
    let (memory, iterations, lanes) = PARAMS;
    let current = format!("$argon2id$v=19$m={memory},t={iterations},p={lanes}$");
    !stored.starts_with(&current)
}

/// Refuses a password that is too long to be looked at.
pub(crate) fn check_length(password: &Secret) -> Result<()> {
    if password.expose().len() > MAX_BYTES {
        return Err(Error::new(
            ErrorCode::RequestInvalid,
            format!("The password is longer than {MAX_BYTES} bytes."),
        ));
    }
    Ok(())
}

impl Auth {
    /// Refuses a new password that is too short or too long.
    pub(crate) fn check_new(&self, password: &Secret) -> Result<()> {
        check_length(password)?;
        let least = self.config.auth.min_password_length;
        if password.expose().chars().count() < least as usize {
            return Err(Error::new(
                ErrorCode::RequestInvalid,
                format!("The password is too short: it needs at least {least} characters."),
            )
            .with("min_password_length", least));
        }
        Ok(())
    }

    /// Waits for a slot, because a hash takes much memory.
    async fn slot(&self) -> Result<OwnedSemaphorePermit> {
        let turn = Arc::clone(&self.slots).acquire_owned();
        match tokio::time::timeout(SLOT_WAIT, turn).await {
            Ok(Ok(slot)) => {
                #[cfg(test)]
                self.slots_taken
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(slot)
            }
            Ok(Err(closed)) => Err(failed(closed)),
            Err(_) => Err(Error::of(ErrorCode::AuthRateLimited).retry_after(SLOT_WAIT.as_secs())),
        }
    }

    /// Runs work of a hash off the threads of the requests. The slot goes
    /// with it, so that it is held to the end of the work even where the
    /// request is given up.
    async fn in_slot<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T> {
        let slot = self.slot().await?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            work()
        })
        .await
        .map_err(failed)
    }

    pub(crate) async fn hash_password(&self, password: &Secret) -> Result<String> {
        let password = password.clone();
        self.in_slot(move || hash(&password)).await?
    }

    /// Whether the password is the one of the hash. Without a hash it costs
    /// the same and is never right.
    pub(crate) async fn verify_password(
        &self,
        password: &Secret,
        stored: Option<&str>,
    ) -> Result<bool> {
        let known = stored.is_some();
        let stored = match stored {
            Some(stored) => stored.to_owned(),
            None => DUMMY.clone().ok_or_else(|| failed("no dummy hash"))?,
        };
        let password = password.clone();
        let right = self.in_slot(move || verify(&password, &stored)).await?;
        Ok(right && known)
    }

    /// A new one-time password with what the store keeps of it.
    pub(crate) async fn one_time_password(&self) -> Result<(Secret, NewPassword)> {
        let password = Secret::random()?;
        let new = NewPassword {
            hash: self.hash_password(&password).await?,
            one_time_expires_at: Some(self.clock.now().plus(ONE_TIME_LIFE)),
        };
        Ok((password, new))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_has_the_constants_and_a_salt_of_its_own() {
        let password = Secret::new("correct horse battery");
        let (one, two) = (hash(&password).unwrap(), hash(&password).unwrap());
        assert!(one.starts_with("$argon2id$v=19$m=19456,t=2,p=1$") && one != two);
        assert!(!is_outdated(&one));
        assert!(is_outdated("$argon2id$v=19$m=4096,t=2,p=1$c2FsdA$aGFzaA"));
        assert!(verify(&password, &one));
        // Bytes are compared: nothing is trimmed, folded or normalised.
        for other in ["correct horse battery ", "Correct horse battery", ""] {
            assert!(!verify(&Secret::new(other), &one));
        }
        assert!(!verify(&password, "not a hash"));
    }
}
