//! API tokens and the device flow of the command line (SIGN-09, SIGN-10).

use crate::sign_in::{TOUCH_SECS, outcome_of};
use crate::throttle::counted;
use crate::{Admitted, Auth, By, DeviceStart, Origin};
use openseat_studio_store::model::{ApiTokenRow, DeviceGrant, DeviceGrantState, TokenAdded};
use openseat_studio_types::audit::{AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::authz::{Caller, Credential, Scope};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{DeviceGrantId, UserId};
use openseat_studio_types::secret::{
    ApiToken, ApiTokenId, Secret, SecretHash, is_base64url, random,
};
use openseat_studio_types::time::Timestamp;
use std::collections::BTreeSet;
use std::sync::LazyLock;
use std::time::Duration;

/// How often a new id is drawn where the first one is taken.
const DRAWS: usize = 8;
/// How long a device grant holds.
const GRANT_LIFE: Duration = Duration::from_secs(600);
/// The first time between two polls, in seconds.
const POLL_INTERVAL: u32 = 5;
/// The pending grants of one address.
const GRANTS_OF_ADDRESS: u32 = 10;
/// The characters of a user code: no vowel and nothing that is misread.
const CODE_SET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";

/// What the secret of an unknown token is compared with, so that it costs
/// the same as a wrong one.
static NOBODY: LazyLock<SecretHash> =
    LazyLock::new(|| Secret::random().map_or(SecretHash::from_bytes([0; 32]), |s| s.hash()));

fn invalid(message: &str) -> Error {
    Error::new(ErrorCode::RequestInvalid, message)
}

/// The label rule of SIGN-09.
fn check_label(label: &str) -> Result<()> {
    if (1..=80).contains(&label.chars().count()) && !label.chars().any(char::is_control) {
        return Ok(());
    }
    Err(invalid(
        "A label has 1 to 80 characters and no control character.",
    ))
}

fn scope_words(scopes: &BTreeSet<Scope>) -> Vec<&'static str> {
    scopes.iter().map(|s| s.as_str()).collect()
}

fn new_user_code() -> Result<String> {
    let mut code = String::with_capacity(8);
    while code.len() < 8 {
        // 240 is the greatest multiple of 20 in a byte: what is above it
        // would make some characters more likely.
        let bytes = random::<16>()?;
        for byte in bytes.into_iter().filter(|b| *b < 240) {
            if code.len() < 8 {
                code.push(char::from(CODE_SET[usize::from(byte % 20)]));
            }
        }
    }
    Ok(code)
}

/// What a person typed, as the store holds it.
fn read_user_code(text: &str) -> Option<String> {
    // Far more than a code with its dash and spaces needs.
    let code: String = text
        .get(..64.min(text.len()))
        .unwrap_or_default()
        .chars()
        .map(|c| c.to_ascii_uppercase())
        .filter(|c| c.is_ascii() && CODE_SET.contains(&(*c as u8)))
        .collect();
    (code.len() == 8).then_some(code)
}

/// The word of RFC 8628 and RFC 6749 for an error of [`Auth::poll_device`].
/// `None` is a failure that the token endpoint answers as every other path
/// does. A malformed request is `invalid_request`, which the caller finds.
#[must_use]
pub const fn device_error_word(error: &Error) -> Option<&'static str> {
    match error.code {
        ErrorCode::AuthDevicePending => Some("authorization_pending"),
        ErrorCode::AuthSlowDown => Some("slow_down"),
        ErrorCode::AuthDeviceDenied => Some("access_denied"),
        ErrorCode::AuthDeviceExpired => Some("expired_token"),
        ErrorCode::RequestInvalid => Some("invalid_grant"),
        _ => None,
    }
}

impl Auth {
    /// Who holds an API token. A delay never refuses one, but a guess is
    /// counted for the address.
    pub async fn admit_token(&self, token: &Secret, origin: Origin) -> Result<Admitted> {
        let refused = || Error::of(ErrorCode::AuthInvalidToken);
        let now = self.clock.now();
        let shown = ApiToken::parse(token.expose());
        let found = match &shown {
            Some(shown) => self.store.token(shown.id.clone(), now).await?,
            None => None,
        };
        let shown = shown.map(|t| t.secret.hash());
        let stored = found
            .as_ref()
            .map_or(*NOBODY, |(row, _, _)| row.secret_hash);
        let right = shown.is_some_and(|shown| shown.matches(&stored));
        let Some((row, owner, administrator)) = found.filter(|_| right) else {
            self.store
                .add_failure(self.address_counter(origin), now)
                .await?;
            return Err(refused());
        };
        // A stale token is no guess, so it is not counted.
        if row.revoked_at.is_some()
            || row.expires_at.seconds() <= now.seconds()
            || owner.disabled_at.is_some()
        {
            return Err(refused());
        }
        if row
            .last_used_at
            .is_none_or(|at| now.seconds() - at.seconds() >= TOUCH_SECS)
        {
            self.store.touch_token(row.id.clone(), now).await?;
        }
        Ok(Admitted {
            caller: Caller {
                user: owner.id,
                name: owner.name,
                groups: owner.external_groups,
                administrator,
                credential: Credential::Token { scopes: row.scopes },
            },
            sign_in: None,
            token: Some(row.id),
        })
    }

    /// Whether the person may give these scopes to a token now.
    fn may_give(&self, by: &Admitted, scopes: &BTreeSet<Scope>, now: Timestamp) -> Result<()> {
        if scopes.contains(&Scope::Admin) {
            if !by.caller.administrator {
                return Err(Error::of(ErrorCode::AccessDenied));
            }
            if !by.caller.is_fresh(now) {
                return Err(Error::of(ErrorCode::AuthReauthRequired));
            }
        }
        Ok(())
    }

    fn cap_reached(&self) -> Error {
        invalid("You have the most tokens that are allowed; revoke one first.")
            .with("max_tokens_per_user", self.config.auth.max_tokens_per_user)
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
        let user = by.caller.user;
        let now = self.clock.now();
        let result = async {
            // A token makes no token, so that a stolen one has no successor.
            if by.sign_in.is_none() {
                return Err(Error::of(ErrorCode::AccessDenied));
            }
            check_label(&label)?;
            if scopes.is_empty() {
                return Err(invalid("A token needs at least one scope."));
            }
            let auth = &self.config.auth;
            let life = life.unwrap_or_else(|| auth.token_default_life.std());
            if life.is_zero() || life > auth.token_max_life.std() {
                return Err(invalid(&format!(
                    "The life of a token is above zero and at most {}.",
                    auth.token_max_life
                )));
            }
            self.may_give(by, &scopes, now)?;
            let proof = by.proof(false)?;
            for _ in 0..DRAWS {
                let (row, shown) = new_token(user, &label, &scopes, life, now)?;
                let event = created(&row, &By::user(user, origin));
                let most = auth.max_tokens_per_user;
                match self
                    .store
                    .create_token(row.clone(), most, proof.clone(), vec![event], now)
                    .await?
                {
                    TokenAdded::Added => return Ok((row, shown)),
                    TokenAdded::IdTaken => {}
                    TokenAdded::CapReached => return Err(self.cap_reached()),
                    TokenAdded::OwnerRefused | TokenAdded::GrantGone => {
                        return Err(Error::of(ErrorCode::AccessDenied));
                    }
                }
            }
            Err(no_free_id())
        };
        let result = result.await;
        if let Err(error) = &result {
            let event = By::user(user, origin)
                .event(AuditKind::TokenCreated, outcome_of(error))
                .because(error.code);
            self.store.record(vec![event], now).await?;
        }
        result
    }

    /// Revokes a token. The owner does it in a browser, a token may revoke
    /// itself, and an administrator in a browser may revoke any. One that is
    /// revoked already stays as it is.
    pub async fn revoke_token(
        &self,
        by: &Admitted,
        token: ApiTokenId,
        origin: Origin,
    ) -> Result<()> {
        let now = self.clock.now();
        let result = async {
            let found = self.store.token(token.clone(), now).await?;
            let owner = found.map(|(row, _, _)| row.user_id);
            let own = owner == Some(by.caller.user);
            let reason = match &by.token {
                Some(shown) if *shown == token => "owner",
                Some(_) => return Err(Error::of(ErrorCode::AccessDenied)),
                None if own => "owner",
                None if by.caller.administrator => "administrator",
                None => return Err(Error::of(ErrorCode::AccessDenied)),
            };
            let owner = owner.ok_or_else(|| Error::of(ErrorCode::AccessDenied))?;
            let proof = if own { None } else { Some(by.proof(true)?) };
            let event = By::user(by.caller.user, origin)
                .event(AuditKind::TokenRevoked, Outcome::Success)
                .about(&token)
                .because(reason);
            self.store
                .revoke_token(owner, token.clone(), proof, vec![event], now)
                .await
                .map(drop)
        };
        let result = result.await;
        if let Err(error) = &result {
            let event = By::user(by.caller.user, origin)
                .event(AuditKind::TokenRevoked, outcome_of(error))
                .because(error.code);
            self.store.record(vec![event], now).await?;
        }
        result
    }

    /// Starts the device flow (SIGN-10).
    pub async fn start_device(
        &self,
        scopes: BTreeSet<Scope>,
        label: String,
        origin: Origin,
    ) -> Result<DeviceStart> {
        check_label(&label)?;
        if scopes.is_empty() {
            return Err(invalid("The request names no scope."));
        }
        let device_code = Secret::random()?;
        let now = self.clock.now();
        for _ in 0..DRAWS {
            let code = new_user_code()?;
            let grant = DeviceGrant {
                id: DeviceGrantId::new(),
                device_code_hash: device_code.hash(),
                user_code: Some(code.clone()),
                scopes: scopes.clone(),
                label: label.clone(),
                source_address: counted(origin.address),
                state: DeviceGrantState::Pending,
                approver_id: None,
                created_at: now,
                expires_at: now.plus(GRANT_LIFE),
                poll_interval_secs: POLL_INTERVAL,
                last_poll_at: None,
            };
            let most = self.config.auth.device_max_pending;
            if self
                .store
                .create_grant(grant, most, GRANTS_OF_ADDRESS, now)
                .await?
            {
                return Ok(DeviceStart {
                    device_code,
                    user_code: format!("{}-{}", &code[..4], &code[4..]),
                    expires_in: GRANT_LIFE,
                    interval: Duration::from_secs(u64::from(POLL_INTERVAL)),
                });
            }
        }
        Err(no_free_id())
    }

    /// The grant that a person typed the code of. Wrong codes are counted,
    /// and nothing about a grant is shown while too many of them count.
    pub async fn device_of_code(
        &self,
        by: &Admitted,
        user_code: &str,
        origin: Origin,
    ) -> Result<DeviceGrant> {
        let result = self.find_grant(by, user_code).await;
        if let Err(error) = &result {
            self.refuse_grant(by, None, error, origin).await?;
        }
        result
    }

    async fn find_grant(&self, by: &Admitted, user_code: &str) -> Result<DeviceGrant> {
        // A token approves nothing: a stolen one would make its successor.
        if by.sign_in.is_none() {
            return Err(Error::of(ErrorCode::AccessDenied));
        }
        let now = self.clock.now();
        let counter = [Self::code_counter(by.caller.user)];
        self.reserve(&counter, now).await?;
        let found = match read_user_code(user_code) {
            Some(code) => self.store.grant_of_code(code, now).await?,
            None => None,
        };
        let found = found.ok_or_else(|| invalid("The code is not valid."))?;
        self.store.undo_attempt(counter.to_vec(), now).await?;
        Ok(found)
    }

    /// Writes the event of a refused code or approval.
    async fn refuse_grant(
        &self,
        by: &Admitted,
        grant: Option<&DeviceGrant>,
        error: &Error,
        origin: Origin,
    ) -> Result<()> {
        let mut event = By::user(by.caller.user, origin)
            .event(AuditKind::DeviceGrantApproved, outcome_of(error))
            .because(error.code);
        if let Some(grant) = grant {
            event = event
                .about(grant.id)
                .with("scopes", scope_words(&grant.scopes));
        }
        self.record_refusal(event, origin).await
    }

    /// Approves or denies a grant.
    pub async fn decide_device(
        &self,
        by: &Admitted,
        user_code: &str,
        approve: bool,
        origin: Origin,
    ) -> Result<()> {
        let grant = self.device_of_code(by, user_code, origin).await?;
        let user = by.caller.user;
        let now = self.clock.now();
        let result = async {
            if approve {
                self.may_give(by, &grant.scopes, now)?;
                let held = self.store.live_tokens(user, now).await?;
                if held >= self.config.auth.max_tokens_per_user {
                    return Err(self.cap_reached());
                }
            }
            let outcome = if approve {
                Outcome::Success
            } else {
                Outcome::Denied
            };
            let mut event = By::user(user, origin)
                .event(AuditKind::DeviceGrantApproved, outcome)
                .about(grant.id)
                .with("scopes", scope_words(&grant.scopes));
            if !approve {
                event = event.because(ErrorCode::AuthDeviceDenied);
            }
            let decided = self
                .store
                .decide_grant(grant.id, by.proof(false)?, approve, vec![event], now)
                .await?;
            // Another decision came first, or the grant expired just now.
            decided
                .then_some(())
                .ok_or_else(|| invalid("The code is not valid."))
        };
        let result = result.await;
        if let Err(error) = &result {
            self.refuse_grant(by, Some(&grant), error, origin).await?;
        }
        result
    }

    /// The question of the waiting program: its token, or one of the codes
    /// `auth.device_pending`, `auth.slow_down`, `auth.device_denied` and
    /// `auth.device_expired`. A code that no grant has, or whose token was
    /// handed out, is `request.invalid`. [`device_error_word`] has the words
    /// of the protocol.
    pub async fn poll_device(
        &self,
        device_code: &Secret,
        origin: Origin,
    ) -> Result<(ApiTokenRow, Secret)> {
        let unknown = || invalid("The device code is not valid.");
        if !is_base64url(device_code.expose(), 43) {
            return Err(unknown());
        }
        let now = self.clock.now();
        let (grant, early) = self
            .store
            .poll_grant(device_code.hash(), now)
            .await?
            .ok_or_else(unknown)?;
        match grant.state {
            DeviceGrantState::Consumed => return Err(unknown()),
            DeviceGrantState::Expired => return Err(Error::of(ErrorCode::AuthDeviceExpired)),
            _ if grant.expires_at.seconds() <= now.seconds() => {
                return Err(Error::of(ErrorCode::AuthDeviceExpired));
            }
            DeviceGrantState::Denied => return Err(Error::of(ErrorCode::AuthDeviceDenied)),
            _ if early => return Err(Error::of(ErrorCode::AuthSlowDown)),
            DeviceGrantState::Pending => return Err(Error::of(ErrorCode::AuthDevicePending)),
            DeviceGrantState::Approved => {}
        }
        let approver = grant.approver_id.ok_or_else(unknown)?;
        let auth = &self.config.auth;
        for _ in 0..DRAWS {
            let life = auth.token_default_life.std();
            let (row, shown) = new_token(approver, &grant.label, &grant.scopes, life, now)?;
            let event =
                created(&row, &By::user(approver, origin)).with("grant", grant.id.to_string());
            match self
                .store
                .consume_grant(
                    grant.id,
                    row.clone(),
                    auth.max_tokens_per_user,
                    vec![event],
                    now,
                )
                .await?
            {
                TokenAdded::Added => return Ok((row, shown)),
                TokenAdded::IdTaken => {}
                TokenAdded::CapReached | TokenAdded::OwnerRefused => {
                    return Err(Error::of(ErrorCode::AuthDeviceDenied));
                }
                TokenAdded::GrantGone => return Err(unknown()),
            }
        }
        Err(no_free_id())
    }
}

fn no_free_id() -> Error {
    tracing::error!("no unused id was found in {DRAWS} draws");
    Error::of(ErrorCode::InternalUnexpected)
}

/// The row of a new token and the text that is shown once.
fn new_token(
    user: UserId,
    label: &str,
    scopes: &BTreeSet<Scope>,
    life: Duration,
    now: Timestamp,
) -> Result<(ApiTokenRow, Secret)> {
    let token = ApiToken::random()?;
    let row = ApiTokenRow {
        id: token.id.clone(),
        user_id: user,
        label: label.to_owned(),
        scopes: scopes.clone(),
        secret_hash: token.secret.hash(),
        created_at: now,
        expires_at: now.plus(life),
        last_used_at: None,
        revoked_at: None,
    };
    Ok((row, token.expose()))
}

fn created(row: &ApiTokenRow, by: &By) -> NewAuditEvent {
    by.event(AuditKind::TokenCreated, Outcome::Success)
        .about(&row.id)
        .with("scopes", scope_words(&row.scopes))
        .with("expires_at", row.expires_at.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_code_reads_back_however_it_is_typed() {
        let code = new_user_code().unwrap();
        assert_eq!(code.len(), 8);
        assert!(code.bytes().all(|b| CODE_SET.contains(&b)));
        for typed in [
            code.clone(),
            code.to_lowercase(),
            format!(" {}-{} ", &code[..4], &code[4..]),
        ] {
            assert_eq!(read_user_code(&typed).as_ref(), Some(&code));
        }
        for bad in ["", "BCDF", "BCDF-GHJKL", "é", &"é".repeat(40)] {
            assert_eq!(read_user_code(bad), None, "{bad}");
        }
    }
}
