//! The sign-in methods that ask somebody else: a provider (SIGN-03) and an
//! authenticating proxy (SIGN-06), and what both have in common.

use crate::ldap::Directory;
use crate::provider::{
    Expected, Failed, Provider, Unidentified, cannot_confirm, not_confirmed, refused,
};
use crate::sign_in::{attempt, outcome_of};
use crate::throttle::{Scope, counted};
use crate::{Auth, Browser, Origin, SignedIn};
use openseat_secrets::{Sealer, open_cookie, row_binding, seal_cookie};
use openseat_studio_store::model::{FlowStep, FlowStepKind, LoginIdentity, User};
use openseat_studio_types::audit::{Actor, Outcome};
use openseat_studio_types::config::{Config, External};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::{ExternalIdentity, KeptName, SignInMethod};
use openseat_studio_types::secret::{Secret, SecretHash, is_base64url};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

/// How long a sign-in may stay at the provider.
const FLOW_LIFE: Duration = Duration::from_secs(600);
/// The most sign-ins on their way that one address may have (SIGN-11).
const MOST_FLOWS: u32 = 100;
/// More than any secret has.
const MAX_SECRET_FILE: u64 = 64 * 1024;

/// What the methods of the configuration need beside it: their secrets, and
/// the client that asks the provider.
pub struct Methods {
    provider: Option<Provider>,
    proxy_secret: Option<SecretHash>,
    pub(crate) ldap: Option<Directory>,
    /// Seals the PKCE verifier while it waits in the store.
    sealer: Sealer,
}

impl Methods {
    /// Reads the secret files of the listed methods.
    pub fn open(config: &Config, sealer: Sealer) -> Result<Self> {
        Self::with_roots(config, sealer, Vec::new())
    }

    /// The same, where the provider has a certificate of this authority. A
    /// test has one, and an installation puts its own into the trust store of
    /// the host.
    #[cfg(any(test, feature = "test-support"))]
    pub fn trusting(config: &Config, sealer: Sealer, authority_pem: &str) -> Result<Self> {
        let root = reqwest::Certificate::from_pem(authority_pem.as_bytes())
            .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
        Self::with_roots(config, sealer, vec![root])
    }

    fn with_roots(
        config: &Config,
        sealer: Sealer,
        roots: Vec<reqwest::Certificate>,
    ) -> Result<Self> {
        let provider = match &config.auth.oidc {
            Some(oidc) => Some(Provider::new(
                oidc.clone(),
                client_secret(config)?,
                &config.studio_origin(),
                roots,
            )?),
            None => None,
        };
        let proxy_secret = match config.auth.header {
            Some(_) => Some(proxy_secret(config)?.hash()),
            None => None,
        };
        Ok(Self {
            provider,
            proxy_secret,
            ldap: config.auth.ldap.as_ref().map(Directory::open).transpose()?,
            sealer,
        })
    }
}

/// The content of a secret file without the one line feed at its end. The
/// message names the key and nothing of the content.
pub(crate) fn read_secret(key: &str, file: &Path) -> Result<Secret> {
    let bad = |what: &str| {
        Error::new(
            ErrorCode::ConfigBadValue,
            format!("The file of {key} {what}."),
        )
        .with("key", key)
    };
    let mut text = String::new();
    std::fs::File::open(file)
        .and_then(|file| file.take(MAX_SECRET_FILE + 1).read_to_string(&mut text))
        .map_err(|_| bad("cannot be read as text"))?;
    let text = text.strip_suffix('\n').unwrap_or(&text);
    if text.is_empty() || text.len() as u64 > MAX_SECRET_FILE {
        return Err(bad("is empty or too long"));
    }
    Ok(Secret::new(text))
}

/// The client secret of the provider, or what is wrong with its file.
pub fn client_secret(config: &Config) -> Result<Secret> {
    let oidc = config.auth.oidc.as_ref().ok_or_else(not_listed)?;
    read_secret("auth.oidc.client_secret_file", &oidc.client_secret_file)
}

/// The secret that the proxy shares, or what is wrong with its file.
pub fn proxy_secret(config: &Config) -> Result<Secret> {
    let key = "auth.header.proxy_secret_file";
    let header = config.auth.header.as_ref().ok_or_else(not_listed)?;
    let secret = read_secret(key, &header.proxy_secret_file)?;
    let text = secret.expose().as_bytes();
    if !(32..=256).contains(&text.len()) || !text.iter().all(u8::is_ascii_graphic) {
        return Err(Error::new(
            ErrorCode::ConfigBadValue,
            format!("The file of {key} has to hold 32 to 256 printable ASCII characters without a space."),
        )
        .with("key", key));
    }
    Ok(secret)
}

/// Asks the provider for what it publishes, as the first sign-in would. A
/// provider of the mode `oauth2` publishes nothing.
pub async fn probe_provider(config: &Config) -> Result<std::result::Result<(), Failed>> {
    let oidc = config.auth.oidc.clone().ok_or_else(not_listed)?;
    if matches!(
        oidc.mode,
        openseat_studio_types::config::OidcMode::Oauth2 { .. }
    ) {
        return Ok(Ok(()));
    }
    // The document is public, so the secret is not needed for it.
    let provider = Provider::new(oidc, Secret::new(""), &config.studio_origin(), Vec::new())?;
    Ok(provider.discover().await.map(drop))
}

/// The refusal of a request for a method that `auth.methods` does not list
/// (SIGN-01).
#[must_use]
pub fn not_listed() -> Error {
    Error::new(
        ErrorCode::RequestInvalid,
        "This sign-in method is not switched on.",
    )
}

/// A sign-in that goes to the provider now.
#[derive(Debug)]
pub struct Departure {
    /// The value of the flow cookie. It works for 10 minutes, once.
    pub flow: Secret,
    /// The address at the provider.
    pub to: String,
}

/// What the provider sent the browser back with.
#[derive(Clone, Copy, Debug, Default)]
pub struct Return<'a> {
    /// The value of the flow cookie.
    pub flow: Option<&'a Secret>,
    /// The `state`, where it was given once.
    pub state: Option<&'a str>,
    /// The code, where there is one and no error beside it.
    pub code: Option<&'a str>,
}

/// The name of a user that a first sign-in makes (DL-077). It is made of the
/// account key alone, so it is neither an address nor a name of the person.
pub(crate) fn derived_name(method: SignInMethod, account_key: &str) -> String {
    const LETTERS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let digest = Sha256::digest(account_key.as_bytes());
    let mut bits = digest
        .iter()
        .take(8)
        .fold(0u64, |n, b| n << 8 | u64::from(*b));
    let mut name = format!("{}-", method.as_str());
    for _ in 0..10 {
        bits = bits.rotate_left(5);
        name.push(char::from(LETTERS[(bits & 31) as usize]));
    }
    name
}

/// Whether the rules of the method let this person in. It is asked at every
/// sign-in, and with the header method at every request.
fn admits(people: &External, identity: &ExternalIdentity, known: Option<&User>) -> Result<()> {
    if known.is_none() && people.preregistered {
        return Err(Error::of(ErrorCode::IdentityUnmapped));
    }
    let allowed = people.allow_groups.is_empty() || in_group(identity, &people.allow_groups);
    if !allowed || known.is_some_and(|user| user.disabled_at.is_some()) {
        return Err(Error::of(ErrorCode::AuthNotPermitted));
    }
    Ok(())
}

pub(crate) fn in_group(identity: &ExternalIdentity, groups: &[String]) -> bool {
    identity.groups.iter().any(|g| groups.contains(g))
}

impl Auth {
    /// With what the listed methods need. Without it only `local` works.
    #[must_use]
    pub fn with_methods(mut self, methods: Methods) -> Self {
        self.methods = Some(std::sync::Arc::new(methods));
        self
    }

    /// Begins a sign-in at the provider. It is no attempt yet and writes no
    /// event. Where too many of the address are on their way, the answer is
    /// `auth.rate_limited`.
    ///
    /// With `again` the provider is asked to sign the person in anew, and the
    /// sign-in is fresh where it says that it did. Without it the provider
    /// may answer from a sign-in of its own, and the one here is not fresh.
    pub async fn start_oidc(
        &self,
        next: Option<&str>,
        again: bool,
        origin: Origin,
    ) -> Result<Departure> {
        let methods = self.methods.as_deref().ok_or_else(not_listed)?;
        let provider = methods.provider.as_ref().ok_or_else(not_listed)?;
        if again && !provider.config.says_when() {
            return Err(cannot_confirm());
        }
        let (state, nonce, verifier) = (Secret::random()?, Secret::random()?, Secret::random()?);
        let to = provider
            .authorize_url(&state, &nonce, &verifier, again)
            .await?;
        let flow = Secret::random()?;
        let sealed = seal_cookie(
            &methods.sealer,
            &binding(flow.hash()),
            verifier.expose().as_bytes(),
        );
        let sealed = sealed.ok_or_else(|| Error::of(ErrorCode::InternalUnexpected))?;
        let now = self.clock.now();
        let step = FlowStep {
            id_hash: flow.hash(),
            kind: FlowStepKind::Oidc,
            user_id: None,
            source_address: counted(origin.address),
            created_at: now,
            expires_at: now.plus(FLOW_LIFE),
            used_at: None,
            values: serde_json::json!({
                "state": state.hash().to_hex(),
                "nonce": nonce.hash().to_hex(),
                "verifier": sealed,
                "next": next,
                "again": again,
            }),
        };
        if let Some(seconds) = self.store.start_flow(step, MOST_FLOWS).await? {
            self.warnings
                .count("too many sign-ins are on their way from one address", now);
            return Err(Error::of(ErrorCode::AuthRateLimited).retry_after(seconds));
        }
        Ok(Departure { flow, to })
    }

    /// Whether the provider was asked to sign the person of this flow in anew.
    /// It uses nothing up, and the row of a flow that is used still says it.
    pub async fn asked_again(&self, flow: Option<&Secret>) -> bool {
        let Some(flow) = flow.filter(|f| is_base64url(f.expose(), 43)) else {
            return false;
        };
        let step = self.store.step(flow.hash()).await;
        step.is_ok_and(|step| step.is_some_and(|step| is_again(&step)))
    }

    /// Ends a sign-in at the provider. Every outcome writes one event.
    pub async fn finish_oidc(
        &self,
        back: Return<'_>,
        previous: Option<&Secret>,
        origin: Origin,
    ) -> Result<SignedIn> {
        let auth = self.clone();
        let flow = back.flow.cloned();
        let state = back.state.map(str::to_owned);
        let code = back.code.map(str::to_owned);
        let previous = previous.cloned();
        // The provider may take seconds. An attempt whose browser goes away
        // meanwhile still ends, with its count and its event.
        let attempt = tokio::spawn(async move {
            let back = Return {
                flow: flow.as_ref(),
                state: state.as_deref(),
                code: code.as_deref(),
            };
            auth.attempt_oidc(back, previous.as_ref(), origin).await
        });
        attempt
            .await
            .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?
    }

    async fn attempt_oidc(
        &self,
        back: Return<'_>,
        previous: Option<&Secret>,
        origin: Origin,
    ) -> Result<SignedIn> {
        let methods = self.methods.as_deref().ok_or_else(not_listed)?;
        let provider = methods.provider.as_ref().ok_or_else(not_listed)?;
        let now = self.clock.now();
        let counter = [self.address_counter(origin)];
        let result = async {
            self.reserve(&counter, now).await?;
            let result = self.returned(methods, provider, back).await;
            if !matches!(&result, Err(nobody) if nobody.counts) {
                self.store.undo_attempt(counter.to_vec(), now).await?;
            }
            result.map_err(|nobody| nobody.error)
        };
        match result.await {
            Ok((identity, next)) => {
                let browser = Browser {
                    previous,
                    next: next.as_deref(),
                };
                self.sign_in_external(identity, browser, origin).await
            }
            Err(error) => {
                let outcome = outcome_of(&error);
                let event = attempt(Actor::ANONYMOUS, outcome, origin).because(error.code);
                self.record_refusal(event, origin).await?;
                Err(error)
            }
        }
    }

    /// Steps 2 to 6 of SIGN-03: who came back, and the kept address.
    async fn returned(
        &self,
        methods: &Methods,
        provider: &Provider,
        back: Return<'_>,
    ) -> std::result::Result<(ExternalIdentity, Option<String>), Unidentified> {
        let invalid = || Error::of(ErrorCode::AuthFlowInvalid);
        let flow = back.flow.filter(|f| is_base64url(f.expose(), 43));
        let id = flow.ok_or_else(invalid)?.hash();
        // The same cookie holds the step of a forced password change, which
        // this must not use up.
        let step = self.store.step(id).await?;
        step.filter(|s| s.kind == FlowStepKind::Oidc)
            .ok_or_else(invalid)?;
        // Used before anything else, so that it works once whatever follows.
        let now = self.clock.now();
        let step = self.store.use_step(id, now).await?.ok_or_else(invalid)?;
        let text = |name: &str| step.values[name].as_str();
        let hash = |name: &str| text(name).and_then(SecretHash::from_hex);
        let same = hash("state")
            .zip(back.state)
            .is_some_and(|(kept, sent)| kept.matches(&SecretHash::of(sent)));
        if !same {
            return Err(invalid().into());
        }
        let again = is_again(&step);
        let code = back.code.filter(|code| !code.is_empty());
        let code = code.ok_or_else(|| {
            let why = "the provider sent no code";
            // One that cannot sign the person in anew may say so by an error.
            if again {
                not_confirmed(why)
            } else {
                refused(why)
            }
        })?;
        let verifier = text("verifier")
            .and_then(|sealed| open_cookie(&methods.sealer, &binding(id), sealed))
            .and_then(|plain| String::from_utf8(plain).ok());
        let expected = Expected {
            // The keys directory was changed since the start.
            verifier: Secret::new(verifier.ok_or_else(invalid)?),
            nonce: hash("nonce").ok_or_else(invalid)?,
            again,
        };
        let identity = provider.identity(code, &expected, &*self.clock).await?;
        Ok((identity, text("next").map(str::to_owned)))
    }

    /// Whether this is the secret that the proxy shares.
    #[must_use]
    pub fn is_proxy_secret(&self, sent: &[u8]) -> bool {
        let kept = self.methods.as_ref().and_then(|m| m.proxy_secret);
        // Digests are compared, so neither the content nor the length shows
        // in the time.
        let sent = SecretHash::from_bytes(Sha256::digest(sent).into());
        kept.is_some_and(|kept| kept.matches(&sent))
    }

    /// Counts a request whose identity headers were dropped, for the log.
    pub fn dropped_identity(&self, reason: &'static str) {
        self.warnings.count(reason, self.clock.now());
    }

    /// Signs in whom the authenticating proxy names (SIGN-06). `None` as the
    /// person is a header that breaks its rule. `None` as the answer is a
    /// live sign-in session of the same person, which goes on. `used` is
    /// whether a person made the request.
    pub async fn sign_in_proxied(
        &self,
        person: Option<ExternalIdentity>,
        cookie: Option<&Secret>,
        used: bool,
        origin: Origin,
    ) -> Result<Option<SignedIn>> {
        let Some(mut person) = person else {
            let error = refused("the headers of the proxy break their rule");
            let event = attempt(Actor::ANONYMOUS, Outcome::Denied, origin).because(error.code);
            self.record_within(event, Some(Scope::Header)).await?;
            return Err(error);
        };
        // The proxy vouches for the person with each request.
        person.auth_time = Some(self.clock.now());
        person.groups.sort_unstable();
        person.groups.dedup();
        let known = self.known(&person).await?;
        let people = self.people(person.method)?;
        if let (Some((user, _)), Some(cookie)) = (&known, cookie)
            && admits(people, &person, Some(user)).is_ok()
            && let Some((session, holder)) = self.live(cookie).await?
            && holder.id == user.id
        {
            self.follow_proxy(session, person.groups, used).await?;
            return Ok(None);
        }
        let browser = Browser {
            previous: cookie,
            next: None,
        };
        self.sign_in_external(person, browser, origin)
            .await
            .map(Some)
    }

    async fn known(&self, identity: &ExternalIdentity) -> Result<Option<(User, LoginIdentity)>> {
        self.store
            .user_of_identity(identity.method, identity.account_key.clone())
            .await
    }

    fn people(&self, method: SignInMethod) -> Result<&External> {
        self.config.auth.external(method).ok_or_else(not_listed)
    }

    /// Makes the user of a first sign-in. One of the host has the name of the
    /// account, and everybody else a derived one (DL-077).
    async fn add_named(&self, identity: &ExternalIdentity, origin: Origin) -> Result<UserId> {
        let key = &identity.account_key;
        if identity.method != SignInMethod::Pam {
            let name = derived_name(identity.method, key);
            return self.add_external_user(identity, name, origin).await;
        }
        let name = crate::pam::name_of_key(key).to_owned();
        let added = self.add_external_user(identity, name, origin).await;
        added.map_err(|error| match error.code {
            ErrorCode::RequestInvalid => Error::new(
                ErrorCode::RequestInvalid,
                "Another user of this Studio has the name of your host account. Ask your administrator to link the account to that user.",
            ),
            _ => error,
        })
    }

    /// Signs in whom another method accepted, and makes the user where the
    /// rules of the method allow it.
    pub async fn sign_in_external(
        &self,
        identity: ExternalIdentity,
        browser: Browser<'_>,
        origin: Origin,
    ) -> Result<SignedIn> {
        let method = identity.method;
        let people = self.people(method)?;
        let account_key = identity.account_key.clone();
        let known = self.known(&identity).await?;
        let mut actor = known
            .as_ref()
            .map_or(Actor::ANONYMOUS, |(user, _)| Actor::user(user.id));
        let result = async {
            admits(people, &identity, known.as_ref().map(|(user, _)| user))?;
            let user = match &known {
                Some((user, _)) => user.id,
                None => self.add_named(&identity, origin).await?,
            };
            actor = Actor::user(user);
            let administrator = in_group(&identity, &people.administrator_groups);
            self.enter_external(user, identity, administrator, browser, origin)
                .await
        };
        let result = result.await;
        if let Err(error) = &result {
            let mut event = attempt(actor, outcome_of(error), origin).because(error.code);
            if error.code == ErrorCode::IdentityUnmapped {
                event = event.with("account_key", account_key);
            }
            if method == SignInMethod::Header {
                self.record_within(event, Some(Scope::Header)).await?;
            } else {
                self.record_refusal(event, origin).await?;
            }
        }
        result
    }
}

/// Whether the provider was asked to sign the person in anew.
fn is_again(step: &FlowStep) -> bool {
    step.kind == FlowStepKind::Oidc && step.values["again"] == true
}

/// What ties a sealed verifier to its row.
fn binding(row: SecretHash) -> Vec<u8> {
    row_binding("flow_steps", &row.to_hex(), "verifier")
}

/// The account name that a header proposes, as it is kept.
#[must_use]
pub fn kept_name(header: &str, value: Option<&str>) -> Option<KeptName> {
    crate::provider::kept(header, value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The digest of `alice` begins with 2bd806c97f0e00af (SHA-256).
    #[test]
    fn a_derived_name_is_the_digest_of_the_key() {
        let name = derived_name(SignInMethod::Header, "alice");
        assert_eq!(name, "header-fpmansl7by");
        assert_ne!(name, derived_name(SignInMethod::Header, "Alice"));
        assert!(crate::throttle::is_user_name(&name));
    }
}
