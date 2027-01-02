//! The sign-in with a password, the forced change, and the life of a sign-in
//! session (SIGN-01, SIGN-02, SIGN-08).

use crate::throttle::is_user_name;
use crate::users::By;
use crate::{Admitted, Auth, Browser, Origin, SignIn, SignedIn, password};
use openseat_studio_store::model::{
    FlowStep, FlowStepKind, LoginIdentity, NewPassword, NewSignIn, PasswordChange, Proof,
    SignInSession, SignedInWith, ThrottleKind, User,
};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::authz::{Caller, Credential, Role};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{LoginIdentityId, SignInSessionId, UserId};
use openseat_studio_types::identity::{ExternalIdentity, SignInMethod};
use openseat_studio_types::secret::{Secret, is_base64url};
use openseat_studio_types::time::Timestamp;
use std::collections::BTreeSet;
use std::time::Duration;

/// The most live sign-in sessions of a user.
const MOST_SIGN_INS: u32 = 20;
/// How long the step of a forced change works.
const STEP_LIFE: Duration = Duration::from_secs(600);
/// `last_active_at` and `last_used_at` are written at most this often.
pub(crate) const TOUCH_SECS: i64 = 60;

/// The `auth_time` of a sign-in of which nobody says when the person proved
/// who they are. It is so long ago that nothing takes it for fresh.
const NOT_KNOWN: Timestamp = Timestamp::from_millis(0);

/// Whom a sign-in session is for.
struct Person {
    user: UserId,
    method: SignInMethod,
    groups: Vec<String>,
    group_administrator: bool,
    /// When the person proved who they are, where that is known.
    auth_time: Option<Timestamp>,
    with: SignedInWith,
}

/// The attempt that a sign-in makes in the audit log.
pub(crate) fn attempt(actor: Actor, outcome: Outcome, origin: Origin) -> NewAuditEvent {
    origin.of(NewAuditEvent::new(
        AuditKind::SignInSessionCreated,
        actor,
        outcome,
    ))
}

/// The outcome of a refusal: a failure of the Studio decided nothing.
pub(crate) fn outcome_of(error: &Error) -> Outcome {
    if error.http_status() >= 500 {
        Outcome::Failed
    } else {
        Outcome::Denied
    }
}

impl Auth {
    /// When a session ends, by the keys as they are now, in whole seconds.
    fn end_of(&self, session: &SignInSession) -> Timestamp {
        let auth = &self.config.auth;
        let cut = |at: Timestamp| Timestamp::from_millis(at.seconds() * 1000);
        cut(session.last_active_at)
            .plus(auth.session_idle.std())
            .min(self.absolute_end(session))
    }

    fn absolute_end(&self, session: &SignInSession) -> Timestamp {
        Timestamp::from_millis(session.created_at.seconds() * 1000)
            .plus(self.config.auth.session_max.std())
    }

    /// Computes the stored ends of the sign-in sessions again, for keys that
    /// may have changed. The server calls it once when it starts.
    pub async fn apply_limits(&self) -> Result<()> {
        let auth = &self.config.auth;
        self.store
            .recompute_sign_in_ends(auth.session_idle.std(), auth.session_max.std())
            .await
    }

    /// Signs in with a password of the Studio (SIGN-01, SIGN-02). A name that
    /// does not exist costs the same work as a wrong password.
    pub async fn sign_in_local(
        &self,
        name: &str,
        password: Secret,
        browser: Browser<'_>,
        origin: Origin,
    ) -> Result<SignIn> {
        if let Err(error) = password::check_length(&password) {
            let event = attempt(Actor::ANONYMOUS, Outcome::Denied, origin).because(error.code);
            self.record_refusal(event, origin).await?;
            return Err(error);
        }
        let now = self.clock.now();
        let counters = self.password_counters(SignInMethod::Local, name, origin);
        let reserved = self.reserve(&counters, now).await;
        let known = if is_user_name(name) {
            self.store
                .user_of_identity(SignInMethod::Local, name.to_owned())
                .await?
        } else {
            None
        };
        let actor = known
            .as_ref()
            .map_or(Actor::ANONYMOUS, |(user, _)| Actor::user(user.id));
        let result = async {
            reserved?;
            let (user, identity) = self
                .check_local(name, &password, known.as_ref(), origin, now)
                .await?;
            self.enter_local(&user, identity, browser, origin).await
        };
        match result.await {
            Ok(done) => Ok(done),
            Err(error) => {
                let event = attempt(actor, outcome_of(&error), origin).because(error.code);
                self.record_refusal(event, origin).await?;
                Err(error)
            }
        }
    }

    /// Steps 4 to 9 of SIGN-02, with the bookkeeping of the counters.
    async fn check_local(
        &self,
        name: &str,
        password: &Secret,
        known: Option<&(User, LoginIdentity)>,
        origin: Origin,
        now: Timestamp,
    ) -> Result<(User, LoginIdentity)> {
        let counters = self.password_counters(SignInMethod::Local, name, origin);
        let wrong = || Error::of(ErrorCode::AuthInvalidCredentials);
        if name.is_empty() || password.expose().is_empty() {
            return Err(wrong());
        }
        let stored = known.and_then(|(_, identity)| identity.password_hash.as_deref());
        let right = match self.verify_password(password, stored).await {
            Ok(right) => right,
            Err(error) => {
                // Nothing was decided, so nothing is counted.
                self.store.undo_attempt(counters, now).await?;
                return Err(error);
            }
        };
        let (user, identity) = known.filter(|_| right).ok_or_else(wrong)?;
        if identity
            .one_time_expires_at
            .is_some_and(|end| end.seconds() <= self.clock.now().seconds())
        {
            return Err(wrong());
        }
        // The success clears the pair, and takes only its own count from the
        // address.
        self.store.undo_attempt(counters.clone(), now).await?;
        if let Some(pair) = counters.into_iter().find(|c| c.kind == ThrottleKind::Pair) {
            self.store.clear_failures(pair.kind, pair.subject).await?;
        }
        if user.disabled_at.is_some() {
            return Err(Error::of(ErrorCode::AuthNotPermitted));
        }
        let mut identity = identity.clone();
        if let Some(old) = identity.password_hash.clone()
            && identity.one_time_expires_at.is_none()
            && password::is_outdated(&old)
        {
            let new = self.hash_password(password).await?;
            self.store
                .rehash_password(identity.id, old, new.clone())
                .await?;
            identity.password_hash = Some(new);
        }
        Ok((user.clone(), identity))
    }

    /// Step 10 of SIGN-02, or the forced change of a one-time password.
    async fn enter_local(
        &self,
        user: &User,
        identity: LoginIdentity,
        browser: Browser<'_>,
        origin: Origin,
    ) -> Result<SignIn> {
        if identity.one_time_expires_at.is_some() {
            let wrong = || Error::of(ErrorCode::AuthInvalidCredentials);
            let checked = identity.password_hash.ok_or_else(wrong)?;
            let step = Secret::random()?;
            let now = self.clock.now();
            let row = FlowStep {
                id_hash: step.hash(),
                kind: FlowStepKind::PasswordChange,
                user_id: Some(user.id),
                source_address: origin.address.to_string(),
                created_at: now,
                expires_at: now.plus(STEP_LIFE),
                used_at: None,
                values: serde_json::json!({
                    "login_identity": identity.id.to_string(),
                    "next": browser.next,
                }),
            };
            let opened = self
                .store
                .open_password_change(row, identity.id, checked)
                .await?;
            // An administrator replaced it while it was checked.
            return opened
                .then_some(SignIn::ChangePassword { step })
                .ok_or_else(wrong);
        }
        let checked = identity.password_hash;
        let checked = checked.ok_or_else(|| Error::of(ErrorCode::AuthInvalidCredentials))?;
        let person = Person {
            user: user.id,
            method: SignInMethod::Local,
            groups: Vec::new(),
            group_administrator: false,
            auth_time: Some(self.clock.now()),
            with: SignedInWith::Password(identity.id, checked),
        };
        self.enter(person, browser, origin).await.map(SignIn::Done)
    }

    /// Makes the sign-in session of a person who was accepted.
    async fn enter(
        &self,
        person: Person,
        browser: Browser<'_>,
        origin: Origin,
    ) -> Result<SignedIn> {
        let now = self.clock.now();
        let cookie = Secret::random()?;
        let mut session = SignInSession {
            id: SignInSessionId::new(),
            user_id: person.user,
            method: person.method,
            created_at: now,
            auth_time: person.auth_time.unwrap_or(NOT_KNOWN),
            last_active_at: now,
            expires_at: now,
            ended_at: None,
            end_reason: None,
            groups: person.groups,
            roles: BTreeSet::new(),
        };
        session.expires_at = self.end_of(&session);
        let event = attempt(Actor::user(person.user), Outcome::Success, origin).about(session.id);
        let new = NewSignIn {
            session,
            id_hash: cookie.hash(),
            previous: browser.previous.map(Secret::hash),
            group_administrator: person.group_administrator,
            most: MOST_SIGN_INS,
            with: person.with,
        };
        let session = self.store.create_sign_in(new, vec![event], now).await?;
        Ok(SignedIn {
            session,
            cookie,
            next: browser.next.map(str::to_owned),
        })
    }

    /// Ends a forced change: sets the password that the person chose and
    /// signs them in. A step that is not valid is `auth.flow_invalid`; a
    /// password that breaks a rule leaves the step as it is.
    pub async fn finish_password_change(
        &self,
        step: &Secret,
        new: Secret,
        previous: Option<&Secret>,
        origin: Origin,
    ) -> Result<SignedIn> {
        let invalid = || Error::of(ErrorCode::AuthFlowInvalid);
        if !is_base64url(step.expose(), 43) {
            return Err(invalid());
        }
        let now = self.clock.now();
        let found = self.store.step(step.hash()).await?;
        let found = found.filter(|s| s.kind == FlowStepKind::PasswordChange);
        // Without a step nobody is known, and a stranger could fill the log.
        let found = found.ok_or_else(invalid)?;
        let user = found.user_id.ok_or_else(invalid)?;
        if let Err(error) = password::check_length(&new) {
            let event = By::user(user, origin)
                .event(AuditKind::UserPasswordChanged, Outcome::Denied)
                .about(user)
                .because(error.code);
            self.record_refusal(event, origin).await?;
            return Err(error);
        }
        let result = async {
            if found.used_at.is_some() || found.expires_at.seconds() <= now.seconds() {
                return Err(invalid());
            }
            self.check_new(&new)?;
            let identity = found.values["login_identity"]
                .as_str()
                .and_then(|id| LoginIdentityId::parse(id).ok())
                .ok_or_else(invalid)?;
            // The step goes with the password that opened it. So where the
            // step still works in the transaction, this is that password.
            let stored = self.store.login_identities(user).await?;
            let stored = stored.into_iter().find(|i| i.id == identity);
            let expected = stored
                .filter(|i| i.one_time_expires_at.is_some())
                .and_then(|i| i.password_hash)
                .ok_or_else(invalid)?;
            let hash = self.hash_password(&new).await?;
            let changed = PasswordChange {
                identity,
                password: NewPassword {
                    hash: hash.clone(),
                    one_time_expires_at: None,
                },
                expected: Some(expected),
                step: Some(step.hash()),
                keep: None,
            };
            let event = origin
                .of(NewAuditEvent::new(
                    AuditKind::UserPasswordChanged,
                    Actor::user(user),
                    Outcome::Success,
                ))
                .about(user);
            self.store
                .set_password(changed, vec![event], self.clock.now())
                .await?;
            let person = Person {
                user,
                method: SignInMethod::Local,
                groups: Vec::new(),
                group_administrator: false,
                auth_time: Some(self.clock.now()),
                with: SignedInWith::Password(identity, hash),
            };
            let browser = Browser {
                previous,
                next: found.values["next"].as_str(),
            };
            self.enter(person, browser, origin).await
        };
        let result = result.await;
        if let Err(error) = &result
            && error.code != ErrorCode::RequestInvalid
        {
            let event = attempt(Actor::user(user), outcome_of(error), origin).because(error.code);
            self.record_refusal(event, origin).await?;
        }
        result
    }

    /// Makes the sign-in session of a user whom another method accepted.
    pub(crate) async fn enter_external(
        &self,
        user: UserId,
        identity: ExternalIdentity,
        group_administrator: bool,
        browser: Browser<'_>,
        origin: Origin,
    ) -> Result<SignedIn> {
        let person = Person {
            user,
            method: identity.method,
            groups: identity.groups,
            group_administrator,
            auth_time: identity.auth_time,
            with: SignedInWith::External {
                account_key: identity.account_key,
                posix_names: identity.posix_names,
                proposed_uid: identity.proposed_uid,
                proposed_gid: identity.proposed_gid,
            },
        };
        self.enter(person, browser, origin).await
    }

    /// Takes over what the authenticating proxy says with a request under a
    /// live sign-in session: the groups at once, and the time of the check
    /// once in a minute. The roles stay as they are (SIGN-15). A request that
    /// nobody made is no `used` sign-in and moves no time.
    pub(crate) async fn follow_proxy(
        &self,
        mut session: SignInSession,
        groups: Vec<String>,
        used: bool,
    ) -> Result<()> {
        let now = self.clock.now();
        let old = |at: Timestamp| now.seconds() - at.seconds() >= TOUCH_SECS;
        let touch = used && (old(session.auth_time) || old(session.last_active_at));
        if !touch && session.groups == groups {
            return Ok(());
        }
        session.groups = groups;
        if touch {
            session.auth_time = now;
            session.last_active_at = now;
            session.expires_at = self.end_of(&session);
        }
        self.store.follow_proxy(session, now).await
    }

    /// The live sign-in session of a cookie with its user.
    pub(crate) async fn live(&self, cookie: &Secret) -> Result<Option<(SignInSession, User)>> {
        match self.judged(cookie).await {
            Ok(found) => Ok(Some(found)),
            Err(error) if error.code == ErrorCode::AuthSessionExpired => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Who holds a sign-in cookie. It moves the end of the session.
    pub async fn admit_cookie(&self, cookie: &Secret) -> Result<Admitted> {
        self.holder(cookie, true).await
    }

    /// The same for an answer that goes on. Nobody asks anew, so the end of
    /// the session stays where it is.
    pub async fn readmit_cookie(&self, cookie: &Secret) -> Result<Admitted> {
        self.holder(cookie, false).await
    }

    /// The sign-in session of a cookie. One that is over is ended, and the
    /// answer is `auth.session_expired`.
    async fn judged(&self, cookie: &Secret) -> Result<(SignInSession, User)> {
        let expired = || Error::of(ErrorCode::AuthSessionExpired);
        if !is_base64url(cookie.expose(), 43) {
            return Err(expired());
        }
        let (session, user) = self
            .store
            .sign_in(cookie.hash())
            .await?
            .ok_or_else(expired)?;
        if session.ended_at.is_some() {
            return Err(expired());
        }
        let now = self.clock.now();
        let over = now.seconds() >= self.end_of(&session).seconds();
        let reason = if over && now.seconds() >= self.absolute_end(&session).seconds() {
            Some("absolute")
        } else if over {
            Some("idle")
        } else if user.disabled_at.is_some() {
            Some("revocation")
        } else {
            None
        };
        if let Some(reason) = reason {
            let event = NewAuditEvent::new(
                AuditKind::SignInSessionEnded,
                Actor::SYSTEM,
                Outcome::Success,
            )
            .about(session.id)
            .because(reason);
            self.store
                .end_sign_in(user.id, session.id, reason.to_owned(), vec![event], now)
                .await?;
            return Err(expired());
        }
        Ok((session, user))
    }

    async fn holder(&self, cookie: &Secret, active: bool) -> Result<Admitted> {
        let (mut session, user) = self.judged(cookie).await?;
        let now = self.clock.now();
        if active && now.seconds() - session.last_active_at.seconds() >= TOUCH_SECS {
            session.last_active_at = now;
            self.store
                .touch_sign_in(session.id, now, self.end_of(&session))
                .await?;
        }
        Ok(Admitted {
            caller: Caller {
                user: user.id,
                name: user.name,
                groups: session.groups,
                administrator: user.administrator || session.roles.contains(&Role::Administrator),
                credential: Credential::Browser {
                    auth_time: session.auth_time,
                },
            },
            sign_in: Some(session.id),
            token: None,
        })
    }

    /// Signs the holder of a cookie out, here or everywhere.
    pub async fn sign_out(&self, cookie: &Secret, everywhere: bool, origin: Origin) -> Result<()> {
        let who = self.admit_cookie(cookie).await?;
        let session = who
            .sign_in
            .ok_or_else(|| Error::of(ErrorCode::AuthSessionExpired))?;
        if everywhere {
            self.sign_out_everywhere(who.caller.user, origin).await
        } else {
            self.end_sign_in(who.caller.user, session, origin).await
        }
    }

    /// Ends every sign-in session of a person at their own wish.
    pub async fn sign_out_everywhere(&self, user: UserId, origin: Origin) -> Result<()> {
        self.end_all(user, "sign_out", &By::user(user, origin), None)
            .await
            .map(drop)
    }

    /// Ends one sign-in session of a user, at their own wish. An id that is
    /// not theirs is `access.denied`; one that has ended is fine.
    pub async fn end_sign_in(
        &self,
        user: UserId,
        session: SignInSessionId,
        origin: Origin,
    ) -> Result<()> {
        let event = By::user(user, origin)
            .event(AuditKind::SignInSessionEnded, Outcome::Success)
            .about(session)
            .because("sign_out");
        let ended = self
            .store
            .end_sign_in(
                user,
                session,
                "sign_out".to_owned(),
                vec![event],
                self.clock.now(),
            )
            .await?;
        ended
            .map(drop)
            .ok_or_else(|| Error::of(ErrorCode::AccessDenied))
    }

    /// Ends every sign-in session of a user as an administrator, and says
    /// how many there were.
    pub async fn end_sign_ins(&self, user: UserId, by: By) -> Result<u32> {
        self.present(user).await?;
        let proof = by.proof()?;
        self.end_all(user, "revocation", &by, proof).await
    }

    async fn end_all(
        &self,
        user: UserId,
        reason: &str,
        by: &By,
        proof: Option<Proof>,
    ) -> Result<u32> {
        let event = by.event(AuditKind::SignInSessionEnded, Outcome::Success);
        self.store
            .end_sign_ins(
                user,
                reason.to_owned(),
                proof,
                vec![event],
                self.clock.now(),
            )
            .await
    }

    /// Changes the own password and ends the other sign-ins and the tokens.
    /// The old password is counted like one of a sign-in, so that an open
    /// browser is no place to guess it.
    pub async fn change_password(
        &self,
        by: &Admitted,
        old: Secret,
        new: Secret,
        origin: Origin,
    ) -> Result<()> {
        let user = by.caller.user;
        let session = by
            .sign_in
            .ok_or_else(|| Error::of(ErrorCode::AccessDenied))?;
        let done = By::user(user, origin);
        let result = async {
            password::check_length(&old)?;
            self.check_new(&new)?;
            let identities = self.store.login_identities(user).await?;
            let local = identities
                .into_iter()
                .find(|i| i.method == SignInMethod::Local)
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::RequestInvalid,
                        "You have no password of the Studio.",
                    )
                })?;
            let owner = self.present(user).await?;
            let now = self.clock.now();
            self.reserve(
                &self.password_counters(SignInMethod::Local, &local.account_key, origin),
                now,
            )
            .await?;
            let name = local.account_key.clone();
            let known = (owner, local);
            let (_, local) = self
                .check_local(&name, &old, Some(&known), origin, now)
                .await?;
            let change = PasswordChange {
                identity: local.id,
                password: NewPassword {
                    hash: self.hash_password(&new).await?,
                    one_time_expires_at: None,
                },
                expected: local.password_hash.clone(),
                step: None,
                keep: Some(session),
            };
            let event = done
                .event(AuditKind::UserPasswordChanged, Outcome::Success)
                .about(user);
            self.store
                .set_password(change, vec![event], self.clock.now())
                .await
        };
        let result = result.await;
        if let Err(error) = &result {
            let event = done
                .event(AuditKind::UserPasswordChanged, outcome_of(error))
                .about(user)
                .because(error.code);
            self.record_refusal(event, origin).await?;
        }
        result
    }
}
