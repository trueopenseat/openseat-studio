//! What an administrator does with users, on a page, over the API and with
//! the commands of the server host (SIGN-02, SIGN-15, SIGN-16).

use crate::throttle::is_user_name;
use crate::{Admitted, Auth, Origin};
use openseat_studio_store::model::{
    DeletedUser, Grace, LoginIdentity, Page, Proof, User, UserChange,
};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::{LoginIdentityId, UserId};
use openseat_studio_types::identity::{ExternalIdentity, SignInMethod};
use openseat_studio_types::secret::Secret;
use openseat_studio_types::time::Timestamp;
use std::time::Duration;

/// How long the home of a deleted user stays on a backend of one host, where
/// no key names it.
const HOME_GRACE: Duration = Duration::from_secs(30 * 24 * 3600);

/// The longest account key that is given by hand, in bytes: more than an
/// address and a subject need.
const MAX_KEY: usize = 4096;

/// Who changes a user.
#[derive(Clone, Debug)]
pub struct By {
    /// The actor of the event.
    actor: Actor,
    /// The request, and none for a command of the server host.
    origin: Option<Origin>,
    /// What the person showed, for a change that needs it.
    proof: Option<Proof>,
}

impl By {
    /// An administrator, by the request that admitted them. The change
    /// happens only where that sign-in or token and the role still hold.
    pub fn administrator(who: &Admitted, origin: Origin) -> Result<Self> {
        Ok(Self {
            proof: Some(who.proof(true)?),
            ..Self::user(who.caller.user, origin)
        })
    }

    /// A person, as the actor of an event. It changes no user.
    #[must_use]
    pub const fn user(user: UserId, origin: Origin) -> Self {
        Self {
            actor: Actor::user(user),
            origin: Some(origin),
            proof: None,
        }
    }

    /// A command of the server host. Nobody is signed in there: the access
    /// to the store is what allows it (DL-083).
    #[must_use]
    pub const fn command() -> Self {
        Self {
            actor: Actor::ANONYMOUS,
            origin: None,
            proof: None,
        }
    }

    /// What the store judges again: nothing for a command of the server host.
    /// A request without it is a mistake of the caller, and changes nothing.
    pub(crate) fn proof(&self) -> Result<Option<Proof>> {
        if self.origin.is_some() && self.proof.is_none() {
            tracing::error!("a change of a user without what the person showed");
            return Err(Error::of(ErrorCode::InternalUnexpected));
        }
        Ok(self.proof.clone())
    }

    /// An event of this actor.
    #[must_use]
    pub fn event(&self, kind: AuditKind, outcome: Outcome) -> NewAuditEvent {
        let event = NewAuditEvent::new(kind, self.actor, outcome);
        match self.origin {
            Some(origin) => origin.of(event),
            None => event.with("via", "command"),
        }
    }
}

/// A user to make.
#[derive(Clone, Debug)]
pub struct NewUser {
    /// The name in the Studio.
    pub name: String,
    /// The name that is shown beside it.
    pub display_name: Option<String>,
    /// How the user signs in first.
    pub method: SignInMethod,
    /// The key of the account at the method. For `local` it is the name.
    pub account_key: String,
    /// Whether the user gets the administrator role.
    pub administrator: bool,
}

impl NewUser {
    /// A user with a password of the Studio.
    #[must_use]
    pub fn local(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            display_name: None,
            method: SignInMethod::Local,
            account_key: name.to_owned(),
            administrator: false,
        }
    }

    /// The same with the administrator role.
    #[must_use]
    pub fn local_administrator(name: &str) -> Self {
        Self {
            administrator: true,
            ..Self::local(name)
        }
    }
}

/// A user who was just made.
#[derive(Debug)]
pub struct Made {
    /// The user.
    pub user: User,
    /// The one-time password of the method `local` with its end. It is shown
    /// once.
    pub one_time: Option<(Secret, Timestamp)>,
}

/// A display name that may be stored. An empty one is none.
fn display_name(text: Option<String>) -> Result<Option<String>> {
    let Some(text) = text.filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    if text.chars().count() > 80 || text.chars().any(char::is_control) {
        return Err(Error::new(
            ErrorCode::RequestInvalid,
            "A display name has 1 to 80 characters and no control character.",
        ));
    }
    Ok(Some(text))
}

impl Auth {
    /// The user of an id, `user.deleted` for one who was deleted and
    /// `request.invalid` for an id that nobody had.
    pub async fn present(&self, user: UserId) -> Result<User> {
        if let Some(user) = self.store.user(user).await? {
            return Ok(user);
        }
        Err(match self.store.deleted_user(user).await? {
            Some(_) => Error::of(ErrorCode::UserDeleted),
            None => Error::new(ErrorCode::RequestInvalid, "There is no such user."),
        })
    }

    /// The user of a name, and `request.invalid` where nobody has it.
    pub async fn user_named(&self, name: &str) -> Result<User> {
        let page = Page {
            after: None,
            limit: 1,
        };
        self.store
            .users(Some(name.to_owned()), None, page)
            .await?
            .pop()
            .ok_or_else(|| Error::new(ErrorCode::RequestInvalid, "There is no such user."))
    }

    /// Writes the event of a refusal by the rule of an operation, and gives
    /// the refusal back. `user` is whom the request was about, where the
    /// requester may manage users; it is named where the user exists.
    pub async fn refused(
        &self,
        by: &By,
        kind: AuditKind,
        user: Option<UserId>,
        error: Error,
    ) -> Error {
        let known = match user {
            Some(id) => matches!(self.store.user(id).await, Ok(Some(_))),
            None => false,
        };
        let mut event = by
            .event(kind, crate::sign_in::outcome_of(&error))
            .because(error.code);
        if let Some(id) = user.filter(|_| known || error.code == ErrorCode::UserDeleted) {
            event = event.about(id);
        }
        match self.store.record(vec![event], self.clock.now()).await {
            Ok(()) => error,
            Err(unwritten) => unwritten,
        }
    }

    /// Makes a user, with a one-time password for the method `local`.
    pub async fn create_user(&self, new: NewUser, by: By) -> Result<Made> {
        let made = self.make_user(new, &by).await;
        match made {
            Ok(made) => Ok(made),
            Err(error) => Err(self.refused(&by, AuditKind::UserCreated, None, error).await),
        }
    }

    async fn make_user(&self, new: NewUser, by: &By) -> Result<Made> {
        let local = new.method == SignInMethod::Local;
        // The first users are made on the host before anybody can sign in, so
        // a local one does not need the method.
        if !local {
            self.check_external_key(new.method, &new.account_key)?;
        }
        if new.method == SignInMethod::Pam {
            // The first sign-in would give this name (DL-077), whatever it
            // looks like.
            if new.name != crate::pam::name_of_key(&new.account_key) {
                return Err(Error::new(
                    ErrorCode::RequestInvalid,
                    "The name of a user of the method pam is that of the account, the second part of the account key.",
                ));
            }
        } else if !is_user_name(&new.name) || (local && new.account_key != new.name) {
            return Err(Error::new(
                ErrorCode::RequestInvalid,
                "A user name has 1 to 64 lower-case letters, digits, dots, underscores and hyphens, and begins with a letter.",
            ));
        }
        let display_name = display_name(new.display_name)?;
        let password = if local {
            Some(self.one_time_password().await?)
        } else {
            None
        };
        let one_time_expires_at = password.as_ref().and_then(|(_, p)| p.one_time_expires_at);
        let user = self.blank_user(new.name, display_name, new.administrator);
        let identity = LoginIdentity {
            id: LoginIdentityId::new(),
            user_id: user.id,
            method: new.method,
            account_key: new.account_key,
            posix_name_proposals: Vec::new(),
            password_hash: password.as_ref().map(|(_, p)| p.hash.clone()),
            one_time_expires_at,
        };
        let event = by
            .event(AuditKind::UserCreated, Outcome::Success)
            .about(user.id);
        self.store
            .create_user(
                user.clone(),
                identity,
                by.proof()?,
                vec![event],
                user.created_at,
            )
            .await?;
        Ok(Made {
            user,
            one_time: password.map(|(p, _)| p).zip(one_time_expires_at),
        })
    }

    fn blank_user(&self, name: String, display_name: Option<String>, administrator: bool) -> User {
        User {
            id: UserId::new(),
            name,
            display_name,
            disabled_at: None,
            external_groups: Vec::new(),
            groups_at: None,
            allocated_uid: None,
            created_at: self.clock.now(),
            row_version: 1,
            administrator,
        }
    }

    /// Makes the user of a first sign-in with another method. Of two that
    /// arrive together, both get the one user.
    pub(crate) async fn add_external_user(
        &self,
        identity: &ExternalIdentity,
        name: String,
        origin: Origin,
    ) -> Result<UserId> {
        let user = self.blank_user(name, None, false);
        let id = user.id;
        let row = LoginIdentity {
            id: LoginIdentityId::new(),
            user_id: id,
            method: identity.method,
            account_key: identity.account_key.clone(),
            // The sign-in session that follows brings it.
            posix_name_proposals: Vec::new(),
            password_hash: None,
            one_time_expires_at: None,
        };
        let event = By::user(id, origin)
            .event(AuditKind::UserCreated, Outcome::Success)
            .about(id);
        let now = user.created_at;
        let Err(error) = self
            .store
            .create_user(user, row, None, vec![event], now)
            .await
        else {
            return Ok(id);
        };
        match self
            .store
            .user_of_identity(identity.method, identity.account_key.clone())
            .await?
        {
            Some((user, _)) => Ok(user.id),
            None => Err(error),
        }
    }

    /// Changes a user, with the event of the change or of its refusal.
    async fn change(
        &self,
        user: UserId,
        versions: Option<Vec<i64>>,
        change: UserChange,
        (kind, reason): (AuditKind, &str),
        by: By,
    ) -> Result<User> {
        let event = by.event(kind, Outcome::Success).about(user).because(reason);
        let now = self.clock.now();
        let result = async {
            let proof = by.proof()?;
            self.store
                .change_user(user, versions, change, proof, vec![event], now)
                .await
        };
        match result.await {
            Ok(user) => Ok(user),
            Err(error) => Err(self.refused(&by, kind, Some(user), error).await),
        }
    }

    /// Disables a user. The sign-ins and the tokens end in the same step.
    pub async fn disable_user(&self, user: UserId, by: By) -> Result<User> {
        let mapped = self.config.auth.maps_administrators();
        let event = (AuditKind::UserDisabled, "disabled");
        self.change(user, None, UserChange::Disable { mapped }, event, by)
            .await
    }

    /// Enables a user again. Nothing that the disabling ended comes back.
    pub async fn enable_user(&self, user: UserId, by: By) -> Result<User> {
        let event = (AuditKind::UserDisabled, "enabled");
        self.change(user, None, UserChange::Enable, event, by).await
    }

    /// Gives the administrator role or takes it, and ends the sign-ins of
    /// the user. The last enabled administrator keeps it, where no
    /// group gives the role.
    pub async fn set_administrator(
        &self,
        user: UserId,
        administrator: bool,
        by: By,
    ) -> Result<User> {
        let (change, reason) = if administrator {
            (UserChange::GrantAdministrator, "added")
        } else {
            let mapped = self.config.auth.maps_administrators();
            (UserChange::RevokeAdministrator { mapped }, "removed")
        };
        self.change(user, None, change, (AuditKind::RoleAssigned, reason), by)
            .await
    }

    /// Sets the display name, or clears it. `version` is the one that the
    /// caller read, where they name it.
    pub async fn set_display_name(
        &self,
        user: UserId,
        text: Option<String>,
        versions: Option<Vec<i64>>,
        by: By,
    ) -> Result<User> {
        let event = (AuditKind::UserUpdated, "display_name");
        match display_name(text) {
            Ok(text) => {
                self.change(user, versions, UserChange::DisplayName(text), event, by)
                    .await
            }
            Err(error) => Err(self.refused(&by, event.0, Some(user), error).await),
        }
    }

    /// Whether an account key can be given for a method that is not `local`.
    fn check_external_key(&self, method: SignInMethod, account_key: &str) -> Result<()> {
        if !self.config.auth.lists(method) {
            return Err(crate::external::not_listed());
        }
        if !method.is_account_key(account_key) || account_key.len() > MAX_KEY {
            return Err(Error::new(
                ErrorCode::RequestInvalid,
                "The account key does not have the form of its sign-in method.",
            ));
        }
        Ok(())
    }

    /// Links a login identity of a method that is switched on.
    pub async fn link_identity(
        &self,
        user: UserId,
        method: SignInMethod,
        account_key: String,
        by: By,
    ) -> Result<LoginIdentity> {
        let result = async {
            self.present(user).await?;
            if method != SignInMethod::Local {
                self.check_external_key(method, &account_key)?;
            } else if !is_user_name(&account_key) {
                return Err(Error::new(
                    ErrorCode::RequestInvalid,
                    "The account key of the method local is a user name.",
                ));
            }
            let identity = LoginIdentity {
                id: LoginIdentityId::new(),
                user_id: user,
                method,
                account_key: account_key.clone(),
                posix_name_proposals: Vec::new(),
                password_hash: None,
                one_time_expires_at: None,
            };
            let event = by
                .event(AuditKind::UserLinked, Outcome::Success)
                .about(user)
                .because("linked");
            let now = self.clock.now();
            let proof = by.proof()?;
            self.store
                .link_identity(identity, proof, vec![event], now)
                .await?;
            // The one that the user had already is the answer too.
            self.store
                .user_of_identity(method, account_key)
                .await?
                .map(|(_, identity)| identity)
                .ok_or_else(|| Error::of(ErrorCode::InternalUnexpected))
        };
        match result.await {
            Ok(identity) => Ok(identity),
            Err(error) => Err(self
                .refused(&by, AuditKind::UserLinked, Some(user), error)
                .await),
        }
    }

    /// Removes a login identity. The last one stays.
    pub async fn unlink_identity(
        &self,
        user: UserId,
        identity: LoginIdentityId,
        by: By,
    ) -> Result<()> {
        let event = by
            .event(AuditKind::UserLinked, Outcome::Success)
            .about(user)
            .because("unlinked");
        let now = self.clock.now();
        let result = async {
            let proof = by.proof()?;
            self.store
                .unlink_identity(user, identity, proof, vec![event], now)
                .await
        };
        match result.await {
            Ok(()) => Ok(()),
            Err(error) => Err(self
                .refused(&by, AuditKind::UserLinked, Some(user), error)
                .await),
        }
    }

    /// Sets a new one-time password and gives it with its end. The sign-ins
    /// and tokens of the user end at once: who resets a password often does
    /// it because somebody else has it.
    pub async fn reset_password(&self, user: UserId, by: By) -> Result<(Secret, Timestamp)> {
        let result = async {
            self.present(user).await?;
            let identities = self.store.login_identities(user).await?;
            let local = identities
                .into_iter()
                .find(|i| i.method == SignInMethod::Local)
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::RequestInvalid,
                        "The user has no password of the Studio.",
                    )
                })?;
            let (shown, password) = self.one_time_password().await?;
            let end = password.one_time_expires_at;
            let event = by
                .event(AuditKind::UserPasswordChanged, Outcome::Success)
                .about(user)
                .because("administrator_reset");
            self.store
                .reset_password(
                    local.id,
                    password,
                    by.proof()?,
                    vec![event],
                    self.clock.now(),
                )
                .await?;
            end.map(|end| (shown, end))
                .ok_or_else(|| Error::of(ErrorCode::InternalUnexpected))
        };
        match result.await {
            Ok(done) => Ok(done),
            Err(error) => Err(self
                .refused(&by, AuditKind::UserPasswordChanged, Some(user), error)
                .await),
        }
    }

    /// How long the homes of a deleted user stay on each backend.
    fn home_grace(&self) -> Grace {
        let own = self.config.backends.iter().filter_map(|backend| {
            let span = backend.kubernetes.as_ref()?.home_cleanup_grace_period;
            Some((backend.name.clone(), span.std()))
        });
        Grace {
            usual: HOME_GRACE,
            of: own.collect(),
        }
    }

    /// Deletes a user for good and leaves the tombstone.
    pub async fn delete_user(&self, user: UserId, by: By) -> Result<DeletedUser> {
        let event = by
            .event(AuditKind::UserDeleted, Outcome::Success)
            .about(user);
        let now = self.clock.now();
        let result = async {
            let proof = by.proof()?;
            self.store
                .delete_user(user, by.actor, self.home_grace(), proof, vec![event], now)
                .await
        };
        match result.await {
            Ok(tombstone) => Ok(tombstone),
            Err(error) => Err(self
                .refused(&by, AuditKind::UserDeleted, Some(user), error)
                .await),
        }
    }
}
