//! From a user to the account that their sessions run as (SIGN-12, SIGN-13,
//! SIGN-14). The Studio makes no account.

mod elsewhere;

pub use elsewhere::{MappedGroups, source_of};

use crate::sign_in::outcome_of;
use crate::{Admitted, Broker};
use openseat_studio_store::Store;
use openseat_studio_store::model::{IdentityPin, LoginIdentity};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::authz::{Access, Target, authorize};
use openseat_studio_types::config::{Config, Mapping, NameFrom, USERNAME};
use openseat_studio_types::error::{Error, ErrorCode, Fault, Result};
use openseat_studio_types::id::{RequestId, UserId};
use openseat_studio_types::identity::{
    IdentitySource, LookupAnswer, PosixIdentity, Resolution, SignInMethod,
};
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::launcher::{BackendKind, BoxFuture};
use openseat_studio_types::time::Clock;
use openseat_studio_types::{names, nss};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The longest reason for clearing a pin, in characters.
const MAX_NOTE: usize = 500;

/// Asks the name service for an account.
pub trait Lookup: Send + Sync {
    /// The account of a name, and whether this host has it itself. No answer
    /// in time is `identity.directory_unavailable`.
    fn lookup(&self, name: String) -> BoxFuture<'_, Result<Resolution>>;
}

/// The lookup in a child process, `openseat-studio resolve-identity <name>`,
/// which is ended at the limit.
#[derive(Clone, Debug)]
pub struct ChildLookup {
    /// The program.
    pub program: PathBuf,
    /// The time that it has.
    pub timeout: Duration,
}

impl Lookup for ChildLookup {
    fn lookup(&self, name: String) -> BoxFuture<'_, Result<Resolution>> {
        let mut command = std::process::Command::new(&self.program);
        command.arg("resolve-identity").arg(name);
        let limit = Instant::now() + self.timeout;
        Box::pin(async move {
            let answer = nss::run_child(command, limit).await?;
            serde_json::from_slice(&answer)
                .map_err(|_| Error::of(ErrorCode::IdentityDirectoryUnavailable))
        })
    }
}

/// What the child does: it asks the name service, and may block.
#[must_use]
pub fn lookup_here(name: &str) -> Resolution {
    nss::resolve(name, Path::new("/etc/passwd"))
}

/// Who clears a pin.
#[derive(Clone, Copy, Debug)]
pub enum Clearer<'a> {
    /// A caller of the API. The pin goes only where that sign-in and the role
    /// still hold.
    Caller(&'a Admitted),
    /// The operator, with the command on the server host.
    Command,
}

/// Finds and pins the account of a user.
#[derive(Clone)]
pub struct Accounts {
    config: Arc<Config>,
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    lookup: Arc<dyn Lookup>,
    broker: Broker,
    mapped: Option<Arc<dyn MappedGroups>>,
}

impl Accounts {
    /// Over these parts, with the PAM broker of this host.
    #[must_use]
    pub fn new(
        config: Arc<Config>,
        store: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
        lookup: Arc<dyn Lookup>,
    ) -> Self {
        let broker = Broker::of_this_host(&config);
        Self {
            config,
            store,
            clock,
            lookup,
            broker,
            mapped: None,
        }
    }

    /// With the owner mappings of the clusters. Without them nobody starts
    /// there whose sign-in gives the uid.
    #[must_use]
    pub fn with_mapped_groups(mut self, mapped: Arc<dyn MappedGroups>) -> Self {
        self.mapped = Some(mapped);
        self
    }

    /// With another broker, for a test.
    #[must_use]
    pub fn with_broker(mut self, broker: Broker) -> Self {
        self.broker = broker;
        self
    }

    /// Whether the PAM of this host judges the accounts of a backend: their
    /// sessions run on this host.
    fn is_on_this_host(&self, backend: &str) -> bool {
        let kind = self.config.backends.iter().find(|b| b.name == backend);
        !kind.is_some_and(|b| matches!(b.kind, BackendKind::Kubernetes | BackendKind::External))
    }

    /// The identity for a start on a backend. The first one is pinned, and
    /// another uid, gid or name than the pinned one is `identity.changed`.
    pub async fn resolve(
        &self,
        user: UserId,
        backend: &str,
        request_id: RequestId,
    ) -> Result<PosixIdentity> {
        let logins = self.store.login_identities(user).await?;
        self.resolve_logins(user, &logins, backend, request_id)
            .await
    }

    async fn resolve_logins(
        &self,
        user: UserId,
        logins: &[LoginIdentity],
        backend: &str,
        request_id: RequestId,
    ) -> Result<PosixIdentity> {
        let chosen = self.config.backends.iter().find(|b| b.name == backend);
        if let Some(chosen) = chosen.filter(|b| b.identity_mode == IdentityMode::Allocated) {
            return self.allocated(user, logins, chosen, request_id).await;
        }
        let (name, mapped) = account_name(&self.config, logins).inspect_err(|error| {
            tracing::warn!(%user, backend, reason = error.code.as_str(), "{NO_ACCOUNT_HELP}");
        })?;
        if let Some(chosen) = chosen.filter(|b| source_of(b) == IdentitySource::Directory)
            && let Some(method) = elsewhere::gives_numbers(&self.config, logins)
        {
            return self.claimed(user, name, method, chosen, request_id).await;
        }
        let Resolution { answer, local } = self.lookup.lookup(name.clone()).await?;
        let mut identity = match answer {
            LookupAnswer::Found(identity) => identity,
            LookupAnswer::NotFound => {
                tracing::warn!(%user, backend, account = name, "the host has no such account; {NO_ACCOUNT_HELP}");
                return Err(Error::of(ErrorCode::IdentityNoAccount));
            }
            LookupAnswer::Failed => {
                return Err(Error::of(ErrorCode::IdentityDirectoryUnavailable));
            }
        };
        identity.check().map_err(|error| {
            // A mapping to root is asked for by whoever wrote it.
            if mapped && error.code == ErrorCode::IdentityUidRefused {
                error.with_fault(Fault::Caller)
            } else {
                error
            }
        })?;
        if let Some(chosen) = chosen {
            elsewhere::adapt(&self.config, chosen, &mut identity)?;
        }
        // The name service does not say that an account of a directory has
        // expired (DL-355). The helper judges those of the host itself.
        if !local && self.is_on_this_host(backend) {
            let good = self.broker.check_account(identity.name.clone()).await;
            good.inspect_err(|error| {
                tracing::warn!(%user, backend, account = identity.name, reason = error.code.as_str(), "the host does not let this account start a session");
            })?;
        }
        let source = chosen.map_or(IdentitySource::Host, source_of);
        self.pin(user, backend, source, &identity, request_id)
            .await?;
        Ok(identity)
    }

    /// Holds an account against the pin of the user, or pins it.
    async fn pin(
        &self,
        user: UserId,
        backend: &str,
        source: IdentitySource,
        identity: &PosixIdentity,
        request_id: RequestId,
    ) -> Result<()> {
        let now = self.clock.now();
        let account = identity.account();
        let event = |outcome| {
            pinned_event(user, backend, source, request_id, outcome).with_account(&account)
        };
        let pin = IdentityPin {
            user_id: user,
            backend: backend.to_owned(),
            account: account.clone(),
            source,
            pinned_at: now,
        };
        let pinned = self
            .store
            .pin_identity(pin, vec![event(Outcome::Success)], now)
            .await;
        self.pinned(pinned, || event(Outcome::Failed)).await?;
        Ok(())
    }

    /// The answer of the store to a pin. Another user with the account is an
    /// event too (SIGN-12, step 4).
    async fn pinned(
        &self,
        answer: Result<IdentityPin>,
        event: impl FnOnce() -> NewAuditEvent,
    ) -> Result<IdentityPin> {
        if let Err(error) = &answer
            && error.code == ErrorCode::IdentityMappingConflict
        {
            let failed = event().because(error.code.as_str());
            self.store.record(vec![failed], self.clock.now()).await?;
        }
        answer
    }

    /// Clears the pin of a user, so that the next start writes another one.
    /// Sessions that run are left alone. The order of the refusals is the
    /// right to ask, then the request.
    pub async fn clear_pin(
        &self,
        by: Clearer<'_>,
        user: UserId,
        backend: &str,
        note: &str,
        request_id: Option<RequestId>,
    ) -> Result<()> {
        let now = self.clock.now();
        let event = |outcome| {
            let actor = match by {
                Clearer::Caller(who) => Actor::user(who.caller.user),
                Clearer::Command => Actor::ANONYMOUS,
            };
            let mut event = NewAuditEvent::new(AuditKind::IdentityPinCleared, actor, outcome)
                .about(user)
                .with("backend", backend);
            event.request_id = request_id;
            match by {
                Clearer::Caller(_) => event,
                Clearer::Command => event.with("via", "command"),
            }
        };
        if let Clearer::Caller(who) = by
            && let Err(error) =
                authorize(&who.caller, Access::AdministratorFresh, Target::None, now)
        {
            if error.code == ErrorCode::AccessDenied {
                let denied = event(Outcome::Denied).because(error.code.as_str());
                self.store.record(vec![denied], now).await?;
            }
            return Err(error);
        }
        let invalid = |field: &str, message: &str| {
            Error::new(ErrorCode::RequestInvalid, message).with("field", field)
        };
        if note.trim().is_empty() || note.chars().count() > MAX_NOTE {
            return Err(invalid(
                "reason",
                "Clearing an account needs a reason of 1 to 500 characters.",
            ));
        }
        let no_pin = || invalid("backend", "The user has no account on this backend.");
        let pin = self
            .store
            .pin(user, backend.to_owned())
            .await?
            .ok_or_else(no_pin)?;
        let done = event(Outcome::Success)
            .with("note", note)
            .with("uid", pin.account.uid)
            .with("gid", pin.account.gid)
            .with("name", pin.account.name);
        let proof = match by {
            Clearer::Caller(who) => Some(who.proof(true)?),
            Clearer::Command => None,
        };
        let cleared = self
            .store
            .clear_pin(user, backend.to_owned(), proof, vec![done], now);
        match cleared.await {
            Ok(true) => Ok(()),
            Ok(false) => Err(no_pin()),
            Err(error) => {
                let refused = event(outcome_of(&error)).because(error.code.as_str());
                self.store.record(vec![refused], now).await?;
                Err(error)
            }
        }
    }
}

/// A pin that is written or refused, without its account.
fn pinned_event(
    user: UserId,
    backend: &str,
    source: IdentitySource,
    request_id: RequestId,
    outcome: Outcome,
) -> NewAuditEvent {
    NewAuditEvent::new(AuditKind::IdentityPinned, Actor::user(user), outcome)
        .about(user)
        .from_request(request_id, None)
        .with("backend", backend)
        .with("source", serde_json::to_value(source).unwrap_or_default())
}

/// For the log alone: the ways to give a person an account.
const NO_ACCOUNT_HELP: &str = "give the person a host account, add a name service source such \
                               as SSSD, or write an [[identity.mapping]] entry";

/// The account name that the operator's rules give one login identity, and
/// whether a mapping gave it, or why there is none (SIGN-13).
fn name_of(
    config: &Config,
    login: &LoginIdentity,
) -> std::result::Result<(String, bool), &'static str> {
    // The host gave this one its name at the sign-in.
    if login.method == SignInMethod::Pam {
        let name = crate::pam::name_of_key(&login.account_key);
        return if names::is_account_name(name) {
            Ok((name.to_owned(), false))
        } else {
            Err("value fails the pattern")
        };
    }
    let entry = config
        .identity
        .mapping
        .iter()
        .find(|m| m.method == login.method && m.subject == login.account_key);
    let by_login_name = Ok((login.account_key.clone(), false));
    let kept = |from: &str| {
        let mut all = login.posix_name_proposals.iter();
        let kept = all.find(|kept| kept.from == from).ok_or("value absent")?;
        Ok((kept.value.clone(), false))
    };
    let name = match (entry, config.auth.external(login.method)) {
        (Some(entry), _) => Ok((entry.account.clone(), true)),
        (None, Some(people)) => match &people.posix_name_from {
            NameFrom::Mapping => Err("no source"),
            // What was kept under another claim or header does not count.
            NameFrom::Attribute(from) => kept(from),
            // An account key of a directory holds no name, so the one that was
            // typed is kept beside it.
            NameFrom::LoginName if login.method == SignInMethod::Ldap => kept(USERNAME),
            NameFrom::LoginName => by_login_name,
        },
        (None, None) if config.auth.login_name_is_account => by_login_name,
        (None, None) => Err("no source"),
    }?;
    if names::is_account_name(&name.0) {
        Ok(name)
    } else {
        Err("value fails the pattern")
    }
}

/// The one account name of a user, from the identities of the listed methods.
fn account_name(config: &Config, logins: &[LoginIdentity]) -> Result<(String, bool)> {
    let mut found: Option<(String, bool)> = None;
    for login in logins.iter().filter(|l| config.auth.lists(l.method)) {
        let name = match name_of(config, login) {
            Ok(name) => name,
            Err(why) => {
                tracing::info!(user = %login.user_id, method = login.method.as_str(), why, "a login identity gives no account name");
                continue;
            }
        };
        match &found {
            Some((other, _)) if *other != name.0 => {
                return Err(Error::of(ErrorCode::IdentityMappingConflict));
            }
            Some(_) => {}
            None => found = Some(name),
        }
    }
    found.ok_or_else(|| Error::of(ErrorCode::IdentityNoAccount))
}

/// The account names that these login identities give, each with its users.
/// It asks no host, and a sign-in method that is off counts too.
#[must_use]
pub fn accounts_of(
    config: &Config,
    logins: &[LoginIdentity],
) -> BTreeMap<String, BTreeSet<UserId>> {
    let mut accounts: BTreeMap<String, BTreeSet<UserId>> = BTreeMap::new();
    for login in logins {
        if let Ok((name, _)) = name_of(config, login) {
            accounts.entry(name).or_default().insert(login.user_id);
        }
    }
    accounts
}

/// The pairs of mapping entries that name one account (CHK-SIGN-11). Two
/// people cannot both use it, so `check` warns and the second start fails.
#[must_use]
pub fn shared_accounts(mapping: &[Mapping]) -> Vec<(&Mapping, &Mapping)> {
    let mut pairs = Vec::new();
    for (n, entry) in mapping.iter().enumerate() {
        if let Some(first) = mapping[..n].iter().find(|m| m.account == entry.account) {
            pairs.push((first, entry));
        }
    }
    pairs
}

#[cfg(test)]
mod tests {
    mod elsewhere;

    use super::*;
    use crate::{Auth, Browser, By, NewUser, Origin, SignIn};
    use openseat_studio_store::SqliteStore;
    use openseat_studio_store::repo::Pins;
    use openseat_studio_types::Timestamp;
    use openseat_studio_types::authz::{Caller, Credential, Scope};
    use openseat_studio_types::id::{LoginIdentityId, SignInSessionId};
    use openseat_studio_types::secret::Secret;
    use openseat_studio_types::time::FakeClock;
    use sqlx::ConnectOptions;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    const NOW: Timestamp = Timestamp::from_millis(1_800_000_000_000);

    struct Directory(Mutex<Option<PosixIdentity>>, Mutex<Vec<String>>, AtomicBool);

    impl Lookup for Directory {
        fn lookup(&self, name: String) -> BoxFuture<'_, Result<Resolution>> {
            self.1.lock().unwrap().push(name.clone());
            let found = self.0.lock().unwrap().clone();
            let answer = match found {
                Some(who) if who.name == name => LookupAnswer::Found(who),
                _ => LookupAnswer::NotFound,
            };
            let local = self.2.load(Ordering::SeqCst);
            Box::pin(async move { Ok(Resolution { answer, local }) })
        }
    }

    type Row = (
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        String,
    );

    #[derive(Clone, Debug)]
    struct Event {
        kind: String,
        outcome: String,
        actor_kind: String,
        actor_id: Option<String>,
        reason: Option<String>,
        detail: serde_json::Value,
    }

    struct World {
        accounts: Accounts,
        store: SqliteStore,
        directory: Arc<Directory>,
        dir: PathBuf,
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const SMALL: &str =
        "[server]\nhost = \"studio.example.com\"\n[content]\ndomain = \"content.example.org\"\n";

    fn ana() -> PosixIdentity {
        PosixIdentity {
            uid: 1001,
            gid: 1001,
            groups: vec![27, 100],
            name: "ana".into(),
            home: "/home/ana".into(),
            shell: "/bin/bash".into(),
        }
    }

    async fn world(more: &str) -> World {
        let dir = std::env::temp_dir().join(format!("studio-identity-{}", UserId::new()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("studio.db");
        let store = SqliteStore::open(&file, Duration::from_secs(5), NOW)
            .await
            .unwrap();
        let directory = Arc::new(Directory(
            Mutex::new(Some(ana())),
            Mutex::default(),
            AtomicBool::new(true),
        ));
        let config = Config::parse(&format!("{SMALL}{more}")).unwrap();
        let accounts = Accounts::new(
            Arc::new(config),
            Arc::new(store.clone()),
            Arc::new(FakeClock::at(NOW)),
            directory.clone(),
        );
        World {
            accounts,
            store,
            directory,
            dir,
        }
    }

    const BY_NAME: &str = "[auth.local]\nposix_name_from = \"login_name\"\n";

    impl World {
        async fn start(&self, user: UserId, login: &str) -> Result<PosixIdentity> {
            let login = LoginIdentity {
                id: LoginIdentityId::new(),
                user_id: user,
                method: SignInMethod::Local,
                account_key: login.into(),
                posix_name_proposals: vec![],
                password_hash: None,
                one_time_expires_at: None,
            };
            self.accounts
                .resolve_logins(user, &[login], "host", RequestId::new())
                .await
        }
        async fn code(&self, user: UserId, login: &str) -> ErrorCode {
            self.start(user, login).await.unwrap_err().code
        }
        /// The rows as they are, oldest first.
        async fn events(&self) -> Vec<Event> {
            let file = sqlx::sqlite::SqliteConnectOptions::new()
                .filename(self.dir.join("studio.db"))
                .read_only(true);
            let mut store = file.connect().await.unwrap();
            let rows: Vec<Row> = sqlx::query_as(
                "SELECT kind, outcome, actor_kind, actor_id, reason, detail
                     FROM audit_events ORDER BY seq",
            )
            .fetch_all(&mut store)
            .await
            .unwrap();
            rows.into_iter()
                .map(
                    |(kind, outcome, actor_kind, actor_id, reason, detail)| Event {
                        kind,
                        outcome,
                        actor_kind,
                        actor_id,
                        reason,
                        detail: serde_json::from_str(&detail).unwrap(),
                    },
                )
                .collect()
        }
        fn change(&self, change: impl FnOnce(&mut PosixIdentity)) {
            change(self.directory.0.lock().unwrap().as_mut().unwrap());
        }
    }

    /// Somebody whom the store does not know.
    fn caller(administrator: bool, credential: Credential) -> Admitted {
        Admitted {
            caller: Caller {
                user: UserId::new(),
                name: "boss".into(),
                groups: vec![],
                administrator,
                credential,
            },
            sign_in: Some(SignInSessionId::new()),
            token: None,
        }
    }

    /// An administrator who just signed in.
    async fn administrator(world: &World) -> Admitted {
        let accounts = &world.accounts;
        let auth = Auth::new(
            accounts.config.clone(),
            accounts.store.clone(),
            accounts.clock.clone(),
        );
        let from = Origin {
            address: [192, 0, 2, 1].into(),
            request_id: RequestId::new(),
        };
        let new = NewUser::local_administrator("boss");
        let made = auth.create_user(new, By::command()).await.unwrap();
        let first = made.one_time.unwrap().0;
        let step = auth.sign_in_local("boss", first, Browser::default(), from);
        let SignIn::ChangePassword { step } = step.await.unwrap() else {
            panic!("no change step")
        };
        let password = Secret::new("a good password");
        let done = auth.finish_password_change(&step, password, None, from);
        auth.admit_cookie(&done.await.unwrap().cookie)
            .await
            .unwrap()
    }

    /// AT-IDEN-01-1, AT-IDEN-01-2, AT-IDEN-01-6: without the session.
    #[tokio::test]
    async fn the_first_start_pins_and_a_later_one_compares() {
        let world = world(BY_NAME).await;
        let user = UserId::new();
        assert_eq!(world.start(user, "ana").await.unwrap(), ana());
        let events = world.events().await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "identity.pinned");
        assert_eq!(events[0].outcome, "success");
        assert_eq!(events[0].detail["uid"], 1001);
        assert_eq!(events[0].detail["gid"], 1001);
        assert_eq!(events[0].detail["name"], "ana");
        assert_eq!(events[0].detail["source"], "host");

        world.change(|a| {
            a.groups = vec![27, 100, 5000];
            a.home = "/srv/home/ana".into();
        });
        let moved = world.start(user, "ana").await.unwrap();
        assert_eq!(moved.groups, [27, 100, 5000]);
        assert_eq!(moved.home, PathBuf::from("/srv/home/ana"));

        world.change(|a| a.gid = 2002);
        assert_eq!(world.code(user, "ana").await, ErrorCode::IdentityChanged);
        let pins = world.store.pins(user).await.unwrap();
        assert_eq!((pins.len(), pins[0].account.gid), (1, 1001));
        assert_eq!(world.events().await.len(), 1);
    }

    /// AT-IDEN-08-1: the account of the same name is not even asked for.
    #[tokio::test]
    async fn a_local_user_without_a_mapping_has_no_account() {
        let world = world("").await;
        let user = UserId::new();
        assert_eq!(world.code(user, "ana").await, ErrorCode::IdentityNoAccount);
        assert!(world.directory.1.lock().unwrap().is_empty());
        assert!(world.store.pins(user).await.unwrap().is_empty());
        assert!(world.events().await.is_empty());
    }

    /// A login identity of the method `pam` has the name with it (SIGN-13).
    #[tokio::test]
    async fn a_host_account_has_its_own_name() {
        let world = world("[auth]\nmethods = [\"pam\"]\n").await;
        let login = |key: &str| LoginIdentity {
            id: LoginIdentityId::new(),
            user_id: UserId::new(),
            method: SignInMethod::Pam,
            account_key: key.into(),
            posix_name_proposals: vec![],
            password_hash: None,
            one_time_expires_at: None,
        };
        let name = |key: &str| account_name(&world.accounts.config, &[login(key)]);
        assert_eq!(name("1001|ana").unwrap(), ("ana".to_owned(), false));
        let error = name("1001|ana@example.org").unwrap_err();
        assert_eq!(error.code, ErrorCode::IdentityNoAccount);
    }

    #[tokio::test]
    async fn an_absent_account_and_root_are_no_accounts() {
        let world = world(BY_NAME).await;
        let user = UserId::new();
        assert_eq!(world.code(user, "ben").await, ErrorCode::IdentityNoAccount);
        for bad in ["a/b", "-x", "ana@example.org x"] {
            assert_eq!(world.code(user, bad).await, ErrorCode::IdentityNoAccount);
        }
        world.change(|a| a.uid = 0);
        assert_eq!(world.code(user, "ana").await, ErrorCode::IdentityUidRefused);
        assert!(world.store.pins(user).await.unwrap().is_empty());
    }

    /// AT-IDEN-03-5, with login names in place of two methods.
    #[tokio::test]
    async fn two_users_do_not_share_an_account() {
        let entry = |subject: &str| {
            format!(
                "[[identity.mapping]]\nmethod = \"local\"\nsubject = \"{subject}\"\naccount = \"ana\"\n"
            )
        };
        let world = world(&(entry("one") + &entry("two"))).await;
        let shared = shared_accounts(&world.accounts.config.identity.mapping);
        assert_eq!(shared.len(), 1);
        assert_eq!(
            (&*shared[0].0.subject, &*shared[0].1.subject),
            ("one", "two")
        );
        let (one, two) = (UserId::new(), UserId::new());
        assert_eq!(world.start(one, "one").await.unwrap().uid, 1001);
        assert_eq!(
            world.code(two, "two").await,
            ErrorCode::IdentityMappingConflict
        );
        assert!(world.store.pins(two).await.unwrap().is_empty());
        let events = world.events().await;
        let failed: Vec<_> = events.iter().filter(|e| e.outcome == "failed").collect();
        assert_eq!(failed.len(), 1);
        assert_eq!(
            failed[0].reason.as_deref(),
            Some("identity.mapping_conflict")
        );
    }

    /// AT-IDEN-01-3, AT-IDEN-01-8.
    #[tokio::test]
    async fn a_pin_is_cleared_only_under_the_rules() {
        let world = world(BY_NAME).await;
        let user = UserId::new();
        world.start(user, "ana").await.unwrap();
        world.change(|a| a.uid = 1002);
        let signed_in = |minutes: i64| Credential::Browser {
            auth_time: Timestamp::from_millis(NOW.millis() - minutes * 60_000),
        };
        let token = Credential::Token {
            scopes: [Scope::Admin].into(),
        };
        let boss = administrator(&world).await;
        let long = "x".repeat(501);
        for (who, note, want) in [
            (&caller(false, signed_in(1)), "why", ErrorCode::AccessDenied),
            (
                &caller(true, signed_in(10)),
                "why",
                ErrorCode::AuthReauthRequired,
            ),
            (&caller(true, token), "why", ErrorCode::AuthReauthRequired),
            (&boss, "", ErrorCode::RequestInvalid),
            (&boss, "  ", ErrorCode::RequestInvalid),
            (&boss, &long, ErrorCode::RequestInvalid),
        ] {
            let error = world
                .accounts
                .clear_pin(Clearer::Caller(who), user, "host", note, None)
                .await
                .unwrap_err();
            assert_eq!(error.code, want);
        }
        assert_eq!(world.store.pins(user).await.unwrap()[0].account.uid, 1001);
        let of = |events: &[Event], outcome: &str| {
            events
                .iter()
                .filter(|e| e.kind == "identity.pin_cleared" && e.outcome == outcome)
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(of(&world.events().await, "denied").len(), 1);
        let clear = |by| world.accounts.clear_pin(by, user, "host", "moved", None);
        clear(Clearer::Caller(&boss)).await.unwrap();
        let done = of(&world.events().await, "success");
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].actor_id, Some(boss.caller.user.to_string()));
        assert_eq!(done[0].detail["note"], "moved");
        assert_eq!(done[0].detail["uid"], 1001);
        let again = clear(Clearer::Caller(&boss)).await.unwrap_err();
        assert_eq!(again.code, ErrorCode::RequestInvalid);

        assert_eq!(world.start(user, "ana").await.unwrap().uid, 1002);
        clear(Clearer::Command).await.unwrap();
        let done = of(&world.events().await, "success");
        let command = done.iter().find(|e| e.detail["via"].is_string()).unwrap();
        assert_eq!(command.actor_kind, "anonymous");
        assert_eq!(command.detail["via"], "command");
    }

    /// AT-IDEN-01-4: the real child, in place of which stands a program that
    /// hangs, that crashes, or that talks nonsense.
    #[tokio::test]
    async fn a_lookup_that_hangs_or_fails_is_no_answer() {
        use std::os::unix::fs::PermissionsExt;
        let world = world("").await;
        let program = world.dir.join("resolver");
        for script in ["exec /bin/sleep 600", "exit 1", "echo nonsense"] {
            std::fs::write(&program, format!("#!/bin/sh\n{script}\n")).unwrap();
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&program, mode).unwrap();
            let lookup = ChildLookup {
                program: program.clone(),
                timeout: Duration::from_millis(300),
            };
            let began = Instant::now();
            let error = lookup.lookup("ana".into()).await.unwrap_err();
            assert_eq!(error.code, ErrorCode::IdentityDirectoryUnavailable);
            assert!(began.elapsed() < Duration::from_secs(5));
        }
    }
}
