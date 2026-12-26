//! The cleanup of the homes of deleted users (HOME-04, STOR-04).
//!
//! It is the only path of the Studio that removes a home, and only a command
//! of the server host leads here. Nothing goes by itself: a report comes
//! first and removes nothing, the operator confirms the digest of that very
//! report, and each home is judged once more right before it goes.
//!
//! What stands on the host is not trusted to belong to the person of a name:
//! the account has to have the name and the uid that the deleted user had,
//! and nobody else may use it. The root helper judges the account and the
//! directory again (HLPR-04).

use openseat_studio_auth::identity::{Lookup, accounts_of};
use openseat_studio_launch::Backends;
use openseat_studio_launch::systemd::HelperClient;
use openseat_studio_store::Store;
use openseat_studio_store::model::{CleanupState, DeletedUser, HomeCleanup, LastSession};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::helper::CheckHost;
use openseat_studio_types::id::{RequestId, UserId};
use openseat_studio_types::identity::{LookupAnswer, PosixIdentity};
use openseat_studio_types::launcher::{BackendKind, HomeRemovalAuthority};
use openseat_studio_types::time::{Clock, Timestamp};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long the report may take.
const REPORT_LIMIT: Duration = Duration::from_secs(120);
/// How long one candidate may take to be judged again.
const JUDGE_LIMIT: Duration = Duration::from_secs(30);
/// How long the removal of one home may take. The helper stops before it.
const REMOVAL_LIMIT: Duration = Duration::from_secs(30);

/// The kind of storage. Later backends add theirs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// The home of the account on this host. The `systemd` and `container`
    /// backends of a host share it.
    SingleHostHome,
}

impl Class {
    const fn as_str(self) -> &'static str {
        match self {
            Self::SingleHostHome => "single_host_home",
        }
    }
}

/// What a confirmation does with a candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// The home is removed.
    Remove,
    /// The helper is asked and refuses, as its policy says.
    HelperRefuses,
    /// Nothing before the grace period has passed.
    NotYet,
    /// Nothing, for the reason beside it.
    Refuse,
}

impl Action {
    /// Whether the helper is asked at all.
    #[must_use]
    pub const fn is_tried(self) -> bool {
        matches!(self, Self::Remove | Self::HelperRefuses)
    }

    /// The word of the report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Remove => "remove",
            Self::HelperRefuses => "helper_refuses",
            Self::NotYet => "not_yet",
            Self::Refuse => "refuse",
        }
    }
}

/// Something that still uses the account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Reference {
    Session(String),
    User(String),
    DeletedUser(String),
}

/// One row of the report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Candidate {
    /// Absent where the configuration does not have the backend any more.
    pub class: Option<Class>,
    /// The backend.
    pub backend: String,
    /// Its kind, where the configuration has it.
    pub backend_kind: Option<BackendKind>,
    /// The deleted user.
    pub user: UserId,
    /// Their name, while it is kept.
    pub user_name: Option<String>,
    /// The uid of their account.
    pub uid: Option<u32>,
    /// The home, where the host still has the account.
    pub object: Option<PathBuf>,
    /// The Studio cannot look into a home.
    pub size: &'static str,
    /// The last session, and when it ended.
    pub last_session: Option<LastSession>,
    /// When the user was deleted.
    pub deleted_at: Timestamp,
    /// When the grace period ends.
    pub grace_until: Timestamp,
    /// What still uses the account.
    pub references: Vec<Reference>,
    /// What a confirmation does.
    pub action: Action,
    /// Why, where it is more than the action says.
    pub why: Option<String>,
    /// The kind of the event of a removal.
    pub audit: &'static str,
}

/// The whole report. It has no time of its own, so that the same state gives
/// the same digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    /// The backends that it covers: all.
    pub backends: Vec<String>,
    /// Every open entry of a deleted user.
    pub candidates: Vec<Candidate>,
}

impl Report {
    /// SHA-256 over the canonical JSON of the report.
    pub fn digest(&self) -> Result<String> {
        // The members of a `Value` are sorted, and its text has no blanks.
        let text = serde_json::to_value(self)
            .and_then(|value| serde_json::to_vec(&value))
            .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
        let mut digest = "sha256:".to_owned();
        for byte in Sha256::digest(text) {
            let _ = write!(digest, "{byte:02x}");
        }
        Ok(digest)
    }
}

/// What became of one candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[allow(missing_docs)]
pub struct Done {
    pub backend: String,
    pub user: UserId,
    pub object: Option<PathBuf>,
    pub removed: bool,
    /// Whether the report said that it would be removed.
    #[serde(skip)]
    pub was_tried: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<ErrorCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

/// The cleanup of this installation.
pub struct Cleanup {
    config: Arc<Config>,
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    lookup: Arc<dyn Lookup>,
    backends: Backends,
    /// Whether the helper removes homes for a backend, where it said so.
    allowed: BTreeMap<String, bool>,
    /// Names every event of this command.
    request: RequestId,
}

/// What a judgement looks at beside the candidate itself.
struct Around {
    open: Vec<DeletedUser>,
    /// The users that have an account by the rules of today.
    accounts: BTreeMap<String, BTreeSet<UserId>>,
}

fn refused(why: &str) -> Error {
    Error::new(ErrorCode::StorageCleanupRefused, why)
}

impl Cleanup {
    /// Over these parts. It asks the helper what its policy allows.
    pub async fn new(
        config: Arc<Config>,
        store: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
        lookup: Arc<dyn Lookup>,
        backends: Backends,
        helper: &HelperClient,
    ) -> Self {
        let mut allowed = BTreeMap::new();
        for backend in config.backends.iter().filter(|b| is_on_this_host(b.kind)) {
            let ask = CheckHost {
                backend: backend.name.clone(),
                canary_user_a: None,
                canary_user_b: None,
                container_mode: backend.container_mode(),
            };
            let limit = Instant::now() + JUDGE_LIMIT;
            let facts = helper
                .call(ask, limit, ErrorCode::LauncherUnavailable)
                .await;
            let allows = facts
                .ok()
                .and_then(|f| f.facts.get("allow_home_removal")?.as_bool());
            allowed.extend(allows.map(|allows| (backend.name.clone(), allows)));
        }
        Self::over(config, store, clock, lookup, backends, allowed)
    }

    pub(crate) fn over(
        config: Arc<Config>,
        store: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
        lookup: Arc<dyn Lookup>,
        backends: Backends,
        allowed: BTreeMap<String, bool>,
    ) -> Self {
        Self {
            config,
            store,
            clock,
            lookup,
            backends,
            allowed,
            request: RequestId::new(),
        }
    }

    /// The dry run: it removes nothing.
    pub async fn dry_run(&self) -> Result<Report> {
        let report = self.report().await;
        self.note_report(&report).await?;
        report
    }

    async fn note_report(&self, report: &Result<Report>) -> Result<()> {
        let outcome = match report {
            Ok(_) => Outcome::Success,
            Err(_) => Outcome::Failed,
        };
        let mut event = self.event(AuditKind::StorageCleanupReported, outcome);
        event = event.with("backend", self.scope().join(","));
        event = match report {
            Ok(report) => event.with("candidates", report.candidates.len()),
            Err(error) => event.because(error.code),
        };
        self.store.record(vec![event], self.clock.now()).await
    }

    fn event(&self, kind: AuditKind, outcome: Outcome) -> NewAuditEvent {
        NewAuditEvent::new(kind, Actor::ANONYMOUS, outcome)
            .from_request(self.request, None)
            .with("via", "command")
    }

    fn scope(&self) -> Vec<String> {
        self.config
            .backends
            .iter()
            .map(|b| b.name.clone())
            .collect()
    }

    /// The report, if it still is the one of this digest. The state can have
    /// changed since the operator read it, and then a new one is needed.
    pub async fn confirmed(&self, digest: &str) -> Result<Report> {
        let report = self.report().await;
        // Written before anything is removed: it is the request that an
        // authority names, and a store that takes no event stops here.
        self.note_report(&report).await?;
        let report = report?;
        if report.digest()? == digest {
            return Ok(report);
        }
        let error = refused(
            "The storage is not as in the report of this digest any more. Make a new report and read it.",
        );
        let event = self.event(AuditKind::StorageCleanupRemoved, Outcome::Denied);
        let event = event.because(error.code);
        self.store.record(vec![event], self.clock.now()).await?;
        Err(error)
    }

    async fn report(&self) -> Result<Report> {
        let work = async {
            let around = self.around().await?;
            let mut candidates = Vec::new();
            for user in &around.open {
                for entry in open_entries(user) {
                    candidates.push(self.judge(user, entry, &around).await?.0);
                }
            }
            Ok(Report {
                backends: self.scope(),
                candidates,
            })
        };
        tokio::time::timeout(REPORT_LIMIT, work)
            .await
            .unwrap_or_else(|_| {
                Err(Error::of(ErrorCode::StorageCleanupFailed).with("deadline", true))
            })
    }

    async fn around(&self) -> Result<Around> {
        let logins = self.store.every_login_identity().await?;
        Ok(Around {
            open: self.store.open_home_cleanups().await?,
            accounts: accounts_of(&self.config, &logins),
        })
    }

    /// Judges one entry, with the account of today where it is the one that
    /// the user had.
    async fn judge(
        &self,
        user: &DeletedUser,
        entry: &HomeCleanup,
        around: &Around,
    ) -> Result<(Candidate, Option<PosixIdentity>)> {
        let backend = self
            .config
            .backends
            .iter()
            .find(|b| b.name == entry.backend);
        let kind = backend.map(|b| b.kind);
        let mut row = Candidate {
            class: kind
                .is_some_and(is_on_this_host)
                .then_some(Class::SingleHostHome),
            backend: entry.backend.clone(),
            backend_kind: kind,
            user: user.user_id,
            user_name: user.name.clone(),
            uid: entry.uid,
            object: None,
            size: "unmeasured: the Studio does not look into homes",
            last_session: self.last_session(entry).await?,
            deleted_at: user.deleted_at,
            grace_until: entry.deadline,
            references: Vec::new(),
            action: Action::Refuse,
            why: None,
            audit: AuditKind::StorageCleanupRemoved.as_str(),
        };
        let refuse = |mut row: Candidate, why: &str| {
            row.why = Some(why.to_owned());
            Ok((row, None))
        };
        if self.store.user(user.user_id).await?.is_some() {
            return refuse(row, "The user exists.");
        }
        if row.class.is_none() {
            return refuse(row, "The backend is not configured on this host.");
        }
        let (Some(uid), Some(name)) = (entry.uid, entry.name.clone()) else {
            return refuse(
                row,
                "The Studio does not know, or no longer knows, which account the user had.",
            );
        };
        row.references = self.references(user, uid, &name, around).await?;
        let identity = match self.lookup.lookup(name.clone()).await.map(|r| r.answer) {
            Ok(LookupAnswer::Found(found)) => found,
            Ok(LookupAnswer::NotFound) => {
                return refuse(
                    row,
                    "This host has no account of that name any more, so nothing says which home was theirs.",
                );
            }
            Ok(LookupAnswer::Failed) | Err(_) => {
                return refuse(row, "The name service of this host does not answer.");
            }
        };
        if identity.uid != uid || identity.name != name {
            return refuse(
                row,
                "The account of that name has another uid now: it is another account.",
            );
        }
        row.object = Some(identity.home.clone());
        if !row.references.is_empty() {
            return refuse(row, "Something still uses the account.");
        }
        if self.clock.now() < entry.deadline {
            row.action = Action::NotYet;
            return Ok((row, None));
        }
        (row.action, row.why) = match self.allowed.get(&entry.backend) {
            Some(true) => (Action::Remove, None),
            Some(false) => (
                Action::HelperRefuses,
                Some("The policy of the helper has allow_home_removal = false.".to_owned()),
            ),
            None => (
                Action::Remove,
                Some("The helper did not say whether its policy allows it.".to_owned()),
            ),
        };
        Ok((row, Some(identity)))
    }

    /// The session as it is now, or as the tombstone has it.
    async fn last_session(&self, entry: &HomeCleanup) -> Result<Option<LastSession>> {
        let Some(mut last) = entry.last_session.clone() else {
            return Ok(None);
        };
        if last.ended_at.is_none()
            && let Some(now) = self.store.session(last.id).await?
            && !now.state.counts_towards_cap()
        {
            last.ended_at = Some(now.state_changed_at);
        }
        Ok(Some(last))
    }

    /// Who and what uses the account beside this entry: a session that has
    /// not ended, a user who has it, and another deleted user whose grace
    /// period runs. The homes of a host are one, whatever the backend.
    async fn references(
        &self,
        user: &DeletedUser,
        uid: u32,
        name: &str,
        around: &Around,
    ) -> Result<Vec<Reference>> {
        let used = self
            .store
            .account_use(user.user_id, uid, name.to_owned())
            .await?;
        let mut users: BTreeSet<UserId> = used.users.into_iter().collect();
        users.extend(around.accounts.get(name).into_iter().flatten());
        let now = self.clock.now();
        let waits = |other: &&DeletedUser| {
            other.user_id != user.user_id
                && open_entries(other).any(|e| {
                    let same = e.uid == Some(uid) || e.name.as_deref() == Some(name);
                    same && now < e.deadline
                })
        };
        let sessions = used
            .sessions
            .iter()
            .map(|id| Reference::Session(id.to_string()));
        let deleted = around.open.iter().filter(waits);
        Ok(sessions
            .chain(users.iter().map(|id| Reference::User(id.to_string())))
            .chain(deleted.map(|u| Reference::DeletedUser(u.user_id.to_string())))
            .collect())
    }

    /// Removes what the report says, one after the other. A refusal or a
    /// failure of one leaves the others as they are. A failure of the store
    /// ends all of it.
    pub async fn remove(&self, report: &Report) -> Result<Vec<Done>> {
        let mut done = Vec::with_capacity(report.candidates.len());
        for candidate in &report.candidates {
            let failure = match self.again(candidate).await {
                Ok(identity) => self.remove_one(candidate, identity).await?,
                Err(error) if error.code == ErrorCode::StoreUnavailable => return Err(error),
                Err(error) => {
                    let event = self.about(candidate, Outcome::Denied).because(error.code);
                    self.store.record(vec![event], self.clock.now()).await?;
                    Some(error)
                }
            };
            done.push(Done {
                backend: candidate.backend.clone(),
                user: candidate.user,
                object: candidate.object.clone(),
                removed: failure.is_none(),
                was_tried: candidate.action.is_tried(),
                code: failure.as_ref().map(|e| e.code),
                why: failure.map(|e| e.message),
            });
        }
        Ok(done)
    }

    /// Judges a confirmed candidate right before its removal.
    async fn again(&self, confirmed: &Candidate) -> Result<PosixIdentity> {
        if !confirmed.action.is_tried() {
            let why = confirmed.why.as_deref();
            return Err(refused(why.unwrap_or("The grace period has not passed.")));
        }
        let changed =
            || refused("Its state changed after the report. Make a new report and read it.");
        let work = async {
            let around = self.around().await?;
            let user = around.open.iter().find(|u| u.user_id == confirmed.user);
            let user = user.ok_or_else(changed)?;
            let entry = open_entries(user).find(|e| e.backend == confirmed.backend);
            let (now, identity) = self
                .judge(user, entry.ok_or_else(changed)?, &around)
                .await?;
            identity.filter(|_| now == *confirmed).ok_or_else(changed)
        };
        tokio::time::timeout(JUDGE_LIMIT, work)
            .await
            .unwrap_or_else(|_| Err(refused("It could not be judged again in time.")))
    }

    /// The one place that makes a right to remove a home.
    async fn remove_one(
        &self,
        candidate: &Candidate,
        identity: PosixIdentity,
    ) -> Result<Option<Error>> {
        let now = self.clock.now();
        let authority =
            HomeRemovalAuthority::for_deleted_user(&identity, candidate.user, self.request, now);
        let deadline = Instant::now() + REMOVAL_LIMIT;
        let removed = match self.backends.get(&candidate.backend) {
            Ok(launcher) => launcher.remove_home(identity, authority, deadline).await,
            Err(error) => Err(error),
        };
        // The helper has no access to the store, so its event is written here
        // too (DL-368).
        let helper = |kind, outcome| {
            let event = self.event(kind, outcome).about(candidate.user);
            event
                .with("backend", candidate.backend.clone())
                .with("uid", candidate.uid)
        };
        let now = self.clock.now();
        let error = match removed {
            Ok(()) => {
                let events = vec![
                    helper(AuditKind::HelperHomeRemoved, Outcome::Success),
                    self.about(candidate, Outcome::Success),
                ];
                self.store
                    .close_home_cleanup(candidate.user, candidate.backend.clone(), events, now)
                    .await?;
                return Ok(None);
            }
            Err(error) => error,
        };
        tracing::warn!(user = %candidate.user, backend = candidate.backend, %error, "a home was not removed");
        // The steps of the helper that refuse an account name themselves.
        let denied = error.code == ErrorCode::AccessDenied || error.detail.contains_key("step");
        let (first, code, outcome) = if denied {
            let kind = AuditKind::HelperHomeRemovalRefused;
            let event = helper(kind, Outcome::Denied);
            (event, ErrorCode::StorageCleanupRefused, Outcome::Denied)
        } else {
            let event = helper(AuditKind::HelperHomeRemoved, Outcome::Failed);
            (event, ErrorCode::StorageCleanupFailed, Outcome::Failed)
        };
        let events = vec![
            first.because(error.code),
            self.about(candidate, outcome).because(code),
        ];
        self.store.record(events, now).await?;
        let why = if denied {
            "The root helper refused it, and its log says why."
        } else {
            &error.message
        };
        Ok(Some(Error::new(code, format!("{why} ({})", error.code))))
    }

    /// The event of one object. A path would hold the name of the user, so
    /// it says `home` (DL-308).
    fn about(&self, candidate: &Candidate, outcome: Outcome) -> NewAuditEvent {
        let mut event = self
            .event(AuditKind::StorageCleanupRemoved, outcome)
            .about(candidate.user)
            .with("backend", candidate.backend.clone())
            .with("user", candidate.user.to_string())
            .with("grace_until", candidate.grace_until.to_string());
        if let Some(class) = candidate.class {
            event = event.with("candidate_class", class.as_str());
        }
        if let Some(uid) = candidate.uid {
            event = event.with("uid", uid);
        }
        if candidate.class == Some(Class::SingleHostHome) {
            event = event.with("object", "home");
        }
        event
    }

    /// Closes the entry of a user on a backend, for storage that the Studio
    /// is not to remove. It removes nothing.
    pub async fn dismiss(&self, user: UserId, backend: &str, digest: &str) -> Result<Candidate> {
        let report = self.confirmed(digest).await?;
        let found = report
            .candidates
            .into_iter()
            .find(|c| c.user == user && c.backend == backend);
        let Some(candidate) = found else {
            let error = refused("The report has no storage of this user on this backend.");
            let event = self.event(AuditKind::StorageCleanupRemoved, Outcome::Denied);
            let event = event.because(error.code);
            self.store.record(vec![event], self.clock.now()).await?;
            return Err(error);
        };
        let event = self
            .about(&candidate, Outcome::Success)
            .because("dismissed");
        let now = self.clock.now();
        self.store
            .close_home_cleanup(user, backend.to_owned(), vec![event], now)
            .await?;
        Ok(candidate)
    }
}

const fn is_on_this_host(kind: BackendKind) -> bool {
    matches!(kind, BackendKind::Systemd | BackendKind::Container)
}

fn open_entries(user: &DeletedUser) -> impl Iterator<Item = &HomeCleanup> {
    let open = |e: &&HomeCleanup| e.state != CleanupState::Complete;
    user.home_cleanup.iter().filter(open)
}
