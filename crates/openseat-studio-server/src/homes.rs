//! The cleanup of the storage of deleted users (HOME-04, STOR-04).
//!
//! It is the only path of the Studio that removes a home, and only a command
//! of the server host leads here. Nothing goes by itself: a report comes
//! first and removes nothing, the operator confirms the digest of that very
//! report, and each object is judged once more right before it goes.
//!
//! What stands on the host is not trusted to belong to the person of a name:
//! the account has to have the name and the uid that the deleted user had,
//! and nobody else may use it. The root helper judges the account and the
//! directory again (HLPR-04). What a cluster has is in [`cluster`], and the
//! container storage of a person in [`containers`].

mod cluster;
mod containers;

pub(crate) use cluster::Clusters;

use openseat_studio_auth::identity::{Lookup, accounts_of};
use openseat_studio_launch::Backends;
use openseat_studio_launch::systemd::HelperClient;
use openseat_studio_store::Store;
use openseat_studio_store::model::{
    CleanupMark, CleanupState, DeletedUser, HomeCleanup, LastSession,
};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::helper::CheckHost;
use openseat_studio_types::id::{RequestId, UserId};
use openseat_studio_types::identity::{LookupAnswer, PosixIdentity};
use openseat_studio_types::kubernetes::homes::HomeClaim;
use openseat_studio_types::launcher::{BackendKind, HomeRemovalAuthority};
use openseat_studio_types::names::CONTAINER_STORAGE_ROOT;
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

/// The kind of storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// The home of the account on this host. The `systemd` and `container`
    /// backends of a host share it.
    SingleHostHome,
    /// The images and layers of the person on this host. Only the operator
    /// removes them (CNTR-03).
    ContainerStorage,
    /// The claim with the home of one user in a cluster.
    AllocatedClaim,
    /// The volume that a removed claim left.
    ReleasedVolume,
    /// A directory on the shared storage of the operator.
    DirectoryHome,
    /// Storage of somebody of whom the store knows nothing, for a
    /// restore can bring an older state. It can be the home of a live person.
    NoDeletionRecord,
}

impl Class {
    /// The word of the report and of the events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleHostHome => "single_host_home",
            Self::ContainerStorage => "container_storage",
            Self::AllocatedClaim => "allocated_claim",
            Self::ReleasedVolume => "released_volume",
            Self::DirectoryHome => "directory_home",
            Self::NoDeletionRecord => "no_deletion_record",
        }
    }
}

/// What a confirmation does with a candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// The object is removed.
    Remove,
    /// The helper is asked and refuses, as its policy says.
    HelperRefuses,
    /// The operator removes the object, and the confirmation closes the entry.
    OperatorRemoves,
    /// The Studio has nothing of its own there, says so, and the data stays.
    DetachAndReport,
    /// Nothing, whoever confirms it.
    ReportOnly,
    /// Nothing before the grace period has passed.
    NotYet,
    /// Nothing, for the reason beside it.
    Refuse,
}

impl Action {
    /// Whether the Studio tries to remove something.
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
            Self::OperatorRemoves => "operator_removes",
            Self::DetachAndReport => "detach_and_report",
            Self::ReportOnly => "report_only",
            Self::NotYet => "not_yet",
            Self::Refuse => "refuse",
        }
    }
}

/// Something that still uses the storage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Reference {
    Session(String),
    User(String),
    DeletedUser(String),
    Pod(String),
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
    /// The path of a home or a storage, `NAMESPACE/CLAIM`, or the name of a
    /// volume. Absent where nothing says which object it is.
    pub object: Option<String>,
    /// The volume behind a claim.
    pub volume: Option<String>,
    /// The size of a claim, or that it was not measured and why.
    pub size: String,
    /// The same as a number.
    pub size_bytes: Option<u64>,
    /// The last session, and when it ended.
    pub last_session: Option<LastSession>,
    /// When the user was deleted, where that is known.
    pub deleted_at: Option<Timestamp>,
    /// When the grace period ends.
    pub grace_until: Option<Timestamp>,
    /// What still uses the storage.
    pub references: Vec<Reference>,
    /// What a confirmation does.
    pub action: Action,
    /// Why, where it is more than the action says.
    pub why: Option<String>,
    /// The kind of the event of a removal.
    pub audit: &'static str,
}

impl Candidate {
    /// A row that says why nothing is done with it.
    fn refused(mut self, why: &str) -> Row {
        self.action = Action::Refuse;
        self.why = Some(why.to_owned());
        (self, None)
    }
}

/// What a confirmation carries out, with what it needs for that.
enum Act {
    HostHome(PosixIdentity),
    ContainerStorage {
        path: PathBuf,
        uid: u32,
        /// It is the last thing that the entry is open for.
        is_last: bool,
    },
    Claim {
        grace_until: Timestamp,
    },
    Volume(String),
    DirectoryHome,
}

/// A candidate, and what a confirmation does where it does anything.
type Row = (Candidate, Option<Act>);

/// How the confirmation of one candidate ended.
enum End {
    /// The object is gone. The text says what is left to know.
    Gone(Option<String>),
    /// Nothing of the Studio is there, and the data stays.
    Detached,
    /// It is still there.
    Kept(Error),
}

/// The whole report. It has no time of its own, so that the same state gives
/// the same digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    /// The backends that it covers: all.
    pub backends: Vec<String>,
    /// Those of them that did not answer, so that storage without a record
    /// can be missing here.
    pub not_seen: Vec<String>,
    /// What every open entry of a deleted user is about, and the storage
    /// without a record.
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
    pub object: Option<String>,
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
    /// The clusters among the backends.
    pub(crate) clusters: Arc<dyn Clusters>,
    /// Where each person of this host has a container storage.
    pub(crate) storage_root: PathBuf,
    /// Names every event of this command.
    request: RequestId,
}

/// What a judgement looks at beside the candidate itself.
struct Around {
    open: Vec<DeletedUser>,
    /// The users that have an account by the rules of today.
    accounts: BTreeMap<String, BTreeSet<UserId>>,
    /// The home claims of each cluster, and none where it did not answer.
    claims: BTreeMap<String, Option<Vec<HomeClaim>>>,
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
            clusters: Arc::new(backends.clone()),
            backends,
            allowed,
            storage_root: CONTAINER_STORAGE_ROOT.into(),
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
            let around = self.around(None).await?;
            let rows = self.rows(&around, None).await?;
            let silent = around.claims.iter().filter(|(_, seen)| seen.is_none());
            Ok(Report {
                backends: self.scope(),
                not_seen: silent.map(|(backend, _)| backend.clone()).collect(),
                candidates: rows.into_iter().map(|(row, _)| row).collect(),
            })
        };
        tokio::time::timeout(REPORT_LIMIT, work)
            .await
            .unwrap_or_else(|_| {
                Err(Error::of(ErrorCode::StorageCleanupFailed).with("deadline", true))
            })
    }

    /// `only` is the one backend that matters, and none means all.
    async fn around(&self, only: Option<&str>) -> Result<Around> {
        let logins = self.store.every_login_identity().await?;
        Ok(Around {
            // The claims come first: whoever is deleted after this look is in
            // the store when it is asked, and nobody is taken for unknown.
            claims: self.claims(only).await,
            open: self.store.open_home_cleanups().await?,
            accounts: accounts_of(&self.config, &logins),
        })
    }

    /// Judges everything, or what one user has on one backend.
    async fn rows(&self, around: &Around, only: Option<(UserId, &str)>) -> Result<Vec<Row>> {
        let is_wanted = |user, backend: &str| only.is_none_or(|o| o == (user, backend));
        let mut rows = Vec::new();
        for user in &around.open {
            for entry in open_entries(user) {
                if is_wanted(user.user_id, &entry.backend) {
                    rows.extend(self.judge(user, entry, around).await?);
                }
            }
        }
        for (backend, claims) in &around.claims {
            for claim in claims.iter().flatten() {
                if is_wanted(claim.user, backend) {
                    rows.extend(self.without_entry(backend, claim, around).await?);
                }
            }
        }
        Ok(rows)
    }

    /// Judges what one entry is about.
    async fn judge(
        &self,
        user: &DeletedUser,
        entry: &HomeCleanup,
        around: &Around,
    ) -> Result<Vec<Row>> {
        let backend = self
            .config
            .backends
            .iter()
            .find(|b| b.name == entry.backend);
        let kind = backend.map(|b| b.kind);
        let row = Candidate {
            class: kind
                .is_some_and(is_on_this_host)
                .then_some(Class::SingleHostHome),
            backend: entry.backend.clone(),
            backend_kind: kind,
            user: user.user_id,
            user_name: user.name.clone(),
            uid: entry.uid,
            object: None,
            volume: None,
            size: "unmeasured: the Studio does not look into homes".to_owned(),
            size_bytes: None,
            last_session: self.last_session(entry).await?,
            deleted_at: Some(user.deleted_at),
            grace_until: Some(entry.deadline),
            references: Vec::new(),
            action: Action::Refuse,
            why: None,
            audit: AuditKind::StorageCleanupRemoved.as_str(),
        };
        if self.store.user(user.user_id).await?.is_some() {
            return Ok(vec![row.refused("The user exists.")]);
        }
        let Some(backend) = backend else {
            return Ok(vec![
                row.refused("The backend is not configured on this host."),
            ]);
        };
        if let Some(keys) = &backend.kubernetes {
            return Ok(vec![self.in_cluster(row, entry, keys, around).await?]);
        }
        if row.class.is_none() {
            return Ok(vec![row.refused(
                "The Studio removes no home of this backend. Remove it yourself, and dismiss the entry.",
            )]);
        }
        let mut rows = Vec::new();
        if !entry.home_is_gone {
            rows.push(self.host_home(row.clone(), user, entry, around).await?);
        }
        if backend.kind == BackendKind::Container {
            rows.extend(self.container_storage(row, user, entry, around).await?);
        }
        Ok(rows)
    }

    /// Judges a home on this host, with the account of today where it is the
    /// one that the user had.
    async fn host_home(
        &self,
        mut row: Candidate,
        user: &DeletedUser,
        entry: &HomeCleanup,
        around: &Around,
    ) -> Result<Row> {
        let (Some(uid), Some(name)) = (entry.uid, entry.name.clone()) else {
            return Ok(row.refused(
                "The Studio does not know, or no longer knows, which account the user had.",
            ));
        };
        row.references = self.references(user, uid, &name, around).await?;
        let identity = match self.lookup.lookup(name.clone()).await.map(|r| r.answer) {
            Ok(LookupAnswer::Found(found)) => found,
            Ok(LookupAnswer::NotFound) => {
                return Ok(row.refused(
                    "This host has no account of that name any more, so nothing says which home was theirs.",
                ));
            }
            Ok(LookupAnswer::Failed) | Err(_) => {
                return Ok(row.refused("The name service of this host does not answer."));
            }
        };
        if identity.uid != uid || identity.name != name {
            return Ok(
                row.refused("The account of that name has another uid now: it is another account.")
            );
        }
        row.object = Some(identity.home.display().to_string());
        if !row.references.is_empty() {
            return Ok(row.refused("Something still uses the account."));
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
        Ok((row, Some(Act::HostHome(identity))))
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

    /// Does what the report says, one after the other. A refusal or a failure
    /// of one leaves the others as they are. A failure of the store ends all
    /// of it.
    pub async fn remove(&self, report: &Report) -> Result<Vec<Done>> {
        let mut done = Vec::with_capacity(report.candidates.len());
        for candidate in &report.candidates {
            let end = match self.again(candidate).await {
                Ok(act) => self.carry_out(candidate, act).await?,
                Err(error) if error.code == ErrorCode::StoreUnavailable => return Err(error),
                Err(error) => self.kept(candidate, error).await?,
            };
            let (removed, code, why) = match end {
                End::Gone(note) => (true, None, note),
                End::Detached => (false, None, Some(DETACHED.to_owned())),
                End::Kept(error) => (false, Some(error.code), Some(error.message)),
            };
            done.push(Done {
                backend: candidate.backend.clone(),
                user: candidate.user,
                object: candidate.object.clone(),
                removed,
                was_tried: candidate.action.is_tried(),
                code,
                why,
            });
        }
        Ok(done)
    }

    /// Judges a confirmed candidate right before something is done with it.
    async fn again(&self, confirmed: &Candidate) -> Result<Act> {
        if matches!(
            confirmed.action,
            Action::NotYet | Action::Refuse | Action::ReportOnly
        ) {
            let why = confirmed.why.as_deref();
            return Err(refused(why.unwrap_or("The grace period has not passed.")));
        }
        let work = async {
            let backend = confirmed.backend.as_str();
            let around = self.around(Some(backend)).await?;
            let rows = self.rows(&around, Some((confirmed.user, backend))).await?;
            let now = rows
                .into_iter()
                .find(|(now, _)| now.class == confirmed.class);
            let why = match now {
                Some((now, Some(act))) if now == *confirmed => return Ok(act),
                Some((now, _)) => now.why.map(|why| format!(" {why}")),
                None => None,
            };
            Err(refused(&format!(
                "Its state changed after the report.{} Make a new report and read it.",
                why.unwrap_or_default()
            )))
        };
        tokio::time::timeout(JUDGE_LIMIT, work)
            .await
            .unwrap_or_else(|_| Err(refused("It could not be judged again in time.")))
    }

    async fn carry_out(&self, candidate: &Candidate, act: Act) -> Result<End> {
        match act {
            Act::HostHome(identity) => self.remove_host_home(candidate, identity).await,
            Act::ContainerStorage { path, uid, is_last } => {
                self.confirm_storage(candidate, &path, uid, is_last).await
            }
            Act::Claim { grace_until } => self.remove_claim(candidate, grace_until).await,
            Act::Volume(volume) => self.confirm_volume(candidate, &volume).await,
            Act::DirectoryHome => {
                // The entry stays open: only its dismissal says that the
                // operator has seen to the data.
                let event = self.about(candidate, Outcome::Success);
                self.write(event.because(Action::DetachAndReport.as_str()))
                    .await?;
                Ok(End::Detached)
            }
        }
    }

    async fn write(&self, event: NewAuditEvent) -> Result<()> {
        self.store.record(vec![event], self.clock.now()).await
    }

    /// Records that an object stays, as a refusal or as a failure by the code.
    async fn kept(&self, candidate: &Candidate, error: Error) -> Result<End> {
        let outcome = if error.code == ErrorCode::StorageCleanupRefused {
            Outcome::Denied
        } else {
            Outcome::Failed
        };
        self.write(self.about(candidate, outcome).because(error.code))
            .await?;
        Ok(End::Kept(error))
    }

    /// Closes the entry of a candidate that is gone.
    async fn close(&self, candidate: &Candidate, events: Vec<NewAuditEvent>) -> Result<()> {
        let (user, backend) = (candidate.user, candidate.backend.clone());
        self.store
            .close_home_cleanup(user, backend, events, self.clock.now())
            .await
    }

    /// The one place that makes a right to remove a home.
    fn authority(&self, identity: &PosixIdentity, user: UserId) -> HomeRemovalAuthority {
        let now = self.clock.now();
        HomeRemovalAuthority::for_deleted_user(identity, user, self.request, now)
    }

    async fn remove_host_home(
        &self,
        candidate: &Candidate,
        identity: PosixIdentity,
    ) -> Result<End> {
        let (name, uid) = (identity.name.clone(), identity.uid);
        let authority = self.authority(&identity, candidate.user);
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
                let is_container = candidate.backend_kind == Some(BackendKind::Container);
                if !is_container || !self.may_have_storage(&name, uid).await {
                    self.close(candidate, events).await?;
                    return Ok(End::Gone(None));
                }
                let (user, backend) = (candidate.user, candidate.backend.clone());
                self.store
                    .mark_home_cleanup(user, backend, CleanupMark::HomeGone, events, now)
                    .await?;
                let note = "The container storage is an entry of its own.";
                return Ok(End::Gone(Some(note.to_owned())));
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
        let text = format!("{why} ({})", error.code);
        Ok(End::Kept(Error::new(code, text)))
    }

    /// The event of one object. A path would hold the name of the user, so
    /// a word stands for it (DL-308).
    fn about(&self, candidate: &Candidate, outcome: Outcome) -> NewAuditEvent {
        let mut event = self
            .event(AuditKind::StorageCleanupRemoved, outcome)
            .with("backend", candidate.backend.clone())
            .with("user", candidate.user.to_string());
        if candidate.class != Some(Class::NoDeletionRecord) {
            event = event.about(candidate.user);
        }
        if let Some(grace_until) = candidate.grace_until {
            event = event.with("grace_until", grace_until.to_string());
        }
        if let Some(class) = candidate.class {
            event = event.with("candidate_class", class.as_str());
        }
        if let Some(uid) = candidate.uid {
            event = event.with("uid", uid);
        }
        if let Some(size) = candidate.size_bytes {
            event = event.with("size", size);
        }
        let object = match candidate.class {
            Some(Class::SingleHostHome | Class::DirectoryHome) => Some("home".to_owned()),
            Some(Class::ContainerStorage) => Some("container storage".to_owned()),
            _ => candidate.object.clone(),
        };
        match object {
            Some(object) => event.with("object", object),
            None => event,
        }
    }

    /// Closes the entry of a user on a backend, for storage that the Studio
    /// is not to remove. It removes nothing.
    pub async fn dismiss(&self, user: UserId, backend: &str, digest: &str) -> Result<Candidate> {
        let report = self.confirmed(digest).await?;
        let found = report.candidates.into_iter().find(|c| {
            c.user == user && c.backend == backend && c.class != Some(Class::NoDeletionRecord)
        });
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
        if let (Some(Class::AllocatedClaim), Some(deadline)) =
            (candidate.class, candidate.grace_until)
        {
            self.expect_claim(&candidate, deadline).await?;
        }
        self.close(&candidate, vec![event]).await?;
        Ok(candidate)
    }
}

/// What the operator has to know of data that the Studio does not touch.
const DETACHED: &str = "The Studio has nothing of its own there. The data stays on the shared \
                        storage: delete it there yourself, and dismiss the entry.";

const fn is_on_this_host(kind: BackendKind) -> bool {
    matches!(kind, BackendKind::Systemd | BackendKind::Container)
}

fn open_entries(user: &DeletedUser) -> impl Iterator<Item = &HomeCleanup> {
    let open = |e: &&HomeCleanup| e.state != CleanupState::Complete;
    user.home_cleanup.iter().filter(open)
}
