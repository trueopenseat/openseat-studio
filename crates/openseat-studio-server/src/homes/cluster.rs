//! The storage that deleted users left in a cluster (HOME-04).
//!
//! A claim is found by its labels, and the store alone says whose it was: a
//! person whom the store does not know can be alive, where it was restored
//! from an older backup. A claim is removed in two steps. The Studio deletes
//! the claim and keeps the name of its volume, because no label of the volume
//! says whose it is. The operator removes the volume.

use super::{
    Act, Action, Around, Candidate, Class, Cleanup, End, REMOVAL_LIMIT, Reference, Row,
    open_entries, refused,
};
use openseat_studio_launch::kubernetes::KubernetesLauncher;
use openseat_studio_launch::{Backends, Launcher};
use openseat_studio_store::model::{CleanupMark, HomeCleanup};
use openseat_studio_types::audit::{AuditKind, Outcome};
use openseat_studio_types::config::{Homes, Kubernetes};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::identity::{LookupAnswer, PosixIdentity};
use openseat_studio_types::kubernetes::homes::{HomeClaim, VolumeState};
use openseat_studio_types::kubernetes::identity::IdentityMode;
use openseat_studio_types::kubernetes::pod;
use openseat_studio_types::launcher::{BackendKind, BoxFuture, HomeRemovalAuthority};
use openseat_studio_types::time::Timestamp;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// How long a cluster may take to list its claims. It is less than the time
/// in which one candidate is judged again.
const LIST_LIMIT: Duration = Duration::from_secs(20);
/// The uid that no account has, where the store does not know the one of the
/// user. The removal of a claim goes by the user.
const NOBODY: u32 = u32::MAX;

/// What the cleanup asks of the clusters. The name is that of a backend.
pub(crate) trait Clusters: Send + Sync {
    /// Every home claim of this installation.
    fn claims<'a>(
        &'a self,
        backend: &'a str,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<Vec<HomeClaim>>>;
    /// Whether a volume is there.
    fn volume<'a>(
        &'a self,
        backend: &'a str,
        volume: &'a str,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<VolumeState>>;
    /// Removes the claim of the user of the authority.
    fn remove<'a>(
        &'a self,
        backend: &'a str,
        identity: PosixIdentity,
        authority: HomeRemovalAuthority,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<()>>;
}

fn cluster<'a>(backends: &'a Backends, name: &str) -> Result<&'a KubernetesLauncher> {
    let found = backends.kubernetes().find(|(there, _)| *there == name);
    found
        .map(|(_, launcher)| launcher)
        .ok_or_else(|| Error::of(ErrorCode::LauncherUnavailable))
}

impl Clusters for Backends {
    fn claims<'a>(
        &'a self,
        backend: &'a str,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<Vec<HomeClaim>>> {
        Box::pin(async move { cluster(self, backend)?.home_claims(deadline).await })
    }

    fn volume<'a>(
        &'a self,
        backend: &'a str,
        volume: &'a str,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<VolumeState>> {
        Box::pin(async move { cluster(self, backend)?.volume_state(volume, deadline).await })
    }

    fn remove<'a>(
        &'a self,
        backend: &'a str,
        identity: PosixIdentity,
        authority: HomeRemovalAuthority,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let cluster = cluster(self, backend)?;
            Launcher::remove_home(cluster, identity, authority, deadline).await
        })
    }
}

/// Fills in what the cluster says of a claim.
fn describe(row: &mut Candidate, keys: &Kubernetes, claim: &HomeClaim) {
    row.object = Some(format!("{}/{}", keys.session_namespace, claim.name));
    row.volume.clone_from(&claim.volume);
    row.size = claim.capacity.as_ref().map_or_else(
        || "unmeasured: the claim has no volume".to_owned(),
        ToString::to_string,
    );
    row.size_bytes = claim
        .capacity
        .as_ref()
        .and_then(|size| size.bytes().try_into().ok());
    let mut pods = claim.pods.clone();
    pods.sort();
    row.references.extend(pods.into_iter().map(Reference::Pod));
}

/// What holds a claim, in words.
fn in_use(references: &[Reference]) -> String {
    let each = references.iter().map(|reference| match reference {
        Reference::Session(id) => format!("the session {id}"),
        Reference::Pod(name) => format!("the pod {name}"),
        Reference::User(id) | Reference::DeletedUser(id) => format!("the user {id}"),
    });
    format!("It is in use by {}.", each.collect::<Vec<_>>().join(", "))
}

impl Cleanup {
    /// The claims of the clusters, which are asked at the same time.
    pub(super) async fn claims(
        &self,
        only: Option<&str>,
    ) -> BTreeMap<String, Option<Vec<HomeClaim>>> {
        let deadline = Instant::now() + LIST_LIMIT;
        let backends = self.config.backends.iter().filter(|backend| {
            backend.kubernetes.is_some() && only.is_none_or(|only| only == backend.name)
        });
        let asked = backends.map(|backend| async move {
            let name = backend.name.clone();
            let found = self.clusters.claims(&name, deadline).await;
            let found = found.inspect_err(|error| {
                tracing::warn!(backend = name, %error, "a cluster does not list its home claims");
            });
            (name, found.ok())
        });
        let found = futures_util::future::join_all(asked).await;
        found.into_iter().collect()
    }

    fn keys_of(&self, backend: &str) -> Option<&Kubernetes> {
        let mut all = self.config.backends.iter();
        all.find(|b| b.name == backend)?.kubernetes.as_ref()
    }

    /// Judges the entry of a deleted user on a cluster.
    pub(super) async fn in_cluster(
        &self,
        mut row: Candidate,
        entry: &HomeCleanup,
        keys: &Kubernetes,
        around: &Around,
    ) -> Result<Row> {
        let is_shared = matches!(keys.homes, Homes::Directory { .. });
        row.class = Some(match &entry.volume {
            Some(_) => Class::ReleasedVolume,
            None if is_shared => Class::DirectoryHome,
            None => Class::AllocatedClaim,
        });
        // The ids of a cluster say nothing about the accounts of other
        // backends, so a name is none of the questions. Nobody has an empty one.
        let uid = entry.uid.unwrap_or(NOBODY);
        let used = self.store.account_use(row.user, uid, String::new()).await?;
        let sessions = used.sessions.iter().map(ToString::to_string);
        row.references = sessions.map(Reference::Session).collect();
        let Some(Some(claims)) = around.claims.get(&entry.backend) else {
            return Ok(row.refused("The cluster does not answer."));
        };
        if let Some(claim) = claims.iter().find(|claim| claim.user == row.user) {
            row.class = Some(Class::AllocatedClaim);
            describe(&mut row, keys, claim);
            if is_shared {
                return Ok(row.refused(
                    "The backend is in directory mode now, and the Studio removes no claim there.",
                ));
            }
            if entry.volume.is_some() && entry.volume != claim.volume {
                return Ok(row.refused(
                    "An earlier claim of this user had another volume. Remove both yourself, and dismiss the entry.",
                ));
            }
        } else if let Some(volume) = &entry.volume {
            row.object = Some(volume.clone());
            "unmeasured: the Studio does not read volumes".clone_into(&mut row.size);
        } else if let Homes::Directory { claim, .. } = &keys.homes {
            let place = format!("{}/{claim}", keys.session_namespace);
            return self.directory_home(row, entry, &place).await;
        } else {
            return Ok(row.refused("The cluster has no home claim of this user."));
        }
        if !row.references.is_empty() {
            let why = in_use(&row.references);
            return Ok(row.refused(&why));
        }
        if self.clock.now() < entry.deadline {
            row.action = Action::NotYet;
            return Ok((row, None));
        }
        let Some(volume) = entry
            .volume
            .clone()
            .filter(|_| row.class == Some(Class::ReleasedVolume))
        else {
            row.action = Action::Remove;
            let grace_until = entry.deadline;
            return Ok((row, Some(Act::Claim { grace_until })));
        };
        // Whether it is there is no part of the report: the digest has to hold
        // after the operator has removed it.
        row.action = Action::OperatorRemoves;
        row.why = Some(
            "Remove this volume with your own rights before you confirm. Where the Studio may not \
             read volumes, the confirmation alone closes the entry."
                .to_owned(),
        );
        Ok((row, Some(Act::Volume(volume))))
    }

    /// Judges a home on the shared storage, where the Studio has nothing of
    /// its own. It is one that nobody has any more once the directory service
    /// does not know the account.
    async fn directory_home(
        &self,
        mut row: Candidate,
        entry: &HomeCleanup,
        place: &str,
    ) -> Result<Row> {
        let (Some(uid), Some(name)) = (entry.uid, entry.name.clone()) else {
            return Ok(row.refused(
                "The Studio does not know, or no longer knows, which account the user had.",
            ));
        };
        row.object = Some(format!("{place}:/{name}"));
        if !row.references.is_empty() {
            let why = in_use(&row.references);
            return Ok(row.refused(&why));
        }
        match self.lookup.lookup(name).await.map(|found| found.answer) {
            Ok(LookupAnswer::NotFound) => {}
            Ok(LookupAnswer::Found(found)) if found.uid == uid => {
                return Ok(row.refused("The directory still has the account."));
            }
            Ok(LookupAnswer::Found(_)) => {
                return Ok(row.refused(
                    "The account of that name has another uid now, so the home can be that of somebody else.",
                ));
            }
            Ok(LookupAnswer::Failed) | Err(_) => {
                return Ok(row.refused("The name service does not answer."));
            }
        }
        if self.clock.now() < entry.deadline {
            row.action = Action::NotYet;
            return Ok((row, None));
        }
        row.action = Action::DetachAndReport;
        // The name service is asked for names alone. An account that was given
        // another name keeps its uid and its data, and only the operator sees it.
        row.why = Some(format!(
            "Only you delete data on the shared storage. An account can have another name now: \
             make sure first that nobody has the uid {uid}."
        ));
        Ok((row, Some(Act::DirectoryHome)))
    }

    /// Judges a claim that no open entry is about: that of a user who is
    /// there, one that was dismissed, one of a deleted user whose claim the
    /// deletion did not know of, or one of somebody unknown.
    pub(super) async fn without_entry(
        &self,
        backend: &str,
        claim: &HomeClaim,
        around: &Around,
    ) -> Result<Option<Row>> {
        let Some(keys) = self.keys_of(backend) else {
            return Ok(None);
        };
        let open = around.open.iter().find(|user| user.user_id == claim.user);
        if open.is_some_and(|user| open_entries(user).any(|e| e.backend == backend))
            || self.store.user(claim.user).await?.is_some()
        {
            return Ok(None);
        }
        let mut row = Candidate {
            class: Some(Class::NoDeletionRecord),
            backend: backend.to_owned(),
            backend_kind: Some(BackendKind::Kubernetes),
            user: claim.user,
            user_name: None,
            uid: None,
            object: None,
            volume: None,
            size: String::new(),
            size_bytes: None,
            last_session: None,
            deleted_at: None,
            grace_until: None,
            references: Vec::new(),
            action: Action::ReportOnly,
            why: None,
            audit: AuditKind::StorageCleanupRemoved.as_str(),
        };
        let Some(user) = self.store.deleted_user(claim.user).await? else {
            describe(&mut row, keys, claim);
            row.why = Some(
                "The store knows neither this user nor their deletion. A restore can bring such \
                 an older state. It can be the home of a live person."
                    .to_owned(),
            );
            return Ok(Some((row, None)));
        };
        if user.home_cleanup.iter().any(|e| e.backend == backend) {
            return Ok(None);
        }
        let entry = HomeCleanup {
            backend: backend.to_owned(),
            state: openseat_studio_store::model::CleanupState::Pending,
            deadline: user.deleted_at.plus(keys.home_cleanup_grace_period.std()),
            volume: None,
            last_session: None,
            uid: user.allocated_uid,
            name: None,
            home_is_gone: false,
        };
        row.user_name = user.name;
        row.uid = entry.uid;
        row.deleted_at = Some(user.deleted_at);
        row.grace_until = Some(entry.deadline);
        self.in_cluster(row, &entry, keys, around).await.map(Some)
    }

    /// Writes the volume of a claim into the entry, which it makes where there
    /// is none.
    pub(super) async fn expect_claim(
        &self,
        candidate: &Candidate,
        deadline: Timestamp,
    ) -> Result<()> {
        let volume = candidate.volume.clone();
        let mark = CleanupMark::Claim { volume, deadline };
        let (user, backend) = (candidate.user, candidate.backend.clone());
        self.store
            .mark_home_cleanup(user, backend, mark, vec![], self.clock.now())
            .await
    }

    /// Removes a claim. Its volume is in the store before, so that a cut at
    /// any point loses nothing.
    pub(super) async fn remove_claim(
        &self,
        candidate: &Candidate,
        grace_until: Timestamp,
    ) -> Result<End> {
        match self.expect_claim(candidate, grace_until).await {
            Err(error) if error.code == ErrorCode::StorageCleanupRefused => {
                return self.kept(candidate, error).await;
            }
            noted => noted?,
        }
        let identity = PosixIdentity {
            uid: candidate.uid.unwrap_or(NOBODY),
            gid: candidate.uid.unwrap_or(NOBODY),
            groups: Vec::new(),
            name: candidate.user_name.clone().unwrap_or_default(),
            home: pod::home(IdentityMode::Allocated, ""),
            shell: "/bin/sh".into(),
        };
        let authority = self.authority(&identity, candidate.user);
        let deadline = Instant::now() + REMOVAL_LIMIT;
        let removed = self
            .clusters
            .remove(&candidate.backend, identity, authority, deadline)
            .await;
        if let Err(error) = removed {
            tracing::warn!(user = %candidate.user, backend = candidate.backend, %error, "a home claim was not removed");
            let error = match error.code {
                ErrorCode::StorageCleanupRefused | ErrorCode::StorageCleanupFailed => error,
                code => Error::new(
                    ErrorCode::StorageCleanupFailed,
                    format!("{} ({code})", error.message),
                ),
            };
            return self.kept(candidate, error).await;
        }
        let event = self.about(candidate, Outcome::Success);
        let Some(volume) = &candidate.volume else {
            self.close(candidate, vec![event]).await?;
            return Ok(End::Gone(None));
        };
        self.write(event).await?;
        Ok(End::Gone(Some(format!(
            "Its data is still on the volume {volume}. Remove that with your own rights, then make a new report and confirm it."
        ))))
    }

    /// The operator says that a volume is gone, and the Studio looks where it
    /// may.
    pub(super) async fn confirm_volume(&self, candidate: &Candidate, volume: &str) -> Result<End> {
        let deadline = Instant::now() + REMOVAL_LIMIT;
        let seen = self
            .clusters
            .volume(&candidate.backend, volume, deadline)
            .await;
        let is_verified = match seen {
            Ok(VolumeState::Gone) => true,
            Ok(VolumeState::NotPermitted) => false,
            Ok(VolumeState::Present) => {
                let error = refused(
                    "The volume is still there. Remove it with your own rights, and confirm again.",
                );
                return self.kept(candidate, error).await;
            }
            Err(error) => {
                let text = format!("{} ({})", error.message, error.code);
                let error = Error::new(ErrorCode::StorageCleanupFailed, text);
                return self.kept(candidate, error).await;
            }
        };
        let event = self.about(candidate, Outcome::Success);
        self.close(candidate, vec![event.with("verified", is_verified)])
            .await?;
        let note = (!is_verified).then(|| {
            "The Studio has no right to read volumes, so it took your word for it.".to_owned()
        });
        Ok(End::Gone(note))
    }
}
