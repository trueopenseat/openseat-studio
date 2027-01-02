//! The home claims: one for each person in allocated mode, and the one of
//! the operator in directory mode (HOME-02 to HOME-04).
//!
//! The Studio judges the objects alone. What is in a volume, `init-pod` sees.
//! Whose a claim is, its two labels say together with its name. A claim that
//! lacks one of the three is somebody else's, and nothing here touches it.
//!
//! No timer, no owner reference and no job removes a claim: [`remove`] does,
//! for the operator who confirmed it, and it takes off no finalizer.

use super::{KubernetesLauncher, StoredEvidence, client};
use crate::*;
use k8s_openapi::api::core::v1::{
    PersistentVolume, PersistentVolumeClaim, PersistentVolumeClaimSpec, Pod,
    VolumeResourceRequirements,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity as Amount;
use kube::api::{
    Api, DeleteParams, ListParams, ObjectMeta, Patch, PatchParams, PostParams, Preconditions,
};
use kube::core::Status;
use openseat_studio_types::config::{Homes, Kubernetes};
use openseat_studio_types::id::UserId;
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::kubernetes::homes::{HomeClaim, KeptHome, VolumeState};
use openseat_studio_types::kubernetes::names::{LABEL_USER, home_claim, is_object_name};
use openseat_studio_types::kubernetes::pod;
use openseat_studio_types::kubernetes::quantity::Quantity;
use openseat_studio_types::names::LABEL_INSTALLATION;
use serde_json::json;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// The access mode of a home claim. `ReadWriteOncePod` would also keep out
/// the pods with which an operator makes a backup.
const ACCESS: &str = "ReadWriteOnce";
/// How many objects one answer has. A long answer is not taken as a whole.
const PAGE: u32 = 100;
/// The key of the size in the requests and in the capacity of a claim.
const STORAGE: &str = "storage";
/// The first and the longest pause between two looks at a claim that goes.
const PAUSE: (Duration, Duration) = (Duration::from_millis(100), Duration::from_secs(3));

/// Step 7 of the refusal order: the claim is there, or is made in allocated
/// mode. The directory in it is a matter of `init-pod`.
pub(super) async fn prepare(
    launcher: &KubernetesLauncher,
    owner: UserId,
    identity: &PosixIdentity,
    home: &HomeSpec,
    deadline: Instant,
) -> Result<HomeReady> {
    // The one kind that there is. Another one has to be thought about here.
    let HomeSpec::User = home;
    let claims = Claims::of(launcher, deadline).await?;
    let created_by = match &launcher.config().homes {
        Homes::Allocated {
            storage_class,
            claim_size,
        } => claims.prepare(owner, storage_class, claim_size).await?,
        Homes::Directory { claim, .. } => claims.require_shared(claim).await?,
    };
    Ok(HomeReady {
        path: pod::home(launcher.config().identity_mode(), &identity.name),
        created_by,
    })
}

/// The home claims with the labels of this installation.
pub(super) async fn list(
    launcher: &KubernetesLauncher,
    deadline: Instant,
) -> Result<Vec<HomeClaim>> {
    Claims::of(launcher, deadline).await?.list().await
}

/// Deletes the claim of a deleted user, which no pod may name. In directory
/// mode nothing is removed, whoever asks.
pub(super) async fn remove(
    launcher: &KubernetesLauncher,
    authority: &HomeRemovalAuthority,
    deadline: Instant,
) -> Result<()> {
    if matches!(launcher.config().homes, Homes::Directory { .. }) {
        return Err(refused(
            "The homes of this backend are on storage of the operator, who alone deletes there.",
        ));
    }
    let claims = Claims::of(launcher, deadline).await?;
    claims.remove(authority.owner()).await
}

/// Looks for a volume by its name.
pub(super) async fn volume_state(
    launcher: &KubernetesLauncher,
    volume: &str,
    deadline: Instant,
) -> Result<VolumeState> {
    Claims::of(launcher, deadline).await?.volume(volume).await
}

/// The claims of one session namespace, until a deadline.
struct Claims {
    client: kube::Client,
    namespace: String,
    installation: InstallationId,
    deadline: Instant,
    backend: String,
    /// What the server knows of the homes that were made.
    kept: Arc<dyn StoredEvidence>,
}

impl Claims {
    async fn of(launcher: &KubernetesLauncher, deadline: Instant) -> Result<Self> {
        let Kubernetes {
            session_namespace, ..
        } = launcher.config();
        Ok(Self {
            client: client::connect(launcher, deadline).await?,
            namespace: session_namespace.clone(),
            installation: launcher.settings.installation,
            deadline,
            backend: launcher.name().to_owned(),
            kept: launcher.settings.evidence.clone(),
        })
    }

    fn api(&self) -> Api<PersistentVolumeClaim> {
        Api::namespaced(self.client.clone(), &self.namespace)
    }

    /// The answer of the cluster, or that there was none in time.
    async fn ask<T>(&self, question: impl Future<Output = kube::Result<T>>) -> kube::Result<T> {
        within(self.deadline, question).await
    }

    async fn get(&self, name: &str) -> kube::Result<Option<PersistentVolumeClaim>> {
        self.ask(self.api().get_opt(name)).await
    }

    /// An answer that did not come, or that is no answer to the question.
    fn unavailable(&self, error: kube::Error) -> Error {
        client::unavailable(&self.backend, &error, ErrorCode::LauncherUnavailable)
    }

    /// The claim of a person, made where there never was one.
    async fn prepare(&self, owner: UserId, class: &str, size: &Quantity) -> Result<HomeCreator> {
        let name = home_claim(owner);
        if let Some(there) = self.get(&name).await.map_err(|e| self.unavailable(e))? {
            return self.take(&there, owner, size).await;
        }
        if let Some(kept) = self.kept.home(&self.backend, owner).await? {
            return Err(missed(&name, &kept));
        }
        let new = self.new_claim(owner, class, size);
        let made = self
            .ask(self.api().create(&PostParams::default(), &new))
            .await;
        let made = match made {
            Ok(made) => made,
            // Another start was faster. Its claim is judged as every other.
            Err(e) if client::is_taken(&e) => {
                let there = self.get(&name).await.map_err(|e| self.unavailable(e))?;
                let there = there.ok_or_else(|| unusable(&name, "went away while it was made"))?;
                return self.take(&there, owner, size).await;
            }
            Err(e) => {
                let Some(why) = client::refusal(&e) else {
                    return Err(self.unavailable(e));
                };
                // There was no home yet, so none is missing.
                let what = if client::has_no_room(&e) {
                    "has no room for"
                } else {
                    "refuses"
                };
                let text = format!("The cluster {what} the home claim {name}: {why}");
                return Err(Error::new(ErrorCode::LauncherStartFailed, text)
                    .with("backend", self.backend.as_str())
                    .with("claim", name));
            }
        };
        // An admission webhook can have changed it.
        self.judge(&made, owner)?;
        self.keep(&made, owner).await?;
        tracing::info!(claim = name, user = %owner, "made a home claim");
        Ok(HomeCreator::Launcher)
    }

    /// Has the server know that the person has this home. A start that ends
    /// before this leaves the claim, and the next one comes here with it.
    async fn keep(&self, claim: &PersistentVolumeClaim, owner: UserId) -> Result<()> {
        let volume = claim.spec.as_ref().and_then(|s| s.volume_name.clone());
        let home = KeptHome {
            claim: claim.metadata.uid.clone().unwrap_or_default(),
            volume: volume.filter(|name| !name.is_empty()),
        };
        let known = self.kept.home(&self.backend, owner).await?;
        if known.as_ref() == Some(&home) {
            return Ok(());
        }
        if let Some(known) = known.filter(|known| known.claim != home.claim) {
            let name = claim.metadata.name.as_deref().unwrap_or_default();
            tracing::warn!(claim = name, volume = ?home.volume, before = ?known.volume,
                "somebody made a home claim again");
        }
        self.kept.keep_home(&self.backend, owner, home).await
    }

    /// The claim that a person gets. It names its class, because the default
    /// of the cluster can delete the data with the claim.
    fn new_claim(&self, owner: UserId, class: &str, size: &Quantity) -> PersistentVolumeClaim {
        let labels = [
            (LABEL_INSTALLATION, self.installation.to_string()),
            (LABEL_USER, owner.to_string()),
        ];
        PersistentVolumeClaim {
            metadata: ObjectMeta {
                name: Some(home_claim(owner)),
                namespace: Some(self.namespace.clone()),
                labels: Some(labels.map(|(key, value)| (key.to_owned(), value)).into()),
                ..ObjectMeta::default()
            },
            spec: Some(PersistentVolumeClaimSpec {
                access_modes: Some(vec![ACCESS.to_owned()]),
                storage_class_name: Some(class.to_owned()),
                resources: Some(VolumeResourceRequirements {
                    requests: Some([(STORAGE.to_owned(), Amount(size.to_string()))].into()),
                    ..VolumeResourceRequirements::default()
                }),
                ..PersistentVolumeClaimSpec::default()
            }),
            status: None,
        }
    }

    /// Whether a claim is the home of this person in this installation.
    fn is_home_of(&self, claim: &PersistentVolumeClaim, owner: UserId) -> bool {
        claim.metadata.name.as_deref() == Some(home_claim(owner).as_str())
            && label(claim, LABEL_INSTALLATION) == Some(self.installation.to_string().as_str())
            && label(claim, LABEL_USER) == Some(owner.to_string().as_str())
    }

    /// Whether a pod may get the claim as the home of this person. Another
    /// class or size is no reason against it: a claim keeps the class that it
    /// was made with, and [`Self::grow`] sees to the size.
    fn judge(&self, claim: &PersistentVolumeClaim, owner: UserId) -> Result<()> {
        let name = home_claim(owner);
        if !self.is_home_of(claim, owner) {
            return Err(Error::new(
                ErrorCode::IdentityHomeNotOwned,
                format!("The claim {name} is not the home of this user: its labels differ."),
            )
            .with("claim", name));
        }
        stands(claim, &name)?;
        let spec = claim.spec.as_ref();
        let access = spec.and_then(|s| s.access_modes.as_deref());
        if access.is_none_or(|modes| modes != [ACCESS]) {
            return Err(unusable(&name, "does not have the access mode of a home"));
        }
        if spec.and_then(|s| s.volume_mode.as_deref()) == Some("Block") {
            return Err(unusable(&name, "has no file system"));
        }
        if spec.is_none_or(|s| s.storage_class_name.is_none()) {
            return Err(unusable(&name, "names no storage class"));
        }
        Ok(())
    }

    /// Takes a claim that is there as the home of a person.
    async fn take(
        &self,
        claim: &PersistentVolumeClaim,
        owner: UserId,
        size: &Quantity,
    ) -> Result<HomeCreator> {
        self.judge(claim, owner)?;
        self.keep(claim, owner).await?;
        self.grow(claim, size).await?;
        Ok(HomeCreator::Existing)
    }

    /// Asks for more where a claim has less than the configuration says. A
    /// claim never shrinks. Where the class does not let it grow, the session
    /// starts with what there is.
    async fn grow(&self, claim: &PersistentVolumeClaim, size: &Quantity) -> Result<()> {
        // The cluster changes the size of a bound claim alone.
        if phase(claim) != Some("Bound") {
            return Ok(());
        }
        let name = claim.metadata.name.as_deref().unwrap_or_default();
        let requests = claim.spec.as_ref().and_then(|s| s.resources.as_ref());
        let requests = requests.and_then(|r| r.requests.as_ref());
        let Some(now) = amount(requests) else {
            tracing::warn!(claim = name, "the size of a home claim cannot be read");
            return Ok(());
        };
        if now.bytes() >= size.bytes() {
            return Ok(());
        }
        // With the uid the change cannot meet another claim of this name.
        let patch = Patch::Merge(json!({
            "metadata": { "uid": claim.metadata.uid },
            "spec": { "resources": { "requests": { STORAGE: size } } },
        }));
        let (api, params) = (self.api(), PatchParams::default());
        match self.ask(api.patch(name, &params, &patch)).await {
            Ok(_) => tracing::info!(claim = name, from = %now, to = %size, "a home claim grows"),
            Err(e) if client::refusal(&e).is_some() => {
                tracing::warn!(claim = name, from = %now, to = %size, error = %e, "the cluster does not let a home claim grow");
            }
            Err(e) => return Err(self.unavailable(e)),
        }
        Ok(())
    }

    /// The claim with everybody's homes. The Studio never makes it.
    async fn require_shared(&self, name: &str) -> Result<HomeCreator> {
        let claim = self.get(name).await.map_err(|e| self.unavailable(e))?;
        let claim = claim.ok_or_else(|| unusable(name, "does not exist"))?;
        stands(&claim, name)?;
        Ok(HomeCreator::Existing)
    }

    async fn list(&self) -> Result<Vec<HomeClaim>> {
        let ours = format!("{LABEL_INSTALLATION}={},{LABEL_USER}", self.installation);
        let ours = ListParams::default().labels(&ours);
        let claims = self
            .all(&self.api(), ours)
            .await
            .map_err(|e| self.unavailable(e))?;
        let mut pods = self.pods().await.map_err(|e| self.unavailable(e))?;
        let mut homes = Vec::with_capacity(claims.len());
        for claim in claims {
            let name = claim.metadata.name.clone().unwrap_or_default();
            let user = label(&claim, LABEL_USER).and_then(|text| text.parse().ok());
            // A removal goes by the user. It would take the claim with the
            // right name and not this one, so this one is not offered.
            let Some(user) = user.filter(|user| self.is_home_of(&claim, *user)) else {
                tracing::warn!(
                    claim = name,
                    "a claim has the labels of a home and not its name"
                );
                continue;
            };
            let spec = claim.spec.as_ref();
            let status = claim.status.as_ref();
            homes.push(HomeClaim {
                user,
                volume: spec.and_then(|s| s.volume_name.clone()),
                capacity: amount(status.and_then(|s| s.capacity.as_ref())),
                pods: pods.remove(&name).unwrap_or_default(),
                is_terminating: is_going(&claim),
                name,
            });
        }
        Ok(homes)
    }

    /// Every object that a question is about. Where one page fails, all do: a
    /// short list would say that nothing uses a claim.
    async fn all<K>(&self, api: &Api<K>, question: ListParams) -> kube::Result<Vec<K>>
    where
        K: Clone + serde::de::DeserializeOwned + std::fmt::Debug,
    {
        let mut question = question.limit(PAGE);
        let mut all = Vec::new();
        loop {
            let page = self.ask(api.list(&question)).await?;
            all.extend(page.items);
            question.continue_token = page.metadata.continue_.filter(|token| !token.is_empty());
            if question.continue_token.is_none() {
                return Ok(all);
            }
        }
    }

    /// The pods of the namespace by the claims that they name: whatever their
    /// state, and also those that are not the Studio's.
    async fn pods(&self) -> kube::Result<BTreeMap<String, Vec<String>>> {
        let api: Api<Pod> = Api::namespaced(self.client.clone(), &self.namespace);
        let mut by_claim: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for pod in self.all(&api, ListParams::default()).await? {
            let name = pod.metadata.name.unwrap_or_default();
            let volumes = pod.spec.and_then(|s| s.volumes).unwrap_or_default();
            for source in volumes
                .into_iter()
                .filter_map(|v| v.persistent_volume_claim)
            {
                let pods = by_claim.entry(source.claim_name).or_default();
                // A pod can name one claim twice.
                if pods.last() != Some(&name) {
                    pods.push(name.clone());
                }
            }
        }
        Ok(by_claim)
    }

    /// Deletes the home claim of a person. It can be called again after it
    /// was cut at any point: a claim that goes already is waited for, and one
    /// that is not there any more is a removal that is done.
    async fn remove(&self, owner: UserId) -> Result<()> {
        let name = home_claim(owner);
        let Some(claim) = self.get(&name).await.map_err(|e| self.unavailable(e))? else {
            tracing::info!(claim = name, "the home claim was gone already");
            return Ok(());
        };
        if !self.is_home_of(&claim, owner) {
            return Err(refused(format!(
                "The claim {name} is not the home of this user: its labels differ."
            )));
        }
        let (Some(uid), Some(version)) = (
            claim.metadata.uid.clone(),
            claim.metadata.resource_version.clone(),
        ) else {
            return Err(failed(format!(
                "The cluster does not say which claim {name} is."
            )));
        };
        if !is_going(&claim) {
            let pods = self
                .pods()
                .await
                .map_err(|e| self.unavailable(e))?
                .remove(&name);
            if let Some(pods) = pods {
                return Err(refused(format!(
                    "The claim {name} is in use by {}.",
                    pods.join(", ")
                )));
            }
            self.delete(&name, &uid, version).await?;
        }
        self.wait_until_gone(&name, &uid).await
    }

    /// Has the cluster delete exactly the claim that was judged. Without an
    /// answer nobody knows whether it did, and the claim itself shows it.
    async fn delete(&self, name: &str, uid: &str, version: String) -> Result<()> {
        let judged = DeleteParams {
            preconditions: Some(Preconditions {
                uid: Some(uid.to_owned()),
                resource_version: Some(version),
            }),
            ..DeleteParams::default()
        };
        // The other half is for the look at what became of the claim.
        let now = Instant::now();
        let half = now + self.deadline.saturating_duration_since(now) / 2;
        let Err(error) = within(half, self.api().delete(name, &judged)).await else {
            tracing::info!(claim = name, "deleted a home claim");
            return Ok(());
        };
        tracing::warn!(claim = name, %error, "the deletion of a home claim had no good answer");
        match refusal(&error) {
            None => Ok(()),
            Some(status) if status.is_not_found() => Ok(()),
            // Where this very order was sent twice, or somebody else gave it,
            // the claim goes already.
            Some(status) if status.is_conflict() => match self.get(name).await {
                Ok(Some(now)) if is(&now, uid) && !is_going(&now) => Err(refused(format!(
                    "The claim {name} changed while it was judged. Make a new report and read it."
                ))),
                _ => Ok(()),
            },
            Some(_) => Err(failed(format!(
                "The cluster refused to delete the claim {name}."
            ))),
        }
    }

    /// Waits for the end of a claim that was deleted. While a pod names it the
    /// cluster keeps it, and that is left as it is.
    async fn wait_until_gone(&self, name: &str, uid: &str) -> Result<()> {
        let mut pause = PAUSE.0;
        let mut why = "the cluster did not answer".to_owned();
        loop {
            match self.get(name).await {
                Ok(None) => return Ok(()),
                // Another claim has the name now, so the one judged is gone.
                Ok(Some(now)) if !is(&now, uid) => return Ok(()),
                Ok(Some(now)) if !is_going(&now) => {
                    "the cluster did not take the deletion".clone_into(&mut why);
                }
                Ok(Some(_)) => {
                    if let Ok(mut pods) = self.pods().await {
                        why = pods.remove(name).map_or_else(
                            || "the cluster still holds it".to_owned(),
                            |pods| format!("it is in use by {}", pods.join(", ")),
                        );
                    }
                }
                Err(error) => tracing::warn!(claim = name, %error, "cannot see a home claim"),
            }
            if Instant::now() + pause >= self.deadline {
                return Err(failed(format!("The claim {name} is not gone: {why}.")));
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(PAUSE.1);
        }
    }

    async fn volume(&self, name: &str) -> Result<VolumeState> {
        // An empty name would ask for the list of all, and a slash for
        // something else.
        if !is_object_name(name) {
            let text = format!("{name:?} is not the name of a volume.");
            return Err(Error::new(ErrorCode::InternalUnexpected, text));
        }
        let api: Api<PersistentVolume> = Api::all(self.client.clone());
        match self.ask(api.get_metadata_opt(name)).await {
            Ok(None) => Ok(VolumeState::Gone),
            Ok(Some(_)) => Ok(VolumeState::Present),
            Err(e) if refusal(&e).is_some_and(Status::is_forbidden) => {
                Ok(VolumeState::NotPermitted)
            }
            Err(e) => Err(self.unavailable(e)),
        }
    }
}

async fn within<T>(
    deadline: Instant,
    question: impl Future<Output = kube::Result<T>>,
) -> kube::Result<T> {
    tokio::time::timeout_at(deadline.into(), question)
        .await
        .unwrap_or_else(|_| Err(client::late()))
}

fn label<'a>(claim: &'a PersistentVolumeClaim, key: &str) -> Option<&'a str> {
    let labels = claim.metadata.labels.as_ref()?;
    labels.get(key).map(String::as_str)
}

/// Whether it is the claim with this uid, and not a later one of its name.
fn is(claim: &PersistentVolumeClaim, uid: &str) -> bool {
    claim.metadata.uid.as_deref() == Some(uid)
}

/// Whether it was deleted and something still holds it.
const fn is_going(claim: &PersistentVolumeClaim) -> bool {
    claim.metadata.deletion_timestamp.is_some()
}

fn phase(claim: &PersistentVolumeClaim) -> Option<&str> {
    claim.status.as_ref()?.phase.as_deref()
}

/// The storage in a list of amounts.
pub(super) fn amount(of: Option<&BTreeMap<String, Amount>>) -> Option<Quantity> {
    Quantity::parse(&of?.get(STORAGE)?.0)
}

/// Whether a claim is there to stay. A new one in its place would be an empty
/// home, so neither state is mended here.
fn stands(claim: &PersistentVolumeClaim, name: &str) -> Result<()> {
    if is_going(claim) {
        return Err(unusable(name, "is being deleted"));
    }
    if phase(claim) == Some("Lost") {
        return Err(unusable(name, "has lost its volume"));
    }
    Ok(())
}

/// What the cluster said no to. Everything else, such as a sign-in that has
/// run out or too many questions, is a cluster that does not serve now.
fn refusal(error: &kube::Error) -> Option<&Status> {
    match error {
        kube::Error::Api(status)
            if (400..500).contains(&status.code) && ![401, 408, 429].contains(&status.code) =>
        {
            Some(status)
        }
        _ => None,
    }
}

/// A home that the person had and that is gone. An empty one in its place
/// would hide that, and the files may still be on the volume.
fn missed(name: &str, kept: &KeptHome) -> Error {
    let volume = match &kept.volume {
        Some(volume) => format!("its volume {volume} may still be there as Released"),
        None => "its volume may still be there as Released".to_owned(),
    };
    let why = format!(
        "is gone, and {volume}. Nobody gets a new, empty home in its place before an operator \
         has made the claim again for that volume, or an administrator clears the account of \
         the user on this backend"
    );
    let error = unusable(name, &why);
    match &kept.volume {
        Some(volume) => error.with("volume", volume.as_str()),
        None => error,
    }
}

/// A claim that no session can have as its home.
fn unusable(name: &str, why: &str) -> Error {
    let text = format!("The home claim {name} {why}.");
    Error::new(ErrorCode::IdentityHomeMissing, text).with("claim", name)
}

fn refused(why: impl Into<String>) -> Error {
    Error::new(ErrorCode::StorageCleanupRefused, why)
}

fn failed(why: impl Into<String>) -> Error {
    Error::new(ErrorCode::StorageCleanupFailed, why)
}

#[cfg(all(test, feature = "test-support"))]
mod tests;
