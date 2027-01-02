//! The start of a session: steps 4 to 6 of the refusal order, and step 8
//! (KUBE-05).
//!
//! A start can end anywhere: the server can stop, an answer can get lost, and
//! two calls for one start can come at once. So nothing is remembered. Each
//! call looks at the pod of the name, and the labels and the start mark on it
//! say whether it is the pod of this start.

use super::client::{self, Way, is_absent, is_taken, refusal, unavailable};
use super::status::{self, Admitted, Found, find};
use super::{KubernetesLauncher, admission, compare, network, stop, template};
use crate::*;
use k8s_openapi::api::core::v1::{Pod, Secret};
use kube::api::{Api, PostParams};
use openseat_studio_types::handle::ObjectName;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// What steps 5 and 6 have together.
const JUDGE: Duration = Duration::from_secs(20);
/// The time for the removal of what was not to be, also after the deadline.
const REMOVAL: Duration = Duration::from_secs(10);
/// The code of a deadline that passed.
const LATE: ErrorCode = ErrorCode::LauncherStartFailed;

/// Steps 4 to 6, with reads alone. The first refusal is the answer.
pub(super) async fn validate(
    launcher: &KubernetesLauncher,
    request: &LaunchRequest,
) -> Result<Validation> {
    judge(launcher, request, Instant::now() + JUDGE).await
}

async fn judge(
    launcher: &KubernetesLauncher,
    request: &LaunchRequest,
    deadline: Instant,
) -> Result<Validation> {
    let needs = request.needs(launcher.name())?;
    template::is_feasible(launcher, request)?;
    let network = network::read(launcher, deadline).await?;
    let pod = status::probe_pod(launcher, deadline).await?;
    // Nobody in the owner mapping: then this person is not there either, and
    // step 6 is the one that says so.
    let is_known = pod.is_ok();
    let has = status::protections(launcher, &network, pod, deadline).await?;
    let met = is_met(launcher, &has, &needs);
    if is_known {
        met.clone()?;
    }
    let doubt = network::require(launcher, &network)?;
    if let Some(doubt) = &doubt {
        let backend = launcher.name();
        tracing::warn!(
            backend,
            doubt,
            "a session starts without a verified network policy"
        );
    }
    admission::require(launcher, request, deadline).await?;
    met?;
    let note = |doubt| format!("The network policy of the sessions is not verified: {doubt}.");
    Ok(Validation {
        needs,
        notes: doubt.map(note).into_iter().collect(),
    })
}

/// Whether the backend has every protection that the launch needs.
fn is_met(launcher: &KubernetesLauncher, has: &Capabilities, needs: &[Protection]) -> Result<()> {
    let Err(mut refusal) = has.admit(launcher.name(), needs) else {
        return Ok(());
    };
    let missing = needs.iter().find_map(|name| {
        let state = has.protections.get(name).filter(|p| !p.is_met())?;
        Some(state.detail.clone())
    });
    let why = missing.unwrap_or_default();
    refusal.message = format!("{} Here {why}.", refusal.message);
    Err(refusal.with("reason", why))
}

/// Creates the Secret and the pod, or takes the pod that is there and is the
/// one of this very start.
pub(super) async fn start(
    launcher: &KubernetesLauncher,
    request: &LaunchRequest,
    material: &BootstrapMaterial,
    deadline: Instant,
) -> Result<ObjectRef> {
    if Instant::now() >= deadline {
        return Err(deadline_passed(LATE));
    }
    let end = deadline.min(Instant::now() + JUDGE);
    judge(launcher, request, end).await.map_err(|error| {
        // The code of a read, for the deadline of a start.
        if end == deadline && error.detail.contains_key("deadline") {
            return deadline_passed(LATE).with("backend", launcher.name());
        }
        error
    })?;
    let way = client::way(launcher).await?;
    let template = template::session_pod(launcher.config(), request)?;
    let secret = template::bootstrap_secret(
        launcher.config(),
        &request.object_name,
        template::labels(&request.labels, request.owner),
        material,
    )?;
    let run = async |deadline| {
        let making = Making {
            way,
            template,
            secret,
            request,
            deadline,
        };
        making.run().await
    };
    launcher.step(deadline, run).await
}

struct Making<'a> {
    way: Way,
    template: Pod,
    secret: Secret,
    request: &'a LaunchRequest,
    deadline: Instant,
}

impl Making<'_> {
    async fn run(&self) -> Result<ObjectRef> {
        if let Some(pod) = self.there().await? {
            // Before the Secret: no token for the pod of somebody else.
            self.is_ours(&pod).await?;
            put_secret(&self.way, &self.secret, true, self.deadline).await?;
            return self.keep(&pod).await;
        }
        put_secret(&self.way, &self.secret, true, self.deadline).await?;
        let client = self.way.within(self.deadline);
        let error = match status::create(&client, &self.template, false).await {
            Ok(pod) => return self.keep(&pod).await,
            Err(error) => error,
        };
        let why = refusal(&error);
        let has_no_right = client::lacks_right(&error);
        if why.is_none() && !is_taken(&error) && !has_no_right {
            // The pod may be there or not. It has its labels, so the same
            // start, the listing and the removal find it, and it needs the
            // Secret.
            return Err(unavailable(&self.way.backend, &error, LATE));
        }
        // A call beside this one can have made it, and a quota refuses a pod
        // before the cluster looks whether the name is taken.
        if let Some(pod) = self.there().await? {
            self.is_ours(&pod).await?;
            return self.keep(&pod).await;
        }
        self.drop_secret().await;
        if has_no_right {
            return Err(unavailable(&self.way.backend, &error, LATE));
        }
        let why = why.unwrap_or_default();
        Err(Error::new(
            ErrorCode::LauncherStartFailed,
            format!("The cluster refuses the pod of the session: {why}"),
        )
        .with("backend", self.way.backend.as_str()))
    }

    /// The pod of the name, whosever it is.
    async fn there(&self) -> Result<Option<Box<Admitted>>> {
        let by_name = ObjectRef {
            backend: self.way.backend.clone(),
            name: self.request.object_name.clone(),
            nonce: String::new(),
        };
        match find(&self.way, &by_name, self.deadline).await {
            Ok(Found::Pod(pod)) => Ok(Some(pod)),
            Ok(Found::Absent) => Ok(None),
            Err(error) => Err(unavailable(&self.way.backend, &error, LATE)),
        }
    }

    /// Refuses a pod that this start did not make, and leaves it as it is. A
    /// Secret of its name goes, for it would bring a launch token into it.
    async fn is_ours(&self, pod: &Pod) -> Result<()> {
        let same_labels = status::labels(pod) == Some(self.request.labels);
        if same_labels && status::start_mark(pod).as_ref() == Some(&self.request.start_mark) {
            return Ok(());
        }
        self.drop_secret().await;
        let name = &self.request.object_name;
        Err(Error::new(
            ErrorCode::LauncherObjectConflict,
            format!("A pod with the name {name} is there, and this start did not make it."),
        )
        .with("backend", self.way.backend.as_str())
        .with("object", name.as_str()))
    }

    /// Takes the pod where the cluster left it as it was written. A weaker
    /// one never runs a session.
    async fn keep(&self, pod: &Admitted) -> Result<ObjectRef> {
        let backend = self.way.backend.as_str();
        let object = status::reference(backend, &self.request.object_name, pod);
        let object = object.ok_or_else(|| {
            let what = "The cluster gave a pod without a uid.";
            Error::new(ErrorCode::LauncherUnavailable, what).with("backend", backend)
        })?;
        let differences = compare::differences(&self.template, &pod.raw);
        let Some(first) = differences.first() else {
            return Ok(object);
        };
        let place = crate::external::clean(&first.0);
        tracing::error!(backend, place, "the cluster changes the pod of a session");
        let removal = Instant::now() + REMOVAL;
        if let Err(error) = stop::end(&self.way, &object, 1, removal).await {
            tracing::warn!(backend, %error, "a pod that was changed is not gone yet");
        }
        self.drop_secret().await;
        Err(Error::new(
            ErrorCode::LauncherStartFailed,
            format!("The cluster changed the pod of the session at {place}, so it was removed."),
        )
        .with("backend", backend)
        .with("field", place))
    }

    async fn drop_secret(&self) {
        let deadline = Instant::now() + REMOVAL;
        let name = &self.request.object_name;
        if let Err(error) = stop::remove_secret(&self.way, name, deadline, LATE).await {
            tracing::warn!(object = %name, %error, "a bootstrap Secret is left");
        }
    }
}

/// Writes the Secret over the one that is there. Where there is none it is
/// made, or left alone.
async fn put_secret(way: &Way, secret: &Secret, make: bool, deadline: Instant) -> Result<()> {
    let name = secret.metadata.name.as_deref().unwrap_or("");
    let secrets: Api<Secret> = Api::default_namespaced(way.within(deadline));
    let how = PostParams::default();
    let failed = |error: kube::Error| match refusal(&error) {
        Some(why) => Error::new(
            ErrorCode::LauncherStartFailed,
            format!("The cluster refuses the bootstrap Secret of the session: {why}"),
        )
        .with("backend", way.backend.as_str()),
        None => unavailable(&way.backend, &error, LATE),
    };
    // Twice, for one that goes away or comes between the two requests.
    for is_last in [false, true] {
        if make {
            match secrets.create(&how, secret).await {
                Ok(_) => return Ok(()),
                Err(error) if is_taken(&error) => {}
                Err(error) => return Err(failed(error)),
            }
        }
        match secrets.replace(name, &how, secret).await {
            Ok(_) => return Ok(()),
            Err(error) if is_absent(&error, name) && !make => return Ok(()),
            Err(error) if is_absent(&error, name) && !is_last => {}
            Err(error) => return Err(failed(error)),
        }
    }
    Ok(())
}

/// Puts other material into the Secret of a pod. Only a start makes one,
/// after it judged the pod (DL-300).
pub(super) async fn deliver(
    launcher: &KubernetesLauncher,
    object: &ObjectName,
    material: &BootstrapMaterial,
    deadline: Instant,
) -> Result<Delivered> {
    if Instant::now() >= deadline {
        return Err(deadline_passed(LATE));
    }
    let way = client::way(launcher).await?;
    let by_name = ObjectRef {
        backend: way.backend.clone(),
        name: object.clone(),
        nonce: String::new(),
    };
    // An update writes the labels too, and the pod has them.
    let labels: BTreeMap<_, _> = match find(&way, &by_name, deadline).await {
        Ok(Found::Pod(pod)) => pod.metadata.labels.clone().unwrap_or_default(),
        Ok(Found::Absent) => {
            let of_material = Labels {
                installation_id: launcher.settings.installation,
                session_id: material.session_id,
                generation: material.generation,
            };
            let pairs = of_material.pairs();
            pairs.map(|(k, v)| (k.to_owned(), v)).into()
        }
        Err(error) => return Err(unavailable(&way.backend, &error, LATE)),
    };
    let secret = template::bootstrap_secret(launcher.config(), object, labels, material)?;
    put_secret(&way, &secret, false, deadline).await?;
    Ok(Delivered {
        object_name: object.clone(),
        generation: material.generation,
        at: launcher.settings.clock.now(),
    })
}
