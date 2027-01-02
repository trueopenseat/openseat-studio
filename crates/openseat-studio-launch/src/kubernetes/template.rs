//! The pod of a session and its Secret, in full (KUBE-01). Nothing here asks
//! the cluster, so the whole of it is tested without one. The names and
//! mounts stand in `openseat_studio_types::kubernetes::pod`.

use super::KubernetesLauncher;
use crate::*;
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::{
    AppArmorProfile, Capabilities as LinuxCapabilities, Container, EmptyDirVolumeSource, EnvVar,
    ExecAction, PersistentVolumeClaimVolumeSource, Pod, PodSecurityContext, PodSpec,
    Probe as KubeletProbe, ResourceRequirements, SeccompProfile, Secret, SecretVolumeSource,
    SecurityContext, Volume, VolumeMount,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity as Amount;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use openseat_studio_types::agent::{BootstrapFile, MAX_BOOTSTRAP};
use openseat_studio_types::catalogue::ResourceProfile;
use openseat_studio_types::config::{Homes, Kubernetes};
use openseat_studio_types::handle::{Handle, ObjectName};
use openseat_studio_types::id::{SessionId, UserId};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::image::ImageRef;
use openseat_studio_types::kubernetes::identity::{IdentityMode, supplementary};
use openseat_studio_types::kubernetes::names::{
    self as cluster_names, APPARMOR_LOADED, LABEL_OWNER, PROBE_POD_PREFIX,
};
use openseat_studio_types::kubernetes::pod::*;
use openseat_studio_types::names::{
    BOOTSTRAP_ENV, BOOTSTRAP_FILE, HOME_ENV, LABEL_START_MARK, RUNTIME_DIR_ENV, XDG_DIR,
};
use openseat_studio_types::units::{Cpu, Size};
use std::collections::BTreeMap;
use std::time::Duration;

/// The highest id that a pod can hold whose users are mapped. The
/// API takes a pod with a higher one and never starts it (DL-425).
const HIGHEST_MAPPED: u32 = 65_535;
/// What the agent has after the time of the product, to end by itself.
pub(super) const AGENT_ENDS: i64 = 5;
/// How often the kubelet asks and how many failures it takes. The image is
/// there by then, so the agent answers within seconds.
const STARTUP: (i32, i32) = (2, 60);
const READINESS: (i32, i32) = (10, 3);

/// What one pod differs in from another.
struct Parts<'a> {
    object: &'a ObjectName,
    labels: Labels,
    start_mark: &'a StartMark,
    owner: UserId,
    identity: &'a PosixIdentity,
    /// By its digest.
    image: &'a ImageRef,
    profile: &'a ResourceProfile,
    needs_shell: bool,
    /// The time that the product has for its end.
    stop_grace: Duration,
}

fn forbidden(property: &str, what: &str) -> Error {
    Error::new(
        ErrorCode::EnvironmentForbiddenProperty,
        format!("A session on this backend cannot have {what}."),
    )
    .with("property", property)
}

fn image(request: &LaunchRequest) -> Result<ImageRef> {
    let image = ImageRef::parse(&request.base).filter(ImageRef::is_pinned);
    image.ok_or_else(|| {
        forbidden("image", "an image that is not named by its digest")
            .with("image", crate::external::clean(&request.base))
    })
}

/// Step 4 of the refusal order: whether the template can give what the
/// request asks for. It looks at nothing but its arguments.
pub(super) fn is_feasible(launcher: &KubernetesLauncher, request: &LaunchRequest) -> Result<()> {
    limits(launcher.config(), &request.profile)?;
    image(request)?;
    is_network_feasible(launcher, request.network)?;
    let ids = request.container_ids;
    let (uid, gid) = (request.identity.uid, request.identity.gid);
    let is_same = |asked: Option<u32>, own: u32| asked.is_none_or(|id| id == own);
    if let Some(ids) = ids.filter(|i| !is_same(i.uid, uid) || !is_same(i.gid, gid)) {
        let shown = |id: Option<u32>| id.map_or("any".to_owned(), |id| id.to_string());
        let (asked_uid, asked_gid) = (shown(ids.uid), shown(ids.gid));
        return Err(Error::new(
            ErrorCode::LauncherStartFailed,
            format!(
                "The session type asks for uid {asked_uid} and gid {asked_gid} in its container, \
                 and a pod has the ids of the person, uid {uid} and gid {gid}."
            ),
        ));
    }
    request.identity.check()?;
    request.plan.check()
}

/// The policies are the same for every session of the backend, so a request
/// for less than they open cannot be met (DL-265).
fn is_network_feasible(launcher: &KubernetesLauncher, rule: NetworkRule) -> Result<()> {
    const KEY: &str = "backends[].egress_destinations";
    let open = &launcher.config().egress_destinations;
    let is_met = match rule {
        NetworkRule::Default => true,
        NetworkRule::DenyAll => open.is_empty(),
        NetworkRule::AllowList => !open.iter().any(|d| d.is_default_route()),
    };
    if is_met {
        return Ok(());
    }
    let mut refusal = protection_missing(launcher.name(), Protection::NetworkPolicy.as_str());
    refusal.message = format!(
        "{} {KEY} opens more than the launch allows.",
        refusal.message
    );
    Err(refusal.with("key", KEY))
}

/// The pod of a launch.
pub(super) fn session_pod(config: &Kubernetes, request: &LaunchRequest) -> Result<Pod> {
    let parts = Parts {
        object: &request.object_name,
        labels: request.labels,
        start_mark: &request.start_mark,
        owner: request.owner,
        identity: &request.identity,
        image: &image(request)?,
        profile: &request.profile,
        needs_shell: request.needs_shell,
        stop_grace: request.plan.stop_grace.std(),
    };
    pod(config, &parts)
}

/// The pod of nobody's session, for a dry run as this user. It is as every
/// other one but for its images, of which nothing is read, and its small
/// limits: a dry run shows something of the sessions only where it submits
/// the same pod.
pub(super) fn probe(
    config: &Kubernetes,
    installation: InstallationId,
    owner: UserId,
    identity: &PosixIdentity,
) -> Result<Pod> {
    let handle = Handle::random()?;
    let parts = Parts {
        object: &handle.object_name(1),
        labels: Labels {
            installation_id: installation,
            session_id: SessionId::new(),
            generation: 1,
        },
        start_mark: &StartMark::random()?,
        owner,
        identity,
        image: &config.agent_image,
        profile: &ResourceProfile {
            name: "probe".into(),
            cpu: Cpu::parse("0.1"),
            memory: Some(Size::mib(64)),
            processes: Some(64),
        },
        needs_shell: false,
        stop_grace: Duration::from_secs(30),
    };
    let mut pod = pod(config, &parts)?;
    let random = handle.as_str().chars().take(8).collect::<String>();
    let name = format!("{PROBE_POD_PREFIX}{random}");
    // The policy of directory mode takes the Secret of this very pod alone.
    let volumes = pod.spec.iter_mut().flat_map(|s| s.volumes.iter_mut());
    for secret in volumes.flatten().filter_map(|v| v.secret.as_mut()) {
        secret.secret_name = Some(cluster_names::bootstrap_secret(&name));
    }
    pod.metadata.name = Some(name);
    Ok(pod)
}

/// Any pod of the template.
fn pod(config: &Kubernetes, parts: &Parts<'_>) -> Result<Pod> {
    let limits = limits(config, parts.profile)?;
    Ok(Pod {
        metadata: ObjectMeta {
            name: Some(parts.object.to_string()),
            namespace: Some(config.session_namespace.clone()),
            labels: Some(labels(&parts.labels, parts.owner)),
            annotations: Some(BTreeMap::from([(
                LABEL_START_MARK.to_owned(),
                parts.start_mark.as_str().to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        spec: Some(PodSpec {
            service_account_name: Some(config.session_service_account.clone()),
            automount_service_account_token: Some(false),
            // Each service of the namespace would add variables.
            enable_service_links: Some(false),
            host_network: Some(false),
            host_pid: Some(false),
            host_ipc: Some(false),
            host_users: has_user_namespace(config, parts.identity).then_some(false),
            node_selector: has_profile(config),
            restart_policy: Some("Never".into()),
            termination_grace_period_seconds: Some(seconds(parts.stop_grace) + AGENT_ENDS),
            security_context: Some(pod_security(config, parts.identity)),
            init_containers: Some(vec![
                install(config, parts, &limits),
                init(config, parts, &limits),
            ]),
            containers: vec![session(config, parts, &limits)],
            volumes: Some(volumes(config, parts)),
            ..PodSpec::default()
        }),
        status: None,
    })
}

/// Whole seconds, rounded up.
pub(super) fn seconds(time: Duration) -> i64 {
    i64::try_from(time.as_millis().div_ceil(1000)).unwrap_or(i64::MAX / 2)
}

/// The labels of a pod and of its Secret.
pub(super) fn labels(labels: &Labels, owner: UserId) -> BTreeMap<String, String> {
    let pairs = labels.pairs().map(|(name, value)| (name.to_owned(), value));
    let owner = (LABEL_OWNER.to_owned(), owner.to_string());
    pairs.into_iter().chain([owner]).collect()
}

type Limits = BTreeMap<String, Amount>;

fn limits(config: &Kubernetes, profile: &ResourceProfile) -> Result<Limits> {
    let missing = |name: &str| forbidden(name, &format!("a profile without a limit of {name}"));
    let cpu = profile.cpu.ok_or_else(|| missing("cpu"))?.millicores();
    let memory = profile.memory.ok_or_else(|| missing("memory"))?.get();
    // The text that the cluster keeps, so that it can be compared.
    let cpu = match cpu % 1000 {
        0 => (cpu / 1000).to_string(),
        _ => format!("{cpu}m"),
    };
    let storage = config.ephemeral_storage_limit.as_str().to_owned();
    let all = [
        ("cpu", cpu),
        ("memory", memory.to_string()),
        ("ephemeral-storage", storage),
    ];
    Ok(all.map(|(k, v)| (k.to_owned(), Amount(v))).into())
}

fn has_user_namespace(config: &Kubernetes, identity: &PosixIdentity) -> bool {
    let is_wanted = matches!(
        config.homes,
        Homes::Directory {
            user_namespaces: true,
            ..
        }
    );
    let own = [identity.uid, identity.gid];
    let mut ids = own.into_iter().chain(supplementary(identity));
    is_wanted && ids.all(|id| id <= HIGHEST_MAPPED)
}

fn seccomp() -> SeccompProfile {
    SeccompProfile {
        type_: "RuntimeDefault".into(),
        localhost_profile: None,
    }
}

fn apparmor(config: &Kubernetes) -> Option<AppArmorProfile> {
    let name = config.apparmor_profile.clone()?;
    Some(AppArmorProfile {
        type_: "Localhost".into(),
        localhost_profile: Some(name),
    })
}

/// A node without the profile refuses the pod, so none of those is asked.
fn has_profile(config: &Kubernetes) -> Option<BTreeMap<String, String>> {
    let profile = config.apparmor_profile.as_deref()?;
    let label = cluster_names::apparmor_label(profile);
    Some([(label, APPARMOR_LOADED.to_owned())].into())
}

fn pod_security(config: &Kubernetes, identity: &PosixIdentity) -> PodSecurityContext {
    let is_allocated = config.identity_mode() == IdentityMode::Allocated;
    // An allocated person has no group but the own one.
    let groups = match is_allocated {
        true => Vec::new(),
        false => supplementary(identity).into_iter().map(i64::from).collect(),
    };
    let is_strict = !is_allocated || config.require_supplemental_groups_policy;
    PodSecurityContext {
        run_as_non_root: Some(true),
        run_as_user: Some(identity.uid.into()),
        run_as_group: Some(identity.gid.into()),
        supplemental_groups: (!groups.is_empty()).then_some(groups),
        supplemental_groups_policy: is_strict.then(|| "Strict".to_owned()),
        // On a claim that people share it would give every home to one group.
        fs_group: is_allocated.then_some(identity.gid.into()),
        fs_group_change_policy: is_allocated.then(|| "OnRootMismatch".to_owned()),
        seccomp_profile: Some(seccomp()),
        app_armor_profile: apparmor(config),
        ..PodSecurityContext::default()
    }
}

/// What every container has in the same way.
fn container(
    config: &Kubernetes,
    identity: &PosixIdentity,
    limits: &Limits,
    image: &ImageRef,
) -> Container {
    Container {
        image: Some(image.as_str().to_owned()),
        image_pull_policy: Some("IfNotPresent".into()),
        resources: Some(ResourceRequirements {
            limits: Some(limits.clone()),
            requests: Some(limits.clone()),
            ..ResourceRequirements::default()
        }),
        security_context: Some(SecurityContext {
            run_as_non_root: Some(true),
            run_as_user: Some(identity.uid.into()),
            run_as_group: Some(identity.gid.into()),
            allow_privilege_escalation: Some(false),
            privileged: Some(false),
            read_only_root_filesystem: Some(true),
            capabilities: Some(LinuxCapabilities {
                drop: Some(vec!["ALL".into()]),
                add: None,
            }),
            seccomp_profile: Some(seccomp()),
            app_armor_profile: apparmor(config),
            ..SecurityContext::default()
        }),
        ..Container::default()
    }
}

fn mount(volume: &str, path: &str, is_read_only: bool) -> VolumeMount {
    VolumeMount {
        name: volume.to_owned(),
        mount_path: path.to_owned(),
        read_only: is_read_only.then_some(true),
        ..VolumeMount::default()
    }
}

fn of(volume: Scratch, is_read_only: bool) -> VolumeMount {
    mount(volume.name, volume.path, is_read_only)
}

fn variable(name: &str, value: impl Into<String>) -> EnvVar {
    EnvVar {
        name: name.to_owned(),
        value: Some(value.into()),
        value_from: None,
    }
}

fn runtime_dir(parts: &Parts<'_>) -> String {
    let dir = openseat_studio_types::names::session_runtime_dir(parts.object);
    dir.to_string_lossy().into_owned()
}

fn install(config: &Kubernetes, parts: &Parts<'_>, limits: &Limits) -> Container {
    Container {
        name: INSTALL_CONTAINER.into(),
        command: Some(install_command()),
        volume_mounts: Some(vec![of(AGENT_VOLUME, false)]),
        ..container(config, parts.identity, limits, &config.agent_image)
    }
}

fn init(config: &Kubernetes, parts: &Parts<'_>, limits: &Limits) -> Container {
    let mode = config.identity_mode();
    Container {
        name: INIT_CONTAINER.into(),
        command: Some(InitPod::of(mode, parts.identity, parts.needs_shell).command()),
        // It makes this directory.
        env: Some(vec![variable(RUNTIME_DIR_ENV, runtime_dir(parts))]),
        volume_mounts: Some(vec![
            of(AGENT_VOLUME, true),
            of(IDENTITY_VOLUME, false),
            of(RUN_VOLUME, false),
            mount(HOME_VOLUME, HOME_MOUNT, false),
        ]),
        ..container(config, parts.identity, limits, parts.image)
    }
}

fn session(config: &Kubernetes, parts: &Parts<'_>, limits: &Limits) -> Container {
    let mode = config.identity_mode();
    let is_allocated = mode == IdentityMode::Allocated;
    let mut mounts = vec![
        of(AGENT_VOLUME, true),
        of(RUN_VOLUME, false),
        of(TMP_VOLUME, false),
        mount(HOME_VOLUME, HOME_MOUNT, false),
        mount(BOOTSTRAP_VOLUME, BOOTSTRAP_MOUNT, true),
    ];
    // One by one, or the other files of /etc were gone.
    mounts.extend(IDENTITY_FILES.map(|(file, path)| VolumeMount {
        sub_path: Some(file.to_owned()),
        ..mount(IDENTITY_VOLUME.name, path, true)
    }));
    let name = &parts.identity.name;
    let runtime = runtime_dir(parts);
    let bootstrap = format!("{BOOTSTRAP_MOUNT}/{BOOTSTRAP_FILE}");
    let home = home(mode, name);
    let home = home.to_string_lossy();
    let mut env = vec![
        variable("HOME", home.as_ref()),
        variable(HOME_ENV, home),
        variable("USER", name),
        variable("LOGNAME", name),
        variable("LANG", "C.UTF-8"),
        variable("XDG_RUNTIME_DIR", format!("{runtime}/{XDG_DIR}")),
        variable(RUNTIME_DIR_ENV, runtime),
        variable(BOOTSTRAP_ENV, bootstrap),
        variable(
            "OPENSEAT_STUDIO_SESSION_ID",
            parts.labels.session_id.to_string(),
        ),
        variable(
            "OPENSEAT_STUDIO_GENERATION",
            parts.labels.generation.to_string(),
        ),
        variable(LOCAL_STATE_ENV, local_state(mode)),
    ];
    if is_allocated {
        env.push(variable(HOME_VOLUME_ENV, HOME_MOUNT));
    } else {
        mounts.push(of(STATE_VOLUME, false));
    }
    Container {
        name: SESSION_CONTAINER.into(),
        command: Some(session_command(parts.profile.processes)),
        env: Some(env),
        volume_mounts: Some(mounts),
        startup_probe: Some(kubelet_probe(Probe::Startup, STARTUP)),
        readiness_probe: Some(kubelet_probe(Probe::Readiness, READINESS)),
        ..container(config, parts.identity, limits, parts.image)
    }
}

fn kubelet_probe(what: Probe, (period, failures): (i32, i32)) -> KubeletProbe {
    KubeletProbe {
        exec: Some(ExecAction {
            command: Some(what.command()),
        }),
        period_seconds: Some(period),
        timeout_seconds: Some(5),
        failure_threshold: Some(failures),
        ..KubeletProbe::default()
    }
}

fn volumes(config: &Kubernetes, parts: &Parts<'_>) -> Vec<Volume> {
    let most = config.ephemeral_storage_limit.as_str();
    let scratch = |of: Scratch| Volume {
        name: of.name.to_owned(),
        empty_dir: Some(EmptyDirVolumeSource {
            medium: of.in_memory.then(|| "Memory".to_owned()),
            size_limit: Some(Amount(of.size.unwrap_or(most).to_owned())),
        }),
        ..Volume::default()
    };
    let mut out: Vec<_> = [AGENT_VOLUME, IDENTITY_VOLUME, RUN_VOLUME, TMP_VOLUME]
        .map(scratch)
        .into();
    let claim = match &config.homes {
        Homes::Allocated { .. } => cluster_names::home_claim(parts.owner),
        Homes::Directory { claim, .. } => {
            out.push(scratch(STATE_VOLUME));
            claim.clone()
        }
    };
    out.push(Volume {
        name: HOME_VOLUME.into(),
        persistent_volume_claim: Some(PersistentVolumeClaimVolumeSource {
            claim_name: claim,
            read_only: None,
        }),
        ..Volume::default()
    });
    out.push(Volume {
        name: BOOTSTRAP_VOLUME.into(),
        secret: Some(SecretVolumeSource {
            secret_name: Some(cluster_names::bootstrap_secret(parts.object)),
            default_mode: Some(BOOTSTRAP_MODE),
            ..SecretVolumeSource::default()
        }),
        ..Volume::default()
    });
    out
}

/// The Secret with the bootstrap file. The labels are those of its pod.
pub(super) fn bootstrap_secret(
    config: &Kubernetes,
    object: &ObjectName,
    labels: BTreeMap<String, String>,
    material: &BootstrapMaterial,
) -> Result<Secret> {
    let failed = || {
        Error::new(
            ErrorCode::LauncherStartFailed,
            "The bootstrap material of the session cannot be written.",
        )
    };
    let text = serde_json::to_vec(&BootstrapFile::from(material)).map_err(|_| failed())?;
    if text.len() as u64 > MAX_BOOTSTRAP {
        return Err(failed());
    }
    Ok(Secret {
        metadata: ObjectMeta {
            name: Some(cluster_names::bootstrap_secret(object)),
            namespace: Some(config.session_namespace.clone()),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([(
            BOOTSTRAP_FILE.to_owned(),
            ByteString(text),
        )])),
        type_: Some("Opaque".into()),
        ..Secret::default()
    })
}
