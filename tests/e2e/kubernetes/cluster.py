"""The cluster as its operator sees it, and what a pod and a claim of the
Studio have to be. The judgements ask nobody, so that `selftest.py` can try
each of them on a pod that is wrong."""
import dataclasses
import json
import re
import subprocess

from runner import check

LABEL = "studio.openseat.eu/"
ACCOUNT = "openseat-studio-session-account"
POLICY = "openseat-studio-directory-identity"
MAPPING = "openseat-studio-owner-mapping"
AGENT = "/usr/lib/openseat-studio/openseat-studio-agent"
HOMES = "/home/openseat-studio"


def run(*command, given=None, good=True, seconds=180):
    done = subprocess.run(command, input=given, capture_output=True, text=True, timeout=seconds)
    if good:
        check(f"{' '.join(command)[:300]} ends with {done.returncode}: {done.stderr[-1500:]}{done.stdout[-500:]}",
              done.returncode == 0)
    return done


class Cluster:
    """kubectl with all rights. `to` is a namespace."""

    def kubectl(self, *command, **how):
        return run("kubectl", *command, **how)

    def get(self, kind, name, to=None):
        """An object, or None where there is none."""
        where = ("-n", to) if to else ()
        done = self.kubectl("get", kind, name, *where, "-o", "json", "--ignore-not-found")
        return json.loads(done.stdout) if done.stdout.strip() else None

    def list(self, kind, to=None, labels=""):
        where = ("-n", to) if to else ()
        chosen = ("-l", labels) if labels else ()
        return json.loads(self.kubectl("get", kind, *where, *chosen, "-o", "json").stdout)["items"]

    def apply(self, *things):
        text = json.dumps({"apiVersion": "v1", "kind": "List", "items": list(things)})
        self.kubectl("apply", "-f", "-", given=text)

    def delete(self, kind, name, to=None):
        where = ("-n", to) if to else ()
        self.kubectl("delete", kind, name, *where, "--ignore-not-found", "--wait=true", "--timeout=120s")

    def try_pod(self, pod, account):
        """Asks the API for a pod as this account, without making it. Gives
        who denied it, or None, and the words."""
        done = self.kubectl("create", "--dry-run=server", "-f", "-", f"--as={account}",
                            given=json.dumps(pod), good=False)
        check(f"an answer of the API: {done.stderr}", done.returncode == 0 or denied_by(done.stderr))
        return denied_by(done.stderr) if done.returncode else None, done.stderr

    def refuses(self, thing):
        """Asks the API for anything, without making it. Gives why not, or
        None."""
        done = self.kubectl("create", "--dry-run=server", "-f", "-", given=json.dumps(thing), good=False)
        return done.stderr if done.returncode else None

    def inside(self, pod, command, to, good=True, container="session"):
        """What a shell command prints in a container."""
        done = self.kubectl("-n", to, "exec", pod, "-c", container, "--", "sh", "-c", command, good=good)
        return done.stdout.rstrip("\n") if good else done


def denied_by(text):
    """Which guard of the API refused a pod."""
    for words, name in (
        (f"ValidatingAdmissionPolicy '{POLICY}'", "policy"),
        ("violates PodSecurity", "pod-security"),
        ("cannot create resource", "role"),
    ):
        if words in text:
            return name
    return "another" if "forbidden" in text else None


UNITS = {"": 1, "m": 1e-3, "k": 1e3, "M": 1e6, "G": 1e9, "Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40}


def amount(text):
    """The number of a quantity."""
    found = re.fullmatch(r"([0-9.]+)([a-zA-Z]*)", str(text))
    check(f"a quantity: {text}", found and found[2] in UNITS)
    return float(found[1]) * UNITS[found[2]]


@dataclasses.dataclass
class Want:
    """What a pod of the Studio has to carry."""

    uid: int
    gid: int
    fs_group: int | None
    groups: list
    image: str
    agent: str
    cpu: str
    memory: str
    storage: str
    processes: int
    claim: str
    session: str
    generation: int
    mode: str = "allocated"
    strict: bool = False
    user_namespace: bool = False
    apparmor: str | None = None


def template_faults(pod, want):
    """Each row of the template table that this pod does not meet. What a
    cluster may leave out reads as its default."""
    faults = []
    meta, spec = pod["metadata"], pod["spec"]

    def row(what, holds):
        if not holds:
            faults.append(what)

    labels = meta.get("labels", {})
    for name, value in (("managed-by", "openseat-studio"), ("session-id", want.session),
                        ("generation", str(want.generation))):
        row(f"the label {name} is {labels.get(LABEL + name)}", labels.get(LABEL + name) == value)
    row("there is no label of the installation", labels.get(LABEL + "installation-id"))
    row("there is no label of the owner", labels.get(LABEL + "owner"))
    row("there is no start mark", meta.get("annotations", {}).get(LABEL + "start-mark"))

    row("the account is another", spec.get("serviceAccountName") == ACCOUNT)
    row("a token is mounted", spec.get("automountServiceAccountToken") is False)
    row("it is started again in its place", spec.get("restartPolicy") == "Never")
    for name in ("hostNetwork", "hostPID", "hostIPC"):
        row(f"it has {name}", not spec.get(name))
    wanted = False if want.user_namespace else None
    row(f"hostUsers is {spec.get('hostUsers')}", spec.get("hostUsers") is wanted)

    whole = spec.get("securityContext", {})
    row("the pod may run as root", whole.get("runAsNonRoot") is True)
    row(f"the uid of the pod is {whole.get('runAsUser')}", whole.get("runAsUser") == want.uid)
    row(f"the gid of the pod is {whole.get('runAsGroup')}", whole.get("runAsGroup") == want.gid)
    row(f"fsGroup is {whole.get('fsGroup')}", whole.get("fsGroup") == want.fs_group)
    if want.fs_group is not None:
        row("the kubelet changes the home at each start", whole.get("fsGroupChangePolicy") == "OnRootMismatch")
    row(f"the groups are {whole.get('supplementalGroups')}", whole.get("supplementalGroups", []) == want.groups)
    strict = "Strict" if want.strict or want.mode == "directory" else None
    row(f"supplementalGroupsPolicy is {whole.get('supplementalGroupsPolicy')}",
        whole.get("supplementalGroupsPolicy") == strict)
    row("the pod has no seccomp profile", whole.get("seccompProfile", {}).get("type") == "RuntimeDefault")

    initial, main = spec.get("initContainers", []), spec["containers"]
    row("the containers are others", [c["name"] for c in initial + main] == ["install-agent", "init-pod", "session"])
    row("there is a container that stays beside it", "ephemeralContainers" not in spec)
    for box in initial + main:
        faults += [f"{box['name']}: {f}" for f in _container_faults(box, whole, want)]
    for box in initial:
        ours = want.agent if box["name"] == "install-agent" else want.image
        row(f"{box['name']} is from {box['image']}", box["image"] == ours)
        row(f"{box['name']} starts {box.get('command')}",
            (box.get("command") or [""])[0] in ("/openseat-studio-agent", AGENT))
        row(f"{box['name']} has the Secret", not any(m["name"] == "bootstrap" for m in box.get("volumeMounts", [])))
    session = main[0]
    row(f"the image is {session['image']}", session["image"] == want.image)
    row(f"the session starts {session.get('command')}", session.get("command") == [
        AGENT, "run", "--bootstrap-from-secret", "--max-processes", str(want.processes)])
    row("there is no startup probe", session.get("startupProbe"))
    row("there is no readiness probe", session.get("readinessProbe"))

    faults += _volume_faults(spec, meta["name"], want)
    return faults


def _container_faults(box, whole, want):
    own = box.get("securityContext", {})
    if own.get("runAsUser") != want.uid or own.get("runAsGroup") != want.gid:
        yield "its uid and gid are not written out"
    if own.get("runAsNonRoot") is not True:
        yield "it may run as root"
    if own.get("allowPrivilegeEscalation") is not False:
        yield "it may get more rights"
    if own.get("privileged"):
        yield "it is privileged"
    if own.get("readOnlyRootFilesystem") is not True:
        yield "its root can be written"
    if own.get("capabilities") != {"drop": ["ALL"]}:
        yield f"its capabilities are {own.get('capabilities')}"
    if own.get("seccompProfile", whole.get("seccompProfile", {})).get("type") != "RuntimeDefault":
        yield "it has no seccomp profile"
    armour = own.get("appArmorProfile", whole.get("appArmorProfile"))
    wanted = want.apparmor and {"type": "Localhost", "localhostProfile": want.apparmor}
    if armour != wanted:
        yield f"its AppArmor profile is {armour}"
    for name, value in (("cpu", want.cpu), ("memory", want.memory), ("ephemeral-storage", want.storage)):
        for kind in ("requests", "limits"):
            found = box.get("resources", {}).get(kind, {}).get(name)
            if found is None or amount(found) != amount(value):
                yield f"its {kind} of {name} are {found}"
    if box.get("imagePullPolicy") != "IfNotPresent" or "@sha256:" not in box["image"]:
        yield "its image is not that of a digest"
    if any(p.get("hostPort") for p in box.get("ports", [])):
        yield "it takes a port of the node"
    if "livenessProbe" in box:
        yield "a liveness probe can end it"
    if "envFrom" in box or any("valueFrom" in e for e in box.get("env", [])):
        yield "its environment is taken from elsewhere"


def _volume_faults(spec, pod, want):
    kinds = {}
    for volume in spec.get("volumes", []):
        kind = next((k for k in volume if k != "name"), None)
        kinds[volume["name"]] = kind
        if kind == "emptyDir":
            if "sizeLimit" not in volume["emptyDir"]:
                yield f"the volume {volume['name']} has no limit"
        elif kind == "persistentVolumeClaim":
            if volume[kind]["claimName"] != want.claim:
                yield f"the home is the claim {volume[kind]['claimName']}"
        elif kind == "secret":
            if volume[kind]["secretName"] != f"{pod}-bootstrap":
                yield f"it mounts the Secret {volume[kind]['secretName']}"
        else:
            yield f"it has a volume of the kind {kind}"
    if sorted(kinds.values(), key=str).count("persistentVolumeClaim") != 1:
        yield "it has not one claim"
    single = {}
    for box in spec.get("initContainers", []) + spec["containers"]:
        for mount in box.get("volumeMounts", []):
            path = mount["mountPath"]
            if path.startswith("/etc"):
                single[path] = (mount.get("subPath"), mount.get("readOnly") is True)
            elif not mount.get("readOnly") and kinds.get(mount["name"]) not in ("emptyDir", "persistentVolumeClaim"):
                yield f"{path} can be written"
    if single != {"/etc/passwd": ("passwd", True), "/etc/group": ("group", True)}:
        yield f"below /etc it mounts {single}"


def example_pod(want):
    """The pod as the template has it. The tests of the suite start from it,
    and the pods that the admission rule is asked about."""
    pod, secret = "s-abcdefghijklmnop-g" + str(want.generation), "bootstrap"
    allocated = want.mode == "allocated"

    def box(name, image, command, mounts, **more):
        limits = {"cpu": want.cpu, "memory": want.memory, "ephemeral-storage": want.storage}
        return {
            "name": name, "image": image, "imagePullPolicy": "IfNotPresent", "command": command,
            "resources": {"requests": dict(limits), "limits": dict(limits)},
            "securityContext": {
                "runAsNonRoot": True, "runAsUser": want.uid, "runAsGroup": want.gid, "privileged": False,
                "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"},
            },
            "volumeMounts": [{"name": n, "mountPath": p} | m for n, p, m in mounts], **more,
        }

    fixed = {"readOnly": True}
    agent = ("agent", "/usr/lib/openseat-studio")
    probe = {"exec": {"command": [AGENT, "probe", "startup"]}}
    security = {"runAsNonRoot": True, "runAsUser": want.uid, "runAsGroup": want.gid,
                "seccompProfile": {"type": "RuntimeDefault"}}
    if want.groups:
        security["supplementalGroups"] = list(want.groups)
    if allocated:
        security |= {"fsGroup": want.fs_group, "fsGroupChangePolicy": "OnRootMismatch"}
    if want.strict or not allocated:
        security["supplementalGroupsPolicy"] = "Strict"
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {
            "name": pod,
            "labels": {LABEL + "managed-by": "openseat-studio", LABEL + "installation-id": "i",
                       LABEL + "session-id": want.session, LABEL + "generation": str(want.generation),
                       LABEL + "owner": "o"},
            "annotations": {LABEL + "start-mark": "m"},
        },
        "spec": {
            "serviceAccountName": ACCOUNT, "automountServiceAccountToken": False, "enableServiceLinks": False,
            "restartPolicy": "Never", "securityContext": security,
            **({"hostUsers": False} if want.user_namespace else {}),
            "initContainers": [
                box("install-agent", want.agent, ["/openseat-studio-agent", "install", agent[1]], [(*agent, {})]),
                box("init-pod", want.image, [AGENT, "init-pod"],
                    [(*agent, fixed), ("identity", "/run/openseat-studio-identity", {}), ("home", HOMES, {})]),
            ],
            "containers": [box(
                "session", want.image,
                [AGENT, "run", "--bootstrap-from-secret", "--max-processes", str(want.processes)],
                [(*agent, fixed), ("run", "/run/openseat-studio", {}), ("tmp", "/tmp", {}), ("home", HOMES, {}),
                 (secret, "/run/openseat-studio-bootstrap", fixed),
                 ("identity", "/etc/passwd", fixed | {"subPath": "passwd"}),
                 ("identity", "/etc/group", fixed | {"subPath": "group"})],
                startupProbe=probe, readinessProbe=probe,
            )],
            "volumes": [
                {"name": "agent", "emptyDir": {"sizeLimit": "128Mi"}},
                {"name": "identity", "emptyDir": {"sizeLimit": "16Mi"}},
                {"name": "run", "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"}},
                {"name": "tmp", "emptyDir": {"sizeLimit": want.storage}},
                {"name": "home", "persistentVolumeClaim": {"claimName": want.claim}},
                {"name": secret, "secret": {"secretName": f"{pod}-bootstrap", "defaultMode": 0o444}},
            ],
        },
    }


def claim_name(user):
    return "openseat-studio-home-" + user.replace("-", "")


def claim_faults(claim, user, storage_class, size):
    """What of the home claim of a person is not as the storage table says."""
    spec, labels, faults = claim["spec"], claim["metadata"].get("labels", {}), []
    for what, wanted, found in (
        ("name", claim_name(user), claim["metadata"]["name"]),
        ("user", user, labels.get(LABEL + "user-id")),
        ("access mode", ["ReadWriteOnce"], spec.get("accessModes")),
        ("class", storage_class, spec.get("storageClassName")),
        ("size", size, spec["resources"]["requests"]["storage"]),
    ):
        if wanted != found:
            faults.append(f"the {what} is {found} and not {wanted}")
    if not labels.get(LABEL + "installation-id"):
        faults.append("there is no label of the installation")
    return faults


def example_claim(user, storage_class, size):
    return {
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": claim_name(user), "labels": {LABEL + "installation-id": "i", LABEL + "user-id": user}},
        "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": storage_class,
                 "resources": {"requests": {"storage": size}}},
    }
