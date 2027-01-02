"""What the steps of a part share: the cluster, the Studio in it, its people
and the files of the node, on which the suite runs."""
import ipaddress
import json
import os
import pathlib
import re
import shutil

from cluster import ACCOUNT, Cluster, example_pod, run, Want
from manifests import SPACE, Copy
from runner import check, until
from studio import Studio, reaches_from

ROOT = pathlib.Path(__file__).resolve().parents[3]
# Every size that the steps ask for, with the limits of a small runner.
PROFILES = """
[[profiles]]
name = "no-memory"
cpu = "1"
processes = 512

[[profiles]]
name = "no-cpu"
memory = "1GiB"
processes = 512
"""


# How the guide has the volume of the homes mounted.
HOMES_MOUNT = ["vers=4.2", "hard", "nosuid", "nodev"]


def preset(name, image, profiles=("standard",), types=("terminal",)):
    """A preset for everybody."""
    listed = [json.dumps(list(t)) for t in (types, profiles)]
    return (f'\n[[presets]]\nname = "{name}"\ntitle = "{name}"\nbase = "{image}"\nsession_types = {listed[0]}\n'
            f'resource_profiles = {listed[1]}\nprincipals = ["role:user"]\n')


def inner_certificate(space):
    """The command of docs/kubernetes.md for the certificate that the sessions
    trust. What openssl makes by itself is an authority, and the agents refuse
    one as the certificate of a server."""
    return ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days",
            "3650", "-subj", "/CN=openseat-studio", "-keyout", "tls.key", "-out", "tls.crt",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", f"subjectAltName=DNS:studio.example.com,DNS:openseat-studio.{space}.svc"]


class World:
    def __init__(self, work, several=False):
        env = os.environ
        self.work = pathlib.Path(work)
        self.cluster = Cluster()
        images = {"studio": env["STUDIO_IMAGE"], "agent": env["AGENT_IMAGE"], "session": env["SESSION_IMAGE"]}
        self.next_release = env.get("NEXT_IMAGE")
        for name, image in [*images.items(), *([("the next", self.next_release)] if self.next_release else [])]:
            check(f"{name} is named by its digest: {image}", "@sha256:" in image)
        self.copy = Copy(ROOT / "packaging/kubernetes", self.work / "site", images, env.get("SPACE", SPACE),
                         env.get("INGRESS_NAMESPACE", "ingress-nginx"))
        # The sizes of a runner. Every other line is that of the shipped file.
        self.studio = Studio(self.cluster, self.copy, several)
        self.space, self.sessions = self.copy.space, self.studio.sessions_space("cluster")
        self.campus = self.studio.sessions_space("campus")
        # A namespace that has nothing to do with the Studio.
        self.other = f"{self.space}-other"
        self.control = f"system:serviceaccount:{self.space}:openseat-studio-control"
        self.plugin = env.get("PLUGIN", "kube-router/v1.33.13+k3s2")
        self.node = env["NODE_ADDRESS"]
        self.images = images
        self._people, self._sessions = {}, {}

    # The first installation, as docs/kubernetes.md has it.

    def secrets(self):
        """What the steps 2 and 3 of the guide make."""
        certs, kubectl = self.work / "certs", self.cluster.kubectl
        self.copy.write()
        kubectl("apply", "-k", str(self.copy.place / "account"))
        run("env", "-C", str(certs), *inner_certificate(self.space))
        for name, files in (("openseat-studio-tls", "tls"), ("openseat-studio-public", "public"),
                            ("openseat-studio-content", "public")):
            self.cluster.delete("secret", name, self.space)
            kubectl("-n", self.space, "create", "secret", "tls", name,
                    f"--cert={certs / files}.crt", f"--key={certs / files}.key")

    def install(self, **choices):
        self.studio.install(**choices)
        self.studio.admin = self.person("adm", "--admin")

    # People and sessions that several steps use.

    def person(self, name, *more):
        """This person, who is made when a step first needs them."""
        if name not in self._people:
            self._people[name] = self.studio.add(name, *more)
        return self._people[name]

    def forget(self, name):
        """This person was deleted."""
        del self._people[name]

    def sign_in_again(self):
        """Everybody who was signed in, after a restore."""
        for person in self._people.values():
            person.signs_in_again()

    def running(self, name, **how):
        """A session of this person that goes on between the steps."""
        session = self._sessions.get(name)
        if session is not None and session.seen()["state"] == "running":
            return session
        if session is not None:
            session.end()
        self._sessions[name] = self.person(name).start(**how)
        return self._sessions[name]

    def done_with(self, name):
        """Ends the session that `running` gave."""
        if session := self._sessions.pop(name, None):
            session.end()

    # The scripts of the operator.

    def script(self, name, *arguments, good=True, seconds=420):
        """One of packaging/kubernetes, from the copy that is installed."""
        return run("sh", str(self.copy.place / name), *arguments, good=good, seconds=seconds)

    def network_test(self, backend="cluster", *user):
        """Runs the test of the guide, which records its result. Gives the
        result file, from the lines that it prints."""
        said = self.script("network-test.sh", backend, self.plugin, *user).stdout
        lines = [line for line in said.splitlines() if line.startswith("{")]
        check(f"the lines of both pods: {said[-2000:]}", len(lines) == 2)
        return lines

    def record(self, lines, backend="cluster", good=True):
        """Records a result file, as network-test.sh does at its end."""
        return self.studio.exec(
            "sh", "-c", 'cat >/tmp/result && openseat-studio backend record-network-evidence "$1" --cni "$2"'
            " --result /tmp/result", "sh", backend, self.plugin, given="\n".join(lines) + "\n", good=good)

    # The files of the node.

    def volume(self, claim, space=None):
        """The directory of a claim on this node."""
        space = space or self.sessions
        bound = self.cluster.get("pvc", claim, space)
        check(f"the claim {claim} is bound", bound and bound["spec"].get("volumeName"))
        spec = self.cluster.get("pv", bound["spec"]["volumeName"])["spec"]
        path = pathlib.Path((spec.get("local") or spec.get("hostPath") or {}).get("path", "/"))
        check(f"a volume of this node: {path}", re.match(r"/var/lib/rancher/k3s/storage/.", str(path)))
        return path

    def shared(self):
        """The export with the homes of directory mode, as root of its server."""
        return pathlib.Path("/srv/homes") / self.campus

    def homes(self, people):
        """The export, its volume and the claim "homes". people: uid and gid
        by name."""
        place = self.shared()
        if place.exists():
            shutil.rmtree(place)
        place.mkdir(mode=0o755, parents=True)
        for name, (uid, gid) in people.items():
            (place / name).mkdir(mode=0o700)
            os.chown(place / name, uid, gid)
        name = f"homes-{self.campus}"
        self.cluster.apply(
            self.nfs_volume(name, self.node, (self.campus, "homes")),
            {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
             "metadata": {"name": "homes", "namespace": self.campus},
             "spec": {"accessModes": ["ReadWriteMany"], "storageClassName": "", "volumeName": name,
                      "resources": {"requests": {"storage": "1Gi"}}}})

    # Somebody else in the cluster.

    def plain(self, seconds="600"):
        """A harmless pod that the restricted level takes."""
        return {"automountServiceAccountToken": False, "restartPolicy": "Never", "terminationGracePeriodSeconds": 0,
                "securityContext": {"runAsNonRoot": True, "runAsUser": 65534, "seccompProfile": {"type": "RuntimeDefault"}},
                "containers": [{"name": "session", "image": self.images["session"], "command": ["sleep", seconds],
                                "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}}]}

    def others_pod(self, name, *volumes, uid=65534):
        """A pod for the other namespace, with these volumes at /v0, /v1..."""
        spec = self.plain("infinity")
        spec["securityContext"]["runAsUser"] = uid
        spec["volumes"] = [{"name": f"v{n}", **volume} for n, volume in enumerate(volumes)]
        spec["containers"][0]["volumeMounts"] = [
            {"name": f"v{n}", "mountPath": f"/v{n}"} for n in range(len(volumes))]
        return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": self.other}, "spec": spec}

    def nfs_volume(self, name, server, claim=None, path=None, csi=None):
        """A volume on this server, for this claim of the other namespace or
        for (namespace, claim). csi: attributes for the driver of NFS."""
        where = {"csi": {"driver": "nfs.csi.k8s.io", "volumeHandle": name, "volumeAttributes": csi}} if csi else {
            "nfs": {"server": server, "path": str(path or self.shared())}}
        space, claim = claim if isinstance(claim, tuple) else (self.other, claim)
        return {"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": name}, "spec": {
            "capacity": {"storage": "1Gi"}, "accessModes": ["ReadWriteMany"], "storageClassName": "",
            "persistentVolumeReclaimPolicy": "Retain", "mountOptions": HOMES_MOUNT, **where,
            **({"claimRef": {"namespace": space, "name": claim}} if claim else {})}}

    def others_claim(self, name, volume=None, storage_class=""):
        """A claim of the other namespace."""
        return {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": name, "namespace": self.other},
                "spec": {"accessModes": ["ReadWriteOnce" if storage_class else "ReadWriteMany"],
                         "storageClassName": storage_class, "resources": {"requests": {"storage": "1Gi"}},
                         **({"volumeName": volume} if volume else {})}}

    def runs(self, *things):
        """Makes these in the other namespace, and waits for the pods."""
        self.cluster.apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": self.other}}, *things)
        for name in (t["metadata"]["name"] for t in things if t["kind"] == "Pod"):
            self.cluster.kubectl("-n", self.other, "wait", "pod", name, "--for=condition=Ready", "--timeout=90s")

    def others_reach(self, targets):
        """Which of these a pod reaches that no rule stops. What a session must
        not reach has to be open to it: an address where nothing answers is
        closed to everybody, and would show nothing (after the control run of
        tests/cluster/kubernetes/check-tests.sh of the Hub)."""
        if self.cluster.get("pod", "outsider", self.other) is None:
            self.runs(self.others_pod("outsider"))
        return reaches_from(targets, "outsider", self.other)

    def image(self, name, files, of="session"):
        """An image, that of the sessions, with these files over it, by its
        digest."""
        layer = self.work / f"layer-{name}"
        if layer.exists():
            shutil.rmtree(layer)
        for path, text in files.items():
            (layer / path).parent.mkdir(parents=True, exist_ok=True)
            (layer / path).write_text(text)
        packed, repository = f"{layer}.tar", self.images[of].partition("@")[0]
        run("tar", "-C", str(layer), "--owner=0", "--group=0", "-cf", packed, ".")
        run("crane", "append", "--insecure", "-b", self.images[of], "-f", packed, "-t", f"{repository}:{name}")
        return f"{repository}@{run('crane', 'digest', '--insecure', f'{repository}:{name}').stdout.strip()}"

    def restart_api(self):
        """Starts the API server anew, which is a part of k3s. Pods go on."""
        run("systemctl", "restart", "k3s")
        until("the cluster answers", lambda: self.cluster.kubectl(
            "-n", self.space, "logs", "-l", "app.kubernetes.io/name=openseat-studio", "--tail=1", good=False,
        ).returncode == 0, 120, every=2)
        self.studio.wait()

    def api_addresses(self):
        """The API of the cluster: its Service and what stands behind it."""
        found = self.cluster.get("service", "kubernetes", "default")["spec"]["clusterIPs"]
        slices = self.cluster.list("endpointslices", "default", "kubernetes.io/service-name=kubernetes")
        behind = [(a, p["port"]) for s in slices for e in s["endpoints"] for a in e["addresses"] for p in s["ports"]]
        return [(a, 443) for a in found] + behind

    def probe_pod(self, user, uid, gid, groups, name="openseat-studio-suite"):
        """The right pod of directory mode for this person, to ask the
        admission rule with."""
        want = Want(uid=uid, gid=gid, fs_group=None, groups=groups, image=self.images["session"],
                    agent=self.images["agent"], cpu="1", memory="1Gi", storage="2Gi", processes=512, claim="homes",
                    session="0", generation=1, mode="directory")
        pod = example_pod(want)
        pod["metadata"] |= {"name": name, "namespace": self.campus}
        pod["metadata"]["labels"]["studio.openseat.eu/owner"] = user
        pod["spec"]["volumes"][-1]["secret"]["secretName"] = f"{name}-bootstrap"
        check("the account of the sessions", pod["spec"]["serviceAccountName"] == ACCOUNT)
        return pod


def family(address):
    return ipaddress.ip_address(address).version


def settled(ask, wanted, seconds=40):
    """Waits until a network rule is at work, which is not at once: until the
    answer is the wanted one twice, a second apart."""
    last = [None]

    def twice():
        found = ask()
        good = found == wanted and last[0] == wanted
        last[0] = found
        return good

    until(f"wanted {wanted}", twice, seconds, every=1)
