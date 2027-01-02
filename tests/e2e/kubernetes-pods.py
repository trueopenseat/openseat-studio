#!/usr/bin/python3 -I
"""Tries the init containers and the canary of the network test in a cluster.

    kubernetes-pods.py AGENT_IMAGE [PART...]     as root on its only node

The parts: allocated groups shell restore refused race signal directory
network. Needs kubectl, crane, openssl, a registry at 127.0.0.1:5000 with
session:1 and busybox:1, the class studio-homes with volumes on this node, an
NFS export at /srv/homes with the script k8s-homes, and network policies that
are enforced. It works in the namespaces "pods" and "pods-dir", which it
makes and removes.

The pods are those of the template (KUBE-01), written out here, so that the
two commands can be tried without the server.
"""
import ipaddress
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

REGISTRY = "127.0.0.1:5000"
AGENT_DIR = "/usr/lib/openseat-studio"
PROGRAM = AGENT_DIR + "/openseat-studio-agent"
MOUNT = "/home/openseat-studio"
OBJECT = "abcdefghijklmnop-g1"
RUNTIME = "/run/openseat-studio/s/" + OBJECT
NS, SHARED = "pods", "pods-dir"
ADA = 2100000001
MANAGED = {"studio.openseat.eu/managed-by": "openseat-studio"}
failed = 0
agent = ""


def run(*command, given=None, good=True):
    done = subprocess.run(command, input=given, capture_output=True, text=True)
    if good and done.returncode:
        raise SystemExit(f"{command}: {done.stderr}")
    return done.stdout.strip()


def kubectl(*command, **how):
    return run("kubectl", *command, **how)


def apply(*objects):
    text = json.dumps({"apiVersion": "v1", "kind": "List", "items": list(objects)})
    kubectl("apply", "-f", "-", given=text)


def check(what, good, seen=""):
    global failed
    failed += not good
    print(("ok      " if good else "FAILED  ") + what + ("" if good else f": {seen}"), flush=True)


def namespace(name):
    levels = {f"pod-security.kubernetes.io/{k}": "restricted" for k in ("enforce", "audit", "warn")}
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": levels}}


def claim(name):
    """A new claim of the class for homes."""
    apply({"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": name, "namespace": NS,
           "annotations": {"volumeType": "local"}},
           "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "studio-homes",
                    "resources": {"requests": {"storage": "1Gi"}}}})
    return name


def on_node(name):
    """The directory of a claim on this node."""
    volume = kubectl("-n", NS, "get", "pvc", name, "-o", "jsonpath={.spec.volumeName}")
    spec = json.loads(kubectl("get", "pv", volume, "-o", "json"))["spec"]
    path = (spec.get("local") or spec["hostPath"])["path"]
    assert path.startswith("/var/lib/rancher/k3s/storage/")
    return pathlib.Path(path)


def image(name, files, base=None, env=()):
    """An image with these files: {path: (mode, content)}."""
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d, "root")
        root.mkdir()
        for path, (mode, content) in files.items():
            file = root / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(content)
            file.chmod(mode)
        layer = f"{d}/layer.tar"
        run("tar", "-C", str(root), "--owner=0", "--group=0", "--mtime=@0", "-cf", layer, ".")
        tag = f"{REGISTRY}/pods/{name}:dev"
        run("crane", "append", "--platform", "linux/amd64", *(["-b", f"{REGISTRY}/{base}"] if base else []),
            "-f", layer, "-t", tag)
        if env:
            run("crane", "mutate", *[a for e in env for a in ("--env", e)], "-t", tag, tag)
    return f"{REGISTRY}/pods/{name}@{run('crane', 'digest', tag)}"


def session_image():
    return f"{REGISTRY}/session@{run('crane', 'digest', f'{REGISTRY}/session:1')}"


def pod(name, *, ns=NS, mode="allocated", user="ada", uid=ADA, gid=None, groups=(), told=None, home, img=None,
        shell=True, script="exit 0", command=None, strict=False, fs_group=True, apparmor=None):
    """The pod of a session. `told` changes what init-pod is told of the ids."""
    gid = gid or uid
    told = {"uid": uid, "gid": gid, "groups": groups} | (told or {})
    ids = {"runAsNonRoot": True, "runAsUser": uid, "runAsGroup": gid, "seccompProfile": {"type": "RuntimeDefault"}}
    outer = dict(ids)
    if groups:
        outer["supplementalGroups"] = list(groups)
    if mode == "allocated" and fs_group:
        outer |= {"fsGroup": gid, "fsGroupChangePolicy": "OnRootMismatch"}
    if strict or mode == "directory":
        outer["supplementalGroupsPolicy"] = "Strict"
    if apparmor:
        outer["appArmorProfile"] = {"type": "Localhost", "localhostProfile": apparmor}
    inner = ids | {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}, "privileged": False,
                   "readOnlyRootFilesystem": True}
    size = {"cpu": "200m", "memory": "256Mi", "ephemeral-storage": "256Mi"}
    at = lambda volume, path, **more: {"name": volume, "mountPath": path, **more}
    common = [at("agent", AGENT_DIR, readOnly=True), at("run", "/run/openseat-studio"), at("tmp", "/tmp"),
              at("home", MOUNT)]
    own = [at("identity", "/etc/" + f, subPath=f, readOnly=True) for f in ("passwd", "group")]
    directory = f"{MOUNT}/" + ("home" if mode == "allocated" else user)
    env = [{"name": k, "value": v} for k, v in (("HOME", directory), ("USER", user),
                                                ("OPENSEAT_STUDIO_RUNTIME_DIR", RUNTIME))]
    init = [PROGRAM, "init-pod", "--identity-mode", mode, "--uid", str(told["uid"]), "--gid", str(told["gid"]),
            "--groups", ",".join(map(str, sorted(told["groups"]))), "--name", user]
    if shell:
        init.append("--needs-shell")

    def box(name, img, command, mounts):
        return {"name": name, "image": img, "imagePullPolicy": "IfNotPresent", "command": command, "env": env,
                "securityContext": inner, "resources": {"requests": size, "limits": size}, "volumeMounts": mounts}

    img = img or session_image()
    empty = lambda name, size, **more: {"name": name, "emptyDir": {"sizeLimit": size, **more}}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns, "labels": MANAGED}, "spec": {
        "automountServiceAccountToken": False, "enableServiceLinks": False, "restartPolicy": "Never",
        "terminationGracePeriodSeconds": 1, "securityContext": outer,
        "initContainers": [
            box("install-agent", agent, ["/openseat-studio-agent", "install", AGENT_DIR], [at("agent", AGENT_DIR)]),
            box("init-pod", img, init, common + [at("identity", "/run/openseat-studio-identity")])],
        "containers": [box("session", img, command or ["/bin/sh", "-c", script], common + own)],
        "volumes": [empty("agent", "128Mi"), empty("identity", "16Mi"), empty("run", "16Mi", medium="Memory"),
                    empty("tmp", "256Mi"), {"name": "home", "persistentVolumeClaim": {"claimName": home}}]}}


def state(ns, name):
    return json.loads(kubectl("-n", ns, "get", "pod", name, "-o", "json"))


def wait(ns, name, phases=("Succeeded", "Failed"), seconds=120):
    for _ in range(seconds * 2):
        now = state(ns, name)
        if now["status"].get("phase") in phases:
            return now
        time.sleep(0.5)
    events = kubectl("-n", ns, "get", "events", "--field-selector", f"involvedObject.name={name}")
    raise SystemExit(f"{name} is {now['status'].get('phase')} after {seconds} s\n{events}")


def gone(ns, *names):
    kubectl("-n", ns, "delete", "pod", *names, "--ignore-not-found", "--wait=true", "--grace-period=1")


def start(name="s", ns=NS, **how):
    """One start: the exit code and the message of init-pod, and the log of the session."""
    apply(pod(name, ns=ns, **how))
    now = wait(ns, name)
    inits = {c["name"]: c["state"].get("terminated", {}) for c in now["status"].get("initContainerStatuses", [])}
    init = inits.get("init-pod", {})
    ran = "terminated" in now["status"]["containerStatuses"][0]["state"]
    log = kubectl("-n", ns, "logs", name, "-c", "session", good=False) if ran else None
    of_init = kubectl("-n", ns, "logs", name, "-c", "init-pod", good=False)
    gone(ns, name)
    if inits["install-agent"].get("exitCode") != 0:
        raise SystemExit(f"install-agent: {inits}")
    return init.get("exitCode"), init.get("message", "").strip(), log, of_init


def refused(what, code, says, **how):
    seen = start(**how)
    check(f"{what}: exit {code}, no session", seen[0] == code and says in seen[1] and seen[2] is None, seen)


def facts(path):
    s = os.lstat(path)
    return s.st_uid, s.st_gid, s.st_mode & 0o7777


LOOK = r"""
id; echo "names $(id -un) $(id -gn) $(id -G)"; getent passwd ada; getent passwd root nobody | wc -l
python3 -I -c 'import pwd,os; print("python", pwd.getpwuid(os.getuid()).pw_dir)'
ssh -G host.example | grep '^user '
for f in passwd group; do echo x >>/etc/$f; chmod 666 /etc/$f; rm -f /etc/$f; done 2>/dev/null
echo x >/usr/lib/openseat-studio/openseat-studio-agent; rm -f /usr/lib/openseat-studio/openseat-studio-agent
getent passwd ada | md5sum; stat -c '%n %u %a' "$HOME" /home/openseat-studio/state "$OPENSEAT_STUDIO_RUNTIME_DIR"
ls /run; date >>~/starts; wc -l <~/starts
"""


def part_allocated():
    home = claim("allocated")
    for turn in (1, 2):
        code, message, log, _ = start(home=home, script=LOOK)
        check(f"start {turn} works and says nothing", code == 0 and message == "", (code, message))
        for text in (f"ada:x:{ADA}:{ADA}:ada:{MOUNT}/home:/bin/bash", f"names ada ada {ADA}\n",
                     f"python {MOUNT}/home", "user ada", f"{MOUNT}/home {ADA} 2700", f"{MOUNT}/state {ADA} 2700",
                     f"{RUNTIME} {ADA} 700"):
            check(f"start {turn}: {text.strip()}", text in log + "\n", log)
        check(f"start {turn}: the volume of init-pod is not in the session", "openseat-studio-identity" not in log, log)
        check(f"start {turn}: the home is the same one", log.endswith(f"\n{turn}"), log)
        check(f"start {turn}: root and nobody of the image are there", "\n2\n" in log, log)
    refused("another uid than expected", 12, f"{ADA} and not {ADA + 1}", home=home,
            told={"uid": ADA + 1, "gid": ADA + 1})
    refused("another gid than expected", 12, "the gid", home=home, told={"gid": ADA + 1})


def part_groups():
    home = claim("groups")
    files = {"etc/passwd": (0o644, f"root:x:0:0::/:/bin/sh\nada:x:{ADA}:5::/:/bin/sh\n"),
             "etc/group": (0o644, "root:x:0:\nextra:x:777:ada\nother:x:778:root\n")}
    img = image("groups", files, "session:1")
    refused("a group that the image adds", 12, ": 777.", home=home, img=img)
    code, _, log, _ = start(home=home, img=img, strict=True, script="id; id ada; grep extra /etc/group")
    one = f"uid={ADA}(ada) gid={ADA}(ada) groups={ADA}(ada)"
    check("with Strict the group is absent, also by name", code == 0 and log == f"{one}\n{one}\nextra:x:777:", log)


def part_shell():
    home = claim("shell")
    refused("an image without a shell, where one is needed", 13, "/bin/bash", home=home, img=agent)
    code, message, log, _ = start(home=home, img=agent, shell=False, command=[PROGRAM, "--version"])
    check("the same image where none is needed", code == 0 and "openseat-studio-agent" in (log or ""), (code, message))
    # A shell that cannot be run, and variables for the loader of the image:
    # whoever used one of them would fail.
    trap = {"bin/bash": (0o755, "\x7fELF no program"), "etc/ld.so.preload": (0o644, "/evil.so\n"),
            "etc/passwd": (0o644, "root:x:0:0::/:/bin/sh\n")}
    img = image("trap", trap, env=("LD_PRELOAD=/evil.so", "PATH=/evil", "BASH_ENV=/evil"))
    code, message, _, _ = start(home=home, img=img, command=[PROGRAM, "--version"])
    check("init-pod starts nothing of the image", code == 0, (code, message))
    # A pipe there already stops the runtime of the node, before any program.
    img = image("long", {"bin/sh": (0o755, "x"), "etc/passwd": (0o644, "# nobody\n" * 500_000)})
    refused("an /etc/passwd of the image that is too long", 1, "/etc/passwd of the image", home=home, img=img)


def close(root):
    """The root of a claim as after a copy to another volume: no group has it."""
    os.chown(root, 0, 0)
    root.chmod(0o755)


def part_restore():
    home = claim("restore")
    start(home=home, script="umask 077; echo secret >~/key; mkdir ~/dir")
    close(on_node(home))
    code, message, log, of_init = start(home=home, script="stat -c '%u %g %a' ~ ~/key ~/dir ~/../state")
    check("the first start after a restore works", code == 0, (code, message))
    lines = message.splitlines()
    for name in ("home", "state"):
        text = f"from {MOUNT}/{name}: the mode was 2770 and is 2700."
        check(f"the repair of {name} is in the message and in the log",
              sum(text in l for l in lines) == 1 and text in of_init, (message, of_init))
    ids = f"{ADA} {ADA}"
    check("only the two directories are closed again", log == f"{ids} 2700\n{ids} 660\n{ids} 2770\n{ids} 2700", log)
    code, message, _, of_init = start(home=home)
    check("the next start repairs nothing", (code, message, of_init) == (0, "", ""), (code, message, of_init))


def part_refused():
    home = claim("refused")
    start(home=home, script="echo mine >~/file")
    root = on_node(home)
    for name in ("home", "state"):
        place = root / name
        for gid, mode in ((ADA, 0o777), (ADA, 0o2702), (5, 0o770)):
            os.chown(place, ADA, gid)
            place.chmod(mode)
            refused(f"{name} with the group {gid} and the mode {mode:o}", 11, f"{MOUNT}/{name} has the mode", home=home)
            check("  it is unchanged", facts(place) == (ADA, gid, mode), facts(place))
        os.chown(place, 1000, ADA)
        place.chmod(0o700)
        refused(f"{name} of another uid", 11, "belongs to the uid 1000", home=home)
        check("  it is unchanged", facts(place) == (1000, ADA, 0o700), facts(place))
        os.chown(place, ADA, ADA)
    # What a program of the person can do to its own claim.
    for target in ("/", "state", "/tmp", "/proc/1/root", "nowhere"):
        start(home=home, script=f"cd ~/.. && mv home away && ln -s {target} home")
        before = facts(root / "state")
        refused(f"a link to {target} in the place of the home", 11, "is a link", home=home)
        check("  nothing behind it changed", facts(root / "state") == before and not (root / "nowhere").exists())
        (root / "home").unlink()
        (root / "away").rename(root / "home")
    other = claim("unhonoured")
    start(home=other)
    close(on_node(other))
    refused("a claim that the driver did not give to the group", 11, f"{MOUNT} cannot be written", home=other,
            fs_group=False)
    code, _, log, _ = start(home=home, script="cat ~/file")
    check("the files are still there", (code, log) == (0, "mine"), (code, log))


def part_race():
    """A program of the person, in a pod that still runs, changes the home all the time."""
    home = claim("race")
    start(home=home)
    root = on_node(home)
    script = ("cd /home/openseat-studio; mkdir -p other; chmod 770 other; "
              "exec python3 -c '\nimport os\nwhile True:\n"
              "  for f in (lambda: os.rename(\"home\", \"away\"), lambda: os.symlink(\"other\", \"home\"),\n"
              "            lambda: os.unlink(\"home\"), lambda: os.rename(\"away\", \"home\"),\n"
              "            lambda: os.chmod(\"home\", 0o770)):\n"
              "    try: f()\n    except OSError: pass\n'")
    apply(pod("racer", home=home, script=script))
    wait(NS, "racer", ("Running",))
    time.sleep(2)
    codes = []
    for _ in range(8):
        code, message, _, _ = start(home=home)
        codes.append(code)
        check(f"a start during the race ends with 0, 10 or 11: {code}", code in (0, 10, 11), message)
        check("  the other directory is unchanged", facts(root / "other")[2] & 0o777 == 0o770, facts(root / "other"))
    gone(NS, "racer")
    print("        codes:", codes)


def part_signal():
    home = claim("signal")
    # The default profile of containerd in short, and one rule about signals.
    rules = """abi <abi/3.0>,
include <tunables/global>
profile pods-no-signal flags=(attach_disconnected,mediate_deleted) {
  include <abstractions/base>
  network,
  capability,
  file,
  umount,
  deny signal,
  deny mount,
}
"""
    run("apparmor_parser", "-r", given=rules)
    try:
        refused("a node that refuses signals", 14, "AppArmor", home=home, apparmor="pods-no-signal")
    finally:
        run("apparmor_parser", "-R", given=rules)


def part_directory():
    apply(namespace(SHARED))
    run("k8s-homes", SHARED)
    export = pathlib.Path("/srv/homes", SHARED)
    who = {"ns": SHARED, "mode": "directory", "uid": 70001, "home": "homes"}
    code, message, log, _ = start(**who, groups=(70010, 70011), script="id; echo $HOME; touch ~/w; ls ../bob")
    groups = "70001(ada),70010(g70010),70011(g70011)"
    check("a session on the shared home", code == 0 and f"groups={groups}" in log and f"{MOUNT}/ada" in log,
          (code, message, log))
    refused("a home that is not there", 10, f"{MOUNT}/carol does not exist", **who, user="carol")
    check("  nothing was made on the export", sorted(p.name for p in export.iterdir()) == ["ada", "bob"])
    before = facts(export / "bob")
    refused("the home of another person", 11, "belongs to the uid 70002", **who, user="bob")
    check("  it is unchanged", facts(export / "bob") == before)
    (export / "ada").chmod(0o770)
    refused("a home that its group can write", 11, "0770", **who)
    check("  it is not repaired", facts(export / "ada")[2] == 0o770)
    (export / "ada").chmod(0o700)
    (export / "dora").symlink_to("ada")
    refused("a link to a home", 11, "is a link", **who, user="dora")
    refused("a group too few", 12, "lacks groups of the session: 70010", **who, told={"groups": (70010,)})


def policy(name, spec):
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": name, "namespace": NS}, "spec": spec}


def egress(to, ports):
    ports = [{"protocol": protocol, "port": port} for protocol, port in ports]
    return {"podSelector": {"matchLabels": MANAGED}, "policyTypes": ["Egress"], "egress": [{"to": to, "ports": ports}]}


SERVER = """
import http.server, ssl, socket
class Server(http.server.ThreadingHTTPServer): address_family = socket.AF_INET6
s = Server(("::", 8443), http.server.BaseHTTPRequestHandler)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()
"""


def canary(name, args, env=()):
    """A pod of the network test: the agent image alone, as the session container."""
    out = pod(name, home="none", img=agent, command=["/openseat-studio-agent", "network-canary", *args])
    spec = out["spec"]
    spec["containers"][0] |= {"volumeMounts": [], "env": [{"name": k, "value": v} for k, v in env]}
    del spec["initContainers"], spec["volumes"]
    return out


def part_network():
    host = f"studio.{NS}.svc"
    with tempfile.TemporaryDirectory() as d:
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days",
            "2", "-subj", "/CN=studio", "-addext", f"subjectAltName=DNS:{host}",
            "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", f"{d}/k", "-out", f"{d}/c")
        key, cert = pathlib.Path(d, "k").read_text(), pathlib.Path(d, "c").read_text()
    server = pod("studio", home="none", command=["python3", "-I", "-c", SERVER])
    server["metadata"]["labels"] = {"app": "studio"}
    spec = server["spec"]
    del spec["initContainers"]
    spec["volumes"] = [{"name": "tls", "secret": {"secretName": "tls"}}]
    spec["containers"][0]["volumeMounts"] = [{"name": "tls", "mountPath": "/tls"}]
    apply({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "tls", "namespace": NS},
           "stringData": {"tls.crt": cert, "tls.key": key}}, server,
          {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "studio", "namespace": NS},
           "spec": {"ipFamilyPolicy": "RequireDualStack", "selector": {"app": "studio"},
                    "ports": [{"port": 443, "targetPort": 8443}]}},
          policy("deny", {"podSelector": {"matchLabels": MANAGED}, "policyTypes": ["Ingress", "Egress"]}),
          policy("dns", egress([{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                                 "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}], [("UDP", 53), ("TCP", 53)])),
          policy("agent", egress([{"podSelector": {"matchLabels": {"app": "studio"}}}], [("TCP", 8443)])),
          canary("listens", ["listen"]))
    wait(NS, "studio", ("Running",))
    listens = wait(NS, "listens", ("Running",))
    peers = [a["ip"] for a in listens["status"]["podIPs"]]
    storage = "10.0.2.15"
    args = ["try", "--url", f"https://{host}/api/v1/agent/connect", "--peers", ",".join(peers),
            "--storage-servers", storage]

    def result(name, cert=cert):
        apply(canary(name, args, [("OPENSEAT_STUDIO_CANARY_TRUST_ANCHOR", cert)]))
        ended = wait(NS, name)["status"]["containerStatuses"][0]["state"]["terminated"]
        log = kubectl("-n", NS, "logs", name)
        gone(NS, name)
        check(f"{name}: one line and the exit code 0", ended["exitCode"] == 0 and len(log.splitlines()) == 1, log)
        return json.loads(log), ended.get("message", "")

    own = json.loads(kubectl("-n", NS, "logs", "listens"))
    check("the second pod listens at both addresses", own["families"] == ["ipv4", "ipv6"] and
          sorted(a["address"] for a in own["attempts"]) == sorted(peers) and
          all((a["target"], a["reached"]) == ("own_listener", "yes") for a in own["attempts"]), own)

    controls = ("dns", "agent_url")
    line, message = result("enforced")
    print("        " + json.dumps(line))
    tried = lambda line, target: {a["family"]: a["reached"] for a in line["attempts"] if a["target"] == target}
    open_ = [a for a in line["attempts"] if a["target"] not in controls and a["reached"] == "yes"]
    check("the rules block every target", not open_ and message == "", (open_, message))
    check("TLS works in both families", tried(line, "agent_url") == {"ipv4": "yes", "ipv6": "yes"}, line)
    check("the resolver answers", tried(line, "dns")["ipv4"] == "yes", line)
    check("the session, the API and the storage are tried", tried(line, "session") == {"ipv4": "no", "ipv6": "no"} and
          tried(line, "kubernetes_api")["ipv4"] == "no" and tried(line, "storage_server") == {"ipv4": "no"}, line)
    v6 = [a for a in line["attempts"] if a["target"] == "metadata" and ipaddress.ip_address(a["address"]).version == 6]
    check("metadata is tried at five addresses", len(v6) == 2 and
          sum(a["target"] == "metadata" for a in line["attempts"]) == 5, line)

    line, message = result("untrusted", cert=run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                           "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=other", "-keyout", "/dev/null"))
    check("another certificate is no way to the Studio, and the message says why",
          set(tried(line, "agent_url").values()) == {"no"} and "No TLS with" in message, (line, message))

    every = {"podSelector": {}, "policyTypes": ["Ingress", "Egress"], "ingress": [{}], "egress": [{}]}
    apply(policy("another", every))
    time.sleep(10)
    line, _ = result("reopened")
    check("a policy that opens everything is seen", set(tried(line, "session").values()) == {"yes"} and
          tried(line, "kubernetes_api")["ipv4"] == "yes" and tried(line, "storage_server") == {"ipv4": "yes"} and
          all(a["reached"] == "yes" for a in line["attempts"] if a["target"] == "metadata"), line)
    began = time.monotonic()
    kubectl("-n", NS, "delete", "pod", "listens", "--grace-period=30", "--wait=true")
    check("the second pod ends when it is asked", time.monotonic() - began < 15, time.monotonic() - began)


def main():
    global agent
    agent, *parts = sys.argv[1:]
    known = {n[5:]: f for n, f in globals().items() if n.startswith("part_")}
    for ns in (NS, SHARED):
        run("k8s-clean", ns)
    apply(namespace(NS))
    # The service account of a new namespace comes a moment later.
    while kubectl("-n", NS, "get", "serviceaccount", "default", good=False) == "":
        time.sleep(0.5)
    try:
        for name in parts or known:
            print(f"== {name}", flush=True)
            known[name]()
    finally:
        for ns in (NS, SHARED):
            run("k8s-clean", ns)
    print(f"{failed} failed")
    sys.exit(failed > 0)


if __name__ == "__main__":
    main()
