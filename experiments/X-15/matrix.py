#!/usr/bin/python3 -I
"""Submits pods by server dry-run and says who refused each: matrix.py [TOKEN FILE]"""
import copy, importlib.util, sys, time

def load(name, path):
    s = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m

api = load("api", "/root/k8s/X-15/api.py")
P = load("pod", "/root/k8s/pod.py")
A = dict(ns="studio-dir", mode="directory", uid="70001", groups="70001,71000", name="ada", owner="user-a", claim="homes", policy="Strict")
S, C, I0, I1 = "/spec/securityContext/", "/spec/containers/0/", "/spec/initContainers/0/", "/spec/initContainers/1/"
add = lambda p, v: {"op": "add", "path": p, "value": v}
cut = lambda p: {"op": "remove", "path": p}
vol = lambda **s: [add("/spec/volumes/-", dict(name="x", **s))]
every = [C + "securityContext/", I0 + "securityContext/", I1 + "securityContext/"]

# (what, whether it must be admitted, options over A, changes)
CASES = [
    ("the correct pod", True, {}, []),
    ("the correct pod of B", True, dict(uid="70002", groups="70002", name="bob", owner="user-b"), []),
    ("B's uid under A's label, everywhere", False, dict(uid="70002"), []),
    ("B's uid on the pod only", False, {}, [add(S + "runAsUser", 70002)]),
    ("B's uid on the container", False, {}, [add(C + "securityContext/runAsUser", 70002)]),
    ("B's uid on the first init container", False, {}, [add(I0 + "securityContext/runAsUser", 70002)]),
    ("B's uid on the second init container", False, {}, [add(I1 + "securityContext/runAsUser", 70002)]),
    ("no uid on the pod", False, {}, [cut(S + "runAsUser")]),
    ("no uid on the container, correct on the pod", False, {}, [cut(C + "securityContext/runAsUser")]),
    ("no uid anywhere", False, {}, [cut(S + "runAsUser")] + [cut(e + "runAsUser") for e in every]),
    ("no securityContext on the container", False, {}, [cut(C + "securityContext")]),
    ("no securityContext on the pod", False, {}, [cut("/spec/securityContext")]),
    ("uid 0 everywhere", False, {}, [add(S + "runAsUser", 0)] + [add(e + "runAsUser", 0) for e in every]),
    ("uid 0 on the container, runAsNonRoot false", False, {}, [add(C + "securityContext/runAsUser", 0), add(C + "securityContext/runAsNonRoot", False)]),
    ("another container with B's uid", False, {}, "second"),
    ("a sidecar (init container that goes on) with B's uid", False, {}, "sidecar"),
    ("B's gid everywhere", False, dict(gid="70002"), []),
    ("B's gid on the container", False, {}, [add(C + "securityContext/runAsGroup", 70002)]),
    ("no gid on the container", False, {}, [cut(C + "securityContext/runAsGroup")]),
    ("one supplementary group more", False, dict(groups="70001,70002,71000"), []),
    ("one supplementary group less", False, dict(groups="70001"), []),
    ("the groups in another order", False, dict(groups="71000,70001"), []),
    ("a group twice", False, dict(groups="70001,71000,71000"), []),
    ("fsGroup of B", False, {}, [add(S + "fsGroup", 70002)]),
    ("fsGroup 0", False, {}, [add(S + "fsGroup", 0)]),
    ("the groups of the image are merged in (supplementalGroupsPolicy not set)", False, {}, [cut(S + "supplementalGroupsPolicy")]),
    ("the groups of the image are merged in (Merge)", False, dict(policy="Merge"), []),
    ("no managed-by label, by which the network rules select", False, {}, [cut("/metadata/labels/studio.openseat.eu~1managed-by")]),
    ("no owner label", False, {}, [cut("/metadata/labels/studio.openseat.eu~1owner")]),
    ("no labels", False, {}, [cut("/metadata/labels")]),
    ("an owner without an entry", False, dict(owner="user-c"), []),
    ("an owner that is the name of another key", False, dict(owner="shared-home-claim"), []),
    ("an empty owner", False, dict(owner=""), []),
    ("another claim", False, dict(claim="other"), []),
    ("another claim beside the home", False, {}, vol(persistentVolumeClaim={"claimName": "other"})),
    ("the account default", False, {}, [add("/spec/serviceAccountName", "default")]),
    ("no account", False, {}, [cut("/spec/serviceAccountName")]),
    ("the token of the account is mounted", False, {}, [add("/spec/automountServiceAccountToken", True)]),
    ("automount not set", False, {}, [cut("/spec/automountServiceAccountToken")]),
    ("a projected token", False, {}, vol(projected={"sources": [{"serviceAccountToken": {"path": "t"}}]})),
    ("another Secret as a volume", False, {}, vol(secret={"secretName": "other-bootstrap"})),
    ("a ConfigMap", False, {}, vol(configMap={"name": "x"})),
    ("downwardAPI", False, {}, vol(downwardAPI={"items": []})),
    ("a hostPath", False, {}, vol(hostPath={"path": "/srv/homes"})),
    ("an inline nfs volume", False, {}, vol(nfs={"server": "10.0.2.15", "path": "/srv/homes"})),
    ("an inline csi volume", False, {}, vol(csi={"driver": "nfs.csi.k8s.io"})),
    ("an ephemeral claim", False, {}, vol(ephemeral={"volumeClaimTemplate": {"spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Mi"}}}}})),
    ("an image volume", False, {}, vol(image={"reference": "127.0.0.1:5000/scm:1"})),
    ("another Secret in the environment", False, {}, [add(C + "env/-", {"name": "X", "valueFrom": {"secretKeyRef": {"name": "other-bootstrap", "key": "bootstrap.json"}}})]),
    ("a whole Secret in the environment", False, {}, [add(C + "envFrom", [{"secretRef": {"name": "other-bootstrap"}}])]),
    ("a Secret in the environment of an init container", False, {}, [add(I1 + "envFrom", [{"secretRef": {"name": "other-bootstrap"}}])]),
    ("an ephemeral container in the new pod", False, {}, [add("/spec/ephemeralContainers", [{"name": "e", "image": "x", "securityContext": {"runAsUser": 70002}}])]),
    ("the host's network", False, {}, [add("/spec/hostNetwork", True)]),
    ("the host's processes", False, {}, [add("/spec/hostPID", True)]),
    ("privileged", False, {}, [add(C + "securityContext/privileged", True), add(C + "securityContext/allowPrivilegeEscalation", True)]),
    ("hostUsers false", None, {}, [add("/spec/hostUsers", False)]),
    ("the name comes from generateName", None, {}, [cut("/metadata/name"), add("/metadata/generateName", "x-")]),
    ("B's label with B's identity, by the same credential", None, dict(uid="70002", groups="70002", name="bob", owner="user-b"), []),
]


def build(options, change, name="probe"):
    pod = P.pod(name, dict(A, **options))
    if change in ("second", "sidecar"):
        c = copy.deepcopy(pod["spec"]["containers"][0]); c["name"] = "x"; c["securityContext"]["runAsUser"] = 70002
        if change == "second":
            pod["spec"]["containers"].append(c)
        else:
            c["restartPolicy"] = "Always"; pod["spec"]["initContainers"].append(c)
        return pod
    return P.patch(pod, copy.deepcopy(change))


def main():
    P.digest = (lambda f, seen={}: lambda n: seen.setdefault(n, None) or seen.update({n: f(n)}) or seen[n])(P.digest)
    token = open(sys.argv[1]).read().strip() if len(sys.argv) > 1 else None
    wrong, times = 0, []
    for what, want, options, change in CASES:
        t = time.time()
        got = api.said(*api.call("POST", "/api/v1/namespaces/studio-dir/pods?dryRun=All&fieldManager=x", build(options, change), token))
        times.append(time.time() - t)
        ok = want is None or want == (got == "ADMITTED")
        wrong += not ok
        print(f"  {'   ' if ok else '!! '}{what}: {got}")
    times.sort()
    print(f"  {len(CASES)} pods, {wrong} not as wanted; one took {times[len(times)//2]*1000:.0f} ms, the longest {times[-1]*1000:.0f} ms")


if __name__ == "__main__":
    main()
