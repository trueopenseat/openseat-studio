#!/usr/bin/python3 -I
"""Builds the pod of a session, every field written out.

    pod.py NAME uid=2100000001 [key=value ...] [change=JSON-PATCH] | kubectl apply -f -

Keys: ns, uid, gid, groups=1,2, name, mode=allocated|directory, claim, owner,
image, run=SHELL TEXT, host_users=false, policy=Strict, apparmor=PROFILE,
fsgroup, change_policy=none|Always|OnRootMismatch (the default). A change is a JSON patch (add, replace, remove) of the finished pod.
"""
import json, subprocess, sys

R = "127.0.0.1:5000"


def digest(name):
    d = subprocess.run(["crane", "digest", "--insecure", f"{R}/{name}:1"], capture_output=True, text=True, check=True)
    return f"{R}/{name}@{d.stdout.strip()}"


def pod(name, o):
    uid = int(o.get("uid", 2100000001))
    gid = int(o.get("gid", uid))
    groups = [int(g) for g in o.get("groups", "").split(",") if g]
    directory = o.get("mode", "allocated") == "directory"
    user = o.get("name", "session-user")
    home = "/home/openseat-studio/" + (user if directory else "home")
    image, agent = digest(o.get("image", "scm")), digest("agent")
    size = {"cpu": o.get("cpu", "500m"), "memory": o.get("memory", "256Mi"), "ephemeral-storage": "256Mi"}
    ids = {"runAsNonRoot": True, "runAsUser": uid, "runAsGroup": gid}
    safe = dict(ids, allowPrivilegeEscalation=False, capabilities={"drop": ["ALL"]}, privileged=False,
                readOnlyRootFilesystem=True, seccompProfile={"type": "RuntimeDefault"})
    mounts = [
        {"name": "agent", "mountPath": "/usr/lib/openseat-studio", "readOnly": True},
        {"name": "run", "mountPath": "/run/openseat-studio"},
        {"name": "tmp", "mountPath": "/tmp"},
        {"name": "home", "mountPath": "/home/openseat-studio"},
    ]
    bin = "/usr/lib/openseat-studio/openseat-studio-agent"

    def box(name, image, command, mounts, **more):
        return dict(name=name, image=image, imagePullPolicy="IfNotPresent", command=command, securityContext=json.loads(json.dumps(safe)),
                    resources={"requests": size, "limits": size}, volumeMounts=mounts, **more)

    init = [bin, "init-pod", "--uid", str(uid), "--gid", str(gid), "--name", user, "--home", home,
            "--out", "/identity", "--mode", "directory" if directory else "allocated"]
    if groups:
        init += ["--groups", ",".join(map(str, groups))]
    outer = dict(ids, seccompProfile={"type": "RuntimeDefault"})
    if groups:
        outer["supplementalGroups"] = groups
    if not directory:
        outer["fsGroup"] = int(o.get("fsgroup", gid))
        if o.get("change_policy", "OnRootMismatch") != "none":
            outer["fsGroupChangePolicy"] = o.get("change_policy", "OnRootMismatch")
    if "policy" in o:
        outer["supplementalGroupsPolicy"] = o["policy"]
    if "apparmor" in o:
        outer["appArmorProfile"] = {"type": "Localhost", "localhostProfile": o["apparmor"]}
    own = [{"name": "identity", "mountPath": "/etc/" + f, "subPath": f, "readOnly": True} for f in ("passwd", "group")]
    boot = [{"name": "bootstrap", "mountPath": "/run/openseat-studio-bootstrap", "readOnly": True}]
    env = [{"name": k, "value": v} for k, v in (("HOME", home), ("USER", user))]
    spec = {
        "serviceAccountName": "openseat-studio-session-account",
        "automountServiceAccountToken": False,
        "enableServiceLinks": False,
        "restartPolicy": "Never",
        "terminationGracePeriodSeconds": 5,
        "securityContext": outer,
        "initContainers": [
            box("install-agent", agent, ["/openseat-studio-agent", "install", "/usr/lib/openseat-studio"],
                [{"name": "agent", "mountPath": "/usr/lib/openseat-studio"}]),
            box("init-pod", image, init, mounts + [{"name": "identity", "mountPath": "/identity"}]),
        ],
        "containers": [box("session", image, ["/bin/sh", "-c", o.get("run", "exec sleep 3600")], mounts + own + boot, env=env)],
        "volumes": [
            {"name": "agent", "emptyDir": {"sizeLimit": "128Mi"}},
            {"name": "identity", "emptyDir": {"sizeLimit": "16Mi"}},
            {"name": "run", "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"}},
            {"name": "tmp", "emptyDir": {"sizeLimit": "256Mi"}},
            {"name": "home", "persistentVolumeClaim": {"claimName": o.get("claim", "home-" + user)}},
            {"name": "bootstrap", "secret": {"secretName": name + "-bootstrap", "defaultMode": 0o444}},
        ],
    }
    if o.get("host_users") == "false":
        spec["hostUsers"] = False
    labels = {"studio.openseat.eu/" + k: v for k, v in (
        ("managed-by", "openseat-studio"), ("installation-id", "test"), ("session-id", name), ("generation", "1"),
        ("owner", o.get("owner", user)))}
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": o.get("ns", "studio-sessions"), "labels": labels}, "spec": spec}


def patch(doc, steps):
    for s in steps:
        *way, last = [p.replace("~1", "/").replace("~0", "~") for p in s["path"].split("/")[1:]]
        at = doc
        for p in way:
            at = at[int(p)] if isinstance(at, list) else at.setdefault(p, {})
        if isinstance(at, list):
            if s["op"] == "add":
                at.insert(len(at) if last == "-" else int(last), s["value"])
            elif s["op"] == "remove":
                del at[int(last)]
            else:
                at[int(last)] = s["value"]
        elif s["op"] == "remove":
            del at[last]
        else:
            at[last] = s["value"]
    return doc


def main():
    name, *rest = sys.argv[1:]
    o = dict(a.split("=", 1) for a in rest)
    print(json.dumps(patch(pod(name, o), json.loads(o.get("change", "[]")))))


if __name__ == "__main__":
    main()
