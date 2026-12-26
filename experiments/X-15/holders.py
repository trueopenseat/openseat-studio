#!/usr/bin/python3 -I
"""Who may make a pod in the session namespace, and who may write the mapping,
from the roles and bindings: holders.py NAMESPACE"""
import importlib.util, sys
s = importlib.util.spec_from_file_location("api", "/root/k8s/X-15/api.py"); api = importlib.util.module_from_spec(s); s.loader.exec_module(api)
NS = sys.argv[1]
G = "/apis/rbac.authorization.k8s.io/v1"
get = lambda p: api.call("GET", p)[1]["items"]
WORK = {"pods": "", "replicationcontrollers": "", "deployments": "apps", "statefulsets": "apps", "daemonsets": "apps", "replicasets": "apps", "jobs": "batch", "cronjobs": "batch"}
hit = lambda want, have: want in have or "*" in have


def rights(rule):
    verbs, groups, kinds, names = (rule.get(k) or [] for k in ("verbs", "apiGroups", "resources", "resourceNames"))
    for kind, group in WORK.items():
        if hit("create", verbs) and hit(group, groups) and hit(kind, kinds):
            yield "makes " + kind
    if any(hit(v, verbs) for v in ("create", "update", "patch", "delete")) and hit("", groups) and hit("configmaps", kinds) and (not names or "openseat-studio-owner-mapping" in names):
        yield "writes the mapping"
    if hit("impersonate", verbs):
        yield "may act as others"
    if hit("create", verbs) and hit("", groups) and hit("serviceaccounts/token", kinds):
        yield "makes tokens of accounts"
    if any(hit(v, verbs) for v in ("update", "patch")) and hit("", groups) and hit("pods/ephemeralcontainers", kinds):
        yield "adds ephemeral containers"
    if any(hit(v, verbs) for v in ("bind", "escalate")) and hit("rbac.authorization.k8s.io", groups):
        yield "gives rights"
    if any(hit(v, verbs) for v in ("create", "update", "patch", "delete")) and hit("admissionregistration.k8s.io", groups):
        yield "writes admission objects"


roles = {("ClusterRole", None, r["metadata"]["name"]): r for r in get(G + "/clusterroles")}
roles |= {("Role", NS, r["metadata"]["name"]): r for r in get(f"{G}/namespaces/{NS}/roles")}
found = {}
for b in get(G + "/clusterrolebindings") + get(f"{G}/namespaces/{NS}/rolebindings"):
    ref = b["roleRef"]
    role = roles.get((ref["kind"], NS if ref["kind"] == "Role" else None, ref["name"]))
    can = sorted({r for rule in (role or {}).get("rules") or [] for r in rights(rule)})
    for who in b.get("subjects") or [] if can else []:
        name = f"{who['kind']} {who.get('namespace', '')}{'/' if 'namespace' in who else ''}{who['name']}"
        found.setdefault(name, {}).setdefault(ref["name"], set()).update(can)
exempt = lambda n: n == "Group system:masters" or n.startswith("ServiceAccount kube-system/") or n.startswith("User system:kube-")
for name in sorted(found, key=lambda n: (exempt(n), n)):
    can = sorted({c for v in found[name].values() for c in v})
    print(f"  {'exempt ' if exempt(name) else 'OTHER  '}{name}: {', '.join(can)}  ({', '.join(sorted(found[name]))})"[:260])
