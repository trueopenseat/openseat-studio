#!/usr/bin/python3 -I
"""Every policy that selects a session pod, and whether it is one of ours."""
import json, subprocess
OURS = {"openseat-studio-" + n for n in ("default-deny", "allow-dns", "allow-agent", "allow-egress")}
LABELS = {"studio.openseat.eu/managed-by": "openseat-studio", "studio.openseat.eu/session-id": "x", "studio.openseat.eu/generation": "1", "studio.openseat.eu/owner": "x", "studio.openseat.eu/installation-id": "x"}


def selects(s):
    if any(LABELS.get(k) != v and k not in ("studio.openseat.eu/session-id",) for k, v in (s.get("matchLabels") or {}).items()):
        return False
    for e in s.get("matchExpressions") or []:
        have, op, values = LABELS.get(e["key"]), e["operator"], e.get("values") or []
        if not {"In": have in values, "NotIn": have not in values, "Exists": have is not None, "DoesNotExist": have is None}[op]:
            return False
    return True


got = json.loads(subprocess.check_output(["kubectl", "-n", "studio-sessions", "get", "networkpolicy", "-o", "json"]))["items"]
for p in got:
    n = p["metadata"]["name"]
    if selects(p["spec"]["podSelector"]):
        print(f"  {'ours    ' if n in OURS else 'NOT OURS'} {n}")
