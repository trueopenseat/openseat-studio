#!/usr/bin/python3 -I
"""The API of the cluster over HTTPS, with the certificate of the operator or
with a token. Used by the other scripts of this directory."""
import base64, http.client, json, os, re, ssl, sys, tempfile

CONFIG = open("/etc/rancher/k3s/k3s.yaml").read()
OLD = {}


def _context():
    c = ssl.create_default_context(cadata=base64.b64decode(re.search(r"certificate-authority-data: (\S+)", CONFIG)[1]).decode())
    return c


def _own():
    c = _context()
    with tempfile.NamedTemporaryFile() as f:
        for k in ("client-certificate-data", "client-key-data"):
            f.write(base64.b64decode(re.search(k + r": (\S+)", CONFIG)[1]))
        f.flush()
        c.load_cert_chain(f.name)
    return c


def call(method, path, body=None, token=None, kind="application/json"):
    c = OLD.get(token) or http.client.HTTPSConnection("127.0.0.1", 6443, timeout=60, context=_context() if token else _own())
    OLD[token] = c
    head = {"Content-Type": kind, "Accept": "application/json"}
    if token:
        head["Authorization"] = "Bearer " + token
    try:
        c.request(method, path, None if body is None else json.dumps(body), head)
        r = c.getresponse()
    except (http.client.HTTPException, OSError):
        OLD.pop(token)
        raise
    return r.status, json.loads(r.read())


def said(status, answer):
    """yes, or who refused and why"""
    if status < 300:
        return "ADMITTED"
    m = answer.get("message", "")
    if "violates PodSecurity" in m:
        return "refused by PodSecurity: " + m.split("violates PodSecurity", 1)[1][:150]
    if "ValidatingAdmissionPolicy" in m:
        return "refused by the policy: " + m.split("denied request: ", 1)[-1][:170]
    return f"refused, {status}: {m[:220]}"
