#!/usr/bin/python3 -I
"""Pods with one container for each command:  pods.py NAME CONTROLLER "ARGS" ["ARGS" ...]"""
import json, sys
name, controller, *commands = sys.argv[1:]
ip = {"nginx": "10.43.0.81", "traefik": "10.43.0.82"}[controller]
print(json.dumps({
    "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "x16", "labels": {"app": "load"}},
    "spec": {
        "restartPolicy": "Never", "automountServiceAccountToken": False, "terminationGracePeriodSeconds": 1,
        "hostAliases": [{"ip": ip, "hostnames": [controller + ".studio.example"]}],
        "volumes": [{"name": "tls", "secret": {"secretName": "ca"}}],
        "containers": [{
            "name": f"c{i}", "image": "127.0.0.1:5000/agent:1", "imagePullPolicy": "Always",
            "command": ["/openseat-studio-agent", *c.replace("URL", f"wss://{controller}.studio.example").split(), "--ca", "/tls/ca.crt"],
            "volumeMounts": [{"name": "tls", "mountPath": "/tls"}]} for i, c in enumerate(commands)]}}))
