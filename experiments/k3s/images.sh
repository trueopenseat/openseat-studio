#!/bin/bash
# Runs on the building machine:   images.sh DIRECTORY K8S-PROBE REAL-AGENT
# Puts the two static programs into one image without a base, and pulls the
# public images. crane does both without a container runtime.
set -eu
out=$1; probe=$2; agent=$3; mkdir -p "$out"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
install -m 555 "$probe" "$t/openseat-studio-agent"; install -m 555 "$agent" "$t/real-agent"
tar -C "$t" --owner=0 --group=0 -cf "$t/layer.tar" openseat-studio-agent real-agent
crane append -f "$t/layer.tar" -t agent:1 -o "$out/agent.tar"
[ "${4:-}" = agent ] && exit
pull() { crane pull --platform linux/amd64 "$1" "$out/$2.tar"; }
pull docker.io/rancher/mirrored-pause:3.10.2 pause
pull docker.io/rancher/mirrored-coredns-coredns:1.14.6 coredns
pull docker.io/rancher/local-path-provisioner:v0.0.36 lpp
pull docker.io/rancher/mirrored-library-busybox:1.37.0 busybox
pull docker.io/rancher/mirrored-library-traefik:3.7.8 traefik
pull docker.io/library/buildpack-deps:bookworm-scm scm
pull docker.io/alpine/git:latest alpinegit
pull registry.k8s.io/ingress-nginx/controller:v1.15.1 nginx
