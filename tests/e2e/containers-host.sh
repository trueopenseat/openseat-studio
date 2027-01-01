#!/usr/bin/env bash
# Prepares a host for container sessions, as an operator does, and
# gives it a registry on the loopback with one image: Ubuntu with Python.
#
# usage: containers-host.sh ACCOUNT...
#   The accounts exist. It changes the machine: only for one that is thrown
#   away.
set -euo pipefail
[ "${OPENSEAT_STUDIO_CHANGE_THIS_HOST:-}" = yes ] || { echo "refused: set OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes on a machine that is thrown away" >&2; exit 1; }
base=ubuntu-base-24.04.4-base-amd64.tar.gz
base_url=https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/$base
base_sha=c1e67ef7b17a6300e136118bd1dc04725009cb376c1aad10abcf8cd453628d58
storage=/var/lib/openseat-studio-storage
registry=127.0.0.1:5000
export DEBIAN_FRONTEND=noninteractive

apt-get install -y -q --no-install-recommends podman netavark crun uidmap passt \
    docker-registry polkitd curl ca-certificates >/dev/null

# What an operator writes.
printf '[network]\nnetwork_backend = "netavark"\n' >/etc/containers/containers.conf
# The registry of this test has no TLS.
cat >/etc/containers/registries.conf <<S
unqualified-search-registries = []
[[registry]]
location = "$registry"
insecure = true
S
install -d -m 0711 $storage
for name in "$@"; do
    grep -q "^$name:" /etc/subuid || {
        # The next free block above those that are there.
        first=$(awk -F: '{ e = $2 + $3; if (e > m) m = e } END { print m < 100000 ? 100000 : m }' /etc/subuid /etc/subgid)
        usermod --add-subuids "$first-$((first + 65535))" --add-subgids "$first-$((first + 65535))" "$name"
    }
    install -d -m 0700 -o "$name" -g "$(id -g "$name")" "$storage/$name"
done

cat >/etc/docker/registry/config.yml <<S
version: 0.1
storage: {filesystem: {rootdirectory: /var/lib/docker-registry}, delete: {enabled: true}}
http: {addr: "$registry"}
S
systemctl enable docker-registry >/dev/null 2>&1
systemctl restart docker-registry
# One that is not up yet would look like one without the image.
curl -fsS --retry 30 --retry-delay 1 --retry-connrefused -o /dev/null "http://$registry/v2/"

if ! curl -fsS "http://$registry/v2/studio-test/tags/list" 2>/dev/null | grep -q '"1"'; then
    work=$(mktemp -d /var/tmp/image.XXXX)
    [ ! -f "/var/tmp/$base" ] || cp "/var/tmp/$base" "$work/"
    [ -f "$work/$base" ] || curl -fsSL -o "$work/$base" "$base_url"
    echo "$base_sha  $work/$base" | sha256sum --check --quiet
    # An entry point, a user and a volume that a session must not follow.
    cat >"$work/Containerfile" <<S
FROM scratch
ADD $base /
RUN apt-get update -q && apt-get install -y -q --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*
VOLUME /data
USER www-data
ENTRYPOINT ["/bin/false"]
S
    # A store of its own: what another Podman left on the host is no concern.
    root=(podman --root "$work/store" --runroot "$work/run" --storage-driver overlay)
    "${root[@]}" build -q --network=host -t "$registry/studio-test:1" "$work"
    "${root[@]}" push -q "$registry/studio-test:1"
    "${root[@]}" rmi -af >/dev/null
    rm -rf "$work"
fi
echo "ready: $registry/studio-test:1"
