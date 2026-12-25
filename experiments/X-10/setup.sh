#!/bin/bash
# Runs in the test host after ../host-setup/accounts.sh: Podman and its
# helpers from the distribution, a small registry on the loopback, a base
# image, and the file system of the session directories.
# The archive of the base image and the agent stand-in are in /root/x10.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -q --no-install-recommends podman netavark aardvark-dns crun uidmap passt slirp4netns \
  docker-registry quota sqlite3 dbus-user-session libpam-systemd >/dev/null
dpkg-query -W podman crun conmon netavark passt uidmap libsubid4 sssd-common systemd fuse-overlayfs golang-github-containers-common 2>/dev/null || true

if ! mountpoint -q /run/openseat-studio; then
  rm -rf /run/openseat-studio; mkdir /run/openseat-studio
  mount -t tmpfs -o mode=0711,nosuid,nodev,size=20%,nr_inodes=262144,usrquota,usrquota_block_hardlimit=16m,usrquota_inode_hardlimit=4096 tmpfs /run/openseat-studio
fi
install -d -m 0711 /run/openseat-studio/s
install -d -m 0711 -o openseat-studio /run/openseat-studio/agent
install -d -m 0755 /usr/lib/openseat-studio /usr/lib/openseat-studio/podman
echo '{}' >/usr/lib/openseat-studio/podman/auth.json
install -m 0755 /root/x10/agent /usr/lib/openseat-studio/openseat-studio-agent
install -d -m 0711 /var/lib/openseat-studio-storage
for u in studio-test-1 studio-test-2 studio-test-dir; do
  install -d -m 0700 -o $u -g "$(id -g $u)" /var/lib/openseat-studio-storage/$u
done
cat >/etc/containers/storage.conf <<'S'
[storage]
driver = "overlay"
runroot = "/run/containers/storage"
graphroot = "/var/lib/containers/storage"
rootless_storage_path = "/var/lib/openseat-studio-storage/$USER"
S
cat >/etc/containers/registries.conf <<'S'
unqualified-search-registries = []
[[registry]]
location = "127.0.0.1:5000"
insecure = true
[[registry]]
prefix = "registry.example"
location = "127.0.0.1:5000"
insecure = true
S
cat >/etc/docker/registry/config.yml <<'S'
version: 0.1
storage: {filesystem: {rootdirectory: /var/lib/docker-registry}, delete: {enabled: true}}
http: {addr: "127.0.0.1:5000"}
S
systemctl enable --now docker-registry >/dev/null 2>&1; systemctl restart docker-registry
