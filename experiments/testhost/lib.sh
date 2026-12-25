# Shared settings of the test host scripts. Sourced, not run.
set -euo pipefail
CACHE=${TESTHOST_CACHE:-$HOME/.cache/openseat-studio-testhost}
NAME=${TESTHOST_NAME:-default}          # several hosts can exist side by side
PORT=${TESTHOST_SSH_PORT:-2222}
CPUS=${TESTHOST_CPUS:-2}
MEM=${TESTHOST_MEM:-4096}               # MiB
DISK=${TESTHOST_DISK:-20G}              # virtual size, grows on use
IMG_REL=release-20261203
IMG_FILE=ubuntu-24.04-minimal-cloudimg-amd64.img
IMG_SHA=998917f30f02a11770923b651ee0b8526b54096b375981b4b3d1fbf232e59b60
IMG_URL=https://cloud-images.ubuntu.com/minimal/releases/noble/$IMG_REL/$IMG_FILE
BASE=$CACHE/img/$IMG_REL.img
STATE=$CACHE/$NAME
KEY=$CACHE/id_ed25519
SSH_OPTS=(-i "$KEY" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new
          -o UserKnownHostsFile="$STATE/known_hosts" -o LogLevel=ERROR
          -o ConnectTimeout=20 -o ServerAliveInterval=30)
die() { echo "testhost: $*" >&2; exit 1; }
vm_pid() {      # prints the pid only if it is really this machine's qemu
  local p; p=$(cat "$STATE/qemu.pid" 2>/dev/null) || return 1
  [ -r "/proc/$p/cmdline" ] && tr '\0' ' ' <"/proc/$p/cmdline" | grep -q -- "$STATE/disk.qcow2" && echo "$p"
}
vssh() { ssh "${SSH_OPTS[@]}" -p "$PORT" root@127.0.0.1 "$@"; }
