#!/bin/bash
# run.py in a mount namespace of its own, with a /dev/pts as systemd mounts it:
# the terminals belong to the group tty. Without that sshd as a user has none.
# PLAIN_PTS=1 keeps the /dev/pts of the machine.
set -eu
cd "$(dirname "$0")"
[ -z "${PLAIN_PTS:-}" ] || exec python3 run.py "$@"
exec unshare -m bash -c '
mount --make-rprivate /
mount -t devpts -o newinstance,gid=5,mode=620,ptmxmode=666 devpts /dev/pts
mount --bind /dev/pts/ptmx /dev/ptmx
# A name that leads to the loopback address.
{ cat /etc/hosts; echo 127.0.0.1 x17-loopback; } > /opt/x17/hosts
mount --bind /opt/x17/hosts /etc/hosts
exec python3 run.py "$@"' run.sh "$@"
