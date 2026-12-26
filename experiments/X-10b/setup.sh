#!/bin/bash
# Runs in the test host: accounts, the setup of X-10, sshd for a real sign-in,
# and a base image in the registry. Nobody gets lingering here.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null; apt-get install -y -q --no-install-recommends polkitd openssh-server openssh-client >/dev/null
for u in studio-test-1 studio-test-2 studio-test-dir; do id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u; done
id openseat-studio >/dev/null 2>&1 || useradd -r -d /var/lib/openseat-studio -s /usr/sbin/nologin openseat-studio
bash /root/x10/setup.sh
[ -f /root/.ssh/x10b ] || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/x10b
install -d -m 0700 -o studio-test-1 -g studio-test-1 /home/studio-test-1/.ssh
install -m 0600 -o studio-test-1 -g studio-test-1 /root/.ssh/x10b.pub /home/studio-test-1/.ssh/authorized_keys
install -m 0644 /root/x10/server.py /opt/
[ -z "${1:-}" ] || exit 0
. /root/x10/fnb.sh
fresh; hold; cp /root/x10/ubuntu-base-*.tar.gz /var/tmp/base.tar.gz; chmod 644 /var/tmp/base.tar.gz
qp $u import -q -c 'USER www-data' /var/tmp/base.tar.gz $IMG; qp $u push -q $IMG; rm /var/tmp/base.tar.gz; unhold
