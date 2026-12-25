#!/bin/bash
# Runs in the test host: what the very first Podman command of a person
# fixes for good in the storage.
. /root/x10/fn.sh
u=studio-test-1; id=$(id -u $u); s=/var/lib/openseat-studio-storage/$u
info() { echo "  exit and answer: $(qp $u info -f 'runroot={{.Store.RunRoot}} network={{.Host.NetworkBackend}} cgroups={{.Host.CgroupManager}}' 2>&1 | tail -1)"; }
kept() { echo "  database: $(sqlite3 $s/db.sql 'select StaticDir,TmpDir,RunRoot,GraphRoot from DBConfig' 2>&1)"; }
off() { loginctl disable-linger $u; systemctl stop user@$id; for _ in $(seq 20); do [ -d /run/user/$id ] || break; sleep 1; done; echo "  /run/user/$id: $(ls -d /run/user/$id 2>/dev/null || echo absent)"; }
on() { linger enable $u; echo "  /run/user/$id: $(ls -d /run/user/$id 2>/dev/null || echo absent)"; }
sec "first command without a user manager, working directory /"; wipe $u; off; info; kept
sec "then with linger"; on; info; kept
sec "first command without a user manager, working directory the home"; wipe $u; off; WD=$(home $u); echo "  $(systemd-run --quiet --collect --wait --pipe $(penv $u | tr '\n' ' ') -p User=$u -p WorkingDirectory=$WD podman info -f 'runroot={{.Store.RunRoot}}' 2>&1 | tail -1)"; ls -d $WD/libpod 2>&1; find $WD/libpod 2>/dev/null; rm -rf $WD/libpod; unset WD
sec "first command with linger, then without the user manager"; wipe $u; on; info; kept; off; info; on; info
sec "netavark is not installed at the first command"; mv /usr/lib/podman/netavark /root/netavark.away; wipe $u; on; info; echo "  kept: $(cat $s/defaultNetworkBackend)"; mv /root/netavark.away /usr/lib/podman/netavark; echo "  installed now:"; info
printf '[network]\nnetwork_backend = "netavark"\n' >/etc/containers/containers.conf; echo "  network_backend in /etc/containers/containers.conf:"; info; rm /etc/containers/containers.conf
sec "clean, with linger"; wipe $u; on; info; kept; time qp $u pull -q $IMG
