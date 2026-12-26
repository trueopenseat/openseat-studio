#!/bin/bash
# Runs in the test host: the pause process, on which every later Podman
# command of the person rests, and what its end does.
. /root/x10/fn.sh
u=studio-test-1; id=$(id -u $u)
p() { local f=${XRD:-/run/user/$id}/libpod/tmp/pause.pid x; x=$(cat $f 2>/dev/null); echo "  pause: ${x:-no file} $([ -n "$x" ] && { cg $x 2>/dev/null || echo 'process is gone'; })"; }
ps_() { echo "  podman ps -a: $(qp $u ps -a --format '{{.Names}}={{.State}}' 2>&1 | tail -3 | tr '\n' ' ') (exit ${PIPESTATUS[0]})"; }
mig() { echo "  podman system migrate: $(qp $u system migrate 2>&1 | tail -1)"; ps_; for g in 41 42; do echo "  unit $g: $(ustate $g)"; done; }
try() { launch $u $1; await $u $1 60; }
wipe $u; linger enable $u; qp $u pull -q $IMG; sec "linger: restart of the user manager with no container"; p; systemctl restart user@$id; sleep 3; ps_; p; try 40; rmc $u 40
sec "linger: which command makes the pause process"; clean() { systemctl restart user@$id; sleep 3; qp $u system migrate >/dev/null 2>&1; kill $(cat /run/user/$id/libpod/tmp/pause.pid 2>/dev/null) 2>/dev/null; rm -f /run/user/$id/libpod/tmp/pause.pid; sleep 1; }
clean; try 39; echo "  the launch itself:"; p; rmc $u 39; ps_; qp $u system migrate; qp $u rm -af; clean; ps_; echo "  a query before the launch:"; p; try 39; p; rmc $u 39; ps_; p
sec "linger: restart of the user manager under two sessions"; try 41; try 42; p; ps_
systemctl restart user@$id; sleep 5; echo "  units: $(ustate 41)/ $(ustate 42)"; p; ps_; p; ex=$(qp $u exec $(ctr 41) id -u 2>&1 | tail -1); echo "  exec: $ex"; echo "  stop: $(qp $u stop -t 3 $(ctr 41) 2>&1 | tail -1) $(ustate 41)"
sec "linger: both ended and removed, then again a restart with one that ended but was not removed"; rmc $u 42; rmc $u 41; ps_; mig; try 41; systemctl stop $(unit 41); systemctl restart user@$id; sleep 3; p; ps_; rmc $u 41; try 42; rmc $u 42
sec "linger: container killed with its unit while the user manager restarts, container left behind"; try 41; systemctl kill -s KILL $(unit 41); systemctl restart user@$id; sleep 3; p; ps_; try 42; mig; rmc $u 41; rmc $u 42
sec "own runtime directory: the unit with the pause process ends, another session runs"; systemctl stop user@$id; loginctl disable-linger $u; sleep 3
export XRD=/run/openseat-studio/podman-$id; wipe $u; rm -rf $XRD; install -d -m 0700 -o $u -g "$(id -g $u)" $XRD; qp $u pull -q $IMG; p; try 41; p; try 42; p
systemctl stop $(unit 41); p; ps_; echo "  exec: $(qp $u exec $(ctr 42) id -u 2>&1 | tail -1)"; p
sec "own runtime directory: both end, containers left behind"; systemctl stop $(unit 42); p; ps_; mig; try 43; rmc $u 43; rmc $u 41; rmc $u 42; ps_
rm -rf $XRD; unset XRD; wipe $u; linger enable $u; qp $u pull -q $IMG
