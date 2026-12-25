#!/bin/bash
# Runs in the test host: does the launch unit work without a user manager,
# with linger, and across the end of the last login; where does the container
# land, and do the limits of the unit hold it.
. /root/x10/fn.sh
u=studio-test-1; id=$(id -u $u); g=1
who_is_there() { echo "  /run/user/$id: $(ls -d /run/user/$id 2>/dev/null || echo absent); user manager: $(systemctl is-active user@$id); linger: $(loginctl show-user $u -P Linger 2>/dev/null || echo 'not known to logind')"; }
show() { local p; p=$(cpid $g); [ -n "$p" ] && [ "$p" != 0 ] || { echo "  not running"; return; }
  echo "  unit:      $(systemctl show -P ControlGroup $(unit $g))"; echo "  container: $(cg $p)"; tree "$(systemctl show -P ControlGroup $(unit $g))"
  echo "  pause process: $(for f in /run/user/$id/libpod/tmp/pause.pid ${XRD:-/none}/libpod/tmp/pause.pid; do p=$(cat $f 2>/dev/null) && cg $p; done)"; }
login() { systemctl stop x10login 2>/dev/null; systemctl reset-failed x10login 2>/dev/null; systemd-run --quiet --collect --unit=x10login -p User=$u -p PAMName=login sleep infinity; sleep 4; }
logout() { loginctl kill-session "$(loginctl list-sessions --no-legend | awk -v u=$u '$3==u{print $1; exit}')" --signal=KILL; systemctl stop x10login; for _ in $(seq 40); do [ -d /run/user/$id ] || break; sleep 1; done; }
linger disable $u; systemctl stop user@$id; sleep 3; rmc $u $g
sec "A: no login, no linger, XDG_RUNTIME_DIR=/run/user/$id as in the text"; who_is_there; launch $u $g; await $u $g; show; rmc $u $g; ls -d "$(home $u)/libpod" 2>/dev/null
sec "B: no login, no linger, a runtime directory made by root in its place, storage new"
export XRD=/run/openseat-studio/podman-$id; wipe $u; rm -rf $XRD; install -d -m 0700 -o $u -g "$(id -g $u)" $XRD; qp $u pull -q $IMG 2>&1 | tail -1; tree /openseat.slice 2>/dev/null | grep pause
launch $u $g; await $u $g; show; echo "  $(qp $u info -f '{{.Host.CgroupManager}} {{.Store.RunRoot}}')"
sec "B: a login comes and goes"; login; who_is_there; logout; who_is_there; echo "  container: $(qp $u inspect -f '{{.State.Status}}' $(ctr $g))"; kill -0 $(cpid $g) && echo "  process lives"
rmc $u $g; unset XRD
sec "C: linger, storage new"; wipe $u; linger enable $u; qp $u pull -q $IMG; who_is_there; launch $u $g; await $u $g; show
sec "C: a login comes and goes"; login; logout; who_is_there; echo "  container: $(qp $u inspect -f '{{.State.Status}}' $(ctr $g))"
sec "C: linger is switched off under the container"; loginctl disable-linger $u; sleep 15; who_is_there; echo "  container: $(qp $u inspect -f '{{.State.Status}}' $(ctr $g) 2>&1 | tail -1); unit $(ustate $g)"; pgrep -u $u -a | cut -c1-90; rmc $u $g
g=101; sec "D: no linger, a login that ends under the container"; systemctl stop user@$id; login; who_is_there; launch $u $g; await $u $g; logout; who_is_there; echo "  unit $(ustate $g)"; pgrep -u $u -a | cut -c1-90; echo "  container: $(qp $u inspect -f '{{.State.Status}}' $(ctr $g) 2>&1 | tail -2)"
rmc $u $g
g=102; sec "E: no linger, the launch unit wants user@$id.service"; who_is_there; SDOPT="-p Wants=user@$id.service -p After=user@$id.service" launch $u $g; await $u $g; who_is_there; login; logout; who_is_there; echo "  unit $(ustate $g); container: $(qp $u inspect -f '{{.State.Status}}' $(ctr $g) 2>&1 | tail -1)"; rmc $u $g
g=103; sec "F: linger is switched off, then the unit is stopped"; linger enable $u; launch $u $g; await $u $g; linger disable $u; sleep 12; who_is_there; systemctl stop $(unit $g); echo "  unit $(ustate $g)"; pgrep -u $u -a | cut -c1-90; linger enable $u; echo "  after linger again: $(qp $u ps -a --format '{{.Names}} {{.Status}}' 2>&1 | tail -1)"; echo "  rm: $(qp $u rm -f $(ctr $g) 2>&1 | tail -1)"; rmc $u $g
qp $u rm -af >/dev/null; echo "AppArmor denials: $(denials)"
