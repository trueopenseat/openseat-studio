#!/bin/bash
# Question 5: options of the holder, and what one costs.
. /root/x10/fnb.sh
fresh; hold; qp $u pull -q $IMG; unhold; rm -rf $XRD; manager
try() { sec "holder with: $*"; hold "$@" 2>&1 | tail -1; hstate; if systemctl is-active -q $HU; then launch $u 41; await $u 41 && net 41; psa; rmc $u 41; else journalctl _SYSTEMD_INVOCATION_ID=$(systemctl show -P InvocationID $HU) -o cat --no-pager -n 3 | cut -c1-220 | sed 's/^/  | /'; fi; unhold; rm -rf $XRD; }
try -p Delegate=no; try -p NoNewPrivileges=yes; try -p RestrictNamespaces=yes; try -p ProtectHome=yes; try -p ProtectHome=read-only; try -p PrivateTmp=yes; try -p ProtectSystem=strict; try -p PrivateNetwork=yes
try -p CapabilityBoundingSet="CAP_SETUID CAP_SETGID"; try -p IPAddressDeny=any; try -p TasksMax=16 -p MemoryMax=64M
try -p TasksMax=32 -p MemoryMax=64M
login; sec "the person is signed in when the holder starts, no address of a bus"; BUS=1; hold 2>&1 | tail -1; hstate; pgrep -u $u -x podman | while read p; do echo "  podman $p: $(cg $p)"; done; unhold; rm -rf $XRD; unset BUS
sec "the same with an address that leads nowhere"; hold; hstate; launch $u 43; await $u 43; logout; manager; hstate; net 43; rmc $u 43; unhold; rm -rf $XRD
sec "cgroup manager systemd without a bus"; W=$POPT; POPT="${POPT/cgroupfs/systemd}"; hold; hstate; launch $u 42; await $u 42; psa; echo "  $(cg $(cpid 42))"; rmc $u 42; unhold; rm -rf $XRD; POPT=$W
mem() { local c=$CG$1 p; echo "  cgroup: $(($(cat $c/memory.current)/1024)) KiB, anon $(awk '/^anon /{print int($2/1024)}' $c/memory.stat) KiB"; for p in $(find $c -name cgroup.procs -exec cat {} +); do echo "    $(tr '\0' ' ' </proc/$p/cmdline | cut -c1-50): $(awk '/^Pss:/{print $2}' /proc/$p/smaps_rollup) KiB PSS"; done; }
sec "memory: holder"; hold; sleep 5; hstate; mem "$(systemctl show -P ControlGroup $HU)"; echo "  AppArmor: $(cat /proc/$(pause)/attr/current); capabilities: $(grep CapEff /proc/$(pause)/status)"; ls -Rl $XRD | tail -n +2 | awk '{print "  " $1, $3, $NF}' | head -20
sec "memory: user manager"; loginctl enable-linger $u; sleep 8; mem "$(systemctl show -P ControlGroup user@$id)"; loginctl disable-linger $u; systemctl stop user@$id
echo "  AppArmor denials: $(denials)"
