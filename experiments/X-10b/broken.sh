#!/bin/bash
# Question 3: the holder is killed or restarted, with and without sessions.
. /root/x10/fnb.sh
fresh; hold; hstate; qp $u pull -q $IMG
sec "killed under a session"; launch $u 21; await $u 21; systemctl kill -s KILL $HU; sleep 2; hstate; net 21; psa; hstate
echo "  a second session without the holder:"; launch $u 22; await $u 22; net 22; hstate
sec "holder again without the removal of the pid file, sessions run"; RAW=1 hold; hstate; psa
sec "the same after a launch without the holder, with the removal"; launch $u 23; await $u 23; hstate; systemctl reset-failed $HU; hold; echo "  start: exit $?"; hstate; for g in 21 22 23; do net $g; done; psa
echo "  user namespaces: holder $(readlink /proc/$(pause)/ns/user), sessions $(for g in 21 22 23; do readlink /proc/$(systemctl show -P MainPID $(unit $g))/ns/user; done | tr '\n' ' ')"
sec "restart under sessions"; systemctl restart $HU; echo "  restart: exit $?"; hstate; for g in 21 22 23; do net $g; done; psa; qp $u stop -t 2 $(ctr 21); sleep 1; state 21; rmc $u 21; launch $u 24; await $u 24; net 24; hstate
sec "all sessions end, records stay"; for g in 22 23 24; do systemctl stop $(unit $g); done; psa; hstate; for g in 22 23 24; do rmc $u $g; done; psa
sec "restart with a record and no session"; launch $u 25; await $u 25; systemctl stop $(unit 25); systemctl restart $HU; echo "  restart: exit $?"; hstate; journalctl -u $HU -o cat --no-pager -n 6 | grep -v systemd | cut -c1-260 | sed 's/^/  | /'; psa
sec "repair: migrate in a query unit, then the holder"; systemctl reset-failed $HU 2>/dev/null; qp $u system migrate 2>&1 | cut -c1-200; hold; echo "  start: exit $?"; hstate; psa; rmc $u 25; psa; launch $u 26; await $u 26; net 26; rmc $u 26
sec "repair: root removes the runtime directory instead"; launch $u 27; await $u 27; systemctl stop $(unit 27); systemctl kill -s KILL $HU; sleep 1; rm -rf $XRD; hold; hstate; psa; rmc $u 27; psa; launch $u 28; await $u 28; net 28; rmc $u 28
sec "Restart=always, killed with nothing there"; unhold; hold -p Restart=always -p RestartSec=1s; systemctl kill -s KILL $HU; sleep 15; hstate
sec "Restart=always, killed under a session"; launch $u 27; await $u 27; systemctl kill -s KILL $HU; sleep 15; hstate; net 27; psa; rmc $u 27
sec "Restart=always, killed with a record and no session"; launch $u 28; await $u 28; systemctl stop $(unit 28); systemctl kill -s KILL $HU; sleep 25; hstate; echo "  starts: $(systemctl show -P NRestarts $HU)"; systemctl stop $HU; rm -rf $XRD; hold; rmc $u 28; psa
sec "ready for a restart of the host: a session runs"; launch $u 29; await $u 29; psa
