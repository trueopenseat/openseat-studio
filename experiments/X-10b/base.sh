#!/bin/bash
# Question 1: two sessions on one holder, the first ends, a sign-in comes and
# goes, everything ends, and a new session starts after that.
. /root/x10/fnb.sh
fresh
sec "holder"; manager; time hold; hstate; qp $u info -f '  {{.Store.RunRoot}} {{.Host.CgroupManager}} {{.Host.NetworkBackend}} {{.Host.IDMappings.UIDMap}}'
qp $u pull -q $IMG
sec "two sessions"; for g in 1 2; do launch $u $g; await $u $g; net $g; done; hstate; psa
tree "$(systemctl show -P ControlGroup $HU)"; tree "$(systemctl show -P ControlGroup $(unit 1))"
echo "  same user namespace: holder $(readlink /proc/$(pause)/ns/user), clients $(for g in 1 2; do readlink /proc/$(systemctl show -P MainPID $(unit $g))/ns/user; done | tr '\n' ' ')"
sec "the first ends"; systemctl stop $(unit 1); state 1; net 2; hstate; qp $u rm -f $(ctr 1); psa
sec "sign-in"; login; manager; net 2; psa; launch $u 3; await $u 3; net 3
sec "sign-out"; logout; manager; for g in 2 3; do state $g; net $g; done; psa; hstate
sec "stop and rm after the sign-out"; qp $u stop -t 3 $(ctr 3); sleep 1; state 3; qp $u rm -f $(ctr 3); psa
sec "the last ends, its record stays, then a new one"; systemctl stop $(unit 2); psa; launch $u 4; await $u 4; net 4; rmc $u 4; rmc $u 2; psa; hstate
manager; echo "  AppArmor denials: $(denials)"
