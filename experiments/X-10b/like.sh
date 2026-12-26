#!/bin/bash
# Question 2: what X-10 looked at, with the holder.
. /root/x10/fnb.sh
hstate; [ -n "$(pause)" ] || hold; g=11; h=$(home $u); srv
sec "limits"; CPUQ=50% MEMMAX=256M TASKS=64 launch $u $g; await $u $g; P=$(cpid $g); limits "$(systemctl show -P ControlGroup $(unit $g))"; echo "  container: $(cg $P)"
c=$CG$(systemctl show -P ControlGroup $(unit $g)); a=$(awk '/usage_usec/{print $2}' $c/cpu.stat); inside $AGENT cpu 20 3; b=$(awk '/usage_usec/{print $2}' $c/cpu.stat); echo "  3 threads for 20 s used $(((b-a)/1000)) ms"
P=$(cpid $g); inside $AGENT mem 400 2>&1 | tail -1; grep oom_kill\  $c/memory.events; P=$(cpid $g); inside $AGENT forks 100
sec "files"; P=$(cpid $g); inside sh -c "id; echo a >$h/h-person; mkdir -m 777 $h/h-dir"; inside -u 0 sh -c "echo a >$h/h-dir/root"; stat -c '  %n %u:%g' $h/h-person $h/h-dir/root; rm -rf $h/h-*
sec "agent and server"; srv; journalctl -u x10srv -o cat --no-pager | tail -1; qp $u logs $(ctr $g) | tail -3
sec "stops"; time qp $u stop -t 5 $(ctr $g); sleep 1; state $g; rmc $u $g
launch $u $g -- bash -c 'trap "exit 3" TERM; while :; do sleep 1; done'; await $u $g; qp $u stop -t 20 $(ctr $g); sleep 1; state $g; rmc $u $g
sec "pull job"; echo "  $(qp $u run --rm --pull=never --userns=keep-id --network=none --cgroups=split $IMG id -u 2>&1 | tail -1)"; qp $u rmi -f $IMG >/dev/null; qp $u pull -q $IMG
sec "a file system of the host that is mounted after the holder"; mkdir -p /srv/late; launch $u $g; await $u $g; mount -t tmpfs late /srv/late; chmod 777 /srv/late; echo late >/srv/late/f
launch $u 12 -v /srv/late:/srv/late; await $u 12; P=$(cpid 12); inside cat /srv/late/f; rmc $u 12; rmc $u $g; umount /srv/late && echo "  unmounted"
sec "network"; ip link add dummy0 type dummy; ip link set dummy0 up; ip addr add 169.254.169.254/32 dev dummy0
systemctl stop x10web 2>/dev/null; systemd-run --quiet --collect --unit=x10web python3 -I -c '
import socket
s=socket.create_server(("",8099))
while True: c,_=s.accept(); c.close()'; sleep 2
for d in "" 1; do NODENY=$d launch $u $g; await $u $g; P=$(cpid $g); echo "  denied addresses: ${d:+none}"; inside $AGENT dns 169.254.1.1:53 archive.ubuntu.com; P=$(cpid $g); inside $AGENT tcp 169.254.169.254:8099 $(web):80; rmc $u $g; done
ip link del dummy0; systemctl stop x10web; hstate; psa; echo "  AppArmor denials: $(denials)"
