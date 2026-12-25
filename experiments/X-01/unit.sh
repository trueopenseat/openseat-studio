#!/bin/bash
# Part 3: the session unit without a logind session (variant A: no PAMName,
# variant C: PAMName with a stack that has no pam_systemd): limits, burn,
# stop, survival of restarts, a second session, another account, deny-all.
. /root/fn.sh; clean
install -d -m 700 -o studio-test-1 -g studio-test-1 /run/openseat-studio/user-1000
L="cpu=50 weight=50 high=200000000 max=256000000 tasks=64 xdg=/run/openseat-studio/user-1000"
cat >/root/plan-burn.sh <<'S'
python3 -I - <<'P'
import os,time,sys
t=time.time(); n=[]
for i in range(3):
    if os.fork()==0:
        while time.time()-t<8: pass
        os._exit(0)
for i in range(3): os.wait()
u=os.times(); print("cpu: 3 busy processes used %.1f s in %.1f s"%(u.children_user+u.children_system,time.time()-t),flush=True)
k=0
try:
    while k<200:
        if os.fork()==0: time.sleep(6); os._exit(0)
        k+=1
except OSError as e: print("processes: fork failed after",k,e,flush=True)
time.sleep(8)
P
python3 -I -c '
b=[]
for i in range(400): b.append(bytearray(b"x")*1048576)
print("memory: 400 MiB allocated, not contained")'; echo "memory burn ended with status $?"
setsid sh -c 'trap "" TERM; sleep 1000' & setsid setsid sleep 1000 & sleep 1000
S
for V in "A " "C pam=openseat-studio-nologind"; do set -- $V; v=$1; pam=${2:-}
[ $v = A ] && ty=type=exec || ty=
sec "variant $v, start and readback"
$P/launch start user=studio-test-1 handle=$H gen=1 $ty $pam $L plan=/root/plan-burn.sh; sleep 5; report 1
M=$(main 1); U=$(systemctl show -P ControlGroup $(unit 1)); echo "main process in $(cg $M)"; limits $U
systemctl show $(unit 1) -p CPUQuotaPerSecUSec,CPUWeight,MemoryHigh,MemoryMax,MemorySwapMax,TasksMax,Type,OOMPolicy,KillMode,TimeoutStopUSec,Delegate | tr '\n' ' '; echo
for a in / /openseat.slice /openseat.slice/openseat-studio.slice; do echo "subtree_control $a: $(cat $CG$a/cgroup.subtree_control)"; done
loginctl list-sessions --no-legend | grep studio-test || echo "no logind session"
sleep 45; cat $(rt 1)/product.log; tr '\n' ' ' <$CG$U/memory.events; grep throttled $CG$U/cpu.stat | tr '\n' ' '; echo
echo "agent after the memory kill: pid $M $(ps -o stat=,args= -p $M)"; journalctl -q -o cat -u $(unit 1) --since -60s | grep -i "oom\|product\|kill" | tail -4
sec "variant $v, second session of the same person, restart of the Studio"
echo 'sleep 1000' >/root/plan-idle.sh
$P/launch start user=studio-test-1 handle=$H gen=2 $ty $pam $L plan=/root/plan-idle.sh; $P/launch list
systemctl restart openseat-studio openseat-studio-helper; systemctl daemon-reload; systemctl kill -s KILL openseat-studio openseat-studio-helper; sleep 1
systemctl daemon-reexec; sleep 4; echo "-- after restart, daemon-reload, SIGKILL of both, daemon-reexec"; $P/launch list; M2=$(main 2); limits $(cg $M2)
sec "variant $v, stop of the first"; echo "before: $(wc -l <$CG$U/cgroup.procs) processes, one ignores SIGTERM"
time $P/launch stop $(unit 1); ls -d $CG$U 2>&1; echo "second session: $(ps -o stat=,args= -p $M2)"; pgrep -u studio-test-1 -a sleep
sec "variant $v, a clean end is collected, a failed one stays"
kill -KILL $M2; sleep 1; systemctl show $(unit 2) -p ActiveState,Result,ExecMainStatus,LoadState | tr '\n' ' '; echo; echo "product after the agent died: $(pgrep -u studio-test-1 -a sleep || echo none)"
clean; done

sec "what another account sees"
$P/launch start user=studio-test-1 handle=$H gen=3 type=exec plan=/root/plan-idle.sh; sleep 1; M=$(main 3)
B="runuser -u studio-test-3 --"
$B cat $(rt 3)/bootstrap.json; $B ls $(rt 3); $B ls /run/openseat-studio/s; $B systemctl show $(unit 3) -p ExecStart,Environment | cut -c1-300
$B cat /proc/$M/environ; $B tr '\0' ' ' </proc/$M/cmdline; echo; $B kill -TERM $M; $B ls /home/studio-test-1; $B systemctl --no-ask-password stop $(unit 3)
echo "still $(systemctl is-active $(unit 3))"; clean
sec "deny-all network"
cat >/root/plan-net.sh <<'S'
ls /sys/class/net; python3 -I -c 'import socket
for a in (("10.0.2.2",22),("ldap.test",636)):
  try: socket.create_connection(a,3); print(a,"connected")
  except OSError as e: print(a,e)'
S
$P/launch start user=studio-test-1 handle=$H gen=4 type=exec net=deny plan=/root/plan-net.sh; sleep 6; cat $(rt 4)/product.log; systemctl show $(unit 4) -p PrivateNetwork; clean
sec "directory account whose directory entry is expired, no PAM: is it refused by anything?"
install -d -m 700 -o 1502 -g 1500 /export/homes/studio-test-dirlock
$P/launch start user=studio-test-dirlock handle=$H gen=5 type=exec xdg=/run; sleep 1; systemctl is-active $(unit 5); getent shadow studio-test-dirlock || echo "no shadow entry"; clean
sec "PAM and Type=notify"
systemd-run -q --unit=probe-notify -p User=studio-test-1 -p PAMName=openseat-studio-nologind -p Type=notify -p NotifyAccess=all sh -c 'sleep 2; systemd-notify --ready; sleep 100'; echo "systemd-run $?, $(systemctl is-active probe-notify)"; systemctl stop probe-notify
sec "root on the NFS export"
touch /srv/homes/rootfile; mkdir /srv/homes/newhome; ls -ld /srv/homes; chown studio-test-1 /srv/homes/studio-test-dir
