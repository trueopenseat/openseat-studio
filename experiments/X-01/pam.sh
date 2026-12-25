#!/bin/bash
# Part 1: the PAM branch, its session scope, and where the limits land.
. /root/fn.sh; clean
L="cpu=50 weight=50 high=200000000 max=256000000 tasks=64"
cat >/root/plan-pam.sh <<'S'
echo "product cgroup $(cat /proc/self/cgroup)"
setsid sleep 1000 & sleep 1000
S
for u in studio-test-1 studio-test-dir; do
sec "PAMName, $u"
$P/launch start user=$u handle=$H gen=1 pam=openseat-studio-session type=exec $L plan=/root/plan-pam.sh; sleep 6
report 1; cat $(rt 1)/product.log
M=$(main 1); U=$(systemctl show -P ControlGroup $(unit 1)); S=$(cg $M)
echo "service cgroup $U procs: $(for p in $(cat $CG$U/cgroup.procs); do ps -o pid=,user=,args= $p; done)"; limits $U
echo "cgroup of the main process $S procs: $(for p in $(cat $CG$S/cgroup.procs); do ps -o pid=,user=,args= $p; done)"; limits $S
systemctl show $(unit 1) -p MainPID,ActiveState,CPUQuotaPerSecUSec,CPUWeight,MemoryHigh,MemoryMax,MemorySwapMax,TasksMax,TasksCurrent,InvocationID,KillMode,TimeoutStopUSec | tr '\n' ' '; echo
loginctl list-sessions --no-legend; SID=$(loginctl list-sessions --no-legend | awk -v u=$u '$3==u{print $1;exit}')
loginctl show-session $SID -p Id,Name,Class,Type,Scope,Leader,State,Service,Remote | tr '\n' ' '; echo; ls -ld /run/user/*; systemctl is-active user@$(id -u $u).service
sec "stop, $u"; $P/launch stop $(unit 1); sleep 1
echo "left in the scope: $(for p in $(cat $CG$S/cgroup.procs 2>/dev/null); do ps -o pid=,user=,args= $p; done)"
ps -u $u -o pid,cgroup,args --no-headers; loginctl list-sessions --no-legend; systemctl is-active $(unit 1)
clean
done
