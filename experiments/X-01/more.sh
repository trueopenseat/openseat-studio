#!/bin/bash
# Part 4: what parts 1 and 3 left open.
. /root/fn.sh
sec "leftovers of part 1 (PAM branch), minutes after their unit was stopped"
ps -o pid,etime,cgroup:80,args -u studio-test-1,studio-test-dir | grep -v "systemd\|sd-pam"
loginctl terminate-session c1; echo "terminate-session: $?"; sleep 1; pgrep -u studio-test-1 -a sleep
loginctl kill-session c1 --signal=KILL; loginctl kill-session c2 --signal=KILL; sleep 2; pgrep -u studio-test-1 -a sleep; loginctl list-sessions --no-legend; ls /run/user
clean
echo 'sleep 1000' >/root/plan-idle.sh
sec "PAM branch: closing the logind session of a running unit"
$P/launch start user=studio-test-1 handle=$H gen=1 pam=openseat-studio-session plan=/root/plan-idle.sh; sleep 2
S=$(loginctl list-sessions --no-legend | awk '$3=="studio-test-1"{print $1;exit}'); loginctl terminate-session $S; sleep 2
echo "agent: $(ps -o args= -p $(main 1) 2>/dev/null || echo gone), unit $(systemctl is-active $(unit 1))"; pgrep -u studio-test-1 -a sleep; clean
sec "no PAM: XDG_RUNTIME_DIR=/run/user/<uid> when a login of the person comes and goes"
$P/launch start user=studio-test-1 handle=$H gen=1 type=exec plan=/root/plan-idle.sh; sleep 1
loginctl list-sessions --no-legend; ls -d /run/user/1000 2>&1
systemd-run -q --unit=fake-login -p User=studio-test-1 -p PAMName=login sleep 5; sleep 3; echo "during the login: $(ls -d /run/user/1000 2>&1), $(loginctl list-sessions --no-legend | grep test-1)"
sleep 18; echo "after it: $(ls -d /run/user/1000 2>&1)"; echo "development session: $(systemctl is-active $(unit 1)) $(pgrep -u studio-test-1 -a sleep)"; clean
sec "memory limit without MemoryHigh: the product is killed, the agent stays"
cat >/root/plan-oom.sh <<'S'
python3 -I -c '
b=[]
for i in range(400): b.append(bytearray(b"x")*1048576)
print("not contained")'; echo "memory burn ended with status $?"; sleep 1000
S
for hm in "high=x max=256000000" "high=230000000 max=256000000"; do
$P/launch start user=studio-test-1 handle=$H gen=1 type=exec $hm plan=/root/plan-oom.sh; U=$(systemctl show -P ControlGroup $(unit 1)); sleep 30
limits $U; cat $(rt 1)/product.log; tr '\n' ' ' <$CG$U/memory.events; echo; echo "memory.current $(cat $CG$U/memory.current)"
systemctl show $(unit 1) -p ActiveState,Result | tr '\n' ' '; ps -o pid,stat,wchan:25,args -u studio-test-1; clean; done
sec "stop when a process ignores SIGTERM and has left the process group"
cat >/root/plan-deaf.sh <<'S'
setsid sh -c 'trap "" TERM; while :; do sleep 1; done' & setsid setsid sleep 1000 & sleep 1000
S
$P/launch start user=studio-test-1 handle=$H gen=1 type=exec plan=/root/plan-deaf.sh; sleep 2; U=$(systemctl show -P ControlGroup $(unit 1)); echo "$(wc -l <$CG$U/cgroup.procs) processes"
$P/launch stop $(unit 1); pgrep -u studio-test-1 -a . ; journalctl -q -o cat -u $(unit 1) --since -45s | tail -4; clean
sec "PAM with Type=exec: what the manager does at its own start limit"
$P/launch start user=studio-test-1 handle=$H gen=1 pam=openseat-studio-nologind type=exec plan=/root/plan-idle.sh deadline=100 
systemctl show $(unit 1) -p TimeoutStartUSec,Result,ActiveState | tr '\n' ' '; clean
