#!/bin/bash
# Runs in the test host: the limits of the launch unit and the container.
. /root/x10/fn.sh
u=studio-test-1; g=3; linger enable $u; rmc $u $g; export MEMMAX=256M TASKS=64 CPUQ=50%; c=$(ctr $g)
launch $u $g; await $u $g; P=$(cpid $g); U=$(systemctl show -P ControlGroup $(unit $g))
sec "limit files"; echo "  unit $U"; limits $U; echo "  container $(cg $P)"; limits $(cg $P); systemctl show $(unit $g) -p CPUQuotaPerSecUSec -p CPUWeight -p MemoryMax -p MemorySwapMax -p TasksMax -p Delegate -p DelegateControllers
sec "where the pieces are"; tree $U
sec "seen from inside"; inside sh -c 'cat /proc/self/cgroup; cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/pids.max /sys/fs/cgroup/cpu.max; ls -ld /sys/fs/cgroup; mkdir /sys/fs/cgroup/x 2>&1'
sec "podman exec from a query unit"; qp $u exec $c id -u 2>&1 | tail -1
sec "processes"; inside $AGENT forks 100
sec "processor, half a core, 3 threads for 20 s"; a=$(awk '/^usage_usec/{print $2}' $CG$U/cpu.stat); inside $AGENT cpu 20 3; b=$(awk '/^usage_usec/{print $2}' $CG$U/cpu.stat); echo "  used $(( (b-a)/1000 )) ms"
sec "memory, exec that wants 400 MiB"; inside $AGENT mem 400 | tail -1; echo "  exit $?"; grep -H oom_kill $CG$U/memory.events $CG$(cg $P)/memory.events | sed "s#$CG##"
echo "  $(qp $u inspect -f 'status {{.State.Status}} oom {{.State.OOMKilled}}' $c); unit $(ustate $g)"; rmc $u $g
sec "memory, the main process wants 400 MiB"; launch $u $g -- $AGENT mem 400; for _ in $(seq 60); do systemctl is-active -q $(unit $g) || break; sleep 1; done
echo "  unit $(ustate $g)"; qp $u inspect -f '  status {{.State.Status}} exit {{.State.ExitCode}} oom {{.State.OOMKilled}}' $c; journalctl -k -o cat --no-pager | grep -E 'oom-kill|Memory cgroup out' | tail -2; ls -d $CG$U 2>&1; rmc $u $g
sec "unit limit lower than that of the container"; SDOPT="-p MemoryMax=128M" launch $u $g; await $u $g; P=$(cpid $g); inside $AGENT mem 200 | tail -1; grep oom_kill $CG$U/memory.events; rmc $u $g
sec "a limit that Podman refuses"; launch $u $g --cpus 64; await $u $g; rmc $u $g
