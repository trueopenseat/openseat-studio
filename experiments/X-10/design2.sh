#!/bin/bash
# Runs in the test host: the same container from a unit of the person's own
# user manager.
. /root/x10/fn.sh
u=studio-test-1; id=$(id -u $u); g=7; linger enable $u; rmc $u $g; h=$(home $u); mkrt $u $g; n=x10-d2
run() { mapfile -t e < <(penv $u); systemctl --user -M $u@ reset-failed 2>/dev/null
 runuser -u $u -- env XDG_RUNTIME_DIR=/run/user/$id systemd-run --user --quiet --service-type=exec --unit=$n -p "Delegate=cpu memory pids" -p CPUQuota=50% -p CPUWeight=100 -p MemoryMax=256M -p MemorySwapMax=0 -p TasksMax=64 "${e[@]}" \
  podman run --pull=never --name $(ctr $g) --userns=keep-id --user $id:$(id -g $u) --cgroups=split $NET --memory 256m --pids-limit 64 --log-driver=k8s-file \
  -v $h:$h -v $(rt $g):$(rt $g) -v $R/agent:$R/agent:ro -v $AGENT:$AGENT:ro $IMG $AGENT serve $R/agent/agent.sock $(rt $g); }
us() { runuser -u $u -- env XDG_RUNTIME_DIR=/run/user/$id systemctl --user "$@"; }
sec "start"; run; for _ in $(seq 60); do P=$(cpid $g); [ "${P:-0}" != 0 ] && break; sleep 1; done; U=$(us show -P ControlGroup $n); echo "unit $U"; echo "container $(cg $P)"; limits $U; echo "delegated to the manager: $(cat $CG/user.slice/user-$id.slice/user@$id.service/cgroup.controllers)"
sec "memory"; inside $AGENT mem 400 | tail -1; grep oom_kill $CG$U/memory.events
sec "restart of the user manager"; systemctl restart user@$id; sleep 4; echo "unit: $(us show -P ActiveState $n), process: $(kill -0 $P 2>/dev/null && echo alive || echo gone)"; echo "ps: $(qp $u ps -a --format '{{.Names}}={{.State}}' 2>&1 | tail -1)"
echo "podman system migrate: $(qp $u system migrate 2>&1 | tail -1); ps: $(qp $u ps -a --format '{{.Names}}={{.State}}' 2>&1 | tail -1)"; rmc $u $g
