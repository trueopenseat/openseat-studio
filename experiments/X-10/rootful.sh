#!/bin/bash
# Runs in the test host: rootful Podman that maps the person's uid to itself.
. /root/x10/fn.sh
u=studio-test-1; id=$(id -u $u); gid=$(id -g $u); h=$(home $u); g=8
grep -q ^containers: /etc/subuid || { echo containers:1000000:65536 >>/etc/subuid; echo containers:1000000:65536 >>/etc/subgid; }
rm -rf /var/lib/containers/storage /run/containers/storage /run/libpod; podman pull -q $IMG; mkrt $u $g
run() { local opt=$1; shift; systemd-run --quiet --description=launch --service-type=exec --unit=$(unit $g) -p Slice=openseat-studio.slice -p "Delegate=cpu memory pids" -p CPUQuota=50% -p MemoryMax=256M -p MemorySwapMax=0 -p TasksMax=64 -p KillMode=control-group \
  -E HOME=/usr/lib/openseat-studio/podman -E XDG_CONFIG_HOME=/usr/lib/openseat-studio/podman -E PATH=/usr/sbin:/usr/bin:/sbin:/bin \
  podman run --pull=never --name $(ctr $g) $opt --user $id:$gid --cgroups=split --network=none --memory 256m --pids-limit 64 --log-driver=k8s-file \
  -v $h:$h$IDMAP -v $(rt $g):$(rt $g) -v $R/agent:$R/agent:ro -v $AGENT:$AGENT:ro $IMG $AGENT serve $R/agent/agent.sock $(rt $g)
  for _ in $(seq 60); do [ "$(podman inspect -f '{{.State.Status}}' $(ctr $g) 2>/dev/null)" = running ] && break; systemctl is-active -q $(unit $g) || break; sleep 2; done
  local P; P=$(podman inspect -f '{{.State.Pid}}' $(ctr $g)); [ "${P:-0}" = 0 ] && { echo "  $(ustate $g)"; journalctl _SYSTEMD_INVOCATION_ID=$(systemctl show -P InvocationID $(unit $g)) -o cat --no-pager | tail -4; }
  [ "${P:-0}" = 0 ] || { echo "  unit $(systemctl show -P ControlGroup $(unit $g))"; echo "  container $(cg $P)"; grep -E '^[UG]id' /proc/$P/status; cat /proc/$P/uid_map
  podman exec $(ctr $g) sh -c "echo x >$h/r-person; id"; podman exec --user 0 $(ctr $g) sh -c "echo x >$h/r-root" ; stat -c '  %n %u:%g' $h/r-*; rm -f $h/r-*; grep -c . $CG$(cg $P)/cgroup.procs; cat $CG$(systemctl show -P ControlGroup $(unit $g))/memory.max; }
  systemctl stop $(unit $g); systemctl reset-failed $(unit $g) 2>/dev/null; podman rm -f $(ctr $g) >/dev/null; }
M="--uidmap 0:1000000:$id --uidmap $id:$id:1 --uidmap $((id+1)):$((1000000+id)):$((65536-id)) --gidmap 0:1000000:$gid --gidmap $gid:$gid:1 --gidmap $((gid+1)):$((1000000+gid)):$((65536-gid))"
sec "explicit maps"; echo "$M"; run "$M"
sec "userns=auto"; run "--userns=auto"
sec "keep-id as root"; run "--userns=keep-id"
sec "explicit maps with :idmap on the home"; IDMAP=:idmap run "$M"
podman rmi -a -f >/dev/null
