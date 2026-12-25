#!/bin/bash
# Runs in the test host: restarts, stops, kills and starts that fail.
. /root/x10/fn.sh
u=studio-test-1; id=$(id -u $u); loginctl enable-linger $u; sleep 1; S=$R/agent/agent.sock
install -m 644 /root/x10/server.py /opt/
srv() { systemctl stop x10srv 2>/dev/null; systemctl reset-failed x10srv 2>/dev/null; systemd-run --quiet --unit=x10srv -p User=openseat-studio python3 -I /opt/server.py $S; sleep 2; }
peers() { journalctl -u x10srv -o cat --no-pager | tail -${1:-1} | sed 's/^/  server: /'; }
state() { echo "  unit: $(ustate $1)| container: $(qp $u inspect -f '{{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}}' $(ctr $1) 2>&1 | tail -1)"; }
g=30; rmc $u $g; srv
sec "restart of the server, new socket file"; launch $u $g; await $u $g; P=$(cpid $g); peers; srv; sleep 4; peers; echo "  same process: $(kill -0 $P && echo yes)"
qp $u logs $(ctr $g) | sed 's/^/  log: /'
sec "server killed and away for 10 s, daemon-reexec"; systemctl kill -s KILL x10srv; sleep 10; srv; sleep 4; peers; systemctl daemon-reexec; sleep 2; state $g
sec "query units beside the container"
cgp=$(cg $P); time qp $u ps --format '{{.Names}} {{.Status}}'; echo "  pause process in $(cg $(cat /run/user/$id/libpod/tmp/pause.pid))"
sec "podman stop from a query unit"; time qp $u stop -t 5 $(ctr $g); sleep 1; state $g; echo "  cgroup of the unit: $(ls -d $CG$(dirname $cgp) 2>&1 | tail -1)"; qp $u logs --tail 2 $(ctr $g); rmc $u $g
sec "systemctl stop of the launch unit alone"; launch $u $g; await $u $g; time systemctl stop $(unit $g); state $g; pgrep -u $u -af 'conmon|pasta|stand|openseat-studio-agent' ; rmc $u $g
sec "the same two stops of a program that ends by itself at SIGTERM"; T='trap "echo bye; exit 3" TERM; while :; do sleep 1; done'
launch $u $g -- bash -c "$T"; await $u $g; time systemctl stop $(unit $g); state $g; rmc $u $g; launch $u $g -- bash -c "$T"; await $u $g; time qp $u stop -t 20 $(ctr $g); sleep 1; state $g; rmc $u $g
sec "SIGKILL of the client only"; launch $u $g; await $u $g; P=$(cpid $g); kill -KILL $(systemctl show -P MainPID $(unit $g)); sleep 4; state $g; echo "  product alive: $(kill -0 $P 2>/dev/null && echo yes || echo no)"; rmc $u $g
sec "SIGKILL of conmon"; launch $u $g; await $u $g; P=$(cpid $g); pkill -KILL -u $u conmon; sleep 4; state $g; echo "  product alive: $(kill -0 $P 2>/dev/null && echo yes || echo no)"; rmc $u $g
sec "the agent ends with 7"; launch $u $g -- bash -c 'echo last words; exit 7'; sleep 15; state $g; rmc $u $g
