#!/bin/bash
# Runs in the test host: starts that make no container, or half of one.
. /root/x10/fn.sh
u=studio-test-1; id=$(id -u $u); linger enable $u; qp $u rm -af >/dev/null
ends() { local s=$(date +%s%N); while systemctl is-active -q $(unit $1); do sleep 0.3; [ $(( ($(date +%s%N)-s)/1000000000 )) -gt 60 ] && break; done; echo "  active for another $(( ($(date +%s%N)-s)/1000000 )) ms; unit $(ustate $1)"; }
has() { local o; o=$(qp $u inspect -f '{{.State.Status}} exit={{.State.ExitCode}} mark={{index .Config.Labels "studio.openseat.eu/start-mark"}}' $(ctr $1) 2>&1); echo "  container (exit $?): $(echo "$o" | tail -1)"; }
last() { journalctl _SYSTEMD_INVOCATION_ID=$(systemctl show -P InvocationID $(unit $1)) -o cat --no-pager | grep -vE '^(Started|Starting|openseat)|container (create|init|start|attach|died|cleanup|remove)|image pull' | tail -1 | cut -c1-260 | sed 's/^/  says: /'; }
sec "a good start, how long until the container is there"; s=$(date +%s%N); launch $u 50; echo "  systemd said active after $(( ($(date +%s%N)-s)/1000000 )) ms"; await $u 50; rmc $u 50
one() { sec "$1"; shift; local g=$1; shift; launch $u $g "$@"; ends $g; last $g; has $g; }
one "program missing" 51 -- /no/such; rmc $u 51
one "program not executable" 52 -- /etc/passwd; rmc $u 52
IMAGE=127.0.0.1:5000/none:1 one "image not in the store" 53 --; rmc $u 53
one "option that Podman refuses" 54 --no-such-option --; rmc $u 54
one "the agent itself ends with 125" 55 -- bash -c 'exit 125'; rmc $u 55
sec "configuration of the host that Podman refuses"; echo 'not toml [' >/etc/containers/containers.conf; launch $u 56; ends 56; last 56; rm /etc/containers/containers.conf; rmc $u 56
sec "the same unit name twice"; launch $u 57; launch $u 57 2>&1 | tail -1; echo "  exit ${PIPESTATUS[0]}"; await $u 57
sec "name taken, other start mark"; systemctl stop $(unit 57); systemctl reset-failed $(unit 57) 2>/dev/null; MARK=other launch $u 57; ends 57; last 57; has 57; rmc $u 57
sec "the whole unit is killed N ms after systemd said active"
for ms in 200 600 1000 1500 2000 2500 3000 3500 4000 5000 6000; do launch $u 58; sleep $(echo "$ms/1000" | bc -l 2>/dev/null || python3 -c "print($ms/1000)"); systemctl kill -s KILL $(unit 58); sleep 1; o=$(qp $u inspect -f '{{.State.Status}} pid={{.State.Pid}}' $(ctr 58) 2>&1 | tail -1); echo "  $ms ms: unit $(ustate 58)| container: $o | processes left: $(pgrep -u $u -f 'conmon|pasta|studio-agent' | wc -l)"
 systemctl reset-failed $(unit 58) 2>/dev/null; o=$(qp $u rm -f -t 0 $(ctr 58) 2>&1); echo "      rm: exit $? $(echo "$o" | tail -1 | cut -c1-150)"; rm -rf $(rt 58); done
sec "after that"; launch $u 59; await $u 59; echo "  list by label: $(qp $u ps -a --filter label=studio.openseat.eu/managed-by=openseat-studio --format '{{.Names}} {{.State}} {{index .Labels "studio.openseat.eu/start-mark"}} {{.CreatedAt}}')"; rmc $u 59
sec "a storage that nobody knows after a kill"; qp $u ps -a --external
