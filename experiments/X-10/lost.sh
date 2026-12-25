#!/bin/bash
# Runs in the test host: what a running session loses when /run/user/<uid>
# goes, and whether stop and delete still work.
. /root/x10/fn.sh
u=studio-test-1; id=$(id -u $u); g=61; linger enable $u; qp $u rm -af >/dev/null
W=$(getent ahostsv4 archive.ubuntu.com | awk '{print $1; exit}'):80
net() { echo "  pasta processes: $(pgrep -u $u -c pasta); from inside: $(nsenter -t $P -n $AGENT tcp $W)"; }
sec "before"; launch $u $g; await $u $g; P=$(cpid $g); net; echo "  pasta was given: $(tr '\0' ' ' </proc/$(pgrep -u $u pasta)/cmdline | grep -o '/run/.*')"
sec "linger off, no login"; linger disable $u; sleep 12; ls -d /run/user/$id 2>&1; net; echo "  unit $(ustate $g)"
echo "  podman stop: $(qp $u stop $(ctr $g) 2>&1 | tail -1)"; echo "  podman rm: $(qp $u rm -f $(ctr $g) 2>&1 | tail -1)"; echo "  process: $(kill -0 $P && echo alive)"
sec "linger on again"; linger enable $u; net; echo "  podman ps: $(qp $u ps -a --format '{{.Names}} {{.State}}' 2>&1 | tail -1); process: $(kill -0 $P && echo alive)"
echo "  exec: $(qp $u exec $(ctr $g) id -u 2>&1 | tail -1)"; echo "  stop: $(qp $u stop -t 3 $(ctr $g) 2>&1 | tail -1)"; sleep 1; echo "  process: $(kill -0 $P 2>/dev/null && echo alive || echo gone); unit $(ustate $g)"
systemctl stop $(unit $g); echo "  rm after the stop of the unit: $(qp $u rm -f $(ctr $g) 2>&1 | tail -1)"; echo "  process: $(kill -0 $P 2>/dev/null && echo alive || echo gone)"; echo "  left: $(qp $u ps -a --external -q | wc -l)"; rmc $u $g
