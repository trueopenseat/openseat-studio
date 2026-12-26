# Sourced in the test host. The functions of X-10, with options for Podman
# itself in POPT, a runtime directory and a storage of the Studio, and no
# session bus.
eval "$(sed 's/podman run --pull/podman $POPT run --pull/; s/podman --log-level/podman $POPT --log-level/' /root/x10/fn.sh)"
set +eu
u=studio-test-1; id=$(id -u $u); export XRD=$R/podman-$id NOBUS=1; HU=openseat-studio-podman-$id.service
ST=/var/lib/openseat-studio-storage/$u.studio; ONE=--cgroup-manager=cgroupfs
POPT="$ONE --storage-driver=overlay --root=$ST --runroot=$XRD/containers"
# Without an address Podman finds /run/user/UID/bus by itself, and moves the
# pause process to the user manager. BUS=1 leaves the variable out.
eval "$(declare -f penv | sed '1s/penv/penv0/')"
penv() { penv0 $1; [ -n "${BUS:-}" ] || printf -- '-E\n%s\n' DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent; }
# The holder: "podman ps" makes the pause process, and systemd follows it by
# its pid file as the main process of the unit. The file is removed before,
# or Podman joins a pause process that lies in another unit and makes none;
# RAW=1 leaves this out. Extra options as arguments.
hold() { local -a e r; mapfile -t e < <(penv $u); [ -n "${RAW:-}" ] || r=(-p "ExecStartPre=/usr/bin/rm -f $XRD/libpod/tmp/pause.pid"); install -d -m 0700 -o $u -g "$(id -g $u)" $XRD
  systemctl reset-failed $HU 2>/dev/null
  systemd-run --quiet --description=holder --service-type=forking --unit=$HU -p PIDFile=$XRD/libpod/tmp/pause.pid \
    -p User=$u -p Group="$(id -g $u)" -p Slice=openseat-studio.slice -p WorkingDirectory=/ -p TimeoutStartSec=90s \
    -p TasksMax=64 -p MemoryMax=256M -p MemorySwapMax=0 "${r[@]}" "$@" "${e[@]}" podman $POPT ps --all --external --format '{{.Names}}'; }
unhold() { systemctl stop $HU; systemctl reset-failed $HU 2>/dev/null; }
pause() { cat $XRD/libpod/tmp/pause.pid 2>/dev/null; }
hstate() { local p; p=$(pause); echo "  holder: $(systemctl show -P ActiveState -P SubState -P Result -P MainPID $HU | tr '\n' ' ')| pause ${p:-no file}: $([ -n "$p" ] && { cg $p 2>/dev/null || echo gone; })"; }
manager() { echo "  /run/user/$id: $(ls -d /run/user/$id 2>/dev/null || echo absent); user manager: $(systemctl is-active user@$id); linger: $(ls /var/lib/systemd/linger 2>/dev/null | grep -x $u || echo no)"; }
asme() { ssh -q -i /root/.ssh/x10b -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null $u@127.0.0.1 "$@"; }
login() { asme 'read x' < <(exec sleep 100000) >/dev/null 2>&1 & LP=$!; for _ in $(seq 60); do systemctl is-active -q user@$id && break; sleep 1; done; sleep 3; }
logout() { pkill -f '^ssh .*read x'; wait $LP 2>/dev/null; for _ in $(seq 60); do [ -d /run/user/$id ] || break; sleep 1; done; sleep 1; }
psa() { echo "  podman ps -a: $(qp $u ps -a --format '{{.Names}}={{.State}}' 2>&1 | sed 's/openseat-studio-s-b*-//' | tail -4 | tr '\n' ' ')"; }
web() { getent ahostsv4 archive.ubuntu.com | awk '{print $1; exit}'; }
net() { P=$(cpid $1); echo "  g$1 pid $P, network: $(nsenter -t $P -n $AGENT tcp $(web):80 2>&1)"; }
state() { echo "  g$1 unit: $(ustate $1)| container: $(qp $u inspect -f '{{.State.Status}} exit={{.State.ExitCode}}' $(ctr $1) 2>&1 | tail -1)"; }
srv() { systemctl stop x10srv 2>/dev/null; systemctl reset-failed x10srv 2>/dev/null; systemd-run --quiet --unit=x10srv -p User=openseat-studio python3 -I /opt/server.py $R/agent/agent.sock; sleep 3; }
fresh() { systemctl stop 'openseat-studio-c-*' 2>/dev/null; systemctl reset-failed; unhold 2>/dev/null; loginctl disable-linger $u; systemctl stop user@$id; rm -rf $XRD $ST; wipe $u; install -d -m 0700 -o $u -g "$(id -g $u)" $ST; }
