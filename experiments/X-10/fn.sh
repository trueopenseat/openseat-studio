# Sourced in the test host by the scripts of X-10, X-11 and X-12.
CG=/sys/fs/cgroup; H=bbbbbbbbbbbbbbbb; IMG=${IMG:-127.0.0.1:5000/base:1}; R=/run/openseat-studio
AGENT=/usr/lib/openseat-studio/openseat-studio-agent; N=0
sec() { echo; echo "=== $*"; }
unit() { echo openseat-studio-c-$H-g$1.service; }
ctr() { echo openseat-studio-s-$H-g$1; }
rt() { echo $R/s/$H-g$1; }
home() { getent passwd "$1" | cut -d: -f6; }

# The environment of every Podman command, for the person $1. XRD replaces
# XDG_RUNTIME_DIR, NOBUS=1 leaves the address of the bus out.
penv() {
  local u=$1 id s; id=$(id -u $u); s=/var/lib/openseat-studio-storage/$u/openseat-studio-podman
  printf -- '-E\n%s\n' HOME=/usr/lib/openseat-studio/podman XDG_CONFIG_HOME=/usr/lib/openseat-studio/podman \
    REGISTRY_AUTH_FILE=/usr/lib/openseat-studio/podman/auth.json \
    XDG_DATA_HOME=$s XDG_CACHE_HOME=$s TMPDIR=$s USER=$u LOGNAME=$u \
    PATH=/usr/sbin:/usr/bin:/sbin:/bin XDG_RUNTIME_DIR=${XRD:-/run/user/$id}
  [ -n "${NOBUS:-}" ] || printf -- '-E\n%s\n' DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$id/bus
  install -d -m 0700 -o $u -g "$(id -g $u)" $s
}
# Directives that the launch, query and job units have in common.
props() {
  local u=$1
  printf -- '-p\n%s\n' User=$u Group="$(id -g $u)" Slice=openseat-studio.slice KillMode=control-group \
    OOMPolicy=continue TimeoutStopSec=35s "Delegate=cpu memory pids" CPUQuota=${CPUQ:-100%} CPUWeight=100 \
    MemoryMax=${MEMMAX:-512M} MemorySwapMax=0 TasksMax=${TASKS:-128} UMask=0022 LimitNOFILE=1024:524288 \
    WorkingDirectory=${WD:-$(home $u)}
  [ -n "${NODENY:-}" ] || printf -- '-p\n%s\n' "IPAddressDeny=169.254.0.0/16 fe80::/10 fd00:ec2::254/128 fd00:ec2::23/128 168.63.129.16/32 100.100.100.200/32" \
    IPAddressAllow=169.254.1.1/32
}
# q USER COMMAND...   a query unit: waits, prints the output, gives the status
q() {
  local u=$1; shift; N=$((N+1)); local -a e p
  mapfile -t e < <(penv $u); mapfile -t p < <(CPUQ=300% MEMMAX=1G TASKS=512 WD=/ props $u)
  systemd-run --quiet --description=query --collect --wait --pipe --service-type=exec --unit=openseat-studio-q-$$-$BASHPID-$N \
    -p RuntimeMaxSec=${QMAX:-900} "${p[@]}" "${e[@]}" "$@" </dev/null
}
qp() { local u=$1; shift; q $u podman --log-level=error "$@"; }
# runtime directory of generation $2 of the person $1
mkrt() { local g; g=$(id -g $1); install -d -m 0700 -o $1 -g $g $(rt $2) $(rt $2)/xdg; echo '{}' >$(rt $2)/bootstrap.json; chown $1:$g $(rt $2)/bootstrap.json; chmod 600 $(rt $2)/bootstrap.json; }
NET=${NET:---network=pasta:-t,none,-u,none,-T,none,-U,none,--no-map-gw,--dns-forward,169.254.1.1 --dns=169.254.1.1}
# launch USER GENERATION [PODMAN OPTIONS -- [PROGRAM ARGS]]
# Starts the launch unit and returns when systemd says that it is active.
launch() {
  local u=$1 g=$2; shift 2; local id gid h; id=$(id -u $u); gid=$(id -g $u); h=$(home $u)
  local -a e p o c; while [ $# -gt 0 ] && [ "$1" != -- ]; do o+=("$1"); shift; done; [ $# -gt 0 ] && shift; c=("$@")
  [ ${#c[@]} -gt 0 ] || c=($AGENT serve $R/agent/agent.sock $(rt $g))
  mapfile -t e < <(penv $u); mapfile -t p < <(props $u); mkrt $u $g
  systemd-run --quiet --description=launch --service-type=exec --unit=$(unit $g) "${p[@]}" "${e[@]}" ${SDOPT:-} \
    podman run --pull=never --name $(ctr $g) ${NS:---userns=keep-id} --user $id:$gid --cgroups=split $NET \
    --cpus 1 --memory ${MEMMAX:-512m} --pids-limit ${TASKS:-128} --log-driver=k8s-file \
    --label studio.openseat.eu/managed-by=openseat-studio --label studio.openseat.eu/session-id=x \
    --label studio.openseat.eu/generation=$g --label studio.openseat.eu/start-mark=${MARK:-mark-$g} \
    --env HOME=$h --env USER=$u --env LOGNAME=$u --env XDG_RUNTIME_DIR=$(rt $g)/xdg \
    --mount type=bind,src=$h,dst=$h,bind-propagation=rprivate --mount type=bind,src=$(rt $g),dst=$(rt $g) \
    --mount type=bind,src=$R/agent,dst=$R/agent,ro --mount type=bind,src=$AGENT,dst=$AGENT,ro \
    --workdir $h "${o[@]}" ${IMAGE:-$IMG} "${c[@]}"
}
# Waits up to $3 seconds until the container of generation $2 runs.
await() {
  local s; s=$(date +%s)
  while [ $(( $(date +%s) - s )) -lt ${3:-120} ]; do
    if [ "$(qp $1 inspect -f '{{.State.Status}}' $(ctr $2) 2>/dev/null)" = running ]; then echo "  runs after $(( $(date +%s) - s )) s"; return 0; fi
    systemctl is-active -q $(unit $2) || break; sleep 1
  done; echo "  no container; unit: $(ustate $2)"; journalctl _SYSTEMD_INVOCATION_ID=$(systemctl show -P InvocationID $(unit $2)) -o cat --no-pager -n ${LINES_:-4} | sed 's/^/  | /'; return 1; }
ustate() { systemctl show -P ActiveState -P SubState -P Result -P ExecMainStatus $(unit $1) | tr '\n' ' '; }
cpid() { qp $u inspect -f '{{.State.Pid}}' $(ctr $1) 2>/dev/null; }
cg() { sed 's/^0:://' /proc/$1/cgroup; }
limits() { local f; for f in cgroup.controllers cpu.max cpu.weight memory.max memory.swap.max pids.max pids.current; do printf '    %s=%s\n' $f "$(tr '\n' ' ' <$CG$1/$f 2>/dev/null || echo absent)"; done; }
tree() { local d; for d in $(find $CG$1 -type d); do echo "    ${d#$CG$1}/: $(for p in $(cat $d/cgroup.procs); do tr '\0' ' ' </proc/$p/cmdline | cut -c1-60 | sed 's/ *$//; s/$/ ;/'; done | tr '\n' ' ')"; done; }
rmc() { systemctl stop $(unit $2) 2>/dev/null; qp $1 rm -f -t 0 $(ctr $2) >/dev/null 2>&1; systemctl reset-failed $(unit $2) 2>/dev/null; rm -rf $(rt $2); }
linger() { loginctl $1-linger $2; sleep 2; }
denials() { journalctl -k --no-pager -o cat | grep -c 'apparmor="DENIED"'; }
# Throws the storage and the runtime state of a person away.
wipe() { local u=$1 s=/var/lib/openseat-studio-storage/$1; pkill -KILL -u $u podman; systemctl stop user@$(id -u $u); sleep 2; rm -rf $s /run/user/$(id -u $u)/{containers,libpod}; install -d -m 0700 -o $u -g "$(id -g $u)" $s; }
# inside [-u UID] PROGRAM...   runs a program in the container with the main
# process $P and in its control group, with root of the host as the door,
# because "podman exec" from another unit is refused (see limits.sh).
inside() { local i=$(id -u $u) gi=$(id -g $u); [ "$1" = -u ] && { i=$2 gi=$2; shift 2; }
  (echo $BASHPID >$CG$(cg $P)/cgroup.procs; exec nsenter -t $P -a -S $i -G $gi "$@"); }
