#!/usr/bin/env bash
# A Studio on a host without a way to the Internet: the installation, `check`,
# the sign-in, a start of each session type, a container from an image with a
# digest, and an extension from a mirror. Whatever tries to go out, and every
# name that is asked for, is written down, and there may be none.
# AT-DEPL-07-1 to -07-3, without backup, Features and builder images.
#
# usage: offline.sh PRODUCTS PACKAGE
#   PRODUCTS is the directory of session.sh. PACKAGE is openseat-studio_*.deb.
#
# The host is a systemd of its own in new namespaces over a copy-on-write view
# of this machine, so this machine stays as it is. What the operator of such a
# site carries in, Pluto, the Jupyter products and an image, is fetched before
# the network goes away. Needs root, 8 GB of disk, Julia in /opt/julia, the
# packages of session.sh, and containers-host.sh has to have run on the machine.
set -euo pipefail
shopt -s inherit_errexit
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
self=$here/offline.sh
fail() { echo "FAILED: $*" >&2; exit 1; }
base=127.0.0.1:5000/studio-test:1 image=127.0.0.1:5000/site/terminal:1

# The steps below change their host as they like. The first process of a new
# namespace is never one of the machine itself.
in_own_host() { [ $$ = 1 ] || fail "this step is for the inside of the new host"; }

# In the new namespaces, with the network of the machine: what is carried in.
step_carry_in() {
    in_own_host
    local work=$1 package=$2 root=$1/root own
    mount --make-rprivate /
    mkdir -p "$work"/{upper,work,root,storage,plain}
    mount -t overlay overlay -o "lowerdir=/,upperdir=$work/upper,workdir=$work/work" "$root"
    # Podman keeps layers in overlays of its own, which cannot lie in one.
    mkdir -p "$root/var/lib/openseat-studio-storage" "$root/var/tmp/plain"
    chmod 711 "$work/storage"
    mount --bind "$work/storage" "$root/var/lib/openseat-studio-storage"
    mount --bind "$work/plain" "$root/var/tmp/plain"
    mount -t proc proc "$root/proc"
    mount --rbind /dev "$root/dev"
    mount -t sysfs sysfs "$root/sys"
    mount -t cgroup2 cgroup2 "$root/sys/fs/cgroup"
    mount -t tmpfs -o mode=755 tmpfs "$root/run"
    mount -t tmpfs -o mode=1777 tmpfs "$root/tmp"
    mkdir -p "$root/run/lock" "$root/run/given"
    cp "$package" "$root/run/given/studio.deb"
    # The names of the machine, until the network goes away.
    mkdir -p "$root/run/systemd/resolve"
    cp -L /run/systemd/resolve/resolv.conf "$root/run/systemd/resolve/stub-resolv.conf"
    cd "$root"
    mkdir -p old
    # A chroot would keep every person from making a user namespace.
    pivot_root . old
    cd /
    umount -l /old

    # Somebody may install on the machine meanwhile, which would show through.
    until [ -z "$(ls /var/lib/dpkg/updates)" ]; do sleep 2; done
    cp -a /var/lib/dpkg /var/lib/dpkg.own
    rm -rf /var/lib/dpkg
    mv /var/lib/dpkg.own /var/lib/dpkg
    # The installer of Ubuntu writes this, so that no program asks for the name.
    grep -qw "$(hostname)" /etc/hosts || echo "127.0.1.1 $(hostname)" >>/etc/hosts

    # A host that never had a Studio.
    dpkg --purge openseat-studio openseat-studio-cli >/dev/null 2>&1 || true
    rm -rf /etc/openseat-studio /var/lib/openseat-studio /var/lib/openseat-studio-helper \
        /etc/systemd/resolved.conf.d
    for name in studio-ana studio-ben studio-laptop studio-canary-a studio-canary-b; do
        userdel -r $name >/dev/null 2>&1 || true
        rm -f /var/lib/systemd/linger/$name
    done
    # The disks of the machine are not those of this host.
    : >/etc/fstab

    echo "-- what is carried in"
    python3 -m venv /opt/jupyter
    /opt/jupyter/bin/pip install -q --no-cache-dir jupyterlab==4.7.0 notebook==7.7.0 jupyter_server==2.21.2
    ln -sf /opt/jupyter/bin/jupyter* /usr/local/bin/
    # The list of packages comes with it. The product looks for it here.
    JULIA_DEPOT_PATH=/opt/julia/local/share/julia: /opt/julia/bin/julia --startup-file=no -e \
        'using Pkg; Pkg.add(name = "Pluto", version = "1.1.1"); using Pluto' >/var/tmp/julia.log 2>&1 ||
        fail "$(tail -n 20 /var/tmp/julia.log)"
    chmod -R a+rX /opt/julia
    rm -rf "$PRODUCTS/julia-env"
    ln -s /opt/julia "$PRODUCTS/julia-env"
    # An image of the site, which has a terminal.
    work=/var/tmp/plain
    cp "$PRODUCTS/ttyd" $work/
    cat >$work/Containerfile <<S
FROM $base
USER root
RUN apt-get update -q && apt-get install -y -q --no-install-recommends tmux && rm -rf /var/lib/apt/lists/*
COPY --chmod=755 ttyd /usr/local/bin/ttyd
S
    # Without a runtime, which would make the control groups of the new host its own.
    own=(podman --root $work/store --runroot $work/run --storage-driver overlay --cgroup-manager cgroupfs)
    "${own[@]}" build -q --isolation=chroot --network=host -t $image $work >/dev/null
    exec unshare --net "$self" step_boot
}

# The network goes away. What is left leads into nothing, and is watched. An
# address that nobody has would hide a try: with a route each one is seen.
step_boot() {
    in_own_host
    # The devices of the new network.
    umount -R /sys
    mount -t sysfs sysfs /sys
    mount -t cgroup2 cgroup2 /sys/fs/cgroup
    ip link set lo up
    ip link add out type dummy
    ip link set out address 02:00:00:00:00:02 up
    ip addr add 192.0.2.2/24 dev out
    ip -6 addr add 2001:db8::2/64 dev out nodad
    ip neigh add 192.0.2.1 lladdr 02:00:00:00:00:01 dev out
    ip -6 neigh add 2001:db8::1 lladdr 02:00:00:00:00:01 dev out
    ip route add default via 192.0.2.1
    ip -6 route add default via 2001:db8::1
    # A process in the first control group would keep the limits from working.
    mkdir /sys/fs/cgroup/watch
    (
        echo $BASHPID >/sys/fs/cgroup/watch/cgroup.procs
        exec python3 -I "$here/watch.py"
    ) >/run/tried 2>/run/watch.log &
    # What a server of Ubuntu does by itself is not what is looked at, and the
    # last ones change the kernel, which is that of the machine.
    for unit in apt-daily.timer apt-daily-upgrade.timer motd-news.timer fwupd-refresh.timer man-db.timer \
        snapd.service snapd.socket systemd-networkd.service systemd-networkd.socket systemd-timesyncd.service \
        ua-timer.timer update-notifier-download.timer update-notifier-motd.timer \
        systemd-binfmt.service proc-sys-fs-binfmt_misc.automount systemd-sysctl.service \
        systemd-modules-load.service systemd-udevd.service systemd-udev-trigger.service \
        systemd-udevd-control.socket systemd-udevd-kernel.socket; do
        ln -sf /dev/null /etc/systemd/system/$unit
    done
    exec env container=openseat-studio-test /lib/systemd/systemd --system \
        --unit=basic.target --log-target=journal --show-status=false
}

# What there is to see when a step has failed, for the host goes away.
told() {
    local status=$?
    trap - ERR EXIT
    [ $status != 0 ] || return 0
    echo "-- the services"
    journalctl -u openseat-studio.service -u openseat-studio-helper.service -o short-precise -n 60 --no-pager |
        cut -c1-400
    systemctl status openseat-studio.service --no-pager -n 0 || true
    echo "-- what had tried to go out"
    sort /run/tried | uniq -c
    exit $status
}

# Opens the first notebook of a person, and leaves in /run/found what was tried.
notebook() {
    local before
    before=$(wc -l </run/tried)
    KIND=systemd python3 -I "$here/offline.py" "$ca" notebook "$1"
    sleep 2
    tail -n "+$((before + 1))" /run/tried | sort | uniq -c | tee /run/found
}

# In the host without a way out.
step_run() {
    [ -e /run/given/studio.deb ] || fail "this step is for the inside of the new host"
    export OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes DEBIAN_FRONTEND=noninteractive
    # The watch has to see a try, or it would prove nothing.
    systemctl start systemd-resolved.service
    timeout 3 bash -c 'echo >/dev/tcp/198.51.100.7/443' 2>/dev/null || true
    getent hosts watch.invalid || true
    for _ in 1 2 3 4 5; do sleep 1; ! grep -q 'name watch.invalid' /run/tried || break; done
    grep -q '198.51.100.7:443' /run/tried || fail "the watch sees no connection: $(cat /run/watch.log)"
    grep -q 'name watch.invalid' /run/tried || fail "the watch sees no name"
    trap told ERR EXIT
    before=$(wc -l </run/tried) ca=/etc/openseat-studio/tls/ca.pem

    echo "-- the installation"
    dpkg -i /run/given/studio.deb
    KEEP=persons "$here/session.sh" "$PRODUCTS"
    "$here/containers-host.sh" studio-ana studio-ben studio-canary-a studio-canary-b
    podman --root /var/tmp/plain/store --runroot /var/tmp/plain/run --storage-driver overlay \
        push -q --digestfile /run/given/digest $image
    KIND=systemd python3 -I "$here/offline.py" $ca whole

    echo "-- what tried to go out"
    sleep 2
    tail -n "+$((before + 1))" /run/tried | sort | uniq -c | tee /run/found
    [ ! -s /run/found ] || fail "something asked for an address or a name outside"
    echo "nothing"

    # The one that is known: Julia asks for its list of packages when a person
    # opens the first notebook of a home. The notebook works without an answer.
    notebook ana
    ! grep -v ' name pkg.julialang.org$' /run/found || fail "something else asked for an address or a name outside"

    # A site that may not have even that starts Julia without updates, as
    # docs/offline.md says.
    rm /usr/local/bin/julia
    cat >/usr/local/bin/julia <<'S'
#!/bin/sh
export JULIA_PKG_OFFLINE=true
exec /opt/julia/bin/julia "$@"
S
    chmod 755 /usr/local/bin/julia
    notebook ben
    [ ! -s /run/found ] || fail "a notebook asked for an address or a name outside"
    echo "nothing"
}

case ${1:-} in
step_*) "$@"; exit ;;
esac
[ "$(id -u)" = 0 ] || fail "run it as root"
[ $# = 2 ] || fail "usage: offline.sh PRODUCTS PACKAGE"
if [ -z "${IN_SCOPE:-}" ]; then
    # A tree of control groups of its own, for the systemd inside.
    exec systemd-run -q --scope -p Delegate=yes --setenv=IN_SCOPE=yes "$self" "$@"
fi
PRODUCTS=$(realpath "$1") package=$(realpath "$2")
export PRODUCTS
work=$(mktemp -d /var/tmp/offline.XXXX)
chmod 755 "$work"
scope=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
mkdir "$scope/outer" "$scope/inner"
echo $$ >"$scope/outer/cgroup.procs"
echo '+cpu +io +memory +pids' >"$scope/cgroup.subtree_control"
(
    echo $BASHPID >"$scope/inner/cgroup.procs"
    exec unshare --mount --pid --fork --kill-child --cgroup --ipc --uts env -u XDG_RUNTIME_DIR "$self" step_carry_in "$work" "$package"
) &
began=$!
clean() {
    # A 0 would be every process of this script and of its caller.
    [ -z "$inside" ] || kill -9 "$inside" 2>/dev/null || true
    kill -9 "$began" 2>/dev/null || true
    wait "$began" 2>/dev/null || true
    rm -rf --one-file-system "$work"
}
inside=
trap clean EXIT
# Nothing but the new host may be in its first control group, or systemd there
# cannot set a limit. This one waits outside of it.
until pgrep -P "$began" >/dev/null; do
    kill -0 "$began" 2>/dev/null || fail "no new namespaces"
    sleep 0.1
done
echo "$began" >"$scope/outer/cgroup.procs"
within() { nsenter -t "$inside" -m -p -n -C -i -u "$@"; }
for _ in $(seq 1200); do
    kill -0 "$began" 2>/dev/null || {
        journalctl -k -n 20 --no-pager >&2
        fail "the host did not begin"
    }
    inside=$(pgrep -P "$began" || true)
    if [ -n "$inside" ] && [ "$(cat "/proc/$inside/comm")" = systemd ]; then
        case $(within systemctl is-system-running 2>/dev/null) in running | degraded) break ;; esac
    fi
    sleep 1
done
within env PRODUCTS="$PRODUCTS" "$self" step_run
