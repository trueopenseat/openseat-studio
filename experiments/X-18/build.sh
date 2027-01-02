#!/bin/bash
# build.sh: the build part of X-18, as root in the test machine. It makes an
# account `x18` and a storage for it, and says each result. `build.sh clean`
# takes both away.
set -u
HERE=/root/x18
RUN=/var/lib/x18
ACCOUNT=x18
TOKEN=$(head -c 32 /dev/urandom | base64 -w0 | tr '+/' '-_' | tr -d =)
LISTED="codeload.github.com api.github.com dl-cdn.alpinelinux.org registry-1.docker.io auth.docker.io production.cloudfront.docker.com mcr.microsoft.com westeurope.data.mcr.microsoft.com ghcr.io pkg-containers.githubusercontent.com
  github.com release-assets.githubusercontent.com deb.debian.org security.debian.org archive.ubuntu.com security.ubuntu.com"

if [ "${1:-}" = clean ]; then
    systemctl stop x18-egress.service 'x18-job*.service' 2>/dev/null
    [ -d $RUN ] && rm -rf --one-file-system $RUN
    rm -rf /run/x18
    id $ACCOUNT >/dev/null 2>&1 && userdel $ACCOUNT
    exit 0
fi

id $ACCOUNT >/dev/null 2>&1 || useradd --no-create-home --home-dir /nonexistent $ACCOUNT
grep -q "^$ACCOUNT:" /etc/subuid || { echo "no subordinate ids"; exit 1; }
XUID=$(id -u $ACCOUNT) XGID=$(id -g $ACCOUNT)
install -d -m 0755 $RUN $RUN/home $RUN/program /run/x18
install -d -m 0700 -o $ACCOUNT -g $ACCOUNT $RUN/storage $RUN/scratch /run/x18/runtime /run/x18/podman
install -m 0755 $HERE/run/{job,build_job,cases,egress}.py $RUN/program/

# egress: the one way out, as an account that is not that of the job.
start_egress() {
    systemctl stop x18-egress.service 2>/dev/null
    systemd-run --quiet --collect --unit=x18-egress --property=DynamicUser=yes --property=RuntimeDirectory=x18-egress \
        --property=RuntimeDirectoryMode=0755 /usr/bin/python3 -I $RUN/program/egress.py /run/x18-egress/socket "$XUID" "$TOKEN" $LISTED
    for _ in $(seq 50); do [ -S /run/x18-egress/socket ] && return; sleep 0.1; done
}

# job COMMAND...: in a unit as BULD-02 describes it.
job() {
    systemd-run --quiet --wait --pipe --collect --unit="x18-job-$RANDOM" \
        -p User="$XUID" -p Group="$XGID" -p SupplementaryGroups= -p WorkingDirectory=/ -p UMask=0022 \
        -p PrivateNetwork=yes -p Delegate=yes -p KillMode=control-group -p OOMPolicy=continue \
        -p MemoryMax=${MEMORY:-2G} -p MemorySwapMax=0 -p CPUQuota=200% -p TasksMax=512 -p RuntimeMaxSec=3600 \
        -p LimitNOFILE=1024:524288 -p "IPAddressDeny=169.254.0.0/16 fe80::/10 fd00:ec2::254/128 168.63.129.16/32 100.100.100.200/32" \
        -E HOME=$RUN/home -E XDG_CONFIG_HOME=$RUN/home -E REGISTRY_AUTH_FILE=$RUN/home/auth.json \
        -E XDG_DATA_HOME=$RUN/scratch -E XDG_CACHE_HOME=$RUN/scratch -E TMPDIR=$RUN/scratch -E USER=$ACCOUNT -E LOGNAME=$ACCOUNT \
        -E PATH=/usr/sbin:/usr/bin:/sbin:/bin -E XDG_RUNTIME_DIR=/run/x18/runtime -E DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent \
        -E ROOT=$RUN/storage -E RUNROOT=/run/x18/podman -E TOKEN="$TOKEN" \
        /usr/bin/python3 -I $RUN/program/job.py /run/x18-egress/socket "$@" 2>&1
}
# Podman says each time that there is no bus, which is as it should be.
podman_job() {
    job /usr/bin/podman --cgroup-manager=cgroupfs --storage-driver=overlay --root=$RUN/storage --runroot=/run/x18/podman "$@" | grep -v "Failed to add pause process"
    return ${PIPESTATUS[0]}
}
build() { job /usr/bin/python3 -I $RUN/program/build_job.py "$@"; }
said() { journalctl --quiet --unit=x18-egress --since="$1" --output=cat | grep -E "^(open|refused|no token)" | sort | uniq -c; }
. "$HERE/run/$1"
