# The trial container of a large image under both mappings of the user, for
# images of $SIZES MiB. The machine is shared: a size that would leave less than
# 4 GiB of its disk is not tried.
start_egress
W=$RUN/scratch/trial; rm -rf $W; mkdir -p $W/context
base=$(podman_job images --digests --format '{{.Repository}}@{{.Digest}}' | grep 'library/debian@' | head -1)
free_mib() { df --output=avail -m / | tail -1; }
for size in ${SIZES:-1024 2048}; do
    [ $(( $(free_mib) - 3 * size )) -gt 4096 ] || { echo "$size MiB: not tried, $(free_mib) MiB of the disk are free"; continue; }
    cat >$W/Dockerfile <<D
FROM $base
RUN useradd --create-home --uid 1000 ana && mkdir /big && cd /big && i=0 && while [ \$i -lt $((size / 64)) ]; do mkdir \$i && head -c 64M /dev/urandom | split -a 3 -b 64K - \$i/f; i=\$((i+1)); done
D
    chown -R $ACCOUNT: $W
    a=$(date +%s); podman_job build --network=host --pull=never --iidfile=$W/id --file=$W/Dockerfile $W/context >$W/log; status=$?
    echo "== $size MiB in files of 64 KiB: exit $status, built in $(( $(date +%s) - a )) s"
    [ $status = 0 ] || { tail -3 $W/log; continue; }
    id=$(cat $W/id)
    for map in keep-id keep-id:uid=1000,gid=1000; do
        sync; echo 3 >/proc/sys/vm/drop_caches
        before=$(du -s --block-size=1M $RUN/storage | cut -f1)
        for n in first second; do
            a=$(date +%s%N)
            said=$(podman_job run --rm --network=none --userns=$map "$id" sh -c 'id -u; stat -c "home of %u" /home/ana; touch /home/ana/x && echo "can write it"' 2>&1 | tr '\n' ' ')
            echo "$map, $n: $(( ($(date +%s%N) - a) / 1000000 )) ms: $said"
        done
        echo "the storage grew by $(( $(du -s --block-size=1M $RUN/storage | cut -f1) - before )) MiB"
    done
    podman_job rmi --force "$id" >/dev/null
done
uptime
