# What a step sees of the host under /sys, and whether it can change it.
start_egress
W=$RUN/scratch/see; rm -rf $W; mkdir -p $W/context
base=$(podman_job images --digests --format '{{.Repository}}@{{.Digest}}' | grep 'library/debian@' | head -1)
printf 'FROM %s\nRUN echo "units of the host by name: $(find /sys/fs/cgroup -name "*.service" | wc -l)"; ls /sys/fs/cgroup | head -20 | tr "\\n" " "; echo; find /sys -path /sys/fs/cgroup -prune -o -type f -writable -print; echo x > /sys/kernel/security/apparmor/.load; mkdir /sys/fs/cgroup/x18-test; own=$(find /sys/fs/cgroup -path "*x18-job*" -name memory.max | head -1); cat $own; echo max > $own\n' "$base" >$W/Dockerfile
chown -R $ACCOUNT: $W
podman_job build --network=host --pull=never --no-cache --file=$W/Dockerfile $W/context | grep -v "level=" | cut -c1-400
