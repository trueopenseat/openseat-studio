# The limits of the unit hold a build, and the reference tool has the same way out.
start_egress
W=$RUN/scratch/limits; rm -rf $W; mkdir -p $W/context
base=$(podman_job images --digests --format '{{.Repository}}@{{.Digest}}' | grep 'library/debian@' | head -1)
try() {
    printf 'FROM %s\nRUN %s\n' "$base" "$2" >$W/Dockerfile; chown -R $ACCOUNT: $W
    echo "== $1"; MEMORY=${3:-2G} podman_job build --network=host --pull=never --no-cache --file=$W/Dockerfile $W/context | tail -3 | cut -c1-200; echo "exit ${PIPESTATUS[0]}"
}
try "more memory than the unit has" "head -c 600M /dev/zero | tail -c 500M >/dev/null" 256M
try "more processes than the unit has" 'i=0; while [ $i -lt 700 ]; do sleep 20 & i=$((i+1)); done; echo made $i'
echo "== the unit is stopped"
printf 'FROM %s\nRUN sleep 555\n' "$base" >$W/Dockerfile
podman_job build --network=host --pull=never --no-cache --file=$W/Dockerfile $W/context >/dev/null &
sleep 15; pgrep -u $XUID -fc "sleep 555" | sed 's/^/processes of the step before: /'
time systemctl stop 'x18-job*.service'; pgrep -u $XUID -fc "sleep 555" | sed 's/^/and after: /'; wait
echo "== the reference tool in the job unit"
install -d $RUN/program/tool; cp -r $HERE/node $HERE/cli $RUN/program/tool/ 2>/dev/null
cp -r $HERE/corpus/cli/src/test/container-features/configs/feature-dependencies/overrideFeatureInstallOrder/mixed $W/mixed; chown -R $ACCOUNT: $W
since=$(date '+%F %T')
tool() { job /usr/bin/env -i PATH=/usr/bin:/bin HOME=$W TMPDIR=$W "$@" $RUN/program/tool/node/bin/node $RUN/program/tool/cli/devcontainer.js read-configuration --docker-path=/bin/true \
    --workspace-folder=$W/mixed --include-features-configuration --include-merged-configuration; }
P=http://127.0.0.1:3128
echo "with the variables of the proxy: $(tool HTTP_PROXY=$P HTTPS_PROXY=$P http_proxy=$P https_proxy=$P | grep -c mergedConfiguration)"; said "$since"
echo "without them: $(tool | grep -c mergedConfiguration)"
