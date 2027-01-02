# The images of a build are removed by their label while a later one uses its layers.
start_egress
L=studio.openseat.eu/build-id
W=$RUN/scratch/remove; rm -rf $W; mkdir -p $W/context $W/hello
base=$(podman_job images --digests --format '{{.Repository}}@{{.Digest}}' | grep 'library/debian@' | head -1)
printf 'FROM %s\nRUN head -c 5M /dev/urandom > /one\nRUN date +%%N > /two\n' "$base" >$W/Dockerfile
printf '#!/bin/sh\ndate +%%N > /three\necho "$GREETING" > /hello\n' >$W/hello/install.sh
echo "{\"dockerfile\": \"$W/Dockerfile\", \"context\": \"$W/context\", \"pull\": [], \"features\": [{\"files\": \"$W/hello\", \"options\": {\"greeting\": \"hi\"}, \"metadata\": {}}]}" >$W/plan.json
chown -R $ACCOUNT: $W
own() { podman_job images --all --quiet --no-trunc --filter label=$L=$1 | sort -u; }
again() { build $W/plan.json $W "$1" >$W/log; echo "$1: exit $?, $(grep -c 'Using cache' $W/log) steps from the cache, $(grep -cE '^STEP|\] STEP' $W/log) steps, $(own $1 | wc -l) images with its label"; }
again r1; own r1 >$RUN/scratch/first
echo "# changed" >>$W/hello/install.sh
again r2
echo "of the images that the second build made, $(own r1 | grep -cvFf $RUN/scratch/first) have the label r1"
last=$(podman_job images --quiet --no-trunc --filter label=$L=r2 | head -1)
echo "== rmi of the $(own r1 | wc -l) images with the label r1"
podman_job rmi $(own r1) | cut -c1-200; echo "exit ${PIPESTATUS[0]}; $(own r1 | wc -l) are left"
echo "== the later image still starts: $(podman_job run --rm --network=none $last cat /hello)"
again r3
echo "== rmi --force of what is left of r1"
[ -z "$(own r1)" ] || podman_job rmi --force $(own r1) | cut -c1-200; echo "$(own r1) are left"; podman_job run --rm --network=none $last cat /hello
echo "== rmi of an image that a container uses"
c=$(podman_job create --network=none $last true | tail -1)
podman_job rmi $last | cut -c1-240; echo "exit ${PIPESTATUS[0]}"; podman_job rm $c >/dev/null
for b in r1 r2 r3; do [ -z "$(own $b)" ] || podman_job rmi --force $(own $b) >/dev/null; done
