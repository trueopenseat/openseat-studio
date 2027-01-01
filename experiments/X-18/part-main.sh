# The build of BULD-05 in full: a Dockerfile, two Features of a registry and a local one.
start_egress
W=$RUN/scratch/work; rm -rf $W; mkdir -p $W/context $W/hello
cp $HERE/run/probe.sh $W/context/probe.sh
cat >$W/context/Dockerfile <<'D'
# syntax=docker/dockerfile:1
ARG VARIANT=none
from --platform=$BUILDPLATFORM debian:${VARIANT} as first
RUN --mount=type=cache,target=/var/cache/x echo one > /one
FROM first
ARG NAME
COPY --from=first --chown=1000:1000 /one /two
COPY probe.sh /probe.sh
RUN bash /probe.sh && echo "$NAME" > /name
RUN useradd --create-home --uid 1000 ana
D
cat >$W/hello/install.sh <<'D'
#!/bin/sh
set -e
echo "hello as $(id -u) for $_REMOTE_USER in $_REMOTE_USER_HOME, $GREETING, PATH=$PATH"
echo "$GREETING" > /usr/local/bin/hello
D
echo '{"id": "hello"}' >$W/hello/devcontainer-feature.json
digest() { python3 -I - "$1" <<'P'
import runpy, sys
c = runpy.run_path("/root/x18/run/cases.py")
name = sys.argv[1]
import hashlib, json
host, _, path = name.partition("/"); path, _, tag = path.partition(":")
print("sha256:" + hashlib.sha256(c["registry"](host, path, "manifests", tag or "latest")).hexdigest())
P
}
D=$(digest docker.io/library/debian:bookworm-slim)
export ARGS='{"VARIANT": "bookworm-slim", "NAME": "a b"}'
echo "== The Dockerfile that the Studio writes"
$HERE/run/x18-compare dockerfile $W/context/Dockerfile
$HERE/run/x18-compare dockerfile $W/context/Dockerfile "docker.io/library/debian:bookworm-slim=$D" | tee $W/Dockerfile
CU=$(digest ghcr.io/devcontainers/features/common-utils:2); GIT=$(digest ghcr.io/devcontainers/features/git:1)
plan() { python3 -I - "$W" "$D" "$CU" "$GIT" "$1" <<'P' >$W/plan.json
import json, sys
w, d, cu, git, greeting = sys.argv[1:]
print(json.dumps({"dockerfile": f"{w}/Dockerfile", "context": f"{w}/context", "pull": [f"docker.io/library/debian@{d}"], "args": {"VARIANT": "bookworm-slim", "NAME": "a b"}, "user": "ana",
  "features": [
    {"reference": "ghcr.io/devcontainers/features/common-utils:2", "digest": cu, "options": {"installZsh": False, "upgradePackages": False, "username": "ana"}, "metadata": {}},
    {"reference": "ghcr.io/devcontainers/features/git:1", "digest": git, "options": {"version": "os-provided"}, "metadata": {}},
    {"files": f"{w}/hello", "options": {"greeting": greeting}, "metadata": {"containerEnv": {"PATH": "/opt/hello:${PATH}"}}}]}))
P
}
plan "it's \$HOME"
chown -R $ACCOUNT: $W
since=$(date '+%F %T')
summary() { grep -E "^\[|Using cache|hello as|^STEP|ended with" | sed 's/^STEP [0-9/]*: \(.\{0,70\}\).*/STEP \1/'; }
echo "== First build"; build $W/plan.json $W b1 >$W/log1; echo "exit $?"; sed -n '/^id: /,/^socket/p' $W/log1; summary <$W/log1
echo "== What the egress says"; said "$since"
one=$(grep -oE "built sha256:\w+$|built \w{64}$" $W/log1 | tail -1 | grep -oE "\w{64}")
count() { echo "$1: $(grep -c '^STEP.*\(RUN\|COPY\)' $W/$2) RUN and COPY steps, $(grep -c 'Using cache' $W/$2) layers used again; $(grep -oE '^\[ *[0-9.]+\] built' $W/$2)"; }
echo "== Again, with another label of the build and the same label of the layers"; build $W/plan.json $W b2 b1 >$W/log2; count same-layer-label log2
echo "== Again, with another label of the build and of the layers"; build $W/plan.json $W b3 >$W/log3; count other-layer-label log3
echo "== Again, as that one"; build $W/plan.json $W b4 >$W/log4; count other-layer-label log4
echo 'echo changed' >>$W/hello/install.sh
echo "== With a changed file of the local Feature"; build $W/plan.json $W b5 >$W/log5; count changed-feature log5; grep -c "^changed" $W/log5
echo "== Again"; build $W/plan.json $W b6 >$W/log6; count changed-feature log6; grep -c "^changed" $W/log6
echo "== Images"; podman_job images --all --no-trunc --format '{{.ID}} {{.Size}} {{.Labels}}' | grep -v level= | cut -c 8-19,72-200
two=$(podman_job images --quiet --no-trunc --filter label=studio.openseat.eu/build-id=b6 | head -1)
echo "== The finished image"; podman_job image inspect --format '{{json .Config}}' "$two"
podman_job run --rm --network=none --userns=keep-id:uid=1000,gid=1000 "$two" sh -c 'id; cat /usr/local/bin/hello /name; ls -ln /two; git --version; ls /tmp'
