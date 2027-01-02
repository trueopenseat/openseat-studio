#!/usr/bin/env bash
# The images for Kubernetes: what is in them and what is not, and every program
# of them in a pod of the restricted kind, as another user than root, on a root
# that nobody can write. Then the example of a session image: its check, and
# its two products in the pod of a session.
#
# usage: kubernetes-images.sh REGISTRY [POSTGRES_URL]     as root
#   REGISTRY is a registry for tests that the nodes pull from, such as
#   127.0.0.1:5000. It gets REGISTRY/images/*.
#   POSTGRES_URL is a database that pods reach. pg_dump of its version reads it.
#   With BUILT, the two references of an earlier run, nothing is built.
# It needs podman, kubectl, crane, and what scripts/build-images.sh needs. It
# works in the namespace "images", which it makes and removes.
. "$(dirname "$0")/lib.sh"
trap 'echo "FAILED in \"$step\", line $LINENO: $BASH_COMMAND" >&2' ERR

[ $# = 1 ] || [ $# = 2 ] || fail "usage: kubernetes-images.sh REGISTRY [POSTGRES_URL]"
registry=$1/images postgres=${2:-}
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d /var/tmp/images.XXXX)
ns=images
# Ids that no image knows.
uid=2100000001

done_with() {
    kubectl delete namespace "$ns" --ignore-not-found --wait=true >/dev/null
    rm -rf "$work"
}
trap done_with EXIT

# A registry for tests has no TLS, and podman has to be told.
cp /etc/containers/registries.conf "$work/registries.conf" 2>/dev/null || : >"$work/registries.conf"
printf '\n[[registry]]\nlocation = "%s"\ninsecure = true\n' "$1" >>"$work/registries.conf"
export CONTAINERS_REGISTRIES_CONF=$work/registries.conf

step "the build, in one command"
if [ -z "${BUILT:-}" ]; then
    BUILT=$("$root/scripts/build-images.sh" --profile "${PROFILE:-dev}" --push "$registry")
fi
echo "$BUILT"
studio=$(grep '/studio@sha256:' <<<"$BUILT")
agent=$(grep '/studio-agent@sha256:' <<<"$BUILT")

# unpack IMAGE: its files below $work/files, and their list in $work/list.
unpack() {
    rm -rf "$work/files"
    mkdir "$work/files"
    crane export "$1" - | tar -C "$work/files" -xp
    (cd "$work/files" && find . -mindepth 1 -printf '%P\n' | sort) >"$work/list"
}
config() { crane config "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["config"]'"$2"')'; }
# Nobody can write a file of an image, or become another user with one.
nothing_loose() {
    is "files that are setuid or that anybody can write" "" \
        "$(find "$work/files" ! -type l \( -perm /6000 -o -perm -0002 ! -perm -1000 \) -printf '%P ')"
}

step "the image of the agent"
unpack "$agent"
is "its files" "licenses licenses/CRATES licenses/LICENSE licenses/MUSL licenses/NOTICE licenses/RUST.html openseat-studio-agent" \
    "$(tr '\n' ' ' <"$work/list" | sed 's/ $//')"
nothing_loose
is "its user" 65534:65534 "$(config "$agent" '["User"]')"
is "what it starts" "['/openseat-studio-agent']" "$(config "$agent" '["Entrypoint"]')"
if readelf -lW "$work/files/openseat-studio-agent" | grep -q 'program interpreter'; then fail "the agent is not static"; fi
has "its licences" "ring 0." "$(<"$work/files/licenses/CRATES")"
ls -l "$work/files/openseat-studio-agent"

step "the image of the server"
unpack "$studio"
nothing_loose
is "its user" 8490:8490 "$(config "$studio" '["User"]')"
is "what it starts" "['/usr/bin/openseat-studio'] ['serve']" \
    "$(config "$studio" '["Entrypoint"]') $(config "$studio" '["Cmd"]')"
for absent in apt dpkg perl python3 bash curl wget su mount passwd psql openseat-studio-agent openseat-studio-helper; do
    is "programs with the name $absent" "" "$(find "$work/files" ! -type d ! -path "*/etc/*" -name "$absent" -printf '%P ')"
done
is "its session types" "$(ls "$root/crates/openseat-studio-types/definitions")" \
    "$(ls "$work/files/usr/lib/openseat-studio/session-types")"
for package in $(sed -n 's/^Package: //p' "$work/files/var/lib/dpkg/status"); do
    [ -s "$work/files/usr/share/doc/$package/copyright" ] || fail "the licence of $package is missing"
done
for file in LICENSE NOTICE CRATES RUST.html; do
    [ -s "$work/files/usr/share/doc/openseat-studio/$file" ] || fail "$file is missing"
done
has "the certificates" "BEGIN CERTIFICATE" "$(<"$work/files/etc/ssl/certs/ca-certificates.crt")"
[ -L "$work/files/usr/lib/ssl/certs" ] || fail "the library of TLS does not find the certificates"
[ -s "$work/files/usr/share/publicsuffix/public_suffix_list.dat" ] || fail "no Public Suffix List"
du -sh "$work/files"

step "the namespace"
kubectl delete namespace "$ns" --ignore-not-found --wait=true >/dev/null
kubectl create namespace "$ns" >/dev/null
kubectl label namespace "$ns" pod-security.kubernetes.io/enforce=restricted >/dev/null

# pod NAME UID SPEC: a pod of the restricted kind, with the containers of SPEC
# as JSON in $1.. written by python, and its output when it has ended.
pod() {
    local name=$1
    python3 - "$@" >"$work/pod.json" <<'P'
import json, sys
name, uid, spec = sys.argv[1], int(sys.argv[2]), json.loads(sys.argv[3])
for box in spec.get("initContainers", []) + spec["containers"]:
    box["securityContext"] = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                              "capabilities": {"drop": ["ALL"]}}
    box["imagePullPolicy"] = "IfNotPresent"
spec |= {"restartPolicy": "Never", "automountServiceAccountToken": False, "enableServiceLinks": False,
         "securityContext": {"runAsNonRoot": True, "runAsUser": uid, "runAsGroup": uid, "fsGroup": uid,
                             "seccompProfile": {"type": "RuntimeDefault"}}}
print(json.dumps({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name}, "spec": spec}))
P
    kubectl -n "$ns" apply -f "$work/pod.json" >/dev/null
    local phase=
    for _ in $(seq 240); do
        phase=$(kubectl -n "$ns" get pod "$name" -o 'jsonpath={.status.phase}')
        case "$phase" in Succeeded | Failed) break ;; esac
        sleep 0.5
    done
    kubectl -n "$ns" logs "$name" --all-containers | tee "$work/log"
    [ "$phase" = Succeeded ] || { cat "$work/log" >&2; kubectl -n "$ns" describe pod "$name" | tail -30 >&2; fail "the pod $name is $phase"; }
}
# quoted TEXT: as a word of JSON.
quoted() { python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1"; }

step "the programs of the server in a pod"
# What the manifests and the guide use: sh, install and tar.
ask='set -eu
id
openseat-studio --version
for v in 15 16 17 18 19; do for p in pg_dump pg_restore; do /usr/lib/postgresql/$v/bin/$p --version; done; done
echo secret >/work/a; install -d -m 0700 /work/keys; install -m 0600 /work/a /work/keys/; ls -l /work/keys
tar -C /work -cf - keys | tar -tf -
if echo x >/etc/x; then exit 1; fi 2>/dev/null
echo the root is read-only
env -i /usr/bin/openseat-studio resolve-identity openseat-studio'
out=$(pod server 8490 '{"containers":[{"name":"c","image":"'"$studio"'","command":["sh","-c",'"$(quoted "$ask")"'],
    "volumeMounts":[{"name":"work","mountPath":"/work"}]}],"volumes":[{"name":"work","emptyDir":{}}]}')
echo "$out"
has "the user" "uid=8490(openseat-studio) gid=8490(openseat-studio)" "$out"
for v in 15 16 17 18 19; do
    has "pg_dump $v" "pg_dump (PostgreSQL) $v." "$out"
    has "pg_restore $v" "pg_restore (PostgreSQL) $v." "$out"
done
has "the copy" "-rw------- 1 openseat-studio" "$out"
has "the archive" "keys/a" "$out"
has "the root" "the root is read-only" "$out"
has "the account" '"uid":8490' "$out"

if [ -n "$postgres" ]; then
    step "a dump of a real database"
    ask='set -eu
    for v in 15 16 17 18 19; do
        if /usr/lib/postgresql/$v/bin/pg_dump -Fc --no-password -f /work/$v "$URL" 2>/work/why; then
            echo "pg_dump $v works"; /usr/lib/postgresql/$v/bin/pg_restore -l /work/$v | head -n 14
        else echo "pg_dump $v does not: $(cat /work/why)"; fi
    done'
    kubectl -n "$ns" create secret generic database --from-literal=url="$postgres" >/dev/null
    out=$(pod dump 8490 '{"containers":[{"name":"c","image":"'"$studio"'","command":["sh","-c",'"$(quoted "$ask")"'],
        "env":[{"name":"URL","valueFrom":{"secretKeyRef":{"name":"database","key":"url"}}}],
        "volumeMounts":[{"name":"work","mountPath":"/work"}]}],"volumes":[{"name":"work","emptyDir":{}}]}')
    echo "$out"
    has "the dump" "Dumped from database version" "$out"
fi

step "the example of a session image, and its check"
# The rules of a cluster on this machine can cut the network of Podman off.
podman build -q --network host -t "$registry/session:1" "$root/packaging/images/session" >/dev/null
podman push -q --digestfile "$work/digest" "$registry/session:1"
session=$registry/session@$(<"$work/digest")
"$root/scripts/check-session-image.py" "$session" code-server terminal
if out=$("$root/scripts/check-session-image.py" "$session" jupyterlab terminal); then fail "jupyterlab was found"; fi
has "the product that is missing" "FAILED  jupyterlab: " "$out"
has "the product that is there" "ok      terminal: ttyd 1.7.7" "$out"
if out=$("$root/scripts/check-session-image.py" "$agent" terminal); then fail "a shell was found"; fi
has "the shell that is missing" "there is no shell" "$out"
printf 'FROM %s\nVOLUME /data\n' "$session" | podman build -q -t "$registry/volume:1" - >/dev/null
if out=$("$root/scripts/check-session-image.py" "$registry/volume:1" terminal); then fail "the volume was not seen"; fi
has "the volume" "the image makes volumes: /data" "$out"

step "the agent and the two products in the pod of a session"
# The commands of the two session types, without the Studio around them.
ask='set -eu
/usr/lib/openseat-studio/openseat-studio-agent --version
id; mkdir -p "$HOME"; cd "$HOME"
code-server --socket /run/openseat-studio/c.sock --socket-mode 0600 --auth none --disable-telemetry \
    --disable-update-check --user-data-dir "$HOME/c" --session-socket /run/openseat-studio/s.sock . >/tmp/c 2>&1 &
ttyd -i /run/openseat-studio/t.sock -O -W tmux -u -S /run/openseat-studio/tmux.sock new-session -A /bin/bash >/tmp/t 2>&1 &
for s in c t; do
    path=/; [ $s = t ] || path=/healthz
    for _ in $(seq 120); do
        code=$(curl -s -o /dev/null -w "%{http_code}" --unix-socket /run/openseat-studio/$s.sock http://localhost$path) && break
        sleep 0.5
    done
    echo "$s answers $code"
done
tmux -S /run/openseat-studio/own.sock -f /dev/null new-session -d "echo the shell works >/tmp/shell; id -u >>/tmp/shell"
sleep 1; cat /tmp/shell
git init -q repo && echo "git works"
kill %1 %2'
out=$(pod session "$uid" '{"initContainers":[
    {"name":"install-agent","image":"'"$agent"'","command":["/openseat-studio-agent","install","/usr/lib/openseat-studio"],
     "volumeMounts":[{"name":"agent","mountPath":"/usr/lib/openseat-studio"}]}],
  "containers":[{"name":"session","image":"'"$session"'","command":["/bin/bash","-c",'"$(quoted "$ask")"'],
     "env":[{"name":"HOME","value":"/home/openseat-studio/home"}],
     "volumeMounts":[{"name":"agent","mountPath":"/usr/lib/openseat-studio","readOnly":true},
       {"name":"run","mountPath":"/run/openseat-studio"},{"name":"tmp","mountPath":"/tmp"},
       {"name":"home","mountPath":"/home/openseat-studio"}]}],
  "volumes":[{"name":"agent","emptyDir":{}},{"name":"run","emptyDir":{"medium":"Memory"}},
    {"name":"tmp","emptyDir":{}},{"name":"home","emptyDir":{}}]}')
echo "$out"
has "the agent" "openseat-studio-agent " "$out"
has "the ids" "uid=$uid gid=$uid" "$out"
has "code-server" "c answers 200" "$out"
has "ttyd" "t answers 200" "$out"
has "the shell" "the shell works" "$out"
has "git" "git works" "$out"

printf '\nAll passed:\n%s\n' "$BUILT" "$session"
