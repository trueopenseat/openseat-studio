#!/bin/sh
# Shows whether the network rules of a namespace of sessions work, and tells
# the Studio. Without that it starts no session there.
#
#   sh network-test.sh BACKEND PLUGIN/VERSION
#   sh network-test.sh campus calico/3.30 USER-ID     for directory mode
#
# BACKEND is its name in studio.toml, PLUGIN the network plugin of the cluster,
# and USER-ID a user who has an entry in the owner mapping. It takes about two
# minutes. Run it after the first installation, after every change of the rules,
# the plugin or the version of the cluster, and every 90 days.
set -eu
[ $# -ge 2 ] || { sed -n '5,6s/^# *//p' "$0" >&2; exit 2; }
backend=$1 plugin=$2 owner=${3:-network-test}
here=$(cd "$(dirname "$0")" && pwd)
studio="kubectl -n openseat-studio"
fail() { echo "$*" >&2; exit 1; }

# What the running server was told about the backend.
map=$($studio get deployment openseat-studio \
    -o jsonpath='{.spec.template.spec.volumes[?(@.name=="config")].configMap.name}')
toml=$($studio get configmap "$map" -o jsonpath='{.data.studio\.toml}')
# The value of a key. $1 is the table, and for backends the one of the name.
value() {
    echo "$toml" | awk -v table="$1" -v key="$2" -v name="$backend" '
        function end() { if (found != "" && (table != "[[backends]]" || mine)) print found; found = ""; mine = 0 }
        /^[[:space:]]*\[/ { end(); here = ($1 == table); next }
        !here || /^[[:space:]]*#/ { next }
        { at = index($0, "="); k = substr($0, 1, at - 1); v = substr($0, at + 1)
          gsub(/[[:space:]]/, "", k); sub(/[[:space:]]+#.*$/, "", v); gsub(/[]["[:space:]]/, "", v)
          if (k == "name" && v == name) mine = 1
          if (k == key) found = v }
        END { end() }'
}
image=$(value '[[backends]]' agent_image)
namespace=$(value '[[backends]]' session_namespace)
mode=$(value '[[backends]]' identity_mode)
servers=$(value '[[backends]]' shared_home_servers)
url=$(value '[agent]' url)
[ -n "$image" ] && [ -n "$namespace" ] && [ -n "$url" ] || fail "studio.toml has no whole backend $backend"
sessions="kubectl -n $namespace"
anchor=$($studio get secret openseat-studio-tls -o go-template='{{index .data "tls.crt" | base64decode}}' |
    awk '{ printf "%s\\\\n", $0 }')

if [ "$mode" = directory ]; then
    # The rule of this mode judges these pods too.
    entry=$($sessions get configmap openseat-studio-owner-mapping -o go-template="{{index .data \"$owner\"}}")
    uid=$(echo "$entry" | sed -n 's/.*"uid":\([0-9]*\).*/\1/p')
    gid=$(echo "$entry" | sed -n 's/.*"gid":\([0-9]*\).*/\1/p')
    groups=$(echo "$entry" | sed -n 's/.*"supplementary_groups":\[\([0-9,]*\)\].*/\1/p')
    [ -n "$uid" ] && [ -n "$gid" ] || fail "the mapping has no entry $owner"
    strict='s/^//'
else
    uid=65532 gid=65533 groups= strict='/supplementalGroupsPolicy/d'
fi

# Prints one of the two pods. $1 is its place in the file, $2 the peers.
pod() {
    awk -v n="$1" '/^---/ { i++; next } i == n' "$here/network-test.yaml" |
        sed -e "$strict" -e "s/65532/$uid/; s/65533/$gid/; s/\"@GROUPS@\"/$groups/; s/@OWNER@/$owner/; s/@PEERS@/$2/" \
            -e "s|@IMAGE@|$image|; s|@URL@|$url|; s|@ANCHOR@|$anchor|" \
            -e "${servers:+/\"try\"/s/]\$/, \"--storage-servers\", \"$servers\"]/}"
}
name=openseat-studio-network-test
clean() { $sessions delete pod $name-listen $name-try --ignore-not-found --wait=true >/dev/null; }
result=$(mktemp)
trap 'clean; rm -f "$result"' EXIT
clean

pod 0 "" | $sessions create -f - >/dev/null
$sessions wait --for=condition=Ready pod/$name-listen --timeout=120s >/dev/null
peers=$($sessions get pod $name-listen -o jsonpath='{range .status.podIPs[*]}{.ip},{end}')
# A rule is not at work at once, neither for a new pod nor after a change.
echo "waiting 60 seconds, until the rules are at work"
sleep 60
pod 1 "${peers%,}" | $sessions create -f - >/dev/null
for _ in $(seq 60); do
    phase=$($sessions get pod $name-try -o jsonpath='{.status.phase}')
    case $phase in Succeeded | Failed) break ;; esac
    sleep 2
done
$sessions logs $name-listen >"$result"
$sessions logs $name-try >>"$result"
cat "$result"
[ "$phase" = Succeeded ] || fail "the second pod ended as $phase"
$studio exec -i deployment/openseat-studio -c studio -- sh -c '
    cat >/tmp/network-test && openseat-studio backend record-network-evidence "$1" --cni "$2" --result /tmp/network-test
' sh "$backend" "$plugin" <"$result"
