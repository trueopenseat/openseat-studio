#!/usr/bin/env bash
# What deleted users leave in a real cluster, with the command and with the
# rights of packaging/kubernetes: AT-STOR-04-1 to -04-4. Claims of a live
# person, of an unknown one and of another installation stand beside the one
# that goes. Nothing but the confirmed claim may change.
#
# usage: KUBECONFIG=... kubernetes-homes.sh OPENSEAT-STUDIO IMAGE
#   kubectl needs all rights, IMAGE a shell. CLASS (studio-homes) keeps its
#   volumes. It makes the namespace NAMESPACE (studio-homes-trial) and removes
#   it at the end, with the volumes of it that are left.
set -euo pipefail
cd "$(dirname "$0")/../.."

program=$1 image=$2
namespace=${NAMESPACE:-studio-homes-trial}
class=${CLASS:-studio-homes}
if kubectl get namespace "$namespace" >/dev/null 2>&1; then
    echo "the namespace $namespace is there already" >&2
    exit 1
fi
work=$(mktemp -d)
server=
volumes() {
    kubectl get persistentvolumes -o json | python3 -c '
import json, sys
for v in json.load(sys.stdin)["items"]:
    if (v["spec"].get("claimRef") or {}).get("namespace") == sys.argv[1]:
        print(v["metadata"]["name"])' "$namespace"
}
cleanup() {
    [ -z "$server" ] || kill "$server" 2>/dev/null || true
    kubectl delete namespace "$namespace" --ignore-not-found --timeout=180s
    for volume in $(volumes); do
        echo "a volume is left with its data: $(kubectl get pv "$volume" \
            -o 'jsonpath={.spec.hostPath.path}{.spec.local.path}')"
        kubectl delete persistentvolume "$volume"
    done
    kubectl delete clusterrole,clusterrolebinding "$namespace-volumes" --ignore-not-found
    rm -rf "$work"
}
trap cleanup EXIT

step=start
step() { step=$1; printf '\n== %s\n' "$step"; }
fail() { echo "FAILED in \"$step\": $*" >&2; exit 1; }
trap 'echo "FAILED in \"$step\", line $LINENO: $BASH_COMMAND" >&2' ERR
is() { [ "$2" = "$3" ] || fail "$1: expected \"$2\", found \"$3\""; }
has() { case "$3" in *"$2"*) ;; *) fail "$1: no \"$2\" in \"$3\"" ;; esac; }

studio() { OPENSEAT_STUDIO_CONFIG="$work/studio.toml" "$program" "$@"; }
rows() {
    python3 -c '
import sqlite3, sys
db = sqlite3.connect(sys.argv[1], timeout=30)
with db:
    for row in db.execute(sys.argv[2], sys.argv[3:]):
        print(row[0])' "$work/data/studio.db" "$@"
}
report() { studio --json storage cleanup --dry-run >"$work/report.json"; }
# of USER FIELD: a value in the last report.
of() {
    python3 -c '
import json, sys
rows = json.load(open(sys.argv[1]))["report"]["candidates"]
print(*(row[sys.argv[3]] for row in rows if row["user"] == sys.argv[2]))' "$work/report.json" "$1" "$2"
}
digest() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["digest"])' "$work/report.json"; }
# confirm DIGEST CODE: the command ends with this code.
confirm() {
    local code=0
    studio storage cleanup --confirm "$1" >"$work/out" 2>&1 || code=$?
    cat "$work/out"
    is "the end of the command" "$2" "$code"
}
event() {
    rows "SELECT outcome || ' ' || COALESCE(reason, '-') || ' ' || detail FROM audit_events
          WHERE kind = 'storage.cleanup_removed' AND detail LIKE ? ORDER BY seq" "%$1%" | tail -1
}
k() { kubectl -n "$namespace" "$@"; }
claim_of() { echo "openseat-studio-home-${1//-/}"; }
# claim INSTALLATION USER: a bound claim as the Studio makes it, with a file.
claim() {
    local name
    name=$(claim_of "$2")
    k apply -f - <<Y
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: $name
  labels: {studio.openseat.eu/installation-id: "$1", studio.openseat.eu/user-id: "$2"}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: $class
  resources: {requests: {storage: 10Mi}}
Y
    holder "$name" "echo work >/home/file"
    k wait --for=jsonpath='{.status.phase}'=Succeeded "pod/p-$name" --timeout=120s
    k delete pod "p-$name" --wait=true
}
# holder CLAIM COMMAND: a pod that names the claim.
holder() {
    k apply -f - <<Y
apiVersion: v1
kind: Pod
metadata: {name: "p-$1"}
spec:
  restartPolicy: Never
  terminationGracePeriodSeconds: 1
  containers:
    - {name: one, image: "$image", command: [sh, -c, "$2"], volumeMounts: [{name: home, mountPath: /home}]}
  volumes: [{name: home, persistentVolumeClaim: {claimName: "$1"}}]
Y
}
# Every claim with the time at which it was made and what happens to it.
claims() {
    k get persistentvolumeclaims -o json | python3 -c '
import json, sys
for c in json.load(sys.stdin)["items"]:
    print(c["metadata"]["name"], c["metadata"]["uid"], c["metadata"].get("deletionTimestamp"))'
}

step "the rights of the Studio"
kubectl create namespace "$namespace"
k create serviceaccount openseat-studio-control
for file in role binding; do
    python3 - "packaging/kubernetes/allocated/$file.yaml" "$namespace" <<'P' | kubectl apply -f -
import sys
text = open(sys.argv[1]).read().replace("openseat-studio-sessions", sys.argv[2])
print(text.replace("    namespace: openseat-studio\n", f"    namespace: {sys.argv[2]}\n"))
P
done
# The same cluster as KUBECONFIG, with the account of the Studio.
umask 077
kubectl config view --raw --minify --flatten -o json >"$work/admin.json"
token=$(k create token openseat-studio-control --duration=1h)
python3 - "$work/admin.json" "$token" >"$work/kubeconfig" <<'P'
import json, sys
c = json.load(open(sys.argv[1]))
c["users"] = [{"name": u["name"], "user": {"token": sys.argv[2]}} for u in c["users"]]
print(json.dumps(c))
P
rm "$work/admin.json"
is "the right to read volumes" no \
    "$(KUBECONFIG=$work/kubeconfig kubectl auth can-i get persistentvolumes 2>/dev/null || true)"

step "the store and the people"
config() {
    cat >"$work/studio.toml" <<T
[server]
host = "studio.localhost"
listen = "127.0.0.1:0"
health_listen = "127.0.0.1:0"
data_dir = "$work/data"
keys_dir = "$work/keys"
[store]
path = "$work/data/studio.db"
[agent]
unix_socket = "$work/data/agent.sock"
$1
T
}
content='[content]
domain = "sessions.example.net"'
config "$content
[[backends]]
name = \"host\"
kind = \"systemd\"
default = true"
# The first start makes the store.
OPENSEAT_STUDIO_CONFIG="$work/studio.toml" "$program" serve >"$work/log" 2>&1 &
server=$!
for _ in $(seq 60); do
    ! studio user list >/dev/null 2>&1 || break
    sleep 1
done
kill "$server" || fail "the server ended: $(tail -3 "$work/log")"
wait "$server" || true; server=

hash=$(printf 'a%.0s' $(seq 64))
cluster() {
    config "url = \"https://studio.localhost/api/v1/agent/connect\"
trust_anchor = \"$work/ca.pem\"
$content
[[backends]]
name = \"cluster\"
kind = \"kubernetes\"
default = true
session_namespace = \"$namespace\"
agent_image = \"registry.example.com/agent@sha256:$hash\"
kubeconfig_file = \"$work/kubeconfig\"
$1"
}
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -out "$work/ca.pem" \
    -subj /CN=trial -days 2 2>/dev/null
cluster "storage_class = \"$class\""
declare -A user
uid=2100000000
for name in good live late; do
    user[$name]=$(studio --json user add "$name" | python3 -c '
import re, sys
print(re.search(r"[0-9a-f]{8}-[0-9a-f-]{27}", sys.stdin.read())[0])')
    rows "INSERT INTO identity_pins (user_id, backend, uid, gid, name, source, pinned_at)
          VALUES (?, 'cluster', ?, ?, ?, 'allocated', 0)" "${user[$name]}" $uid $uid "studio-$uid"
    uid=$((uid + 1))
done
user[unknown]=01900000-0000-7000-8000-000000000001
user[foreign]=01900000-0000-7000-8000-000000000002
ours=$(rows "SELECT installation_id FROM meta")
for name in good live late unknown; do claim "$ours" "${user[$name]}"; done
claim 01900000-0000-7000-8000-00000000000f "${user[foreign]}"
before=$(claims)
for name in good late; do
    has "the deletion" "the home stays" "$(studio user delete $name --yes 2>&1)"
done

step "inside the grace period"
report
is "the good one" "not_yet" "$(of "${user[good]}" action)"
is "the live one" "" "$(of "${user[live]}" action)"
is "the one of another installation" "" "$(of "${user[foreign]}" action)"
is "the unknown one" "no_deletion_record report_only" \
    "$(of "${user[unknown]}" class) $(of "${user[unknown]}" action)"
is "the size" 10Mi "$(of "${user[good]}" size)"
confirm "$(digest)" 0
is "the claims" "$before" "$(claims)"
has "the event of the unknown one" "denied storage.cleanup_refused" "$(event "${user[unknown]}")"

step "a pod holds the claim"
# The clock of the host cannot run for 30 days here.
rows "UPDATE deleted_users SET home_cleanup = json_set(home_cleanup, '\$[0].deadline', ?)
      WHERE user_id = ?" 2026-01-01T00:00:00.000Z "${user[good]}"
report
is "the action" remove "$(of "${user[good]}" action)"
closed=$(digest)
home=$(claim_of "${user[good]}")
holder "$home" "sleep 600"
confirm "$closed" 1
has "the refusal" storage.cleanup_refused "$(<"$work/out")"
report
is "the action" refuse "$(of "${user[good]}" action)"
has "the pod" "p-$home" "$(of "${user[good]}" references)"
is "the claims" "$before" "$(claims)"
k delete pod "p-$home" --wait=true

step "the claim goes"
report
volume=$(of "${user[good]}" volume)
confirm "$(digest)" 0
has "the event" "success -" "$(event "${user[good]}")"
is "the claims" "$(grep -v "^$home " <<<"$before")" "$(claims)"
is "the volume" Released "$(kubectl get pv "$volume" -o 'jsonpath={.status.phase}')"

step "its volume, which the Studio may not read"
report
is "the class" "released_volume operator_removes" \
    "$(of "${user[good]}" class) $(of "${user[good]}" action)"
is "the object" "$volume" "$(of "${user[good]}" object)"
confirm "$(digest)" 0
has "the event" '"verified":false' "$(event "${user[good]}")"
report
is "the entry" "" "$(of "${user[good]}" action)"

step "the same with the right to read volumes"
# The entry is opened again, as if nobody had confirmed it.
rows "UPDATE deleted_users SET home_cleanup_state = 'pending',
      home_cleanup = json_set(home_cleanup, '\$[0].state', 'pending') WHERE user_id = ?" "${user[good]}"
kubectl create clusterrole "$namespace-volumes" --verb=get --resource=persistentvolumes
kubectl create clusterrolebinding "$namespace-volumes" --clusterrole="$namespace-volumes" \
    --serviceaccount="$namespace:openseat-studio-control"
report
waiting=$(digest)
confirm "$waiting" 0
has "the answer" "still there" "$(<"$work/out")"
report
is "the same report" "$waiting" "$(digest)"
kubectl delete persistentvolume "$volume"
confirm "$waiting" 0
has "the event" '"verified":true' "$(event "${user[good]}")"
report
is "the entry" "" "$(of "${user[good]}" action)"

step "a cluster that does not answer"
cp "$work/kubeconfig" "$work/right"
sed -i 's#"server": *"[^"]*"#"server": "https://127.0.0.1:9"#' "$work/kubeconfig"
report
has "the report" '"not_seen":["cluster"]' "$(tr -d ' \n' <"$work/report.json")"
is "the late one" refuse "$(of "${user[late]}" action)"
cp "$work/right" "$work/kubeconfig"

step "directory mode"
cluster 'identity_mode = "directory"
shared_home_claim = "campus"
shared_home_servers = ["10.9.9.9"]'
gone=$(studio --json user add gone | python3 -c '
import re, sys
print(re.search(r"[0-9a-f]{8}-[0-9a-f-]{27}", sys.stdin.read())[0])')
rows "INSERT INTO identity_pins (user_id, backend, uid, gid, name, source, pinned_at)
      VALUES (?, 'cluster', 70009, 70009, 'studio-h-gone', 'derived', 0)" "$gone"
studio user delete gone --yes
rows "UPDATE deleted_users SET home_cleanup = json_set(home_cleanup, '\$[0].deadline', ?)
      WHERE user_id = ?" 2026-01-01T00:00:00.000Z "$gone"
report
is "the action" "directory_home detach_and_report" "$(of "$gone" class) $(of "$gone" action)"
is "the claim of before" refuse "$(of "${user[late]}" action)"
confirm "$(digest)" 0
has "the event" "success detach_and_report" "$(event "$gone")"
studio storage cleanup --confirm "$(digest)" --dismiss "$gone" --backend cluster
report
is "the entry" "" "$(of "$gone" action)"

step "nothing else changed"
is "the claims" "$(grep -v "^$home " <<<"$before")" "$(claims)"
printf '\nall is well\n'
