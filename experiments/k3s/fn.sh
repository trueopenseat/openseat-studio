# Sourced by the scripts of the experiments, in the test host.
cd /root/k8s || exit 1
N=${N:-studio-sessions}
k() { kubectl "$@"; }
kn() { kubectl -n "$N" "$@"; }
sec() { printf '\n== %s\n' "$*"; }
# up NAME key=value...   makes the Secret and the pod of a session
up() {
  local n=$1; shift
  kn create secret generic "$n-bootstrap" --from-literal=bootstrap.json='{}' --dry-run=client -o json | kn apply -f - >/dev/null
  ./pod.py "$n" ns="$N" "$@" | kn apply -f - 2>&1 | sed 's/^/  /'
}
# The API without the cost of starting kubectl, which is large on an emulated
# processor: get PATH
get() { curl -s --cacert /var/lib/rancher/k3s/server/tls/server-ca.crt --cert /var/lib/rancher/k3s/server/tls/client-admin.crt --key /var/lib/rancher/k3s/server/tls/client-admin.key "https://127.0.0.1:6443$1"; }
# phase NAME WANTED... [within seconds]   waits for one of the phases
phase() {
  local n=$1 p i; shift
  for i in $(seq 1 "${WITHIN:-60}"); do
    p=$(get "/api/v1/namespaces/$N/pods/$n" | jq -r '(.status | objects | .phase) // "absent"')
    case " $* " in *" $p "*) echo "  $n: $p"; return;; esac
    sleep 5
  done
  echo "  $n: $p after $((${WITHIN:-60} * 5)) s"; events "$n"
}
events() { kn get events --field-selector "involvedObject.name=$1" --sort-by=.lastTimestamp -o jsonpath='{range .items[*]}{"  event "}{.type}{" "}{.reason}{": "}{.message}{"\n"}{end}' | cut -c1-420 | sort -u | tail -6; }
inits() { kn get pod "$1" -o jsonpath='{range .status.initContainerStatuses[*]}{"  "}{.name}{": exit "}{.state.terminated.exitCode}{" "}{.state.terminated.message}{"\n"}{end}'; }
gone() { local p; for p in "$@"; do kn delete pod "$p" --ignore-not-found --wait=true >/dev/null 2>&1; kn delete secret "$p-bootstrap" --ignore-not-found >/dev/null 2>&1; done; }
claim() { # claim NAME SIZE
  cat <<Y | kn apply -f - >/dev/null
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: $1, annotations: {volumeType: "${TYPE:-local}"}}
spec: {accessModes: [ReadWriteOnce], storageClassName: studio-homes, resources: {requests: {storage: ${2:-1Gi}}}}
Y
}
