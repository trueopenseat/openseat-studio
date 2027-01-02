#!/usr/bin/env bash
# One part of the suite for Kubernetes: the manifests of packaging/kubernetes
# on the cluster of this machine, people with browsers behind its ingress
# controller, and their sessions. Every step has a name and its acceptance
# cases, and the end lists them. A step that fails, or that could not run
# because of another one, makes the whole fail.
#
# usage: kubernetes.sh PART [STEP...]
#   PART is allocated (sessions with an own uid and volume), directory (the ids
#   of a directory and homes on NFS) or several (replicas on PostgreSQL).
#   With STEPs, by their names, only they run and what they need.
#
# kubernetes-host.sh makes the cluster and writes what is special to it to
# /etc/openseat-studio-suite.env, or to the file that SUITE_HOST names.
#   STUDIO_IMAGE, AGENT_IMAGE, SESSION_IMAGE   the images, by digest
#   NEXT_IMAGE  a server of a higher version, by digest, for the upgrade;
#             without it the image is another build of the same version
#   SPACE     another word than openseat-studio for the namespaces, on a
#             cluster that others use too
#   INGRESS_NAMESPACE   where the ingress controller is, if not in ingress-nginx
#   KEEP=yes  leaves everything for a look
. "$(dirname "$0")/lib.sh"

[ "${OPENSEAT_STUDIO_CHANGE_THIS_HOST:-}" = yes ] ||
    fail 'refused: this changes the machine. Set OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes on one that is thrown away'
case "${1:-}" in allocated | directory | several) part=$1 ;; *) fail "usage: kubernetes.sh allocated|directory|several [STEP...]" ;; esac
host=${SUITE_HOST:-/etc/openseat-studio-suite.env}
[ -r "$host" ] || fail "there is no $host: run kubernetes-host.sh first"
set -a
# shellcheck source=/dev/null
. "$host"
# The cluster of this machine, whatever the caller has set.
KUBECONFIG=/etc/rancher/k3s/k3s.yaml
SPACE=${SPACE:-openseat-studio} KIND=kubernetes PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
set +a
for name in STUDIO_IMAGE AGENT_IMAGE SESSION_IMAGE NODE_ADDRESS STUDIO_ADDRESS PLUGIN; do
    [ -n "${!name:-}" ] || fail "$name is not set"
done

# The last one is for somebody who has nothing to do with the Studio.
spaces=("$SPACE" "$SPACE-sessions" "$SPACE-campus" "$SPACE-other")
guards=(openseat-studio-nfs-guard-pods openseat-studio-nfs-guard-volumes)
profile=openseat-studio-session-1
for space in "${spaces[@]}"; do
    refused kubectl get namespace "$space"
done
# These have one name in the whole cluster.
for name in openseat-studio-directory-identity "${guards[@]}"; do
    refused kubectl get validatingadmissionpolicy "$name"
done
# Nor is it loaded for anybody else.
refused test -e "/etc/apparmor.d/$profile"
refused kubectl get clusterrole openseat-studio-directory-readback
work=$(mktemp -d /var/tmp/kubernetes.XXXX)

# Nothing of the cluster is left: a volume with Retain stays without this.
done_with() {
    local code=$? name claim place
    trap - EXIT ERR
    set +e
    if [ "${KEEP:-}" = yes ]; then
        echo "left for a look: the namespaces ${spaces[*]}, $work"
        exit "$code"
    fi
    printf '\n== what was made is removed\n'
    kubectl delete validatingadmissionpolicybinding,validatingadmissionpolicy "${guards[@]}" --ignore-not-found
    if [ -e "/etc/apparmor.d/$profile" ]; then
        sh "$here/../../packaging/kubernetes/apparmor/load.sh" --remove "$(kubectl get nodes -o 'jsonpath={.items[0].metadata.name}')"
    fi
    kubectl delete namespace "${spaces[@]}" --ignore-not-found --wait=true --timeout=180s
    kubectl delete validatingadmissionpolicybinding "openseat-studio-directory-identity-$SPACE-campus" --ignore-not-found
    kubectl delete validatingadmissionpolicy openseat-studio-directory-identity --ignore-not-found
    kubectl delete clusterrolebinding,clusterrole openseat-studio-directory-readback openseat-studio-suite-classes --ignore-not-found
    kubectl delete storageclass openseat-studio-suite-never --ignore-not-found
    kubectl get pv -o 'jsonpath={range .items[*]}{.metadata.name} {.spec.claimRef.namespace} {.spec.local.path}{.spec.hostPath.path}{"\n"}{end}' |
        while read -r name claim place; do
            case " ${spaces[*]} " in *" $claim "*) ;; *) continue ;; esac
            kubectl delete pv "$name" --wait=true
            case "$place" in /var/lib/rancher/k3s/storage/?*) rm -rf -- "$place" ;; esac
        done
    rm -rf -- "/srv/homes/$SPACE-campus" "$work"
    if [ "$part" = directory ]; then
        # An API server that saw the admission rule go admits nothing under the
        # next one (docs/kubernetes.md says never to delete it). Pods go on.
        systemctl restart k3s
        for _ in $(seq 60); do
            if kubectl -n kube-system logs deployment/coredns --tail=1 >/dev/null 2>&1; then break; fi
            sleep 2
        done
    fi
    [ -z "${STORE_NAME:-}" ] || runuser -u postgres -- dropdb --if-exists --force "$STORE_NAME"
    exit "$code"
}
trap done_with EXIT

step "certificates of an authority for this test"
mkdir "$work/certs"
cd "$work/certs"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
    -subj "/CN=the tests" -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=studio.example.com" \
    -keyout public.key -out public.csr 2>/dev/null
openssl x509 -req -in public.csr -CA ca.pem -CAkey ca.key -days 30 -out public.crt \
    -extfile <(echo 'subjectAltName=DNS:studio.example.com,DNS:*.content.example.org') 2>/dev/null

if [ "$part" = several ]; then
    step "a database of its own"
    [ -n "${STORE_SERVER:-}" ] || fail "STORE_SERVER is not set"
    export STORE_NAME="suite_${SPACE//-/_}_$$"
    export STORE_URL="$STORE_SERVER/$STORE_NAME"
    (cd / && runuser -u postgres -- createdb -O studio -T template0 -E UTF8 "$STORE_NAME")
fi

step "the steps of the part $part"
"$here/kubernetes/main.py" "$work/certs/ca.pem" "$@"
