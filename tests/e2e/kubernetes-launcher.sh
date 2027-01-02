#!/usr/bin/env bash
# The conformance suite of the launcher on a real cluster, on its node, as
# root. It needs kubectl with all rights, crane, and a registry that the node
# and this script reach. It makes one namespace, and removes it at the end.
#
# usage: KUBECONFIG=... kubernetes-launcher.sh BASE_IMAGE REGISTRY/NAME [CASE...]
#   BASE_IMAGE has python3 and a shell. REGISTRY/NAME gets the stand-in.
#   NAMESPACE (studio-conformance) and CLASS (local-path) can be set.
#   MODE=directory runs it in directory mode. HOMES_SERVER is then the address
#   of an NFS server on this node that exports /srv/homes to its pods.
set -euo pipefail
cd "$(dirname "$0")/../.."

base=$1 image=$2
shift 2
namespace=${NAMESPACE:-studio-conformance} mode=${MODE:-allocated}
policy=openseat-studio-directory-identity
if kubectl get namespace "$namespace" > /dev/null 2>&1; then
    echo "the namespace $namespace is there already" >&2
    exit 1
fi
work=$(mktemp -d)
# These have one name in the cluster, and another installation may need them.
kubectl get validatingadmissionpolicy "$policy" > /dev/null 2>&1 && is_used=yes || is_used=
cleanup() {
    rm -rf "$work"
    kubectl delete namespace "$namespace" --ignore-not-found --timeout=180s
    [ "$mode" = directory ] || return 0
    kubectl delete validatingadmissionpolicybinding "$policy-$namespace" --ignore-not-found
    kubectl delete clusterrolebinding "$namespace-readback" --ignore-not-found
    kubectl delete persistentvolume "homes-$namespace" --ignore-not-found
    rm -rf -- "/srv/homes/$namespace"
    if [ -z "$is_used" ]; then
        kubectl delete validatingadmissionpolicy "$policy" --ignore-not-found
        kubectl delete clusterrole openseat-studio-directory-readback --ignore-not-found
        echo "start the API server anew before $policy is made again (docs/kubernetes.md)"
    fi
}
trap cleanup EXIT

tests=()
if [ "$mode" = directory ]; then
    : "${HOMES_SERVER:?}"
    install -d -m 755 "/srv/homes/$namespace"
    for person in 70001:ada 70002:bob; do
        install -d -m 700 -o "${person%:*}" -g "${person%:*}" "/srv/homes/$namespace/${person#*:}"
    done
    export OPENSEAT_STUDIO_TEST_HOMES_SERVER=$HOMES_SERVER
    export OPENSEAT_STUDIO_TEST_HOMES_PATH=/srv/homes/$namespace
    # The others are about pods, and say the same in both modes.
    tests=(at_lnch_01_1_the_suite_on_a_real_cluster)
fi

install -m 755 crates/openseat-studio-launch/tests/stand_in_pod.py \
    "$work/openseat-studio-agent"
tar -C "$work" --owner=0 --group=0 -cf "$work/layer.tar" openseat-studio-agent
crane append -b "$base" -f "$work/layer.tar" -t "$image:stand-in"

export OPENSEAT_STUDIO_TEST_KUBECONFIG=$KUBECONFIG
export OPENSEAT_STUDIO_TEST_NAMESPACE=$namespace
export OPENSEAT_STUDIO_TEST_CLASS=${CLASS:-local-path}
export OPENSEAT_STUDIO_TEST_IMAGE="$image@$(crane digest "$image:stand-in")"
export OPENSEAT_STUDIO_TEST_CASES="$*"
export OPENSEAT_STUDIO_TEST_MODE=$mode
cargo test --locked -p openseat-studio-launch --features test-support \
    --test kubernetes_cluster -- "${tests[@]}" --ignored --nocapture --test-threads=1
