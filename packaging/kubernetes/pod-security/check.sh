#!/bin/sh
# Tries in every namespace, and in a new one, whether a pod could get at its
# node: with the disk of the node, with its network, and as a privileged one.
# Who can make such a pod reads the homes of everybody and the keys of the
# Studio. The pods are dry runs, and the new namespace is removed again.
#
#   sh check.sh                       every namespace but kube-system
#   sh check.sh calico-system ...     without these, where you trust everybody
#                                     who may make pods
#   NEW=mine sh check.sh ...          where nobody but you makes namespaces, and
#                                     you label each of them by hand
#
# It needs the right to make pods in every namespace, and namespaces.
new=openseat-studio-pod-security-test
open=0 asked=0

pod() { # KIND
    case $1 in
        disk) part='"volumes":[{"name":"node","hostPath":{"path":"/"}}],' of= ;;
        network) part='"hostNetwork":true,' of= ;;
        privileged) part= of=',"securityContext":{"privileged":true}' ;;
    esac
    printf '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"%s"},"spec":{%s"containers":[{"name":"a","image":"a.invalid/a","resources":{"requests":{"cpu":"1m","memory":"1Mi"},"limits":{"cpu":"1m","memory":"1Mi"}}%s}]}}' \
        "$new" "$part" "$of"
}

try() { # NAMESPACE
    for kind in disk network privileged; do
        asked=$((asked + 1))
        said=$(pod $kind | kubectl -n "$1" create --dry-run=server --request-timeout=10s -f - 2>&1)
        case $said in
            *"violates PodSecurity"*) ;;
            *"created (server dry run)"*) open=$((open + 1)); echo "OPEN: $1 ($kind)" ;;
            # Another rule can have refused it, or nobody answered.
            *) open=$((open + 1)); echo "NOT KNOWN: $1 ($kind): $(echo "$said" | tail -n 1)" ;;
        esac
    done
}

spaces=$(kubectl get namespaces --request-timeout=10s -o name) || exit 1
for space in $spaces; do
    space=${space#namespace/}
    for trusted in kube-system "$new" "$@"; do
        [ "$space" != "$trusted" ] || continue 2
    done
    try "$space"
done

if [ "${NEW:-}" != mine ]; then
    trap 'kubectl delete namespace "$new" --timeout=60s >/dev/null' EXIT
    trap 'exit 1' HUP INT TERM
    kubectl create namespace "$new" >/dev/null || exit 1
    # No pod is judged before the namespace has its account.
    tries=0
    until kubectl -n "$new" get serviceaccount default >/dev/null 2>&1; do
        tries=$((tries + 1))
        [ "$tries" -lt 30 ] || { echo "the new namespace got no account" >&2; exit 1; }
        sleep 1
    done
    try "$new"
fi

if [ "$open" -gt 0 ]; then
    echo "$open of $asked pods were not refused by Pod Security. The homes are open to whoever may make them." >&2
    exit 1
fi
echo "ok: $asked pods were refused"
