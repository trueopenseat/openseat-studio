#!/bin/sh
# Asks the cluster what the Studio may do in a namespace of sessions, and
# compares it with what it has to be. It changes nothing.
#
#   sh can-i.sh                                       for allocated/
#   sh can-i.sh openseat-studio-campus directory      for directory/
#   sh can-i.sh NAMESPACE MODE storage-readback       where storage-readback/ is applied too
#
# Run it after each "kubectl apply -k". Where it finds a difference, apply the
# manifests again and look for whoever gave the account more. Never change the
# table below to fit a cluster.
sessions=${1:-openseat-studio-sessions}
mode=${2:-allocated}
more=${3:-no-storage-readback}
studio=openseat-studio
account=system:serviceaccount:$studio:openseat-studio-control
wrong=0 asked=0

case $mode in allocated | directory) ;; *) echo "the mode is allocated or directory" >&2; exit 2 ;; esac
case $more in storage-readback | no-storage-readback) ;; *) echo "the third word is storage-readback" >&2; exit 2 ;; esac

# The answer, where, what, and what to do with it.
table() {
    cat <<'TABLE'
yes sessions pods create get list watch delete
yes sessions pods/log get
yes sessions persistentvolumeclaims create get list watch patch delete
yes sessions networkpolicies.networking.k8s.io get list watch
yes sessions events get list watch
yes sessions secrets create update delete
yes sessions namespaces/SESSIONS get
yes directory configmaps/openseat-studio-owner-mapping get
yes directory-cluster validatingadmissionpolicies.admissionregistration.k8s.io get
yes directory-cluster validatingadmissionpolicybindings.admissionregistration.k8s.io get
yes directory-cluster roles.rbac.authorization.k8s.io get list
yes directory-cluster rolebindings.rbac.authorization.k8s.io get list
yes directory-cluster clusterroles.rbac.authorization.k8s.io get list
yes directory-cluster clusterrolebindings.rbac.authorization.k8s.io get list
yes storage-readback storageclasses.storage.k8s.io get list watch
yes storage-readback persistentvolumes get
no no-storage-readback storageclasses.storage.k8s.io get list
no no-storage-readback persistentvolumes get
no sessions pods update patch deletecollection
no sessions pods/status update patch
no sessions pods/eviction create
no sessions persistentvolumeclaims update deletecollection
no sessions pods/exec create get
no sessions pods/attach create get
no sessions pods/portforward create get
no sessions pods/ephemeralcontainers update patch
no sessions secrets get list watch patch deletecollection
no sessions events create update patch delete
no sessions configmaps create update patch delete list watch
no sessions serviceaccounts create update patch delete
no sessions serviceaccounts/token create
no sessions roles.rbac.authorization.k8s.io create update patch delete bind escalate
no sessions rolebindings.rbac.authorization.k8s.io create update patch delete
no sessions networkpolicies.networking.k8s.io create update patch delete
no sessions leases.coordination.k8s.io create
no sessions namespaces/SESSIONS update patch delete
no cluster clusterroles.rbac.authorization.k8s.io create update patch delete bind escalate
no cluster clusterrolebindings.rbac.authorization.k8s.io create update patch delete
no cluster validatingadmissionpolicies.admissionregistration.k8s.io create update patch delete
no cluster validatingadmissionpolicybindings.admissionregistration.k8s.io create update patch delete
no cluster persistentvolumes list delete
no cluster nodes get list
no cluster nodes/proxy get create
no cluster namespaces list create
no cluster * *
no system pods create
no system secrets get list
no studio pods create
no studio secrets get list
no other pods create
no other secrets get list
TABLE
}

ask() { # VERB WHAT PLACE
    verb=$1 what=$(echo "$2" | sed "s/SESSIONS/$sessions/") sub=
    # "pods/exec" is a part of pods, and "configmaps/NAME" is one of them.
    case $what in
        pods/* | nodes/proxy | serviceaccounts/token) sub=--subresource=${what#*/} what=${what%%/*} ;;
    esac
    case $3 in
        sessions | directory) where="-n $sessions" ;;
        studio) where="-n $studio" ;;
        system) where="-n kube-system" ;;
        other) where="-n default" ;;
        *) where= ;;
    esac
    # shellcheck disable=SC2086 # Each is empty or made of words of its own.
    kubectl auth can-i "$verb" "$what" $sub $where --as="$account" --request-timeout=10s 2>&1 | tail -n 1
}

# "*" is a word of the table and no pattern for files.
set -f
while read -r wanted place what verbs; do
    case $place in
        directory*) [ "$mode" = directory ] || continue ;;
        *storage-readback) [ "$place" = "$more" ] || continue ;;
    esac
    for verb in $verbs; do
        got=$(ask "$verb" "$what" "$place" </dev/null)
        asked=$((asked + 1))
        # "no" can have a reason behind it.
        case $got in
            "$wanted" | "$wanted "*) ;;
            *) wrong=$((wrong + 1)); echo "WRONG: $verb $what ($place): wanted $wanted, got: $got" ;;
        esac
    done
done <<EOF
$(table)
EOF

if [ "$wrong" -gt 0 ]; then
    echo "kubernetes.role_insufficient: $wrong of $asked answers are wrong. Start no session." >&2
    exit 1
fi
echo "ok: $asked answers are as they have to be"
