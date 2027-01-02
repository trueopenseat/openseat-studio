#!/bin/sh
# Puts the AppArmor profile of the sessions on THIS node, and says so with a
# label, by which the sessions find the node. Run it as root on every node that
# has to run sessions:
#
#   sh load.sh NODE       NODE is the name of this node in "kubectl get nodes"
#   sh load.sh            without kubectl here: it prints the command for the label
#   sh load.sh --remove NODE
#
# The profile is kept in /etc/apparmor.d, where the node loads it at each start.
#
# Copied and changed from True Open Seat Hub,
# packaging/kubernetes/load-apparmor-profile.sh at the revision
# 489131b37549fe6f0b7360abc048ff3f370f41a9.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
name=openseat-studio-session-1
label=apparmor.studio.openseat.eu/$name
kept=/etc/apparmor.d/$name
fail() { echo "load.sh: $*" >&2; exit 1; }

remove=
if [ "${1:-}" = --remove ]; then remove=yes; shift; fi
node=${1:-}
case $node in -*) sed -n '2,10s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac

[ "$(id -u)" = 0 ] || fail "run it as root"
command -v apparmor_parser >/dev/null || fail "there is no apparmor_parser here: install the package apparmor"

if [ -n "$remove" ]; then
    # First the label, so that no session comes here any more.
    [ -z "$node" ] || kubectl label node "$node" "$label-"
    [ ! -e "$kept" ] || apparmor_parser -R "$kept"
    rm -f "$kept"
    echo "$name is removed. Sessions that run keep it until they end."
    exit
fi

[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ] ||
    fail "this kernel has AppArmor off, so leave apparmor_profile out"
version=$(apparmor_parser --version | sed -n 's/.*version \([0-9]*\)\..*/\1/p' | head -n 1)
[ "${version:-0}" -ge 3 ] || fail "apparmor_parser is older than 3.0 and cannot read the profile"

install -m 644 "$here/$name.apparmor" "$kept"
apparmor_parser -r "$kept"
# A profile that only complains protects nothing.
grep -q "^$name (enforce)\$" /sys/kernel/security/apparmor/profiles || fail "$name is not in force"
echo "$name is loaded"
if [ -n "$node" ]; then
    kubectl label node "$node" "$label=loaded" --overwrite
else
    echo "now run: kubectl label node NODE $label=loaded"
fi
