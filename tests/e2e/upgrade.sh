#!/usr/bin/env bash
# An upgrade of the package under a session that runs, a restore that does not
# know another one, and the way back to the version before. The upgrade half
# of the experiment X-01 for one kind of backend, and parts of AT-DEPL-04-3
# and AT-DEPL-04-4.
#
# usage: upgrade.sh OLD_DEB NEW_DEB
#   Two packages openseat-studio, where the programs of the second report a
#   higher version. The host is one that session.sh has prepared, with its
#   accounts, names, certificates and configuration, and without a store.
#   KIND=container says that its backend is one of containers. See lib.sh.
. "$(dirname "$0")/lib.sh"

[ "${OPENSEAT_STUDIO_CHANGE_THIS_HOST:-}" = yes ] ||
    fail 'refused: this changes the machine. Set OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes on one that is thrown away'
[ $# = 2 ] || fail "usage: upgrade.sh OLD_DEB NEW_DEB"
old=$(realpath "$1") new=$(realpath "$2")
dpkg --compare-versions "$(dpkg-deb -f "$old" Version)" lt "$(dpkg-deb -f "$new" Version)" ||
    fail "the second package is not newer"
tls=/etc/openseat-studio/tls
[ -e $tls/ca.pem ] || fail "session.sh has not prepared this host"
[ ! -e /var/lib/openseat-studio/studio.db ] || fail "the Studio of this host was used before"

step "the version before"
apt-get install -y -q --allow-downgrades -o Dpkg::Options::=--force-confold "$old" >/dev/null
systemctl restart openseat-studio.service
for _ in $(seq 60); do
    [ ! -S /run/openseat-studio/agent/agent.sock ] || break
    sleep 1
done
# No session starts before the canary has shown that the host protects it.
found=$(as $account openseat-studio check --probe-external 2>&1 || true)
has "check" "no baseline protection missing" "$found"
has "check" "canary created and removed" "$found"
ana=$(as $account openseat-studio --json user add ana --admin)
# The program of the new version, beside the one that is installed.
beside=$(mktemp -d)
trap 'rm -rf "$beside"' EXIT
dpkg-deb -x "$new" "$beside"
chmod 755 "$beside"

step "the way"
since=$(date '+%F %T')
if ! ANA=$ana KIND=${KIND:-systemd} python3 -I "$here/upgrade.py" $tls/ca.pem \
    "$beside/usr/bin/openseat-studio" "$old" "$new"; then
    journalctl -u openseat-studio.service --since "$since" -o cat -n 80 >&2
    fail "the way"
fi
echo
echo "A session goes on over an upgrade, over a restore and over the way back."
