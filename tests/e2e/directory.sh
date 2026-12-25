#!/usr/bin/env bash
# The installed PAM broker against accounts of a directory: OpenLDAP on this
# host behind SSSD. The parts of AT-AUTH-03-6, -7, -8, -9 and -14 that are the
# broker's. A uid above the range stands for the mapped uid of -7.
#
# usage: directory.sh
#   The package has to be installed. See lib.sh for the host. It installs
#   slapd and SSSD and changes their configuration and /etc/nsswitch.conf.
. "$(dirname "$0")/lib.sh"

service=openseat-studio-pamd.service
stack=/etc/pam.d/openseat-studio
policy=/etc/openseat-studio/pamd.toml
work=$(mktemp -d)
cp -p $stack "$work/stack"
cp -p $policy "$work/policy"

step "a directory"
# shellcheck source=tests/e2e/directory-host.sh
. "$here/directory-host.sh"

sign_in() {
    ask "{\"op\":\"authenticate\",\"user\":\"$1\",\"password\":\"$2\",\"client_address\":\"192.0.2.7\"}"
}
gives() { is "$1 with $2" "{\"result\":\"$3\"}" "$(sign_in "$1" "$2")"; }
account() { ask "{\"op\":\"check_account\",\"user\":\"$1\"}"; }
judged() { is "the account $1" "{\"result\":\"$2\"}" "$(account "$1")"; }

step "a sign-in with an account of the directory"
for name in e2e-dir E2E-Dir; do
    answer=$(sign_in $name pw-e2e-dir)
    python3 - "$answer" <<'PY'
import json, sys
found = json.loads(sys.argv[1])
found["groups"].sort()
expected = {"result": "ok", "uid": 5500, "name": "e2e-dir", "gid": 5600,
            "groups": ["e2e-dir-team", "e2e-dirs"]}
sys.exit(None if found == expected else f"{found}")
PY
done
gives e2e-dir wrong auth.invalid_credentials
gives e2e-nobody-has-this wrong auth.invalid_credentials
gives e2e-dirsystem pw-e2e-dirsystem auth.not_permitted
# SSSD gives nobody an entry with the uid 0, so PAM knows no such person.
gives e2e-dirroot pw-e2e-dirroot auth.invalid_credentials
gives e2e-dirhigh pw-e2e-dirhigh auth.not_permitted
echo 'max_uid = 2000199999' >$policy
systemctl restart $service
has "e2e-dirhigh" '"uid":200123' "$(sign_in e2e-dirhigh pw-e2e-dirhigh)"
cp -p "$work/policy" $policy
systemctl restart $service

step "what the broker says of an account"
since=$(date '+%F %T')
judged e2e-dir ok
judged e2e-direxpired identity.account_expired
judged e2e-dirdisabled identity.account_locked
judged e2e-dirold ok
judged e2e-nobody-has-this identity.no_account
# The rules of pamd.toml are those of a sign-in.
judged e2e-dirhigh ok
# Accounts of the host are not asked about by the server, and it does no harm.
id e2e-here >/dev/null 2>&1 || useradd -M e2e-here
judged e2e-here ok
is "root asks" "" "$(ask '{"op":"check_account","user":"e2e-dir"}' root)"
is "with a password" "" "$(ask '{"op":"check_account","user":"e2e-dir","password":"x"}')"
log=$(journalctl -u $service --since "$since" -o cat)
for name in PAM_SUCCESS PAM_ACCT_EXPIRED PAM_PERM_DENIED PAM_USER_UNKNOWN; do has "the log" $name "$log"; done
is "capabilities of the broker" "[][]" \
    "[$(prop $service CapabilityBoundingSet)][$(prop $service AmbientCapabilities)]"
is "its rights" 0000000000000000 "$(awk '/^CapEff:/ { print $2 }' "/proc/$(prop $service MainPID)/status")"

step "a module that hangs"
sed '/^-\?account/d' "$work/stack" >$stack
echo 'account required pam_debug.so acct=success' >>$stack
judged e2e-dir ok
sed '/^-\?account/d' "$work/stack" >$stack
printf '#!/bin/sh\nexec sleep 7352.25\n' >/usr/local/bin/e2e-hang
chmod 755 /usr/local/bin/e2e-hang
echo 'account required pam_exec.so /usr/local/bin/e2e-hang' >>$stack
echo 'deadline = "3s"' >$policy
systemctl restart $service
judged e2e-dir auth.pam_timeout
sleep 1
is "what is left of it" "" "$(pgrep -f 7352.25 || true)"
cp -p "$work/stack" $stack
cp -p "$work/policy" $policy
systemctl restart $service

step "the directory does not answer"
judged e2e-dir ok
directory_away
gives e2e-dir pw-e2e-dir identity.directory_unavailable
judged e2e-here ok
# SSSD judges what it kept of the account, which is the decision of the host.
judged e2e-dir ok
# With nothing kept it calls everybody unknown. No start comes of it either.
sssd_anew
judged e2e-dir identity.no_account
gives e2e-dir pw-e2e-dir auth.invalid_credentials
systemctl stop sssd
judged e2e-dir identity.directory_unavailable
directory_back
judged e2e-dir ok

rm -rf "$work" /usr/local/bin/e2e-hang
echo
echo "The broker behaves with accounts of a directory."
