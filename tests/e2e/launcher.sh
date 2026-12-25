#!/usr/bin/env bash
# The conformance suite over the installed root helper: the launcher of
# systemd, two accounts and a stand-in for the agent. AT-LNCH-01-1, 03-7 and
# 07-8.
#
# usage: launcher.sh PROGRAM [TEST]
#   PROGRAM is the test program that this names:
#     cargo test -p openseat-studio-launch --features test-support \
#       --test real_host --no-run
#   The package has to be installed. OPENSEAT_STUDIO_TEST_CASES="L04 L12"
#   runs these cases of the suite alone. See lib.sh for the host.
. "$(dirname "$0")/lib.sh"

[ "${OPENSEAT_STUDIO_CHANGE_THIS_HOST:-}" = yes ] ||
    fail 'refused: this changes the machine. Set OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes on one that is thrown away'
[ $# -ge 1 ] || fail "usage: launcher.sh PROGRAM [TEST]"
lib=/usr/lib/openseat-studio
helper=/etc/openseat-studio/helper.toml
work=$(mktemp -d)
install -m 755 "$1" "$work/real_host"
chmod 755 "$work"
cp -p $helper "$work/helper.toml"
restore() {
    [ ! -e $lib/openseat-studio-agent.real ] ||
        mv -f $lib/openseat-studio-agent.real $lib/openseat-studio-agent
    cp -p "$work/helper.toml" $helper
    rm -rf "$work" /etc/sudoers.d/studio-e2e
    systemctl try-restart openseat-studio-helper.service || true
}
trap restore EXIT

step "accounts and rights"
for name in studio-suite-a studio-suite-b; do
    id $name >/dev/null 2>&1 || useradd --create-home --shell /bin/bash $name
done
# The tests run as the server and ask root for what only a host can do.
echo "$account ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/studio-e2e
chmod 440 /etc/sudoers.d/studio-e2e
printf 'create_missing_home = true\nallow_home_removal = true\n' >>$helper
systemctl try-restart openseat-studio-helper.service
systemctl start openseat-studio-helper.socket

step "the stand-in for the agent"
[ -e $lib/openseat-studio-agent.real ] || mv $lib/openseat-studio-agent $lib/openseat-studio-agent.real
install -m 755 "$here/../../crates/openseat-studio-launch/tests/stand_in_agent.py" $lib/openseat-studio-agent

step "the suite"
since=$(date '+%F %T')
if ! as $account env OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes \
    OPENSEAT_STUDIO_TEST_ACCOUNT_A=studio-suite-a \
    OPENSEAT_STUDIO_TEST_ACCOUNT_B=studio-suite-b \
    OPENSEAT_STUDIO_TEST_CASES="${OPENSEAT_STUDIO_TEST_CASES:-}" \
    "$work/real_host" --ignored --nocapture --test-threads=1 ${2:+"$2"}; then
    journalctl -u openseat-studio-helper.service --since "$since" -o cat |
        grep -v '"message":"done"' | tail -n 40 >&2
    fail "the suite"
fi
echo
echo "The launcher and the helper hold the contract on this host."
