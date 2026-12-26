#!/usr/bin/env bash
# The conformance suite over the installed root helper and rootless Podman:
# the launcher of containers, two accounts and a stand-in for the agent.
# AT-LNCH-01-1, 03-7 and 07-8. Then what a host can do to a container, see
# containers.py.
#
# usage: containers.sh PROGRAM STAND_IN IMAGE [TEST]
#   PROGRAM is the test program that this names:
#     cargo test -p openseat-studio-launch --features test-support \
#       --test real_host --no-run
#   STAND_IN is the static program that this builds:
#     cargo build -p openseat-studio-agent --example stand_in \
#       --target "$(uname -m)-unknown-linux-musl"
#   IMAGE is what containers-host.sh made.
#   The package has to be installed and containers-host.sh has to have run.
#   OPENSEAT_STUDIO_TEST_CASES="L04 L12" runs these cases of the suite alone.
#   With "host" as the TEST only containers.py runs, and that variable names
#   its cases.
#   See lib.sh for the host.
. "$(dirname "$0")/lib.sh"

[ "${OPENSEAT_STUDIO_CHANGE_THIS_HOST:-}" = yes ] ||
    fail 'refused: this changes the machine. Set OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes on one that is thrown away'
[ $# -ge 3 ] || fail "usage: containers.sh PROGRAM STAND_IN IMAGE [TEST]"
agent=/usr/lib/openseat-studio/openseat-studio-agent
helper=/etc/openseat-studio/helper.toml
work=$(mktemp -d)
install -m 755 "$1" "$work/real_host"
stand_in=$2 image=$3 only=${4:-}
chmod 755 "$work"
cp -p $helper "$work/helper.toml"
restore() {
    [ ! -e "$work/agent" ] || mv -f "$work/agent" $agent
    cp -p "$work/helper.toml" $helper
    rm -rf "$work" /etc/sudoers.d/studio-e2e
    systemctl try-restart openseat-studio-helper.service || true
}
trap restore EXIT

step "rights"
# The tests run as the server and ask root for what only a host can do.
echo "$account ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/studio-e2e
chmod 440 /etc/sudoers.d/studio-e2e
printf 'create_missing_home = true\nallow_home_removal = true\n' >>$helper
systemctl try-restart openseat-studio-helper.service
systemctl start openseat-studio-helper.socket

# run ARGUMENT...
run() {
    since=$(date '+%F %T')
    as $account env OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes \
        OPENSEAT_STUDIO_TEST_ACCOUNT_A=studio-suite-a \
        OPENSEAT_STUDIO_TEST_ACCOUNT_B=studio-suite-b \
        OPENSEAT_STUDIO_TEST_IMAGE="$image" \
        OPENSEAT_STUDIO_TEST_CASES="${OPENSEAT_STUDIO_TEST_CASES:-}" \
        "$work/real_host" --ignored --nocapture --test-threads=1 "$@" && return
    journalctl -u openseat-studio-helper.service --since "$since" -o cat |
        grep -v '"message":"done"' | tail -n 60 >&2
    journalctl -k --since "$since" -o cat | tail -n 40 >&2
    fail "the suite"
}

canary=at_lnch_07_8_the_canary_earns_the_evidence
if [ -z "$only" ] || [ "$only" = $canary ]; then
    step "the canary with the agent of the package"
    run $canary
    [ -z "$only" ] || exit 0
fi

step "the stand-in for the agent"
# Another file, for the old one can be in use.
cp -p $agent "$work/agent"
install -m 755 "$stand_in" $agent.new
mv $agent.new $agent

if [ "$only" != host ]; then
    step "the suite"
    # shellcheck disable=SC2086 # one word or none
    run ${only:---skip $canary}
    [ -z "$only" ] || exit 0
fi

step "what a host can do"
since=$(date '+%F %T')
# shellcheck disable=SC2086 # some words or none
if ! python3 -I "$here/containers.py" "$image" ${OPENSEAT_STUDIO_TEST_CASES:-}; then
    journalctl -u openseat-studio-helper.service --since "$since" -o cat |
        grep -v '"message":"done"' | tail -n 40 >&2
    fail "what a host can do"
fi
echo
echo "The launcher and the helper hold the contract for containers on this host."
