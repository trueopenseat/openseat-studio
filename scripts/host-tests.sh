#!/bin/bash
# Runs the tests that need a real systemd, root and an account of a person.
# The shape is that of scripts/host-tests.sh of True Open Seat Hub at
# revision 4689afc401cec0114899cb0c1bb891bb3dc08c6b (Apache-2.0).
#
#   host-tests.sh --on-host [name]   on this machine, which runs systemd 255.4
#                                    or later. It is changed: only for a
#                                    machine that is thrown away.
#   host-tests.sh [name]             on a machine without systemd as PID 1:
#                                    in namespaces of its own
#   host-tests.sh --inner <program> [name]
#                                    a test program that was built before
#   host-tests.sh --build            builds the test program and names it;
#                                    the only one that needs no root
#
# All but --build change the machine: accounts, units, mounts and files. They
# refuse to start without OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes, which is only
# for a machine that is thrown away.
#
# The tests run twice: as root without bounds, and in the sandbox of the
# helper's own unit, since that is where the code runs in the end.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
account=studio-host-test
agent=/usr/lib/openseat-studio/openseat-studio-agent

die() { echo "host-tests: $*" >&2; exit 1; }
if [ "${1:-}" != --build ]; then
  [ "${OPENSEAT_STUDIO_CHANGE_THIS_HOST:-}" = yes ] ||
    die "refused: this changes the machine, see the head of this file"
  [ "$(id -u)" = 0 ] || die "needs root"
fi

inner() {
  local program=$1 filter=${2:-}
  [ -x "$program" ] || die "no test program $program"
  [ -d /run/systemd/system ] || die "systemd is not the service manager here"
  # A real agent is never replaced, and what the tests put there goes again.
  [ ! -e "$agent" ] || grep -q 'stand-in of host_units.rs' "$agent" || die "$agent is installed"
  id "$account" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$account"
  trap 'rm -f "$agent"; userdel -r "$account" 2>/dev/null || true' EXIT
  mkdir -p /run/openseat-studio /var/lib/openseat-studio-helper "$(dirname "$agent")"
  export OPENSEAT_STUDIO_TEST_ACCOUNT=$account
  echo "== as root"
  # One at a time: they share the directory of the account.
  "$program" --ignored ${filter:+"$filter"} --test-threads=1 --skip alone_
  echo "== those that change the host"
  case ${filter:-alone_} in
    alone_*) "$program" --ignored "${filter:-alone_}" --test-threads=1 ;;
  esac
  echo "== in the sandbox of the helper"
  # AT-LNCH-07-4 listens on the network, which this sandbox has not.
  # The properties of openseat-studio-helper.service that bound it.
  systemd-run --wait --pipe --quiet --collect \
    --setenv=OPENSEAT_STUDIO_TEST_ACCOUNT="$account" \
    --setenv=OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes --setenv=PATH="$PATH" \
    -p CapabilityBoundingSet="CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE" \
    -p NoNewPrivileges=yes -p PrivateNetwork=yes -p RestrictAddressFamilies=AF_UNIX \
    -p ProtectSystem=strict -p PrivateTmp=yes -p IPAddressDeny=any \
    -p RestrictNamespaces=yes -p SystemCallFilter=@system-service \
    -p ReadWritePaths="/run/openseat-studio /var/lib/openseat-studio-helper -/home" \
    "$program" --ignored ${filter:+"$filter"} --test-threads=1 --skip alone_ --skip at_lnch_07_4_
}

build() {
  # The message of cargo names the program that it built.
  cargo test --locked -p openseat-studio-helper --test host_units --no-run --message-format=json \
    | grep -o '"executable":"[^"]*host_units[^"]*"' | cut -d'"' -f4 | tail -1
}

case ${1:-} in
  --build)
    build
    ;;
  --inner)
    shift
    inner "$@"
    ;;
  --on-host)
    shift
    program=$(build)
    inner "$program" "$@"
    ;;
  *)
    program=$(build)
    state=$(mktemp -d)
    # Ends the systemd that this run started, and everything in it.
    trap 'kill -KILL "$(cat "$state/systemd.pid" 2>/dev/null)" 2>/dev/null || true; rm -rf "$state"' EXIT
    OPENSEAT_STUDIO_NS_DIR=$state "$here/boot-systemd-ns.sh" start
    nsenter -t "$(cat "$state/systemd.pid")" -m -p "$here/host-tests.sh" --inner "$program" "$@"
    ;;
esac
