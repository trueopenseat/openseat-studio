# Shared by the scripts of this directory, which source it. They change the
# host for good: a throw-away Ubuntu 24.04 that booted normally, as root.
# shellcheck shell=bash
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
account=openseat-studio
helper_sock=/run/openseat-studio-helper/helper.sock
pamd_sock=/run/openseat-studio-pamd/pamd.sock
# The accounts of the tests need not be able to read this directory.
asker=$(<"$here/ask.py")
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8

step=start
step() { step=$1; printf '\n== %s\n' "$step"; }
fail() { echo "FAILED in \"$step\": $*" >&2; exit 1; }
trap 'echo "FAILED in \"$step\", line $LINENO: $BASH_COMMAND" >&2' ERR

# is WHAT EXPECTED FOUND
is() { [ "$2" = "$3" ] || fail "$1: expected \"$2\", found \"$3\""; }
# has WHAT PART WHOLE
has() { case "$3" in *"$2"*) ;; *) fail "$1: no \"$2\" in \"$3\"" ;; esac; }
# refused COMMAND...: it has to fail.
refused() { if "$@" >/dev/null 2>&1; then fail "succeeded: $*"; fi; }
# mode PATH "MODE USER:GROUP"
mode() { is "$1" "$2" "$(stat -c '%a %U:%G' "$1")"; }
prop() { systemctl show -P "$2" "$1"; }
as() { local user=$1; shift; runuser -u "$user" -- "$@"; }

# ask REQUEST [USER]: the answer of the broker, or nothing when it closes.
ask() { printf '%s' "$1" | as "${2:-$account}" python3 -c "$asker" "$pamd_sock"; }

# keep_cores: a program takes every core dump from the kernel and writes it to
# /var/crash, as Apport does on a server of Ubuntu.
keep_cores() {
    pattern=$(</proc/sys/kernel/core_pattern)
    mkdir -p /var/crash
    printf '#!/bin/sh\nexec cat >"/var/crash/e2e-$1.core"\n' >/usr/local/bin/e2e-core
    chmod 755 /usr/local/bin/e2e-core
    echo '|/usr/local/bin/e2e-core %p' >/proc/sys/kernel/core_pattern
    # Without this the tests below would prove nothing.
    { (ulimit -c 0 && exec sh -c 'kill -SEGV $$'); } 2>/dev/null || true
    sleep 1
    [ -n "$(cores)" ] || fail "no core dump was kept"
    rm /var/crash/e2e-*.core
}
cores() { find /var/crash -name 'e2e-*.core'; }
forget_cores() {
    echo "$pattern" >/proc/sys/kernel/core_pattern
    rm -f /usr/local/bin/e2e-core /var/crash/e2e-*.core
}

[ "$(id -u)" = 0 ] || fail 'run it as root'
[ -d /run/systemd/system ] || fail 'the host did not boot with systemd'
