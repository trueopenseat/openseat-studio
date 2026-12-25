#!/bin/bash
# Runs in the test host: one directive at a time that the launch unit must not
# carry, with and without a pause process from before.
. /root/x10/fn.sh
u=studio-test-1; id=$(id -u $u); g=70; linger enable $u; qp $u system migrate >/dev/null; qp $u rm -af >/dev/null
# Ends the pause process, and repairs what a failed start left behind.
nopause() { echo "  left: $(qp $u ps -a --external --format '{{.Names}}={{.State}}' 2>&1 | tail -1 | cut -c1-200)"; qp $u system migrate >/dev/null 2>&1; systemctl restart user@$id; sleep 3; rm -f /run/user/$id/libpod/tmp/pause.pid; pgrep -u $u -a podman | cut -c1-80; }
sec "as in the table, pause process new"; nopause; launch $u $g; await $u $g; rmc $u $g
for p in NoNewPrivileges=yes PrivateUsers=yes ProtectHome=yes RestrictNamespaces=yes "CapabilityBoundingSet=" RestrictSUIDSGID=yes PrivateTmp=yes ProtectSystem=full Delegate=no KillMode=mixed; do
  sec "$p"; g=$((g+1)); echo "  pause process there:"; qp $u info >/dev/null 2>&1;
  X() { SDOPT="-p $p" launch $u $g 2>&1; LINES_=3 await $u $g 40; rmc $u $g; }; X; echo "  pause process new:"; nopause; X; nopause; done
