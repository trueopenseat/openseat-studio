#!/bin/bash
# After a restart of the host with a session and escape files in the home.
. /root/x10/fnb.sh
bash /root/x10b/setup.sh again >/dev/null
sec "after the restart of the host"; uptime; manager; ls -d $XRD 2>&1; hold; hstate; state 29; psa; rmc $u 29; launch $u 30; await $u 30; net 30; rmc $u 30; psa
sec "did a file of the home run at boot"; ls $(home $u)/proof-* 2>&1 | sed 's/^/  /'
