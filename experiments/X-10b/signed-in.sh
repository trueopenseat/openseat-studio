#!/bin/bash
# Question 5: the holder starts while the person is signed in.
. /root/x10/fnb.sh
fresh; hold; qp $u pull -q $IMG; unhold; rm -rf $XRD
login; sec "the person is signed in when the holder starts, no address of a bus"; BUS=1; hold 2>&1 | tail -1; hstate; pgrep -u $u podman | while read p; do echo "  podman $p: $(cg $p)"; done; unhold; rm -rf $XRD; unset BUS
sec "the same with an address that leads nowhere"; hold; hstate; launch $u 43; await $u 43; logout; manager; hstate; net 43; rmc $u 43; unhold; rm -rf $XRD
