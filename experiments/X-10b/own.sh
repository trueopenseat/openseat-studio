#!/bin/bash
# Question 6: the person's own Podman in a sign-in, beside the holder.
. /root/x10/fnb.sh
own() { asme "cd; $*" 2>&1 | tail -${T:-2} | cut -c1-230 | sed 's/^/  own: /'; }
round() { launch $u 51; await $u 51; login; own "podman info -f '{{.Store.GraphRoot}} {{.Store.RunRoot}} {{.Host.CgroupManager}}'"; own podman ps -a --format "'{{.Names}} {{.State}}'"; own podman pull -q $IMG
  own podman run --rm $IMG echo works; own podman run -d --name mine $IMG sleep 100000; net 51; psa; echo "  start beside it:"; launch $u 52; await $u 52; net 52
  own podman run --rm --userns=keep-id $IMG id -u
  echo "  sign-out:"; logout; manager; net 51; net 52; psa; hstate; login; own podman ps -a --format "'{{.Names}} {{.State}}'"; own podman rm -f mine
  echo "  the person calls podman system migrate:"; own podman system migrate; sleep 2; state 51; psa; hstate
  own podman system prune -af; psa; own podman system reset -f; sleep 2; state 51; psa; hstate; logout; echo "  after the sign-out:"; psa; echo "  image: $(qp $u images -q 2>&1 | tail -1)"; rmc $u 51; rmc $u 52; }
sec "one storage for both, holder first"; W=$POPT; POPT=$ONE; fresh; hold; hstate; qp $u pull -q $IMG; round
sec "one storage for both, own Podman first"; fresh; login; own podman pull -q $IMG; logout; hold 2>&1 | tail -1; hstate; echo "  $(qp $u info -f '{{.Store.RunRoot}}' 2>&1 | tail -1)"; launch $u 53; await $u 53 && net 53; psa; rmc $u 53
sec "a storage of the Studio"; POPT=$W; fresh; login; own podman pull -q $IMG; logout; hold; hstate; qp $u pull -q $IMG; qp $u info -f '  {{.Store.GraphRoot}} {{.Store.RunRoot}} {{.Store.GraphDriverName}}'; round
sec "after that"; hold 2>/dev/null; launch $u 54; await $u 54 && net 54; rmc $u 54; echo "  AppArmor denials: $(denials)"
