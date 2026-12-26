#!/bin/bash
# Runs in the test host: everything of X-10, X-11 and X-12 in order, one
# output-NAME.txt for each script. It needs about two hours under emulation.
# All files of the three directories, ../host-setup/accounts.sh, the archive
# of the base image and the agent stand-in lie in /root/x10.
cd /root/x10 || exit 1
one() { local n=$1 s=$2; shift 2; echo "$(date +%T) $n" >>progress; bash $s.sh "$@" >output-$n.tmp 2>&1; mv output-$n.tmp output-$n.txt; }
rm -f progress; one accounts accounts; one setup setup; one image image
for s in first route pause props pull identity limits life lost crash net config design2; do one $s $s; done
one time time 300 6000; one time-kill time 600 1 kill
one nfs nfs; one store store; one subid subid; one more more; one rootful rootful
echo "$(date +%T) done" >>progress
