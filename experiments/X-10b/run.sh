#!/bin/bash
# Runs in the test host: everything of X-10b. "run.sh" restarts the host in the
# middle, and a unit then calls "run.sh rest". The files of X-10, the agent
# stand-in, the archive of the base image and fnb.sh are in /root/x10, the
# other files of this directory in /root/x10b.
cd /root/x10b || exit 1
one() { local n=$1 s=$2; shift 2; echo "$(date +%T) $n" >>progress; bash $s.sh "$@" >$n.tmp 2>&1; cat $n.tmp >>output-${n%%.*}.txt; rm $n.tmp; }
if [ "${1:-}" != rest ]; then rm -f progress output-*; one setup setup; for s in base like broken; do one $s $s; done; one escape.1 escape plant; echo "$(date +%T) reboot" >>progress; 
  printf '[Unit]\nAfter=multi-user.target\n[Service]\nExecStart=/bin/bash /root/x10b/run.sh rest\n[Install]\nWantedBy=default.target\n' >/etc/systemd/system/x10b-rest.service
  systemctl enable --quiet x10b-rest; sync; systemctl reboot; exit; fi
systemctl disable --quiet x10b-rest
one after after; for p in person login norule login linger key clean; do one escape.$p escape $p; done
one signed-in signed-in; one needs needs; one own own; echo "$(date +%T) done" >>progress
