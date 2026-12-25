#!/bin/bash
# Runs in the test host after host-setup/accounts.sh.
P=/opt/probes; sec() { echo; echo "=== $*"; }
install -m 0755 $P/agent /usr/lib/openseat-studio/openseat-studio-agent
install -o root -g root -m 4755 $P/regain /usr/local/bin/regain-setuid
clean() { local u; for u in $(systemctl list-units --all --plain --no-legend 'openseat-studio-s-*' | awk '{print $1}'); do systemctl stop $u; systemctl reset-failed $u 2>/dev/null; done; rm -rf /run/openseat-studio/s/*; }
clean
echo 'echo product; /usr/local/bin/regain-setuid; cat /proc/self/status | grep -E "Uid|Groups|CapEff|NoNewPrivs"' >/root/plan-regain.sh
for u in studio-test-1 studio-test-dir; do for nnp in "" nnp=1; do
  sec "route 1, transient unit, $u ${nnp:-no_new_privs off}"
  $P/launch start user=$u handle=aaaaaaaaaaaaaaaa gen=1 type=exec $nnp plan=/root/plan-regain.sh; sleep 5
  R=/run/openseat-studio/s/aaaaaaaaaaaaaaaa-g1
  echo "id: $(id $u)"
  python3 -I - $R/report.json <<'Y'
import json,sys
r=json.load(open(sys.argv[1])); a=r["at_start"]
for k in ("Uid","Gid","Groups","CapInh","CapPrm","CapEff","CapBnd","CapAmb","NoNewPrivs","Seccomp","Umask","NOFILE","Threads","fds","cgroup"): print(" ",k,a.get(k))
print("  argv",r["argv"]); print("  cwd",r["cwd"],"home_write",r["home_write"],"bootstrap",r["bootstrap"]); print("  env"," ".join(f"{k}={v}" for k,v in r["env"].items()))
Y
  cat $R/product.log; clean
done; done
sec "route 1 with a stale explicit list: SupplementaryGroups=root only, no name-service group removed?"
systemd-run -q --pipe --wait -p User=studio-test-1 -p Group=studio-test-1 -p SupplementaryGroups=docs id
sec "route 2a, std CommandExt uid+gid, parent root with groups root,docs"
setpriv --groups 0,$(getent group docs | cut -d: -f3) $P/droptest std studio-test-1 $P/droptest facts
for u in studio-test-1 studio-test-dir; do
sec "route 2b, rustix sequence in the order the text lists, $u"
$P/droptest seq-as-listed $u $P/droptest facts
sec "route 2b, corrected order, $u"
$P/droptest seq $u $P/droptest facts
done
sec "regain with no_new_privs";  $P/droptest seq studio-test-1 /usr/local/bin/regain-setuid
sec "regain without no_new_privs"; NNP=0 $P/droptest seq studio-test-1 /usr/local/bin/regain-setuid
sec "descriptor inherited from the caller"; $P/droptest seq studio-test-1 $P/droptest facts 7</etc/shadow
sec "the same, closed first"; CLOSE=1 $P/droptest seq studio-test-1 $P/droptest facts 7</etc/shadow
rm -f /usr/local/bin/regain-setuid
