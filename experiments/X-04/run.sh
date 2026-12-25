#!/bin/bash
# Runs in the test host after host-setup/accounts.sh.
R=/opt/probes/resolve; N=${N:-20}; sec() { echo; echo "=== $*"; }
many() { # label name lib
  for i in $(seq $N); do [ "$4" = clear ] && sss_cache -E 2>/dev/null; $R $2 $3 5000; done | python3 -I -c '
import re,sys,collections
t=[];a=collections.Counter();k=0
for l in sys.stdin:
    m=re.match(r"\s*(\d+) ms killed=(\w+) (\S+ \S+ \S+) ?(.*)",l); t.append(int(m[1])); k+=m[2]=="true"; a[(m[3]+" "+m[4]).strip()[:170]]+=1
t.sort(); print("%-26s %-7s min %4d  median %4d  max %4d ms  killed %d  "%(sys.argv[1],sys.argv[2],t[0],t[len(t)//2],t[-1],k)+" | ".join(f"{n}x {x}" for x,n in a.items()))' "$1" $3; }
three() { for l in nix uzers getent; do for u in studio-test-1 studio-test-dir studio-test-none; do many "$u" $u $l $1; done; done; }
rule() { nft delete table ip t 2>/dev/null; [ -z "$1" ] || { nft add table ip t; nft "add chain ip t o { type filter hook output priority 0; }"; nft "add rule ip t o ip daddr 127.0.0.5 tcp dport 636 $1"; }; }
grep "^passwd\|^group" /etc/nsswitch.conf; dpkg-query -W libc6 sssd-common; rule; systemctl restart sssd; sleep 3
sec "directory reachable, SSSD cache expired before each lookup"; three clear
sec "directory reachable, warm"; three
N=${NB:-8}
for r in drop "reject with tcp reset"; do
  sec "directory blocked ($r), sssd restarted, cache expired but kept"; getent passwd studio-test-dir >/dev/null; rule "$r"; sss_cache -E; systemctl restart sssd; sleep 2; three; sssctl domain-status test 2>&1 | head -2
  sec "directory blocked ($r), cache deleted"; systemctl stop sssd; rm -f /var/lib/sss/db/* /var/lib/sss/mc/*; systemctl start sssd; sleep 2; three; rule; systemctl restart sssd; sleep 3
done
sec "sssd stopped"; getent passwd studio-test-dir; systemctl stop sssd; three
sec "sssd stopped, memory cache files gone"; mv /var/lib/sss/mc /root/mc; three; mv /root/mc /var/lib/sss/mc
sec "sssd stopped by SIGSTOP (a hung daemon), cache expired"; systemctl start sssd; sleep 3; sss_cache -E; pkill -STOP sssd_nss; N=2; three; pkill -CONT sssd_nss
sec "stale answer: the account is deleted in the directory while SSSD cannot reach it"
getent passwd studio-test-dir; id -G studio-test-dir; rule drop
slapcat -f /etc/ldap/slapd.conf -s uid=studio-test-dir,ou=people,dc=test >/root/keep.ldif
ldapdelete -x -H ldapi:/// -D cn=admin,dc=test -w throwaway uid=studio-test-dir,ou=people,dc=test && echo "deleted in the directory"
sss_cache -E; systemctl restart sssd; sleep 12
for l in nix uzers getent; do $R studio-test-dir $l; done
rule; systemctl restart sssd; sleep 4; sss_cache -E; echo "directory reachable again"; for l in nix getent; do $R studio-test-dir $l; done
systemctl stop slapd; slapadd -f /etc/ldap/slapd.conf -l /root/keep.ldif; chown -R openldap:openldap /var/lib/ldap; systemctl start slapd; sss_cache -E; sleep 1; getent passwd studio-test-dir
