#!/bin/bash
# Runs in the test host after host-setup/accounts.sh. GW is a TCP port that
# answers on the gateway of the machine.
P=/opt/probes; sec() { echo; echo "=== $*"; }
install -m 755 $P/pamd /usr/lib/openseat-studio/openseat-studio-pamd
id openseat-studio
sec "after a boot, before anything used pam_faillock"; ls -ld /run/faillock; grep -rs faillock /usr/lib/tmpfiles.d /etc/tmpfiles.d; stat -c '%A %U:%G %n' /etc/shadow /var/lib/sss/pipes /var/lib/sss/pipes/private /var/lib/sss/pipes/private/pam /var/lib/sss/pipes/nss /var/lib/sss/pipes/pam
cat >/etc/pam.d/openseat-studio <<'S'
auth required pam_faillock.so preauth silent deny=3 unlock_time=600
auth [success=2 default=ignore] pam_unix.so
auth [success=1 authinfo_unavail=die default=ignore] pam_sss.so use_first_pass
auth [default=die] pam_faillock.so authfail deny=3 unlock_time=600
auth required pam_permit.so
account required pam_faillock.so
@include common-account
S
cp /etc/pam.d/openseat-studio /root/stack.shipped
unit() { # name, hardening lines
cat >/etc/systemd/system/$1.socket <<S
[Socket]
ListenStream=/run/openseat-studio-pamd/$1.sock
SocketMode=0600
SocketUser=openseat-studio
SocketGroup=openseat-studio
Accept=no
S
cat >/etc/systemd/system/$1.service <<S
[Service]
ExecStart=/usr/lib/openseat-studio/openseat-studio-pamd
WorkingDirectory=/
TimeoutStopSec=20
UMask=0077
LimitNOFILE=1024
ProtectSystem=strict
ReadWritePaths=/run/faillock
ProtectHome=yes
PrivateTmp=yes
RestrictNamespaces=yes
NoNewPrivileges=yes
$2
S
}
install -d -m 750 -g openseat-studio /run/openseat-studio-pamd
S=openseat-studio-pamd; O=openseat-studio-pamd-open
unit $S 'CapabilityBoundingSet=
AmbientCapabilities=
PrivateNetwork=yes
IPAddressDeny=any
RestrictAddressFamilies=AF_UNIX
SystemCallFilter=@system-service'
unit $O ''
systemctl daemon-reload; systemctl stop $S.socket $S $O.socket $O 2>/dev/null; systemctl reset-failed 2>/dev/null
c() { local u=$1; shift; runuser -u openseat-studio -- $P/pamc /run/openseat-studio-pamd/$u.sock "$@"; }
rm -rf /run/faillock
sec "the shipped unit where /run/faillock does not exist"
systemctl start $S.socket; timeout 20 runuser -u openseat-studio -- $P/pamc /run/openseat-studio-pamd/$S.sock ping; systemctl show $S -p ActiveState,Result,ExecMainStatus | tr '\n' ' '; journalctl -q -o cat -u $S -n 4
mkdir -m 755 /run/faillock; systemctl stop $S.socket $S; systemctl reset-failed $S $S.socket; systemctl start $S.socket $O.socket
case1() { # unit label args...
  local u=$1 l=$2; shift 2; local T=$(date '+%F %T'); printf '%-44s %s\n' "$l" "$(c $u "$@")"; sleep 0.3
  journalctl -q -o cat --since "$T" -u $u | grep "pam result\|without a result\|denied\|not permitted\|Error" | sed 's/^/      /' | sort -u; }
cases() { local u=$1; sss_cache -E 2>/dev/null; faillock --reset 2>/dev/null; rm -f /run/faillock/*
  case1 $u ping ping
  for a in studio-test-1 studio-test-dir Studio-Test-Dir studio-test-high studio-test-root root studio-test-2 studio-test-exp studio-test-lock studio-test-direxp studio-test-dirlock nobody-here; do case1 $u "$a, right password" auth $a pw-$(echo $a | tr A-Z a-z); done
  for a in studio-test-3 studio-test-dir; do rm -f /run/faillock/*; for i in 1 2 3; do case1 $u "$a, wrong password $i" auth $a wrong; done; case1 $u "$a, right after three wrong" auth $a pw-$a; ls -ln /run/faillock | tail -n +2; faillock --user $a | tail -n +2; done
  rm -f /run/faillock/*; systemctl stop slapd; sss_cache -E; case1 $u "directory stopped, cache cleared" auth studio-test-dir pw-studio-test-dir; case1 $u "directory stopped, local account" auth studio-test-1 pw-studio-test-1; systemctl start slapd; sleep 1; systemctl restart sssd; sleep 4; }
for u in $S $O; do sec "cases under $u"; cases $u; done
journalctl -q -o cat -u $S -u $O | grep "broker ready" | sort -u
sec "denials in the kernel log"; journalctl -k -q -o cat --since -15min | grep -i "type=1326\|seccomp\|type=1400.*DENIED" | tail -5 || true; echo "(end)"
sec "a tally file that another program's pam_faillock made (open unit first, then the shipped one)"
rm -f /run/faillock/*; for i in 1 2 3; do c $O auth studio-test-3 wrong; done; ls -ln /run/faillock; case1 $S "shipped unit, right password, locked by the other" auth studio-test-3 pw-studio-test-3; case1 $S "shipped unit, wrong" auth studio-test-3 wrong; journalctl -q -o cat --since -10s | grep -i faillock | tail -4
rm -f /run/faillock/*
systemctl stop $S.socket $S; systemctl start $S.socket; c $S ping >/dev/null
for i in 1 2 3; do c $S auth studio-test-3 wrong; done; case1 $O "locked by the shipped unit, judged by the open one" auth studio-test-3 pw-studio-test-3; ls -ln /run/faillock; echo "as the person: $(runuser -u studio-test-3 -- faillock 2>&1 | tail -1)"; rm -f /run/faillock/*
sec "peers"; runuser -u studio-test-1 -- $P/pamc /run/openseat-studio-pamd/$S.sock ping; $P/pamc /run/openseat-studio-pamd/$S.sock ping; $P/pamc /run/openseat-studio-pamd/$S.sock auth studio-test-1 pw-studio-test-1; c $S raw '{"op":"read"}'
sec "stack of the distribution (common-auth), directory stopped"
printf '@include common-auth\n@include common-account\n' >/etc/pam.d/openseat-studio; case1 $S "directory up" auth studio-test-dir pw-studio-test-dir; systemctl stop slapd; sss_cache -E; case1 $S "directory down" auth studio-test-dir pw-studio-test-dir; systemctl start slapd; systemctl restart sssd; sleep 4; cp /root/stack.shipped /etc/pam.d/openseat-studio
sec "/etc/shadow with mode 0000"; chmod 0 /etc/shadow; case1 $S "local, right password" auth studio-test-1 pw-studio-test-1; case1 $O "open unit" auth studio-test-1 pw-studio-test-1; chmod 640 /etc/shadow; rm -f /run/faillock/*

M=/usr/lib/x86_64-linux-gnu/security
stack() { { echo "$1"; cat /root/stack.shipped; } >/etc/pam.d/openseat-studio; }
sec "step 4, a module that needs IP"; stack "auth [success=ok default=die] pam_test_tcp.so 10.0.2.2 $GW"
case1 $S "shipped unit" auth studio-test-1 pw-studio-test-1; journalctl -q -o cat --since -5s | grep "pam_test_tcp" | tail -1
mkdir -p /etc/systemd/system/$S.service.d; printf '[Service]\nPrivateNetwork=no\nIPAddressDeny=\nRestrictAddressFamilies=AF_INET AF_INET6\n' >/etc/systemd/system/$S.service.d/network.conf; systemctl daemon-reload; systemctl restart $S.socket 2>/dev/null; systemctl stop $S; systemctl restart $S.socket
case1 $S "with the network drop-in" auth studio-test-1 pw-studio-test-1; journalctl -q -o cat --since -5s | grep "pam_test_tcp" | tail -1; systemctl show $S -p RestrictAddressFamilies,PrivateNetwork,IPAddressDeny | tr '\n' ' '; echo
rm -r /etc/systemd/system/$S.service.d; systemctl daemon-reload; systemctl stop $S.socket $S; systemctl start $S.socket
sec "step 5, a system call outside the filter"; stack "auth required pam_test_mount.so"
case1 $S "mount" auth studio-test-1 pw-studio-test-1; case1 $S ping ping; journalctl -k -q -o cat --since -10s | grep "type=1326" | tail -1
sec "step 6, programs of pam_exec that outlive the deadline of 5 s"
mkdir -p /etc/systemd/system/$S.service.d; printf '[Service]\nEnvironment=PAMD_DEADLINE_MS=5000\n' >/etc/systemd/system/$S.service.d/t.conf; systemctl daemon-reload; systemctl stop $S.socket $S; systemctl start $S.socket
procs() { sleep 1; echo "one second after the answer:"; for p in $(cat /sys/fs/cgroup/system.slice/$S.service/cgroup.procs); do ps -o pid=,ppid=,pgid=,sid=,args= -p $p; done; journalctl -q -o cat --since -12s -u $S | grep "sweep\|killed" | tail -2; case1 $S ping ping; }
stack "auth required pam_exec.so /bin/sleep 60"; case1 $S "pam_exec sleep 60" auth studio-test-1 pw-studio-test-1; procs
cat >/usr/local/bin/pam-fork <<'S2'
#!/bin/bash
for i in 1 2 3; do setsid setsid bash -c 'trap "" TERM HUP; sleep 61 & wait; sleep 61' & done
[ "$1" = hang ] && sleep 60; exit 0
S2
chmod 755 /usr/local/bin/pam-fork
stack "auth required pam_exec.so /usr/local/bin/pam-fork hang"; case1 $S "pam_exec, six more that left the session, hang" auth studio-test-1 pw-studio-test-1; procs
stack "auth required pam_exec.so /usr/local/bin/pam-fork"; case1 $S "pam_exec, leaves six behind and succeeds" auth studio-test-1 pw-studio-test-1; procs
stack "auth required pam_exec.so /usr/local/bin/pam-fork hang"; for i in 1 2 3 4 5 6; do c $S auth studio-test-1 pw-studio-test-1 & done; wait; procs
sec "a hung module: sssd_pam stopped by a signal"; cp /root/stack.shipped /etc/pam.d/openseat-studio; pkill -STOP sssd_pam; case1 $S "directory account" auth studio-test-dir pw-studio-test-dir; procs; pkill -CONT sssd_pam
rm -r /etc/systemd/system/$S.service.d; rm -f /usr/local/bin/pam-fork $M/pam_test_*.so /run/faillock/*; systemctl daemon-reload; systemctl stop $S.socket $S $O.socket $O; rm -f /etc/systemd/system/$O.*
