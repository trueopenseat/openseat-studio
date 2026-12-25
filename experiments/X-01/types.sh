#!/bin/bash
# Part 2: Type=, the PAM branch without pam_systemd, and denials.
. /root/fn.sh; clean
cat >/etc/pam.d/openseat-studio-nologind <<'S'
@include common-account
session required pam_permit.so
S
one() { # label, launch arguments
  local l=$1; shift; sec "$l"; $P/launch start handle=$H gen=1 "$@"; sleep 1
  systemctl show $(unit 1) -p ActiveState,SubState,Result,ExecMainStatus,MainPID | tr '\n' ' '; echo
  local m=$(main 1); [ "${m:-0}" != 0 ] && echo "main process in $(cg $m)"
  journalctl -q --no-pager -o cat -u $(unit 1) --since -40s | grep -v "^agent stand-in" | tail -6; clean; }
one "pam, no Type (simple)" user=studio-test-1 pam=openseat-studio-session deadline=20
one "pam, Type=exec" user=studio-test-1 pam=openseat-studio-session type=exec deadline=20
one "pam without pam_systemd, Type=exec" user=studio-test-1 pam=openseat-studio-nologind type=exec deadline=20
one "pam without pam_systemd, no Type" user=studio-test-1 pam=openseat-studio-nologind deadline=20
one "no pam, no Type" user=studio-test-1
one "no pam, Type=exec" user=studio-test-1 type=exec
one "no pam, no Type, program missing" user=studio-test-1 exec=/nonexistent
one "no pam, Type=exec, program missing" user=studio-test-1 type=exec exec=/nonexistent
for S in openseat-studio-session openseat-studio-nologind; do
one "$S, account expired (chage -E), no Type" user=studio-test-exp pam=$S
one "$S, account expired (chage -E), Type=exec" user=studio-test-exp pam=$S type=exec
one "$S, password change forced (chage -d 0), Type=exec" user=studio-test-2 pam=$S type=exec
one "$S, usermod -L, Type=exec" user=studio-test-lock pam=$S type=exec deadline=20
one "$S, directory account shadowExpire, Type=exec" user=studio-test-dirlock pam=$S type=exec deadline=20
one "$S, directory password expired, Type=exec" user=studio-test-direxp pam=$S type=exec deadline=20
done
touch /run/nologin
one "nologin file present, stack without pam_nologin" user=studio-test-1 pam=openseat-studio-nologind type=exec
sed -i '1i account required pam_nologin.so' /etc/pam.d/openseat-studio-nologind
one "nologin file present, stack with pam_nologin" user=studio-test-1 pam=openseat-studio-nologind type=exec
sed -i 1d /etc/pam.d/openseat-studio-nologind; rm /run/nologin
systemctl stop sssd
one "sssd stopped, local account" user=studio-test-1 pam=openseat-studio-nologind type=exec
one "sssd stopped, directory account" user=studio-test-dir pam=openseat-studio-nologind type=exec
systemctl start sssd
