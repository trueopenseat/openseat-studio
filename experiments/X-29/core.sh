#!/bin/bash
# After run.sh: does the dump of a killed PAM child hold the password? Needs pam_test_mount.so again.
S=openseat-studio-pamd; P=/opt/probes; W=pw-studio-test-1
cat /proc/sys/kernel/core_pattern; echo "apport: $(systemctl is-active apport) $(command -v /usr/share/apport/apport)"
printf 'auth optional pam_unix.so\nauth required pam_test_mount.so\n@include common-account\n' >/etc/pam.d/openseat-studio
try() { rm -rf /root/cores /var/crash/*; mkdir -p /root/cores; systemctl daemon-reload; systemctl stop $S.socket $S; systemctl start $S.socket
runuser -u openseat-studio -- $P/pamc /run/openseat-studio-pamd/$S.sock auth studio-test-1 $W; sleep 6; journalctl -q -o cat -u $S -n 6 | grep signal | tail -1; systemctl show $S -p LimitCORE,LimitCORESoft | tr '\n' ' '; echo
echo "$1: files $(ls /root/cores | wc -l), with the password $(grep -lac "$W" /root/cores/* 2>/dev/null | wc -l); /var/crash: $(ls /var/crash | tr '\n' ' ')"; }
try "as the machine is set"
python3 -I - $W <<'PY'
import base64,glob,sys,zlib
for f in glob.glob("/var/crash/*.crash"):
    t=open(f,errors="replace").read().split("CoreDump: base64\n")
    d=b"".join(base64.b64decode(l) for l in t[1].splitlines() if l.startswith(" ")) if len(t)>1 else b""
    i=d.find(b"\x00",10)+1 if d[3:4]==b"\x08" else 10
    print(f, oct(__import__("os").stat(f).st_mode&0o777), "holds a dump:", bool(d), "password in it:", sys.argv[1].encode() in (zlib.decompressobj(-15).decompress(d[i:]) if d else b""))
PY
O=$(cat /proc/sys/kernel/core_pattern)
printf '#!/bin/sh\nexec cat >/root/cores/$1\n' >/root/keepcore; chmod 755 /root/keepcore; echo '|/root/keepcore %p' >/proc/sys/kernel/core_pattern
mkdir -p /root/cores; sh -c 'kill -SEGV $$'; sleep 3; echo "control, a shell that crashes: files $(ls /root/cores | wc -l)"
try "handler that stores every dump, unit as specified"
mkdir -p /etc/systemd/system/$S.service.d; printf '[Service]\nLimitCORE=0\n' >/etc/systemd/system/$S.service.d/c.conf; try "the same, LimitCORE=0"
printf '[Service]\nLimitCORE=1\n' >/etc/systemd/system/$S.service.d/c.conf; try "the same, LimitCORE=1"
printf '[Service]\nEnvironment=PAMD_NOT_DUMPABLE=1\n' >/etc/systemd/system/$S.service.d/c.conf; try "the same, no LimitCORE, the child makes itself not dumpable"
echo "$O" >/proc/sys/kernel/core_pattern; rm -r /etc/systemd/system/$S.service.d /root/cores /root/keepcore; systemctl daemon-reload; systemctl stop $S.socket $S; cp /root/stack.shipped /etc/pam.d/openseat-studio
