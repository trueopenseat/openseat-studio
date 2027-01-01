#!/bin/bash
# What a build step sees and reaches.
echo "id: $(id)"; echo "uid_map: $(tr -s ' ' </proc/self/uid_map | tr '\n' ';')"
echo "capabilities: $(grep CapEff /proc/self/status)"; echo "seccomp: $(grep Seccomp: /proc/self/status)"
echo "variables: $(env | cut -d= -f1 | sort | tr '\n' ' ')"
echo "interfaces: $(ls /sys/class/net 2>/dev/null | tr '\n' ' ') $(tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' ' | tr '\n' ' ')"
echo "memory of its group: $(cat /sys/fs/cgroup/memory.max 2>&1)"
echo "mounts:"; while read -r _ _ _ root point _ rest; do echo "  $point from $root ${rest##* - }"; done </proc/self/mountinfo
echo "directories: $(ls / | tr '\n' ' ')"; for d in /home /root /var/lib/x18 /run /mnt /media /srv; do echo "  $d: $(ls -A $d 2>&1 | tr '\n' ' ')"; done
echo "groups of the host that it can list: $(find /sys/fs/cgroup -maxdepth 3 -type d 2>/dev/null | wc -l), of them with a file that it can write: $(find /sys/fs/cgroup -maxdepth 6 -name cgroup.procs -writable 2>/dev/null | sed 's#/sys/fs/cgroup##' | head -5 | tr '\n' ' ')"
echo "files below /sys that it can write: $(find /sys -path /sys/fs/cgroup -prune -o -type f -writable -print 2>/dev/null | wc -l)"
echo "devices: $(ls /dev | tr '\n' ' ')"
try() { # NAME HOST PORT TEXT: the first line of the answer
    (exec 3<>"/dev/tcp/$2/$3" && printf "$4" >&3 && timeout 10 head -n1 <&3) 2>&1 | tail -1 | tr -d '\r' | sed "s/^/$1: /"
}
ask() { echo "CONNECT $1 HTTP/1.1\r\nHost: $1\r\n\r\n"; }
try "direct, by address" 1.1.1.1 443 x
try "direct, by name" deb.debian.org 80 x
try "proxy, listed" 127.0.0.1 3128 "$(ask deb.debian.org:443)"
try "proxy, not listed" 127.0.0.1 3128 "$(ask example.com:443)"
try "proxy, http to a host that is not listed" 127.0.0.1 3128 "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
try "proxy, loopback" 127.0.0.1 3128 "$(ask 127.0.0.1:443)"
try "proxy, metadata" 127.0.0.1 3128 "$(ask 169.254.169.254:80)"
mount -t tmpfs none /mnt 2>&1 | head -1 | sed 's/^/mount: /'
ls /run/x18-egress 2>&1 | sed 's/^/socket of the egress: /'
true
