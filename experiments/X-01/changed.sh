#!/bin/bash
# Part 5, after DL-320 and DL-324: Type=exec, the stop time, the denied addresses.
. /root/fn.sh; clean; set +m
echo 'sleep 1000' >/root/plan-idle.sh
sec "a failed exec is reported"
for a in "exec=/nonexistent" "exec=/etc/passwd"; do $P/launch start user=studio-test-1 handle=$H gen=1 type=exec $a; systemctl show $(unit 1) -p ActiveState,Result,ExecMainStatus | tr '\n' ' '; echo; clean; done
sec "all values stated as infinity: which controllers are there to read back"
$P/launch start user=studio-test-1 handle=$H gen=1 type=exec cpu=x weight=x high=x max=x tasks=x; sleep 1; limits $(systemctl show -P ControlGroup $(unit 1)) 2>/dev/null; clean
sec "stop with a grace of 30 s, one process ignores SIGTERM"
$P/launch start user=studio-test-1 handle=$H gen=1 type=exec plan=/root/plan-deaf.sh; sleep 2; $P/launch stop $(unit 1) 30; clean

sec "denied addresses"
ip link add meta0 type dummy 2>/dev/null; ip link set meta0 up
for a in 169.254.169.254/32 168.63.129.16/32 100.100.100.200/32 192.168.77.1/32; do ip addr replace $a dev meta0; done
for a in fd00:ec2::254/128 fd00:ec2::23/128 fd77::1/128; do ip addr replace $a dev meta0 nodad; done
pkill -f [p]ort-8099; (exec -a port-8099 python3 -I -c '
import http.server,socket
class S(http.server.ThreadingHTTPServer): address_family=socket.AF_INET6
S(("::",8099),http.server.SimpleHTTPRequestHandler).serve_forever()' >/dev/null 2>&1 </dev/null &) ; sleep 3
LL=$(ip -6 -o addr show dev meta0 scope link | awk '{print $4}' | cut -d/ -f1)
cat >/root/plan-net.sh <<S
python3 -I - <<'P'
import socket
for a in ("169.254.169.254","168.63.129.16","100.100.100.200","fd00:ec2::254","fd00:ec2::23","$LL%meta0","127.0.0.1","::1","10.0.2.15","192.168.77.1","fd77::1"):
  try: socket.create_connection((a,8099),4).close(); r="connected"
  except OSError as e: r=repr(e)
  print("  %-28s %s"%(a,r),flush=True)
try: print("  gateway 10.0.2.2:$GW", socket.create_connection(("10.0.2.2",$GW),4) and "connected")
except OSError as e: print("  gateway",e)
try: print("  resolver", open("/etc/resolv.conf").read().split("nameserver")[1].split()[0], socket.getaddrinfo("archive.ubuntu.com",80,socket.AF_INET)[0][4])
except OSError as e: print("  resolver",e)
try:
  s=socket.create_connection(("archive.ubuntu.com",80),10); s.sendall(b"HEAD /ubuntu/dists/noble/InRelease HTTP/1.0\r\nHost: archive.ubuntu.com\r\n\r\n"); print("  internet",s.recv(15))
except OSError as e: print("  internet",e)
P
S
t() { echo "-- $1"; shift; $P/launch start user=studio-test-1 handle=$H gen=1 "$@" plan=/root/plan-net.sh | tail -1; sleep 28; cat $(rt 1)/product.log; systemctl show $(unit 1) -p IPAddressDeny; echo "main process in $(cg $(main 1))"; clean; }
t "no denial" type=exec
t "with IPAddressDeny" type=exec deny=1
t "with IPAddressDeny and PAMName with pam_systemd (simple type, as exec does not start)" pam=openseat-studio-session deny=1
mkdir -p /etc/systemd/system/openseat-studio.slice.d; printf '[Slice]\nIPAddressAllow=169.254.169.254\n' >/etc/systemd/system/openseat-studio.slice.d/allow.conf; systemctl daemon-reload
t "with IPAddressDeny and the operator's drop-in for the slice" type=exec deny=1
rm -r /etc/systemd/system/openseat-studio.slice.d; systemctl daemon-reload; pkill -f [p]ort-8099

sec "a process that the kernel cannot end (write to a frozen file system)"
truncate -s 32M /root/f.img; mkfs.ext4 -q /root/f.img; mkdir -p /mnt/frz; mount -o loop /root/f.img /mnt/frz; chmod 777 /mnt/frz; fsfreeze -f /mnt/frz
echo 'echo x >/mnt/frz/a' >/root/plan-frz.sh
$P/launch start user=studio-test-1 handle=$H gen=1 type=exec plan=/root/plan-frz.sh; sleep 2; ps -o pid,stat,wchan:20,args -u studio-test-1
T=$(date +%s); $P/launch stop $(unit 1) 30; echo "launch stop ended after $(($(date +%s)-T)) s"
L=; while [ $(($(date +%s)-T)) -lt 170 ]; do N=$(systemctl show $(unit 1) -p ActiveState,SubState,Result | tr '\n' ' '); [ "$N" = "$L" ] || echo "$(($(date +%s)-T)) s $N"; L=$N; case $N in *failed/*|*ActiveState=failed*|*ActiveState=inactive*) break;; esac; sleep 1; done
echo "process still there: $(ps -o pid=,stat=,args= -u studio-test-1)"; $P/launch list
fsfreeze -u /mnt/frz; sleep 1; echo "after the thaw: $(ps -o pid=,stat=,args= -u studio-test-1)"; umount /mnt/frz; clean
