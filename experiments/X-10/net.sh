#!/bin/bash
# Runs in the test host: what a container reaches, with and without the
# denied addresses on the launch unit, and with no network.
. /root/x10/fn.sh
u=studio-test-1; id=$(id -u $u); g=5; linger enable $u; rmc $u $g
I=$(ip -o route get 10.0.2.2 | sed 's/.* dev \([^ ]*\).*/\1/'); HOST=$(ip -4 -o addr show $I | awk '{sub("/.*","",$4); print $4; exit}')
ip link add dummy0 type dummy 2>/dev/null; ip link set dummy0 up; ip addr add 169.254.169.254/32 dev dummy0 2>/dev/null; ip addr add 169.254.77.7/32 dev dummy0 2>/dev/null
ip addr add fd00:ec2::254/128 dev dummy0 2>/dev/null; ip addr add fd77::1/128 dev dummy0 2>/dev/null
LL=$(ip -6 -o addr show dummy0 scope link | awk '{sub("/.*","",$4); print $4; exit}')
# An IPv6 address and route, so that pasta gives the container IPv6 too.
ip addr add fd11::5/64 dev $I nodad 2>/dev/null; ip -6 route add default via fd11::1 dev $I 2>/dev/null
systemctl stop x10web 2>/dev/null; systemd-run --quiet --collect --unit=x10web python3 -I -c '
import socket,time
s=socket.create_server(("::",8099),family=socket.AF_INET6,dualstack_ipv6=True); l=socket.create_server(("127.0.0.1",8098))
while True: c,_=s.accept(); c.close()'; sleep 2
echo "host $HOST, resolver $(grep nameserver /etc/resolv.conf), dummy link-local $LL"
round() { local c=$(ctr $g); launch $u $g; await $u $g || return; echo "  mode read back: $(qp $u inspect -f '{{.HostConfig.NetworkMode}} {{.HostConfig.PortBindings}}' $c)"
  P=$(cpid $g); inside sh -c 'echo "  resolv: $(tr "\n" " " </etc/resolv.conf)"; cat /proc/net/dev | cut -d: -f1 | tail -n +3 | tr "\n" " "; echo; cat /proc/net/if_inet6'
  P=$(cpid $g); inside $AGENT dns 169.254.1.1:53 archive.ubuntu.com
  P=$(cpid $g); inside $AGENT tcp 169.254.169.254:8099 169.254.77.7:8099 "[fd00:ec2::254]:8099" "[fd77::1]:8099" $HOST:8099 10.0.2.2:8099 127.0.0.1:8098 $(getent ahostsv4 archive.ubuntu.com | awk '{print $1; exit}'):80
  echo "  pasta: $(for p in $(pgrep -u $u pasta); do cg $p; done)"; }
sec "default network, addresses denied"; round; rmc $u $g
sec "default network, nothing denied"; NODENY=1 round; rmc $u $g
sec "two sessions, one agent dials the other"; launch $u $g; await $u $g; launch $u 6 -- $AGENT tcp 169.254.1.2:22; sleep 20; qp $u logs $(ctr 6); rmc $u 6; rmc $u $g
sec "no network"; NET=--network=none round; rmc $u $g
sec "a port published to the loopback through pasta"; NET="--network=pasta:-t,127.0.0.1/18080:8080,-u,none,-T,none,-U,none,--no-map-gw" launch $u $g; await $u $g; ss -Hltnp | grep -E 'pasta|18080'; rmc $u $g
sec "no pasta on the host"; mv /usr/bin/pasta /usr/bin/pasta.away; launch $u $g; await $u $g; rmc $u $g; mv /usr/bin/pasta.away /usr/bin/pasta
systemctl stop x10web; ip link del dummy0; ip -6 route del default via fd11::1 dev $I; ip addr del fd11::5/64 dev $I; echo "AppArmor denials: $(denials)"
