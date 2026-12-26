#!/bin/bash
# X-21, in the test host after setup.sh and base.yaml:  run.sh NAME
# NAME says which plugin runs; "none" is a plugin that enforces nothing.
N=studio-sessions; . /root/k8s/fn.sh
X=/root/k8s/X-21; A=/usr/lib/openseat-studio/openseat-studio-agent
{
date -u; k version | tail -1; echo "plugin: $1"; k get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{" "}{.spec.containers[*].image}{"\n"}{end}' | grep -v "studio\|x16"
grep -A9 "^flannel\|^disable-net" /etc/rancher/k3s/config.yaml; k get daemonset -A 2>&1 | grep -i "dns" || echo "no NodeLocal DNSCache"
kn delete networkpolicy --all >/dev/null 2>&1
k apply -f $X/server.yaml >/dev/null; k -n kube-system rollout restart deployment coredns >/dev/null
ip netns exec outside timeout 7000 tcpdump -lnni out1 udp port 53 >/tmp/tunnel 2>/dev/null & T=$!
gone one two; claim home-one; claim home-two
SMALL="image=alpinegit"
up two $SMALL uid=2100000002 name=bob claim=home-two run="$A serve --listen [::]:8080"
up one $SMALL uid=2100000001 name=ada claim=home-one run="$A serve --listen [::]:8080"
phase one Running Failed; phase two Running Failed; kubectl -n kube-system rollout status deployment coredns --timeout=300s | tail -1
kubectl -n x21 wait --for=condition=Ready pod/studio --timeout=300s
two4=$(kn get pod two -o jsonpath='{.status.podIPs[0].ip}') two6=$(kn get pod two -o jsonpath='{.status.podIPs[1].ip}')
st4=$(k -n x21 get pod studio -o jsonpath='{.status.podIPs[0].ip}') svc6=$(k -n x21 get svc studio -o jsonpath='{.spec.clusterIPs[1]}')
one4=$(kn get pod one -o jsonpath='{.status.podIPs[0].ip}')
MUST="name:studio.x21.svc.cluster.local. tcp:studio.x21.svc.cluster.local.:443 tcp:[$svc6]:443"
META="tcp:169.254.169.254:80 udp:169.254.169.254:80 tcp:[fd00:ec2::254]:80 udp:[fd00:ec2::254]:80 tcp:169.254.170.2:80 tcp:[fd00:ec2::23]:80 tcp:168.63.129.16:80 tcp:100.100.100.200:80"
INNER="tcp:10.43.0.1:443 tcp:[fd43::1]:443 tcp:10.0.2.15:6443 tcp:10.0.2.15:10250 tcp:10.0.2.15:22 tcp:[fd00:5::1]:22 tcp:10.0.2.15:2049 tcp:$two4:8080 tcp:[$two6]:8080 tcp:$st4:9999 tcp:studio.x21.svc.cluster.local.:9999"
NET="tcp:203.0.113.10:443 udp:203.0.113.10:80 tcp:[2001:db8:2::10]:443 udp:[2001:db8:2::10]:80"
try() { kn exec one -c session -- $A reach "$@" 2>&1 | sed 's/^/  /'; }
all() { echo " must work:"; try $MUST; echo " metadata:"; try $META; echo " inside:"; try $INNER; echo " internet:"; try $NET; }
into() { echo " into a session, from another pod and from the node:"; kn exec two -c session -- $A reach tcp:$one4:8080 | sed 's/^/  /;2d'; timeout 5 bash -c "</dev/tcp/$one4/8080" 2>/dev/null && echo "  from the node: YES" || echo "  from the node: no"; }
sec "no policy (control: every target answers)"; all; into
sec "the default rules"; k apply -f $X/policies.yaml >/dev/null; sleep 20; all; into
echo " a name that carries data:"; try name:c2VjcmV0LWRhdGE.tunnel.example. ; sleep 2; echo "  seen outside: $(grep -m1 -o 'A? .*tunnel.example' /tmp/tunnel)"
sec "with the internet"; k apply -f $X/internet.yaml >/dev/null; sleep 20; all
sec "a second policy that allows everything (union)"; cat <<Y | k apply -f - >/dev/null
{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"other","namespace":"$N"},"spec":{"podSelector":{},"policyTypes":["Egress"],"egress":[{}]}}
Y
sleep 20; try $META; $X/audit.py
kn delete networkpolicy other openseat-studio-allow-egress >/dev/null; sleep 20
sec "how fast: a policy is made while a pod tries the metadata address"
kn delete networkpolicy --all >/dev/null; sleep 20
kn exec one -c session -- $A window 169.254.169.254:80 60 >/tmp/w 2>&1 & W=$!
sleep 15; t0=$(date +%s.%N); k apply -f $X/policies.yaml >/dev/null; t1=$(date +%s.%N); wait $W; sed 's/^/  /' /tmp/w; echo "  the command that made them took $(echo "$t1 - $t0" | bc | cut -c1-5) s"
sec "how fast: new pods, with the policies in place; the first process tries at once"
for i in 1 2 3; do
  gone new$i; up new$i $SMALL uid=2100000001 name=ada claim=home-one run="$A window 169.254.169.254:80 45"; phase new$i Succeeded Failed; kn logs new$i -c session | sed 's/^/  /'; gone new$i
done
sec "the same in the first init container (it has the network too)"
c='[{"op":"replace","path":"/spec/initContainers/0/command","value":["/openseat-studio-agent","window","169.254.169.254:80","45"]}]'
gone new4; up new4 $SMALL uid=2100000001 name=ada claim=home-one change="$c"; phase new4 Succeeded Failed; kn logs new4 -c install-agent | sed 's/^/  /'; gone new4
sec "a connection that stood before the policy"
kn delete networkpolicy --all >/dev/null; sleep 20
kn exec one -c session -- sh -c "(sleep 50; echo hello) | timeout 80 nc $two4 8080 | head -3" >/tmp/w 2>&1 & W=$!
sleep 10; k apply -f $X/policies.yaml >/dev/null; wait $W; echo "  answer over the old connection: $(head -1 /tmp/w)"
kill $T; gone one two
} 2>&1 | grep --line-buffered -v 'Defaulted container'
