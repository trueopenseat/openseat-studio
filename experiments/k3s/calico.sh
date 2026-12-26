#!/bin/bash
# Changes the public manifest of Calico for this one node: the private
# registry, no BGP and no tunnel, and IPv6 beside IPv4.
#   calico.sh calico.yaml | kubectl apply --server-side -f -
python3 -I - "$1" <<'P'
import re, sys
s = open(sys.argv[1]).read()
def sub(a, b, n=1):
    global s
    assert s.count(a) >= 1, a
    s = s.replace(a, b) if n == 0 else s.replace(a, b, n)
s = re.sub(r"image: quay.io/calico/([a-z-]+):\S+", r"image: 127.0.0.1:5000/calico-\1:1", s)
sub('calico_backend: "bird"', 'calico_backend: "none"')
sub('"type": "calico-ipam"\n', '"type": "calico-ipam", "assign_ipv4": "true", "assign_ipv6": "true"\n')
sub('value: "k8s,bgp"', 'value: "k8s"')
s = re.sub(r"\n +- -bird(6?)-(ready|live)", "", s)
# Each probe starts a large program, which the emulated processor cannot pay for
# every 10 s. The controllers only clean up after nodes that are gone.
s = s.replace("periodSeconds: 10\n", "periodSeconds: 600\n")
s = s.replace("  replicas: 1\n", "  replicas: 0\n")
def env(name, value):
    global s
    s, n = re.subn(rf'(- name: {name}\n +value: )"[^"]*"', rf'\g<1>"{value}"', s)
    if not n:
        i = s.index("            - name: CLUSTER_TYPE\n")
        s = s[:i] + f'            - name: {name}\n              value: "{value}"\n' + s[i:]
for k, v in dict(CALICO_IPV4POOL_IPIP="Never", CALICO_IPV4POOL_VXLAN="Never", CALICO_IPV6POOL_VXLAN="Never", CALICO_IPV4POOL_CIDR="10.42.0.0/16",
                 CALICO_IPV6POOL_CIDR="fd42::/56", CALICO_IPV6POOL_NAT_OUTGOING="true", FELIX_IPV6SUPPORT="true", IP="10.0.2.15", IP6="fd00:5::1").items():
    env(k, v)
sys.stdout.write(s)
P
