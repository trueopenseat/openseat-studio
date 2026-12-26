#!/bin/bash
# X-21: forms of a rule for the internet over IPv6, after run.sh.
N=studio-sessions; . /root/k8s/fn.sh
X=/root/k8s/X-21; A=/usr/lib/openseat-studio/openseat-studio-agent
T="tcp:[fd00:ec2::254]:80 tcp:[fd00:ec2::23]:80 tcp:[fd00:5::1]:22 tcp:[2001:db8:2::10]:443 tcp:169.254.169.254:80 tcp:203.0.113.10:443"
rule() { # the peers, as JSON
  echo "{\"apiVersion\":\"networking.k8s.io/v1\",\"kind\":\"NetworkPolicy\",\"metadata\":{\"name\":\"openseat-studio-allow-egress\",\"namespace\":\"$N\"},\"spec\":{\"podSelector\":{\"matchLabels\":{\"studio.openseat.eu/managed-by\":\"openseat-studio\"}},\"policyTypes\":[\"Egress\"],\"egress\":[{\"to\":[$1]}]}}" | k apply -f - >/dev/null
  sleep 20; echo " $1"; kn exec v6 -c session -- $A reach $T | sed 's/^/  /'
}
{
date -u; k version | tail -1; claim home-one; gone v6; up v6 image=alpinegit uid=2100000001 name=ada claim=home-one run="sleep 3000"; phase v6 Running Failed
k apply -f $X/policies.yaml >/dev/null
v4='{"ipBlock":{"cidr":"0.0.0.0/0","except":["10.0.0.0/8","169.254.0.0/16"]}}'
sec "no rule for the internet"; kn delete networkpolicy openseat-studio-allow-egress --ignore-not-found >/dev/null; sleep 20; kn exec v6 -c session -- $A reach $T | sed 's/^/  /'
sec "::/0 with except"
rule "$v4,{\"ipBlock\":{\"cidr\":\"::/0\",\"except\":[\"fc00::/7\",\"fe80::/10\"]}}"
if command -v ipset >/dev/null || PATH=$PATH:/var/lib/rancher/k3s/data/current/bin:/var/lib/rancher/k3s/data/current/bin/aux command -v ipset >/dev/null; then
  PATH=$PATH:/var/lib/rancher/k3s/data/current/bin:/var/lib/rancher/k3s/data/current/bin/aux ipset list | grep -B8 "nomatch\|^::/\|^8000::/1" | grep -v "^References\|^Size\|^Header" | sed 's/^/    /'
fi
rule "{\"ipBlock\":{\"cidr\":\"::/0\",\"except\":[\"fd00:ec2::254/128\",\"fd00:ec2::23/128\"]}}"
sec "2000::/3, the public addresses, and no except"
rule "$v4,{\"ipBlock\":{\"cidr\":\"2000::/3\"}}"
sec "2000::/3 with an except inside it"
rule "{\"ipBlock\":{\"cidr\":\"2000::/3\",\"except\":[\"2001:db8:2::/64\"]}}"
sec "::/0 as two halves, with except"
rule "{\"ipBlock\":{\"cidr\":\"::/1\"}},{\"ipBlock\":{\"cidr\":\"8000::/1\",\"except\":[\"fc00::/7\",\"fe80::/10\"]}}"
rule "$v4,{\"ipBlock\":{\"cidr\":\"::/1\"}},{\"ipBlock\":{\"cidr\":\"8000::/1\",\"except\":[\"fc00::/7\",\"fe80::/10\"]}}"
sec "::/0 with except again, without the peer for IPv4"
rule "{\"ipBlock\":{\"cidr\":\"::/0\",\"except\":[\"fc00::/7\",\"fe80::/10\"]}}"
rule "{\"ipBlock\":{\"cidr\":\"::/0\",\"except\":[\"fc00::/7\"]}}"
rule "{\"ipBlock\":{\"cidr\":\"::/0\",\"except\":[\"fd00::/8\",\"fe80::/10\"]}}"
kn delete networkpolicy openseat-studio-allow-egress >/dev/null; gone v6
} 2>&1 | grep --line-buffered -v 'Defaulted container'
