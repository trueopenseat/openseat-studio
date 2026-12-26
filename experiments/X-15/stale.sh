#!/bin/bash
# X-15: does a new mapping always reach the policy? Changes and deletes the
# mapping and waits up to 40 s for that to count: after a start of the API
# server, after the binding was made again, after the policy was made again, and
# after another start. It restarts k3s twice.
N=studio-dir; . /root/k8s/fn.sh; X=/root/k8s/X-15; B=validatingadmissionpolicybinding/openseat-studio-directory-identity-studio-dir
submit() { $X/../pod.py one ns=$N mode=directory uid=70001 groups=70001,71000 name=ada owner=user-a claim=homes policy=Strict >/tmp/one.json; }
ask() { python3 -I - <<'P'
import importlib.util, json, time
s = importlib.util.spec_from_file_location("api", "/root/k8s/X-15/api.py"); api = importlib.util.module_from_spec(s); s.loader.exec_module(api)
pod, t = json.load(open("/tmp/one.json")), time.time(); first = None
want = open("/tmp/want").read().strip()
while time.time() - t < 40:
    got = api.said(*api.call("POST", "/api/v1/namespaces/studio-dir/pods?dryRun=All", pod))
    first = first or got
    if want in got:
        print(f"{want}: after {time.time() - t:.1f} s"); break
    time.sleep(0.3)
else:
    print(f"{want}: NOT after 40 s: {got}")
P
}
old() { kn patch configmap openseat-studio-owner-mapping --type=merge -p '{"data":{"user-a":"{\"uid\":70009}"}}' >/dev/null; }
look() {
  echo " $*"
  old; echo "not the one" >/tmp/want; echo "  the entry changes; $(ask)"
  k apply -f $X/policy.yaml >/dev/null; echo ADMITTED >/tmp/want; echo "  it is right again; $(ask)"
  kn delete configmap openseat-studio-owner-mapping >/dev/null; echo "no params found" >/tmp/want; echo "  the mapping is deleted; $(ask)"
  k apply -f $X/policy.yaml >/dev/null; echo ADMITTED >/tmp/want; echo "  it is back; $(ask)"
}
again() { systemctl restart k3s; for _ in $(seq 60); do [ "$(get /readyz)" = ok ] && break; sleep 3; done; sleep 20; }
{
date -u; k version | tail -1; submit; again; k apply -f $X/policy.yaml >/dev/null; sleep 20
look "after a start of the API server"
k delete $B >/dev/null; sleep 10; k apply -f $X/policy.yaml >/dev/null; sleep 20
look "after the binding was deleted and made again"
k delete validatingadmissionpolicy openseat-studio-directory-identity >/dev/null; sleep 10; k apply -f $X/policy.yaml >/dev/null; sleep 20
look "after the policy was deleted and made again"
sleep 300; look "five minutes later"
journalctl -u k3s --since -12min | grep -i "more than once\|informer has" | cut -c1-200 | tail -3
again; look "after a start of the API server"
} 2>&1
