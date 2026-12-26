#!/bin/bash
# The endpoint and the two ingress controllers, for X-16 and X-07.
. /root/k8s/fn.sh; X=/root/k8s/X-16; cd $X || exit 1
k apply -f server.yaml -f ingress.yaml >/dev/null
if [ ! -f ca.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=test-ca -keyout ca.key -out ca.crt 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=studio.example -keyout tls.key -out tls.csr 2>/dev/null
  printf 'subjectAltName=DNS:nginx.studio.example,DNS:traefik.studio.example\nbasicConstraints=CA:FALSE\n' >ext
  openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile ext -out tls.crt 2>/dev/null
fi
k -n x16 create secret tls tls --cert=tls.crt --key=tls.key --dry-run=client -o yaml | k apply -f - >/dev/null
k -n x16 create secret generic ca --from-file=ca.crt --dry-run=client -o yaml | k apply -f - >/dev/null
for d in nginx traefik; do k -n ingress rollout status deployment $d --timeout=600s; done
for i in $(seq 60); do s=$(curl -s -m 10 --cacert ca.crt --resolve nginx.studio.example:443:10.43.0.81 https://nginx.studio.example/stats); case $s in *holder=true*) break;; esac; sleep 5; done
echo "$s"; curl -s -m 10 --cacert ca.crt --resolve traefik.studio.example:443:10.43.0.82 https://traefik.studio.example/stats
