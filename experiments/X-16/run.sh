#!/bin/bash
# X-16, after setup.sh of this directory:  run.sh CONTROLLER [AGENTS] [IDLE SECONDS] [AGENTS OF THE SECOND PART]
# The agents come 3 in a second: the emulated processor cannot do more
# handshakes beside the heartbeats of those that stand.
# 1000 at once never came back on it, so the server is changed with 200.
N=x16; . /root/k8s/fn.sh; X=/root/k8s/X-16
C=$1 COUNT=${2:-1000} IDLE=${3:-1800} FEW=${4:-200}
say() { echo "$(date +%T) $*"; }
stats() { local ip; ip=$(k -n x16 get svc studio -o jsonpath='{.spec.clusterIP}'); curl -s -m 60 "http://$ip:8490/stats"; }
load() { kn logs "$1" -c c0 --tail=-1; }
start() { gone "$1"; $X/pods.py "$1" $C "agents --url URL/api/v1/agent/connect --count $2 --hb $3 --ramp ${4:-3} --first ${5:-0}" | kn apply -f - >/dev/null; phase "$1" Running Failed; }
full() { for _ in $(seq 60); do case $(load "$1" | grep " live " | tail -1) in *" live $2 of"*) return 0;; esac; sleep 5; done; say "not all: $(load "$1" | grep ' live ' | tail -1)"; return 1; }
drops() { load "$1" | awk -v a="$2" '/dropped after/ && $1>=a {t=$1; if(!n||t<f)f=t; if(t>l)l=t; n++; why=$0; sub(/.*dropped after [0-9.]* s: /,"",why); w[why]++} END {printf "  dropped since then: %d", n; if(n) printf ", first after %.0f s, last after %.0f s", f-a, l-a; print ""; for(i in w) print "   ", w[i], i}'; }
back() { load "$1" | awk -v a="$2" '/ back / && $1>=a {print "  " $0}' | tail -8; }
usage() { k -n ingress get pods -o wide | grep $C | sed 's/^/  /'; for p in $(pgrep -f "nginx: worker|traefik --|/openseat-studio-agent serve"); do echo "  $(tr '\0' ' ' </proc/$p/cmdline | cut -c1-50): $(grep VmRSS /proc/$p/status | tr -s '\t ' ' ') cpu $(ps -o time= -p $p)"; done; }
storm() { # AGENTS
sec "$1 agents: the server is rolled to new replicas"; full fleet-$C $1; T=$(date +%s); kn rollout restart deployment studio >/dev/null; kn rollout status deployment studio --timeout=600s | tail -1; full fleet-$C $1; say "the wait ended"; drops fleet-$C $T; back fleet-$C $T
for p in $(kn get pods -l app=studio -o name); do kn logs $p | grep -E "lease|leaves|left|no lease" | sort | uniq -c | head -6 | sed "s|^|  ${p#pod/} |"; done; stats
sec "$1 agents: the holder is killed"; H=$(stats | cut -d' ' -f1); H=${H%-*}; T=$(date +%s.%N); kill -9 $(for p in $(pgrep -f "openseat-studio-agent serve"); do grep -qz "HOSTNAME=$H" /proc/$p/environ && echo $p; done); say "killed $H"
sleep 5; full fleet-$C $1; say "the wait ended"; drops fleet-$C $T; back fleet-$C $T
for p in $(kn get pods -l app=studio -o name); do kn logs $p | grep -E "takes|lost" | tail -2 | sed "s|^|  ${p#pod/} |"; done; echo "  killed at $T"; stats
}
{
date -u; echo "controller $C, $COUNT agents"; k -n ingress get deployment $C -o jsonpath='{.spec.template.spec.containers[0].image}{"\n"}'
if [ $C = nginx ]; then k -n ingress exec deploy/nginx -- /nginx-ingress-controller --version 2>/dev/null | grep -E "Release|nginx version"; k -n ingress exec deploy/nginx -- grep -E "worker_shutdown|proxy_read_timeout|proxy_send_timeout|worker_connections|worker_processes|keepalive_timeout|proxy_http_version" /etc/nginx/nginx.conf | sort | uniq -c; else k -n ingress exec deploy/traefik -- traefik version | head -3; fi
sec "all connect"; T=$(date +%s); start fleet-$C $COUNT 10; full fleet-$C $COUNT; say "all $COUNT stand after $(($(date +%s) - T)) s"; stats; usage
sec "idle for $IDLE s, a heartbeat every 10 s"; T=$(date +%s); sleep $IDLE; drops fleet-$C $T; stats; usage
sec "traffic over 5 percent for 60 s, and a new configuration in the middle"; T=$(date +%s)
ip=$(k -n x16 get svc studio -o jsonpath='{.spec.clusterIP}')
curl -s -m 600 -X POST "http://$ip:8490/traffic?percent=5&seconds=20" | sed 's/^/  before: /'
curl -s -m 600 -X POST "http://$ip:8490/traffic?percent=5&seconds=60" >/tmp/tr-$C & P=$!; sleep 20; R=$(date +%s)
if [ $C = nginx ]; then kn annotate ingress nginx --overwrite nginx.ingress.kubernetes.io/proxy-body-size=$((RANDOM % 90 + 1))m >/dev/null; else kn patch ingress traefik --type=json -p "[{\"op\":\"add\",\"path\":\"/spec/rules/-\",\"value\":{\"host\":\"x$RANDOM.studio.example\",\"http\":{\"paths\":[{\"path\":\"/\",\"pathType\":\"Prefix\",\"backend\":{\"service\":{\"name\":\"studio\",\"port\":{\"number\":8490}}}}]}}}]" >/dev/null; fi
wait $P; sed 's/^/  during: /' /tmp/tr-$C; sleep 20; echo "  after the reload, until now:"; drops fleet-$C $R
[ $C = nginx ] && k -n ingress logs deploy/nginx --since=200s | grep -i "reload" | cut -c1-160 | sed 's/^/  /'
sleep 280; echo "  5 minutes later:"; drops fleet-$C $R; back fleet-$C $R; stats
[ $FEW = $COUNT ] || { gone fleet-$C; start fleet-$C $FEW 10; full fleet-$C $FEW; }
storm $FEW
gone fleet-$C
sec "other intervals: 100 agents each, 5 minutes, and one new configuration"
start five-$C 100 5 20 5000; start twenty-$C 100 20 20 6000; start fifty-$C 20 50 20 7000; start none-$C 20 0 20 8000
T=$(date +%s); sleep 300; for f in five twenty fifty none; do echo " $f"; drops $f-$C $T; load $f-$C | grep -m2 "dropped after" | sed 's/^/    /'; done
gone five-$C twenty-$C fifty-$C none-$C
} 2>&1 | grep --line-buffered -v 'Defaulted container'
