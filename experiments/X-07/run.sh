#!/bin/bash
# X-07, the part of the browser, after setup.sh of X-16:  run.sh CONTROLLER [SECONDS]
# Idle sockets through the controller. "mute" is a server that never answers.
N=x16; . /root/k8s/fn.sh; X=/root/k8s/X-16; C=$1 T=${2:-1000}
{
date -u; echo "controller $C, up to $T s"
gone idle-$C
$X/pods.py idle-$C $C "browser --url URL/ws?ping=25 --count 5 --seconds $T" "browser --url URL/ws?ping=0 --count 3 --seconds $T" "browser --url URL/ws?ping=59 --count 3 --seconds $T" "browser --url URL/ws?ping=70 --count 3 --seconds $T" "browser --url URL/ws?ping=0&mute=1 --say 20 --count 3 --seconds $T" "browser --url URL/ws?ping=0 --say 20 --count 3 --seconds $T" | kn apply -f - >/dev/null
WITHIN=$((T / 5 + 60)) phase idle-$C Succeeded Failed
i=0; for w in "ping each 25 s" "no ping" "ping each 59 s" "ping each 70 s" "the browser talks each 20 s, the server is mute" "the browser talks each 20 s, the server answers"; do echo " $w"; kn logs idle-$C -c c$i | sed 's/^[0-9.]* /  /'; i=$((i + 1)); done
echo " as the server saw it"; for p in $(kn get pods -l app=studio -o name); do kn logs $p | grep "browser ping" | tail -40 | sed 's/^[0-9.]* [^ ]*/  /' | sort | uniq -c | sort -rn | head -24; done
gone idle-$C
} 2>&1 | grep --line-buffered -v 'Defaulted container'
