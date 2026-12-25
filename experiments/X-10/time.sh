#!/bin/bash
# Runs in the test host: how long the first and the second container of a
# larger image take under each mapping. $1: MiB, $2: number of files,
# $3: kill, for the last part alone.
. /root/x10/fn.sh
u=studio-test-1; id=$(id -u $u); linger enable $u; mb=${1:-600}; n=${2:-20000}; s=/var/lib/openseat-studio-storage/$u
t() { local s=$(date +%s%N) o; o=$("${@:2}" 2>&1 | tail -1 | cut -c1-120); echo "  $1: $(( ($(date +%s%N)-s)/1000000 )) ms ($o)"; }
du_() { echo "  storage: $(du -sm $s | cut -f1) MiB"; }
r() { qp $u run --rm --cgroups=split --pull=never --network=none "$@" big true; }
W=/var/tmp/big; rm -rf $W
if [ "${3:-}" != kill ]; then mkdir -p $W/d; for i in $(seq 0 99); do mkdir $W/d/$i; done
python3 -I - $W/d $mb $n <<'P'
import os,sys
d,mb,n=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]); b=os.urandom(mb*1048576//n)
for i in range(n): open(f"{d}/{i%100}/{i}","wb").write(b)
P
printf 'FROM %s\nCOPY d /big\n' $IMG >$W/Containerfile; chmod -R a+rX $W
sec "image of $mb MiB in $n files"; t build qp $u build -q --network=host --isolation=chroot --pull=never -t big -f $W/Containerfile $W; rm -rf $W; du_
t "keep-id, first" r --userns=keep-id; du_; t "keep-id, second" r --userns=keep-id
t "keep-id:uid=33, first" r --userns=keep-id:uid=33,gid=33; du_; t "keep-id:uid=33, second" r --userns=keep-id:uid=33,gid=33
t "default mapping" r
fi
sec "first one killed after 10 s, then done again"; qp $u rmi -f big >/dev/null; mkdir -p $W; cd $W; printf 'FROM %s\nUSER root\nRUN head -c %sM /dev/urandom >/one\n' $IMG $mb >Containerfile; chmod -R a+rX $W; qp $u build -q --network=host --isolation=chroot --pull=never -t big -f $W/Containerfile $W
QMAX=10 t "killed" r --userns=keep-id; du_; t "again" r --userns=keep-id; t "second" r --userns=keep-id; du_
qp $u rmi -f big >/dev/null; rm -rf $W; du_
