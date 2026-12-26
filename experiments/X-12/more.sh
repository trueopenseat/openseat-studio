#!/bin/bash
# Runs in the test host, after subid.sh: an image of one owner for a person
# without a range, the change of a range, and what getsubids says.
. /root/x10/fn.sh
u=studio-test-dir; id=$(id -u $u); s=/var/lib/openseat-studio-storage/$u; cp /etc/subuid /root/subuid.o; cp /etc/subgid /root/subgid.o; sed -i "/^$id:/d; /^$u:/d" /root/subuid.o /root/subgid.o
base() { cp /root/subuid.o /etc/subuid; cp /root/subgid.o /etc/subgid; }
both() { echo "$1" >>/etc/subuid; echo "$1" >>/etc/subgid; }
sec "getsubids and a numeric entry"; base; both "$id:500000:65536"
for a in "$u" "-g $u" "$id" "-g $id" "-g people"; do echo "  getsubids $a: $(getsubids $a 2>&1)"; done; getent group $u || echo "  there is no group with the name of the person"
both "$u:900000:65536"; echo "  numeric and name entry: $(getsubids $u | tr '\n' ';') podman: $(wipe $u; linger enable $u; qp $u unshare cat /proc/self/uid_map | tr -s ' ' | tr '\n' ';')"
sec "does newuidmap follow the subid line"; base; both "$id:500000:65536"; cp /etc/nsswitch.conf /root/nsswitch.o
map() { cat >/var/tmp/map.sh <<'S'
unshare -U sleep 20 & p=$!; sleep 2; newuidmap $p 0 $(id -u) 1 1 500000 65536 && echo "newuidmap: ok, $(tail -1 /proc/$p/uid_map | tr -s ' ')"; newgidmap $p 0 $(id -g) 1 1 500000 65536 && echo "newgidmap: ok"; kill $p
S
runuser -u $u -- sh /var/tmp/map.sh 2>&1 | sed 's/^/  /'; }
echo "  names in the program: $(grep -aoE 'nsswitch.conf|libsubid_[%s]+[.a-z]*' $(command -v newuidmap) | sort -u | tr '\n' ' ')"
echo "  no line:"; map; echo 'subid: sss' >>/etc/nsswitch.conf; echo "  subid: sss:"; map; cp /root/nsswitch.o /etc/nsswitch.conf
sec "an image whose files have one owner, no range"; base; both "$id:500000:65536"; wipe $u; linger enable $u
mkdir -p /var/tmp/one; cp $AGENT /var/tmp/one/a; printf 'FROM scratch\nCOPY a /a\n' >/var/tmp/one/Containerfile; chmod -R a+rX /var/tmp/one
base; wipe $u; linger enable $u; qp $u build -q --network=host --isolation=chroot -t one -f /var/tmp/one/Containerfile /var/tmp/one 2>&1 | tail -1
for o in "--userns=keep-id --user $id:$id" "--user 0:0" "--userns=keep-id --user $id:$id --sysctl net.ipv4.ping_group_range="; do echo "  $o: $(qp $u run --rm --cgroups=split --pull=never --network=none $o localhost/one /a --version 2>&1 | tail -1; echo "exit ${PIPESTATUS[0]}")" | paste -sd" "; done
echo "  session options: "; mkrt $u 13; IMAGE=localhost/one launch $u 13 -- /a --version; await $u 13 30; rmc $u 13
sec "a start without a range, then the same range again"; base; both "$id:500000:65536"; wipe $u; linger enable $u; qp $u pull -q $IMG; base; qp $u system migrate; echo "  no range: $(qp $u run --rm --cgroups=split --pull=never --network=none --userns=keep-id $IMG id -u 2>&1 | tail -1 | cut -c1-200)"
both "$id:500000:65536"; qp $u system migrate; for m in --userns=keep-id ""; do echo "  range is back, '$m': $(qp $u run --rm --cgroups=split --pull=never --network=none $m $IMG id -u 2>&1 | tail -1 | cut -c1-250)"; done
sec "the procedure for another range"; base; both "$id:500000:65536"; wipe $u; linger enable $u; qp $u pull -q $IMG; r() { qp $u run --rm --cgroups=split --pull=never --network=none $1 $IMG id -u 2>&1 | tail -1 | cut -c1-200; }
echo "  before: $(r --userns=keep-id)"; base; both "$id:800000:65536"; qp $u system migrate; echo "  after migrate, keep-id: $(r --userns=keep-id)"; echo "  default mapping: $(r)"; echo "  images: $(qp $u images -q | wc -l)"
echo "  rmi: $(qp $u rmi -a -f 2>&1 | tail -1 | cut -c1-200)"; echo "  pull again: $(qp $u pull -q $IMG 2>&1 | tail -1 | cut -c1-200)"; echo "  keep-id: $(r --userns=keep-id)"; echo "  reset: $(qp $u system reset -f 2>&1 | grep -iE 'error|denied' | tail -1 | cut -c1-200)"; echo "  left in the store: $(find $s -mindepth 1 | wc -l) entries, owners $(find $s -mindepth 1 -printf '%U\n' | sort | uniq -c | tr '\n' ';')"
wipe $u; linger enable $u; echo "  directory emptied by root: $(qp $u pull -q $IMG 2>&1 | tail -1) $(r --userns=keep-id)"
base; both "$id:500000:65536"; wipe $u
