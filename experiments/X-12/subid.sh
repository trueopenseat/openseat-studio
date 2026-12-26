#!/bin/bash
# Runs in the test host: subordinate ids for accounts of a plain LDAP
# directory behind SSSD.
. /root/x10/fn.sh
u=studio-test-dir; hi=studio-test-high; id=$(id -u $u); cp /etc/subuid /root/subuid.o; cp /etc/subgid /root/subgid.o; cp /etc/nsswitch.conf /root/nsswitch.o
sed -i "/^$id:/d; /^$u:/d" /root/subuid.o /root/subgid.o
base() { cp /root/subuid.o /etc/subuid; cp /root/subgid.o /etc/subgid; }
both() { echo "$1" >>/etc/subuid; echo "${2:-$1}" >>/etc/subgid; }
fresh() { qp $1 system migrate >/dev/null 2>&1; }
look() { local a=${1:-$u}; echo "  getsubids: $(getsubids $a 2>&1; echo "exit $?") | -g: $(getsubids -g $a 2>&1)"; }
go() { local a=${1:-$u} out rc; fresh $a; look $a; echo "  unshare: $(qp $a unshare cat /proc/self/uid_map 2>&1 | tail -3 | tr -s ' ' | tr '\n' ';')"
  out=$(qp $a run --rm --cgroups=split --pull=never --userns=keep-id --user $(id -u $a):$(id -g $a) --network=none $IMG sh -c 'id -u; cat /proc/self/uid_map' 2>&1); rc=$?; echo "  keep-id: exit $rc: $(echo "$out" | tail -5 | tr -s ' ' | tr '\n' ';' | cut -c1-500)"; }
sec "versions and linkage"; dpkg-query -W sssd-common uidmap libsubid4 podman; grep subid /etc/nsswitch.conf || echo "no subid line in nsswitch.conf"
for b in podman newuidmap getsubids; do echo "  $b: $(ldd $(command -v $b) | grep -o 'libsubid[^ ]*' || echo 'no libsubid')"; done
echo "  plugin on the disk: $(find / -xdev -name 'libsubid_*' 2>/dev/null | tr '\n' ' ')"; echo "  packages of the archive: $(apt-cache search subid | tr '\n' ';')"; sssd --version
mkdir -p /export/homes/$hi; chown 70000:1500 /export/homes/$hi; chmod 700 /export/homes/$hi
S=/var/lib/openseat-studio-storage; install -d -m 0700 -o $hi -g 1500 $S/$hi
base; both "$id:500000:65536"; both "70000:600000:65536"; for a in $u $hi; do wipe $a; linger enable $a; qp $a pull -q $IMG; done
sec "numeric form"; go
sec "name form"; base; both "$u:500000:65536"; go
sec "name in another case (the directory ignores case)"; base; both "STUDIO-TEST-DIR:500000:65536"; go
sec "uid 70000, more than the size of the range"; base; both "70000:600000:65536"; go $hi
sec "no range, storage was used before"; base; go
sec "no range, storage new"; wipe $u; linger enable $u; echo "  pull: $(qp $u pull -q $IMG 2>&1 | tail -2 | cut -c1-500)"; go
sec "uid only, no gid range"; base; echo "$id:500000:65536" >>/etc/subuid; go
base; both "$id:500000:65536"; fresh $u; qp $u pull -q $IMG
sec "1000 ids"; base; both "$id:500000:1000"; go
sec "range of studio-test-1"; base; both "$id:100000:65536"; go; echo "  file as id 1 inside is on the host: $(qp $u unshare sh -c "touch $S/$u/o; chown 1:1 $S/$u/o" 2>&1; stat -c %u:%g $S/$u/o; rm -f $S/$u/o)"
sec "range that holds the uid of the person"; base; both "$id:1000:65536"; go
sec "range that holds uid 0"; base; both "$id:0:65536"; go
sec "two ranges"; base; both "$id:500000:65536"; both "$id:700000:65536"; go
sec "a range is taken away under a running container"; base; both "$id:500000:65536"; fresh $u; launch $u 12; await $u 12; base; look; echo "  ps: $(qp $u ps --format '{{.Names}} {{.State}}' 2>&1 | tail -1)"; echo "  exec: $(qp $u exec $(ctr 12) id -u 2>&1 | tail -1)"; echo "  a new container: $(qp $u run --rm --cgroups=split --userns=keep-id --network=none $IMG cat /proc/self/uid_map 2>&1 | tail -3 | tr -s ' ' | tr '\n' ';')"; rmc $u 12
sec "a new range without migrate"; base; both "$id:800000:65536"; echo "  $(qp $u run --rm --cgroups=split --userns=keep-id --network=none $IMG cat /proc/self/uid_map 2>&1 | tail -3 | tr -s ' ' | tr '\n' ';') $(qp $u unshare cat /proc/self/uid_map | tail -1)"; go; echo "  owners in the store: $(find $S/$u/overlay -maxdepth 4 -name shadow -exec stat -c %u:%g {} + | sort | uniq -c | tr '\n' ';')"
sec "subid: sss, a directory without ranges"; base; both "$id:500000:65536"; echo 'subid: sss' >>/etc/nsswitch.conf; look; look studio-test-1; go; fresh studio-test-1; go studio-test-1
sec "subid: files"; sed -i 's/^subid:.*/subid: files/' /etc/nsswitch.conf; look
sec "SSSD stopped, numeric entry"; cp /root/nsswitch.o /etc/nsswitch.conf; qp $u unshare true; mapfile -t e < <(penv $u); systemctl stop sssd; systemd-run --quiet --wait --collect --pipe -p User=$u podman ps 2>&1 | tail -2; systemctl start sssd; sleep 5
cp /root/nsswitch.o /etc/nsswitch.conf; base; both "$id:500000:65536"; echo "AppArmor denials: $(denials)"
