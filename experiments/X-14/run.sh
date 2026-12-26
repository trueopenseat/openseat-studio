#!/bin/bash
# X-14, in the test host after setup.sh and base.yaml: identity, kind of
# volume and hostUsers. The volumes are "local" volumes on file systems of the
# node, and one NFS volume; no CSI driver takes part.
N=studio-sessions; . /root/k8s/fn.sh
V=/srv/v
volume() { # NAME, then the source as JSON
  cat <<Y | k apply -f - >/dev/null
{"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"v-$1"},"spec":{"capacity":{"storage":"1Gi"},"accessModes":["ReadWriteMany"],"persistentVolumeReclaimPolicy":"Retain","storageClassName":"","claimRef":{"namespace":"$N","name":"v-$1"},
 "nodeAffinity":{"required":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"Exists"}]}]}},$2}}
Y
  cat <<Y | kn apply -f - >/dev/null
{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"v-$1"},"spec":{"accessModes":["ReadWriteMany"],"storageClassName":"","volumeName":"v-$1","resources":{"requests":{"storage":"1Gi"}}}}
Y
}
disk() { # FS: a file system in a file
  mkdir -p $V/$1; mountpoint -q $V/$1 && return
  truncate -s 400M $V/$1.img; mkfs.$1 -q $V/$1.img && mount -o loop $V/$1.img $V/$1
}
homes() { local u; for u in u5001:5001 u65535:65535 u65536:65536 u70001:70001; do install -d -m 700 -o ${u#*:} -g ${u#*:} "$1/${u%:*}"; done; }
# cell WHAT VOLUME UID HOST_USERS [key=value...]
cell() {
  local what=$1 v=$2 u=$3 h=$4; shift 4; local n=cell-$v-$u-$h m=(mode=directory "name=u$u"); [ "$u" -gt 2000000000 ] && m=(name=u$u)
  sec "$what: volume $v, uid $u, hostUsers $h $*"
  gone "$n"
  up "$n" image=busybox uid=$u claim=v-$v host_users=$h "${m[@]}" "$@" run='echo "ids $(id)"; echo "uid_map $(cat /proc/self/uid_map)"; cd; rm -f mine; echo x >mine && ls -ln mine; touch /run/openseat-studio/x && ls -ln /run/openseat-studio/x; ls -ln /run/openseat-studio-bootstrap/..data/; grep " /home" /proc/mounts'
  WITHIN=24 phase "$n" Succeeded Failed absent
  inits "$n"; kn logs "$n" -c session 2>/dev/null | sed 's/^/  /'
  [ "$(get /api/v1/namespaces/$N/pods/$n | jq -r .status.phase)" = Succeeded ] || events "$n"
  echo "  on the node: $(ls -ln $V/$v/*/mine 2>/dev/null | grep "u$u/\|/home/" | tr '\n' ' ')"
  gone "$n"
}
{
date -u; k get node -o jsonpath='{.items[0].status.nodeInfo}{"\n"}{.items[0].status.runtimeHandlers}{"\n"}{.items[0].status.features}{"\n"}'
command -v bindfs mkfs.xfs mkfs.btrfs smbd >/dev/null || apt-get install -y -q --no-install-recommends bindfs xfsprogs btrfs-progs samba cifs-utils >/dev/null 2>&1
mkdir -p $V/ext4 $V/nfsdir $V/fuse $V/fusedir $V/cifs $V/cifsdir; disk xfs; disk btrfs
mkdir -p $V/tmpfs; mountpoint -q $V/tmpfs || mount -t tmpfs -o size=10m tmpfs $V/tmpfs
mountpoint -q $V/fuse || bindfs $V/fusedir $V/fuse
printf '[global]\n map to guest = never\n[v]\n path = %s\n read only = no\n force user = root\n' $V/cifsdir >/etc/samba/smb.conf
printf 'x\nx\n' | smbpasswd -a -s root >/dev/null 2>&1; systemctl restart smbd
mountpoint -q $V/cifs || mount -t cifs //127.0.0.1/v $V/cifs -o username=root,password=x,uid=5001,gid=5001,file_mode=0600,dir_mode=0700
grep -q nfsdir /etc/exports 2>/dev/null || echo "$V/nfsdir 10.0.0.0/8(rw,sync,root_squash,no_subtree_check)" >>/etc/exports; systemctl enable --now nfs-server >/dev/null 2>&1; exportfs -ra
for d in ext4 xfs btrfs tmpfs nfsdir fusedir; do homes $V/$d; done; mkdir -p $V/cifs/u5001
for d in ext4 xfs btrfs tmpfs fuse cifs; do volume $d "\"local\":{\"path\":\"$V/$d\"}"; done
volume nfs '"nfs":{"server":"10.0.2.15","path":"/srv/v/nfsdir"},"mountOptions":["nfsvers=4.2","soft"]'; ln -sfn $V/nfsdir $V/nfs
mkdir -p $V/alloc; chmod 755 $V/alloc; volume alloc "\"local\":{\"path\":\"$V/alloc\"}"

cell "the mode of allocated ids" alloc 2100000001 unset
cell "the mode of allocated ids" alloc 2100000001 false
cell "directory ids" nfs 5001 unset
cell "directory ids" nfs 5001 false
for f in ext4 xfs btrfs tmpfs fuse cifs; do cell "directory ids" $f 5001 false; done
cell "the highest id" ext4 65535 false
cell "one more" ext4 65536 false
cell "a supplementary group above the range" ext4 5001 false groups=5001,71000

sec "Pod Security with hostUsers false: uid 0, and runAsNonRoot false"
z='{"op":"add","path":"/spec/hostUsers","value":false},'
all0='{"op":"replace","path":"/spec/securityContext/runAsUser","value":0},{"op":"replace","path":"/spec/containers/0/securityContext/runAsUser","value":0},{"op":"replace","path":"/spec/initContainers/0/securityContext/runAsUser","value":0},{"op":"replace","path":"/spec/initContainers/1/securityContext/runAsUser","value":0}'
non=$(for p in /spec/securityContext /spec/containers/0/securityContext /spec/initContainers/0/securityContext /spec/initContainers/1/securityContext; do printf ',{"op":"replace","path":"%s/runAsNonRoot","value":false}' $p; done)
for c in "[$z${all0}]" "[$z${all0}$non]" "[${all0}$non]"; do ./pod.py no claim=v-ext4 uid=5001 change="$c" | kn apply --dry-run=server -f - 2>&1 | cut -c1-240 | sed 's/^/  /'; done
sec "admission of ids outside the range"; for u in 65536 2100000001; do ./pod.py no claim=v-ext4 uid=$u host_users=false | kn apply --dry-run=server -f - 2>&1 | cut -c1-240 | sed 's/^/  /'; done
} 2>&1 | grep --line-buffered -v 'Defaulted container'
