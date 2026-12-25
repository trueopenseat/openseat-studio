#!/bin/bash
# Runs in the test host: an additional read-only image store, and a local
# store that is full.
. /root/x10/fn.sh
u=studio-test-dir; id=$(id -u $u); s=/var/lib/openseat-studio-storage/$u; linger enable $u; wipe $u; linger enable $u; cp /etc/containers/storage.conf /root/storage.conf
mkdir -p /var/lib/x10-shared /export/homes/x10-shared; podman --root /var/lib/x10-shared --runroot /run/x10-shared pull -q $IMG >/dev/null; podman --root /var/lib/x10-shared --runroot /run/x10-shared images -q; umount -l /var/lib/x10-shared/overlay 2>/dev/null
chmod -R a+rX /var/lib/x10-shared; cp -a /var/lib/x10-shared/. /export/homes/x10-shared/; chmod 755 /srv/homes 2>/dev/null
for where in /var/lib/x10-shared /srv/homes/x10-shared; do
  sec "additional store $where"; wipe $u; linger enable $u
  { cat /root/storage.conf; printf '[storage.options]\nadditionalimagestores = ["%s"]\n' $where; } >/etc/containers/storage.conf
  echo "  from the file of the host: $(qp $u images -q 2>&1 | wc -l) images"; cp /root/storage.conf /etc/containers/storage.conf; O="--storage-opt overlay.additionalimagestore=$where"
  echo "  by option: $(qp $u $O images --format '{{.Repository}} ro={{.ReadOnly}}' 2>&1 | tail -2)"
  for m in "" --userns=keep-id; do a=$(date +%s); echo "  run '$m': $(qp $u $O run --rm --cgroups=split --pull=never --network=none $m $IMG sh -c 'id -u; stat -c %u /etc/passwd /etc/shadow; cat /etc/shadow | wc -l' 2>&1 | tail -4 | tr '\n' ' ') $(( $(date +%s) - a )) s, own storage $(du -sm $s | cut -f1) MiB"; done
done
cp /root/storage.conf /etc/containers/storage.conf; rm -rf /export/homes/x10-shared /var/lib/x10-shared
sec "a local store with no space left"; wipe $u; linger enable $u; truncate -s 160M /root/small.img; mkfs.ext4 -q -F /root/small.img; mount -o loop /root/small.img $s; chown $u:$(id -g $u) $s; chmod 700 $s
echo "  pull: $(qp $u pull -q $IMG 2>&1 | tail -2 | cut -c1-400)"; df -m $s | tail -1; echo "  images left: $(qp $u images -a -q | wc -l), $(find $s -maxdepth 2 -path '*overlay/*' | wc -l) entries in overlay"
echo "  first container under keep-id: $(qp $u run --rm --cgroups=split --pull=never --userns=keep-id --network=none $IMG id -u 2>&1 | tail -2 | cut -c1-400)"; df -m $s | tail -1; echo "  containers left: $(qp $u ps -a -q 2>&1 | wc -l)"
runuser -u $u -- sh -c "head -c 200M /dev/zero >$s/fill" 2>/dev/null; echo "  full, info: $(qp $u info -f '{{.Store.GraphRoot}}' 2>&1 | tail -1 | cut -c1-300)"; echo "  full, ps: $(qp $u ps -a 2>&1 | tail -1 | cut -c1-300)"; echo "  full, pull: $(qp $u pull -q $IMG 2>&1 | tail -1 | cut -c1-300)"
rm $s/fill; systemctl stop user@$id; umount $s || umount -l $s; rm /root/small.img
