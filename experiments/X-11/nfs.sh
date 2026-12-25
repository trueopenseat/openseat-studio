#!/bin/bash
# Runs in the test host: image storage for a directory account whose home is
# on NFS with root_squash.
. /root/x10/fn.sh
u=studio-test-dir; id=$(id -u $u); h=$(home $u); s=/var/lib/openseat-studio-storage/$u; g=11; linger enable $u
grep -q "^$id:" /etc/subuid || { echo "$id:500000:65536" >>/etc/subuid; echo "$id:500000:65536" >>/etc/subgid; }
info='{{.Store.GraphRoot}} driver={{.Store.GraphDriverName}} fs={{index .Store.GraphStatus "Backing Filesystem"}} mount_program={{index .Store.GraphOptions "overlay.mount_program"}}'
small() { cat >/var/tmp/Containerfile <<S
FROM $IMG
USER root
RUN mkdir /many && cd /many && for i in \$(seq 3000); do echo \$i >f\$i; done && ls | wc -l
S
chmod 644 /var/tmp/Containerfile; time qp $u build -q --network=host --isolation=chroot --pull=never -t many -f /var/tmp/Containerfile /usr/lib/openseat-studio/podman 2>&1 | tail -3; }
trial() { # $1: what
  echo "--- $1"; echo "  info: $(qp $u info -f "$info" 2>&1 | tail -2)"; echo "  pull: $(qp $u pull -q $IMG 2>&1 | tail -2)"
  echo "  run keep-id: $(qp $u run --rm --cgroups=split --userns=keep-id --network=none $IMG sh -c 'id -u; stat -c %u /etc/passwd' 2>&1 | tail -3 | tr '\n' ' ')"
  echo "  run default map: $(qp $u run --rm --cgroups=split --network=none $IMG id -u 2>&1 | tail -2 | tr '\n' ' ')"; }
findmnt -no FSTYPE,OPTIONS -T $h; exportfs -v
probe() { local d=$1/probe.$$; runuser -u $u -- sh -c "mkdir $d; printf '#!/bin/sh\necho exec ok\n' >$d/x; chmod +x $d/x; $d/x; python3 -I -c 'import os,sys
for n in (\"user.overlay.x\",\"user.x\"):
  try: os.setxattr(sys.argv[1],n,b\"1\"); print(n,\"ok\")
  except OSError as e: print(n,e.strerror)' $d/x; rm -r $d" 2>&1 | tr '\n' ';'; echo " fs $(findmnt -no FSTYPE -T $1)"; }
sec "what a check can see before: home, then local"; probe $h; probe $s
cp /etc/containers/storage.conf /root/storage.conf
sec "control: storage in the NFS home"; wipe $u; linger enable $u; runuser -u $u -- mkdir -p $h/st
for d in overlay '' vfs; do printf '[storage]\ndriver = "%s"\nrunroot = "/run/containers/storage"\ngraphroot = "/var/lib/containers/storage"\nrootless_storage_path = "%s/st"\n' "$d" $h >/etc/containers/storage.conf
  runuser -u $u -- rm -rf $h/st 2>/dev/null; rm -rf /export/homes/$u/st /run/user/$id/{containers,libpod}; systemctl restart user@$id; sleep 2; trial "driver '$d'"; done
rm -rf /export/homes/$u/st; cp /root/storage.conf /etc/containers/storage.conf; systemctl restart user@$id; sleep 2
sec "local storage by rootless_storage_path"; wipe $u; linger enable $u; trial local; small; qp $u run --rm --cgroups=split --userns=keep-id --network=none localhost/many sh -c 'ls /many | wc -l'
sec "session with the NFS home"; launch $u $g; await $u $g; P=$(cpid $g)
inside sh -c "id; echo x >$h/n-person && echo wrote; ls -lan $h | head -5"; for x in 0 33; do echo "  as $x: $(inside -u $x sh -c "echo x >$h/n-$x; ls $h; chown $x $h/n-person" 2>&1 | tr '\n' ';')"; done
runuser -u $u -- chmod 777 $h; echo "home opened to all:"; for x in 0 33; do echo "  as $x: $(inside -u $x sh -c "echo x >$h/n-$x && echo wrote; mkdir $h/d$x && chown 33 $h/d$x" 2>&1 | tr '\n' ';')"; done; runuser -u $u -- chmod 700 $h
stat -c '  on the server: %n %u:%g' /export/homes/$u/n-* /export/homes/$u/d*; runuser -u $u -- sh -c "rm -rf $h/n-* $h/d*"; echo "left after the person removed them: $(ls -A /export/homes/$u)"; runuser -u studio-test-1 -- ls $h 2>&1
echo "root of the host: $(ls $h 2>&1)"; rmc $u $g
sec "graphroot mounted noexec"; mount --bind $s $s; mount -o remount,bind,noexec $s; trial noexec; umount $s
