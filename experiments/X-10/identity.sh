#!/bin/bash
# Runs in the test host: ids, owners of files, groups, mounts, the quota.
. /root/x10/fn.sh
u=${1:-studio-test-1}; id=$(id -u $u); h=$(home $u); g=2; linger enable $u; rmc $u $g
other=studio-test-2
rm -rf /srv/shared; install -d -m 2770 -g "$(id -Gn $u | tr ' ' '\n' | sed -n 2p)" /srv/shared; echo "$u has the groups $(id $u)"
runuser -u $u -- sh -c "echo host >$h/from-host; chmod 600 $h/from-host"
launch $u $g --mount type=bind,src=/srv/shared,dst=/srv/shared; await $u $g; P=$(cpid $g)
sec "ids"; inside sh -c 'id; cat /proc/self/uid_map; echo; cat /proc/self/gid_map; grep -E "NoNewPrivs|CapEff|Seccomp:" /proc/1/status; getent passwd $(id -u); pwd'
P=$(cpid $g); echo "environment: $(tr "\0" " " </proc/$P/environ)"; echo "on the host: $(grep -E '^(Uid|Gid|Groups)' /proc/$P/status | tr '\n\t' '  ') loginuid $(cat /proc/$P/loginuid) apparmor $(cat /proc/$P/attr/current)"
sec "files in the home"
inside sh -c "echo x >$h/by-person; cat $h/from-host; echo more >>$h/from-host && echo appended"
inside -u 0 sh -c "echo x >$h/by-root; id -u" 2>&1; inside -u 33 sh -c "echo x >$h/by-33" 2>&1
inside -u 0 sh -c "mkdir $h/rootdir && echo x >$h/rootdir/f && chmod 700 $h/rootdir; echo x >$(rt $g)/by-root" 2>&1
inside -u 0 sh -c "chown 33:33 $h/by-root && echo chown ok" 2>&1
stat -c '  %n %u:%g %a' $h/from-host $h/by-* $h/rootdir $(rt $g)/* 2>&1; ls -la $h/rootdir 2>&1 | tail -1
echo "the person removes them at a shell:"; runuser -u $u -- sh -c "rm -f $h/by-person $h/by-root $h/by-33; rm -rf $h/rootdir" 2>&1 | sed 's/^/  /'; ls $h
echo "with podman unshare: $(qp $u unshare rm -rf $h/rootdir 2>&1 && echo gone)"
sec "group directory"; inside sh -c 'touch /srv/shared/a' 2>&1; runuser -u $u -- touch /srv/shared/b && echo "outside: ok"
echo "with keep-groups: $(q $u podman run --rm --cgroups=split --userns=keep-id --user $id:$(id -g $u) --group-add keep-groups --network=none -v /srv/shared:/srv/shared $IMG sh -c 'id; touch /srv/shared/c && echo wrote' 2>&1 | tail -2)"
sec "set-user-ID program"; inside -u 0 sh -c 'cp /usr/bin/id /usr/local/bin/sid; chmod 4755 /usr/local/bin/sid' 2>&1; inside /usr/local/bin/sid 2>&1
sec "the other person"; for f in bootstrap.json product.sock; do runuser -u $other -- sh -c "cat $(rt $g)/$f" 2>&1 | tail -1; done
runuser -u $other -- python3 -I -c "import socket;s=socket.socket(socket.AF_UNIX);s.connect('$(rt $g)/product.sock')" 2>&1 | tail -1; runuser -u $other -- sh -c "kill -0 $P" 2>&1; runuser -u $other -- ls /proc/$P/root 2>&1 | tail -1
echo "sockets that listen in the unit: $(ss -Hltnp 2>/dev/null | grep -cE 'agent|pasta')"; stat -c '%n %U %a' $(rt $g)/product.sock
sec "quota of the session file system"
fill='i=0; while head -c 1048576 /dev/zero >$0/f$1-$i 2>/dev/null && [ $i -lt 30 ]; do i=$((i+1)); done; echo "uid $1 wrote $i MiB"'
inside sh -c "$fill" $(rt $g) $id; for x in 0 1 2; do inside -u $x sh -c "$fill" $(rt $g)/xdg $x 2>&1 | tail -1; done
inside -u 0 sh -c "chmod 777 $(rt $g) $(rt $g)/xdg"; for x in 0 1 2; do inside -u $x sh -c "$fill" $(rt $g) $x 2>&1 | tail -1; done
df -h $R | tail -1; cat $CG$(dirname $(cg $P))/memory.stat 2>/dev/null | grep -E '^(shmem|anon) '; cat $CG$(cg $P)/memory.stat | grep -E '^(shmem|anon) '
sec "remove the runtime directory as root"; echo "owners: $(stat -c %u $(rt $g)/* | sort | uniq -c | tr '\n' ';')"; rmc $u $g; ls -d $(rt $g) 2>&1
sec "a parent of mode 0700 that root owns"; install -d -m 0700 /srv/closed; install -d -o $u /srv/closed/in
launch $u $g -v /srv/closed/in:/in; await $u $g; rmc $u $g
sec "keep-id with another id inside"; NS="--userns=keep-id:uid=33,gid=33"; launch $u $g --user 33:33; await $u $g; P=$(cpid $g); inside -u 33 sh -c "id; cat /proc/self/uid_map; echo x >$h/as33; ls -ln $h/as33; ls -ldn /var/www /var/mail" ; stat -c '%n %u:%g' $h/as33; rmc $u $g; rm -f $h/as33; unset NS
sec "an auto-mapped container beside a keep-id one"; launch $u $g; await $u $g; qp $u run --rm --cgroups=split --userns=auto --network=none $IMG cat /proc/self/uid_map 2>&1 | tail -3; echo "session: $(ustate $g)"; rmc $u $g
sec "an image that names another user"; echo "USER of the image: $(qp $u inspect -t image -f '{{.Config.User}}' $IMG)"
echo "AppArmor denials: $(denials)"; journalctl -k -o cat --no-pager | grep DENIED | tail -3
