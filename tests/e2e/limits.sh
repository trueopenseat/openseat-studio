#!/usr/bin/env bash
# What one person, or one bug, cannot take from the others: the file system of
# the session directories, and the sockets of the two root programs when those
# crash. Plain units and files stand for sessions.
#
# usage: limits.sh NEW_DIR
#   The package of NEW_DIR has to be installed. See lib.sh for the host.
. "$(dirname "$0")/lib.sh"

[ $# = 1 ] || fail "usage: limits.sh NEW_DIR"
new=$(realpath "$1"/openseat-studio_*.deb)
run=/run/openseat-studio
mount='run-openseat\x2dstudio.mount'
drop="/etc/systemd/system/$mount.d/e2e.conf"
config=/etc/openseat-studio/studio.toml
work=$(mktemp -d)
ping='{"op":"ping"}'
cp -p $config "$work/studio.toml"
printf '[server]\nhost = "studio.example.com"\n[content]\ndomain = "content.example.org"\n' >$config
systemctl stop openseat-studio.service

mounted() { findmnt -n -o FSTYPE --mountpoint $run || true; }
free_kib() { df -k --output=avail "$1" | tail -1; }
# directories: what check says of them.
directories() {
    { as $account openseat-studio check --json || true; } | python3 -c '
import json, sys
print(*(p["message"] for p in json.load(sys.stdin)["probes"] if p["id"] == "CHK-CFG-06"))'
}
# fill DIR BYTES: writes files of 1 MiB up to that size, and says why it ended.
cat >"$work/fill.py" <<'PY'
import errno, os, sys
done = 0
try:
    for n in range(int(sys.argv[2]) >> 20):
        with open(f"{sys.argv[1]}/big-{n}", "wb") as f:
            f.write(bytes(1 << 20))
        done += 1
    print("no end after", done)
except OSError as e:
    print(errno.errorcode[e.errno], done)
PY
cat >"$work/files.py" <<'PY'
import errno, sys
n = 0
try:
    while n < 100000:
        open(f"{sys.argv[1]}/f{n}", "w").close()
        n += 1
    print("no end")
except OSError as e:
    print(errno.errorcode[e.errno])
PY
chmod -R a+rX "$work"
# Takes all that is left, with as many accounts as that needs.
cat >"$work/all.py" <<'PY'
import errno, os, sys
for uid in range(700000, 710000):
    place = f"{sys.argv[1]}/s/e2e-{uid}"
    os.mkdir(place, 0o700)
    os.chown(place, uid, uid)
    child = os.fork()
    if child == 0:
        os.setgid(uid)
        os.setuid(uid)
        try:
            with open(place + "/big", "wb", 0) as f:
                while f.write(bytes(1 << 16)):
                    pass
        except OSError as e:
            os._exit(1 if e.errno == errno.ENOSPC else 0)
    if os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 1:
        print("ENOSPC")
        break
PY

step "the session directories have a file system of their own"
is "$run" tmpfs "$(mounted)"
options=$(findmnt -n -o OPTIONS --mountpoint $run)
for option in nosuid nodev nr_inodes=262144; do has "its options" $option "$options"; done
mode $run "711 root:root"
is "the unit" active "$(prop "$mount" ActiveState)"
is "who wants it" local-fs.target "$(prop "$mount" WantedBy)"
has "its order" local-fs.target "$(prop "$mount" Before)"
refused systemctl stop "$mount"
has "check" "its own, with a limit for each account" "$(directories)"

step "an account at its limit"
host_free=$(free_kib /run)
install -d -m 700 -o nobody $run/s/e2e-a $run/user-65534
install -d -m 700 -o daemon $run/s/e2e-b
is "the first directory" "no end after 10" "$(as nobody python3 "$work/fill.py" $run/s/e2e-a 10485760)"
# 16 MiB for both together. The last file is cut.
is "the second directory" "EDQUOT 6" "$(as nobody python3 "$work/fill.py" $run/user-65534 104857600)"
rm -f $run/s/e2e-a/* $run/user-65534/*
is "its files" EDQUOT "$(as nobody python3 "$work/files.py" $run/s/e2e-a)"
count=$(find $run -user nobody | wc -l)
is "how many files" 4096 "$count"
echo "at the limit of files: $count"
systemd-run -q --wait --uid=daemon --unit=openseat-studio-s-e2e.service --slice=openseat-studio.slice \
    sh -c "head -c 1048576 /dev/zero >$run/s/e2e-b/file && mkdir $run/s/e2e-b/dir" ||
    fail "another person cannot start"
systemctl restart openseat-studio-helper.service || fail "systemd cannot start the helper"
rm -r $run/s/e2e-* $run/user-65534

step "all accounts together"
is "the end" ENOSPC "$(python3 "$work/all.py" $run)"
echo "$(find $run/s -maxdepth 1 -name 'e2e-*' | wc -l) accounts filled $(findmnt -n -o SIZE --mountpoint $run)"
now=$(free_kib /run)
[ $((host_free - now)) -lt 4096 ] || fail "/run had $host_free KiB and has $now KiB"
systemctl restart openseat-studio-helper.service || fail "systemd cannot start the helper"
rm -r $run/s/e2e-*

# answer SOCKET: of a ping.
answer() { printf '%s' "$ping" | as $account python3 -c "$asker" "$1"; }
starts() { journalctl -u "$1" --since "$since" -o cat | grep -c "^Starting " || true; }

stand_in=no
systemctl start openseat-studio-helper.service
sleep 5
if journalctl -u openseat-studio-helper.service --since -10s -o cat | grep "not implemented in this build"; then
    echo "A stand-in that answers each request takes the place of the helper."
    stand_in=yes
    cat >/usr/local/lib/e2e-helper.py <<'PY'
import socket
listener = socket.socket(fileno=3)
while True:
    stream, _ = listener.accept()
    try:
        stream.recv(65536)
        stream.sendall(b"\0\0\0\4pong")
    except OSError:
        pass  # A caller who went away while nobody answered.
    stream.close()
PY
    mkdir -p /run/systemd/system/openseat-studio-helper.service.d
    printf '[Service]\nExecStart=\nExecStart=/usr/bin/python3 /usr/local/lib/e2e-helper.py\n' \
        >/run/systemd/system/openseat-studio-helper.service.d/a-stand-in.conf
    systemctl daemon-reload
    systemctl restart openseat-studio-helper.service
fi

for name in helper pamd; do
    unit=openseat-studio-$name
    sock=$helper_sock
    [ $name = helper ] || sock=$pamd_sock

    step "$name crashes at every start"
    good=$(answer $sock)
    [ -n "$good" ] || fail "no answer before"
    mkdir -p /run/systemd/system/$unit.service.d
    printf '[Service]\nExecStart=\nExecStart=/bin/false\n' >/run/systemd/system/$unit.service.d/crash.conf
    systemctl daemon-reload
    systemctl stop $unit.service
    since=$(date '+%F %T')
    answer $sock >"$work/answer" &
    waiting=$!
    sleep 40
    count=$(starts $unit.service)
    echo "$count starts in 40 s"
    # One every three seconds, with some room. Many more would be a loop. Six within ten seconds
    # were the end for good, so there have to be more than those.
    [ "$count" -ge 7 ] && [ "$count" -le 20 ] || fail "$count starts"
    is "the socket" active "$(prop $unit.socket ActiveState)"
    rm /run/systemd/system/$unit.service.d/crash.conf
    systemctl daemon-reload
    # Nobody resets anything, and who waited all the time gets the answer.
    timeout 15 tail --pid=$waiting -f /dev/null || fail "it did not come back"
    is "the answer" "$good" "$(cat "$work/answer")"

    if [ "$name $stand_in" = "helper yes" ]; then
        echo "Not tried: a helper.toml that cannot be used. This build has no helper to read it."
        continue
    fi
    step "$name.toml cannot be used"
    cp -p /etc/openseat-studio/$name.toml "$work/$name.toml"
    echo 'no_such_key = 1' >>/etc/openseat-studio/$name.toml
    systemctl stop $unit.service
    since=$(date '+%F %T')
    answer $sock >"$work/answer" &
    waiting=$!
    sleep 40
    is "the answer" "" "$(cat "$work/answer")"
    count=$(starts $unit.service)
    echo "$count starts in 40 s"
    [ "$count" -ge 7 ] && [ "$count" -le 20 ] || fail "$count starts"
    has "the journal" no_such_key "$(journalctl -u $unit.service --since "$since" -o cat)"
    is "the socket" active "$(prop $unit.socket ActiveState)"
    cp -p "$work/$name.toml" /etc/openseat-studio/$name.toml
    timeout 15 tail --pid=$waiting -f /dev/null || fail "it did not come back"
    is "a new answer" "$good" "$(answer $sock)"
done

step "an upgrade from a package without the mount, with a session"
umount $run
install -d -m 711 $run $run/s
install -d -m 700 -o nobody $run/s/e2e-live $run/user-65534
is "$run" "" "$(mounted)"
has "check" "is not on a file system of its own" "$(directories)"
inode=$(stat -c %i $run/s/e2e-live)
# It sees the host as the helper does.
systemd-run -q --unit=openseat-studio-e2e-sandbox -p ProtectSystem=strict -p PrivateTmp=yes \
    -p PrivateNetwork=yes -p ReadWritePaths=$run sleep infinity
inside=$(prop openseat-studio-e2e-sandbox.service MainPID)
dpkg --force-confold -i "$new" >"$work/log" 2>&1 || fail "$(cat "$work/log")"
is "$run" "" "$(mounted)"
is "the directory of the session" "$inode" "$(stat -c %i $run/s/e2e-live)"
[ -n "$(answer $helper_sock)" ] || fail "the helper does not work without the mount"

step "the same without a session"
rm -r $run/s/e2e-live $run/user-65534
dpkg --force-confold -i "$new" >"$work/log" 2>&1 || fail "$(cat "$work/log")"
is "$run" tmpfs "$(mounted)"
for dir in "" /s /canary; do mode $run$dir "711 root:root"; done
mode $run/agent "711 $account:$account"
# It came up while the sandbox was there, and is no copy.
nsenter -t "$inside" -m mkdir $run/s/e2e-inside || fail "the sandbox cannot write"
[ -d $run/s/e2e-inside ] || fail "the sandbox has another file system"
rmdir $run/s/e2e-inside
systemctl stop openseat-studio-e2e-sandbox

# again LINE: mounts it with these options, as the next boot would.
again() {
    mkdir -p "${drop%/*}"
    printf '[Mount]\nOptions=%s\n' "$1" >"$drop"
    systemctl daemon-reload
    umount $run
    systemctl start "$mount" || true
    systemd-tmpfiles --create openseat-studio.conf
}

step "a kernel without the quota"
# It knows none of its options, as this one does not know the last here.
again "mode=0711,nosuid,nodev,size=20%%,nr_inodes=262144,no_such_quota"
is "$run" "" "$(mounted)"
has "check" "is not on a file system of its own" "$(directories)"
systemctl restart openseat-studio-helper.service
[ -n "$(answer $helper_sock)" ] || fail "the helper does not work without the mount"
mount -t tmpfs tmpfs $run # so that there is one to unmount
again "mode=0711,nosuid,nodev,size=20%%,nr_inodes=262144"
is "$run" tmpfs "$(mounted)"
has "check" "without a limit for each account" "$(directories)"

step "as it was"
rm -r "${drop%/*}"
systemctl daemon-reload
systemctl reset-failed "$mount" 2>/dev/null || true
umount $run
systemctl start "$mount"
systemd-tmpfiles --create openseat-studio.conf
has "check" "its own, with a limit for each account" "$(directories)"
cp -p "$work/studio.toml" $config
rm -rf "$work" /usr/local/lib/e2e-helper.py /run/systemd/system/openseat-studio-{helper,pamd}.service.d
systemctl daemon-reload
echo
echo "The limits hold. No session of the Studio was started."
