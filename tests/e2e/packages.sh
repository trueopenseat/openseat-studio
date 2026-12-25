#!/usr/bin/env bash
# The packages on a host: installation, upgrade, removal and purge (INST-01
# to INST-03 and INST-05). The parts of AT-DEPL-01-1, -3, -4, -5 and -8 that
# need no session are here; a plain unit in the slice stands for a session.
#
# usage: packages.sh OLD_DIR NEW_DIR
#   Each has the two packages of scripts/build-deb.sh, the second with a
#   higher version. See lib.sh for the host.
. "$(dirname "$0")/lib.sh"

[ $# = 2 ] || fail "usage: packages.sh OLD_DIR NEW_DIR"
old=$(realpath "$1"/openseat-studio_*.deb) new=$(realpath "$2"/openseat-studio_*.deb)
old_cli=$(realpath "$1"/openseat-studio-cli_*.deb)
dpkg --compare-versions "$(dpkg-deb -f "$old" Version)" lt "$(dpkg-deb -f "$new" Version)" ||
    fail "the second package is not newer"
if dpkg -s openseat-studio >/dev/null 2>&1 || id $account >/dev/null 2>&1; then
    fail "the host is not fresh"
fi

work=$(mktemp -d)
sockets='openseat-studio-helper.socket openseat-studio-pamd.socket'
services='openseat-studio.service openseat-studio-helper.service openseat-studio-pamd.service'
ping='{"op":"ping"}' pong='{"result":"ok"}'

no_failed_unit() {
    is "failed units" "" "$(systemctl list-units --failed --plain --no-legend 'openseat-studio*')"
}
session_lives() {
    is "the unit of the session" "active $session" \
        "$(prop openseat-studio-s-e2e.service ActiveState) $(prop openseat-studio-s-e2e.service InvocationID)"
    is "the directories of the session and of the agent socket" "$directories" "$(kept)"
}

step "the client alone"
apt-get install -y -q --no-install-recommends "$old_cli" >/dev/null
is "its files" "/usr/bin/openseat-studio" "$(dpkg -L openseat-studio-cli | grep -v /usr/share | xargs -I{} find {} -maxdepth 0 -type f)"
refused id $account
openseat-studio --version
refused openseat-studio serve
# A host is not turned into a server by accident, nor back.
refused dpkg --dry-run -i "$old"

step "a fresh installation"
dpkg-query -W -f '${Package}\n' | sort >"$work/before"
apt-get install -y -q --no-install-recommends "$old" >/dev/null
dpkg-query -W -f '${db:Status-Status} ${Package}\n' | sed -n 's/^installed //p' | sort >"$work/after"
# publicsuffix may have been there.
added=$(comm -13 "$work/before" "$work/after" | grep -vx publicsuffix | xargs)
is "the packages that came" openseat-studio "$added"
# It tells the server whether two hosts are one site.
[ -s /usr/share/publicsuffix/public_suffix_list.dat ] || fail "there is no list of public suffixes"
refused dpkg -s openseat-studio-cli
has "what it recommends" podman "$(dpkg-query -W -f '${Recommends}' openseat-studio)"
[ ! -e /usr/bin/openseat ] || fail "/usr/bin/openseat belongs to another product"

is "the account" "$account:/var/lib/openseat-studio:/usr/sbin/nologin" \
    "$(getent passwd $account | cut -d: -f1,6,7)"
uid=$(id -u $account)
[ "$uid" -lt 1000 ] || fail "uid $uid is no system account"
is "its groups" $account "$(id -Gn $account)"

mode /etc/openseat-studio "755 root:root"
mode /etc/openseat-studio/studio.toml "640 root:$account"
mode /etc/openseat-studio/helper.toml "644 root:root"
mode /etc/openseat-studio/pamd.toml "644 root:root"
mode /etc/openseat-studio/keys "700 $account:$account"
is "the keys" "" "$(ls -A /etc/openseat-studio/keys)"
mode /etc/pam.d/openseat-studio "644 root:root"
mode /etc/pam.d/openseat-studio-session "644 root:root"
mode /var/lib/openseat-studio "700 $account:$account"
is "the state" "" "$(ls -A /var/lib/openseat-studio)"
mode /var/lib/openseat-studio-helper "755 root:root"
mode /var/lib/openseat-studio-helper/check-evidence "755 root:root"
mode /var/lib/openseat-studio-storage "711 root:root"
for dir in "" /s /canary; do mode /run/openseat-studio$dir "711 root:root"; done
mode /run/openseat-studio/agent "711 $account:$account"
mode /run/openseat-studio-helper "750 root:$account"
mode /run/openseat-studio-pamd "750 root:$account"
mode /run/faillock "755 root:root"
for sock in $helper_sock $pamd_sock; do mode $sock "600 $account:$account"; done
for file in /usr/bin/openseat-studio /usr/lib/openseat-studio/openseat-studio-{agent,helper,pamd}; do
    mode "$file" "755 root:root"
done
mode /usr/lib/openseat-studio/podman "755 root:root"
is "the home of podman" auth.json "$(ls -A /usr/lib/openseat-studio/podman)"
is "auth.json" "{}" "$(cat /usr/lib/openseat-studio/podman/auth.json)"
mode /usr/lib/openseat-studio/session-types "755 root:root"
for name in code-server terminal; do
    mode /usr/lib/openseat-studio/session-types/$name.toml "644 root:root"
done
is "the configuration files" "/etc/openseat-studio/helper.toml /etc/openseat-studio/pamd.toml \
/etc/openseat-studio/studio.toml /etc/pam.d/openseat-studio /etc/pam.d/openseat-studio-session" \
    "$(dpkg-query -W -f '${Conffiles}\n' openseat-studio | awk 'NF { print $1 }' | sort | xargs)"

step "the units"
is "the server" "enabled inactive" \
    "$(systemctl is-enabled openseat-studio.service) $(prop openseat-studio.service ActiveState)"
for unit in $sockets; do
    is "$unit" "enabled active no" "$(systemctl is-enabled $unit) $(prop $unit ActiveState) $(prop $unit Accept)"
done
for unit in helper pamd; do
    is "$unit" "static inactive" "$(systemctl is-enabled openseat-studio-$unit.service || true) \
$(prop openseat-studio-$unit.service ActiveState)"
done
# shellcheck disable=SC2086
systemd-analyze verify $services $sockets openseat-studio.slice 2>&1 | grep openseat-studio &&
    fail "systemd has something to say about the units"
for unit in $services; do
    is "$unit" "yes no strict" \
        "$(prop $unit NoNewPrivileges) $(prop $unit PrivateUsers) $(prop $unit ProtectSystem)"
done
for unit in helper pamd; do
    is "$unit" "yes AF_UNIX" "$(prop openseat-studio-$unit.service PrivateNetwork) \
$(prop openseat-studio-$unit.service RestrictAddressFamilies)"
    # systemd gives the two in any order.
    is "$unit: addresses" "0.0.0.0/0 ::/0" \
        "$(prop openseat-studio-$unit.service IPAddressDeny | tr ' ' '\n' | LC_ALL=C sort | xargs)"
done
pamd=openseat-studio-pamd.service
is "capabilities of the broker" "[][]" "[$(prop $pamd CapabilityBoundingSet)][$(prop $pamd AmbientCapabilities)]"
is "what the broker writes" /run/faillock "$(prop $pamd ReadWritePaths)"
is "the place of the broker" "/ 0077 yes" "$(prop $pamd WorkingDirectory) $(prop $pamd UMask) $(prop $pamd ProtectHome)"
for key in MaxConnections Backlog; do
    if systemctl cat $sockets | grep "^$key="; then fail "$key is set"; fi
done

step "the first request starts the broker"
is "the server's ping" "$pong" "$(ask "$ping")"
is "root's ping" "$pong" "$(ask "$ping" root)"
refused ask "$ping" nobody
is "the broker" active "$(prop $pamd ActiveState)"
main=$(prop $pamd MainPID)
is "its rights" "0 0000000000000000 1" "$(awk '/^(Uid|CapEff|NoNewPrivs):/ { print $2 }' "/proc/$main/status" | xargs)"

step "a session is there, and the operator has configured the Studio"
systemd-run -q --unit=openseat-studio-s-e2e --slice=openseat-studio.slice --uid=nobody sleep infinity
session=$(prop openseat-studio-s-e2e.service InvocationID)
is "where it runs" "/openseat.slice/openseat-studio.slice/openseat-studio-s-e2e.service" \
    "$(prop openseat-studio-s-e2e.service ControlGroup)"
printf '[server]\nhost = "studio.example.com"\n[content]\ndomain = "content.example.org"\n' \
    >/etc/openseat-studio/studio.toml
echo '# changed by the operator' >>/etc/pam.d/openseat-studio
as $account touch /var/lib/openseat-studio/state /etc/openseat-studio/keys/key
install -d -m 700 -o nobody /run/openseat-studio/s/e2e
kept() { stat -c '%d %i' /run/openseat-studio/{s/e2e,agent} | xargs; }
directories=$(kept)
is "the file system of the sessions" tmpfs "$(findmnt -n -o FSTYPE --mountpoint /run/openseat-studio)"
touch /var/lib/openseat-studio-helper/state /var/lib/openseat-studio-storage/image

step "an upgrade"
# A newer package whose files differ from those the operator changed, and
# from one that nobody changed.
dpkg-deb -R "$new" "$work/newer"
for file in etc/openseat-studio/studio.toml etc/openseat-studio/pamd.toml etc/pam.d/openseat-studio; do
    echo '# from the newer package' >>"$work/newer/$file"
done
dpkg-deb -b --root-owner-group "$work/newer" "$work/newer.deb" >/dev/null
listeners=$(prop openseat-studio-helper.socket InvocationID)$(prop openseat-studio-pamd.socket InvocationID)
# Somebody asks all the time.
(
    trap - ERR
    while [ ! -e "$work/stop" ]; do
        [ "$(ask "$ping")" = "$pong" ] || echo missed >>"$work/missed"
        echo asked >>"$work/asked"
    done
) &
asking=$!
dpkg --force-confold -i "$work/newer.deb" 2>&1 | tee "$work/log"
touch "$work/stop"
wait $asking
[ ! -e "$work/missed" ] || fail "$(wc -l <"$work/missed") callers got no answer"
echo "$(wc -l <"$work/asked") callers were answered meanwhile"
is "the listeners" "$listeners" \
    "$(prop openseat-studio-helper.socket InvocationID)$(prop openseat-studio-pamd.socket InvocationID)"
is "the broker" active "$(prop $pamd ActiveState)"
[ "$main" != "$(prop $pamd MainPID)" ] || fail "the old broker still runs"
is "the server that did not run" inactive "$(prop openseat-studio.service ActiveState)"
session_lives
is "files that dpkg asked about" "/etc/openseat-studio/studio.toml /etc/pam.d/openseat-studio" \
    "$(sed -n "s/^Configuration file '\(.*\)'/\1/p" "$work/log" | sort | xargs)"
has "what the operator wrote" studio.example.com "$(cat /etc/openseat-studio/studio.toml)"
has "the stack" "changed by the operator" "$(cat /etc/pam.d/openseat-studio)"
has "the unchanged file" "from the newer package" "$(cat /etc/openseat-studio/pamd.toml)"
mode /etc/openseat-studio/studio.toml "640 root:$account"
rm /etc/openseat-studio/studio.toml.dpkg-dist /etc/pam.d/openseat-studio.dpkg-dist

step "the same package again"
dpkg --force-confold -i "$new" >"$work/log" 2>&1 || fail "$(cat "$work/log")"
is "the broker" "$pong" "$(ask "$ping")"
session_lives

step "removal"
apt-get remove -y -q openseat-studio >/dev/null
for unit in $sockets $services; do is "$unit" inactive "$(prop "$unit" ActiveState)"; done
no_failed_unit
[ ! -e /usr/bin/openseat-studio ] && [ ! -e /usr/lib/openseat-studio ] || fail "programs are left"
[ ! -e $pamd_sock ] && [ ! -e $helper_sock ] || fail "a socket is left"
is "the account" "$uid" "$(id -u $account)"
session_lives
for file in /var/lib/openseat-studio/state /etc/openseat-studio/{studio.toml,keys/key} \
    /etc/pam.d/openseat-studio /var/lib/openseat-studio-{helper/state,storage/image}; do
    [ -e "$file" ] || fail "$file is gone"
done

step "back again"
apt-get install -y -q --no-install-recommends "$new" >/dev/null
is "the broker" "$pong" "$(ask "$ping")"
has "what the operator wrote" studio.example.com "$(cat /etc/openseat-studio/studio.toml)"
is "the account" "$uid" "$(id -u $account)"

step "purge"
touch /etc/openseat-studio/of-the-operator
apt-get purge -y -q openseat-studio >/dev/null
is "the configuration" of-the-operator "$(ls -A /etc/openseat-studio)"
for path in /var/lib/openseat-studio /var/lib/openseat-studio-helper /etc/pam.d/openseat-studio \
    /etc/pam.d/openseat-studio-session /run/openseat-studio-pamd /run/openseat-studio-helper; do
    [ ! -e "$path" ] || fail "$path is left"
done
[ -e /var/lib/openseat-studio-storage/image ] || fail "the storage of containers is gone"
is "the account" "$uid" "$(id -u $account)"
session_lives
no_failed_unit
refused dpkg -s openseat-studio

step "an installation that fails half way, and a new start"
rm /etc/openseat-studio/of-the-operator
apt-get install -y -q --no-install-recommends "$old" >/dev/null
is "the broker" "$pong" "$(ask "$ping")"
echo '# changed' >>/etc/openseat-studio/pamd.toml
# Nobody answers the question about the changed file.
refused dpkg -i "$work/newer.deb" </dev/null
[ "$(dpkg-query -W -f '${db:Status-Status}' openseat-studio)" != installed ] || fail "it did not fail"
dpkg -P openseat-studio >/dev/null
for unit in $sockets $services; do is "$unit" inactive "$(prop "$unit" ActiveState)"; done

step "a purge of what was removed before"
apt-get install -y -q --no-install-recommends "$new" >/dev/null
is "the broker" "$pong" "$(ask "$ping")"
apt-get remove -y -q openseat-studio >/dev/null
rm -r /var/lib/openseat-studio
apt-get purge -y -q openseat-studio >/dev/null
[ ! -e /etc/openseat-studio ] || fail "/etc/openseat-studio is left"
session_lives

step "over the directories of a package without the mount"
umount /run/openseat-studio
install -d -m 711 /run/openseat-studio/s /run/openseat-studio/agent
install -d -m 700 -o nobody /run/openseat-studio/s/e2e
touch /run/openseat-studio/s/e2e/left
touch -d '-2 hours' /run/openseat-studio/s/e2e
mounted() { findmnt -n -o FSTYPE --mountpoint /run/openseat-studio || echo none; }
apt-get install -y -q --no-install-recommends "$new" >/dev/null
is "the file system while a session runs" none "$(mounted)"
[ -e /run/openseat-studio/s/e2e/left ] || fail "the directory of a session that runs is gone"
systemctl stop openseat-studio-s-e2e.service
dpkg -i "$new" >/dev/null
is "the file system when no session runs" tmpfs "$(mounted)"
is "what is in it" "agent canary s" "$(ls /run/openseat-studio | xargs)"
is "the sessions" "" "$(ls -A /run/openseat-studio/s)"
is "the broker" "$pong" "$(ask "$ping")"
apt-get purge -y -q openseat-studio >/dev/null
rm -rf "$work" /var/lib/openseat-studio-storage
echo
echo "The packages behave. The server was not started; sessions were not run."
