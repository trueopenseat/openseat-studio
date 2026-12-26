#!/usr/bin/env bash
# The homes of deleted users, with the installed command, the installed root
# helper and real accounts: AT-STOR-04-1, -04-3 and -04-4. Homes that are a
# link, belong to somebody else or have a mount in them stand beside the good
# one. Nothing outside the confirmed home may change.
#
# usage: homes.sh
#   The package has to be installed. See lib.sh for the host.
. "$(dirname "$0")/lib.sh"

[ "${OPENSEAT_STUDIO_CHANGE_THIS_HOST:-}" = yes ] ||
    fail 'refused: this changes the machine. Set OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes on one that is thrown away'
config=/etc/openseat-studio/studio.toml
policy=/etc/openseat-studio/helper.toml
helper=openseat-studio-helper.service
names="good linked foreign mounted"
outside=/srv/studio-e2e-outside
work=$(mktemp -d)

studio() { as $account openseat-studio "$@"; }
# rows SQL [VALUE...]: the first column, or a change of the database.
rows() {
    as $account python3 -c '
import sqlite3, sys
db = sqlite3.connect("/var/lib/openseat-studio/studio.db", timeout=30)
with db:
    for row in db.execute(sys.argv[1], sys.argv[2:]):
        print(row[0])' "$@"
}
report() { studio --json storage cleanup --dry-run >"$work/report.json"; }
# of USER FIELD: a value in the last report.
of() {
    python3 -c '
import json, sys
rows = json.load(open(sys.argv[1]))["report"]["candidates"]
print(*(row[sys.argv[3]] for row in rows if row["user"] == sys.argv[2]))' "$work/report.json" "$1" "$2"
}
digest() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["digest"])' "$work/report.json"; }
# confirm: 0 or 1, as the command ends.
confirm() {
    local code=0
    studio storage cleanup --confirm "$1" >"$work/out" 2>&1 || code=$?
    cat "$work/out"
    is "the end of the command" "$2" "$code"
}
# Everything that has to be as it was, with the files behind the link and the mount.
standing() {
    (cd / && find home/studio-h-linked home/studio-h-foreign home/studio-h-mounted home/studio-h-live "${outside#/}" \
        -printf '%p %y %U %m %s\n' | sort | sha256sum)
}
events() { rows "SELECT outcome || ' ' || COALESCE(reason, '-') FROM audit_events WHERE kind = ? AND subject_id = ? ORDER BY seq" "$1" "$2" | tail -1; }

step "the accounts and their homes"
for name in $names live; do
    id "studio-h-$name" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "studio-h-$name"
    echo "$name" >"/home/studio-h-$name/work"
done
mkdir -p $outside/mounted
echo keep >$outside/file
echo keep >$outside/mounted/file
# What a person can put into the own home.
as studio-h-good mkdir -p /home/studio-h-good/a/b
as studio-h-good ln -s $outside /home/studio-h-good/a/out
as studio-h-good ln -s /home/studio-h-live /home/studio-h-good/a/b/live
rm -r /home/studio-h-linked
ln -s /home/studio-h-live /home/studio-h-linked
chown -h studio-h-linked: /home/studio-h-linked
chown studio-h-live: /home/studio-h-foreign
mkdir /home/studio-h-mounted/below
mount --bind $outside/mounted /home/studio-h-mounted/below

step "the users"
cp -p $config "$work/studio.toml"
cp -p $policy "$work/helper.toml"
cat >$config <<'TOML'
[server]
host = "studio.example.com"
[content]
domain = "content.example.org"
[[backends]]
name = "host"
kind = "systemd"
default = true
TOML
# The first start makes the store.
systemctl start openseat-studio.service
for _ in $(seq 60); do
    ! studio user list >/dev/null 2>&1 || break
    sleep 1
done
declare -A user
for name in $names live; do
    id=$(studio --json user add "h-$name" | python3 -c '
import json, re, sys
print(re.search(r"[0-9a-f]{8}-[0-9a-f-]{27}", sys.stdin.read())[0])')
    user[$name]=$id
    uid=$(id -u "studio-h-$name")
    # A start of a session writes this, as session.sh does.
    rows "INSERT INTO identity_pins (user_id, backend, uid, gid, name, source, pinned_at)
          VALUES (?, 'host', ?, ?, ?, 'derived', 0)" "$id" "$uid" "$uid" "studio-h-$name"
done
for name in $names; do
    found=$(studio user delete "h-$name" --yes 2>&1) || fail "$found"
    has "the deletion" "the home stays" "$found"
done
before=$(standing)

step "inside the grace period"
report
for name in $names; do is "$name" not_yet "$(of "${user[$name]}" action)"; done
is "the live one" "" "$(of "${user[live]}" action)"
confirm "$(digest)" 0
[ -e /home/studio-h-good/work ] || fail "the home is gone"

# The clock of the host cannot run for 30 days here.
past='2026-01-01T00:00:00.000Z'
for name in $names; do
    rows "UPDATE deleted_users SET home_cleanup = json_set(home_cleanup, '\$[0].deadline', ?) WHERE user_id = ?" \
        "$past" "${user[$name]}"
done

step "the policy of the helper refuses"
report
closed=$(digest)
is "the action" helper_refuses "$(of "${user[good]}" action)"
confirm "$closed" 1
[ -e /home/studio-h-good/work ] || fail "the home is gone"
is "the event" "denied storage.cleanup_refused" "$(events storage.cleanup_removed "${user[good]}")"
is "that of the helper" "denied access.denied" "$(events helper.home_removal_refused "${user[good]}")"

step "the policy allows it"
printf 'allow_home_removal = true\n' >>$policy
systemctl restart $helper
# It is another report now.
confirm "$closed" 1
has "the refusal" storage.cleanup_refused "$(<"$work/out")"
report
is "the action" remove "$(of "${user[good]}" action)"
is "the uid" "$(id -u studio-h-good)" "$(of "${user[good]}" uid)"
is "the home" /home/studio-h-good "$(of "${user[good]}" object)"
now=$(digest)
report
is "the digest of the same state" "$now" "$(digest)"
# Nobody but the server can ask.
refused as studio-h-live openseat-studio storage cleanup --dry-run
refused as studio-h-live openseat-studio storage cleanup --confirm "$now"

step "the removal"
confirm "$now" 1
[ ! -e /home/studio-h-good ] || fail "the home is there"
is "what is left of it" "" "$(find /home -maxdepth 1 -name '*gone*')"
is "everything else" "$before" "$(standing)"
is "the event" "success -" "$(events storage.cleanup_removed "${user[good]}")"
is "that of the helper" "success -" "$(events helper.home_removed "${user[good]}")"
for name in linked foreign mounted; do
    has "$name" storage.cleanup_ "$(events storage.cleanup_removed "${user[$name]}")"
    echo "$name: $(events storage.cleanup_removed "${user[$name]}")"
done
journalctl -u $helper -o cat --no-pager | grep -q 'helper.home_removed' || fail "no line of the helper"

step "a second try"
confirm "$now" 1
umount /home/studio-h-mounted/below
report
is "the one that is gone" "" "$(of "${user[good]}" action)"
confirm "$(digest)" 1
[ ! -e /home/studio-h-mounted ] || fail "the home without its mount is there"
is "behind the mount" keep "$(<$outside/mounted/file)"
is "behind the link" live "$(</home/studio-h-live/work)"
is "that of another" foreign "$(</home/studio-h-foreign/work)"

step "the entries that stay are closed"
for name in linked foreign; do
    report
    studio storage cleanup --dismiss "${user[$name]}" --backend host --confirm "$(digest)"
done
[ -L /home/studio-h-linked ] && [ -e /home/studio-h-foreign/work ] || fail "a home is gone"
report
is "the report" 0 "$(python3 -c 'import json, sys; print(len(json.load(open(sys.argv[1]))["report"]["candidates"]))' "$work/report.json")"
is "names in the events" 0 "$(rows "SELECT COUNT(*) FROM audit_events WHERE (kind LIKE 'storage.%' OR kind LIKE 'helper.home%') AND detail LIKE '%studio-h-%'")"

cp -p "$work/studio.toml" $config
cp -p "$work/helper.toml" $policy
systemctl restart $helper
for name in $names live; do userdel "studio-h-$name"; done
rm -rf /home/studio-h-* $outside "$work"
echo
echo "The home that was confirmed is gone, and nothing else is."
