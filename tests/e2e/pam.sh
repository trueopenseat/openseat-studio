#!/usr/bin/env bash
# The installed server and broker with real accounts, those of the host and
# those of a directory: the sign-in (AT-AUTH-03-1, -2, -4, -6, -7, -8) and the
# question at each start (AT-IDEN-02-9). A start that is allowed runs as the
# account. A module that hangs is in broker.sh.
#
# usage: pam.sh
#   The package has to be installed. See lib.sh for the host, and
#   directory-host.sh for what it changes there.
. "$(dirname "$0")/lib.sh"

service=openseat-studio.service
config=/etc/openseat-studio/studio.toml
site=https://studio.example.com
work=$(mktemp -d)
cp -p $config "$work/studio.toml"

step "accounts of the host and a directory"
# shellcheck source=tests/e2e/directory-host.sh
. "$here/directory-host.sh"
for name in good old expired locked; do
    # Its warnings about such passwords are not about this test.
    id "e2e-$name-one" >/dev/null 2>&1 || useradd -m "e2e-$name-one"
    echo "e2e-$name-one:pw-e2e-$name-one" | chpasswd 2>/dev/null
done
chage -d 0 e2e-old-one
chage -E 1 e2e-expired-one
passwd -q -l e2e-locked-one
# The canary with which `check` proves the protections. Without that the
# backend starts nothing.
for name in studio-canary-a studio-canary-b; do
    id $name >/dev/null 2>&1 || useradd --create-home --shell /bin/bash $name
done
# The helper makes no home here, and the directory brings none.
install -d -m 700 -o 5500 -g 5600 /home/e2e-dir

step "the server"
apt-get install -y -q --no-install-recommends ttyd tmux >/dev/null
cat >$config <<'TOML'
[server]
host = "studio.example.com"
public_port = 443
# This script is the proxy that ends TLS.
trusted_proxies = ["127.0.0.1"]
[content]
domain = "content.example.org"
[auth]
methods = ["pam"]
throttle_free_failures = 50
throttle_address_failures = 500
[[backends]]
name = "host"
kind = "systemd"
default = true
canary_user_a = "studio-canary-a"
canary_user_b = "studio-canary-b"
[[profiles]]
name = "small"
[[presets]]
name = "team"
base = "host"
session_types = ["terminal"]
resource_profiles = ["small"]
[session_types]
enabled = ["terminal"]
TOML
since=$(date '+%F %T')
systemctl stop $service
# The users and events of an earlier run would be counted below.
rm -f /var/lib/openseat-studio/studio.db*
systemctl start $service

# visit NAME PATH [CURL_ARGUMENT...]: with the cookies of a person. It leaves
# the status in $status and the code of a refusal in $code.
visit() {
    local jar=$work/$1.jar path=$2; shift 2
    : >"$work/head"; : >"$work/body"
    status=$(curl -s -o "$work/body" -D "$work/head" -w '%{http_code}' --noproxy '*' --max-time 60 \
        --resolve studio.example.com:8490:127.0.0.1 -H "Cookie: $(cat "$jar" 2>/dev/null)" \
        -H 'Host: studio.example.com' -H "Origin: $site" -H 'X-Forwarded-Proto: https' \
        -H 'X-Forwarded-For: 192.0.2.7' "$@" "http://studio.example.com:8490$path" || true)
    code=$(sed -n 's/^x-openseat-studio-error: *\([a-z_.]*\).*/\1/Ip' "$work/head")
    [ -n "$code" ] || code=$(sed -n 's/.*"code":"\([a-z_.]*\)","fault".*/\1/p' "$work/body")
}
# sign_in NAME [PASSWORD]
sign_in() {
    rm -f "$work/$1.jar"
    visit "$1" /auth/sign-in --data-urlencode method=pam --data-urlencode "name=$1" \
        --data-urlencode "password=${2:-pw-$1}"
    # The connection to the server is plain, so curl would not send the cookie.
    [ "$status" != 303 ] || sed -n 's/^set-cookie: \(__Host-openseat_studio_session=[^;]*\);.*/\1/Ip' \
        "$work/head" >"$work/$1.jar"
}
told() { is "$1" "$2" "$status $code"; }
enters() { sign_in "$1"; told "the sign-in of $1" "303 "; }
stays_out() { sign_in "$1"; told "the sign-in of $1" "$2"; }
start() {
    visit "$1" /api/v1/sessions -H 'Content-Type: application/json' --data '{"session_type":"terminal",
        "environment":{"kind":"preset","name":"team"},"resource_profile":"small"}'
}
# member PATH: a member of the last answer, such as `id` or `reason.code`.
member() {
    python3 -c 'import json, sys
found = json.load(open(sys.argv[1]))
for name in sys.argv[2].split("."):
    found = found.get(name) if isinstance(found, dict) else None
print("" if found is None else found)' "$work/body" "$1" 2>/dev/null || true
}
# The account is good: its session runs, as the account, and is taken away.
starts() {
    local id unit state=
    for _ in $(seq 60); do
        start "$1"
        # The Studio still asks a product for its version.
        [ "$status $(member details.undecided)" = "503 True" ] || break
        sleep 2
    done
    [ "$status" = 202 ] || fail "the start of $1: $status $(cat "$work/body")"
    id=$(member id)
    unit=openseat-studio-s-$(member handle)-g1.service
    for _ in $(seq 180); do
        visit "$1" "/api/v1/sessions/$id"
        state=$(member state)
        case $state in running | failed) break ;; esac
        sleep 1
    done
    is "the session of $1" running "$state"
    is "the account of its unit" "$(id -u "$1")" "$(prop "$unit" User)"
    visit "$1" "/api/v1/sessions/$id" -X DELETE
    told "the deletion" "204 "
    for _ in $(seq 60); do
        [ "$(prop "$unit" LoadState)" != not-found ] || return 0
        sleep 1
    done
    fail "$unit is left"
}
no_start() { start "$1"; told "the start of $1" "$2"; }
# rows QUERY: of the store of the server.
rows() {
    as $account python3 -c 'import sqlite3, sys
store = sqlite3.connect("file:/var/lib/openseat-studio/studio.db?mode=ro", uri=True)
print("\n".join(" ".join(str(v) for v in row) for row in store.execute(sys.argv[1])))' "$1"
}

for _ in $(seq 60); do
    visit nobody /auth/sign-in
    [ "$status" = 000 ] || break
    sleep 1
done
told "the page" "200 "
has "the page" 'value="pam"' "$(cat "$work/body")"

step "check"
found=$(as $account openseat-studio check 2>&1 || true)
has "check" "PAM broker: answers, uid range 1000 to 59999" "$found"
has "check" "PAM service file: /etc/pam.d/openseat-studio ok" "$found"
found=$(as $account openseat-studio check --probe-external 2>&1 || true)
has "check" "backend host: canary created and removed" "$found"

step "who signs in"
enters e2e-good-one
stays_out e2e-old-one "403 auth.password_expired"
stays_out e2e-expired-one "403 identity.account_locked"
stays_out e2e-locked-one "401 auth.invalid_credentials"
sign_in e2e-good-one wrong
told "a wrong password" "401 auth.invalid_credentials"
sign_in root pw-root
told "root" "401 auth.invalid_credentials"
enters e2e-dir
stays_out e2e-dirold "403 auth.password_expired"
# SSSD says it before it has judged the password, so it counts as a wrong one.
stays_out e2e-direxpired "401 auth.invalid_credentials"
stays_out e2e-dirdisabled "403 identity.account_locked"
stays_out e2e-dirhigh "403 auth.not_permitted"
sign_in E2E-Dir pw-e2e-dir
told "the name in another case" "303 "
is "the users" "e2e-dir e2e-good-one" "$(rows 'SELECT name FROM users ORDER BY name' | xargs)"
is "their accounts" "$(id -u e2e-good-one)|e2e-good-one 5500|e2e-dir" \
    "$(rows 'SELECT account_key FROM login_identities ORDER BY account_key' | xargs)"
is "the attempts" 12 "$(rows "SELECT count(*) FROM audit_events WHERE kind = 'sign_in_session.created'")"

step "who starts a session"
enters e2e-good-one
enters e2e-dir
starts e2e-good-one
starts e2e-dir
change e2e-dir "add: shadowExpire" "shadowExpire: 1"
no_start e2e-dir "403 identity.account_expired"
change e2e-dir "delete: shadowExpire" "-" "replace: employeeType" "employeeType: disabled"
no_start e2e-dir "403 identity.account_locked"
# Good again, but the password has to be changed: a start does not ask for it.
change e2e-dir "delete: employeeType" "-" "replace: shadowLastChange" \
    "shadowLastChange: $((today - 200))"
starts e2e-dir
change e2e-dir "replace: shadowLastChange" "shadowLastChange: $today"

step "without the broker"
systemctl stop openseat-studio-pamd.socket openseat-studio-pamd.service
no_start e2e-dir "503 auth.broker_unavailable"
starts e2e-good-one
cp "$work/e2e-good-one.jar" "$work/keep.jar"
stays_out e2e-good-one "503 auth.broker_unavailable"
cp "$work/keep.jar" "$work/e2e-good-one.jar"
found=$(as $account openseat-studio check 2>&1 || true)
has "check" "auth.broker_unavailable" "$found"
systemctl start openseat-studio-pamd.socket

step "without the directory"
directory_away
cp "$work/e2e-dir.jar" "$work/keep.jar"
stays_out e2e-dir "503 identity.directory_unavailable"
cp "$work/keep.jar" "$work/e2e-dir.jar"
# SSSD judges from what it kept, which is the decision of the host.
start e2e-dir
echo "the start: $status $code"
if [ "$status" = 202 ]; then
    visit e2e-dir "/api/v1/sessions/$(member id)" -X DELETE
    told "the deletion" "204 "
fi
# With nothing kept it calls everybody unknown.
sssd_anew
no_start e2e-dir "403 identity.no_account"
starts e2e-good-one
directory_back
starts e2e-dir

step "what was written"
is "the refused starts" "denied identity.account_expired
denied identity.account_locked
failed auth.broker_unavailable" "$(rows "SELECT outcome, reason FROM audit_events
    WHERE kind = 'session.launched' AND outcome <> 'success' AND reason NOT LIKE 'launcher.%'
    AND reason NOT IN ('identity.directory_unavailable', 'identity.no_account') ORDER BY seq")"
# No password, in whatever way it was refused.
journal=$(journalctl --since "$since" -o cat -u $service -u openseat-studio-pamd.service)
case "$journal" in *pw-*) fail "a password is in the journal" ;; esac

units() { systemctl list-units --all --plain --no-legend 'openseat-studio-s-*'; }
for _ in $(seq 60); do
    [ -n "$(units)" ] || break
    sleep 1
done
is "the units that are left" "" "$(units)"
systemctl stop $service
cp -p "$work/studio.toml" $config
rm -rf "$work"
echo
echo "The accounts of the host and of the directory behave."
