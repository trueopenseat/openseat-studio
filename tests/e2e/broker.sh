#!/usr/bin/env bash
# The installed PAM broker against real accounts of the host: the parts of
# AT-AUTH-03-1, -2, -3, -7, -9, -10 and -13 that are the broker's, and the
# question about an account that has no password in it (AT-IDEN-02-9).
#
# usage: broker.sh [MODULE]
#   MODULE is tests/e2e/pam/pam_e2e_mount.c compiled; without it the script
#   compiles the file, for which it needs cc and libpam0g-dev.
#   The package has to be installed. See lib.sh for the host.
. "$(dirname "$0")/lib.sh"

service=openseat-studio-pamd.service
stack=/etc/pam.d/openseat-studio
policy=/etc/openseat-studio/pamd.toml
work=$(mktemp -d)
chmod 755 "$work"
cp -p $stack "$work/stack"
cp -p $policy "$work/policy"

step "the accounts"
for name in ada expired old locked nologin; do
    id "e2e-$name" >/dev/null 2>&1 || useradd -m -s /bin/bash "e2e-$name"
    echo "e2e-$name:right-$name" | chpasswd
done
for group in e2e-people "e2e with space"; do
    getent group "$group" >/dev/null || groupadd "$group" 2>/dev/null || echo "$group:x:4711:" >>/etc/group
done
usermod -aG e2e-people e2e-ada
sed -i 's/^e2e with space:x:4711:$/&e2e-ada/' /etc/group
chage -E 1 e2e-expired
chage -d 0 e2e-old
usermod -L e2e-locked
id e2e-nopw >/dev/null 2>&1 || useradd -m e2e-nopw
passwd -q -d e2e-nopw
echo "root:right-root" | chpasswd

# attempt NAME PASSWORD: the answer.
attempt() {
    ask "{\"op\":\"authenticate\",\"user\":\"$1\",\"password\":\"$2\",\"client_address\":\"192.0.2.7\"}"
}
gives() { is "$1 with $2" "{\"result\":\"$3\"}" "$(attempt "$1" "$2")"; }
judged() { is "the account $1" "{\"result\":\"$2\"}" "$(ask "{\"op\":\"check_account\",\"user\":\"$1\"}")"; }
passes() { has "$1" '"result":"ok"' "$(attempt "$1" "right-${1#e2e-}")"; }

step "the stack of the package"
since=$(date '+%F %T')
answer=$(attempt e2e-ada right-ada)
python3 - "$answer" "$(id -u e2e-ada)" <<'PY'
import json, sys
found, uid = json.loads(sys.argv[1]), int(sys.argv[2])
found["groups"].sort()
expected = {"result": "ok", "uid": uid, "name": "e2e-ada", "gid": uid,
            "groups": ["e2e with space", "e2e-ada", "e2e-people"]}
sys.exit(None if found == expected else f"{found}")
PY
gives e2e-ada wrong-one auth.invalid_credentials
gives e2e-ada "" auth.invalid_credentials
gives e2e-nobody-has-this wrong-two auth.invalid_credentials
gives e2e-expired right-expired identity.account_locked
gives e2e-expired wrong-three auth.invalid_credentials
gives e2e-old right-old auth.password_expired
gives e2e-old wrong-four auth.invalid_credentials
gives e2e-locked right-locked auth.invalid_credentials
gives e2e-nopw "" auth.invalid_credentials
gives e2e-nopw something auth.invalid_credentials
# The rules of the broker come after the password.
gives root right-root auth.not_permitted
gives root wrong-five auth.invalid_credentials
gives "e2e-ada\\u0000x" right-ada auth.invalid_credentials
# Without a password only the account is judged, not when its password ends.
judged e2e-ada ok
judged e2e-old ok
judged e2e-expired identity.account_expired
log=$(journalctl -u $service --since "$since" -o cat)
for name in PAM_SUCCESS PAM_AUTH_ERR PAM_ACCT_EXPIRED PAM_NEW_AUTHTOK_REQD; do has "the log" $name "$log"; done
if journalctl --since "$since" -o cat | grep -E 'right-(ada|old|expired|root)|wrong-(one|two|three|four|five)'; then
    fail "a password is in the log"
fi

step "the rules of pamd.toml"
echo 'allowed_groups = ["e2e-people"]' >$policy
systemctl restart $service
passes e2e-ada
gives e2e-old wrong auth.invalid_credentials
usermod -g e2e-people e2e-old && chage -d "$(date +%F)" e2e-old
passes e2e-old
usermod -g e2e-old e2e-old
gives e2e-old right-old auth.not_permitted
echo "min_uid = $(($(id -u e2e-ada) + 1))" >$policy
systemctl restart $service
gives e2e-ada right-ada auth.not_permitted
echo 'no_such_key = 1' >$policy
systemctl restart $service || true
# systemd tries again and again, and between two tries there is no broker.
for _ in $(seq 100); do
    state=$(prop $service SubState)
    [ "$state" != auto-restart ] || break
    sleep 0.2
done
is "a broker with an unknown key" "auto-restart exit-code" "$state $(prop $service Result)"
has "the log" no_such_key "$(journalctl -u $service -n 20 -o cat)"
printf 'deadline = "3s"\n' >$policy
systemctl restart $service

step "each result of PAM"
# result CALL VALUE CODE
result() {
    printf 'auth required pam_debug.so auth=%s\naccount required pam_debug.so acct=%s\n' \
        "$([ "$1" = auth ] && echo "$2" || echo success)" "$([ "$1" = acct ] && echo "$2" || echo success)" >$stack
    gives e2e-ada right-ada "$3"
}
for value in auth_err user_unknown maxtries cred_insufficient; do result auth $value auth.invalid_credentials; done
for value in authinfo_unavail abort system_err service_err; do
    result auth $value identity.directory_unavailable
done
for value in acct_expired perm_denied; do result acct $value identity.account_locked; done
result acct new_authtok_reqd auth.password_expired
result acct authinfo_unavail identity.directory_unavailable
result acct auth_err auth.invalid_credentials
# account VALUE CODE
account() {
    # The part that asks for the password must not be used.
    printf 'auth required pam_debug.so auth=system_err\naccount required pam_debug.so acct=%s\n' "$1" >$stack
    judged e2e-ada "$2"
}
for value in success new_authtok_reqd; do account $value ok; done
account acct_expired identity.account_expired
for value in perm_denied auth_err; do account $value identity.account_locked; done
account user_unknown identity.no_account
for value in authinfo_unavail system_err service_err; do account $value identity.directory_unavailable; done

step "a stack that is not there, or not root's alone"
rm $stack
gives e2e-ada right-ada identity.directory_unavailable
cp "$work/stack" $stack
chmod 666 $stack
gives e2e-ada right-ada identity.directory_unavailable
chmod 644 $stack
passes e2e-ada

step "without SSSD, and where it does not run"
sss=$(find /usr/lib -name pam_sss.so)
if [ -n "$sss" ]; then mv "$sss" "$sss.e2e"; fi
passes e2e-ada
gives e2e-ada wrong auth.invalid_credentials
gives e2e-nobody-has-this wrong auth.invalid_credentials
judged e2e-ada ok
# Nobody but SSSD knows that there is no such account. Without it pam_deny is
# what answers, and its result is that of a locked one.
judged e2e-nobody-has-this identity.account_locked
if [ -n "$sss" ]; then mv "$sss.e2e" "$sss"; fi
# pam_debug stands for a pam_sss that finds no service behind it.
cp "$work/stack" $stack
sed -i 's/pam_sss.so/pam_debug.so auth=authinfo_unavail/' $stack
passes e2e-ada
gives e2e-ada wrong auth.invalid_credentials
gives e2e-nobody-has-this wrong identity.directory_unavailable

step "a module that hangs"
cat >"$work/hang" <<'SH'
#!/bin/sh
for i in 1 2 3; do setsid setsid sh -c 'trap "" TERM HUP; sleep 7351.25; sleep 7351.25' & done
sleep 7351.25
SH
chmod 755 "$work/hang"
# PrivateTmp hides /tmp.
install -m 755 "$work/hang" /usr/local/bin/e2e-hang
echo 'auth required pam_exec.so /usr/local/bin/e2e-hang' >$stack
begin=$(date +%s%N)
gives e2e-ada right-ada auth.pam_timeout
took=$((($(date +%s%N) - begin) / 1000000))
[ $took -ge 3000 ] || fail "the answer came after $took ms"
sleep 1
is "what is left of it" "" "$(pgrep -f 7351.25 || true)"
is "processes of the broker" 1 "$(wc -l <"/sys/fs/cgroup$(prop $service ControlGroup)/cgroup.procs")"

step "a module that the kernel ends"
module=${1:-}
if [ -z "$module" ]; then
    module=$work/pam_e2e_mount.so
    cc -shared -fPIC -o "$module" "$here/pam/pam_e2e_mount.c" -lpam
fi
install -m 644 "$module" /usr/lib/pam_e2e_mount.so
echo 'auth required /usr/lib/pam_e2e_mount.so' >$stack
keep_cores
main=$(prop $service MainPID)
gives e2e-ada right-ada identity.directory_unavailable
has "the log" SIGSYS "$(journalctl -u $service -n 5 -o cat)"
is "the broker" "$main" "$(prop $service MainPID)"
sleep 1
is "core dumps with the password" "" "$(cores)"
# The program sees to it itself, whatever the unit says.
mkdir -p /run/systemd/system/$service.d
printf '[Service]\nLimitCORE=infinity\n' >/run/systemd/system/$service.d/e2e.conf
systemctl daemon-reload
systemctl restart $service
gives e2e-ada right-ada identity.directory_unavailable
kill -ABRT "$(prop $service MainPID)"
sleep 2
is "core dumps without the limit" "" "$(cores)"
rm -r /run/systemd/system/$service.d
systemctl daemon-reload
forget_cores

step "as it was"
cp -p "$work/stack" $stack
cp -p "$work/policy" $policy
systemctl restart $service
passes e2e-ada
rm -rf "$work" /usr/local/bin/e2e-hang /usr/lib/pam_e2e_mount.so
echo
echo "The broker behaves. Accounts of a directory were not part of it."
