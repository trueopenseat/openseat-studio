#!/usr/bin/env bash
# The installed server in its unit: the parts of AT-DEPL-01-1, -3, -4 and -6
# that need no session and no user.
#
# usage: server.sh NEW_DIR
#   The package has to be installed, and NEW_DIR has a newer one. See lib.sh
#   for the host.
. "$(dirname "$0")/lib.sh"

[ $# = 1 ] || fail "usage: server.sh NEW_DIR"
new=$(realpath "$1"/openseat-studio_*.deb)
service=openseat-studio.service
config=/etc/openseat-studio/studio.toml
agent=/run/openseat-studio/agent/agent.sock
keys=/etc/openseat-studio/keys
work=$(mktemp -d)
cp -p $config "$work/studio.toml"

# status PORT PATH: of a request for the host of the Studio.
status() {
    curl -s -o /dev/null -w '%{http_code}' --noproxy '*' --max-time 20 \
        --resolve "studio.example.com:$1:127.0.0.1" "http://studio.example.com:$1$2" || true
}
# Waits until the server answers.
ready() {
    local _
    for _ in $(seq 60); do
        [ "$(status "$1" /)" = 000 ] || return 0
        sleep 1
    done
    journalctl -u $service -n 30 -o cat >&2
    ss -Hltnp "sport = :$1" >&2
    fail "the server does not answer on port $1"
}
journal() { journalctl -u $service --since "$since" -o cat; }

step "before the configuration"
is "the server" inactive "$(prop $service ActiveState)"
if found=$(as $account openseat-studio check 2>&1); then fail "check finds nothing"; fi
has "check" server.host "$found"
has "check" content.domain "$found"
is "what check left behind" "" "$(ls -A /var/lib/openseat-studio /etc/openseat-studio/keys | grep -v : | xargs)"

step "the first start"
cat >$config <<'TOML'
[server]
host = "studio.example.com"
[content]
domain = "content.example.org"
TOML
since=$(date '+%F %T')
systemctl start $service
ready 8490
main=$(prop $service MainPID)
uid=$(id -u $account)
is "its rights" "$uid 0000000000000400 1" \
    "$(awk '/^(Uid|CapEff|NoNewPrivs):/ { print $2 }' "/proc/$main/status" | xargs)"
# AT-DEPL-01-1: the first start makes the keys.
is "the keys" "secret-1.key signing.key" "$(ls -A $keys | xargs)"
for file in $keys/*; do mode "$file" "600 $account:$account"; done
made=$(sha256sum $keys/*)
is "what others may do with its files" "" \
    "$(find /etc/openseat-studio/keys /var/lib/openseat-studio -mindepth 1 -perm /077)"
mode /var/lib/openseat-studio/studio.db "600 $account:$account"
mode $agent "666 $account:$account"
is "the agent directory" agent.sock "$(ls -A /run/openseat-studio/agent)"

step "a second server beside it"
sed 's/^\[server\]/&\nlisten = "127.0.0.1:18490"/' $config >"$work/second.toml"
chmod 755 "$work"
chmod 644 "$work/second.toml"
inode=$(stat -c %i $agent)
if found=$(as $account timeout 60 openseat-studio serve --config "$work/second.toml" 2>&1); then
    fail "it ran"
elif [ $? = 124 ]; then
    fail "it waits: $found"
fi
echo "it says: $found"
is "the agent socket" "$inode" "$(stat -c %i $agent)"
is "the keys" "$made" "$(sha256sum $keys/*)"
is "the first server" "$main" "$(prop $service MainPID)"
[ "$(status 8490 /)" != 000 ] || fail "the first server is gone"

step "a crash leaves a dead socket behind, and no core dump"
keep_cores
kill -ABRT "$main"
sleep 3
ready 8490
[ "$main" != "$(prop $service MainPID)" ] || fail "it did not start again"
is "core dumps with the keys" "" "$(cores)"
forget_cores
# A lease that is still held may delay it.
for _ in $(seq 60); do
    [ "$(stat -c %i $agent 2>/dev/null)" = "$inode" ] || break
    sleep 1
done
[ -S $agent ] && [ "$(stat -c %i $agent)" != "$inode" ] || fail "the dead socket is still there"

step "an upgrade restarts it"
main=$(prop $service MainPID)
dpkg --force-confold -i "$new" >"$work/log" 2>&1 || fail "$(cat "$work/log")"
ready 8490
[ "$main" != "$(prop $service MainPID)" ] || fail "the old server still runs"
is "the keys" "$made" "$(sha256sum $keys/*)"

step "a key is missing"
since=$(date '+%F %T')
mv $keys/signing.key "$work/signing.key"
if found=$(as $account openseat-studio check 2>&1); then fail "check finds nothing"; fi
has "check" "has no signing.key" "$found"
systemctl restart $service || true
sleep 30
is "the server" failed "$(prop $service ActiveState)"
has "the journal" "has no signing.key" "$(journal)"
is "the keys" secret-1.key "$(ls -A $keys)"
mv "$work/signing.key" $keys/signing.key
systemctl reset-failed $service
systemctl start $service
ready 8490
is "the keys" "$made" "$(sha256sum $keys/*)"

step "a port below 1024"
# Another program of the host may hold one. The server never listened on any of
# them before, so what is there now is not its own.
systemctl stop $service
is "listeners of the stopped server" "" "$(ss -Hltnp | grep openseat || true)"
port=
for try in 443 444 445 446; do
    if python3 -c 'import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(sys.argv[1])))
s.listen()' $try; then
        port=$try
        break
    fi
    echo "port $try is in use: $(ss -Htanp "sport = :$try")"
done
[ -n "$port" ] || fail "no free port"
sed -i "s/^\[server\]/&\nlisten = \"0.0.0.0:$port\"\npublic_port = $port/" $config
systemctl start $service
ready "$port"
is "its listeners" 1 "$(ss -Hltnp "sport = :$port" | grep -c "pid=$(prop $service MainPID),")"

step "a file that it cannot use"
since=$(date '+%F %T')
echo 'no_such_key = 1' >>$config
systemctl restart $service || true
sleep 30
is "the server" failed "$(prop $service ActiveState)"
has "the journal" no_such_key "$(journal)"
systemctl reset-failed $service

cp -p "$work/studio.toml" $config
rm -rf "$work"
echo
echo "The server behaves. No user signed in and no session was started."
