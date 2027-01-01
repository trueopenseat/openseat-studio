#!/bin/sh
# Runs a command with a Postgres server that exists only for it. Without a
# command it runs the tests that need one.
#
#   scripts/postgres-tests.sh [command...]
#
# The server is the one of the packages of the distribution (PG_BIN names
# another), keeps everything in a directory of its own, and is stopped at the
# end. It refuses to run as root, as Postgres does.
set -eu

if [ "$(id -u)" = 0 ]; then
    echo "run this as an ordinary account: Postgres does not start as root" >&2
    exit 1
fi
bin=${PG_BIN:-$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -n 1)}
if [ ! -x "$bin/initdb" ]; then
    echo "no Postgres server is installed; PG_BIN names the directory of initdb" >&2
    exit 1
fi

dir=$(mktemp -d)
stop() {
    "$bin/pg_ctl" -D "$dir/data" -m immediate -w stop >/dev/null 2>&1 || true
    rm -rf "$dir"
}
trap stop EXIT
trap 'exit 1' INT TERM

# An authority and a certificate for `localhost`, for the tests of TLS.
password=$(openssl rand -hex 16)
(
    umask 077
    cd "$dir"
    echo "$password" >password
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=test authority" \
        -keyout ca.key -out ca.pem
    openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout server.key -out server.csr
    echo "subjectAltName=DNS:localhost" >names
    openssl x509 -req -days 2 -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
        -extfile names -out server.pem
) >"$dir/openssl.log" 2>&1

# The socket is in a directory that only this account enters. The port asks
# for the password, because every account of the host reaches it.
"$bin/initdb" -D "$dir/data" -U studio --pwfile="$dir/password" --no-sync --encoding=UTF8 --locale=C \
    --auth-local=trust --auth-host=scram-sha-256 >"$dir/initdb.log"
port=$((20000 + $$ % 12000))
"$bin/pg_ctl" -D "$dir/data" -l "$dir/log" -w start -o "-p $port \
    -c listen_addresses=127.0.0.1 -c unix_socket_directories='$dir' \
    -c ssl=on -c ssl_cert_file='$dir/server.pem' -c ssl_key_file='$dir/server.key' \
    -c fsync=off -c max_connections=300" >/dev/null || { cat "$dir/log" >&2; exit 1; }
"$bin/postgres" --version

export OPENSEAT_TEST_POSTGRES_URL="postgres://studio@localhost:$port/postgres?host=$dir"
export OPENSEAT_TEST_POSTGRES_TLS_URL="postgres://studio:$password@localhost:$port/postgres"
export OPENSEAT_TEST_POSTGRES_CA="$dir/ca.pem"
export OPENSEAT_TEST_POSTGRES_REQUIRED=1
if [ $# -eq 0 ]; then
    cargo test -p openseat-studio-store
    cargo test -p openseat-studio-server --lib -- lifecycle::tests::database::
    cargo test -p openseat-studio-cli --test host -- postgres::
    set -- cargo test -p openseat-studio-cli --test several
fi
"$@"
