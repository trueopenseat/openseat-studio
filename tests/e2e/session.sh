#!/usr/bin/env bash
# The whole way on one host, with nothing simulated: the installed packages,
# two persons with accounts of the host, `check`, the sign-in, a terminal and
# an editor over HTTPS and WebSocket, `ssh`, `scp` and `sftp`, stop, resume,
# delete, a restart of the server and the end of the helper in between, and
# shared ports. One of the persons lingers. AT-LNCH-03-3, -03-6, -03-8, AT-SSHX-01-1, -01-3, -01-5, -01-7,
# -01-18, -02-1 to -02-3, and AT-PORT-07-9 and -07-11.
#
# usage: session.sh PRODUCTS [BASE]
#   PRODUCTS is a directory with the program `ttyd` and the unpacked release
#   of code-server as `code-server`. With `julia-env`, a directory that has
#   `bin/julia` with Pluto, the notebooks are real. The package has to be installed, on a
#   host without users of the Studio. See lib.sh for the host.
#   It needs the packages tmux, dnsmasq-base, openssl, ca-certificates and
#   openssh-client, and python3.
#   With BASE every session runs in a container instead. BASE is the image of
#   containers-host.sh, which has to have run. An image with the products and
#   JupyterLab is made from it. AT-LNCH-04-1, -04-7, AT-IDEN-05-1, -05-3 and
#   AT-PRXY-04-2.
#   With KEEP=yes the server, the persons and their sessions stay, for a
#   browser, and with KEEP=persons all but the sessions. SLOW=yes is for a
#   machine that is emulated.
. "$(dirname "$0")/lib.sh"

[ "${OPENSEAT_STUDIO_CHANGE_THIS_HOST:-}" = yes ] ||
    fail 'refused: this changes the machine. Set OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes on one that is thrown away'
[ $# = 1 ] || [ $# = 2 ] || fail "usage: session.sh PRODUCTS [BASE]"
products=$(realpath "$1") from=${2:-}
base=host kind=systemd types='"terminal", "code-server", "pluto"' more=
service=openseat-studio.service
config=/etc/openseat-studio/studio.toml
tls=/etc/openseat-studio/tls
[ ! -e /var/lib/openseat-studio/studio.db ] || fail "the Studio of this host was used before"

step "the products"
if [ -n "$from" ]; then
    base=${from%:*}-products:1 kind=container types='"terminal", "code-server", "jupyterlab"'
    # The first start of a person brings the image, which takes long on an
    # emulated machine.
    more='start_timeout = "40m"'
    # An earlier run on this machine can have made it.
    if ! curl -fsS "http://${base%%/*}/v2/studio-test-products/tags/list" 2>/dev/null | grep -q '"1"'; then
    work=$(mktemp -d /var/tmp/products.XXXX)
    cp -r "$products/ttyd" "$products/code-server" "$work/"
    chmod -R u=rwX,go=rX "$work/code-server"
    cat >"$work/Containerfile" <<IMAGE
FROM $from
USER root
RUN apt-get update -q && apt-get install -y -q --no-install-recommends tmux python3-venv ca-certificates && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/jupyter && /opt/jupyter/bin/pip install -q --cert /host-ca.pem --no-cache-dir jupyterlab==4.7.0 jupyter_server==2.21.2 && ln -s /opt/jupyter/bin/jupyter* /usr/local/bin/
COPY --chmod=755 ttyd /usr/local/bin/ttyd
COPY code-server /opt/code-server
RUN ln -s /opt/code-server/bin/code-server /usr/local/bin/code-server
USER www-data
IMAGE
    root=(podman --root "$work/store" --runroot "$work/run" --storage-driver overlay)
    # What this host trusts, so that a proxy of the site does no harm.
    "${root[@]}" build -q --network=host -v /etc/ssl/certs/ca-certificates.crt:/host-ca.pem:ro \
        -t "$base" "$work" >/dev/null
    "${root[@]}" push -q "$base"
    "${root[@]}" rmi -af >/dev/null
    rm -rf "$work"
    fi
else
command -v tmux >/dev/null || fail "there is no tmux"
install -m 755 "$products/ttyd" /usr/local/bin/ttyd
rm -rf /opt/code-server
cp -r "$products/code-server" /opt/code-server
chown -R root:root /opt/code-server
chmod -R u=rwX,go=rX /opt/code-server
ln -sf /opt/code-server/bin/code-server /usr/local/bin/code-server
fi

if [ -n "$from" ]; then
    :
elif [ -d "$products/julia-env" ]; then
    # Its packages are below it, so it stays where it is. It can be a link.
    ln -sf "$(realpath "$products/julia-env")/bin/julia" /usr/local/bin/julia
else
    rm -f /usr/local/bin/julia
    install -m 755 "$here/julia" /usr/local/bin/julia
fi

step "the accounts"
for name in studio-ana studio-ben; do
    id $name >/dev/null 2>&1 || useradd --create-home --shell /bin/bash $name
done
# Has nothing but the computer of ana, as far as this test goes.
id studio-laptop >/dev/null 2>&1 || useradd --create-home --shell /bin/bash studio-laptop
for name in studio-canary-a studio-canary-b; do
    id $name >/dev/null 2>&1 || useradd --create-home --shell /bin/bash $name
done
if [ -n "$from" ]; then
    "$here/containers-host.sh" studio-ana studio-ben studio-canary-a studio-canary-b
fi

# A server of Ubuntu has it.
command -v pkcheck >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -q polkitd >/dev/null 2>&1

step "names that lead to this host"
command -v dnsmasq >/dev/null || fail "there is no dnsmasq (package dnsmasq-base)"
systemctl reset-failed studio-e2e-dns.service 2>/dev/null || true
systemctl stop studio-e2e-dns.service 2>/dev/null || true
systemd-run -q --unit=studio-e2e-dns dnsmasq --keep-in-foreground --conf-file=/dev/null --user=root \
    --port=5353 --listen-address=127.0.0.1 --bind-interfaces --no-resolv --no-hosts \
    --address=/studio.example.com/127.0.0.1 --address=/content.example.org/127.0.0.1
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNS=127.0.0.1:5353\nDomains=~example.com ~example.org\n' \
    >/etc/systemd/resolved.conf.d/studio-e2e.conf
systemctl restart systemd-resolved.service
# dnsmasq may not listen yet, and resolved remembers a server that was away.
for _ in $(seq 30); do
    found=$(getent ahostsv4 any.content.example.org || true)
    [ -z "$found" ] || break
    sleep 1
    resolvectl flush-caches
    resolvectl reset-server-features
done
has "the name" 127.0.0.1 "$found"

step "certificates of an authority for this test"
mkdir -p $tls
make() {
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$1" \
        -keyout "$tls/$1.key" -out "$tls/$1.csr"
    openssl x509 -req -in "$tls/$1.csr" -CA $tls/ca.pem -CAkey $tls/ca.key -days 90 \
        -extfile <(printf 'subjectAltName=%s' "$2") -out "$tls/$1.pem"
} 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 90 \
    -subj "/CN=the tests" -keyout $tls/ca.key -out $tls/ca.pem 2>/dev/null
# The command line trusts what the computer trusts.
install -m 644 $tls/ca.pem /usr/local/share/ca-certificates/studio-e2e.crt
update-ca-certificates >/dev/null 2>&1
make studio 'DNS:studio.example.com'
make content 'DNS:*.content.example.org'
chown $account $tls/studio.key $tls/content.key
chmod 600 $tls/*.key

step "the configuration"
if [ -n "$from" ]; then
    # A session starts from an image by its digest, and only from a listed one.
    digest=$(curl -fsSI -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
        -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
        "http://${base%%/*}/v2/studio-test-products/manifests/1" |
        tr -d '\r' | sed -n 's/^docker-content-digest: //Ip')
    has "the digest of the image" sha256: "$digest"
    base=${base%:*}
    printf '[[artefacts]]\nkind = "image"\nartefact = "%s"\ndigest = "%s"\n' "$base" "$digest" \
        >/etc/openseat-studio/artefacts.toml
    base=$base@$digest
fi
cat >$config <<TOML
[server]
host = "studio.example.com"
tls_cert = "$tls/studio.pem"
tls_key_file = "$tls/studio.key"

[content]
domain = "content.example.org"
tls_cert = "$tls/content.pem"
tls_key_file = "$tls/content.key"

[session_types]
enabled = [$types]

[lifecycle]
max_active_per_user = 4

[sharing]
default_ceiling = "public_link"

[[profiles]]
name = "small"
# code-server gives its own second process ten seconds to start, and an
# emulated machine needs both processors for that.
cpu = "2"
memory = "1GiB"
processes = 512

[[presets]]
name = "standard"
title = "Standard"
base = "$base"
session_types = [$types]
resource_profiles = ["small"]

[[presets]]
name = "brief"
base = "$base"
session_types = ["terminal"]
resource_profiles = ["small"]
idle_timeout = "1m"

[[identity.mapping]]
method = "local"
subject = "ana"
account = "studio-ana"

[[identity.mapping]]
method = "local"
subject = "ben"
account = "studio-ben"

[[backends]]
name = "host"
kind = "$kind"
default = true
canary_user_a = "studio-canary-a"
canary_user_b = "studio-canary-b"
$more
TOML
systemctl start $service
for _ in $(seq 60); do
    if curl -s -o /dev/null --noproxy '*' --cacert $tls/ca.pem https://studio.example.com:8490/; then
        break
    fi
    sleep 1
done

step "check, with the canary"
for _ in 1 2 3 4 5; do
    if found=$(as $account openseat-studio check --probe-external 2>&1); then break; fi
    if [ -n "$from" ]; then
        # The first command of Podman for a person takes longest.
        [ "${SLOW:-}" != yes ] || break
        case "$found" in *"did not finish in time"*) continue ;; *) break ;; esac
    fi
    # On a slow machine a product does not say its version in time.
    has "check" "is still being read" "$found"
    [ "$(grep -c 'PROBLEM:\|NOT ATTEMPTED:' <<<"$found")" = 1 ] || fail "$found"
done
echo "$found"
# The account that runs the jobs of a hosted runner lingers already.
if [ -n "${SUDO_USER:-}" ] && [ -e "/var/lib/systemd/linger/$SUDO_USER" ]; then
    has "check" "host lingering of $SUDO_USER: on" "$found"
    ! grep -E "host lingering: (a program|whether)" <<<"$found" || fail "a person can switch lingering on"
else
    has "check" "host lingering: off, and refused to the persons" "$found"
fi
if [ -z "$from" ]; then
    has "check" "result: ready" "$found"
else
    # Nothing looks into an image yet, and check says so.
    has "check" "preset images: $base" "$found"
    # An emulated machine has SLOW=yes: there some answers come too late.
    [ "${SLOW:-}" = yes ] ||
        is "what check finds" 2 "$(grep -c 'PROBLEM:\|NOT ATTEMPTED:' <<<"$found")"
fi

step "the persons"
ana=$(as $account openseat-studio --json user add ana)
ben=$(as $account openseat-studio --json user add ben)

# A person can linger before the Studio comes, and by the will of root. It
# changes nothing for the sessions, and `check` says it.
loginctl enable-linger studio-ben
linger=$(as $account openseat-studio check 2>&1 || true)
has "check" "studio-ben" "$(grep "host lingering of" <<<"$linger")"

step "the way"
since=$(date '+%F %T')
if ! ANA=$ana BEN=$ben KIND=$kind python3 -I "$here/session.py" $tls/ca.pem; then
    journalctl -u $service -u openseat-studio-helper.service --since "$since" -o cat -n 80 >&2
    fail "the way"
fi

# The servers of these are on the loopback of the host, which a container
# does not share.
if [ -z "$from" ]; then
    step "the ports"
    since=$(date '+%F %T')
    if ! KIND=$kind python3 -I "$here/ports.py" $tls/ca.pem; then
        journalctl -u $service -u 'openseat-studio-s-*' --since "$since" -o cat -n 80 >&2
        fail "the ports"
    fi
fi
[ -z "${KEEP:-}" ] || exit 0

# homes.sh has the removal itself. Here the account of the home comes from a
# session that ran.
step "a person who leaves"
as $account openseat-studio user delete ben --yes
report=$(as $account openseat-studio --json storage cleanup --dry-run)
digest=$(BEN=$(id -u studio-ben) python3 -c '
import json, os, sys
report = json.load(sys.stdin)
# Of sessions in containers the storage of the person stays too, as a row of
# its own, and both are one entry.
rows = report["report"]["candidates"]
assert len({row["user"] for row in rows}) == 1, rows
[one] = [row for row in rows if row["class"] == "single_host_home"]
assert (one["uid"], one["object"], one["action"]) == (int(os.environ["BEN"]), "/home/studio-ben", "not_yet"), one
assert one["last_session"]["ended_at"], one
print(report["digest"])' <<<"$report")
gone=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["report"]["candidates"][0]["user"])' <<<"$report")
as $account openseat-studio storage cleanup --dismiss "$gone" --backend host --confirm "$digest"
[ -d /home/studio-ben ] || fail "the home is gone"

step "nothing is left"
# A helper that is killed leaves the units of its questions to Podman, and the
# next one takes them away after ten minutes. Those of the helper that runs
# now are its own fault, so they stay in the list. The name has the time.
since=$(date -d "$(systemctl show -P ExecMainStartTimestamp openseat-studio-helper.service)" +%s%3N)
for unit in $(systemctl list-units --all --plain --no-legend 'openseat-studio-q-*' | cut -d' ' -f1); do
    made=${unit#openseat-studio-q-}
    made=${made:0:8}${made:9:4}
    [ $((16#$made)) -ge "$since" ] || systemctl stop "$unit"
done
is "the units" "" "$(systemctl list-units --all --plain --no-legend 'openseat-studio-[scqj]-*')"
is "the directories" "" "$(ls /run/openseat-studio/s /run/openseat-studio/canary | grep -v : | xargs)"
is "failed units" "" "$(systemctl list-units --failed --plain --no-legend 'openseat-studio*')"
echo
echo "A person signs in, works, comes back and leaves, and nobody else gets in."
