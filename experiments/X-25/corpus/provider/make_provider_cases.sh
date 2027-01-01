#!/bin/bash
# Lets a real provider, the SimpleSAMLphp of Ubuntu 24.04, answer the request
# of the corpus, and writes what it sent and its metadata.
#
# Usage, as root on a machine to throw away: make_provider_cases.sh ../hub/keys-test-only OUTDIR
# Needs the packages simplesamlphp, php-cli, php-xml, faketime, curl, openssl.
# It signs with the provider key of the Hub's samples and a clock that stands
# at their time. Everybody is signed in as the same test person.
set -euo pipefail
keys=$(realpath "$1")
out=$(realpath "$2")
own=$out/keys-test-only
mkdir -p "$own"
work=$(mktemp -d)
server=
# The whole group, because faketime starts the server as a child.
trap '[ -z "$server" ] || kill -- "-$server"; rm -rf "$work"' EXIT
mkdir -p "$work"/{config,metadata,log,tmp,sessions,www}
ln -s /usr/share/simplesamlphp/www "$work/www/simplesaml"

[ -f "$own/sp.key.pem" ] || openssl req -x509 -newkey rsa:2048 -nodes -days 10000 \
    -subj /CN=hub.example.test -keyout "$own/sp.key.pem" -out "$own/sp.crt.pem" 2>/dev/null

cat > "$work/config/config.php" <<PHP
<?php
\$config = [
    'baseurlpath' => 'https://idp.example.test/simplesaml/',
    'certdir' => '$keys/',
    'loggingdir' => '$work/log/',
    'datadir' => '$work/',
    'tempdir' => '$work/tmp',
    'metadatadir' => '$work/metadata',
    'secretsalt' => 'a salt for this test alone',
    'auth.adminpassword' => bin2hex(random_bytes(16)),
    'technicalcontact_email' => 'nobody@example.test',
    'timezone' => 'UTC',
    'logging.handler' => 'file',
    'enable.saml20-idp' => true,
    'module.enable' => ['exampleauth' => true, 'saml' => true, 'core' => true],
    'store.type' => 'phpsession',
    'session.phpsession.savepath' => '$work/sessions',
    'metadata.sources' => [['type' => 'flatfile']],
];
PHP
cat > "$work/config/authsources.php" <<'PHP'
<?php
$config = ['person' => [
    'exampleauth:StaticSource',
    'uid' => ['member-0042'],
    'displayName' => ['Member'],
    'groups' => ['staff', 'guests'],
]];
PHP
cat > "$work/metadata/saml20-idp-hosted.php" <<'PHP'
<?php
$metadata['https://idp.example.test/metadata'] = [
    'host' => '__DEFAULT__',
    'privatekey' => 'idp.key.pem',
    'certificate' => 'idp.crt.pem',
    'auth' => 'person',
    'authproc' => [1 => [
        'class' => 'saml:AttributeNameID',
        'attribute' => 'uid',
        'Format' => 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
    ]],
];
PHP
# provider ENCRYPT: what the provider knows about the Studio.
studio() {
    cat > "$work/metadata/saml20-sp-remote.php" <<PHP
<?php
\$metadata['https://hub.example.test/auth/saml/corp/metadata'] = [
    'AssertionConsumerService' => 'https://hub.example.test/auth/saml/corp/acs',
    'NameIDFormat' => 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
    'certData' => '$(grep -v -- ----- "$own/sp.crt.pem" | tr -d '\n')',
    'assertion.encryption' => $1,
];
PHP
}

! curl -s -o /dev/null http://127.0.0.1:8089/ || { echo "port 8089 is taken" >&2; exit 1; }
set -m # gives the server a group of its own
export SIMPLESAMLPHP_CONFIG_DIR=$work/config TZ=UTC
faketime -f '@2026-12-04 11:59:55' php -d display_errors=0 -d opcache.enable=0 \
    -S 127.0.0.1:8089 -t "$work/www" > "$work/log/server" 2>&1 &
server=$!
set +m
for _ in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:8089/ && break; sleep 0.1; done

request='<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req-7f3a9c2e5b1d4a68" Version="2.0" IssueInstant="2026-12-04T11:59:50Z" Destination="https://idp.example.test/simplesaml/saml2/idp/SSOService.php" AssertionConsumerServiceURL="https://hub.example.test/auth/saml/corp/acs" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>https://hub.example.test/auth/saml/corp/metadata</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" AllowCreate="true"/></samlp:AuthnRequest>'
deflated=$(printf '%s' "$request" |
    python3 -Ic 'import sys,zlib,base64; c=zlib.compressobj(9,8,-15); print(base64.b64encode(c.compress(sys.stdin.buffer.read())+c.flush()).decode())')

# answer FILE: signs in and keeps the document that the browser would post.
answer() {
    curl -sS -G --data-urlencode "SAMLRequest=$deflated" \
        http://127.0.0.1:8089/simplesaml/saml2/idp/SSOService.php > "$work/page"
    python3 -Ic 'import sys,re,base64,html
found = re.search(r"name=\"SAMLResponse\" value=\"([^\"]+)\"", sys.stdin.read())
if not found: sys.exit("the provider sent no answer")
sys.stdout.buffer.write(base64.b64decode(html.unescape(found[1])))' < "$work/page" > "$1" ||
        { head -c 3000 "$work/page"; cat "$work"/log/*; return 1; } >&2
}

studio false
answer "$out/r01-real-provider.xml"
studio true
answer "$out/r02-real-provider-encrypted.xml"
curl -sS "http://127.0.0.1:8089/simplesaml/saml2/idp/metadata.php?output=xml" > "$out/metadata.xml"
