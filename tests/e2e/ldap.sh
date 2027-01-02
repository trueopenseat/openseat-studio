#!/usr/bin/env bash
# The sign-in by LDAP (SIGN-07, AT-AUTH-06) and the experiment X-26 against a
# real OpenLDAP. It runs servers of its own on ports of 127.0.0.1, with their
# files in a directory of its own, and touches no service of the host.
#
# usage: ldap.sh
#   Needs slapd, ldap-utils, openssl and cargo. Every password is pw- and the
#   name, and protects nothing.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d)
base=dc=example,dc=com
servers=()
finish() {
    [ ${#servers[@]} = 0 ] || kill "${servers[@]}" 2>/dev/null || true
    wait || true
    [ -n "${KEEP:-}" ] && echo "kept: $dir" || rm -rf "$dir"
}
trap finish EXIT

# The AppArmor profile of the package knows the program by its path and would
# keep it from this directory.
cp "$(command -v slapd || echo /usr/sbin/slapd)" "$dir/slapd"

# ca NAME, and cert NAME CA HOST [option of openssl x509]...
ca() {
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$1" \
        -keyout "$dir/$1.key" -out "$dir/$1.crt" 2>/dev/null
}
cert() {
    local name=$1 ca=$2 host=$3
    shift 3
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$host" -keyout "$dir/$name.key" \
        -out "$dir/$name.csr" 2>/dev/null
    printf 'subjectAltName=DNS:%s\n' "$host" >"$dir/$name.ext"
    openssl x509 -req -in "$dir/$name.csr" -CA "$dir/$ca.crt" -CAkey "$dir/$ca.key" \
        -CAcreateserial -extfile "$dir/$name.ext" -out "$dir/$name.crt" "$@" 2>/dev/null
}
ca ca
ca other-ca
cert good ca localhost -days 30
cert untrusted other-ca localhost -days 30
cert name ca elsewhere.example.com -days 30
# `x509` makes no certificate of the past with `-days` everywhere, so the
# clock of the check is what is moved: one day in the year 2020.
printf '[ca]\ndefault_ca=c\n[c]\ndatabase=%s/index\nserial=%s/serial\nnew_certs_dir=%s\ndefault_md=sha256\npolicy=p\n[p]\ncommonName=supplied\n' \
    "$dir" "$dir" "$dir" >"$dir/ca.cnf"
: >"$dir/index"
echo 77 >"$dir/serial"
cert expired ca localhost -days 30
openssl ca -batch -config "$dir/ca.cnf" -cert "$dir/ca.crt" -keyfile "$dir/ca.key" \
    -in "$dir/expired.csr" -extfile "$dir/expired.ext" -out "$dir/expired.pem" -notext \
    -startdate 20200101000000Z -enddate 20200102000000Z 2>/dev/null
mv "$dir/expired.pem" "$dir/expired.crt"

# server NAME URLS: a directory with the certificate of that name.
server() {
    mkdir "$dir/$1.db"
    cat >"$dir/$1.conf" <<CONF
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/nis.schema
include /etc/ldap/schema/inetorgperson.schema
modulepath /usr/lib/ldap
moduleload back_mdb
moduleload memberof
moduleload ppolicy
TLSCertificateFile $dir/$1.crt
TLSCertificateKeyFile $dir/$1.key
# What the empty password is guarded against: many servers say yes to it.
allow bind_anon_dn
# A search without pages stops at 100 entries.
sizelimit 100
database mdb
suffix $base
rootdn cn=admin,$base
rootpw throwaway
directory $dir/$1.db
limits * size.soft=100 size.hard=100 size.prtotal=unlimited
overlay memberof
memberof-group-oc groupOfNames
overlay ppolicy
ppolicy_default cn=default,$base
access to attrs=userPassword by anonymous auth by * none
# The account "least" may search the people and may not read their base.
access to dn.exact=ou=people,$base by dn.exact=cn=least,$base search by dn.exact=cn=studio,$base read by * none
access to dn.children=ou=people,$base by dn.exact=cn=least,$base read by dn.exact=cn=studio,$base read by self read by * none
access to * by dn.exact=cn=studio,$base read by self read by * none
CONF
    [ "$1" != good ] || "$dir/slapd" -T add -f "$dir/good.conf" -l "$dir/people.ldif"
    "$dir/slapd" -d 256 -f "$dir/$1.conf" -h "$2" 2>"$dir/$1.log" &
    servers+=($!)
}

# person NAME PASSWORD [LINE]...
person() {
    local name=$1 password=$2
    shift 2
    printf '%s\n' "dn: uid=$name,ou=people,$base" "objectClass: inetOrgPerson" \
        "objectClass: posixAccount" "cn: $name" "sn: $name" "uid: $name" "uidNumber: 5001" \
        "gidNumber: 5002" "homeDirectory: /home/$name"
    [ -z "$password" ] || echo "userPassword: $(slappasswd -s "$password")"
    [ $# = 0 ] || printf '%s\n' "$@"
    echo
}
{
    printf 'dn: %s\nobjectClass: dcObject\nobjectClass: organization\no: test\ndc: example\n\n' $base
    for ou in people moved groups; do
        printf 'dn: ou=%s,%s\nobjectClass: organizationalUnit\nou: %s\n\n' $ou $base $ou
    done
    printf '%s\n' "dn: cn=default,$base" "objectClass: device" "objectClass: pwdPolicy" \
        "cn: default" "pwdAttribute: userPassword" "pwdMaxAge: 8640000" "pwdLockout: TRUE" \
        "pwdMustChange: TRUE" ""
    for account in studio least; do
        printf '%s\n' "dn: cn=$account,$base" "objectClass: device" \
            "objectClass: simpleSecurityObject" "cn: $account" \
            "userPassword: $(slappasswd -s pw-studio)" ""
    done
    # Groups that another server has.
    printf '%s\n' "dn: ou=elsewhere,$base" "objectClass: referral" \
        "objectClass: extensibleObject" "ou: elsewhere" \
        "ref: ldap://127.0.0.1:1/ou=groups,$base" ""
    person ana pw-ana "entryUUID: 3f2a9c1e-7d54-4b0a-9a31-5c8e2d6b1f07"
    person bob pw-bob
    person nopass ""
    person expired pw-expired "pwdChangedTime: 20200101000000Z"
    person locked pw-locked "pwdAccountLockedTime: 000001010000Z"
    person change pw-change "pwdReset: TRUE"
    # An a with two dots, as one character.
    person unicode "$(printf 'pw-\303\244')"
    # A second name, with an accent, so that two names lead to one entry. LDIF
    # wants it in base64.
    person jose pw-jose "uid:: $(printf 'jos\303\251' | base64)"
    person twin pw-twin
    person twin pw-twin | sed 's/,ou=people,/,ou=moved,/'
    printf '%s\n' "dn: uid=away,ou=people,$base" "objectClass: referral" \
        "objectClass: extensibleObject" "uid: away" \
        "ref: ldap://127.0.0.1:1/uid=away,$base" ""
} >"$dir/people.ldif"
printf 'pw-studio\n' >"$dir/password"
chmod 600 "$dir/password"

server good "ldap://localhost:3890/ ldaps://localhost:6360/"
server untrusted "ldap://localhost:3891/ ldaps://localhost:6361/"
server expired "ldap://localhost:3892/ ldaps://localhost:6362/"
server name "ldap://localhost:3893/ ldaps://localhost:6363/"
for _ in $(seq 100); do
    ldapsearch -x -H ldap://localhost:3890 -b '' -s base >/dev/null 2>&1 && break
    sleep 0.1
done

# The overlay writes memberOf only for groups that are added while it runs.
{
    for number in $(seq -w 1 130); do
        printf '%s\n' "dn: cn=group-$number,ou=groups,$base" "objectClass: groupOfNames" \
            "cn: group-$number" "member: uid=bob,ou=people,$base" ""
    done
    printf '%s\n' "dn: cn=staff,ou=groups,$base" "objectClass: groupOfNames" "cn: staff" \
        "member: uid=ana,ou=people,$base" ""
    # A group of a group, which memberOf does not tell of a person.
    printf '%s\n' "dn: cn=all,ou=groups,$base" "objectClass: groupOfNames" "cn: all" \
        "member: cn=staff,ou=groups,$base" ""
} | ldapadd -x -H ldap://localhost:3890 -D "cn=admin,$base" -w throwaway >/dev/null

echo "== $("$dir/slapd" -VV 2>&1 | head -1)"
echo "== what this server says to a name with an empty password"
ldapwhoami -x -H ldap://localhost:3890 -D "uid=ana,ou=people,$base" -w '' 2>&1 || true

export OPENSEAT_STUDIO_TEST_LDAP=$dir
cd "$here/../.."
wrong=0
cargo test -p openseat-studio-auth --lib -- --ignored --nocapture --test-threads 1 ldap::real || wrong=1
cargo test -p openseat-studio-server --test ldap -- --ignored --test-threads 1 || wrong=1
exit $wrong
