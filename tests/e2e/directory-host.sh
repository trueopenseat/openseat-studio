# An OpenLDAP server on 127.0.0.5 with SSSD in front of it, for a throw-away
# host. Sourced by the scripts that need accounts of a directory. Every
# password is pw- and the name.
# shellcheck shell=bash

apt-get install -y -q --no-install-recommends \
    sssd-ldap sssd-tools libnss-sss libpam-sss slapd ldap-utils openssl >/dev/null

grep -q ldap.e2e.test /etc/hosts || echo '127.0.0.5 ldap.e2e.test' >>/etc/hosts
tls=/etc/ldap/e2e
if [ ! -d $tls ]; then
    mkdir -p $tls
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=e2e-ca -keyout $tls/ca.key -out $tls/ca.crt 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -subj /CN=ldap.e2e.test -keyout $tls/ldap.key -out $tls/ldap.csr 2>/dev/null
    printf 'subjectAltName=DNS:ldap.e2e.test\n' >$tls/ext
    openssl x509 -req -in $tls/ldap.csr -CA $tls/ca.crt -CAkey $tls/ca.key -CAcreateserial \
        -days 30 -extfile $tls/ext -out $tls/ldap.crt 2>/dev/null
    chown openldap $tls/ldap.key
    chmod 600 $tls/*.key
fi
# The AppArmor profile of the package does not know the place of the key.
if [ -f /etc/apparmor.d/usr.sbin.slapd ]; then
    grep -qs $tls /etc/apparmor.d/local/usr.sbin.slapd || echo "$tls/* r," >>/etc/apparmor.d/local/usr.sbin.slapd
    apparmor_parser -r /etc/apparmor.d/usr.sbin.slapd || true
fi

systemctl stop slapd || true
rm -rf /etc/ldap/slapd.d /var/lib/ldap/*
cat >/etc/ldap/slapd.conf <<CONF
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/nis.schema
include /etc/ldap/schema/inetorgperson.schema
modulepath /usr/lib/ldap
moduleload back_mdb
TLSCACertificateFile $tls/ca.crt
TLSCertificateFile $tls/ldap.crt
TLSCertificateKeyFile $tls/ldap.key
pidfile /run/slapd/slapd.pid
database mdb
suffix dc=test
rootdn cn=admin,dc=test
rootpw throwaway
directory /var/lib/ldap
access to attrs=userPassword by self write by anonymous auth by * none
access to * by * read
CONF
sed -i 's#^SLAPD_CONF=.*#SLAPD_CONF=/etc/ldap/slapd.conf#; s#^SLAPD_SERVICES=.*#SLAPD_SERVICES="ldaps://127.0.0.5:636/ ldapi:///"#' /etc/default/slapd

today=$(($(date +%s) / 86400))
# person NAME UID [LAST_CHANGE [EXPIRE [KIND]]], in days since 1970.
person() {
    printf '%s\n' "dn: uid=$1,ou=people,dc=test" "objectClass: inetOrgPerson" \
        "objectClass: posixAccount" "objectClass: shadowAccount" "cn: $1" "sn: $1" "uid: $1" \
        "uidNumber: $2" "gidNumber: 5600" "homeDirectory: /home/$1" "loginShell: /bin/bash" \
        "userPassword: $(slappasswd -s "pw-$1")" "shadowLastChange: ${3:-$today}" "shadowMax: 90"
    [ -z "${4:-}" ] || echo "shadowExpire: $4"
    [ -z "${5:-}" ] || echo "employeeType: $5"
    echo
}
{
    printf 'dn: dc=test\nobjectClass: dcObject\nobjectClass: organization\no: test\ndc: test\n\n'
    for ou in people groups; do
        printf 'dn: ou=%s,dc=test\nobjectClass: organizationalUnit\nou: %s\n\n' $ou $ou
    done
    person e2e-dir 5500
    person e2e-dirold 5501 $((today - 200))
    person e2e-direxpired 5502 "$today" 1
    person e2e-dirdisabled 5503 "$today" "" disabled
    person e2e-dirhigh 200123
    person e2e-dirroot 0
    person e2e-dirsystem 500
    printf 'dn: cn=%s,ou=groups,dc=test\nobjectClass: posixGroup\ncn: %s\ngidNumber: %s\n\n' \
        e2e-dirs e2e-dirs 5600
    printf 'dn: cn=%s,ou=groups,dc=test\nobjectClass: posixGroup\ncn: %s\ngidNumber: %s\nmemberUid: e2e-dir\n\n' \
        e2e-dir-team e2e-dir-team 5601
} >/root/e2e.ldif
slapadd -f /etc/ldap/slapd.conf -l /root/e2e.ldif
chown -R openldap:openldap /var/lib/ldap
chown root:openldap /etc/ldap/slapd.conf
chmod 640 /etc/ldap/slapd.conf
systemctl start slapd

# The rules that judge an account: its end, and a mark of ours for a disabled
# one. Without `ldap_access_order` SSSD refuses nobody.
cat >/etc/sssd/sssd.conf <<CONF
[sssd]
services = nss, pam
domains = test
[nss]
[pam]
[domain/test]
id_provider = ldap
auth_provider = ldap
access_provider = ldap
ldap_access_order = filter, expire
ldap_access_filter = (!(employeeType=disabled))
ldap_account_expire_policy = shadow
ldap_pwd_policy = shadow
chpass_provider = none
ldap_uri = ldaps://ldap.e2e.test
ldap_search_base = dc=test
ldap_tls_cacert = $tls/ca.crt
ldap_tls_reqcert = demand
case_sensitive = false
cache_credentials = false
CONF
chmod 600 /etc/sssd/sssd.conf
sed -i 's/^passwd:.*/passwd: files sss systemd/; s/^group:.*/group: files sss systemd/' /etc/nsswitch.conf
# sssd.conf names its responders, so their socket units only fail.
systemctl mask sssd-nss.socket sssd-pam.socket sssd-pam-priv.socket >/dev/null 2>&1 || true

# SSSD anew, with nothing in its caches.
sssd_anew() {
    systemctl stop sssd
    rm -rf /var/lib/sss/db/* /var/lib/sss/mc/*
    systemctl start sssd
}
directory_away() { systemctl stop slapd; }
directory_back() {
    systemctl start slapd
    sssd_anew
    for _ in $(seq 60); do
        if getent passwd e2e-dir >/dev/null; then return; fi
        sleep 1
    done
    fail "SSSD does not find the directory"
}
# change NAME LDIF_LINE...: changes an entry, and SSSD forgets it.
change() {
    local name=$1; shift
    { echo "dn: uid=$name,ou=people,dc=test"; echo "changetype: modify"; printf '%s\n' "$@"; } |
        ldapmodify -H ldapi:/// -x -D cn=admin,dc=test -w throwaway >/dev/null
    sss_cache -E
}
directory_back
