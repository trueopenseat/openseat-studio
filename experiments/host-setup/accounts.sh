#!/bin/bash
# Runs in the test host. Creates the test accounts, a small OpenLDAP
# directory behind TLS, SSSD, an NFS export with root_squash, and the
# Studio's directories. Every password is a throw-away of this machine.
set -eu
export DEBIAN_FRONTEND=noninteractive
command -v slapd >/dev/null || PATH=$PATH:/usr/sbin
dpkg -s sssd-ldap slapd nfs-kernel-server tmux nftables >/dev/null 2>&1 ||
  { apt-get update -q; apt-get install -y -q --no-install-recommends tmux sssd-ldap sssd-tools libnss-sss libpam-sss slapd ldap-utils nfs-kernel-server nftables strace acl; }

for g in studio-g1 studio-g2 studio-g3 docs; do getent group $g >/dev/null || groupadd $g; done
for u in studio-test-1 studio-test-2 studio-test-3 studio-test-exp studio-test-lock; do
  id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u
  echo "$u:pw-$u" | chpasswd
done
usermod -aG studio-g1,studio-g2,studio-g3 studio-test-1
chage -d 0 studio-test-2; chage -E 1 studio-test-exp; usermod -L studio-test-lock
id openseat-studio >/dev/null 2>&1 || useradd -r -d /var/lib/openseat-studio -s /usr/sbin/nologin openseat-studio

install -d -m 0711 /run/openseat-studio /run/openseat-studio/s /run/openseat-studio/canary
install -d -m 0711 -o openseat-studio /run/openseat-studio/agent
install -d /usr/lib/openseat-studio

# Directory on its own loopback address, so that it can be cut off alone.
grep -q ldap.test /etc/hosts || echo '127.0.0.5 ldap.test' >>/etc/hosts
if [ ! -f /etc/ldap/tls/ldap.crt ]; then
  mkdir -p /etc/ldap/tls; cd /etc/ldap/tls
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=testhost-ca -keyout ca.key -out ca.crt 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj /CN=ldap.test -keyout ldap.key -out ldap.csr 2>/dev/null
  printf 'subjectAltName=DNS:ldap.test\n' >ext
  openssl x509 -req -in ldap.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile ext -out ldap.crt 2>/dev/null
  chown openldap ldap.key; chmod 600 ldap.key ca.key
fi
# The profile of the package does not cover this key path.
if [ -f /etc/apparmor.d/usr.sbin.slapd ] && [ ! -e /etc/apparmor.d/local/usr.sbin.slapd.done ]; then
  echo '/etc/ldap/tls/* r,' >>/etc/apparmor.d/local/usr.sbin.slapd; touch /etc/apparmor.d/local/usr.sbin.slapd.done
  apparmor_parser -r /etc/apparmor.d/usr.sbin.slapd || true
fi
systemctl stop slapd || true
rm -rf /etc/ldap/slapd.d /var/lib/ldap/*
cat >/etc/ldap/slapd.conf <<'S'
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/nis.schema
include /etc/ldap/schema/inetorgperson.schema
modulepath /usr/lib/ldap
moduleload back_mdb
TLSCACertificateFile /etc/ldap/tls/ca.crt
TLSCertificateFile /etc/ldap/tls/ldap.crt
TLSCertificateKeyFile /etc/ldap/tls/ldap.key
pidfile /run/slapd/slapd.pid
database mdb
suffix dc=test
rootdn cn=admin,dc=test
rootpw throwaway
directory /var/lib/ldap
access to attrs=userPassword by self write by anonymous auth by * none
access to * by * read
S
sed -i 's#^SLAPD_CONF=.*#SLAPD_CONF=/etc/ldap/slapd.conf#; s#^SLAPD_SERVICES=.*#SLAPD_SERVICES="ldaps://127.0.0.5:636/ ldapi:///"#' /etc/default/slapd
{
  printf 'dn: dc=test\nobjectClass: dcObject\nobjectClass: organization\no: test\ndc: test\n\n'
  for ou in people groups; do printf 'dn: ou=%s,dc=test\nobjectClass: organizationalUnit\nou: %s\n\n' $ou $ou; done
  person() { # name uid lastchange max expire
    printf 'dn: uid=%s,ou=people,dc=test\nobjectClass: inetOrgPerson\nobjectClass: posixAccount\nobjectClass: shadowAccount\ncn: %s\nsn: %s\nuid: %s\nuidNumber: %s\ngidNumber: 1500\nhomeDirectory: /srv/homes/%s\nloginShell: /bin/bash\nuserPassword: %s\nshadowLastChange: %s\nshadowMax: %s\n' "$1" "$1" "$1" "$1" "$2" "$1" "$(slappasswd -s pw-$1)" "$3" "$4"
    [ -z "${5:-}" ] || printf 'shadowExpire: %s\n' "$5"; echo; }
  T=$(( $(date +%s) / 86400 ))
  person studio-test-dir 1500 $T 90
  person studio-test-high 70000 $T 90
  person studio-test-root 0 $T 90
  person studio-test-direxp 1501 $((T-200)) 90
  person studio-test-dirlock 1502 $T 90 1
  for g in people:1500 dir-g1:1601 dir-g2:1602 dir-g3:1603; do
    printf 'dn: cn=%s,ou=groups,dc=test\nobjectClass: posixGroup\ncn: %s\ngidNumber: %s\nmemberUid: studio-test-dir\n\n' ${g%:*} ${g%:*} ${g#*:}; done
} >/root/dir.ldif
slapadd -f /etc/ldap/slapd.conf -l /root/dir.ldif
chown -R openldap:openldap /var/lib/ldap; chown root:openldap /etc/ldap/slapd.conf; chmod 640 /etc/ldap/slapd.conf
systemctl start slapd

cat >/etc/sssd/sssd.conf <<'S'
[sssd]
services = nss, pam
domains = test
[nss]
[pam]
[domain/test]
id_provider = ldap
auth_provider = ldap
access_provider = ldap
ldap_access_order = expire
ldap_account_expire_policy = shadow
ldap_pwd_policy = shadow
chpass_provider = none
ldap_uri = ldaps://ldap.test
ldap_search_base = dc=test
ldap_tls_cacert = /etc/ldap/tls/ca.crt
ldap_tls_reqcert = demand
case_sensitive = false
cache_credentials = false
S
chmod 600 /etc/sssd/sssd.conf
sed -i 's/^passwd:.*/passwd: files sss systemd/; s/^group:.*/group: files sss systemd/' /etc/nsswitch.conf
# sssd.conf names its responders, so their socket units only fail.
systemctl mask sssd-nss.socket sssd-pam.socket sssd-pam-priv.socket >/dev/null 2>&1 || true
systemctl enable sssd >/dev/null 2>&1 || true
systemctl restart sssd; sleep 3

# Homes of directory people on NFS with root_squash.
mkdir -p /export/homes /srv/homes
install -d -m 0700 -o 1500 -g 1500 /export/homes/studio-test-dir
echo '/export/homes 127.0.0.1(rw,sync,root_squash,no_subtree_check)' >/etc/exports
systemctl restart nfs-kernel-server; exportfs -ra
mountpoint -q /srv/homes || mount -t nfs4 127.0.0.1:/export/homes /srv/homes

cat >/etc/pam.d/openseat-studio-session <<'S'
@include common-account
-session optional pam_systemd.so
S
getent passwd studio-test-dir; id studio-test-dir; mount | grep nfs4
