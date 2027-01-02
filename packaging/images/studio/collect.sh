#!/bin/sh
# Runs in the build of the image of the server. It puts the files of the
# packages in the list into /image. apt checks the signature of every package.
set -eu
export DEBIAN_FRONTEND=noninteractive
. /etc/os-release
root=/image
debs=$(mktemp -d)
cd "$debs"

# Here it makes the bundle of the certificates from its parts.
apt-get update -q
apt-get install -y -q --no-install-recommends ca-certificates

# The key of the packages of PostgreSQL is in a package of Ubuntu.
apt-get download -q -o APT::Sandbox::User=root postgresql-common
dpkg-deb -x postgresql-common_*.deb key
rm postgresql-common_*.deb
key=$debs/key/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
chmod -R a+rX "$debs"
echo "deb [signed-by=$key] http://apt.postgresql.org/pub/repos/apt $VERSION_CODENAME-pgdg main" \
    >/etc/apt/sources.list.d/pgdg.list
apt-get update -q
sed 's/#.*//' /build/packages | xargs apt-get download -q -o APT::Sandbox::User=root

mkdir -p "$root/var/lib/dpkg"
# The first one makes /bin, /lib and the like links into /usr.
for deb in base-files_*.deb $(ls ./*.deb | grep -v '^./base-files_'); do
    dpkg-deb --fsys-tarfile "$deb" | tar -C "$root" -x --keep-directory-symlink
    # What looks for known faults in an image reads this list.
    { dpkg-deb -f "$deb"; echo "Status: install ok installed"; echo; } >>"$root/var/lib/dpkg/status"
done

cd "$root"
rm -rf etc/ssl/certs
cp -a /etc/ssl/certs etc/ssl/certs
# Where the library of TLS looks for them. On a host the program openssl, which
# is not here, brings this link.
mkdir usr/lib/ssl
ln -s /etc/ssl/certs usr/lib/ssl/certs
# The licence of each package stays, and where it is one of the well-known
# ones its text is in usr/share/common-licenses.
find usr/share -mindepth 1 -maxdepth 1 ! -name doc ! -name common-licenses \
    ! -name ca-certificates ! -name publicsuffix -exec rm -rf {} +
find usr/share/doc -type f ! -name copyright -delete
# The server starts these two and none of the others.
find usr/lib/postgresql -path '*/bin/*' ! -name pg_dump ! -name pg_restore -delete
rm -rf usr/lib/postgresql/*/lib usr/lib/*/gconv etc/update-motd.d
# Its group could write there.
rm -rf var/local
find . -type d -empty -path './usr/share/doc/*' -delete

cat >etc/passwd <<PASSWD
root:x:0:0:root:/root:/usr/sbin/nologin
openseat-studio:x:8490:8490::/var/lib/openseat-studio:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
PASSWD
cat >etc/group <<GROUP
root:x:0:
openseat-studio:x:8490:
nogroup:x:65534:
GROUP
printf 'passwd: files\ngroup: files\nhosts: files dns\n' >etc/nsswitch.conf
ldconfig -r "$root"

# Every program finds its libraries here, or the list lacks a package.
loader=$(ls "$root"/usr/lib*/ld-linux-* "$root"/usr/lib/*/ld-linux-* 2>/dev/null | head -n 1)
for program in "$root"/usr/bin/* "$root"/usr/sbin/* "$root"/usr/lib/postgresql/*/bin/*; do
    # The scripts have none.
    [ "$(head -c 4 "$program" | tail -c 3)" = ELF ] || continue
    chroot "$root" "${loader#"$root"}" --list "${program#"$root"}" >/dev/null
done
