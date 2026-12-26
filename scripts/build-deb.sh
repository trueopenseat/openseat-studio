#!/usr/bin/env bash
# Builds the two Debian packages for the machine it runs on: openseat-studio
# with the server, and openseat-studio-cli with the client alone.
#
# usage: scripts/build-deb.sh [--profile NAME] [--suffix TEXT] [--out DIR]
#   --profile  the cargo profile; `dev` builds faster, for a test. (release)
#   --suffix   follows the version of the packages, as `+test1`. The programs
#              report the version of the workspace.
#   --out      where the packages go. (<target directory>/dist)
#
# Run it on Ubuntu 24.04, because the programs link the C library of the
# machine. It needs debhelper, libpam0g-dev, and the Rust target of musl with
# musl-tools, for the agent runs in images with any C library or none, and its
# cryptography has parts in C.
set -euo pipefail
cd "$(dirname "$0")/.."

die() { echo "build-deb: $*" >&2; exit 1; }

profile=release suffix='' out=''
while [ $# -gt 0 ]; do
    case "$1" in
    --profile | --suffix | --out)
        [ $# -ge 2 ] || die "$1 needs a value"
        declare "${1#--}=$2"
        shift 2
        ;;
    *) die "unknown argument $1" ;;
    esac
done
for tool in cargo dh dpkg-buildpackage musl-gcc readelf; do
    command -v "$tool" >/dev/null || die "$tool is missing"
done

target=${CARGO_TARGET_DIR:-target}
mkdir -p "$target"
target=$(realpath "$target")
out=${out:-$target/dist}
mkdir -p "$out"
dir=$profile
[ "$profile" != dev ] || dir=debug
musl=$(uname -m)-unknown-linux-musl
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)$suffix
dpkg --validate-version "$version" || die "no version of a package: $version"

work=$(mktemp -d "$target/deb.XXXXXX")
trap 'rm -rf "$work"' EXIT
src=$work/src server=$work/src/root-server lib=$work/src/root-server/usr/lib/openseat-studio
mkdir -p "$server/usr/bin" "$lib/podman" "$server/usr/lib/systemd/system" \
    "$server/etc/openseat-studio" "$src/root-cli/usr/bin"

# The two commands have one name, so the first is taken away before the
# second is built.
build() { cargo build --locked --profile "$profile" "$@"; }
build -p openseat-studio-cli -p openseat-studio-helper -p openseat-studio-pamd
cp "$target/$dir/openseat-studio" "$server/usr/bin/"
cp "$target/$dir/openseat-studio-helper" "$target/$dir/openseat-studio-pamd" "$lib/"
build -p openseat-studio-cli --no-default-features
cp "$target/$dir/openseat-studio" "$src/root-cli/usr/bin/"
build -p openseat-studio-agent --target "$musl"
agent=$target/$musl/$dir/openseat-studio-agent
if readelf -lW "$agent" | grep -q 'program interpreter' ||
    readelf -dW "$agent" | grep -q '(NEEDED)'; then
    die "the agent is not static"
fi
cp "$agent" "$lib/"

# The home of every Podman command of the Studio, without a credential.
echo '{}' >"$lib/podman/auth.json"
cp -r crates/openseat-studio-types/definitions "$lib/session-types"
cp packaging/systemd/* "$server/usr/lib/systemd/system/"
# systemd wants the path of a mount as its name. The backslash in it is more
# than some tools for a repository can take.
mv "$server/usr/lib/systemd/system/openseat-studio-run.mount" \
    "$server/usr/lib/systemd/system/$(systemd-escape --path --suffix=mount /run/openseat-studio)"
cp packaging/etc/*.toml "$server/etc/openseat-studio/"
cp -r packaging/etc/pam.d "$server/etc/"
install -D -m 644 -t "$server/usr/share/polkit-1/rules.d" packaging/polkit/*
cp -r packaging/debian "$src/debian"
cp NOTICE "$src/"
echo NOTICE >"$src/debian/docs"
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export SOURCE_DATE_EPOCH
cat >"$src/debian/changelog" <<CHANGELOG
openseat-studio ($version) noble; urgency=medium

  * See https://github.com/trueopenseat/openseat-studio.

 -- trueseat <packages@trueopenseat.invalid>  $(date -uR -d "@$SOURCE_DATE_EPOCH")
CHANGELOG

(cd "$src" && dpkg-buildpackage -b -us -uc >"$work/log" 2>&1) || {
    cat "$work/log" >&2
    die "the packages were not made"
}
mv "$work"/*.deb "$out/"
ls "$out/"*"_${version}_"*.deb
