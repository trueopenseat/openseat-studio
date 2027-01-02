#!/usr/bin/env bash
# Builds the two images of OpenSeat Studio for Kubernetes, for the kind of
# processor that it runs on: openseat/studio, the server, and
# openseat/studio-agent, the agent. They hold the programs of the packages that
# scripts/build-deb.sh makes. docs/images.md says what else.
#
# usage: scripts/build-images.sh [--profile NAME] [--push REGISTRY]
#   --profile  the cargo profile; `dev` builds faster, for a test. (release)
#   --push     sends them to REGISTRY/studio and REGISTRY/studio-agent, such as
#              registry.example.com/openseat, and prints the references with
#              the digests that the manifests and studio.toml want.
#
# It needs podman and what scripts/build-deb.sh needs, and no root. Whoever
# pushes has signed in with `podman login` before.
set -euo pipefail
cd "$(dirname "$0")/.."

die() { echo "build-images: $*" >&2; exit 1; }

profile=release push=''
while [ $# -gt 0 ]; do
    case "$1" in
    --profile | --push)
        [ $# -ge 2 ] || die "$1 needs a value"
        declare "${1#--}=$2"
        shift 2
        ;;
    *) die "unknown argument $1" ;;
    esac
done
command -v podman >/dev/null || die "podman is missing"

target=${CARGO_TARGET_DIR:-target}
mkdir -p "$target"
target=$(realpath "$target")
work=$(mktemp -d "$target/images.XXXXXX")
trap 'rm -rf "$work"' EXIT
musl=$(uname -m)-unknown-linux-musl
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
revision=$(git rev-parse HEAD 2>/dev/null || echo unknown)
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export SOURCE_DATE_EPOCH

scripts/build-deb.sh --profile "$profile" --out "$work/deb" >&2
dpkg-deb -x "$work"/deb/openseat-studio_*.deb "$work/files"

# context NAME LICENCES...: what the build of an image gets to see, with the
# licences of its program. LICENCES are arguments of `cargo tree`.
context() {
    local to=$work/$1
    cp -r "packaging/images/$1" "$to"
    mkdir "$to/licenses"
    cp LICENSE NOTICE "$to/licenses/"
    cargo xtask licences "${@:2}" >"$to/licenses/CRATES"
    # The standard library is linked too, with a list of its own.
    cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$to/licenses/RUST.html"
}
context agent -p openseat-studio-agent --target "$musl"
cp "$work/files/usr/lib/openseat-studio/openseat-studio-agent" "$work/agent/"
# Its C library is in the program.
cp /usr/share/doc/musl/copyright "$work/agent/licenses/MUSL"
context studio -p openseat-studio-cli
cp "$work/files/usr/bin/openseat-studio" "$work/studio/"
cp -r "$work/files/usr/lib/openseat-studio/session-types" "$work/studio/"
chmod -R u=rwX,go=rX "$work/agent" "$work/studio"

# build NAME DIRECTORY TITLE
build() {
    podman build -q --timestamp "$SOURCE_DATE_EPOCH" \
        --label "org.opencontainers.image.title=$3" \
        --label "org.opencontainers.image.version=$version" \
        --label "org.opencontainers.image.revision=$revision" \
        --label "org.opencontainers.image.source=https://github.com/trueopenseat/openseat-studio" \
        -t "localhost/openseat/$1:$version" "$work/$2" >&2
}
build studio studio "OpenSeat Studio"
build studio-agent agent "OpenSeat Studio, the agent of a session"

for name in studio studio-agent; do
    if [ -n "$push" ]; then
        podman push -q --digestfile "$work/digest" \
            "localhost/openseat/$name:$version" "$push/$name:$version" >&2
        echo "$push/$name@$(cat "$work/digest")"
    else
        echo "localhost/openseat/$name:$version"
    fi
done
