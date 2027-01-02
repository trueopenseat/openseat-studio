#!/bin/bash
# Runs the corpus against one library. Ends with 1 on any difference from the
# manifest.
#   0.8.5         saml-rs, the newest of the minor version that DL-059 names
#   0.8.0         saml-rs, the release that DL-059 names
#   0.12.0        saml-rs, the newest
#   saml          the crate saml with the version and the features of the Hub
#   saml-xmlenc   the same with the feature that reads encrypted answers
#   hub           the Hub's own sign-in with that crate (a long build)
set -euo pipefail
cd "$(dirname "$0")"
(cd corpus/hub/cases && sha256sum --check --quiet ../cases.sha256)
run() { exec cargo run --quiet --locked --manifest-path "$1/Cargo.toml" "${@:2}"; }
case ${1:-0.8.5} in
0.8.5) run . ;;
0.8.0) ;;
0.12.0 | saml | hub) run "$1" ;;
saml-xmlenc) run saml --features xmlenc ;;
*) echo "usage: run.sh [0.8.5|0.8.0|0.12.0|saml|saml-xmlenc|hub]" >&2; exit 2 ;;
esac
name=saml-rs-0.8.0
sum=fe1a0ad7a106944e588a57894dc4750fd61bdc4dc3ceda065e9bfc3f68f36045
crate=0.8.0/$name.crate
[ -f "$crate" ] || curl -sSfLo "$crate" "https://static.crates.io/crates/saml-rs/$name.crate"
echo "$sum  $crate" | sha256sum --check --quiet
[ -d "0.8.0/$name" ] || tar -xzf "$crate" -C 0.8.0
run 0.8.0
