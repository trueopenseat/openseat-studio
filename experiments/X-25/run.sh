#!/bin/bash
# Runs the corpus against saml-rs 0.8.5, or with the argument 0.8.0 against the
# release that DL-059 names. Ends with 1 on any difference from the manifest.
set -euo pipefail
cd "$(dirname "$0")"
(cd corpus/hub/cases && sha256sum --check --quiet ../cases.sha256)
case ${1:-0.8.5} in
0.8.5) exec cargo run --quiet --locked ;;
0.8.0) ;;
*) echo "usage: run.sh [0.8.0|0.8.5]" >&2; exit 2 ;;
esac
name=saml-rs-0.8.0
sum=fe1a0ad7a106944e588a57894dc4750fd61bdc4dc3ceda065e9bfc3f68f36045
crate=0.8.0/$name.crate
[ -f "$crate" ] || curl -sSfLo "$crate" "https://static.crates.io/crates/saml-rs/$name.crate"
echo "$sum  $crate" | sha256sum --check --quiet
[ -d "0.8.0/$name" ] || tar -xzf "$crate" -C 0.8.0
exec cargo run --quiet --locked --manifest-path 0.8.0/Cargo.toml
