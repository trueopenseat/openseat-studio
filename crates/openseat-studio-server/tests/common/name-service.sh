#!/bin/sh
# Stands for `openseat-studio resolve-identity NAME`. A test links it into a
# directory of its own, where `accounts/NAME` has the answer.
[ "$1" = resolve-identity ] || exit 2
cat "${0%/*}/accounts/$2" 2>/dev/null || echo '{"answer":"not_found","local":false}'
