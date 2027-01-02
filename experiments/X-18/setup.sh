#!/bin/bash
# In the test machine, as root: the reference tool, its Node.js and the corpus, all in /root/x18.
set -e
mkdir -p /root/x18/corpus /root/x18/node /root/x18/cli && cd /root/x18
get() { [ -f "$1" ] || curl -sSfLo "$1" "$2"; }
get node.tar.xz https://nodejs.org/dist/v22.24.0/node-v22.24.0-linux-x64.tar.xz
get cli.tgz https://registry.npmjs.org/@devcontainers/cli/-/cli-0.93.0.tgz
echo "d97f6cf3dcda8aac8401ffc168b0e6b6debb387a10816752e40e4bc88de33fa2  node.tar.xz" | sha256sum -c --quiet
[ "$(openssl dgst -sha512 -binary cli.tgz | base64 -w0)" = "6oaKr3HakQSU33REqORLQukMPS80HHIYiVnBmrSPZbeUlWQgQkF0vOehL1txiB3I84gv7asJ0Vt3jb8rmmmhsA==" ]
tar -xf node.tar.xz -C node --strip-components=1
tar -xf cli.tgz -C cli --strip-components=1
while read -r name commit; do
  [ -d "corpus/$name" ] || git clone -q "https://github.com/devcontainers/$name" "corpus/$name"
  git -C "corpus/$name" checkout -q "$commit"
done <<'R'
cli 2e62051db877ec9fb151f836e25fa685c0283c29
features 0eba3ba986dfe43c13cf9adb780f8c9d74055bae
images dd1c9cbbc29a4331bd79e3cc25a161bee2c99867
templates 39b7d06eca025291ec630e8378b6ea916ab56811
R
