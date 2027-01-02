# OpenSeat Studio

A self-hosted server that gives data scientists and software engineers
development sessions in the browser, on their organisation's own hosts.

**Under construction. There is nothing to install yet.** The crates here
compile and their shared types are tested, but most operations return a
clear "not implemented" error. Do not run this on a real host.

The first stage aims at one host without containers: sign-in with a local
password, code-server and a browser terminal, each session as a systemd
unit under the person's own account.

## Building

The toolchain is pinned in `rust-toolchain.toml`. The build needs the
headers of PAM (`libpam0g-dev` on Ubuntu and Debian).

```sh
cargo build --workspace
cargo test --workspace
cargo xtask check-deps
```

`docs/kubernetes.md` says how to install it in a cluster,
`docs/build-plan.md` lists the work packages of the first stage, and
`docs/spec-findings.md` the places where the code had to choose a reading
of its specification. For the operator of a server there are
`docs/backup-and-upgrade.md`, `docs/ldap.md`, `docs/saml.md`,
`docs/telemetry.md` and `docs/offline.md`.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
