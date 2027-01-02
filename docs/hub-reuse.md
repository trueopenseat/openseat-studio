# What the Studio takes from the Hub

A decision for every Hub module that matters, checked against the Hub at
commit `4689afc401cec0114899cb0c1bb891bb3dc08c6b` (2026-12-25). Read it there and do not change it. Paths without a prefix are below
`crates/` of the Hub. Studio rules are cited by section id only. "Hub spec"
is the Hub's own specification repository, by file and section.

| Mark | Meaning |
|---|---|
| **A** | Depend: a git dependency pinned by revision |
| **B** | Copy and adapt. Keep the licence notice and name the source path and revision in the file header |
| **C** | Learn: take the lesson, the test or the workaround, not the code |
| **D** | Not useful |

Sizes are lines of Rust with the tests inside the file.

## 1. The short answer

- **A, now:** `openseat-secrets` (tokens, sealing, private files),
  `openseat-shim` (process sweep, signals, bounded log).
- **A, after one change in the Hub:** `openseat-telemetry`.
- **B** for most of the rest. At file level much of the Hub is already free of
  Hub types, although the crates are not. Copying a file takes little; depending
  on its crate brings the Hub's domain.
- **C** for the store, the Podman kind, the agent and most of Kubernetes.
- **D** for the dispatcher, deployments, bundles, integrations and mail.

**The specification must change first.** HUB-05 says that only local copies are
possible, and HUB-06 rule 4 forbids a git dependency from outside the
workspace; its negative test on the dependency graph would fail. The owner has
since asked for direct use of the Hub's crates. Suggested change: rule 4 allows
a named list of leaf crates at one pinned revision, and the test compares the
graph with that list. STK-06 needs the same exception; `deny.toml` in this
repository already has it.

### Option A was compiled

A scratch crate outside both repositories took each crate from
`https://github.com/trueopenseat/openseat` at the revision above (Rust 1.97.0,
`-j 2`, shared machine, so the times are rough and later ones reuse earlier
builds).

| Crate | Result | Crates in the graph | Hub crates it brings | Seconds |
|---|---|---|---|---|
| `openseat-telemetry` | compiles | 116 | none | 87 |
| `openseat-shim` | compiles | 8 | none | 9 |
| `openseat-secrets` | compiles | 51 | `openseat-types` (51,017 lines, with croner and jiff) | 55 |
| `openseat-agent` | compiles | 101 | `openseat-shim` | 52 |
| `openseat-content` | compiles | 172 | `openseat-types` | 145 |
| `openseat-store` beside `sqlx` 0.9.1 | compiles, links and runs | | `openseat-types` | 173 |

`publish = false` does not stop a git dependency. Cargo also fetches the Hub's
`site-theme` submodule, which must stay reachable. `cargo deny check sources`
passes with the `allow-git` entry in this repository's `deny.toml`.

### Version clashes with part 05

| Crate | Hub | Studio | What happens |
|---|---|---|---|
| sqlx | 0.8.6 | 0.9.1 | **No link error, but worse than one.** Both settle on `libsqlite3-sys` 0.30.1, so the Studio silently gets SQLite 3.46.0 (printed by the running scratch program) instead of 3.54.1, and with it RUSTSEC-2026-0459, which the Hub ignores in its `deny.toml`. The two `sqlx` type sets do not mix either. Never depend on `openseat-store`, or on `openseat-auth`, which needs it |
| yamux | 0.13.10 | 0.14.1 | Both are built; stream types do not mix |
| tokio-tungstenite | 0.26 (tests only) | 0.30 | None for a dependent |
| sha2, digest, getrandom, rand, base64, winnow | duplicates | | Built twice; harmless, but `multiple-versions` warns |
| axum 0.8, hyper 1, rustls 0.23, zbus 5, argon2 0.5, hmac 0.12, toml 0.9, OpenTelemetry 0.33 | same | same | No clash |

When both use `sqlx`, check `cargo tree -i libsqlite3-sys` in CI: any dependency
that accepts only the old line lowers SQLite without a message.

## 2. Which files are free of Hub types

Counted from the `openseat_*` paths in each file's non-test code. These can be
copied without untangling:

`openseat-proxy/src/{framing,origin}.rs`,
`openseat-secrets/src/{token,seal,keys,cookie,error}.rs`,
`openseat-exec/src/podman/api.rs`, `openseat-exec/src/kubernetes/{compare,fence}.rs`,
`openseat-exec/src/connect.rs`, `openseat-helper/src/{files,launch}.rs`,
`openseat-pam/src/{pam,lock,log}.rs`, `openseat-auth/src/oauth2.rs`,
`openseat-content/src/shape.rs`, and all of `openseat-shim` and
`openseat-telemetry`.

One or two small types to replace: `openseat-proxy/src/{upgrade,forward,base_path,elsewhere,rewrite}.rs`,
`openseat-pam/src/{checks,config,answer,lib}.rs`,
`openseat-helper/src/{systemd,server,users,network}.rs`,
`openseat-exec/src/podman/{netrules,host}.rs`,
`openseat-exec/src/kubernetes/{pod,client,kubeconfig,check}.rs`,
`openseat-auth/src/limit.rs`, `openseat-content/src/engine.rs`.

## 3. Decisions by Studio crate

### `openseat-studio-types` (Stage 1)

| Hub module | Lines | What it does | Decision |
|---|---|---|---|
| `openseat-secrets/src/token.rs` | 141 | Random token, SHA-256 at rest, constant-time compare | **A**, already used by `openseat-studio-types`. It sets no prefix, so the Studio adds its own |
| `openseat-secrets/src/{seal,keys,cookie}.rs` | 1,261 | Sealing with associated data, key files, rotation by number, owner and mode checks | **A**. Use `Sealer`, `row_binding`, `read_private_file`, `write_private_file`. Key file names and the context label are the Hub's and fixed; harmless, because the two products never share a keys directory |
| `openseat-secrets/src/sign.rs` | 292 | HMAC signing | **B**. `SignPurpose` is a closed set of the Hub in `openseat-types`. The Studio needs its own purposes |
| `openseat-types/src/error.rs` | 790 | Error with code and fault class | **C**. The pattern; the codes are products' own |
| `openseat-types/src/{units,id}.rs` | 733 | Durations, sizes, UUIDv7 ids | **B** where something is still missing |
| `openseat-types/src/config.rs` | 11,198 | Strict TOML with line numbers and one message per mistake | **C**. Take the message style and the table-driven tests |
| `openseat-types/src/helper_protocol.rs` | 3,205 | Frames, fixed operations | **C**. The framing is 90 lines; the operations are the Hub's |
| Rest of `openseat-types` | | Spaces, plans, runs, permissions | **D**. Domain of the Hub |

To make `openseat-secrets` a true leaf the Hub has to change one file: put
`sign.rs`, its only use of `openseat-types`, behind a default feature. Worth
asking for; it removes 51,000 lines from the Studio's build.

### `openseat-studio-store` (Stage 1, Postgres in Stage 4)

| Hub module | Lines | Decision |
|---|---|---|
| `openseat-store` as a crate | 99,051 | **D** as a dependency (sqlx, see above; the schema is the Hub's) |
| `src/sqlite/mod.rs` | | **B**, the connection set-up: one writer connection and a pool of 8 read-only ones, WAL, `synchronous=NORMAL`, foreign keys, 5 s busy timeout, close the writer **before** giving up the file lock, and open the database for `check` without creating `-wal` and `-shm` as root |
| `src/repo.rs`, `src/conformance/*` | | **C**. One suite for both engines; copy its shape and the cases for races and unique violations |
| `src/postgres/tx.rs` | | **B**. Retry on `40001`, `40P01` and `0A000`; a connection lost during `COMMIT` means "outcome unknown", never "failed" |
| `src/postgres/leases.rs` | 1,572 | **B**, the SQL. Expiry by the database's clock, a fencing number that rises only on a change of holder, a repeated take after a lost answer finds its own lease |
| Feature `race-hooks` | | **C**. Makes races repeatable in tests |

### `openseat-studio-auth` (Stage 1 local; Stage 2 PAM, OIDC, OAuth2, header; Stage 6 SAML, LDAP)

As a crate: **D** as a dependency (brings the store). By file:

| Hub module | Lines | Decision |
|---|---|---|
| `local.rs` | 600 | **B**, Stage 1. Argon2, policy, throttling, the same work for an unknown name. Replace the repository types |
| `session.rs` | 1,143 | **B**, Stage 1. Sign-in sessions and the one-time code of the content-cookie flow. Add the binding to session and generation |
| `limit.rs` | 560 | **B**, Stage 1 |
| `token.rs`, `proof.rs` | 924 + | **B**, Stage 1. "Fresh sign-in" proof before a token is made; replace scopes and prefixes |
| `device.rs` | 817 | **B**, Stage 1. Device flow for the CLI. It is implemented; HUB-02 still calls it a draft |
| `cache.rs` | | **C**. The Studio decides against the current store, so no stale window |
| `oidc.rs`, `oauth2.rs` | 1,139 | **B**, Stage 2. Discovery, JWKS and ID-token checks on `jsonwebtoken` with ring. See contradiction 13 |
| `pam/*` | 1,646 | **B**, Stage 2. Client side: wait limit, concurrency limit, known accounts |
| `saml/*` | | **C**, Stage 6. The library differs; take the attack set |
| Tests with dex and Keycloak (`openseat-hub/tests/sign_in_*.rs`, `tests/e2e/idp`) | | **B**, Stage 2. Real identity providers in CI |

### `openseat-studio-pamd` (Stage 1 installs it, Stage 2 uses it)

`openseat-pam`, 4,054 lines, uses `openseat-types` only for its messages:
**B**, nearly whole. This is the largest single saving in Stage 2.

- Take `pam.rs` (the `nonstick` conversation, which fails on a visible or a
  second hidden prompt), `checks.rs` (service file exists and is root's,
  account rules), `lock.rs` (one attempt per account at a time), `config.rs`.
- Take `tests/host_pam.rs` (1,045), `tests/hostile.rs` (867) and
  `tests/e2e/host/pam-accounts.sh`: locked, expired and empty-password
  accounts, hanging modules, shadow at mode 0000.
- Change: names, message types, the reply members the Studio adds, and the
  uid range of SIGN-04. For the process shape see contradiction 2.

### `openseat-studio-helper` (Stage 1; container operations in Stage 3)

`openseat-helper` as a crate is **D**: it starts throwaway users from a uid
range, and its operations are spaces, builds and volumes. By file:

| Hub module | Lines | Decision |
|---|---|---|
| `systemd.rs` | 1,705 | **B, first**. The `zbus` client: start, wait for the job, states, stop, exit status, names for setup failures |
| `unit.rs` | 4,597 | **B in part**: the typed property values, `render`, and the table that leaves out properties the running systemd lacks. **D**: the sandbox property lists; a session is the person's own account (SYSD-01) |
| `server.rs` | 284 | **B**. Peer check before the body, one request per connection, deadlines. Root is refused as in HLPR-01 |
| `files.rs` | 2,153 | **B**. Descriptor-relative create, hand over and remove. Drop the numbers of limits the Studio does not have |
| `log.rs` | | **B**. One structured line per request, refused ones included |
| `users.rs`, `ids.rs` | | **D**. The Studio makes no accounts. Account lookup through the name service in a child process is new work |
| `network.rs`, `packaging/openseat-pasta.apparmor` | 594 | **C**. A network namespace per unit with `pasta`; the pattern for a later allow-list (HOST-03) |
| `launch.rs` | 146 | **C**. Secrets by an open file as standard input, never a unit property |
| `run.rs`, `build*.rs`, `mounted.rs`, volumes | | **D** in Stage 1; **C** for the job units of Stage 5 |
| `tests/hostile.rs` | 10,327 | **C**. Copy the list of hostile requests, not the text |
| `tests/host_systemd.rs` | 3,999 | **B** the harness and the cases for start, stop, adoption and property readback |

### `openseat-studio-launch`: `systemd` (Stage 1)

| Hub module | Lines | Decision |
|---|---|---|
| `openseat-exec/src/backend.rs` | 2,583 | **C**. Trait plus boxed twin; protections that are reported, not promised |
| `conformance/{mod,lifecycle,protections}.rs`, `test_server.py` | about 2,800 with runs and volumes | **B** the harness; write cases for LCON-01 and the generation rules |
| `fake.rs` | 3,200 | **C**. A scripted backend for the lifecycle tests; build a small one early |
| `systemd/helper_client.rs` | 1,358 | **B**. Client of the helper with deadlines and typed refusals |
| `logs.rs` | 977 | **C**. Sessions log to the journal; its bounded reading and cursor rules still help |

### `openseat-studio-launch`: `container` (Stage 3)

| Hub module | Lines | Decision |
|---|---|---|
| `podman/api.rs` | 1,670 | **C, or B if CNTR-01 changes**. A small libpod HTTP client: 16 calls, no Hub types. The Studio starts the Podman client as the person in a unit, and has no API socket per person |
| `podman/check.rs`, `podman/host.rs` | 1,510 | **B**. Versions, subordinate ids, delegated controllers, swap accounting, AppArmor and seccomp facts, each with its fix text |
| `podman/spec.rs`, `podman/drift.rs` | 2,429 | **C**. Say every field explicitly, then compare what the runtime made with what was asked. Readback is a rule of CNTR-01 too |
| `podman/netrules.rs` | 216 | **B** if contradiction 8 is accepted |
| `podman/kind.rs`, `establish.rs`, `images.rs`, `lifetime.rs`, `rundir.rs` | 9,005 | **C**. One runtime account for all spaces; the Studio has one Podman per person |
| `packaging/seccomp.json`, `scripts/seccomp.sh` | | **C**. Refuses user namespaces, which some development tools need. Decide it, do not inherit it |
| `openseat-shim` | 19,130 | **A** for `sweep`, `signals`, `outlog`, `exit` inside the Studio agent (next table). Its binary is **D**: the Studio agent is itself the first process |
| `tests/research/podman-43f.sh`, `scripts/podman-tests.sh` | | **B**, the host set-up and the sections on restart, memory and network |

### `openseat-studio-launch`: `kubernetes` (Stage 4)

| Hub module | Lines | Decision |
|---|---|---|
| `kubernetes/client.rs` | 1,935 | **C**. A client of its own on hyper. The Studio takes `kube` (STK-03); take over the watch rules in contradiction 11 |
| `kubernetes/pod.rs` | 939 | **B**. The pod as a pure function of settings and plan, with tests on the JSON |
| `kubernetes/compare.rs` | 439 | **B**. Compare the admitted pod with the one sent, with the list of fields that a cluster fills in. Directly what KUBE-01 needs |
| `kubernetes/probes.rs`, `check.rs` | 3,217 | **B**. Probe pods and what `check` says |
| `kubernetes/protect.rs` | 4,301 | **C**. When a protection is established again |
| `kubernetes/kubeconfig.rs` | 1,988 | **D**. `kube` reads kubeconfigs |
| `kubernetes/fence.rs` | 336 | **C**. Two servers that both believe they lead |
| `packaging/kubernetes/openseat-hub` (Helm chart) | 2,426 | **B**. `rbac`, `networkpolicy`, `admission-content`, `validate`, AppArmor config map |
| `packaging/kubernetes/openseat-content-1.apparmor` | | **B**. Needed, see contradiction 10 |
| `.github/workflows/kubernetes.yml`, `tests/cluster/kubernetes` | | **B**. A k3s cluster in CI |

### `openseat-studio-agent` (Stage 1)

| Hub module | Lines | Decision |
|---|---|---|
| `openseat-shim/src/sweep.rs` | | **A**. Become the reaper, find descendants, signal them by `pidfd` and start time so a reused pid is never hit, reap until none is left |
| `openseat-shim/src/signals.rs` | | **A**. Block signals before the first thread; start the child with an empty mask; close inherited descriptors |
| `openseat-shim/src/outlog.rs` | | **A** if the product's log is a file. Bounded, rotated in place |
| `openseat-agent/src/mux.rs` | | **C**. Why this yamux and not another, a count of open streams kept one below the limit, a bound on the windows of a connection. It is yamux 0.13 |
| `openseat-agent/src/{conn,pki,core,hub_relay}.rs` | | **D**. The Hub dials in with mutual TLS; the Studio's agent dials out over a WebSocket (AGNT-01). Direction, trust and handshake all differ |
| `openseat-agent/src/deadline.rs` | | **C**. Keep "time left" on `CLOCK_BOOTTIME`, never a time of day from the other machine |
| `openseat-exec/src/connect.rs` | 594 | **B**, for the bridge. Connect to a socket in a directory the workload can write, without following a link, and check the peer's uid |

### `openseat-studio-proxy` (Stage 1; port hosts in Stage 3)

The crate depends on `openseat-dispatch`, so **D** as a dependency. By file:

| Hub module | Lines | Decision |
|---|---|---|
| `framing.rs`, `tests/framing.rs` | 740 | **B, unchanged**. No Hub types. REQP-04 cannot be met without it, see contradiction 6 |
| `origin.rs`, `tests/origin.rs` | 78 | **B**. Add the `Sec-Fetch-*` rules of REQP-02 |
| `rewrite.rs`, `tests/rewrite.rs` | 738 | **B**. Cookie stripping, hop-by-hop, `Set-Cookie`, `Clear-Site-Data`, `Refresh`. Remove identity headers and the Connect parts: REQP-03 sends none |
| `forward.rs` | 398 | **B**. Connection per request, time limits, a response cut short is not a complete one. Drop the forwarded-for output |
| `content_session.rs` | 1,008 | **B**. The code-and-state flow between the Studio host and a content host |
| `upgrade.rs` | 490 | **B in part**, see contradiction 5. `OpenAddresses` is what WSOK-03 needs: closing sockets that are open, or about to open, when access ends |
| `resolve.rs`, `service.rs`, `slots.rs` | | **C**. The order of checks; slots do not exist here |
| `static_output.rs`, `elsewhere.rs`, `base_path.rs` | | **D** |
| `tests/service.rs` | | **B** the cases: about 40 tests of sign-in, stripping, upgrades and failing upstreams |

### `openseat-studio-server`, dashboard, telemetry

| Hub module | Lines | Decision |
|---|---|---|
| `openseat-telemetry` | 3,625 | **B now, A later**, Stage 6 (Stage 1 needs only `tracing-subscriber`). A true leaf, but `metrics.rs` creates every Hub instrument (`openseat.instances`, `openseat.slots.*` and more) and `SCOPE` is a constant, so the Studio would carry the Hub's metric names. Change wanted in the Hub: `metrics.rs` moves out, the scope becomes a field of `TelemetryConfig`. `request_id.rs` (99) can be copied today; `export.rs` and `logtail.rs` are good as they are. **Done in Stage 6**: the queues of `export.rs` are copied; the rest is written in the Studio, see row 440 of `spec-findings.md` |
| `openseat-hub` | 186,707 | **D** as a dependency. **C**: `listener.rs` (graceful close after a refusal, limits before parsing), start-up order, the route table test |
| `dashboard/` | 6,821 of TypeScript | **B** in Stage 1: `build.mjs`, `dom.ts`, `api.ts`, `session.ts`, tokens, and the CI check that built files are current. The screens are **D** |
| `docs/dashboard-accessibility.md`, `browsers.yml` | | **B**. axe and Playwright in CI |

### Scripts and definitions (Stage 6)

| Hub module | Lines | Decision |
|---|---|---|
| `openseat-content/src/{engine,shape,outside,memory}.rs` | | **B**. Evaluation thread with a time limit, a bound on nesting checked before parsing, evaluation in a child process. This agrees with the worker of part 60 |
| `convert.rs`, `registry.rs`, content-type definitions | | **C**. The result types are the Hub's |
| `docs/content-type-authoring.md` | | **C** |

As a crate it compiles, but it brings `openseat-types` and returns Hub plans: **D** as a dependency.

### `openseat-studio-cli` (Stage 1, SSH in Stage 3)

| Hub module | Lines | Decision |
|---|---|---|
| `client.rs`, `output.rs`, `config.rs` | 1,733 | **B**. HTTP client on `ureq`, output that strips control characters, profiles in a 0600 file |
| `cmd/login.rs` | 564 | **B**. Device flow from the client's side |
| Other commands | | **D** |

### Packaging, tests, CI

| Hub file | Decision |
|---|---|
| `packaging/deb/*` (postinst 77, prerm 67, postrm 73), `*.socket`, `*.sysusers`, `*.tmpfiles` | **B**, Stage 1. Rename, and never use the glob `openseat-*` (HUB-03) |
| `packaging/openseat-helper.service`, `openseat-pam@.service`, `openseat-hub.service` | **B** the comments and values; INST-04 decides the directives |
| `scripts/boot-systemd-ns.sh` (75) | **B, first week**. A real systemd in private namespaces on a machine whose PID 1 is something else, with an overlay to rehearse a package. It does not enforce limits when controllers are missing |
| `scripts/host-tests.sh` (735) | **B** the structure: it fails on a host that cannot run a test, and never skips silently |
| `scripts/build-release.sh`, `verify-release.sh`, `tests/e2e/signing.sh` | **B**, Stage 6 |
| `tests/e2e/install.sh` (575), `upgrade.sh` (748) | **B**, install in Stage 1, upgrade in Stage 6 |
| `.github/workflows/{ci,fast,platforms,soak}.yml` | **B** `lint`, `check`, `host`, `platforms`; the rest by stage |
| `xtask/src/main.rs` (1,535) `check-deps`, `check-kinds` | **B** the first. Extend it to hold the allowed list of Hub crates |
| `deny.toml` | **B**, done. Keep `RUSTSEC-2026-0459` out of the ignores |
| `tests/soak`, `docs/performance.md` | **C**, Stage 1 end. Memory growth came from C library arenas; the fix is three variables in the unit |
| `docs/platforms.md`, `docs/security-review.md` | **C** |

### Not useful

`openseat-dispatch` (slots and scaling for many viewers of one app; a session
has one owner), `openseat-deploy` (bundles and environments),
`openseat-ext-connect` (Posit Connect's interface), `openseat-integrations`
(tokens for apps), `openseat-mail` (no mail in the Studio's stages).

## 4. List 1: what is solved, by stage

The saving is my estimate of the work of that stage, not a measurement.

| Stage | Already solved in the Hub | Saves | Still new |
|---|---|---|---|
| 1 | systemd client, helper server and file handling, proxy framing, header rules and content-cookie flow, local sign-in, device flow, tokens, SQLite set-up, package, host-test harness, CI | about a third | sessions as the person, account lookup and refusal order, lifecycle with generations, agent and its channel, message-level WebSocket relay, tmux terminal, presets |
| 2 | PAM broker and its tests, OIDC and OAuth2, identity providers in CI | about half | Jupyter and Pluto types, activity and idle, header sign-in |
| 3 | Podman host checks, restart, memory and network findings, `connect.rs` | about a fifth | rootless container of the person, port sharing, public links, SSH: the Hub has none of these |
| 4 | pod builder, admitted-pod compare, probes, chart, AppArmor profile, NetworkPolicy and RBAC, k3s in CI, Postgres retry and leases | about 40 % | homes on claims, directory mode with admission rules, agent ingress |
| 5 | job units, build relay (`openseat-shim/src/relay.rs`), bounded build logs | about a tenth | devcontainer configuration, Features, builder, egress by token |
| 6 | Starlark engine and worker, telemetry, release signing, upgrade test, SAML attack set | about a third | policy, hooks, external backends, LDAP, backup of Studio state |

### Read these ten first

1. `openseat-helper/src/systemd.rs`: starting, waiting and stopping a unit correctly.
2. `openseat-helper/src/files.rs`: root working in directories that others can write.
3. `openseat-proxy/src/framing.rs`: request smuggling below the HTTP library.
4. `openseat-proxy/src/rewrite.rs` with `tests/rewrite.rs`: what may cross the identity boundary.
5. `openseat-proxy/src/upgrade.rs`: pings, idle clients, closing on revocation.
6. `openseat-pam/tests/host_pam.rs`: how real PAM stacks behave.
7. `packaging/openseat-pam@.service`: each directive with its reason.
8. `openseat-shim/src/sweep.rs`: ending processes that left their group.
9. `openseat-exec/src/kubernetes/compare.rs`: admitted against intended.
10. `scripts/host-tests.sh` with `scripts/boot-systemd-ns.sh`: testing all of this without a virtual machine.

## 5. List 2: where the Hub's experience contradicts the specification

"Tested" means the Hub has a test or a recorded experiment. "Reasoned" means I
conclude it from the code or documentation and nobody has tried it for the Studio.

### Must be decided before the code is written

**1. The PAM broker's capabilities and address families** (SIGN-04, INST-04, X-29; DL-231).
The specification gives an empty bounding set and Unix sockets only, with one
capability as the fallback. The Hub ships `CAP_DAC_READ_SEARCH CAP_AUDIT_WRITE`
and also allows `AF_NETLINK` (`packaging/openseat-pam@.service:36-42`). Tested:
where `/etc/shadow` has mode 0000, as on Rocky and RHEL, root without
`CAP_DAC_READ_SEARCH` cannot read it
(`openseat-pam/tests/host_pam.rs:980`; Hub spec `sign-in-libraries.md`, Q18).
SIGN-04 argues that root reads the file as its owner; that holds on Ubuntu
(0640) and fails there. *Change:* ship `CAP_DAC_READ_SEARCH` from the start.
Add `CAP_AUDIT_WRITE` and `AF_NETLINK` together or not at all, and let X-29
decide that pair.

**2. A hanging PAM module outlives a process-group kill** (SIGN-04 step 10).
The Studio's broker kills the child's process group. A module's helper that
starts a session of its own leaves that group (reasoned). The Hub runs one
instance unit for each connection, with `KillMode=control-group` and
`RuntimeMaxSec`, so the control group ends everything; tested in
`host_pam.rs:644`. *Change:* `Accept=yes` with a templated unit, as the Hub, or
keep the parent and use `openseat-shim::sweep` to end descendants. The first is
less code and also gives each attempt its own memory and task limits.

**3. `StartTransientUnit` returning is not a start** (SYSD-01). The session
template names no `Type=`; only the query and job units of HLPR-05 have
`Type=exec`. The call only queues the job, and the Hub once reported units as
started whose sandbox could not be set up (tested; Hub spec
`experiments-systemd.md`, "Other findings"). *Change:* set `Type=exec`, wait
until the unit has left `activating` (`inactive` with a queued job counts as
activating), and translate exit statuses 200 to 243 into named setup failures
(`openseat-helper/src/systemd.rs:329-355, 514, 539`). 217 means the account, 226
the file-system view.

**4. A stop can take several times `TimeoutStopSec`** (SYSD-01, HLPR-02). The
value is spent once for each stage: TERM, KILL, and again for what is left. The
Hub waits four times its stop time plus a margin
(`openseat-types/src/helper_protocol.rs:861-882`). With 35 s the worst case is
140 s, outside the 40 s of `stop_session`. The helper's own KILL at the end of
the grace shortens the usual case, but a process in uninterruptible sleep on NFS
(a home directory) does not end. *Change:* answer `stopping`, not a failure,
when the unit is still `deactivating` at the deadline, and let reconciliation
finish; or lower the value.

**5. The WebSocket relay needs something the pinned crate lacks** (WSOK-01, WSOK-02).
The specification relays whole messages, with `permessage-deflate` negotiated
for each hop. `tungstenite` 0.30.0 has no deflate (read in its source: only a
header-parsing test names it). The Hub copies bytes and follows frame boundaries
just far enough to insert a ping (`openseat-proxy/src/upgrade.rs`,
`FrameTracker`), so browser and product negotiate compression end to end.
*Change:* keep the message relay, because close codes and size limits need it,
and state that v1 offers no extension on either hop. Measure code-server and
Jupyter without compression in X-06. The Hub has no evidence for a
message-level relay; budget for it as new work.

**6. The HTTP library hides what REQP-04 must refuse.** hyper drops
`Content-Length` beside `Transfer-Encoding` and merges equal repeated lengths
before a handler sees them (`openseat-proxy/src/framing.rs:11-19`). A check on
the parsed request passes its unit test and misses the attack. *Change:* name a
byte-level guard below the library in REQP-04, and copy `Guarded`. The Hub also
refuses equal repeated lengths; REQP-04 refuses only differing ones. Take the
stricter rule.

**7. Header names with underscores** (REQP-03). A WSGI or CGI product cannot
tell `X_OpenSeat_Studio_Request_Id` from the form with hyphens. The Hub strips
both; tested in `openseat-proxy/tests/rewrite.rs:651`. The proxy chapters mention
underscores only in host names. *Change:* compare reserved header names with
`_` read as `-`.

### Containers

**8. The default container network** (CNTR-05, HOST-03). The specification
leaves slirp4netns, the default of Podman 4.9, and sets `pasta` aside. Tested in
the Hub: through slirp4netns a container reached services on the host's own LAN
address; `pasta` did not on the runners tried (Hub spec
`experiments-containers.md`, C-E5). Podman 5 uses `pasta` by default, so the same
Studio would behave differently on Debian 13 and RHEL. *Change:* name `pasta`
explicitly and depend on `passt` when a container backend is configured. Deny
link-local and the host's own addresses on the launch unit (next item), except the
resolver the container uses. That the rule also covers the network process of a
container with split cgroups is reasoned, not tested: put it into X-10.

**9. Address rules do work on systemd 255** (SYSD-04, HOST-03). The
specification says that the BPF firewall is not generally available on Ubuntu
24.04 and sets no `IPAddress*` directive on a session. Tested in the Hub on that
release: `IPAddressDeny` holds; what silently does nothing is `SocketBindDeny`,
because the package is built without the BPF framework (Hub spec
`experiments-systemd.md`, E4 and "Other findings"). *Change:* correct the reason,
and deny `169.254.0.0/16` and `fe80::/10` on session units by default. That
closes the metadata address, which part 03 lists as an asset (AST-EGRESS),
without claiming an allow-list. An `IPAddressAllow` on a slice above overrides
the deny, so read both back.

**More traps for rootless Podman** (CNTR-01, CNTR-03, CNTR-05, X-10), all tested in the Hub, on
Podman 4.9.3 unless said otherwise (Hub spec `experiments-containers.md`):

- A restart of the person's `user@<uid>.service` kills every container and leaves
  state that needs `podman system migrate` (K7, R3). `check` should name it, and
  the start path needs a typed failure for it.
- After a memory kill `OOMKilled` stays false (K5). Read `oom_kill` from the
  cgroup's `memory.events` before and after, as the shim does.
- A container started from a system unit lands under the person's user manager,
  outside the unit's limits, unless cgroups are split (A2b). CNTR-01 already
  asks for split cgroups and readback; that combination is untried in both
  projects, so run X-10 first in Stage 3.
- Dropping all capabilities does not stop a set-uid root program; only
  `no-new-privileges` does (H3 to H5). Part 32 decides that flag for the launch
  unit only; it must also say what holds inside the container, where `sudo` for
  installing packages is the argument against it.
- `--env` values are visible in `podman inspect` and in storage (H7, H8). The
  bootstrap file of LCON-02 is right; keep every token out of the environment.
- Besides `containers.conf`, the host's default mounts file and OCI hooks also
  change a container, and default mounts do not show in `inspect` (CF3).

### Kubernetes

**10. The default AppArmor profile breaks sessions** (KUBE-01, KINS-02). Parts 35
and 36 do not mention AppArmor. Tested in the Hub on containerd with a new
AppArmor (Ubuntu 26.04): the default profile refuses every signal and trace
between processes of one container; the workload could not signal even its own
child (Hub spec `experiments-kubernetes.md`, U-E2). A terminal without Ctrl-C and
an agent that cannot stop its product are both unusable. *Change:* ship a
localhost profile like `openseat-content-1.apparmor`, a node label, and a probe
in `check` that signals a child.

**11. Watches end in more ways than one** (RECN-03; parts 35 to 37 do not say it). A version that is
too old arrives as an `ERROR` event with code 410 inside an HTTP 200, a small
cluster kept only about 220 revisions, and after an API restart even the
newest was refused (U-E9). *Change:* one sentence in the specification: every
410, in either form, means list again. `kube`'s watcher does this if its errors
are not treated as fatal; test it against a restarted API server.

**12. Reading the namespace needs no ClusterRole** (KINS-02, KINS-06). The
specification reports the Pod Security label state as unverified without a
cluster role. The API server authorises `get` on a namespace within that
namespace, and the Hub's Role does it with `resourceNames`
(`packaging/kubernetes/openseat-hub/templates/rbac.yaml:49-55`). *Change:* add
that rule to the Role and verify the labels in every installation.

Smaller points: `imageID` is not the digest in the reference (U-E8). A forced
delete lets a replacement exist while the old process still runs, about 2 s on
one node and without bound on a lost one (U-E9), which matters for two writers
on one home. A CPU **limit** of 100 m on the relay raised the slowest 1 % of
requests to 86 ms (U-E7); the Studio's agent shares the session's limit, so a
busy session can starve its own terminal. Node and host-network pods still reach
pods under a NetworkPolicy, so test with a control run that has none (U-E5).

### Sign-in

**13. OIDC library** (STK-04, DL-032). `openidconnect` 4.1 brings `rsa` 0.9 and
needs an ignore for RUSTSEC-2023-0071. The Hub's `oidc.rs` (995 lines) uses
`jsonwebtoken` with ring, is tested against dex and Keycloak, and needs no
ignore. *Change:* copy the Hub's module and drop `openidconnect` and `oauth2`.

**14. SAML library** (SIGN-05, DL-059, X-25). The Hub ran four libraries
against 61 responses. `saml-rs` 0.8 in its **default** profile returned a
subject that the provider had not signed; with `StrictRsaSha2` it accepted only
one harmless deviation, a signature beside its element. The `saml` crate passed
all 61, but is an alpha. `gamlastan`, the named fallback, accepted forged
subjects by default (Hub spec `sign-in-libraries.md`, Q5). *Change:* write
`StrictRsaSha2` and "the signature is a child of what it signs" into SIGN-05,
use the 61 cases as X-25, and replace the fallback by `saml`.
*Since then* `saml-rs` 0.8.0 failed on samples of the Studio's own and was
withdrawn; see `experiments/X-25/RESULT.md`. There the `saml` crate and the Hub's
wrapper passed the samples of the Studio too, but for encrypted answers.

### Agreement worth knowing

- `tmux` and the user bus: the Hub has no terminal sessions and no evidence on
  tmux moving shells into scopes. The rule of part 51 stands on X-05 alone.
- `PAMName=` on a transient unit: the Hub never uses it. X-01 has no precedent.
- yamux as a multiplexer is supported by use: the Hub held a WebSocket for over
  an hour through its relay (U-E7, `docs/kubernetes.md`). Its connection runs in
  the other direction, so X-16 and X-28 remain open.
- `RestrictSUIDSGID=yes` makes `openat2` fail with ENOSYS
  (`openseat-helper/src/unit.rs:1914`). HLPR-05 relies on `openat2`, so never add
  that directive to the Studio's helper unit, although it looks like free
  hardening and the Hub's own helper unit sets it.
- Without cgroup controllers systemd accepts limits and enforces nothing
  (E5). The readback of HOST-01 is necessary, not caution.

## 6. Limits of this review

The Hub was read, not run: "tested" cites the Hub's own tests and experiment
notes. Large files (`unit.rs`, `protect.rs`, `kind.rs`, most of `openseat-hub`)
were read in part. Leaf verdicts rest on the compile test; the file-level table
rests on a text search, because the code graph still showed its relations as
pending. The specification was read at the sections cited, so a rule elsewhere
may already answer a point; search before changing it.
