# Build plan of stage 1

Twelve packages, A to L, that can be built at the same time. A package is
done when its acceptance cases pass, with formatting, lints and all tests
clean. The ids are those of the specification of OpenSeat Studio.

What the Hub already has, file by file, is in [hub-reuse.md](hub-reuse.md).
Paths under "From the Hub" are below `crates/` of the Hub unless they begin
with another directory. Where the code had to choose a reading of the
specification, [spec-findings.md](spec-findings.md) says so.

## What exists

- `openseat-studio-types` is complete for the stage: ids, handles, time,
  errors, configuration, sessions and their transitions, the launcher
  contract, the frames of the helper, the PAM broker and the agent, session
  types, presets, audit events, authorisation, the operation table and the
  bodies of the API.
- `openseat-studio-store` has every table of the stage, the traits of all
  queries, the opening, the lock, the migrations, the lease and the writing
  of audit events. The other queries answer an error.
- `openseat-studio-agent::channel` is the byte stream over a WebSocket with
  yamux and frames, for both ends.
- `openseat-studio-launch` has the client of the helper, a launcher in
  memory (`fake`, feature `test-support`) and the list of the conformance
  cases.
- `openseat-studio-proxy` has the framing guard and the origin rules.
- `openseat-studio-server` routes every operation of the stage to the module
  of its area and answers refusals as problem documents.
- Everything else has its public interface, and answers a clear error.

## Rules for all packages

1. A package writes only the files that it owns. An interface that another
   package owns is changed by that owner, on request, in a small change of its
   own.
2. Nothing pretends. A function that is not written returns
   `Error::unfinished`, and a test double lives in a test or behind the
   feature `test-support`.
3. A change and its audit event are written in one transaction:
   `SqliteStore::begin`, the statements, then `finish`. Lifecycle and agent
   writes use `begin_under_lease`. The queries stand in
   `crates/openseat-studio-store/src/sql/`, which SQLite and Postgres both
   compile, with `$1` for a parameter; `scripts/postgres-tests.sh` runs their
   tests on Postgres.
4. A test whose rows belong to another package puts them in with
   `SqliteStore::seed`, and moves to the real call once that exists.
5. Code from the Hub is copied with a header that names its path and its
   revision. The only crates that are dependencies are `openseat-secrets` and
   `openseat-shim`, at the revision of the workspace table;
   `openseat-store` and `openseat-auth` never are. `cargo xtask check-deps`
   holds this and one version of SQLite.
6. No failure text carries a secret, a path of another person or an internal
   detail. What only the operator may see goes to the log.

## Shared files

| File | Owner | How the others change it |
| --- | --- | --- |
| `Cargo.toml` of the workspace, `Cargo.lock`, `deny.toml`, `rust-toolchain.toml` | the coordinator | A new dependency is asked for, with its reason and its place in the stack chapter |
| `crates/openseat-studio-types/` except the files of I and J | the coordinator | A small change that adds; no name or wire form changes without asking its users |
| `Cargo.toml` of a crate | the package that owns the crate; for `auth` it is A, for `store` F, for `helper` B, for `server` H | One line, added by the package that needs it |
| `crates/openseat-studio-store/src/{repo,model}.rs`, `migrations/` | F | Ask. Before the first release the one migration is edited; after it only new ones are added |
| `crates/openseat-studio-server/src/lib.rs` | H | Ask |
| `.github/workflows/`, `NOTICE`, `README.md`, `docs/` | the coordinator | L adds the job for packages, C the one for host tests, K the one for browsers |

## The packages

### A. Sign-in, tokens and users

- **Requirements:** AUTH-01, AUTH-07, AUTH-08, AUTH-09, AUTH-10, ACCS-01
- **Sections:** SIGN-01, SIGN-02, SIGN-08 to SIGN-11, SIGN-15
- **Cases:** AT-AUTH-01-1 to -6; AT-AUTH-07-1 to -10; AT-AUTH-08-1 to -7; AT-AUTH-09-1 to -8; AT-AUTH-10-1 to -8; AT-ACCS-01-2, -3, -6, -8
- **Owns:** `crates/openseat-studio-auth/` without `src/identity.rs`; `crates/openseat-studio-store/src/sqlite/{users,sign_ins,tokens}.rs`; `crates/openseat-studio-server/src/api/{account,users}.rs`
- **From the Hub:** `openseat-auth/src/{local,session,limit,token,proof,device}.rs`
- **Uses:** `Store` (users, sign-ins, tokens), `Clock`, `authz`
- **Offers:** `Auth` and its methods, `Admitted`, `users::*`. Everybody who serves a request calls `admit_cookie` and `admit_token`
- **Waits for:** Nothing. Deliver `create_user`, `user`, `admit_cookie` and `admit_token` first: E, F, G and H replace seeded rows with them.
- **Note:** The answer to a device poll has the word forms of RFC 8628 (`authorization_pending` and so on), which the caller of `poll_device` makes from the four codes. `last_active_at` is written at most once in 60 s.

### B. Host accounts and the root helper

- **Requirements:** IDEN-01, IDEN-02, IDEN-03, IDEN-08
- **Sections:** SIGN-12 to SIGN-14, HLPR-01 to HLPR-06, SYSD-05
- **Cases:** AT-IDEN-01-1, -2, -3, -4, -6, -7, -8; AT-IDEN-02-1 to -8; AT-IDEN-03-3 to -5; AT-IDEN-08-1
- **Owns:** `crates/openseat-studio-helper/` without `src/units.rs` and `src/units/`; `crates/openseat-studio-auth/src/identity.rs`; `crates/openseat-studio-store/src/sqlite/pins.rs`
- **From the Hub:** `openseat-helper/src/{server,files,log}.rs`; the list of hostile requests of `tests/hostile.rs`
- **Uses:** `helper` protocol and `Policy`, `Units` (from C), `Store` (pins)
- **Offers:** `accounts::Accounts`, `identity::{Accounts, ChildLookup, lookup_here}`, the running helper
- **Waits for:** C only for a start on a real host; until then a test double of `Units` in its own tests.
- **Note:** The lookup blocks, so it runs in a child that is ended at the limit. The refusals keep the fixed order of SIGN-12. The helper unit never gets `RestrictSUIDSGID=`: `openat2` fails under it (DL-329).

### C. systemd units, the backend and its conformance

- **Requirements:** LNCH-01, LNCH-02, LNCH-03, LNCH-07
- **Sections:** LCON-01 to LCON-06, SYSD-01 to SYSD-07, HOST-01 to HOST-06, BKND-02 (the canary)
- **Cases:** AT-LNCH-01-1 to -3; AT-LNCH-02-1, -2; AT-LNCH-03-1 to -7; AT-LNCH-07-1 to -8
- **Owns:** `crates/openseat-studio-launch/`; `crates/openseat-studio-helper/src/units.rs` and `src/units/`; the host tests `scripts/host-tests.sh` and `scripts/boot-systemd-ns.sh`
- **From the Hub:** `openseat-helper/src/systemd.rs` first, `unit.rs` in part; `openseat-exec/src/conformance/*`; `scripts/{boot-systemd-ns,host-tests}.sh`; the harness of `openseat-helper/tests/host_systemd.rs`
- **Uses:** `HelperClient` (written), `Units`, `UnitSpec`, `DENIED_ADDRESSES`
- **Offers:** A working `SystemdLauncher`, `conformance::run`, and `FakeHost` for D to H
- **Waits for:** Nothing for the fake and the suite (the fake passes all 24 cases first). B for a start through the helper.
- **Note:** `Type=exec`; a start is answered only after the unit has left `activating`, where `inactive` with a queued job counts as `activating`; an exit status of 200 to 243 is named in the detail of `launcher.start_failed` (DL-320). `IPAddressDeny=` has `DENIED_ADDRESSES` and is read back; it is never reported as `network_policy` (DL-324). systemd may spend `TimeoutStopSec=` several times: the helper answers within the 40 s of the operation and does not wait for the rest.

### D. The session agent

- **Requirements:** TYPE-01, TYPE-04, PRXY-04
- **Sections:** AGNT-01, AGNT-02, AGNT-04 to AGNT-06 (the side of the agent), PROD-01, PROD-05, WSOK-04
- **Cases:** AT-TYPE-01-1 to -4; AT-TYPE-04-1 to -4; AT-PRXY-04-1, -3, -4
- **Owns:** `crates/openseat-studio-agent/`
- **From the Hub:** `openseat-shim` as a dependency for `sweep`, `signals` and `outlog`; `openseat-exec/src/connect.rs`; the prototype of X-28
- **Uses:** `agent` protocol, `Plan`, `BootstrapFile`, `channel`
- **Offers:** The agent binary; the module `channel` for E. Its interface is fixed: a change is agreed with E
- **Waits for:** Nothing: its tests speak the server side of `channel`.
- **Note:** The module `channel` is written and tested. The canary token starts no connection. Shared loopback: the owner of a listener is checked before and after the connection.

### E. The agent endpoint

- **Requirements:** SESS-11
- **Sections:** AGNT-01 to AGNT-05, AGNT-07 (the side of the server)
- **Cases:** AT-SESS-11-1 to -8
- **Owns:** `crates/openseat-studio-server/src/agents.rs` and `src/agents/`; `crates/openseat-studio-store/src/sqlite/agent_credentials.rs`
- **From the Hub:** none; `openseat-agent/src/mux.rs` for its reasons only
- **Uses:** `channel`, `Store` (agent credentials, sessions), `agents::Events` (from F)
- **Offers:** `Agents` as `Channels`; the calls of `Events` in the order of the frames
- **Waits for:** Nothing: `Events` has a test double in its own tests. The rows of sessions are seeded until F has written them.
- **Note:** A launch token is spent with the first `welcome` and not sooner. A secret is looked up by its first eight bytes and compared in constant time.

### F. The session lifecycle

- **Requirements:** SESS-01, SESS-02, SESS-03, SESS-05, SESS-06, SESS-07, SESS-08, STOR-03, LNCH-06
- **Sections:** LIFE-01 to LIFE-06, SOPS-01 to SOPS-06, RECN-01 to RECN-07, BKND-01, BKND-03, DATA-01 to DATA-03
- **Cases:** AT-SESS-01-1 to -3; AT-SESS-02-1 to -3; AT-SESS-03-1 to -3; AT-SESS-05-1 to -6; AT-SESS-06-1 to -4; AT-SESS-07-1, -2; AT-SESS-08-1 to -4; AT-STOR-03-1, -2; AT-LNCH-06-1 to -3
- **Owns:** `crates/openseat-studio-server/src/lifecycle.rs` and `src/lifecycle/`; `crates/openseat-studio-store/` without the query files of the others, so also `Cargo.toml`, `migrations/`, `src/{lib,repo,model}.rs` and `src/sqlite/{mod,installation,sessions,idempotency}.rs`
- **From the Hub:** `openseat-store/src/conformance/*` for the shape of the suite
- **Uses:** `Session`, `Transition`, `Launcher`, `Backends`, `identity::Accounts` (B), `Agents` (E), `catalogue::resolve` (I)
- **Offers:** `Lifecycle`, `Events`, `Resume`; the writes `begin_under_lease` and `finish` for every query file
- **Waits for:** Nothing: `FakeHost` and `FakeClock` carry its tests. Deliver `create_session`, `session` and `change_session` first.
- **Note:** The object row is written in the transaction of the start, before the backend is asked. The cleanup of all tables is here (`clean_up`).

### G. The proxy of the session hosts

- **Requirements:** PRXY-01, PRXY-02, PRXY-03, PRXY-06
- **Sections:** ORIG-01 to ORIG-05, REQP-01 to REQP-05, WSOK-01 to WSOK-03, WSOK-05
- **Cases:** AT-PRXY-01-1 to -6; AT-PRXY-02-1 to -8; AT-PRXY-03-1 to -11; AT-PRXY-06-1 to -7
- **Owns:** `crates/openseat-studio-proxy/`; `crates/openseat-studio-store/src/sqlite/content_cookies.rs`
- **From the Hub:** `openseat-proxy/src/{framing,origin}.rs` (copied), `rewrite.rs`, `forward.rs`, `content_session.rs`, `upgrade.rs` in part, with the cases of their tests
- **Uses:** `Channels` (E), `Resume` (F), `Store::content_access`, `Config`
- **Offers:** `Proxy::{handle, ticket, close_session}`
- **Waits for:** Nothing: `Channels` has a test double in its own tests.
- **Note:** `framing::Guarded` stands below hyper on every browser connection, with raw-byte tests over a socket (DL-321). Reserved header names are compared with `_` read as `-`, and `Content_Length` and `Transfer_Encoding` are removed. `Sec-WebSocket-Extensions` is removed on both hops, none is offered, and a product that selects one is `proxy.upstream_invalid` (DL-322).

### H. The HTTP server, the session API and the audit log

- **Requirements:** INTF-04, ACCS-02, ACCS-03, ADMN-02, ADMN-05
- **Sections:** API-01 to API-06, SIGN-16, AUDT-01 to AUDT-04, CFG-06, part 42 on the listener
- **Cases:** AT-INTF-04-1 to -4; AT-ACCS-02-1 to -6; AT-ACCS-03-1, -2, -3, -4, -5, -7, -8, -9, -10, -11; AT-ADMN-02-1 to -4; AT-ADMN-05-1 to -4
- **Owns:** `crates/openseat-studio-server/` without the files of the others, so also `Cargo.toml`, `src/{lib,serve}.rs` and `src/api/{mod,sessions,audit}.rs`; `crates/openseat-studio-store/src/sqlite/audit.rs`
- **From the Hub:** `openseat-hub/src/listener.rs` as a pattern, `openseat-telemetry/src/request_id.rs`
- **Uses:** `ops::OPERATIONS`, `authorize`, `Auth` (A), `Lifecycle` (F), `Proxy` (G), the routes of K
- **Offers:** The running server: `App`, `serve::run`, `api::routes`, `api::problem`; the texts of the error catalogue
- **Waits for:** A and F for the whole cases. The router, the listener, the description, the errors and the audit queries need nobody.
- **Note:** The route table is written: each row of the operation table is routed and answers a clear error. The two listeners share the connection code with `Guarded`.

### I. Catalogue and session types

- **Requirements:** TYPE-06, TYPE-07, TYPE-08, TYPE-09, ENVR-01, ENVR-02
- **Sections:** STYP-01 to STYP-05, LEDG-01, PRST-01 to PRST-05
- **Cases:** AT-TYPE-06-1 to -4; AT-TYPE-07-1 to -5; AT-TYPE-08-1 to -6; AT-TYPE-09-1 to -3; AT-ENVR-01-1 to -4; AT-ENVR-02-1 to -6
- **Owns:** `crates/openseat-studio-server/src/catalogue.rs`, `src/api/catalogue.rs`; `crates/openseat-studio-types/src/{session_type,catalogue}.rs` with the definition files beside them
- **From the Hub:** none
- **Uses:** `Definition`, `Preset`, `ResourceProfile`, `Capabilities`
- **Offers:** `App::catalogue`, which `lifecycle::Parts` has too. A start of F calls `backend`, then resolves the account, then calls `resolve`; a resume calls `recheck`; the launch request takes `launch` and an agent that connects takes `plan`. `named` and `is_undecided` are for the audit event. H spawns `warm` when it serves. H and K read `offer`; J reads `definitions`, `installed` and, for `--probe-external`, `catalogue::mirror::compare`. A test calls `assume_installed`, because no product is on its host
- **Waits for:** Nothing. Deliver `resolve` first.
- **Note:** The definitions, their checks and the resolution to a plan are written in the types crate with tests. What is new: what is installed on the host, the mirror of the extensions, and the offer to one person.

### J. The command line and `check`

- **Requirements:** INTF-05, ADMN-04, LNCH-08, PRXY-05, DEPL-06
- **Sections:** CLI-01 to CLI-07, CFG-01 to CFG-05, BKND-02 (the report), OPEN-04, OPEN-05, HUB-06
- **Cases:** AT-INTF-05-1 to -4; AT-ADMN-04-1 to -5; AT-LNCH-08-1, -2; AT-PRXY-05-1 to -7; AT-DEPL-06-1, -2
- **Owns:** `crates/openseat-studio-cli/`; `crates/openseat-studio-server/src/check.rs` and `src/check/`; `crates/openseat-studio-server/src/api/admin.rs`; `crates/openseat-studio-types/src/config/`; `xtask/`
- **From the Hub:** `openseat-cli/src/{client,output,config}.rs`, `cmd/login.rs`
- **Uses:** `ops`, `api`, `Config`, `options_for_check`, `Launcher::check` (C)
- **Offers:** The commands, the client and `check::run`
- **Waits for:** H for the client against a real server; before that a small HTTP server in its tests. C for the canary.
- **Note:** The client uses `reqwest`, not the HTTP library of the Hub. `check` runs beside a server: it opens the database with `options_for_check` and nothing else.

### K. The pages

- **Requirements:** INTF-01, SESS-04
- **Sections:** WEB-01 to WEB-03, WEB-05, OPEN-01 to OPEN-03
- **Cases:** AT-INTF-01-1 to -4; AT-SESS-04-1 to -8
- **Owns:** `crates/openseat-studio-server/src/web.rs` and `src/web/`, with templates, styles and scripts
- **From the Hub:** `dashboard/` (the build files, `dom.ts`, `api.ts`, `session.ts`, the tokens), `browsers.yml`
- **Uses:** `Auth` (A), `Lifecycle` (F), `catalogue::offer` (I), `Proxy::ticket` (G)
- **Offers:** `web::routes`, and the pages of refusals for G and H
- **Waits for:** A for the sign-in, F and G for the way to a session. The pages themselves can be built on seeded rows.
- **Note:** Every action works as a form without a script. The device approval and the forced change of a password are pages of this package.

### L. Packages and the PAM broker

- **Requirements:** DEPL-01
- **Sections:** INST-01 to INST-06, SIGN-04
- **Cases:** AT-DEPL-01-1 to -8
- **Owns:** `packaging/`, `crates/openseat-studio-pamd/`, `scripts/build-deb.sh`, `tests/e2e/`
- **From the Hub:** `openseat-pam` nearly whole with its tests; `packaging/deb/*`, the units, `tests/e2e/install.sh`
- **Uses:** `pamd` protocol, the paths of `names`
- **Offers:** The Debian package of the server and the one of the client; the installed broker
- **Waits for:** All others for the whole case. The broker, the units and the install itself need nobody.
- **Note:** The broker gets no capability (DL-231). A request has a supervisor that becomes the reaper and ends every descendant, not only the process group (DL-319); `openseat-shim` has the sweep. The crate `nonstick` stands in the workspace table; this package adds it to the broker and the PAM headers to CI.

## Order

All twelve can start now. The calls that the most others need come first in
their package: `create_user`, `user` and `admit_cookie` (A), `create_session`,
`session` and `change_session` (F), `catalogue::resolve` (I), the fake passing
the suite (C). The first whole path is sign in, start, open, stop: A, B, C, D,
E, F, G and H together, on a host with systemd. Then K, J and L close their
cases.

A case that runs through several packages is proved by its one owner above,
who calls the others through their public interfaces. A case that names a
part of a later stage is proved for the parts that exist.

## Stage 2: the notebook types

Package I proves TYPE-02, TYPE-03 and TYPE-05 (AT-TYPE-02-1 to -3,
AT-TYPE-03-1 to -3, AT-TYPE-05-1 to -3). The definitions, the refusals and the
warnings are tested everywhere. The products run in `tests/products.rs` of the
agent, when `OPENSEAT_STUDIO_TEST_PRODUCTS` names a directory with `jupyter`
and `julia`, and in the browser with `at_type_02_notebooks_with_real_products`
of the server's `tests/pages.rs`, which needs root and is ignored without it.

## Cases that wait for a later stage

| Stage | Cases |
| --- | --- |
| 2 | AT-ACCS-01-1, AT-ACCS-01-4, AT-ACCS-01-5, AT-ACCS-01-9, AT-ACCS-03-6, AT-AUTH-07-11, AT-IDEN-03-1, AT-IDEN-03-2, AT-IDEN-03-6, AT-IDEN-08-5, AT-IDEN-08-7 |
| 3 | AT-PRXY-04-2 |
| 4 | AT-IDEN-01-5, AT-IDEN-08-2, AT-IDEN-08-3, AT-IDEN-08-4, AT-IDEN-08-6, AT-IDEN-08-8 |
| 6 | AT-ACCS-01-7, AT-IDEN-03-7 |

## Experiments of the stage

X-01 (the restart half), X-03, X-04, X-05, X-06, X-28 and X-29 run beside the
packages, under `experiments/`. C waits for X-01 and X-03 before it claims
what they measure, D for X-04, X-05 and X-28, G for X-05 and X-06, L for X-29.
Until then the fallback of the specification holds.

## Left to the packages

Things that the types crate could hold and does not, because one package
alone needs them:

- A: the word forms of the device flow, the rules of a password.
- C: the property list of the unit and its readback; the evidence file of the
  canary.
- D: the tmux command line and the reading of listening sockets.
- F: the ranges of durations that parts 20, 23 and 24 state beyond "above
  zero" are checked in `config/`: F and E tell J the ranges, J enters them.
- G: the list of reserved headers, the pages of the way to a session, the
  signing key of the exchange. The signer of `openseat-secrets` has a closed
  list of purposes, so G writes its own over `hmac`.
- H: the description of the API and the texts of the error catalogue
  (`api::ErrorEntry`).
- J: the remaining client commands. `ops::OPERATIONS` is the list to test
  them against.
