# Findings about the specification

Places where the specification of OpenSeat Studio contradicts itself, leaves
something open or cannot be built as written, and the reading that the code
takes. An entry goes when the specification says the same as the code.

| # | Section | Finding | What the code does |
| --- | --- | --- | --- |
| 1 | STK-07 | The client may link no crate of the server's list, but that list has hyper, tower and small crates for hashing and random bytes. The HTTP client of the same section and the shared types need them. | `cargo xtask check-deps` holds the crates that make a server, a backend or a root program out of the client. It does not hold hyper, hyper-util, http-body-util, tower, sha2, subtle, zeroize, getrandom, hmac, chacha20poly1305 and rustix. |
| 2 | LCON-01, LCON-02 | The contract stands in the crate `launch`, but the helper and the lifecycle need its types without the backends. | It stands in `types`, and `launch` exports it again. |
| 3 | LIFE-04 | A rule names the object status `gone`, which the list of statuses does not have. | `removed`. |
| 4 | CFG-01, part 92 | The example file must be valid and has keys of later stages; a value of a later stage must be refused. | A key of a later stage is accepted at its default and refused with `config.bad_value` at any other value. |
| 5 | AT-ADMN-04-3 | It tests the mode of a secret file with the Postgres store of stage 4. | The rule is tested with `server.tls_key_file`. |
| 6 | AGNT-01, `agent.url` | The key is an `https` address and the agent dials `wss`. | Nothing yet: every value is refused before stage 4. |
| 7 | `server.health_listen` | It belongs to a later stage, but has a default that names a listener. | The default is accepted, and nothing listens. |
| 8 | Acceptance cases of stage 1 | Several name JupyterLab, which is stage 2. | They run with code-server or the terminal. |
| 9 | STK-02 to STK-04 | No row for crates that the design needs: `base64`, `httparse`, `tracing-subscriber`, `tokio-stream`. | They are in the workspace table under the licences that the policy allows. |
| 10 | STK-04 | `listenfd` carries the mark that a person looks at it before it is used. | It is in the table at the version that the Hub uses. The look is still to be done by a person. |
| 11 | AT-ADMN-04-5 | It checks the repository of the specification. | It has no test here. |
| 12 | AGNT-03 | It is not clear whether `credential_ack` has a `seq`. | It has none, because it answers a frame and reports nothing. |
| 13 | HUB-06 rule 4 | `openseat-secrets` is named as a leaf, but depends on `openseat-types`, and its signer has a closed list of purposes. | `openseat-types` comes with it and is used by nothing else. The Studio signs with its own purposes. |
| 14 | Parts 23, 24 and 20 | The key table says "a duration" for several keys whose own section states a range. | The configuration checks the range of the section. A duration for which no section states one is above zero and at most 3650 days. |
| 15 | LCON-05 | `lifecycle.capabilities_ttl` may be `"0s"`, unlike the other durations. | Zero is accepted for this key. |
| 16 | LCON-06 | `FakeHost` is described with one deadline clock, but a deadline of the contract is a point of the monotonic clock of the process. | The fake compares deadlines with the monotonic clock and everything else with the fake clock. |
| 17 | LCON-06 | The fake has `foreign_object` and `planted_object`, which differ in the labels only. | One call, `plant`, with the labels. |
| 18 | DATA-01, SIGN-09 | A secret of an agent is found by a prefix of its hash, for which the tables give a binary column. | The first eight bytes of the hash, in a column of their own with an index. |
| 19 | REQP-04, DL-321 | The guard that is copied follows a connection until an upgrade; the specification does not say who tells it. | The handler of the upgrade calls `FramingWatch::set_opaque`, as in the Hub. |
| 20 | CLI-02, API-04 | Many operations are not written yet, and no code of the catalogue says so. | They answer `internal.unexpected`, and the log names the part that is missing. No release may contain one. |
| 21 | SYSD-01, HLPR-03 | A unit with `PAMName=` is planned to stay in its own control group. X-01 on Ubuntu 24.04 with systemd 255.4 showed the opposite: `pam_systemd` moves the main process to a scope of the user slice, the limits and `IPAddressDeny=` do not bind it, a stop leaves processes behind, and the start stays `activating` until its deadline. | The fallback of the part: no `PAMName=`. The helper makes `/run/openseat-studio/user-<uid>` for the first unit of an account and removes it with the last. |
| 22 | SYSD-02, SYSD-03, LCON-06 | A unit is said to carry no label, but L03, L04 and L11 need the installation and the session of a unit. | The property `LogExtraFields=` of the unit holds the installation, the session and the backend. Only root sets it and it holds no secret. |
| 23 | HLPR-03, HOST-05 | The operation `probe` names one attempt, while the canary makes all attempts on one session within one deadline. | `probe` takes a list of attempts and answers with one result for each. |
| 24 | HLPR-03, LCON-02 | It is not said when a start is judged against a unit that has the name already, relative to the placing of the material. | `Units::find` judges it first; on a conflict nothing is made, placed or removed. |
| 25 | PROD-02 | With the command as written, code-server 4.150.0 listens on a port of the host in use and puts a socket into the home (X-05). | The definition also has `--session-socket` and `--vscode-option agent-host-path=`, both in the runtime directory. |
| 26 | STYP-02 | The home of a probe "names an empty directory". code-server writes into its home even for `--version`, and does not end where it cannot (seen with 4.150.0). | Each command has a new, empty, writable home of its own, which is removed after it. |
| 27 | STYP-02 | An answer is kept until the file changes. A command that failed once for a lack of memory would then block the type for good. | A version, in range or not, is kept. A failure and a missing answer are not, so the next start looks again. |
| 28 | SOPS-01 | The account is resolved at step 2 and the access lists are read at step 3. A person without an account on a closed backend would learn that the backend exists. | The access lists are read when the backend is chosen, before the account. |
| 29 | STYP-01, API-04 | `session_type.definition_invalid` has no HTTP status, and the answer of a start with such a type is not stated. | `session_type.unavailable` with that reason. |
| 30 | STYP-02 | A type without its product stays in the list of types "with the reason", but the answer of `session_type.list` has no member for one. | The optional member `unavailable`. |
| 31 | SYSD-05, STYP-02 | The product commands run in the unit of the server, and code-server is a program with a just-in-time compiler. | The unit of the server must not have `MemoryDenyWriteExecute=`. |
| 32 | API-05, `backend.status` | A backend that does not answer is `launcher.unavailable`, but the answer has the member `available`. | It is an entry with `available` false and nine protections that are not shown. |
| 33 | CLI-05 | A confirmation names what it destroys, but the label of a token comes only from a list that a browser may read. | `token revoke` names the id. `session delete` reads the handle only where it asks a person. |
| 34 | CLI-03 | The layout of the credentials file is not given. | A TOML file with one token for each server address, private to its owner. A file that others can read is refused. |
| 35 | AGNT-02 steps 4 and 7 | No column says which credential a launch token gave, and nothing says how an overlap of 60 s is stored. | `replaced_by` of the token names its first credential, and `revoked_at` of a replaced credential lies 60 s ahead. A secret is revoked when that time has come, and a revocation brings it forward. |
| 36 | AGNT-02 step 3, AGNT-03 | `hello` carries the handle, but the check names the session and the generation only. | Another handle is `agent.wrong_session` too. |
| 37 | AGNT-03 | A `detail` above 200 characters and a `log` frame above 64 KiB are not in the list of what closes a connection. | Both are cut, and the connection stays. |
| 38 | AGNT-04, part 41 | At the limit of streams AGNT-04 says `agent.stream_refused` and the admission table of the proxy `agent.not_connected`. | The channel says `agent.stream_refused` with the reason `limit_reached`, before the agent is asked. The proxy decides what a person sees. |
| 39 | SYSD-01, HLPR-01 | `stop_session` and `delete_session` have a session id, but `stop` and `delete` of the launcher get a reference without one. | The two operations have no session id. The nonce names the incarnation, which is stricter. |
| 40 | SYSD-01 | The unit has the user, the group and the groups, but not how they are written. | The user by name, so that systemd takes the account over, and the groups by number, so that a group name with another meaning cannot come in. |
| 41 | HOST-05, BKND-02 | A failed attempt removes the entry of the evidence, but then a protection that failed and one that nobody tried look alike. | A failed attempt stays in the file as failed, and the protection is `missing` with what was seen. |
| 42 | HOST-05 | Evidence rests on the version of the agent, which only the package manager knows without running the agent as root. | The version is that of the installed package, or null. The size, the inode and the time of the program file are a fact of their own, so a replaced agent ends the evidence. |
| 43 | HOST-05, L16 | The attempt to trace needs `ptrace`, which is a call that this code base cannot make without unsafe code. | The other account opens the memory file of the process, which passes the same check of the kernel, and sends the signal 0. |
| 44 | ORIG-02, OPEN-05 | The relation of the two hosts needs the Public Suffix List "it ships with", but part 05 names no source, and the list has the licence MPL-2.0. | It is read at the start from the package `publicsuffix` of the host. Without it the level `full` is not confirmed: an open is refused, and `check` names the package. An entry for the content domain itself is reported and does not count for the relation. |
