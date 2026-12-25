# X-03: starting a process as the person

Run on 2026-12-25. Verdict for each of the two routes:

| Route | Verdict |
| --- | --- |
| systemd does it (`User=` in a transient unit) | **pass** for ids, groups and descriptors; privilege can be regained unless `NoNewPrivileges=` is set, which the design leaves off on purpose |
| A program does it itself, no `unsafe` | **fail as written**; it works with `rustix` alone after two changes |

Ubuntu 24.04.5 in the [test host](../testhost/README.md), systemd 255.4, Rust
1.97.0, `rustix` 1.1.7, `nix` 0.32.0. The crate `probes/` has
`unsafe_code = "forbid"`. `X-03/run.sh` prints `output.txt`.

## systemd

One local account and one directory account, each with three more groups, with
and without `NoNewPrivileges=`:

- The uid, gid and groups are exactly those of the account. No group of root.
- No capability in the effective, permitted, inheritable or ambient set. The
  bounding set is full.
- Descriptors: 0 is `/dev/null`, 1 and 2 are the journal. Nothing else.
- Umask 0022, open files 8192 soft and 65536 hard, as set.
- A setuid program of root gave uid 0 back and read `/etc/shadow`. With
  `NoNewPrivileges=yes` it did not.

`SupplementaryGroups=` **adds** to the groups that the name service gives. It
cannot remove one: a unit with `SupplementaryGroups=docs` had `docs` and all the
others.

systemd adds variables to those that the unit names: `INVOCATION_ID`,
`JOURNAL_STREAM`, `SYSTEMD_EXEC_PID`, `MEMORY_PRESSURE_WATCH` and
`MEMORY_PRESSURE_WRITE`. A PAM stack with `pam_systemd` adds
`DBUS_SESSION_BUS_ADDRESS` and three `XDG_SESSION_*`.

## Without systemd

| Attempt | Result |
| --- | --- |
| `CommandExt::groups` | not in stable Rust 1.97 (`E0658`, issue 90747) |
| `CommandExt::uid` and `gid` | removes **all** supplementary groups |
| `rustix`, change of uid first and the bounding set after it | `EPERM`: the capability for it is gone |
| `rustix`, bounding set first, then groups, gid, uid, capabilities, `no_new_privs`, check, exec | right for both accounts; no capability left |
| A setuid program afterwards | uid 0 only without `no_new_privs`. The empty bounding set does not prevent it: root without a capability still owns `/etc/shadow` |
| A descriptor that the caller left open | goes through to the new program |

Every call works on the thread that makes it, so the program must have one
thread. The name-service lookup opens descriptors of its own, all of them
close-on-exec.

`rustix` can list the open descriptors, but neither it nor the standard library
can close one by its number without `unsafe`. `nix::unistd::close` can.

## What it means for the design

1. Let systemd do it, as planned. Nothing needs the second route on this
   backend.
2. If the second route is ever needed: change the order of its steps, use
   `rustix` and not `CommandExt` for the groups, and add the feature `thread` of
   `rustix`, which the list of the stack does not have.
3. "No regain of privilege" and "`NoNewPrivileges=` off by default" exclude each
   other. The criterion should ask for it only where the setting is on.
4. A list of the variables of a session cannot be exact. The five of systemd are
   harmless, but a test must allow them.
5. The agent should mark or close unknown descriptors with `nix`, or rely on
   systemd for it, which passed.
