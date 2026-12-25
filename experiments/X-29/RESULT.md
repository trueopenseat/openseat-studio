# X-29: the PAM broker without capabilities

Run on 2026-12-25. **Pass** for the sandbox and for the end of hanging modules.
Three faults of the unit were found beside it; the first two need a change
before it can ship:

1. After a boot the unit does not start: `/run/faillock` does not exist.
2. A crash of the PAM child writes the typed password to disk.
3. The code for an unreachable directory depends on the PAM stack.

Ubuntu 24.04.5 in the [test host](../testhost/README.md), systemd
255.4-1ubuntu8.19, libpam 1.5.3-5ubuntu5.7, SSSD 2.9.4-1.1ubuntu6.12, OpenLDAP
2.6.10, `nonstick` 0.1.2, `openseat-shim` at `4689afc`.

    host-setup/accounts.sh     in the test host
    X-29/run.sh                prints output.txt
    X-29/core.sh               prints output-core.txt

`output.txt` is the second complete run, on a new machine. The first gave the
same result for every case. The broker is `probes/src/bin/pamd.rs`, a small
stand-in and not the product. `run.sh` writes the two units and the stack; the
stack is mine, with `pam_unix`, `pam_sss`, `pam_faillock deny=3` and the
account part of the distribution.

## The same cases in both units

"Shipped" has the empty capability sets, no network, `AF_UNIX` only and the
filter; "open" has none of these.

| Case | Shipped and open |
| --- | --- |
| Local and directory account, right password | accepted, all groups |
| `Studio-Test-Dir` for `studio-test-dir` | accepted, name as the directory writes it |
| Wrong password, unknown name, `root`, directory entry with uid 0 | `auth.invalid_credentials` |
| Directory entry with uid 70000 | `auth.not_permitted` |
| Local password must change; directory password expired | `auth.password_expired` |
| Local account expired or locked; directory account expired | `auth.invalid_credentials` |
| Right password after three wrong ones, local and directory | `auth.invalid_credentials`, tally with three lines |
| Directory stopped, nothing cached: directory account | `identity.directory_unavailable` |
| The same: local account | accepted |

The PAM results are the same too. No denial of a capability, an address family
or a system call was in the kernel log for this stack.

One difference: the tally file belongs to root under the shipped unit and to the
person under the open one, because the broker cannot change the owner. Each unit
judged the lock that the other had made. A person cannot read a file of root
with `faillock`; root can.

## Modules that the unit does not allow

| Module | Answer | Afterwards |
| --- | --- | --- |
| Opens a TCP connection | `identity.directory_unavailable` | works with a drop-in for the network |
| Calls `mount` | `identity.directory_unavailable`, child ended by SIGSYS | broker answers `ping` |

## Modules that do not end (deadline set to 5 s)

| Case | Answer | Processes of the unit one second later |
| --- | --- | --- |
| `pam_exec` with `sleep 60` | `auth.pam_timeout` | the broker alone |
| `pam_exec`; six more processes with sessions of their own that ignore SIGTERM | `auth.pam_timeout` | the broker alone |
| `pam_exec` that leaves these six and succeeds | accepted | the broker alone |
| Six such requests at once, four allowed | `auth.pam_timeout`; the two that waited after about 11 s | the broker alone |
| `sssd_pam` stopped by a signal | `auth.pam_timeout` | the broker alone |

The supervisor used `openseat_shim::sweep`. It ended up to nine processes in about
30 ms and needed no capability. `Accept=no` was in use throughout.

## The faults

**1. `/run/faillock`.** `/run` is empty after a boot, and no package of Ubuntu
creates this directory; `pam_faillock` does it at its first use. Until then
`ReadWritePaths=/run/faillock` ends the unit with status 226, and after five
tries the socket unit fails too. The package must create the directory, for
example with a `tmpfiles.d` line. A dash in front of the path should be no
answer, because the path then stays read-only; that was not run.

**2. Passwords in core dumps.** The filter ends a child by SIGSYS, which makes a
core dump. Ubuntu gives it to Apport, which is on by default.

| Unit | Dump | Password in it |
| --- | --- | --- |
| As specified, Apport as Ubuntu sets it | `/var/crash/….crash`, mode 0640 | **yes** |
| As specified, a handler that keeps all | yes | **yes** |
| `LimitCORE=0` | yes: Linux ignores 0 when a program takes the dumps | **yes** |
| `LimitCORE=1` | none | |
| Child makes itself not dumpable (`PR_SET_DUMPABLE`) | none | |

Any crash of a module does the same. The child should make itself not dumpable
before it reads the request, which `rustix` can do without `unsafe`. The broker
parent reads the request too and needs it as well.

**3. The stack decides the code.** With `common-auth` of the distribution a
stopped directory gives `auth.invalid_credentials`, because `pam_unix` fails
after `pam_sss` was skipped. `authinfo_unavail=die` on the line of `pam_sss`
gives `identity.directory_unavailable`. The stack that ships must have it, and
the documentation must say so for sites that write their own.

## A mode of 0000 for `/etc/shadow`

The shipped unit refuses the right password, the open one accepts it. That
confirms the limit stated for RHEL. On this Ubuntu the answer was
`auth.invalid_credentials`, not a sign that information is missing: `pam_unix`
then starts `unix_chkpwd`, for which AppArmor denied two accesses.

## Peers

The server's account is served, root gets `ping` only, and another account
cannot reach the socket. An unknown operation gives `pamd.bad_request`.

## Not run

- A comparison with `login` for each case, a RHEL host, Active Directory.
- The shipped package; its units were written by the script.
- A process that the kernel cannot end, below the supervisor.
