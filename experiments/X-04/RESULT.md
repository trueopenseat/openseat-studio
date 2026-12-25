# X-04: account lookups

Run on 2026-12-25. **Fail**, by the criterion about stale answers. The deadline
holds. The RHEL-family half was **not run**.

Ubuntu 24.04.5 in the [test host](../testhost/README.md), glibc 2.39-0ubuntu8.13,
SSSD 2.9.4-1.1ubuntu6.12 with the LDAP provider and default cache times,
OpenLDAP 2.6.10, `passwd: files sss systemd`. The lookup runs in a child process
that is killed at 5 s. Three ways: `nix` 0.32.0, `uzers` 0.12.2 and `getent`.

    host-setup/accounts.sh    in the test host
    X-04/run.sh               prints output.txt and output-stale.txt

`output-stale.txt` is from a second run of the last part. In the first one the
script had not deleted the account; that part of `output.txt` counts only for
the lookup that hung.

## Results

20 lookups for each cell while the directory can be reached, 8 otherwise, 2 for
the hung daemon. Times are medians and hold for emulation only.

| Situation | Local account | Directory account | Name that does not exist |
| --- | --- | --- | --- |
| Reachable, cache expired | 138 ms | 253 ms | none, 119 ms |
| Reachable, repeated | 111 ms | 106 ms | none, 91 ms |
| Blocked, cached before | right; **1 of 48 killed at 5 s** | the cached entry | none |
| Blocked, nothing cached | right, once 2.6 s | **"no such account"** | none |
| SSSD stopped | right | **entry without its groups** | error (`nix`), none (others) |
| SSSD stopped, its map files deleted | right | error (`nix`), none (others) | the same |
| `sssd_nss` hangs | **killed at 5 s**; `getent passwd` answers | killed at 5 s | killed at 5 s |

"Blocked" was tried with packets dropped and with connections refused.

The stale answer: the account was deleted in the directory while SSSD could not
reach it. After `sss_cache -E` and a restart of SSSD, all three ways still gave
the account with all groups. When the directory was back, all three said that it
does not exist.

## Findings

1. **An old answer looks like a fresh one.** glibc has no field for it. This is
   what the fail criterion describes.
2. **`getent`, the fallback, changes nothing here.** It asks the same library,
   gets the same old answer, and has the same exit status 2 for "no such account"
   and for "SSSD does not run". It gives less than `nix`.
3. **An unreachable directory reads as "no such account".** With nothing cached
   SSSD itself says "not found". Only a stopped SSSD gives an error.
4. **Groups can be missing without an error.** With SSSD stopped, and in one run
   with connections refused, the entry came back with the primary group alone.
   `getgrouplist` has no way to report that a source failed. A session would start
   without the groups of the person, and an access rule on groups would judge the
   wrong set.
5. **`uzers` hides errors.** Its result is `None` for an error and for a missing
   account. It also drops a group whose number has no name. `nix` has
   `Result<Option<_>>`, so it can tell the two apart where glibc does.
6. **Local accounts depend on SSSD too**, because the list of groups asks every
   source. With a hung `sssd_nss` nobody gets a session.
7. The child process with a deadline is needed. It worked in every case.

## What it means for the design

- Keep the child with a deadline. Use `nix::unistd::{User, getgrouplist}` in
  place of `uzers`.
- Do not switch to the fallback. The gap is in what the host knows, not in how
  the Studio asks.
- Decide what a cached answer is worth. The honest position is that the cache of
  SSSD is the host's decision, as sign-in already states for passwords, and that
  the Studio says so. A stricter helper could ask SSSD over D-Bus whether its
  domain is online; that needs its `ifp` responder, which is not on by default,
  and was not tried.
- Compare the groups at a start with those of the sign-in or of the last start,
  and refuse or warn when all groups of the directory have gone at once.
- Do not promise that `identity.no_account` and
  `identity.directory_unavailable` can always be told apart.

## Not run

RHEL family, Active Directory, enumeration, and other cache settings of SSSD.
