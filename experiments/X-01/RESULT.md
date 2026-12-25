# X-01: sessions as systemd units

Run on 2026-12-25 in the [test host](../testhost/README.md): Ubuntu 24.04.5,
systemd 255.4-1ubuntu8.19, kernel 6.8.0-155-generic, libpam 1.5.3-5ubuntu5.7,
tmux 3.4-1ubuntu0.3. This covers the `systemd` backend and a restart. The
upgrade of a binary, the real server and helper, and the other backends were
**not run**.

| Way to start the unit | Verdict |
| --- | --- |
| `PAMName=` with a stack that has `pam_systemd` (first choice of the design) | **fail**: no limit holds, and a stop leaves the product running |
| `PAMName=` with a stack without `pam_systemd` (fallback C) | **pass**, but not with `Type=exec` |
| No `PAMName=` (fallback A) | **pass** for limits, stop and restart; **nothing judges a directory account that has expired** |
| `PAMName=` in any form with `Type=exec` | **fail**: the unit never becomes active |

    host-setup/accounts.sh, host-setup/stubs.sh    in the test host
    X-01/pam.sh, types.sh, unit.sh, more.sh, changed.sh, cpu.sh, helper.sh, tmux.sh

Each prints the `output-*.txt` of its name. An agent stand-in runs a small
product as its child. The server and helper are stand-ins; a driver makes the
same D-Bus call as the helper would.

## With `pam_systemd`

The main process moves to `/user.slice/user-1000.slice/session-c1.scope` before
it runs. The cgroup of the unit is empty, and holds the limits:

| | Unit, 0 processes | Scope, 5 processes |
| --- | --- | --- |
| `cpu.max` | 50000 100000 | max |
| `memory.max` | 256000000 | max |
| `pids.max` | 64 | max |

- A stop took 33 ms and reported an empty cgroup. The product was still running
  after 12 minutes. `loginctl terminate-session` did not end it;
  `loginctl kill-session --signal=KILL` did.
- Closing the login session of a running unit killed its agent.
- `IPAddressDeny=` does not hold: all six denied addresses could be reached.

Without `pam_systemd` in the stack the process stays in the unit, so that module
causes the move.

## `Type=exec`

| | Program missing | Good program |
| --- | --- | --- |
| No `PAMName=`, default type | reported active, failed after that | active |
| No `PAMName=`, `Type=exec` | **`failed`, status 203, after 0.5 s** | active |
| `PAMName=`, default type | | active, also when PAM refuses a moment later |
| `PAMName=`, `Type=exec` | | **stays `activating`; killed after 90 s, result `timeout`** |
| `PAMName=`, `Type=notify` | | active after the program said so |

A file that is not executable gave 203 too, and a missing home 200. The hang is
the same with and without `pam_systemd`. The program itself runs all the time.
The likely reason is that the helper process of systemd that keeps the PAM
session holds the pipe whose closing signals the exec; I did not confirm that in
the source.

## Account checks at a start

| Account | `PAMName=`, both stacks | No `PAMName=` |
| --- | --- | --- |
| Local, expired | refused, 224 | only the helper can refuse |
| Local, must change the password | refused, 224 | only the helper can refuse |
| Local, locked with `usermod -L` | **starts** | only the helper can refuse |
| Directory, account expired | refused, 224, after 2 s | **starts**; `getent shadow` has no entry |
| Directory, password expired | **starts** | starts |
| `/run/nologin` exists | refused only with `pam_nologin` | starts |
| Directory account, SSSD stopped | name not found, no start | the same |

## Limits, stop and restart (A and C, the same results)

- `cpu.max`, `cpu.weight`, `memory.*` and `pids.max` agree with the profile. The
  kernel rounds memory down to a page: 200000000 is read back as 199999488.
- Three busy processes got 4.0 s of processor time in 8.1 s with half a core.
  `fork` failed at 61 of 64.
- Memory above `memory.max` with no `MemoryHigh=`: the product was killed, the
  agent stayed, the unit stayed active.
- **Memory between `MemoryHigh=` and `MemoryMax=`: nothing is killed.** The
  product hung in `mem_cgroup_handle_over_high` for as long as I watched, with
  `oom_kill 0`.
- Survives, with the same process and invocation id: a restart and a SIGKILL of
  the server and the helper, `daemon-reload`, `daemon-reexec`.
- Two sessions of one person run side by side, and a stop of one leaves the other.
- `/run/user/1000` is removed when the last login of the person ends, while the
  session runs. The directory that the helper owns stays.

| Stop | Time |
| --- | --- |
| Normal | 0.1 to 0.2 s |
| A process outside the process group ignores `SIGTERM`; systemd alone | 35.2 s, result `timeout` |
| The same; the caller sends SIGKILL after 30 s | 30.1 s |
| A process that waits in the kernel (write to a frozen file system) | caller gives up at 40 s; unit `failed` at 72 s |

In the last case the unit is **`failed` while the process still exists**. It ended
only when the file system was thawed. The four times 35 s that are expected at
most were not seen: here it was two.

## No limit for the processor

| Launch with | `cgroup.controllers` | `cpu.max` |
| --- | --- | --- |
| no `CPUQuota=`, no `CPUWeight=` | memory pids | the file does not exist |
| both set to infinity | memory pids | the file does not exist |
| `CPUWeight=100`, quota infinity | cpu memory pids | max 100000 |

`output-cpu.txt` has these. The section "all values stated as infinity" of
`output-changed.txt` does not count: the driver sent a wrong number for infinity
then, which switched the controller on.

## Denied addresses

A test server listened on the addresses, on a dummy interface.

| Address | No denial | `IPAddressDeny=` |
| --- | --- | --- |
| 169.254.169.254, 168.63.129.16, 100.100.100.200 | connected | time-out |
| fd00:ec2::254, fd00:ec2::23, an address in fe80::/10 | connected | time-out |
| 127.0.0.1, ::1, the host's own address | connected | connected |
| 192.168.77.1, fd77::1 (own addresses in private ranges), the gateway 10.0.2.2 | connected | connected |
| A name through 127.0.0.53 | resolved | resolved |
| An Internet host on port 80 | answered | answered |

The gateway was the only address outside the machine that stood for the local
network. `IPAddressAllow=169.254.169.254` in a drop-in of
`openseat-studio.slice` opened that address and no other. A denied packet is
dropped, so a program waits for its own time-out: tools that look for a metadata
service become slow and do not fail at once.

## The helper's sandbox

The driver ran in a unit with the capabilities, the network, address-family and
system-call directives of the helper. It started a unit for a directory account,
listed it, looked up accounts through SSSD, read `/etc/shadow`, the cgroup files
and the journal, stopped the unit and removed its directory. No denial.

## tmux 3.4 and a systemd manager of the person

`loginctl enable-linger` made the manager run. The command had the options of the
built-in terminal type.

| `XDG_RUNTIME_DIR` | `DBUS_SESSION_BUS_ADDRESS` for tmux | Shell is in |
| --- | --- | --- |
| `/run/user/1000` | unset | **`user@1000.service/.../tmux-spawn-….scope`** |
| `/run/user/1000` | `none` | the cgroup of the session |
| the helper's directory | unset | the cgroup of the session |
| the helper's directory | `none` | the cgroup of the session |

So the setting works and is needed wherever the runtime directory is the one of
logind. The shell itself does not see the variable. In all four cases nothing was
left after a stop: the escaped shell ended because its tmux server, which stays in
the unit, ended. Programs that ignore the hang-up in an escaped shell would go on;
that was not tried.

## Other observations

- A unit in `openseat-studio.slice` is in `/openseat.slice/openseat-studio.slice`,
  because a dash in the name of a slice makes a level. Limits on `openseat.slice`
  count too, and another product with that prefix would share it.
- Another account could not read the bootstrap file, the runtime directory, the
  environment of the process or the home, and could not signal or stop the unit.
  It **can** read `ExecStart=` and `Environment=` of the unit, and the command
  line. No secret may be there.
- Root cannot write in a home on NFS with `root_squash`. The session can.
- A failed unit stays in the list until `reset-failed`.

## What it means for the design

1. Drop the first choice. Its two failures are not repairable by a setting.
2. Prefer fallback C to A. Only C lets the host judge an expired directory
   account. Its condition, that `pam_systemd` causes the move, is met.
3. C needs a type other than `exec`. `Type=notify` with the agent sending
   `READY=1` reports a missing program, a refusal and a running agent. With A,
   `Type=exec` works.
4. Keep the helper's own check in both, for `usermod -L`, and add "must change the
   password" to it if A is taken.
5. Decide whether `/run/nologin` stops new sessions; the stack as shipped ignores
   it.
6. Leave `MemoryHigh=` out, or accept that a session over it hangs.
7. Compare memory after rounding down to a page.
8. Always set `CPUWeight=` (100 is the default of the kernel). Setting infinity
   explicitly does not switch the controller on, so a check that wants `cpu.max`
   would refuse every profile without a processor limit.
9. After `launcher.stop_failed` a unit in the state `failed` does not mean that
   its processes are gone. Look at `cgroup.procs`.
10. Keep `DBUS_SESSION_BUS_ADDRESS=none`, although the helper's directory alone
    already has the effect.

## Not run

- The upgrade of a binary, the agent channel and its reconnect.
- The real server and helper, and adoption by them.
- The container, Kubernetes and external backends.
- A host where the names are resolved by a server on a denied address.
