# X-10: rootless Podman as the person, from a system unit

Run on 2026-12-25 and 26 in the [test host](../testhost/README.md): Ubuntu
24.04.5, kernel 6.8.0-155-generic, systemd 255.4-1ubuntu8.19, Podman
4.9.3+ds1-1ubuntu0.2, crun 1.14.1-1, conmon 2.1.10+ds1-1build2, netavark 1.4.0-4,
passt 0.0~git20240220.1e6f92b-1, uidmap 4.13+dfsg1-4ubuntu3.4. The sysctl
`kernel.apparmor_restrict_unprivileged_userns` was 1 with the profiles of the
distribution.

**Verdict: pass, on two conditions that the design does not have.** A transient
system unit with `User=`, `Delegate=` and `podman run --userns=keep-id
--cgroups=split` holds the container, its limits and its owners. But

1. the person needs a user manager that stays, so **lingering is a requirement
   of this route too**; and
2. **a Podman query must run before each launch**, or the end of the first
   session leaves the person with a Podman in which every command fails.

| Criterion | Result |
| --- | --- |
| Files written in the container belong to the person | pass, local home and NFS ([X-11](../X-11/RESULT.md)) |
| The container keeps running with lingering, also when a login ends | pass |
| The same without lingering | **fail**: it runs on, without network, and Podman can neither see nor stop it |
| The limits hold the container | pass: it is in a control group below the unit |
| The agent comes back after a restart of the server | pass, through the mounted directory |
| Query and job units answer and disturb nothing | pass after a query first; `podman exec` is refused |
| No file of the home configures Podman | pass, and the files of `/etc/containers` count |
| No AppArmor denial | pass, none in the whole run |

## Repeat it

    rustc --edition 2024 -O -C strip=symbols --target x86_64-unknown-linux-musl X-10/agent.rs
    # into /root/x10 of the test host: accounts.sh of host-setup, the files of
    # X-10, X-11 and X-12, the program above as "agent", and
    # ubuntu-base-24.04.4-base-amd64.tar.gz of cdimage.ubuntu.com
    # sha256 c1e67ef7b17a6300e136118bd1dc04725009cb376c1aad10abcf8cd453628d58
    bash /root/x10/run.sh

`fn.sh` holds the unit, the environment and the Podman options. The unit is made
with `systemd-run`, which is the same D-Bus call as a program would make. The
agent and the server are stand-ins, no product ran, and no program of the
Studio was used.

## The user manager, `/run/user/<uid>` and lingering (`first.sh`, `route.sh`, `lost.sh`)

| Situation | What happens |
| --- | --- |
| No login, no lingering, `XDG_RUNTIME_DIR=/run/user/<uid>` | no container, exit 125, `default OCI runtime "crun" not found: invalid argument` |
| Lingering on | runs; a login that comes and goes changes nothing |
| Login without lingering, login ends | the container runs on; see below |
| Lingering switched off under a session | the same |
| The unit has `Wants=` and `After=user@<uid>.service` | the manager starts, but the end of the next login takes it away: the same |
| A runtime directory that root made for the person, no user manager | runs, but the first session that ends breaks Podman, see the next section |

What a running session loses with `/run/user/<uid>`:

- **Its network.** `pasta` watches its namespace file in that directory and ends.
  From inside, an address that answered before is `Network unreachable`. The unit
  stays `active`, and a new user manager does not bring it back.
- **Podman.** `stop`, `rm` and `inspect` fail with the message above.
- When the directory is back, Podman thinks that the host was restarted. It calls
  the running container `created`, and **`podman stop` returns success while the
  process lives on**. Only the stop of the unit ends it.

The first Podman command of a person fixes things in the storage for good:

| First command | Kept in the storage | Effect |
| --- | --- | --- |
| Without `/run/user/<uid>` | the run root is `$TMPDIR/containers-user-<uid>`, on the disk | stays there also with lingering later |
| Without the package `netavark`, which `podman` only recommends | network backend `cni` | every command fails in the environment of the Studio, because it wants to write below `XDG_CONFIG_HOME`; to install `netavark` later does not help |

`network_backend = "netavark"` in `/etc/containers/containers.conf` repairs the
second. In the working directory of the person, a first command without
`/run/user/<uid>` also left a directory `libpod` in the home. And the driver
belongs into `storage.conf` before the first command: root's storage, made
before it was set, was refused afterwards (`database configuration mismatch`).

## The pause process (`pause.sh`)

Podman keeps one process for each person that holds their user namespace.

| Who makes it | Where it is | When it ends |
| --- | --- | --- |
| A query such as `podman ps`, with a user manager | a scope of the user manager | with the user manager |
| `podman run --cgroups=split` as the first command | **in the launch unit** | with that session |
| Any command without a user manager | in the unit of that command | with that unit |

After its end the commands go on while another container of the person runs. When
none does and a container record is left, every command fails, `rm` included:
`invalid internal status, try resetting the pause process with "podman system
migrate": could not find any running process`. The exit status is 1.
`podman system migrate` repairs it. It stops the containers of the person, but
in this state none is running. It leaves records in the state `stopping`, which
`podman rm -f` removes. A restart of the user manager under sessions leads to
the same state once they end. With a query before the launch, sessions came and
went without it.

## The unit (`props.sh`, `limits.sh`)

| Directive added to the unit | No pause process yet | Pause process there |
| --- | --- | --- |
| `NoNewPrivileges=yes`, `PrivateUsers=yes` | fails, `newuidmap: write to uid_map failed` | |
| `CapabilityBoundingSet=` (empty) | fails, `newuidmap: open of uid_map failed` | **starts** |
| `RestrictNamespaces=yes` | fails, `cannot clone` | fails, `cannot set user namespace` |
| `ProtectHome=yes` | fails, status 200 | fails, status 200 |
| `RestrictSUIDSGID=yes`, `PrivateTmp=yes`, `ProtectSystem=full`, `KillMode=mixed` | starts | starts |

So a test of the unit has to begin without a pause process. For the first row my
run had none in either case.

    openseat-studio-c-….service/                 the limits, no process
      runtime/                                   podman, conmon, pasta
      libpod-payload-<container id>/             agent and product

- `cpu.max`, `cpu.weight`, `memory.max`, `memory.swap.max` and `pids.max` of the unit agree with
  the profile. Podman's own values are one level below; the lower limit wins, tried
  for processor time and memory. `memory.swap.max` of the container is not 0 as the unit's is.
- 20 s of three busy threads used 10.1 s at half a core. Of 64 processes the
  session had 48 for itself; podman, conmon and pasta take about 15 threads.
- Memory: the kernel killed the program that asked for 400 of 256 MiB, and the
  session went on. `oom_kill` counted in both control groups. When the main process
  is the one killed, the exit status is 137 and the control groups are gone with
  the unit, so the count has to be read before. `State.OOMKilled` was `false`
  each time.
- `podman exec` from another unit fails: a process of the person may not move
  into the launch unit, whose parent belongs to root.
- **A `podman run` in a query or job unit needs `--cgroups=split` too**
  (`pull.sh`). Without it crun asks the user manager for a scope and fails with
  `error creating systemd unit`.

## Identity and files (`identity.sh`, `rootful.sh`)

| Written as | Owner on the host, ranges from 100000 |
| --- | --- |
| the person | the person |
| container root | 100000 |
| container uid 33 | 100033; an ordinary home refuses it |
| the person, with `keep-id:uid=33,gid=33` | the person |

- Inside, the uid and gid are those of the host and the only group is the primary
  one. `capsh`-visible capabilities are empty, `NoNewPrivs` is 0, a set-user-ID
  program of the image gives container root. Podman adds the person to
  `/etc/passwd` of the container.
- The person can delete a file of container root from the home, but not a
  directory that has something in it. `podman unshare rm -rf` can.
- A directory for a supplementary group is closed inside. With
  `--group-add keep-groups` it is open.
- Another account can read neither the runtime directory nor the socket, and
  cannot signal the process. The unit has no TCP listener.
- A source below a directory of root with mode 0700: exit 125, `statfs …:
  permission denied`.
- `--userns=auto` beside a session: `not enough unused IDs in user namespace`. The
  session is not disturbed.
- Rootful, with explicit maps of the person's ids to themselves and the rest to
  the `containers` range: as wanted, below the unit as well. **Two forms must not
  be used**: `--userns=keep-id` as root makes no user namespace, and `:idmap` on
  the home beside the explicit maps lets container root write as **root of the
  host**.

**The quota of the session file system.** Each uid had its 16 MiB: the person,
container root, uid 1 and uid 2 wrote 64 MiB together. The pages counted as
`shmem` in the container's control group, so the memory limit of the session
bounds them. Root could remove all of it.

## Start, failure, stop (`crash.sh`, `life.sh`)

systemd reported the unit active seconds before the container ran.

| What went wrong | Exit status of the client | Container record left |
| --- | --- | --- |
| Program missing in the container | 127 | **yes**, `created` |
| Program not executable | 126 | **yes**, `created` |
| `pasta` missing on the host | **127** too | yes |
| No usable subordinate range, crun refuses | **126** too | yes |
| Image not there, unknown option, name taken, mount refused | 125 | no |
| `containers.conf` of the host is not valid, or the pause process is gone | **1** | no |
| The agent itself ends with 125 | 125 | yes, `exited` |

- Every one was over within seconds, so the end of the unit before a container
  runs is a failure for certain. The number does not say which one, and a record
  can be left that takes the name.
- The whole unit was killed at eleven moments from 0.2 to 6 s after the start.
  Afterwards there was no object, or one that Podman calls `created`, `initialized` or
  **`running`**, with a pid. No process was left in any case, `podman rm -f` removed
  each, and the next start worked.
- A second unit of the same name is refused by systemd at once. A taken container
  name gives 125 and the container that has it goes on; its start mark is a
  label that `inspect` and `ps` return.
- A restart, a SIGKILL and a pause of 10 s of the server: the agent, the same
  process, connected to the new socket file each time. The server saw the
  person's uid and gid and the pid of the host. `daemon-reexec` changed nothing.

| End | Unit | Container, says Podman |
| --- | --- | --- |
| `podman stop` | the exit status of the agent | `exited` with it |
| `systemctl stop` only | without it (0 or 143) | often still `running` |
| SIGKILL of the client | fails; systemd ends the rest, up to 35 s | `running` for that time |
| SIGKILL of conmon | **active**, the session works | `running` |

The agent is process 1 of the container. The stand-in does not handle SIGTERM,
and the kernel does not deliver it then: each stop took its whole grace, 35 s for
the unit. A program with a handler ended in 0.4 to 4 s.

## Files of the home (`config.sh`)

`containers.conf` (runtime, conmon, hook, seccomp profile, environment),
`storage.conf`, `registries.conf`, `policy.json`, `mounts.conf` and the two credential files each had an effect with the
person's own `HOME`; three programs of the home ran on the host. In the environment of
the Studio none had one, for a query, a pull and a launch, while the operator's
mirror in `/etc/containers/registries.conf` was used.

## Network (`net.sh`)

| From the container | Addresses denied on the unit | Not denied | `--network=none` |
| --- | --- | --- | --- |
| Name through 169.254.1.1 | answers | answers | unreachable |
| Internet over IPv4 | connects | connects | unreachable |
| Metadata and link-local address, IPv4 | dropped | connects | unreachable |
| `fd00:ec2::254` | dropped | connects | unreachable |
| Another address of the host, IPv6 | connects | connects | unreachable |
| **The host's main address** | **refused** | **refused** | unreachable |
| Listener on the host's 127.0.0.1 | refused | refused | refused |

pasta runs inside the unit, so the filter of the unit holds it. It gives the
container the main address of the host. That address then means the container
itself: **a session cannot reach a service of its own host by it, the Studio
included**. A published port of pasta was on 127.0.0.1 only.

## Time and space of the first container (`time.sh`)

Under emulation, image of 300 MiB in 6000 files on 85 MiB of base:

| Mapping | First container | Second | Storage afterwards |
| --- | --- | --- | --- |
| `keep-id` | 36 s | 4 s | 558 to 946 MiB |
| `keep-id:uid=33,gid=33` | 40 s | 4 s | 1335 MiB |

**Each mapping is a full copy of the image.** An image of 5 GiB needs 10 GiB, and
15 with a second mapping. A copy that was killed after 4 s left nothing broken,
and the next one made it again.

## The other route: a unit of the user manager (`design2.sh`)

It works as well: container below the unit, same limits, memory enforced; `cpu`,
`memory` and `pids` are delegated to the manager. A restart of the user manager
ends the session, which it does not on the main route. It needs lingering in the
same way, so it has no advantage here.

## Limits of this run

- Local account `studio-test-1` in all of the above; the directory account of
  X-11 and X-12 ran a session, stop and files only.
- Commands "in the container" came through `nsenter` from root into its namespaces
  and control group, not through its seccomp filter.
- No image of 5 GiB, and all times are of an emulated processor.
- Not run: real agent, helper and server; the products; a FUSE mount in the
  runtime directory; the journald log driver (`k8s-file` was read back as the
  person); rootful networking; IPv6 to the outside; a kernel or AppArmor newer
  than the ones above.
