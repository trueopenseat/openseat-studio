# X-10b: rootless Podman without lingering, with a holder unit

Run on 2026-12-26 in the [test host](../testhost/README.md) with the versions of
[X-10](../X-10/RESULT.md): Ubuntu 24.04, kernel 6.8.0-155, systemd 255.4, Podman
4.9.3, crun 1.14.1, passt 0.0~git20240220; polkitd 124-2ubuntu1.24.04.4.

**Verdict: pass on conditions.** One system unit for each person holds Podman's
pause process, and sessions work with no lingering and no user manager. Nothing
that a container wrote into the home ran on the host, at a restart of the host
neither. The conditions:

1. **A runtime directory of the Studio** for each person, made by root, on `/run`.
2. **`DBUS_SESSION_BUS_ADDRESS` set to a socket that does not exist**, for every
   Podman command. Left out, Podman finds the bus of a signed-in person by itself
   and moves the pause process to their user manager; the holder then fails.
3. **The holder removes the old pid file before it starts**, or it cannot come
   back while sessions run.
4. **A storage of the Studio for each person, apart from their own Podman**
   (`--root`, `--runroot`). With one storage for both, a person who used Podman
   before cannot have a session at all.
5. The helper repairs a holder that died; `Restart=` is no help.

**Recommendation: the holder, not lingering.** It costs less, survives sign-ins,
and closes the way that lingering opens. It does not close everything: see
"What a session can still leave behind".

## Repeat it

    # into /root/x10: the files of X-10, fnb.sh, the agent stand-in and the
    # base image as X-10 describes; the other files of this directory into /root/x10b
    bash /root/x10b/run.sh      # restarts the host in the middle, about 80 minutes

The holder, from `fnb.sh`:

    Type=forking  User=PERSON  Slice=openseat-studio.slice  WorkingDirectory=/
    PIDFile=/run/openseat-studio/podman-UID/libpod/tmp/pause.pid
    ExecStartPre=/usr/bin/rm -f THAT FILE
    ExecStart=podman --cgroup-manager=cgroupfs --storage-driver=overlay \
      --root=STORAGE --runroot=/run/openseat-studio/podman-UID/containers ps --all --external
    XDG_RUNTIME_DIR=/run/openseat-studio/podman-UID
    DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent

`podman ps` makes the pause process and ends; systemd follows the pause process
as the main process of the unit. Queries and launches are units of their own, as
in X-10, with the same Podman options and environment. They join it by its file.

## 1 and 2: sessions (`base.sh`, `like.sh`)

| Step | Result |
| --- | --- |
| Two sessions at once | both run, in the user namespace of the holder |
| The first ends | the second goes on, with its network |
| A real sign-in by `ssh`, a session started during it, the sign-out | `/run/user/UID` came and went; all sessions, their network and Podman went on |
| `podman stop`, `podman rm -f` after the sign-out | work |
| The last session ends and its record stays, then a new start | works; in X-10 this broke without a query first |
| Limits of the unit | hold: 10.3 s of processor time in 20 s at half a core, memory kill inside, processes refused at the limit |
| Files in the home | the person's own; container root's belong to the first subordinate id |
| Network | name service and internet work, the denied metadata address is dropped |
| Pull, a job container, exit statuses | as in X-10 |
| The agent stand-in after a restart of the server | connects again |
| A file system that the host mounts after the holder began | visible to a new session, and the host can unmount it afterwards |

## 3: the holder dies (`broken.sh`, `after.sh`)

| Case | What happens | Repair |
| --- | --- | --- |
| Killed, sessions run | they go on, with network; queries and new starts work too, but a pause process then lies in the unit that made it | start the holder again |
| Holder started again, old pid file still there | **fails** (`protocol`), because Podman joins the pause process of another unit and makes none | remove the file first |
| Holder started or restarted with the removal, sessions run | works, in the same user namespace; sessions are not touched | none |
| Killed, no session, a container record left | every Podman command fails, the holder's too | `podman system migrate`, or root removes the runtime directory; then start the holder. Both worked |
| `Restart=always` | came back with a session and with nothing there; with a record and no session it tried again without end | the case above |
| The host restarts, or loses power | the session is over, its record says `created`; a new holder starts, `rm` and a new session work | make the directory, start the holder |

To remove the runtime directory is only right when no session of the person
runs. The power cut was not planned: the machine that carries the test host
stopped during `like.sh` (`output-powercut.txt`, made by hand). The run went on from `like.sh` in the same
machine, and `signed-in.sh` ran last.

## 4: what a session can still leave behind (`escape.sh`)

A program in the container wrote a user unit that is enabled for the start of the
user manager, an autostart entry, and a line in `.bashrc`.

| Situation | Did it run on the host |
| --- | --- |
| Holder: session, job, new holder, 60 s | no |
| Holder: restart of the host | no |
| Lingering on | **yes, the unit, at once** |
| Holder, and the person signs in on the host | **yes**, the unit and the shell line |
| The autostart entry | never |

**Lingering can be switched on by the code itself.**

| Who calls `loginctl enable-linger PERSON` | Result |
| --- | --- |
| A program in the container | it cannot: no bus and no systemd socket is there. The image had no `loginctl`; the sockets were looked for |
| The person's process on the host, **with no sign-in** (a unit with `User=`) | **works without a password**: polkit's default is `yes` for everybody. The user manager starts, and so does the planted unit |
| The planted unit, at one sign-in | works; the unit then stays after the sign-out |
| The same two with a polkit rule that refuses `org.freedesktop.login1.set-self-linger` | `Access denied`; after the sign-out nothing is left |
| `systemctl start user@UID` by the person | refused |

So with the holder, planted code waits for a sign-in on the host. One sign-in is
enough to make it permanent, unless the polkit rule is there. The second row
does not need a container: a session that runs directly on the host as the
person can do it too, and its unit then runs outside the limits of that session.

**A key is a sign-in.** The container can write `authorized_keys` in the home. It
could reach the SSH port of the host at a second address of the host, not at
the main one, and that key then signed in. Where the host lets people in by
SSH with keys from the home, a session can make its own sign-in. The holder
does not change that. (The connection and the sign-in were tried one by one; the
image has no SSH client.)

## 5: what the holder needs, and what it costs (`needs.sh`, `signed-in.sh`)

| Option on the holder | Result |
| --- | --- |
| `Delegate=no` | works; the holder needs no delegation, the launch units do |
| `PrivateNetwork=yes`, `IPAddressDeny=any` | work, and sessions keep their network |
| `TasksMax=32` with `MemoryMax=64M` | works; with `TasksMax=16` Podman crashes |
| `PrivateTmp=yes`, `ProtectHome=read-only` | a session starts, but see below |
| `ProtectHome=yes` | the holder starts and **every session fails** |
| `NoNewPrivileges=yes`, `RestrictNamespaces=yes`, a bounding set of `CAP_SETUID CAP_SETGID` | the holder fails |
| `ProtectSystem=strict` | the holder fails, its directory is read-only |

Every Podman command of the person joins the **mount namespace** of the holder as
well. An option that changes mounts there changes them for each session, so none
should be set.

- Cgroup manager: `cgroupfs` on every command. `systemd` worked too, with the
  address that leads nowhere, because the launch has `--cgroups=split`.
- AppArmor: the distribution's profile for `podman`, no denial in the run.
- Memory for a person without a session: **0.5 MiB** for the control group of the
  holder, against **4 MiB** for a user manager with lingering.

## 6: beside the person's own Podman (`own.sh`)

| | One storage for both | A storage of the Studio |
| --- | --- | --- |
| Own Podman was used first | **no session starts**: the storage keeps `/run/user/UID` as run root | works |
| Own pull, run, `--userns=keep-id` beside a session | work | work |
| The person sees the containers of the Studio | yes, all | no |
| Sign-in and sign-out with an own container | sessions go on | sessions go on |
| Own `podman system migrate` | the session lives, but its record is stuck at `stopping` | no effect |
| Own `podman system reset -f` | the records of all sessions are stuck | no effect on sessions or image |
| Images | shared | twice on the disk |

The separate storage lay beside the person's, not inside it. The person can still
name it with `--root`; it belongs to their account.

## Limits of this run

- Local accounts and homes on a local disk only. All times are of an emulated
  processor.
- The agent, the server and the helper are stand-ins; `systemd-run` made the units.
- Actions in the container came through `nsenter` from root, as in X-10.
- Not run: an account that has lingering besides the holder, a change of the
  subordinate range under a holder, two starts of the holder at once, crash of
  the holder in the middle of a launch, a home on NFS, other start-up files
  such as Quadlet or cron, writing into the home with `ProtectHome=read-only`.
