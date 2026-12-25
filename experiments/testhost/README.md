# Test host

A virtual machine with Ubuntu 24.04, a normal boot, systemd 255 and cgroup v2,
for what a container cannot show: units, limits, logind, PAM, packages.

    up                        create and boot, or boot the existing disk
    up --fresh                with a new disk
    run 'command'             a command as root; its exit status is passed on
    run < script.sh           a script on standard input
    copy-in FILE... PATH      copy into the machine
    copy-out PATH FILE        copy out of it
    down                      shut down, keep the disk
    down --wipe               shut down and delete the disk

It needs `qemu-system-x86`, `qemu-utils`, `genisoimage` and `openssh-client`.
KVM is used where `/dev/kvm` can be opened, and emulation elsewhere.

| Variable | Default |
| --- | --- |
| `TESTHOST_NAME` | `default` |
| `TESTHOST_SSH_PORT` | 2222, on 127.0.0.1 only |
| `TESTHOST_CPUS`, `TESTHOST_MEM` | 2, 4096 (MiB) |
| `TESTHOST_DISK` | 20G, grows on use |
| `TESTHOST_CACHE` | `~/.cache/openseat-studio-testhost` |

**One user, one machine.** The scripts do not lock anything. Two people or
agents in `default` overwrite each other's files, and `down --wipe` deletes the
work of both. Give each its own name and port:

    export TESTHOST_NAME=mine TESTHOST_SSH_PORT=2240

The image is the minimal cloud image `release-20261203`, checked against a
SHA-256 in `lib.sh`. It has systemd 255.4-1ubuntu8.19 and kernel
6.8.0-155-generic. The machine reaches the network through QEMU's own NAT.

## Accounts and a directory

`../host-setup/accounts.sh` runs in the machine. It adds local accounts, an
OpenLDAP server on 127.0.0.5 with SSSD in front of it, and homes on an NFS export
with `root_squash`. All of it is for tests; the passwords are throw-away. After a
reboot `/run` is empty, so run the script again. `../host-setup/stubs.sh` adds
stand-ins for the server and the helper; it needs the programs of `../probes` in
`/opt/probes`.

## Timings

Measured with emulation, on a machine with 4 cores that other jobs used too.

| Step | Time |
| --- | --- |
| `up`, new disk, quiet machine | 2 min 30 s |
| `up`, new disk, load average 6 to 10 | 9 min |
| `up`, existing disk | 5 min |
| `down` | 1 min |
| `accounts.sh` in a new machine | 12 min; 35 min at a load average of 15 |
| `run true` | 1 to 4 s |

`up` waits for the first login for 10 minutes and then gives up; the machine goes
on booting and `run` works later.

## Limits

- Under emulation one core does a small part of the work of a real one. A time
  measured here says that something ends, not how fast it is.
- Not a cloud machine: there is no metadata service, no AppArmor profile of
  Podman was tried, and only one processor type.
- A `down` with a mounted NFS export of the machine itself hung for two minutes
  and ended the QEMU process. The script unmounts NFS first now.
