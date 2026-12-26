# X-14: user namespaces on Kubernetes with shared volumes

Run on 2026-12-26 in the [test host](../testhost/README.md): Ubuntu 24.04, kernel
6.8.0-155, one node with k3s v1.33.13+k3s2, containerd 2.2.5, runc. The node says
`userNamespaces: true` for its runtime.

**Verdict: pass.** Every cell of the matrix either ran, and the file on the volume
had the uid of the person when seen from the node, or it failed with an event that
says why. No file got a wrong owner. `hostUsers: false` stays what the design makes
of it, an addition that is detected and never required:

| Identity | Volume | `hostUsers` unset | `hostUsers: false` |
|---|---|---|---|
| allocated, uid 2100000001 | local, ext4 | runs, owner right | **never starts** |
| directory, uid 5001 | NFS 4.2 | runs, owner right | **fails** |
| directory, uid 5001 | ext4, xfs, btrfs, tmpfs | not run | runs, owner right, mount is `idmapped` |
| directory, uid 5001 | FUSE (bindfs), CIFS | not run | **fails** |
| directory, uid 65535 | ext4 | not run | runs, owner right |
| directory, uid 65536 | ext4 | not run | **never starts** |
| directory, uid 5001, group 71000 | ext4 | not run | **fails** |

**The three conditions for `hostUsers: false`** are then: uid, gid, `fsGroup` and
*every supplementary group* at 65535 or below, and a file system of the home that
can do an idmapped mount on the kernel of that node. The design names the uid; the
groups count as well. In most directories they are above it, so few sites gain.

## Repeat it

    # in the test host, after experiments/k3s/setup.sh and base.yaml
    bash /root/k8s/X-14/run.sh      # about 30 minutes; output-run.txt

## What the Studio can read

| Fault | State of the pod | Event |
|---|---|---|
| uid or group of the pod sandbox above 65535 | **`Pending` without an end**, a new try again and again | `FailedCreatePodSandBox`: "unable to setup user: setgroups: invalid argument" |
| supplementary group above 65535 | `Failed` at the first container | `Failed`: the same words |
| file system without idmapped mounts | `Failed` at `init-pod`, exit 128 | `Failed`: "failed to set MOUNT_ATTR_IDMAP on ... (maybe the filesystem used doesn't support idmap mounts on this kernel?)" |

- **The API server refuses none of them.** A dry run of a pod with uid 65536 or
  2100000001 and `hostUsers: false` is accepted, so the Studio must check the
  numbers itself, and must bound the wait for the first case.
- The init container `install-agent` has no home and ran on NFS, FUSE and CIFS too.
  The fault shows at the container that mounts the home.
- In a pod with `hostUsers: false` the bootstrap Secret, `emptyDir` in memory and
  the image had the expected owners.

## Pod Security

The design notes say that Pod Security stops checking `runAsUser` for a pod with
`hostUsers: false`. **On this version it does not**: uid 0, and `runAsNonRoot:
false`, were refused by the restricted profile with `hostUsers: false` as without
it. The relaxation is a feature that is switched on apart. The policy of X-15 does
not read `hostUsers` and refuses uid 0 by itself.

## Limits of this run

- **No CSI driver took part.** `local` volumes on file systems of the node stand in
  for them: they show what the kernel and the runtime do with a file system, not
  what a driver does. CephFS, Lustre, GPFS, SMB and NFS drivers were not run.
- One kernel (6.8). Newer kernels add idmapped mounts for more file systems.
- Only runc. crun and gVisor were not run. Nothing was tried on a managed cluster.
- `bindfs` stands for FUSE; a FUSE file system that says it can do idmapped mounts
  may differ.
