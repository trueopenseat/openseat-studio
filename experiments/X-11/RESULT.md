# X-11: image storage of rootless Podman when homes are on NFS

Run on 2026-12-25 and 26, in the machine and with the versions of
[X-10](../X-10/RESULT.md), as the directory account `studio-test-dir` (uid 1500).
Home on NFS 4.2, export `rw,sync,root_squash,no_subtree_check` of an ext4 file
system; server and client are the same machine.

**Verdict: pass.** Storage in a local directory through `rootless_storage_path`
works with the home on NFS, and storage in the NFS home fails at the first
command with a clear message. The shared read-only store does **not** work with
`keep-id`.

    X-10/run.sh runs nfs.sh and store.sh; the outputs are beside this file

## Storage in the NFS home

| `driver` in `storage.conf` | First command |
| --- | --- |
| `overlay` | `a network file system with user namespaces is not supported. Please use a mount_program: backing file system is unsupported for this graph driver`, from `podman info` on |
| not set | the same, with a warning; **no silent change to `vfs`** |
| `vfs` | `podman info` works and says `vfs`; the pull fails, `setting up pivot dir … permission denied` |

- `podman info` gives no graphroot in the first two cases, only the error. A check
  that wants to name the directory and its file system must work out the path
  itself or read it from the configuration.
- **A test for extended attributes does not find the fault**: `user.*` and
  `user.overlay.*` can be set on this NFS mount, and a program runs. The type of
  the file system is the test.
- A graphroot that is mounted `noexec` works, so that is no reason to refuse one.

## Storage in a local directory

Driver `overlay` on ext4, without a mount program. Pull, containers with and without
`keep-id`, and a build step that writes 3000 files (25 s under emulation) worked, and the
result runs under `keep-id`.

The home on NFS inside a `keep-id` container:

| Written as | Home 0700 | Home opened to all, as a test |
| --- | --- | --- |
| the person | works, owner is the person | |
| container root | cannot even list it | writes as 500000, `chown` refused |
| container uid 33 | the same | writes as 500033 |

The server judges the id on the host. Another account and root of the host
cannot list the home.

## A shared read-only store

| | Local directory | NFS |
| --- | --- | --- |
| `additionalimagestores` in `/etc/containers/storage.conf` | **ignored** for a rootless person | ignored |
| `--storage-opt overlay.additionalimagestore=…` | the image is listed, `ro=true` | the same |
| Container with the default mapping | fails, `creating /etc/mtab symlink: permission denied` | the same |
| Container with `keep-id` | fails, `error during chown: … permission denied` | the same |

The store was made by root and opened for reading. Its files belong to root, who is
not in the namespace of the person. A store made in another way was not tried.

## A full store

A file system of 160 MiB for one person:

- The pull of an 85 MiB image worked, and **the first container under `keep-id`
  failed**, `no space left on device`, exit 125, because it copies the image. The
  copy was removed again and no container was left.
- Completely full: `info` and `ps` work, a pull fails when it makes its temporary
  directory.

So a store needs room for twice its images, and a pull that succeeded does not
mean that the session can start.

## Not run

- `fuse-overlayfs` as mount program on NFS, a real quota in place of a small file
  system, XFS or Btrfs, NFS 3, a server on another machine, `sec=krb5`.
- Migration of an existing store from a home to the local directory.
- The run root over a logout is in X-10.
