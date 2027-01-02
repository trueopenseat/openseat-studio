# X-13: passwd and group files for an arbitrary uid on Kubernetes

Run on 2026-12-26 in the [test host](../testhost/README.md): Ubuntu 24.04, kernel
6.8.0-155, one node with k3s v1.33.13+k3s2 (containerd 2.2.5), the `local-path`
provisioner, a namespace that enforces the restricted Pod Security profile.
Images: `buildpack-deps:bookworm-scm` (glibc) and `alpine/git` (musl).

**Verdict: pass on conditions.** A person with the uid 2100000001 or 2109999999
has a name, a home and a shell for `id`, NSS, Python, Perl, `ssh` and `git`, and
cannot change the two files. The pods were admitted under the restricted profile
with a read-only root file system. The conditions:

1. **`fsGroupChangePolicy: OnRootMismatch` belongs in the pod template.** Without
   it the kubelet opens the home to the group at every start (mode 2770), and
   `init-pod` then refuses it (exit 11): **no second start works**.
2. **The agent must accept the bootstrap file as a Secret gives it.** The present
   agent does not: see "The agent of the product". This stops every session.
3. Something must give `git` an e-mail address. Without one a commit fails.

## Repeat it

    # in the test host, after experiments/k3s/setup.sh and base.yaml, with the
    # files of k3s in /root/k8s and these in /root/k8s/X-13
    bash /root/k8s/X-13/run.sh            # all parts, 30 to 60 minutes
    bash /root/k8s/X-13/run.sh home groups  # or some of them

`init-pod` and `install` are a stand-in (`../k3s/probe`): the product has neither
command yet. It writes the two files, checks the home and the identity, and sends
a signal to a child process. Raw output: `output-run.txt`, `output-musl.txt`,
`output-home.txt`. In `output-run.txt` the parts `musl` and `groups` are not valid: the
image could not be pulled, and `groups` had a claim of the wrong mode. The two
other files hold the runs that count for them.

## Names and files

| What | uid 2100000001, glibc | the same, musl | uid 2109999999 | no files (control) |
|---|---|---|---|---|
| `id`, `whoami` | name | name | name | "cannot find name" |
| own entry by uid; by gid | home and shell; group | the same | the same | nothing |
| `root`, `nobody` of the image | there | there, `sshd` too | there | there |
| Python `pwd`, `grp`, `~name` | right | no Python in the image | right | `KeyError` |
| `ssh` to the node | signed in | signed in | signed in | "No user exists for uid" |
| `git clone`, commit, push over `ssh` | worked | worked | worked | the same error |
| write, chmod, remove, replace `/etc/passwd` | refused | refused | refused | refused |

- A second pod on the same claim, a container started again in one pod, and a new
  pod with another name for the same uid all had the right entry.
- The user name `www-data` and the uid 5, both taken in the image: one entry
  for each remained and it was the person's; the other entries stayed.
- `SHELL` is not set in the pod, though the entry names a shell.
- `git commit` without `user.email` ends with "Author identity unknown".

## The home

| `fsGroupChangePolicy` | first start | second start | mode of the home after it |
|---|---|---|---|
| not set | works, 2700 | **`init-pod` refuses it, exit 11** | 2770 |
| `OnRootMismatch` | works, 2700 | works | 2700 |

- The claim root is `root:gid` with setgid, so a home of 0700 becomes 2700. A
  check for exactly 0700 would refuse every home.
- The identity of another person on the same claim: `init-pod` exit 11.
- `OnRootMismatch` looks at the root of the volume only. After a restore, or with
  another `fsGroup`, the kubelet does its recursive change once and the home is
  2770 again. Not tried; the repair needs a decision, for example that `init-pod`
  takes the group bits away from a home that it owns.

## Groups that an image adds

The uid 1 is `bin` in the alpine image, a member of `daemon` and `sys` there.

| `supplementalGroupsPolicy` | Groups of the process | Outcome |
|---|---|---|
| `Merge` (the default) | 2, 3 and the own one | `init-pod` refuses it, exit 12 |
| `Strict` | the own one | works |

In directory mode an uid of the directory can meet such an entry (1000 is a user
in many images). Without `Strict` that session cannot start with that image.

## The agent of the product

The release build of the agent ran in the session container, with a stand-in for
the server on a Unix socket.

- **With the mounted Secret it ends at once**: "The bootstrap material cannot be
  used: Symbolic link loop", `agent.launch_token_invalid`. A Secret volume gives a
  symbolic link (`bootstrap.json -> ..data/bootstrap.json`) to a file of root,
  mode 0444. The agent refuses a link; its next two checks, own uid and no access
  for others, would refuse this file as well (read in the code, not seen).
- With a copy of its own, mode 0600, it connected, started the product, reported
  ports and the exit code 7. All lines above were right in the product too. After
  the stand-in ended the session the agent did not exit; `timeout` ended it. The
  cause was not looked for and may be in the stand-in. *Found later:* it is. The
  stand-in never sends `stop`, and an agent whose product or server is gone stays
  until it is told to end. `tests/e2e/kubernetes-agent.py` shows both.
- The agent of today reaches a server by a Unix socket only. It has no dial by
  URL, no trust anchor and no TLS, so this backend needs that first.

## Restricted profile and AppArmor

- Refused: a container without `drop: [ALL]`, without
  `allowPrivilegeEscalation: false`, with uid 0, with `runAsNonRoot: false`.
- Under the default profile of the node (`cri-containerd.apparmor.d`, enforced)
  one process can signal another.
- Under a `Localhost` profile that refuses it, `init-pod` ended with 14 and the
  session did not start. Under one with `signal peer=` its own name it worked.
- A profile that is not on the node: the container never starts, and the event is
  `Failed`: "apparmor profile not found studio-not-loaded". The pod stays
  `Pending`; the Studio must read that event.

## Limits of this run

- **The newest LTS (26.04) was not run**, so its default AppArmor profile is open.
- `local-path` with `volumeType: local` stands in for a CSI driver. How a driver
  applies `fsGroup` differs, and some do not apply it.
- One node, one runtime (containerd). CRI-O and OpenShift, which gives uids of its
  own, were not run. SELinux was not run.
- The start times in the output say nothing: the processor is emulated.
