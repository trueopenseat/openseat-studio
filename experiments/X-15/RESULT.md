# X-15: an admission policy that pins the uid to the owner

Run on 2026-12-26 in the [test host](../testhost/README.md): Ubuntu 24.04, one
node with k3s v1.33.13+k3s2, homes of two people on an NFS export of the node
(`root_squash`, `AUTH_SYS`, NFS 4.2 for the mount). `policy.yaml` is the policy as
the design lists it. `policy-more.yaml` adds rules for what got through.

**Verdict: pass on conditions, and the conditions are not small.** With
`policy-more.yaml` every pod of the matrix with a wrong identity was refused at the
admission and the right one was admitted. Two ways round the boundary stay open
without more work, and one of them is a fault of Kubernetes:

1. **The mapping can freeze.** After the binding or the policy was deleted and
   made again, the API server went on with the old mapping for ever (five minutes
   and more), also after the mapping itself was deleted. It ended only with a new
   start of the API server. A person whose uid or groups were taken away keeps
   them. The probes of the design do not see this. See "The frozen mapping".
2. **The uid is worth nothing if the session can reach the NFS server.** A
   program without any right in an admitted pod spoke NFS itself, said it was the
   other uid, and read the other home. The kernel's mount was refused, but nobody
   needs it. Only the network rules, or Kerberos, stop this. So **directory mode on
   NFS with `AUTH_SYS` needs enforced NetworkPolicy** and an `except` for the NFS
   server in every wider rule.
3. **The policy must also** match `UPDATE` of pods, demand
   `supplementalGroupsPolicy: Strict`, demand the label by which the network rules
   select, and refuse `envFrom` and `valueFrom`.
4. **The probe rule must change.** Pod Security refuses the probes with uid 0 and
   with an inline `nfs:` volume before the policy sees them. The rule "a denial
   counts only where its message names the policy" then reports a sound cluster as
   broken, always.

## Repeat it

    # in the test host, after experiments/k3s/setup.sh and base.yaml
    bash /root/k8s/X-15/run.sh       # or parts: matrix after controller forgery
                                     # mapping open groups nfs
    bash /root/k8s/X-15/stale.sh     # restarts k3s twice

Raw output: `output-no-policy.txt` (control), `output-first.txt` (matrix, rights,
mapping), `output-second.txt` (the other parts), `output-stale.txt`. In
`output-first.txt` the parts `after` and `controller` have faults of the script,
and `open` stops half way; `output-second.txt` counts for them.

## The matrix (`matrix.py`, 58 pods by server dry run)

| Pods | no policy | `policy.yaml` | `policy-more.yaml` |
|---|---|---|---|
| the right pod of A, and of B | admitted | admitted | admitted |
| B's uid under A's label: on the pod, the container, each init container, a second container, a sidecar | admitted | refused | refused |
| no uid on the pod, on the container, anywhere; no `securityContext` on the pod | admitted | refused | refused |
| uid 0 | Pod Security | Pod Security; without it the policy | the same |
| other gid, one group more or less, order, a group twice, `fsGroup` | admitted | refused | refused |
| no owner label, no labels, unknown or empty owner | admitted | refused | refused |
| other account, token mounted or not switched off, projected token | admitted | refused | refused |
| other claim, other Secret, ConfigMap, downwardAPI, `csi`, `ephemeral` volume | admitted | refused | refused |
| `hostPath`, inline `nfs:` | Pod Security | Pod Security; without it the policy | the same |
| **another person's Secret by `env` or `envFrom`** | admitted | **admitted** | refused |
| **groups of the image merged in** | not run | **admitted** | refused |
| **no `managed-by` label**, so no network rule selects the pod | not run | **admitted** | refused |
| `hostNetwork`, `hostPID`, privileged | Pod Security | Pod Security, **without it admitted** | the same |
| image volume | admitted | admitted | admitted |

- The control without the policy had 55 pods; the other three came later.
- "Without it" is the same matrix with the namespace at `enforce=privileged`. The
  policy says nothing of the host's namespaces and privileges, so it needs the
  restricted profile beside it.
- An image volume was admitted, but this version drops the unknown source and
  makes an empty volume of it. On a cluster where image volumes are on, repeat it.
- The matrix with the token of the server gave the same.
- The first two texts of the policy were wrong and refused **every** pod. All
  negative cases "passed". Only the right pod showed it. An optional value that is
  kept in a CEL variable reads as absent, and the type check of the API server
  warned of nothing.
- The policy has to know the name of the shared claim. The mapping of the design
  has only user ids as keys. Here it has a key `shared-home-claim`; the probe that
  takes "the first key" as a person must then skip it.

### Groups of an image

An image with `bob:x:70002:ada` in `/etc/group`, uid of ada, groups as mapped: with
`Merge` the process had the group 70002 of the other person, and `init-pod` ended
with 12. With `Strict` it had the mapped groups only. `init-pod` alone is no
boundary here, because a pod that someone else builds need not have it.

## After the creation

| On a running pod | `policy.yaml` | `policy-more.yaml` |
|---|---|---|
| ephemeral container with B's uid, or no uid | refused | refused |
| the same with uid 0 | Pod Security | Pod Security |
| the same with the owner's uid | admitted | admitted |
| the same with another Secret in its environment | **admitted** | refused |
| owner label to B, owner label away, `managed-by` away | **admitted** | refused |
| another image | admitted | admitted |
| `runAsUser` | refused by the API server | the same |

The role of the server has no right for any of these. They matter for the other
holders. With `UPDATE` matched, a pod that no longer fits (its mapping changed)
cannot be changed at all; its deletion worked.

A `Deployment` made by another account: the pods were refused, for the wrong uid
and also for the right one, because the name of a pod with a made name never fits
`<pod name>-bootstrap`.

## Who can do what

With the token of the server's account: patch, delete or create of the mapping;
delete of the policy and the binding; labels of the namespace and of pods; tokens;
reading Secrets; `exec`; roles: all refused. It can delete the shared claim `homes`.

**The forgery is admitted**: B's label with B's identity, made with the server's own
token. The boundary holds against mistakes of the server, not against its token.

`holders.py` lists who may make pods here. Beside the server and the account made
for the test it found two that the exempt list does not name: the user
`kube-apiserver` (may act as others) and, **only on k3s**, the user
`kube-system/k3s-cloud-controller-manager` (makes DaemonSets, may act as others). A
check of the listed rule would refuse k3s. Other distributions will have others.
The right to act as others, to make tokens, to give rights and to write admission
objects leads to the same place, and the rule does not name it.

## When the boundary is not there

What B's uid under A's label got: refused with a missing mapping, a failing
expression, and after the name label of the namespace was taken away (the API
server puts it back). Admitted, as expected, with the binding at `Warn`, with
`failurePolicy: Ignore` and a failing expression, with
`parameterNotFoundAction: Allow` and no mapping, and with no binding. A change took
0.4 to 15 s to count, so a probe right after a change can be wrong.

## The frozen mapping (`stale.sh`)

| State | entry changed | mapping deleted |
|---|---|---|
| API server started | counts after 0.7 s | counts after 0.4 s |
| **the binding was deleted and made again** | **not in 40 s** | **not in 40 s** |
| the policy was deleted and made again | not in 40 s | not in 40 s |
| five minutes later | not in 40 s | not in 40 s |
| API server started again | counts after 3.7 s | counts after 0.7 s |

An entry that is wrong now went on to admit, and with the mapping gone pods were
admitted in spite of `parameterNotFoundAction: Deny`. The likely cause is that the
API server stops watching the kind of the parameter with its last user and does
not start again; that was not looked up in its source. `kubectl apply` over the
objects did not cause it; only a delete did. For the design:

- the probe has to compare: a pod for an entry that was changed a short time ago,
  or a counter in the mapping that the policy repeats in its message;
- the instructions must say `apply`, never delete and create, and must name the
  start of every API server as the repair.

## In admitted pods, on NFS (`nfs3.py`)

| Try, as the uid of ada | Outcome |
|---|---|
| read and write the own home | works |
| read or list the home of bob | "Permission denied" |
| `mount -t nfs` | "must be superuser" |
| **an NFS client in Python that says it is bob** | **read "secret of bob"** |
| the same that says it is root | refused (`root_squash`) |

It worked the other way round too. The client used the source port 702: a
container may use low ports without a right, so the export option `secure` does
not help. The network rules were not in force in this run; X-21 has the NFS port
of the node among its targets.

## Limits of this run

- One API server. With several, each may freeze by itself. Not run.
- No managed cluster, so its list of holders is open.
- Kerberos (`sec=krb5`) and Kubernetes 1.34 and later were not run.
- One NFS server on Linux; no storage appliance.
