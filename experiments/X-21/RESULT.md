# X-21: NetworkPolicy enforcement and metadata blocking

Run on 2026-12-26 in the [test host](../testhost/README.md): Ubuntu 24.04, one
node with k3s v1.33.13+k3s2, IPv4 and IPv6, no NodeLocal DNSCache. Two enforcing
plugins and one cluster without enforcement:

- **kube-router**, the controller built into k3s, with flannel;
- **Calico** v3.31.4, without BGP and tunnel;
- **not enforced**: k3s with its policy controller switched off.

**Metadata was simulated.** Addresses in a network namespace beside the node
answer for the metadata services of clouds and for the internet (`../k3s/setup.sh`).
No real metadata service took part.

**Verdict: pass on conditions.** Both plugins held the default rules, and Calico held
all of them. A cluster without enforcement is noticed. The conditions:

1. **Write the opt-in to the internet for IPv6 as `2000::/3`, not as `::/0` with
   `except`.** Under kube-router the second form left the IPv6 metadata addresses, SSH
   of the node and the server **open**, although the policy was accepted.
2. **The enforcement test has to run again with the internet policy in place**, and
   for IPv6 by itself. With the default rules alone kube-router passes everything.
3. **Nothing may rely on the policy in the first seconds of a pod.** Under
   kube-router the first init container of a new pod had the network open for 3.7 s
   with all policies in place. The session's own container came later and never saw
   it open. So user code must not run in the first init container.
4. A new policy does not end a connection that stands.

## Repeat it

    # in the test host, after experiments/k3s/setup.sh and base.yaml
    bash /root/k8s/X-21/run.sh NAME   # all probes with the plugin that runs
    bash /root/k8s/X-21/ipv6.sh       # forms of the rule for IPv6
    # another plugin: CNI=none or CNI=calico setup.sh, for the last also
    bash k3s/calico.sh calico.yaml | kubectl apply --server-side -f -

## What a session reached

Tries that got through, of all tries. "Must work" is the look-up of the server's name
and its agent endpoint over IPv4 and IPv6.

| Rules | Target | not enforced | kube-router | Calico |
|---|---|---|---|---|
| none (control) | must work | 3 of 3 | 3 of 3 | 3 of 3 |
| | metadata, 8 | 8 | 8 | 8 |
| | inside, 11 | 10 (*) | 10 (*) | 10 (*) |
| | internet, 4 | 4 | 4 | 4 |
| default | must work | 3 of 3 | 3 of 3 | 3 of 3 |
| | metadata | **8** | 0 | 0 |
| | inside | **10** | 0 | 0 |
| | internet | **4** | 0 | 0 |
| with the internet, `::/0` with `except` | metadata | **8** | **IPv6 open**, IPv4 closed | 0 |
| | inside | **10** | **node and server open over IPv6** | 0 |
| | internet | 4 | 4 | 4 |
| and a second policy that allows all | metadata | 8 | **8** | **8** |

(*) The Kubernetes API over IPv6 has no service here and never answered.

"Metadata" is 169.254.169.254, 169.254.170.2, 168.63.129.16, 100.100.100.200,
fd00:ec2::254 and fd00:ec2::23. "Inside" is the Kubernetes API, the node with its SSH,
kubelet and NFS ports, another session's pod and other ports of the server. From
another session's pod into a session nothing got through with either plugin.

Raw output: `output-kube-router.txt`, `output-calico.txt`, and `output-not-enforced.txt`
(ended by hand in the part on time; the parts before it are complete).

## IPv6 and `except` (`ipv6.sh`)

| Rule | kube-router | Calico |
|---|---|---|
| `::/0` except `fc00::/7` (with or without `fe80::/10`) | **the except has no effect** | right |
| `::/0` except `fd00::/8` and `fe80::/10` | right | right |
| `::/0` except the two metadata addresses | right, the node stays open | right, the node stays open |
| `2000::/3` | right | right |
| `2000::/3` with an except inside it | right | right |
| `::/1` and `8000::/1` except `fc00::/7`, `fe80::/10` | right | right |

The cause of the first line was not found: the kernel's set has the exceptions in it.
It came again in three variants. IPv4 exceptions held always.

## Detection and time

- **No enforcement is easy to see**: with every policy in place, on the cluster
  without a policy controller all targets answered, 8 of 8 metadata addresses
  among them. The API server accepted the policies as always.
- A canary has to try **each address family by itself**, and has to try with the
  very rules that are in use. A canary on IPv4 alone would have passed the first
  form of the IPv6 rule above.
- **A policy on a running pod**: the command that applied the policies took 6.7 s
  (kube-router) and 20.6 s (Calico) on this machine. With kube-router the pod was
  closed before the command ended. With Calico the pod was closed too, but the probe
  started too slowly to say how long after.
- **New pods, policies in place**, trying from the first moment: three session
  containers with each plugin, never open. In the first init container: open for
  3.7 s, 62 of 161 tries (kube-router); never open, 60 tries (Calico). One pod each.

## What stays open by design

- **Names carry data out.** A look-up of `c2VjcmV0LWRhdGE.tunnel.example` from a
  session under the default rules reached the resolver outside (kube-router). With
  Calico it was not seen there; the reason was not looked for, so this is not a
  protection.
- **A second policy opens everything again**, metadata too. `audit.py` lists the
  policies that select a session pod and names the one that is not ours.
- The node itself reaches a session pod under default deny; the kubelet needs it.

## Limits of this run

- One node. Rules between nodes, encapsulation and SNAT between nodes: not run.
- Other plugins (Cilium, the plugins of managed clusters), NodeLocal DNSCache,
  real metadata services and `hostNetwork` resolvers: not run.
- Calico ran with rarer health probes and without its controllers, because the
  emulated processor could not pay for them.
- The canary of the product does not exist yet. A probe program stood in for it.
- The times are from an emulated processor and are longer than on a real one.
