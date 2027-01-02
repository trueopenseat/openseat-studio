# OpenSeat Studio on Kubernetes

One file to set, `packaging/kubernetes/kustomization.yaml`, and one command to
apply it, now and after every change:

    kubectl apply -k packaging/kubernetes

It makes the namespace `openseat-studio` with the Studio and the namespace
`openseat-studio-sessions` with the sessions. The Studio has no right outside
the second one, and only the few there that `allocated/role.yaml` lists.

## What you need

- Kubernetes 1.33 or newer, `kubectl` of the same age, and the right to make
  namespaces and roles.
- A network plugin that enforces NetworkPolicy. Calico and kube-router were
  tried. With one that does not, no session starts.
- An ingress controller. The manifests fit ingress-nginx; see [below](#another-ingress-controller)
  for others.
- Two names in DNS that lead to it: one for the Studio, such as
  `studio.example.com`, and a wildcard in **another domain** for the sessions,
  such as `*.content.example.org`. Each needs a certificate.
- A storage class for the homes with `reclaimPolicy: Retain`, and a default
  class for the volumes of the Studio.
- Only people whom you trust with every home may make pods that get at a node.
  If others than you make pods in this cluster, [keep these off the nodes](#keep-other-pods-off-the-nodes)
  before the first person signs in.

## Install

1. **Set the file.** Open `packaging/kubernetes/kustomization.yaml` and replace
   the two host names (each stands in the Ingress part and in `studio.toml`),
   the class of your ingress controller (`kubectl get ingressclass`) and the
   namespace of its pods, the three images with their digests, and
   `storage_class`. The agent and the image of the sessions stand in
   `artefacts.toml` too. Everything else can stay.

2. **Make the namespaces, and the certificate inside the cluster.** Sessions
   dial the Studio by the name of its Service, and trust exactly this
   certificate. Put your own name in the place of `studio.example.com`. It lasts
   ten years:

       kubectl apply -k packaging/kubernetes/account
       openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
         -subj /CN=openseat-studio -keyout tls.key -out tls.crt \
         -addext basicConstraints=critical,CA:FALSE \
         -addext subjectAltName=DNS:studio.example.com,DNS:openseat-studio.openseat-studio.svc
       kubectl -n openseat-studio create secret tls openseat-studio-tls --cert=tls.crt --key=tls.key
       rm tls.key

3. **Add the two public certificates** for the ingress controller, unless
   cert-manager writes these Secrets for you:

       kubectl -n openseat-studio create secret tls openseat-studio-public --cert=studio.crt --key=studio.key
       kubectl -n openseat-studio create secret tls openseat-studio-content --cert=content.crt --key=content.key

4. **Apply, and wait until the Studio is ready:**

       kubectl apply -k packaging/kubernetes
       kubectl -n openseat-studio rollout status deployment/openseat-studio

5. **Look at the rights.** This asks the cluster what the Studio may and may not
   do. It has to end with `ok`:

       sh packaging/kubernetes/can-i.sh

6. **Show that the network rules work.** Name the backend of `studio.toml` and
   your network plugin with its version:

       sh packaging/kubernetes/network-test.sh cluster calico/3.30

7. **Let the Studio look at itself and at the cluster, and add yourself:**

       kubectl -n openseat-studio exec deploy/openseat-studio -- openseat-studio check --probe-external
       kubectl -n openseat-studio exec deploy/openseat-studio -- openseat-studio user add ada --admin

   Sign in at `https://studio.example.com` with the password that it prints.

**Save the keys now.** They are in the volume of the Studio, and without them a
backup is of little use:

    kubectl -n openseat-studio exec deploy/openseat-studio -- tar -C /var/lib/openseat-studio -cf - keys >keys.tar

Keep that file as you keep a password.

### Keep other pods off the nodes

A pod that mounts the disk of its node, or is privileged, is as good as the node:
it reads the homes of everybody, the keys of the Studio and its database. The
Studio cannot keep that off, for such a pod is in a namespace of somebody else.
Kubernetes does, with the level `baseline` of Pod Security, but only where a
namespace has it. **Without this step whoever may make pods in any namespace
reads everything**, with both kinds of homes.

1. Look at what is open. This changes nothing that stays:

       sh packaging/kubernetes/pod-security/check.sh

2. Give each namespace that it names a level. The command warns of pods there
   that would be refused; those that run go on until they are made again.

       kubectl label namespace NAME pod-security.kubernetes.io/enforce=baseline

   A namespace with parts of the cluster, such as that of the network plugin,
   cannot have it. Give that one the label with `privileged` and name it behind
   the command of step 1. Nobody but you may make pods there.
3. Close every namespace that is made later. Put
   `packaging/kubernetes/pod-security/admission-configuration.yaml` on each
   server of the cluster, readable for root alone, and start the API servers with
   `--admission-control-config-file`. With k3s this is in
   `/etc/rancher/k3s/config.yaml`, and `systemctl restart k3s` after it:

       kube-apiserver-arg:
         - "admission-control-config-file=/etc/rancher/k3s/admission-configuration.yaml"

   With kubeadm add the option and a volume with the file to
   `/etc/kubernetes/manifests/kube-apiserver.yaml`. If you have a file for this
   option already, add the plugin to it.

   A managed cluster often has no such option. Then nobody but you may make
   namespaces, and you label each one right away.
4. Repeat step 1. It has to end with `ok`. Where you label by hand, say so with
   `NEW=mine` before the command.

Nobody but you may change the labels of a namespace: who may do that takes the
level away again.

**The volumes of the homes on a node.** A provisioner that keeps volumes as
directories of the node, such as local-path, makes them open to every account of
that node. The directory above them has to be closed. k3s does this; elsewhere
look with `ls -ld`, as root on each node: it has to be `drwx------` and belong to
root. If it is not, `chmod 700` it, and add that to the script `setup` in the
ConfigMap of the provisioner.

## Change something

- **A setting:** change `kustomization.yaml` and apply it. The server starts
  anew by itself, and the sessions go on.
- **An image for sessions:** name it in a preset by its digest, and in
  `artefacts.toml` too, which says what your registry has. No session starts from
  an image that is not in that list, nor from one of a public registry such as
  `docker.io` or `ghcr.io` ([offline.md](offline.md)).
- **The internet for sessions:** take the `#` away before `allocated/internet`
  and before `egress_destinations`. Private addresses stay closed. Repeat step 6
  after this and after every other change of the network rules.
- **A secret file**, such as the one of a sign-in service: put it into the
  Secret `openseat-studio-secrets`. Its key becomes a file, so `oidc` is
  `/run/openseat-studio-secrets/oidc` in `studio.toml`. Then start the server
  anew: `kubectl -n openseat-studio rollout restart deployment/openseat-studio`.
- **A registry that wants a password:** make its Secret in
  `openseat-studio-sessions` and name it as `imagePullSecrets` of the
  ServiceAccount in `allocated/namespace.yaml`.

Repeat steps 5 and 6 after an upgrade of the Studio or of the cluster, and step
6 every 90 days.

## Sessions with the ids of your directory

Here every session runs as the person, with the uid and the groups of your
directory, on the one volume with everybody's homes.

1. Take the `#` away before `directory` and before the second `[[backends]]`,
   and set its `shared_home_claim` and `shared_home_servers`. Put the name of
   the claim into `directory/mapping.yaml` too. Apply.
2. Make that claim in `openseat-studio-campus`. Each home is a directory at its
   root with the name of the person, owned by the person. Only the nodes may
   mount the export, with `root_squash`. Set the options of the volume as here. With
   `soft` a slow server loses what people write:

       apiVersion: v1
       kind: PersistentVolume
       metadata: {name: openseat-studio-homes}
       spec:
         capacity: {storage: 1Ti}
         accessModes: [ReadWriteMany]
         storageClassName: ""
         persistentVolumeReclaimPolicy: Retain
         mountOptions: [vers=4.2, hard, nosuid, nodev]
         claimRef: {namespace: openseat-studio-campus, name: homes}
         nfs: {server: 10.20.0.5, path: /export/homes}
       ---
       apiVersion: v1
       kind: PersistentVolumeClaim
       metadata: {name: homes, namespace: openseat-studio-campus}
       spec:
         accessModes: [ReadWriteMany]
         storageClassName: ""
         volumeName: openseat-studio-homes
         resources: {requests: {storage: 1Ti}}

   Then [close the homes](#close-the-homes-to-the-rest-of-the-cluster) to the
   other namespaces.
3. Tell the Studio which ids each person has. There are two ways:

   - Your sign-in service says it: set `uid_claim` and `gid_claim` in
     `[auth.oidc]`.
   - The pod of the server has the people as accounts. On a host that knows your
     directory, write their lines into two files. `getent group` has to show the
     members of each group:

         getent passwd ada bob >passwd
         getent group $(id -G ada; id -G bob) | sort -u >group
         kubectl -n openseat-studio create configmap openseat-studio-accounts --from-file=passwd --from-file=group

     Take the `#` away before `components:` and `server/accounts`, and before
     `[auth.local]` and its line, if people sign in with a password of the
     Studio. Apply. For a new person make the ConfigMap again and start the
     server anew.
4. Give each person an entry in the mapping. Its name is the id of the user in
   the Studio, and its form is exact: no blanks, and the groups ascending.
   `user add` prints the id. All of them are in
   `openseat-studio user list --json`, which asks the server over the network:
   run it on your computer, after `openseat-studio login`, and not in the pod.

       kubectl -n openseat-studio-campus patch configmap openseat-studio-owner-mapping --type merge \
         -p '{"data":{"USER-ID":"{\"uid\":70001,\"gid\":70001,\"fs_group\":null,\"supplementary_groups\":[71000]}"}}'

   Applying the manifests again keeps these entries.
5. Look at the rights and the network again:

       sh packaging/kubernetes/can-i.sh openseat-studio-campus directory
       sh packaging/kubernetes/network-test.sh campus calico/3.30 USER-ID

**Nobody but the Studio may make pods in this namespace**, and nobody but you may
write the mapping: either is a way to become somebody else.

**Never delete the admission policy or its binding to make them again.** Apply
over them. After a deletion an API server can go on with an old mapping or with
none. If sessions are then refused, start the API servers anew.

### Close the homes to the rest of the cluster

An NFS server without Kerberos believes the uid that a node sends. So whoever
may make a pod in **any** namespace of this cluster can mount the homes as
anybody, and read them. The rules above hold in the namespace of the sessions
alone. If others than you make pods in this cluster, do both of these, after
[the pods are kept off the nodes](#keep-other-pods-off-the-nodes): neither stops
a pod that is privileged, uses the network of the node or mounts its disk.

**No volume for others.** `directory/nfs-guard` is an admission rule for the
whole cluster. It refuses pods and volumes with the server of the homes, except
the volume for `openseat-studio-campus`. What is not NFS, and NFS of another
server by its address, goes on. Look first at what is there:

    kubectl get pv -o custom-columns='NAME:.metadata.name,SERVER:.spec.nfs.server,CSI:.spec.csi.volumeAttributes.server,FOR:.spec.claimRef.namespace'
    kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name} {.spec.volumes[*].nfs.server}{"\n"}{end}' | awk NF==2

Then take the `#` away before `directory/nfs-guard` and its patch, and set the
three lists of the patch:

1. Every address of the servers of the homes, as in `shared_home_servers`. A
   server that is missing here is open. Where a node of the cluster is itself the
   server, take every address that `ip addr` shows there, also the one of the
   pod network. While this list is empty, every new NFS volume of the cluster is
   refused.
2. The other servers that volumes name by a name, as they write it. A name can
   lead anywhere, so one that is not here is refused.
3. Volumes for others on the server of the homes, by their names. No rule can
   see whether such a path holds homes, so look yourself.

- What was there before goes on: a volume of the homes that somebody has stays
  theirs until you delete it.
- A provisioner that makes volumes on the server of the homes is refused. Give it
  another server.
- The rule knows the volumes of Kubernetes itself and of `nfs.csi.k8s.io`. Add
  another driver to `drivers` in `directory/nfs-guard/admission.yaml`.
- To take it away: `kubectl delete -k packaging/kubernetes/directory/nfs-guard`.

**No connection from pods.** A program in a pod can speak NFS without a volume.
Close the server to the pods of all namespaces, on each node or on a firewall
before the server. The nodes themselves mount the homes and stay allowed. On a
node with nftables, where the traffic of pods is forwarded:

    table inet openseat_studio_homes {
      chain forward {
        type filter hook forward priority -10; policy accept;
        ip daddr 10.20.0.5 tcp dport { 111, 2049, 20048 } drop
        ip daddr 10.20.0.5 udp dport { 111, 2049, 20048 } drop
      }
    }

Add the same two lines with `ip6 daddr` for a server that has an IPv6 address
too. Where a node of the cluster is itself the server, take `hook input` there, and
`ip saddr` with the addresses of your pods in the place of `ip daddr`. Pods reach
such a server at every address of the node, and the other nodes need it.

Load it with the firewall of the node, so that it is there after a restart. Make
the network test of step 5 before, while pods still reach the server: behind the
firewall it cannot show that the network rules work. From then on `check` warns
with CHK-KUBE-04 that the servers do not answer the Studio, which is a pod too.

## Nodes with AppArmor

Ubuntu, Debian and SUSE have it. Nearly always there is nothing to do: the
container runtime brings a profile, and the sessions run with it.

Some nodes with a newer kernel and runtime give each container a second label,
`//&unconfined`. The profile of the runtime does not know it, and refuses a
session that stops or looks at its own programs. Then a start ends with the code
14 of `init-pod`, or a debugger says `Operation not permitted`. The Studio brings
a profile for this, which is that of containerd with these two permissions more.

1. Copy `packaging/kubernetes/apparmor` to each node that is to run sessions, and
   run there as root, with the name of the node in `kubectl get nodes`:

       sh load.sh NODE

   Without `kubectl` on the node leave the name out. It then prints the command
   for the label, which says that the node has the profile.
2. Take the `#` away before `apparmor_profile`, write the same line into the
   second `[[backends]]` if you have one, and apply.

From now on sessions run only on nodes with this label. The profile is there
after a restart of the node too. A new node needs step 1 before sessions go
there. `sh load.sh --remove NODE` takes both away again.

If a start waits and says that no node matches the `selector`, the label is
missing. If the node refuses the pod, the label is there and the profile is not:
run `load.sh` again.

## Two replicas

One replica is the normal form. A second one waits and takes over when the first
is gone. It does not serve more people. It needs PostgreSQL and a class for the
volume of the backups that several nodes can mount.

The volume of the backups is asked of the default class. Where that one is for
one node at a time, the claim waits and no pod starts. Then name another class
in `kustomization.yaml`, as one more entry of `patches`:

    - target: {kind: PersistentVolumeClaim, name: openseat-studio-backups}
      patch: |-
        - {op: add, path: /spec/storageClassName, value: "CLASS"}

1. Give both the same keys, from `keys.tar` of above or, for a new
   installation, new ones:

       openssl rand -base64 32 >signing.key; openssl rand -base64 32 >secret-1.key
       kubectl -n openseat-studio create secret generic openseat-studio-keys \
         --from-file=signing.key --from-file=secret-1.key

2. Put the address of the database, and the certificate of its authority, into
   two files and these into the Secret:

       # store-url holds one line:
       # postgres://USER:PASSWORD@HOST:5432/DATABASE?sslrootcert=/run/openseat-studio-secrets/store-ca.pem
       kubectl -n openseat-studio create secret generic openseat-studio-secrets \
         --from-file=store-url --from-file=store-ca.pem

   and set it in place of `path` in `[store]`:

       kind = "postgres"
       url_file = "/run/openseat-studio-secrets/store-url"

3. Take the `#` away before `components:` and `server/several`, and apply.

Only the replica that serves is ever ready. So `kubectl rollout status` does not
end here; look at `kubectl -n openseat-studio get pods` instead: one is ready.

The store does not move by itself from the file to the database. Decide before
people use the Studio.

## Backup, upgrade and restore

[backup-and-upgrade.md](backup-and-upgrade.md) says what a backup holds, what a
restore does, and why an upgrade stops the sessions. What is a command on a host
is one in the pod here, and an upgrade and a restore are a Job each. Backups go
to the volume of `/var/backups/openseat-studio`.

**Back up**, and copy the directory out of the cluster:

    kubectl -n openseat-studio exec deploy/openseat-studio -- openseat-studio backup create /var/backups/openseat-studio/NAME
    kubectl -n openseat-studio exec deploy/openseat-studio -- tar -C /var/backups/openseat-studio -cf - NAME >NAME.tar

It holds neither the keys, which you saved above, nor the homes, the Secrets and
`kustomization.yaml`.

**Upgrade.** Your sessions have to be stopped for it; the homes stay.

1. Take the `#` away before `server/upgrade` and before the three lines of the
   image `openseat-studio-next`, and give these the new digest. Write a name for
   the backup into `server/upgrade/job.yaml`. Apply, and read what it says:

       kubectl -n openseat-studio logs -f job/openseat-studio-upgrade

   No session starts from now on. Those that run go on, and it lists them.
2. Have them stopped. Then run the Job again, which makes the backup:

       kubectl -n openseat-studio delete job openseat-studio-upgrade
       kubectl apply -k packaging/kubernetes

   It has to end with `Prepared`. While a session still runs the Job fails and
   lists it: stop that session and repeat this step.
3. Put the new digests in the place of the old ones: the server, each
   `agent_image`, and the agent in `artefacts.toml`. Put the `#` back before
   `server/upgrade`, delete the Job and apply. The new server brings its store to
   the new form, and sessions start again. Another build of the same version
   leaves the window open: close it with the command below.
4. Repeat steps 5 to 7 of the installation, without the new user.

To give it up after step 1 or 2, put the `#` back, delete the Job, and run

    kubectl -n openseat-studio exec deploy/openseat-studio -- openseat-studio upgrade prepare --end-drain

**Restore.** The sessions go on meanwhile. Let people save their work first: a
session that was started after the backup ends.

1. Look at what it would do. This changes nothing, and ends with a command that
   holds a checksum:

       kubectl -n openseat-studio exec deploy/openseat-studio -- openseat-studio restore --dry-run /var/backups/openseat-studio/NAME

   If no server runs any more, step 3 with the Job as it is does the same.
2. Take the `#` away before `components:` and `server/stopped`, apply, and wait
   until `kubectl -n openseat-studio get pods` shows no server.
3. Write the second form of the command with the directory and the checksum into
   `server/restore/job.yaml`, take the `#` away before `server/restore`, and
   apply. Read its log:

       kubectl -n openseat-studio logs -f job/openseat-studio-restore

4. Put each `#` back, delete the Job and apply. Everybody signs in again.
5. Repeat step 6 of the installation. No new session starts before: the result of
   the network test is not taken from a backup.

A Job that has ended is not run again by `kubectl apply`. Delete it before you
change its command.

The restore takes the uids that were given after the backup from the store that it
replaces, because the files in the homes have them. The dry run lists them. Where
that store cannot be read, a person who got the first uid after the backup gets
another one, and cannot open the own home before its files belong to that uid.

**Into a new cluster.** The homes do not come with a backup: they are volumes of
their own.

1. Install the Studio there, and put the keys and the backup into its volumes.
   With two replicas the keys are the Secret `openseat-studio-keys` instead:

       kubectl -n openseat-studio exec -i deploy/openseat-studio -- tar -C /var/lib/openseat-studio -xf - <keys.tar
       kubectl -n openseat-studio exec -i deploy/openseat-studio -- tar -C /var/backups/openseat-studio -xf - <NAME.tar

2. The new store is of another installation, and a restore replaces none of these.
   So name a file that is not there as `path` in `[store]`, such as
   `/var/lib/openseat-studio/data/restored.db`, or an empty database.
3. Go on with step 2 of the restore. The Job as it is gives the checksum. Add
   `"--allocated-uid-floor", "NUMBER"` to its second form: the highest uid that
   the old installation gave, so that nobody gets the files of another.
4. Bring the homes, each as the next section says. The store knows who had one.
   Whoever has none there is refused with `identity.home_missing`, and does not
   get an empty one.

## A home that is missing

If the claim of a home is gone, its person cannot start a session, and the reason
is `identity.home_missing` with the name of the claim. The Studio makes no new,
empty home in its place. With `reclaimPolicy: Retain` the files are still there:

    kubectl get pv | grep openseat-studio-home

1. Bring the claim back for its volume, which shows `Released`. Take the name of
   the claim from that list. `USER-ID` is from `openseat-studio user list --json`,
   and the label `studio.openseat.eu/installation-id` of any other claim has
   `INSTALLATION-ID`:

       kubectl patch pv VOLUME --type json -p '[{"op":"remove","path":"/spec/claimRef"}]'
       kubectl apply -f - <<'END'
       apiVersion: v1
       kind: PersistentVolumeClaim
       metadata:
         name: CLAIM
         namespace: openseat-studio-sessions
         labels:
           studio.openseat.eu/installation-id: INSTALLATION-ID
           studio.openseat.eu/user-id: USER-ID
       spec:
         accessModes: [ReadWriteOnce]
         storageClassName: CLASS
         volumeName: VOLUME
         resources: {requests: {storage: SIZE}}
       END

   The next start takes it.
2. Or, if the files are lost or nobody wants them, give the word for a new home:

       kubectl -n openseat-studio exec deploy/openseat-studio -- openseat-studio identity clear-pin USER --backend cluster --reason "a new home"

   The person gets a new uid there too, so the old files do not fit any more.

## The homes of deleted users

Nothing removes a home by itself. 30 days after the deletion of a user
(`home_cleanup_grace_period`) you can do it, in two steps. The commands run in
the pod, as in step 7.

    openseat-studio storage cleanup --dry-run

This changes nothing. It names every home of a deleted user, what still uses it
and what would be done, and ends with a digest. Read it, then confirm that
digest:

    openseat-studio storage cleanup --confirm DIGEST

Each object is looked at again right before. If anything changed, it stays, and
you make a new report.

- **`remove`.** The claim goes. Its volume with the data stays and is in the next
  report as `released_volume`. The Studio has no right to volumes. So you delete
  the volume and its data with your own rights, and then confirm that report.
  Only your word closes the entry there, so do it in this order.
- **`detach_and_report`.** The home is a directory on your shared storage, and
  the Studio deletes nothing there. Make sure that nobody has the uid under
  another name, delete the directory yourself, and then dismiss the entry.
- **`report_only`.** The store does not know this user. If an older backup was
  restored, it can be the home of a person who is there. Look before you
  delete such a claim.

To end an entry and leave everything as it is, add `--dismiss USER-ID --backend
NAME` to the confirmation.

With `storage-readback` in `kustomization.yaml` the Studio may read volumes and
storage classes. It then checks that a volume is really gone, and `check` says
whether your class keeps the homes. Say it to the script of step 5 too:

    sh packaging/kubernetes/can-i.sh openseat-studio-sessions allocated storage-readback

## Another cluster than most

- **The name service.** The rule `openseat-studio-allow-dns` leads to the pods
  with the label `k8s-app: kube-dns` in `kube-system`. If yours is elsewhere
  (OpenShift, or a cache on each node), change it in `allocated/network.yaml`,
  and in `directory/network.yaml`. A peer is a label of pods or one address.
- **IPv6 alone.** Set `listen = "[::]:8490"` and `health_listen = "[::]:9180"`.
- **Public addresses inside.** If pods, services, nodes or the API have public
  addresses, name them in `cluster_cidrs` and as `except` in
  `allocated/internet/network.yaml`. These show the ones of the API and of the
  nodes. The plugin judges the address of the API itself, not that of its
  Service:

      kubectl -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o jsonpath='{.items[*].endpoints[*].addresses[*]}{"\n"}'
      kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name} {.status.addresses[*].address}{"\n"}{end}'
- **The addresses of the people.** Without `trusted_proxies` everybody seems to
  come from the ingress controller. It takes single addresses, so give the
  controller fixed ones.

- **Nodes and pods with `hostNetwork`.** No network rule keeps them out. A
  program that a person lets listen on all addresses of a session is open to
  them. Allow such pods only to people whom you trust.

### Another ingress controller

Only the namespace that `kustomization.yaml` names under `NetworkPolicy` reaches
the Studio. If the browser gets `502` or `504` from the controller, look there
first. A controller with `hostNetwork` comes from a node, whose address your
plugin may or may not let in. If it does not, add the addresses of these nodes
as `ipBlock` to `server/network.yaml`.

It has to speak HTTPS to the Service `openseat-studio`, port 8490, pass
WebSockets on, and keep the name that the browser asked for. It must not check
the certificate of step 2, or it must know it.

ingress-nginx ends all connections some minutes after every change of any
Ingress in the cluster. Browsers connect again by themselves. The channel of the
sessions does not go through it.

## Remove it

    kubectl delete namespace openseat-studio

This deletes the store and the keys. The homes are claims in
`openseat-studio-sessions`: that namespace goes only when you want the homes to
go too.
