#!/bin/bash
# X-13, in the test host after setup.sh and base.yaml. "run.sh PART..."
# runs only those parts.
. /root/k8s/fn.sh
X=/root/k8s/X-13

# The host that ssh and git talk to: the node, with an account of its own.
if [ ! -d ~git-test/repo.git ]; then
  apt-get install -y -q --no-install-recommends git openssh-server >/dev/null
  useradd -m -s /bin/bash git-test; ssh-keygen -q -t ed25519 -N '' -C x -f /root/k8s/key
  install -d -m 700 -o git-test -g git-test ~git-test/.ssh
  install -m 600 -o git-test -g git-test /root/k8s/key.pub ~git-test/.ssh/authorized_keys
  su - git-test -c 'git init -q --bare repo.git; git -C repo.git symbolic-ref HEAD refs/heads/main; git init -q -b main w; cd w; echo hello >README; git add .; git -c user.name=t -c user.email=t@example.org commit -qm first; git push -q ../repo.git main'
fi
kn create configmap x13 --from-file=inside.sh=$X/inside.sh --from-file=agent.sh=$X/agent.sh --dry-run=client -o json | kn apply -f - >/dev/null
# The scripts come as a ConfigMap. The template has no such volume; it stands
# in for what an image would hold.
with() { cat <<J
[{"op":"add","path":"/spec/volumes/-","value":{"name":"x13","configMap":{"name":"x13"}}},
 {"op":"add","path":"/spec/containers/0/volumeMounts/-","value":{"name":"x13","mountPath":"/opt/x13"}},
 {"op":"add","path":"/spec/containers/0/env/-","value":{"name":"SSH_KEY","value":$(jq -Rs . /root/k8s/key)}},
 {"op":"add","path":"/spec/containers/0/env/-","value":{"name":"SSH_HOST","value":"10.0.2.15"}}]
J
}
session() { # NAME IMAGE key=value...
  local n=$1 i=$2; shift 2
  sec "$n: image $i, $*"
  gone "$n"; up "$n" image="$i" run='sh /opt/x13/inside.sh' change="$(with)" "$@"
  WITHIN=100 phase "$n" Succeeded Failed; inits "$n"; kn logs "$n" -c init-pod | sed 's/^/  /'; kn logs "$n" -c session
}
part_home() {
sec "the home over two starts, with each fsGroupChangePolicy"
gone fs; kn delete pvc home-fs home-fs2 --ignore-not-found >/dev/null; claim home-fs; claim home-fs2
for w in none none OnRootMismatch OnRootMismatch; do
  c=home-fs; [ $w = none ] || c=home-fs2
  gone fs; up fs claim=$c name=ada change_policy=$w run='cd; [ -e key ] || install -m 600 /dev/null key; ls -lnd . key'
  echo "  policy $w"; phase fs Succeeded Failed; inits fs; kn logs fs -c session 2>/dev/null | sed 's/^/  /'
done; gone fs; ls -ln $(kn get pvc home-fs home-fs2 -o json | jq -r '.items[].spec.volumeName + "*"' | sed 's|^|/var/lib/rancher/k3s/storage/|') | grep -v "^total"
}
part_glibc() {
session a-glibc scm uid=2100000001 name=ada claim=home-a
session a-again scm uid=2100000001 name=ada claim=home-a
}
part_musl() {
session a-musl alpinegit uid=2100000001 name=ada claim=home-a
}
part_max() {
session max scm uid=2109999999 name=user-7f3a claim=home-max
}
part_other() {
sec "the same claim, but the identity of another user"
gone other; up other uid=2100000002 name=bob claim=home-a; phase other Failed Succeeded Running; inits other; gone other
}
part_clash() {
sec "the name and the uid of an entry of the image: www-data is 33, games is 5"
gone clash; up clash uid=5 gid=2100000005 name=www-data claim=home-c run='grep -n "www-data\|:5:\|:33:" /etc/passwd /etc/group; id; wc -l /etc/passwd'
phase clash Succeeded Failed; inits clash; kn logs clash -c session; gone clash
}
part_groups() {
sec "the groups that the image gives to a uid: bin is 1 in alpine, and a member of bin, daemon and sys"
for w in Merge Strict; do
  gone groups; up groups image=alpinegit uid=1 gid=2100000001 name=bin claim=home-g policy=$w run='grep ^Groups /proc/self/status; id'
  echo "  policy $w"; phase groups Succeeded Failed; inits groups; kn logs groups -c session | sed 's/^/  /'
done; gone groups
}
part_agent() {
sec "the agent of the product, and a product that it starts"
c=$(with | jq '. + [{"op":"add","path":"/spec/containers/0/env/-","value":{"name":"LISTEN","value":"\"port\":8080"}}]')
gone agent; up agent uid=2100000001 name=ada claim=home-a run='cp /opt/x13/inside.sh /tmp; sh /opt/x13/agent.sh' change="$c"
WITHIN=140 phase agent Succeeded Failed; kn logs agent -c session; gone agent
}
part_bare() {
sec "without the generated files (control): the entries of the image only"
c=$(with | jq '. + [{"op":"remove","path":"/spec/containers/0/volumeMounts/5"},{"op":"remove","path":"/spec/containers/0/volumeMounts/4"}]')
gone bare; up bare uid=2100000001 name=ada claim=home-a run='mount | grep "/etc/"; sh /opt/x13/inside.sh' change="$c"
WITHIN=100 phase bare Succeeded Failed; kn logs bare -c session; gone bare
}
part_again() {
sec "a container that is started again in the same pod, and a new pod with a new name"
c='[{"op":"replace","path":"/spec/restartPolicy","value":"Always"}]'
gone again; up again uid=2100000001 name=ada claim=home-a run='id; tail -1 /etc/passwd; sleep 8; exit 1' change="$c"
for i in $(seq 60); do [ "$(kn get pod again -o jsonpath='{.status.containerStatuses[0].restartCount}')" -ge 1 ] 2>/dev/null && break; sleep 3; done
sleep 5; kn get pod again; kn logs again -c session -p; kn logs again -c session; gone again
up again uid=2100000001 name=ada-l claim=home-a run='id; tail -1 /etc/passwd'; phase again Succeeded Failed; kn logs again -c session; gone again
}
part_restricted() {
sec "the restricted profile refuses a pod without its fields"
for p in '[{"op":"remove","path":"/spec/containers/0/securityContext/capabilities"}]' '[{"op":"remove","path":"/spec/initContainers/1/securityContext/allowPrivilegeEscalation"}]' '[{"op":"replace","path":"/spec/initContainers/1/securityContext/runAsUser","value":0}]' '[{"op":"replace","path":"/spec/containers/0/securityContext/runAsNonRoot","value":false}]'; do
  ./pod.py no claim=home-a change="$p" | kn apply --dry-run=server -f - 2>&1 | cut -c1-260 | sed 's/^/  /'
done
}
part_apparmor() {
sec "AppArmor: a profile that refuses signals inside the container, and one that allows them"
sed 's/@DENY@/deny signal,/;s/@NAME@/studio-no-signal/' $X/profile >/etc/apparmor.d/studio-no-signal
sed 's/@DENY@/signal (send,receive) peer=studio-signal,/;s/@NAME@/studio-signal/' $X/profile >/etc/apparmor.d/studio-signal
apparmor_parser -r /etc/apparmor.d/studio-no-signal /etc/apparmor.d/studio-signal
for w in studio-no-signal studio-signal studio-not-loaded; do
  gone aa; up aa claim=home-a name=ada apparmor=$w run='cat /proc/self/attr/current; sleep 60 & kill $! && echo "signal sent"'
  phase aa Succeeded Failed; inits aa; kn logs aa -c init-pod | tail -2 | sed 's/^/  /'; kn logs aa -c session 2>&1 | head -3 | sed 's/^/  /'
done
}
part_ends() {
gone aa a-glibc a-again a-musl max
sec "the homes on the node"; ls -ln /var/lib/rancher/k3s/storage; ls -ln /var/lib/rancher/k3s/storage/*
}
{
date -u; kubectl version | tail -1; k3s crictl version | tail -3; uname -r
claim home-a; claim home-max; claim home-c; claim home-g
for part in ${@:-home glibc musl max other clash groups agent bare again restricted apparmor ends}; do part_$part; done
} 2>&1 | grep --line-buffered -v 'Defaulted container'
