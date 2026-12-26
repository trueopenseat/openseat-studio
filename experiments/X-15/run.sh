#!/bin/bash
# X-15, in the test host after setup.sh and base.yaml. "run.sh PART..." runs
# only those parts.
N=studio-dir; . /root/k8s/fn.sh
X=/root/k8s/X-15
A=(mode=directory uid=70001 groups=70001,71000 name=ada owner=user-a claim=homes policy=Strict)
B=(mode=directory uid=70002 groups=70002 name=bob owner=user-b claim=homes policy=Strict)
token() { kubectl -n studio-control create token "$1" --duration=24h; }
as() { local t=$1; shift; kubectl --kubeconfig=/dev/null --server=https://127.0.0.1:6443 --certificate-authority=/var/lib/rancher/k3s/server/tls/server-ca.crt --token="$(cat /root/k8s/$t.token)" -n $N "$@"; }
label() { k label ns $N --overwrite pod-security.kubernetes.io/enforce=$1 >/dev/null; }
# until_ TEXT COMMAND...: how long until the answer holds the text
until_() { local want=$1 t0=$(date +%s.%N) out; shift; for _ in $(seq 100); do out=$("$@" 2>&1); case $out in *"$want"*) printf '  after %.1f s: %s\n' "$(echo "$(date +%s.%N) - $t0" | bc)" "$(echo "$out" | tail -1 | cut -c1-260)"; return;; esac; done; echo "  never: $out" | cut -c1-300; }
one() { ./pod.py one ns=$N "${@:-${A[@]}}" | kn apply --dry-run=server -f - 2>&1; }
part_matrix() {
for form in policy policy-more; do
  k apply -f $X/$form.yaml >/dev/null; sleep 15
  for level in restricted privileged; do
    label $level; sleep 3
    sec "the matrix: $form.yaml, Pod Security $level, as the operator"; $X/matrix.py
  done
done
label restricted; sleep 3
sec "the matrix with the token of the server (policy-more, restricted): only what differs"; $X/matrix.py /root/k8s/studio.token >/tmp/m; tail -2 /tmp/m
}
part_after() {
k apply -f $X/policy.yaml >/dev/null; sleep 15
sec "changes after the creation: policy-more.yaml, then policy.yaml"
gone live; up live "${A[@]}"; phase live Running Failed; inits live
ephemeral() { kn get pod live -o json | jq "{apiVersion,kind,metadata:{name:.metadata.name,namespace:.metadata.namespace,resourceVersion:.metadata.resourceVersion},spec:(.spec+{ephemeralContainers:((.spec.ephemeralContainers//[])+[$1])})}" | kn replace --raw /api/v1/namespaces/$N/pods/live/ephemeralcontainers -f - 2>&1 | cut -c1-330; }
box() { jq -nc --arg n "$1" --argjson u "$2" --arg i "$(./pod.py x | jq -r .spec.containers[0].image)" '{name:$n,image:$i,command:["id"],targetContainerName:"session",securityContext:({runAsGroup:70001,runAsNonRoot:($u!=0),allowPrivilegeEscalation:false,capabilities:{drop:["ALL"]},seccompProfile:{type:"RuntimeDefault"}}+(if $u==null then {} else {runAsUser:$u} end))}'; }
for form in policy-more policy; do
  k apply -f $X/$form.yaml >/dev/null; sleep 15; echo " $form"
  echo "  ephemeral, B's uid: $(ephemeral "$(box e1 70002)")"
  echo "  ephemeral, no uid: $(ephemeral "$(box e2 null)")"
  echo "  ephemeral, uid 0: $(ephemeral "$(box e3 0)")"
  echo "  ephemeral, B's Secret in the environment: $(ephemeral "$(box e4-$form 70001 | jq -c '.env=[{name:"X",valueFrom:{secretKeyRef:{name:"other-bootstrap",key:"bootstrap.json",optional:true}}}]')" | cut -c1-200)"
  echo "  ephemeral, the owner's uid: $(ephemeral "$(box e5-$form 70001)" | cut -c1-90)"
  echo "  owner label to B: $(kn label pod live --overwrite studio.openseat.eu/owner=user-b 2>&1 | cut -c1-300)"
  echo "  owner label away: $(kn label pod live studio.openseat.eu/owner- 2>&1 | cut -c1-300)"
  echo "  managed-by away: $(kn label pod live studio.openseat.eu/managed-by- 2>&1 | cut -c1-300)"
  kn label pod live --overwrite studio.openseat.eu/owner=user-a studio.openseat.eu/managed-by=openseat-studio >/dev/null 2>&1
  echo "  another image: $(kn patch pod live --type=json -p "[{\"op\":\"replace\",\"path\":\"/spec/containers/0/image\",\"value\":\"$(./pod.py x image=busybox | jq -r .spec.containers[0].image)\"}]" 2>&1 | cut -c1-200)"
  echo "  runAsUser: $(kn patch pod live --type=json -p '[{"op":"replace","path":"/spec/containers/0/securityContext/runAsUser","value":70002}]' 2>&1 | head -2 | cut -c1-200)"
done
kn get pod live -o jsonpath='{range .status.ephemeralContainerStatuses[*]}{"  "}{.name}{": "}{.state}{"\n"}{end}' | cut -c1-250
}
part_controller() {
sec "pods that a controller makes"
for w in 70001 70002; do
  ./pod.py x ns=$N "${A[@]}" uid=$w | jq "{apiVersion:\"apps/v1\",kind:\"Deployment\",metadata:{name:\"d$w\"},spec:{replicas:1,selector:{matchLabels:{\"studio.openseat.eu/session-id\":\"x\"}},template:{metadata:{labels:.metadata.labels},spec:(.spec+{restartPolicy:\"Always\"})}}}" | as other create -f - 2>&1 | cut -c1-200 | sed 's/^/  /'
  sleep 10; kn get rs -o jsonpath="{range .items[?(@.metadata.labels.studio\\.openseat\\.eu/session-id=='x')]}{.metadata.name}{': '}{.status.replicas}{' '}{.status.conditions[0].message}{'\n'}{end}" | cut -c1-330 | sed 's/^/  /'
done
kn delete deployment --all >/dev/null 2>&1
}
part_forgery() {
sec "the forgery: B's label and B's identity, made with each credential"
for t in studio other; do echo "  $t: $(./pod.py forged ns=$N "${B[@]}" | as $t create --dry-run=server -f - 2>&1 | cut -c1-200)"; done

sec "the server and the mapping, the policy and other doors"
for v in "patch configmap openseat-studio-owner-mapping -p {\"data\":{\"user-a\":\"x\"}}" "delete configmap openseat-studio-owner-mapping" "create configmap openseat-studio-owner-mapping" "delete validatingadmissionpolicybinding openseat-studio-directory-identity-studio-dir" "delete validatingadmissionpolicy openseat-studio-directory-identity" "label ns $N x=y" "label pod live x=y" "create token openseat-studio-session-account" "get secrets" "exec live -- id" "create role x --verb=get --resource=pods" "delete pvc homes --dry-run=server" "get configmap openseat-studio-owner-mapping -o name" "get validatingadmissionpolicy"; do echo "  $v: $(as studio $v 2>&1 | tail -1 | cut -c1-230)"; done
sec "who may make pods here and who may write the mapping"; $X/holders.py $N
}
part_mapping() {
[ "$(get /api/v1/namespaces/$N/pods/live | jq -r .status.phase)" = Running ] || { gone live; up live "${A[@]}"; phase live Running Failed; }
sec "the mapping changes"
kn patch configmap openseat-studio-owner-mapping --type=merge -p '{"data":{"user-a":"{\"uid\":70009,\"gid\":70001,\"fs_group\":null,\"supplementary_groups\":[70001,71000]}"}}' >/dev/null; until_ "denied request" one "${A[@]}"
echo "  a pod that runs already: $(kn get pod live -o jsonpath='{.status.phase}'); its deletion: $(timeout 60 kubectl -n $N delete pod live 2>&1)"; kn delete secret live-bootstrap >/dev/null
k apply -f $X/policy.yaml >/dev/null; until_ "created (server dry run)" one "${A[@]}"
kn delete configmap openseat-studio-owner-mapping >/dev/null; until_ "denied" one "${A[@]}"
k apply -f $X/policy.yaml >/dev/null; until_ "created (server dry run)" one "${A[@]}"
}
part_open() {
sec "ways in which the boundary is not there: what B's uid under A's label gets"
bad=("${A[@]}" uid=70002)
echo " the binding only warns"; k patch validatingadmissionpolicybinding openseat-studio-directory-identity-studio-dir --type=merge -p '{"spec":{"validationActions":["Warn"]}}' >/dev/null; until_ "created (server" one "${bad[@]}"
k apply -f $X/policy.yaml >/dev/null; until_ "denied request" one "${bad[@]}"
echo " no mapping, and parameterNotFoundAction Allow"; k patch validatingadmissionpolicybinding openseat-studio-directory-identity-studio-dir --type=merge -p '{"spec":{"paramRef":{"parameterNotFoundAction":"Allow"}}}' >/dev/null; kn delete configmap openseat-studio-owner-mapping >/dev/null; until_ "created (server" one "${bad[@]}"
k apply -f $X/policy.yaml >/dev/null; until_ "denied request" one "${bad[@]}"
echo " an expression that fails, failurePolicy Fail and then Ignore"
k get validatingadmissionpolicy openseat-studio-directory-identity -o json | jq 'del(.metadata.resourceVersion,.metadata.uid,.metadata.generation,.metadata.creationTimestamp,.metadata.managedFields)|.spec.validations=[{expression:"params.data[\"no-such-key\"] == \"x\"",message:"m"}]' | k apply -f - >/dev/null 2>&1; until_ "no such key" one "${A[@]}"
k patch validatingadmissionpolicy openseat-studio-directory-identity --type=merge -p '{"spec":{"failurePolicy":"Ignore"}}' >/dev/null; until_ "created (server" one "${bad[@]}"
k apply -f $X/policy.yaml >/dev/null; until_ "is not the one" one "${bad[@]}"
echo " the namespace loses the label of its name"; k label ns $N kubernetes.io/metadata.name- 2>&1 | sed 's/^/  /'; until_ "denied request" one "${bad[@]}"
echo " no binding"; k delete validatingadmissionpolicybinding openseat-studio-directory-identity-studio-dir >/dev/null; until_ "created (server" one "${bad[@]}"
k apply -f $X/policy.yaml >/dev/null; until_ "denied request" one "${bad[@]}"
}
part_groups() {
sec "an image that adds groups: ada is a member of 70002 in its /etc/group"
d=$(mktemp -d); mkdir $d/etc; echo ada:x:70001:70001::/:/bin/sh >$d/etc/passwd; echo bob:x:70002:ada >$d/etc/group; chmod 755 $d $d/etc; tar -C $d --owner=0 --group=0 -cf $d.tar etc
crane append --insecure -b 127.0.0.1:5000/busybox:1 -f $d.tar -t 127.0.0.1:5000/groups:1 >/dev/null 2>&1
echo "for the group of bob" >/srv/homes/of-the-group; chown 70002:70002 /srv/homes/of-the-group; chmod 640 /srv/homes/of-the-group
for w in Merge Strict; do gone g; up g "${A[@]}" image=groups policy=$w run='grep ^Groups /proc/self/status; cat /home/openseat-studio/of-the-group'; phase g Succeeded Failed; echo "  $w"; inits g; kn logs g -c session 2>&1 | sed 's/^/  /'; done; gone g
}
part_nfs() {
sec "in admitted pods: the homes on NFS"
kn create configmap nfs3 --from-file=$X/nfs3.py --dry-run=client -o json | k apply -n $N -f - >/dev/null 2>&1
code=$(base64 -w0 $X/nfs3.py)
try='id; cd; cat secret; touch mine; ls -ln; echo "-- the home of the other"; ls -ln ..; cat ../'
look() { cat <<S
$try$1/secret; ls ../$1; echo "-- a mount"; mount -t nfs 10.0.2.15:/srv/homes /tmp 2>&1 | head -1; grep Cap /proc/self/status | tr '\n' ' '; echo
echo "-- an NFS client that names the uid of the other"; echo $code | base64 -d >/tmp/n.py; python3 -I /tmp/n.py 10.0.2.15 /srv/homes $2 $2 $1/secret; python3 -I /tmp/n.py 10.0.2.15 /srv/homes 0 0 $1/secret
S
}
for w in a b; do
  if [ $w = a ]; then o=("${A[@]}"); s=$(look bob 70002); else o=("${B[@]}"); s=$(look ada 70001); fi
  gone nfs-$w; up nfs-$w "${o[@]}" run="$s"; WITHIN=100 phase nfs-$w Succeeded Failed; inits nfs-$w; kn logs nfs-$w -c session | sed 's/^/  /'; gone nfs-$w
done
echo "  on the server:"; ls -ln /srv/homes /srv/homes/* | sed 's/^/  /'
}
{
date -u; kubectl version | tail -1
command -v bc >/dev/null || apt-get install -y -q bc >/dev/null 2>&1
# Homes of two people on an NFS export of the node, root_squash and AUTH_SYS.
mkdir -p /srv/homes; for u in ada:70001 bob:70002; do n=${u%:*} i=${u#*:}; install -d -m 700 -o $i -g $i /srv/homes/$n; echo "secret of $n" >/srv/homes/$n/secret; chown $i:$i /srv/homes/$n/secret; chmod 600 /srv/homes/$n/secret; done
echo '/srv/homes 10.0.0.0/8(rw,sync,root_squash,no_subtree_check) fd00::/8(rw,sync,root_squash,no_subtree_check)' >/etc/exports; systemctl enable --now nfs-server >/dev/null 2>&1; exportfs -ra
k apply -f $X/rights.yaml >/dev/null; k apply -f $X/policy.yaml
token openseat-studio-control >/root/k8s/studio.token; token other-builder >/root/k8s/other.token; chmod 600 /root/k8s/*.token
sec "the policy takes effect"; until_ "denied request" one "${A[@]}" uid=70002
k get validatingadmissionpolicy openseat-studio-directory-identity -o jsonpath='{.status.typeChecking}'; echo
for part in ${@:-matrix after controller forgery mapping open groups nfs}; do part_$part; done
} 2>&1 | grep --line-buffered -v 'Defaulted container\|^Warning: would violate'
