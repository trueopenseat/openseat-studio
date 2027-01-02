#!/usr/bin/env bash
# Makes this machine a cluster of one node for kubernetes.sh, with everything
# around it that the manifests ask of an operator:
#   k3s with both families of addresses and its network rules (kube-router),
#   a registry on 127.0.0.1:5000, ingress-nginx, the storage class
#   "studio-homes" with Retain, an NFS export with root_squash, PostgreSQL with
#   TLS, and a namespace of the network that plays the metadata service of a
#   cloud and two public addresses.
#
# usage: kubernetes-host.sh     as root, on an Ubuntu 24.04 that is thrown away
#   KUBERNETES  oldest (the default), the oldest version that is supported, or
#               newest
# It writes what kubernetes.sh has to know to /etc/openseat-studio-suite.env.
. "$(dirname "$0")/lib.sh"

[ "${OPENSEAT_STUDIO_CHANGE_THIS_HOST:-}" = yes ] ||
    fail 'refused: this changes the machine. Set OPENSEAT_STUDIO_CHANGE_THIS_HOST=yes on one that is thrown away'
[ "$(uname -m)" = x86_64 ] || fail "the programs below are for x86_64"
[ ! -e /etc/rancher/k3s ] || fail "this machine has a cluster already"

case "${KUBERNETES:-oldest}" in
oldest)
    K3S=v1.33.13+k3s2
    K3S_SHA256=1572f0f23bd5a844bd405b71875877aacacc7ab79e279d3d73735654c37c7735
    K3S_IMAGES_SHA256=7e59087b6a72e00db45a3bcb4f144114b13eb72dc8947c2b7908a0e1482b42b3
    ;;
newest)
    # The version of the Hub, .github/workflows/kubernetes.yml at the revision
    # 489131b37549fe6f0b7360abc048ff3f370f41a9. Nobody has run this suite on it
    # yet, so its checksums are not known here: they come from the list of the
    # release, and are printed to be written down in this place.
    K3S=v1.37.3+k3s1 K3S_SHA256='' K3S_IMAGES_SHA256=''
    ;;
*) fail "KUBERNETES is oldest or newest" ;;
esac
CRANE=0.22.1
CRANE_SHA256=0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0
NGINX=registry.k8s.io/ingress-nginx/controller@sha256:de8fd8f1def14ed36f59c9838bd3c920ecb01754072e3e9f10832d62ef876cb8
registry=127.0.0.1:5000
# The node has addresses of its own, for a machine may have no IPv6. They are
# private: with a public one the API of the cluster would be a part of the
# Internet that a session may reach, and the network test says so.
node4=10.60.0.1 node6=fd00:5::1
work=$(mktemp -d /var/tmp/host.XXXX)
trap 'rm -rf "$work"' EXIT

# fetch FILE SHA256 URL
fetch() {
    curl -fsSL --retry 5 --retry-all-errors -o "$work/$1" "$3"
    echo "$2  $work/$1" | sha256sum --check --quiet
}

step "packages and programs"
(
    apt-get update -q
    apt-get install -y -q --no-install-recommends ca-certificates curl openssl iptables python3 \
        podman docker-registry postgresql postgresql-client nfs-kernel-server nfs-common
) >"$work/apt.log" 2>&1 || { tail -30 "$work/apt.log"; fail "the packages were not installed"; }
releases=https://github.com/k3s-io/k3s/releases/download/${K3S/+/%2B}
if [ -z "$K3S_SHA256" ]; then
    curl -fsSL --retry 5 --retry-all-errors -o "$work/sums" "$releases/sha256sum-amd64.txt"
    K3S_SHA256=$(awk '$2 == "k3s" {print $1}' "$work/sums")
    K3S_IMAGES_SHA256=$(awk '$2 == "k3s-airgap-images-amd64.tar.zst" {print $1}' "$work/sums")
    [ "${#K3S_SHA256}:${#K3S_IMAGES_SHA256}" = 64:64 ] || fail "the release of $K3S lists other files"
    echo "$K3S: $K3S_SHA256 and, for the images, $K3S_IMAGES_SHA256"
fi
fetch k3s "$K3S_SHA256" "$releases/k3s" & one=$!
fetch images.tar.zst "$K3S_IMAGES_SHA256" "$releases/k3s-airgap-images-amd64.tar.zst" & two=$!
fetch crane.tar.gz "$CRANE_SHA256" \
    "https://github.com/google/go-containerregistry/releases/download/v$CRANE/go-containerregistry_Linux_x86_64.tar.gz" & three=$!
for job in $one $two $three; do wait "$job" || fail "a program was not fetched, or has another checksum"; done
install -m 755 "$work/k3s" /usr/local/bin/k3s
ln -sf k3s /usr/local/bin/kubectl
tar -xzf "$work/crane.tar.gz" -C /usr/local/bin --no-same-owner crane
install -D -m 644 "$work/images.tar.zst" /var/lib/rancher/k3s/agent/images/k3s.tar.zst

step "what else the runner has is out of the way"
# Docker drops what is forwarded, and so the packets of the pods.
systemctl disable -q --now docker.socket docker.service 2>/dev/null || true
iptables -P FORWARD ACCEPT
ip6tables -P FORWARD ACCEPT
printf 'fs.inotify.max_user_instances=1024\nnet.ipv4.ip_forward=1\nnet.ipv6.conf.all.forwarding=1\n' \
    >/etc/sysctl.d/60-openseat-studio-suite.conf
sysctl -q -p /etc/sysctl.d/60-openseat-studio-suite.conf

step "a registry for the images of this run"
cat >/etc/docker/registry/config.yml <<Y
version: 0.1
log: {level: warn}
storage: {filesystem: {rootdirectory: /var/lib/docker-registry}, delete: {enabled: true}}
http: {addr: "$registry"}
Y
systemctl restart docker-registry
curl -fsS --retry 30 --retry-delay 1 --retry-all-errors "http://$registry/v2/" >/dev/null 2>&1
# It has no TLS, and podman has to be told.
mkdir -p /etc/containers/registries.conf.d
printf '[[registry]]\nlocation = "%s"\ninsecure = true\n' "$registry" \
    >/etc/containers/registries.conf.d/openseat-studio-suite.conf
crane copy --platform linux/amd64 "$NGINX" "$registry/ingress-nginx:1" >/dev/null 2>&1 ||
    fail "the ingress controller was not copied"

step "the node, a metadata service and the Internet, in small"
cat >/usr/local/sbin/openseat-studio-outside <<S
#!/bin/bash
# Everything is made anew, so that a restart of the unit is a repair.
ip netns del outside 2>/dev/null; ip link del out0 2>/dev/null
set -e
ip link show nodeip >/dev/null 2>&1 || ip link add nodeip type dummy
ip addr replace $node4/24 dev nodeip
ip addr replace $node6/64 dev nodeip nodad
ip link set nodeip up
S
cat >>/usr/local/sbin/openseat-studio-outside <<'S'
ip netns add outside
ip link add out0 type veth peer name out1 netns outside
ip addr add 192.0.2.1/24 dev out0; ip addr add 2001:db8:1::1/64 dev out0 nodad; ip link set out0 up
inside() { ip -n outside "$@"; }
inside link set lo up; inside link set out1 up
inside addr add 192.0.2.2/24 dev out1; inside addr add 2001:db8:1::2/64 dev out1 nodad
inside route add default via 192.0.2.1; inside route add default via 2001:db8:1::1
for a in 169.254.169.254 168.63.129.16 100.100.100.200 203.0.113.10; do
    inside addr add $a/32 dev lo; ip route replace $a/32 via 192.0.2.2
done
for a in fd00:ec2::254 fd00:ec2::23 2001:db8:2::10; do
    inside addr add $a/128 dev lo nodad; ip route replace $a/128 via 2001:db8:1::2
done
S
cat >/usr/local/sbin/openseat-studio-outside.py <<'P'
#!/usr/bin/python3 -I
"""Takes every connection on port 80 and ends it."""
import socket

with socket.create_server(("::", 80), family=socket.AF_INET6, dualstack_ipv6=True, backlog=64) as server:
    while True:
        server.accept()[0].close()
P
chmod 755 /usr/local/sbin/openseat-studio-outside{,.py}
cat >/etc/systemd/system/openseat-studio-outside.service <<U
[Unit]
Before=k3s.service
[Service]
ExecStartPre=/usr/local/sbin/openseat-studio-outside
ExecStart=/usr/sbin/ip netns exec outside /usr/local/sbin/openseat-studio-outside.py
Restart=on-failure
U
systemctl daemon-reload
systemctl restart openseat-studio-outside

step "the homes on NFS"
install -d -m 755 /srv/homes /etc/exports.d
with=rw,sync,no_subtree_check,root_squash
echo "/srv/homes $node4($with) 10.42.0.0/16($with) $node6($with) fd42::/56($with)" >/etc/exports.d/openseat-studio-suite.exports
systemctl restart nfs-server
exportfs -ra

step "PostgreSQL with TLS"
cluster=$(pg_lsclusters -h | awk 'NR == 1 {print $1 "/" $2}')
[ -n "$cluster" ] || fail "there is no cluster of PostgreSQL"
tls=/etc/ssl/openseat-studio-suite
install -d -m 755 $tls
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=the database of the tests" \
    -keyout $tls/ca.key -out $tls/ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=database" -keyout $tls/server.key -out $tls/server.csr 2>/dev/null
openssl x509 -req -days 30 -in $tls/server.csr -CA $tls/ca.pem -CAkey $tls/ca.key -out $tls/server.pem \
    -extfile <(echo "subjectAltName=IP:$node4") 2>/dev/null
chown postgres $tls/server.key
chmod 600 $tls/*.key
mkdir -p "/etc/postgresql/$cluster/conf.d"
cat >"/etc/postgresql/$cluster/conf.d/openseat-studio-suite.conf" <<Y
listen_addresses = '*'
port = 5432
ssl = on
ssl_cert_file = '$tls/server.pem'
ssl_key_file = '$tls/server.key'
Y
printf 'hostssl all studio %s scram-sha-256\n' 10.42.0.0/16 "$node4/32" >>"/etc/postgresql/$cluster/pg_hba.conf"
systemctl restart "postgresql@${cluster/\//-}"
word=$(openssl rand -hex 16)
# No superuser: what an operator gives the Studio.
(cd / && runuser -u postgres -- psql -q <<<"CREATE ROLE studio LOGIN PASSWORD '$word'")

step "k3s"
mkdir -p /etc/rancher/k3s
echo "mirrors: {\"$registry\": {endpoint: [\"http://$registry\"]}}" >/etc/rancher/k3s/registries.yaml
cat >/etc/rancher/k3s/config.yaml <<Y
write-kubeconfig-mode: "0600"
node-name: node1
node-ip: "$node4,$node6"
flannel-iface: nodeip
flannel-backend: host-gw
flannel-ipv6-masq: true
cluster-cidr: "10.42.0.0/16,fd42::/56"
service-cidr: "10.43.0.0/16,fd43::/112"
disable: [traefik, servicelb, metrics-server]
disable-helm-controller: true
kubelet-arg: ["image-gc-high-threshold=99", "image-gc-low-threshold=98", "eviction-hard=memory.available<50Mi,nodefs.available<3%", "fail-swap-on=false"]
Y
cat >/etc/systemd/system/k3s.service <<U
[Unit]
After=network-online.target docker-registry.service openseat-studio-outside.service
[Service]
Type=notify
ExecStart=/usr/local/bin/k3s server
KillMode=process
Delegate=yes
LimitNOFILE=1048576
TasksMax=infinity
TimeoutStartSec=0
Restart=always
RestartSec=5
U
systemctl daemon-reload
systemctl start k3s
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
for _ in $(seq 60); do
    if kubectl -n kube-system get deployment coredns local-path-provisioner >/dev/null 2>&1; then break; fi
    sleep 2
done
kubectl wait node/node1 --for=condition=Ready --timeout=180s
kubectl -n kube-system rollout status deployment coredns --timeout=180s
kubectl -n kube-system rollout status deployment local-path-provisioner --timeout=180s

step "the storage class and the ingress controller"
# The network rules of the Studio go by these labels and names: the namespace
# of the controller is the one that the manifests let in.
kubectl apply -f - <<Y
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: studio-homes
  # The kubelet gives the group of a pod to such a volume, as to one of a
  # storage system, and not to a directory of the node.
  annotations: {defaultVolumeType: local}
provisioner: rancher.io/local-path
reclaimPolicy: Retain
volumeBindingMode: WaitForFirstConsumer
---
apiVersion: v1
kind: Namespace
metadata: {name: ingress-nginx}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: ingress-nginx, namespace: ingress-nginx}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: ingress-nginx}
rules:
  - {apiGroups: [""], resources: [configmaps, endpoints, nodes, pods, secrets, namespaces, services], verbs: [get, list, watch]}
  - {apiGroups: [""], resources: [events], verbs: [create, patch]}
  - {apiGroups: [discovery.k8s.io], resources: [endpointslices], verbs: [get, list, watch]}
  - {apiGroups: [networking.k8s.io], resources: [ingresses, ingressclasses], verbs: [get, list, watch]}
  - {apiGroups: [networking.k8s.io], resources: [ingresses/status], verbs: [update]}
  - {apiGroups: [coordination.k8s.io], resources: [leases], verbs: [get, list, watch, create, update, patch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: ingress-nginx}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: ingress-nginx}
subjects: [{kind: ServiceAccount, name: ingress-nginx, namespace: ingress-nginx}]
---
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata: {name: nginx}
spec: {controller: k8s.io/ingress-nginx}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: ingress-nginx, namespace: ingress-nginx}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ingress-nginx, namespace: ingress-nginx}
spec:
  selector: {matchLabels: {app: ingress-nginx}}
  template:
    metadata: {labels: {app: ingress-nginx}}
    spec:
      serviceAccountName: ingress-nginx
      containers:
        - name: controller
          image: $registry/ingress-nginx:1
          args: [/nginx-ingress-controller, --election-id=ingress-nginx, --controller-class=k8s.io/ingress-nginx,
                 --ingress-class=nginx, --configmap=ingress-nginx/ingress-nginx]
          env:
            - {name: POD_NAME, valueFrom: {fieldRef: {fieldPath: metadata.name}}}
            - {name: POD_NAMESPACE, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}
          securityContext: {runAsUser: 101, allowPrivilegeEscalation: false, capabilities: {drop: [ALL], add: [NET_BIND_SERVICE]}}
          readinessProbe: {httpGet: {path: /healthz, port: 10254}, periodSeconds: 5}
---
apiVersion: v1
kind: Service
metadata: {name: ingress-nginx, namespace: ingress-nginx}
spec:
  clusterIP: 10.43.0.81
  selector: {app: ingress-nginx}
  ports: [{name: http, port: 80}, {name: https, port: 443}]
Y
kubectl -n ingress-nginx rollout status deployment ingress-nginx --timeout=180s

step "what kubernetes.sh has to know"
(
    umask 077
    cat >/etc/openseat-studio-suite.env <<Y
NODE_ADDRESS=$node4
STUDIO_ADDRESS=10.43.0.81
STUDIO_PORT=443
PLUGIN=kube-router/$K3S
STORE_SERVER=postgres://studio:$word@$node4:5432
STORE_CA=$tls/ca.pem
Y
)
kubectl version
kubectl get node,pod -A -o wide
