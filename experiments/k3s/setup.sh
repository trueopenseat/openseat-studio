#!/bin/bash
# Runs in the test host. A one-node cluster with a private registry on the
# loopback and, beside the node, a network namespace "outside" that stands in
# for the metadata services and for the internet.
#   setup.sh            install and start
#   CNI=none setup.sh   flannel without the policy controller of k3s
#   CNI=calico setup.sh no network plugin at all; calico.sh brings one
# The programs k3s and crane and the image archives are in /root/k8s.
#
# All steps: build k3s/probe and crates/openseat-studio-agent for the target
# x86_64-unknown-linux-musl; run images.sh; start the test host with 4 GB of
# memory; copy the images, k3s and crane, the files of this directory and those
# of an experiment (into /root/k8s/X-NN) there; run this script and
# "kubectl apply -f base.yaml"; run the script of the experiment.
set -eu
CNI=${CNI:-kube-router}
R=127.0.0.1:5000
export DEBIAN_FRONTEND=noninteractive
command -v exportfs >/dev/null || { apt-get update -q; apt-get install -y -q --no-install-recommends nfs-kernel-server nfs-common acl jq tcpdump conntrack nftables; } >/dev/null

# The registry of the images. It is only for this machine.
# It forgets the names of the images when it ends: push them again after a restart.
cat >/etc/systemd/system/k8s-registry.service <<U
[Service]
Environment=PORT=5000
ExecStart=/usr/local/bin/crane registry serve --address 127.0.0.1:5000 --disk /var/lib/k8s-registry
[Install]
WantedBy=multi-user.target
U
mkdir -p /var/lib/k8s-registry
systemctl daemon-reload; systemctl enable --now k8s-registry; sleep 5
name() { case $1 in
  coredns) echo rancher/mirrored-coredns-coredns:1.14.6;; lpp) echo rancher/local-path-provisioner:v0.0.36;;
  busybox) echo rancher/mirrored-library-busybox:1.37.0;; *) echo $1:1;; esac; }
for t in /root/k8s/img/*.tar; do
  [ -e "$t" ] || continue
  n=$(basename "$t" .tar); crane push --insecure "$t" "$R/$(name $n)" >/dev/null 2>&1
done

# "outside": the addresses of metadata services, and two public addresses.
cat >/usr/local/sbin/k8s-outside <<'S'
#!/bin/bash
ip netns add outside 2>/dev/null || exit 0
ip link add out0 type veth peer name out1 netns outside
ip addr add 192.0.2.1/24 dev out0; ip addr add 2001:db8:1::1/64 dev out0 nodad; ip link set out0 up
n="ip -n outside"
$n link set lo up; $n link set out1 up
$n addr add 192.0.2.2/24 dev out1; $n addr add 2001:db8:1::2/64 dev out1 nodad
$n route add default via 192.0.2.1; $n route add default via 2001:db8:1::1
for a in 169.254.169.254 169.254.170.2 168.63.129.16 100.100.100.200 203.0.113.10; do $n addr add $a/32 dev lo; ip route add $a/32 via 192.0.2.2; done
for a in fd00:ec2::254 fd00:ec2::23 2001:db8:2::10; do $n addr add $a/128 dev lo; ip route add $a/128 via 2001:db8:1::2; done
ip link add nodeip type dummy; ip addr add fd00:5::1/64 dev nodeip nodad; ip link set nodeip up
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
exec ip netns exec outside /root/k8s/outside.py
S
cat >/root/k8s/outside.py <<'P'
#!/usr/bin/python3 -I
# Answers on TCP 80 and 443 and on UDP 80 with one line that names the address.
import socket, threading
def tcp(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.bind(("::", port)); s.listen(64)
    while True:
        c, _ = s.accept()
        try: c.sendall(b"outside " + c.getsockname()[0].encode() + b"\n"); c.close()
        except OSError: pass
def udp(port, fam, addr):
    s = socket.socket(fam, socket.SOCK_DGRAM); s.bind((addr, port))
    while True:
        d, a = s.recvfrom(512); s.sendto(b"outside " + addr.encode() + b"\n", a)
for p in (80, 443): threading.Thread(target=tcp, args=(p,)).start()
for a in ("169.254.169.254", "203.0.113.10"): threading.Thread(target=udp, args=(80, socket.AF_INET, a)).start()
for a in ("fd00:ec2::254", "2001:db8:2::10"): threading.Thread(target=udp, args=(80, socket.AF_INET6, a)).start()
P
chmod 755 /usr/local/sbin/k8s-outside /root/k8s/outside.py
cat >/etc/systemd/system/k8s-outside.service <<U
[Unit]
Before=k3s.service
[Service]
ExecStart=/usr/local/sbin/k8s-outside
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload; systemctl enable --now k8s-outside

mkdir -p /etc/rancher/k3s /etc/calico
cat >/etc/rancher/k3s/registries.yaml <<Y
mirrors: {"$R": {endpoint: ["http://$R"]}}
Y
{
cat <<Y
write-kubeconfig-mode: "0600"
node-name: node1
node-ip: "10.0.2.15,fd00:5::1"
cluster-cidr: "10.42.0.0/16,fd42::/56"
service-cidr: "10.43.0.0/16,fd43::/112"
disable: [traefik, servicelb, metrics-server]
disable-helm-controller: true
pause-image: $R/pause:1
system-default-registry: "$R"
kubelet-arg: ["max-pods=60", "image-gc-high-threshold=99", "image-gc-low-threshold=98", "eviction-hard=memory.available<50Mi,nodefs.available<3%", "fail-swap-on=false"]
Y
case $CNI in
  kube-router) echo 'flannel-backend: host-gw'; echo 'flannel-ipv6-masq: true';;
  none)        echo 'flannel-backend: host-gw'; echo 'flannel-ipv6-masq: true'; echo 'disable-network-policy: true';;
  calico)      echo 'flannel-backend: none'; echo 'disable-network-policy: true';;
esac
} >/etc/rancher/k3s/config.yaml
# Coredns and the local volumes with the images of the private registry.
mkdir -p /var/lib/rancher/k3s/server/manifests
cat >/etc/systemd/system/k3s.service <<U
[Unit]
After=network-online.target k8s-registry.service k8s-outside.service
Wants=network-online.target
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
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload; systemctl enable k3s 2>/dev/null
date +%T; time systemctl restart k3s
ln -sf /usr/local/bin/k3s /usr/local/bin/kubectl
until kubectl get node node1 2>/dev/null; do sleep 5; done
k3s --version; k3s kubectl version
