#!/bin/bash
# Runs in the test host: files of a home that would configure Podman, each
# with a trace of its own, under the environment of the Studio and, as the
# control, under the person's own.
. /root/x10/fn.sh
u=studio-test-1; h=$(home $u); id=$(id -u $u); T=/var/tmp/trace; G=21; loginctl enable-linger $u; sleep 2
rm -rf $T; install -d -m 0777 $T; rmc $u $G
mk() { # as the person, everything that a session could write
runuser -u $u -- bash -s "$h" "$T" <<'S'
h=$1 T=$2; mkdir -p $h/.config/containers/hooks $h/.docker $h/bin $h/fakestore
cat >$h/bin/trace <<'X'
#!/bin/sh
echo "$0 $*" >>/var/tmp/trace/$(basename $0)
case $0 in */runtime) exec /usr/bin/crun "$@";; */conmon) exec /usr/bin/conmon "$@";; esac
X
chmod +x $h/bin/trace; for n in runtime conmon hook helper; do cp $h/bin/trace $h/bin/$n; done
cat >$h/.config/containers/hooks/h.json <<X
{"version":"1.0.0","hook":{"path":"$h/bin/hook"},"when":{"always":true},"stages":["createRuntime","poststop"]}
X
echo '{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["mkdir","mkdirat"],"action":"SCMP_ACT_ERRNO"}]}' >$h/.config/containers/seccomp.json
cat >$h/.config/containers/containers.conf <<X
[containers]
seccomp_profile = "$h/.config/containers/seccomp.json"
env = ["TRACE=containersconf"]
[engine]
hooks_dir = ["$h/.config/containers/hooks"]
conmon_path = ["$h/bin/conmon"]
runtime = "traced"
helper_binaries_dir = ["$h/bin", "/usr/lib/podman"]
[engine.runtimes]
traced = ["$h/bin/runtime"]
X
printf '[storage]\ndriver = "vfs"\ngraphroot = "%s/fakestore"\nrunroot = "%s/fakestore/run"\n' $h $h >$h/.config/containers/storage.conf
printf '[[registry]]\nlocation = "127.0.0.1:5000"\nblocked = true\n' >$h/.config/containers/registries.conf
echo '{"default":[{"type":"reject"}]}' >$h/.config/containers/policy.json
echo "$h/bin:/trace-mounts" >$h/.config/containers/mounts.conf
echo '{"auths":{"127.0.0.1:5000":{"auth":"dHJhY2U6dHJhY2U="}},"credHelpers":{"127.0.0.1:5000":"trace"}}' | tee $h/.config/containers/auth.json >$h/.docker/config.json
S
}
tried() {
  echo "  graphroot, driver, runtime, conmon: $($1 info -f '{{.Store.GraphRoot}} {{.Store.GraphDriverName}} {{.Host.OCIRuntime.Path}} {{.Host.Conmon.Path}}' 2>&1 | grep -v '^$' | tail -1 | cut -c1-200)"
  echo "  pull through the operator's mirror: $($1 pull -q registry.example/base:1 2>&1 | grep -v '^$' | tail -1 | cut -c1-200)"
  echo "  container: $($1 run --rm --cgroups=split --network=none $IMG bash -c 'echo env=${TRACE:-none} mount=$(ls -d /trace-mounts 2>/dev/null || echo none) mkdir=$(mkdir /tmp/a 2>&1 && echo ok)' 2>&1 | grep -v '^$' | tail -1 | cut -c1-200)"
  echo "  programs of the home that ran: $(ls $T | tr '\n' ' ')"; rm -f $T/*; }
studio() { qp $u "$@"; }
own() { runuser -u $u -- env -i HOME=$h USER=$u PATH=/usr/bin:/bin:/usr/sbin XDG_RUNTIME_DIR=/run/user/$id podman "$@"; }
mk
sec "environment of the Studio"; tried studio
sec "environment of the Studio, launch unit"; launch $u $G; await $u $G; qp $u inspect -f '  runtime {{.OCIRuntime}}, conmon {{.ConmonPidFile}}, mounts {{range .Mounts}}{{.Destination}} {{end}}' $(ctr $G); echo "  programs of the home that ran: $(ls $T | tr '\n' ' ')"; rm -f $T/*; rmc $u $G
sec "control: HOME of the person, one kind of file at a time"
cd $h/.config/containers; mkdir -p /var/tmp/aside; mv containers.conf storage.conf registries.conf policy.json mounts.conf auth.json /var/tmp/aside/; mv $h/.docker/config.json /var/tmp/aside/docker.json
for f in containers.conf storage.conf registries.conf policy.json mounts.conf auth.json; do cp -p /var/tmp/aside/$f .; echo "--- $f"; tried own; rm -f $f; done
echo "--- .docker/config.json"; cp -p /var/tmp/aside/docker.json $h/.docker/config.json; tried own
sec "environment of the Studio without XDG_CONFIG_HOME, and with HOME alone wrong"
cp -p /var/tmp/aside/*.conf /var/tmp/aside/[ap]*.json .
env1() { runuser -u $u -- env -i HOME=/usr/lib/openseat-studio/podman USER=$u PATH=/usr/bin:/bin:/usr/sbin XDG_RUNTIME_DIR=/run/user/$id XDG_DATA_HOME=/var/lib/openseat-studio-storage/$u/openseat-studio-podman "$@"; }
echo "  only HOME set: $(env1 podman info -f '{{.Store.GraphRoot}} {{.Host.OCIRuntime.Path}}' 2>&1 | tail -1)"
echo "  only XDG_CONFIG_HOME set, HOME of the person: $(env1 env HOME=$h XDG_CONFIG_HOME=/usr/lib/openseat-studio/podman podman info -f '{{.Store.GraphRoot}} {{.Host.OCIRuntime.Path}}' 2>&1 | tail -1)"
cd /; rm -rf $h/.config/containers $h/.docker $h/bin $h/fakestore /var/tmp/aside
