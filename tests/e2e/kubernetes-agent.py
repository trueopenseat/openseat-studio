#!/usr/bin/python3 -I
"""The agent of a session pod against a server that is a stand-in, in a real
cluster (AGNT-01, AGNT-02, AGNT-05, DL-421, DL-429, DL-433).

    tests/e2e/kubernetes-agent.py [PART ...]

Run it as root on a node of a test cluster, in the root of the repository. It
needs `kubectl`, `crane`, `curl` and a registry at 127.0.0.1:5000 with the images
`session:1` (glibc) and `alpinegit:1` (musl), both with perl. It builds the
static agent and the stand-in, makes the namespace `agent` and removes it
after. The server runs on the node, and pods reach it by the name of a Service.

The parts: session, replaced, limits, silent, wrong, crowd. Without a name all
but the last run; `crowd` starts 600 agents on the node, for which the programs
should be optimised: PROFILE=release.
"""
import datetime, json, os, re, shutil, socket, subprocess, sys, tempfile, time

NS, PORT, REGISTRY = "agent", 18490, "127.0.0.1:5000"
HOST = "studio.agent.svc"
TARGET = "x86_64-unknown-linux-musl"
PROGRAM = "/usr/lib/openseat-studio/openseat-studio-agent"
UID = 2100000001
IMAGES = {"glibc": "session:1", "musl": "alpinegit:1"}
faults = 0
started = []  # On the node, so that no other program is ended with them.
work = tempfile.mkdtemp(prefix="kubernetes-agent-")


def run(*command, given=None, fails=False):
    done = subprocess.run(command, input=given, capture_output=True, text=True)
    if done.returncode and not fails:
        sys.exit(f"{' '.join(command)}: {done.stderr}")
    return done.stdout.strip()


def kubectl(*args, **more):
    return run("kubectl", "-n", NS, *args, **more)


def apply(*things):
    kubectl("apply", "-f", "-", given="\n---\n".join(map(json.dumps, things)))


def check(what, good, seen=""):
    global faults
    faults += not good
    print(f"{'ok  ' if good else 'FAIL'} {what}{' : ' + str(seen) if seen != '' else ''}", flush=True)


def until(what, holds, limit=60):
    began = time.monotonic()
    while time.monotonic() - began < limit:
        if holds():
            took = time.monotonic() - began
            check(what, True, f"{took:.1f} s")
            return took
        time.sleep(0.2)
    check(what, False, f"not in {limit} s")
    return limit


class Server:
    """The stand-in with the material of one session."""

    def __init__(self, name, host=HOST, a_second=0):
        self.dir = f"{work}/{name}"
        run(f"{work}/stand-in", "make", self.dir, host, str(PORT))
        self.a_second = a_second
        self.start()

    def start(self):
        self.out = open(f"{self.dir}/out", "a+")
        self.process = subprocess.Popen(
            [f"{work}/stand-in", "serve", self.dir, str(PORT), str(self.a_second)],
            stdin=subprocess.PIPE, stdout=self.out, stderr=self.out, text=True)
        started.append(self.process)

    def said(self):
        with open(f"{self.dir}/out") as f:
            return f.read()

    def count(self, text):
        return len(re.findall(text, self.said()))

    def order(self, word):
        self.process.stdin.write(word + "\n")
        self.process.stdin.flush()

    def material(self):
        with open(f"{self.dir}/bootstrap.json") as f:
            return json.load(f)

    def end(self):
        self.process.kill()
        self.process.wait()


def secret(name, material):
    return {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name + "-bootstrap"},
            "stringData": {"bootstrap.json": json.dumps(material)}}


def pod(name, image, max_processes=512, **more):
    safe = {"runAsNonRoot": True, "runAsUser": UID, "runAsGroup": UID, "privileged": False,
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}}
    size = {"cpu": "500m", "memory": "256Mi", "ephemeral-storage": "256Mi"}
    mounts = {"run": "/run/openseat-studio", "tmp": "/tmp", "home": "/home/openseat-studio"}
    return {
        "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
        "spec": {
            "automountServiceAccountToken": False, "enableServiceLinks": False,
            "restartPolicy": "Never", "terminationGracePeriodSeconds": 30,
            "securityContext": {"runAsNonRoot": True, "runAsUser": UID, "runAsGroup": UID, "fsGroup": UID,
                                "fsGroupChangePolicy": "OnRootMismatch", "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{
                "name": "session", "image": image, "imagePullPolicy": "IfNotPresent",
                "command": [PROGRAM, "run", "--bootstrap-from-secret", "--max-processes", str(max_processes)],
                "env": [{"name": k, "value": v} for k, v in {
                    "HOME": "/home/openseat-studio", "USER": "ada",
                    # Neither may have a say about the way to the server.
                    "HTTPS_PROXY": "http://203.0.113.10:80", "SSL_CERT_FILE": "/etc/passwd",
                    "OPENSEAT_STUDIO_RUNTIME_DIR": "/run/openseat-studio",
                    "OPENSEAT_STUDIO_AGENT_BOOTSTRAP": "/run/openseat-studio-bootstrap/bootstrap.json"}.items()],
                "startupProbe": {"exec": {"command": [PROGRAM, "probe", "startup"]}, "periodSeconds": 1, "failureThreshold": 60},
                "readinessProbe": {"exec": {"command": [PROGRAM, "probe", "readiness"]}, "periodSeconds": 2,
                                   "timeoutSeconds": 5, "failureThreshold": 1},
                "securityContext": safe, "resources": {"requests": size, "limits": size},
                "volumeMounts": [{"name": n, "mountPath": p} for n, p in mounts.items()]
                + [{"name": "bootstrap", "mountPath": "/run/openseat-studio-bootstrap", "readOnly": True}]}],
            "volumes": [{"name": "run", "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"}},
                        {"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}},
                        {"name": "home", "emptyDir": {"sizeLimit": "64Mi"}},
                        {"name": "bootstrap", "secret": {"secretName": name + "-bootstrap", "defaultMode": 0o444}}],
            **more}}


def plan(server, script):
    """A product that is a small HTTP server in perl, which both images have."""
    with open(f"{server.dir}/plan.json", "w") as f:
        json.dump({
            "command": ["perl", "-e", script], "env": {"MARK": "product"}, "cwd": "/home/openseat-studio",
            "listen": {"port": 8080}, "base_path": "", "files": [], "stop_signal": "SIGTERM", "stop_grace": "5s",
            "readiness": {"kind": "http", "target": {"port": 8080}, "path": "/", "interval": "1s", "timeout": "60s"},
            "bridge": None, "busy_probe": None, "session_host": "s.example"}, f)


SERVES = """use IO::Socket::INET; $SIG{TERM}=sub{exit 0};
my $s=IO::Socket::INET->new(LocalAddr=>"127.0.0.1",LocalPort=>8080,Listen=>5,ReuseAddr=>1) or die;
while(my $c=$s->accept){while(<$c>){last if /^\\r\\n/} print $c "HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nok"; close $c}"""


def status(name):
    state = json.loads(kubectl("get", "pod", name, "-o", "json", fails=True) or "{}")
    state = state.get("status", {})
    ended = (state.get("containerStatuses") or [{}])[0].get("state", {}).get("terminated")
    return state.get("phase"), ended and ended["exitCode"]


def ready(name):
    path = "jsonpath={.status.containerStatuses[0].started} {.status.containerStatuses[0].ready}"
    return kubectl("get", "pod", name, "-o", path, fails=True)


def remove(name):
    """Deletes a pod as the launcher does, and says how long it took."""
    began = time.monotonic()
    kubectl("delete", "pod", name, "--wait=true")
    return time.monotonic() - began


def end_of_agent(name):
    """Asks the agent to end as the kubelet does, and says how many seconds it
    took: without the work of the cluster, which a busy node makes slow."""
    asked = int(sh(name, "date +%s; kill -TERM 1").split()[0])
    until(f"{name}: the agent has ended", lambda: status(name)[1] is not None, 90)
    state = json.loads(kubectl("get", "pod", name, "-o", "json"))["status"]["containerStatuses"][0]["state"]
    ended = datetime.datetime.fromisoformat(state["terminated"]["finishedAt"].replace("Z", "+00:00"))
    return ended.timestamp() - asked


def sh(name, script):
    return kubectl("exec", name, "--", "sh", "-c", script, fails=True)


def part_session(images):
    for libc, image in images.items():
        print(f"== a session, {libc}")
        name, server = f"session-{libc}", Server(f"session-{libc}")
        plan(server, SERVES)
        apply(secret(name, server.material()), pod(name, image))
        until("the agent is in with its launch token", lambda: server.count("is in with its launch token, Some.TLSv1_3"))
        until("the product is ready", lambda: server.count("says Ready"))
        print("    " + sh(name, "ls -lan /run/openseat-studio-bootstrap; id; mount | grep bootstrap").replace("\n", "\n    "))
        check("the root file system cannot be written", "Read-only" in sh(name, "touch /x 2>&1"))
        shown = sh(name, "for p in /proc/[0-9]*; do tr '\\0' ' ' <$p/cmdline; tr '\\0' ' ' <$p/environ; echo; done 2>/dev/null")
        check("the product was found", "MARK=product" in shown)
        check("no process shows a secret in its arguments or environment", "oss_ag" not in shown)
        product = next((l for l in shown.splitlines() if "MARK=product" in l), "")
        check("the product does not learn of the bootstrap file", "AGENT_BOOTSTRAP" not in product)
        shell = {"glibc": "/bin/bash", "musl": "/bin/sh"}[libc]
        check("the product has the shell of the entry of the user", f"SHELL={shell} " in product)
        until("the pod is ready", lambda: ready(name) == "true true", 20)
        limit = sh(name, "grep processes /proc/1/limits").split()
        check("the limit of processes is hard", limit[2:4] == ["512", "512"], limit)
        for number, word in enumerate(["cut", "leave", "cut"], 1):
            server.order(word)
            until(f"it is back after '{word}'", lambda: server.count("is in with a credential") >= number, 20)
        check("the product was started once", server.count("has_plan=false") == 1 and server.count("has_plan=true") == 3)
        server.order("stop")
        until("the pod has ended by the order", lambda: status(name) == ("Succeeded", 0), 20)
        log = kubectl("logs", name)
        check("the log holds no secret", "oss_ag" not in log and "connected" in log)
        remove(name)
        server.end()

        print(f"== the ends of X-13, {libc}")
        name, server = f"end-{libc}", Server(f"end-{libc}")
        plan(server, "exit 7")
        apply(secret(name, server.material()), pod(name, image))
        until("the exit of the product is told", lambda: server.count(r"Exit\(ExitReport .*code: Some\(7\)"))
        time.sleep(15)
        check("without an order the agent stays, and is connected", status(name)[0] == "Running" and server.count("is gone") == 0)
        server.end()
        until("the pod is not ready then", lambda: ready(name) == "true false", 20)
        check("a server that is gone does not end it", status(name)[0] == "Running")
        took = remove(name)
        check("the deletion of the pod ends it at once", took < 6, f"{took:.1f} s")


def part_replaced(images):
    print("== a launch token that is void is replaced in the Secret")
    server = Server("replaced")
    good = server.material()
    old = dict(good, launch_token="oss_agl_" + "A" * 43)
    apply(secret("replaced", old), pod("replaced", images["musl"]))
    until("the old token is refused", lambda: server.count("refused with its launch token"))
    apply(secret("replaced", good))
    until("the new one is read through the link", lambda: server.count("is in with its launch token"), 240)
    server.order("stop")
    until("a session without a plan ends too", lambda: status("replaced") == ("Succeeded", 0), 20)
    server.end()


def part_limits(images):
    print("== a session that has used up its processes loses its connection")
    server = Server("limits")
    apply(secret("limits", server.material()), pod("limits", images["glibc"], max_processes=40))
    until("the agent is in", lambda: server.count("is in with"))
    made = subprocess.Popen(["kubectl", "-n", NS, "exec", "limits", "--", "sh", "-c",
                             "ulimit -u; i=0; while [ $i -lt 60 ]; do sleep 300 & i=$((i+1)); done; wait"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    # A process of `exec` has no limit but that of the node; those of the
    # agent have the hard one, and count all of the user.
    time.sleep(5)
    print("    processes of the pod:", sh("limits", "ls -d /proc/[0-9]* | wc -l"))
    server.order("cut")
    until("it comes back and has resolved the name", lambda: server.count("is in with a credential"), 30)
    made.kill()
    server.end()
    remove("limits")


def asked_for(resolver):
    try:
        return resolver.recv(512)
    except BlockingIOError:
        return None


def part_silent(images):
    print("== the end while a resolver is silent, and while the server is")
    server = Server("silent")
    # It takes each question and answers none. An address without a host would
    # not do: the network may say at once that there is nobody.
    resolver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    resolver.bind((node(), 53))
    resolver.setblocking(False)
    deaf = pod("silent", images["musl"], dnsPolicy="None",
               dnsConfig={"nameservers": [node()], "searches": ["agent.svc.cluster.local", "svc.cluster.local"]})
    apply(secret("silent", server.material()), deaf)
    until("the resolver was asked", lambda: asked_for(resolver), 60)
    time.sleep(0.5)  # Not the whole 5 s that musl waits.
    took = end_of_agent("silent")
    check("a silent resolver does not hold up the end", took <= 2, f"{took:.0f} s")
    remove("silent")
    resolver.close()
    os.kill(server.process.pid, 19)  # The kernel takes the connections, and nobody answers.
    apply(secret("mute", server.material()), pod("mute", images["musl"]))
    until("it runs", lambda: status("mute")[0] == "Running")
    time.sleep(3)
    took = end_of_agent("mute")
    check("a silent server does not hold up the end", took <= 2, f"{took:.0f} s")
    remove("mute")
    server.end()


def part_wrong(images):
    print("== other certificates and broken materials")
    other = Server("other")
    other.end()
    server = Server("wrong")
    good = server.material()
    for name, material in {"authority": dict(good, trust_anchor=other.material()["trust_anchor"]),
                           "name": dict(good, url=good["url"].replace("studio.", "studio2.")),
                           "scheme": dict(good, url=good["url"].replace("https", "http")),
                           "nothing": dict(good, trust_anchor="")}.items():
        apply(secret(name, material), pod(name, images["musl"]))
    for name in ("authority", "name"):
        until(f"{name}: the certificate is refused", lambda: "certificate" in kubectl("logs", name, fails=True), 40)
        check(f"{name}: the agent goes on to try", status(name)[0] == "Running")
        print("    " + kubectl("logs", name).splitlines()[0])
    for name, member in (("scheme", "url"), ("nothing", "trust_anchor")):
        until(f"{name}: the agent ends with a failure", lambda: status(name) == ("Failed", 1), 40)
        log = kubectl("logs", name)
        check(f"{name}: it names {member}", member in log and "oss_ag" not in log, log)
    check("no secret came to the server", server.count("refused with|is in with") == 0)
    server.end()
    for name in ("authority", "name"):
        remove(name)


def part_crowd(images, agents=600, a_second=10):
    print(f"== {agents} agents are cut at once, {a_second} handshakes a second")
    server = Server("crowd", host="localhost", a_second=1000)
    open(f"{server.dir}/any", "w").close()
    material = server.material()
    os.chmod(work, 0o711)
    crowd = []
    for number in range(agents):
        home = f"{work}/crowd-{number}"
        os.mkdir(home, 0o700)
        with open(f"{home}/bootstrap.json", "w") as f:
            json.dump(material, f)
        os.chmod(f"{home}/bootstrap.json", 0o600)
        for path in (home, f"{home}/bootstrap.json"):
            os.chown(path, 65533, 65533)
        # Each in a process namespace of its own, as in a pod: an agent looks
        # through all processes that it can see.
        crowd.append(subprocess.Popen(
            ["unshare", "--pid", "--fork", "--kill-child", "--mount-proc", "setpriv", "--reuid=65533", "--regid=65533",
             "--clear-groups", f"{work}/openseat-studio-agent"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=open(f"{work}/log-{number}", "w"),
            env={"PATH": os.environ["PATH"], "HOME": home, "OPENSEAT_STUDIO_AGENT_BOOTSTRAP": f"{home}/bootstrap.json"}))
        started.append(crowd[-1])
        time.sleep(0.02)
    until("all are in", lambda: server.count("is in with") >= agents, 180)
    time.sleep(25)  # A heartbeat each.
    print("    " + run("free", "-m").splitlines()[1])
    server.end()
    os.rename(f"{server.dir}/out", f"{server.dir}/out-before")
    server.a_second = a_second
    server.start()
    began = time.monotonic()
    took = until("all are back", lambda: server.count("is in with a credential") >= agents, 300)
    check("inside the grace of 120 s", took < 120, f"{took:.0f} s")
    times = [float(line.split()[0]) for line in server.said().splitlines() if "is in with" in line]
    print(f"    the server let in {len(times) / (times[-1] - times[0]):.1f} a second")
    logs = [open(f"{work}/log-{n}").read() for n in range(agents)]
    waits = [int(m) for log in logs for m in re.findall(r"again in (\d+) ms", log)[:1]]
    print(f"    first waits: {min(waits)} to {max(waits)} ms, mean {sum(waits) // len(waits)} ms")
    check("the first waits are spread over 10 s", min(waits) < 500 and 9500 < max(waits) <= 10000)
    gave_up = sum("did not answer in" in log for log in logs)
    print(f"    attempts that were given up: {gave_up}; handshakes that failed: {server.count('no TLS')}")
    check("no attempt was given up", gave_up == 0)
    # The first process of each namespace is the only child of its `unshare`.
    run("pkill", "-TERM", "-P", ",".join(str(agent.pid) for agent in crowd))
    until("all end when they are asked", lambda: all(agent.poll() is not None for agent in crowd), 30)
    check("and without a failure", all(agent.poll() == 0 for agent in crowd))
    server.end()


def build():
    profile = os.environ.get("PROFILE", "dev")
    run("cargo", "build", "-q", "--locked", "-p", "openseat-studio-agent", "--target", TARGET, "--profile", profile,
        "--bin", "openseat-studio-agent", "--example", "server_stand_in")
    out = f"{os.environ.get('CARGO_TARGET_DIR', 'target')}/{TARGET}/" + ("debug" if profile == "dev" else profile)
    shutil.copy(f"{out}/examples/server_stand_in", f"{work}/stand-in")
    shutil.copy(f"{out}/openseat-studio-agent", f"{work}/openseat-studio-agent")
    print("    " + run("file", f"{work}/openseat-studio-agent").split(": ", 1)[1])


def images():
    """The agent as `install-agent` leaves it, in each of the two images."""
    place = f"{work}/layer{PROGRAM}"
    os.makedirs(os.path.dirname(place))
    shutil.copy(f"{work}/openseat-studio-agent", place)
    run("chmod", "-R", "a+rX,go-w", f"{work}/layer")
    os.mkdir(f"{work}/layer/etc")
    made = {}
    for libc, base in IMAGES.items():
        # As `init-pod` writes the entry.
        with open(f"{work}/layer/etc/passwd", "w") as f:
            shell = "/bin/bash" if libc == "glibc" else "/bin/sh"
            f.write(f"root:x:0:0:root:/root:/bin/sh\nada:x:{UID}:{UID}:ada:/home/openseat-studio:{shell}\n")
        run("tar", "-C", f"{work}/layer", "--owner=0", "--group=0", "-cf", f"{work}/layer.tar",
            "usr/lib/openseat-studio", "etc/passwd")
        tag = f"{REGISTRY}/agent/{libc}:dev"
        run("crane", "append", "--platform", "linux/amd64", "-b", f"{REGISTRY}/{base}", "-f", f"{work}/layer.tar", "-t", tag)
        made[libc] = f"{REGISTRY}/agent/{libc}@{run('crane', 'digest', tag)}"
    return made


def node():
    return run("kubectl", "get", "node", "-o",
               "jsonpath={.items[0].status.addresses[?(@.type=='InternalIP')].address}").split()[0]


def namespace():
    apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS, "labels": {
        "pod-security.kubernetes.io/enforce": "restricted"}}})
    port = {"name": "agents", "port": PORT, "protocol": "TCP"}
    for name in ("studio", "studio2"):
        apply({"apiVersion": "v1", "kind": "Service", "metadata": {"name": name}, "spec": {"ports": [port]}},
              {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4", "ports": [port],
               "metadata": {"name": name, "labels": {"kubernetes.io/service-name": name}},
               "endpoints": [{"addresses": [node()]}]})


def main():
    wanted = sys.argv[1:] or ["session", "replaced", "limits", "silent", "wrong"]
    try:
        build()
        made = {}
        if wanted != ["crowd"]:
            made = images()
            namespace()
        for part in wanted:
            globals()["part_" + part](made)
    finally:
        for process in started:
            if process.poll() is None:
                process.kill()
        run("kubectl", "delete", "namespace", NS, "--ignore-not-found")
        if not faults:
            shutil.rmtree(work)
    print(f"{faults} failed" + (f"; the files are in {work}" if faults else ""))
    return faults > 0


if __name__ == "__main__":
    sys.exit(main())
