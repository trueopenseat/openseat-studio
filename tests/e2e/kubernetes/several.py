"""The part "several": three replicas on PostgreSQL, of which one serves, behind
ingress-nginx. What happens to a session when that one goes."""
import concurrent.futures
import contextlib
import json
import os
import re
import signal
import threading
import time

from allocated import choices as allocated_choices
from cluster import run
from runner import Steps, check, equal, has, until
from studio import Session
import upkeep
import session as web

STEPS = Steps()
step = STEPS.step
REPLICAS = 3
TTL = 30
STORE = "/run/openseat-studio-secrets/store-url"


def choices(world):
    return allocated_choices(world) | {"components": ["server/several"], "store": STORE}


class Watch:
    """Looks at the server every half second while something happens."""

    def __init__(self, world):
        self.world, self.seen, self._end = world, [], threading.Event()

    def _look(self):
        while not self._end.wait(0.5):
            with contextlib.suppress(Exception):
                self.seen.append((time.monotonic(), [p["metadata"]["name"] for p in self.world.studio.ready()]))

    def __enter__(self):
        self._thread = threading.Thread(target=self._look, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_):
        self._end.set()
        self._thread.join(30)

    def most(self):
        return max((len(names) for _, names in self.seen), default=0)

    def gap(self):
        """The longest time without one that serves."""
        longest, last = 0, None
        for when, names in self.seen:
            if names:
                longest = max(longest, when - last) if last is not None else longest
                last = when
        return longest


def lease(world):
    return world.studio.admin.browser.api("GET", "/api/v1/admin/store", 200)


def standbys(world):
    holder = world.studio.holder()
    return [p for p in world.studio.pods() if p["metadata"]["name"] != holder]


def kill(world, name):
    """Ends a server as a node that fails does. A deletion alone, however
    short, still lets it give the lease back."""
    os.kill(world.studio.process(name), signal.SIGKILL)
    world.cluster.kubectl("-n", world.space, "delete", "pod", name, "--grace-period=0", "--force")


def goes_on(world, session, pod):
    """The session has its pod still, and its product is reached again."""
    until("the product is reached again", lambda: session.answers(), 120, every=2)
    equal("its pod", pod, session.pod["metadata"]["uid"])
    seen = session.seen()
    equal("its state and generation", ("running", session.generation), (seen["state"], seen["generation"]))


def statuses(world, path):
    """What each pod of the server answers a probe, as the kubelet asks it."""
    out = {}
    for pod in world.studio.pods():
        address = pod["status"]["podIP"]
        code = run("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5",
                   f"http://{address}:9180{path}", good=False).stdout
        out[pod["metadata"]["name"]] = code
    return out


@step("AT-DEPL-05-2", "AT-DEPL-03-1", "AT-DEPL-02-2")
def three_replicas_are_installed_on_postgres(world):
    """The component for several replicas with the keys and the address of the
    database in Secrets. The address is in no ConfigMap."""
    world.secrets()
    keys = world.work / "keys"
    keys.mkdir(exist_ok=True)
    for name in ("signing.key", "secret-1.key"):
        (keys / name).write_text(run("openssl", "rand", "-base64", "32").stdout)
    (keys / "store-url").write_text(os.environ["STORE_URL"] + "?sslrootcert=/run/openseat-studio-secrets/store-ca.pem\n")
    (keys / "store-ca.pem").write_text(open(os.environ["STORE_CA"]).read())
    for name, files in (("openseat-studio-keys", ("signing.key", "secret-1.key")),
                        ("openseat-studio-secrets", ("store-url", "store-ca.pem"))):
        world.cluster.delete("secret", name, world.space)
        world.cluster.kubectl("-n", world.space, "create", "secret", "generic", name,
                              *[f"--from-file={keys / file}" for file in files])
    # The guide: for another number change the two lines that say 2. The
    # volume of the backups is of one node here, as all pods are.
    component = (world.copy.shipped / "server/several/kustomization.yaml").read_text()
    for old, new in (("replicas: 2\n", f"replicas: {REPLICAS}\n"), ('value: "2"\n', f'value: "{REPLICAS}"\n'),
                     ('accessModes: ["ReadWriteMany"]', 'accessModes: ["ReadWriteOnce"]')):
        equal(f"the lines with {old!r}", 1, component.count(old))
        component = component.replace(old, new)
    world.install(**choices(world), files={"server/several/kustomization.yaml": component})
    world.script("can-i.sh", world.sessions)
    status = lease(world)
    equal("the store", "postgres", status["kind"])
    password = re.search(r"//[^:]*:([^@]*)@", os.environ["STORE_URL"])[1]
    maps = json.dumps(world.cluster.list("configmaps", world.space))
    check("the password of the database is in a ConfigMap", password not in maps)
    said = world.studio.says(2000) + json.dumps(world.studio.check().whole)
    check("the password of the database is told", password not in said)


@step("AT-DEPL-05-6", needs=[three_replicas_are_installed_on_postgres])
def the_manifests_and_check_agree_on_the_replicas(world):
    """`check` with each number and store, in the pod that serves and in one
    that waits. No lease of Kubernetes and no budget is used."""
    studio, name = world.studio, "CHK-KUBE-08"
    waiting = standbys(world)[0]["metadata"]["name"]
    for pod in (None, waiting):
        studio.check(pod=pod).is_(name, "ok")
    studio.check(env=["OPENSEAT_STUDIO_REPLICAS=1"]).is_(name, "ok")
    studio.check(env=["-u", "OPENSEAT_STUDIO_REPLICAS"]).is_(name, "warning", "replica count not given")
    file = '[store]\nkind = "postgres"\nurl_file = "' + STORE + '"\n'
    text = studio.copy.toml()
    check("the store in the file", file in text)
    sqlite = text.replace(file, '[store]\npath = "/tmp/tried.db"\n')
    studio.check(config=sqlite, env=["OPENSEAT_STUDIO_REPLICAS=2"]).is_(name, "problem", "config.bad_value")
    studio.check(config=sqlite, env=["OPENSEAT_STUDIO_REPLICAS=1"]).is_(name, "ok", "none")
    whole = world.cluster.get("deployment", "openseat-studio", world.space)
    box = whole["spec"]["template"]["spec"]["containers"][0]
    variable = next(e["value"] for e in box["env"] if e["name"] == "OPENSEAT_STUDIO_REPLICAS")
    equal("the variable", str(whole["spec"]["replicas"]), variable)
    equal("the question for ready", "/health/ready", box["readinessProbe"]["httpGet"]["path"])
    for kind in ("leases.coordination.k8s.io", "poddisruptionbudgets"):
        equal(kind, [], world.cluster.list(kind, world.space))


@step("AT-DEPL-05-2", "AT-DEPL-05-3", needs=[three_replicas_are_installed_on_postgres])
def one_serves_and_the_others_wait(world):
    """Everybody is alive, one is ready, and the others take no connection and
    say so once in each time of the lease. The Service leads to the one."""
    holder = world.studio.holder()
    equal("who is alive", {"200"}, set(statuses(world, "/health/live").values()))
    ready = [name for name, code in statuses(world, "/health/ready").items() if code == "200"]
    equal("who is ready", [holder], ready)
    for pod in standbys(world):
        code = run("curl", "-sk", "--max-time", "5", f"https://{pod['status']['podIP']}:8490/", good=False).returncode
        equal("a connection to one that waits is refused", 7, code)
    slices = world.cluster.list("endpointslices", world.space, "kubernetes.io/service-name=openseat-studio")
    behind = {e["targetRef"]["name"] for s in slices for e in s["endpoints"] or [] if e["conditions"].get("ready")}
    equal("behind the Service", {holder}, behind)
    waiting = standbys(world)[0]["metadata"]["name"]

    def told():
        log = world.cluster.kubectl("-n", world.space, "logs", waiting, "-c", "studio").stdout
        return log.count("store.lease_held") >= 2

    until("it says twice that it waits", told, 3 * TTL)
    again = {p["metadata"]["name"]: world.cluster.kubectl(
        "-n", world.space, "logs", p["metadata"]["name"], "-c", "studio", "--previous", "--tail=5", good=False).stdout
        for p in world.studio.pods() if p["status"]["containerStatuses"][0]["restartCount"]}
    equal("who was started again, and why", {}, again)


@step("AT-DEPL-05-2", "AT-DEPL-02-6", needs=[one_serves_and_the_others_wait])
def a_session_runs_behind_the_ingress(world):
    """Sign-in, the start and the product through ingress-nginx, which leads to
    the one that serves."""
    world.network_test()
    session = world.running("ana")
    has("the page of the terminal", "ttyd", session.open().lower())
    has("the terminal", "42", session.type("echo $((6 * 7))"))


@step("AT-DEPL-05-3", "AT-DEPL-05-2", needs=[a_session_runs_behind_the_ingress])
def a_rollout_hands_the_lease_over(world):
    """A new version takes over when the old holder gave the lease back. Never
    are two ready, the session keeps its pod, and its agent comes back."""
    session = world.running("ana")
    pod, before = session.pod["metadata"]["uid"], lease(world)
    old = {p["metadata"]["name"] for p in world.studio.pods()}
    with Watch(world) as watch:
        world.studio.restart()
        until("the old pods are gone", lambda: not old & {
            p["metadata"]["name"] for p in world.cluster.list("pods", world.space)}, 120)
    equal("how many were ready at once", 1, watch.most())
    print(f"         nobody was ready for {watch.gap():.0f} s", flush=True)
    check("the lease was given back and not waited for", watch.gap() < TTL)
    check("the epoch is a new one", lease(world)["lease_epoch"] > before["lease_epoch"])
    goes_on(world, session, pod)


@step("AT-DEPL-05-4", needs=[a_session_runs_behind_the_ingress])
def another_takes_over_when_the_holder_dies(world):
    """The holder is killed without an end. Another one serves within the time
    of the lease, and no session fails."""
    session = world.running("ana")
    pod, before, holder = session.pod["metadata"]["uid"], lease(world), world.studio.holder()
    began = time.monotonic()
    kill(world, holder)
    until("another one is ready", lambda: [
        p for p in world.studio.ready() if p["metadata"]["name"] != holder], 2 * TTL, every=0.5)
    took = time.monotonic() - began
    print(f"         it took {took:.0f} s", flush=True)
    # The rest of the lease, one try of a third, and the probe.
    check(f"it took {took:.0f} s", took < TTL + TTL / 3 + 10)
    # Nobody gave the lease back, so it had to run out.
    check(f"the lease ran out, and was not given back: {took:.0f} s", took > TTL / 3)
    world.studio.wait()
    check("the epoch is a new one", lease(world)["lease_epoch"] > before["lease_epoch"])
    goes_on(world, session, pod)


@step("AT-DEPL-05-4", needs=[a_session_runs_behind_the_ingress])
def a_holder_that_is_cut_off_stops_serving(world):
    """The node drops what the holder sends to the database. It closes its
    ports before its lease ends, and another one takes over."""
    session = world.running("ana")
    pod, holder = session.pod["metadata"]["uid"], world.studio.ready()[0]
    name, addresses = holder["metadata"]["name"], [a["ip"] for a in holder["status"]["podIPs"]]
    rules = [("ip6tables" if ":" in a else "iptables", "-t", "raw", "{}", "PREROUTING", "-s", a, "-p", "tcp",
              "--dport", "5432", "-j", "DROP") for a in addresses]

    def each(act):
        for rule in rules:
            run(*[act if part == "{}" else part for part in rule])

    def closed():
        done = run("curl", "-sk", "--max-time", "3", f"https://{addresses[0]}:8490/", good=False)
        return done.returncode != 0

    each("-I")
    try:
        began = time.monotonic()
        with Watch(world) as watch:
            until("its port is closed", closed, TTL + 5)
            check(f"before the lease ended: {time.monotonic() - began:.0f} s", time.monotonic() - began < TTL + 2)
            until("another one is ready", lambda: [
                p for p in world.studio.ready() if p["metadata"]["name"] != name], 2 * TTL)
        equal("how many were ready at once", 1, watch.most())
        goes_on(world, session, pod)
    finally:
        each("-D")
    until("everybody is alive", lambda: set(statuses(world, "/health/live").values()) == {"200"}, 60)


@step("AT-DEPL-05-5", needs=[a_session_runs_behind_the_ingress])
def a_start_that_was_cut_is_not_done_twice(world):
    """The holder dies right after it took a start. The next one brings it to
    an end, with one pod of the first generation."""
    ben = world.person("ben")
    ben.browser
    holder = world.studio.holder()
    answer = ben.ask_start()
    kill(world, holder)
    equal("the start", 202, answer.status)
    session = Session(ben, answer.body, "cluster")
    try:
        world.studio.wait()
        session.comes_to("running", 180)
        mine = [p["metadata"]["name"] for p in world.cluster.list("pods", world.sessions)
                if session.handle in p["metadata"]["name"]]
        equal("its pods", [f"s-{session.handle}-g1"], mine)
        secrets = [s["metadata"]["name"] for s in world.cluster.list("secrets", world.sessions)
                   if session.handle in s["metadata"]["name"]]
        equal("its Secrets", [f"s-{session.handle}-g1-bootstrap"], secrets)
    finally:
        session.end()


@step("AT-DEPL-04-6", "AT-DEPL-05-2", needs=[a_session_runs_behind_the_ingress])
def the_commands_of_a_host_run_in_each_pod(world):
    """A cluster has no host to sign in to. What is a command there runs in the
    pod that serves and in one that waits, and the one that serves sees it."""
    studio, admin = world.studio, world.studio.admin.browser
    session = world.running("ana")
    before = lease(world)
    for number, pod in enumerate((studio.holder(), standbys(world)[0]["metadata"]["name"])):
        name = f"host{number}"
        made = studio.json("user", "add", name, pod=pod)
        user = made.get("user", made)["id"]
        path = f"/api/v1/users/{user}"
        studio.cli("user", "disable", name, "--yes", pod=pod)
        check(f"{name} is disabled", admin.api("GET", path, 200)["disabled_at"])
        studio.cli("user", "enable", name, pod=pod)
        check(f"{name} is enabled", not admin.api("GET", path, 200)["disabled_at"])
        studio.cli("user", "delete", name, "--yes", pod=pod)
        equal(f"{name} after `delete`", "user.deleted", admin.api("GET", path, 409)["code"])
        ran = studio.json("reconcile", "--dry-run", pod=pod)
        equal("the backends of the dry run", ["cluster"], [b["backend"] for b in ran["backends"]])
        check(f"the whole cluster was listed: {ran}", ran["backends"][0]["listing_complete"])
        found = [(f["session"], f["class"], f["action"]) for f in ran["backends"][0]["findings"]]
        equal("what it would do with the session that runs", [(session.id, "adopt", "keep")], found)
        report = studio.json("storage", "cleanup", "--dry-run", pod=pod)
        check(f"a report with a digest: {report}", report["digest"])
        probes = studio.check(pod=pod).whole["probes"]
        equal("what is said of a host", {"not_applicable"},
              {p.get("reason") for p in probes if p["id"].startswith("CHK-HOST")})
    equal("the lease", before["lease_epoch"], lease(world)["lease_epoch"])
    equal("the session", "running", session.seen()["state"])


@step("AT-DEPL-04-6", needs=[a_session_runs_behind_the_ingress])
def the_jobs_upgrade_and_restore_on_postgres(world):
    """The steps of the guide, with the store in the database. A dry run works
    in a replica that waits too."""
    upkeep.upgrade(world)
    upkeep.restore(world, standbys(world)[0]["metadata"]["name"])


@step("AT-DEPL-05-7", needs=[three_replicas_are_installed_on_postgres])
def a_server_with_other_keys_never_serves(world):
    """A server beside the others, with another key in turn, ends before it
    asks for the lease. Its message names the file and shows no key."""
    waiting, text = standbys(world)[0]["metadata"]["name"], world.studio.copy.toml()
    before = lease(world)
    line = 'keys_dir = "/var/lib/openseat-studio/keys"\n'
    check("the keys in the file", line in text)
    tried = text.replace(line, 'keys_dir = "/tmp/keys"\n').replace(
        'data_dir = "/var/lib/openseat-studio/data"', 'data_dir = "/tmp/data"').replace(
        'health_listen = "0.0.0.0:9180"', 'health_listen = "127.0.0.1:9181"')
    for file in ("signing.key", "secret-1.key"):
        other = run("openssl", "rand", "-base64", "32").stdout.strip()
        make = ("rm -rf /tmp/keys /tmp/data; install -d -m 0700 /tmp/keys /tmp/data; "
                "install -m 0600 /var/lib/openseat-studio/keys/*.key /tmp/keys/; "
                f"echo {other} >/tmp/keys/{file}; cat >/tmp/other.toml; ")
        for command in ("--json check", "serve"):
            done = world.studio.exec("sh", "-c", make + f"exec openseat-studio {command} --config /tmp/other.toml",
                                     pod=waiting, given=tried, good=False, seconds=60)
            said = done.stdout + done.stderr
            if "check" in command:
                found = next(p for p in json.loads(done.stdout)["probes"] if p["id"] == "CHK-CFG-06")
                equal(f"CHK-CFG-06: {found}", "problem", found["outcome"])
                said = json.dumps(found)
            check(f"{command} with another {file} ends with {done.returncode}: {said[-1000:]}", done.returncode != 0)
            for word in ("store.keys_differ", file):
                has(command, word, said)
            check("it shows a key", other not in said)
    equal("the lease", before["lease_epoch"], lease(world)["lease_epoch"])
    world.studio.exec("sh", "-c", "rm -rf /tmp/keys /tmp/data /tmp/other.toml", pod=waiting)


@step("AT-DEPL-03-4", "AT-DEPL-03-1", needs=[three_replicas_are_installed_on_postgres])
def the_database_holds_no_secret_in_the_clear(world):
    """A copy of the database has neither the passwords nor a token of anybody,
    and the one-time password is a hash."""
    ana = world.person("ana")
    made = ana.browser.api("POST", "/api/v1/tokens", 201, {"label": "suite", "scopes": ["session"]})
    copy = run("runuser", "-u", "postgres", "--", "pg_dump", os.environ["STORE_NAME"]).stdout
    has("the copy", ana.user, copy)
    cookies = list(ana.browser.jar.values())
    for what, secret in (("the password", web.PASSWORD), ("the one-time password", ana.once),
                         ("the token", made["token"]), *[("a cookie", c) for c in cookies if len(c) > 15]):
        check(f"{what} is in the database", secret not in copy)
    has("a hash", "$argon2id$", copy)
    ana.browser.api("DELETE", f"/api/v1/tokens/{made['id']}", 204)


@step("AT-DEPL-05-2", needs=[one_serves_and_the_others_wait])
def a_server_without_the_store(world):
    """A server that starts while the database is away ends with
    `store.unavailable`, and `check` does not call the store well."""
    waiting, text = standbys(world)[0]["metadata"]["name"], world.studio.copy.toml()
    tried = text.replace(STORE, "/tmp/away").replace(
        'data_dir = "/var/lib/openseat-studio/data"', 'data_dir = "/tmp/data"').replace(
        'health_listen = "0.0.0.0:9180"', 'health_listen = "127.0.0.1:9181"')
    away = re.sub(r"@[^/]*/", "@127.0.0.1:1/", os.environ["STORE_URL"]) + "?sslmode=disable"
    make = f"umask 077; echo '{away}' >/tmp/away; mkdir -p /tmp/data; cat >/tmp/other.toml; "
    for command in ("serve", "--json check"):
        done = world.studio.exec("sh", "-c", make + f"exec openseat-studio {command} --config /tmp/other.toml",
                                 pod=waiting, given=tried, good=False, seconds=90)
        said = done.stdout + done.stderr
        check(f"{command} ends with {done.returncode}: {said[-800:]}", done.returncode != 0)
        has(command, "store.unavailable", said)
        if "check" in command:
            probe = next(p for p in json.loads(done.stdout)["probes"] if p["id"] == "CHK-KUBE-08")
            equal("CHK-KUBE-08 with a silent store", "not_attempted", probe["outcome"])
    world.studio.exec("sh", "-c", "rm -rf /tmp/away /tmp/data /tmp/other.toml", pod=waiting)


@step("AT-DEPL-05-8", needs=[a_session_runs_behind_the_ingress])
def a_change_of_another_ingress_cuts_and_heals(world):
    """Another team changes its ingress. Minutes later the controller
    ends its old workers, and with them the sockets of the browsers. The session and
    its agent go on, and the browser comes back."""
    session = world.running("ana")
    pod = session.pod["metadata"]["uid"]
    # The steps before this one have cut the socket that was open.
    goes_on(world, session, pod)
    other = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
             "metadata": {"name": "openseat-studio-suite-other", "namespace": "default"},
             "spec": {"ingressClassName": "nginx", "rules": [{"host": "other.example.net", "http": {"paths": [{
                 "path": "/", "pathType": "Prefix",
                 "backend": {"service": {"name": "kubernetes", "port": {"number": 443}}}}]}}]}}
    began = time.monotonic()
    world.cluster.apply(other)
    try:
        with concurrent.futures.ThreadPoolExecutor(1) as one:
            cut = one.submit(session.terminal.closed, 360)
            while not cut.done():
                equal("the state", "running", session.seen()["state"])
                time.sleep(5)
        check("the socket was cut", cut.result())
        print(f"         the socket ended after {time.monotonic() - began:.0f} s", flush=True)
        goes_on(world, session, pod)
    finally:
        world.cluster.delete("ingress", "openseat-studio-suite-other", "default")
