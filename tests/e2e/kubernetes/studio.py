"""The Studio in a cluster: its server as the operator handles it, and the
people who use it. The way of the browsers is that of `../session.py`, through
the ingress controller."""
import contextlib
import json
import os
import pathlib
import re
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
# The client of session.py asks for it when it is imported.
os.environ.setdefault("KIND", "kubernetes")

from cluster import AGENT, HOMES, LABEL, Want, claim_name, run
from runner import Failed, check, equal, until
import session as web

SERVER = "openseat-studio"
# The answers to a start, by their code.
STATUS = {
    "environment.forbidden_property": 422, "session.limit_reached": 429, "identity.allocation_exhausted": 503,
    "identity.mapping_conflict": 403, "identity.home_missing": 403, "identity.home_not_owned": 403,
    "launcher.protection_missing": 503, "launcher.start_failed": 502, "launcher.object_conflict": 409,
    "launcher.unavailable": 503, "offline.artefact_missing": 503, "session.draining": 503,
}


class Studio:
    """The server and its namespace."""

    def __init__(self, cluster, copy, several=False):
        self.cluster, self.copy, self.space, self.several = cluster, copy, copy.space, several
        self.choices = {}
        # Somebody who may see everything, made by the first step.
        self.admin = None

    def sessions_space(self, backend):
        """The namespace of the sessions of a backend."""
        return self.space + {"cluster": "-sessions", "campus": "-campus"}[backend]

    # The installation.

    def install(self, **choices):
        """Applies the manifests with these choices and waits for the server."""
        self.choices = choices
        place = self.copy.write(**choices)
        self.cluster.kubectl("apply", "-k", str(place))
        self.wait()

    def apply(self):
        self.cluster.kubectl("apply", "-k", str(self.copy.place))

    def merged(self, changes):
        """The choices that hold, with these. Keys and lines are added."""
        merged = dict(self.choices)
        for name, value in changes.items():
            old = merged.get(name)
            both = type(old) is type(value)
            merged[name] = old | value if both and isinstance(old, dict) else value
            if both and isinstance(old, list):
                merged[name] = old + value
        return merged

    @contextlib.contextmanager
    def set(self, **changes):
        """Other choices for a while. Keys and lines are added to those that
        hold already."""
        before, merged = self.choices, self.merged(changes)

        def back():
            # What is not in the file any more stays in the cluster.
            for name in set(merged.get("resources", [])) - set(before.get("resources", [])):
                self.cluster.kubectl("delete", "-k", str(self.copy.place / name), "--ignore-not-found")
            self.install(**before)

        try:
            self.install(**merged)
            yield
        except BaseException:
            # The first failure is the one to tell.
            with contextlib.suppress(Failed, subprocess.TimeoutExpired):
                back()
            raise
        back()

    def job(self, name, change, **choices):
        """Runs server/NAME as docs/kubernetes.md says, and deletes the Job.
        change: the text of its file that goes and the one that comes. Gives
        whether its command ended well, and its log."""
        file = f"server/{name}/job.yaml"
        text = (self.copy.shipped / file).read_text()
        equal(f"how often {file} holds {change[0]!r}", 1, text.count(change[0]))
        choices = self.merged({"resources": [f"server/{name}"], "files": {file: text.replace(*change)}} | choices)
        self.copy.write(**choices)
        self.apply()
        job = f"{SERVER}-{name}"
        try:
            def ended():
                status = self.cluster.get("job", job, self.space).get("status", {})
                found = [c["type"] for c in status.get("conditions", []) if c["status"] == "True"]
                return next((t for t in ("Complete", "Failed") if t in found), None)

            how = until(f"the Job {job} ends", ended, 240)
            pods = self.cluster.list("pods", self.space, f"job-name={job}")
            equal(f"how often {job} ran", 1, len(pods))
            log = self.cluster.kubectl("-n", self.space, "logs", pods[0]["metadata"]["name"], "-c", "studio")
            return how == "Complete", log.stdout + log.stderr
        finally:
            self.cluster.delete("job", job, self.space)

    def ends_early(self, backend="cluster"):
        """A start that nothing can cure stays `starting` until its limit
        (LIFE-03), which is five minutes. Here it is long enough for a pod."""
        return self.set(**{backend: {"start_timeout": "40s"}})

    def pods(self):
        """The pods of the server that are not on their way out."""
        found = self.cluster.list("pods", self.space, "app.kubernetes.io/name=openseat-studio")
        return [p for p in found if "deletionTimestamp" not in p["metadata"]]

    def ready(self):
        """Those that serve."""
        def is_ready(pod):
            states = pod["status"].get("conditions", [])
            return any(s["type"] == "Ready" and s["status"] == "True" for s in states)

        return [p for p in self.pods() if is_ready(p)]

    def wait(self, seconds=180):
        """Until the newest version serves. With several replicas only one is
        ever ready, so `kubectl rollout status` is no sign (docs/kubernetes.md)."""
        def done():
            whole = self.cluster.get("deployment", SERVER, self.space)
            status, replicas = whole.get("status", {}), whole["spec"]["replicas"]
            return (
                status.get("observedGeneration") == whole["metadata"]["generation"]
                and status.get("updatedReplicas") == status.get("replicas") == replicas
                and status.get("readyReplicas", 0) == 1
            )

        try:
            until("the server is ready", done, seconds)
        except Failed as late:
            raise Failed(f"{late}\n{self.says()}") from None
        # The ingress controller learns a little later where the server is.
        until("the ingress controller leads to the server", self._is_reached, 60)
        # Each of its workers asks for the addresses once a second by itself.
        time.sleep(2)

    @staticmethod
    def _is_reached():
        with contextlib.suppress(OSError):
            return web.Browser().ask("GET", "/sign-in").status not in (502, 503, 504)
        return False

    def process(self, name):
        """The server in this pod, as a process of the node."""
        box = self.cluster.get("pod", name, self.space)["status"]["containerStatuses"][0]["containerID"]
        return json.loads(run("k3s", "crictl", "inspect", box.removeprefix("containerd://")).stdout)["info"]["pid"]

    def says(self, lines=15):
        """The end of the log of the server, for the message of a failure."""
        done = self.cluster.kubectl("-n", self.space, "logs", "-l", "app.kubernetes.io/name=openseat-studio",
                                    "-c", "studio", f"--tail={lines}", good=False)
        return (done.stdout + done.stderr)[-3000:]

    def restart(self):
        self.cluster.kubectl("-n", self.space, "rollout", "restart", f"deployment/{SERVER}")
        self.wait()

    # The command line, in the pod that serves.

    def holder(self):
        """The name of the one that serves. After a restart of the API server
        the kubelet says for a moment that none does."""
        ready = until("a replica serves", self.ready, 30)
        check(f"one replica serves, and not {len(ready)}", len(ready) == 1)
        return ready[0]["metadata"]["name"]

    def exec(self, *command, pod=None, given=None, good=True, seconds=180):
        stdin = ("-i",) if given is not None else ()
        return self.cluster.kubectl("-n", self.space, "exec", *stdin, pod or self.holder(), "-c", "studio", "--",
                                    *command, given=given, good=good, seconds=seconds)

    def cli(self, *command, **how):
        return self.exec("openseat-studio", *command, **how)

    def json(self, *command, **how):
        text = self.cli("--json", *command, **how).stdout
        return json.loads(text) if text.strip() else None

    def check(self, *more, env=(), pod=None, config=None):
        """The report of `check`, with the probes that ask the cluster. It may
        end with problems."""
        before = ("env", *env) if env else ()
        given = None
        if config is not None:
            # Another file, tried without starting a server with it.
            given, before = config, ("sh", "-c", 'cat >/tmp/tried.toml && exec "$@"', "sh", *before)
            more = (*more, "--config", "/tmp/tried.toml")
        done = self.exec(*before, "openseat-studio", "--json", "check", "--probe-external", *more, pod=pod, given=given, good=False)
        try:
            return Report(json.loads(done.stdout), done.returncode)
        except ValueError:
            raise Failed(f"`check` gives no report: {done.stdout[-500:]}{done.stderr[-1500:]}") from None

    def refuses(self, change, code, *words):
        """`check` with a changed file names the code and the key. change: the
        text that goes and the one that comes, or a function."""
        text = self.copy.toml()
        if callable(change):
            tried = change(text)
        else:
            tried = text.replace(*change)
        check("the change changes something", tried != text)
        done = self.exec("sh", "-c", 'cat >/tmp/tried.toml; openseat-studio check --config /tmp/tried.toml',
                         given=tried, good=False)
        said = done.stdout + done.stderr
        check(f"`check` takes it: {said[-1500:]}", done.returncode != 0)
        for word in (code, *words):
            check(f"`check` does not name {word}: {said[-1500:]}", word in said)

    def events(self, kind, subject=None):
        """The audit events of this kind, as an administrator reads them."""
        more = f"&subject={subject}" if subject else ""
        return self.admin.browser.api("GET", f"/api/v1/audit-events?kind={kind}{more}", 200)["items"]

    # The people.

    def add(self, name, *more):
        made = self.json("user", "add", name, *more)
        user = made.get("user", made)
        return Person(self, user["id"], name, made.get("one_time_password"))


class Report:
    """What `check --json` says."""

    def __init__(self, whole, code):
        self.whole, self.code = whole, code

    def probe(self, name, backend=None):
        for probe in self.whole["probes"]:
            if probe["id"] == name and (backend is None or probe.get("backend") == backend):
                return probe
        raise Failed(f"`check` has no {name} of {backend}")

    def is_(self, name, outcome, *words, backend=None):
        found = self.probe(name, backend)
        said = json.dumps(found)
        check(f"{name} is {outcome}: {said}", found["outcome"] == outcome)
        for word in words:
            check(f"{name} says {word}: {said}", word in said)
        return found

    def protection(self, name, backend):
        for found in self.whole.get("backends", []):
            if found["name"] == backend:
                for row in found["protections"]:
                    if row["name"] == name:
                        return row["state"]
        raise Failed(f"`check` has no protection {name} of {backend}")


class Person:
    """Somebody with a browser."""

    def __init__(self, studio, user, name, once):
        self.studio, self.user, self.name, self.once = studio, user, name, once
        self._browser = None

    @property
    def claim(self):
        return claim_name(self.user)

    @property
    def browser(self):
        """Signed in, once. A wrong password is not tried first, because the
        ingress controller is one address for all."""
        if self._browser is None:
            browser, way = web.Browser(), "/auth/sign-in"
            first = browser.ask("POST", way, form={"method": "local", "name": self.name, "password": self.once})
            check(f"the password that works once: {first.status} {first.text[:300]}", first.status == 200)
            new = {"method": "local", "new_password": web.PASSWORD, "again": web.PASSWORD}
            done = browser.ask("POST", way, form=new)
            check(f"the new password: {done.status} {done.text[:300]}", done.status == 303)
            self._browser = browser
        return self._browser

    def signs_in_again(self):
        """After a restore nobody is signed in."""
        if self._browser is None:
            return
        form = {"method": "local", "name": self.name, "password": web.PASSWORD}
        done = self._browser.ask("POST", "/auth/sign-in", form=form)
        check(f"{self.name} signs in again: {done.status} {done.text[:300]}", done.status == 303)

    def pin(self, backend="cluster"):
        """The ids that the Studio gave, or None."""
        found = self.studio.admin.browser.api("GET", f"/api/v1/users/{self.user}", 200)
        return next((p for p in found.get("identity_pins", []) if p["backend"] == backend), None)

    def ask_start(self, kind="terminal", preset="standard", profile="standard", backend=None, **more):
        """The answer to one start. Where the Studio still asks an image for
        the version of a product, it is asked again."""
        body = {"session_type": kind, "environment": {"kind": "preset", "name": preset},
                "resource_profile": profile, **({"backend": backend} if backend else {}), **more}

        def answers():
            answer = self.browser.ask("POST", "/api/v1/sessions", body)
            try:
                answer.body = json.loads(answer.text)
            except ValueError:
                raise Failed(f"a start answers {answer.status}: {answer.text[:500]}") from None
            waits = answer.status == 503 and (answer.body.get("details") or {}).get("undecided")
            return None if waits else answer

        return until("the start is decided", answers, 180)

    def start(self, **how):
        """A session that runs."""
        answer = self.ask_start(**how)
        check(f"the start answers {answer.status}: {answer.text[:800]}", answer.status == 202)
        session = Session(self, answer.body, how.get("backend") or "cluster")
        try:
            session.comes_to("running")
        except Failed:
            session.end()
            raise
        return session

    @contextlib.contextmanager
    def session(self, **how):
        session = self.start(**how)
        try:
            yield session
        finally:
            session.end()

    def sessions(self):
        return self.browser.api("GET", "/api/v1/sessions", 200)["items"]

    def refused(self, code, *words, at_request=True, **how):
        """A start ends with this code and leaves no pod and no Secret.

        at_request: the steps 1 to 6 of the order refuse the request itself
        (KUBE-05). What comes later ends a session that was accepted, whose
        detail begins with the code.
        """
        space = self.studio.sessions_space(how.get("backend") or "cluster")
        pods = {p["metadata"]["name"] for p in self.studio.cluster.list("pods", space)}
        answer = self.ask_start(**how)
        if at_request:
            said = answer.text
            check(f"the start answers {answer.status}: {said[:800]}", answer.body.get("code") == code)
            equal("the status of the answer", STATUS[code], answer.status)
        else:
            check(f"the start answers {answer.status}: {answer.text[:800]}", answer.status == 202)
            session = Session(self, answer.body, how.get("backend") or "cluster")
            try:
                seen = session.comes_to("failed")
                said = seen["reason"]["detail"]
                check(f"the detail names {code}: {seen['reason']}", code in said)
                until("its pod is gone", lambda: session.pod_or_none() is None, 60)
                until("its Secret is gone", lambda: not any(
                    session.handle in s["metadata"]["name"] for s in self.studio.cluster.list("secrets", space)), 30)
                said += json.dumps(session.log("startup")) + json.dumps(session.log("runtime"))
            finally:
                session.end()
        for word in words:
            check(f"the refusal names {word}: {said[-1500:]}", word in said)
        left = {p["metadata"]["name"] for p in self.studio.cluster.list("pods", space)} - pods
        check(f"no pod was made: {left}", not left)
        return said

class Session:
    """A session of a person, and its pod."""

    def __init__(self, person, body, backend):
        self.person, self.studio, self.browser = person, person.studio, person.browser
        self.id, self.handle = body["id"], body["handle"]
        self.path, self.generation = f"/api/v1/sessions/{self.id}", 1
        self.host = f"{self.handle}.{web.CONTENT}"
        self.backend, self.space = backend, self.studio.sessions_space(backend)

    def seen(self):
        return self.browser.api("GET", self.path, 200)

    def comes_to(self, state, seconds=150):
        def there():
            seen = self.seen()
            ended = state == "running" and seen["state"] in ("failed", "lost")
            check(f"the session is {seen['state']}: {json.dumps(seen.get('reason'))}", not ended)
            return seen if seen["state"] == state else None

        return until(f"{self.handle} is {state}", there, seconds)

    def log(self, source):
        return self.browser.api("GET", f"{self.path}/logs?source={source}", 200)

    def stop(self):
        self.browser.api("POST", f"{self.path}/stop", 202)
        self.comes_to("stopped")

    def resume(self):
        self.browser.api("POST", f"{self.path}/resume", 202)
        self.generation += 1
        self.comes_to("running")

    def end(self):
        """Deletes it. What is wrong here is not what the step is about."""
        with contextlib.suppress(Failed, SystemExit, OSError):
            self.browser.ask("DELETE", self.path)
            until("it is deleted", lambda: self.browser.ask("GET", self.path).status in (404, 410)
                  or self.seen()["state"] == "deleted", 90)

    @property
    def pod_name(self):
        return f"s-{self.handle}-g{self.generation}"

    def pod_or_none(self):
        return self.studio.cluster.get("pod", self.pod_name, self.space)

    @property
    def pod(self):
        found = self.pod_or_none()
        check(f"the pod {self.pod_name} is there", found)
        return found

    def sh(self, command, good=True):
        """A command beside the agent, with the ids of the pod."""
        return self.studio.cluster.inside(self.pod_name, command, self.space, good)

    def type(self, command):
        """A command in the terminal, as the person types it: with the
        environment of the product."""
        if not hasattr(self, "terminal") or self.terminal_of != self.generation:
            self.open()
            self.terminal, self.terminal_of = web.Terminal(self), self.generation
        return self.terminal.run(command)

    def open(self):
        """As the button of the page does it."""
        url = self.browser.api("POST", f"{self.path}/open", 200)["url"]
        address, answer = self.browser.go(url)
        check(f"the product answers at {address}: {answer.status}", answer.status == 200 and self.host in address)
        return answer.text

    def answers(self):
        """Whether a new terminal reaches the product, for a wait until the
        agent is back."""
        try:
            self.__dict__.pop("terminal", None)
            return bool(self.type("echo back"))
        except (Exception, SystemExit):
            return False

    def want(self, pin, **other):
        """What its pod has to be, with the sizes of the profile `standard`."""
        images = self.studio.copy.images
        allocated = other.get("mode", "allocated") == "allocated"
        given = {
            "uid": pin["uid"], "gid": pin["gid"], "fs_group": pin["gid"] if allocated else None, "groups": [],
            "image": images["session"], "agent": images["agent"], "cpu": "1", "memory": "1Gi", "storage": "2Gi",
            "processes": 512, "claim": self.person.claim, "session": self.id, "generation": self.generation,
        }
        return Want(**(given | other))


REACH = """
import json, socket, sys
def reach(address, port, kind):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM) as s:
        s.settimeout(4)
        try:
            s.connect((address, port))
            if kind == "udp":
                s.send(b"x"); s.recv(64)
            return True
        except OSError:
            return False
asked = json.loads(sys.argv[1])
print(json.dumps([reach(*a) for a in asked]))
"""


def reaches(session, targets):
    """Which of these a program in the session reaches. targets: pairs of an
    address and a port, or with "udp" behind them."""
    return reaches_from(targets, session.pod_name, session.space)


def reaches_from(targets, pod=None, space=None):
    """The same from any pod whose container is named as that of a session, or
    from this node."""
    inside = ("kubectl", "-n", space, "exec", pod, "-c", "session", "--") if pod else ()
    found = run(*inside, "python3", "-c", REACH, json.dumps([[*t, "tcp"][:3] for t in targets]))
    return [t for t, yes in zip(targets, json.loads(found.stdout), strict=True) if yes]
