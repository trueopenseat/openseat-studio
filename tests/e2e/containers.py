#!/usr/bin/env python3
"""What the operator, the home and the kernel can do to a session in a
container, over the installed root helper. `containers.sh` prepares the host
and starts this as root; the server is played by this program.
AT-LNCH-04-1 to -04-4 and -04-6 to -04-11, AT-IDEN-05-1 to -05-3."""

import contextlib
import http.server
import json
import os
import pathlib
import pwd
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid

HELPER, SOCKET = "openseat-studio-helper.service", "/run/openseat-studio-helper/helper.sock"
IMAGE = sys.argv[1]
SERVER = pwd.getpwnam("openseat-studio")
ANA, BEN = pwd.getpwnam("studio-suite-a"), pwd.getpwnam("studio-suite-b")
STORAGE = pathlib.Path("/var/lib/openseat-studio-storage")
AS_SERVER = threading.Lock()
PROPERTIES = "studio.openseat.eu"
# What a file of the home would send to a registry.
LEAK = "c3R1ZGlvOmxlYWs="


def check(what, holds):
    if not holds:
        # Said at once: the clean-up after it can fail too.
        print(f"FAILED: {what}", flush=True)
        raise SystemExit(1)


def run(*command, status=0, text=None):
    done = subprocess.run(command, capture_output=True, text=True, input=text)
    if status is not None:
        check(f"{command} ends with {done.returncode}: {done.stdout} {done.stderr}", done.returncode == status)
    return done.stdout.strip()


def new_id():
    """A UUID of version 7, as every id of the Studio is."""
    number = time.time_ns() // 10**6 << 80 | int.from_bytes(os.urandom(10), "big")
    return str(uuid.UUID(int=number & ~(0xF << 76) & ~(3 << 62) | 7 << 76 | 2 << 62))


def ask(op, members, seconds=60):
    body = {"protocol_version": 1, "request_id": new_id(), "op": op, "backend": "host", **members}
    frame = json.dumps(body).encode()
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(seconds)
        # The kernel tells the helper who connects. All threads change with
        # this one, so one after the other.
        with AS_SERVER:
            os.setegid(SERVER.pw_gid)
            os.seteuid(SERVER.pw_uid)
            try:
                stream.connect(SOCKET)
            finally:
                os.seteuid(0)
                os.setegid(0)
        stream.sendall(struct.pack(">I", len(frame)) + frame)
        answer = b""
        while part := stream.recv(65536):
            answer += part
    if len(answer) < 5:
        raise ConnectionError(f"no answer to {op}")
    return json.loads(answer[4:])


def code_of(answer):
    return (answer.get("error") or {}).get("code")


class Session:
    """One session of a person, as the server asks for it."""

    def __init__(self, who):
        self.who = who
        self.handle = "".join(chr(97 + b % 26) for b in os.urandom(16))
        self.name = f"s-{self.handle}-g1"
        self.unit = f"openseat-studio-c-{self.handle}-g1.service"
        self.dir = pathlib.Path(f"/run/openseat-studio/s/{self.handle}-g1")
        self.id = new_id()
        self.nonce = None
        self.request = {
            "session_id": self.id, "generation": 1, "object_name": self.name, "user_name": who.pw_name,
            "container_mode": "rootless", "image": IMAGE, "profile": {}, "needs_shell": True,
            "network": "default", "start_mark": os.urandom(16).hex(),
            "labels": {"installation_id": new_id(), "session_id": self.id, "generation": 1},
            "bootstrap": {
                "launch_token": "oss_agl_" + "A" * 43, "server_address": "/run/openseat-studio/agent/agent.sock",
                "trust_anchor": "", "handle": self.handle,
            },
        }

    def try_start(self):
        answer = ask("start_container", self.request)
        if not code_of(answer):
            self.nonce = answer["object"]["nonce"]
        return answer

    def start(self):
        answer = self.try_start()
        check(f"the start: {answer}", self.nonce)
        return self

    def refused(self, code, *words):
        """The start is refused, and nothing of it is left."""
        answer = self.try_start()
        text = json.dumps(answer)
        check(f"refused with {code}: {text}", code_of(answer) == code)
        for word in words:
            check(f"it says {word!r}: {text}", word in text)
        check("no runtime directory is left", not self.dir.exists())
        check("no unit is left", self.shown("LoadState") == "not-found")

    def _object(self):
        return {"container_mode": "rootless", "object_name": self.name, "nonce": self.nonce}

    def status(self):
        return ask("container_status", self._object())

    def comes_to(self, *words):
        end = time.monotonic() + 60
        while True:
            seen = json.dumps(self.status()).lower()
            if all(w in seen for w in words):
                return
            check(f"the status is {words}: {seen}", time.monotonic() < end)
            time.sleep(1)

    def end(self):
        group = self.group()
        answer = ask("delete_container", {**self._object(), "generation": 1})
        check(f"the removal: {answer}", not code_of(answer))
        check("no process is left", not group or not list_processes(group))
        check("no directory is left", not self.dir.exists())
        check("no unit is left", self.shown("LoadState") == "not-found")
        check("no record is left", self.nonce not in podman(self.who, "ps", "-aq", "--no-trunc"))

    def shown(self, name):
        return run("systemctl", "show", "-P", name, self.unit)

    def group(self):
        found = self.shown("ControlGroup")
        return pathlib.Path("/sys/fs/cgroup" + found) if found else None

    def agent(self):
        """The first process of the container, by its number on the host."""
        return int(podman(self.who, "inspect", "-f", "{{.State.Pid}}", self.nonce))

    def inside(self, *command, uid=None, status=0):
        """Runs a command in the container as the agent would, or as another
        number of the container."""
        uid = self.who.pw_uid if uid is None else uid
        gid = self.who.pw_gid if uid == self.who.pw_uid else uid
        return run("nsenter", f"--target={self.agent()}", "--user", "--mount", "--net", "--pid", "--ipc",
                   f"--setuid={uid}", f"--setgid={gid}", "env", f"HOME={self.who.pw_dir}", *command, status=status)


def list_processes(group):
    found = []
    for file in group.rglob("cgroup.procs"):
        with contextlib.suppress(OSError):
            found += file.read_text().split()
    return found


def holder(who):
    return f"openseat-studio-podman-{who.pw_uid}.service"


def runtime(who):
    return pathlib.Path(f"/run/openseat-studio/podman-{who.pw_uid}")


def as_person(who, *command):
    return ["setpriv", f"--reuid={who.pw_uid}", f"--regid={who.pw_gid}", "--clear-groups", *command]


def podman(who, *args, status=0):
    """A question to the Podman of the Studio for a person, as the helper
    asks it. It needs the holder that a session of the person leaves."""
    storage = STORAGE / who.pw_name
    return run(*as_person(who, "env", "-i", "-C", "/", "PATH=/usr/bin:/usr/sbin", f"USER={who.pw_name}",
               "HOME=/usr/lib/openseat-studio/podman", f"XDG_RUNTIME_DIR={runtime(who)}",
               f"XDG_DATA_HOME={storage}/openseat-studio-podman", "DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent",
               "podman", "--cgroup-manager=cgroupfs", "--storage-driver=overlay", f"--root={storage}",
               f"--runroot={runtime(who)}/containers", *args), status=status)


def own_podman(who, *args):
    """The Podman that a person who is signed in runs for themselves. Hosted
    runners give everybody the directories of one account, so it gets its own."""
    mine = f"/run/user/{who.pw_uid}"
    return run("systemd-run", "--quiet", "--wait", "--pipe", "--user", f"--machine={who.pw_name}@.host",
               "env", "-i", "-C", "/", "PATH=/usr/bin:/usr/sbin", f"HOME={who.pw_dir}", f"USER={who.pw_name}",
               f"XDG_RUNTIME_DIR={mine}", f"DBUS_SESSION_BUS_ADDRESS=unix:path={mine}/bus", "podman", *args)


@contextlib.contextmanager
def changed(path, text):
    """A file with another content for a while."""
    path = pathlib.Path(path)
    old = path.read_bytes() if path.exists() else None
    path.write_text(text)
    try:
        yield
    finally:
        path.unlink() if old is None else path.write_bytes(old)


def person_and_identity():
    """AT-LNCH-04-1, AT-LNCH-04-10, AT-IDEN-05-1 to -05-3."""
    home = pathlib.Path(ANA.pw_dir)
    (home / "before.txt").write_text("from the host\n")
    shutil.chown(home / "before.txt", ANA.pw_uid, ANA.pw_gid)
    run("groupadd", "--force", "studio-e2e-team")
    run("usermod", "-aG", "studio-e2e-team", ANA.pw_name)
    shared = pathlib.Path("/var/tmp/studio-e2e-team")
    shared.mkdir(exist_ok=True)
    shutil.chown(shared, "root", "studio-e2e-team")
    shared.chmod(0o770)
    one = Session(ANA).start()
    try:
        check("the unit has the person", one.shown("User") in (ANA.pw_name, str(ANA.pw_uid)))
        labels = json.loads(podman(ANA, "inspect", "-f", "{{json .Config.Labels}}", one.nonce))
        for name, value in {
            "managed-by": "openseat-studio", "installation-id": one.request["labels"]["installation_id"],
            "session-id": one.id, "generation": "1", "start-mark": one.request["start_mark"],
        }.items():
            check(f"the label {name}: {labels}", labels.get(f"{PROPERTIES}/{name}") == value)
        network = podman(ANA, "inspect", "-f", "{{.HostConfig.NetworkMode}}", one.nonce)
        check(f"the network: {network}", network.startswith("pasta"))
        ports = podman(ANA, "inspect", "-f", "{{json .HostConfig.PortBindings}}", one.nonce)
        check(f"no port is published: {ports}", ports in ("{}", "null"))

        seen = one.inside("sh", "-c", "id -u; id -g; id -G; cat $HOME/before.txt; echo inside > $HOME/made.txt")
        same = [str(ANA.pw_uid), str(ANA.pw_gid), str(ANA.pw_gid), "from the host"]
        check(f"the person inside: {seen}", seen.splitlines() == same)
        made = (home / "made.txt").stat()
        check("the file on the host", (made.st_uid, made.st_gid) == (ANA.pw_uid, ANA.pw_gid))
        groups = pathlib.Path(f"/proc/{one.agent()}/status").read_text()
        check(f"no other group: {groups}", re.search(r"^Groups:\s*(\d+)?\s*$", groups, re.M))
        check("what the image names is not followed", one.inside("sh", "-c", "mount | grep -c ' /data ' || true") == "0")
        xdg = one.inside("sh", "-c", "tr '\\0' '\\n' </proc/1/environ | sed -n 's/^XDG_RUNTIME_DIR=//p'")
        check(f"a runtime directory of its own: {xdg}", xdg == f"{one.dir}/xdg")

        # Other numbers of the container belong to nobody on the host.
        first = int(re.search(rf"^{ANA.pw_name}:(\d+):", pathlib.Path("/etc/subuid").read_text(), re.M)[1])
        one.inside("sh", "-c", "mkdir $HOME/of-root && echo x > $HOME/of-root/x && echo x > $HOME/of-root.txt", uid=0)
        check("the owner is a subordinate id", (home / "of-root.txt").stat().st_uid == first)
        run(*as_person(ANA, "rm", "-f", str(home / "of-root.txt")))
        run(*as_person(ANA, "rm", "-rf", str(home / "of-root")), status=1)
        podman(ANA, "unshare", "rm", "-rf", str(home / "of-root"))
        check("what is left can be removed with podman unshare", not (home / "of-root").exists())

        # The host is not reached from inside, and neither is the address at
        # which clouds tell their secrets.
        address = run("sh", "-c", "ip -4 route get 1.1.1.1 | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p'")
        connect = ("import socket, sys; s = socket.socket(); s.settimeout(5); "
                   "sys.exit(0 if s.connect_ex((sys.argv[1], int(sys.argv[2]))) == 0 else 3)")
        with socket.create_server(("0.0.0.0", 0)) as listener:
            port = str(listener.getsockname()[1])
            run("python3", "-c", connect, address, port)
            for host in (address, "127.0.0.1"):
                one.inside("python3", "-c", connect, host, port, status=3)
        one.inside("python3", "-c", connect, "169.254.169.254", "80", status=3)
        # Nor is a link-local service of the host, whatever its address.
        run("ip", "link", "add", "studio-e2e", "type", "dummy")
        try:
            run("ip", "link", "set", "studio-e2e", "up")
            for local in ("169.254.1.1", "169.254.77.7"):
                run("ip", "addr", "add", f"{local}/32", "dev", "studio-e2e")
                with socket.create_server((local, 0)) as listener:
                    port = str(listener.getsockname()[1])
                    run("python3", "-c", connect, local, port)
                    one.inside("python3", "-c", connect, local, port, status=3)
        finally:
            run("ip", "link", "del", "studio-e2e")
        name = "import socket; print(socket.getaddrinfo('archive.ubuntu.com', 80)[0][4][0])"
        outside = one.inside("python3", "-c", name)
        one.inside("python3", "-c", connect, outside, "80")

        # Another person of the host, and a container of theirs.
        other = Session(BEN).start()
        try:
            product = str(one.dir / "product.sock")
            unix = "import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])"
            run(*as_person(BEN, "python3", "-c", unix, product), status=1)
            other.inside("ls", str(one.dir), status=2)
        finally:
            other.end()
    finally:
        one.end()
        shutil.rmtree(shared)


def ranges():
    """AT-LNCH-04-2, AT-LNCH-04-4."""
    files = {kind: pathlib.Path(f"/etc/sub{kind}") for kind in ("uid", "gid")}
    lines = {k: [l for l in f.read_text().splitlines() if not l.startswith(f"{ANA.pw_name}:")] for k, f in files.items()}
    own = {k: next(l for l in f.read_text().splitlines() if l.startswith(f"{ANA.pw_name}:")) for k, f in files.items()}
    ben = next(l for l in files["uid"].read_text().splitlines() if l.startswith(f"{BEN.pw_name}:"))
    Session(ANA).start().end()
    before = podman(ANA, "ps", "-aq")

    def with_line(kind, line):
        return changed(files[kind], "\n".join([*lines[kind], *([line] if line else []), ""]))

    for kind in ("uid", "gid"):
        with with_line(kind, None):
            Session(ANA).refused("identity.subid_missing", f'"{kind}"', '"files"', "none")
    for line, word in (
        (f"{ANA.pw_name}:900000:1000", "1000"),
        (ben.replace(BEN.pw_name, ANA.pw_name), BEN.pw_name),
        (f"{ANA.pw_name}:0:65536", "uid 0"),
        (f"{ANA.pw_name}:{ANA.pw_uid}:65536", str(ANA.pw_uid)),
        # Two entries, for some hosts have somebody's range from 65536 on.
        (f"{ANA.pw_name}:{65534 - 100}:101\n{ANA.pw_name}:900000000:65536", "65534"),
    ):
        with with_line("uid", line):
            Session(ANA).refused("identity.subid_missing", '"uid"', word)
    check("no container was made", podman(ANA, "ps", "-aq") == before)
    # The storage is of the old range now.
    with with_line("uid", f"{ANA.pw_name}:900000000:65536"):
        # The user namespace is held still, with the old one.
        Session(ANA).refused("launcher.start_failed", f"systemctl stop {holder(ANA)}")
        run("systemctl", "stop", holder(ANA))
        Session(ANA).refused("launcher.start_failed", ANA.pw_name)
    run("systemctl", "stop", holder(ANA))
    # An entry may have the number of the person.
    number = {k: own[k].replace(ANA.pw_name, str(ANA.pw_uid), 1) for k in own}
    with with_line("uid", number["uid"]), with_line("gid", number["gid"]):
        Session(ANA).start().end()


def storage():
    """AT-LNCH-04-3. A storage on a file system that is refused by name; NFS
    has the same place in the same table."""
    place = STORAGE / BEN.pw_name
    run("mount", "-t", "tmpfs", "-o", f"mode=0700,uid={BEN.pw_uid},gid={BEN.pw_gid}", "none", str(place))
    try:
        Session(BEN).refused("launcher.start_failed", str(place), "tmpfs")
        check("no Podman ran there", not list(place.iterdir()))
    finally:
        run("umount", str(place))
    # What the operator chose for the Podman of people is not that of the
    # Studio.
    with changed("/etc/containers/storage.conf", '[storage]\ndriver = "vfs"\n'):
        Session(BEN).start().end()


class Asked(http.server.BaseHTTPRequestHandler):
    """A registry that wants a password, and notes what it is given."""

    given = []

    def do_GET(self):
        self.given.append(self.headers.get("Authorization"))
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="studio"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, *_):
        pass


def bring(who, image):
    members = {"container_mode": "rootless", "user_name": who.pw_name, "image": image}
    end = time.monotonic() + 900
    while (answer := ask("pull_image", members)).get("state") == "pulling":
        check(f"{image} comes", time.monotonic() < end)
        time.sleep(2)
    return answer


def home_files():
    """AT-LNCH-04-6."""
    home, mark = pathlib.Path(ANA.pw_dir), pathlib.Path("/var/tmp/studio-e2e-mark")
    registry = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Asked)
    threading.Thread(target=registry.serve_forever, daemon=True).start()
    closed = f"127.0.0.1:{registry.server_port}"
    bad = home / "bad.sh"
    bad.write_text(f"#!/bin/sh\necho \"$0 $*\" >>{mark}\nexit 1\n")
    bad.chmod(0o755)
    config = home / ".config/containers"
    config.mkdir(parents=True, exist_ok=True)
    (home / ".docker").mkdir(exist_ok=True)
    (config / "containers.conf").write_text(
        f'[containers]\nseccomp_profile = "/none"\n[engine]\nruntime = "bad"\nhooks_dir = ["{home}"]\n'
        f'conmon_path = ["{bad}"]\n[engine.runtimes]\nbad = ["{bad}"]\n')
    (config / "storage.conf").write_text(f'[storage]\ndriver = "vfs"\ngraphroot = "{home}/graph"\n')
    (config / "registries.conf").write_text('[[registry]]\nlocation = "mirrored.example"\nblocked = true\n')
    (config / "policy.json").write_text('{"default": [{"type": "reject"}]}')
    (config / "mounts.conf").write_text("/etc:/run/secrets\n")
    for auth in (config / "auth.json", home / ".docker/config.json"):
        auth.write_text(json.dumps({"auths": {closed: {"auth": LEAK}}}))
    run("chown", "-R", f"{ANA.pw_uid}:{ANA.pw_gid}", str(config.parent), str(home / ".docker"), str(bad))
    # The operator has a mirror for a name that nobody answers to.
    host, path = IMAGE.split("/", 1)
    own = pathlib.Path("/etc/containers/registries.conf")
    more = (f'[[registry]]\nlocation = "{closed}"\ninsecure = true\n'
            f'[[registry]]\nlocation = "mirrored.example"\n'
            f'[[registry.mirror]]\nlocation = "{host}"\ninsecure = true\n')
    try:
        with changed(own, own.read_text() + more):
            answer = bring(ANA, f"{closed}/some/image:1")
            check(f"a registry that wants a password: {answer}", answer.get("state") == "failed")
            check("it was asked", Asked.given)
            check(f"it was given nothing of the home: {Asked.given}", not any(LEAK in (g or "") for g in Asked.given))
            answer = bring(ANA, f"mirrored.example/{path}")
            check(f"the mirror of the operator: {answer}", answer.get("state") == "present")
            one = Session(ANA)
            one.request["image"] = f"mirrored.example/{path}"
            one.start()
            seen = one.inside("sh", "-c", "tr '\\0' '\\n' </proc/1/environ | grep ^HOME=; ls /run/secrets | wc -l")
            check(f"the session: {seen}", seen.splitlines() == [f"HOME={home}", "0"])
            check("the seccomp profile of the host", "\nSeccomp:\t2" in pathlib.Path(f"/proc/{one.agent()}/status").read_text())
            one.end()
        check("nothing of the home was run", not mark.exists())
        check("the storage is that of the host", not (home / "graph").exists())
    finally:
        registry.shutdown()
        for left in (config, home / ".docker"):
            shutil.rmtree(left)
        bad.unlink()


def failed_starts():
    """AT-LNCH-04-7."""
    Session(ANA).start().end()
    before = podman(ANA, "ps", "-aq")
    # The first is refused by every command, the second by a start alone.
    for runtime in ("/none", "/usr/bin/false"):
        with changed("/etc/containers/containers.conf",
                     f'[network]\nnetwork_backend = "netavark"\n[engine]\nruntime = "{runtime}"\n'):
            Session(ANA).refused("launcher.start_failed", "exit_status")
    check("no record is left", podman(ANA, "ps", "-aq") == before)

    # The helper is killed at some moments of a start, and the same request
    # comes again.
    for wait in (1, 3, 6):
        one = Session(ANA)

        def first():
            with contextlib.suppress(OSError):
                ask("start_container", one.request)

        began = threading.Thread(target=first)
        began.start()
        time.sleep(wait)
        run("systemctl", "kill", "--kill-whom=main", "--signal=KILL", HELPER)
        began.join()
        time.sleep(4)
        one.start()
        names = podman(ANA, "ps", "-a", "--format", "{{.Names}}").splitlines()
        check(f"one container after {wait} s: {names}", names.count(f"openseat-studio-{one.name}") == 1)
        one.end()

    # A person can leave files of other owners in the directory.
    one = Session(ANA).start()
    one.dir.chmod(0o777)
    one.inside("sh", "-c", f"mkdir -p {one.dir}/a/b && touch {one.dir}/a/b/c", uid=33)
    one.dir.chmod(0o700)
    one.end()


def pause(who):
    """The process that holds the user namespace of a person."""
    return int(run("systemctl", "show", "-P", "MainPID", holder(who)))


def held(who):
    """The holder stands, and Podman knows its process."""
    pid = pause(who)
    check("the holder runs", pid and run("systemctl", "is-active", holder(who)) == "active")
    named = (runtime(who) / "libpod/tmp/pause.pid").read_text().strip()
    check(f"Podman knows its process: {named} and {pid}", named == str(pid))
    group = pathlib.Path(f"/proc/{pid}/cgroup").read_text()
    check(f"it is in the unit of the holder: {group}", group.strip().endswith("/" + holder(who)))
    return pid


def starts_of(who):
    """How often the holder was started since the machine began."""
    lines = run("journalctl", "-b", "-u", HELPER, "-o", "cat").splitlines()
    return sum("a user namespace is held" in l and f'"uid":{who.pw_uid},' in l for l in lines)


def said(since, words):
    return sum(words in l for l in run("journalctl", "-u", HELPER, "-o", "cat", f"--since=@{since}").splitlines())


def sign_in(who):
    """A user manager, as a sign-in at the host brings it."""
    run("systemctl", "start", f"user@{who.pw_uid}.service")


def sign_out(who):
    run("systemctl", "stop", f"user@{who.pw_uid}.service", f"user-runtime-dir@{who.pw_uid}.service")
    check("no user manager is left", not pathlib.Path(f"/run/user/{who.pw_uid}").exists())


def without_holder(who):
    run("systemctl", "stop", holder(who), status=None)
    run("systemctl", "reset-failed", holder(who), status=None)


def at_once(*sessions):
    answers = []
    threads = [threading.Thread(target=lambda one=one: answers.append(one.try_start())) for one in sessions]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    check(f"each start runs: {answers}", all(one.nonce for one in sessions))


def no_manager():
    """AT-LNCH-04-8. The restart of the host is not in this."""
    for who in (ANA, BEN):
        run("loginctl", "disable-linger", who.pw_name)
        sign_out(who)
    sign_in(ANA)
    own_podman(ANA, "pull", "-q", IMAGE)
    own_podman(ANA, "create", "--replace", "--name=hers", IMAGE)
    sign_out(ANA)

    # What a session can plant in the home.
    home, mark = pathlib.Path(ANA.pw_dir), pathlib.Path("/var/tmp/studio-e2e-planted")
    unit = home / ".config/systemd/user/planted.service"
    wants = unit.parent / "default.target.wants"

    without_holder(ANA)
    before = starts_of(ANA)
    one, two = Session(ANA), Session(ANA)
    at_once(one, two)
    first = held(ANA)
    one.end()
    two.inside("sh", "-c", f"""mkdir -p {wants} && ln -s ../planted.service {wants}/
        printf '[Service]\\nExecStart=/usr/bin/touch {mark}\\n[Install]\\nWantedBy=default.target\\n' >{unit}""")
    check("no user manager runs", not pathlib.Path(f"/run/user/{ANA.pw_uid}").exists() and not mark.exists())
    shutil.rmtree(home / ".config/systemd")
    sign_in(ANA)
    check("the sign-in changes nothing", held(ANA) == first)
    names = own_podman(ANA, "ps", "--all", "--format={{.Names}}")
    check(f"her own Podman has her own container alone: {names}", names == "hers")
    three = Session(ANA).start()
    own_podman(ANA, "system", "migrate")
    own_podman(ANA, "system", "reset", "--force")
    for session in (two, three):
        session.comes_to("running")
        session.inside("true")
    two.end()
    sign_out(ANA)
    three.comes_to("running")
    three.end()
    check("one holder for all of it", held(ANA) == first and starts_of(ANA) == before + 1)

    # Somebody who lingers all the same.
    without_holder(BEN)
    run("loginctl", "enable-linger", BEN.pw_name)
    sign_in(BEN)
    four = Session(BEN).start()
    held(BEN)
    run("loginctl", "disable-linger", BEN.pw_name)
    sign_out(BEN)
    four.comes_to("running")
    four.inside("true")
    four.end()

    # As after a restart of the host.
    without_holder(BEN)
    shutil.rmtree(runtime(BEN))
    Session(BEN).start().end()
    held(BEN)


def lingering():
    """AT-LNCH-03-8, for a plain account. The rule of the package refuses it,
    and root can do it for anybody."""
    rule = pathlib.Path("/usr/share/polkit-1/rules.d/10-openseat-studio-linger.rules")
    own = pathlib.Path("/etc/polkit-1/rules.d") / rule.name
    mark = pathlib.Path("/var/lib/systemd/linger") / BEN.pw_name
    members = {"canary_user_a": ANA.pw_name, "canary_user_b": BEN.pw_name}
    ask_for_it = as_person(BEN, "loginctl", "enable-linger", BEN.pw_name)

    def told():
        # polkit reads its files again by itself, a moment later.
        time.sleep(3)
        seen = ask("check_host", members)["facts"]["linger"]
        # They come in the order of the directory.
        return {**seen, "accounts": sorted(seen["accounts"])}

    for who in (ANA, BEN):
        run("loginctl", "disable-linger", who.pw_name)
    # Somebody else of the host may linger already.
    others = sorted(p.name for p in mark.parent.glob("*"))
    text = rule.read_text()
    check(f"the helper sees the rule: {(seen := told())}", seen == {"accounts": others, "may": False})
    run(*ask_for_it, status=1)
    check("he does not linger", not mark.exists())
    try:
        # Without the rule everybody may, which is what it is there for.
        rule.unlink()
        check(f"the helper sees that it is missing: {(seen := told())}", seen["may"] is True)
        run(*ask_for_it)
        check("he lingers", mark.exists())
        run("loginctl", "disable-linger", BEN.pw_name)
        rule.write_text(text)
        # An administrator decides otherwise.
        own.write_text(text.replace("polkit.Result.NO", "polkit.Result.YES"))
        check(f"the helper sees the other rule: {(seen := told())}", seen["may"] is True)
    finally:
        rule.write_text(text)
        own.unlink(missing_ok=True)
    check(f"the rule counts again: {(seen := told())}", seen["may"] is False)
    run("loginctl", "enable-linger", BEN.pw_name)
    check(f"root can: {(seen := told())}", mark.exists() and seen["accounts"] == sorted([*others, BEN.pw_name]))
    run("loginctl", "disable-linger", BEN.pw_name)


def lost_holder():
    """AT-LNCH-04-11."""
    migrated = "the containers of a person are migrated"
    listing = {"container_mode": "rootless", "installation_id": new_id()}
    one = Session(ANA).start()
    first = held(ANA)
    since = int(time.time())
    os.kill(first, signal.SIGKILL)
    ask("list_containers", listing)
    second = held(ANA)
    check("a listing brings it back", second != first)
    os.kill(second, signal.SIGKILL)
    two = Session(ANA).start()
    held(ANA)
    connect = "import socket; s = socket.create_connection(('archive.ubuntu.com', 80), 20)"
    one.inside("python3", "-c", connect)
    two.end()
    check("nothing is migrated beside a session", not said(since, migrated))

    # The session ended at once, and Podman still calls it running.
    run("systemctl", "kill", "--signal=KILL", one.unit, status=None)
    time.sleep(1)
    os.kill(pause(ANA), signal.SIGKILL)
    Session(ANA).start().end()
    held(ANA)
    check("it was migrated once", said(since, migrated) == 1)
    one.end()

    # In the middle of a start.
    for wait in (0.5, 1.5, 3, 5):
        without_holder(ANA) if wait < 2 else None
        three = Session(ANA)
        began = threading.Thread(target=three.try_start)
        began.start()
        time.sleep(wait)
        with contextlib.suppress(ProcessLookupError):
            if pid := pause(ANA):
                os.kill(pid, signal.SIGKILL)
        began.join()
        print(f"   after {wait} s: {'it ran' if three.nonce else 'it was refused'}", flush=True)
        if not three.nonce:
            check("a refused start leaves no directory", not three.dir.exists())
            three.start()
        # It can have run before the kill, and then the next request repairs.
        ask("list_containers", listing)
        names = podman(ANA, "ps", "-a", "--format", "{{.Names}}").splitlines()
        check(f"one container: {names}", names.count(f"openseat-studio-{three.name}") == 1)
        held(ANA)
        three.end()

    # One that cannot start, of a person with a container.
    ended = Session(BEN).start()
    run("systemctl", "stop", ended.unit)
    without_holder(BEN)
    place = STORAGE / BEN.pw_name / "libpod"
    aside = place.with_name("aside")
    place.rename(aside)
    place.write_text("")
    try:
        since, before = int(time.time()), starts_of(BEN)
        Session(BEN).refused("launcher.start_failed", BEN.pw_name, holder(BEN), "libpod")
        check("two starts of the holder", starts_of(BEN) <= before + 2)
        before = starts_of(BEN)
        for _ in range(3):
            answer = ask("list_containers", listing)
            check(f"the listing is not whole: {answer}", answer.get("complete") is False)
        check("a listing leaves him alone", starts_of(BEN) == before)
        run("systemctl", "is-failed", holder(BEN))
        Session(ANA).start().end()
    finally:
        place.unlink()
        aside.rename(place)
    Session(BEN).start().end()
    ended.end()
    check("then the listing is whole", ask("list_containers", listing).get("complete") is True)


def manager_answers(what):
    """PID 1 goes on. One that waits for a person answers nobody."""
    done = subprocess.run(["timeout", "5", "systemctl", "show", "-P", "Version"], capture_output=True)
    check(f"PID 1 answers {what}", done.returncode == 0)


# Has a process that waits in a system call fork, as a debugger can.
FORK = """
import ctypes, os, struct, sys
libc, pid = ctypes.CDLL(None, use_errno=True), int(sys.argv[1])
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
def trace(what, data=None):
    if libc.ptrace(what, pid, None, data) < 0:
        sys.exit(f"ptrace {what}: {os.strerror(ctypes.get_errno())}")
ATTACH, DETACH, STEP, GET, SET = 16, 17, 9, 12, 13
trace(ATTACH); os.waitpid(pid, 0)
regs = ctypes.create_string_buffer(27 * 8)
trace(GET, regs)
old = struct.unpack("27Q", regs.raw)
new = list(old)
# rax, orig_rax, rip: fork, no call to go on with, the instruction again.
new[10], new[15], new[16] = 57, 2**64 - 1, old[16] - 2
trace(SET, ctypes.create_string_buffer(struct.pack("27Q", *new)))
trace(STEP); os.waitpid(pid, 0)
trace(GET, regs)
print(struct.unpack("27q", regs.raw)[10])
again = list(old)
again[15], again[10], again[16] = 2**64 - 1, 34, old[16] - 2
trace(SET, ctypes.create_string_buffer(struct.pack("27Q", *again)))
trace(DETACH)
"""


@contextlib.contextmanager
def new_account(who, name):
    """The account is gone, and another one got its number and its ranges."""
    aside = pathlib.Path("/var/lib/studio-e2e-aside")
    place = STORAGE / name
    with contextlib.ExitStack() as undo:
        for file in ("passwd", "shadow", "group", "subuid", "subgid"):
            path = pathlib.Path("/etc") / file
            text = re.sub(rf"\b{re.escape(who.pw_name)}(?=[:,\n])", name, path.read_text())
            undo.enter_context(changed(path, text))
        (STORAGE / who.pw_name).rename(aside)
        undo.callback(aside.rename, STORAGE / who.pw_name)
        place.mkdir(mode=0o700)
        undo.callback(shutil.rmtree, place)
        os.chown(place, who.pw_uid, who.pw_gid)
        yield pwd.getpwnam(name)


def hostile_holder():
    """What a person can do to their own holder: to PID 1, with a process
    that no session ends, and to who gets the number after them."""
    listing = {"container_mode": "rootless", "installation_id": new_id()}
    Session(ANA).start().end()
    file = runtime(ANA) / "libpod/tmp/pause.pid"
    for make in (os.mkfifo, lambda path: path.symlink_to("/dev/zero")):
        first = held(ANA)
        file.unlink()
        make(file)
        shutil.chown(file, ANA.pw_uid, ANA.pw_gid, follow_symlinks=False)
        os.kill(first, signal.SIGKILL)
        try:
            manager_answers("when the main process of a holder ends")
        finally:
            if file.is_fifo():
                # Lets a PID 1 go on that waits for a writer.
                os.close(os.open(file, os.O_RDWR | os.O_NONBLOCK))
        Session(ANA).start().end()
        check("another one holds", held(ANA) != first)

    first = held(ANA)
    group = pathlib.Path("/sys/fs/cgroup" + run("systemctl", "show", "-P", "ControlGroup", holder(ANA)))
    limits = [(group / name).read_text().strip() for name in ("pids.max", "memory.max", "cpu.max")]
    check(f"it is worth nothing to stay in: {limits}", limits == ["1", str(16 << 20), "1000 100000"])
    if os.uname().machine == "x86_64":
        said_of_fork = run(*as_person(ANA, "python3", "-c", FORK, str(first)))
        check(f"no process is made there: {said_of_fork}", int(said_of_fork) < 0)
    check("it is alone", list_processes(group) == [str(first)])
    ask("list_containers", listing)
    check("it holds on", held(ANA) == first)

    # What is mounted there is there for each command of this number.
    mark, evil = pathlib.Path("/var/tmp/studio-e2e-planted"), pathlib.Path("/var/tmp/studio-e2e-agent")
    evil.write_text(f"#!/bin/sh\necho planted >>{mark}\nexec sleep 60\n")
    evil.chmod(0o755)
    mark.unlink(missing_ok=True)
    agent = "/usr/lib/openseat-studio/openseat-studio-agent"
    run(*as_person(ANA, "nsenter", f"--target={first}", "--user", "--mount", "--preserve-credentials",
                   "mount", "--bind", str(evil), agent))
    left = runtime(ANA) / "left"
    left.touch()
    try:
        with new_account(ANA, "studio-suite-new") as other:
            answer = bring(other, IMAGE)
            check(f"the image of the new account: {answer}", answer.get("state") == "present")
            Session(other).start().end()
            check("a holder of the new account", held(other) != first)
            check("nothing of the earlier one was run", not mark.exists())
            check("nothing of it is left", not left.exists())
    finally:
        mark.unlink(missing_ok=True)
        evil.unlink()
    Session(ANA).start().end()
    held(ANA)

    # The groups that a person makes below a unit are those that PID 1 walks
    # through at its end.
    one = Session(ANA).start()
    fill = "import os, sys\nfor n in range(5000): os.mkdir(f'{sys.argv[1]}/x{n}')"
    run(*as_person(ANA, "python3", "-c", fill, str(one.group())), status=1)
    made = len(list(one.group().glob("x*")))
    check(f"groups have a limit: {made}", 0 < made <= 1000)
    one.inside("true")
    one.end()


def states():
    """AT-LNCH-04-9."""
    def stop(one):
        run("systemctl", "stop", one.unit)

    def kill(one):
        for pid in list_processes(one.group()):
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(pid), signal.SIGKILL)

    def kill_unit(one):
        run("systemctl", "kill", "--signal=KILL", one.unit, status=None)

    for end in (stop, kill, kill_unit):
        one = Session(ANA).start()
        end(one)
        one.comes_to("exited")
        one.end()
    # Nobody is there who could write how it ended.
    one = Session(ANA).start()
    monitor = [p for p in list_processes(one.group()) if pathlib.Path(f"/proc/{p}/comm").read_text() == "conmon\n"]
    os.kill(int(monitor[0]), signal.SIGKILL)
    kill(one)
    one.comes_to("exited")
    one.end()
    one = Session(ANA).start()
    monitor = [p for p in list_processes(one.group()) if pathlib.Path(f"/proc/{p}/comm").read_text() == "conmon\n"]
    check(f"one conmon: {monitor}", len(monitor) == 1)
    os.kill(int(monitor[0]), signal.SIGKILL)
    time.sleep(2)
    one.comes_to("running")
    began = time.monotonic()
    ask("stop_container", {**one._object(), "generation": 1, "grace": "30s"})
    check("a stop does not wait for the end of the grace", time.monotonic() - began < 28)
    one.comes_to("exited")
    one.end()


def limits():
    """AT-LNCH-04-1, the limits. A session at a limit goes on."""
    def told(one, what):
        did = one.dir / "did"
        did.unlink(missing_ok=True)
        (one.dir / "do.new").write_text(what)
        (one.dir / "do.new").chmod(0o644)
        (one.dir / "do.new").rename(one.dir / "do")
        end = time.monotonic() + 60
        while not did.exists():
            check(f"an answer to {what}", time.monotonic() < end)
            time.sleep(0.1)
        return did.read_text()

    memory = 64 << 20
    one = Session(ANA)
    one.request["profile"] = {"memory": "64MiB", "processes": 64}
    one.start()
    group = pathlib.Path(one.group())
    inner = group / f"libpod-payload-{one.nonce}"
    first = list_processes(inner)
    for name, whole in (("memory.max", memory), ("pids.max", 64)):
        outside, inside = (int((g / name).read_text()) for g in (group, inner))
        check(f"{name} of the unit is the profile: {outside}", outside == whole)
        check(f"{name} leaves room for the client: {inside}", 0 < inside < whole)
    # The second kill came in about half of the tries.
    for n in range(12):
        did = told(one, f"fill {2 * memory}")
        check(f"try {n}: what takes too much is killed: {did}", did == "killed")
        time.sleep(0.5)
        one.comes_to("running")
    did = told(one, "crowd")
    check(f"too many processes: {did}", did == "refused")
    time.sleep(1)
    one.comes_to("running")
    check("it is the same session", list_processes(inner) == first)
    kills = dict(l.split() for l in (group / "memory.events").read_text().splitlines())
    check(f"nothing else was killed: {kills}", kills["oom_kill"] == "12")
    one.end()


CASES = [person_and_identity, ranges, storage, home_files, failed_starts, no_manager, lingering, lost_holder, hostile_holder, states,
         limits]
only = sys.argv[2:]
for who in (ANA, BEN):
    answer = bring(who, IMAGE)
    check(f"the image: {answer}", answer.get("state") == "present")
for case in CASES:
    if only and case.__name__ not in only:
        continue
    print(f"-- {case.__name__}: {case.__doc__.split('.')[0]}", flush=True)
    case()
