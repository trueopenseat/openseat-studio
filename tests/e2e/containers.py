#!/usr/bin/env python3
"""What the operator, the home and the kernel can do to a session in a
container, over the installed root helper. `containers.sh` prepares the host
and starts this as root; the server is played by this program.
AT-LNCH-04-1 to -04-4 and -04-6 to -04-11, AT-IDEN-05-1 to -05-3.
Then what one person can do to their own Podman and control groups, and what
that must not do to anybody else."""

import contextlib
import hashlib
import http.server
import json
import os
import pathlib
import pwd
import re
import shutil
import signal
import socket
import stat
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
        self.installation = new_id()
        self.nonce = None
        self.request = {
            "session_id": self.id, "generation": 1, "object_name": self.name, "user_name": who.pw_name,
            "container_mode": "rootless", "image": IMAGE, "profile": {}, "needs_shell": True,
            "network": "default", "start_mark": os.urandom(16).hex(),
            "labels": {"installation_id": self.installation, "session_id": self.id, "generation": 1},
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
            seen = one.inside("sh", "-c", "tr '\\0' '\\n' </proc/1/environ | grep -E '^(OPENSEAT_STUDIO_)?HOME=' | sort; ls /run/secrets | wc -l")
            check(f"the session: {seen}", seen.splitlines() == [f"HOME={home}", f"OPENSEAT_STUDIO_HOME={home}", "0"])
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
        os.chown(file, ANA.pw_uid, ANA.pw_gid, follow_symlinks=False)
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
    # The earlier account has a session still, of which root knows whose it is.
    one = Session(ANA).start()
    check("it is in the namespace of the holder", held(ANA) == first)
    try:
        with new_account(ANA, "studio-suite-new") as other:
            Session(other).refused("launcher.start_failed", "earlier account")
            answer = ask("delete_container", {**one._object(), "generation": 1})
            check(f"her session is removed: {answer}", not code_of(answer) and one.status()["status"] == {"variant": "Absent"})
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
    # Nobody could ask the Podman of an account that was gone.
    podman(ANA, "rm", "--force", one.nonce)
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


OWNERS = pathlib.Path("/var/lib/openseat-studio-helper/containers")


def code_as(who, text, *args, **more):
    """A program of the person that goes on, for example to hold a lock."""
    return subprocess.Popen(as_person(who, "python3", "-I", "-c", text, *args), stdout=subprocess.PIPE, text=True, **more)


@contextlib.contextmanager
def without_podman(who, how):
    """The Podman of a person that knows nothing, fails, or never answers. The
    person does all of it."""
    storage = STORAGE / who.pw_name
    known = [storage / name for name in ("libpod", "db.sql", "overlay-containers") if (storage / name).exists()]
    lists = storage / "overlay-containers"
    held = None
    moved = []
    if how == "empty":
        for file in known:
            run(*as_person(who, "mv", file, f"{file}.away"))
            moved.append(file)
    elif how == "broken":
        run(*as_person(who, "mv", lists, f"{lists}.away"))
        run(*as_person(who, "mkdir", lists))
        run(*as_person(who, "sh", "-c", 'echo x >"$0/containers.json"; echo x >"$0/volatile-containers.json"', lists))
        moved.append(lists)
    else:
        held = code_as(who, "import fcntl, sys, time\n"
                            "held = [open(name, 'r+') for name in sys.argv[1:]]\n"
                            "for one in held: fcntl.lockf(one, fcntl.LOCK_EX)\n"
                            "print('held', flush=True); time.sleep(600)",
                       f"{lists}/containers.lock", f"{storage}/storage.lock")
        check("the locks are held", held.stdout.readline() == "held\n")
    try:
        yield
    finally:
        if held:
            held.kill()
            held.wait()
        for file in moved:
            shutil.rmtree(file, ignore_errors=True) if file.is_dir() else file.unlink(missing_ok=True)
            pathlib.Path(f"{file}.away").rename(file)


@contextlib.contextmanager
def mount_of(who, place):
    """A file system that the person serves, over a directory of theirs. It
    answers nobody else, and never says why."""
    served = """
import ctypes, os, socket, struct, subprocess, sys
one, other = socket.socketpair()
done = subprocess.Popen(["fusermount3", "-o", "rootmode=40000,fsname=x", "--", sys.argv[1]] if False else
    ["fusermount3", "-o", "fsname=x,nonempty", "--", sys.argv[1]], pass_fds=[other.fileno()],
    env={"_FUSE_COMMFD": str(other.fileno()), "PATH": "/usr/bin"})
_, fds, _, _ = socket.recv_fds(one, 16, 1)
done.wait()
fuse = fds[0]
ask = os.read(fuse, 1 << 20)
unique = struct.unpack_from("=IIQ", ask)[2]
body = struct.pack("=IIIIHHI", 7, 19, 0, 0, 0, 0, 4096)
os.write(fuse, struct.pack("=IiQ", 16 + len(body), 0, unique) + body)
print("mounted", flush=True)
sys.stdin.read()
"""
    program = code_as(who, served, str(place), stdin=subprocess.PIPE)
    check("it is mounted", program.stdout.readline() == "mounted\n")
    try:
        yield program
    finally:
        run("umount", "--lazy", place)
        program.kill()
        program.wait()


def listed(session):
    return ask("list_containers", {"container_mode": "rootless", "installation_id": session.installation})


def move_out(one):
    """The person takes every process of the container out of its group, and
    makes groups that look like those of other containers."""
    group = one.group()
    decoys = [group / f"libpod-payload-{os.urandom(32).hex()}" for _ in range(20)]
    run(*as_person(one.who, "mkdir", group / "x", group / ("libpod-payload-" + "z" * 64), *decoys))
    payload = group / f"libpod-payload-{one.nonce}"
    for pid in list_processes(payload):
        run(*as_person(one.who, "sh", "-c", 'echo "$0" >"$1/cgroup.procs"', pid, group / "x"))
    check("the group of the container is empty", not list_processes(payload))
    return list_processes(group)


def moved_processes():
    """Files and groups of a person never prove that something is gone."""
    for how in ("empty", "broken"):
        for op in ("stop_container", "delete_container"):
            one = Session(ANA).start()
            processes = move_out(one)
            check("something runs", processes)
            with without_podman(ANA, how):
                answer = one.status()
                check(f"it runs: {answer}", answer["status"]["variant"] == "Running")
                answer = ask(op, {**one._object(), "generation": 1, "grace": "1s"} if op == "stop_container"
                             else {**one._object(), "generation": 1})
                left = [p for p in processes if pathlib.Path(f"/proc/{p}").exists()]
                check(f"{op} with a {how} storage leaves {left}: {answer}", not left)
            if op == "delete_container" and how == "empty":
                # The person hid the record. When it is back it is a container of theirs and no session.
                check(f"it was removed: {answer}", not code_of(answer) and not one.dir.exists())
                check(f"it is absent: {one.status()}", one.status()["status"] == {"variant": "Absent"})
                podman(ANA, "rm", "--force", one.nonce)
            one.end()
    # A unit of ours without a word of root about it, as from an old helper.
    one = Session(ANA).start()
    (OWNERS / f"{one.name}.json").unlink()
    processes = move_out(one)
    answer = one.status()
    check(f"it runs: {answer}", answer["status"]["variant"] == "Running")
    seen = listed(one)
    check(f"a listing finds it: {seen}", seen["complete"] and (OWNERS / f"{one.name}.json").exists())
    one.end()
    check("nothing runs", not [p for p in processes if pathlib.Path(f"/proc/{p}").exists()])


def one_person_alone():
    """What one person breaks is broken for them alone."""
    def others_go_on(what):
        two = Session(BEN).start()
        seen = listed(two)
        check(f"{what}, the listing has {[o['ref']['name'] for o in seen['objects']]}: {seen}",
              [o["ref"]["nonce"] for o in seen["objects"]] == [two.nonce])
        check(f"{what}, it is incomplete for him: {seen}",
              not seen["complete"] and seen["incomplete_for"] == [ANA.pw_name])
        began = time.monotonic()
        ask("stop_container", {**two._object(), "generation": 1, "grace": "1s"})
        two.comes_to("exited")
        two.end()
        answer = two.status()
        check(f"{what}, a removal is known: {answer}", answer["status"] == {"variant": "Absent"})
        check(f"{what}, nobody waits", time.monotonic() - began < 20)

    one = Session(ANA).start()
    ended = Session(ANA).start()
    run("systemctl", "stop", ended.unit)
    for how in ("broken", "locked"):
        with without_podman(ANA, how):
            others_go_on(how)
            seen = {o["ref"]["nonce"]: o["status"]["variant"] for o in listed(one)["objects"]}
            check(f"what runs is known: {seen}", seen == {one.nonce: "Running"})
            seen = {o["ref"]["nonce"]: o["status"]["variant"] for o in listed(ended)["objects"]}
            check(f"what ended is not: {seen}", seen == {ended.nonce: "Unknown"})
            answer = ended.status()
            check(f"nor by itself: {answer}", answer["status"]["variant"] == "Unknown")
            answer = ask("delete_container", {**ended._object(), "generation": 1})
            check(f"its removal fails: {answer}", code_of(answer) == "launcher.stop_failed")
            # The helper knows whose it is after it began again.
            run("systemctl", "restart", "openseat-studio-helper.service")
            answer = ended.status()
            check(f"nor after a restart: {answer}", answer["status"]["variant"] == "Unknown")
    ended.end()
    one.end()
    one = Session(ANA).start()
    run("systemctl", "stop", one.unit)
    run("systemctl", "stop", holder(ANA))
    with mount_of(ANA, STORAGE / ANA.pw_name) as program:
        others_go_on("mounted")
        Session(ANA).refused("launcher.start_failed", "FUSE")
        program.kill()
        program.wait()
        others_go_on("mounted by nobody")
    # The account is gone, and its files stay.
    accounts = pathlib.Path("/etc/passwd")
    before = accounts.read_text()
    changed_name = before.replace(f"{ANA.pw_name}:", f"{ANA.pw_name}-away:", 1)
    accounts.write_text(changed_name)
    try:
        others_go_on("without an account")
        answer = one.status()
        check(f"nobody can say: {answer}", answer["status"]["variant"] == "Unknown")
    finally:
        accounts.write_text(before)
    one.end()
    check("the listing is whole again", listed(one).get("complete") is True)


def forged_record():
    """A container in the storage of somebody else is nobody's object."""
    one = Session(ANA).start()
    labels = json.loads(podman(ANA, "inspect", "-f", "{{json .Config.Labels}}", one.nonce))
    more = [f"--label={name}={value}" for name, value in labels.items()]
    his = Session(BEN).start()
    podman(BEN, "create", f"--name=openseat-studio-{one.name}", *more, IMAGE, "true")
    forged = podman(BEN, "ps", "-aq", "--no-trunc", "--filter", f"name={one.name}")
    # The same id, as the person can write it into their own files.
    storage = STORAGE / BEN.pw_name
    lists = [f for f in (storage / "overlay-containers").glob("*containers.json") if forged in f.read_text()]
    database = [f for f in (storage / "db.sql", storage / "libpod/bolt_state.db") if f.exists()]
    kept = {file: file.read_bytes() for file in [*lists, *database]}
    for file in kept:
        file.write_bytes(kept[file].replace(forged.encode(), one.nonce.encode()))
    (storage / "overlay-containers" / forged).rename(storage / "overlay-containers" / one.nonce)
    print("   his Podman calls it", podman(BEN, "ps", "-a", "--no-trunc", "--format", "{{.ID}} {{.Names}}", status=None), flush=True)
    try:
        run("systemctl", "stop", one.unit)
        run("systemctl", "reset-failed", one.unit, status=None)
        seen = listed(one)
        check(f"it is listed once: {seen}", [o["ref"]["nonce"] for o in seen["objects"]] == [one.nonce])
        one.comes_to("exited")
        one.end()
        answer = one.status()
        check(f"it is gone: {answer}", answer["status"] == {"variant": "Absent"})
        answer = ask("container_logs", {**one._object(), "tail": 10})
        check(f"it has no log: {answer}", answer["lines"] == [])
        seen = listed(one)
        check(f"it is only counted: {seen}", not seen["objects"] and seen["foreign"] >= 1)
    finally:
        (storage / "overlay-containers" / one.nonce).rename(storage / "overlay-containers" / forged)
        for file, content in kept.items():
            file.write_bytes(content)
        podman(BEN, "rm", "--force", forged)
    his.end()
    check("the record of root is gone", not (OWNERS / f"{one.name}.json").exists())


def layers_behind_a_link():
    """Root follows no link in a storage."""
    Session(ANA).start().end()
    storage = STORAGE / ANA.pw_name
    secret = pathlib.Path("/root/studio-suite-secret")
    (secret / "nobody-knows-this" / "diff").mkdir(parents=True)
    # It is a link from the moment in which Podman has answered.
    swap = code_as(ANA, """
import ctypes, glob, os, sys, time
os.chdir(sys.argv[1])
os.symlink("/root/studio-suite-secret", "link")
exchange = lambda: ctypes.CDLL(None).renameat2(-100, b"link", -100, b"overlay", 2)
def asks():
    for file in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            if b"\\0info\\0--format" in open(file, "rb").read(): return True
        except OSError: pass
print("ready", flush=True)
while True:
    while not asks(): time.sleep(.002)
    while asks(): pass
    exchange(); time.sleep(1); exchange()
""", storage)
    swap.stdout.readline()
    said = []
    try:
        for _ in range(4):
            one = Session(ANA)
            said.append(json.dumps(one.try_start()))
            if one.nonce:
                ask("delete_container", {**one._object(), "generation": 1})
    finally:
        swap.kill()
        swap.wait()
        link = storage / "link"
        if not link.is_symlink():
            aside = storage / "overlay"
            check("the layers are found again", aside.is_symlink())
            aside.unlink()
            link.rename(aside)
        else:
            link.unlink()
        shutil.rmtree(secret)
    print("   refused by the link:", sum("is a link" in s for s in said), "of", len(said), flush=True)
    check("a link is refused", any("is a link" in s for s in said))
    check(f"nothing is told of what is behind it: {said}", not any("nobody-knows-this" in s for s in said))
    Session(ANA).start().end()


def large_labels():
    """An image can say as much as it likes."""
    Session(ANA).start().end()
    storage = STORAGE / ANA.pw_name
    where = storage / "big"
    podman(ANA, "save", "--format=docker-dir", "-o", where, IMAGE)
    manifest = json.loads((where / "manifest.json").read_text())
    config = where / manifest["config"]["digest"].split(":")[1]
    about = json.loads(config.read_text())
    about["config"]["Labels"] = {"big": "<" * 300_000}
    text = json.dumps(about).encode()
    digest = hashlib.sha256(text).hexdigest()
    config.unlink()
    (where / digest).write_bytes(text)
    manifest["config"] |= {"digest": f"sha256:{digest}", "size": len(text)}
    (where / "manifest.json").write_text(json.dumps(manifest))
    image = IMAGE.rpartition(":")[0] + ":big"
    podman(ANA, "push", "--tls-verify=false", f"dir:{where}", f"docker://{image}", status=None)
    run(*as_person(ANA, "true"))
    skopeo = podman(ANA, "pull", f"dir:{where}")
    podman(ANA, "tag", skopeo, image)
    podman(ANA, "push", "--tls-verify=false", image)
    podman(ANA, "rmi", "--force", skopeo)
    shutil.rmtree(where)
    check(f"the image: {bring(ANA, image)}", True)
    one = Session(ANA)
    one.request["image"] = image
    one.start()
    seen = listed(one)
    check(f"it is listed: {str(seen)[:400]}", seen["complete"] and len(seen["objects"]) == 1)
    one.end()
    # A start that fails after its container was made clears it away.
    two = Session(ANA)
    two.request["image"] = image
    began = threading.Thread(target=two.try_start)
    began.start()
    while began.is_alive():
        # Beside a question, which makes the server of all threads.
        with AS_SERVER:
            if any(two.name in f.read_text() for f in (storage / "overlay-containers").glob("*containers.json")):
                break
        time.sleep(0.02)
    run("systemctl", "kill", "--signal=KILL", two.unit, status=None)
    began.join()
    print("   the start", "went well" if two.nonce else "failed with a container", flush=True)
    if not two.nonce:
        left = podman(ANA, "ps", "-a", "--format", "{{.Names}}").split()
        check(f"no container is left: {left}", f"openseat-studio-{two.name}" not in left)
        check("nobody waits for it", not (OWNERS / f"{two.name}.json").exists())
    else:
        two.end()
    podman(ANA, "rmi", "--force", image)


def long_log():
    """A log is read to its end, whatever output it was written to."""
    one = Session(ANA).start()
    write = ("import os\n"
             "for n in range(6000): os.write({fd}, (f'{name} {{n:05}} ' + 'x' * 200 + '\\n').encode())")
    log = pathlib.Path(podman(ANA, "inspect", "-f", "{{.HostConfig.LogConfig.Path}}", one.nonce))
    lines = []
    for n in range(6000):
        for name in ("stdout", "stderr"):
            at = f"2026-01-02T03:04:{n // 1000:02}.{n % 1000:03}{0 if name == 'stdout' else 1:06}+00:00"
            lines.append(f"{at} {name} F {name} {n:05} {'x' * 200}\n")
    before = log.read_text()
    log.write_text("".join(lines) + before)
    text, cursor, began = [], None, time.monotonic()
    while True:
        answer = ask("container_logs", {**one._object(), **({"cursor": cursor} if cursor else {})})
        check(f"a page: {str(answer)[:300]}", not code_of(answer))
        if not answer["lines"]:
            break
        text += [line["text"] for line in answer["lines"]]
        cursor = answer["cursor"]
    ours = [t for t in text if t.endswith("x" * 200)]
    wanted = [f"{name} {n:05} {'x' * 200}" for n in range(6000) for name in ("stdout", "stderr")]
    check(f"every line once and in order: {len(ours)} of {len(wanted)}", ours == wanted)
    print(f"   read in {time.monotonic() - began:.0f} s", flush=True)
    one.end()


def many_questions():
    """One person never has all places of the helper."""
    one = Session(ANA).start()
    ended = Session(ANA).start()
    run("systemctl", "stop", ended.unit)
    with without_podman(ANA, "locked"):
        end = time.monotonic() + 25
        codes = []

        def flood():
            while time.monotonic() < end:
                with contextlib.suppress(OSError, ConnectionError):
                    codes.append(code_of(ask("container_logs", {**one._object(), "tail": 10})))
                # It is the places that are tried, and not the processor.
                time.sleep(0.1)

        threads = [threading.Thread(target=flood) for _ in range(40)]
        for thread in threads:
            thread.start()
        time.sleep(3)
        began = time.monotonic()
        two = Session(BEN).start()
        two.end()
        took = time.monotonic() - began
        answer = ask("stop_container", {**one._object(), "generation": 1, "grace": "1s"})
        check(f"her own session is stopped: {answer}", not code_of(answer))
        for thread in threads:
            thread.join()
        print(f"   {len(codes)} questions; a start and a removal of him took {took:.1f} s", flush=True)
        check("he does not wait", took < 15)
        check(f"what is too much is refused: {set(codes)}", "launcher.unavailable" in codes)
    ended.end()
    one.end()


def broken_pull():
    """What a pull leaves that is killed goes."""
    Session(ANA).start().end()
    data = STORAGE / ANA.pw_name / "openseat-studio-podman"
    big = os.urandom(8 << 20)

    class Slow(http.server.BaseHTTPRequestHandler):
        """A registry whose layer has no end."""
        def do_GET(self):
            layer, config = "sha256:" + "0" * 64, b'{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}'
            named = "sha256:" + hashlib.sha256(config).hexdigest()
            manifest = json.dumps({
                "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": named, "size": len(config)},
                "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer, "size": 1 << 40}],
            }).encode()
            endless = self.path.endswith(layer)
            body = big if endless else config if self.path.endswith(named) else manifest if "manifests" in self.path else b"{}"
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.oci.image.manifest.v1+json" if body is manifest else "application/octet-stream")
            self.send_header("Content-Length", str(1 << 40 if endless else len(body)))
            self.end_headers()
            with contextlib.suppress(OSError):
                if self.command == "GET":
                    self.wfile.write(body)
                while endless:
                    time.sleep(0.2)
                    self.wfile.write(big[:1 << 16])

        do_HEAD = do_GET

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    address = f"127.0.0.1:{server.server_port}"
    registries = pathlib.Path("/etc/containers/registries.conf")

    def size():
        found = 0
        for file in data.rglob("*"):
            # Another program clears away here.
            with contextlib.suppress(FileNotFoundError):
                seen = file.lstat()
                found += seen.st_size if stat.S_ISREG(seen.st_mode) else 0
        return found

    with changed(registries, registries.read_text() + f'[[registry]]\nlocation = "{address}"\ninsecure = true\n'):
        before = size()
        for _ in range(2):
            members = {"container_mode": "rootless", "user_name": ANA.pw_name, "image": f"{address}/slow:1"}
            answer = ask("pull_image", members)
            check(f"a pull began: {answer}", answer.get("state") == "pulling")
            # One that failed stays, of an earlier run too.
            jobs = run("systemctl", "list-units", "--plain", "--no-legend", "--state=activating,active",
                       f"openseat-studio-j-pull-{ANA.pw_uid}-*").split()
            check("a job runs", jobs)
            group = pathlib.Path("/sys/fs/cgroup" + run("systemctl", "show", "-P", "ControlGroup", jobs[0]))
            most = (group / "cgroup.max.descendants").read_text().strip()
            check(f"the groups below it have a limit: {most}", most == "1000")
            end = time.monotonic() + 30
            while size() < before + (4 << 20):
                check(f"it writes: {size()}", time.monotonic() < end)
                time.sleep(0.2)
            run("systemctl", "kill", "--signal=KILL", jobs[0], status=None)
            time.sleep(2)
            check(f"nothing is left: {size()} and {before} before", size() <= before + (1 << 20))
            answer = ask("pull_image", members)
            check(f"it failed: {answer}", answer.get("state") == "failed")
            # The next one takes a while to clear away what an earlier one left.
            left = data / f"pull-{jobs[0].removesuffix('.service').rpartition('-')[2]}"
            fill = "import os, sys\nos.mkdir(sys.argv[1])\nfor n in range(200_000): os.mknod(f'{sys.argv[1]}/{n}')"
            run(*as_person(ANA, "python3", "-c", fill, left))
        run(*as_person(ANA, "rm", "-rf", left))
    server.shutdown()


CASES = [person_and_identity, ranges, storage, home_files, failed_starts, no_manager, lingering, lost_holder, hostile_holder,
         states, limits, moved_processes, one_person_alone, forged_record, layers_behind_a_link, large_labels, long_log,
         many_questions, broken_pull]
only = sys.argv[2:]
for who in (ANA, BEN):
    answer = bring(who, IMAGE)
    check(f"the image: {answer}", answer.get("state") == "present")
for case in CASES:
    if only and case.__name__ not in only:
        continue
    print(f"-- {case.__name__}: {case.__doc__.split('.')[0]}", flush=True)
    case()
