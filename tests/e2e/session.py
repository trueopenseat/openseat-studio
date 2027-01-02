#!/usr/bin/env python3
"""The way of two persons through an installed Studio, over real connections.
`session.sh` prepares the host and starts this as root, because the restarts
in between and the looks at the units need it."""

import base64
import contextlib
import html
import http.client
import json
import os
import pathlib
import re
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import time
import urllib.parse

HOST, CONTENT = "studio.example.com", "content.example.org"
# In a cluster the way is another: tests/e2e/kubernetes/studio.py.
ADDRESS = os.environ.get("STUDIO_ADDRESS", "127.0.0.1")
PORT = int(os.environ.get("STUDIO_PORT", "8490"))
# What a browser writes: the port of HTTPS is left out.
AT_PORT = "" if PORT == 443 else f":{PORT}"
ORIGIN = f"https://{HOST}{AT_PORT}"
TRUST = ssl.create_default_context(cafile=sys.argv[1] if sys.argv[1:] else None)
PASSWORD = "four ordinary words here"
SERVER, HELPER = "openseat-studio.service", "openseat-studio-helper.service"
CONTAINERS = os.environ["KIND"] == "container"
DATABASE = "file:/var/lib/openseat-studio/studio.db"


def step(name):
    print(f"-- {name}", flush=True)


def check(what, holds):
    if not holds:
        raise SystemExit(f"FAILED: {what}")


def until(what, ready, seconds=2400 if CONTAINERS else 180):
    end = time.monotonic() + seconds
    while True:
        found = ready()
        if found:
            return found
        check(f"it did not happen in {seconds} s: {what}", time.monotonic() < end)
        time.sleep(0.5)


def show(unit, *names):
    asked = [part for name in names for part in ("-p", name)]
    found = subprocess.run(["systemctl", "show", *asked, unit], capture_output=True, text=True, check=True)
    values = dict(line.split("=", 1) for line in found.stdout.splitlines())
    return [values[name] for name in names]


def events(kind, subject):
    # Python closes it late by itself, and a restore refuses a store that is open.
    with contextlib.closing(sqlite3.connect(f"{DATABASE}?mode=ro", uri=True)) as store:
        rows = store.execute(
            "SELECT outcome FROM audit_events WHERE kind = ? AND subject_id = ?", (kind, subject)
        )
        return [row[0] for row in rows]


class Secure(http.client.HTTPSConnection):
    """Every name leads to this host, and the certificate has to fit it."""

    def connect(self):
        plain = socket.create_connection((ADDRESS, PORT), 60)
        self.sock = TRUST.wrap_socket(plain, server_hostname=self.host)


class WebSocket:
    def __init__(self, browser, host, path, protocol=None):
        plain = socket.create_connection((ADDRESS, PORT), 60)
        self.stream = TRUST.wrap_socket(plain, server_hostname=host)
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}{AT_PORT}",
            f"Origin: https://{host}{AT_PORT}",
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Sec-WebSocket-Version: 13",
            "Sec-WebSocket-Key: " + base64.b64encode(os.urandom(16)).decode(),
        ]
        lines += [f"Sec-WebSocket-Protocol: {protocol}"] if protocol else []
        lines += [f"Cookie: {c}"] if (c := browser.cookies(host)) else []
        self.stream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        self.rest = b""
        while b"\r\n\r\n" not in self.rest:
            part = self.stream.recv(4096)
            if not part:
                break
            self.rest += part
        head, _, self.rest = self.rest.partition(b"\r\n\r\n")
        self.status = int(head.split(b" ")[1]) if head else 0

    def send(self, data, kind=2):
        mask = os.urandom(4)
        size = len(data)
        head = bytes([0x80 | kind])
        head += bytes([0x80 | size]) if size < 126 else bytes([0xFE]) + struct.pack(">H", size)
        self.stream.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _take(self, size):
        while len(self.rest) < size:
            part = self.stream.recv(65536)
            if not part:
                raise EOFError
            self.rest += part
        taken, self.rest = self.rest[:size], self.rest[size:]
        return taken

    def receive(self):
        """The next message that is not of the protocol itself."""
        whole = b""
        while True:
            first, size = self._take(2)
            if size == 126:
                size = struct.unpack(">H", self._take(2))[0]
            elif size == 127:
                size = struct.unpack(">Q", self._take(8))[0]
            data = self._take(size)
            kind = first & 0x0F
            if kind == 8:
                raise EOFError
            if kind == 9:
                self.send(data, 10)
            elif kind in (0, 1, 2):
                whole += data
                if first & 0x80:
                    return whole

    def closed(self, seconds):
        """Whether the other side ends the connection in this time."""
        self.stream.settimeout(seconds)
        try:
            while True:
                self.receive()
        except TimeoutError:
            return False
        except (EOFError, OSError):
            return True


class Browser:
    def __init__(self):
        self.jar = {}

    def cookies(self, host):
        return "; ".join(f"{n}={v}" for (h, n), v in self.jar.items() if h == host)

    def ask(self, method, address, body=None, form=None, origin=ORIGIN):
        """One request and its answer, without following it."""
        to = urllib.parse.urlsplit(urllib.parse.urljoin(ORIGIN, address))
        check(f"an address of the Studio: {address}", to.scheme == "https" and (to.port or 443) == PORT)
        headers = {"Host": to.netloc}
        if cookies := self.cookies(to.hostname):
            headers["Cookie"] = cookies
        if method != "GET":
            headers["Origin"] = origin
        if body is not None:
            body = json.dumps(body)
            headers["Content-Type"] = "application/json"
        elif form is not None:
            body = urllib.parse.urlencode(form)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif not to.path.startswith("/api/"):
            headers |= {"Accept": "text/html", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
        connection = Secure(to.hostname, PORT)
        path = to.path + (f"?{to.query}" if to.query else "")
        connection.request(method, path or "/", body, headers)
        answer = connection.getresponse()
        answer.text = answer.read().decode("utf-8", "replace")
        for line in answer.headers.get_all("Set-Cookie", []):
            name, value = line.split(";")[0].split("=", 1)
            check(f"a cookie for HTTPS alone: {name}", "Secure" in line and "Domain" not in line)
            self.jar[(to.hostname, name)] = value
            if "Max-Age=0" in line:
                del self.jar[(to.hostname, name)]
        connection.close()
        return answer

    def go(self, address):
        """Follows an address as a page. Gives the last address and answer."""
        for _ in range(12):
            address = urllib.parse.urljoin(ORIGIN, address)
            answer = self.ask("GET", address)
            to = answer.headers.get("Location")
            if answer.status not in (302, 303, 307) or not to:
                return address, answer
            address = urllib.parse.urljoin(address, to)
        raise SystemExit("FAILED: the browser goes round in circles")

    def api(self, method, path, status, body=None):
        answer = self.ask(method, path, body)
        check(f"{method} {path} answers {answer.status} and not {status}: {answer.text}", answer.status == status)
        return json.loads(answer.text) if answer.text else None

    def sign_in(self, name, once):
        way = "/auth/sign-in"
        wrong = self.ask("POST", way, form={"method": "local", "name": name, "password": "wrong"})
        check("a wrong password is refused", wrong.status in (401, 403, 422) and not self.jar)
        first = self.ask("POST", way, form={"method": "local", "name": name, "password": once})
        check(f"the password that works once: {first.status}", first.status == 200)
        new = {"method": "local", "new_password": PASSWORD, "again": PASSWORD}
        done = self.ask("POST", way, form=new)
        check(f"the new password: {done.status}", done.status == 303)
        check("the page of the sessions", self.ask("GET", "/").status == 200)


class Session:
    def __init__(self, browser, kind, preset="standard", backend=None, profile="small"):
        self.browser = browser
        body = {
            "session_type": kind,
            "environment": {"kind": "preset", "name": preset},
            "resource_profile": profile,
        }
        if backend:
            body["backend"] = backend

        def begins():
            answer = browser.ask("POST", "/api/v1/sessions", body)
            found = json.loads(answer.text)
            # The answer while the Studio still asks a product for its version.
            waits = answer.status == 503 and found.get("details", {}).get("undecided")
            check(f"the start answers {answer.status}: {answer.text}", answer.status == 202 or waits)
            return None if waits else found

        began = until(f"the start of {kind}", begins)
        self.id, self.handle = began["id"], began["handle"]
        self.path = f"/api/v1/sessions/{self.id}"
        self.host = f"{self.handle}.{CONTENT}"
        self.generation = 1
        self.comes_to("running")

    @property
    def unit(self):
        letter = "c" if CONTAINERS else "s"
        return f"openseat-studio-{letter}-{self.handle}-g{self.generation}.service"

    @property
    def dir(self):
        return pathlib.Path(f"/run/openseat-studio/s/{self.handle}-g{self.generation}")

    def seen(self):
        return self.browser.api("GET", self.path, 200)

    def comes_to(self, state):
        def there():
            seen = self.seen()
            if seen["state"] == "failed":
                said = self.browser.api("GET", f"{self.path}/logs?source=runtime", 200)["lines"]
                if said and said[-1]["text"].endswith("error timed out"):
                    self.browser.api("DELETE", self.path, 204)
                    raise TooSlow
                raise SystemExit(f"FAILED: the session failed: {json.dumps(seen)} {json.dumps(said)}")
            return seen["state"] == state

        until(f"{self.handle} is {state}", there)

    def open(self):
        """As the button of the page does it: through the host of the Studio."""
        url = self.browser.api("POST", f"{self.path}/open", 200)["url"]
        address, answer = self.browser.go(url)
        check(f"the way ends at {address}", urllib.parse.urlsplit(address).hostname == self.host)
        check(f"the product answers: {answer.status}", answer.status == 200)
        return answer.text

    def linked(self):
        """Whether its agent has dialled in and the product can be reached."""
        answer = self.browser.ask("GET", f"https://{self.host}:{PORT}/")
        check(f"the way to the product: {answer.status}", answer.status in (200, 302, 503))
        return answer.status != 503

    def main(self):
        return show(self.unit, "MainPID", "InvocationID", "ActiveState")

    def processes(self):
        group = pathlib.Path("/sys/fs/cgroup" + show(self.unit, "ControlGroup")[0])
        return [int(p) for f in group.rglob("cgroup.procs") for p in f.read_text().split()]

    def listeners(self):
        """The TCP and abstract listeners of the processes of the unit."""
        mine = set()
        for pid in self.processes():
            try:
                for fd in os.scandir(f"/proc/{pid}/fd"):
                    if found := re.match(r"socket:\[(\d+)\]", os.readlink(fd.path)):
                        mine.add(found[1])
            except FileNotFoundError:
                pass
        check("the processes have sockets", mine)
        # A container has a network of its own beside that of the host.
        networks = {}
        for pid in self.processes():
            try:
                networks[os.readlink(f"/proc/{pid}/ns/net")] = pid
            except FileNotFoundError:
                pass
        check(f"its networks: {networks}", len(networks) == (2 if CONTAINERS else 1))
        found = []
        for pid in networks.values():
            for table in ("tcp", "tcp6"):
                for line in pathlib.Path(f"/proc/{pid}/net/{table}").read_text().splitlines()[1:]:
                    parts = line.split()
                    if parts[3] == "0A" and parts[9] in mine:
                        found.append(f"{table} {parts[1]}")
            for line in pathlib.Path(f"/proc/{pid}/net/unix").read_text().splitlines()[1:]:
                parts = line.split()
                if len(parts) > 7 and parts[7].startswith("@") and parts[6] in mine:
                    found.append(parts[7])
        return found


class Terminal(WebSocket):
    """What the page of ttyd does."""

    count = 0

    def __init__(self, session):
        super().__init__(session.browser, session.host, "/ws", "tty")
        check(f"the socket of the terminal: {self.status}", self.status == 101)
        self.send(json.dumps({"AuthToken": "", "columns": 200, "rows": 50}).encode())
        # What is typed before the first output can be lost.
        while not self.receive().startswith(b"0"):
            pass

    def run(self, command):
        """Types a command and gives what it prints."""
        # tmux shows a new connection what the last one saw.
        Terminal.count += 1
        # The echo of the line has the variable and not its value.
        self.send(f"0clear; n={self.count}; {command}; echo \"<end $n>\"\r".encode())
        seen, end = "", f"<end {self.count}>"
        self.stream.settimeout(120)
        while end not in seen:
            message = self.receive()
            if message.startswith(b"0"):
                seen += message[1:].decode("utf-8", "replace")
        seen = re.sub(r"\x1b(\[[0-9;?>=]*[a-zA-Z]|\][^\x07]*\x07|[()][A-Z0-9]|[=>78])", "", seen)
        return seen


class TooSlow(Exception):
    """The machine is too slow for the editor and not at fault otherwise."""


def start_editor(browser):
    """Starts an editor. It gives its own second process ten seconds, which
    an emulated machine does not always keep; that alone is tried again."""
    for _ in range(4):
        try:
            return Session(browser, "code-server")
        except TooSlow:
            print("   the editor gave up its own start after ten seconds; once more", flush=True)
    raise SystemExit("FAILED: the machine is too slow for the editor")


def editor(session):
    """Opens the editor and the connection that its page makes, and speaks
    the first words of it, so that the editor behind it has to answer."""
    page = session.open()
    check("the page of the editor", "workbench" in page)
    base = re.search(r"(?:stable|oss)-[0-9a-f]{8,}", page)
    check("the page names its files", base)
    query = f"reconnectionToken={os.urandom(16).hex()}&reconnection=false&skipWebSocketFrames=false"
    stream = WebSocket(session.browser, session.host, f"/{base[0]}?{query}")
    check(f"the socket of the editor: {stream.status}", stream.status == 101)
    body = json.dumps({"type": "auth", "auth": "00000000000000000000", "data": "x"}).encode()
    stream.send(struct.pack(">BIII", 2, 0, 0, len(body)) + body)
    stream.stream.settimeout(60)
    said = b""
    while b'"type":"sign"' not in said:
        said += stream.receive()
    return stream


def as_account(name, *command):
    return subprocess.run(["runuser", "-u", name, "--", *command], capture_output=True, text=True)


class Laptop:
    """The computer of ana: OpenSSH as it is, the command line of the Studio,
    and the lines that the page of the session shows."""

    home = pathlib.Path("/home/studio-laptop")

    def __init__(self, browser, session):
        self.session = session
        self.name = f"{session.handle}.openseat-studio-ssh"
        made = browser.api("POST", "/api/v1/tokens", 201, {"label": "laptop", "scopes": ["session"]})
        self.env = {
            "HOME": str(self.home),
            "PATH": "/usr/bin:/bin",
            "OPENSEAT_STUDIO_TOKEN": made["token"],
        }
        page = browser.ask("GET", f"/sessions/{session.id}").text
        self.put(".config/openseat-studio/config.toml", self.lines(page, "ssh-server"))
        self.put(".ssh/config", self.lines(page, "ssh-config"))

    @staticmethod
    def lines(page, name):
        found = re.search(rf'<pre id="{name}"[^>]*>(.*?)</pre>', page, re.S)
        check(f"the page shows {name}", found)
        return html.unescape(found[1])

    def put(self, name, text):
        subprocess.run(
            ["runuser", "-u", "studio-laptop", "--", "sh", "-c",
             'umask 077; mkdir -p "$(dirname "$1")"; cat >"$1"', "sh", self.home / name],
            input=text, text=True, check=True,
        )

    def begin(self, *command):
        return subprocess.Popen(
            command, user="studio-laptop", group="studio-laptop", extra_groups=[], env=self.env,
            cwd=self.home, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    def run(self, *command, status=0, text=""):
        program = self.begin(*command)
        out, err = program.communicate(text, timeout=120)
        check(f"{command} ends with {program.returncode}: {out} {err}", program.returncode == status)
        return out, err

    def hold(self):
        """A connection that stays, once it has answered."""
        held = self.begin("ssh", self.name, "echo here; exec sleep 600")
        check("the held connection", held.stdout.readline() == "here\n")
        return held

    def pauses(self, seconds):
        """Stops `ssh`, and not the command behind it, while a program of the
        session writes more than all pipes between take (AT-SSHX-01-18)."""
        self.put("reads.sh", 'ssh "$1" "seq 1000; sleep 5; seq 1001 3000000" >out.txt & echo $!; wait $!\n')
        got = self.home / "out.txt"
        got.unlink(missing_ok=True)
        shell = self.begin("sh", "reads.sh", self.name)
        ssh = int(shell.stdout.readline())
        until("the first of the output", lambda: got.exists() and got.stat().st_size, 30)
        os.kill(ssh, signal.SIGSTOP)
        time.sleep(1)
        had = got.stat().st_size
        time.sleep(seconds)
        check("it stands still", got.stat().st_size == had)
        os.kill(ssh, signal.SIGCONT)
        _, err = shell.communicate(timeout=300)
        check(f"ssh ends well: {err}", shell.returncode == 0)
        whole = "".join(f"{n}\n" for n in range(1, 3000001))
        check(f"the output is whole and was not when it stood: {had}", had < len(whole) == got.stat().st_size)
        check("the output is right", got.read_text() == whole)

    def uses(self):
        out, _ = self.run("ssh", self.name, "id -un; pwd; cat; exit 7", status=7, text="carried")
        check(f"a command over SSH: {out}", out == "studio-ana\n/home/studio-ana\ncarried")
        group = pathlib.Path("/proc/self/cgroup").read_text()
        if CONTAINERS:
            out, _ = self.run("ssh", self.name, "cat /proc/1/comm")
            check(f"it runs in the container: {out}", out.startswith("openseat"))
        else:
            out, _ = self.run("ssh", self.name, "cat /proc/self/cgroup")
            check(f"it runs in the unit: {out}", self.session.unit in out and out != group)
        out, _ = self.run("ssh", "-tt", self.name, text="tty; exit 5\n", status=5)
        check(f"a shell on a terminal: {out}", "/dev/pts/" in out)
        whole = os.urandom(3 << 20).hex()
        self.put("there.txt", whole)
        self.run("scp", "-q", "there.txt", f"{self.name}:")
        there = pathlib.Path("/home/studio-ana/there.txt")
        check("the copy", there.read_text() == whole and there.owner() == "studio-ana")
        self.run("sftp", "-q", "-b", "-", self.name, text="rename there.txt moved.txt\nget moved.txt back.txt\n")
        check("the way back", (self.home / "back.txt").read_text() == whole and not there.exists())
        for more in (["-l", "studio-ben"], ["-l", "root"]):
            _, err = self.run("ssh", *more, self.name, "id", status=255)
            check(f"another name: {err}", "Permission denied" in err)


def strangers(ana, ben, session, other):
    """What ben tries with a session of ana."""
    for method, path in (("GET", ""), ("POST", "/open"), ("POST", "/stop"), ("DELETE", "")):
        answer = ben.ask(method, session.path + path)
        check(f"{method} of another's session answers {answer.status}", answer.status in (403, 404))
    listed = ben.api("GET", "/api/v1/sessions", 200)
    check("the list of ben has his alone", session.id not in json.dumps(listed))
    product = ana.go(f"https://{session.host}:{PORT}/")[1].text
    for browser in (ben, Browser()):
        address, answer = browser.go(f"https://{session.host}:{PORT}/")
        check(f"another gets the product at {address}", answer.text != product and "ttyd" not in answer.text)
        tried = WebSocket(browser, session.host, "/ws", "tty")
        check(f"another gets the socket: {tried.status}", tried.status in (401, 403, 404))
    # A cookie of one session opens no other.
    thief = Browser()
    for (host, name), value in ben.jar.items():
        if host == other.host:
            thief.jar[(session.host, name)] = value
    check("there is a cookie to try", thief.jar)
    tried = WebSocket(thief, session.host, "/ws", "tty")
    check(f"a cookie of another session: {tried.status}", tried.status in (401, 403, 404))


def neighbours(session):
    """What the account of ben can do beside a session of ana (03-3)."""
    connect = "import socket, sys; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])"
    product = str(session.dir / "product.sock")
    subprocess.run([sys.executable, "-c", connect, product], check=True)
    denied = as_account("studio-ben", sys.executable, "-c", connect, product)
    check(f"ben and the socket: {denied.stderr}", "PermissionError" in denied.stderr)
    for path in (session.dir, session.dir / "product.sock"):
        found = path.stat()
        want = 0o700 if path == session.dir else 0o600
        check(f"the mode of {path}", found.st_mode & 0o777 == want and found.st_uid != 0)
    check(f"listeners of {session.unit}: {session.listeners()}", session.listeners() == [])


def notebook(browser):
    session = Session(browser, "jupyterlab")
    page = session.open()
    check("the page of JupyterLab", "JupyterLab" in page and "jupyter-config-data" in page)
    base = json.loads(re.search(r'id="jupyter-config-data"[^>]*>(.*?)</script>', page, re.S)[1])["baseUrl"]
    made = browser.ask("GET", f"https://{session.host}:{PORT}{base}api/kernelspecs")
    check(f"its server answers: {made.status}", made.status == 200 and "python3" in made.text)
    return session


def shared_port(ana, ben, session, terminal):
    """A program in the session listens on a port, and ana lets ben in."""
    terminal.run("mkdir -p www; echo shown-to-ben > www/index.html; "
                 "(python3 -m http.server -d www --bind 127.0.0.1 8123 >/dev/null 2>&1 & echo $! > www/pid)")

    def listed():
        ports = ana.api("GET", f"{session.path}/ports", 200)["ports"]
        return any(p.get("port") == 8123 and p["shareable"] for p in ports)

    until("the port is listed", listed, 120)
    stranger = Browser()
    grant = ana.api("POST", f"{session.path}/ports/8123/grants", 201,
                    {"audience": "named", "principals": ["user:ben"]})
    until("ben sees it", lambda: "shown-to-ben" in ben.go(grant["url"])[1].text, 60)
    check("nobody else does", "shown-to-ben" not in stranger.go(grant["url"])[1].text)
    # No port of the container is one of the host.
    with socket.socket() as host:
        check("the host has no such port", host.connect_ex(("127.0.0.1", 8123)) != 0)
    # What the session listens on by itself is looked at later.
    terminal.run("kill $(cat www/pid)")
    until("the program has ended", lambda: not session.listeners(), 30)


def main():
    ana, ben = Browser(), Browser()

    step("sign in")
    for browser, variable in ((ana, "ANA"), (ben, "BEN")):
        made = json.loads(os.environ[variable])
        once = next(v for k, v in made.items() if "password" in k)
        browser.sign_in(variable.lower(), once)

    step("a terminal")
    session = Session(ana, "terminal")
    page = session.open()
    check("the page of the terminal", "ttyd" in page.lower())
    terminal = Terminal(session)
    said = terminal.run("kept=yes; id -un; pwd; echo $((6 * 7)) > made.txt; umask")
    check(f"the shell of ana: {said}", "studio-ana" in said and "/home/studio-ana" in said)
    made = pathlib.Path("/home/studio-ana/made.txt")
    check("the file", made.read_text() == "42\n" and made.owner() == "studio-ana")

    # AT-LNCH-03-8: what a session leaves in the home never runs by itself.
    said = terminal.run('loginctl enable-linger studio-ana; echo "came to $?"')
    check(f"a session cannot switch on lingering: {said}", re.search(r"came to [1-9]", said))
    check("ana does not linger", not pathlib.Path("/var/lib/systemd/linger/studio-ana").exists())

    step("the editor beside it")
    code = start_editor(ana)
    stream = editor(code)

    if CONTAINERS:
        step("a notebook, and a port that is shared")
        book = notebook(ana)
        shared_port(ana, ben, session, terminal)
        ana.api("DELETE", book.path, 204)
        step("a session that nobody uses ends by itself")
        quiet = Session(ben, "terminal", "brief")
        quiet.comes_to("stopped")
        check("its unit is gone", show(quiet.unit, "ActiveState")[0] in ("inactive", "failed"))
        ben.api("DELETE", quiet.path, 204)

    step("ssh, scp and sftp")
    laptop = Laptop(ana, session)
    laptop.uses()
    held = laptop.hold()
    check("the connections are written", "success" in events("ssh.connected", session.id))
    until("the names that were refused are written", lambda: len(events("ssh.refused", session.id)) == 2)

    step("the listeners of both, while they are used")
    neighbours(session)
    neighbours(code)

    step("another person beside her")
    his = Session(ben, "terminal")
    his.open()
    shell = Terminal(his)
    for line in (
        "cat /home/studio-ana/made.txt",
        f"ls {session.dir}",
        f"cat {session.dir}/bootstrap.json",
        f"tmux -S {session.dir}/tmux.sock ls",
        f"cat /proc/{session.main()[0]}/environ",
        f"kill -0 {session.main()[0]}",
        "ls /run/openseat-studio-helper /var/lib/openseat-studio",
        "sudo -n true",
    ):
        said = shell.run(f"{line} 2>&1; echo \"came to $?\"")
        denied = re.search(r"came to [1-9]", said) and "42" not in re.sub(r"\S*42\S+|\S+42\S*", "", said)
        check(f"ben is kept from {line}: {said}", denied)
    said = shell.run("id -un")
    check(f"the shell of ben: {said}", "studio-ben" in said)
    strangers(ana, ben, session, his)

    step("a restart of the server and of the helper")
    before = {s: s.main() for s in (session, code, his)}
    subprocess.run(["systemctl", "restart", SERVER, HELPER], check=True)

    def back():
        try:
            return ana.ask("GET", "/api/v1/me").status == 200
        except OSError:
            return False

    until("the server is back", back)
    for one, main_before in before.items():
        until("the adoption", lambda one=one: events("session.adopted", one.id) == ["success"])
        one.comes_to("running")
        check(f"{one.unit} is the same", one.main() == main_before)
    for one in before:
        until("its agent is back", one.linked, 120)
    session.open()
    terminal = Terminal(session)
    said = terminal.run('echo "[$kept]"')
    check(f"the shell is the same: {said}", "[yes]" in said)
    editor(code)

    # A connection does not outlive the server, and the next one works.
    held.communicate(timeout=30)
    check("the connection has ended with the server", held.returncode == 255)
    held = laptop.hold()

    step("the helper is killed")
    old = until("the helper runs", lambda: int(show(HELPER, "MainPID")[0]) or helper_wakes())
    os.kill(old, signal.SIGKILL)
    ana.api("POST", f"{session.path}/stop", 202)
    session.comes_to("stopped")
    until("the connection ends with the session", lambda: terminal.closed(30), 40)
    held.communicate(timeout=30)
    check("SSH ends with the session", held.returncode == 255)
    laptop.run("ssh", laptop.name, "id", status=255)
    check("no process is left", show(session.unit, "ActiveState")[0] in ("inactive", "failed"))
    check("the other sessions run", all(o.main() == before[o] for o in (code, his)))
    check("the home stays", made.read_text() == "42\n")
    answer = ana.go(f"https://{session.host}:{PORT}/")[1]
    check("a stopped session shows no product", "ttyd" not in answer.text)

    step("resume")
    ana.api("POST", f"{session.path}/resume", 202)
    session.generation = session.seen()["generation"]
    check("a new generation", session.generation == 2)
    session.comes_to("running")
    session.open()
    said = Terminal(session).run('echo "[$kept]"; cat made.txt')
    check(f"a new shell and the old files: {said}", "[]" in said and "42" in said)
    # The new host key is taken without a question, by nobody but the command.
    pins = laptop.home / ".config/openseat-studio/known_hosts"
    old = pins.read_text()
    laptop.uses()
    check("one new host key", pins.read_text() != old and len(pins.read_text().splitlines()) == 1)

    step("the server is killed")
    before = session.main()
    os.kill(int(show(SERVER, "MainPID")[0]), signal.SIGKILL)
    time.sleep(1)
    until("the server is back", back)
    # Once after the restart above, and once now.
    until("the adoption", lambda: events("session.adopted", session.id) == ["success"] * 2)
    session.comes_to("running")
    check("the session is the same", session.main() == before)
    until("its agent is back", session.linked, 120)
    check("it can be used", "42" in Terminal(session).run("cat made.txt"))

    step("delete")
    everyone = [(ana, session), (ana, code), (ben, his)]
    if os.environ.get("KEEP") == "yes":
        return
    for browser, one in everyone:
        gone = one.dir, one.unit
        answer = browser.ask("DELETE", one.path)
        check(f"the removal: {answer.status} {answer.text}", answer.status == 204)
        until("the removal", lambda: not gone[0].exists())
        until("the event", lambda one=one: "success" in events("session.deleted", one.id))
        check("no unit is left", show(gone[1], "ActiveState")[0] == "inactive")

        def is_gone(browser=browser, one=one):
            answer = browser.go(f"https://{one.host}:{PORT}/")[1]
            check("no product answers", "ttyd" not in answer.text and "vscode" not in answer.text)
            return answer.status in (403, 404)

        # Until then a page says that the session is being deleted: Podman
        # removes its record after the unit is gone.
        until("it is gone", is_gone, 60)
    check("the home stays", made.read_text() == "42\n")
    check("the editor kept the home", made.owner() == "studio-ana")

    step("sign out")
    old = Browser()
    old.jar = dict(ana.jar)
    done = ana.ask("POST", "/auth/sign-out")
    check(f"the sign-out: {done.status}", done.status == 303)
    check("the old cookie is worth nothing", old.ask("GET", "/api/v1/me").status == 401)


def helper_wakes():
    """A connection starts the helper, which ends when it has nothing to do."""
    with socket.socket(socket.AF_UNIX) as stream:
        stream.connect("/run/openseat-studio-helper/helper.sock")
    return 0


if __name__ == "__main__":
    main()
