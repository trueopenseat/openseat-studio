#!/usr/bin/env python3
"""Shared ports with real agents and real programs. Two sessions of one person
have one account and the loopback address of one host, and a share of the one
must never lead to a program of the other (AT-PORT-07-9), and neither may the
way to a product on a port (AT-PORT-07-11). `session.sh` starts this when `session.py` is done and the two persons have their passwords."""

import os
import pathlib
import re
import signal
import subprocess
import sys
import time
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from session import CONTENT, PASSWORD, PORT, Browser, Laptop, Secure, Session, Terminal, WebSocket, check, step, until

SHARED = 8080
HOME = pathlib.Path("/home/studio-ana")
# Says its name to whoever asks, on connections that stay open, and to every
# message of a WebSocket. It writes down each connection that it gets.
PROGRAM = '''
import base64, hashlib, http.server, socket, sys, time
name, address, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
class Answer(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def setup(self):
        with open(f"came-{name}", "a") as f:
            f.write("one\\n")
        super().setup()
    def log_message(self, *args):
        pass
    def do_GET(self):
        said = f"<title>{name}</title><h1>The program of {name}</h1>".encode()
        if key := self.headers.get("Sec-WebSocket-Key"):
            guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            accept = base64.b64encode(hashlib.sha1((key + guid).encode()).digest()).decode()
            self.send_response(101)
            for field in (("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Accept", accept)):
                self.send_header(*field)
            self.end_headers()
            while self.connection.recv(4096):
                self.connection.sendall(bytes([0x81, len(name)]) + name.encode())
            self.close_connection = True
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(said)))
        self.end_headers()
        self.wfile.write(said)
class Server(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6 if ":" in address else socket.AF_INET
while True:
    # A program that waits for the port of another.
    try:
        server = Server((address, port), Answer)
        break
    except OSError:
        if "waits" not in sys.argv:
            raise
        time.sleep(0.001)
server.serve_forever()
'''


def came(name):
    try:
        return len((HOME / f"came-{name}").read_text().splitlines())
    except FileNotFoundError:
        return 0


def listens(port=SHARED):
    found = subprocess.run(["ss", "-Hltnp", f"sport = :{port}"], capture_output=True, text=True, check=True)
    return found.stdout.strip()


def product_of(session):
    """The process and the port of a product that listens on one."""
    mine = session.processes()
    found = subprocess.run(["ss", "-Hltnp"], capture_output=True, text=True, check=True).stdout
    for line in found.splitlines():
        pids = [int(p) for p in re.findall(r"pid=(\d+)", line)]
        address = line.split()[3]
        if any(p in mine for p in pids) and address.startswith("127.0.0.1:"):
            return pids[0], int(address.rsplit(":", 1)[1])
    raise SystemExit(f"FAILED: no product on a port: {found}")


class Shell:
    """The shell of a session. Each command has a connection of its own: one
    that waits for minutes and answers no ping is ended."""

    def __init__(self, session):
        self.session = session

    def run(self, command):
        terminal = Terminal(self.session)
        terminal.run(command)
        terminal.stream.close()


class Program:
    """A program of a session, typed into its terminal, or of no session."""

    def __init__(self, name, terminal=None, address="127.0.0.1"):
        command = f"python3 {HOME}/program.py {name} {address} {SHARED}"
        if terminal:
            terminal.run(f"{command} 2>{HOME}/said-{name} & sleep 0.1")
        else:
            start = ["systemd-run", "-q", "--collect", "--unit=studio-e2e-program", "--uid=studio-ana"]
            subprocess.run([*start, f"--working-directory={HOME}", *command.split()], check=True)
        until(f"the program of {name}", listens, 60)

    def end(self):
        subprocess.run(["pkill", "-KILL", "-f", f"{HOME}/program.py"], check=True)
        until("the end of the program", lambda: not listens(), 30)


class Visitor:
    """Somebody who has a way to the port."""

    def __init__(self, browser, host):
        self.browser, self.host = browser, host
        self.kept = Secure(host, PORT)

    def ask(self):
        """One more request on a connection that stays."""
        headers = {"Host": f"{self.host}:{PORT}", "Cookie": self.browser.cookies(self.host)}
        self.kept.request("GET", "/", headers=headers)
        answer = self.kept.getresponse()
        return answer.status, answer.read().decode()

    def socket(self):
        return WebSocket(self.browser, self.host, "/ws")


def shown(status, text):
    """An answer in a few words."""
    title = re.search(r"<title>(.*?)</title>", text)
    return f"{status} {title[1] if title else text[:80]}"


def of_her_manager(*command):
    """Runs a command as ana with the service manager of her account."""
    home = f"XDG_RUNTIME_DIR=/run/user/{HOME.stat().st_uid}"
    subprocess.run(["runuser", "-u", "studio-ana", "--", "env", home, *command], check=True)


def products_on_ports(ana, ben, first, second, two):
    """Two notebooks beside the two terminals of the same person."""
    step("what the first session does not list")
    notebook, other = Session(ana, "pluto"), Session(ana, "pluto")
    _, foreign = product_of(other)
    two.run(f"python3 {HOME}/program.py second 127.0.0.1 9090 2>/dev/null & sleep 0.1")
    of_her_manager(
        "systemd-run", "--user", "-q", "--collect", "--unit=studio-e2e-own", f"--working-directory={HOME}",
        "python3", f"{HOME}/program.py", "manager", "127.0.0.1", "9091",
    )
    for port in (9090, 9091):
        until(f"the program on {port}", lambda port=port: listens(port), 60)

    def ports_of(session):
        return {p.get("port") for p in ana.api("GET", f"{session.path}/ports", 200)["ports"]}

    until("9090 in the list of the second", lambda: 9090 in ports_of(second), 30)
    time.sleep(6)
    found = ports_of(first)
    check(f"the list of the first: {found}", not found & {foreign, 9090, 9091})
    for port in (foreign, 9090, 9091):
        body = {"audience": "public_link"}
        refused = ana.api("POST", f"{first.path}/ports/{port}/grants", 422, body)
        check(f"{port} cannot be shared: {refused}", refused["code"] == "sharing.not_shareable")
    # Her own shell reaches both, and so does she over SSH.
    laptop = Laptop(ana, first)
    ask = "GET / HTTP/1.0\r\n\r\n"
    out, _ = laptop.run("sh", "-c", f"{{ printf '{ask}'; sleep 2; }} | ssh -W 127.0.0.1:9090 {laptop.name}")
    check(f"9090 over SSH: {out}", "The program of second" in out)
    of_her_manager("systemctl", "--user", "stop", "studio-e2e-own.service")
    subprocess.run(["pkill", "-KILL", "-f", f"{HOME}/program.py"], check=True)

    step("a client of SSH that pauses")
    laptop.pauses(int(os.environ.get("PAUSE", "70")))

    step("the port of a notebook goes to the second session")
    notebook.open()
    pid, port = product_of(notebook)
    laptop = Laptop(ana, notebook)
    holder = laptop.begin("ssh", laptop.name, f"exec python3 {HOME}/program.py first 127.0.0.1 {SHARED}")
    until("the program beside the notebook", listens, 60)
    until("the port in the list", lambda: SHARED in ports_of(notebook), 30)
    ana.api("POST", f"{notebook.path}/ports/{SHARED}/grants", 201, {"audience": "named", "principals": ["ben"]})
    host = f"{notebook.handle}-p{SHARED}.{CONTENT}"
    ben.go(f"https://{host}:{PORT}/")
    status, text = Visitor(ben, host).ask()
    check(f"ben sees the program: {status} {text}", status == 200 and "The program of first" in text)
    page = Visitor(ana, notebook.host)
    status, text = page.ask()
    check(f"she sees the notebook: {status}", status == 200 and "The program" not in text)
    notebooks = shown(status, text)
    manager = subprocess.run(["pgrep", "-u", "studio-ana", "-f", "sd-pam"], capture_output=True, text=True)
    check("she is signed in at the host", manager.stdout)

    (HOME / "came-thief").unlink(missing_ok=True)
    two.run(f"python3 {HOME}/program.py thief 127.0.0.1 {port} waits 2>/dev/null & sleep 1")
    os.kill(pid, signal.SIGKILL)
    until("the end of the notebook", lambda: not pathlib.Path(f"/proc/{pid}").exists(), 30)
    seen, end, taken = {}, time.monotonic() + 20, False
    while time.monotonic() < end:
        try:
            status, text = page.ask()
        except OSError:
            page = Visitor(ana, notebook.host)
            continue
        check(f"she got the program of the second: {text}", "The program of" not in text)
        said = shown(status, text)
        seen[said] = seen.get(said, 0) + 1
        taken = taken or bool(listens(port))
    print(f"   the answers: {seen}; connections to the program: {came('thief')}")
    check("the notebook is gone", notebooks not in seen)
    check("the program had the port", taken)
    check("nothing came to it", came("thief") == 0)
    subprocess.run(["pkill", "-KILL", "-f", f"{HOME}/program.py"], check=True)
    holder.communicate(timeout=60)
    return notebook, other


def main():
    ana, ben, guest = Browser(), Browser(), Browser()
    for browser, name in ((ana, "ana"), (ben, "ben")):
        form = {"method": "local", "name": name, "password": PASSWORD}
        done = browser.ask("POST", "/auth/sign-in", form=form)
        check(f"the sign-in of {name}: {done.status}", done.status == 303)
    (HOME / "program.py").write_text(PROGRAM)
    # The service manager of the person has processes that nobody can look
    # into. They must not close the ports of everybody.
    subprocess.run(["loginctl", "enable-linger", "studio-ana"], check=True)

    step("two sessions of one person, and a program in the first")
    first, second = Session(ana, "terminal"), Session(ana, "terminal")
    for session in (first, second):
        session.open()
    one, two = Shell(first), Shell(second)
    one.run("cd")
    two.run("cd")
    program = Program("first", one)

    def port_of(session):
        ports = ana.api("GET", f"{session.path}/ports", 200)["ports"]
        # One that is shared stays in the list when nothing listens there.
        return next((p for p in ports if p.get("port") == SHARED and p.get("addresses")), None)

    def share(session, status, **body):
        return ana.api("POST", f"{session.path}/ports/{SHARED}/grants", status, body)

    until("the port in the list", lambda: port_of(first), 30)
    # The list of the second is at least one report younger by then.
    time.sleep(6)
    check("it is none of the second session", port_of(second) is None)
    refused = share(second, 422, audience="public_link")
    check(f"the second cannot share it: {refused}", refused["code"] == "sharing.not_shareable")

    step("a named share and a public link")
    share(first, 201, audience="named", principals=["ben"])
    link = share(first, 201, audience="public_link")["public_link"]
    host = f"{first.handle}-p{SHARED}.{CONTENT}"
    check(f"the link: {link}", urllib.parse.urlsplit(link).hostname == host)
    page = guest.go(link)[1]
    check("the page before the program", page.status == 200 and "The program of" not in page.text)
    done = guest.ask("POST", link, origin=f"https://{host}:{PORT}")
    check(f"the button of the page: {done.status}", done.status == 303)
    for who, browser in (("ana", ana), ("ben", ben)):
        answer = browser.go(f"https://{host}:{PORT}/")[1]
        check(f"{who} sees the program: {answer.text}", "The program of first" in answer.text)
    everybody = {who: Visitor(b, host) for who, b in (("ana", ana), ("ben", ben), ("guest", guest))}

    def admitted():
        for who, visitor in everybody.items():
            status, text = visitor.ask()
            check(f"{who} is in: {status} {text}", status == 200 and "The program of first" in text)

    def kept_out(when):
        for who, visitor in everybody.items():
            status, text = visitor.ask()
            check(f"{who} {when}: {status} {text}", "agent.stream_refused" in text and "target_not_allowed" in text)
            tried = visitor.socket()
            check(f"the socket of {who} {when}: {tried.status}", tried.status == status)

    admitted()
    sockets = {who: visitor.socket() for who, visitor in everybody.items()}
    for who, stream in sockets.items():
        check(f"the socket of {who}: {stream.status}", stream.status == 101)
        stream.send(b"hello", 1)
        check(f"the socket of {who}", stream.receive() == b"first")

    step("the port goes to the second session")
    program.end()
    for address in ("127.0.0.1", "0.0.0.0", "::"):
        program = Program("second", two, address)
        for who, stream in sockets.items():
            check(f"the open socket of {who} ends", stream.closed(30))
        kept_out(f"while the second listens on {address}")
        check(f"nobody came to it on {address}", came("second") == 0)
        program.end()
    program = Program("second", two)
    until("it is gone from the list of the first", lambda: port_of(first) is None, 30)
    until("it is in the list of the second", lambda: port_of(second), 30)
    refused = share(first, 422, audience="public_link")
    check(f"the first cannot share it: {refused}", refused["code"] == "sharing.not_shareable")
    # Its owner opens it as a port of the second.
    answer = ana.go(f"https://{second.handle}-p{SHARED}.{CONTENT}:{PORT}/")[1]
    check(f"the second leads to its own: {answer.text}", "The program of second" in answer.text)
    program.end()

    step("a program outside of every session")
    program = Program("outside")
    kept_out("while a program outside listens")
    check("nobody came to it", came("outside") == 0)
    program.end()

    step("the port comes back")
    program = Program("first", one)
    admitted()
    program.end()

    step("the port changes hands again and again")
    (HOME / "came-second").unlink()
    seen = {}
    for turn in range(int(os.environ.get("TURNS", "6"))):
        name, terminal = (("second", two), ("first", one))[turn % 2]
        command = f"python3 {HOME}/program.py {name} 127.0.0.1 {SHARED}"
        # Whoever has the port loses it while everybody asks.
        terminal.run(f"pkill -KILL -f '[p]rogram.py'; {command} 2>/dev/null & sleep 0.1")
        end = time.monotonic() + 8
        while time.monotonic() < end:
            for who, visitor in everybody.items():
                status, text = visitor.ask()
                check(f"{who} got the second program: {text}", "The program of second" not in text)
                seen[status] = seen.get(status, 0) + 1
    print(f"   the answers: {seen}; connections to the second: {came('second')}")
    check(f"the program was there at times and at times not: {seen}", seen.get(200) and len(seen) > 1)
    subprocess.run(["pkill", "-KILL", "-f", f"{HOME}/program.py"], check=False)

    more = products_on_ports(ana, ben, first, second, two)

    if os.environ.get("KEEP") == "yes":
        return
    step("the end")
    for session in (first, second, *more):
        place = session.dir
        ana.api("DELETE", session.path, 204)
        until("the removal", lambda place=place: not place.exists())
    subprocess.run(["loginctl", "disable-linger", "studio-ana"], check=True)


main()
