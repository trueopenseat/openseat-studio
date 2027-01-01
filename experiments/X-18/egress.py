#!/usr/bin/python3 -I
"""egress.py SOCKET UID TOKEN HOST...: a small copy of the repository egress of
BULD-02, for this experiment. It answers one uid with one token on a unix
socket, passes on to the listed hosts, and says each decision."""
import ipaddress, os, socket, socketserver, struct, sys, threading

PLACE, UID, TOKEN, LISTED = sys.argv[1], int(sys.argv[2]), sys.argv[3], set(sys.argv[4:])


def say(*words):
    print(*words, flush=True)


def head_of(s):
    head = b""
    while b"\r\n\r\n" not in head:
        part = s.recv(4096)
        if not part or len(head) > 65536:
            return None, b""
        head += part
    head, _, rest = head.partition(b"\r\n\r\n")
    return head.decode("latin-1").split("\r\n"), rest


def relay(a, b):
    def one(x, y):
        try:
            while part := x.recv(65536):
                y.sendall(part)
        except OSError:
            pass
        try:
            y.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    t = threading.Thread(target=one, args=(a, b), daemon=True)
    t.start()
    one(b, a)
    t.join()


class One(socketserver.BaseRequestHandler):
    def refuse(self, code):
        self.request.sendall(f"HTTP/1.1 {code} no\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())

    def handle(self):
        uid = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        head, rest = head_of(self.request)
        if head is None:
            return
        method, target, _ = head[0].split(" ", 2)
        if uid != UID or ("proxy-authorization", f"Bearer {TOKEN}") not in [(n.lower(), v.strip()) for n, _, v in (h.partition(":") for h in head[1:])]:
            say("no token", uid, method, target)
            return self.refuse(404)
        if method == "CONNECT":
            place = target
        elif target.startswith("http://"):
            place, _, path = target[7:].partition("/")
        else:
            return self.refuse(404)
        host, _, port = place.lower().partition(":")
        port = int(port or (443 if method == "CONNECT" else 80))
        if host not in LISTED or port not in (80, 443):
            say("refused", f"{host}:{port}", "not listed")
            return self.refuse(403)
        try:
            address = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0]
        except OSError:
            return self.refuse(502)
        if not ipaddress.ip_address(address).is_global:
            say("refused", f"{host}:{port}", "address")
            return self.refuse(403)
        with socket.create_connection((address, port), 30) as out:
            out.settimeout(None)
            if method == "CONNECT":
                self.request.sendall(b"HTTP/1.1 200 ok\r\n\r\n")
            else:
                hop = ("proxy-", "connection:")
                lines = [f"{method} /{path} HTTP/1.1"] + [h for h in head[1:] if not h.lower().startswith(hop)]
                out.sendall("\r\n".join(lines + ["Connection: close", "", ""]).encode("latin-1"))
            out.sendall(rest)
            say("open", f"{host}:{port}")
            relay(self.request, out)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64


if os.path.exists(PLACE):
    os.unlink(PLACE)
server = Server(PLACE, One)
os.chmod(PLACE, 0o666)
server.serve_forever()
