#!/usr/bin/python3 -I
"""job.py SOCKET COMMAND...: a small copy of the job program of BULD-01. It
listens on 127.0.0.1:3128, passes each connection on to the egress with the
token of the job, and runs the command. The token comes in the variable TOKEN,
which the command does not get."""
import os, socket, subprocess, sys, threading

words = sys.argv[1:]
TOKEN = os.environ.pop("TOKEN")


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


def one(s):
    with s, socket.socket(socket.AF_UNIX) as out:
        head = b""
        while b"\r\n\r\n" not in head:
            part = s.recv(4096)
            if not part or len(head) > 65536:
                return
            head += part
        first, _, rest = head.partition(b"\r\n")
        out.connect(words[0])
        out.sendall(first + b"\r\nProxy-Authorization: Bearer " + TOKEN.encode() + b"\r\n" + rest)
        relay(s, out)


def serve(listener):
    while True:
        threading.Thread(target=one, args=(listener.accept()[0],), daemon=True).start()


listener = socket.create_server(("127.0.0.1", 3128), backlog=64)
threading.Thread(target=serve, args=(listener,), daemon=True).start()
for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ[name] = "http://127.0.0.1:3128"
sys.exit(subprocess.run(words[1:]).returncode)
