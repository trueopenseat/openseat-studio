#!/usr/bin/python3 -I
"""Stands in the place of the agent for the tests in kubernetes_cluster.rs: in
the two containers that make a pod ready, and in the session. There it reads
what to do from the file `do` in the runtime directory, and says in the file
`did` what came of it."""

import os
import shutil
import signal
import socket
import subprocess
import sys
import time

IDENTITY = "/run/openseat-studio-identity"
HOMES = "/home/openseat-studio"


def install(directory):
    program = os.path.join(directory, "openseat-studio-agent")
    shutil.copyfile(sys.argv[0], program)
    os.chmod(program, 0o755)


def init(arguments):
    given = dict(zip(arguments[::2], arguments[1::2]))
    name, uid, gid = given["--name"], given["--uid"], given["--gid"]
    # In directory mode the operator has made the home.
    is_shared = given["--identity-mode"] == "directory"
    home = f"{HOMES}/{name if is_shared else 'home'}"
    with open(f"{IDENTITY}/passwd", "w") as file:
        file.write(f"{name}:x:{uid}:{gid}::{home}:/bin/sh\n")
    with open(f"{IDENTITY}/group", "w") as file:
        file.write(f"{name}:x:{gid}:\n")
    os.makedirs(os.environ["OPENSEAT_STUDIO_RUNTIME_DIR"], 0o700)
    if not is_shared:
        os.makedirs(home, 0o700, exist_ok=True)
    print("the pod is ready", flush=True)


def fork():
    sleep = ["/bin/sleep", "1000"]
    subprocess.Popen(sleep)
    subprocess.Popen(sleep, start_new_session=True)
    # One whose parent is gone.
    subprocess.run(["/bin/sh", "-c", "sleep 1000 & exit 0"], check=True)
    return "forked"


def fill(size):
    """The limit is that of the container, and so is the end."""
    held = []
    for _ in range(size >> 20):
        held.append(bytearray(b"x" * (1 << 20)))
    return "it got the memory"


def run():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    os.chdir(os.environ["OPENSEAT_STUDIO_RUNTIME_DIR"])
    os.umask(0o177)
    listener = socket.socket(socket.AF_UNIX)
    listener.bind("product.sock")
    listener.listen()
    # What a product must not do, for the attempt from another pod.
    network = socket.create_server(("", 9999))
    network.listen()
    print("the stand-in is ready", flush=True)
    while True:
        try:
            with open("do") as file:
                words = file.read().split()
            os.unlink("do")
        except FileNotFoundError:
            time.sleep(0.05)
            continue
        if words[0] == "exit":
            print("it ends", flush=True)
            sys.exit(int(words[1]))
        did = fill(int(words[1])) if words[0] == "fill" else fork()
        with open("did.new", "w") as file:
            file.write(did)
        os.rename("did.new", "did")


match sys.argv[1]:
    case "install":
        install(sys.argv[2])
    case "init-pod":
        init(sys.argv[2:])
    case "run":
        run()
    case "probe":
        pass
    case other:
        sys.exit(f"no such command: {other}")
