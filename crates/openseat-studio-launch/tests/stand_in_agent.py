#!/usr/bin/python3 -I
"""Stands in the place of the agent for the tests in real_host.rs. It reads
what to do from the file `do` in the runtime directory of the session, and
says in the file `did` what came of it. A canary goes to the real agent."""

import json
import os
import socket
import subprocess
import sys
import time

REAL = "/usr/lib/openseat-studio/openseat-studio-agent.real"


def real():
    os.execv(REAL, [REAL, *sys.argv[1:]])


def fill(size):
    """A child that takes so much memory, as a product would."""
    child = os.fork()
    if child == 0:
        with open("/proc/self/oom_score_adj", "w") as score:
            score.write("500")
        held = []
        for _ in range(size >> 20):
            held.append(bytearray(b"x" * (1 << 20)))
        os._exit(0)
    _, status = os.waitpid(child, 0)
    killed = os.WIFSIGNALED(status) and os.WTERMSIG(status) == 9
    return "killed" if killed else "it got the memory"


def fork():
    sleep = ["/bin/sleep", "1000"]
    subprocess.Popen(sleep)
    subprocess.Popen(sleep, start_new_session=True)
    # One whose parent is gone.
    subprocess.run(["/bin/sh", "-c", "sleep 1000 & exit 0"], check=True)
    return "forked"


def main():
    if len(sys.argv) > 1:
        real()
    with open(os.environ["OPENSEAT_STUDIO_AGENT_BOOTSTRAP"]) as file:
        if json.load(file)["launch_token"] == "canary":
            real()
    os.chdir(os.environ["OPENSEAT_STUDIO_RUNTIME_DIR"])
    os.umask(0o177)
    listener = socket.socket(socket.AF_UNIX)
    listener.bind("product.sock")
    listener.listen()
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


main()
