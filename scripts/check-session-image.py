#!/usr/bin/python3 -I
"""Checks an image for sessions, before a preset names it.

    check-session-image.py IMAGE TYPE...

IMAGE is a reference that podman can pull or has; TYPE is a session type of
the Studio, such as code-server or terminal. The programs of the image run here
as they do in a pod: as a user that the image does not know, on a root that
nobody can write, without a capability and without a network. The image has to
be for the processor of this machine.

It starts no session. That needs a cluster and a Studio.
"""
import json
import os
import pathlib
import re
import subprocess
import sys
import tomllib

TYPES = pathlib.Path(__file__).resolve().parent.parent / "crates/openseat-studio-types/definitions"
HOME = "/home/openseat-studio"
# Of the range for allocated ids. Without root podman has only the small ones.
UID = 2100000000 if os.geteuid() == 0 else 65000
# The first that is there is the shell of the person.
SHELLS = ("/bin/bash", "/bin/sh")
failed = 0


def report(good, what, fix=""):
    global failed
    failed += not good
    print(("ok      " if good else "FAILED  ") + what + ("" if good or not fix else f"\n        {fix}"), flush=True)
    return good


def podman(*command):
    return subprocess.run(["podman", *command], capture_output=True, text=True)


def run(image, program, *arguments):
    """Runs a program of the image as a session does."""
    return podman(
        "run", "--rm", "--network=none", "--read-only", "--read-only-tmpfs=false", "--cap-drop=all",
        "--security-opt=no-new-privileges", f"--user={UID}:{UID}", "--passwd=false", "--image-volume=ignore",
        "--tmpfs=/tmp:mode=1777", f"--tmpfs={HOME}:mode=1777", f"--env=HOME={HOME}", "--workdir=/",
        f"--entrypoint={program}", image, *arguments)


def version_in(output, label):
    """The version that the Studio reads: the first word that is a number with a
    point, and not the time of a line of a log."""
    for line in output.splitlines():
        if label and not line.lstrip().startswith(label):
            continue
        line = line.lstrip().removeprefix(label or "")
        found = re.search(r"(?<!\S)v*(\d[0-9A-Za-z]*\.[0-9A-Za-z.]+)", line)
        if found:
            return found[1]
    return None


def in_range(version, wanted):
    """Whether 4.150.0 is in 4.150.x."""
    if not wanted.endswith(".x"):
        return version == wanted
    return re.match(re.escape(wanted[:-1]) + r"\d", version) is not None


def product(image, name, command, wanted, label):
    done = run(image, *command)
    # What it says last is the reason, after what podman says of itself.
    last = (done.stderr.strip() or done.stdout.strip() or "it says nothing").splitlines()[-1]
    if done.returncode:
        return report(False, f"{name} does not run: {last}", "it has to be on PATH and open to every user")
    found = version_in(done.stdout + "\n" + done.stderr, label)
    return report(found is not None and in_range(found, wanted), f"{name} {found}, wanted is {wanted}")


def main(image, types):
    known = {path.stem: path for path in TYPES.glob("*.toml")}
    for name in types:
        if name not in known:
            sys.exit(f"no session type {name}; there are {', '.join(sorted(known))}")
    if podman("image", "exists", image).returncode:
        pulled = podman("pull", "-q", image)
        if pulled.returncode:
            sys.exit(f"the image cannot be pulled: {pulled.stderr.strip()}")
    told = json.loads(podman("image", "inspect", image).stdout)[0]
    volumes = ", ".join(told["Config"].get("Volumes") or {})
    report(not volumes, "the image makes no volume of its own" if not volumes else f"the image makes volumes: {volumes}",
           "a cluster would make them beside those of the session; take VOLUME away")

    definitions = [tomllib.loads(known[name].read_text()) for name in types]
    if any(d["needs_shell"] for d in definitions):
        shell = next((s for s in SHELLS if run(image, s, "-c", "exit 0").returncode == 0), None)
        report(shell is not None, f"the shell is {shell}" if shell else "there is no shell",
               "install bash, or a program that is /bin/sh")
    for definition in definitions:
        version = definition["version"]
        name = f"{definition['name']}: {definition['product']}"
        product(image, name, definition["install"]["version"], version["range"], version.get("label"))
        for part in definition.get("components", []):
            command = part.get("version_command") or definition["install"]["version"]
            product(image, f"{definition['name']}: {part['product']}", command, part["range"], part.get("label"))

    if "@sha256:" not in image:
        digest = next(iter(told.get("RepoDigests") or []), None)
        print(f"A preset names an image by its digest: {digest or 'push it, and take the digest from the registry'}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__.strip())
    main(sys.argv[1], sys.argv[2:])
