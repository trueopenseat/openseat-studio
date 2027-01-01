#!/usr/bin/env python3
"""The part of `offline.sh` after the first sign-ins: every session type, a
container from an image with a digest, an extension from a mirror, and what is
refused. The mirrors are on this host, which has no way out."""

import contextlib
import hashlib
import http.server
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import threading
import time
import urllib.parse
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from session import HOST, PASSWORD, PORT, SERVER, Browser, Session, Terminal, as_account, check, show, step, until

CONFIG = pathlib.Path("/etc/openseat-studio/studio.toml")
LIST = pathlib.Path("/etc/openseat-studio/artefacts.toml")
BLOBS = pathlib.Path("/var/lib/docker-registry/docker/registry/v2/blobs/sha256")
NAME = "127.0.0.1:5000/site/terminal"
DIGEST = pathlib.Path("/run/given/digest").read_text().strip()
NOWHERE = "sha256:" + "0" * 64
PACKAGE = "Microsoft.VisualStudio.Services.VSIXPackage"
# What the pages of JupyterLab ask its server for, which could ask others.
JUPYTER = ["/tree", "/lab", "/lab/api/extensions", "/lab/api/extensions?refresh=1&query=git&page=1&per_page=30",
           "/lab/api/update", "/lab/api/news"]
TYPES = ["terminal", "code-server", "pluto", "jupyterlab", "jupyter-notebook"]
PAGES = {"terminal": "ttyd", "code-server": "workbench", "pluto": "pluto.jl",
         "jupyterlab": "jupyter-config-data", "jupyter-notebook": "jupyter-config-data"}


def extension(says):
    """The file of a small extension."""
    about = {"name": "sample", "publisher": "studio", "version": "1.0.0", "engines": {"vscode": "^1.50.0"},
             "description": says, "main": "./main.js"}
    manifest = ('<?xml version="1.0" encoding="utf-8"?><PackageManifest Version="2.0.0" '
                'xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011"><Metadata>'
                '<Identity Language="en-US" Id="sample" Version="1.0.0" Publisher="studio"/>'
                '<DisplayName>sample</DisplayName><Description>x</Description></Metadata><Installation>'
                '<InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation><Assets>'
                '<Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json"/></Assets>'
                '</PackageManifest>')
    file = io.BytesIO()
    with zipfile.ZipFile(file, "w") as out:
        out.writestr("extension.vsixmanifest", manifest)
        out.writestr("extension/package.json", json.dumps(about))
        out.writestr("extension/main.js", "exports.activate = () => {};\n")
    return file.getvalue()


class Gallery(http.server.BaseHTTPRequestHandler):
    """The mirror of the operator, with one extension."""

    file = extension("the one that was reviewed")
    asked = []

    def log_message(self, *args):
        pass

    def answer(self, body, kind):
        Gallery.asked.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == f"/files/{PACKAGE}":
            return self.answer(self.file, "application/octet-stream")
        if path == "/files/Microsoft.VisualStudio.Code.Manifest":
            with zipfile.ZipFile(io.BytesIO(self.file)) as file:
                return self.answer(file.read("extension/package.json"), "application/json")
        self.send_error(404)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        criteria = body["filters"][0]["criteria"]
        names = [c["value"].lower() for c in criteria if c["filterType"] == 7]
        at = f"http://127.0.0.1:{self.server.server_port}/files"
        files = [{"assetType": kind, "source": f"{at}/{kind}"}
                 for kind in (PACKAGE, "Microsoft.VisualStudio.Code.Manifest")]
        one = {"extensionId": "00000000-0000-4000-8000-000000000001", "extensionName": "sample",
               "displayName": "sample", "shortDescription": "x", "flags": "validated", "statistics": [],
               "categories": [], "tags": [], "publisher": {
                   "publisherId": "00000000-0000-4000-8000-000000000002", "publisherName": "studio",
                   "displayName": "studio", "flags": "verified"},
               "versions": [{"version": "1.0.0", "lastUpdated": "2026-01-01T00:00:00Z", "assetUri": at,
                             "fallbackAssetUri": at, "files": files, "properties": [
                                 {"key": "Microsoft.VisualStudio.Code.Engine", "value": "^1.50.0"}]}]}
        found = [one] if not names or "studio.sample" in names else []
        self.answer(json.dumps({"results": [{"extensions": found, "resultMetadata": []}]}).encode(),
                    "application/json")


def digest_of(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def the_list(*entries):
    LIST.write_text("".join(
        f'[[artefacts]]\nkind = "{kind}"\nartefact = "{name}"\ndigest = "{digest}"\n' for kind, name, digest in entries))


def checked():
    """`check` with the mirrors asked, as the operator runs it."""
    told = as_account("openseat-studio", "openseat-studio", "check", "--probe-external")
    return told.stdout + told.stderr


def refused(browser, preset, code):
    body = {"session_type": "terminal", "environment": {"kind": "preset", "name": preset},
            "resource_profile": "small", "backend": "boxes"}
    answer = browser.ask("POST", "/api/v1/sessions", body)
    check(f"the start from {preset}: {answer.status} {answer.text}",
          answer.status == 503 and json.loads(answer.text)["code"] == code)
    return json.loads(answer.text)


def pulls():
    listed = subprocess.run(["systemctl", "list-units", "--all", "--plain", "--no-legend", "openseat-studio-j-*"],
                            capture_output=True, text=True, check=True)
    return listed.stdout


def install(session):
    """What an editor of the session does to install an extension, with the
    environment that the Studio gave it."""
    for pid in session.processes():
        words = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        given = dict(v.split("=", 1) for v in
                     pathlib.Path(f"/proc/{pid}/environ").read_bytes().decode().split("\0") if "=" in v)
        if b"--extensions-dir" in words and "EXTENSIONS_GALLERY" in given:
            break
    else:
        raise SystemExit("FAILED: no editor with a gallery")
    place = {name: words[words.index(name.encode()) + 1].decode() for name in ("--extensions-dir", "--user-data-dir")}
    command = ["code-server", *(w for pair in place.items() for w in pair), "--install-extension", "studio.sample@1.0.0"]
    done = subprocess.run(["runuser", "-u", "studio-ana", "--", "env", "-i", *(f"{k}={v}" for k, v in given.items()),
                           *command], capture_output=True, text=True)
    return done, pathlib.Path(place["--extensions-dir"])


def open_notebook(browser, session):
    """As the button for a new notebook of Pluto does."""

    def worker():
        for pid in session.processes():
            with contextlib.suppress(FileNotFoundError, ProcessLookupError):
                if b"--worker" in pathlib.Path(f"/proc/{pid}/cmdline").read_bytes():
                    return pid
        return None

    made = browser.ask("GET", f"https://{session.host}:{PORT}/new")
    check(f"a new notebook: {made.status} {made.text[:300]}", made.status in (200, 302))
    first = until("the process of the notebook", worker, 600)
    # It looks at the packages after that.
    time.sleep(60)
    check("the notebook lives", worker() == first)
    group = show(session.unit, "ControlGroup")[0]
    killed = re.search(r"oom_kill (\d+)", pathlib.Path(f"/sys/fs/cgroup{group}/memory.events").read_text())
    check(f"it had the memory that it needs: {killed[0]}", killed[1] == "0")


def sign_in(browser, name):
    done = browser.ask("POST", "/auth/sign-in", form={"method": "local", "name": name, "password": PASSWORD})
    check(f"the sign-in: {done.status}", done.status == 303)


def notebook(name):
    step(f"the first notebook of a home, in Pluto, for {name}")
    browser = Browser()
    sign_in(browser, name)
    session = Session(browser, "pluto", profile="large")
    session.open()
    open_notebook(browser, session)
    browser.api("DELETE", session.path, 204)


def whole():
    gallery = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gallery)
    threading.Thread(target=gallery.serve_forever, daemon=True).start()

    step("the mirrors are named")
    text = CONFIG.read_text()
    text, count = re.subn(r'\["terminal", "code-server", "pluto"\]', json.dumps(TYPES), text)
    check("the types", count == 2)
    text = text.replace("max_active_per_user = 4", "max_active_per_user = 20")
    preset = '[[presets]]\nname = "{}"\nbase = "{}"\nsession_types = ["terminal"]\nresource_profiles = ["small"]\n'
    # A notebook of Pluto takes more than one GiB.
    text, count = re.subn(r'resource_profiles = \["small"\]', 'resource_profiles = ["small", "large"]', text)
    check("the profiles", count == 2)
    text += ('[[profiles]]\nname = "large"\ncpu = "2"\nmemory = "2GiB"\nprocesses = 512\n'
             '[[backends]]\nname = "boxes"\nkind = "container"\n'
             'start_timeout = "3m"\ncanary_user_a = "studio-canary-a"\ncanary_user_b = "studio-canary-b"\n'
             + preset.format("boxed", f"{NAME}@{DIGEST}")
             + f'[extensions]\ngallery_url = "http://127.0.0.1:{gallery.server_port}"\n'
             'allow_list = ["studio.sample@1.0.0;licence_checked=true"]\n')
    CONFIG.write_text(text)
    whole = [("image", NAME, DIGEST), ("extension", "studio.sample@1.0.0", digest_of(Gallery.file))]
    the_list(*whole)
    subprocess.run(["systemctl", "restart", SERVER], check=True)
    ana, ben = Browser(), Browser()

    def back():
        try:
            return ana.ask("GET", "/api/v1/errors/internal.unexpected").status == 200
        except OSError:
            return False

    until("the server is back", back)
    made = as_account("openseat-studio", "openseat-studio", "user", "role", "ana", "--add", "administrator")
    check(f"the role: {made.stderr}", made.returncode == 0)
    for browser, name in ((ana, "ana"), (ben, "ben")):
        sign_in(browser, name)

    step("check")
    # The first command of Podman for a person takes longest.
    found = until("the canaries", lambda: (t := checked()) and "did not finish in time" not in t and t, 900)
    print(found)
    for line in ("offline: every artefact in an operator mirror by digest, none would need the network",
                 "extensions: mirror http://127.0.0.1", "telemetry: no collector configured"):
        check(f"check says: {line}", line in found)

    step("pages, errors and the description")
    for path in ("/", "/sessions/new", "/errors/offline.artefact_missing"):
        page = ana.go(path)[1].text
        away = [a for a in re.findall(r'(?:src|href|action)="(?:https?:)?//([^/":]+)', page) if a != HOST]
        check(f"{path} names nobody else: {away}", not away)
    check("the entry", "mirror" in ana.go("/errors/offline.artefact_missing")[1].text)
    check("the description", ana.api("GET", "/api/v1/openapi.json", 200)["paths"])
    told = as_account("studio-ben", "openseat-studio", "error", "explain", "offline.artefact_missing")
    check(f"the command: {told.stderr}", told.returncode == 0 and "mirror" in told.stdout)

    step("each session type")
    for kind in TYPES:
        session = Session(ana, kind, profile="large")
        page = session.open()
        check(f"the page of {kind}", PAGES[kind] in page.lower())
        print(f"   {kind} runs", flush=True)
        if kind == "code-server":
            done, where = install(session)
            check(f"the extension comes from the mirror: {done.stdout} {done.stderr}",
                  done.returncode == 0 and list(where.glob("studio.sample-1.0.0*")))
            check(f"the mirror gave it: {Gallery.asked}", any(PACKAGE in a for a in Gallery.asked))
            print("   and has the extension of the mirror", flush=True)
        for path in JUPYTER if kind.startswith("jupyter") else ():
            answer = ana.ask("GET", f"https://{session.host}:{PORT}{path}")
            check(f"{path} of {kind}: {answer.status} {answer.text[:200]}", answer.status == 200)
        ana.api("DELETE", session.path, 204)

    step("a container from the mirror, by its digest")
    box = Session(ana, "terminal", "boxed", "boxes")
    box.open()
    said = Terminal(box).run("cat /run/.containerenv >/dev/null && echo in a box")
    check(f"it is a container: {said}", "in a box" in said)
    ana.api("POST", f"{box.path}/stop", 202)
    box.comes_to("stopped")
    ana.api("POST", f"{box.path}/resume", 202)
    box.comes_to("running")
    ana.api("DELETE", box.path, 204)

    step("other bytes under a digest")
    manifest = BLOBS / DIGEST[7:9] / DIGEST[7:] / "data"
    layer = json.loads(manifest.read_text())["layers"][-1]["digest"][7:]
    for what, file in (("manifest", manifest), ("layer", BLOBS / layer[:2] / layer / "data")):
        good = file.read_bytes()
        # The same manifest with one space more, and a layer with one other byte.
        changed = good.replace(b":", b": ", 1) if what == "manifest" else good[:-9] + bytes([good[-9] ^ 1]) + good[-8:]
        file.write_bytes(changed)
        # ben has nothing of the image yet.
        body = {"session_type": "terminal", "environment": {"kind": "preset", "name": "boxed"},
                "resource_profile": "small", "backend": "boxes"}
        began = ben.ask("POST", "/api/v1/sessions", body)
        check(f"the start: {began.status}", began.status == 202)
        path = f"/api/v1/sessions/{json.loads(began.text)['id']}"

        def fails():
            state = ben.api("GET", path, 200)["state"]
            check(f"it never runs with a {what} of other bytes", state != "running")
            return state == "failed"

        # A start tries again until its time is over.
        until("it fails", fails, 900)
        said = subprocess.run(["journalctl", "-u", SERVER, "-o", "cat", "-g", path.rpartition("/")[2]],
                              capture_output=True, text=True).stdout.splitlines()
        why = [line for line in said if "could not be brought" in line]
        check(f"the journal says why: {said}", why)
        print(f"   {what}: {why[-1]}", flush=True)
        ben.api("DELETE", path, 204)
        file.write_bytes(good)
    good = Session(ben, "terminal", "boxed", "boxes")
    print("   and with the right bytes it starts", flush=True)
    ben.api("DELETE", good.path, 204)

    step("other bytes from the gallery")
    Gallery.file = extension("another one of the same version")
    found = checked()
    check(f"check finds them: {found}", "gives other bytes for studio.sample at 1.0.0" in found)
    Gallery.file = extension("the one that was reviewed")

    step("what is not in the mirror")
    public = f"docker.io/site/terminal@{DIGEST}"
    lost = "sha256:" + "1" * 64
    CONFIG.write_text(text + preset.format("gone", f"{NAME}@{NOWHERE}") + preset.format("tag", f"{NAME}:1")
                      + preset.format("public", public) + preset.format("lost", f"{NAME}@{lost}"))
    the_list(*whole, ("image", "docker.io/site/terminal", DIGEST), ("image", NAME, lost))
    subprocess.run(["systemctl", "restart", SERVER], check=True)
    until("the server is back", back)
    before, began = pulls(), int(time.time())
    for name, artefact in (("gone", f"{NAME}@{NOWHERE}"), ("tag", f"{NAME}:1"), ("public", public)):
        error = refused(ben, name, "offline.artefact_missing")
        check(f"it is named: {error}", artefact in error["detail"] and error["details"]["artefact"] == artefact)
    check("nothing is brought", pulls() == before)
    asked = subprocess.run(["journalctl", "-u", "docker-registry", "-o", "cat", f"--since=@{began}"],
                           capture_output=True, text=True)
    # The journal has the days of the machine below this host too.
    check("nobody asked for it", NOWHERE not in asked.stdout)
    found = checked()
    status = ana.api("GET", "/api/v1/admin/offline", 200)
    print(json.dumps(status, indent=1))
    lacks = [(i["artefact"], i["digest"]) for i in status["items"] if i["present"] != "true"]
    check(f"the list: {lacks}",
          lacks == [(NAME, NOWHERE), (f"{NAME}:1", None), ("docker.io/site/terminal", DIGEST)])
    for word in (NOWHERE, f"{NAME}:1"):
        check(f"check names {word}", any(word in l and "offline.artefact_missing" in l for l in found.splitlines()))

    step("an image that the list has and the registry has not")
    body = {"session_type": "terminal", "environment": {"kind": "preset", "name": "lost"},
            "resource_profile": "small", "backend": "boxes"}
    began = ben.ask("POST", "/api/v1/sessions", body)
    check(f"the start: {began.status}", began.status == 202)
    path = f"/api/v1/sessions/{json.loads(began.text)['id']}"
    # Long before the time of a start is over.
    until("the reason", lambda: "offline.artefact_missing" in json.dumps(ben.api("GET", path, 200)), 60)
    time.sleep(10)
    tries = subprocess.run(["journalctl", "-u", SERVER, "-o", "cat", "-g", "a call of a start failed"],
                           capture_output=True, text=True).stdout.splitlines()
    tries = [t for t in tries if path.rpartition("/")[2] in t]
    check(f"it is tried once: {tries}", len(tries) == 1)
    ben.api("DELETE", path, 204)

    step("no list")
    LIST.unlink()
    refused(ben, "boxed", "offline.artefact_missing")


if __name__ == "__main__":
    {"whole": whole, "notebook": notebook}[sys.argv[2]](*sys.argv[3:])
