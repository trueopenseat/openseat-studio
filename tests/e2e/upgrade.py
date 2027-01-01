#!/usr/bin/env python3
"""A session of ana while the package is replaced under it. `upgrade.sh`
starts this as root."""

import contextlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import session as e2e
from session import Browser, Session, Terminal, check, events, show, step, until

NEW, OLD_DEB, NEW_DEB = sys.argv[2:5]
INSTALLED = "/usr/bin/openseat-studio"
# agent.reconnect_grace, as it is without a setting.
GRACE = 120
TICKS = pathlib.Path("/home/studio-ana/ticks")


def host(program, *command, status=0):
    """A command of the server host, as its account."""
    done = subprocess.run(
        ["runuser", "-u", "openseat-studio", "--", program, "--json", *command],
        capture_output=True, text=True, cwd="/",
    )
    check(f"{command} ends with {done.returncode}: {done.stdout} {done.stderr}", done.returncode == status)
    return json.loads(done.stdout) if done.stdout else None


def install(package):
    subprocess.run(
        ["apt-get", "install", "-y", "-q", "--allow-downgrades",
         "-o", "Dpkg::Options::=--force-confold", package],
        check=True, stdout=subprocess.DEVNULL,
    )


def agents(session):
    """The agents of a session: the process, when it began, and its file."""
    found = []
    for pid in session.processes():
        try:
            if pathlib.Path(f"/proc/{pid}/comm").read_text().startswith("openseat-studio"):
                started = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
                found.append((pid, started, os.stat(f"/proc/{pid}/exe").st_ino))
        except FileNotFoundError:
            pass
    check("the session has an agent", found)
    return sorted(found)


def answers(browser):
    try:
        return browser.ask("GET", "/api/v1/me").status in (200, 401)
    except OSError:
        return False


def lives_on(session, before, adoptions, browser, since):
    """The session is the same after the server was replaced."""
    until("the server is back", lambda: answers(browser))
    until("the adoption", lambda: events("session.adopted", session.id) == ["success"] * adoptions)
    main, agent = before
    check("the unit is the same", session.main() == main)
    check("the agent is the same", agents(session) == agent)


def comes_back(session, since):
    """Its agent is there again inside the grace, with the same shell."""
    session.comes_to("running")
    until("its agent is back", session.linked, GRACE)
    print(f"   the product answers again after {time.monotonic() - since:.1f} s", flush=True)
    session.open()
    said = Terminal(session).run('echo "[$kept]"')
    check(f"the shell is the same: {said}", "[yes]" in said)
    check("the session is of its first generation", session.seen()["generation"] == 1)


def opened(browser, session):
    answer = browser.ask("POST", f"{session.path}/open")
    return json.loads(answer.text)["url"] if answer.status == 200 else None


def entered(browser, way):
    status = browser.go(way)[1].status
    check(f"the way into the session answers {status}", status in (200, 503))
    return status == 200


def longest_gap():
    ticks = [int(line) for line in TICKS.read_text().split()]
    return max(b - a for a, b in zip(ticks, ticks[1:])) / 1e9


def sign_in():
    browser = Browser()
    once = host(INSTALLED, "user", "reset-password", "ana")["one_time_password"]
    browser.sign_in("ana", once)
    return browser


def main():
    ana = Browser()
    ana.sign_in("ana", json.loads(os.environ["ANA"])["one_time_password"])

    step("a session of the version before")
    TICKS.unlink(missing_ok=True)
    kept = Session(ana, "terminal")
    kept.open()
    # What it does while nobody looks.
    Terminal(kept).run("kept=yes; { (while :; do date +%s%N >>ticks; sleep 0.2; done) & }")
    before = kept.main(), agents(kept)

    step("the upgrade is prepared by the new program")
    first = host(NEW, "upgrade", "prepare")
    print(f"   {json.dumps(first)}", flush=True)
    check("the window is open", first["step"] == "drain_opened")
    check("the session is listed", [s["session"] for s in first["sessions"]] == [kept.id])
    check("nothing is claimed that is not established", first["session_survival"] == "drain_and_stop")
    body = {"session_type": "terminal", "environment": {"kind": "preset", "name": "standard"},
            "resource_profile": "small"}
    refused = ana.ask("POST", "/api/v1/sessions", body)
    check(f"a start is refused: {refused.text}", "session.draining" in refused.text)
    second = host(NEW, "upgrade", "prepare", "--no-backup", status=1)
    check("it is not drained", second["step"] == "not_drained")
    check("the session goes on", "[yes]" in Terminal(kept).run('echo "[$kept]"'))

    # What the operator is told not to do yet, and what X-01 has to try.
    step("the package is replaced")
    since = time.monotonic()
    install(NEW_DEB)
    lives_on(kept, before, 1, ana, since)
    comes_back(kept, since)
    check(f"its work had no gap: {longest_gap()} s", longest_gap() < 2)
    # Closed again, or the restore below refuses: somebody has the store open.
    with contextlib.closing(e2e.sqlite3.connect(f"{e2e.DATABASE}?mode=ro", uri=True)) as store:
        [version] = store.execute("SELECT serving_version FROM meta").fetchone()
        closed = store.execute(
            "SELECT COUNT(*) FROM audit_events WHERE kind = 'upgrade.prepared' AND reason = 'drain_closed'"
        ).fetchone()[0]
    check(f"the new version serves: {version}", version == first["to_version"] != first["from_version"])
    check("it has closed the window", closed == 1)

    step("a backup, and a session after it")
    # What the canary showed counts for the agent that it ran.
    refused = ana.ask("POST", "/api/v1/sessions", body)
    check(f"a start waits for the canary: {refused.text}", "launcher.protection_missing" in refused.text)
    # It can end with a fault that has nothing to do with this.
    told = subprocess.run(
        ["runuser", "-u", "openseat-studio", "--", INSTALLED, "check", "--probe-external"],
        capture_output=True, text=True, cwd="/",
    ).stdout
    check(f"the canary of the new version: {told}", "canary created and removed" in told)
    place = pathlib.Path(tempfile.mkdtemp(dir="/var/tmp"))
    shutil.chown(place, "openseat-studio")
    backup = str(place / "backup")
    host(INSTALLED, "backup", "create", backup)
    later = Session(ana, "terminal")
    unknown = later.main()

    step("a restore")
    host(INSTALLED, "restore", backup, "--confirm", "sha256:0", status=1)
    since = time.monotonic()
    subprocess.run(["systemctl", "stop", e2e.SERVER], check=True)
    report = host(INSTALLED, "restore", "--dry-run", backup)
    print(f"   {json.dumps(report)}", flush=True)
    objects = [o["object"] for o in report["orphans"]]
    check(f"the later session is an orphan: {objects}", len(objects) == 1 and later.handle in objects[0])
    done = host(INSTALLED, "restore", backup, "--confirm", report["manifest_checksum"])
    check("the orphan is told of", done["orphans"] == report["orphans"])
    subprocess.run(["systemctl", "start", e2e.SERVER], check=True)
    lives_on(kept, before, 2, ana, since)
    check("the cookie of before is refused", ana.ask("GET", "/api/v1/me").status == 401)
    ana = kept.browser = sign_in()
    # The host of the session knows a browser only once it came through here.
    way = until("the way to the session", lambda: opened(ana, kept))
    # Its agent dials in again meanwhile. Until then the page says so.
    until("the way into the session", lambda: entered(ana, way), GRACE)
    comes_back(kept, since)
    # Its agent has a credential that the restored store does not know. It is
    # refused and ends, and nothing takes its object away.
    until("the end of the later session", lambda: show(later.unit, "ActiveState")[0] == "failed")
    check("its object is the same", show(later.unit, "InvocationID")[0] == unknown[1])
    known = [one["id"] for one in ana.api("GET", "/api/v1/sessions", 200)["items"]]
    check(f"the kept session alone has a record: {known}", known == [kept.id])

    def is_shown():
        found = ana.api("GET", "/api/v1/admin/orphans", 200)["items"]
        return [o["object"] for o in found] == objects

    until("an administrator sees the orphan", is_shown)
    # The operator decides about it, here to take it away.
    subprocess.run(["systemctl", "reset-failed", later.unit], check=True)
    shutil.rmtree(later.dir)

    step("the way back to the version before")
    ready = host(NEW, "upgrade", "prepare", "--end-drain")
    check("no window is open", ready["step"] == "no_drain")
    if first["rollback"] == "previous_binary":
        since = time.monotonic()
        install(OLD_DEB)
        lives_on(kept, before, 3, ana, since)
        comes_back(kept, since)
        check(f"its work had no gap: {longest_gap()} s", longest_gap() < 2)
    ana.api("DELETE", kept.path, 204)
    until("the end of the session", lambda: show(kept.unit, "ActiveState")[0] == "inactive")
    TICKS.unlink()
    shutil.rmtree(place)


if __name__ == "__main__":
    main()
