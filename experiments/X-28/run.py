#!/usr/bin/env python3
"""Runs the matrix of experiment X-28 and prints one JSON line for each run.

run.py matrix|unix|slow|idle [REPEATS] [SECONDS]
"""
import json, os, pathlib, resource, shutil, subprocess, sys, tempfile, time

BIN = pathlib.Path(os.environ.get("BIN") or pathlib.Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "release")
MIB = 1024 * 1024
# Growth above the first 256 KiB of a stream; None is the default of the crate.
WINDOWS = {"256KiB": 0, "1MiB": MIB - 256 * 1024, "16MiB": 16 * MIB - 256 * 1024, "crate": None}
PORT = 18600
TICKS = os.sysconf("SC_CLK_TCK")


def usage(pid):
    stat = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    status = pathlib.Path(f"/proc/{pid}/status").read_text()
    peak = next(l for l in status.splitlines() if l.startswith("VmHWM")).split()[1]
    return {"cpu_s": (int(stat[11]) + int(stat[12])) / TICKS, "peak_mib": int(peak) // 1024}


def run(window, hop, direction, seconds, carrier="tcp", slow=None):
    global PORT
    PORT += 2
    work = pathlib.Path(tempfile.mkdtemp(prefix="x28-", dir="/dev/shm"))
    (work / "session").mkdir()
    (work / "secret").write_text("oss_agc_test\n")
    growth = [] if WINDOWS[window] is None else [str(WINDOWS[window])]
    server = f"unix:{work}/agent.sock" if carrier == "unix" else f"127.0.0.1:{PORT}"
    address = server if carrier == "unix" else f"tcp:{server}"
    children = []

    def start(*args, **kwargs):
        child = subprocess.Popen([str(a) for a in args], **kwargs)
        children.append(child)
        return child

    try:
        start(BIN / "bench", "products", work / "session")
        load = start(BIN / "bench", "load", server, work / "secret", work / "session",
                     direction, seconds, *growth, stdout=subprocess.PIPE, text=True)
        if hop:
            start(BIN / "bench", "hop", f"127.0.0.1:{PORT + 1}", server, *(slow or []))
            address = f"tcp:127.0.0.1:{PORT + 1}"
        time.sleep(0.3)
        agent = start(BIN / "agent", address, work / "session", work / "secret", *growth,
                      stderr=subprocess.DEVNULL)
        time.sleep(seconds - 0.5)
        used = {"agent": usage(agent.pid), "studio": usage(load.pid)}
        out, _ = load.communicate(timeout=120)
        result = json.loads(out)
        return {"window": window, "carrier": carrier, "hop": hop, "slow": slow,
                "direction": direction, "seconds": seconds,
                "loadavg": os.getloadavg()[0], **used, **result}
    finally:
        for child in children:
            child.kill()
            child.wait()
        shutil.rmtree(work)


def main():
    what = sys.argv[1]
    repeats = int(sys.argv[2]) if len(sys.argv) > 2 else 5
    seconds = int(sys.argv[3]) if len(sys.argv) > 3 else 10
    cases = {
        "matrix": [dict(window=w, hop=h, direction=d)
                   for h in (False, True) for w in WINDOWS for d in ("down", "up")],
        "unix": [dict(window=w, hop=False, direction=d, carrier="unix")
                 for w in WINDOWS for d in ("down", "up")],
        "slow": [dict(window=w, hop=True, direction=d, slow=[m, ms])
                 for m, ms in ((100, 10), (20, 30)) for w in WINDOWS for d in ("down", "up")],
        "idle": [dict(window="crate", hop=h, direction="idle") for h in (False, True)],
    }[what]
    for repeat in range(repeats):
        for case in cases:
            print(json.dumps({"repeat": repeat, **run(seconds=seconds, **case)}), flush=True)


if __name__ == "__main__":
    main()
