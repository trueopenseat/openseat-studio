#!/usr/bin/env python3
"""Pools the runs of run.py: one line for each case, the worst repeat named.

show.py FILE...
"""
import collections, json, sys

cases = collections.defaultdict(list)
for name in sys.argv[1:]:
    for line in open(name):
        r = json.loads(line)
        path = "hop" if r["hop"] else "direct"
        if r["slow"]:
            path = "%d Mbit/s, %d ms" % tuple(r["slow"])
        cases[r["carrier"], path, r["direction"], r["window"]].append(r)

print("| Carrier | Path | Transfer | Window | Echo p50 | Echo p99 (min..max) | Request p50 | Request p99 (min..max)"
      " | Longest first byte | MB/s | Agent CPU s / MiB | Studio CPU s / MiB | Load |")
print("| --- " * 13 + "|")
for key, runs in cases.items():
    def of(*names):
        values = []
        for r in runs:
            for n in names:
                r = r[n]
            values.append(r)
        return [v for v in values if v is not None] or [0]
    def mid(values):
        return sorted(values)[len(values) // 2]
    def spread(values):
        return "%.1f..%.1f" % (min(values), max(values))
    print("|", " | ".join([*key,
        "%.1f" % mid(of("echo_ms", "p50")), spread(of("echo_ms", "p99")),
        "%.1f" % mid(of("request_ms", "p50")), spread(of("request_ms", "p99")),
        "%.0f" % max(of("first_byte_ms", "max")), "%.0f" % mid(of("transfer_mb_per_s")),
        "%.1f / %d" % (mid(of("agent", "cpu_s")), max(of("agent", "peak_mib"))),
        "%.1f / %d" % (mid(of("studio", "cpu_s")), max(of("studio", "peak_mib"))),
        spread(of("loadavg"))]), "|")
    for r in runs:
        if r["errors"]:
            print("errors:", key, r["errors"], file=sys.stderr)
