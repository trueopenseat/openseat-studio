#!/usr/bin/env python3
"""Tells what a file of editor.mjs says.

    python3 show.py output/untouched.json output/work.json
"""
import json
import sys
from collections import Counter

WINDOW = 60_000
# The first byte of a message is its kind in the protocol of the editor.
KINDS = {1: "regular", 2: "control", 3: "ack", 5: "disconnect", 6: "replay", 7: "pause", 8: "resume", 9: "keep-alive"}


def least_in_a_window(times, start, end):
    """The fewest of these times in any 60 s of the phase."""
    if end - start < WINDOW:
        return None
    # The window with the fewest starts just after an event, or at the start.
    starts = [start] + [t + 1 for t in times if t + 1 + WINDOW <= end]
    return min(sum(s <= t < s + WINDOW for t in times) for s in starts)


def most_in_a_window(times):
    return max((sum(t <= u < t + WINDOW for u in times) for t in times), default=0)


runs = [json.load(open(path)) for path in sys.argv[1:]]
bound = 0
for run in runs:
    for phase in run["phases"]:
        if phase["name"] == "untouched":
            bound = max((m[3] for m in run["messages"] if m[2] == 2 and phase["from"] <= m[0] < phase["to"]), default=0)
print(f"largest message of the untouched editor: {bound} bytes\n")
print("| Phase | Minutes | CPU % | Messages/min | Largest | Above the bound/min | In 60 s, least to most |")
print("| --- | --- | --- | --- | --- | --- | --- |")
details = []
for run in runs:
    for phase in run["phases"]:
        inside = [m for m in run["messages"] if phase["from"] <= m[0] < phase["to"]]
        sizes = [m[3] for m in inside if m[2] == 2]
        above = [m[0] for m in inside if m[2] == 2 and m[3] > bound]
        minutes = (phase["to"] - phase["from"]) / 60_000
        least = least_in_a_window(above, phase["from"], phase["to"])
        print(f"| {phase['name']} | {minutes:.1f} | {phase['cpuPercent']} | {len(sizes) / minutes:.1f} | {max(sizes, default=0)} "
              f"| {len(above) / minutes:.1f} | {least} to {most_in_a_window(above)} |")
        kinds = Counter((KINDS.get(m[4], m[4]), m[3]) for m in inside)
        details.append((phase["name"], len({m[1] for m in inside}), Counter(m[2] for m in inside), kinds.most_common(12)))
print()
for name, sockets, opcodes, kinds in details:
    print(f"{name}: {sockets} sockets, opcodes {dict(opcodes)}")
    print("   ", ", ".join(f"{n}x {kind} {size}" for (kind, size), n in kinds))
