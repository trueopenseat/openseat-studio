#!/usr/bin/python3
"""Runs one part of the suite on the node of a cluster, as root.

usage: main.py CERTIFICATE PART [STEP...]      ../kubernetes.sh starts it
  CERTIFICATE is the one of the two public names, which the browsers trust.
  PART is allocated, directory or several. With STEPs, by their names, only
  they run and what they need.
"""
import importlib
import pathlib
import sys

import runner
import world

PARTS = ("allocated", "directory", "several")


def main():
    _, certificate, part, *only = sys.argv
    if part not in PARTS:
        raise SystemExit(__doc__)
    work = pathlib.Path(certificate).resolve().parent.parent
    steps = importlib.import_module(part).STEPS
    raise SystemExit(runner.run(steps, world.World(work, several=part == "several"), only))


if __name__ == "__main__":
    main()
