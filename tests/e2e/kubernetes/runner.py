"""Named steps, each bound to the acceptance cases that it tries.

A step that fails is told by its name, and the others go on, so that one run
shows all that is wrong. A step that could not run counts as a failure too:
the suite never passes by leaving something out.
"""
import subprocess
import time
import traceback


class Failed(Exception):
    """Something is not as it has to be."""


def check(what, holds):
    if not holds:
        raise Failed(what)


def equal(what, wanted, found):
    check(f"{what}: wanted {wanted!r}, found {found!r}", wanted == found)


def has(what, part, whole):
    check(f"{what}: no {part!r} in {str(whole)[-1500:]!r}", part in whole)


def until(what, ready, seconds=60, every=0.5):
    """Waits for something that is not at once, and gives it."""
    end = time.monotonic() + seconds
    while True:
        found = ready()
        if found:
            return found
        check(f"not in {seconds} s: {what}", time.monotonic() < end)
        time.sleep(every)


class Step:
    def __init__(self, act, cases, needs):
        self.act, self.cases, self.needs = act, cases, needs
        self.name = act.__name__.replace("_", " ")


class Steps(list):
    """The steps of one part, in their order."""

    def step(self, *cases, needs=()):
        def take(act):
            # A name for each, also for `needs`, which takes the functions.
            self.append(Step(act, cases, [n.__name__.replace("_", " ") for n in needs]))
            return act

        return take

    def chosen(self, names):
        """These, and what they need."""
        by_name = {step.name: step for step in self}
        wanted, open_ = set(), [n.replace("_", " ") for n in names]
        while open_:
            name = open_.pop()
            if name not in by_name:
                raise SystemExit(f"there is no step {name!r}")
            if name not in wanted:
                wanted.add(name)
                open_ += by_name[name].needs
        return [step for step in self if step.name in wanted]


def _reason(error):
    """What a person reads. A fault of a step itself shows where it is."""
    if isinstance(error, Failed):
        return str(error)
    if isinstance(error, SystemExit):
        # That of the client of session.py.
        return str(error).removeprefix("FAILED: ")
    if isinstance(error, subprocess.TimeoutExpired):
        return f"no end in {error.timeout} s: {error.cmd}"
    return traceback.format_exc()


def run(steps, world, only=()):
    """Runs them and prints a line for each, and one for each case. Gives the
    exit code."""
    results, reasons = {}, []
    for step in steps.chosen(only) if only else steps:
        missing = [n for n in step.needs if results.get(n) != "ok"]
        if missing:
            results[step.name] = "NOT RUN"
            needed = ", ".join(f'"{n}"' for n in missing)
            print(f"NOT RUN  {step.name}: it needs {needed}", flush=True)
            continue
        began = time.monotonic()
        try:
            step.act(world)
        except (Exception, SystemExit) as error:  # Any end but a return is a failure.
            results[step.name] = "FAILED"
            reasons.append((step.name, _reason(error)))
            print(f"FAILED   {step.name}: {reasons[-1][1]}", flush=True)
        else:
            results[step.name] = "ok"
            print(f"ok       {step.name}  ({time.monotonic() - began:.0f} s)", flush=True)

    print("\nThe cases:")
    cases = {}
    for step in steps:
        if step.name in results:
            for case in step.cases:
                cases.setdefault(case, []).append(results[step.name])
    for case, found in sorted(cases.items(), key=lambda c: _order(c[0])):
        whole = next((r for r in ("FAILED", "NOT RUN") if r in found), "passed")
        print(f"{case}  {whole}")
    if reasons:
        print("\nWhat failed:")
        for name, why in reasons:
            print(f"- {name}: {why.splitlines()[0] if why.count(chr(10)) < 2 else why}")
    counted = [list(results.values()).count(r) for r in ("ok", "FAILED", "NOT RUN")]
    print("\n{} passed, {} failed, {} not run".format(*counted), flush=True)
    return 0 if results and counted[0] == len(results) else 1


def _order(case):
    head, _, number = case.rpartition("-")
    return head, int(number) if number.isdigit() else 0
