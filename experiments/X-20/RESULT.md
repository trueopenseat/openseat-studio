# X-20: what stops a hostile script

Run on 2026-12-26 on Ubuntu 24.04 with kernel 6.18, 4 shared processors,
`starlark` 0.14.3. Verdict: **pass** for the worker process, **fail** for the
limits of the crate on their own.

    cargo run    in X-20, prints output.txt

Each script runs in a process of its own. `library` has the limits of the crate
(1,000,000 ticks, 64 MiB of heap, 64 calls), with 4 GiB and 10 s around it only
to protect the machine. `system` has 256 MiB of address space, 1 s of processor
time and a deadline of 2 s. `both` has all of them, as the server does.

24 scripts, one table each in [output.txt](output.txt):

| | `library` | `system` | `both` |
| --- | --- | --- | --- |
| Longest | 10.0 s, killed from outside (3 scripts) | 2.0 s | 1.4 s |
| Most memory | 2653 MiB | 246 MiB | 244 MiB |

- **The limits of the crate do not bound a script.** They are looked at every
  thousand calls and loop passes. A search in a long text, a chain of text
  replacements and a growing integer each ran until the deadline. A dict of
  900,000 entries that was copied 100 times took 2.6 GiB and *succeeded*,
  because the tables of a dict are not counted.
- **The process bounds every one of them.** Nothing took more than 1.4 s or
  244 MiB with both sets of limits.
- **The evaluator cannot run inside the server.** Seven scripts ended the whole
  process: an allocation that failed, a panic, or a stack overflow. Brackets
  nested 30,000 deep in a source of 60 KB are enough, before any limit of the
  crate exists. Some of these ends are a panic with exit status 101 and no
  signal, so every end without an answer has to count as a limit.
- `load()` was refused, `open` does not exist, a loop outside a function and
  recursion are errors of the language.
- A script that prints wrote 490 MB before its tick limit. The reader has to
  drop what is above its cap and go on reading.
- With equal soft and hard limits of processor time the kernel sends `SIGKILL`,
  which looks like the deadline. A hard limit above the soft one gives
  `SIGXCPU`, which can be told apart.
- A harmless script takes 5 to 14 ms with the start of its process.

What the server does with it is tested in `crates/openseat-studio-cli/tests/script.rs`,
with the same kinds of script against its own worker, and many at once.

Not run: another architecture, and a machine with less than 256 MiB free.
