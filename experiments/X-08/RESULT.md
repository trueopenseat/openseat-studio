# X-08: activity, a silent job, and what an open editor sends

Run on 2026-12-25. **Verdict in two parts.**

- The silent job: **pass.** In 190 minutes with no browser
  the detector never called one of the four sessions idle, and it did in the
  first whole interval after the job.
- The size of the messages of code-server: **not usable, the fallback stays.**
  An editor that nobody touched sent a message of 1033 bytes. Typing in a file
  sends larger ones all the time, but typing in the terminal of the editor sent
  none above 508 bytes in five minutes. A limit by size would stop somebody who
  works in the terminal. So every message of an open editor still counts.

The two can be told apart in another way, by how many messages are longer than
38 bytes. That rule is a proposal below and is not in the code.

## What ran

| Part | Version |
| --- | --- |
| code-server | 4.150.0 |
| ttyd, tmux | 1.7.7, 3.4 |
| JupyterLab, Notebook | 4.7.0, 7.7.0 |
| Browser | headless Chromium of Playwright, 1280 by 800 |
| Host | Ubuntu 24.04, kernel 6.18.44, 4 cores, with other work on it |

    export PATH=.../code-server/bin:.../ttyd:$PATH
    node editor.mjs untouched DIR > output/untouched.json    # 73 minutes
    node editor.mjs work      DIR > output/work.json         # 80 minutes
    node silent.mjs DIR JUPYTER_BIN 190 > output/silent.json # 202 minutes
    node flood.mjs DIR 200 ; node flood.mjs DIR 200 none ; node flood.mjs DIR 60
    python3 show.py output/untouched.json output/work.json

It ran as root, each product on a Unix socket and in a group of its own of the
controller `cpuacct`, which stands for the cgroup of a session. A relay between
the browser and the socket notes the time, the size and the first byte of each
message, and nothing else of it. It agrees no compression, like the proxy of the
Studio. The sessions were not started by the Studio, and there was no agent: the
verdicts are the rule of the detector (busy kernel, or more than 5 % of one CPU
in 30 s) on the same signals.

## What the editor sends

The file and one terminal are open. "Large" is above 1033 bytes. The last two
columns are the fewest and the most messages in any 60 seconds.

| What happens | Minutes | CPU % | Messages a minute | Largest, bytes | Large in 60 s | Above 38 bytes in 60 s |
| --- | --- | --- | --- | --- | --- | --- |
| **nobody touches it** | 60 | 4.7 | 37 | 1033 | 0 to 0 | 0 to 8 |
| nobody, a job prints a line and writes a file each second | 20 | 6.9 | 256 | 159851 | 11 to 62 | 178 to 345 |
| nobody, a command prints 200 MB | 5 | 28.7 | 1359 | 97036489 | 0 to 707 | 0 to 2594 |
| **typing in the terminal** | 5 | 5.1 | 375 | 508 | **0 to 0** | 322 to 358 |
| typing in a text file | 10 | 5.6 | 342 | 2529 | 151 to 169 | 290 to 316 |
| typing in a JavaScript file | 10 | 10.3 | 874 | 8861 | 157 to 181 | 672 to 735 |
| scrolling through a file | 5 | 4.6 | 66 | 1605 | 0 to 1 | 19 to 32 |
| moving the mouse only | 3 | 4.5 | 38 | 489 | 0 to 0 | 1 to 7 |
| the debugger waits at a breakpoint | 5 | 4.8 | 36 | 64 | 0 to 0 | 0 to 6 |
| a step in the debugger each 5 s | 5 | 6.4 | 222 | 1322 | 11 to 12 | 132 to 147 |
| the debugger runs a program | 5 | 4.1 | 31 | 232 | 0 to 0 | 0 to 8 |
| the page is closed | 10 | 0.1 | 0 | none | 0 to 0 | 0 to 0 |

- The untouched editor sends two keep-alives of 13 bytes each 5 seconds, small
  answers of 36 and 38 bytes, and in its first ten minutes some 30 messages of
  up to 1033 bytes. After that at most 5 above 38 bytes came in any minute.
- A key in the terminal is one message of 52 and one of 53 bytes.
- Output that nobody reads looks like work: the page answers for each part of it
  and reads changed files again. No rule on the outside separates that from a
  person. It only keeps the session running.
- Large messages hold the paths of files, so their size depends on where the
  workspace is. A limit measured here would not fit elsewhere.

**A rule that fits these numbers:** at least 10 messages above 38 bytes in 60
seconds. The untouched editor had at most 8, scrolling at least 19, typing at
least 290. Reading without a hand on the page counts as idle. It rests on one
version, one host and one hour, and needs a second run with other extensions
before the specification takes it.

**CPU.** An open editor that nobody touches needs 4.7 % of one CPU on this host,
against a limit of 5 %. On a slower host the CPU alone would hold an open editor.
With the page closed it needs 0.1 %.

## The silent job

A Python program that prints nothing and needs a fifth of one CPU ran for 190
minutes, longer than the three hours that code-server waits for a lost page. In
code-server and ttyd it ran in the terminal, in the others in a kernel. The page
or the connection was closed after the start. The signals were read each 30 s,
374 or 375 times during the job.

| Type | Called idle during the job | CPU % during it | Kernel busy | Idle after its end | CPU % after it | Age of the product's own signal at the end |
| --- | --- | --- | --- | --- | --- | --- |
| code-server | never | 17.4 to 20.2 | does not apply | in the first whole interval | 0.1 to 0.3 | 190 minutes |
| terminal | never | 16.8 to 20.0 | does not apply | in the first whole interval | 0 to 3.4 | has none |
| JupyterLab | never | 16.7 to 20.1 | always | in the first whole interval | 0.03 | 190 minutes |
| Notebook | never | 17.3 to 20.1 | always | in the first whole interval | 0.03 | 190 minutes |

The products' own signals, the last heartbeat of code-server and the last
activity of Jupyter, stood still for the whole job: a stop that relied on them
would have ended it. A job below 5 % of one CPU outside a kernel, such as one
that waits for the network, was not run; by the rule it counts as idle.

## What else came up: the largest message

The page sends much of what a terminal prints back to the server in one message,
up to 97 MB here. The proxy of the Studio ends a socket at 16 MiB. With that
limit in the relay:

| Printed | Limit | Sockets refused | The command came to its end | The terminal was of use after it |
| --- | --- | --- | --- | --- |
| 200 MB | 16 MiB | 55 | **no**, in 180 s | no |
| 200 MB | none | 0 | yes | yes |
| 60 MB | 16 MiB | 72 | yes | yes |

The editor connects again, sends the same message again, and is refused again.

**Since then** the proxy relays a message in parts and has no limit for it.
`through-proxy.mjs`, which the tests `an_editor_*` of the proxy start, drives
the same editor behind the proxy itself (a debug build, on a busy host):

| Case | Relay | Sockets | Largest message | Came to its end |
| --- | --- | --- | --- | --- |
| 200 MB printed | in parts | 2 | 14.2 MB | yes, in 171 s, and in 155 s without a proxy; an earlier run, while other work held the host, had not ended after 180 s, nor had one without a proxy |
| 200 MB printed, the network cut once after 40 s | in parts | 2, then 2 more | 8.3 MB | yes, in 260 s |
| a text file of 30 MB opened | in parts | 2 | 31.8 MB | yes |
| a text file of 30 MB opened | with the limit of 16 MiB | 139 | refused each time with 1009 | no |

Printing made no message above 16 MiB in these runs, so they do not show the
fault that is described above. A large file does each time: the page sends its
text to the host of the extensions in one message.

## What was not tried

- Sessions that the Studio started, and the CPU number of the agent.
- Other extensions than the built-in ones, another version, another browser.
- Pluto.jl.
