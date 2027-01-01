# X-18: a devcontainer.json, its Features and a build in a job unit

Run on 2026-12-31 and 2027-01-01 on Ubuntu 24.04 with kernel 6.8.0-155, podman
4.9.3+ds1-1ubuntu0.2, 4 processors and 4 GB that others used as well.
Reference tool: `@devcontainers/cli` 0.93.0 on Node.js 22.24.0.

Verdict: **pass** for the merge and the order of Features. **Pass on Ubuntu
24.04** for the build, with two parts of the protocol **not run**: Debian 13,
and the trial container of an image of 5 GiB. So X-18 as a whole is still open.

All as root in a test machine, never elsewhere, because it runs the files of
strangers:

    setup.sh                                 the tool and the corpus, in /root/x18
    cases.py OUT ROOT...                     what the tool says to each file
    own.py                                   cases by hand and by chance, for cases.py
    x18-compare FILE...                      the same files through the types crate (compare/)
    build.sh part-main.sh                    and the other part-*.sh
    build.sh clean

## Merge and order

| | 155 files of four repositories of the specification | 173 own cases |
| --- | --- | --- |
| Same merged configuration and same order | 101 | 121 |
| Compose, same order; the merged form was not asked | 27 | |
| **Different** | **0** | **0** |
| Refused by both | 12 | 52, all circles |
| Refused by the Studio only | 12 | |
| Refused by the tool only | 3 | |
| With several Features, in the same order | 49 | 107 |

- The Studio alone refuses names of Features that it does not take (8) and
  variables of the host (3). One Feature could not be fetched by the script of
  this experiment. The tool alone ended where an image or a Dockerfile of a
  template was missing.
- What a start would get: 77 a session, 30 no session because of Compose, 18
  because of a Feature, 16 `privileged`, 7 `capAdd`, 3 `build.options`, 3
  variables of the host, 1 `securityOpt`.
- `${PATH}` in the `containerEnv` of a Feature is the variable of the image. 18
  files have a Feature with one, so the rule against unknown variables cannot
  hold there.
- The tool does not start without a container program; `/bin/true` is enough.
- 83 cases with the answers of the tool are a test of the crate.

## The build

In a unit with a private network, 2 GiB, 2 processors and 512 processes, as an
account with subordinate ids. The only way out is a program at
`127.0.0.1:3128` that passes connections to a listing proxy outside.

- **It builds.** A Dockerfile of two stages as the crate writes it, two Features
  of a registry and a local one: 287 s with an empty storage.
- **Only listed hosts are reached.** From a step a listed host gives 200, one
  that is not listed 403, as do the loopback and the metadata address. Without
  the proxy there is no network at all.
- **No directory of the host is seen, but `/sys` is.** `--network=host` binds the
  one of the host, so a step can read the names of its units. It could not write
  a limit, make a group or load a rule of AppArmor. Root in the step is the
  account of the job, with the usual capabilities of a container in its own
  namespace; `mount` is refused.
- **The cache holds.**

| Build | Layers used again | Time |
| --- | --- | --- |
| Unchanged, same label of the layers | 15 | 10.9 s |
| Unchanged, other label of the layers | 15 | 10.4 s and 7.7 s |
| A file of the local Feature changed | 12, the Feature is installed anew | 6.8 s |
| Unchanged after that | 15 | 4.5 s |

- **Removal by label is safe, and takes the cache with it.** A layer on top of an
  earlier build keeps the label of that build. Removing the first build removed
  the cache of the second as well; the finished image of the second still
  started. An image that a container uses is refused.
- **The limits hold.** Too much memory ends the step with 137, too many
  processes with `Cannot fork`. Stopping the unit ends the step.
- **The tool reads Features through the proxy** when it has the variables. It
  also asks for its index of Features at `containers.dev`, and does without.
- **Seven files of the corpus were built** from the plan of the crate to an
  image, with 2 to 9 Features ([output-builds.txt](output-builds.txt)): six of
  the tests of the tool in 7 to 290 s, and `base-debian` of the official images
  in 23 minutes, because its Feature `git` compiles Git.
- **The list of hosts is the work of the operator.** `base-debian` failed twice
  before `api.github.com` and `codeload.github.com` were listed. `base-alpine`
  needs `dl-cdn.alpinelinux.org` besides, and was not built to its end. Each time
  the line of the proxy named the host.
- **The first container of an image copies all of it**, whatever the mapping, so
  the storage needs twice the size:

| Image, in files of 64 KiB | Built in | `keep-id`, first | `keep-id:uid=1000,gid=1000`, first | Second |
| --- | --- | --- | --- | --- |
| 1 GiB | 202 s | 69 s | 83 s | 1.3 s |
| 2 GiB | 594 s | 106 s | 87 s | 0.5 to 2.0 s |

  For 5 GiB that gives some 4 to 7 minutes, by calculation and not by a run.
  Only the second mapping lets the person write the home of the image.
- While the layer of an image is written Podman holds it four times. That is why
  the image of 5 GiB could not be made: the disk of the machine ran short and
  the build was stopped.

Raw output: `output-*.txt`.

Not run: Debian 13, for which there is no machine; an image of 5 GiB; another
architecture; a quiet machine, so the times are upper bounds; the merged form of
Compose files. The refused forms of a Dockerfile are tests of the crate and were
not given to Podman.
