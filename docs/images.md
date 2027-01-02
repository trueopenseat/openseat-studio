# Images for Kubernetes

The Studio on Kubernetes uses three images:

| Image | What it is | Who builds it |
| --- | --- | --- |
| `openseat/studio` | the server | we do, or you with the command below |
| `openseat/studio-agent` | the small program that starts in every session | the same |
| your own | the editors and tools of the sessions | you; there is an example |

Each one is named by its digest (`…@sha256:…`) and never by a tag: a digest
always means the same files.

## Build the two images of the Studio

On Ubuntu 24.04, with podman and what `scripts/build-deb.sh` asks for:

    podman login registry.example.com
    scripts/build-images.sh --push registry.example.com/openseat

At the end it prints the two references with their digests. They go into
`packaging/kubernetes/kustomization.yaml`: the first as the image of the
server, the second as `agent_image`. Without `--push` the images stay in your
podman. The command needs no root. It builds for the kind of processor that it
runs on.

To bring finished images into a registry of your own, copy them with a tool
that keeps the digest, such as `crane copy` or `skopeo copy --preserve-digests`.

## What is in them

Both run as a user without rights, and with a root that nobody can write.
Neither holds a setuid program or a package manager.

**The agent** is one static program. There is no system around it, and no
shell.

**The server** holds the program `openseat-studio`, the definitions of the
session types, and the files of a few packages:

| From | What | Why |
| --- | --- | --- |
| Ubuntu | C library, certificates of the public authorities, Public Suffix List | the server reads them |
| Ubuntu | `sh`, the basic commands, `tar` | the manifests copy secrets with them, and your own scripts need a shell |
| PostgreSQL | `pg_dump` and `pg_restore` of versions 15 to 19 | a backup needs the version of your database |

`packaging/images/studio/packages` is the whole list. apt checks the signature
of each package. A build takes the newest ones, so build again, or take the next
release, to get their security updates. Tools that look for known faults in
images find the list in `/var/lib/dpkg/status`.

### Licences

The Studio is under the Apache License 2.0. Each image carries the licences of
everything in it:

| | In the agent | In the server |
| --- | --- | --- |
| of the Studio | `/licenses/LICENSE`, `NOTICE` | `/usr/share/doc/openseat-studio/LICENSE`, `NOTICE` |
| of the libraries in the program | `/licenses/CRATES`, `RUST.html`, `MUSL` | `/usr/share/doc/openseat-studio/CRATES`, `RUST.html` |
| of the packages | none there | `/usr/share/doc/PACKAGE/copyright` |

The libraries in the programs are all under permissive licences. Some packages
of Ubuntu in the server are under the GPL or LGPL (the C library, the basic
commands, `tar`) or the MPL (the certificates, the Public Suffix List). They
are unchanged, and Ubuntu has their sources. Whoever passes the image on has to
be able to point to them.

## An image for sessions

`packaging/images/session/Containerfile` is an example with code-server, the
terminal, git and Python. Copy it, add what your people need, and build it:

    podman build -t registry.example.com/team/ide:1 packaging/images/session

Nothing of the Studio has to be in it. What it has to have:

- **The programs of its session types, on `PATH`**, in a version that the
  Studio takes: `code-server` 4.150.x; for the terminal `ttyd` 1.7.x and `tmux`
  3.x; for the notebooks `jupyter` with JupyterLab 4.7.x or Notebook 7.7.x and
  Jupyter Server 2.21.x.
- **A shell**, `/bin/bash` or else `/bin/sh`.
- **Files that everybody can read.** A session runs under a number that the
  image does not know, never as root, and `sudo` does not work in it.
- **Nothing that writes into the image.** Only the home, `/tmp` and
  `/run/openseat-studio` can be written. The home is a volume, so what the image
  has under `/home/openseat-studio` or `/tmp` is not seen. Put programs into
  `/opt` or `/usr/local`.
- **No `VOLUME`**, and no secret: everybody with a session can read the image.
- The processor of your nodes.

### Check it

    scripts/check-session-image.py registry.example.com/team/ide:1 code-server terminal

It needs podman. It starts each program as a session would, with the same
limits, and looks at its version:

    ok      the image makes no volume of its own
    ok      the shell is /bin/bash
    ok      code-server: code-server 4.150.0, wanted is 4.150.x
    ok      terminal: ttyd 1.7.7, wanted is 1.7.x
    ok      terminal: tmux 3.4, wanted is 3.x

Then push the image and name it in a preset, with the digest that the registry
gives it:

    podman push --digestfile digest registry.example.com/team/ide:1
    echo "registry.example.com/team/ide@$(cat digest)"

The check starts no session. Start one yourself before you give the preset to
everybody.

### Licences of the products

We publish no image with these products. You build yours, so their licences are
between you and their makers. What the example takes: code-server (MIT, with the
notices of its parts in `/opt/code-server`), ttyd (MIT), tmux (ISC), and packages
of Ubuntu. Extensions of the editor have licences of their own.
