# A Studio without the Internet

The Studio needs no address outside your site. Its pages, its error texts and
its API description are in the program, and it looks for no updates. It sends
no telemetry unless you name a collector of your own ([telemetry.md](telemetry.md)),
and never any to us.

What you do have to bring are the artefacts that sessions are made of. There
are two kinds: images, for presets on a container or Kubernetes backend, and the
extensions on `allow_list`. Presets on a systemd backend use what is installed
on the host.

## Images

1. Copy each image into a registry of your site.
2. Name it in the preset by its digest: `base = "registry.example.org/ide@sha256:..."`.
   Podman and the nodes of a cluster refuse other bytes than those of the digest.

On Kubernetes each session needs the image of the agent too, which `agent_image`
of the backend names.

The name has to be that of your registry, for Podman or the node asks the
registry that the name has. The digest stays the same in every registry. No session starts
from the name of a public registry, such as `docker.io`, `ghcr.io` or
`quay.io`, whatever the list below says. The Studio knows the usual ones and
not all of them.

## Extensions

Set `gallery_url` and `allow_list` in the section `[extensions]`. The editor
of each session talks to that gallery and to no other. The gallery has to give
addresses of its own for the files. The Studio takes no part in an
installation, so what the gallery serves is what a person gets.

An editor follows the gallery where it sends it. A gallery that answers for a
file with the address of another host leads editors there.

## Products on the host

Install them from a mirror of your distribution or carry them in. code-server
and the Jupyter products would look for updates, news and extensions by
themselves; the Studio starts them with that switched off. The extension
manager of JupyterLab shows what is installed and installs nothing.

One case is left. When a person opens the first notebook of a home in Pluto,
Julia asks `pkg.julialang.org` for its list of packages, and again when the
list on the host is older than seven days. The notebook works without an
answer. To stop the question too, make `julia` a small program that switches
it off, in the place where the Studio finds it, such as `/usr/local/bin/julia`:

```sh
#!/bin/sh
export JULIA_PKG_OFFLINE=true
exec /opt/julia/bin/julia "$@"
```

Julia then uses the packages that the host and the home have, and looks for no
others. No setting of the Studio names another source for them.

## The list of artefacts

Write down what your mirrors have, in `/etc/openseat-studio/artefacts.toml`:

```toml
[[artefacts]]
kind = "image"
artefact = "registry.example.org/ide"   # as in the preset, without the digest
digest = "sha256:..."
tags = ["latest"]                       # optional: tags that it has too

[[artefacts]]
kind = "extension"
artefact = "redhat.yaml@1.15.0"
digest = "sha256:..."                   # of the .vsix file
platform = "linux-x64"                  # optional: see below
```

An extension with a file for each platform has an entry for each, with the
platform in the words of the gallery: `linux-x64`, `linux-arm64`. The account
of the server has to be able to read the file. It is read each time, so a
change needs no restart. On Kubernetes the list is a part of
`packaging/kubernetes/kustomization.yaml`; applying a change of it starts the
server anew, and the sessions go on.

| The list | A start or resume with an image |
| --- | --- |
| names the digest | goes on |
| does not name it, or the preset has only a tag | is refused with `offline.artefact_missing`; nothing is fetched. On Kubernetes a tag is `environment.forbidden_property` |
| is not there, or is a link to something that is not there | is refused in the same way |
| cannot be used | is refused in the same way |

So a site with images needs the list, with or without the Internet. The Studio
believes it: an image that is in the list and not in the registry is found when
Podman or the node asks. With Podman the session then shows the same code and is
not tried again. It fails when the time for a start is over.

An extension that is not in the list stops no session. Nothing is fetched for
it: the editor asks your gallery and no other.

## What is missing

`openseat-studio admin offline status` lists every artefact that is needed,
with its digest, its mirror, and whether the list has it. `openseat-studio
check` says the same and asks no mirror. Without a list, or with one that
cannot be used, both say why nobody can tell.

`openseat-studio check --probe-external` asks the gallery too. It reports an
extension that the gallery does not have or that is not on `allow_list`, a file
with another digest than the list names for its platform, a digest of the list
that no file has, and an answer or a file that leads an editor to another
address. All of it has to come within 30 seconds; what does not is named, and
is no pass.
