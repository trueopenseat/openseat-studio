"""The manifests of `packaging/kubernetes` as an operator sets them: the one
file, with its choices taken and its values replaced. Nothing else of them is
changed, so what the suite installs is what people install."""
import pathlib
import re
import shutil

from runner import check

SPACE = "openseat-studio"
EXAMPLE_DIGEST = "sha256:" + "0123456789abcdef" * 4


def spaced(text, space):
    """The same with the namespaces named after another word, for a cluster
    that is shared with others. The names of the objects stay."""
    if space == SPACE:
        return text
    text = re.sub(r"openseat-studio-(sessions|campus)\b", rf"{space}-\1", text)
    places = (
        r"(namespace: )", r"(metadata\.name: )", r"(studio=)", r"(-n )", r"(svc/|openseat-studio\.)",
        r"(system:serviceaccount:)",
    )
    for before in places:
        behind = r"(?=\.svc)" if "svc/" in before else r'(?=[":\s]|$)'
        text = re.sub(before + SPACE + behind, rf"\g<1>{space}", text, flags=re.M)
    # The object that makes the namespace.
    return re.sub(rf"(kind: Namespace\nmetadata:\n  name: ){SPACE}$", rf"\g<1>{space}", text, flags=re.M)


def _replace(text, old, new, count=1):
    """An edit that finds what it wants to change, or says so."""
    check(f"kustomization.yaml holds {old!r} {count} times and not {text.count(old)}", text.count(old) == count)
    return text.replace(old, new)


def toml(value):
    """A value of a key. Python writes what TOML reads for all that is used."""
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, list):
        return "[" + ", ".join(toml(v) for v in value) + "]"
    return str(value) if isinstance(value, int) else f'"{value}"'


def _keys(block, keys):
    """Sets keys of one table: in the place of a line that is there, or at its
    end. None takes one away."""
    for name, value in keys.items():
        line = re.compile(rf"^( *){re.escape(name)} = .*\n", re.M)
        new = "" if value is None else f"        {name} = {toml(value)}\n"
        block = line.sub(new, block, count=1) if line.search(block) else block + new
    return block


def _artefact(image):
    """The entry of this image, which is named by its digest."""
    name, _, digest = image.partition("@")
    lines = ("[[artefacts]]", 'kind = "image"', f'artefact = "{name}"', f'digest = "{digest}"')
    return "".join(f"        {line}\n" for line in lines)


def _take(text, line):
    return _replace(text, f"\n{line}\n", "\n" + re.sub(r"#(?=\S)", "", line, count=1) + "\n")


def site(text, images, resources=(), components=(), cluster=None, campus=None, store=None,
         more="", patches=(), listed=(), next_image=None, guard=None,
         ingress="ingress-nginx"):
    """The text of the one file with these choices.

    images: studio, agent and session, by digest.
    resources, components: the lines to take the # from.
    cluster, campus: keys of the two backends. Without `campus` there is one.
    store: the file with the address of the database, for PostgreSQL, or
        another file of SQLite, which ends with .db.
    listed: images for the list of artefacts, beside the agent and the session.
    next_image: the server of the next release, for its Job.
    guard: the lists of directory/nfs-guard: the servers of the homes, other
        servers by name, and volumes.
    ingress: the namespace of the ingress controller.
    more: TOML behind the rest. patches: files beside this one.
    """
    for name in resources:
        text = _take(text, f"  #- {name}")
    if components:
        text = _take(text, "#components:")
        for name in components:
            text = _take(text, f"  #- {name}")
    server, _, digest = images["studio"].partition("@")
    text = _replace(text, "    newName: registry.example.com/openseat/studio\n", f"    newName: {server}\n")
    text = text.replace(f"    digest: {EXAMPLE_DIGEST}", f"    digest: {digest}", 1)
    text = _replace(text, f"registry.example.com/openseat/studio-agent@{EXAMPLE_DIGEST}", images["agent"], 2)
    text = _replace(text, f"registry.example.com/team/ide@{EXAMPLE_DIGEST}", images["session"])

    for image, name in (("agent", "registry.example.com/openseat/studio-agent"),
                        ("session", "registry.example.com/team/ide")):
        text = _replace(text, _artefact(f"{name}@{EXAMPLE_DIGEST}"), _artefact(images[image]))
    if listed:
        end = "      - |-\n        studio.toml=\n"
        text = _replace(text, end, "".join("\n" + _artefact(image) for image in listed) + end)
    if next_image:
        text = _take(text, "  #- name: openseat-studio-next")
        name, _, other = next_image.partition("@")
        text = _replace(text, "    #newName: registry.example.com/openseat/studio\n", f"    newName: {name}\n")
        text = _replace(text, f"    #digest: {EXAMPLE_DIGEST}\n", f"    digest: {other}\n")

    text = _replace(text, '        value: "ingress-nginx"\n', f'        value: "{ingress}"\n')
    if guard:
        block = re.search(r"^  #- target:\n(?: {4,6}#.*\n)+", text, re.M)
        check("kustomization.yaml holds the patch of the guard", block and "nfs-guard" in block[0])
        taken = re.sub(r"^( *)#(?=\S)", r"\1", block[0], flags=re.M)
        for n, values in enumerate(guard):
            old = re.search(rf'variables/{n}/expression, value: (".*")', taken)
            check(f"the patch sets the list {n}", old)
            written = ", ".join(f"'{v}'" for v in values)
            taken = taken.replace(old[0], old[0].replace(old[1], f'"[{written}]"'))
        text = text[: block.start()] + taken + text[block.end():]

    first = re.search(r"^        \[\[backends\]\]\n(?:        .*\n)+?(?=\n)", text, re.M)
    check("kustomization.yaml holds the first backend", first and 'storage_class = "studio-homes"' in first[0])
    text = text[: first.start()] + _keys(first[0], cluster or {}) + text[first.end():]
    second = re.search(r"^        #\[\[backends\]\]\n(?:        #.*\n)+", text, re.M)
    check("kustomization.yaml holds the second backend", second)
    if campus is not None:
        # The Internet is a choice of its own, which stands there as a comment.
        block = re.sub(r"^        #(?=\S)", "        ", second[0], flags=re.M)
        block = _keys(block, {"egress_destinations": None} | campus)
        text = text[: second.start()] + block + text[second.end():]
    if store:
        is_file = store.endswith(".db")
        text = _replace(text, '        path = "/var/lib/openseat-studio/data/studio.db"\n',
                        f'        path = "{store}"\n' if is_file
                        else f'        kind = "postgres"\n        url_file = "{store}"\n')
    if patches:
        listed = "".join(f"  - path: {name}\n" for name in patches)
        text = _replace(text, "\npatches:\n", f"\npatches:\n{listed}")
    # The sizes of a small machine.
    for old, new in (('cpu = "2"', 'cpu = "1"'), ('memory = "4GiB"', 'memory = "1GiB"'),
                     ("processes = 2048", "processes = 512")):
        text = _replace(text, f"        {old}\n", f"        {new}\n")
    # The digest of the next release is an example in a comment.
    text = text.replace(EXAMPLE_DIGEST, digest).rstrip("\n") + "\n"
    return text + "".join(f"        {line}".rstrip() + "\n" for line in more.splitlines())


class Copy:
    """A copy of the manifests to apply, made anew at each change."""

    def __init__(self, shipped, place, images, space=SPACE, ingress="ingress-nginx"):
        self.shipped, self.place = pathlib.Path(shipped), pathlib.Path(place)
        self.images, self.space, self.ingress = images, space, ingress

    def write(self, files=None, **choices):
        """files: further files by name, such as patches."""
        if self.place.exists():
            shutil.rmtree(self.place)
        shutil.copytree(self.shipped, self.place)
        for file in self.place.rglob("*"):
            if file.is_file():
                file.write_text(spaced(file.read_text(), self.space))
        one = self.place / "kustomization.yaml"
        one.write_text(site(one.read_text(), self.images, **({"ingress": self.ingress} | choices)))
        for name, text in (files or {}).items():
            (self.place / name).write_text(spaced(text, self.space))
        return self.place

    def toml(self):
        """The configuration in the one file."""
        text = (self.place / "kustomization.yaml").read_text().partition("studio.toml=\n")[2]
        return "".join(line.removeprefix("        ") for line in text.splitlines(keepends=True))
