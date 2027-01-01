#!/usr/bin/python3 -I
"""cases.py OUT ROOT...: for each devcontainer.json below each ROOT, one line of
JSON with what a resolver job would give the Studio, and what the reference
tool says to the same file. In the test machine only. A ROOT that is a file is
one of own.py: its cases get a registry and an image label of their own.

What the resolver would give is fetched here and not taken from the tool, so
that the tool is no witness of its own case.
"""
import concurrent.futures, hashlib, http.server, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile, threading
import urllib.error, urllib.request

HERE = "/root/x18"
CACHE = f"{HERE}/cache"
LOCK = threading.Lock()
TOKENS = {}
MANIFESTS = ", ".join(
    "application/vnd." + kind
    for kind in (
        "oci.image.manifest.v1+json",
        "docker.distribution.manifest.v2+json",
        "oci.image.index.v1+json",
        "docker.distribution.manifest.list.v2+json",
    )
)


def loose(text):
    """JSON with comments and trailing commas, for this script only."""
    out, i, quoted = [], 0, False
    while i < len(text):
        c = text[i]
        if quoted:
            out.append(text[i : i + 2] if c == "\\" else c)
            i += 2 if c == "\\" else 1
            quoted = c != '"'
            continue
        if text.startswith("//", i):
            i = len(text) if (e := text.find("\n", i)) < 0 else e
            continue
        if text.startswith("/*", i):
            i = text.index("*/", i) + 2
            continue
        quoted = c == '"'
        out.append(c)
        i += 1
    return json.loads(re.sub(r",(\s*[}\]])", r"\1", "".join(out)))


def fetch(url, accept=None, token=None):
    """The body of an answer. Kept, so that every case sees the same registry."""
    name = f"{CACHE}/{hashlib.sha256(url.encode()).hexdigest()}"
    if os.path.exists(name):
        body = open(name, "rb").read()
        if not body:
            raise LookupError(url)
        return body
    request = urllib.request.Request(url, headers={"Accept": accept or "*/*"})
    if token:
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    try:
        body = urllib.request.urlopen(request, timeout=60).read(64 << 20)
    except urllib.error.HTTPError as e:
        if e.code not in (401, 403, 404):
            raise
        body = b""
    with open(f"{name}.{threading.get_ident()}", "wb") as f:
        f.write(body)
    os.rename(f.name, name)
    if not body:
        raise LookupError(url)
    return body


def registry(host, path, kind, what):
    server = "registry-1.docker.io" if host == "docker.io" else host
    realm = {"ghcr.io": "https://ghcr.io/token?", "docker.io": "https://auth.docker.io/token?service=registry.docker.io&"}
    url = f"https://{server}/v2/{path}/{kind}/{what}"
    token = None
    if host in realm and not os.path.exists(f"{CACHE}/{hashlib.sha256(url.encode()).hexdigest()}"):
        with LOCK:
            if path not in TOKENS:
                try:
                    ask = f"{realm[host]}scope=repository:{path}:pull"
                    TOKENS[path] = json.load(urllib.request.urlopen(ask, timeout=60))["token"]
                except urllib.error.HTTPError:
                    TOKENS[path] = None
            token = TOKENS[path]
    return fetch(url, MANIFESTS if kind == "manifests" else None, token)


def image_config(name):
    """The configuration of an image, for its label and its user."""
    first, _, rest = name.partition("/")
    if not rest or not re.search(r"[.:]|^localhost$", first):
        name = f"docker.io/{name if rest else 'library/' + name}"
    host, _, path = name.partition("/")
    if "@" in path:
        path, _, version = path.partition("@")
        path = path.rsplit(":", 1)[0]
    else:
        path, _, version = path.partition(":")
    manifest = json.loads(registry(host, path, "manifests", version or "latest"))
    if "manifests" in manifest:
        right = [m for m in manifest["manifests"] if m["platform"].get("architecture") == "amd64" and m["platform"].get("os") == "linux"]
        manifest = json.loads(registry(host, path, "manifests", right[0]["digest"]))
    return json.loads(registry(host, path, "blobs", manifest["config"]["digest"])).get("config") or {}


def in_archive(body):
    with tarfile.open(fileobj=io.BytesIO(body)) as t:
        for m in t:
            if m.name.lstrip("./") == "devcontainer-feature.json":
                return t.extractfile(m).read(1 << 20).decode()
    raise LookupError("no devcontainer-feature.json")


def feature(reference, folder):
    """The digest and the metadata of a Feature."""
    if reference.startswith("."):
        with open(os.path.join(folder, reference, "devcontainer-feature.json")) as f:
            text = f.read()
        return {"digest": "sha256:" + hashlib.sha256(text.encode()).hexdigest(), "metadata": text}
    if reference.startswith("https://"):
        body = fetch(reference)
        return {"digest": "sha256:" + hashlib.sha256(body).hexdigest(), "metadata": in_archive(body)}
    host, _, path = reference.lower().partition("/")
    if "." not in host:
        raise LookupError(f"not a registry: {host}")
    if "@" in path:
        path, _, version = path.partition("@")
        path = path.rsplit(":", 1)[0]
    else:
        path, _, version = path.partition(":")
    body = registry(host, path, "manifests", version or "latest")
    manifest = json.loads(body)
    text = manifest.get("annotations", {}).get("dev.containers.metadata")
    if not text:
        text = in_archive(registry(host, path, "blobs", manifest["layers"][0]["digest"]))
    return {"digest": "sha256:" + hashlib.sha256(body).hexdigest(), "metadata": text}


def closure(config, folder):
    """Every Feature that the file reaches, and the names that `installsAfter` has."""
    found, missing = {}, {}
    todo = [(name, True) for name in config.get("features") or {}]
    while todo:
        name, whole = todo.pop()
        if name in found or name in missing:
            continue
        try:
            found[name] = feature(name, folder)
        except (LookupError, OSError, ValueError, tarfile.TarError) as e:
            missing[name] = f"{type(e).__name__}: {e}"
            continue
        if whole:
            about = loose(found[name]["metadata"])
            todo += [(n, True) for n in about.get("dependsOn") or {}]
            todo += [(n, False) for n in about.get("installsAfter") or []]
    return found, missing


def base_of(config, folder):
    """The external image that the last or the named stage of a Dockerfile rests on."""
    if config.get("image"):
        return config["image"]
    build = config.get("build") or {}
    file = build.get("dockerfile") or config.get("dockerFile")
    if not file:
        return None
    known, stages, last = {}, {}, None
    for line in open(os.path.join(folder, file)):
        words = line.split()
        if not words:
            continue
        if words[0].upper() == "ARG" and last is None:
            name, _, value = words[1].partition("=")
            known[name] = str((build.get("args") or {}).get(name, value.strip("\"'")))
        if words[0].upper() == "FROM":
            words = [w for w in words if not w.startswith("--")]
            image = re.sub(r"\$\{?(\w+)(?::?-([^}]*))?\}?", lambda m: known.get(m[1]) or m[2] or "", words[1])
            last = stages.get(image, image)
            if len(words) > 3:
                stages[words[3]] = last
            if build.get("target") and words[-1] == build["target"]:
                break
    return last


def ask_tool(workspace, path, merged=True, docker="/bin/true"):
    """What the tool says, or in one line why it says nothing."""
    command = [f"{HERE}/node/bin/node", f"{HERE}/cli/devcontainer.js", "read-configuration", f"--docker-path={docker}"]
    command += [f"--workspace-folder={workspace}", f"--config={path}", "--include-features-configuration"]
    command += ["--include-merged-configuration"] * merged
    with tempfile.TemporaryDirectory() as home:
        env = {"PATH": "/usr/bin:/bin", "HOME": home, "TMPDIR": home}
        done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=300)
    if done.returncode or not done.stdout:
        lines = [l for l in done.stderr.splitlines() if re.search(r"[Ee]rror|ERR|not found|Circular|not supported|could not", l)]
        return {"error": (lines or done.stderr.splitlines()[-1:])[0][:300]}
    answer = json.loads(done.stdout)
    sets = (answer.get("featuresConfiguration") or {}).get("featureSets") or []
    return {
        "container_folder": answer["workspace"]["workspaceFolder"],
        "reference": {
            "order": [[s["sourceInformation"]["userFeatureId"], s["features"][0]["value"]] for s in sets],
            "merged": answer.get("mergedConfiguration"),
        },
    }


class Registry(http.server.BaseHTTPRequestHandler):
    """Serves the Features of own.py."""

    blobs = {}

    def do_GET(self):
        parts = self.path.split("/")
        body = self.blobs.get(parts[-1]) or self.blobs.get("/".join(parts[2:-2]) + ":" + parts[-1])
        self.send_response(200 if body else 404)
        self.end_headers()
        self.wfile.write(body or b"")

    def log_message(self, *_):
        pass


def manifest_of(metadata):
    """A manifest with the archive of the Feature behind it."""
    text, out = json.dumps(metadata).encode(), io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        info = tarfile.TarInfo("./devcontainer-feature.json")
        info.size = len(text)
        t.addfile(info, io.BytesIO(text))
    layer = "sha256:" + hashlib.sha256(out.getvalue()).hexdigest()
    Registry.blobs[layer] = out.getvalue()
    manifest = {
        "schemaVersion": 2,
        "config": {"mediaType": "application/vnd.devcontainers", "digest": "sha256:" + "0" * 64, "size": 2},
        "layers": [{"mediaType": "application/vnd.devcontainers.layer.v1+tar", "digest": layer, "size": len(out.getvalue())}],
        "annotations": {"dev.containers.metadata": text.decode()},
    }
    return json.dumps(manifest).encode()


def own_case(place, one):
    workspace = f"/w/x18/{place}"
    shutil.rmtree(workspace, ignore_errors=True)
    config_path = one.get("config_path", ".devcontainer/devcontainer.json")
    path = f"{workspace}/{config_path}"
    os.makedirs(os.path.dirname(path))
    text = json.dumps(one["config"])
    open(path, "w").write(text)
    found = {}
    for reference, metadata in one.get("features", {}).items():
        body = json.dumps(metadata).encode()
        if reference.startswith("."):
            folder = os.path.join(os.path.dirname(path), reference)
            os.makedirs(folder)
            open(f"{folder}/devcontainer-feature.json", "wb").write(body)
        else:
            whole = manifest_of(metadata)
            _, _, name = reference.lower().partition("/")
            Registry.blobs[name if ":" in name else f"{name}:latest"] = whole
            digest = hashlib.sha256(whole).hexdigest()
        found[reference] = {"digest": f"sha256:{hashlib.sha256(body).hexdigest() if reference.startswith('.') else digest}", "metadata": body.decode()}
    # One path of a local Feature can be written in many ways.
    names = list(one["config"].get("features", {})) + [n for m in one.get("features", {}).values() for n in m.get("dependsOn", {})]
    for name in names:
        if name not in found:
            short = "./" + os.path.normpath(name)
            found[name] = found[short]
            os.makedirs(os.path.join(os.path.dirname(path), name.split("/..")[0]), exist_ok=True)
    label = one.get("label")
    docker = f"{workspace}/docker"
    image = [{"Id": "x", "Config": {"User": "", "Env": [], "Labels": {"devcontainer.metadata": json.dumps(label)} if label else {}}}]
    with open(docker, "w") as f:
        f.write("#!/bin/sh\n[ \"$1$2$3\" = inspect--typeimage ] && cat <<'E'\n" + json.dumps(image) + "\nE\nexit 0\n")
    os.chmod(docker, 0o755)
    out = {"name": one["name"], "workspace": workspace, "config_path": config_path, "config": text, "label": json.dumps(label) if label else None, "found": found}
    out |= ask_tool(workspace, path, docker=docker)
    if "reference" in out:
        out["reference"]["merged"].pop("configFilePath")
    return out


def own_cases(file):
    """One after the other: two cases can have the same name in the registry."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 5018), Registry)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for place, one in enumerate(json.load(open(file))):
        Registry.blobs.clear()
        yield own_case(place, one)
    server.shutdown()


def case(file):
    """One line. `reference` is what the tool said, or `error` why it said nothing."""
    path = os.path.abspath(file)
    at = re.search(r"(\.devcontainer/(?:[^/]+/)?)?\.?devcontainer\.json$", path)
    workspace, config_path = path[: at.start()].rstrip("/"), path[at.start() :]
    if at.group() == "devcontainer.json":  # not a place where a configuration is found
        return None
    with open(path, "rb") as f:
        text = f.read().decode()
    # A template is filled in as the tool does it, with the defaults of its options.
    template = os.path.join(workspace, "devcontainer-template.json")
    if os.path.exists(template):
        options = loose(open(template).read()).get("options") or {}
        copy = f"{HERE}/filled/{os.path.basename(workspace)}"
        shutil.rmtree(copy, ignore_errors=True)
        shutil.copytree(workspace, copy, symlinks=True)
        for d, _, files in os.walk(copy):
            for name in files:
                full = os.path.join(d, name)
                old = open(full, errors="surrogateescape").read()
                new = re.sub(r"\$\{templateOption:\s*(\w+)\s*\}", lambda m: str(options.get(m[1], {}).get("default", "")), old)
                open(full, "w", errors="surrogateescape").write(new)
        workspace, path = copy, os.path.join(copy, config_path)
        text = open(path).read()
    out = {"name": os.path.relpath(file, f"{HERE}/corpus"), "workspace": workspace, "config_path": config_path, "config": text}
    folder = os.path.dirname(path)
    try:
        config = loose(text)
    except ValueError:
        config = {}
    out["found"], out["missing"] = closure(config, folder)
    try:
        base = base_of(config, folder)
        about = image_config(base) if base else {}
        out["label"] = (about.get("Labels") or {}).get("devcontainer.metadata")
    except (LookupError, OSError, ValueError) as e:
        out["missing"]["image"] = f"{type(e).__name__}: {e}"
    # What Compose says is not asked for: only the order of the Features is.
    return out | ask_tool(workspace, path, merged="dockerComposeFile" not in config)


def main():
    os.makedirs(CACHE, exist_ok=True)
    os.makedirs(f"{HERE}/filled", exist_ok=True)
    files = []
    for root in sys.argv[2:]:
        if os.path.isfile(root):
            with open(sys.argv[1], "w") as out:
                out.writelines(json.dumps(one) + "\n" for one in own_cases(root))
            return
        for d, _, names in sorted(os.walk(root)):
            files += [os.path.join(d, n) for n in names if n in ("devcontainer.json", ".devcontainer.json")]
    with concurrent.futures.ThreadPoolExecutor(4) as pool, open(sys.argv[1], "w") as out:
        for one in pool.map(case, files):
            if one:
                out.write(json.dumps(one) + "\n")
                out.flush()


if __name__ == "__main__":
    main()
