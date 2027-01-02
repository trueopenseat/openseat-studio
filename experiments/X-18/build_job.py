#!/usr/bin/python3 -I
"""build_job.py PLAN SCRATCH BUILD_ID [LAYER_LABEL]: the build of BULD-05 with the
Podman of the host, inside the job unit. PLAN is JSON: `image` or `dockerfile`
(written by the Studio) with `context`, `pull` (images by digest), `args`, `user`
and `features`, each with a directory in `files` or a `reference` to fetch.
"""
import hashlib, importlib.util, json, os, re, shlex, shutil, subprocess, sys, tarfile, io, time

plan, scratch, build = json.load(open(sys.argv[1])), sys.argv[2], sys.argv[3]
layer = sys.argv[4] if len(sys.argv) > 4 else build
LABEL = "studio.openseat.eu/build-id"
PODMAN = ["/usr/bin/podman", "--cgroup-manager=cgroupfs", "--storage-driver=overlay", f"--root={os.environ['ROOT']}", f"--runroot={os.environ['RUNROOT']}"]
started = time.time()


def say(*words):
    print(f"[{time.time() - started:6.1f}]", *words, flush=True)


def podman(*words, quiet=False):
    done = subprocess.run([*PODMAN, *words], stdout=subprocess.PIPE if quiet else None, text=True)
    if done.returncode:
        say("podman", words[0], "ended with", done.returncode)
        sys.exit(done.returncode)
    return done.stdout


def fetch(feature):
    """The files of a Feature, whose digest is checked here."""
    spec = importlib.util.spec_from_file_location("cases", os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases.py"))
    cases = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cases)
    cases.CACHE = f"{scratch}/fetched"
    os.makedirs(cases.CACHE, exist_ok=True)
    reference, digest = feature["reference"], feature["digest"]
    if reference.startswith("https://"):
        whole = body = cases.fetch(reference)
    else:
        host, _, path = reference.lower().partition("/")
        path = path.partition("@")[0].partition(":")[0]
        whole = cases.registry(host, path, "manifests", digest)
        body = cases.registry(host, path, "blobs", json.loads(whole)["layers"][0]["digest"])
        assert "sha256:" + hashlib.sha256(body).hexdigest() == json.loads(whole)["layers"][0]["digest"]
    assert "sha256:" + hashlib.sha256(whole).hexdigest() == digest, reference
    place = f"{scratch}/files-{digest[7:]}"
    shutil.rmtree(place, ignore_errors=True)
    with tarfile.open(fileobj=io.BytesIO(body)) as t:
        t.extractall(place, filter="data")
    return place


def digest_of(directory):
    """SHA-256 over the names, the modes and the content of the files."""
    all_files = hashlib.sha256()
    for where, folders, files in os.walk(directory):
        folders.sort()
        for name in sorted(files):
            path = os.path.join(where, name)
            content = hashlib.sha256(open(path, "rb").read()).hexdigest()
            all_files.update(f"{os.path.relpath(path, directory)}\0{os.stat(path).st_mode & 0o111}\0{content}\n".encode())
    return all_files.hexdigest()


def options_of(feature):
    known = {k: v.get("default", "") for k, v in (feature["metadata"].get("options") or {}).items()}
    given = feature["options"]
    given = given if isinstance(given, dict) else {"version": given} if isinstance(given, str) else {}
    text = lambda v: str(v).lower() if isinstance(v, bool) else str(v)
    return {re.sub(r"^[\d_]+", "_", re.sub(r"[^\w]", "_", k)).upper(): text(v) for k, v in {**known, **given}.items()}


common = ["build", "--jobs=1", "--pull=never", f"--layer-label={LABEL}={layer}", "--network=host"]
for image in plan["pull"]:
    podman("pull", "--quiet", image)
say("pulled")
last = [f"--label={LABEL}={build}"]
base = plan.get("image")
if plan.get("dockerfile"):
    args = [f"--build-arg={k}={v}" for k, v in (plan.get("args") or {}).items()]
    own = last if not plan["features"] else []
    podman(*common, *own, *args, f"--file={plan['dockerfile']}", f"--iidfile={scratch}/base", plan["context"])
    base = open(f"{scratch}/base").read().strip()
    say("the Dockerfile is built", base[:19])
if plan["features"]:
    user = json.loads(podman("image", "inspect", base, quiet=True))[0]["Config"].get("User") or ""
    person = plan.get("user") or user.split(":")[0] or "root"
    home = "/root" if person == "root" else f"/home/{person}"
    context = f"{scratch}/features"
    shutil.rmtree(context, ignore_errors=True)
    os.makedirs(context)
    lines = [f"FROM {base}", "USER root"]
    for feature in plan["features"]:
        files = feature.get("files") or fetch(feature)
        digest = digest_of(files)
        shutil.copytree(files, f"{context}/{digest}", dirs_exist_ok=True)
        for name, value in (feature["metadata"].get("containerEnv") or {}).items():
            lines.append(f'ENV {name}="{value}"')
        there = f"/tmp/openseat-studio-feature/{digest}"
        lines.append(f"COPY {digest} {there}")
        values = {"_REMOTE_USER": person, "_CONTAINER_USER": user or "root", "_REMOTE_USER_HOME": home, "_CONTAINER_USER_HOME": home, **options_of(feature)}
        values = " ".join(f"{k}={shlex.quote(v)}" for k, v in values.items())
        lines.append(f"RUN cd {there} && chmod +x install.sh && env {values} ./install.sh && rm -rf /tmp/openseat-studio-feature")
    lines.append(f"USER {user or 'root'}")
    open(f"{scratch}/features.Dockerfile", "w").write("\n".join(lines) + "\n")
    say("the Features are there")
    podman(*common, *last, f"--file={scratch}/features.Dockerfile", f"--iidfile={scratch}/image", context)
    base = open(f"{scratch}/image").read().strip()
say("built", base)
