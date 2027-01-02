# Some files of the corpus, from the plan that the Studio makes to an image.
start_egress
W=$RUN/scratch/corpus; rm -rf $W; mkdir -p $W
C=cli/src/test/container-features/configs
D=/.devcontainer/devcontainer.json
while read -r name; do
    [ -n "$name" ] || continue
    rm -rf $W/one; mkdir -p $W/one
    $HERE/run/x18-compare plan $HERE/cases-corpus.jsonl "$name" >$W/plan.json 2>$W/error || { echo "NO PLAN $name: $(tail -2 $W/error | head -1 | cut -c1-300)"; continue; }
    python3 -I - "$name" $W <<'P' || continue
import json, os, runpy, shutil, subprocess, sys, hashlib
name, w = sys.argv[1:]
c = runpy.run_path("/root/x18/run/cases.py")
case = next(d for d in map(json.loads, open("/root/x18/cases-corpus.jsonl")) if d["name"] == name)
plan = json.load(open(f"{w}/plan.json"))
root = case["workspace"]
place = os.path.join(root, os.path.dirname(case["config_path"]))
def pinned(image):
    host, _, path = image.partition("/")
    path, _, digest = path.partition("@")
    path, _, tag = path.partition(":")
    digest = digest or "sha256:" + hashlib.sha256(c["registry"](host, path, "manifests", tag or "latest")).hexdigest()
    return f"{host}/{path}@{digest}"
if plan["build"]:
    b = plan["build"]
    shutil.copytree(f"{root}/{b['context']}", f"{w}/one/context", symlinks=True)
    x = ["/root/x18/run/x18-compare", "dockerfile", f"{root}/{b['dockerfile']}"]
    env = {"ARGS": json.dumps(b["args"])}
    said = subprocess.run(x, env=env, capture_output=True, text=True).stdout
    if said.startswith("refused"):
        print("REFUSED", name, said.strip()); sys.exit(1)
    images = json.loads(said)["images"]
    pins = {i: pinned(i) for i in images}
    text = subprocess.run(x + [f"{i}={p.split('@')[1]}" for i, p in pins.items()], env=env, capture_output=True, text=True).stdout
    open(f"{w}/one/Dockerfile", "w").write(text)
    plan |= {"dockerfile": f"{w}/one/Dockerfile", "context": f"{w}/one/context", "args": b["args"], "pull": list(pins.values())}
else:
    plan |= {"image": pinned(plan["image"])}
    plan["pull"] = [plan["image"]]
for n, f in enumerate(plan["features"]):
    if f["reference"].startswith("."):
        f["files"] = f"{w}/one/feature-{n}"
        shutil.copytree(os.path.join(place, f["reference"]), f["files"])
json.dump(plan, open(f"{w}/one/plan.json", "w"))
P
    chown -R $ACCOUNT: $W
    since=$(date '+%F %T')
    build $W/one/plan.json $W/one corpus >$W/log; status=$?
    echo "exit $status  $name: $(grep -oE '^\[ *[0-9.]+\] (built|podman).*' $W/log | tail -1 | cut -c1-60), $(python3 -I -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["features"]))' $W/one/plan.json) Features"
    [ $status = 0 ] || grep -vE "^\[" $W/log | tail -6 | cut -c1-300
    said "$since" | grep refused
done <<N
${NAMES:-$C/feature-dependencies/dependsOn/local-with-options/.devcontainer/devcontainer.json
$C/feature-dependencies/dependsOn/oci-ab/.devcontainer/devcontainer.json
$C/feature-dependencies/dependsOn/tgz-ab/.devcontainer/devcontainer.json
$C/feature-dependencies/overrideFeatureInstallOrder/mixed/.devcontainer/devcontainer.json
$C/example-installsAfter/.devcontainer/devcontainer.json
$C/lifecycle-hooks-advanced/.devcontainer/devcontainer.json
images/src/base-debian/.devcontainer/devcontainer.json
images/src/base-alpine/.devcontainer/devcontainer.json
images/src/javascript-node/.devcontainer/devcontainer.json
images/src/go/.devcontainer/devcontainer.json}
N
