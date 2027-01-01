#!/usr/bin/python3 -I
"""own.py > own.json: cases written for this experiment, and 150 that chance makes."""
import json, random

NODE = "localhost:5018/t/f/"
label_a = {"id": "x", "init": True, "capAdd": ["A", "B"], "securityOpt": ["s"], "entrypoint": "/label.sh", "remoteUser": "one", "containerUser": "two", "waitFor": "onCreateCommand", "userEnvProbe": "none",
           "overrideCommand": True, "updateRemoteUserUID": True, "shutdownAction": "none", "forwardPorts": [1, "localhost:2", "db:3"], "portsAttributes": {"1": {"label": "l", "protocol": "http"}, "2": {"label": "two"}}, "otherPortsAttributes": {"onAutoForward": "ignore"},
           "containerEnv": {"A": "label", "B": "label"}, "remoteEnv": {"A": "label", "C": None}, "customizations": {"vscode": {"extensions": ["a"]}, "other": 1}, "mounts": ["source=a,target=/a,type=volume", {"source": "b", "target": "/b", "type": "volume"}],
           "onCreateCommand": "label", "updateContentCommand": ["label"], "postCreateCommand": {"a": "label"}, "postStartCommand": "label", "postAttachCommand": "label", "hostRequirements": {"cpus": 2, "memory": "4gb", "gpu": "optional"}}
label_b = {"remoteUser": "three", "postCreateCommand": "second", "hostRequirements": {"cpus": 1, "memory": "5000mb", "storage": "1tb"}, "capAdd": ["B", "C"]}
file_all = {"name": "n", "image": "x", "init": False, "privileged": True, "capAdd": ["C", "D"], "securityOpt": ["s", "t"], "containerUser": "four", "waitFor": "postCreateCommand", "overrideCommand": False, "updateRemoteUserUID": False,
            "shutdownAction": "stopContainer", "forwardPorts": ["localhost:1", 2, "db:3", 4], "portsAttributes": {"2": {"label": "file"}}, "otherPortsAttributes": {}, "containerEnv": {"B": "file"}, "remoteEnv": {"C": "file", "D": None},
            "customizations": {"vscode": {"extensions": ["b"]}}, "mounts": ["type=volume,src=c,dst=/a"], "onCreateCommand": ["file", "x"], "initializeCommand": "file", "hostRequirements": {"cpus": 1.5, "memory": "1gb"}, "runArgs": ["--x"], "appPort": [1], "unknown": {"x": 1}}
feature_f = {"id": "f", "version": "1.0.0", "name": "F", "init": True, "privileged": False, "capAdd": ["E"], "securityOpt": ["u"], "entrypoint": "/f.sh", "mounts": [{"source": "f", "target": "/f", "type": "volume"}], "containerEnv": {"PATH": "/f:${PATH}"},
             "customizations": {"vscode": {"settings": {"a": 1}}}, "onCreateCommand": "f", "postCreateCommand": {"f": ["f"]}, "remoteUser": "nobody", "remoteEnv": {"A": "f"}, "forwardPorts": [9], "unknown": 1}

own = [
    {"name": "every property", "config": {**file_all, "features": {"./f": {}}}, "label": [label_a, label_b], "features": {"./f": feature_f}},
    {"name": "a label with one object", "config": {"image": "x"}, "label": label_a},
    {"name": "an entry that stands twice", "config": {"image": "x"}, "label": [label_b, label_a, label_b, label_b]},
    {"name": "no label", "config": file_all},
    {"name": "nothing", "config": {"image": "x"}},
    {"name": "values that stand for nothing", "label": [label_a],
     "config": {"image": "x", "init": None, "remoteUser": "", "containerUser": None, "postCreateCommand": "", "onCreateCommand": [], "updateContentCommand": {}, "forwardPorts": [], "capAdd": [], "mounts": [], "remoteEnv": {}, "workspaceMount": "", "workspaceFolder": "/w", "name": "", "customizations": {}, "hostRequirements": {"gpu": False, "cpus": 0}}},
    {"name": "what a label has no say in", "config": {"image": "x"}, "label": [{"workspaceFolder": "/l", "workspaceMount": "l", "runArgs": ["--l"], "name": "l", "image": "l", "appPort": 1, "initializeCommand": "l", "features": {"l": {}}, "unknown": 1}]},
    {"name": "the last mount for a target",
     "config": {"image": "x", "mounts": ["source=1,target=/a,type=volume", "source=2,target=/b,type=volume", {"type": "volume", "source": "3", "target": "/a"}, "type=volume,destination=/b=c,src=4", "source=5,target=/c,type=volume,target=/d", "type=tmpfs,target=/e,readonly", "type=volume,target=/f"]}},
    {"name": "variables", "label": [{"postCreateCommand": "${containerWorkspaceFolder} ${localWorkspaceFolder}", "remoteEnv": {"P": "${containerEnv:PATH}:x"}}], "features": {"./f": {**feature_f, "postStartCommand": "${containerWorkspaceFolderBasename}"}},
     "config": {"image": "x", "workspaceFolder": "/w/${localWorkspaceFolderBasename}/", "features": {"./f": {"a": "${localWorkspaceFolder}", "b": True}}, "mounts": ["source=v-${devcontainerId},target=/v,type=volume"], "containerEnv": {"${devcontainerId}": "${containerWorkspaceFolderBasename}:${localWorkspaceFolder:x}"}, "postCreateCommand": ["$${containerWorkspaceFolder}}", "$HOME ${"]}},
    {"name": "host requirements", "config": {"image": "x", "hostRequirements": {"memory": "0"}}, "label": [{"hostRequirements": {"gpu": "optional"}}, {"hostRequirements": {"gpu": False, "storage": "32"}}]},
    {"name": "a gpu that is needed", "config": {"image": "x", "hostRequirements": {"gpu": True}}},
    {"name": "a chain of needs", "config": {"image": "x", "features": {"./a": {}, "./d": "text"}},
     "features": {"./a": {"id": "a", "dependsOn": {"./c": {"x": "1"}, "./b": True}}, "./b": {"id": "b", "dependsOn": {"./c": {"x": "2"}}}, "./c": {"id": "c", "installsAfter": ["./d"]}, "./d": {"id": "d"}}},
    {"name": "the same twice", "config": {"image": "x", "features": {"./a": {"x": True}, "./b": {}}}, "features": {"./a": {"id": "a"}, "./b": {"id": "b", "dependsOn": {"./a": {"x": True}, "./x/../a": {"x": "y", "z": "w"}}}}},
    {"name": "options of every kind", "config": {"image": "x", "features": {"./a": "b", "./x/../a": True, "./y/../a": {"b": "1"}, "./z/../a": {"b": False}, "./a/": False, "././a": "B", "./a/.": {"a": "2"}, "./a/./": {}, "./a//": {"b": "1", "c": "1"}}}, "features": {"./a": {"id": "a"}}},
    {"name": "names as people sort them", "config": {"image": "x", "features": {f"./{n}": {} for n in ["b", "B", "a", "A", "a-b", "ab", "a_b", "a.b", "a10", "a9", "Ab", "aB"]}}, "features": {f"./{n}": {"id": n} for n in ["b", "B", "a", "A", "a-b", "ab", "a_b", "a.b", "a10", "a9", "Ab", "aB"]}},
    {"name": "an old name in installsAfter", "config": {"image": "x", "features": {"./z": {}, NODE + "a": {}, NODE + "node": {}}},
     "features": {"./z": {"id": "z"}, NODE + "a": {"id": "a", "installsAfter": [NODE + "nodejs"]}, NODE + "node": {"id": "node", "legacyIds": ["nodejs", "js"]}, NODE + "nodejs": {"id": "nodejs", "currentId": "node", "legacyIds": ["nodejs", "js"]}}},
    {"name": "a new name in installsAfter", "config": {"image": "x", "features": {NODE + "a:1": {}, NODE + "js:1": {}}},
     "features": {NODE + "a:1": {"id": "a", "installsAfter": [NODE + "node"]}, NODE + "node": {"id": "node", "legacyIds": ["nodejs", "js"]}, NODE + "js:1": {"id": "js", "currentId": "node", "legacyIds": ["js"]}}},
    {"name": "two names of one Feature", "config": {"image": "x", "features": {NODE + "node:2": {"v": "1"}, NODE + "js:1": {"v": "2"}, NODE + "m": {}}},
     "features": {NODE + "node:2": {"id": "node", "legacyIds": ["js"]}, NODE + "js:1": {"id": "js", "currentId": "node", "legacyIds": ["js"]}, NODE + "m": {"id": "m"}}},
    {"name": "tags of one Feature", "config": {"image": "x", "features": {NODE + "a:latest": {}, NODE + "a": {}, NODE + "a:1": {}, NODE + "a:2": {"x": "1"}, NODE + "a:1.0.0": {"x": "1"}, NODE.upper() + "A:1.0": {"x": "2"}}},
     "features": {NODE + "a:latest": {"id": "a"}, NODE + "a": {"id": "a"}, NODE + "a:1": {"id": "a"}, NODE + "a:2": {"id": "a"}, NODE + "a:1.0.0": {"id": "a"}, NODE + "a:1.0": {"id": "a"}, NODE.upper() + "A:1.0": {"id": "a"}}},
    {"name": "an order that the file asks for", "config": {"image": "x", "overrideFeatureInstallOrder": ["./c", NODE + "b", "./a", "./c", "./missing"], "features": {"./a": {}, NODE + "b:1": {}, "./c": {}, "./d": {}}},
     "features": {"./a": {"id": "a"}, NODE + "b:1": {"id": "b"}, NODE + "b": {"id": "b"}, "./c": {"id": "c", "dependsOn": {"./e": {}}}, "./d": {"id": "d"}, "./e": {"id": "e"}, "./missing": {"id": "missing"}}},
    {"name": "a circle", "config": {"image": "x", "features": {"./a": {}}}, "features": {"./a": {"id": "a", "dependsOn": {"./b": {}}}, "./b": {"id": "b", "dependsOn": {"./a": {}}}}},
    {"name": "a folder below", "config_path": ".devcontainer/one/devcontainer.json", "config": {"image": "x", "features": {"../a": {}, "./b": {}}}, "features": {"../a": {"id": "a", "installsAfter": ["./b"]}, "./b": {"id": "b"}}},
    {"name": "a file at the root", "config_path": ".devcontainer.json", "config": {"image": "x", "features": {"./.devcontainer/a": {}}}, "features": {"./.devcontainer/a": {"id": "a"}}},
]
chance = random.Random(18)
for n in range(150):
    names = chance.sample(["./a", "./b", "./c-d", "./C", "./e", NODE + "a", NODE + "b:1", NODE + "node", NODE + "js", "localhost:5018/t/g/a:2"], chance.randint(3, 8))
    features = {}
    for i, name in enumerate(names):
        short = name.rsplit("/", 1)[1].split(":")[0]
        # Needs lead backwards, so that a circle comes only from installsAfter.
        needs = {m: chance.choice([{}, {}, True, {"x": chance.choice("12")}]) for m in names[:i] if chance.random() < 0.25}
        after = [m for m in names if m != name and chance.random() < 0.1]
        features[name] = {"id": short, "version": "1.0.0", "postCreateCommand": name}
        if short in ("node", "js"):
            features[name] |= {"currentId": "node", "legacyIds": ["js"]}
        if needs:
            features[name]["dependsOn"] = needs
        if after:
            features[name]["installsAfter"] = after
    wanted = {m: chance.choice([{}, {"x": chance.choice("12")}]) for m in names if chance.random() < 0.7} or {names[-1]: {}}
    config = {"image": "x", "features": wanted}
    if chance.random() < 0.5:
        config["overrideFeatureInstallOrder"] = chance.sample(names, chance.randint(1, len(names)))
    own.append({"name": f"chance {n}", "config": config, "features": features})
print(json.dumps(own))
