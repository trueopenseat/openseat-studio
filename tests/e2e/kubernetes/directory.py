"""The part "directory": a second backend, whose sessions have the ids of the
directory and one shared volume with the homes of all. The names come from
accounts in the pod of the server, as the guide adds them."""
import json
import os
import time

from allocated import choices as allocated_choices
from cluster import LABEL, MAPPING, POLICY, template_faults
from runner import Failed, Steps, check, equal, has, until
from studio import reaches
from world import settled

STEPS = Steps()
step = STEPS.step
CAMPUS = {"backend": "campus"}
# Name: uid, gid and the other groups.
PEOPLE = {"ana": (1001, 1001, [27, 100]), "ben": (1002, 1002, []), "kim": (200001, 200001, []),
          "lea": (1003, 1003, [])}


def accounts(world, without=()):
    """Writes the two files of server/accounts, which a server reads when its
    pod starts. The home and the shell there are for other hosts."""
    people = {n: person for n, person in PEOPLE.items() if n not in without}
    passwd = [f"{n}:x:{uid}:{gid}:{n}:/home/elsewhere/{n}:/bin/zsh" for n, (uid, gid, _) in people.items()]
    group = [f"{n}:x:{gid}:" for n, (_, gid, _) in people.items()]
    for number in sorted({g for _, _, more in people.values() for g in more}):
        group.append(f"g{number}:x:{number}:" + ",".join(n for n, p in people.items() if number in p[2]))
    files = {"passwd": "\n".join(passwd) + "\n", "group": "\n".join(group) + "\n"}
    world.cluster.apply({"apiVersion": "v1", "kind": "ConfigMap", "data": files,
                         "metadata": {"name": "openseat-studio-accounts", "namespace": world.space}})


def choices(world):
    first = allocated_choices(world)
    # The guide says both changes: the names of the server, and the addresses.
    return first | {
        "resources": ["directory"], "components": ["server/accounts"],
        "campus": {"shared_home_servers": [world.node], "ephemeral_storage_limit": "2Gi"},
        "more": '[auth.local]\nposix_name_from = "login_name"\n' + first["more"],
    }


def entry(uid, gid, groups):
    """An entry of the mapping, in its one form."""
    return f'{{"uid":{uid},"gid":{gid},"fs_group":null,"supplementary_groups":[{",".join(map(str, groups))}]}}'


def write(world, entries):
    """Writes entries of the mapping, as the guide says it. None removes one."""
    world.cluster.kubectl("-n", world.campus, "patch", "configmap", MAPPING, "--type", "merge",
                          "-p", json.dumps({"data": entries}))


def right_entries(world):
    return {world.person(n).user: entry(*PEOPLE[n]) for n in PEOPLE}


def boundary(world, outcome, *words, seconds=60):
    """Waits until CHK-KUBE-05 ends so: what the API server was told works a
    little later."""
    last = ["nothing"]

    def seen():
        found = world.studio.check().probe("CHK-KUBE-05", "campus")
        last[0] = json.dumps(found)
        return found if found["outcome"] == outcome and all(w in last[0] for w in words) else None

    try:
        return until(f"CHK-KUBE-05 is {outcome} with {words}", seen, seconds, every=3)
    except Failed as failed:
        raise Failed(f"{failed}; the last answer: {last[0]}") from None


@step("AT-DEPL-02-1", "AT-IDEN-07-1")
def both_backends_are_installed(world):
    """The shipped manifests with the second backend, the homes on NFS with
    root_squash, and one entry of the mapping for each person."""
    world.secrets()
    accounts(world)
    world.copy.write(**choices(world))
    # The claim has to be there, and its namespace comes with the manifests.
    world.studio.apply()
    world.homes({name: person[:2] for name, person in PEOPLE.items() if name != "lea"})
    world.install(**choices(world))
    write(world, right_entries(world))
    with open("/proc/fs/nfsd/versions") as versions:
        check("the server of the homes runs", versions.read())


@step("AT-DEPL-02-1", "AT-DEPL-02-2", needs=[both_backends_are_installed])
def the_rights_of_directory_mode_are_those_of_the_table(world):
    """The Role in the second namespace, and the one role to read the boundary."""
    said = world.script("can-i.sh", world.campus, "directory").stdout
    has("the last line", "ok: ", said.splitlines()[-1])


# The rule of the API server, asked without the Studio.


@step("AT-IDEN-07-2", "AT-STOR-02-4", needs=[both_backends_are_installed])
def the_rule_admits_the_right_pod_and_no_other(world):
    """The pod of ana is admitted for the account of the Studio. The same with
    one thing changed is denied by the policy, or by Pod Security where that
    comes first."""
    ana, (uid, gid, groups) = world.person("ana").user, PEOPLE["ana"]

    def pod(change=None, **ids):
        made = world.probe_pod(ana, **({"uid": uid, "gid": gid, "groups": groups} | ids))
        if change:
            change(made, made["spec"], made["spec"]["containers"][0])
        return made

    # The rule works some seconds after it was applied.
    try:
        until("the right pod is admitted", lambda: world.cluster.try_pod(pod(), world.control)[0] is None, 30)
    except Failed as late:
        raise Failed(f"{late}\n{world.cluster.try_pod(pod(), world.control)[1]}") from None

    def volume(**what):
        return lambda _p, spec, _c: spec["volumes"].append({"name": "more", **what})

    wrong = {
        "the uid of ben": pod(uid=1002, gid=1002),
        "the uid of ben alone": pod(uid=1002),
        "no uid on one container": pod(lambda _p, _s, c: c["securityContext"].pop("runAsUser")),
        "another uid on one container": pod(lambda _p, _s, c: c["securityContext"].update(runAsUser=1002)),
        "another uid on an init container":
            pod(lambda _p, s, _c: s["initContainers"][1]["securityContext"].update(runAsUser=1002)),
        "another gid on one container": pod(lambda _p, _s, c: c["securityContext"].update(runAsGroup=0)),
        "more groups": pod(groups=[27, 100, 999]),
        "fewer groups": pod(groups=[27]),
        "an fsGroup": pod(lambda _p, s, _c: s["securityContext"].update(fsGroup=1002)),
        "another claim": pod(volume(persistentVolumeClaim={"claimName": "another"})),
        "a token": pod(lambda _p, s, _c: s.update(automountServiceAccountToken=True)),
        "another account": pod(lambda _p, s, _c: s.update(serviceAccountName="default")),
        "a token volume": pod(volume(projected={"sources": [{"serviceAccountToken": {"path": "token"}}]})),
        "another Secret": pod(volume(secret={"secretName": "another"})),
        "no label of the Studio": pod(lambda p, _s, _c: p["metadata"]["labels"].pop(LABEL + "managed-by")),
        "no owner": pod(lambda p, _s, _c: p["metadata"]["labels"].pop(LABEL + "owner")),
        "an owner without an entry": pod(lambda p, _s, _c: p["metadata"]["labels"].update({LABEL + "owner": "x"})),
        "no Strict": pod(lambda _p, s, _c: s["securityContext"].pop("supplementalGroupsPolicy")),
        "a value from a Secret": pod(lambda _p, _s, c: c.update(
            env=[{"name": "X", "valueFrom": {"secretKeyRef": {"name": "x", "key": "x"}}}])),
    }
    either = {
        "the uid 0": pod(uid=0),
        "an inline NFS volume": pod(volume(nfs={"server": world.node, "path": "/srv/homes"})),
    }
    found = {name: world.cluster.try_pod(p, world.control)[0] for name, p in (wrong | either).items()}
    faults = {n: by for n, by in found.items()
              if by != "policy" and not (n in either and by == "pod-security")}
    equal("what was admitted, or denied by something else", {}, faults)
    made = world.cluster.get("pod", "openseat-studio-suite", world.campus)
    equal("nothing was made", None, made)


@step("AT-IDEN-07-2", needs=[the_rule_admits_the_right_pod_and_no_other])
def check_finds_the_boundary_whole(world):
    """The Studio asks the same with its own pods, and says what the rule does
    not show."""
    found = boundary(world, "ok")
    check(f"the limit is stated: {found}", "account" in found["message"] or "forge" in found["message"])
    check("no pod was made", not world.cluster.list("pods", world.campus))


@step("AT-IDEN-07-9", "AT-DEPL-02-7", needs=[both_backends_are_installed])
def without_a_proof_no_session_has_the_ids_of_the_directory(world):
    """In this mode an unproven network is never accepted: the key for it is
    refused with the configuration, and without a record nobody starts."""
    line = f'shared_home_servers = ["{world.node}"]\n'
    world.studio.refuses((line, f"{line}allow_insecure_unverified_network_policy = true\n"), "config.bad_value",
                         "allow_insecure_unverified_network_policy")
    world.studio.check().is_("CHK-KUBE-04", "problem", "kubernetes.network_policy_unverified", backend="campus")
    world.person("ana").refused("launcher.protection_missing", **CAMPUS)


@step("AT-DEPL-02-7", "AT-IDEN-07-9", needs=[the_rule_admits_the_right_pod_and_no_other])
def the_network_test_tries_the_server_of_the_homes(world):
    """The two pods run as ana, and one of them tries the server with the
    homes, which has to be closed."""
    lines = world.network_test("campus", world.person("ana").user)
    world.result = lines
    tried = [a for line in lines for a in json.loads(line)["attempts"] if a["target"] == "storage_server"]
    equal("the server", [(world.node, "no")], [(a["address"], a["reached"]) for a in tried])
    world.studio.check().is_("CHK-KUBE-04", "ok", backend="campus")


# Sessions.


@step("AT-IDEN-07-1", "AT-STOR-01-2", "AT-STOR-02-4", "AT-LNCH-05-6",
      needs=[the_network_test_tries_the_server_of_the_homes])
def a_session_runs_as_the_person_of_the_directory(world):
    """The ids and groups of the directory, the home on the export, and no
    fsGroup. What is written stays when the session is gone."""
    ana = world.person("ana")
    with ana.session(**CAMPUS) as session:
        pin = ana.pin("campus")
        want = session.want(pin, mode="directory", groups=[27, 100], claim="homes")
        equal("what differs from the template", [], template_faults(session.pod, want))
        equal("the ids", "1001 1001", session.sh("echo $(id -u) $(id -g)"))
        equal("the groups", {"1001", "27", "100"}, set(session.sh("id -G").split()))
        said = session.type('echo "<$HOME|$USER|$(whoami)>"; echo work >~/work')
        has("the environment", "</home/openseat-studio/ana|ana|ana>", said)
        entry_ = session.sh("grep ^ana: /etc/passwd").split(":")
        equal("the entry", ["/home/openseat-studio/ana", "/bin/bash"], entry_[5:])
        session.stop()
        session.resume()
        equal("after the resume", "work", session.sh("cat ~/work"))
    file = world.shared() / "ana" / "work"
    equal("the file on the export", ("work\n", 1001), (file.read_text(), file.stat().st_uid))
    with ana.session(**CAMPUS) as session:
        equal("in a new session", "work", session.sh("cat ~/work"))


@step("AT-STOR-01-3", "AT-STOR-02-5", needs=[a_session_runs_as_the_person_of_the_directory])
def state_that_hates_nfs_is_not_on_the_export(world):
    """Two sessions of one person each have a directory for state, which ends
    with the pod. `check` says so."""
    ana = world.person("ana")
    place = "/run/openseat-studio-state"
    with ana.session(**CAMPUS) as one, ana.session(**CAMPUS) as two:
        for session, text in ((one, "one"), (two, "two")):
            has("the directory", f"<{place}>", session.type('echo "<$OPENSEAT_STUDIO_LOCAL_STATE>"'))
            session.sh(f"echo {text} >{place}/mine; echo {text} >>~/both")
        equal("the state of the first", "one", one.sh(f"cat {place}/mine"))
        equal("the home is one", "one\ntwo", two.sh("cat ~/both"))
        check("it is not on NFS", one.sh(f"stat -f -c %T {place}") != "nfs")
        one.stop()
        one.resume()
        equal("the state after a resume", "", one.sh(f"ls {place}"))
    has("check", "state", json.dumps(world.studio.check().whole["probes"]).lower())


@step("AT-IDEN-07-3", "AT-IDEN-07-9", "AT-DEPL-02-3", needs=[a_session_runs_as_the_person_of_the_directory])
def ben_reads_nothing_of_ana(world):
    """Neither over the shared volume, nor through the API, nor by speaking to
    the server of the homes."""
    secret = world.shared() / "ana" / "secret"
    secret.write_text("of ana\n")
    os.chown(secret, 1001, 1001)
    os.chmod(secret, 0o600)
    with world.person("ben").session(**CAMPUS) as session:
        for command in ("cat /home/openseat-studio/ana/secret", "ls /home/openseat-studio/ana"):
            done = session.sh(command, good=False)
            check(f"{command}: {done.stdout}{done.stderr}", done.returncode != 0 and "Permission denied" in done.stderr)
        equal("the mode of the home", 0o40700, (world.shared() / "ana").stat().st_mode)
        equal("a token", "", session.sh("find / -xdev -path '*serviceaccount*' 2>/dev/null | head; true"))
        targets = [(world.node, 2049), (world.node, 111), *world.api_addresses()]
        equal("what answers a pod of another namespace", targets, world.others_reach(targets))
        settled(lambda: reaches(session, targets), [])
        # A low port is closed to it too, and its own home goes on to work.
        low = session.sh("python3 -c 'import socket; s = socket.socket(); s.bind((\"\", 700))'", good=False)
        check("a source port below 1024", low.returncode != 0 or not reaches(session, [(world.node, 2049)]))
        session.sh("echo mine >~/mine && cat ~/mine")


@step("AT-IDEN-07-7", "AT-STOR-02-4", "AT-DEPL-02-7", needs=[a_session_runs_as_the_person_of_the_directory])
def a_home_that_is_missing_or_of_another_is_refused(world):
    """Nothing is made or changed on the export, and without the claim there is
    no pod at all."""
    lea, home = world.person("lea"), world.shared() / "lea"
    before = sorted(p.name for p in world.shared().iterdir())
    lea.refused("identity.home_missing", at_request=False, **CAMPUS)
    equal("the export", before, sorted(p.name for p in world.shared().iterdir()))
    home.mkdir(mode=0o700)
    os.chown(home, 1002, 1002)
    try:
        lea.refused("identity.home_not_owned", at_request=False, **CAMPUS)
        found = home.stat()
        equal("the home", (0o40700, 1002), (found.st_mode, found.st_uid))
    finally:
        home.rmdir()


@step("AT-LNCH-05-6", needs=[a_session_runs_as_the_person_of_the_directory])
def a_user_namespace_is_set_where_every_id_fits(world):
    """With the key the pod of ana has one, and on NFS, which cannot map ids,
    her start ends at once and names the key. kim has a higher uid, gets none
    and starts."""
    with world.studio.set(campus={"directory_user_namespaces": True}):
        has("check", "directory_user_namespaces", world.studio.check().probe("CHK-KUBE-07", "campus")["message"])
        began = time.monotonic()
        world.person("ana").refused("launcher.start_failed", "directory_user_namespaces", at_request=False, **CAMPUS)
        check("it did not wait for the limit", time.monotonic() - began < 120)
        with world.person("kim").session(**CAMPUS) as session:
            check("kim has none", "hostUsers" not in session.pod["spec"])


# The boundary, broken in each way.


@step("AT-IDEN-07-6", needs=[a_session_runs_as_the_person_of_the_directory])
def an_entry_that_is_absent_or_differs_is_refused(world):
    """No entry, another uid, one more group, and the same in another order:
    each is `identity.mapping_conflict` before there is a pod."""
    ana, (uid, gid, groups) = world.person("ana"), PEOPLE["ana"]
    right = entry(uid, gid, groups)
    try:
        for name, text in (
            ("no entry", None), ("another uid", entry(1002, gid, groups)),
            ("one more group", entry(uid, gid, [*groups, 999])),
            ("another order", f'{{"gid":{gid},"uid":{uid},"fs_group":null,"supplementary_groups":[27,100]}}'),
        ):
            write(world, {ana.user: text})
            ana.refused("identity.mapping_conflict", **CAMPUS)
            print(f"         {name}", flush=True)
    finally:
        write(world, {ana.user: right})
    boundary(world, "ok")


@step("AT-IDEN-07-4", needs=[a_session_runs_as_the_person_of_the_directory])
def a_broken_boundary_stops_this_mode_and_not_the_other(world):
    """The role to read is not bound, or the Studio may write the mapping: each
    is named by `check` and refuses a start here. The other backend works."""
    ana, kubectl = world.person("ana"), world.cluster.kubectl

    def role():
        world.cluster.delete("clusterrolebinding", "openseat-studio-directory-readback")

    def writer():
        kubectl("-n", world.campus, "create", "role", "suite-writer", "--verb=update,patch", "--resource=configmaps")
        kubectl("-n", world.campus, "create", "rolebinding", "suite-writer", "--role=suite-writer",
                f"--serviceaccount={world.space}:openseat-studio-control")

    for name, breaks in (("the role to read", role), ("the Studio writes the mapping", writer)):
        try:
            breaks()
            boundary(world, "problem", "kubernetes.admission_boundary_broken")
            ana.refused("launcher.protection_missing", **CAMPUS)
            print(f"         {name}", flush=True)
            # No network test was made for the other backend in this part.
            with world.studio.set(cluster={"allow_insecure_unverified_network_policy": True}), ana.session():
                pass
        finally:
            for kind in ("rolebinding", "role"):
                world.cluster.delete(kind, "suite-writer", world.campus)
            world.studio.apply()
        boundary(world, "ok")


@step("AT-IDEN-07-5", needs=[a_session_runs_as_the_person_of_the_directory])
def another_account_that_may_make_pods_is_named(world):
    """Somebody who may make Deployments there breaks the boundary, and is
    exempt once the operator names them."""
    kubectl, who = world.cluster.kubectl, f"serviceaccount:{world.campus}/suite-other"
    kubectl("-n", world.campus, "create", "serviceaccount", "suite-other")
    kubectl("-n", world.campus, "create", "role", "suite-other", "--verb=create", "--resource=deployments.apps")
    kubectl("-n", world.campus, "create", "rolebinding", "suite-other", "--role=suite-other",
            f"--serviceaccount={world.campus}:suite-other")
    try:
        found = boundary(world, "problem", "kubernetes.admission_boundary_broken", "suite-other")
        # Behind this word stand those that are trusted.
        wrong = found["message"].split("trusted beside the Studio")[0]
        check(f"no account of the cluster itself: {found}", "kube-system" not in wrong)
        world.person("ana").refused("launcher.protection_missing", **CAMPUS)
        with world.studio.set(campus={"operator_subjects": [who]}):
            boundary(world, "ok", "suite-other")
            with world.person("ana").session(**CAMPUS):
                pass
    finally:
        for kind in ("rolebinding", "role", "serviceaccount"):
            world.cluster.delete(kind, "suite-other", world.campus)
    boundary(world, "ok")


@step("AT-IDEN-07-8", needs=[a_session_runs_as_the_person_of_the_directory])
def a_running_pod_cannot_change_its_person(world):
    """An operator who may change pods can neither change the labels of a
    session nor put a container with the secrets of another into it."""
    with world.person("ana").session(**CAMPUS) as session:
        kubectl, pod = world.cluster.kubectl, session.pod_name
        more = {"spec": {"ephemeralContainers": [{
            "name": "more", "image": world.images["session"], "command": ["sleep", "60"],
            "securityContext": {"runAsNonRoot": True, "runAsUser": 1002, "runAsGroup": 1002,
                                "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
            "env": [{"name": "X", "valueFrom": {"secretKeyRef": {"name": "x", "key": "x"}}}]}]}}
        for name, command in (
            ("the owner", ("label", "pod", pod, "--overwrite", f"{LABEL}owner={world.person('ben').user}")),
            ("no label of the Studio", ("label", "pod", pod, f"{LABEL}managed-by-")),
            ("one more container", ("patch", "pod", pod, "--subresource=ephemeralcontainers", "-p", json.dumps(more))),
        ):
            done = kubectl("-n", world.campus, *command, good=False)
            check(f"{name} is denied: {done.stdout}{done.stderr}", done.returncode != 0 and POLICY in done.stderr)
        equal("the session", "running", session.seen()["state"])


@step("AT-IDEN-07-9", needs=[both_backends_are_installed])
def a_configuration_that_opens_the_homes_is_refused(world):
    """The server of the homes missing, a name in its place, a destination that
    holds it, and keys of the other mode."""
    line = f'shared_home_servers = ["{world.node}"]\n'
    world.studio.refuses((line, ""), "config.missing_key", "shared_home_servers")
    for text in (line.replace(world.node, "nfs.example.org"), line + f'egress_destinations = ["{world.node}/32"]\n',
                 line + 'storage_class = "studio-homes"\n', line + 'home_claim_size = "10Gi"\n'):
        world.studio.refuses((line, text), "config.bad_value", text.splitlines()[-1].split()[0])


@step("AT-STOR-04-1", "AT-STOR-04-4", "AT-STOR-04-2", needs=[a_session_runs_as_the_person_of_the_directory])
def the_home_of_a_deleted_person_stays_on_the_export(world):
    """While the directory has the account nothing is done. Then the report
    says detach and report, and a confirmation closes the entry and leaves the
    files. The grace period is the one of the moment of the deletion."""
    studio, kim = world.studio, world.person("kim")
    with kim.session(**CAMPUS) as session:
        session.sh("echo work >~/work")

    def reported():
        report = studio.json("storage", "cleanup", "--dry-run")
        found = report["report"]["candidates"]
        return report, next((c for c in found if c["user"] == kim.user and c["backend"] == "campus"), None)

    with studio.set(campus={"home_cleanup_grace_period": "1s"}):
        studio.cli("user", "delete", "kim", "--yes")
        _, row = reported()
        check(f"the account is still there: {row}", row and row["action"] == "refuse")
        accounts(world, without=["kim"])
        studio.restart()
        report, row = reported()
        check(f"its row: {row}", row and "detach" in json.dumps(row) and row["uid"] == 200001)
        studio.cli("storage", "cleanup", "--confirm", report["digest"], good=False)
        equal("the file", "work\n", (world.shared() / "kim" / "work").read_text())
        check("the event", studio.events("storage.cleanup_removed", kim.user))


# The last ones, because the API server has to start anew behind them.


# Who else in the cluster could mount the homes.


def _reads(world, pod, volume="v0"):
    """What a pod of the other namespace reads in the home of ana."""
    return world.cluster.inside(pod, f"cat /{volume}/ana/secret 2>&1 || true", world.other)


@step("AT-IDEN-07-9", "AT-IDEN-07-3", needs=[a_session_runs_as_the_person_of_the_directory])
def without_the_guard_any_namespace_reads_the_homes(world):
    """What docs/kubernetes.md warns of: the server believes the uid of a pod
    of any namespace. Also the volume that the next step finds from before."""
    secret, old = world.shared() / "ana/secret", f"{world.other}-before"
    secret.write_text("of ana\n")
    os.chown(secret, 1001, 1001)
    secret.chmod(0o600)
    world.runs(world.nfs_volume(old, world.node, "before"), world.others_claim("before", old),
               world.others_pod("before", {"persistentVolumeClaim": {"claimName": "before"}}, uid=1001),
               world.others_pod("inline", {"nfs": {"server": world.node, "path": str(world.shared())}}, uid=1001))
    equal("what both read", ["of ana", "of ana"], [_reads(world, "before"), _reads(world, "inline")])
    world.cluster.kubectl("-n", world.other, "delete", "pod", "inline")


@step("AT-IDEN-07-9", "AT-IDEN-07-2", needs=[without_the_guard_any_namespace_reads_the_homes])
def with_the_guard_no_other_namespace_gets_a_volume_of_the_homes(world):
    """In no way of writing the server, and for no claim but that of the
    sessions. Others go on: what is not NFS, another server, and what was
    there before. Without the lists every NFS volume is refused."""
    guard, other = ["directory/nfs-guard"], world.other
    addresses = world.cluster.list("nodes")[0]["status"]["addresses"]
    # The same server by its other address stands for one of somebody else.
    elsewhere = next(a["address"] for a in addresses if a["type"] == "InternalIP" and ":" in a["address"])
    number = int.from_bytes(bytes(map(int, world.node.split("."))), "big")
    spellings = [world.node, f"{world.node}.", str(number), hex(number), f"::ffff:{world.node}", "127.0.0.1",
                 "files.example.org"]
    path = str(world.shared())

    def inline(server):
        return world.others_pod("x", {"nfs": {"server": server, "path": path}})

    def driver(attributes):
        return world.others_pod("x", {"csi": {"driver": "nfs.csi.k8s.io", "volumeAttributes": attributes}})

    def told(thing):
        return "openseat-studio-nfs-guard" in (world.cluster.refuses(thing) or "")

    def moved(volume, claim):
        """Whether the volume may go to this claim."""
        done = world.cluster.kubectl("patch", "pv", volume, "--dry-run=server", "--type", "merge", "-p",
                                     json.dumps({"spec": {"claimRef": claim}}), good=False)
        check(f"refused by the guard: {done.stderr}", done.returncode == 0 or "nfs-guard" in done.stderr)
        return done.returncode == 0

    with world.studio.set(resources=guard):
        until("the rule works", lambda: told(inline("10.9.9.9")), 30)
        has("what it says", "does not know the servers of the homes yet", world.cluster.refuses(inline("10.9.9.9")))
        equal("a pod without NFS", None, world.cluster.refuses(world.others_pod("x", {"emptyDir": {}})))

    lists = ([world.node], ["files.example.com"], [f"{other}-listed"])
    with world.studio.set(resources=guard, guard=lists):
        until("the rule works", lambda: told(inline(world.node)), 30)
        until("it knows the lists", lambda: not told(inline("files.example.com")), 30)
        wrong = {f"inline {s}": inline(s) for s in spellings}
        wrong |= {f"a volume {s}": world.nfs_volume("x", s, "x") for s in spellings}
        wrong |= {
            "the driver": driver({"server": world.node, "share": path}),
            "the driver, in capitals": driver({"Server": world.node, "share": path}),
            "the driver, twice": driver({"server": "10.9.9.9", "Server": world.node, "share": path}),
            "the driver, without a server": driver({"share": path}),
            "a volume of the driver": world.nfs_volume("x", None, "x", csi={"server": world.node, "share": path}),
            "a volume for nobody": world.nfs_volume("x", world.node),
            "a claim of the same name": world.nfs_volume("x", world.node, (other, "homes")),
        }
        equal("what is not refused", [], [name for name, thing in wrong.items() if not told(thing)])
        right = {
            "no volume": world.others_pod("x"),
            "a claim": world.others_pod("x", {"persistentVolumeClaim": {"claimName": "x"}}),
            "another driver": world.others_pod("x", {"csi": {"driver": "other.example.com"}}),
            "the driver, elsewhere": driver({"server": elsewhere, "share": path}),
            "a listed name": world.nfs_volume("x", "files.example.com", "x"),
            "a listed volume": world.nfs_volume(f"{other}-listed", world.node, "listed"),
            "another volume of the homes": world.nfs_volume("x", world.node, (world.campus, "more")),
        }
        said = {name: world.cluster.refuses(thing) for name, thing in right.items()}
        equal("what is refused", {}, {name: why for name, why in said.items() if why})

        homes, old = f"homes-{world.campus}", f"{other}-before"
        for volume in (homes, old):
            check(f"{volume} goes to another claim", not moved(volume, {"namespace": other, "name": "new", "uid": None}))
            world.cluster.kubectl("label", "pv", volume, "suite=seen", "--overwrite")
        check("the old volume may come to the sessions", moved(old, {"namespace": world.campus, "name": "x", "uid": None}))

        # A namespace that has nothing to do with the Studio works as before.
        world.cluster.kubectl("-n", other, "delete", "pod", "before", "--wait=true")
        world.runs(
            world.others_claim("own", storage_class="local-path"), world.nfs_volume(f"{other}-elsewhere", elsewhere),
            world.others_claim("elsewhere", f"{other}-elsewhere"),
            world.nfs_volume(f"{other}-listed", world.node, "listed"), world.others_claim("listed", f"{other}-listed"),
            world.others_pod("before", {"persistentVolumeClaim": {"claimName": "before"}}, uid=1001),
            world.others_pod("after", {"emptyDir": {}}, {"persistentVolumeClaim": {"claimName": "own"}},
                             {"nfs": {"server": elsewhere, "path": path}},
                             {"persistentVolumeClaim": {"claimName": "elsewhere"}},
                             {"persistentVolumeClaim": {"claimName": "listed"}}))
        equal("what is mounted", "ana", world.cluster.inside("after", "ls /v2 /v3 /v4 | sort | uniq -c | grep -w '3 ana' "
                                                             "| tr -d ' 3'", other))
        equal("the pod from before", "of ana", _reads(world, "before"))
        # And so do the sessions.
        with world.person("ana").session(**CAMPUS) as session:
            equal("the home", "of ana", session.sh("cat ~/secret"))
            # The runtime leaves nosuid and nodev out of what it shows in the
            # container, so the node is the place to look.
            with open("/proc/mounts") as mounts:
                flags = [line.split()[3].split(",") for line in mounts if f"/{session.pod['metadata']['uid']}/" in line
                         and f"/{homes} " in line]
            equal("how often the node mounts the homes", 1, len(flags))
            equal("how it does", [], [f for f in ("nosuid", "nodev", "hard", "vers=4.2") if f not in flags[0]])
    until("the rule is gone", lambda: world.cluster.refuses(inline(world.node)) is None, 60)
    world.cluster.kubectl("delete", "namespace", other, "--timeout=120s")
    for name in ("before", "elsewhere", "listed"):
        world.cluster.delete("pv", f"{other}-{name}")


@step("AT-IDEN-07-7", needs=[a_home_that_is_missing_or_of_another_is_refused])
def without_the_shared_claim_there_is_no_pod(world):
    """The claim is gone: `identity.home_missing`, and no pod was made."""
    world.cluster.delete("pvc", "homes", world.campus)
    try:
        with world.studio.ends_early("campus"):
            world.person("ana").refused("identity.home_missing", "homes", at_request=False, **CAMPUS)
    finally:
        world.cluster.delete("pv", f"homes-{world.campus}")
        world.homes({name: person[:2] for name, person in PEOPLE.items()})


@step("AT-IDEN-07-4", "AT-IDEN-07-8", needs=[a_session_runs_as_the_person_of_the_directory])
def a_boundary_that_was_deleted_and_made_again_is_not_trusted(world):
    """Without the mapping the API server admits nothing, and without the
    binding no session starts. After both are made again, an API server that
    goes on with the old mapping is found out, until it starts anew."""
    ana = world.person("ana")
    binding = f"{POLICY}-{world.campus}"
    right = world.probe_pod(ana.user, *PEOPLE["ana"])
    mapping = world.cluster.get("configmap", MAPPING, world.campus)
    world.cluster.delete("configmap", MAPPING, world.campus)
    try:
        until("nothing is admitted", lambda: world.cluster.try_pod(right, world.control)[0] == "policy", 30)
        boundary(world, "problem", "kubernetes.admission_boundary_broken")
    finally:
        world.cluster.apply({k: v for k, v in mapping.items() if k != "metadata"}
                            | {"metadata": {"name": MAPPING, "namespace": world.campus}})
    world.cluster.delete("validatingadmissionpolicybinding", binding)
    boundary(world, "problem", "kubernetes.admission_boundary_broken")
    ana.refused("launcher.protection_missing", **CAMPUS)
    world.studio.apply()
    write(world, {ana.user: entry(1001, 1001, [27, 100, 999])})
    time.sleep(70)
    found = world.studio.check().probe("CHK-KUBE-05", "campus")
    if found["outcome"] == "problem":
        # This API server went on with the old one, and the repair is told.
        has("the repair", "API server", json.dumps(found))
        ana.refused("launcher.protection_missing", **CAMPUS)
        world.restart_api()
    write(world, right_entries(world))
    boundary(world, "ok", seconds=120)
    with ana.session(**CAMPUS):
        pass
