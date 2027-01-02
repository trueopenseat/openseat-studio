"""The part "allocated": the default installation, one replica with SQLite, and
sessions with a uid of the Studio and a volume for each person."""
import concurrent.futures
import contextlib
import json
import os
import pathlib
import re
import signal
import socket
import stat
import time

from cluster import LABEL, AGENT, claim_faults, claim_name, run, template_faults
from runner import Steps, check, equal, has, until
from studio import Session, reaches, reaches_from
import upkeep
from world import PROFILES, preset, settled
import session as web

STEPS = Steps()
step = STEPS.step
FIRST_UID = 2100000000
METADATA = [("169.254.169.254", 80), ("fd00:ec2::254", 80), ("168.63.129.16", 80), ("100.100.100.200", 80),
            ("fd00:ec2::23", 80)]
# Stands in for the Internet (kubernetes-host.sh).
PUBLIC = [("203.0.113.10", 80), ("2001:db8:2::10", 80)]


def _absent(world):
    """An image that is not in the list of artefacts, and nowhere else."""
    return world.images["session"].partition("@")[0] + "@sha256:" + "0" * 64


def choices(world):
    """The settings of this part, on top of the shipped file."""
    return {
        "cluster": {"ephemeral_storage_limit": "2Gi"},
        "more": PROFILES + preset("tag", world.images["session"].partition("@")[0] + ":1")
        + preset("sizes", world.images["session"], ("no-memory", "no-cpu")) + preset("absent", _absent(world)),
    }


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


# The installation (docs/kubernetes.md, steps 1 to 6).


@step("AT-DEPL-02-1", "AT-DEPL-05-1")
def the_manifests_install_the_studio(world):
    """The shipped manifests, with the one file set, give one replica that
    serves from a volume and is replaced before the next one starts."""
    world.secrets()
    world.install(**choices(world))
    whole = world.cluster.get("deployment", "openseat-studio", world.space)
    equal("the replicas", 1, whole["spec"]["replicas"])
    equal("the way of a change", "Recreate", whole["spec"]["strategy"]["type"])
    equal("who signs in", "adm", world.studio.admin.browser.api("GET", "/api/v1/me", 200)["name"])


@step("AT-DEPL-02-1", "AT-DEPL-02-2", needs=[the_manifests_install_the_studio])
def the_rights_are_those_of_the_table(world):
    """Every answer of the cluster is the one of the table, and there is no
    right for the whole cluster."""
    said = world.script("can-i.sh", world.sessions).stdout
    has("the last line", "ok: ", said.splitlines()[-1])
    bound = [b["metadata"]["name"] for b in world.cluster.list("clusterrolebindings")
             if any(s.get("name") == "openseat-studio-control" and s.get("namespace") == world.space
                    for s in b.get("subjects") or [])]
    equal("the cluster roles of the Studio", [], bound)


@step("AT-DEPL-02-2", needs=[the_rights_are_those_of_the_table])
def a_right_too_few_or_too_many_fails_the_installation(world):
    """One verb less and one verb more are each `kubernetes.role_insufficient`,
    also the one that deletes all homes at once, for the script and for
    `check`. The manifests repair each."""
    role = world.cluster.get("role", "openseat-studio-control", world.sessions)
    del role["metadata"]["resourceVersion"], role["metadata"]["uid"]
    for verb, kind, change in (("delete", "pods", "remove"), ("update", "pods", "append"),
                               ("deletecollection", "persistentvolumeclaims", "append")):
        other = json.loads(json.dumps(role))
        rule = next(r for r in other["rules"] if r["resources"] == [kind])
        getattr(rule["verbs"], change)(verb)
        world.cluster.apply(other)
        try:
            done = until(f"the role without or with {verb} is seen", lambda: _refusal(world), 60)
            has("the refusal", "kubernetes.role_insufficient", done)
            has("the refusal", f"{verb} {kind}", done)
            # The Studio sees it too, without a right to read its role.
            world.studio.check().is_("CHK-KUBE-03", "problem", "kubernetes.role_insufficient", f"{verb} {kind}",
                                     backend="cluster")
        finally:
            world.studio.apply()
    until("the manifests repaired it", lambda: world.script("can-i.sh", world.sessions, good=False).returncode == 0, 60)


@step("AT-DEPL-02-2", needs=[a_right_too_few_or_too_many_fails_the_installation])
def every_right_that_is_refused_is_asked_for(world):
    """With all rights for the account, each question that wants a no is told:
    none of them asks for something that no cluster has."""
    name = "openseat-studio-suite-all"
    world.cluster.kubectl("create", "clusterrolebinding", name, "--clusterrole=cluster-admin",
                          f"--serviceaccount={world.space}:openseat-studio-control")
    try:
        said = until("the rights are seen", lambda: _refusal(world), 60)
    finally:
        world.cluster.delete("clusterrolebinding", name)
    table = (world.copy.place / "can-i.sh").read_text().partition("<<'TABLE'\n")[2].partition("\nTABLE\n")[0]
    wanted = sum(len(verbs) for answer, place, _, *verbs in map(str.split, table.splitlines())
                 if answer == "no" and not place.startswith("directory"))
    equal("the questions that are told", wanted, said.count("WRONG: "))
    until("the rights are gone", lambda: not _refusal(world), 60)


def _refusal(world):
    done = world.script("can-i.sh", world.sessions, good=False)
    return done.returncode and done.stdout + done.stderr


@step("AT-DEPL-02-1", "AT-DEPL-02-3", "AT-STOR-02-2", "AT-LNCH-05-6", needs=[the_manifests_install_the_studio])
def check_says_what_it_read_and_what_it_may_not_read(world):
    """The labels of the namespace are read by name. The roles are not
    readable, so the cluster is asked for each right, and the answer says what
    that does not show. What nobody could see is never reported as verified."""
    report = world.studio.check()
    report.is_("CHK-KUBE-01", "ok", backend="cluster")
    found = report.probe("CHK-KUBE-02", "cluster")
    has("CHK-KUBE-02", "restricted", found["message"])
    check(f"the bindings of the session account are not verified: {found}", found["outcome"] in ("ok", "warning")
          and ("not verified" in found["message"] or "unverified" in found["message"]))
    report.is_("CHK-KUBE-03", "ok", "none of the", "no proof", "can-i", backend="cluster")
    report.is_("CHK-KUBE-06", "warning", "studio-homes", backend="cluster")
    settings = report.probe("CHK-KUBE-07", "cluster")
    for key in ("require_supplemental_groups_policy", "directory_user_namespaces"):
        has("CHK-KUBE-07", key, settings["message"])


# The network rules and their proof.


@step("AT-DEPL-02-6", needs=[the_manifests_install_the_studio])
def without_a_proof_of_the_network_rules_nobody_starts(world):
    """The policies stand, but nothing shows that they work: a problem, a
    protection that is partial, and no pod."""
    report = world.studio.check()
    report.is_("CHK-KUBE-04", "problem", "kubernetes.network_policy_unverified", backend="cluster")
    equal("the protection", "partial", report.protection("network_policy", "cluster"))
    world.person("ana").refused("launcher.protection_missing", "network_policy")


@step("AT-DEPL-02-6", "AT-LNCH-05-8", needs=[without_a_proof_of_the_network_rules_nobody_starts])
def the_key_for_an_unproven_network_accepts_it_and_no_internet(world):
    """With the key a session starts and the protection stays partial. Without
    the first policy it is missing. With the Internet open nobody starts."""
    key = {"allow_insecure_unverified_network_policy": True}
    with world.studio.set(cluster=key):
        report = world.studio.check()
        report.is_("CHK-KUBE-04", "warning", "kubernetes.network_policy_unverified", backend="cluster")
        report.is_("CHK-KUBE-07", "warning", "allow_insecure_unverified_network_policy", backend="cluster")
        equal("the protection", "partial", report.protection("network_policy", "cluster"))
        with world.person("ana").session():
            pass
        world.cluster.delete("networkpolicy", "openseat-studio-default-deny", world.sessions)
        try:
            equal("the protection", "missing", world.studio.check().protection("network_policy", "cluster"))
        finally:
            world.studio.apply()
    with world.studio.set(cluster=key | {"egress_destinations": ["0.0.0.0/0", "::/0"]},
                          resources=["allocated/internet"]):
        world.person("ana").refused("launcher.protection_missing", "network_policy")


@step("AT-DEPL-02-6", "AT-DEPL-02-7", needs=[the_manifests_install_the_studio])
def the_network_test_is_done_and_recorded(world):
    """The two pods of the guide run under the rules in use. Their result makes
    the protection derived, never tested, and is in the audit log."""
    lines = world.network_test()
    tried = [a for line in lines for a in json.loads(line)["attempts"]]
    for name in ("ipv4", "ipv6"):
        found = {a["target"]: a["reached"] for a in tried if a["family"] == name}
        for target in ("metadata", "session", "kubernetes_api", "dns", "agent_url"):
            check(f"{target} is tried over {name}: {found}", target in found)
        equal(f"what is closed over {name}", ("no", "no"), (found["metadata"], found["session"]))
    report = world.studio.check()
    report.is_("CHK-KUBE-04", "ok", backend="cluster")
    equal("the protection", "derived", report.protection("network_policy", "cluster"))
    events = world.studio.events("backend.network_evidence_recorded")
    check(f"one event: {events}", len(events) == 1 and events[0]["outcome"] == "success")
    world.result = lines


@step("AT-DEPL-02-6", "AT-DEPL-02-7", needs=[the_network_test_is_done_and_recorded])
def a_result_that_is_not_whole_or_not_good_counts_for_nothing(world):
    """A file without an attempt, without a control or without IPv6 is refused
    and the record stays. One with an open way is kept and proves nothing."""
    def without(drop):
        out = []
        for line in world.result:
            whole = json.loads(line)
            whole["attempts"] = [a for a in whole["attempts"] if not drop(a)]
            out.append(json.dumps(whole))
        return out

    for name, drop in (("an attempt", lambda a: a["target"] == "metadata"),
                       ("a control", lambda a: a["target"] == "dns"),
                       ("IPv6", lambda a: a["family"] == "ipv6")):
        done = world.record(without(drop), good=False)
        check(f"a result without {name} is refused: {done.stdout}{done.stderr}",
              done.returncode != 0 and "config.bad_value" in done.stdout + done.stderr)
        equal("the protection", "derived", world.studio.check().protection("network_policy", "cluster"))
    opened = []
    for line in world.result:
        whole = json.loads(line)
        for attempt in whole["attempts"]:
            if attempt["target"] == "metadata" and attempt["family"] == "ipv6":
                attempt["reached"] = "yes"
        opened.append(json.dumps(whole))
    try:
        world.record(opened)
        report = world.studio.check()
        report.is_("CHK-KUBE-04", "problem", "kubernetes.network_policy_unverified", "ipv6", backend="cluster")
        world.person("ana").refused("launcher.protection_missing", "network_policy")
    finally:
        world.record(world.result)
    equal("the protection", "derived", world.studio.check().protection("network_policy", "cluster"))


@step("AT-DEPL-02-5", "AT-DEPL-02-6", "AT-DEPL-02-7", needs=[the_network_test_is_done_and_recorded])
def a_policy_of_somebody_else_or_a_changed_one_is_named(world):
    """A further policy for the pods, and another rule in one of ours, each
    stop every start until they are gone. A label stops nothing."""
    def policy(name, egress):
        return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                "metadata": {"name": name, "namespace": world.sessions},
                "spec": {"podSelector": {"matchLabels": {LABEL + "managed-by": "openseat-studio"}},
                         "policyTypes": ["Egress"], "egress": egress}}

    agent = ("annotate", "networkpolicy", "openseat-studio-allow-agent")
    world.cluster.kubectl("-n", world.sessions, *agent, "example.org/note=x", "--overwrite")
    equal("the protection", "derived", world.studio.check().protection("network_policy", "cluster"))
    world.cluster.kubectl("-n", world.sessions, *agent, "example.org/note-")
    for name in ("of-another-team", "openseat-studio-allow-dns"):
        world.cluster.apply(policy(name, [{}]))
        try:
            report = world.studio.check()
            report.is_("CHK-KUBE-04", "problem", "kubernetes.network_policy_unverified", name, backend="cluster")
            if name == "of-another-team":
                equal("the protection", "missing", report.protection("network_policy", "cluster"))
            world.person("ana").refused("launcher.protection_missing")
            check("the Studio left it alone", world.cluster.get("networkpolicy", name, world.sessions))
        finally:
            if name == "of-another-team":
                world.cluster.delete("networkpolicy", name, world.sessions)
            else:
                world.studio.apply()
    equal("the protection", "derived", world.studio.check().protection("network_policy", "cluster"))


# A session.


@step("AT-LNCH-05-1", "AT-LNCH-05-2", "AT-LNCH-05-6", "AT-LNCH-05-10", "AT-IDEN-06-1", "AT-DEPL-02-3",
      needs=[the_network_test_is_done_and_recorded])
def the_first_session_is_the_pod_of_the_template(world):
    """Each row of the table, read back from the cluster, with the first uid of
    the range, and one event for the pin."""
    session, ana = world.running("ana"), world.person("ana")
    pin = ana.pin()
    check(f"the pin: {pin}", pin and pin["uid"] == pin["gid"] == FIRST_UID and pin["source"] == "allocated")
    equal("what differs from the template", [], template_faults(session.pod, session.want(pin)))
    events = [e for e in world.studio.events("identity.pinned", ana.user) if e["outcome"] == "success"]
    equal("the events of the pin", 1, len(events))
    has("its values", str(FIRST_UID), json.dumps(events[0]["detail"]))
    for box in session.pod["status"]["initContainerStatuses"]:
        equal(f"the end of {box['name']}", 0, box["state"]["terminated"]["exitCode"])


@step("AT-LNCH-05-3", "AT-LNCH-05-1", "AT-IDEN-06-1", "AT-STOR-02-3", needs=[the_first_session_is_the_pod_of_the_template])
def the_person_has_a_name_and_a_home_in_the_pod(world):
    """The files for the names, the environment and the programs agree, and
    nobody can write the files."""
    session, pin = world.running("ana"), world.person("ana").pin()
    uid, home = pin["uid"], "/home/openseat-studio/home"
    check(f"the name of the pin: {pin}", pin["name"] in ("ana", f"u{uid}"))
    lines = session.sh("cat /etc/passwd").splitlines()
    mine = [line for line in lines if line.split(":")[2] == str(uid)]
    equal("the entry", [f"{pin['name']}:x:{uid}:{uid}:"], [":".join(line.split(":")[:4]) + ":" for line in mine])
    equal("the home and the shell", [home, "/bin/bash"], mine[0].split(":")[5:])
    check("the entries of the image stay", any(line.startswith("www-data:") for line in lines))
    equal("the groups", str(uid), session.sh("id -G"))
    said = session.type('echo "<$HOME|$USER|$OPENSEAT_STUDIO_HOME|$OPENSEAT_STUDIO_HOME_VOLUME|$(whoami)>"')
    has("the environment", f"<{home}|{pin['name']}|{home}|/home/openseat-studio|{pin['name']}>", said)
    has("ssh knows the person", f"user {pin['name']}", session.sh("ssh -G example.org"))
    session.sh("cd /tmp && git init -q a && cd a && git -c user.email=a@example.org commit -q --allow-empty -m x")
    # A new directory also takes the bit for the group from the volume.
    equal("the home", f"700 {uid} {uid}", session.sh(f"stat -c '%a %u %g' {home}").removeprefix("2"))
    for file in ("/etc/passwd", "/etc/group", "/etc/x", "/usr/lib/openseat-studio/openseat-studio-agent"):
        check(f"{file} cannot be written", session.sh(f"echo x >>{file}", good=False).returncode != 0)


@step("AT-LNCH-05-2", needs=[the_first_session_is_the_pod_of_the_template])
def the_limit_of_processes_is_hard(world):
    """The product reads the limit of the profile as the hard one and cannot
    raise it."""
    # The line that is typed is shown too, so what is looked for is not in it.
    said = world.running("ana").type('echo "<$(ulimit -Hu)>"; ulimit -Hu 4096 || echo "<no $((6 * 7))>"')
    has("the limit", "<512>", said)
    has("raising it", "<no 42>", said)


@step("AT-DEPL-02-3", "AT-LNCH-05-1", needs=[the_first_session_is_the_pod_of_the_template])
def a_session_holds_nothing_for_the_cluster(world):
    """No token file, no variable with one, and an account without any role."""
    session = world.running("ana")
    found = session.sh("ls -d /var/run/secrets /run/secrets 2>/dev/null; find / -xdev -name token 2>/dev/null"
                       " | grep -i serviceaccount; env | grep -i '^KUBE.*TOKEN'; true")
    equal("what is there", "", found)
    rules = world.cluster.kubectl("auth", "can-i", "--list", "-n", world.sessions,
                                  f"--as=system:serviceaccount:{world.sessions}:openseat-studio-session-account").stdout
    check(f"the session account may read or write something: {rules}",
          not re.search(r"^(pods|secrets|configmaps|\*)", rules, re.M))


@step("AT-DEPL-02-4", needs=[the_manifests_install_the_studio])
def what_is_closed_to_a_session_is_open_to_others(world):
    """Each address that the next steps want closed answers a pod that no rule
    stops, or the node where a rule stops every pod."""
    targets = METADATA + PUBLIC + world.api_addresses()
    equal("what answers a pod of another namespace", targets, world.others_reach(targets))
    probes = [(world.studio.ready()[0]["status"]["podIP"], 9180)]
    equal("what answers the node", probes, reaches_from(probes))


@step("AT-DEPL-02-4", needs=[what_is_closed_to_a_session_is_open_to_others])
def nobody_else_in_the_cluster_reaches_the_server(world):
    """A pod of another namespace gets neither past the ingress nor to the
    probes, and does where the rule of the server is away. The way of the
    browsers and that of the kubelet stay open."""
    address = world.studio.ready()[0]["status"]["podIP"]
    server = [(address, 8490), (address, 9180)]
    settled(lambda: world.others_reach(server), [])
    world.cluster.delete("networkpolicy", "openseat-studio", world.space)
    try:
        settled(lambda: world.others_reach(server), server)
    finally:
        world.studio.apply()
    settled(lambda: world.others_reach(server), [])
    world.studio.wait()
    equal("who signs in", "adm", world.studio.admin.browser.api("GET", "/api/v1/me", 200)["name"])


@step("AT-DEPL-02-4", "AT-LNCH-05-8", needs=[the_first_session_is_the_pod_of_the_template,
                                             what_is_closed_to_a_session_is_open_to_others])
def a_session_reaches_the_resolver_and_the_studio_alone(world):
    """Neither metadata, nor the API, nor another session, nor the server
    beside its port for agents, nor the Internet. The names and the agent
    work."""
    ana, ben = world.running("ana"), world.running("ben")
    ben.sh("nohup python3 -m http.server 8123 --bind :: >/dev/null 2>&1 & sleep 1")
    other = [(a["ip"], 8123) for a in ben.pod["status"]["podIPs"]]
    # It takes python a moment to listen.
    settled(lambda: reaches(ben, other), other)
    server = world.studio.ready()[0]["status"]["podIPs"]
    closed = METADATA + other + world.api_addresses() + [(a["ip"], 9180) for a in server]
    closed += PUBLIC
    settled(lambda: reaches(ana, closed), [])
    resolver = world.cluster.get("service", "kube-dns", "kube-system")["spec"]["clusterIP"]
    equal("the resolver", [(resolver, 53)], reaches(ana, [(resolver, 53)]))
    ana.sh(f"python3 -c 'import socket; socket.getaddrinfo(\"openseat-studio.{world.space}.svc\", 8490)'")
    equal("its state", "running", ana.seen()["state"])
    world.done_with("ben")


@step("AT-DEPL-02-4", "AT-DEPL-02-7", "AT-LNCH-05-8", "AT-DEPL-02-6", needs=[the_first_session_is_the_pod_of_the_template,
                                                                                what_is_closed_to_a_session_is_open_to_others])
def the_internet_opens_without_the_metadata(world):
    """With both default routes a session reaches public addresses and still
    none of the others. The old proof does not count for the new rules."""
    with world.studio.set(cluster={"egress_destinations": ["0.0.0.0/0", "::/0"]}, resources=["allocated/internet"]):
        report = world.studio.check()
        report.is_("CHK-KUBE-04", "problem", "kubernetes.network_policy_unverified", backend="cluster")
        report.is_("CHK-KUBE-07", "warning", "cluster_cidrs", backend="cluster")
        world.person("ben").refused("launcher.protection_missing")
        rules = json.dumps(world.cluster.get("networkpolicy", "openseat-studio-allow-egress", world.sessions))
        check(f"the rule for IPv6 is 2000::/3: {rules}", '"2000::/3"' in rules and '"::/0"' not in rules)
        world.network_test()
        equal("the protection", "derived", world.studio.check().protection("network_policy", "cluster"))
        with world.person("ben").session() as session:
            settled(lambda: reaches(session, PUBLIC), PUBLIC)
            equal("what stays closed", [], reaches(session, METADATA + world.api_addresses()))
    # The rules are the old ones again, and so is their proof.
    world.record(world.result)


# What the Studio refuses before there is a pod.


@step("AT-LNCH-05-4", "AT-LNCH-05-2", needs=[the_network_test_is_done_and_recorded])
def a_profile_without_a_limit_and_an_image_by_tag_are_refused(world):
    """Each is `environment.forbidden_property` with the property, and a pod is
    never made in a weaker form."""
    kim = world.person("kim")
    for how, word in (({"preset": "sizes", "profile": "no-memory"}, "memory"),
                      ({"preset": "sizes", "profile": "no-cpu"}, "cpu"), ({"preset": "tag"}, "image")):
        kim.refused("environment.forbidden_property", word, **how)
    for line in ("privileged = true", 'host_paths = ["/"]', 'capabilities = ["SYS_ADMIN"]', "host_network = true"):
        world.studio.refuses(('[[presets]]\nname = "tag"', f'[[presets]]\n{line}\nname = "tag"'), "config.",
                             line.split()[0])


@step("AT-IDEN-06-7", "AT-STOR-02-4", "AT-DEPL-02-4", needs=[the_manifests_install_the_studio])
def a_configuration_that_mixes_the_modes_or_opens_metadata_is_refused(world):
    """Keys of the other mode, and destinations that hold a metadata address,
    are `config.bad_value` with the key."""
    first = 'home_claim_size = "10Gi"\n'
    for line in ('shared_home_claim = "homes"', 'shared_home_servers = ["10.0.0.1"]',
                 'egress_destinations = ["169.254.169.254/32"]', 'egress_destinations = ["169.254.0.0/16"]',
                 'egress_destinations = ["fd00:ec2::254/128"]', 'egress_destinations = ["64:ff9b::a9fe:a9fe/128"]'):
        world.studio.refuses((first, f"{first}{line}\n"), "config.bad_value", line.split()[0])


@step("AT-IDEN-06-7", needs=[the_network_test_is_done_and_recorded])
def nobody_chooses_the_mode_of_a_session(world):
    """A start that names a mode is refused, and there is no pin of it."""
    kim = world.person("kim")
    answer = kim.ask_start(identity_mode="directory")
    # Row 383 of docs/spec-findings.md says why it is this code.
    equal("the answer", (400, "request.invalid"), (answer.status, answer.body["code"]))
    equal("the sessions of kim", [], kim.sessions())


# The home.


@step("AT-IDEN-06-2", "AT-STOR-01-2", "AT-STOR-01-3", "AT-STOR-02-2", "AT-STOR-02-5", "AT-LNCH-05-3",
      needs=[the_first_session_is_the_pod_of_the_template])
def the_home_and_the_state_outlive_every_session(world):
    """A file in the home and one in the directory for state are there after a
    stop and a resume, and after the session is deleted. Deleting it takes the
    pod and nothing else."""
    eva = world.person("eva")
    with eva.session() as session:
        uid = eva.pin()["uid"]
        said = session.type('echo work >~/work; echo state >"$OPENSEAT_STUDIO_LOCAL_STATE/state"; '
                            'echo "<$OPENSEAT_STUDIO_LOCAL_STATE>"')
        has("the directory for state", "</home/openseat-studio/state>", said)
        claim = world.cluster.get("pvc", eva.claim, world.sessions)
        equal("what is wrong with the claim", [], claim_faults(claim, eva.user, "studio-homes", "10Gi"))
        volume = world.cluster.get("pv", claim["spec"]["volumeName"])
        equal("what becomes of the volume", "Retain", volume["spec"]["persistentVolumeReclaimPolicy"])
        first = session.pod_name
        session.stop()
        check("its pod is gone", session.pod_or_none() is None)
        session.resume()
        check("it is another pod", session.pod_name != first)
        equal("after the resume", "work\nstate", session.sh("cat ~/work /home/openseat-studio/state/state"))
    check("the pod is gone", session.pod_or_none() is None)
    with eva.session() as again:
        equal("in a new session", "work\nstate", again.sh("cat ~/work /home/openseat-studio/state/state"))
        equal("whose it is", f"{uid} {uid}", again.sh("stat -c '%u %g' ~/work"))
        equal("the uid", uid, eva.pin()["uid"])
        same = world.cluster.get("pvc", eva.claim, world.sessions)
        equal("the claim", claim["metadata"]["uid"], same["metadata"]["uid"])
        place = world.volume(eva.claim)
        for name in ("home", "state"):
            equal(f"the mode of {name}", 0o700, mode(place / name) & 0o777)


@step("AT-IDEN-06-5", "AT-IDEN-06-1", "AT-STOR-02-2", needs=[the_first_session_is_the_pod_of_the_template])
def a_person_has_one_session_at_a_time(world):
    """A second start is refused beside one that runs or has failed. Of two at
    once one passes, with one uid. Somebody else is not in the way."""
    ana = world.person("ana")
    session = world.running("ana")
    ana.refused("session.limit_reached")
    equal("the first one", "running", session.seen()["state"])
    fay = world.person("fay")
    fay.browser
    with concurrent.futures.ThreadPoolExecutor(2) as both:
        answers = [f.result() for f in [both.submit(fay.ask_start) for _ in range(2)]]
    equal("the answers", [202, 429], sorted(a.status for a in answers))
    equal("the events of the pin", 1, len(world.studio.events("identity.pinned", fay.user)))
    for one in fay.sessions():
        fay.browser.ask("DELETE", f"/api/v1/sessions/{one['id']}")
    until("fay has none", lambda: not [s for s in fay.sessions() if s["state"] != "deleted"], 90)


@step("AT-IDEN-06-6", "AT-STOR-02-3", "AT-IDEN-06-5", "AT-LNCH-05-7", needs=[the_home_and_the_state_outlive_every_session])
def a_home_that_others_may_write_is_refused_and_not_repaired(world):
    """Open to others, of another group that may write, or a claim that the uid
    cannot write: each ends with `identity.home_not_owned` and stays as it was."""
    eva = world.person("eva")
    place = world.volume(eva.claim)
    home, uid = place / "home", eva.pin()["uid"]
    for name, bits, group in (("others", 0o707, uid), ("a group", 0o770, 4242)):
        os.chown(home, uid, group)
        os.chmod(home, bits)
        eva.refused("identity.home_not_owned", at_request=False)
        found = os.stat(home)
        equal(f"the home open to {name}", (bits, uid, group), (mode(home), found.st_uid, found.st_gid))
        # An earlier step of the order is the answer, and the claim stays.
        eva.refused("environment.forbidden_property", "image", preset="tag")
        check("the claim stays", world.cluster.get("pvc", eva.claim, world.sessions))
    os.chown(home, uid, uid)
    os.chmod(home, 0o700)
    with eva.session():
        pass


@step("AT-IDEN-06-5", needs=[a_home_that_others_may_write_is_refused_and_not_repaired])
def a_failed_session_still_counts(world):
    """Beside a session that failed there is no second one, until it is
    stopped or deleted."""
    eva = world.person("eva")
    home = world.volume(eva.claim) / "home"
    os.chmod(home, 0o707)
    try:
        answer = eva.ask_start()
        equal("the start", 202, answer.status)
        path = f"/api/v1/sessions/{answer.body['id']}"
        until("it failed", lambda: eva.browser.api("GET", path, 200)["state"] == "failed", 150)
        eva.refused("session.limit_reached")
    finally:
        os.chmod(home, 0o700)
    eva.browser.ask("DELETE", path)
    until("it is gone", lambda: eva.browser.ask("GET", path).status in (404, 410)
          or eva.browser.api("GET", path, 200)["state"] == "deleted", 90)
    with eva.session():
        pass


@step("AT-IDEN-06-6", "AT-STOR-02-3", needs=[the_network_test_is_done_and_recorded])
def a_claim_of_another_installation_is_not_taken(world):
    """A claim with the right name and other labels is refused before there is
    a pod, and stays as it is."""
    gil = world.person("gil")
    foreign = {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
               "metadata": {"name": gil.claim, "namespace": world.sessions, "labels": {
                   LABEL + "installation-id": "00000000-0000-7000-8000-000000000000", LABEL + "user-id": gil.user}},
               "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "studio-homes",
                        "resources": {"requests": {"storage": "1Gi"}}}}
    world.cluster.apply(foreign)
    try:
        before = world.cluster.get("pvc", gil.claim, world.sessions)["metadata"]
        with world.studio.ends_early():
            gil.refused("identity.home_not_owned", gil.claim, at_request=False)
        after = world.cluster.get("pvc", gil.claim, world.sessions)["metadata"]
        equal("the claim", (before["uid"], before["labels"]), (after["uid"], after["labels"]))
    finally:
        world.cluster.delete("pvc", gil.claim, world.sessions)


@step("AT-IDEN-06-8", needs=[the_home_and_the_state_outlive_every_session])
def a_restored_home_is_closed_to_its_group_once(world):
    """After a restore the kubelet opens the tree to the group. The next start
    closes the home and says so in the log, and the one after does not."""
    eva = world.person("eva")
    place, uid = world.volume(eva.claim), eva.pin()["uid"]
    file = place / "home" / "work"
    os.chmod(file, 0o600)
    # As a copy of the volume: its root has another group.
    os.chown(place, 0, 0)
    os.chmod(place, 0o755)
    lines = []
    for _ in range(2):
        with eva.session() as session:
            lines.append([t["text"] for t in session.log("startup")["lines"] if "/home/openseat-studio/home" in t["text"]])
            equal("the home", (0o2700, uid), (mode(place / "home"), os.stat(place / "home").st_uid))
            equal("the file", uid, os.stat(file).st_uid)
    check(f"one line, with both modes: {lines}", len(lines[0]) == 1 and "2700" in lines[0][0])
    equal("the lines of the second start", [], lines[1])


@step("AT-STOR-02-2", needs=[the_home_and_the_state_outlive_every_session])
def another_size_or_class_hurts_no_home(world):
    """A class that does not grow refuses a larger size: the session starts
    with the old one, and `check` names the claim. A smaller size and another
    class change nothing."""
    eva = world.person("eva")
    for keys, told in (({"home_claim_size": "20Gi"}, True), ({"home_claim_size": "1Gi"}, False),
                       ({"storage_class": "local-path"}, False)):
        with world.studio.set(cluster=keys):
            with eva.session() as session:
                equal("the home", "work", session.sh("cat ~/work"))
            claim = world.cluster.get("pvc", eva.claim, world.sessions)
            equal("the claim", [], claim_faults(claim, eva.user, "studio-homes", "10Gi"))
            if told:
                world.studio.check().is_("CHK-KUBE-06", "warning", eva.claim, backend="cluster")


@step("AT-STOR-02-2", needs=[the_network_test_is_done_and_recorded])
def a_class_that_deletes_or_never_binds_is_told(world):
    """With the right to read classes `check` ends with a problem for one that
    is not `Retain`. A claim that stays pending ends the start with its name."""
    reader = {"apiVersion": "rbac.authorization.k8s.io/v1", "metadata": {"name": "openseat-studio-suite-classes"}}
    world.cluster.apply(
        reader | {"kind": "ClusterRole",
                  "rules": [{"apiGroups": ["storage.k8s.io"], "resources": ["storageclasses"], "verbs": ["get"]}]},
        reader | {"kind": "ClusterRoleBinding",
                  "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole",
                              "name": "openseat-studio-suite-classes"},
                  "subjects": [{"kind": "ServiceAccount", "name": "openseat-studio-control", "namespace": world.space}]},
        {"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": {"name": "openseat-studio-suite-never"},
         "provisioner": "example.org/never", "reclaimPolicy": "Retain", "volumeBindingMode": "WaitForFirstConsumer"})
    try:
        found = world.studio.check().is_("CHK-KUBE-06", "ok", "studio-homes", "Retain", backend="cluster")
        has("the provisioner", "rancher.io/local-path", found["message"])
        with world.studio.set(cluster={"storage_class": "local-path"}):
            world.studio.check().is_("CHK-KUBE-06", "problem", "local-path", backend="cluster")
        with world.studio.set(cluster={"storage_class": "openseat-studio-suite-never", "start_timeout": "20s"}):
            hal = world.person("hal")
            hal.refused("launcher.unavailable", hal.claim, at_request=False)
            world.cluster.delete("pvc", hal.claim, world.sessions)
    finally:
        world.cluster.delete("clusterrolebinding", "openseat-studio-suite-classes")
        world.cluster.delete("clusterrole", "openseat-studio-suite-classes")
        world.cluster.delete("storageclass", "openseat-studio-suite-never")


# What stands in the image and under the name.


@step("AT-LNCH-05-5", needs=[the_first_session_is_the_pod_of_the_template])
def a_group_of_the_image_never_reaches_the_session(world):
    """An image lists the uid of ana in one more group. With the key the pod
    does not get it. Without the key the start ends and names it."""
    world.done_with("ana")
    ana = world.person("ana")
    uid = ana.pin()["uid"]
    image = world.image("groups", {
        "etc/passwd": f"root:x:0:0::/root:/bin/sh\nsomeone:x:{uid}:{uid}::/:/bin/sh\n",
        "etc/group": "root:x:0:\nwider:x:4242:someone\n"})
    more = world.studio.choices["more"] + preset("groups", image)
    with world.studio.set(more=more, listed=[image], cluster={"require_supplemental_groups_policy": True}):
        has("check", "require_supplemental_groups_policy", world.studio.check().probe("CHK-KUBE-07", "cluster")["message"])
        with ana.session(preset="groups") as session:
            equal("the policy of the pod", "Strict", session.pod["spec"]["securityContext"].get("supplementalGroupsPolicy"))
            equal("the groups", str(uid), session.sh("id -G"))
    with world.studio.set(more=more, listed=[image]):
        ana.refused("launcher.start_failed", "4242", at_request=False, preset="groups")


# What a debugger and a shell do, by a program that the session has.
TRACES = """
import ctypes, os, sys, time
c = ctypes.CDLL(None, use_errno=True)
child = os.fork()
if not child:
    time.sleep(30)
    os._exit(0)
time.sleep(0.2)
traced = c.ptrace(16, child, 0, 0) == 0
if traced:
    os.waitpid(child, 0)
    c.ptrace(17, child, 0, 0)
try:
    os.kill(child, 9)
    signalled = True
except PermissionError:
    signalled = False
print(open("/proc/self/attr/current").read().strip(), "traced" if traced else "not traced",
      "signalled" if signalled else "not signalled")
"""
PROFILE = "openseat-studio-session-1"


@step("AT-LNCH-05-1", needs=[the_first_session_is_the_pod_of_the_template])
def a_profile_of_apparmor_runs_where_a_node_has_it(world):
    """With the key a session runs under the profile of the manifests, and on a
    node with its label alone. Without the label no node is found, and with the
    label alone the node refuses the pod: both name the key. The two cases are
    those of tests/cluster/kubernetes/chart-tests.sh of the Hub."""
    world.done_with("ana")
    ana = world.person("ana")
    node = world.cluster.list("nodes")[0]["metadata"]["name"]
    label = f"apparmor.studio.openseat.eu/{PROFILE}"
    with world.studio.set(cluster={"apparmor_profile": PROFILE, "start_timeout": "40s"}):
        load = str(world.copy.place / "apparmor/load.sh")
        ana.refused("launcher.", f"{label}=loaded", "backends[].apparmor_profile", at_request=False)
        run("sh", load, node)
        try:
            with ana.session() as session:
                want = session.want(ana.pin(), apparmor=PROFILE)
                equal("what differs from the template", [], template_faults(session.pod, want))
                equal("the selector", {label: "loaded"}, session.pod["spec"].get("nodeSelector"))
                equal("in the session", f"{PROFILE} (enforce) traced signalled", session.sh(f"python3 -c '{TRACES}'"))
            # The label that a newer node gives a container (row 505 of
            # docs/spec-findings.md). The rules of the runtime refuse both.
            for given, rules in ((PROFILE, "traced signalled"), (_as_the_runtime(world), "not traced not signalled")):
                said = run("aa-exec", "-p", f"{given}//&unconfined", "--", "setpriv", "--reuid=1001", "--regid=1001",
                           "--clear-groups", "python3", "-c", TRACES).stdout.strip()
                equal("under the other label", f"{given}//&unconfined (enforce) {rules}", said)
            run("apparmor_parser", "-R", f"/etc/apparmor.d/{PROFILE}")
            ana.refused("launcher.start_failed", "backends[].apparmor_profile", at_request=False)
            run("sh", load, node)
        finally:
            run("apparmor_parser", "-R", str(world.work / "runtime.apparmor"), good=False)
            run("sh", load, "--remove", node)
    check("the profile is gone", PROFILE not in open("/sys/kernel/security/apparmor/profiles").read())
    check("the label is gone", label not in world.cluster.list("nodes")[0]["metadata"]["labels"])


def _as_the_runtime(world):
    """Loads the profile without the lines for the other label, which is that
    of containerd."""
    name, file = "openseat-studio-suite-runtime", world.work / "runtime.apparmor"
    text = (world.copy.place / f"apparmor/{PROFILE}.apparmor").read_text().replace(PROFILE, name)
    file.write_text("".join(line for line in text.splitlines(keepends=True) if f"{name}//&unconfined," not in line))
    run("apparmor_parser", "-r", str(file))
    return name


@step("AT-LNCH-05-9", needs=[the_first_session_is_the_pod_of_the_template])
def a_pod_that_took_the_name_is_left_alone(world):
    """Somebody made a pod with the name of the next generation, once without a
    start mark, once with another, and once for another session. Each resume is
    refused, the pod stays, and no Secret is written."""
    ida = world.person("ida")
    with world.studio.ends_early(), ida.session() as session:
        right = session.pod
        for change in ("no mark", "another mark", "another session"):
            session.stop()
            name = f"s-{session.handle}-g{session.generation + 1}"
            planted = {"apiVersion": "v1", "kind": "Pod", "spec": world.plain(), "metadata": {
                "name": name, "namespace": world.sessions, "annotations": {},
                "labels": right["metadata"]["labels"] | {LABEL + "generation": str(session.generation + 1)}}}
            if change == "another mark":
                planted["metadata"]["annotations"] = {LABEL + "start-mark": "0" * 32}
            if change == "another session":
                planted["metadata"]["labels"][LABEL + "session-id"] = "00000000-0000-7000-8000-000000000000"
            world.cluster.apply(planted)
            before = world.cluster.get("pod", name, world.sessions)["metadata"]["uid"]
            try:
                session.browser.api("POST", f"{session.path}/resume", 202)
                session.generation += 1
                seen = session.comes_to("failed")
                has(f"with {change}", "launcher.object_conflict", seen["reason"]["detail"])
                equal("the pod", before, world.cluster.get("pod", name, world.sessions)["metadata"]["uid"])
                check("no Secret", world.cluster.get("secret", f"{name}-bootstrap", world.sessions) is None)
            finally:
                world.cluster.delete("pod", name, world.sessions)


@step("AT-IDEN-06-6", "AT-STOR-02-2", needs=[the_network_test_is_done_and_recorded])
def a_home_that_is_gone_is_missed_and_comes_back(world):
    """Somebody deletes the claim of a home. Nobody gets an empty one in its
    place: the start names the claim and the volume. By the steps of the guide
    the files come back, and the word of an operator gives a new home."""
    lou = world.person("lou")
    with lou.session() as session:
        session.sh("echo work >~/work")
        uid = lou.pin()["uid"]
        # The first start made the claim. The next one sees its volume.
        session.stop()
        session.resume()
    old = world.cluster.get("pvc", lou.claim, world.sessions)
    volume = old["spec"]["volumeName"]
    world.cluster.delete("pvc", lou.claim, world.sessions)
    with world.studio.ends_early():
        lou.refused("identity.home_missing", lou.claim, volume, at_request=False)
    check("no claim was made", world.cluster.get("pvc", lou.claim, world.sessions) is None)

    equal("the volume", "Released", world.cluster.get("pv", volume)["status"]["phase"])
    world.cluster.kubectl("patch", "pv", volume, "--type", "json", "-p", '[{"op":"remove","path":"/spec/claimRef"}]')
    world.cluster.apply({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": lou.claim, "namespace": world.sessions, "labels": old["metadata"]["labels"]},
        "spec": {k: old["spec"][k] for k in ("accessModes", "storageClassName", "volumeName", "resources")}})
    with lou.session() as session:
        equal("the files", "work", session.sh("cat ~/work"))

    world.cluster.delete("pvc", lou.claim, world.sessions)
    world.studio.cli("identity", "clear-pin", "lou", "--backend", "cluster", "--reason", "a new home")
    with lou.session() as session:
        equal("the new home", "", session.sh("ls ~"))
        check("another uid", lou.pin()["uid"] != uid)


@step("AT-LNCH-05-7", "AT-STOR-02-2", needs=[the_network_test_is_done_and_recorded])
def a_claim_that_a_quota_refuses_is_told_as_that(world):
    """The namespace is full. The person reads that the start failed, and not
    that a home is missing; the cause is in the log of the server."""
    full = {"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "full", "namespace": world.sessions},
            "spec": {"hard": {"persistentvolumeclaims": "0"}}}
    world.cluster.apply(full)
    try:
        until("the quota counts", lambda: world.cluster.get("resourcequota", "full", world.sessions)
              .get("status", {}).get("used"), 60)
        with world.studio.ends_early():
            said = world.person("moe").refused("launcher.start_failed", at_request=False)
            check("no home is missed", "home_missing" not in said)
            has("the log of the server", "exceeded quota", world.studio.says(400))
    finally:
        world.cluster.delete("resourcequota", "full", world.sessions)


@step("AT-LNCH-05-7", needs=[the_first_session_is_the_pod_of_the_template])
def the_end_of_a_pod_says_who_ended_it(world):
    """An eviction, a pod that somebody deletes, a full memory and a program
    that ends by itself: the person reads which it was."""
    pia = world.person("pia")

    def evict(pod):
        world.cluster.kubectl("create", "--raw", f"/api/v1/namespaces/{world.sessions}/pods/{pod}/eviction", "-f", "-",
                              given=json.dumps({"apiVersion": "policy/v1", "kind": "Eviction",
                                                "metadata": {"name": pod, "namespace": world.sessions}}))

    def delete(pod):
        world.cluster.kubectl("-n", world.sessions, "delete", "pod", pod, "--wait=false")

    def fill(pod):
        # It takes every process of the container with it, also the agent.
        endless = "x = []\nwhile True: x.append(bytearray(10 ** 7))"
        world.cluster.kubectl("-n", world.sessions, "exec", pod, "-c", "session", "--", "python3", "-c", endless, good=False)

    for what, act, word in (("an eviction", evict, "vict"), ("a deleted pod", delete, "delete"),
                            ("a full memory", fill, "memory")):
        with pia.session() as session:
            act(session.pod_name)
            reason = session.comes_to("failed")["reason"]
            equal(f"the reason of {what}", "object_exited", reason["code"])
            has(what, word, reason["detail"])


@step("AT-LNCH-05-9", "AT-LNCH-05-7", needs=[the_first_session_is_the_pod_of_the_template])
def a_pod_that_comes_after_its_session_goes_again(world):
    """The cluster carries out the request for a pod after the session was
    stopped. Nobody owns it, so it goes, without a word of the operator."""
    more = world.studio.choices["more"]
    with world.studio.set(more=f'{more}\n[lifecycle]\nreconcile_interval = "5s"\n'):
        with world.person("pia").session() as session:
            whole = session.pod
            session.stop()
            until("its pod is gone", lambda: session.pod_or_none() is None, 60)
            meta = {k: whole["metadata"][k] for k in ("name", "namespace", "labels", "annotations")}
            world.cluster.apply({"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": whole["spec"]})
            check("it came", session.pod_or_none())
            until("it is gone again", lambda: session.pod_or_none() is None, 90)
            equal("the session", "stopped", session.seen()["state"])
            session.resume()


@step("AT-LNCH-05-7", needs=[the_first_session_is_the_pod_of_the_template])
def a_stop_behind_a_slow_start_ends_well(world):
    """A webhook of somebody else holds each new pod up. A stop comes while the
    request for the pod is out, and ends with no pod and a stopped session."""
    with socket.create_server(("0.0.0.0", 0)) as silent:
        name = "openseat-studio-suite-slow"
        world.cluster.apply({
            "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration",
            "metadata": {"name": name}, "webhooks": [{
                "name": "slow.suite.example.com", "admissionReviewVersions": ["v1"], "sideEffects": "None",
                # It never answers, so the cluster goes on after the time.
                "clientConfig": {"url": f"https://{world.node}:{silent.getsockname()[1]}/"},
                "failurePolicy": "Ignore", "timeoutSeconds": 20,
                "matchConditions": [{"name": "real", "expression": "!(has(request.dryRun) && request.dryRun)"}],
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": world.sessions}},
                "rules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["pods"]}],
            }]})
        try:
            time.sleep(3)
            answer = world.person("pia").ask_start()
            equal("the start", 202, answer.status)
            session = Session(world.person("pia"), answer.body, "cluster")
            try:
                until("the Secret is there", lambda: world.cluster.get(
                    "secret", f"{session.pod_name}-bootstrap", world.sessions), 60)
                session.stop()
                time.sleep(25)
                check("no pod is left", session.pod_or_none() is None)
                equal("the session", "stopped", session.seen()["state"])
            finally:
                session.end()
        finally:
            world.cluster.delete("validatingwebhookconfiguration", name)


@step("AT-DEPL-02-3", needs=[what_is_closed_to_a_session_is_open_to_others])
def the_script_names_who_gets_at_the_node(world):
    """The guide keeps other pods off the nodes. The script names a namespace
    without a level of Pod Security, and not one that has it."""
    label = "pod-security.kubernetes.io/enforce"
    trusted = [n["metadata"]["name"] for n in world.cluster.list("namespaces") if n["metadata"]["name"] != world.other]

    def says():
        done = run("env", "NEW=mine", "sh", str(world.copy.place / "pod-security/check.sh"), *trusted, good=False)
        return done.returncode, done.stdout + done.stderr

    world.cluster.kubectl("label", "namespace", world.other, f"{label}=privileged", "--overwrite")
    code, said = says()
    equal("the end", 1, code)
    for kind in ("disk", "network", "privileged"):
        has("the open namespace", f"OPEN: {world.other} ({kind})", said)
    world.cluster.kubectl("label", "namespace", world.other, f"{label}=baseline", "--overwrite")
    equal("with the level", (0, "ok: 3 pods were refused\n"), says())


# The server goes and comes back.


@step("AT-DEPL-05-1", "AT-LNCH-05-10", needs=[the_first_session_is_the_pod_of_the_template])
def sessions_go_on_while_the_server_is_replaced(world):
    """A second server on the same data ends at once. Through a new pod of the
    server a session keeps its pod, and its agent comes back."""
    session = world.running("ana")
    session.type("echo before")
    before = session.pod["metadata"]["uid"]
    done = world.studio.cli("serve", good=False, seconds=60)
    said = done.stdout + done.stderr
    check(f"the second server ends with {done.returncode}: {said[-800:]}",
          done.returncode != 0 and "server.already_running" in said)
    world.studio.restart()
    del session.terminal
    until("the product is reached again", lambda: "after" in _typed(session, "echo after"), 90, every=2)
    equal("the pod", before, session.pod["metadata"]["uid"])
    equal("the state", "running", session.seen()["state"])


@step("AT-DEPL-05-1", needs=[sessions_go_on_while_the_server_is_replaced])
def a_server_that_was_deleted_by_force_is_gone_before_the_next_one_serves(world):
    """The API forgets the pod at once, and here the runtime of its node hangs,
    so that its process goes on. The next pod mounts the same volume, finds
    that somebody uses it, and serves only after that process ended. The case
    is that of tests/cluster/kubernetes/run-all.sh of the Hub."""
    session, studio = world.running("ana"), world.studio
    pod, old = session.pod["metadata"]["uid"], studio.holder()
    process = studio.process(old)
    status = pathlib.Path(f"/proc/{process}/status")
    # What starts and ends the containers of this pod, and of no other.
    runtime = int(re.search(r"^PPid:\s+(\d+)$", status.read_text(), re.M)[1])
    has("the runtime of the pod", "containerd-shim", pathlib.Path(f"/proc/{runtime}/comm").read_text())
    os.kill(runtime, signal.SIGSTOP)
    try:
        world.cluster.kubectl("-n", world.space, "delete", "pod", old, "--grace-period=0", "--force")
        equal("the old pod", None, world.cluster.get("pod", old, world.space))
        until("the next one is refused", lambda: "server.already_running" in _last_words(world), 90)
        for _ in range(10):
            check("the old process is there", status.exists())
            equal("who serves beside it", [], studio.ready())
            time.sleep(1)
    finally:
        os.kill(runtime, signal.SIGCONT)
    until("the old process ends", lambda: not status.exists(), 90)
    studio.wait()
    del session.terminal
    until("the product is reached again", lambda: "after" in _typed(session, "echo after"), 90, every=2)
    equal("the pod", pod, session.pod["metadata"]["uid"])
    equal("the state", "running", session.seen()["state"])


def _last_words(world):
    """What the servers say, also one that ended and was started again."""
    said = ""
    for pod in world.studio.pods():
        for more in ((), ("--previous",)):
            done = world.cluster.kubectl("-n", world.space, "logs", pod["metadata"]["name"], "-c", "studio", *more,
                                         good=False)
            said += done.stdout + done.stderr
    return said


def _typed(session, command):
    """What the terminal says, or nothing while the agent is not back."""
    try:
        return session.type(command)
    except (Exception, SystemExit):
        return ""


# What the registry has.


@step("AT-DEPL-07-2", "AT-DEPL-07-3", needs=[the_network_test_is_done_and_recorded])
def an_image_that_the_list_lacks_starts_nothing(world):
    """The manifests bring the list of artefacts to the server. An image that
    is not in it is refused by its name, and no node is asked to pull it. The
    administrator and `check` see both images of a pod, and what is missing."""
    absent, tag = _absent(world), world.images["session"].partition("@")[0] + ":1"
    said = world.person("kim").refused("offline.artefact_missing", absent, preset="absent")
    check(f"the refusal names no other: {said}", world.images["session"] not in said)
    items = world.studio.admin.browser.api("GET", "/api/v1/admin/offline", 200)["items"]
    found = {f"{i['artefact']}@{i['digest']}" if i["digest"] else i["artefact"]: i["present"] for i in items}
    equal("what is needed", {world.images["session"]: "true", world.images["agent"]: "true", absent: "false",
                             tag: "false"}, found)
    probe = world.studio.check().is_("CHK-OPS-03", "problem", absent.partition("@")[2], tag)
    for name in ("session", "agent"):
        check(f"the {name} is there: {probe}", world.images[name].partition("@")[2] not in json.dumps(probe))


# The homes of people who are gone.


@step("AT-STOR-04-1", "AT-STOR-04-2", needs=[the_home_and_the_state_outlive_every_session])
def the_report_names_the_home_of_a_deleted_person_and_removes_nothing(world):
    """The claim of a deleted user is in the report with its time, and a claim
    with other labels, or of somebody who is there, is not. A confirmation
    before the time removes nothing."""
    eva, studio = world.person("eva"), world.studio
    claim = world.cluster.get("pvc", eva.claim, world.sessions)
    uid = _delete(world, "eva")["uid"]
    foreign = json.loads(json.dumps(claim))
    foreign["metadata"] = {"name": claim_name("00000000-0000-7000-8000-0000000000aa"), "namespace": world.sessions,
                           "labels": {LABEL + "installation-id": "other", LABEL + "user-id": eva.user}}
    del foreign["spec"]["volumeName"], foreign["status"]
    world.cluster.apply(foreign)
    try:
        report = studio.json("storage", "cleanup", "--dry-run")
        text = json.dumps(report)
        mine = _candidate(report, eva.user)
        check(f"its row: {mine}", mine and mine["uid"] == uid and eva.claim in json.dumps(mine)
              and mine["action"] == "not_yet" and mine["grace_until"])
        check("the claim with other labels is no candidate", foreign["metadata"]["name"] not in text)
        for name in ("ana", "fay"):
            check(f"{name} is in the report", world.person(name).user not in text)
        check("the report is in the audit log", studio.events("storage.cleanup_reported"))
        studio.cli("storage", "cleanup", "--confirm", report["digest"], good=False)
        check("the claim stays", world.cluster.get("pvc", eva.claim, world.sessions))
    finally:
        world.cluster.delete("pvc", foreign["metadata"]["name"], world.sessions)


def _delete(world, name):
    """Deletes this person, who has a home. Gives what there was of them."""
    person = world.person(name)
    claim = world.cluster.get("pvc", person.claim, world.sessions)
    gone = {"user": person.user, "uid": person.pin()["uid"], "claim": person.claim,
            "volume": claim["spec"]["volumeName"]}
    world.studio.cli("user", "delete", name, "--yes")
    world.forget(name)
    return gone


def _denied(studio):
    """How many removals were refused so far."""
    return sum(e["outcome"] == "denied" for e in studio.events("storage.cleanup_removed"))


def _candidate(report, user):
    return next((c for c in report["report"]["candidates"] if c["user"] == user), None)


@step("AT-STOR-04-2", "AT-STOR-04-3", "AT-STOR-04-4", "AT-IDEN-06-4",
      needs=[the_report_names_the_home_of_a_deleted_person_and_removes_nothing])
def a_confirmed_home_goes_and_nothing_else(world):
    """After the grace period a claim that a pod still uses is refused. Then
    the confirmed one goes, with an event; its volume is left for the operator,
    and the Studio closes that entry when it is told."""
    studio = world.studio
    with studio.set(cluster={"home_cleanup_grace_period": "1s"}):
        # The deletion sets the end of the period, so this is somebody new.
        with world.person("gus").session():
            pass
        gone = world.gone = _delete(world, "gus")
        time.sleep(2)
        holder = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "inspection", "namespace": world.sessions},
                  "spec": world.plain()}
        holder["spec"]["containers"][0]["volumeMounts"] = [{"name": "home", "mountPath": "/mnt"}]
        holder["spec"]["volumes"] = [{"name": "home", "persistentVolumeClaim": {"claimName": gone["claim"]}}]
        old = studio.json("storage", "cleanup", "--dry-run")
        equal("the action", "remove", _candidate(old, gone["user"])["action"])
        world.cluster.apply(holder)
        try:
            before = _denied(studio)
            done = studio.cli("storage", "cleanup", "--confirm", old["digest"], good=False)
            check(f"a claim in use is refused: {done.stdout}{done.stderr}", done.returncode != 0
                  and "storage.cleanup_refused" in done.stdout + done.stderr)
            # The pod makes another report, so the digest as a whole is
            # refused, and its event is about nobody.
            equal("its events", before + 1, _denied(studio))
            check("the claim stays", world.cluster.get("pvc", gone["claim"], world.sessions))
        finally:
            world.cluster.delete("pod", "inspection", world.sessions)
        others = {c["metadata"]["name"] for c in world.cluster.list("pvc", world.sessions)} - {gone["claim"]}
        report = studio.json("storage", "cleanup", "--dry-run")
        studio.cli("storage", "cleanup", "--confirm", report["digest"])
        left = {c["metadata"]["name"] for c in world.cluster.list("pvc", world.sessions)}
        equal("the claims that are left", others, left)
        events = studio.events("storage.cleanup_removed", gone["user"])
        check(f"the removal has an event: {events}", "success" in {e["outcome"] for e in events})
        check("no name of a file is in an event", "work" not in json.dumps(events))
        # The volume is Released, and the Studio cannot read volumes.
        equal("the volume", "Released", world.cluster.get("pv", gone["volume"])["status"]["phase"])
        report = studio.json("storage", "cleanup", "--dry-run")
        row = _candidate(report, gone["user"])
        check(f"the volume has a row of its own: {row}", row and gone["volume"] in json.dumps(row)
              and row["action"] not in ("remove", "not_yet"))
        world.cluster.delete("pv", gone["volume"])
        studio.cli("storage", "cleanup", "--dismiss", gone["user"], "--backend", "cluster", "--confirm", report["digest"])
        equal("what is left of it", None, _candidate(studio.json("storage", "cleanup", "--dry-run"), gone["user"]))


@step("AT-IDEN-06-4", "AT-STOR-04-3", needs=[a_confirmed_home_goes_and_nothing_else])
def a_uid_is_never_given_again(world):
    """After the removal a new person gets the next uid and an empty home."""
    jan = world.person("jan")
    with jan.session() as session:
        uid = jan.pin()["uid"]
        check(f"the uid {uid} is a new one", uid > world.gone["uid"] and uid != world.gone["uid"])
        equal("the home", "", session.sh("ls ~"))
        check("no file of the other", world.gone["claim"] not in json.dumps(session.pod))


@step("AT-IDEN-06-3", "AT-LNCH-05-7", needs=[a_uid_is_never_given_again])
def an_empty_range_gives_no_uid(world):
    """Where no number is left, a new person is refused with the key to raise,
    also where the preset is wrong too. There is no pin and no claim. After the
    operator raised the key the next number is given."""
    last = max(p["uid"] for p in (world.person(n).pin() for n in ("ana", "fay", "jan")) if p)
    kit, more = world.person("kit"), world.studio.choices["more"]
    with world.studio.set(more=f"{more}\n[identity]\nallocated_uid_max = {last}\n"):
        for name in ("standard", "tag"):
            kit.refused("identity.allocation_exhausted", "allocated_uid_max", preset=name)
        equal("the pin", None, kit.pin())
        check("no claim", world.cluster.get("pvc", kit.claim, world.sessions) is None)
        with world.person("jan").session():
            pass
    with world.studio.set(more=f"{more}\n[identity]\nallocated_uid_max = {last + 1}\n"):
        with kit.session():
            equal("the next number", last + 1, kit.pin()["uid"])


# An upgrade and a restore (docs/kubernetes.md).


@step("AT-DEPL-04-6", needs=[the_home_and_the_state_outlive_every_session])
def the_job_prepares_an_upgrade_and_the_next_release_serves(world):
    """The steps of the guide, with the store on the volume of the server."""
    upkeep.upgrade(world)


@step("AT-DEPL-04-6", needs=[the_network_test_is_done_and_recorded])
def the_job_restores_a_backup(world):
    """The steps of the guide. The store of the backup serves again, and the
    session that ran goes on."""
    upkeep.restore(world)


@step("AT-DEPL-04-6", needs=[the_job_restores_a_backup])
def a_backup_goes_into_a_new_installation(world):
    """The steps of the guide, with the keys put back and another file for the
    store."""
    upkeep.moves(world)


@step("AT-DEPL-02-1", "AT-DEPL-02-3", needs=[the_network_test_is_done_and_recorded])
def check_ends_well_when_everything_is_in_place(world):
    """There is no problem: what is not permitted or does not apply counts as
    none."""
    report = world.studio.check()
    canary = report.probe("CHK-LIFE-04", "cluster")
    equal("the canary", ("not_attempted", "not_applicable"), (canary["outcome"], canary.get("reason")))
    # The names of the sessions lead nowhere from a pod of this cluster.
    # Two presets of this suite are wrong on purpose: see the step about them.
    known = ("CHK-ORIG-02", "CHK-OPS-03")
    wrong = {p["id"]: p["message"] for p in report.whole["probes"] if p["outcome"] == "problem" and p["id"] not in known}
    equal("the problems", {}, wrong)
