#!/usr/bin/python3
"""Tests of the suite itself: no cluster, no network, nothing to install.

A step that cannot fail proves nothing, so each judgement of `cluster.py` is
tried on a pod that is right and on one that is wrong in each way.

usage: selftest.py
"""
import contextlib
import copy
import io
import pathlib
import re
import unittest

import allocated
import cluster
import coverage
import directory
import manifests
import runner
import several
import world

ROOT = pathlib.Path(__file__).resolve().parents[3]
MANIFESTS = ROOT / "packaging/kubernetes"
IMAGES = {name: f"127.0.0.1:5000/x/{name}@sha256:" + "a" * 64 for name in ("studio", "agent", "session")}


class Runner(unittest.TestCase):
    def run_steps(self, steps, only=()):
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            result = runner.run(steps, None, only)
        return result, said.getvalue()

    def steps(self):
        steps = runner.Steps()

        @steps.step("AT-X-1")
        def it_works(_world):
            """Fine."""

        @steps.step("AT-X-1", "AT-X-2")
        def it_does_not(_world):
            """Not fine."""
            runner.check("the thing", False)

        @steps.step("AT-X-3", needs=[it_does_not])
        def it_waits(_world):
            """Needs the one before."""

        @steps.step("AT-X-4")
        def it_goes_on(_world):
            """Needs nothing."""

        return steps

    def test_a_failure_has_its_name_and_the_others_go_on(self):
        result, said = self.run_steps(self.steps())
        self.assertEqual(result, 1)
        self.assertIn("FAILED   it does not: the thing", said)
        self.assertIn("ok       it goes on", said)

    def test_a_step_that_could_not_run_is_a_failure(self):
        _, said = self.run_steps(self.steps())
        self.assertIn("NOT RUN  it waits: it needs \"it does not\"", said)
        self.assertIn("AT-X-3  NOT RUN", said)
        self.assertIn("2 passed, 1 failed, 1 not run", said)

    def test_a_case_passes_with_all_of_its_steps_alone(self):
        _, said = self.run_steps(self.steps())
        self.assertIn("AT-X-1  FAILED", said)
        self.assertIn("AT-X-4  passed", said)

    def test_nothing_failed(self):
        steps = runner.Steps()
        steps.step("AT-X-1")(lambda _world: None)
        self.assertEqual(self.run_steps(steps)[0], 0)
        # No step at all is no success.
        self.assertEqual(self.run_steps(runner.Steps())[0], 1)

    def test_every_end_of_a_step_is_its_own(self):
        # The client of session.py ends with SystemExit, and a step may have a
        # fault of its own.
        for raised in (SystemExit("FAILED: x"), SystemExit(0), KeyError("x"), TimeoutError()):
            steps = runner.Steps()

            def act(_world, raised=raised):
                raise raised

            steps.step("AT-X-1")(act)
            self.assertEqual(self.run_steps(steps)[0], 1)

    def test_a_chosen_step_brings_what_it_needs(self):
        result, said = self.run_steps(self.steps(), ["it_waits"])
        self.assertEqual(result, 1)
        self.assertIn("it does not", said)
        self.assertNotIn("it goes on", said)
        with self.assertRaises(SystemExit):
            self.run_steps(self.steps(), ["nothing_of_this_name"])


class Coverage(unittest.TestCase):
    PARTS = (allocated, directory, several)

    def test_every_case_is_judged_or_has_its_reason(self):
        tried = {case for part in self.PARTS for step in part.STEPS for case in step.cases}
        self.assertLessEqual(tried, coverage.CASES)
        self.assertLessEqual(set(coverage.ELSEWHERE) | set(coverage.LEFT), coverage.CASES)
        # One that no step tries has another test.
        self.assertEqual(coverage.CASES - tried - set(coverage.ELSEWHERE), set())

    def test_what_is_tried_elsewhere_is_there(self):
        for case, (file, words) in coverage.ELSEWHERE.items():
            with self.subTest(case):
                self.assertIn(words, (ROOT / file).read_text())

    def test_every_step_says_what_it_shows(self):
        for part in self.PARTS:
            for step in part.STEPS:
                self.assertTrue(step.act.__doc__, step.name)
                self.assertTrue(step.cases, step.name)


class Site(unittest.TestCase):
    """The one file that an operator sets, as the suite sets it."""

    def test_the_shipped_file_takes_every_choice(self):
        shipped = (MANIFESTS / "kustomization.yaml").read_text()
        text = manifests.site(
            shipped, IMAGES, resources=["allocated/internet", "directory", "directory/internet"],
            components=["server/several"], cluster={"egress_destinations": ["0.0.0.0/0", "::/0"]},
            campus={"shared_home_servers": ["10.0.2.15"]}, store="/run/store-url",
            more='[identity]\nallocated_uid_max = 2100000005\n', patches=["accounts.yaml"],
            listed=[f"127.0.0.1:5000/x/more@sha256:{'b' * 64}"], next_image=f"127.0.0.1:5000/x/next@sha256:{'c' * 64}",
        )
        # The list of artefacts, which comes before the configuration.
        listed = text[text.index("artefacts.toml=\n"):text.index("studio.toml=\n")]
        self.assertEqual(re.findall(r'^        artefact = "127.0.0.1:5000/x/(.*)"$', listed, re.M),
                         ["agent", "session", "more"])
        self.assertEqual(re.findall(r'^        digest = "sha256:(.).*"$', listed, re.M), ["a", "a", "b"])
        self.assertIn(f"  - name: openseat-studio-next\n    newName: 127.0.0.1:5000/x/next\n    digest: sha256:{'c' * 64}\n",
                      text)
        self.assertNotIn("0123456789abcdef", text)
        for line in ("  - directory", "  - allocated/internet", "components:", "  - server/several",
                     '        name = "campus"', "  - path: accounts.yaml"):
            self.assertIn(line, text.splitlines())
        self.assertIn('        egress_destinations = ["0.0.0.0/0", "::/0"]', text)
        self.assertIn('        shared_home_servers = ["10.0.2.15"]', text)
        self.assertIn('        url_file = "/run/store-url"', text)
        self.assertNotIn('        path = "/var/lib/openseat-studio/data/studio.db"', text)
        self.assertTrue(text.endswith("        allocated_uid_max = 2100000005\n"))

    def test_the_guard_of_the_homes_gets_its_lists(self):
        text = (MANIFESTS / "kustomization.yaml").read_text()
        self.assertNotIn("\n  - directory/nfs-guard\n", manifests.site(text, IMAGES))
        made = manifests.site(text, IMAGES, resources=["directory/nfs-guard"], guard=(["10.0.0.1", "fd00::1"], [], ["v"]))
        self.assertIn("\n  - directory/nfs-guard\n", made)
        self.assertIn("\n      name: openseat-studio-nfs-guard-.*\n", made)
        for n, value in enumerate(("['10.0.0.1', 'fd00::1']", "[]", "['v']")):
            self.assertIn(f'\n      - {{op: replace, path: /spec/variables/{n}/expression, value: "{value}"}}\n', made)

    def test_the_second_backend_opens_the_internet_only_when_asked(self):
        shipped = (MANIFESTS / "kustomization.yaml").read_text()
        text = manifests.site(shipped, IMAGES, resources=["directory"], campus={"shared_home_servers": ["10.0.2.15"]})
        self.assertNotRegex(text, r"(?m)^ +egress_destinations")
        text = manifests.site(shipped, IMAGES, resources=["directory"], campus={"egress_destinations": ["::/0"]})
        self.assertIn('        egress_destinations = ["::/0"]', text)

    def test_the_certificate_is_that_of_the_guide(self):
        """What a person copies from there has to be what was tried."""
        guide = " ".join((ROOT / "docs/kubernetes.md").read_text().replace("\\\n", " ").split())
        words = world.inner_certificate("openseat-studio")
        self.assertIn(" ".join(words), guide)

    def test_a_file_that_changed_is_told(self):
        shipped = (MANIFESTS / "kustomization.yaml").read_text()
        with self.assertRaises(runner.Failed):
            manifests.site(shipped, IMAGES, resources=["no/such/choice"])
        with self.assertRaises(runner.Failed):
            manifests.site(shipped.replace('storage_class = "studio-homes"', ""), IMAGES,
                           cluster={"storage_class": "other"})

    def test_names_of_another_space(self):
        given = ("namespace: openseat-studio\nname: openseat-studio\nnamespace: openseat-studio-sessions\n"
                 "https://openseat-studio.openseat-studio.svc:8490\nstudio=openseat-studio\n"
                 'kubernetes.io/metadata.name: openseat-studio\nkubectl -n openseat-studio"\n')
        self.assertEqual(manifests.spaced(given, "openseat-studio"), given)
        self.assertEqual(
            manifests.spaced(given, "suites"),
            "namespace: suites\nname: openseat-studio\nnamespace: suites-sessions\n"
            "https://openseat-studio.suites.svc:8490\nstudio=suites\n"
            'kubernetes.io/metadata.name: suites\nkubectl -n suites"\n')


def put(pod, path, value):
    """Sets one member, or removes it with None."""
    *way, last = path
    for name in way:
        pod = pod[name]
    if value is None:
        del pod[last]
    else:
        pod[last] = value


class Template(unittest.TestCase):
    """`template_faults` on the pod as it has to be, and on worse ones."""

    want = cluster.Want(
        uid=2100000000, gid=2100000000, fs_group=2100000000, groups=[], image=IMAGES["session"],
        agent=IMAGES["agent"], cpu="1", memory="1Gi", storage="2Gi", processes=512,
        claim="openseat-studio-home-x", session="0190", generation=1)

    def test_the_right_one(self):
        self.assertEqual(cluster.template_faults(cluster.example_pod(self.want), self.want), [])

    def test_what_the_cluster_adds_is_no_fault(self):
        pod = cluster.example_pod(self.want)
        pod["spec"]["tolerations"] = [{"key": "node.kubernetes.io/not-ready"}]
        pod["spec"]["nodeName"] = "node1"
        pod["spec"]["volumes"][0]["emptyDir"]["sizeLimit"] = "134217728"
        self.assertEqual(cluster.template_faults(pod, self.want), [])

    def test_each_wrong_one(self):
        spec, session = ("spec",), ("spec", "containers", 0)
        init = ("spec", "initContainers", 1)
        nfs = {"name": "more", "nfs": {"server": "10.0.0.1", "path": "/"}}
        token = {"name": "more", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}}
        other = {"name": "more", "secret": {"secretName": "another"}}
        wrong = [
            (spec + ("serviceAccountName",), "default"),
            (spec + ("automountServiceAccountToken",), None),
            (spec + ("restartPolicy",), "Always"),
            (spec + ("hostNetwork",), True),
            (spec + ("hostPID",), True),
            (spec + ("hostIPC",), True),
            (spec + ("hostUsers",), False),
            (spec + ("securityContext", "runAsNonRoot"), False),
            (spec + ("securityContext", "runAsUser"), 1),
            (spec + ("securityContext", "runAsGroup"), 0),
            (spec + ("securityContext", "fsGroup"), None),
            (spec + ("securityContext", "fsGroupChangePolicy"), "Always"),
            (spec + ("securityContext", "supplementalGroups"), [27]),
            (spec + ("securityContext", "seccompProfile"), {"type": "Unconfined"}),
            (spec + ("securityContext", "appArmorProfile"), {"type": "Unconfined"}),
            (init + ("securityContext", "runAsUser"), None),
            (session + ("securityContext", "runAsNonRoot"), None),
            (session + ("securityContext", "allowPrivilegeEscalation"), None),
            (session + ("securityContext", "readOnlyRootFilesystem"), False),
            (session + ("securityContext", "privileged"), True),
            (session + ("securityContext", "capabilities"), {"drop": ["ALL"], "add": ["NET_RAW"]}),
            (session + ("securityContext", "capabilities"), {"drop": ["NET_RAW"]}),
            (session + ("image",), "127.0.0.1:5000/x/session:1"),
            (session + ("imagePullPolicy",), "Always"),
            (session + ("resources", "limits", "memory"), None),
            (session + ("resources", "requests", "cpu"), "500m"),
            (init + ("resources", "limits", "ephemeral-storage"), None),
            (session + ("ports",), [{"containerPort": 80, "hostPort": 80}]),
            (session + ("livenessProbe",), {"exec": {"command": ["true"]}}),
            (session + ("startupProbe",), None),
            (session + ("readinessProbe",), None),
            (session + ("command",), ["/bin/sh"]),
            (session + ("envFrom",), [{"secretRef": {"name": "x"}}]),
            (init + ("command", 0), "/bin/sh"),
            (spec + ("initContainers",), cluster.example_pod(self.want)["spec"]["initContainers"][::-1]),
            (("metadata", "labels", "studio.openseat.eu/generation"), "2"),
            (("metadata", "labels", "studio.openseat.eu/managed-by"), None),
            (("metadata", "annotations"), {}),
        ]
        wrong += [(spec + ("volumes",), cluster.example_pod(self.want)["spec"]["volumes"] + [more])
                  for more in (nfs, token, other, {"name": "more", "hostPath": {"path": "/"}},
                               {"name": "more", "emptyDir": {}})]
        for path, value in wrong:
            with self.subTest(path=path, value=value):
                pod = cluster.example_pod(self.want)
                put(pod, path, value)
                self.assertNotEqual(cluster.template_faults(pod, self.want), [])

    def test_the_places_of_the_mounts(self):
        def mounts(pod):
            return pod["spec"]["containers"][0]["volumeMounts"]

        def over_etc(pod):
            mounts(pod).append({"name": "identity", "mountPath": "/etc"})

        def writable_passwd(pod):
            next(m for m in mounts(pod) if m["mountPath"] == "/etc/passwd")["readOnly"] = False

        def secret_in_init(pod):
            pod["spec"]["initContainers"][1]["volumeMounts"].append(
                {"name": "bootstrap", "mountPath": "/x", "readOnly": True})

        for change in (over_etc, writable_passwd, secret_in_init):
            with self.subTest(change.__name__):
                pod = cluster.example_pod(self.want)
                change(pod)
                self.assertNotEqual(cluster.template_faults(pod, self.want), [])

    def test_directory_mode(self):
        want = copy.copy(self.want)
        want.mode, want.uid, want.gid, want.fs_group, want.groups = "directory", 1001, 1001, None, [27, 100]
        want.claim = "homes"
        pod = cluster.example_pod(want)
        self.assertEqual(cluster.template_faults(pod, want), [])
        for name, value in (("supplementalGroupsPolicy", None), ("fsGroup", 1001),
                            ("supplementalGroups", [27]), ("supplementalGroups", [27, 100, 999])):
            with self.subTest(name=name, value=value):
                pod = cluster.example_pod(want)
                put(pod, ("spec", "securityContext", name), value)
                self.assertNotEqual(cluster.template_faults(pod, want), [])


class Judgements(unittest.TestCase):
    def test_amounts(self):
        for text, number in (("1", 1), ("500m", 0.5), ("1Gi", 2**30), ("128Mi", 2**27), ("2G", 2e9), (3, 3)):
            self.assertEqual(cluster.amount(text), number)

    def test_a_home_claim(self):
        claim = cluster.example_claim("u-1", "studio-homes", "10Gi")
        self.assertEqual(cluster.claim_faults(claim, "u-1", "studio-homes", "10Gi"), [])
        for path, value in (
            (("spec", "accessModes"), ["ReadWriteOncePod"]),
            (("spec", "storageClassName"), None),
            (("spec", "storageClassName"), "local-path"),
            (("spec", "resources", "requests", "storage"), "1Gi"),
            (("metadata", "labels", "studio.openseat.eu/user-id"), "u-2"),
            (("metadata", "labels", "studio.openseat.eu/installation-id"), None),
            (("metadata", "name"), "openseat-studio-home-u2"),
        ):
            with self.subTest(path=path, value=value):
                claim = cluster.example_claim("u-1", "studio-homes", "10Gi")
                put(claim, path, value)
                self.assertNotEqual(cluster.claim_faults(claim, "u-1", "studio-homes", "10Gi"), [])

    def test_a_denial_names_who_denied(self):
        policy = ("Error from server (Forbidden): pods \"x\" is forbidden: ValidatingAdmissionPolicy "
                  "'openseat-studio-directory-identity' with binding 'b' denied request: no")
        level = 'pods "x" is forbidden: violates PodSecurity "restricted:latest": runAsUser=0'
        role = 'pods is forbidden: User "u" cannot create resource "pods" in API group ""'
        self.assertEqual([cluster.denied_by(t) for t in (policy, level, role, "created")],
                         ["policy", "pod-security", "role", None])


if __name__ == "__main__":
    unittest.main()
