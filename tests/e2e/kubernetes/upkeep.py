"""An upgrade and a restore in a cluster, by the steps of docs/kubernetes.md:
what is a command on a host is a Job here. Both parts with a server of their
own use it, on SQLite and on PostgreSQL."""
import re

from runner import check, equal, has, until

PLACE = "/var/backups/openseat-studio"


def upgrade(world):
    """Opens the window, prepares with a backup, and installs the image of the
    next release. Sessions have to be stopped for it, and nothing else."""
    studio = world.studio
    session = world.running("ana")
    other = world.next_release or world.image("next", {"usr/share/doc/openseat-studio/next": "the next build\n"}, of="studio")
    check("another digest", other != world.images["studio"])
    before, server = studio.exec("ls", PLACE).stdout.split(), studio.holder()

    def prepare():
        return studio.job("upgrade", ("/NAME", "/before"), next_image=other)

    good, said = prepare()
    check(f"the window opens: {said}", good)
    for word in (session.id, "No session starts from now on"):
        has("the first run", word, said)
    world.person("ben").refused("session.draining")
    equal("the session", "running", session.seen()["state"])
    good, said = prepare()
    check(f"a session still runs: {said}", not good)
    has("the second run", session.id, said)
    equal("the backups", before, studio.exec("ls", PLACE).stdout.split())
    session.stop()
    good, said = prepare()
    check(f"it is prepared: {said}", good)
    has("the third run", "Prepared", said)
    equal("the backups", sorted([*before, "before"]), studio.exec("ls", PLACE).stdout.split())
    equal("the server that serves", server, studio.holder())
    world.person("ben").refused("session.draining")

    world.images["studio"] = other
    studio.install(**studio.choices)
    equal("the image", other, studio.ready()[0]["spec"]["containers"][0]["image"])
    if not world.next_release:
        # A new build of the same version is no upgrade, so the window stays.
        world.person("ben").refused("session.draining")
        studio.cli("upgrade", "prepare", "--end-drain")
    session.resume()
    check("the last backup is known", studio.admin.browser.api("GET", "/api/v1/admin/backup", 200)["backup"])


def _confirmed(place, checksum, *more):
    """The change of the file of the Job to its second form."""
    words = ", ".join(f'"{w}"' for w in (place, "--confirm", checksum, *more))
    return '"--dry-run", "/var/backups/openseat-studio/NAME"', words


def _stop(world, **choices):
    """No server at all. Gives what each Job has to be applied with."""
    studio, stopped = world.studio, {"components": ["server/stopped"]} | choices
    studio.copy.write(**studio.merged(stopped))
    studio.apply()
    until("no server is left", lambda: not studio.cluster.list(
        "pods", world.space, "app.kubernetes.io/name=openseat-studio"), 120)
    return stopped


def restore(world, pod=None):
    """Makes a backup and goes back to it while a session runs. pod: the one
    for the dry run, where several run."""
    studio = world.studio
    session = world.running("ana")
    place, generation = f"{PLACE}/one", session.generation
    newcomer, sleeper = world.person("mia"), world.person("noa").start()
    sleeper.stop()
    made = studio.json("backup", "create", place)
    # What the backup does not know: a uid with files, and a used name.
    with newcomer.session() as first:
        first.sh("echo kept >~/kept")
        uid = newcomer.pin()["uid"]
    sleeper.resume()
    sleeper.stop()
    late = studio.json("user", "add", "late")
    late = late.get("user", late)["id"]
    report = studio.json("restore", "--dry-run", place, pod=pod)
    equal("the checksum", made["manifest_checksum"], report["manifest_checksum"])
    check(f"a server uses the store: {report['warnings']}", any("Stop every instance" in w for w in report["warnings"]))

    # While a server runs nothing is replaced.
    confirmed = _confirmed(place, made["manifest_checksum"])
    good, said = studio.job("restore", confirmed)
    check(f"a restore beside a server: {said}", not good)
    has("the refusal", "store.lease_held", said)
    equal("who serves", 200, studio.admin.browser.ask("GET", "/api/v1/me").status)

    stopped = _stop(world)
    good, said = studio.job("restore", ("/NAME", "/one"), **stopped)
    check(f"the Job as it is shipped is a dry run: {said}", good)
    found = re.search(r"openseat-studio restore (\S+) --confirm (\S+)", said)
    check(f"it ends with the command: {said}", found)
    equal("the command", (f"'{place}'", made["manifest_checksum"]), found.groups())
    good, said = studio.job("restore", confirmed, **stopped)
    check(f"the restore: {said}", good)
    has("what is to be done", "network-test.sh", said)
    studio.install(**studio.choices)

    # Nobody is signed in, and what was made later is gone.
    browser = studio.admin.browser
    equal("the old cookie", 401, browser.ask("GET", "/api/v1/me").status)
    world.sign_in_again()
    known = [user["id"] for user in browser.api("GET", "/api/v1/users?limit=200", 200)["items"]]
    check(f"somebody who came later is unknown: {known}", late not in known and studio.admin.user in known)
    check("the backup is known", studio.events("restore.completed"))

    # The session goes on. A new one needs the network test again.
    until("the product is reached again", session.answers, 120, every=2)
    equal("its state and generation", ("running", generation), (session.seen()["state"], session.seen()["generation"]))
    world.person("ben").refused("launcher.protection_missing")
    world.network_test()
    with world.person("ben").session():
        pass
    with newcomer.session() as again:
        equal("the uid of somebody who began after the backup", uid, newcomer.pin()["uid"])
        equal("the own home", "kept", again.sh("cat ~/kept"))
    equal("what the backup knows", 1, sleeper.seen()["generation"])
    # It counts from the last one that was used, which is what it holds here.
    sleeper.resume()
    equal("the generation after that", sleeper.generation, sleeper.seen()["generation"])
    sleeper.end()


def moves(world):
    """The keys and a backup go into an installation whose store is not there.
    The uid that was given last has to be said, or nothing is replaced."""
    studio, place = world.studio, f"{PLACE}/two"
    session, uid = world.running("ana"), world.person("ben").pin()["uid"]
    studio.cli("backup", "create", place)
    # As the guide saves the two and puts them back.
    for home, name in (("/var/lib/openseat-studio", "keys"), (PLACE, "two")):
        studio.exec("sh", "-c", 'tar -C "$1" -cf /tmp/saved.tar "$2" && rm -r "$1/$2" && tar -C "$1" -xf - </tmp/saved.tar'
                    " && rm /tmp/saved.tar", "sh", home, name)
    stopped = _stop(world, store="/var/lib/openseat-studio/data/restored.db")
    good, said = studio.job("restore", ("/NAME", "/two"), **stopped)
    check(f"the dry run: {said}", good)
    has("the dry run", "--allocated-uid-floor", said)
    checksum = re.search(r"--confirm (\S+)", said)[1]
    good, said = studio.job("restore", _confirmed(place, checksum), **stopped)
    check(f"a restore without the last uid: {said}", not good)
    has("the refusal", "restore.refused", said)
    good, said = studio.job("restore", _confirmed(place, checksum, "--allocated-uid-floor", str(uid + 100)), **stopped)
    check(f"the restore: {said}", good)
    studio.install(**studio.choices | {"store": stopped["store"]})
    world.sign_in_again()
    until("the product is reached again", session.answers, 120, every=2)
    world.network_test()
    with world.person("kai").session():
        equal("the next uid", uid + 101, world.person("kai").pin()["uid"])
