"""Which acceptance cases this suite answers for, and what of them it leaves to
others. `selftest.py` holds the lists against the steps: a case that no step
tries has to have another test, and nothing is left out without a word."""

_COUNTS = {"LNCH-05": 10, "IDEN-06": 8, "IDEN-07": 9, "STOR-01": 3, "STOR-02": 5, "STOR-04": 4,
           "DEPL-02": 7, "DEPL-03": 4, "DEPL-05": 8}
CASES = {f"AT-{name}-{n}" for name, count in _COUNTS.items() for n in range(1, count + 1)}
# The other cases of DEPL-04 and DEPL-07 are about every installation.
CASES |= {"AT-DEPL-04-6", "AT-DEPL-07-2", "AT-DEPL-07-3"}

# No step of this suite: the file with the test, and words that stand in it.
ELSEWHERE = {
    "AT-STOR-01-1": ("tests/e2e/session.py", "made.txt"),
    "AT-STOR-02-1": ("tests/e2e/homes.sh", "helper_refuses"),
    "AT-DEPL-03-2": ("crates/openseat-studio-store/src/postgres/tests.rs", "AT-DEPL-03-2"),
    "AT-DEPL-03-3": ("crates/openseat-studio-store/src/postgres/tests.rs", "AT-DEPL-03-3"),
}

# Parts of cases that no step tries, and why.
LEFT = {
    "AT-LNCH-05-4": "A preset has no key for a mount or a right, so those forms cannot be asked for at all: the"
                    " configuration is refused.",
    "AT-LNCH-05-5": "A node without the policy for groups needs another container runtime.",
    "AT-LNCH-05-6": "A shared volume that can map ids is untried (X-14).",
    "AT-LNCH-05-8": "No API asks for `deny_all`, `allow_list` or other ids: the conformance suite of the launcher"
                    " does. An image without a shell is tried by kubernetes-pods.py.",
    "AT-LNCH-05-9": "A start that was cut before its reference was stored: the conformance suite of the launcher.",
    "AT-LNCH-05-10": "The variants on a host are tests of the agent.",
    "AT-IDEN-06-1": "A person without a name of the Studio needs another way to sign in.",
    "AT-IDEN-07-1": "The numeric claims need an OIDC service: unit tests of the server.",
    "AT-IDEN-07-8": "Several API servers are untried (X-15).",
    "AT-IDEN-07-9": "A server with Kerberos is untried (X-15).",
    "AT-STOR-04-2": "A store that is older than a claim: unit tests of the cleanup.",
    "AT-STOR-04-4": "The single-host gate is homes.sh.",
    "AT-DEPL-02-4": "A real metadata service is untried (X-21); a namespace of the node plays it.",
    "AT-DEPL-02-7": "A plugin without the exceptions of IPv6 is played by a changed result.",
    "AT-DEPL-03-1": "The engines beside each other: the job `postgres`.",
    "AT-DEPL-03-4": "The transaction that deletes a user, and the end of the kept names: tests of the store.",
    "AT-DEPL-04-6": "PostgreSQL 15 and 19 are untried: the database of the suite is of one version. So is a volume of"
                    " the backups that several nodes mount.",
    "AT-DEPL-07-2": "An extension that is missing, and a resume: tests of the catalogue.",
    "AT-DEPL-07-3": "The extensions and the gallery: tests of `check` and the catalogue.",
    "AT-DEPL-05-3": "A load balancer before the ingress is untried (X-07).",
    "AT-DEPL-05-4": "The storm of a thousand agents is untried (X-07).",
    "AT-DEPL-05-5": "An agent that dials while its old connection still counts: tests of the server.",
    "AT-DEPL-05-7": "The exchange with the word of the refusal: tests of the command line.",
    "AT-DEPL-05-8": "A thousand agents are untried (X-07).",
}
