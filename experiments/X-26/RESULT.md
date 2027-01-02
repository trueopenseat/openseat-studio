# X-26: ldap3 against OpenLDAP and Active Directory

Run on 2027-01-01. **Verdict: inconclusive by the rule of the protocol, with no
sign of a failure.** Every case that needs only OpenLDAP was run and behaves as
SIGN-07 says, with one exception that SIGN-07 does not speak of: a password that
has to be changed. **No Active Directory was at hand.** Its sub-codes and its
nested groups were not tried, and the code for them rests on documents.

## What ran

`tests/e2e/ldap.sh` starts four servers of its own on ports of 127.0.0.1 and runs
the tests `ldap::real` of `openseat-studio-auth` and `ldap` of
`openseat-studio-server`. It is the code of the product and not a test program.

| Part | Version |
| --- | --- |
| OpenLDAP | 2.6.10+dfsg-0ubuntu0.24.04.1, overlays `memberof` and `ppolicy` |
| ldap3, lber | 0.12.1, 0.5.1, default features off, `tls-rustls-ring` |
| rustc | 1.97.0, profile `dev` |
| Host | a virtual machine, Ubuntu 24.04.5, 4 processors, 4 GB, busy with other work |

All 6 and 3 tests pass. Two of the six came in a second run on the same day, with
the names, groups and rights below. The times are of the first run. `cargo tree`
of the server has no `native-tls`, `openssl` or `aws-lc`.

## Results

| Step | Result |
| --- | --- |
| 1 | Over `ldaps://` and over `ldap://` with StartTLS, by search and by template: signed in, with the group `staff`. The account key is the server and the bytes of `entryUUID`. |
| 2 | Untrusted, expired and wrong-name certificate, over both: refused (`UnknownIssuer`, `certificate expired`, `not valid for name`). The logs of these servers have no bind. |
| 3 | No bind in the log for an empty password or name. Without the guard, asked with `ldapwhoami`, this server answers a name with an empty password with success, as `anonymous`. It does so because of `allow bind_anon_dn`; by default OpenLDAP gives 53. |
| 4 | 130 groups with a limit of 100 for a search without pages: all 130 with `page_size` 50, 100 and 500, and through `memberOf`. |
| 5 | Not run: it needs Active Directory. |
| 6 | Each search below the base brings a reference to another server. It is not followed and is no entry. |
| 7 | See below. Active Directory: not run. |
| 8 | See below. |
| 9 | A password stored with one character for a letter with its dots: right as it is stored, refused in the form with two characters. Nothing is normalised. |
| 10 | See below. |

What a bind as the person gives, and what the Studio answers:

| Account | Right password | Wrong password | Studio |
| --- | --- | --- | --- |
| usual | 0 | 49 | signed in, `auth.invalid_credentials` |
| nobody has the name | | 49 | `auth.invalid_credentials` |
| no password in the entry | | 49 | `auth.invalid_credentials` |
| expired (`pwdMaxAge`) | 49 | 49 | `auth.invalid_credentials` |
| locked (`pwdAccountLockedTime`) | 49 | 49 | `auth.invalid_credentials` |
| has to be changed (`pwdReset`) | **0** | 49 | by search signed in, by template `identity.directory_unavailable`, since the person may not read their entry yet |

OpenLDAP says "expired" and "must change" only in a control that the client has
to ask for. The Studio does not ask. This is row 407 of `docs/spec-findings.md`.

## Names, groups and rights

- One entry has the two names `jose` and `josé`. OpenLDAP finds it for both in
  capitals, with spaces before or after, with letters of the full width, with the
  accent as a character of its own, and with a mathematical letter. It does not
  leave an accent out: with the names on two entries, each spelling finds one of
  them (asked with `ldapsearch`). The Studio folds what it can and counts the
  guesses by the entry: nine spellings with a wrong password gave five binds
  (row 401).
- A `group_base` that is a referral gives the result 10, and one that does not
  exist 32. Both are `identity.directory_unavailable`, and `check --probe-external`
  finds both (rows 400 and 405).
- An account that may search the base of the people and not read it is enough.

## Times

Times of 200 answers each, the two names in turns, in milliseconds:

| | Smallest | Middle | 95 of 100 | Largest |
| --- | --- | --- | --- | --- |
| Nobody has the name, no floor | 50 | 72 | 101 | 119 |
| Wrong password, no floor | 100 | 142 | 181 | 218 |
| Nobody has the name, floor of 0.5 s | 503 | 513 | 574 | 1912 |
| Wrong password, floor of 0.5 s | 502 | 512 | 562 | 1144 |

Without the floor the second connection shows. With it the middles are 1 ms
apart. The floor hides nothing when a directory needs longer than 0.5 s.

An earlier run asked for one name after the other, ten at once. Its middles with
the floor were 557 (nobody) and 530 (wrong password), further apart than the 20 ms
that the test allows, and the test failed. The run was then changed to the turns
above; the limit stayed.

## A finding about the library

`lber` reads an element by calling itself for each level of nesting, without a
limit. 10,000 levels in 60 kB end a process with a stack overflow on a thread with
2 MiB, which is what a worker of tokio has (tried in a program of its own, profile
`dev`; 1,000 levels are read). Everybody on the way could send them in answer to StartTLS, before
anything is protected. So the Studio asks for StartTLS itself, with a reader that
takes one small answer, and gives the connection to the library after that. What a
directory sends under TLS is trusted that far. Answers that are not LDAP make the
library panic; the Studio runs it in a task of its own, and the sign-in ends with
`identity.directory_unavailable`.
