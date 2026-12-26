# X-12: subordinate ids for accounts of a directory

Run on 2026-12-25 and 26, in the machine and with the versions of
[X-10](../X-10/RESULT.md); SSSD 2.9.4-1.1ubuntu6.12, libsubid4 and uidmap
4.13+dfsg1-4ubuntu3.4. The directory is OpenLDAP with SSSD (`id_provider = ldap`).

| Directory | Verdict |
| --- | --- |
| Plain LDAP, ranges in local files | **pass**: numeric and name entries give a working `keep-id` container |
| Plain LDAP, ranges from the directory (`subid: sss`) | **not possible**, and it takes the ranges of all local accounts away as well |
| No range | **pass for `keep-id`**: no container. But Podman itself goes on with one id, so the refusal must come from the Studio |
| FreeIPA, Active Directory | **not run** |

    X-10/run.sh runs subid.sh and more.sh; the outputs are beside this file

## Who reads what

`podman` and `getsubids` are linked with `libsubid`. `newuidmap` is not, but it has
the same code inside and **follows the `subid:` line too**: with `subid: sss` it
refused a range that is in `/etc/subuid` (`uid range … not allowed`). Ubuntu ships the plugin `libsubid_sss.so` in `sssd-common`, so nothing has to be
installed for a directory that has ranges. There is no `subid:` line at first.

| Entry in `/etc/subuid` and `/etc/subgid` | `getsubids NAME` | `getsubids -g NAME` | Podman |
| --- | --- | --- | --- |
| `1500:500000:65536` | found | **`Error fetching ranges`** | works |
| `studio-test-dir:500000:65536` | found | found | works |
| `STUDIO-TEST-DIR:…`, and SSSD ignores case | not found | not found | no range |
| numeric and name entry | both | | uses both |

**`getsubids -g` does not see a numeric entry for a person by name**, because it
looks for a group of that name. `getsubids -g 1500` finds it. A check that asks by
name alone calls the recommended form a missing range.

`/etc/subgid` is keyed by the uid of the person too, not by their gid.

## What Podman does with a range that is not good

| Range | Podman |
| --- | --- |
| none | logs an error, **makes a namespace with one id and goes on** |
| none, image in the store, `keep-id` | fails, 125 (copy of the layers) or 126 (crun, `ping_group_range`) |
| none, image whose files have one owner, `--user 0:0` without `keep-id` | **runs** |
| uid range only | as with none, and names `/etc/subgid` |
| 1000 ids | **runs**, with a map of 1000 ids |
| the range of another account | **accepted**: a file of container id 1 belongs to the other account's first id |
| contains the uid of the person, or starts at 0 | fails, exit 1, `includes the user UID`, wrapped in the message of the pause process |
| two ranges | runs, both are used |
| uid 70000 with 65536 ids | runs; ids 0 to 65535 and 70000 |

So size, overlap and absence have to be tested before the start. Podman reports
none of the first two.

## `subid: sss` on a plain LDAP directory

`getsubids` answers `Error fetching ranges` for the directory account and for the local
account, whose entry in the file is untouched, and Podman makes one-id namespaces
for both. `subid: files` and no line are the same.

## Change of a range

- A running container keeps its range when the entry is removed. Podman still
  answers; a new container fails.
- **`podman system migrate` does not give the storage the new ids.** After the
  change from 500000 to 800000 and `migrate`, a `keep-id` container failed with
  `permission denied` on the old copy, and so did `rmi`. `system reset` failed too, but
  because it wants to write below the `XDG_CONFIG_HOME` of the Studio. 3400 files still belonged to 500000. Only root could empty the directory, and
  after that it worked. The person should delete their images before the change.

## What an administrator has to do

1. One entry of 65536 ids for each person in **both** files, `UID:START:65536`,
   that overlaps with no other range and no real uid or gid of the directory.
2. No `subid: sss`, unless the directory really has ranges for everybody who uses
   containers, local accounts included.
3. Lingering and the local storage directory of X-10 and X-11 for each person.
4. The images of the person deleted before a range changes.

## Not run

- FreeIPA with central ranges: needs its own server, about 2 GB of memory more than
  this machine has room for. Active Directory, and names of the form `user@domain`.
- A range that a directory really gives. Podman and `newuidmap` both ask the
  source that `subid:` names, but no such range was there to be found.
