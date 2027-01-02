# Backup, restore and upgrade

These commands run on the host of the server, as the account of the server. On
Kubernetes they run in the pod and in two Jobs: [kubernetes.md](kubernetes.md#backup-upgrade-and-restore)
has the steps, and this page says what they do.

The package makes no place for backups, so make one first that this account can
write to and nobody else can read:

```
sudo install -d -o openseat-studio -g openseat-studio -m 0700 /var/backups/openseat-studio
sudo -u openseat-studio openseat-studio backup create /var/backups/openseat-studio/1
```

With Postgres they need `pg_dump` and `pg_restore` of the major version of the
database server, from `/usr/lib/postgresql/<version>/bin` or the `PATH`.

## Backup

`openseat-studio backup create <directory>` writes a new directory. People can
go on working meanwhile. The directory has the state of the Studio at one
moment, a copy of the configuration file, and `manifest.json`, which says what
the two are.

- The state has everybody's records and password hashes. The directory is
  readable for the account of the server only. Keep it so where you copy it to.
- It does not have the homes of people, images, extensions, the roles of a
  database server, the secret files that the configuration names, the list
  `/etc/openseat-studio/artefacts.toml`, or the keys in `server.keys_dir`. Back
  them up yourself, and keep the keys apart from the backup: the two together
  open every stored secret.
- The parent of the directory has to exist, and the account of the server has
  to be allowed to write there.

`openseat-studio check` and `openseat-studio backup status` say how old the
last backup is and whether it is still whole. When you move the directory to
another place, `check` says that it did not verify it again; that is no fault.

## Restore

1. `openseat-studio restore --dry-run <directory>` changes nothing. It says
   what a restore would end, which accounts to check, and which objects of the
   backends the restored state does not know. It ends with the command to run.
2. Stop every server.
3. `openseat-studio restore <directory> --confirm <checksum>`.
4. On a new host, put the keys and the secret files back. The account of the
   server owns them, and their mode is 0600. Put `artefacts.toml` back if
   you have one: without it no session with an image starts. Then run
   `openseat-studio check`.
5. Start the server.

What a restore does beside putting the state back:

- Everybody signs in again. The tokens, shared ports and public links that the
  backup holds no longer work.
- What you removed after the backup was made is removed once more: deleted and
  disabled users, roles, ways to sign in, changed passwords. For this the old
  state has to be there and readable. Where it is not, as after a lost disk,
  the command lists the accounts, and you repeat by hand what you did since the
  backup. Until then a user that you deleted can sign in again.
- Everybody keeps the uid of the own files, also one that was given after the
  backup. That too needs the old state. The dry run lists what it takes over
  and warns of anybody for whom it cannot.
- Sessions are compared with what really runs, and those that the backup knows
  go on. One that somebody started or resumed later is not known:
  its programs end when the server starts, because its agent is refused. Its
  object stays and is shown to administrators. Let people save their work
  before you restore.
- The network tests of Kubernetes backends are forgotten, for a later one may have
  failed. No new session starts there until the test was done again.
- The old state is kept under the name that the command prints, with the
  command that removes it.

A SQLite store that another program has open, such as a shell on its file, is
not replaced: end that program first. With Postgres the command needs room for
a copy of the backup in `/tmp`, or in the directory that `TMPDIR` names.

A restore that is cut in the middle leaves the old state. On Postgres the
server then does not start and names a schema `openseat_studio_restoring_...`:
run the restore again. It first brings the old state back. Do not rename or
remove these schemas by hand. If you did, the command refuses to drop a store
that may be the only one, and says what to look at.

A backup of another installation is only taken into an empty place. A backup
of SQLite can be restored into an empty Postgres database: write the address of
the database into the configuration, then restore. The other way does not
exist. With a backend that gives out uids, and without a readable old state,
the command needs `--allocated-uid-floor <number>`: the highest uid that was
ever given out, so that no person gets the files of another.

## Upgrade

Run `upgrade prepare` with the program of the new version, before you install
it. It says whether the version before works with the state that the new one
leaves, or whether only a backup leads back.

1. `openseat-studio upgrade prepare` opens a window: no session starts from now
   on, and those that run go on. It lists them.
2. Have the sessions stopped. Homes stay.
3. `openseat-studio upgrade prepare --backup <directory>`, or `--no-backup`.
   While a session is not stopped it lists it and ends with status 1.
4. Install the new version and start it. That closes the window.
5. Run `openseat-studio check --probe-external`. Until its canary has passed
   with the new version, no session starts.

`openseat-studio upgrade prepare --end-drain` gives the upgrade up.
