# Sign-in with a directory (LDAP)

With `ldap` in `auth.methods` people sign in with their name and password from
an LDAP directory. The Studio asks the directory itself.

Use it only where the host does not know the people of the directory. Where the
host takes them from the directory through SSSD, use the method `pam`: SSSD has
the cache, the lock-out rules and the host accounts already.

## What it needs

1. A directory with `ldaps://`, or with StartTLS on `ldap://`.
2. An account in the directory for the Studio that may read people and their
   groups and may change nothing.
3. A file with the password of that account. It belongs to the account of the
   server and has the mode 0600.

```toml
[auth]
methods = ["ldap"]

[auth.ldap]
url = "ldaps://ldap.example.com"
ca_cert = "/etc/openseat-studio/ldap-ca.pem"
bind_dn = "cn=studio,ou=services,dc=example,dc=com"
bind_password_file = "/etc/openseat-studio/ldap-password"
user_base = "ou=people,dc=example,dc=com"
user_filter = "(&(objectClass=inetOrgPerson)(uid={username}))"

[[auth.ldap.group_map]]
group = "studio-admins"
role = "administrator"
```

Then run

    openseat-studio check --probe-external

It connects, checks the certificate, signs the service account in and makes the
searches of a sign-in with a name that nobody has. The line is
`LDAP: ldap.example.com ok`.

- Without `ca_cert` the certificate has to come from an authority that the host
  trusts. With it only the authorities of that file count. No key turns the
  check off. The server reads them when it starts, and its log names a file of
  the host that it cannot use.
- `url` holds a name or an IPv4 address, and a port where it is not 636 or 389.
  An IPv6 address needs a name.
- `allow_insecure_ldap` with `starttls = false` sends passwords as clear text.
  It is for a test on one host, and the server warns at each start.

## Groups

`groups_from = "memberof"` takes the groups that the entry of a person lists in
`memberOf`: groups that they are in directly. `groups_from = "search"` looks for
them:

```toml
groups_from = "search"
group_base = "ou=groups,dc=example,dc=com"
group_filter = "(member={dn})"
```

`{dn}` is the entry of the person and `{username}` the name that they typed. A
group counts by its `cn`. Of a server with a limit on answers ask no more at
once than it gives: `page_size` is 500. A search that fails refuses the sign-in,
because a missing group could be the one that decides.

## Without an account for the Studio

```toml
mode = "template"
user_dn_template = "uid={username},ou=people,dc=example,dc=com"
```

The person then signs in as that entry and reads it themselves, so everybody has
to be allowed to read their own entry, with `entryUUID` and their groups.

## Who a person is

A user is known by the server name in `url` and by the attribute
`subject_attribute`, which is `entryUUID`. They stay the same user when they are
renamed or moved. **Another server name in `url` makes everybody a new user**, so
use one that lasts. Choose the attribute before the first sign-in too. It has to
be one that is never given to another person, so `uid`, `sAMAccountName` and
the like are refused.

`openseat-studio user add NAME --method ldap --subject KEY` makes a user before
their first sign-in. With `provision = "preregistered"` nobody else comes in.
The key is the server name in lower case and without a port, `|`, and the bytes
of the attribute in lower-case hexadecimal. A person who is refused with
`identity.unmapped` has it in the event of the attempt.

The host account comes from `posix_name_attribute`, which is `uid`. With
`posix_name_from = "login_name"` it is the name that the person typed.

## Active Directory

It was not tried with one. These values follow from its documentation:

```toml
user_filter = "(&(objectCategory=person)(sAMAccountName={username}))"
subject_attribute = "objectGUID"
posix_name_attribute = "sAMAccountName"
groups_from = "search"
group_base = "dc=example,dc=com"
group_filter = "(member:1.2.840.113556.1.4.1941:={dn})"
nested_groups = true
```

A person with more groups than Active Directory lists at once is refused with
`memberof`; use the search.

## When it does not work

| The person sees | What it is |
| --- | --- |
| `auth.invalid_credentials` | A wrong name or password. Also a name that fits two entries, which the log tells, and one that only another server has: referrals are not followed. And a right password, for up to `auth.throttle_max_delay`, where the same address guessed at this person under other spellings of the name: the log says that it was not tried. |
| `identity.directory_unavailable` | No connection, a certificate that is not trusted, a service account that is refused, a search that fails or that the directory leaves to another server, or a directory that needs longer than `timeout`. The log says which. |
| `identity.unmapped` | The entry has no readable `subject_attribute`, or the user has to be made first. |
| `auth.rate_limited` | Too many wrong passwords. The directory is not asked meanwhile. |
| `auth.password_expired`, `identity.account_locked` | Only Active Directory says these. OpenLDAP answers as for a wrong password. |
