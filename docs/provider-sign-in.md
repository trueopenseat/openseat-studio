# Sign-in with a provider: groups, and when a sign-in is fresh

With `oidc` in `auth.methods` people sign in at a provider of your
organisation. `/etc/openseat-studio/studio.toml` shows the keys. This page says
two things that the keys do not show.

## When a sign-in is fresh

Some actions need a sign-in of the last five minutes in the browser: making a
token with the scope `admin`, approving a command line that asks for `admin`,
changing roles and users, clearing the host account of a user, and removing a
session by force.

- A sign-in with a password that the Studio, the host or a directory checks is
  fresh.
- An ordinary sign-in through a provider is **not** fresh. The provider may
  answer from a sign-in of its own that is hours old, without asking for
  anything.
- When such an action needs it, the Studio sends the person to the page "Sign in
  again". The link there asks the provider to sign the person in anew
  (`prompt=login` and `max_age=0`). The sign-in is fresh only if the ID token
  has the claim `auth_time` with a time of the last four minutes. It counts from
  that time, so at least one minute is left for the action.

So the provider has to do both: ask the person, and send `auth_time`. To try
it, sign in through the provider, make a token with the scope `admin` on the
page "Your account", and follow the page that comes. The provider has to ask
for the password, and the token can be made after that. If the provider does not
ask and the token can be made all the same, the provider gives a time that is
not true: change that at the provider.

The clock of the provider may be up to 60 seconds ahead of the one of the
Studio. Keep both right.

## If the provider does not send `auth_time`

Then the page says that the sign-in of your organisation did not confirm it, and
the person stays signed in as before. It says the same where the provider
answers such a request with an error. A few providers send the claim only after
a setting, so look there first. With `mode = "oauth2"` there is no ID token, and
nothing can say it.

No key of the Studio switches the check off. Administrators get a password of
the Studio for these actions. Everybody else goes on with the provider alone.

1. Keep both methods: `methods = ["local", "oidc"]`, and restart the server.
2. On the server host, make an account for each administrator. It prints a
   password that works once:

       openseat-studio user add NAME --admin

3. The administrator signs in with it, chooses a password, and uses this account
   for these actions. A token belongs to the account that made it.

If a person is to keep one user for both, give the user that the provider made
a password in place of step 2. The role has to be given by name too, because a
group of the provider counts only for a sign-in through the provider:

    openseat-studio user role USER --add administrator
    openseat-studio user link USER --method local --subject NAME
    openseat-studio user reset-password USER

What changes a user or a role can also be done without a browser, by
`openseat-studio user` on the server host.

## Groups

`auth.oidc.groups_claim` names the claim with the groups. A list gives its
texts. One text is the name of **one** group, with the spaces and commas in it:
`"guests of studio-admins"` is not the group `studio-admins`. If your provider
puts several names into one text, set it to send a list.
