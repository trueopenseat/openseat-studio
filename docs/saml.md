# Sign-in with a SAML provider

This version refuses `saml` in `auth.methods`. The server does not start with
it, and `openseat-studio check` names the line. The release of the library that
was chosen for it takes forged answers. A later one does not
([X-25](../experiments/X-25/RESULT.md)), but it is not chosen yet.

Until then, put an OpenID Connect broker in front of the provider and use the
method `oidc`. The broker talks SAML to the provider and OpenID Connect to the Studio.
Several identity servers can do this, Keycloak for example. We have not tried
this set-up with a SAML provider behind it.

1. Add the SAML provider to the broker.
2. Register the Studio there as a confidential client with the address
   `https://<server.host>/auth/oidc/callback`.
3. Let the broker put the groups into the claim that `auth.oidc.groups_claim`
   names.
4. Set `[auth.oidc]` in `studio.toml` with the issuer of the broker.

The broker now decides who somebody is. Keep it up to date, and let it accept
signed answers only. The subject that it gives a person is a part of the
account key, so a new broker makes new users unless it keeps the subjects.

The keys of `[auth.saml]` keep their names, and their values are not read.
