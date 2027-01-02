# Answers of a SAML provider, good and forged

**The keys in `hub/keys-test-only` are test keys.** They sign nothing else and
must never be configured anywhere.

| Path | What |
| --- | --- |
| `manifest.tsv` | Each sample with the check of SIGN-05 that has to refuse it, or `accept`. `either` is for a sample of which only an unsigned part is wrong. |
| `hub/` | Copied unchanged from the Hub, `crates/openseat-auth/tests/fixtures/saml` at 4689afc401cec0114899cb0c1bb891bb3dc08c6b (Apache-2.0): 61 samples, the metadata, the keys and the scripts. `cases.sha256` holds their checksums. |
| `studio/` | Samples of the Studio, with the script that makes them. |

All are made for 2026-12-04T12:00:00Z and the request `_req-7f3a9c2e5b1d4a68`.
To make those of the Studio again, with `lxml` and `cryptography`:

    cd studio && python3 -I make_studio_cases.py ../hub/keys-test-only .
