# X-25: SAML libraries against forged answers

Run on 2026-12-31 and 2027-01-01, in a virtual machine with Ubuntu 24.04 and on
a second computer, Rust 1.97.0.

| Release | Verdict |
| --- | --- |
| 0.8.0, which DL-059 names | **fail**: it accepts a subject, a group and an old answer that the provider did not sign that way |
| 0.8.5, the newest of the same minor version | **pass**, for the part that is the library's |

On 2027-01-01 two more libraries ran against the same samples; see "Which
library" below. None of the three accepts a forged value.

So the library repairs the flaw, and the fallback of DL-059, a broker, does not
follow from this experiment. The Studio still refuses the method `saml`, for
another reason: the specification pins 0.8.0 exactly, that release is withdrawn
and unsafe, and another one is the owner's decision.

    ./run.sh          0.8.5, as in output.txt; ends with 0
    ./run.sh 0.8.0    fetches the withdrawn release by its checksum, as in
                      0.8.0/output.txt; ends with 1
    ./run.sh 0.12.0   as in 0.12.0/output.txt; ends with 1, for x19 and p08
    ./run.sh saml     as in saml/output.txt; ends with 1, for r02
    ./run.sh saml-xmlenc
                      as in saml/output-xmlenc.txt; ends with 0
    ./run.sh hub      as in hub/output.txt; ends with 1, for r02

Continuous integration runs the first on every build.

The settings are those of SIGN-05: the profile `StrictRsaSha2`, the audience
check on, 60 seconds of skew and a pending request. The replay cache is the one
in memory, with the clock of the samples; the Studio would have its own in the
store.

## How a sample is judged

[corpus/manifest.tsv](corpus/manifest.tsv) has for each sample what has to
happen, and the values that the provider signed. The run ends with 1 if

- an accepted sample gives any other value than the signed ones,
- a sample is refused at another check than the one that the manifest names, or
  accepted although the library has to refuse it,
- an accepted answer is accepted a second time, or for another request.

Some errors of the library stand for two checks: it has one for a second
assertion and for a moved one. Then either name is right.

Four samples are marked `studio:`. The library accepts them with the signed
values, and a check of the Studio itself has to refuse them. Those checks are
not built, so nothing here shows that they work:

- `s16`, a signature with the enveloped transform alone,
- `t01` and `t02`, a comment in a value, of which the library returns the whole
  text,
- `h08`, a transient NameID.

`s14`, a signature beside its element, has the mark too. 0.8.0 accepts it, and
0.8.5 refuses it.

## What fails with 0.8.0

The library drops the prefix of every attribute name, that of a namespace
declaration too, and takes the first match. So it reads `xmlns:Name="x"` as
`Name="x"`. Exclusive canonicalisation leaves out a declaration that nothing
uses, so the signature still verifies. Whoever holds a signed answer can write
such a declaration into it:

| Sample | The provider signed | 0.8.0 returned | 0.8.5 |
| --- | --- | --- | --- |
| `n01` | subject attribute `member-0042`, display name `admin-0001` | subject attribute `admin-0001` | the signed values |
| `n02` | group `staff`, display name `studio-admins` | groups `studio-admins`, `staff` | the signed values |
| `n04` | an answer for `victim-0007` to another request, ended 10 minutes ago | a valid answer for `victim-0007` to this request | refused: time |
| `n06` | a transient NameID | a persistent NameID | the signed values |
| `n10` | groups `staff` and `guests`, display name `Member`, by the real provider | groups `Member`, `staff`, `guests` | the signed values |

`n01` needs `auth.saml.subject_attribute`, and `n02` a group map. `n04` needs no
setting, only one old answer of the victim. Its row in the replay table is gone
once the signed end has passed.

This is GHSA-jprx-x59j-6f38 of the library, repaired in 0.8.1.

## Which release

All releases up to 0.8.3 are withdrawn from crates.io. 0.8.4 and 0.8.5 are not.
On 2027-01-01 the authors list four advisories that 0.8.5 still has and 0.12.0
has not:

- GHSA-9r3q-xp2j-vv8p (high), GHSA-9wgm-6xxp-656c (medium) and
  GHSA-483m-rwh3-wm5f (low) are about encrypted content, so they matter where
  `auth.saml.sp_decryption_key_file` is set,
- GHSA-28fp-qqjq-c4wj (medium): a trusted provider can fill a shared replay
  cache.

The corpus was not run with 0.9 to 0.11.

## Which library

Three libraries, and the Hub's own sign-in around the third:

| | `saml-rs` 0.8.5 | `saml-rs` 0.12.0 | `saml` 0.1.0-alpha.5 |
| --- | --- | --- | --- |
| What it is | the newest of the minor version in DL-059 | the newest | what the Hub pins at 489131b37549fe6f0b7360abc048ff3f370f41a9, with its features `rsa-sha`, `ecdsa-sha`, `xsd-validate` and `metadata-emit` |
| Forged value accepted | none | none | none; the Hub around it: none |
| Differs from the manifest | nothing | `x19`, `p08` | `r02`; the Hub too |
| RUSTSEC, by `cargo audit` over the lock file | none | none | none |
| Advisories of the library itself | four that 0.12.0 repairs, see above, and two in parts that we would not use | none open | none listed |
| Licence | MIT | **MPL-2.0**, since 0.10.0; not on the list of `deny.toml` | MIT or Apache-2.0 |
| Licences of what it brings | all on the list | all on the list | all on the list |
| Crates on Linux, with itself | 181 | 190 | 112 |
| Of them new to the workspace | 83 | 88 | 26 |
| C code | none | none | none |
| On crates.io | offered; all up to 0.8.3 are withdrawn | offered | offered; alpha.6 is the newest |
| Published by | one owner, from the public repository by its workflow | the same | one owner, another one, in the same way |

RUSTSEC has no entry for any SAML crate, not even for the releases of `saml-rs`
that X-25 breaks. So `cargo deny` would not warn about a new flaw in either;
somebody has to watch the advisories of the repository. "None listed" for `saml`
can also mean that nobody has looked: it is seven months old and an alpha.

No lock file of the first three has a crate with an advisory. That of the Hub's
sign-in has two, for SQLite and `chrono`, which come with the Hub's store.

### Each sample that differs

Everything else is as the manifest says, for each of the three. The samples
marked `studio:` may go either way.

| Sample | Expected | 0.8.5 | 0.12.0 | `saml` | The Hub's sign-in |
| --- | --- | --- | --- | --- | --- |
| `x19`, two assertions for two persons, both signed by the provider | refused: assertion_count | refused | **accepted**, the first one | refused | refused |
| `p08`, a good answer in UTF-16 | refused: size | refused | **accepted** | refused | refused |
| `r02`, a good answer, encrypted by the real provider | accepted | accepted | accepted | **refused** | **refused** |
| `s14`, a signature beside its element | `studio:signature` | refused | refused | refused | refused |
| `s16`, the enveloped transform alone | `studio:signature` | accepted | accepted | refused | refused |
| `t01`, `t02`, a comment in a value | `studio:signed_scope` | accepted, whole text | accepted, whole text | accepted, whole text | accepted, whole text |
| `h08`, a transient NameID | `studio:name_id_format` | accepted | accepted | refused | refused |

- `x19` and `p08` are not forged: the provider signed what 0.12.0 returns. They
  break SIGN-05, and the Studio would have to refuse them itself.
- `r02` is refused because the Hub builds without the feature `xmlenc`. With it,
  and with three algorithms allowed that the library refuses by default, it is
  accepted and the whole corpus passes. Two need a closer look: AES-128-CBC,
  which has no check of its own against changes, and SHA-1 in the padding of the
  key, for which the library wants its feature `weak-algos`.
- `t01` and `t02` return what the provider signed, so no one gains a name by
  them. SIGN-05 still wants them refused.

**For the Hub:** neither the crate nor the Hub's sign-in accepted a forged
sample, those about the names of attributes and namespaces (`n01` to `n06`,
`n10`) among them. So there is none for which the Hub's own checks are needed.
The crate keeps declarations of namespaces apart from attributes. alpha.6, run
once in the same way, gave the same output as alpha.5.

The Hub has one reason, `malformed`, for a second assertion, a repeated `ID`, a
document type and broken XML. The run takes it for any of those checks, so for
the Hub it shows that such a sample is refused, and less well where. The record
of used answers is a table of the Hub, outside of what ran; the run has a set in
its place.

### What each leaves to us

From the run, and where it says so from reading the source:

| | 0.8.5 | 0.12.0 | `saml` |
| --- | --- | --- | --- |
| Refuse a second signed assertion | the library | **we** | the library |
| Refuse another encoding than UTF-8 | the library | **we** | the library |
| Refuse `s16` | **we** | **we** | the library |
| Refuse a comment in a value | **we** | **we** | **we** |
| Refuse a transient NameID | **we** | **we** | the library, if persistent is asked for |
| A lasting record of used answers | **we** | **we** | **we** |
| RSA only, as SIGN-05 wants (read) | the setting | the setting | **we**: the default takes ECDSA too, a list limits it |
| Request id as long as SIGN-05 wants (read) | **no**: it makes its own, of 160 bits | **no**, the same | **no**, the same |
| End of a certificate's life (read) | not looked at | not looked at | **we**, if it is to count |
| Encrypted answers of a provider like `r02` | the library | the library | a feature and weaker settings |
| A panic of the library | **we** | **we** | **we**; the Hub has code for it |

### What of the Hub could be copied

Counted at the revision above, without tests in the same file. The wrapper is
`crates/openseat-auth/src/saml/` with `mod.rs`, `consume.rs`, `metadata.rs` and
`panics.rs`, 1366 lines.

| Part | With `saml` | With `saml-rs`, either release |
| --- | --- | --- |
| Wrapper, 1366 lines | nearly all; the types of the Hub for time and identity need a stand-in | about 800 lines: reasons, mapping, limits, panics, reading of metadata dates. About 550 lines are in functions that use types of `saml` and would be new |
| Checks after the library: subject, groups, end of session, fresh sign-in | as they are | the rules, over other types |
| Its tests, about 1450 lines, and the samples | nearly all | the samples and what they expect; the calls would be new |
| Flow, `saml_flow.rs`, 599 lines, and the tables | as a model, not a copy: they are built on the accounts, limits and store of the Hub | the same |

The 550 lines are a count by function, so an upper bound.

### Proposal

This is a proposal. The choice belongs to the owner, since DL-059 names another
library.

1. **Take the crate `saml`, pinned exactly to the release that the Hub has**, and
   copy the Hub's wrapper as DL-318 asks. It refuses the most by itself, brings
   the fewest crates, has a licence on the list, and both products would watch
   and repair one library.
2. Limit the algorithms to RSA, and add the check for a comment in a value.
3. Leave encrypted answers out at first, as the Hub does. SIGN-05 and the
   setting `auth.saml.sp_decryption_key_file` would have to say so. Or build
   with `xmlenc` and decide whether AES-CBC and SHA-1 in the padding are to be
   allowed.
4. Accept a request id of 160 bits in SIGN-05, or ask the library for a way to
   give one. All three make such an id.
5. Move to alpha.6 in both products together. The library repairs only its
   newest alpha.

*Against it:* it is an alpha with one owner, and its interface can change with
each release. The corpus on every build is what makes that bearable.

*Second choice:* `saml-rs` `=0.8.5` without a key for decryption. It passes
everything here and reads encrypted answers, but the three advisories on
encrypted content are repaired only in 0.12.0, which has the other licence, and the Hub's wrapper
would be half new. 0.12.0 needs an exception for its licence and two more checks
of ours.

## The samples

74: the 61 of the Hub, unchanged, 11 of our own, and 2 answers of a real
provider, SimpleSAMLphp 1.19.7 of Ubuntu 24.04 with PHP 8.3.6. One of them is
signed, the other also encrypted (AES-128-CBC with RSA-OAEP).
[make_provider_cases.sh](corpus/provider/make_provider_cases.sh) makes them. The
provider was given the test key of the Hub's samples and a clock that stood at
their time.

- `n07`: the Hub's `p07` is meant to have a second root element, but is refused
  for a prefix that is not declared. This one has the second root alone.
- `n08`: a wrong destination in a signed answer. The Hub has it only in a part
  that nobody signed.
- `n09`: an answer without a request.

## Not run

- Other providers than the one above, with any of the three libraries.
- Signatures with ECDSA. There is no sample of them.
- Of the samples that are made by hand only `n10` comes from the answer of the
  real provider. The others come from the two Python scripts.
- A whole sign-in with the browser at a relying party that keeps its requests
  and used answers in a store. There is no such code.
- The removal of a certificate after a change of keys. `v04` shows only that a
  second certificate of the metadata is taken.
- The time and memory that a hostile document takes, and a listener for the
  external entity of `p03`. The library refuses the document type itself.

The crates below the library are the newest that it allowed on the day; see the
`Cargo.lock` of each. Those of the Hub's sign-in are the Hub's own.
