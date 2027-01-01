# X-25: `saml-rs` against forged answers

Run on 2026-12-31 and 2027-01-01, in a virtual machine with Ubuntu 24.04 and on
a second computer, Rust 1.97.0.

| Release | Verdict |
| --- | --- |
| 0.8.0, which DL-059 names | **fail**: it accepts a subject, a group and an old answer that the provider did not sign that way |
| 0.8.5, the newest of the same minor version | **pass**, for the part that is the library's |

So the library repairs the flaw, and the fallback of DL-059, a broker, does not
follow from this experiment. The Studio still refuses the method `saml`, for
another reason: the specification pins 0.8.0 exactly, that release is withdrawn
and unsafe, and another one is the owner's decision.

    ./run.sh          0.8.5, as in output.txt; ends with 0
    ./run.sh 0.8.0    fetches the withdrawn release by its checksum, as in
                      0.8.0/output.txt; ends with 1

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

The corpus was not run with 0.9 to 0.12.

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

- Of the samples that are made by hand only `n10` comes from the answer of the
  real provider. The others come from the two Python scripts.
- A whole sign-in with the browser at a relying party that keeps its requests
  and used answers in a store. There is no such code.
- The removal of a certificate after a change of keys. `v04` shows only that a
  second certificate of the metadata is taken.
- The time and memory that a hostile document takes, and a listener for the
  external entity of `p03`. The library refuses the document type itself.

The crates below the library are the newest that it allowed on the day; see the
two `Cargo.lock`.
