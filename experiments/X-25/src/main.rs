//! X-25: the corpus against `saml-rs` with the settings of SIGN-05.
//!
//! It asks the library alone. A row that the manifest gives to a check of the
//! Studio itself may be accepted here, with the values that were signed.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use saml_rs::error::SubjectConfirmationReason;
use saml_rs::{
    AcsEndpoint, AudienceValidationPolicy, AuthnRequest, BrowserInput, CertificatePem, ClockSkew,
    Credentials, EntityId, FormField, IdpDescriptor, InMemoryReplayCache, MetadataTrustPolicy,
    Pending, PendingSnapshot, PrivateKeyPem, RelayStateParam, ReplayPolicy, Saml, SamlError,
    SamlValidationContext, SpConfig, SpValidationPolicy, SsoResponse, SsoSession,
    XmlSignatureProfile,
};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const IDP: &str = "https://idp.example.test/metadata";
const SP: &str = "https://hub.example.test/auth/saml/corp/metadata";
const ACS: &str = "https://hub.example.test/auth/saml/corp/acs";
const REQUEST: &str = "_req-7f3a9c2e5b1d4a68";
/// 2026-12-04T12:00:00Z, the time that the samples are made for.
const NOW: u64 = 1_796_385_600;
/// For answers that the provider encrypts.
const SP_KEY: &str = include_str!("../corpus/provider/keys-test-only/sp.key.pem");
const SP_CERTIFICATE: &str = include_str!("../corpus/provider/keys-test-only/sp.crt.pem");

/// The checks of SIGN-05 in their order, and the one of its step 4.
const CHECKS: [&str; 12] = [
    "size",
    "dtd",
    "assertion_count",
    "signature",
    "signed_scope",
    "issuer",
    "destination",
    "audience",
    "recipient",
    "time",
    "replay",
    "name_id_format",
];

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(NOW)
}

/// Gives the library one answer to the pending request `request`.
fn answer(
    metadata: &str,
    document: &[u8],
    request: &str,
    seen: &mut InMemoryReplayCache,
) -> Result<SsoSession, SamlError> {
    let sp = Saml::sp(
        SpConfig::builder(EntityId::try_new(SP)?)
            .acs_endpoint(AcsEndpoint::post(ACS)?)
            .credentials(Credentials {
                encryption_certificate: Some(CertificatePem::new(SP_CERTIFICATE)),
                decryption_key: Some(PrivateKeyPem::new(SP_KEY)),
                ..Credentials::default()
            })
            .validation(SpValidationPolicy {
                xml_signatures: XmlSignatureProfile::StrictRsaSha2,
                audience: AudienceValidationPolicy::Validate,
                ..SpValidationPolicy::recommended()
            })
            .build()?,
    )?;
    let idp = IdpDescriptor::from_metadata_xml_for(
        EntityId::try_new(IDP)?,
        metadata,
        // The operator puts the file there; its own signature says no more.
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    let pending = Pending::<AuthnRequest>::from_snapshot(PendingSnapshot::authn_request(
        request,
        RelayStateParam::absent(),
        IDP,
        "post",
        ACS,
        "post",
    ))?;
    let context = SamlValidationContext::new(now(), ReplayPolicy::RequireCache(seen))
        .with_clock_skew(ClockSkew::from_millis(-60_000, 60_000));
    let fields = vec![FormField::new("SAMLResponse", STANDARD.encode(document))];
    sp.finish_sso(
        &idp,
        &pending,
        BrowserInput::<SsoResponse>::post(fields),
        context,
    )
}

/// The checks of SIGN-05 that an error of the library can stand for. Some of
/// its errors do not tell two of them apart.
fn checks(error: &SamlError) -> &'static [&'static str] {
    use SamlError as E;
    use SubjectConfirmationReason as Reason;
    match error {
        E::Xml(text) if text.contains("DOCTYPE") => &["dtd"],
        E::Xml(_) | E::Base64(_) => &["size"],
        E::Invalid(text) if text.contains("ERR_XML_LIMIT_EXCEEDED") => &["size"],
        // The `ID` of an assertion that is not the signed one.
        E::PotentialWrappingAttack | E::ProtocolProfile(_) => &["assertion_count", "signature"],
        // It cannot be decrypted.
        E::PrincipalMismatch | E::Crypto(_) => &["assertion_count"],
        E::SignatureMissing
        | E::SignatureVerification { .. }
        | E::ReferenceResolution { .. }
        | E::SignedReferenceMismatch
        | E::AlgorithmUnsupported => &["signature"],
        E::IssuerMismatch { .. } => &["issuer"],
        E::DestinationMismatch { .. } => &["destination"],
        E::AudienceMismatch { .. } => &["audience"],
        E::SubjectConfirmationInvalid { reason } => match reason {
            Reason::TimeWindowInvalid => &["time"],
            Reason::InResponseToMismatch => &["replay"],
            _ => &["recipient"],
        },
        E::TimeWindowInvalid { .. } => &["time"],
        E::InResponseToMismatch { .. } | E::ReplayDetected { .. } => &["replay"],
        _ => &[],
    }
}

/// Everything that an account, a role or the replay table would be made of.
fn reading(session: &SsoSession) -> String {
    let name = session.name_id();
    let format = name.format().map(|f| format!("{f:?}")).unwrap_or_default();
    let mut text = format!("NameID={} ({format})", name.value());
    for attribute in session.attributes().as_slice() {
        let values: Vec<_> = attribute.values().iter().map(|v| v.as_str()).collect();
        text += &format!(" {}={}", attribute.name(), values.join(","));
    }
    text + &format!(" id={}", session.assertion_id().as_str())
}

/// What the library did with a sample: the values that it read, or the checks
/// that its refusal stands for.
type Did<'a> = Result<&'a str, &'a [&'a str]>;

/// Whether the library did what the manifest says. `signed` is the reading of
/// what the provider signed.
fn judge(expected: &str, signed: &str, did: Did) -> Outcome<bool> {
    let (word, studio) = match expected.strip_prefix("studio:") {
        Some(check) => (check, true),
        None => (expected, false),
    };
    if !CHECKS.contains(&word) && (studio || !["accept", "either"].contains(&word)) {
        return Err(format!("the manifest names no check: {expected}").into());
    }
    let may_accept = studio || word == "accept" || word == "either";
    Ok(match did {
        Ok(read) => may_accept && read == signed,
        Err(at) => word == "either" || at.contains(&word),
    })
}

fn main() -> Outcome<()> {
    let corpus = Path::new("corpus");
    let hub = std::fs::read_to_string(corpus.join("hub/cases/metadata.xml"))?;
    let (mut samples, mut accepted, mut left) = (0, 0, 0);
    let mut wrong = Vec::new();
    for line in std::fs::read_to_string(corpus.join("manifest.tsv"))?.lines() {
        if line.starts_with('#') {
            continue;
        }
        let [file, expected, signed, _] = line.split('\t').collect::<Vec<_>>()[..] else {
            return Err(format!("the manifest has a line without four parts: {line}").into());
        };
        samples += 1;
        let path = corpus.join(file);
        let own = std::fs::read_to_string(path.with_file_name("metadata.xml"));
        let metadata = own.as_deref().unwrap_or(&hub);
        let document = std::fs::read(path)?;
        let mut seen = InMemoryReplayCache::with_clock(now);
        let result = answer(metadata, &document, REQUEST, &mut seen);
        let read = result.as_ref().map(reading);
        let did = read.as_deref().map_err(|error| checks(error));
        println!("{file}\n    expected {expected}");
        match &read {
            Ok(read) => println!("    accepted {read}"),
            Err(error) => println!(
                "    refused  {} [{}]",
                one_line(error),
                checks(error).join("|")
            ),
        }
        let mut right = judge(expected, signed, did)?;
        if read.is_ok() {
            accepted += 1;
            left += usize::from(expected.starts_with("studio:"));
            // An answer works once, and for its own request only.
            let mut fresh = InMemoryReplayCache::with_clock(now);
            for (what, request, seen) in [
                ("a second time", REQUEST, &mut seen),
                ("for another request", "_req-another", &mut fresh),
            ] {
                match answer(metadata, &document, request, seen) {
                    Err(error) if checks(&error) == ["replay"] => {}
                    Err(error) => {
                        println!("    {what}: refused  {}", one_line(&error));
                        right = false;
                    }
                    Ok(_) => {
                        println!("    {what}: accepted");
                        right = false;
                    }
                }
            }
        }
        if !right {
            wrong.push(file.to_owned());
        }
    }
    println!("\n{samples} samples, {accepted} accepted, {left} of them for a check of the Studio");
    if wrong.is_empty() {
        return Ok(());
    }
    Err(format!("not as the manifest says: {}", wrong.join(" ")).into())
}

fn one_line(error: &SamlError) -> String {
    error.to_string().replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::judge;

    fn right(expected: &str, did: super::Did) -> bool {
        judge(expected, "member", did).unwrap()
    }

    #[test]
    fn a_forged_value_is_never_right() {
        for expected in ["accept", "either", "studio:signed_scope", "signature"] {
            assert!(!right(expected, Ok("admin")), "{expected}");
        }
        assert!(right("accept", Ok("member")) && right("either", Ok("member")));
        assert!(right("studio:signed_scope", Ok("member")));
        assert!(!right("signature", Ok("member")));
    }

    #[test]
    fn a_refusal_counts_at_the_named_check_alone() {
        assert!(right("time", Err(&["time"])) && !right("time", Err(&["size"])));
        assert!(right("signature", Err(&["assertion_count", "signature"])));
        assert!(right("studio:signature", Err(&["signature"])));
        assert!(!right("studio:signature", Err(&["size"])));
        assert!(!right("size", Err(&[])) && !right("accept", Err(&["size"])));
        assert!(right("either", Err(&["destination"])));
    }

    #[test]
    fn a_word_that_is_no_check_ends_the_run() {
        for expected in ["banana", "studio:banana", "studio:accept", ""] {
            assert!(
                judge(expected, "member", Err(&["size"])).is_err(),
                "{expected}"
            );
        }
    }
}
