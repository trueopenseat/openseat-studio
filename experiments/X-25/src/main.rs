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

mod corpus;
use corpus::{ACS, Ask, Outcome, Refusal, SP, now};

const IDP: &str = "https://idp.example.test/metadata";
/// For answers that the provider encrypts.
const SP_KEY: &str = include_str!("../corpus/provider/keys-test-only/sp.key.pem");
const SP_CERTIFICATE: &str = include_str!("../corpus/provider/keys-test-only/sp.crt.pem");

/// Gives the library one answer.
fn answer(ask: &Ask, seen: &mut InMemoryReplayCache) -> Result<SsoSession, SamlError> {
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
        ask.metadata,
        // The operator puts the file there; its own signature says no more.
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    let pending = Pending::<AuthnRequest>::from_snapshot(PendingSnapshot::authn_request(
        ask.request,
        RelayStateParam::absent(),
        IDP,
        "post",
        ACS,
        "post",
    ))?;
    let context = SamlValidationContext::new(now(), ReplayPolicy::RequireCache(seen))
        .with_clock_skew(ClockSkew::from_millis(-60_000, 60_000));
    let fields = vec![FormField::new(
        "SAMLResponse",
        STANDARD.encode(ask.document),
    )];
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

fn main() -> Outcome<()> {
    corpus::run(|| {
        let mut seen = InMemoryReplayCache::with_clock(now);
        move |ask: &Ask| match answer(ask, &mut seen) {
            Ok(session) => Ok(reading(&session)),
            Err(error) => Err(Refusal {
                text: error.to_string(),
                checks: checks(&error),
            }),
        }
    })
}
