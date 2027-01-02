//! X-25: the corpus against `saml-rs` 0.12.0 with the settings of SIGN-05.
//!
//! It asks the library alone. A row that the manifest gives to a check of the
//! Studio itself may be accepted here, with the values that were signed.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use saml_rs::error::SubjectConfirmationReason;
use saml_rs::{
    AcsEndpoint, AttributeValue, AudienceValidationPolicy, CertificatePem, ClockSkew, Credentials,
    EndpointUrl, EntityId, FormField, IdpDescriptor, InMemoryReplayCache, Inbound,
    MetadataTrustPolicy, NameId, PendingAuthnRequest, PendingAuthnRequestSnapshot, PrivateKeyPem,
    ReplayPolicy, SamlError, SamlValidationContext, ServiceProvider, SpValidationPolicy,
    SsoResponse, SsoResponseBinding, SsoSession, X509Credential, XmlSignatureProfile,
};

#[path = "../src/corpus.rs"]
mod corpus;
use corpus::{ACS, Ask, Outcome, Refusal, SP, now};

const IDP: &str = "https://idp.example.test/metadata";
/// For answers that the provider encrypts.
const SP_KEY: &str = include_str!("../corpus/provider/keys-test-only/sp.key.pem");
const SP_CERTIFICATE: &str = include_str!("../corpus/provider/keys-test-only/sp.crt.pem");

/// Gives the library one answer.
fn answer(ask: &Ask, seen: &mut InMemoryReplayCache) -> Result<SsoSession, SamlError> {
    let mut policy = SpValidationPolicy::default();
    policy.xml_signatures = XmlSignatureProfile::StrictRsaSha2;
    policy.audience = AudienceValidationPolicy::RequireRestriction;
    let key = X509Credential::new(
        CertificatePem::new(SP_CERTIFICATE),
        PrivateKeyPem::new(SP_KEY),
    );
    let sp = ServiceProvider::builder(SP)
        .acs_endpoint(AcsEndpoint::new(
            SsoResponseBinding::Post,
            EndpointUrl::try_new(ACS)?,
        ))
        .credentials(Credentials::default().with_decryption_credential(key))
        .validation(policy)
        .build()?;
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(IDP)?,
        ask.metadata,
        // The operator puts the file there; its own signature says no more.
        MetadataTrustPolicy::Unverified,
    )?;
    let pending = PendingAuthnRequest::from_snapshot(PendingAuthnRequestSnapshot::new(
        ask.request,
        IDP,
        "post",
        ACS,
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
        Inbound::<SsoResponse>::post(fields),
        context,
    )
}

/// The checks of SIGN-05 that an error of the library can stand for. Some of
/// its errors do not tell two of them apart.
fn checks(error: &SamlError) -> &'static [&'static str] {
    use SamlError as E;
    use SubjectConfirmationReason as Reason;
    match error {
        E::Xml { message, .. } if message.contains("DOCTYPE") => &["dtd"],
        E::Xml { .. } | E::Base64 { .. } | E::LimitExceeded { .. } => &["size"],
        // The `ID` of an assertion that is not the signed one.
        E::PotentialWrappingAttack | E::ProtocolProfile(_) => &["assertion_count", "signature"],
        // It cannot be decrypted.
        E::AssertionMissing | E::Crypto { .. } => &["assertion_count"],
        E::SignatureMissing
        | E::SignatureVerification { .. }
        | E::ReferenceResolution { .. }
        | E::SignedReferenceMismatch
        | E::AlgorithmUnsupported => &["signature"],
        E::IssuerMismatch { .. } => &["issuer"],
        E::DestinationMismatch { .. } => &["destination"],
        E::AudienceMismatch { .. } => &["audience"],
        E::SubjectConfirmationInvalid { reason, .. } => match reason {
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
    let format = name.and_then(NameId::format);
    let mut text = format!(
        "NameID={} ({})",
        name.map_or("", NameId::value),
        format.map(|f| format!("{f:?}")).unwrap_or_default()
    );
    for attribute in session.attributes().as_slice() {
        let values: Vec<_> = attribute.values().iter().map(value).collect();
        text += &format!(" {}={}", attribute.name(), values.join(","));
    }
    text + &format!(" id={}", session.assertion_id().as_str())
}

/// The text of a value, and the whole value where it is no text.
fn value(value: &AttributeValue) -> String {
    value
        .as_str()
        .map_or_else(|| format!("{value:?}"), str::to_owned)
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
