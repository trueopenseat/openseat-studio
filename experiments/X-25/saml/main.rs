//! X-25: the corpus against the crate `saml`, set up as the Hub does it.
//!
//! The settings are those of `crates/openseat-auth/src/saml/mod.rs` and
//! `consume.rs` of the Hub at 489131b37549fe6f0b7360abc048ff3f370f41a9. It asks
//! the library alone, without the checks that the Hub adds.

use saml::{
    Binding, ConsumeResponse, DigestAlgorithm, Error, Identity, IdpDescriptor, InMemoryReplayCache,
    LoginTracker, NameIdFormat, PeerCryptoPolicy, ReplayMode, ServiceProvider,
    ServiceProviderConfig, SignatureAlgorithm, SpWantSigned, SsoResponseBinding,
    SsoResponseEndpoint, StartLogin,
};
use std::time::Duration;

#[path = "../src/corpus.rs"]
mod corpus;
use corpus::{ACS, Ask, Outcome, Refusal, SP, now};

/// Gives the library one answer.
fn answer(ask: &Ask, seen: &InMemoryReplayCache) -> Result<Identity, Error> {
    let sp = ServiceProvider::new(ServiceProviderConfig {
        entity_id: SP.to_owned(),
        acs: vec![SsoResponseEndpoint::post(ACS, 0, true)],
        slo: Vec::new(),
        name_id_formats: vec![NameIdFormat::Persistent],
        signing_key: None,
        decryption_key: decryption_key()?,
        sign_authn_requests: false,
        want_signed: SpWantSigned {
            response: false,
            assertions: false,
        },
        allow_unsolicited: false,
        default_peer_crypto_policy: policy(),
        verifier: None,
        outbound_signature_algorithm: SignatureAlgorithm::RsaSha256,
        outbound_digest_algorithm: DigestAlgorithm::Sha256,
    })?;
    let idp = IdpDescriptor::from_metadata_xml(ask.metadata.as_bytes())?;
    let tracker = tracker(&sp, &idp, ask.request)?;
    sp.consume_response(ConsumeResponse {
        idp: &idp,
        peer_crypto_policy: None,
        saml_response: ask.document,
        binding: SsoResponseBinding::HttpPost,
        relay_state: None,
        tracker: Some(&tracker),
        expected_destination: ACS,
        now: now(),
        clock_skew: Duration::from_secs(60),
        replay_cache: Some(seen),
        replay_mode: ReplayMode::All,
        holder_of_key_cert: None,
    })
}

/// A request that was sent 20 seconds ago. The library makes the id of a
/// request itself, so the one of the samples goes in through the stored form.
fn tracker(sp: &ServiceProvider, idp: &IdpDescriptor, id: &str) -> Result<LoginTracker, Error> {
    let started = sp.start_login(
        idp,
        StartLogin {
            relay_state: None,
            binding: Binding::HttpRedirect,
            force_authn: false,
            is_passive: false,
            requested_name_id_format: Some(NameIdFormat::Persistent),
            requested_authn_context: None,
            acs_index: None,
            acs_url: None,
            response_binding: None,
        },
    )?;
    let mut stored = started.tracker.to_payload();
    stored.request_id = id.to_owned();
    stored.issued_at = now() - Duration::from_secs(20);
    let key = [0; 32];
    LoginTracker::open(&stored.seal(&key)?, &key, now(), Duration::from_secs(600))
}

#[cfg(not(feature = "xmlenc"))]
fn decryption_key() -> Result<Option<saml::KeyPair>, Error> {
    Ok(None)
}

#[cfg(feature = "xmlenc")]
fn decryption_key() -> Result<Option<saml::KeyPair>, Error> {
    let key = include_bytes!("../corpus/provider/keys-test-only/sp.key.pem");
    saml::KeyPair::from_pkcs8_pem(key).map(Some)
}

#[cfg(not(feature = "xmlenc"))]
fn policy() -> PeerCryptoPolicy {
    PeerCryptoPolicy::strong_defaults()
}

/// The defaults refuse what the real provider of the corpus sends: CBC, and
/// SHA-1 in the padding of the key.
#[cfg(feature = "xmlenc")]
fn policy() -> PeerCryptoPolicy {
    let mut policy = PeerCryptoPolicy::strong_defaults();
    policy
        .allowed_data_encryption_algorithms
        .push(saml::DataEncryptionAlgorithm::Aes128Cbc);
    policy
        .allowed_key_transport_algorithms
        .push(saml::KeyTransportAlgorithm::RsaOaepMgf1Sha1);
    policy
        .allowed_oaep_digest_algorithms
        .push(saml::OaepDigest::Sha1);
    policy
}

/// The checks of SIGN-05 that an error of the library can stand for. Some of
/// its errors do not tell two of them apart.
fn checks(error: &Error) -> &'static [&'static str] {
    use Error as E;
    match error {
        E::XmlParse(text) if text.contains("DTD") => &["dtd"],
        // Its parser also counts the assertions and their `ID`s.
        E::XmlParse(text) if text.contains("XSW vector") || text == "duplicate ID" => {
            &["assertion_count", "signature"]
        }
        E::XmlParse(_) => &["size"],
        // It is encrypted and cannot be decrypted.
        E::InvalidConfiguration { .. } | E::DecryptFailed { .. } => &["assertion_count"],
        E::SignatureMissing
        | E::SignatureVerification { .. }
        | E::DisallowedAlgorithm { .. }
        | E::DisallowedTransform { .. }
        | E::ReferenceResolution => &["signature"],
        E::IssuerMismatch { .. } => &["issuer"],
        E::DestinationMismatch => &["destination"],
        E::AudienceMismatch => &["audience"],
        E::RecipientMismatch | E::HolderOfKeyConfirmation { .. } => &["recipient"],
        E::NotYetValid | E::Expired => &["time"],
        E::InResponseToMismatch | E::UnsolicitedNotAllowed | E::AssertionReplay => &["replay"],
        E::UnsupportedNameIdPolicy { .. } => &["name_id_format"],
        _ => &[],
    }
}

/// Everything that an account, a role or the replay table would be made of.
fn reading(identity: &Identity) -> String {
    let name = identity.name_id();
    let mut text = format!("NameID={} ({:?})", name.value, name.format);
    for attribute in identity.attributes() {
        text += &format!(" {}={}", attribute.name, attribute.values.join(","));
    }
    text + &format!(" id={}", identity.assertion_id())
}

fn main() -> Outcome<()> {
    corpus::run(|| {
        let seen = InMemoryReplayCache::default();
        move |ask: &Ask| match answer(ask, &seen) {
            Ok(identity) => Ok(reading(&identity)),
            Err(error) => Err(Refusal {
                text: error.to_string(),
                checks: checks(&error),
            }),
        }
    })
}
