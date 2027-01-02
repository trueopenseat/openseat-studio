//! X-25: the corpus against the SAML sign-in of the Hub, `saml::Setup`, which
//! puts checks of its own around the crate `saml`.
//!
//! The Hub gives no list of attributes, only the account that its mapping
//! makes of them. So each attribute is asked for as the subject, one at a time.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use openseat_auth::saml::{
    Assertion, Mapping, Reason, ServiceProviderAddresses, Setup, SubjectSource, Tracker,
};
use std::collections::HashSet;
use std::time::UNIX_EPOCH;

#[path = "../src/corpus.rs"]
mod corpus;
use corpus::{ACS, Ask, Outcome, Refusal, SP, now};

/// The attributes of the samples, groups apart, in the order of the manifest.
const ATTRIBUTES: [&str; 4] = [
    "username",
    "urn:oid:0.9.2342.19200300.100.1.1",
    "uid",
    "displayName",
];

/// Gives the Hub one answer, with the subject in `subject`.
fn answer(ask: &Ask, subject: SubjectSource) -> Result<Assertion, Refusal> {
    let now = now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_millis() as i64);
    let addresses = ServiceProviderAddresses {
        entity_id: SP.to_owned(),
        acs: ACS.to_owned(),
    };
    let mapping = Mapping {
        subject,
        groups_attribute: Some("groups".to_owned()),
        ..Mapping::default()
    };
    let setup = Setup::from_metadata("corp", ask.metadata.as_bytes(), &addresses, mapping, now)
        .map_err(|error| Refusal {
            text: error.to_string(),
            checks: &[],
        })?;
    let tracker = Tracker::for_request_id(&setup, ask.request, now - 20_000, false);
    setup
        .consume(STANDARD.encode(ask.document).as_bytes(), &tracker, now)
        .map_err(|refusal| Refusal {
            text: refusal.to_string(),
            checks: checks(refusal.reason),
        })
}

/// The checks of SIGN-05 that a reason of the Hub can stand for.
fn checks(reason: Reason) -> &'static [&'static str] {
    use Reason as R;
    match reason {
        R::TooLarge | R::NotBase64 => &["size"],
        // It has one reason for all that the parser of the library refuses, a
        // second assertion and a second `ID` too.
        R::Malformed => &["size", "dtd", "assertion_count", "signature"],
        R::Structure => &["assertion_count"],
        R::Signature | R::Algorithm => &["signature"],
        R::Issuer => &["issuer"],
        R::Destination => &["destination", "recipient"],
        R::Audience => &["audience"],
        R::Confirmation => &["recipient"],
        R::Time => &["time"],
        R::InResponseTo | R::Replayed => &["replay"],
        R::NameIdFormat => &["name_id_format"],
        _ => &[],
    }
}

/// Everything that the Hub makes an account of. Only a persistent name is
/// ever accepted as the subject.
fn reading(ask: &Ask, by_name: &Assertion) -> String {
    let mut text = format!("NameID={} (Persistent)", by_name.identity.subject);
    for name in ATTRIBUTES {
        if let Ok(read) = answer(ask, SubjectSource::Attribute(name.to_owned())) {
            text += &format!(" {name}={}", read.identity.subject);
        }
    }
    let groups = by_name.identity.groups.as_deref().unwrap_or_default();
    text + &format!(" groups={} id={}", groups.join(","), by_name.assertion_id)
}

fn main() -> Outcome<()> {
    corpus::run(|| {
        // The Hub has a table for this, outside of `Setup`.
        let mut seen = HashSet::new();
        move |ask: &Ask| {
            let assertion = answer(ask, SubjectSource::NameId)?;
            if !seen.insert(assertion.assertion_id.clone()) {
                return Err(Refusal {
                    text: "used before".to_owned(),
                    checks: &["replay"],
                });
            }
            Ok(reading(ask, &assertion))
        }
    })
}
