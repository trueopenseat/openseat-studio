// Adapted from the Hub, `crates/openseat-auth/src/oidc.rs` at
// 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

//! What an OpenID Connect provider publishes about itself, and the checks of
//! its ID tokens (SIGN-03).

use crate::provider::{Failed, Provider, Unidentified, refused, unusable};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{Jwk, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use openseat_studio_types::config::OidcMode;
use openseat_studio_types::error::{Error, Result};
use openseat_studio_types::secret::SecretHash;
use openseat_studio_types::time::{Clock, Timestamp};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::sync::atomic::Ordering::SeqCst;

/// Keys that were asked for longer ago are asked for again. So a token of a
/// new key finds it, and the provider sees one such request a minute at most.
const KEYS_FRESH: i64 = 60;
/// How long the last keys are used while the provider gives no newer ones.
const KEYS_LIFE: i64 = 24 * 3600;
/// How far the clock of the provider and that of the Studio may differ.
const LEEWAY: f64 = 60.0;

/// The signature algorithms that are accepted: those with a public key. A
/// token that names one with a shared secret, or none, is refused.
const ALGORITHMS: [Algorithm; 9] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// What the issuer publishes about itself.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Published {
    issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

/// What is known of the document. It is kept until the server restarts.
#[derive(Default)]
pub(crate) struct Discovery {
    known: Option<Published>,
    failed: Option<Error>,
}

/// The published keys, and when they were asked for and last came.
#[derive(Default)]
pub(crate) struct KeyCache {
    keys: Vec<Jwk>,
    asked_at: Option<Timestamp>,
    came_at: Option<Timestamp>,
    failed: Option<Error>,
}

/// The key of a token is not known. The provider changes its keys, or did
/// not give them; whoever signs in has no part in it.
const NOT_PUBLISHED: &str = "the ID token is signed with a key that is not published";

/// Whether what the issuer publishes can be used, or why not.
fn check_published(published: &Published, issuer: &str) -> std::result::Result<(), &'static str> {
    if published.issuer != issuer {
        return Err("the document names another issuer than auth.oidc.issuer");
    }
    let addresses = [
        &published.authorization_endpoint,
        &published.token_endpoint,
        &published.jwks_uri,
    ];
    if addresses.iter().any(|a| !a.starts_with("https://")) {
        return Err("the document names an address without https");
    }
    Ok(())
}

/// The keys of a key set. One that cannot be read is left out, and the others
/// are used.
fn parse_keys(document: &Map<String, Value>) -> Vec<Jwk> {
    let Some(Value::Array(keys)) = document.get("keys") else {
        return Vec::new();
    };
    keys.iter()
        .filter_map(|key| serde_json::from_value::<Jwk>(key.clone()).ok())
        .filter(|key| key.common.public_key_use != Some(PublicKeyUse::Encryption))
        .collect()
}

/// Whether a key is one for this algorithm. A key need not name one.
fn is_for(key: &Jwk, algorithm: Algorithm) -> bool {
    key.common
        .key_algorithm
        .is_none_or(|named| named.to_string().parse() == Ok(algorithm))
}

/// Whether the header of a token names extensions that its reader has to
/// understand (RFC 7515, section 4.1.11). The library passes over them.
fn has_critical_extensions(token: &str) -> bool {
    let header = token.split('.').next().unwrap_or_default();
    let header = URL_SAFE_NO_PAD.decode(header).unwrap_or_default();
    serde_json::from_slice::<Map<String, Value>>(&header)
        .is_ok_and(|header| header.contains_key("crit"))
}

/// Checks an ID token: its signature against `keys`, the issuer, the
/// audience, the times and the nonce. Gives its claims, or what is wrong.
fn verify_id_token(
    token: &str,
    keys: &[Jwk],
    issuer: &str,
    client_id: &str,
    nonce: SecretHash,
    now: Timestamp,
) -> std::result::Result<Map<String, Value>, &'static str> {
    let header = jsonwebtoken::decode_header(token).map_err(|_| "the ID token is no JWT")?;
    if !ALGORITHMS.contains(&header.alg) {
        return Err("the ID token is not signed with a public-key algorithm");
    }
    if has_critical_extensions(token) {
        return Err("the ID token has an extension that the Studio does not know");
    }
    let key = match &header.kid {
        Some(kid) => keys
            .iter()
            .find(|key| key.common.key_id.as_ref() == Some(kid) && is_for(key, header.alg)),
        // A token that names no key can be checked only where there is no
        // choice.
        None if keys.len() == 1 => keys.first().filter(|key| is_for(key, header.alg)),
        None => None,
    };
    let key = key.ok_or(NOT_PUBLISHED)?;
    let key = DecodingKey::from_jwk(key).map_err(|_| "the key of the ID token cannot be used")?;
    // The library checks the signature alone. Its checks of the claims pass
    // over a value of a wrong type.
    let mut signature = Validation::new(header.alg);
    signature.required_spec_claims.clear();
    signature.validate_exp = false;
    signature.validate_nbf = false;
    signature.validate_aud = false;
    let claims = jsonwebtoken::decode::<Map<String, Value>>(token, &key, &signature)
        .map_err(|_| "the signature of the ID token is wrong")?
        .claims;

    if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
        return Err("the ID token is from another issuer");
    }
    let (named, several) = match claims.get("aud") {
        Some(Value::String(one)) => (one == client_id, false),
        Some(Value::Array(all)) => (
            all.iter().any(|a| a.as_str() == Some(client_id)),
            all.len() > 1,
        ),
        _ => (false, false),
    };
    if !named {
        return Err("the ID token is for another client");
    }
    // A token for several has to say which one it was issued to.
    match claims.get("azp") {
        Some(azp) if azp.as_str() != Some(client_id) => {
            return Err("the ID token was issued to another client");
        }
        None if several => return Err("the ID token is for several clients and names none"),
        _ => {}
    }
    #[allow(clippy::cast_precision_loss)] // Exact for the next 280 million years.
    let now = now.seconds() as f64;
    let exp = claims.get("exp").and_then(Value::as_f64);
    if !exp.is_some_and(|exp| now < exp + LEEWAY) {
        return Err("the ID token has expired or does not say when");
    }
    if let Some(nbf) = claims.get("nbf")
        && !nbf.as_f64().is_some_and(|nbf| now >= nbf - LEEWAY)
    {
        return Err("the ID token is not valid yet or does not say when");
    }
    let sent = claims.get("nonce").and_then(Value::as_str);
    if !sent.is_some_and(|sent| SecretHash::of(sent).matches(&nonce)) {
        return Err("the ID token belongs to another sign-in");
    }
    Ok(claims)
}

impl Provider {
    /// What the issuer publishes, read when it is first needed. One request
    /// is under way at a time: who waits for it takes its answer, also a
    /// failure, so that a provider that is slow or down does not get a
    /// request for each sign-in that starts. The next one asks again.
    pub(crate) async fn discovered(&self) -> Result<Published> {
        let seen = self.discoveries.load(SeqCst);
        let mut state = self.discovery.lock().await;
        if let Some(known) = &state.known {
            return Ok(known.clone());
        }
        if self.discoveries.load(SeqCst) != seen
            && let Some(failed) = &state.failed
        {
            return Err(failed.clone());
        }
        let answer = self.discover().await.map_err(Error::from);
        self.discoveries.fetch_add(1, SeqCst);
        match &answer {
            Ok(published) => state.known = Some(published.clone()),
            Err(error) => state.failed = Some(error.clone()),
        }
        answer
    }

    pub(crate) async fn discover(&self) -> std::result::Result<Published, Failed> {
        let what = "reading what it publishes";
        let OidcMode::Oidc { issuer } = &self.config.mode else {
            return Err(unusable(what, "it has no issuer"));
        };
        let address = format!("{issuer}/.well-known/openid-configuration");
        let document = self.send_for_object(self.get(&address), what).await?;
        let published = serde_json::from_value(Value::Object(document))
            .map_err(|_| unusable(what, "the document lacks a member"))?;
        check_published(&published, issuer).map_err(|why| unusable(what, why))?;
        Ok(published)
    }

    async fn published_keys(&self, jwks_uri: &str) -> std::result::Result<Vec<Jwk>, Failed> {
        let what = "reading its keys";
        let keys = parse_keys(&self.send_for_object(self.get(jwks_uri), what).await?);
        // A page of an error can be JSON too. It says nothing of the keys.
        if keys.is_empty() {
            return Err(unusable(what, "there is no key in the answer"));
        }
        Ok(keys)
    }

    /// The claims of an ID token that passes every check.
    pub(crate) async fn id_token_claims(
        &self,
        token: &str,
        issuer: &str,
        jwks_uri: &str,
        nonce: SecretHash,
        clock: &dyn Clock,
    ) -> std::result::Result<Map<String, Value>, Unidentified> {
        let seen = self.key_requests.load(SeqCst);
        // Held while the keys are asked for, so that one request serves all.
        let mut cache = self.keys.lock().await;
        // Whoever waited for the first keys takes a failure too, as in
        // `discovered`.
        if cache.came_at.is_none()
            && self.key_requests.load(SeqCst) != seen
            && let Some(failed) = &cache.failed
        {
            return Err(failed.clone().into());
        }
        // Read after the wait: the keys may have come in the meantime, and
        // are not from the future.
        let now = clock.now();
        let within = |at: Option<Timestamp>, seconds: i64| {
            at.is_some_and(|at| (0..=seconds).contains(&(now.seconds() - at.seconds())))
        };
        // Without any keys nobody can sign in, so they are asked for at once.
        if cache.came_at.is_none() || !within(cache.asked_at, KEYS_FRESH) {
            cache.asked_at = Some(now);
            let answer = self.published_keys(jwks_uri).await.map_err(Error::from);
            self.key_requests.fetch_add(1, SeqCst);
            match answer {
                Ok(keys) => {
                    cache.keys = keys;
                    cache.came_at = Some(now);
                }
                // The last keys go on for a while.
                Err(_) if cache.came_at.is_some() => {}
                Err(error) => {
                    cache.failed = Some(error.clone());
                    return Err(error.into());
                }
            }
        }
        if !within(cache.came_at, KEYS_LIFE) {
            return Err(unusable("using its keys", "the last ones are too old").into());
        }
        let client_id = &self.config.client_id;
        verify_id_token(token, &cache.keys, issuer, client_id, nonce, now).map_err(|why| {
            Unidentified {
                counts: why != NOT_PUBLISHED,
                error: refused(why),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header};
    use serde_json::json;

    const NOW: i64 = 1_767_225_600;
    const ISSUER: &str = "https://login.example.com";
    const CLIENT: &str = "studio";
    const NONCE: &str = "the nonce of this sign-in";

    struct Key {
        signing: EncodingKey,
        jwk: Value,
    }

    fn key(kid: &str) -> Key {
        let pair = rcgen::KeyPair::generate().unwrap();
        let point = pair.public_key_raw();
        Key {
            signing: EncodingKey::from_ec_der(&pair.serialize_der()),
            jwk: json!({
                "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
                "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
            }),
        }
    }

    fn keys(of: &[&Key]) -> Vec<Jwk> {
        let document = json!({ "keys": of.iter().map(|k| k.jwk.clone()).collect::<Vec<_>>() });
        parse_keys(document.as_object().unwrap())
    }

    fn claims() -> Value {
        json!({
            "iss": ISSUER, "aud": CLIENT, "sub": "8f2c", "nonce": NONCE,
            "iat": NOW, "exp": NOW + 300,
        })
    }

    fn token(key: &Key, kid: Option<&str>, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = kid.map(str::to_owned);
        jsonwebtoken::encode(&header, claims, &key.signing).unwrap()
    }

    fn check(token: &str, keys: &[Jwk]) -> std::result::Result<Map<String, Value>, &'static str> {
        let now = Timestamp::from_millis(NOW * 1000);
        verify_id_token(token, keys, ISSUER, CLIENT, SecretHash::of(NONCE), now)
    }

    #[track_caller]
    fn refused(token: &str, keys: &[Jwk], why: &str) {
        let said = check(token, keys).unwrap_err();
        assert!(said.contains(why), "{said}, not {why}");
    }

    #[test]
    fn a_valid_id_token_gives_its_claims() {
        let key = key("k1");
        let claims = check(&token(&key, Some("k1"), &claims()), &keys(&[&key])).unwrap();
        assert_eq!(claims["sub"], "8f2c");
        let mut several = self::claims();
        several["aud"] = json!([CLIENT, "another"]);
        several["azp"] = json!(CLIENT);
        check(&token(&key, Some("k1"), &several), &keys(&[&key])).unwrap();
    }

    /// RFC 7515, section 4.1.11: a token that names an extension which the
    /// reader has to understand is refused by one that does not know it.
    #[test]
    fn an_unknown_critical_extension_is_refused() {
        let key = key("k1");
        let part = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let header = json!({ "alg": "ES256", "kid": "k1", "crit": ["exp-x"], "exp-x": 1 });
        let signed = format!("{}.{}", part(header), part(claims()));
        let algorithm = Algorithm::ES256;
        let signature =
            jsonwebtoken::crypto::sign(signed.as_bytes(), &key.signing, algorithm).unwrap();
        assert!(check(&format!("{signed}.{signature}"), &keys(&[&key])).is_err());
    }

    #[test]
    fn each_wrong_claim_is_refused() {
        let key = key("k1");
        let keys = keys(&[&key]);
        let with = |name: &str, value: Value| {
            let mut claims = claims();
            claims[name] = value;
            token(&key, Some("k1"), &claims)
        };
        for (name, value, why) in [
            ("iss", json!("https://evil.example"), "another issuer"),
            ("iss", json!(format!("{ISSUER}/")), "another issuer"),
            ("iss", json!([ISSUER]), "another issuer"),
            ("aud", json!("another"), "another client"),
            ("aud", json!(["another", "third"]), "another client"),
            ("aud", json!({ CLIENT: 1 }), "another client"),
            ("azp", json!("another"), "issued to another client"),
            ("azp", json!(null), "issued to another client"),
            // For several clients, and silent about which one it was made for.
            ("aud", json!([CLIENT, "another"]), "several clients"),
            ("exp", json!(NOW - 60), "expired"),
            ("exp", json!(i64::MIN), "expired"),
            ("exp", json!("later"), "expired"),
            ("nbf", json!(NOW + 61), "not valid yet"),
            ("nbf", json!(u64::MAX), "not valid yet"),
            ("nbf", json!("soon"), "not valid yet"),
            ("nbf", json!(null), "not valid yet"),
            ("nonce", json!("another nonce"), "another sign-in"),
            ("nonce", json!(""), "another sign-in"),
            ("nonce", json!(7), "another sign-in"),
        ] {
            refused(&with(name, value), &keys, why);
        }
        for (name, value) in [
            ("aud", json!([CLIENT])),
            ("exp", json!(NOW - 59)),
            ("exp", json!(u64::MAX)),
            ("nbf", json!(NOW + 60)),
            ("nbf", json!(i64::MIN)),
        ] {
            check(&with(name, value.clone()), &keys).unwrap_or_else(|e| panic!("{value}: {e}"));
        }
        for (name, why) in [
            ("nonce", "another sign-in"),
            ("exp", "expired"),
            ("iss", "another issuer"),
            ("aud", "another client"),
        ] {
            let mut claims = claims();
            claims.as_object_mut().unwrap().remove(name);
            refused(&token(&key, Some("k1"), &claims), &keys, why);
        }
    }

    #[test]
    fn a_signature_of_another_key_is_refused() {
        let ours = key("k1");
        // Another key that claims the id of ours.
        let theirs = token(&key("k1"), Some("k1"), &claims());
        refused(&theirs, &keys(&[&ours]), "signature");
        // A changed payload under a good signature.
        let good = token(&ours, Some("k1"), &claims());
        let mut parts: Vec<&str> = good.split('.').collect();
        let mut other = claims();
        other["sub"] = json!("someone else");
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&other).unwrap());
        parts[1] = &payload;
        refused(&parts.join("."), &keys(&[&ours]), "signature");
    }

    #[test]
    fn a_key_is_found_by_its_id_and_its_algorithm() {
        let (known, new) = (key("k1"), key("k2"));
        let of_new = token(&new, Some("k2"), &claims());
        refused(&of_new, &keys(&[&known]), "not published");
        check(&of_new, &keys(&[&known, &new])).unwrap();
        // A token that names no key is checked only where there is one.
        let unnamed = token(&known, None, &claims());
        check(&unnamed, &keys(&[&known])).unwrap();
        refused(&unnamed, &keys(&[&known, &new]), "not published");
        refused(&unnamed, &[], "not published");
        // A key for another algorithm is not the one, whatever its id.
        let mut other = key("k1");
        other.jwk["alg"] = json!("ES384");
        let named = token(&known, Some("k1"), &claims());
        refused(&named, &keys(&[&other]), "not published");
        check(&named, &keys(&[&other, &known])).unwrap();
    }

    #[test]
    fn a_token_without_a_public_key_signature_is_refused() {
        let key = key("k1");
        let keys = keys(&[&key]);
        let part = |value: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap());
        let unsigned = format!(
            "{}.{}.",
            part(&json!({"alg": "none", "typ": "JWT", "kid": "k1"})),
            part(&claims())
        );
        check(&unsigned, &keys).unwrap_err();
        // Signed with a shared secret: here the public key, which anybody can
        // read.
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("k1".to_owned());
        let secret = serde_json::to_vec(&key.jwk).unwrap();
        let forged =
            jsonwebtoken::encode(&header, &claims(), &EncodingKey::from_secret(&secret)).unwrap();
        refused(&forged, &keys, "public-key algorithm");
        refused("not a token", &keys, "no JWT");
        refused("", &keys, "no JWT");
    }

    #[test]
    fn keys_that_cannot_be_read_are_left_out() {
        let good = key("k1");
        let document = json!({ "keys": [
            {"kty": "FUTURE", "kid": "k0", "material": "?"},
            good.jwk,
            {"kty": "EC", "crv": "P-256", "use": "enc", "kid": "k9", "x": "AA", "y": "AA"},
            "not a key",
        ]});
        let keys = parse_keys(document.as_object().unwrap());
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].common.key_id.as_deref(), Some("k1"));
        assert!(parse_keys(json!({"keys": "none"}).as_object().unwrap()).is_empty());
        assert!(parse_keys(json!({}).as_object().unwrap()).is_empty());
    }

    #[test]
    fn the_document_has_to_name_its_issuer_and_https() {
        let good = Published {
            issuer: ISSUER.to_owned(),
            authorization_endpoint: "https://a/authorize".to_owned(),
            token_endpoint: "https://a/token".to_owned(),
            jwks_uri: "https://a/keys".to_owned(),
        };
        check_published(&good, ISSUER).unwrap();
        check_published(&good, &format!("{ISSUER}/")).unwrap_err();
        for change in [
            |p: &mut Published| p.authorization_endpoint = "http://a/authorize".to_owned(),
            |p: &mut Published| p.token_endpoint = "http://127.0.0.1/token".to_owned(),
            |p: &mut Published| p.jwks_uri = String::new(),
        ] {
            let mut bad = good.clone();
            change(&mut bad);
            check_published(&bad, ISSUER).unwrap_err();
        }
    }
}
