//! The two handshakes of a WebSocket (WSOK-01). The proxy is a server to the
//! browser and a client to the product, and neither handshake is a copy of
//! the other.

use crate::rewrite::strip_hop_by_hop;
use crate::{Body, ByteStream, forward};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::header::{
    CONNECTION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_EXTENSIONS, SEC_WEBSOCKET_KEY,
    SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION, UPGRADE,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::upgrade::Upgraded;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::secret::random;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

/// The most of a refusal of the product that is passed on.
const REFUSAL: usize = 1 << 20;

/// The words of a list field, over all its fields.
fn words(headers: &HeaderMap, name: HeaderName) -> impl Iterator<Item = &str> {
    headers
        .get_all(name)
        .iter()
        .flat_map(|value| value.to_str().unwrap_or("\0").split(','))
        .map(str::trim)
}

fn says(headers: &HeaderMap, name: HeaderName, word: &str) -> bool {
    words(headers, name).any(|w| w.eq_ignore_ascii_case(word))
}

/// Whether a request asks for a WebSocket. A malformed question counts too,
/// so that it is refused and not taken for a plain request.
pub(crate) fn is_asked(headers: &HeaderMap) -> bool {
    says(headers, UPGRADE, "websocket")
}

fn single(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?.trim();
    values.next().is_none().then_some(value)
}

fn is_token(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// The question of a browser, checked.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Offer {
    accept: String,
    protocols: Vec<String>,
}

impl Offer {
    /// Reads the question. It needs the head as it arrived, with the fields
    /// of the connection.
    pub(crate) fn read(method: &Method, version: Version, headers: &HeaderMap) -> Result<Self> {
        let read = || {
            let protocols: Vec<String> = words(headers, SEC_WEBSOCKET_PROTOCOL)
                .map(str::to_owned)
                .collect();
            let distinct = protocols
                .iter()
                .enumerate()
                .all(|(i, p)| is_token(p) && !protocols[..i].contains(p));
            let key = single(headers, SEC_WEBSOCKET_KEY)?;
            let fine = method == Method::GET
                && version == Version::HTTP_11
                && says(headers, CONNECTION, "upgrade")
                && single(headers, SEC_WEBSOCKET_VERSION) == Some("13")
                && STANDARD.decode(key).is_ok_and(|k| k.len() == 16)
                && distinct;
            fine.then(|| Self {
                accept: derive_accept_key(key.as_bytes()),
                protocols,
            })
        };
        read().ok_or_else(|| {
            Error::new(
                ErrorCode::RequestInvalid,
                "The WebSocket handshake is not valid. Only version 13 is served.",
            )
        })
    }
}

fn set_upgrade(headers: &mut HeaderMap) {
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
}

/// The end of the second handshake.
pub(crate) enum Answered {
    /// The product speaks WebSocket: its stream, and the head for the browser.
    Open(Box<(Upgraded, forward::Connection)>, HeaderMap),
    /// The product refused, with an answer of its own.
    Refused(Response<Body>),
}

/// The protocol that the product chose, where its answer is a valid one.
fn chosen(headers: &HeaderMap, key: &str, offer: &Offer) -> Option<Option<HeaderValue>> {
    let fine = says(headers, UPGRADE, "websocket")
        && says(headers, CONNECTION, "upgrade")
        && single(headers, SEC_WEBSOCKET_ACCEPT) == Some(&derive_accept_key(key.as_bytes()))
        && !headers.contains_key(SEC_WEBSOCKET_EXTENSIONS);
    if !fine {
        return None;
    }
    if !headers.contains_key(SEC_WEBSOCKET_PROTOCOL) {
        return Some(None);
    }
    let one = single(headers, SEC_WEBSOCKET_PROTOCOL)?;
    offer
        .protocols
        .iter()
        .any(|p| p == one)
        .then(|| headers.get(SEC_WEBSOCKET_PROTOCOL).cloned())
}

/// Asks the product. `request` has the headers that the policy left; the key
/// is made here, so that a product answers for this handshake and no other.
pub(crate) async fn ask(
    stream: Box<dyn ByteStream>,
    mut request: Request<Body>,
    offer: &Offer,
) -> Result<Answered> {
    let key = STANDARD.encode(random::<16>()?);
    let headers = request.headers_mut();
    set_upgrade(headers);
    headers.insert(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
    headers.insert(
        SEC_WEBSOCKET_KEY,
        HeaderValue::from_str(&key).expect("base64 is printable ASCII"),
    );
    let (mut sender, connection) = forward::connect(stream).await?;
    let mut response = sender
        .send_request(request)
        .await
        .map_err(|error| forward::refused(&error))?;
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        return refusal(response).await.map(Answered::Refused);
    }
    let Some(protocol) = chosen(response.headers(), &key, offer) else {
        return Err(Error::of(ErrorCode::ProxyUpstreamInvalid));
    };
    let upgraded = hyper::upgrade::on(&mut response)
        .await
        .map_err(|error| forward::refused(&error))?;
    let mut headers = std::mem::take(response.headers_mut());
    strip_hop_by_hop(&mut headers);
    headers.remove(SEC_WEBSOCKET_PROTOCOL);
    if let Some(protocol) = protocol {
        headers.insert(SEC_WEBSOCKET_PROTOCOL, protocol);
    }
    headers.insert(
        SEC_WEBSOCKET_ACCEPT,
        HeaderValue::from_str(&offer.accept).expect("base64 is printable ASCII"),
    );
    Ok(Answered::Open(Box::new((upgraded, connection)), headers))
}

/// The head that opens the socket of the browser, after the policy for
/// answers has seen it.
pub(crate) fn switching(mut headers: HeaderMap) -> Response<Body> {
    set_upgrade(&mut headers);
    let body = Full::default().map_err(|never| match never {});
    let mut response = Response::new(body.boxed_unsync());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *response.headers_mut() = headers;
    response
}

async fn refusal(mut response: Response<Incoming>) -> Result<Response<Body>> {
    forward::one_length(response.headers_mut())?;
    let (parts, body) = response.into_parts();
    let body = Limited::new(body, REFUSAL)
        .collect()
        .await
        .map_err(|error| forward::refused(&*error))?
        .to_bytes();
    let body = Full::new(body).map_err(|never| match never {});
    Ok(Response::from_parts(parts, body.boxed_unsync()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_static(value));
        }
        map
    }

    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    fn question(change: (&'static str, Option<&'static str>)) -> HeaderMap {
        let mut map = headers(&[
            ("connection", "keep-alive, Upgrade"),
            ("upgrade", "websocket"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", KEY),
        ]);
        map.remove(change.0);
        if let Some(value) = change.1 {
            map.append(change.0, HeaderValue::from_static(value));
        }
        map
    }

    #[test]
    fn only_a_whole_question_of_version_13_is_read() {
        let read = |map: &HeaderMap| Offer::read(&Method::GET, Version::HTTP_11, map);
        let offer = read(&question(("sec-websocket-protocol", Some("a, b")))).unwrap();
        assert_eq!(offer.accept, ACCEPT);
        assert_eq!(offer.protocols, ["a", "b"]);
        for bad in [
            ("connection", Some("keep-alive")),
            ("sec-websocket-version", Some("8")),
            ("sec-websocket-version", Some("13, 8")),
            ("sec-websocket-version", None),
            ("sec-websocket-key", None),
            ("sec-websocket-key", Some("short")),
            ("sec-websocket-protocol", Some("a,,b")),
            ("sec-websocket-protocol", Some("a, a")),
            ("sec-websocket-protocol", Some("a b")),
        ] {
            assert!(read(&question(bad)).is_err(), "{bad:?}");
        }
        let mut twice = question(("x", None));
        twice.append("sec-websocket-key", HeaderValue::from_static(KEY));
        assert!(read(&twice).is_err());
        let whole = question(("x", None));
        assert!(Offer::read(&Method::POST, Version::HTTP_11, &whole).is_err());
        assert!(Offer::read(&Method::GET, Version::HTTP_10, &whole).is_err());
    }

    #[test]
    fn an_answer_is_held_against_the_question() {
        let offer = Offer {
            accept: String::new(),
            protocols: vec!["a".into(), "b".into()],
        };
        let answer = |more: &[(&'static str, &'static str)]| {
            let mut pairs = vec![
                ("connection", "upgrade"),
                ("upgrade", "WebSocket"),
                ("sec-websocket-accept", ACCEPT),
            ];
            pairs.retain(|(name, _)| !more.iter().any(|(n, _)| n == name));
            pairs.extend(more.iter().filter(|(_, value)| !value.is_empty()));
            chosen(&headers(&pairs), KEY, &offer)
        };
        assert_eq!(answer(&[]), Some(None));
        assert_eq!(
            answer(&[("sec-websocket-protocol", "b")]),
            Some(Some(HeaderValue::from_static("b")))
        );
        for bad in [
            &[("sec-websocket-protocol", "c")][..],
            &[("sec-websocket-protocol", "a, b")],
            &[
                ("sec-websocket-protocol", "a"),
                ("sec-websocket-protocol", "b"),
            ],
            &[("sec-websocket-extensions", "permessage-deflate")],
            &[("sec-websocket-accept", "AAAAAAAAAAAAAAAAAAAAAAAAAAA=")],
            &[("sec-websocket-accept", "")],
            &[("upgrade", "h2c")],
            &[("connection", "close")],
        ] {
            assert_eq!(answer(bad), None, "{bad:?}");
        }
    }
}
