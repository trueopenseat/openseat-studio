//! What the operations read from a request, and the rules that all of them
//! share (API-02, API-03).

use super::{Answer, Call};
use crate::{App, Client};
use axum::body::Body;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::{HeaderValue, StatusCode, Uri, header};
use http_body_util::{BodyExt, Limited};
use openseat_studio_auth::{Admitted, Origin};
use openseat_studio_store::model::{KeptAnswer, Page};
use openseat_studio_types::api::{DEFAULT_LIMIT, List, MAX_LIMIT};
use openseat_studio_types::audit::{Actor, AuditKind, NewAuditEvent, Outcome};
use openseat_studio_types::authz::{self, Target};
use openseat_studio_types::error::{Error, ErrorCode, ErrorObject, Result};
use openseat_studio_types::time::Timestamp;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Display;
use std::str::FromStr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// The longest body that an operation reads.
pub const MAX_BODY: usize = 256 * 1024;
/// How long a body may take to arrive. Without a limit anybody could hold a
/// connection for ever.
const BODY_TIME: Duration = Duration::from_secs(30);
/// How long a kept answer stands.
const KEEP: Duration = Duration::from_secs(24 * 3600);
/// How long a cursor is good.
const CURSOR_LIFE: Duration = Duration::from_secs(24 * 3600);

/// A refusal of the request itself.
pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::RequestInvalid, message)
}

/// Reads a body of at most `max` bytes, for as long as a body may take.
pub async fn read_body(body: Body, max: usize) -> Result<Bytes> {
    match tokio::time::timeout(BODY_TIME, Limited::new(body, max).collect()).await {
        Ok(Ok(body)) => Ok(body.to_bytes()),
        Ok(Err(_)) => Err(invalid(format!(
            "The body could not be read, or is longer than {max} bytes."
        ))),
        Err(_) => Err(invalid("The body did not arrive in time.")),
    }
}

/// The query of a request, checked against the names that the operation has.
#[derive(Debug, Default)]
pub struct Query(Vec<(String, String)>);

impl Query {
    /// Reads the query of an address. The members of `often` may be repeated.
    pub fn read(uri: &Uri, once: &[&str], often: &[&str]) -> Result<Self> {
        let pairs = axum::extract::Query::<Vec<(String, String)>>::try_from_uri(uri)
            .map_err(|_| invalid("The query is not valid."))?
            .0;
        if pairs.iter().any(|(n, v)| (n.clone() + v).contains('\0')) {
            return Err(zero());
        }
        for (i, (name, _)) in pairs.iter().enumerate() {
            if often.contains(&name.as_str()) {
                continue;
            }
            if !once.contains(&name.as_str()) {
                return Err(invalid(
                    "The query has a member that this operation does not have.",
                ));
            }
            if pairs[..i].iter().any(|(n, _)| n == name) {
                return Err(invalid(format!("The query has {name} more than once.")));
            }
        }
        Ok(Self(pairs))
    }

    /// The value of a member.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The value of a member as `T`.
    pub fn parse<T: FromStr>(&self, name: &str) -> Result<Option<T>> {
        self.get(name).map(|v| parsed(name, v)).transpose()
    }

    /// The word of a closed set, as JSON writes it.
    pub fn word<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        Ok(self.words(name)?.pop())
    }

    /// The words of a closed set, for a member that may stand more than once.
    pub fn words<T: DeserializeOwned>(&self, name: &str) -> Result<Vec<T>> {
        self.0
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| {
                serde_json::from_value(Value::from(v.as_str()))
                    .map_err(|_| invalid(format!("The value of {name} is not valid.")))
            })
            .collect()
    }

    /// The query as an audit event names it, without the members that only
    /// say which part of a list is wanted.
    #[must_use]
    pub fn filter(&self) -> Value {
        let mut filter = serde_json::Map::new();
        for (name, value) in &self.0 {
            if matches!(name.as_str(), "cursor" | "limit" | "order") {
                continue;
            }
            match filter.get_mut(name) {
                None => {
                    filter.insert(name.clone(), value.as_str().into());
                }
                Some(Value::Array(all)) => all.push(value.as_str().into()),
                Some(one) => *one = json!([one.take(), value]),
            }
        }
        Value::Object(filter)
    }
}

/// A zero character is in no text of a request. One of the two databases has
/// none in a text, and the other could not become it any more (DATA-01).
fn zero() -> Error {
    invalid("The request holds a character that cannot be stored.")
}

/// Whether a text in a body of JSON has one. It can only be written as an
/// escape there, and most bodies have none that looks like it.
fn has_zero(body: &[u8]) -> bool {
    fn is_in(value: &Value) -> bool {
        match value {
            Value::String(text) => text.contains('\0'),
            Value::Array(all) => all.iter().any(is_in),
            Value::Object(all) => all.iter().any(|(k, v)| k.contains('\0') || is_in(v)),
            _ => false,
        }
    }
    const ESCAPE: &[u8] = br"\u0000";
    body.windows(ESCAPE.len()).any(|part| part == ESCAPE)
        && serde_json::from_slice(body).is_ok_and(|value| is_in(&value))
}

fn parsed<T: FromStr>(name: &str, value: &str) -> Result<T> {
    // The value is not repeated: a sender could have put a secret there.
    value
        .parse()
        .map_err(|_| invalid(format!("The value of {name} is not valid.")))
}

/// Which part of a list a request asks for.
pub struct Paging<C> {
    /// What to ask the store. The limit is one more than the page, which
    /// tells whether there is a next one.
    pub page: Page<C>,
    limit: usize,
    bound: [u8; 32],
    now: Timestamp,
}

impl<C: Display> Paging<C> {
    /// The answer of a list from the rows of [`Self::page`].
    pub fn list<T, V>(
        &self,
        mut rows: Vec<T>,
        position: impl Fn(&T) -> C,
        view: impl Fn(T) -> V,
    ) -> List<V> {
        let more = rows.len() > self.limit;
        rows.truncate(self.limit);
        let next_cursor = rows.last().filter(|_| more).map(|last| {
            let text = format!("{}.{}", self.now.millis(), position(last));
            let mut bytes = cursor_tag(&self.bound, &text).to_vec();
            bytes.extend_from_slice(text.as_bytes());
            URL_SAFE_NO_PAD.encode(bytes)
        });
        List {
            items: rows.into_iter().map(view).collect(),
            next_cursor,
        }
    }
}

/// Ties a cursor to the list that it was given for. It is no secret: a
/// cursor says where to go on and gives no right.
fn cursor_tag(bound: &[u8; 32], text: &str) -> [u8; 16] {
    let digest = Sha256::new()
        .chain_update(bound)
        .chain_update(text)
        .finalize();
    let mut tag = [0; 16];
    tag.copy_from_slice(&digest[..16]);
    tag
}

impl Call {
    /// Who asks.
    pub fn who(&self) -> Result<&Admitted> {
        self.who
            .as_ref()
            .ok_or_else(|| Error::of(ErrorCode::AuthSessionExpired))
    }

    /// Where the request came from, for an event.
    pub fn origin(&self) -> Result<Origin> {
        let client = self.head.extensions.get::<Client>().ok_or_else(|| {
            Error::new(
                ErrorCode::InternalUnexpected,
                "A request came without the facts of its connection.",
            )
        })?;
        Ok(Origin {
            address: client.address,
            request_id: self.request_id,
        })
    }

    /// Decides the request by the rule of its operation, and after that by
    /// the origin of a browser's change.
    pub fn authorize(&self, app: &App, target: Target) -> Result<&Admitted> {
        self.authorize_as(app, self.operation.access, target)
    }

    /// As [`Self::authorize`], where the rule depends on the request.
    pub fn authorize_as(
        &self,
        app: &App,
        access: authz::Access,
        target: Target,
    ) -> Result<&Admitted> {
        let who = self.who()?;
        authz::authorize(&who.caller, access, target, app.clock.now())?;
        self.same_origin()?;
        Ok(who)
    }

    /// A change that a cookie authenticates has to come from a page of the
    /// Studio itself (SIGN-08). A token needs no origin, because no browser
    /// sends it by itself.
    fn same_origin(&self) -> Result<()> {
        if self.head.method.is_safe() || self.who()?.token.is_some() {
            return Ok(());
        }
        let mut origins = self.head.headers.get_all(header::ORIGIN).iter();
        match (origins.next(), origins.next()) {
            (Some(origin), None) if origin.as_bytes() == self.studio_origin.as_bytes() => Ok(()),
            _ => Err(Error::of(ErrorCode::AuthOriginRefused)),
        }
    }

    /// The query. A name that is in neither list, and a name of `once` that
    /// stands twice, are refused.
    pub fn query(&self, once: &[&str], often: &[&str]) -> Result<Query> {
        Query::read(&self.head.uri, once, often)
    }

    /// Which part of a list is asked for. The query has the members `cursor`
    /// and `limit`.
    pub fn paging<C: FromStr>(&self, app: &App, query: &Query) -> Result<Paging<C>> {
        let limit = query.parse::<u32>("limit")?.unwrap_or(DEFAULT_LIMIT);
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(invalid(format!("The limit is from 1 to {MAX_LIMIT}.")));
        }
        let now = app.clock.now();
        // A cursor is bound to the operation, the caller and the filter.
        let mut rest: Vec<_> = query
            .0
            .iter()
            .filter(|(n, _)| n != "cursor" && n != "limit")
            .collect();
        rest.sort();
        let bound = json!([self.operation.id, self.who()?.caller.user, rest]).to_string();
        let bound: [u8; 32] = Sha256::digest(bound).into();
        let refused = || invalid("The cursor does not belong to this list, or is too old.");
        let position = |cursor: &str| {
            let bytes = URL_SAFE_NO_PAD.decode(cursor).ok()?;
            let (tag, text) = bytes.split_at_checked(16)?;
            let text = std::str::from_utf8(text).ok()?;
            let (issued, position) = text.split_once('.')?;
            let issued = Timestamp::from_millis(issued.parse().ok()?);
            let good = tag == cursor_tag(&bound, text) && now < issued.plus(CURSOR_LIFE);
            position.parse().ok().filter(|_| good)
        };
        let after = query
            .get("cursor")
            .map(|cursor| position(cursor).ok_or_else(refused))
            .transpose()?;
        Ok(Paging {
            page: Page {
                after,
                limit: limit + 1,
            },
            limit: limit as usize,
            bound,
            now,
        })
    }

    /// A part of the path.
    pub fn part<T: FromStr>(&self, name: &str) -> Result<T> {
        parsed("the path", self.path.get(name).map_or("", String::as_str))
    }

    /// Reads a body in JSON. Call it after the checks that refuse without
    /// the body.
    pub async fn json<T: DeserializeOwned>(&self) -> Result<T> {
        let kind = self.head.headers.get(header::CONTENT_TYPE);
        let kind = kind.and_then(|v| v.to_str().ok()).unwrap_or("");
        let essence = kind.split(';').next().unwrap_or("").trim();
        if !essence.eq_ignore_ascii_case("application/json") {
            return Err(invalid("The body has to be application/json."));
        }
        let bytes = self.body.clone()?;
        if has_zero(&bytes) {
            return Err(zero());
        }
        // The text of the parser can repeat a value of the body, so only the
        // place is told.
        serde_json::from_slice(&bytes).map_err(|e| {
            invalid(format!(
                "The body does not fit this operation, at line {} column {}.",
                e.line(),
                e.column()
            ))
        })
    }

    /// Refuses a body, for an operation that takes none.
    pub async fn no_body(&self) -> Result<()> {
        if self.body.clone()?.is_empty() {
            Ok(())
        } else {
            Err(invalid("This operation takes no body."))
        }
    }

    /// The versions that the `If-Match` of an update names, and nothing where
    /// any version will do. See [`with_version`]. It refuses nothing itself:
    /// a field that fits no version is judged with the version, after every
    /// other check.
    pub fn if_match(&self) -> Option<Vec<i64>> {
        let fields = self.head.headers.get_all(header::IF_MATCH);
        let fields: Vec<_> = fields
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()))
            .collect();
        // Several fields are one list.
        (!fields.is_empty())
            .then(|| versions(&fields.join(",")))
            .flatten()
    }

    /// An event of this request. The actor is the caller, or nobody.
    #[must_use]
    pub fn event(&self, kind: AuditKind, outcome: Outcome) -> NewAuditEvent {
        let actor = self
            .who
            .as_ref()
            .map_or(Actor::ANONYMOUS, |who| Actor::user(who.caller.user));
        let client = self.head.extensions.get::<Client>();
        NewAuditEvent::new(kind, actor, outcome)
            .from_request(self.request_id, client.map(|c| c.address.to_string()))
    }

    /// The key of a create that may be repeated, with the digest of its body.
    pub fn repeat(&self, body: &impl Serialize) -> Result<Option<Repeat>> {
        let mut values = self.head.headers.get_all("idempotency-key").iter();
        let key = match (values.next(), values.next()) {
            (None, _) => return Ok(None),
            (Some(value), None) => value.to_str().unwrap_or(""),
            _ => return Err(invalid("Idempotency-Key stands more than once.")),
        };
        if !(1..=128).contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(invalid(
                "Idempotency-Key is 1 to 128 printable ASCII characters without a space.",
            ));
        }
        let body =
            serde_json::to_vec(body).map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
        Ok(Some(Repeat {
            key: key.to_owned(),
            digest: Sha256::digest(body)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        }))
    }
}

/// An answer with the tag of the version of what it shows.
#[must_use]
pub fn with_version(status: StatusCode, body: &Value, version: i64) -> Answer {
    let mut response: Response = (status, axum::Json(body)).into_response();
    if let Ok(tag) = HeaderValue::from_str(&format!("\"v{version}\"")) {
        response.headers_mut().insert(header::ETAG, tag);
    }
    Answer::Response(response)
}

/// Reads the value of an `If-Match`: nothing for `*`, else the versions whose
/// tags stand in the list. A weak tag never fits. A list that is not well
/// formed fits no version.
fn versions(field: &str) -> Option<Vec<i64>> {
    let blank = |c| matches!(c, ' ' | '\t');
    if field.trim_matches(blank) == "*" {
        return None;
    }
    let mut found = Vec::new();
    let mut rest = field.trim_start_matches(|c| blank(c) || c == ',');
    while !rest.is_empty() {
        let weak = rest.strip_prefix("W/");
        let Some((tag, after)) = weak
            .unwrap_or(rest)
            .strip_prefix('"')
            .and_then(|r| r.split_once('"'))
        else {
            return Some(Vec::new());
        };
        // Only the tag as it was given: `v01` is none of ours.
        let version = tag.strip_prefix('v').and_then(|v| v.parse::<i64>().ok());
        if let Some(version) = version.filter(|v| weak.is_none() && format!("v{v}") == tag) {
            found.push(version);
        }
        let after = after.trim_start_matches(blank);
        if !after.is_empty() && !after.starts_with(',') {
            return Some(Vec::new());
        }
        rest = after.trim_start_matches(|c| blank(c) || c == ',');
    }
    Some(found)
}

/// A create that the client may send again.
#[derive(Clone, Debug)]
pub struct Repeat {
    /// The key of the client.
    pub key: String,
    /// The digest of the body.
    pub digest: String,
}

/// The creates with a key that run now. Of two with one key, the second
/// waits for the answer of the first.
#[derive(Clone, Default)]
pub struct Running(Arc<Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>>);

impl Running {
    fn of(&self, name: String) -> Arc<tokio::sync::Mutex<()>> {
        let mut all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        all.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = all.get(&name).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::default();
        all.insert(name, Arc::downgrade(&lock));
        lock
    }
}

/// The answer that was kept, if this is a repeat of the same request.
fn replay(kept: Option<KeptAnswer>, repeat: &Repeat) -> Result<Option<Value>> {
    let Some(kept) = kept else { return Ok(None) };
    if kept.request_digest != repeat.digest {
        return Err(Error::of(ErrorCode::RequestIdempotencyConflict));
    }
    match kept.answer.get("error") {
        None => Ok(Some(kept.answer)),
        Some(error) => {
            let error: ErrorObject = serde_json::from_value(error.clone())
                .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?;
            Err(error.into())
        }
    }
}

/// Runs a create once for its key, and answers a repeat with what was
/// answered first (API-03).
///
/// `act` gives the answer and what is kept of it, which is the answer without
/// its secrets. `None` says that the act kept the answer itself.
pub async fn once(
    app: &App,
    call: &Call,
    repeat: Option<Repeat>,
    act: impl Future<Output = Result<(Value, Option<Value>)>>,
) -> Result<Value> {
    let Some(repeat) = repeat else {
        return Ok(act.await?.0);
    };
    let principal = call.who()?.caller.user;
    let operation = call.operation.id;
    let lock = app
        .running
        .of(format!("{principal} {operation} {}", repeat.key));
    let _first = lock.lock().await;
    let now = app.clock.now();
    let kept = app
        .store
        .kept_answer(principal, operation.to_owned(), repeat.key.clone(), now)
        .await?;
    if let Some(answer) = replay(kept, &repeat)? {
        return Ok(answer);
    }
    let result = act.await;
    let answer = match &result {
        Ok((_, kept)) => kept.clone(),
        // A refusal that decided stands. A failure of the Studio or of what
        // it needs is no answer to keep: the repeat is there for it.
        Err(e) if e.http_status() < 500 => Some(json!({ "error": ErrorObject::from(e) })),
        Err(_) => None,
    };
    if let Some(answer) = answer {
        let kept = KeptAnswer {
            principal,
            operation: operation.to_owned(),
            key: repeat.key,
            request_digest: repeat.digest,
            answer,
            expires_at: now.plus(KEEP),
        };
        if let Err(e) = app.store.keep_answer(kept, now).await {
            // What was done is done, and the answer is true.
            let request_id = crate::telemetry::logged(call.request_id);
            tracing::error!(request_id, "an answer could not be kept: {e}");
        }
    }
    Ok(result?.0)
}
