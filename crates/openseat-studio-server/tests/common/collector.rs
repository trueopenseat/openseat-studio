//! A small stand-in for a collector: it takes OTLP over HTTP or gRPC, keeps
//! what comes, and reads as much of it as the tests ask for.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// What the collector does with a request.
#[derive(Clone, Copy, PartialEq)]
pub enum Mood {
    Takes,
    Refuses,
    /// It never answers.
    Hangs,
    /// It answers, and says that it took nothing of what came.
    Rejects,
    /// It takes everything, and needs four seconds for each answer.
    Slow,
    /// What connects now is read and never answered, whatever comes later.
    Silent,
}

pub struct Collector {
    pub address: SocketAddr,
    connections: Arc<AtomicUsize>,
    mood: Arc<Mutex<Mood>>,
    /// The kind of each request and its message.
    taken: Arc<Mutex<Vec<(&'static str, Bytes)>>>,
    /// The path of each request with its query.
    paths: Arc<Mutex<BTreeSet<String>>>,
}

/// One span as it was sent.
#[derive(Clone, Debug)]
pub struct Span {
    pub trace: Vec<u8>,
    pub id: Vec<u8>,
    pub parent: Vec<u8>,
    pub name: String,
    pub kind: u64,
    pub events: usize,
    pub attributes: BTreeMap<String, String>,
}

/// One point of a metric. A histogram gives its count.
#[derive(Clone, Debug, PartialEq)]
pub struct Point {
    pub attributes: BTreeMap<String, String>,
    pub value: f64,
}

/// One line of the log.
#[derive(Clone, Debug)]
pub struct Line {
    pub trace: Vec<u8>,
    pub body: String,
    pub attributes: BTreeMap<String, String>,
}

impl Collector {
    /// Starts one that speaks `grpc` or `http`.
    pub async fn start(protocol: &str, mood: Mood) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let collector = Self {
            address: listener.local_addr().unwrap(),
            connections: Arc::default(),
            mood: Arc::new(Mutex::new(mood)),
            taken: Arc::default(),
            paths: Arc::default(),
        };
        let grpc = protocol == "grpc";
        let (connections, taken) = (collector.connections.clone(), collector.taken.clone());
        let (mood, paths) = (collector.mood.clone(), collector.paths.clone());
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                connections.fetch_add(1, Ordering::SeqCst);
                if *mood.lock().unwrap() == Mood::Silent {
                    let mut nowhere = tokio::io::sink();
                    tokio::spawn(async move { tokio::io::copy(&mut stream, &mut nowhere).await });
                    continue;
                }
                let (taken, mood, paths) = (taken.clone(), mood.clone(), paths.clone());
                let service = service_fn(move |request: http::Request<Incoming>| {
                    paths.lock().unwrap().insert(request.uri().to_string());
                    let (taken, mood) = (taken.clone(), *mood.lock().unwrap());
                    async move { Ok::<_, Infallible>(answer(request, &taken, mood, grpc).await) }
                });
                let stream = TokioIo::new(stream);
                if grpc {
                    let server = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                    tokio::spawn(async move { server.serve_connection(stream, service).await });
                } else {
                    let server = hyper::server::conn::http1::Builder::new();
                    tokio::spawn(async move { server.serve_connection(stream, service).await });
                }
            }
        });
        collector
    }

    pub fn endpoint(&self) -> String {
        format!("http://{}", self.address)
    }

    pub fn set(&self, mood: Mood) {
        *self.mood.lock().unwrap() = mood;
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Where the requests went.
    pub fn paths(&self) -> BTreeSet<String> {
        self.paths.lock().unwrap().clone()
    }

    /// Everything that came, as it came.
    pub fn everything(&self) -> Vec<u8> {
        let taken = self.taken.lock().unwrap();
        taken.iter().flat_map(|(_, m)| m.to_vec()).collect()
    }

    fn of(&self, kind: &str) -> Vec<Message> {
        let taken = self.taken.lock().unwrap();
        let of = taken.iter().filter(|(k, _)| *k == kind);
        of.map(|(_, bytes)| Message::read(bytes)).collect()
    }

    /// The groups of a kind: what is inside each scope, and its schema.
    fn scopes(&self, kind: &str) -> Vec<Message> {
        let requests = self.of(kind);
        let resources = requests.iter().flat_map(|r| r.all(1));
        resources.flat_map(|r| r.all(2)).collect()
    }

    /// The schema URL that stands beside everything of every kind.
    pub fn schemas(&self) -> Vec<String> {
        let kinds = ["traces", "metrics", "logs"];
        let requests = kinds.iter().flat_map(|kind| self.of(kind));
        let resources = requests.flat_map(|r| r.all(1));
        resources.map(|r| r.text(3)).collect()
    }

    pub fn spans(&self) -> Vec<Span> {
        let scopes = self.scopes("traces");
        let spans = scopes.iter().flat_map(|s| s.all(2));
        spans
            .map(|s| Span {
                trace: s.bytes(1),
                id: s.bytes(2),
                parent: s.bytes(4),
                name: s.text(5),
                kind: s.number(6),
                events: s.all(11).len(),
                attributes: s.attributes(9),
            })
            .collect()
    }

    pub fn lines(&self) -> Vec<Line> {
        let scopes = self.scopes("logs");
        let lines = scopes.iter().flat_map(|s| s.all(2));
        lines
            .map(|l| Line {
                trace: l.bytes(9),
                body: l.all(5).first().map(Message::any).unwrap_or_default(),
                attributes: l.attributes(6),
            })
            .collect()
    }

    /// How the sums and histograms of all messages are to be read.
    pub fn temporalities(&self) -> Vec<u64> {
        let scopes = self.scopes("metrics");
        let metrics = scopes.iter().flat_map(|s| s.all(2));
        let kinds = metrics.flat_map(|m| [m.all(7), m.all(9)].concat());
        kinds.map(|kind| kind.number(2)).collect()
    }

    /// The points of the last message with metrics, by the name of the metric.
    pub fn metrics(&self) -> BTreeMap<String, Vec<Point>> {
        let last = self.of("metrics").pop();
        let mut found = BTreeMap::new();
        let resources = last.iter().flat_map(|r| r.all(1));
        for metric in resources.flat_map(|r| r.all(2)).flat_map(|s| s.all(2)) {
            let mut points = Vec::new();
            for point in [5, 7].iter().flat_map(|kind| metric.all(*kind)) {
                points.extend(point.all(1).iter().map(|p| Point {
                    attributes: p.attributes(7),
                    value: p.value(),
                }));
            }
            for histogram in metric.all(9) {
                points.extend(histogram.all(1).iter().map(|p| Point {
                    attributes: p.attributes(9),
                    value: f64::from(u32::try_from(p.number(4)).unwrap()),
                }));
            }
            found.insert(metric.text(1), points);
        }
        found
    }
}

async fn answer(
    request: http::Request<Incoming>,
    taken: &Mutex<Vec<(&'static str, Bytes)>>,
    mood: Mood,
    grpc: bool,
) -> http::Response<http_body_util::combinators::UnsyncBoxBody<Bytes, Infallible>> {
    let kind = match request.uri().path() {
        path if path.ends_with("/v1/traces") => "traces",
        path if path.ends_with("/v1/metrics") => "metrics",
        path if path.ends_with("/v1/logs") => "logs",
        path if path.ends_with("TraceService/Export") => "traces",
        path if path.ends_with("MetricsService/Export") => "metrics",
        path if path.ends_with("LogsService/Export") => "logs",
        path => panic!("the collector has no {path}"),
    };
    let body = request.into_body().collect().await.unwrap().to_bytes();
    if mood == Mood::Hangs {
        std::future::pending::<()>().await;
    }
    if mood == Mood::Slow {
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    }
    if mood != Mood::Refuses {
        // Five bytes stand before a message of gRPC.
        let message = if grpc { body.slice(5..) } else { body };
        taken.lock().unwrap().push((kind, message));
    }
    // Five were rejected, and why.
    let told: &[u8] = match mood {
        Mood::Rejects => b"\x0a\x10\x08\x05\x12\x0call rejected",
        _ => b"",
    };
    let mut response = http::Response::builder();
    if grpc {
        let mut trailers = http::HeaderMap::new();
        let status = if mood == Mood::Refuses { "16" } else { "0" };
        trailers.insert("grpc-status", status.parse().unwrap());
        let length = u8::try_from(told.len()).unwrap();
        let body = Full::new(Bytes::from([&[0, 0, 0, 0, length], told].concat()));
        let body = body.with_trailers(async move { Some(Ok(trailers)) });
        response = response.header("content-type", "application/grpc");
        return response.body(body.boxed_unsync()).unwrap();
    }
    if mood == Mood::Refuses {
        response = response.status(401);
    }
    let response = response.header("content-type", "application/x-protobuf");
    let body = Full::new(Bytes::copy_from_slice(told));
    response.body(body.boxed_unsync()).unwrap()
}

/// A message of Protocol Buffers: its fields in their order.
#[derive(Clone)]
struct Message(Vec<(u64, Field)>);

#[derive(Clone)]
enum Field {
    Number(u64),
    Double(u64),
    Bytes(Vec<u8>),
}

impl Message {
    fn read(mut bytes: &[u8]) -> Self {
        fn number(bytes: &mut &[u8]) -> u64 {
            let (mut value, mut shift) = (0, 0);
            loop {
                let byte = bytes[0];
                *bytes = &bytes[1..];
                value |= u64::from(byte & 0x7f) << shift;
                if byte < 0x80 {
                    return value;
                }
                shift += 7;
            }
        }
        let mut fields = Vec::new();
        while !bytes.is_empty() {
            let tag = number(&mut bytes);
            let mut take = |length: usize| {
                let (taken, rest) = bytes.split_at(length);
                bytes = rest;
                taken.to_vec()
            };
            let field = match tag & 7 {
                0 => Field::Number(number(&mut bytes)),
                1 => Field::Double(u64::from_le_bytes(take(8).try_into().unwrap())),
                5 => Field::Number(u32::from_le_bytes(take(4).try_into().unwrap()).into()),
                2 => {
                    let length = number(&mut bytes);
                    let (taken, rest) = bytes.split_at(usize::try_from(length).unwrap());
                    bytes = rest;
                    Field::Bytes(taken.to_vec())
                }
                kind => panic!("no field has the kind {kind}"),
            };
            fields.push((tag >> 3, field));
        }
        Self(fields)
    }

    fn all(&self, wanted: u64) -> Vec<Self> {
        let of = self.0.iter().filter(|(number, _)| *number == wanted);
        of.filter_map(|(_, field)| match field {
            Field::Bytes(bytes) => Some(Self::read(bytes)),
            _ => None,
        })
        .collect()
    }

    fn bytes(&self, wanted: u64) -> Vec<u8> {
        let mut of = self.0.iter().filter(|(number, _)| *number == wanted);
        match of.next() {
            Some((_, Field::Bytes(bytes))) => bytes.clone(),
            _ => Vec::new(),
        }
    }

    fn text(&self, wanted: u64) -> String {
        String::from_utf8(self.bytes(wanted)).unwrap()
    }

    fn number(&self, wanted: u64) -> u64 {
        let mut of = self.0.iter().filter(|(number, _)| *number == wanted);
        match of.next() {
            Some((_, Field::Number(n) | Field::Double(n))) => *n,
            _ => 0,
        }
    }

    /// The value of a point: a double or a whole number.
    fn value(&self) -> f64 {
        let whole = || i32::try_from(self.number(6).cast_signed()).unwrap().into();
        match self.0.iter().any(|(number, _)| *number == 4) {
            true => f64::from_bits(self.number(4)),
            false => whole(),
        }
    }

    /// An `AnyValue` as text.
    fn any(&self) -> String {
        match self.0.first() {
            Some((_, Field::Bytes(bytes))) => String::from_utf8_lossy(bytes).into_owned(),
            Some((_, Field::Number(number) | Field::Double(number))) => number.to_string(),
            None => String::new(),
        }
    }

    fn attributes(&self, wanted: u64) -> BTreeMap<String, String> {
        let pairs = self.all(wanted);
        let value = |pair: &Self| pair.all(2).first().map(Self::any).unwrap_or_default();
        pairs.iter().map(|p| (p.text(1), value(p))).collect()
    }
}
