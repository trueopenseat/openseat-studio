//! HTTP/1.1 as far as the agent speaks it: the probes that it sends to the
//! product, and the bridge that puts the secret of the generation into the
//! requests of a stream (AGNT-04).
//!
//! The bridge reads both directions strictly. A message whose end two
//! programs could see in different places ends the stream, so that no
//! request passes beside the rewriting.

use bytes::{Buf, BytesMut};
use openseat_studio_types::launcher::{Bridge, Inject};
use openseat_studio_types::secret::Secret;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

const MAX_HEAD: usize = 64 * 1024;
const MAX_HEADERS: usize = 256;
/// The longest line with the size of a chunk, and the longest trailer line.
const MAX_LINE: usize = 8 * 1024;
/// The most answers that may be outstanding on one connection.
const PIPELINE: usize = 64;

fn bad(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn cut_short() -> io::Error {
    io::ErrorKind::UnexpectedEof.into()
}

/// The secret of a generation and how the product wants it.
pub struct Injection {
    secret: Secret,
    inject: Inject,
    cookie_name: String,
}

impl Injection {
    /// The rule of a plan with the secret that the agent made for it.
    pub fn new(bridge: &Bridge, secret: Secret) -> io::Result<Self> {
        let cookie_name = bridge.cookie_name.clone().unwrap_or_default();
        if bridge.inject == Inject::Cookie && !is_token(&cookie_name) {
            return Err(bad("the bridge names no usable cookie"));
        }
        Ok(Self {
            secret,
            inject: bridge.inject,
            cookie_name,
        })
    }

    /// Removes what a request brought in the place of the secret, and adds
    /// the secret.
    fn apply(&self, headers: &mut Vec<Header>) {
        match self.inject {
            Inject::AuthorizationToken => {
                headers.retain(|h| !h.is("authorization"));
                let value = format!("token {}", self.secret.expose());
                headers.push(Header::new("Authorization", value));
            }
            Inject::Cookie => {
                let mut cookies: Vec<Vec<u8>> = headers
                    .iter()
                    .filter(|h| h.is("cookie"))
                    .flat_map(|h| h.value.split(|b| *b == b';'))
                    .map(|pair| pair.trim_ascii().to_vec())
                    .filter(|pair| !pair.is_empty() && !self.names(pair))
                    .collect();
                cookies.push(format!("{}={}", self.cookie_name, self.secret.expose()).into_bytes());
                headers.retain(|h| !h.is("cookie"));
                headers.push(Header {
                    name: "Cookie".into(),
                    value: cookies.join(b"; ".as_slice()),
                });
            }
        }
    }

    fn names(&self, pair: &[u8]) -> bool {
        let name = pair.split(|b| *b == b'=').next().unwrap_or_default();
        name.trim_ascii() == self.cookie_name.as_bytes()
    }

    /// Whether an answer would show the secret to the browser.
    fn is_in(&self, value: &[u8]) -> bool {
        let secret = self.secret.expose().as_bytes();
        value.windows(secret.len()).any(|w| w == secret)
    }
}

/// Whether a text can be the name of a header or a cookie.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

struct Header {
    name: String,
    value: Vec<u8>,
}

impl Header {
    fn new(name: &str, value: String) -> Self {
        Self {
            name: name.into(),
            value: value.into_bytes(),
        }
    }

    fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }
}

/// The head of a message.
struct Head {
    /// The first line without its end.
    line: Vec<u8>,
    /// 0 for HTTP/1.0 and 1 for HTTP/1.1.
    version: u8,
    headers: Vec<Header>,
}

impl Head {
    fn write_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.line);
        out.extend_from_slice(b"\r\n");
        for header in &self.headers {
            out.extend_from_slice(header.name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(&header.value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
    }

    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
        self.headers
            .iter()
            .filter(move |h| h.is(name))
            .map(|h| h.value.as_slice())
    }

    /// The length that the headers state. `None` is a message without one.
    fn framing(&self) -> io::Result<Option<Body>> {
        let mut encodings = self.values("transfer-encoding");
        let mut lengths = self.values("content-length");
        match (encodings.next(), lengths.next()) {
            (None, None) => Ok(None),
            (Some(encoding), None) => {
                let chunked = encoding.trim_ascii().eq_ignore_ascii_case(b"chunked");
                if chunked && encodings.next().is_none() && self.version == 1 {
                    Ok(Some(Body::Chunked))
                } else {
                    Err(bad("a transfer encoding other than chunked"))
                }
            }
            (None, Some(length)) => {
                let digits = !length.is_empty() && length.iter().all(u8::is_ascii_digit);
                let length = std::str::from_utf8(length)
                    .ok()
                    .and_then(|t| t.parse().ok());
                match length {
                    Some(length) if digits && lengths.next().is_none() => {
                        Ok(Some(Body::Length(length)))
                    }
                    _ => Err(bad("a content length that is not one number")),
                }
            }
            (Some(_), Some(_)) => Err(bad("both a transfer encoding and a content length")),
        }
    }
}

/// Where the body of a message ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Body {
    Length(u64),
    Chunked,
    /// With the connection. Only an answer has this form.
    UntilClose,
}

/// Bytes that were read and not used yet.
struct Reader<R> {
    io: R,
    buffer: BytesMut,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    fn new(io: R) -> Self {
        Self {
            io,
            buffer: BytesMut::with_capacity(16 * 1024),
        }
    }

    /// Reads more. False is the end of the stream.
    async fn fill(&mut self) -> io::Result<bool> {
        self.buffer.reserve(8 * 1024);
        Ok(self.io.read_buf(&mut self.buffer).await? > 0)
    }

    /// The next head of a request or an answer. `None` where the stream ends
    /// before it begins.
    async fn head<const REQUEST: bool>(&mut self) -> io::Result<Option<(Head, u16)>> {
        loop {
            if let Some(found) = parse_head::<REQUEST>(&mut self.buffer)? {
                return Ok(Some(found));
            }
            if self.buffer.len() > MAX_HEAD {
                return Err(bad("the head of a message is too long"));
            }
            if !self.fill().await? {
                return if self.buffer.is_empty() {
                    Ok(None)
                } else {
                    Err(cut_short())
                };
            }
        }
    }

    /// Hands on exactly so many bytes.
    async fn copy<W: AsyncWrite + Unpin>(&mut self, mut n: u64, to: &mut W) -> io::Result<()> {
        while n > 0 {
            if self.buffer.is_empty() && !self.fill().await? {
                return Err(cut_short());
            }
            let part = usize::try_from(n)
                .unwrap_or(usize::MAX)
                .min(self.buffer.len());
            to.write_all(&self.buffer[..part]).await?;
            self.buffer.advance(part);
            n -= part as u64;
        }
        Ok(())
    }

    /// The next line with its end, still in the buffer.
    async fn line(&mut self) -> io::Result<usize> {
        loop {
            if let Some(at) = self.buffer.iter().position(|b| *b == b'\n') {
                let whole = at > 0 && self.buffer[at - 1] == b'\r';
                return if whole {
                    Ok(at + 1)
                } else {
                    Err(bad("a line without its carriage return"))
                };
            }
            if self.buffer.len() > MAX_LINE {
                return Err(bad("a line of a chunked body is too long"));
            }
            if !self.fill().await? {
                return Err(cut_short());
            }
        }
    }

    async fn copy_body<W: AsyncWrite + Unpin>(&mut self, body: Body, to: &mut W) -> io::Result<()> {
        match body {
            Body::Length(n) => self.copy(n, to).await,
            Body::Chunked => {
                loop {
                    let end = self.line().await?;
                    let size = chunk_size(&self.buffer[..end - 2])?;
                    self.copy(end as u64, to).await?;
                    if size == 0 {
                        break;
                    }
                    self.copy(size, to).await?;
                    if self.line().await? != 2 {
                        return Err(bad("a chunk that is longer than its size"));
                    }
                    self.copy(2, to).await?;
                }
                // The trailer, which ends with an empty line.
                loop {
                    let end = self.line().await?;
                    self.copy(end as u64, to).await?;
                    if end == 2 {
                        return Ok(());
                    }
                }
            }
            Body::UntilClose => self.copy_rest(to).await,
        }
    }

    /// Reads a body into memory, without the framing of its chunks.
    async fn read_body(&mut self, body: Body, max: usize) -> io::Result<Vec<u8>> {
        let too_long = || bad("the answer to a probe is too long");
        let mut into = Vec::new();
        loop {
            let size = match body {
                Body::Length(n) => n,
                Body::Chunked => {
                    let end = self.line().await?;
                    let size = chunk_size(&self.buffer[..end - 2])?;
                    self.buffer.advance(end);
                    size
                }
                Body::UntilClose => {
                    while self.buffer.len() <= max && self.fill().await? {}
                    self.buffer.len() as u64
                }
            };
            if size > (max - into.len()) as u64 {
                return Err(too_long());
            }
            self.copy(size, &mut into).await?;
            if body != Body::Chunked || size == 0 {
                return Ok(into);
            }
            if self.line().await? != 2 {
                return Err(bad("a chunk that is longer than its size"));
            }
            self.buffer.advance(2);
        }
    }

    /// Hands on everything until the stream ends.
    async fn copy_rest<W: AsyncWrite + Unpin>(&mut self, to: &mut W) -> io::Result<()> {
        loop {
            if !self.buffer.is_empty() {
                to.write_all(&self.buffer).await?;
                self.buffer.clear();
            } else if !self.fill().await? {
                return Ok(());
            }
            to.flush().await?;
        }
    }
}

fn chunk_size(line: &[u8]) -> io::Result<u64> {
    let digits = line.split(|b| *b == b';').next().unwrap_or_default();
    let digits = digits.trim_ascii_end();
    let good = !digits.is_empty() && digits.len() <= 15 && digits.iter().all(u8::is_ascii_hexdigit);
    std::str::from_utf8(digits)
        .ok()
        .filter(|_| good)
        .and_then(|t| u64::from_str_radix(t, 16).ok())
        .ok_or_else(|| bad("a chunk without a size"))
}

/// Takes a whole head from the buffer, with the status of an answer.
fn parse_head<const REQUEST: bool>(buffer: &mut BytesMut) -> io::Result<Option<(Head, u16)>> {
    let mut storage = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let unreadable = |_| bad("the head of a message cannot be read");
    let (used, version, status, fields) = if REQUEST {
        let mut request = httparse::Request::new(&mut storage);
        let httparse::Status::Complete(used) = request.parse(buffer).map_err(unreadable)? else {
            return Ok(None);
        };
        (used, request.version, 0, request.headers)
    } else {
        let mut answer = httparse::Response::new(&mut storage);
        let httparse::Status::Complete(used) = answer.parse(buffer).map_err(unreadable)? else {
            return Ok(None);
        };
        (
            used,
            answer.version,
            answer.code.unwrap_or_default(),
            answer.headers,
        )
    };
    let headers = fields
        .iter()
        .map(|f| Header {
            name: f.name.to_owned(),
            value: f.value.to_vec(),
        })
        .collect();
    let start = buffer
        .iter()
        .position(|b| !b"\r\n".contains(b))
        .unwrap_or(0);
    let line = buffer[start..used]
        .split(|b| b"\r\n".contains(b))
        .next()
        .unwrap_or_default()
        .to_vec();
    buffer.advance(used);
    let version = version.unwrap_or_default();
    Ok(Some((
        Head {
            line,
            version,
            headers,
        },
        status,
    )))
}

/// What the way back has to know about a request.
struct Asked {
    /// An answer to `HEAD` has no body.
    head: bool,
    /// Told whether the product took the upgrade, where one was asked for.
    upgrade: Option<oneshot::Sender<bool>>,
}

/// Joins a stream of the server and a connection to the product, and puts
/// the secret into every request. It ends when both directions have ended.
pub async fn bridge<A, B>(browser: A, product: B, injection: &Injection) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (from_browser, to_browser) = tokio::io::split(browser);
    let (from_product, to_product) = tokio::io::split(product);
    let (asked, answers) = mpsc::channel(PIPELINE);
    tokio::try_join!(
        requests(Reader::new(from_browser), to_product, asked, injection),
        answered(Reader::new(from_product), to_browser, answers, injection),
    )?;
    Ok(())
}

async fn requests<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut from: Reader<R>,
    mut to: W,
    asked: mpsc::Sender<Asked>,
    injection: &Injection,
) -> io::Result<()> {
    while let Some((mut head, _)) = from.head::<true>().await? {
        // A request without a length has no body.
        let body = head.framing()?.unwrap_or(Body::Length(0));
        let method = head.line.split(|b| *b == b' ').next().unwrap_or_default();
        if method == b"CONNECT" {
            return Err(bad("a request for a tunnel"));
        }
        let is_head = method == b"HEAD";
        let upgrades = head.values("upgrade").next().is_some();
        let (upgrade, taken) = upgrades.then(oneshot::channel).unzip();
        let ahead = Asked {
            head: is_head,
            upgrade,
        };
        // Where the answers have ended, so has the product.
        asked.send(ahead).await.map_err(|_| cut_short())?;
        injection.apply(&mut head.headers);
        let mut bytes = Vec::new();
        head.write_into(&mut bytes);
        to.write_all(&bytes).await?;
        from.copy_body(body, &mut to).await?;
        to.flush().await?;
        if let Some(taken) = taken
            && taken.await.unwrap_or(false)
        {
            from.copy_rest(&mut to).await?;
            break;
        }
    }
    to.shutdown().await
}

async fn answered<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut from: Reader<R>,
    mut to: W,
    mut asked: mpsc::Receiver<Asked>,
    injection: &Injection,
) -> io::Result<()> {
    let mut request: Option<Asked> = None;
    while let Some((mut head, status)) = from.head::<false>().await? {
        if request.is_none() {
            request = Some(
                asked
                    .try_recv()
                    .map_err(|_| bad("an answer to no request"))?,
            );
        }
        head.headers
            .retain(|h| !(h.is("set-cookie") && injection.is_in(&h.value)));
        let interim = matches!(status, 100..=199);
        let bodyless =
            interim || matches!(status, 204 | 304) || request.as_ref().is_some_and(|r| r.head);
        let body = if bodyless {
            Body::Length(0)
        } else {
            head.framing()?.unwrap_or(Body::UntilClose)
        };
        let mut bytes = Vec::new();
        head.write_into(&mut bytes);
        to.write_all(&bytes).await?;
        if status == 101 {
            let upgrade = request.take().and_then(|r| r.upgrade);
            let upgrade = upgrade.ok_or_else(|| bad("an upgrade that nobody asked for"))?;
            let _ = upgrade.send(true);
            to.flush().await?;
            from.copy_rest(&mut to).await?;
            return to.shutdown().await;
        }
        from.copy_body(body, &mut to).await?;
        to.flush().await?;
        if body == Body::UntilClose {
            break;
        }
        if !interim && let Some(upgrade) = request.take().and_then(|r| r.upgrade) {
            let _ = upgrade.send(false);
        }
    }
    to.shutdown().await
}

/// Asks the product for a path and gives the status and at most `max` bytes
/// of the body. The caller bounds the time.
pub async fn get<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    host: &str,
    path: &str,
    injection: Option<&Injection>,
    max: usize,
) -> io::Result<(u16, Vec<u8>)> {
    if !path.starts_with('/') || path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(bad("the path of a probe is not usable"));
    }
    let mut head = Head {
        line: format!("GET {path} HTTP/1.1").into_bytes(),
        version: 1,
        headers: vec![
            Header::new("Host", host.to_owned()),
            Header::new("Connection", "close".to_owned()),
        ],
    };
    if let Some(injection) = injection {
        injection.apply(&mut head.headers);
    }
    let mut bytes = Vec::new();
    head.write_into(&mut bytes);
    io.write_all(&bytes).await?;
    io.flush().await?;
    let mut from = Reader::new(io);
    let (answer, status) = loop {
        let (answer, status) = from.head::<false>().await?.ok_or_else(cut_short)?;
        if status >= 200 {
            break (answer, status);
        }
    };
    let mut body = Vec::new();
    if max > 0 && status != 204 && status != 304 {
        let framing = answer.framing()?.unwrap_or(Body::UntilClose);
        body = from.read_body(framing, max).await?;
    }
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    const SECRET: &str = "5ecret";

    fn injection(inject: Inject) -> Injection {
        let bridge = Bridge {
            secret_file: "/x".into(),
            inject,
            cookie_name: (inject == Inject::Cookie).then(|| "secret".into()),
        };
        Injection::new(&bridge, Secret::new(SECRET)).unwrap()
    }

    /// Sends the bytes of a browser and of a product through a bridge, and
    /// gives what each of them received.
    async fn cross(inject: Inject, browser: &str, product: &str) -> (String, String, bool) {
        let (mut a, near) = duplex(1 << 16);
        let (mut b, far) = duplex(1 << 16);
        let rule = injection(inject);
        let bridge = async { bridge(near, far, &rule).await.is_ok() };
        let browser = async {
            a.write_all(browser.as_bytes()).await.unwrap();
            a.shutdown().await.unwrap();
            let mut got = String::new();
            a.read_to_string(&mut got).await.unwrap();
            got
        };
        let product = async {
            let mut got = Vec::new();
            // The product answers after it has seen what the browser sent,
            // and after a `|` it waits for more.
            let mut part = [0; 4096];
            for answer in product.split('|') {
                while let Ok(Ok(n)) =
                    tokio::time::timeout(std::time::Duration::from_millis(50), b.read(&mut part))
                        .await
                    && n > 0
                {
                    got.extend_from_slice(&part[..n]);
                }
                let _ = b.write_all(answer.as_bytes()).await;
            }
            let _ = b.shutdown().await;
            let _ = b.read_to_end(&mut got).await;
            String::from_utf8(got).unwrap()
        };
        let (good, got, seen) = tokio::join!(bridge, browser, product);
        (seen, got, good)
    }

    #[tokio::test]
    async fn every_request_of_a_connection_gets_the_secret() {
        let (seen, got, good) = cross(
            Inject::AuthorizationToken,
            "POST /a HTTP/1.1\r\nHost: h\r\nAUTHORIZATION: Bearer x\r\nTransfer-Encoding: chunked\r\n\r\n\
             3;e=1\r\nabc\r\n0\r\nT: 1\r\n\r\n\
             GET /b HTTP/1.1\r\nHost: h\r\nOrigin: https://h\r\nAuthorization: token stolen\r\n\r\n",
            "HTTP/1.1 100 Continue\r\n\r\n\
             HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: a=1\r\nSet-Cookie: t=5ecret; Path=/\r\n\r\nok\
             HTTP/1.1 200 OK\r\n\r\nuntil the end",
        )
        .await;
        assert!(good);
        assert_eq!(
            seen,
            "POST /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nAuthorization: token 5ecret\r\n\r\n\
             3;e=1\r\nabc\r\n0\r\nT: 1\r\n\r\n\
             GET /b HTTP/1.1\r\nHost: h\r\nOrigin: https://h\r\nAuthorization: token 5ecret\r\n\r\n"
        );
        assert_eq!(
            got,
            "HTTP/1.1 100 Continue\r\n\r\n\
             HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: a=1\r\n\r\nok\
             HTTP/1.1 200 OK\r\n\r\nuntil the end"
        );
    }

    #[tokio::test]
    async fn a_cookie_is_replaced_and_the_others_stay() {
        let (seen, _, good) = cross(
            Inject::Cookie,
            "GET / HTTP/1.1\r\nHost: h\r\nCookie: a=1; secret=mine; b=2\r\ncookie: secret=other\r\n\r\n",
            "HTTP/1.1 204 No Content\r\n\r\n",
        )
        .await;
        assert!(good);
        assert_eq!(
            seen,
            "GET / HTTP/1.1\r\nHost: h\r\nCookie: a=1; b=2; secret=5ecret\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn after_an_upgrade_the_stream_is_raw() {
        let ask =
            "GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        let raw = "GET / HTTP/1.1\r\n\r\n";
        let yes = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\u{1}raw";
        let (seen, got, good) =
            cross(Inject::AuthorizationToken, &format!("{ask}{raw}"), yes).await;
        assert!(good);
        assert!(seen.ends_with(&format!("Authorization: token 5ecret\r\n\r\n{raw}")));
        assert_eq!(got, yes);

        // Where the product says no, the next bytes are a request again.
        let no = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n|\
                  HTTP/1.1 204 No Content\r\n\r\n";
        let next = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
        let (seen, got, good) =
            cross(Inject::AuthorizationToken, &format!("{ask}{next}"), no).await;
        assert!(good);
        assert_eq!(seen.matches("token 5ecret").count(), 2);
        assert_eq!(got, no.replace('|', ""));
    }

    #[tokio::test]
    async fn nothing_of_a_request_that_can_be_read_in_two_ways_passes() {
        for request in [
            "POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
            "POST / HTTP/1.1\r\nContent-Length: +3\r\n\r\nabc",
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "GET / HTTP/1.1\r\nA : b\r\n\r\n",
            "GET / HTTP/1.1\r\nA: b\r\n folded\r\n\r\n",
            "CONNECT h:1 HTTP/1.1\r\n\r\n",
            "nonsense\r\n\r\n",
        ] {
            let (seen, _, good) = cross(Inject::AuthorizationToken, request, "").await;
            assert!(!good, "{request:?}");
            assert_eq!(seen, "", "{request:?}");
        }
    }

    #[tokio::test]
    async fn a_probe_reads_a_status_and_a_body() {
        for (answer, expected) in [
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]xx",
                Some((200, "[]")),
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n[\r\n1\r\n]\r\n0\r\n\r\n",
                Some((200, "[]")),
            ),
            ("HTTP/1.0 302 Found\r\n\r\nbye", Some((302, "bye"))),
            ("HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n[]", None),
            ("not http\r\n\r\n", None),
            ("", None),
        ] {
            let (near, mut far) = duplex(4096);
            far.write_all(answer.as_bytes()).await.unwrap();
            let product = async {
                let mut seen = Reader::new(&mut far);
                let (head, _) = seen.head::<true>().await.unwrap().unwrap();
                let _ = far.shutdown().await;
                head.values("authorization").next().unwrap().to_vec()
            };
            let rule = injection(Inject::AuthorizationToken);
            let probe = get(near, "h", "/x", Some(&rule), 16);
            let (got, secret) = tokio::join!(probe, product);
            assert_eq!(secret, b"token 5ecret");
            match expected {
                Some((status, body)) => assert_eq!(got.unwrap(), (status, body.into())),
                None => assert!(got.is_err(), "{answer:?}"),
            }
        }
    }
}
