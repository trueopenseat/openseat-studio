// Adapted from the Hub, `crates/openseat-proxy/src/forward.rs` at
// 4689afc401cec0114899cb0c1bb891bb3dc08c6b.

//! One request and its answer over one stream of the agent. The stream is
//! never used again (REQP-04).

use crate::admission::{Core, Grant};
use crate::framing::{FramingWatch, check_length};
use crate::relay::End;
use crate::{Body, BoxError, ByteStream};
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HeaderValue, TRANSFER_ENCODING};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};

/// How long a product may say nothing before its answer begins.
const FIRST_BYTE: Duration = Duration::from_secs(30);
/// The age at which an exchange is judged again like a socket.
const LONG: Duration = Duration::from_secs(60);

/// A task that ends with this value.
struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The driver of the stream to a product. Dropping it resets the stream.
pub(crate) struct Connection(Task);

/// Speaks HTTP on a stream.
pub(crate) async fn connect(
    stream: Box<dyn ByteStream>,
) -> Result<(http1::SendRequest<Body>, Connection)> {
    let (sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|error| refused(&error))?;
    let driver = tokio::spawn(async move {
        // Its error also ends the request or the body.
        let _ = connection.with_upgrades().await;
    });
    Ok((sender, Connection(Task(driver))))
}

/// The product gave no answer that can be passed on.
pub(crate) fn refused(cause: &dyn std::error::Error) -> Error {
    tracing::info!(%cause, "a product did not answer a request");
    Error::new(
        ErrorCode::AgentStreamRefused,
        "The session's product did not answer the request.",
    )
}

/// When bytes of an upload last went on.
#[derive(Clone)]
struct Progress(Arc<Mutex<Instant>>);

impl Progress {
    fn at(&self) -> Instant {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn note(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }
}

/// The body of a browser on its way. Trailers are read and dropped, because
/// they come after every check of the head.
struct Upload {
    inner: Body,
    progress: Progress,
}

impl HttpBody for Upload {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, BoxError>>> {
        loop {
            match ready!(Pin::new(&mut self.inner).poll_frame(cx)) {
                Some(Ok(frame)) if frame.is_trailers() => {}
                Some(Ok(frame)) => {
                    self.progress.note();
                    return Poll::Ready(Some(Ok(frame)));
                }
                other => return Poll::Ready(other),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The body of a product's answer. What the exchange holds goes with it, so
/// a browser that leaves half-way leaves nothing behind.
struct Answer {
    inner: Incoming,
    exchange: Option<(Connection, Task)>,
}

impl HttpBody for Answer {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, BoxError>>> {
        loop {
            let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
            match frame {
                Some(Ok(frame)) if frame.is_trailers() => {}
                Some(Ok(frame)) => return Poll::Ready(Some(Ok(frame))),
                Some(Err(error)) => {
                    // The library then ends the connection of the browser
                    // without the end of the answer.
                    self.exchange = None;
                    return Poll::Ready(Some(Err(error.into())));
                }
                None => {
                    self.exchange = None;
                    return Poll::Ready(None);
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Judges an exchange that has become a long one, and cuts it where its
/// right has ended.
fn guard(core: Arc<Core>, grant: Grant, framing: FramingWatch, product: &Connection) -> Task {
    let product = product.0.0.abort_handle();
    Task(tokio::spawn(async move {
        tokio::time::sleep(LONG).await;
        let Some(place) = core.live.enter(grant.parties, false) else {
            return;
        };
        if core.watch(grant, &place, Duration::ZERO).await == End::Revoked {
            product.abort();
            framing.abort();
        }
    }))
}

/// Writes the length of an answer as one number. The library reads
/// `Content-Length: 2, 2`, and two fields that say the same, as 2 and leaves
/// the field as it is. A proxy in front could read another length there and
/// take the rest for the next answer.
///
/// It looks also where the library does not, at an answer that has a length
/// and no body, as those to `HEAD`.
pub(crate) fn one_length(headers: &mut HeaderMap) -> Result<()> {
    let mut found: Option<u64> = None;
    for value in headers.get_all(CONTENT_LENGTH) {
        for part in value.as_bytes().split(|&b| b == b',') {
            let length = check_length(part.trim_ascii()).map_err(|error| wrong_length(&error))?;
            if found.is_some_and(|other| other != length) {
                return Err(wrong_length(&"the answer has two lengths"));
            }
            found = Some(length);
        }
    }
    if let Some(length) = found {
        headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
    }
    Ok(())
}

fn wrong_length(cause: &dyn std::fmt::Display) -> Error {
    refused(&std::io::Error::other(cause.to_string()))
}

/// Sends an admitted request and gives the answer as the product made it.
pub(crate) async fn exchange(
    core: &Arc<Core>,
    grant: Grant,
    framing: FramingWatch,
    stream: Box<dyn ByteStream>,
    request: Request<Body>,
) -> Result<Response<Body>> {
    let progress = Progress(Arc::new(Mutex::new(Instant::now())));
    let mut request = request;
    if !request.body().is_end_stream() && request.body().size_hint().exact().is_none() {
        // The library sends no body of unknown length with a `GET` unless it
        // is told to, and says nothing.
        let chunked = HeaderValue::from_static("chunked");
        request.headers_mut().insert(TRANSFER_ENCODING, chunked);
    }
    let request = request.map(|inner| {
        Upload {
            inner,
            progress: progress.clone(),
        }
        .boxed_unsync()
    });
    let (mut sender, connection) = connect(stream).await?;
    let guard = guard(Arc::clone(core), grant, framing, &connection);
    let mut answer = std::pin::pin!(sender.send_request(request));
    let mut response = loop {
        let end = progress.at() + FIRST_BYTE;
        tokio::select! {
            answered = &mut answer => break answered.map_err(|error| refused(&error))?,
            () = sleep_until(end) => if progress.at() + FIRST_BYTE <= Instant::now() {
                return Err(refused(&std::io::Error::from(std::io::ErrorKind::TimedOut)));
            },
        }
    };
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return Err(Error::of(ErrorCode::ProxyUpstreamInvalid));
    }
    one_length(response.headers_mut())?;
    Ok(response.map(|inner| {
        Answer {
            inner,
            exchange: Some((connection, guard)),
        }
        .boxed_unsync()
    }))
}
