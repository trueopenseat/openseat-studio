//! The relay of a WebSocket: messages between two hops, each of which the
//! proxy ends itself (WSOK-02, WSOK-03).
//!
//! A message is passed on in parts as its bytes arrive, so it has any size
//! and is never held whole. The limits and clocks of a socket stand here.
//! Whether a person may still hold it is asked of a future that the caller
//! gives.

use crate::frames::{self, Event, Reader, Sort};
use openseat_studio_types::secret::random;
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, sleep_until, timeout};
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

/// The most memory that waits in one direction.
const LIMIT: usize = 16 << 20;
/// The most that is written without a look at what is more urgent.
const CHUNK: usize = 64 * 1024;
/// What waiting frames cost beside their own memory.
const OVERHEAD: usize = 64;
/// What the next part can cost at most. With less room than this a direction
/// stands at its bound.
const ROOM: usize = CHUNK + OVERHEAD;
const _: () = assert!(frames::frame_length(frames::READ) <= CHUNK);
const STALL: Duration = Duration::from_secs(30);
const IDLE: Duration = Duration::from_secs(30 * 60);
const LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);
const CLOSE_WAIT: Duration = Duration::from_secs(5);
/// The longest reason of a close frame.
const REASON: usize = 123;

/// Why the caller ends a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// The access ended, or it cannot be known whether it did.
    Revoked,
    /// The Studio stops.
    Restart,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Browser,
    Product,
}

/// What ended the reading of a hop.
#[derive(Debug)]
enum Ended {
    /// A close frame, with its code and reason if it had any.
    Close(Option<CloseFrame>),
    /// The peer broke the protocol or a limit.
    Fault(CloseCode),
    /// The connection is gone without a close frame.
    Gone,
}

/// One end of the relay, with the frames that wait to be sent to it.
struct Hop<S> {
    io: S,
    /// Whether we are the client here, whose frames are masked.
    client: bool,
    reader: Reader,
    /// Whole frames, in chunks of at most [`CHUNK`].
    queue: VecDeque<Vec<u8>>,
    /// The memory of the queue.
    waiting: usize,
    /// The whole frames that are being written, and how much of them is out.
    out: Vec<u8>,
    sent: usize,
    /// Whether a message has begun here whose end was not put yet.
    begun: bool,
    /// The payload of a ping to answer. A newer one takes the place of one
    /// that was not answered yet, so a flood of them does not pile up.
    pong: Option<Vec<u8>>,
    /// The number of a ping of ours that waits to be sent.
    ping: Option<u64>,
    /// Since when there is no room here for more of the *other* hop. While it
    /// stands, the other hop is not read.
    full: Option<Instant>,
    /// The number in our last ping. A pong with it or a lower one is an
    /// answer, however late it comes.
    asked: u64,
    /// When bytes last moved.
    read_at: Instant,
    wrote_at: Instant,
    /// When reading of this hop was taken up again.
    resumed_at: Instant,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Hop<S> {
    fn new(io: S, client: bool) -> Self {
        let now = Instant::now();
        Self {
            io,
            client,
            reader: Reader::new(!client),
            queue: VecDeque::new(),
            waiting: 0,
            out: Vec::new(),
            sent: 0,
            begun: false,
            pong: None,
            ping: None,
            full: None,
            asked: 0,
            read_at: now,
            wrote_at: now,
            resumed_at: now,
        }
    }

    /// A new key for each frame, which nobody can foresee.
    fn key(&self) -> io::Result<Option<[u8; 4]>> {
        if !self.client {
            return Ok(None);
        }
        random().map(Some).map_err(io::Error::other)
    }

    /// The memory that waits here.
    fn used(&self) -> usize {
        self.waiting + self.out.capacity()
    }

    fn has_room(&self) -> bool {
        self.used() + ROOM <= LIMIT
    }

    /// Puts a frame behind the others. Small ones share a chunk, so that many
    /// of them cost little more than their bytes.
    fn put(&mut self, sort: Sort, last: bool, payload: &[u8]) -> io::Result<()> {
        let key = self.key()?;
        let length = frames::frame_length(payload.len());
        if self.queue.back().is_none_or(|c| c.len() + length > CHUNK) {
            self.queue.push_back(Vec::new());
            self.waiting += OVERHEAD;
        }
        let chunk = self.queue.back_mut().expect("there is one now");
        let before = chunk.capacity();
        if chunk.len() + length > before {
            let wanted = (chunk.len() + length).max((before * 2).min(CHUNK));
            chunk.reserve_exact(wanted - chunk.len());
        }
        frames::write(chunk, sort, last, key, payload);
        self.waiting += chunk.capacity() - before;
        Ok(())
    }

    /// Puts the next part of a message behind the others.
    fn pass(&mut self, text: bool, last: bool, payload: &[u8]) -> io::Result<()> {
        // An empty part says nothing, and a flood of them would only cost.
        if payload.is_empty() && !last {
            return Ok(());
        }
        let sort = match (self.begun, text) {
            (true, _) => Sort::Continue,
            (false, true) => Sort::Text,
            (false, false) => Sort::Binary,
        };
        self.begun = !last;
        self.put(sort, last, payload)
    }

    /// The next frames to write: first what a peer waits for, which may stand
    /// between the parts of a message.
    fn refill(&mut self) -> io::Result<bool> {
        self.sent = 0;
        self.out = Vec::new();
        let control = if let Some(payload) = self.pong.take() {
            Some((Sort::Pong, payload))
        } else {
            let ping = self.ping.take();
            ping.map(|number| (Sort::Ping, number.to_be_bytes().to_vec()))
        };
        if let Some((sort, payload)) = control {
            let key = self.key()?;
            frames::write(&mut self.out, sort, true, key, &payload);
        } else if let Some(chunk) = self.queue.pop_front() {
            self.waiting -= chunk.capacity() + OVERHEAD;
            self.out = chunk;
        }
        Ok(!self.out.is_empty())
    }

    /// Sends what waits, as far as the peer takes it.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while self.sent < self.out.len() {
                let rest = &self.out[self.sent..];
                let written = ready!(Pin::new(&mut self.io).poll_write(cx, rest))?;
                if written == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.sent += written;
                self.wrote_at = Instant::now();
            }
            if !self.refill()? {
                return Pin::new(&mut self.io).poll_flush(cx);
            }
        }
    }

    /// The next thing that the peer sent.
    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Result<Event, Ended>> {
        loop {
            match self.reader.next() {
                Ok(Some(event)) => return Poll::Ready(Ok(event)),
                Ok(None) => {}
                Err(code) => return Poll::Ready(Err(Ended::Fault(code))),
            }
            let mut room = ReadBuf::new(self.reader.room());
            let read = ready!(Pin::new(&mut self.io).poll_read(cx, &mut room));
            let count = room.filled().len();
            if read.is_err() || count == 0 {
                return Poll::Ready(Err(Ended::Gone));
            }
            self.reader.arrived(count);
            self.read_at = Instant::now();
        }
    }

    /// The last sign of life. A peer that takes the bytes of a long message
    /// is alive although it has not come to our ping yet.
    fn heard_at(&self) -> Instant {
        let mut at = self.read_at.max(self.resumed_at);
        if self.sent < self.out.len() {
            at = at.max(self.wrote_at);
        }
        at
    }

    /// Since when a direction stands at its bound without a byte leaving.
    fn stalled_since(&self) -> Option<Instant> {
        self.full.map(|since| since.max(self.wrote_at))
    }

    fn ping(&mut self, number: u64) {
        // One that has not left yet is enough.
        if self.ping.is_none() {
            self.ping = Some(number);
            self.asked = number;
        }
    }

    /// Ends the hop: what waits is delivered where `deliver` says so, then
    /// the close frame goes out and the peer has a moment to answer. What
    /// waits has the time of a queue, because a slow peer is not a dead one. Each
    /// wait is bounded, and in the end the stream is dropped. A message that
    /// was under way stays without its last frame.
    async fn finish(mut self, close: &[u8], deliver: bool, peer: Peer) {
        self.ping = None;
        if deliver {
            match timeout(STALL, poll_fn(|cx| self.poll_send(cx))).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) | Err(_) => return,
            }
        } else {
            // Only the frame that is partly out has to go on.
            self.out.truncate(frames::boundary(&self.out, self.sent));
            self.queue.clear();
            self.waiting = 0;
            self.pong = None;
        }
        if self.put(Sort::Close, true, close).is_err() {
            return;
        }
        let closing = async {
            let sent = poll_fn(|cx| self.poll_send(cx)).await;
            if sent.is_ok() && peer == Peer::Open {
                while let Ok(event) = poll_fn(|cx| self.poll_next(cx)).await {
                    if matches!(event, Event::Close(_)) {
                        break;
                    }
                }
            }
        };
        if timeout(CLOSE_WAIT, closing).await.is_err() {
            return;
        }
        // After a fault the bytes make no sense any more. They are read all
        // the same, because closing with unread bytes can take the close
        // frame away from the peer.
        let _ = timeout(CLOSE_WAIT, async {
            let _ = self.io.shutdown().await;
            if peer == Peer::Broken {
                let mut bin = [0; 4096];
                while matches!(self.io.read(&mut bin).await, Ok(n) if n > 0) {}
            }
        })
        .await;
    }
}

/// What the peer of a hop that ends did before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Peer {
    /// It has not closed, so its answer to our close is waited for.
    Open,
    /// It closed first, or it is gone.
    Closed,
    /// Its bytes cannot be read as frames any more.
    Broken,
}

/// The payload of a close frame.
fn closing(code: CloseCode, reason: &str) -> Vec<u8> {
    let mut payload = u16::from(code).to_be_bytes().to_vec();
    payload.extend_from_slice(reason.as_bytes());
    payload
}

/// Reads the payload of a close frame. The error is the code for a broken one.
fn closed_with(payload: &[u8]) -> Result<Option<CloseFrame>, CloseCode> {
    match payload {
        [] => Ok(None),
        [_] => Err(CloseCode::Protocol),
        [a, b, reason @ ..] => {
            let reason = std::str::from_utf8(reason).map_err(|_| CloseCode::Invalid)?;
            let code = CloseCode::from(u16::from_be_bytes([*a, *b]));
            if !code.is_allowed() {
                return Err(CloseCode::Protocol);
            }
            Ok(Some(CloseFrame {
                code,
                reason: reason.into(),
            }))
        }
    }
}

/// How often the peers are asked for a sign of life.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timing {
    pub ping: Duration,
}

struct Relay<B, P, F> {
    /// Told of every part of a message of the browser: whether it is a text,
    /// the bytes, and whether the message ends with them.
    heard: F,
    browser: Hop<B>,
    product: Hop<P>,
    /// When a peer last sent something of its own.
    active_at: Instant,
}

enum Step {
    Ended(Side, Ended),
    /// A direction has met its bound, so a new clock runs.
    Held,
}

/// Reads one hop and gives its messages to the other, and says whether the
/// other one has just become full. `Pending` when nothing can be done for now.
fn pump<A, B>(
    from: &mut Hop<A>,
    to: &mut Hop<B>,
    active_at: &mut Instant,
    heard: &mut impl FnMut(bool, &[u8], bool),
    cx: &mut Context<'_>,
) -> Poll<Result<bool, Ended>>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut moved = false;
    // What one read brought goes on together, so small frames do not cost a
    // write each. It ends at a ping, which is answered first.
    loop {
        if !to.has_room() {
            // The sending side wakes this task once there is room.
            if to.full.is_some() {
                return Poll::Pending;
            }
            to.full = Some(Instant::now());
            return Poll::Ready(Ok(true));
        }
        if to.full.take().is_some() {
            from.resumed_at = Instant::now();
        }
        let event = if moved {
            match from.reader.next().map_err(Ended::Fault)? {
                Some(event) => event,
                None => return Poll::Ready(Ok(false)),
            }
        } else {
            ready!(from.poll_next(cx))?
        };
        moved = true;
        match event {
            Event::Part {
                text,
                last,
                payload,
            } => {
                *active_at = Instant::now();
                let payload = from.reader.bytes(&payload);
                heard(text, payload, last);
                to.pass(text, last, payload)
                    .map_err(|_| Ended::Fault(CloseCode::Error))?;
            }
            Event::Ping(payload) => {
                *active_at = Instant::now();
                from.pong = Some(from.reader.bytes(&payload).to_vec());
                return Poll::Ready(Ok(false));
            }
            Event::Pong(payload) => {
                let number = from
                    .reader
                    .bytes(&payload)
                    .try_into()
                    .map(u64::from_be_bytes);
                if !number.is_ok_and(|n| (1..=from.asked).contains(&n)) {
                    *active_at = Instant::now();
                }
            }
            Event::Close(payload) => {
                let frame = closed_with(from.reader.bytes(&payload));
                return Poll::Ready(Err(frame.map_or_else(Ended::Fault, Ended::Close)));
            }
        }
    }
}

/// Reads what is left of a hop that takes nothing any more. A peer may close
/// and go while bytes for it still wait, and its last messages and its reason
/// are there to be read then.
fn last_words<A, B>(
    from: &mut Hop<A>,
    to: &mut Hop<B>,
    active_at: &mut Instant,
    heard: &mut impl FnMut(bool, &[u8], bool),
    cx: &mut Context<'_>,
) -> Ended
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    // As many turns as fill the queue of the other hop.
    for _ in 0..LIMIT / frames::READ {
        match pump(from, to, active_at, heard, cx) {
            Poll::Ready(Ok(false)) => {}
            Poll::Ready(Err(ended)) => return ended,
            Poll::Ready(Ok(true)) | Poll::Pending => break,
        }
    }
    Ended::Gone
}

impl<B, P, F> Relay<B, P, F>
where
    B: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(bool, &[u8], bool),
{
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Step> {
        // A turn is bounded, so that a flood on one socket leaves room for
        // its clocks and for the other sockets of the thread.
        for _ in 0..64 {
            if let Poll::Ready(Err(_)) = self.browser.poll_send(cx) {
                let ended = last_words(
                    &mut self.browser,
                    &mut self.product,
                    &mut self.active_at,
                    &mut self.heard,
                    cx,
                );
                return Poll::Ready(Step::Ended(Side::Browser, ended));
            }
            if let Poll::Ready(Err(_)) = self.product.poll_send(cx) {
                let ended = last_words(
                    &mut self.product,
                    &mut self.browser,
                    &mut self.active_at,
                    &mut |_, _, _| (),
                    cx,
                );
                return Poll::Ready(Step::Ended(Side::Product, ended));
            }
            let up = pump(
                &mut self.browser,
                &mut self.product,
                &mut self.active_at,
                &mut self.heard,
                cx,
            );
            let down = pump(
                &mut self.product,
                &mut self.browser,
                &mut self.active_at,
                &mut |_, _, _| (),
                cx,
            );
            let mut held = false;
            let mut moved = false;
            for (side, polled) in [(Side::Browser, up), (Side::Product, down)] {
                match polled {
                    Poll::Ready(Err(ended)) => return Poll::Ready(Step::Ended(side, ended)),
                    Poll::Ready(Ok(now_held)) => {
                        moved = true;
                        held |= now_held;
                    }
                    Poll::Pending => {}
                }
            }
            if held {
                return Poll::Ready(Step::Held);
            }
            if !moved {
                return Poll::Pending;
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Ends both hops with one code of the proxy. Nothing that waits is
    /// delivered any more.
    async fn close(self, code: CloseCode, reason: &'static str) {
        let close = closing(code, reason);
        tokio::join!(
            self.browser.finish(&close, false, Peer::Open),
            self.product.finish(&close, false, Peer::Open),
        );
    }

    /// Ends both hops because one of them ended.
    async fn ended(self, side: Side, ended: Ended) {
        let (answer, other, peer) = match ended {
            Ended::Close(frame) => {
                let answer = match &frame {
                    None => Vec::new(),
                    Some(f) => closing(f.code, &f.reason),
                };
                let CloseFrame { code, reason } = passed_on(frame);
                (answer, closing(code, &reason), Peer::Closed)
            }
            Ended::Fault(code) => {
                tracing::info!(?side, code = u16::from(code), "a peer broke the protocol");
                (closing(code, ""), closing(code, ""), Peer::Broken)
            }
            Ended::Gone => {
                let close = match side {
                    Side::Browser => closing(CloseCode::Away, "gone"),
                    Side::Product => closing(CloseCode::Error, "lost"),
                };
                (close.clone(), close, Peer::Closed)
            }
        };
        match side {
            Side::Browser => tokio::join!(
                self.browser.finish(&answer, false, peer),
                self.product.finish(&other, true, Peer::Open),
            ),
            Side::Product => tokio::join!(
                self.product.finish(&answer, false, peer),
                self.browser.finish(&other, true, Peer::Open),
            ),
        };
    }
}

/// The close frame that the other hop gets for one that arrived.
fn passed_on(frame: Option<CloseFrame>) -> CloseFrame {
    let Some(frame) = frame else {
        return CloseFrame {
            code: CloseCode::Normal,
            reason: "".into(),
        };
    };
    let code = match u16::from(frame.code) {
        1000..=1002 | 1007..=1009 | 1011..=1013 => frame.code,
        _ => CloseCode::Normal,
    };
    CloseFrame {
        code,
        reason: clean_reason(&frame.reason).into(),
    }
}

/// A reason of a peer as the other one may see it. A reason with a word that
/// could be a token is dropped whole.
fn clean_reason(reason: &str) -> String {
    let clean: String = reason.chars().filter(|c| !c.is_control()).collect();
    let secret = |word: &str| word.len() >= 20 || word.contains('=');
    if clean.split_whitespace().any(secret) {
        return String::new();
    }
    let mut end = clean.len().min(REASON);
    while !clean.is_char_boundary(end) {
        end -= 1;
    }
    clean[..end].to_owned()
}

/// Relays between a browser and a product until one of them, a clock or
/// `guard` ends the socket. Both handshakes are over. `heard` sees each
/// part of a message of the browser once.
pub(crate) async fn run<B, P>(
    browser: B,
    product: P,
    timing: Timing,
    guard: impl Future<Output = End>,
    heard: impl FnMut(bool, &[u8], bool),
) where
    B: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
{
    let began = Instant::now();
    let mut relay = Relay {
        heard,
        browser: Hop::new(browser, false),
        product: Hop::new(product, true),
        active_at: began,
    };
    let mut guard = std::pin::pin!(guard);
    let mut ping_at = began + timing.ping;
    let mut pings: u64 = 0;
    let window = timing.ping * 2;
    loop {
        // A hop that is not read because the other one is full cannot give a
        // sign of life.
        let dead_at = |read: bool, heard: Instant| read.then(|| heard + window);
        let clocks = [
            Some(ping_at),
            Some(began + LIFETIME),
            Some(relay.active_at + IDLE),
            dead_at(relay.product.full.is_none(), relay.browser.heard_at()),
            dead_at(relay.browser.full.is_none(), relay.product.heard_at()),
            relay.browser.stalled_since().map(|at| at + STALL),
            relay.product.stalled_since().map(|at| at + STALL),
        ];
        let next = clocks.iter().flatten().min().copied().unwrap_or(ping_at);
        tokio::select! {
            biased;
            end = &mut guard => {
                return match end {
                    End::Revoked => relay.close(CloseCode::Policy, "revocation").await,
                    End::Restart => relay.close(CloseCode::Restart, "restart").await,
                };
            }
            step = poll_fn(|cx| relay.poll(cx)) => {
                if let Step::Ended(side, ended) = step {
                    let mut ending = std::pin::pin!(relay.ended(side, ended));
                    // What still waits is not delivered to somebody who has
                    // lost the access.
                    return tokio::select! {
                        biased;
                        end = &mut guard => if end == End::Restart {
                            ending.await;
                        },
                        () = &mut ending => {}
                    };
                }
            }
            () = sleep_until(next) => {
                let now = Instant::now();
                // The clocks may have moved on while the relay ran.
                let past = |at: Option<Instant>| at.is_some_and(|at| at <= now);
                if now >= began + LIFETIME {
                    return relay.close(CloseCode::Restart, "lifetime").await;
                }
                if past(relay.browser.stalled_since().map(|at| at + STALL))
                    || past(relay.product.stalled_since().map(|at| at + STALL))
                {
                    return relay.close(CloseCode::Again, "overload").await;
                }
                if now >= relay.active_at + IDLE {
                    // Not 1001: the clients of Jupyter come back after 1012 and
                    // never after 1000 or 1001.
                    return relay.close(CloseCode::Restart, "idle").await;
                }
                if past(dead_at(relay.product.full.is_none(), relay.browser.heard_at()))
                    || past(dead_at(relay.browser.full.is_none(), relay.product.heard_at()))
                {
                    return relay.close(CloseCode::Error, "lost").await;
                }
                if now >= ping_at {
                    pings += 1;
                    relay.browser.ping(pings);
                    relay.product.ping(pings);
                    ping_at = now + timing.ping;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::DuplexStream;
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;
    use tokio::time::{advance, sleep};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::error::ProtocolError;
    use tokio_tungstenite::tungstenite::protocol::frame::Frame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};
    use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
    use tokio_tungstenite::tungstenite::{Bytes, Message};

    type Client = WebSocketStream<DuplexStream>;

    struct Rig {
        browser: Client,
        product: Client,
        end: Option<oneshot::Sender<End>>,
        relay: JoinHandle<()>,
    }

    const PING: Duration = Duration::from_secs(25);

    /// A relay between two real WebSocket peers, over pipes of this size.
    async fn rig(pipe: usize) -> Rig {
        let (browser, near) = tokio::io::duplex(pipe);
        let (product, far) = tokio::io::duplex(pipe);
        let (end, ended) = oneshot::channel();
        let guard = async move {
            match ended.await {
                Ok(end) => end,
                Err(_) => std::future::pending().await,
            }
        };
        let relay = tokio::spawn(run(near, far, Timing { ping: PING }, guard, |_, _, _| ()));
        let config = WebSocketConfig::default()
            .max_message_size(None)
            .max_frame_size(None);
        Rig {
            browser: WebSocketStream::from_raw_socket(browser, Role::Client, Some(config)).await,
            product: WebSocketStream::from_raw_socket(product, Role::Server, Some(config)).await,
            end: Some(end),
            relay,
        }
    }

    /// Reads until the close frame, and gives its code and reason.
    async fn closed(peer: &mut Client) -> (u16, String) {
        while let Some(message) = peer.next().await {
            if let Message::Close(frame) = message.expect("a close frame, not an error") {
                let frame = frame.expect("a close frame with a code");
                return (frame.code.into(), frame.reason.to_string());
            }
        }
        panic!("the connection ended without a close frame");
    }

    /// Both peers see this end.
    async fn both_closed(rig: Rig, code: u16, reason: &str) {
        let Rig {
            mut browser,
            mut product,
            relay,
            ..
        } = rig;
        let want = (code, reason.to_owned());
        let (b, p) = tokio::join!(closed(&mut browser), closed(&mut product));
        assert_eq!((&b, &p), (&want, &want));
        // The peers answer the close, so nothing is left behind.
        tokio::join!(async { while browser.next().await.is_some() {} }, async {
            while product.next().await.is_some() {}
        });
        relay.await.unwrap();
    }

    fn data(kind: Data, last: bool, payload: Vec<u8>) -> Message {
        Message::Frame(Frame::message(payload, OpCode::Data(kind), last))
    }

    /// AT-PRXY-02-2: whole messages, of the same type, in order.
    #[tokio::test(start_paused = true)]
    async fn messages_pass_whole_and_in_order_both_ways() {
        let mut rig = rig(4096).await;
        let big = Message::binary(vec![7; 300_000]);
        let sent = [
            Message::text("one"),
            big.clone(),
            Message::text(""),
            Message::binary(vec![]),
        ];
        for turn in 0..2 {
            let (from, to) = match turn {
                0 => (&mut rig.browser, &mut rig.product),
                _ => (&mut rig.product, &mut rig.browser),
            };
            let send = async {
                for message in &sent {
                    from.send(message.clone()).await.unwrap();
                }
                from.send(data(Data::Text, false, b"fra".to_vec()))
                    .await
                    .unwrap();
                from.send(Message::Ping(Bytes::from_static(b"between")))
                    .await
                    .unwrap();
                from.send(data(Data::Continue, true, b"gment".to_vec()))
                    .await
                    .unwrap();
            };
            let receive = async {
                for message in &sent {
                    assert_eq!(&to.next().await.unwrap().unwrap(), message);
                }
                // The ping stays on its own hop, so the message comes next.
                assert_eq!(to.next().await.unwrap().unwrap(), Message::text("fragment"));
            };
            tokio::join!(send, receive);
            assert_eq!(
                from.next().await.unwrap().unwrap(),
                Message::Pong(Bytes::from_static(b"between"))
            );
        }
    }

    /// AT-PRXY-02-3: the pings keep a quiet socket alive, and do not count
    /// as its use.
    #[tokio::test(start_paused = true)]
    async fn a_quiet_socket_is_pinged_and_ends_after_thirty_minutes() {
        let mut rig = rig(4096).await;
        let began = Instant::now();
        async fn pings(peer: &mut Client) -> (u32, (u16, String)) {
            let (mut seen, mut last) = (0, Instant::now());
            loop {
                match peer.next().await.unwrap().unwrap() {
                    Message::Ping(_) => {
                        assert!(last.elapsed() < Duration::from_secs(60));
                        (seen, last) = (seen + 1, Instant::now());
                    }
                    Message::Close(Some(f)) => {
                        return (seen, (f.code.into(), f.reason.to_string()));
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
        let (b, p) = tokio::join!(pings(&mut rig.browser), pings(&mut rig.product));
        assert_eq!(b, p);
        assert_eq!(b.1, (1012, "idle".to_owned()));
        assert!((70..=72).contains(&b.0), "{}", b.0);
        assert_eq!(began.elapsed().as_secs(), IDLE.as_secs());
    }

    /// AT-PRXY-02-3: a peer that is not heard from for two intervals.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_answers_no_ping_is_lost() {
        for silent in [Side::Browser, Side::Product] {
            let rig = rig(4096).await;
            let began = Instant::now();
            let (mut lively, _kept) = match silent {
                Side::Browser => (rig.product, rig.browser),
                Side::Product => (rig.browser, rig.product),
            };
            assert_eq!(closed(&mut lively).await, (1011, "lost".to_owned()));
            assert_eq!(began.elapsed(), PING * 2);
            rig.relay.await.unwrap();
        }
    }

    /// AT-PRXY-02-3: no traffic makes a socket older than twelve hours.
    #[tokio::test(start_paused = true)]
    async fn a_busy_socket_ends_after_twelve_hours() {
        let mut rig = rig(4096).await;
        let began = Instant::now();
        let mut minute = tokio::time::interval(Duration::from_secs(60));
        let end = loop {
            tokio::select! {
                _ = minute.tick() => {
                    rig.browser.send(Message::text("busy")).await.unwrap();
                }
                message = rig.browser.next() => match message.unwrap().unwrap() {
                    Message::Close(frame) => break frame.unwrap(),
                    _ => continue,
                },
                Some(message) = rig.product.next() => { message.unwrap(); }
            }
        };
        assert_eq!((end.code.into(), end.reason.as_str()), (1012, "lifetime"));
        assert_eq!(began.elapsed().as_secs(), LIFETIME.as_secs());
    }

    /// A frame as it stands on the wire, masked where it is one of a browser.
    fn frame(sort: Sort, last: bool, masked: bool, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        frames::write(
            &mut out,
            sort,
            last,
            masked.then_some([7, 1, 200, 9]),
            payload,
        );
        out
    }

    /// What the relay sends to one peer, as far as it has come.
    struct Wire {
        reader: Reader,
        /// The parts of messages: whether it is a text, whether the message
        /// ends, and the bytes.
        parts: Vec<(bool, bool, Vec<u8>)>,
        /// The bytes in all of them.
        got: usize,
        pongs: Vec<Vec<u8>>,
        close: Option<u16>,
    }

    impl Wire {
        fn of(masked: bool) -> Self {
            Self {
                reader: Reader::new(masked),
                parts: Vec::new(),
                got: 0,
                pongs: Vec::new(),
                close: None,
            }
        }

        /// Reads until the condition holds. It fails where the relay ends the
        /// stream before.
        async fn until(&mut self, io: &mut DuplexStream, done: impl Fn(&Self) -> bool) {
            while !done(self) {
                let n = io.read(self.reader.room()).await.unwrap();
                assert_ne!(n, 0, "the stream ended");
                self.reader.arrived(n);
                while let Some(event) = self.reader.next().unwrap() {
                    match event {
                        Event::Part {
                            text,
                            last,
                            payload,
                        } => {
                            let bytes = self.reader.bytes(&payload).to_vec();
                            self.got += bytes.len();
                            self.parts.push((text, last, bytes));
                        }
                        Event::Pong(payload) => {
                            self.pongs.push(self.reader.bytes(&payload).to_vec());
                        }
                        Event::Ping(_) => {}
                        Event::Close(payload) => {
                            let frame = closed_with(self.reader.bytes(&payload)).unwrap();
                            self.close = Some(frame.map_or(1005, |f| f.code.into()));
                        }
                    }
                }
            }
        }

        fn bytes(&self) -> Vec<u8> {
            self.parts.iter().flat_map(|(_, _, b)| b.clone()).collect()
        }

        fn has_whole(&self) -> bool {
            self.parts.iter().any(|(_, last, _)| *last)
        }
    }

    /// AT-PRXY-02-5: the beginning of a message arrives while its end is not
    /// sent, a ping between is answered at once, and the end arrives later.
    /// A character that is cut in two is no fault.
    #[tokio::test(start_paused = true)]
    async fn a_message_passes_before_it_ends() {
        for up in [true, false] {
            let mut rig = rig(4096).await;
            let (from, to) = match up {
                true => (rig.browser.get_mut(), rig.product.get_mut()),
                false => (rig.product.get_mut(), rig.browser.get_mut()),
            };
            let (mut there, mut back) = (Wire::of(up), Wire::of(!up));
            // One frame of ten bytes, of which six come, and a character in
            // the middle of which it is cut.
            let whole = frame(Sort::Text, false, up, "abcde\u{20ac}xy".as_bytes());
            let cut = whole.len() - 4;
            from.write_all(&whole[..cut]).await.unwrap();
            there.until(to, |w| w.got == 6).await;
            assert_eq!(there.bytes(), b"abcde\xe2");
            from.write_all(&whole[cut..]).await.unwrap();
            for _ in 0..3 {
                let empty = frame(Sort::Continue, false, up, b"");
                from.write_all(&empty).await.unwrap();
            }
            from.write_all(&frame(Sort::Ping, true, up, b"alive"))
                .await
                .unwrap();
            back.until(from, |w| !w.pongs.is_empty()).await;
            assert_eq!(back.pongs, [b"alive"]);
            there.until(to, |w| w.got == 10).await;
            assert!(!there.has_whole());
            assert!(
                there
                    .parts
                    .iter()
                    .all(|(text, _, b)| *text && !b.is_empty())
            );
            // The end alone, without a byte.
            from.write_all(&frame(Sort::Continue, true, up, b""))
                .await
                .unwrap();
            there.until(to, Wire::has_whole).await;
            assert_eq!(there.bytes(), "abcde\u{20ac}xy".as_bytes());
            assert!(there.pongs.is_empty());
        }
    }

    /// A message of very many frames, down to one byte and none.
    #[tokio::test(start_paused = true)]
    async fn many_tiny_frames_make_one_message() {
        const COUNT: usize = 100_000;
        let mut rig = rig(4096).await;
        let mut bytes = frame(Sort::Binary, false, true, b"");
        for n in 0..COUNT {
            bytes.extend(frame(Sort::Continue, false, true, &[n as u8]));
            bytes.extend(frame(Sort::Continue, false, true, b""));
        }
        bytes.extend(frame(Sort::Continue, true, true, b""));
        let near = rig.browser.get_mut();
        let send = async { near.write_all(&bytes).await.unwrap() };
        let ((), got) = tokio::join!(send, rig.product.next());
        let wanted: Vec<u8> = (0..COUNT).map(|n| n as u8).collect();
        assert!(got.unwrap().unwrap() == Message::binary(wanted));
    }

    /// AT-PRXY-02-9: a peer on either hop that sends 100 MB of pings and reads
    /// nothing gets memory for one answer, and has lost nothing when it reads
    /// again.
    #[tokio::test]
    async fn at_prxy_02_9_pings_of_a_peer_that_does_not_read_fill_no_memory() {
        const PINGS: u64 = 800_000;
        let numbered = |n: u64| [&n.to_be_bytes()[..], &[b'p'; 117]].concat();
        for up in [true, false] {
            const PIPE: usize = 64 * 1024;
            let mut rig = rig(PIPE).await;
            let (from, to) = match up {
                true => (rig.browser.get_mut(), rig.product.get_mut()),
                false => (rig.product.get_mut(), rig.browser.get_mut()),
            };
            // More than the pipe holds waits for this peer.
            let bytes: Vec<u8> = (0..100_000u32).flat_map(u32::to_le_bytes).collect();
            let message = frame(Sort::Binary, true, !up, &bytes);
            to.write_all(&message).await.unwrap();
            let mut many = Vec::new();
            for n in 0..PINGS {
                many.extend(frame(Sort::Ping, true, up, &numbered(n)));
                if many.len() > PIPE || n + 1 == PINGS {
                    from.write_all(&many).await.unwrap();
                    many.clear();
                }
            }
            let mut back = Wire::of(!up);
            back.until(from, |w| w.got > 0).await;
            let last = frame(Sort::Ping, true, up, &numbered(PINGS));
            from.write_all(&last).await.unwrap();
            let done = |w: &Wire| w.has_whole() && w.pongs.last() == Some(&numbered(PINGS));
            back.until(from, done).await;
            assert!(back.bytes() == bytes);
            let numbers: Vec<u64> = (back.pongs.iter())
                .map(|p| {
                    let n = u64::from_be_bytes(p[..8].try_into().unwrap());
                    assert_eq!(*p, numbered(n));
                    n
                })
                .collect();
            assert!(numbers.is_sorted_by(|a, b| a < b));
            // Those that the pipe took, the one that waited and the last.
            assert!(numbers.len() <= PIPE / 127 + 2, "{}", numbers.len());
        }
    }

    /// AT-PRXY-02-5: a ping is answered while a large message comes in and
    /// while one goes out, and before what waits there.
    #[tokio::test(start_paused = true)]
    async fn a_ping_is_answered_before_what_waits() {
        let mut rig = rig(4096).await;
        // The product sends eight MiB, of which the browser takes nothing.
        for n in 0..500 {
            let sort = if n == 0 { Sort::Binary } else { Sort::Continue };
            let part = frame(sort, false, false, &[3; 16_000]);
            rig.product.get_mut().write_all(&part).await.unwrap();
        }
        let browser = rig.browser.get_mut();
        browser
            .write_all(&frame(Sort::Ping, true, true, b"now"))
            .await
            .unwrap();
        // The relay sees the ping.
        sleep(Duration::from_millis(1)).await;
        let mut seen = Wire::of(false);
        seen.until(browser, |w| !w.pongs.is_empty()).await;
        assert_eq!(seen.pongs, [b"now"]);
        let before = seen.got;
        assert!(
            before <= CHUNK + 4096,
            "{before} bytes came before the pong"
        );
        seen.until(browser, |w| w.got == 500 * 16_000).await;
        assert!(seen.bytes().iter().all(|b| *b == 3));
    }

    /// AT-PRXY-02-5: a message that is cut off, by the end of its sender, by
    /// a close, by a fault or by the access, never gets a last frame.
    #[tokio::test(start_paused = true)]
    async fn half_a_message_never_ends() {
        for up in [true, false] {
            for how in ["gone", "close", "text", "revoked"] {
                let mut rig = rig(4096).await;
                let (mut from, to) = match up {
                    true => (rig.browser, rig.product.get_mut()),
                    false => (rig.product, rig.browser.get_mut()),
                };
                let io = from.get_mut();
                let bytes = frame(Sort::Text, false, up, "good \u{e4}".as_bytes());
                io.write_all(&bytes).await.unwrap();
                let mut seen = Wire::of(up);
                seen.until(to, |w| w.got == 7).await;
                let code = match how {
                    "gone" => {
                        drop(from);
                        if up { 1001 } else { 1011 }
                    }
                    "close" => {
                        let close = closing(CloseCode::Size, "mine");
                        let bytes = frame(Sort::Close, true, up, &close);
                        io.write_all(&bytes).await.unwrap();
                        // The only 1009 is one of a peer.
                        1009
                    }
                    "text" => {
                        let bytes = frame(Sort::Continue, true, up, b"more\xff");
                        io.write_all(&bytes).await.unwrap();
                        1007
                    }
                    _ => {
                        rig.end.take().unwrap().send(End::Revoked).unwrap();
                        1008
                    }
                };
                seen.until(to, |w| w.close.is_some()).await;
                assert_eq!(seen.close, Some(code), "{how}");
                assert!(!seen.has_whole(), "{how}");
                assert_eq!(seen.bytes(), "good \u{e4}".as_bytes(), "{how}");
            }
        }
    }

    /// The bound of a direction holds for the memory, not only for the bytes
    /// that a peer sends: tiny frames cost no more of it.
    #[test]
    fn what_waits_is_bounded_in_memory() {
        for size in [1, 100, 5000, frames::READ] {
            let mut hop = Hop::new(tokio::io::empty(), true);
            let mut payload = 0;
            while hop.has_room() {
                hop.pass(false, false, &vec![1; size]).unwrap();
                payload += size;
            }
            let held: usize = hop.queue.iter().map(|c| c.capacity() + OVERHEAD).sum();
            assert_eq!(held, hop.used());
            assert!(held <= LIMIT && held > LIMIT - 2 * ROOM, "{size}: {held}");
            // A frame of one byte has a head of six.
            assert!(payload >= LIMIT / 8, "{size}: {payload}");
        }
    }

    /// AT-PRXY-02-5: what breaks the protocol, byte by byte.
    #[tokio::test(start_paused = true)]
    async fn a_broken_frame_closes_both_hops_with_its_code() {
        // Masked with zeros, so the payload stands as it is.
        for (bytes, code) in [
            (&[0x81, 0x82, 0, 0, 0, 0, 0xc3, 0x28][..], 1007),
            (&[0x83, 0x80, 0, 0, 0, 0], 1002),
            (&[0xc1, 0x81, 0, 0, 0, 0, b'a'], 1002),
            // An unmasked frame of a client.
            (&[0x81, 0x01, b'a'], 1002),
            // A continuation of nothing.
            (&[0x80, 0x80, 0, 0, 0, 0], 1002),
            // A length with the highest bit.
            (&[0x82, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0], 1002),
            // Close frames with half a code, and with a broken reason.
            (&[0x88, 0x81, 0, 0, 0, 0, 3], 1002),
            (&[0x88, 0x83, 0, 0, 0, 0, 3, 0xe8, 0xff], 1007),
            // Codes that no close frame may have: 999, 1005, 1006 and 5000.
            (&[0x88, 0x82, 0, 0, 0, 0, 3, 0xe7], 1002),
            (&[0x88, 0x82, 0, 0, 0, 0, 3, 0xed], 1002),
            (&[0x88, 0x82, 0, 0, 0, 0, 3, 0xee], 1002),
            (&[0x88, 0x82, 0, 0, 0, 0, 0x13, 0x88], 1002),
        ] {
            let mut rig = rig(4096).await;
            rig.browser.get_mut().write_all(bytes).await.unwrap();
            let (b, p) = tokio::join!(closed(&mut rig.browser), closed(&mut rig.product));
            assert_eq!((b.0, p.0), (code, code), "{bytes:?}");
        }
    }

    /// AT-PRXY-02-5: nobody takes the messages of one direction.
    #[tokio::test(start_paused = true)]
    async fn a_direction_that_does_not_drain_closes_as_overloaded() {
        let Rig {
            mut browser,
            product,
            relay,
            ..
        } = rig(4096).await;
        let chunk = Message::binary(vec![1; 1 << 20]);
        let mut sent = 0;
        // The relay stops reading at its bound, so sending stands still.
        while timeout(Duration::from_secs(1), browser.send(chunk.clone()))
            .await
            .is_ok()
        {
            sent += 1;
            assert!(sent < 20, "the relay takes without a bound");
        }
        assert!(sent >= 14, "{sent}");
        let began = Instant::now();
        assert_eq!(closed(&mut browser).await, (1013, "overload".to_owned()));
        assert!(began.elapsed() <= STALL);
        drop(product);
        relay.await.unwrap();
    }

    /// A slow reader is not an overload: every message arrives, in order.
    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_gets_everything() {
        let Rig {
            mut browser,
            mut product,
            end: _end,
            relay: _relay,
        } = rig(64 * 1024).await;
        const COUNT: usize = 40;
        let send = async {
            for n in 0..COUNT {
                let mut payload = vec![0; 1 << 20];
                payload[0] = n as u8;
                browser.send(Message::binary(payload)).await.unwrap();
            }
        };
        let receive = async {
            let mut next = 0;
            while next < COUNT {
                sleep(Duration::from_secs(2)).await;
                if let Message::Binary(got) = product.next().await.unwrap().unwrap() {
                    assert_eq!(usize::from(got[0]), next);
                    next += 1;
                }
            }
        };
        tokio::join!(send, receive);
    }

    /// AT-PRXY-06-3: the end of the access, and the stop of the Studio.
    #[tokio::test(start_paused = true)]
    async fn the_guard_ends_both_hops() {
        for (end, code, reason) in [
            (End::Revoked, 1008, "revocation"),
            (End::Restart, 1012, "restart"),
        ] {
            let mut rig = rig(4096).await;
            rig.end.take().unwrap().send(end).unwrap();
            both_closed(rig, code, reason).await;
        }
    }

    /// Bytes of a peer that wait when the access ends are not delivered.
    #[tokio::test(start_paused = true)]
    async fn nothing_is_delivered_after_a_revocation() {
        let mut rig = rig(4096).await;
        rig.browser.send(Message::text("late")).await.unwrap();
        rig.end.take().unwrap().send(End::Revoked).unwrap();
        // The message and the end wait together at the first turn.
        match rig.product.next().await.unwrap().unwrap() {
            Message::Close(Some(frame)) => assert_eq!(u16::from(frame.code), 1008),
            other => panic!("{other:?}"),
        }
    }

    /// What was sent before a close arrives before the close, which passes on
    /// with a clean code.
    #[tokio::test(start_paused = true)]
    async fn a_close_passes_on_behind_the_messages() {
        for (code, expected) in [
            (1000, 1000),
            (1001, 1001),
            (1011, 1011),
            (3000, 1000),
            (4001, 1000),
        ] {
            let mut rig = rig(4096).await;
            rig.product.send(Message::text("last words")).await.unwrap();
            let frame = CloseFrame {
                code: code.into(),
                reason: "bye".into(),
            };
            rig.product.close(Some(frame)).await.unwrap();
            assert_eq!(
                rig.browser.next().await.unwrap().unwrap(),
                Message::text("last words")
            );
            assert_eq!(closed(&mut rig.browser).await, (expected, "bye".to_owned()));
        }
        // A close without a code stays one that says nothing.
        let mut rig = rig(4096).await;
        rig.product.close(None).await.unwrap();
        assert_eq!(closed(&mut rig.browser).await, (1000, String::new()));
    }

    /// AT-PRXY-02-5: 1006 is never sent. A peer that vanishes is told as an
    /// end of its own.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_vanishes_is_told_to_the_other() {
        let mut one = rig(4096).await;
        drop(one.product);
        assert_eq!(closed(&mut one.browser).await.0, 1011);
        let mut two = rig(4096).await;
        drop(two.browser);
        assert_eq!(closed(&mut two.product).await.0, 1001);
    }

    /// A peer that ignores the close does not hold the relay.
    #[tokio::test(start_paused = true)]
    async fn an_ignored_close_ends_in_bounded_time() {
        let mut rig = rig(4096).await;
        rig.end.take().unwrap().send(End::Revoked).unwrap();
        let began = Instant::now();
        rig.relay.await.unwrap();
        assert!(began.elapsed() <= CLOSE_WAIT * 2);
        advance(Duration::ZERO).await;
    }

    #[test]
    fn a_reason_shows_no_token_and_fits_a_close_frame() {
        assert_eq!(clean_reason("kernel\r\n died\u{7}"), "kernel died");
        assert_eq!(clean_reason("bad token=abc"), "");
        assert_eq!(clean_reason("see abcdefghijklmnopqrstuvwx"), "");
        let long = "ä ".repeat(100);
        let clean = clean_reason(&long);
        assert!(clean.len() <= REASON && long.starts_with(&clean));
    }

    /// What a product said last is delivered with its close, also where the
    /// proxy still has bytes for it that nobody takes any more.
    #[tokio::test(start_paused = true)]
    async fn the_last_words_count_although_writing_fails_first() {
        let mut rig = rig(4096).await;
        rig.browser
            .send(Message::binary(vec![1; 20_000]))
            .await
            .unwrap();
        sleep(Duration::from_millis(1)).await;
        let mut bytes = frame(Sort::Text, true, false, b"last words");
        let close = closing(CloseCode::Normal, "done");
        bytes.extend(frame(Sort::Close, true, false, &close));
        rig.product.get_mut().write_all(&bytes).await.unwrap();
        drop(rig.product);
        assert_eq!(
            rig.browser.next().await.unwrap().unwrap(),
            Message::text("last words")
        );
        assert_eq!(closed(&mut rig.browser).await, (1000, "done".to_owned()));
    }

    /// What waits when a peer closes gets the time of a queue, not that of a
    /// close: a browser on a slow line loses nothing.
    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_gets_the_rest_after_a_close() {
        const COUNT: usize = 10;
        let mut rig = rig(64 * 1024).await;
        let send = async {
            for _ in 0..COUNT {
                let part = Message::binary(vec![5; 1 << 20]);
                rig.product.send(part).await.unwrap();
            }
            rig.product.close(None).await.unwrap();
        };
        let receive = async {
            for _ in 0..COUNT {
                sleep(Duration::from_secs(1)).await;
                let got = rig.browser.next().await.unwrap().unwrap();
                assert_eq!(got.len(), 1 << 20);
            }
            assert_eq!(closed(&mut rig.browser).await.0, 1000);
        };
        tokio::join!(send, receive);
    }

    /// AT-PRXY-06-3: the access ends while the rest of a closed socket is
    /// still being delivered.
    #[tokio::test(start_paused = true)]
    async fn a_revocation_stops_the_delivery_of_the_rest() {
        let mut rig = rig(4096).await;
        let part = Message::binary(vec![5; 1 << 20]);
        rig.product.send(part).await.unwrap();
        rig.product.close(None).await.unwrap();
        sleep(Duration::from_millis(1)).await;
        rig.end.take().unwrap().send(End::Revoked).unwrap();
        sleep(Duration::from_millis(1)).await;
        let mut rest = Vec::new();
        let _ = rig.browser.get_mut().read_to_end(&mut rest).await;
        assert!(rest.len() <= CHUNK, "{} bytes came", rest.len());
    }

    /// AT-PRXY-02-3: a pong that comes after our next ping is still only an
    /// answer.
    #[tokio::test(start_paused = true)]
    async fn a_late_pong_is_no_activity() {
        let Rig {
            mut browser,
            mut product,
            end: _end,
            relay: _relay,
        } = rig(4096).await;
        tokio::spawn(async move { while product.next().await.is_some() {} });
        let began = Instant::now();
        sleep(Duration::from_secs(10)).await;
        let io = browser.get_mut();
        io.write_all(&frame(Sort::Binary, true, true, b"x"))
            .await
            .unwrap();
        let mut reader = Reader::new(false);
        let mut late: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
        let code = 'all: loop {
            let due = late.front().map_or(began + LIFETIME, |(at, _)| *at);
            tokio::select! {
                n = io.read(reader.room()) => reader.arrived(n.unwrap()),
                () = sleep_until(due) => {
                    let (_, payload) = late.pop_front().unwrap();
                    io.write_all(&frame(Sort::Pong, true, true, &payload)).await.unwrap();
                }
            }
            while let Some(event) = reader.next().unwrap() {
                match event {
                    Event::Ping(p) => {
                        let at = Instant::now() + PING + Duration::from_secs(1);
                        late.push_back((at, reader.bytes(&p).to_vec()));
                    }
                    Event::Close(p) => {
                        break 'all closed_with(reader.bytes(&p)).unwrap().unwrap();
                    }
                    other => panic!("{other:?}"),
                }
            }
        };
        assert_eq!(
            (code.code.into(), code.reason.as_str()),
            (1012, "idle"),
            "after {:?}",
            began.elapsed()
        );
        assert_eq!(began.elapsed(), IDLE + Duration::from_secs(10));
    }

    /// What a parser makes of a stream: the whole messages and the control
    /// frames, and the code of the fault that ended it.
    #[derive(Debug, PartialEq)]
    enum Seen {
        Data(bool, Vec<u8>),
        Ping(Vec<u8>),
        Pong(Vec<u8>),
        Close(Option<(u16, String)>),
    }

    /// The last value says that the fault is a control frame whose length has
    /// a long form, which the library takes where the number is small.
    fn ours(masked: bool, bytes: &[u8], piece: usize) -> (Vec<Seen>, Option<u16>, bool) {
        let (mut reader, mut seen, mut open) = (Reader::new(masked), vec![], vec![]);
        for piece in bytes.chunks(piece) {
            reader.room()[..piece.len()].copy_from_slice(piece);
            reader.arrived(piece.len());
            loop {
                let event = match reader.next() {
                    Ok(Some(event)) => event,
                    Ok(None) => break,
                    Err(code) => {
                        // This puts the head at the beginning.
                        reader.room();
                        let head = reader.bytes(&(0..2));
                        let long = head[0] & 0x0f >= 8 && head[1] & 0x7f > 125;
                        return (seen, Some(code.into()), long);
                    }
                };
                match event {
                    Event::Part {
                        text,
                        last,
                        payload,
                    } => {
                        open.extend_from_slice(reader.bytes(&payload));
                        if last {
                            seen.push(Seen::Data(text, std::mem::take(&mut open)));
                        }
                    }
                    Event::Ping(p) => seen.push(Seen::Ping(reader.bytes(&p).to_vec())),
                    Event::Pong(p) => seen.push(Seen::Pong(reader.bytes(&p).to_vec())),
                    Event::Close(p) => match closed_with(reader.bytes(&p)) {
                        Ok(frame) => {
                            let frame = frame.map(|f| (f.code.into(), f.reason.to_string()));
                            seen.push(Seen::Close(frame));
                            return (seen, None, false);
                        }
                        Err(code) => return (seen, Some(code.into()), false),
                    },
                }
            }
        }
        (seen, None, false)
    }

    /// The same of the library. The last value says that it had not enough
    /// bytes for a verdict.
    fn theirs(masked: bool, bytes: &[u8]) -> (Vec<Seen>, Option<u16>, bool) {
        use tokio_tungstenite::tungstenite::{Error, WebSocket, error::CapacityError};
        struct Stream<'a>(&'a [u8]);
        impl io::Read for Stream<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                io::Read::read(&mut self.0, buf)
            }
        }
        impl io::Write for Stream<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let role = if masked { Role::Server } else { Role::Client };
        let config = WebSocketConfig::default().max_frame_size(Some(1 << 20));
        let mut socket = WebSocket::from_raw_socket(Stream(bytes), role, Some(config));
        let mut seen = vec![];
        loop {
            seen.push(match socket.read() {
                Ok(Message::Text(t)) => Seen::Data(true, t.as_bytes().to_vec()),
                Ok(Message::Binary(b)) => Seen::Data(false, b.to_vec()),
                Ok(Message::Ping(b)) => Seen::Ping(b.to_vec()),
                Ok(Message::Pong(b)) => Seen::Pong(b.to_vec()),
                // It puts this in the place of a code that is not allowed.
                Ok(Message::Close(Some(f))) if f.reason.as_str() == "Protocol violation" => {
                    return (seen, Some(1002), false);
                }
                Ok(Message::Close(f)) => {
                    let frame = f.map(|f| (f.code.into(), f.reason.to_string()));
                    seen.push(Seen::Close(frame));
                    return (seen, None, false);
                }
                Ok(Message::Frame(_)) => unreachable!(),
                Err(Error::Utf8(_)) => return (seen, Some(1007), false),
                Err(Error::Capacity(CapacityError::MessageTooLong { .. })) => {
                    return (seen, None, true);
                }
                Err(Error::Protocol(ProtocolError::ResetWithoutClosingHandshake)) => {
                    return (seen, None, true);
                }
                Err(Error::Protocol(_)) => return (seen, Some(1002), false),
                Err(error) => panic!("{error:?}"),
            });
        }
    }

    /// Bytes that are nearly a good stream are read as the library reads them.
    #[test]
    fn hostile_bytes_are_read_as_the_library_reads_them() {
        let cases: u64 = std::env::var("FRAME_CASES").map_or(20_000, |n| n.parse().unwrap());
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 11) as usize % below
        };
        let (mut good, mut faults, mut short, mut strict) = (0, 0, 0, 0);
        for case in 0..cases {
            let masked = random(2) == 0;
            let mut bytes = Vec::new();
            let mut open = false;
            for _ in 0..=random(8) {
                let sort = [0, 1, 1, 2, 8, 9, 10][random(7)];
                let mut sort = if sort < 3 && open { 0 } else { sort };
                if sort == 0 && !open {
                    sort = 1;
                }
                let mut last = random(2) == 0;
                if sort >= 8 {
                    last = true;
                } else {
                    open = !last;
                }
                let size = [0, 1, 2, 5, 60, 125, 126, 300][random(8)];
                let size = if sort >= 8 { size.min(125) } else { size };
                let mut payload: Vec<u8> = match random(4) {
                    0 => (0..size).map(|_| random(256) as u8).collect(),
                    _ => "a\u{e4}\u{20ac}\u{1f980}"
                        .bytes()
                        .cycle()
                        .take(size)
                        .collect(),
                };
                if sort == 8 && size >= 2 {
                    let code = [
                        1000, 1001, 1004, 1005, 1006, 1011, 1015, 2999, 3000, 5000, 0,
                    ];
                    payload[..2].copy_from_slice(&u16::to_be_bytes(code[random(11)]));
                }
                let key = masked.then(|| std::array::from_fn(|_| random(256) as u8));
                let at = bytes.len();
                // Any form of the length, not the shortest only.
                let bit = if masked { 0x80 } else { 0 };
                match if sort >= 8 { 0 } else { random(12) } {
                    0..=9 => frames::write(&mut bytes, Sort::Binary, last, key, &payload),
                    form => {
                        bytes.push(if last { 0x80 } else { 0 });
                        bytes.push(bit | (form + 116) as u8);
                        let long = (size as u64).to_be_bytes();
                        bytes.extend_from_slice(if form == 10 { &long[6..] } else { &long });
                        bytes.extend(key.iter().flatten());
                        let mask = key.unwrap_or_default();
                        bytes.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, k)| b ^ k));
                    }
                }
                bytes[at] = bytes[at] & 0xf0 | sort;
                // Faults in the head.
                if random(12) == 0 {
                    bytes[at + random(2)] ^= 1 << random(8);
                }
            }
            if random(4) == 0 {
                let at = random(bytes.len());
                bytes[at] = random(256) as u8;
            }
            // So that nearly every frame has an end.
            bytes.resize(bytes.len() + [0, 1000][random(2)], 0);
            let piece = [1, 3, 100, 16_000][random(4)];
            let (mine, code, long) = ours(masked, &bytes, piece);
            let (library, wanted, unfinished) = theirs(masked, &bytes);
            if long && code == Some(1002) {
                assert!(library.starts_with(&mine), "case {case}: {bytes:x?}");
                strict += 1;
                continue;
            }
            // We see a fault at its first byte, the library after the frame
            // or the message: what it still gives before must be the same.
            assert_eq!(mine, library, "case {case}: {code:?} {wanted:?} {bytes:x?}");
            if unfinished {
                short += 1;
            } else {
                assert_eq!(code.is_some(), wanted.is_some(), "case {case}: {bytes:x?}");
                // A bad text may stand before a broken head.
                assert!(
                    code == wanted || code == Some(1007),
                    "case {case}: {bytes:x?}"
                );
                *if code.is_some() {
                    &mut faults
                } else {
                    &mut good
                } += 1;
            }
        }
        println!("{good} good, {faults} faults, {short} unfinished, {strict} strict");
        assert!(good > cases / 50 && faults > cases / 50);
    }
}
