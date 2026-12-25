//! The relay of a WebSocket: messages between two hops, each of which the
//! proxy ends itself (WSOK-02, WSOK-03).
//!
//! The limits and clocks of a socket stand here. Whether a person may still
//! hold it is asked of a future that the caller gives.

use futures_util::{Sink, Stream};
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, sleep_until, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::error::{Error as WsError, ProtocolError};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Bytes, Message};

/// The largest frame, the largest message, and the most that waits in one
/// direction.
pub(crate) const LIMIT: usize = 16 << 20;
/// What a waiting message counts beside its payload, so that empty messages
/// are bounded too.
const OVERHEAD: usize = 64;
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

/// A stream that knows when bytes last moved.
struct Counted<S> {
    io: S,
    read_at: Instant,
    wrote_at: Instant,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            self.read_at = Instant::now();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = ready!(Pin::new(&mut self.io).poll_write(cx, buf))?;
        if written > 0 {
            self.wrote_at = Instant::now();
        }
        Poll::Ready(Ok(written))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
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

/// One end of the relay, with the messages that wait to be sent to it.
struct Hop<S> {
    ws: WebSocketStream<Counted<S>>,
    queue: VecDeque<Message>,
    /// The bytes of the queue.
    waiting: usize,
    /// The bytes of the message that is handed over and not yet sent.
    sending: usize,
    /// A message of the *other* hop that did not fit here. While it stands,
    /// the other hop is not read.
    held: Option<(Message, Instant)>,
    /// The number in our last ping that no pong answered.
    asked: Option<u64>,
    /// When reading of this hop was taken up again.
    resumed_at: Instant,
}

fn cost(message: &Message) -> usize {
    message.len() + OVERHEAD
}

impl<S: AsyncRead + AsyncWrite + Unpin> Hop<S> {
    async fn new(io: S, role: Role) -> Self {
        let now = Instant::now();
        let config = WebSocketConfig::default()
            .read_buffer_size(16 * 1024)
            .write_buffer_size(0)
            .max_message_size(Some(LIMIT))
            .max_frame_size(Some(LIMIT));
        let io = Counted {
            io,
            read_at: now,
            wrote_at: now,
        };
        Self {
            ws: WebSocketStream::from_raw_socket(io, role, Some(config)).await,
            queue: VecDeque::new(),
            waiting: 0,
            sending: 0,
            held: None,
            asked: None,
            resumed_at: now,
        }
    }

    /// Takes a message to send, or keeps it aside where the bound is met.
    fn take(&mut self, message: Message) {
        let cost = cost(&message);
        let used = self.waiting + self.sending;
        if used > 0 && used + cost > LIMIT {
            self.held = Some((message, Instant::now()));
        } else {
            self.waiting += cost;
            self.queue.push_back(message);
        }
    }

    /// Sends what waits, as far as the peer takes it.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), WsError>> {
        loop {
            // It is ready once the message before is out completely, so there
            // is never more than one outside the queue.
            ready!(Pin::new(&mut self.ws).poll_ready(cx))?;
            ready!(Pin::new(&mut self.ws).poll_flush(cx))?;
            self.sending = 0;
            let Some(message) = self.queue.pop_front() else {
                return Poll::Ready(Ok(()));
            };
            self.sending = cost(&message);
            self.waiting -= self.sending;
            Pin::new(&mut self.ws).start_send(message)?;
        }
    }

    /// The last sign of life. A peer that takes the bytes of a long message
    /// is alive although it has not come to our ping yet.
    fn heard_at(&self) -> Instant {
        let io = self.ws.get_ref();
        let mut at = io.read_at.max(self.resumed_at);
        if self.sending > 0 {
            at = at.max(io.wrote_at);
        }
        at
    }

    /// Since when a direction stands at its bound without a byte leaving.
    fn stalled_since(&self) -> Option<Instant> {
        self.held
            .as_ref()
            .map(|(_, since)| (*since).max(self.ws.get_ref().wrote_at))
    }

    fn ping(&mut self, number: u64) {
        // Behind a message that does not leave, a ping would only pile up.
        if self.sending == 0 {
            let ping = Message::Ping(Bytes::copy_from_slice(&number.to_be_bytes()));
            if Pin::new(&mut self.ws).start_send(ping).is_ok() {
                self.asked = Some(number);
            }
        }
    }

    /// Ends the hop: what waits is delivered where `deliver` says so, then
    /// the close frame goes out and the peer has a moment to answer. Each
    /// wait is bounded, and in the end the stream is dropped.
    async fn finish(mut self, frame: CloseFrame, deliver: bool, broken: bool) {
        if deliver {
            match timeout(CLOSE_WAIT, poll_fn(|cx| self.poll_send(cx))).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) | Err(_) => return,
            }
        }
        // Where the peer closed first, its frame is answered already and this
        // only sends that answer.
        let closing = async {
            let _ = self.ws.close(Some(frame)).await;
            let _ = poll_fn(|cx| Pin::new(&mut self.ws).poll_flush(cx)).await;
            if !broken {
                while let Some(Ok(_)) = poll_fn(|cx| Pin::new(&mut self.ws).poll_next(cx)).await {}
            }
        };
        if timeout(CLOSE_WAIT, closing).await.is_err() {
            return;
        }
        // After a fault the bytes make no sense any more. They are read all
        // the same, because closing with unread bytes can take the close
        // frame away from the peer.
        let io = self.ws.get_mut();
        let _ = timeout(CLOSE_WAIT, async {
            let _ = io.shutdown().await;
            if broken {
                let mut bin = [0; 4096];
                while matches!(io.read(&mut bin).await, Ok(n) if n > 0) {}
            }
        })
        .await;
    }
}

/// How often the peers are asked for a sign of life.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timing {
    pub ping: Duration,
}

struct Relay<B, P, F> {
    /// Told of every message of the browser.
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
/// other one is full now. `Pending` when nothing can be done for now.
fn pump<A, B>(
    from: &mut Hop<A>,
    to: &mut Hop<B>,
    active_at: &mut Instant,
    heard: &mut impl FnMut(&Message),
    cx: &mut Context<'_>,
) -> Poll<Result<bool, Ended>>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    if let Some((message, since)) = to.held.take() {
        to.take(message);
        if let Some((_, at)) = &mut to.held {
            *at = since;
            return Poll::Pending;
        }
        from.resumed_at = Instant::now();
        // It is in the queue now, and only another turn sends it.
        return Poll::Ready(Ok(false));
    }
    let message = match ready!(Pin::new(&mut from.ws).poll_next(cx)) {
        Some(Ok(message)) => message,
        Some(Err(error)) => return Poll::Ready(Err(fault(&error))),
        None => return Poll::Ready(Err(Ended::Gone)),
    };
    match message {
        Message::Text(_) | Message::Binary(_) => {
            *active_at = Instant::now();
            heard(&message);
            to.take(message);
        }
        Message::Ping(_) => *active_at = Instant::now(),
        Message::Pong(payload) => {
            let answer = from.asked.is_some_and(|n| *payload == n.to_be_bytes());
            if answer {
                from.asked = None;
            } else {
                *active_at = Instant::now();
            }
        }
        Message::Close(frame) => return Poll::Ready(Err(Ended::Close(frame))),
        Message::Frame(_) => {}
    }
    Poll::Ready(Ok(to.held.is_some()))
}

fn fault(error: &WsError) -> Ended {
    match error {
        WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake)
        | WsError::Io(_)
        | WsError::ConnectionClosed
        | WsError::AlreadyClosed => Ended::Gone,
        WsError::Capacity(_) => Ended::Fault(CloseCode::Size),
        WsError::Utf8(_) => Ended::Fault(CloseCode::Invalid),
        _ => Ended::Fault(CloseCode::Protocol),
    }
}

impl<B, P, F> Relay<B, P, F>
where
    B: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(&Message),
{
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Step> {
        // A turn is bounded, so that a flood on one socket leaves room for
        // its clocks and for the other sockets of the thread.
        for _ in 0..64 {
            if let Poll::Ready(Err(_)) = self.browser.poll_send(cx) {
                return Poll::Ready(Step::Ended(Side::Browser, Ended::Gone));
            }
            if let Poll::Ready(Err(_)) = self.product.poll_send(cx) {
                return Poll::Ready(Step::Ended(Side::Product, Ended::Gone));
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
                &mut |_: &Message| (),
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
        let frame = || CloseFrame {
            code,
            reason: reason.into(),
        };
        tokio::join!(
            self.browser.finish(frame(), false, false),
            self.product.finish(frame(), false, false),
        );
    }

    /// Ends both hops because one of them ended.
    async fn ended(self, side: Side, ended: Ended) {
        let (frame, broken) = match ended {
            Ended::Close(frame) => (passed_on(frame), false),
            Ended::Fault(code) => {
                tracing::info!(?side, code = u16::from(code), "a peer broke the protocol");
                let reason = "".into();
                (CloseFrame { code, reason }, true)
            }
            Ended::Gone => {
                let (code, reason) = match side {
                    Side::Browser => (CloseCode::Away, "gone"),
                    Side::Product => (CloseCode::Error, "lost"),
                };
                let reason = reason.into();
                (CloseFrame { code, reason }, false)
            }
        };
        let other = frame.clone();
        match side {
            Side::Browser => tokio::join!(
                self.browser.finish(frame, false, broken),
                self.product.finish(other, true, false),
            ),
            Side::Product => tokio::join!(
                self.product.finish(frame, false, broken),
                self.browser.finish(other, true, false),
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
/// message of the browser once.
pub(crate) async fn run<B, P>(
    browser: B,
    product: P,
    timing: Timing,
    guard: impl Future<Output = End>,
    heard: impl FnMut(&Message),
) where
    B: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
{
    let began = Instant::now();
    let mut relay = Relay {
        heard,
        browser: Hop::new(browser, Role::Server).await,
        product: Hop::new(product, Role::Client).await,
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
            dead_at(relay.product.held.is_none(), relay.browser.heard_at()),
            dead_at(relay.browser.held.is_none(), relay.product.heard_at()),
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
                    return relay.ended(side, ended).await;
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
                if past(dead_at(relay.product.held.is_none(), relay.browser.heard_at()))
                    || past(dead_at(relay.browser.held.is_none(), relay.product.heard_at()))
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
    use tokio_tungstenite::tungstenite::protocol::frame::Frame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};

    type Peer = WebSocketStream<DuplexStream>;

    struct Rig {
        browser: Peer,
        product: Peer,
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
        let relay = tokio::spawn(run(near, far, Timing { ping: PING }, guard, |_| ()));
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
    async fn closed(peer: &mut Peer) -> (u16, String) {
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
        async fn pings(peer: &mut Peer) -> (u32, (u16, String)) {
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

    /// AT-PRXY-02-5: too much, sent in fragments.
    #[tokio::test(start_paused = true)]
    async fn a_message_over_the_limit_closes_both_hops() {
        let Rig {
            mut browser,
            mut product,
            relay,
            ..
        } = rig(1 << 20).await;
        let send = async {
            let part = vec![0; LIMIT / 2];
            for (kind, part) in [
                (Data::Binary, part.clone()),
                (Data::Continue, part),
                (Data::Continue, vec![0]),
            ] {
                // The relay may have ended the hop by the last of them.
                let _ = browser.send(data(kind, false, part)).await;
            }
            closed(&mut browser).await
        };
        let (b, p) = tokio::join!(send, async {
            // Not a part of the message, only the close.
            match product.next().await.unwrap().unwrap() {
                Message::Close(Some(frame)) => u16::from(frame.code),
                other => panic!("{other:?}"),
            }
        });
        assert_eq!((b.0, p), (1009, 1009));
        drop((browser, product));
        relay.await.unwrap();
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
}
