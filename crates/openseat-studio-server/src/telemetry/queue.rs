//! Spans and lines of the log on their way to the collector. They go into a
//! bounded queue, and one thread for each signal takes batches from it. What
//! does not fit is dropped and told, and whoever brings it never waits.
//!
//! Adapted from the Hub, `crates/openseat-telemetry/src/export.rs` at
//! 4689afc401cec0114899cb0c1bb891bb3dc08c6b. The queue of the SDK tells only
//! once that it dropped something, and variables of the environment set it.

use super::exports::{Exports, Signal};
use opentelemetry::InstrumentationScope;
use opentelemetry_sdk::error::{OTelSdkError, OTelSdkResult};
use opentelemetry_sdk::logs::{LogBatch, LogExporter, LogProcessor, SdkLogRecord};
use opentelemetry_sdk::trace::{Span, SpanData, SpanExporter, SpanProcessor};
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::Duration;

/// How long a flush may take. Only a test asks for one.
const FLUSH_LIMIT: Duration = Duration::from_secs(20);

/// How long an exporter may take for its own end.
const END_LIMIT: Duration = Duration::from_secs(1);

/// The sizes and times of one queue.
#[derive(Clone, Copy, Debug)]
pub(super) struct Sizes {
    /// Items held at most. More are dropped.
    capacity: usize,
    /// Items in one export.
    batch: usize,
    /// The longest that an item waits before it is exported.
    delay: Duration,
}

impl Default for Sizes {
    fn default() -> Self {
        Self {
            capacity: 4096,
            batch: 512,
            delay: Duration::from_secs(2),
        }
    }
}

/// What the thread does with a batch. How it went is noted there.
pub(super) trait Sink<T>: Send + 'static {
    fn export(&mut self, batch: Vec<T>);
    fn shut_down(&mut self);
}

struct State<T> {
    items: VecDeque<T>,
    flushes_asked: u64,
    flushes_done: u64,
    /// No new items; export what is queued, then stop.
    closing: bool,
    /// Stop after the export that runs, and drop the rest.
    abandon: bool,
    stopped: bool,
}

struct Shared<T> {
    state: Mutex<State<T>>,
    /// Wakes the thread.
    work: Condvar,
    /// Wakes those who wait for a flush or for the end.
    progress: Condvar,
    sizes: Sizes,
    signal: Signal,
    exports: Arc<Exports>,
}

impl<T> Shared<T> {
    /// The state, also after a panic elsewhere: telemetry does not take the
    /// process down with it.
    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until `done`, and gives the state, or none after `limit`.
    fn wait(&self, limit: Duration, done: impl Fn(&State<T>) -> bool) -> bool {
        let state = self.lock();
        let (_state, waited) = self
            .progress
            .wait_timeout_while(state, limit, |state| !done(state))
            .unwrap_or_else(PoisonError::into_inner);
        !waited.timed_out()
    }
}

/// The side of whoever brings something.
pub(super) struct Queue<T>(Arc<Shared<T>>);

impl<T> std::fmt::Debug for Queue<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Queue").field(&self.0.signal).finish()
    }
}

impl<T: Send + 'static> Queue<T> {
    /// Starts the thread.
    fn start(
        signal: Signal,
        sizes: Sizes,
        exports: Arc<Exports>,
        sink: impl Sink<T>,
    ) -> std::io::Result<Self> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                items: VecDeque::new(),
                flushes_asked: 0,
                flushes_done: 0,
                closing: false,
                abandon: false,
                stopped: false,
            }),
            work: Condvar::new(),
            progress: Condvar::new(),
            sizes,
            signal,
            exports,
        });
        let of_thread = shared.clone();
        thread::Builder::new()
            .name(format!("otlp-{signal:?}").to_lowercase())
            .spawn(move || work(&of_thread, sink))?;
        Ok(Self(shared))
    }

    /// Queues an item, or drops it where the queue is full.
    fn push(&self, item: T) {
        let Sizes {
            capacity, batch, ..
        } = self.0.sizes;
        let mut state = self.0.lock();
        // At the end of the process nothing more is sent.
        if state.closing || state.stopped {
            return;
        }
        if state.items.len() >= capacity {
            drop(state);
            self.0.exports.overflowed(self.0.signal);
            return;
        }
        state.items.push_back(item);
        let wake = state.items.len() >= batch;
        drop(state);
        if wake {
            self.0.work.notify_one();
        }
    }

    /// Exports what is queued now.
    fn flush(&self, limit: Duration) -> OTelSdkResult {
        let mut state = self.0.lock();
        state.flushes_asked += 1;
        let wanted = state.flushes_asked;
        drop(state);
        self.0.work.notify_one();
        let done = self
            .0
            .wait(limit, |s| s.flushes_done >= wanted || s.stopped);
        done.then_some(()).ok_or(OTelSdkError::Timeout(limit))
    }

    /// Exports what is queued and stops the thread. After `limit` the rest is
    /// dropped, and the thread ends by itself after the export that it is in.
    fn close(&self, limit: Duration) -> OTelSdkResult {
        self.0.lock().closing = true;
        self.0.work.notify_one();
        if self.0.wait(limit, |s| s.stopped) {
            return Ok(());
        }
        let mut state = self.0.lock();
        state.abandon = true;
        let lost = state.items.len();
        state.items.clear();
        drop(state);
        self.0.work.notify_one();
        if lost > 0 {
            let signal = self.0.signal;
            tracing::warn!(
                ?signal,
                lost,
                "the server ends before the collector took everything"
            );
        }
        Err(OTelSdkError::Timeout(limit))
    }
}

/// Lets the thread end where nobody closed the queue.
impl<T> Drop for Queue<T> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.closing = true;
        state.abandon = true;
        drop(state);
        self.0.work.notify_one();
    }
}

fn work<T>(shared: &Shared<T>, mut sink: impl Sink<T>) {
    let Sizes { batch, delay, .. } = shared.sizes;
    loop {
        let state = shared.lock();
        let idle = |s: &mut State<T>| {
            s.items.len() < batch && s.flushes_done == s.flushes_asked && !s.closing && !s.abandon
        };
        let (mut state, _) = shared
            .work
            .wait_timeout_while(state, delay, idle)
            .unwrap_or_else(PoisonError::into_inner);
        if state.abandon {
            break;
        }
        let asked = state.flushes_asked;
        let take = state.items.len().min(batch);
        let items: Vec<T> = state.items.drain(..take).collect();
        drop(state);

        if !items.is_empty() {
            sink.export(items);
        }
        shared.exports.tell_overflow(shared.signal);

        let mut state = shared.lock();
        if state.items.is_empty() {
            state.flushes_done = asked;
            shared.progress.notify_all();
            if state.closing {
                break;
            }
        }
    }
    // Before the end is told: a process that ends right after it does not cut
    // the end of the exporter short.
    sink.shut_down();
    let mut state = shared.lock();
    state.items.clear();
    state.stopped = true;
    drop(state);
    shared.progress.notify_all();
}

/// Runs a future on this thread, which belongs to no runtime.
fn block_on<F: Future>(future: F) -> F::Output {
    struct Unpark(thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

struct Spans<E>(E);

impl<E: SpanExporter + 'static> Sink<SpanData> for Spans<E> {
    fn export(&mut self, batch: Vec<SpanData>) {
        let _ = block_on(self.0.export(batch));
    }
    fn shut_down(&mut self) {
        let _ = self.0.shutdown_with_timeout(END_LIMIT);
    }
}

/// The spans on their way to `exporter`.
pub(super) fn spans(
    exporter: impl SpanExporter + 'static,
    exports: Arc<Exports>,
) -> std::io::Result<Queue<SpanData>> {
    Queue::start(Signal::Traces, Sizes::default(), exports, Spans(exporter))
}

impl SpanProcessor for Queue<SpanData> {
    fn on_start(&self, _span: &mut Span, _context: &opentelemetry::Context) {}
    fn on_end(&self, span: SpanData) {
        self.push(span);
    }
    fn force_flush(&self) -> OTelSdkResult {
        self.flush(FLUSH_LIMIT)
    }
    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.close(timeout)
    }
}

type Line = (SdkLogRecord, InstrumentationScope);

struct Lines<E>(E);

impl<E: LogExporter + 'static> Sink<Line> for Lines<E> {
    fn export(&mut self, batch: Vec<Line>) {
        let batch: Vec<_> = batch.iter().map(|(line, scope)| (line, scope)).collect();
        let _ = block_on(self.0.export(LogBatch::new(&batch)));
    }
    fn shut_down(&mut self) {
        let _ = self.0.shutdown_with_timeout(END_LIMIT);
    }
}

/// The lines of the log on their way to `exporter`.
pub(super) fn lines(
    exporter: impl LogExporter + 'static,
    exports: Arc<Exports>,
) -> std::io::Result<Queue<Line>> {
    Queue::start(Signal::Logs, Sizes::default(), exports, Lines(exporter))
}

impl LogProcessor for Queue<Line> {
    fn emit(&self, line: &mut SdkLogRecord, scope: &InstrumentationScope) {
        self.push((line.clone(), scope.clone()));
    }
    fn force_flush(&self) -> OTelSdkResult {
        self.flush(FLUSH_LIMIT)
    }
    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.close(timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Instant;

    const LONG: Duration = Duration::from_secs(60);

    /// A sink that keeps what it gets, and can be slow.
    #[derive(Clone, Default)]
    struct Kept {
        got: Arc<Mutex<Vec<Vec<u32>>>>,
        slow_ms: Arc<AtomicU64>,
        shut: Arc<AtomicBool>,
    }

    impl Kept {
        fn all(&self) -> Vec<u32> {
            self.got.lock().unwrap().concat()
        }
        fn slow(&self, ms: u64) {
            self.slow_ms.store(ms, Ordering::SeqCst);
        }
        fn is_shut(&self) -> bool {
            self.shut.load(Ordering::SeqCst)
        }
    }

    impl Sink<u32> for Kept {
        fn export(&mut self, batch: Vec<u32>) {
            thread::sleep(Duration::from_millis(self.slow_ms.load(Ordering::SeqCst)));
            self.got.lock().unwrap().push(batch);
        }
        fn shut_down(&mut self) {
            self.shut.store(true, Ordering::SeqCst);
        }
    }

    fn queue(
        capacity: usize,
        batch: usize,
        delay: Duration,
        kept: &Kept,
    ) -> (Queue<u32>, Arc<Exports>) {
        let exports = Arc::new(Exports::default());
        let sizes = Sizes {
            capacity,
            batch,
            delay,
        };
        let queue = Queue::start(Signal::Traces, sizes, exports.clone(), kept.clone());
        (queue.unwrap(), exports)
    }

    fn until(what: impl Fn() -> bool) {
        let began = Instant::now();
        while !what() {
            assert!(began.elapsed() < LONG);
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn items_are_exported_in_order_in_batches_of_the_set_size() {
        let kept = Kept::default();
        let (queue, exports) = queue(100, 10, LONG, &kept);
        for i in 0..35 {
            queue.push(i);
        }
        queue.flush(LONG).unwrap();
        assert!(kept.got.lock().unwrap().iter().all(|b| b.len() <= 10));
        assert_eq!(kept.all(), (0..35).collect::<Vec<_>>());
        assert_eq!(exports.last().1, None);
    }

    #[test]
    fn an_item_is_exported_after_the_delay_without_a_flush() {
        let kept = Kept::default();
        let (queue, _) = queue(100, 10, Duration::from_millis(50), &kept);
        queue.push(1);
        until(|| kept.all() == [1]);
    }

    #[test]
    fn what_does_not_fit_is_dropped_and_told_and_nobody_waits() {
        let kept = Kept::default();
        kept.slow(300);
        let (queue, exports) = queue(50, 10, LONG, &kept);
        let began = Instant::now();
        for i in 0..10_000 {
            queue.push(i);
        }
        assert!(began.elapsed() < Duration::from_secs(2));
        let error = exports.last().1.unwrap();
        assert!(error.starts_with("traces: more came"), "{error}");
        kept.slow(0);
        queue.close(LONG).unwrap();
        let sent = kept.all().len();
        assert!((50..10_000).contains(&sent), "{sent}");
    }

    #[test]
    fn closing_exports_the_rest_and_ends_the_exporter() {
        let kept = Kept::default();
        let (queue, exports) = queue(100, 10, LONG, &kept);
        for i in 0..7 {
            queue.push(i);
        }
        queue.close(LONG).unwrap();
        assert_eq!(kept.all().len(), 7);
        assert!(kept.is_shut());
        // Nobody waits for what comes after the end.
        queue.push(8);
        queue.flush(LONG).unwrap();
        queue.close(LONG).unwrap();
        assert_eq!((kept.all().len(), exports.last().1), (7, None));
    }

    #[test]
    fn closing_returns_at_its_limit_where_the_exporter_is_stuck() {
        let kept = Kept::default();
        kept.slow(1500);
        let (queue, _) = queue(100, 1, LONG, &kept);
        for i in 0..20 {
            queue.push(i);
        }
        let began = Instant::now();
        queue.close(Duration::from_millis(100)).unwrap_err();
        assert!(began.elapsed() < Duration::from_secs(1));
        until(|| kept.is_shut());
        assert!(kept.all().len() <= 1);
    }

    #[test]
    fn a_flush_gives_up_at_its_limit() {
        let kept = Kept::default();
        kept.slow(2000);
        let (queue, _) = queue(100, 10, LONG, &kept);
        queue.push(1);
        let began = Instant::now();
        queue.flush(Duration::from_millis(50)).unwrap_err();
        assert!(began.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_queue_that_nobody_closes_ends_its_thread() {
        let kept = Kept::default();
        let (queue, _) = queue(100, 10, LONG, &kept);
        queue.push(1);
        drop(queue);
        until(|| kept.is_shut());
    }

    #[test]
    fn a_future_that_another_thread_wakes_is_gone_on_with() {
        let (send, receive) = tokio::sync::oneshot::channel();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            send.send(7).unwrap();
        });
        assert_eq!(block_on(receive), Ok(7));
    }
}
