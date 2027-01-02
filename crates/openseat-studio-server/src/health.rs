//! The health listener (OPS-05, TOPO-02): two questions of a probe over plain
//! HTTP, and nothing else.
//!
//! It is open from before the store is read until the process ends, so a
//! server that waits for the lease is alive and not ready. Anybody who
//! reaches the port may ask, so an answer has no body: its status says
//! everything.

use crate::lifecycle::Term;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Empty;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use openseat_studio_store::Store;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

/// How long the store may take to answer for a probe. A kubelet waits one
/// second by itself.
const STORE_LIMIT: Duration = Duration::from_millis(800);

/// How long one answer of the store counts. Many probes are one question.
const FRESH: Duration = Duration::from_secs(1);

/// How long a connection may last. It carries one request.
const CONNECTION_LIMIT: Duration = Duration::from_secs(5);

/// How many connections are open at once. More wait, for no longer than those
/// may last, so that strangers cannot make a server look dead for long.
const MOST_CONNECTIONS: usize = 256;

/// Whether this server should get work.
#[derive(Default)]
pub struct Health {
    /// The store, while this server holds the lease and its listeners take
    /// connections.
    serving: Mutex<Option<Under>>,
    /// When the store was asked, and whether it was well.
    asked: tokio::sync::Mutex<Option<(Instant, bool)>>,
}

/// What a server serves with: its store, and the term of its lease.
type Under = (Arc<dyn Store>, Arc<Term>);

/// The time in which a server serves. The end of this value ends it.
pub(crate) struct Serving<'a>(&'a Health);

impl Drop for Serving<'_> {
    fn drop(&mut self) {
        self.0.set(None);
    }
}

impl Health {
    fn set(&self, serving: Option<Under>) {
        *self.serving.lock().unwrap_or_else(PoisonError::into_inner) = serving;
    }

    /// The store, where this server serves and its lease has not run out.
    fn store(&self) -> Option<Arc<dyn Store>> {
        let serving = self.serving.lock().unwrap_or_else(PoisonError::into_inner);
        let (store, term) = serving.as_ref()?;
        term.is_running().then(|| store.clone())
    }

    /// Says that the listeners take connections, under a lease.
    pub(crate) fn serving(&self, store: Arc<dyn Store>, term: Arc<Term>) -> Serving<'_> {
        self.set(Some((store, term)));
        Serving(self)
    }

    /// Whether this server holds the lease, takes connections and reaches a
    /// store of its version. A process that stood still may not know yet that
    /// it lost the lease. So the term of the lease has to run, by a clock that
    /// does not stand still with it, and the store says whose the lease is.
    pub async fn is_ready(&self) -> bool {
        let Some(store) = self.store() else {
            return false;
        };
        let mut asked = self.asked.lock().await;
        let well = match *asked {
            Some((at, well)) if at.elapsed() < FRESH => well,
            _ => {
                // The answer is as old as its question.
                let began = Instant::now();
                let facts = tokio::time::timeout(STORE_LIMIT, store.facts()).await;
                let well = matches!(facts, Ok(Ok(facts))
                    if facts.lease_is_own
                        && facts.schema_version >= facts.binary_schema_version);
                *asked = Some((began, well));
                well && began.elapsed() < FRESH
            }
        };
        // It may have stopped serving meanwhile.
        well && self.store().is_some()
    }

    async fn answer(&self, request: Request<Incoming>) -> Response<Empty<Bytes>> {
        let status = match request.uri().path() {
            "/health/live" | "/health/ready"
                if !matches!(*request.method(), Method::GET | Method::HEAD) =>
            {
                StatusCode::METHOD_NOT_ALLOWED
            }
            "/health/live" => StatusCode::OK,
            "/health/ready" if self.is_ready().await => StatusCode::OK,
            "/health/ready" => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::NOT_FOUND,
        };
        let mut answer = Response::new(Empty::new());
        *answer.status_mut() = status;
        let headers = answer.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if status == StatusCode::METHOD_NOT_ALLOWED {
            headers.insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        }
        answer
    }
}

/// Answers on `listener` until it is dropped.
pub(crate) async fn serve(listener: TcpListener, health: Arc<Health>) {
    let places = Arc::new(Semaphore::new(MOST_CONNECTIONS));
    loop {
        // Nobody closes it.
        let Ok(place) = places.clone().acquire_owned().await else {
            return;
        };
        match listener.accept().await {
            Ok((stream, _)) => {
                let health = health.clone();
                tokio::spawn(async move {
                    let one = connection(stream, health);
                    let _ = tokio::time::timeout(CONNECTION_LIMIT, one).await;
                    drop(place);
                });
            }
            Err(error) => {
                tracing::warn!(%error, "a connection to the health listener was not accepted");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn connection(stream: TcpStream, health: Arc<Health>) {
    let service = service_fn(|request| {
        let health = health.clone();
        async move { Ok::<_, Infallible>(health.answer(request).await) }
    });
    // A client that goes away in the middle is nothing to tell.
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(CONNECTION_LIMIT)
        .max_buf_size(8 * 1024)
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::boot_clock;
    use openseat_studio_store::SqliteStore;
    use openseat_studio_store::repo::Installation as _;
    use openseat_studio_types::id::InstanceId;
    use openseat_studio_types::time::{Clock, SystemClock};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TTL: Duration = Duration::from_secs(30);

    /// A store whose lease this server holds.
    async fn store(dir: &std::path::Path) -> SqliteStore {
        std::fs::create_dir(dir).unwrap();
        let file = dir.join("studio.db");
        let store = SqliteStore::open(&file, Duration::from_secs(5), SystemClock.now())
            .await
            .unwrap();
        let taken = store.take_lease(InstanceId::new(), TTL, SystemClock.now());
        assert!(taken.await.unwrap().is_some());
        store
    }

    /// Ready is what serves, for as long as it serves, and only with a store
    /// that answers.
    #[tokio::test]
    async fn a_server_is_ready_while_it_serves_and_its_store_answers() {
        let id = openseat_studio_types::id::RequestId::new();
        let dir = std::env::temp_dir().join(format!("studio-health-{id}"));
        let store = store(&dir).await;
        let health = Health::default();
        assert!(!health.is_ready().await);
        let serving = health.serving(Arc::new(store.clone()), long());
        assert!(health.is_ready().await);
        drop(serving);
        assert!(!health.is_ready().await, "an answer from before counts");
        let _serving = health.serving(Arc::new(store.clone()), long());
        store.close().await;
        tokio::time::sleep(FRESH).await;
        assert!(!health.is_ready().await);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// RECN-02 rule 7: a server that has not heard yet that another one took
    /// its lease is not ready either.
    #[tokio::test]
    async fn a_server_is_not_ready_with_the_lease_of_another_one() {
        let id = openseat_studio_types::id::RequestId::new();
        let dir = std::env::temp_dir().join(format!("studio-health-{id}"));
        let store = store(&dir).await;
        let health = Health::default();
        let _serving = health.serving(Arc::new(store.clone()), long());
        assert!(health.is_ready().await);
        let file = dir.join("studio.db");
        let other = SqliteStore::open_beside(&file, Duration::from_secs(5)).await;
        let other = other.unwrap();
        let later = SystemClock.now().plus(TTL);
        let taken = other.take_lease(InstanceId::new(), TTL, later).await;
        assert!(taken.unwrap().is_some());
        tokio::time::sleep(FRESH).await;
        assert!(!health.is_ready().await);
        other.close().await;
        store.close().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// AT-DEPL-05-4: a process that stood still has not heard yet that
    /// another one may hold the lease, and its listeners are still open.
    #[tokio::test]
    async fn a_server_whose_lease_ran_out_unseen_is_not_ready() {
        let id = openseat_studio_types::id::RequestId::new();
        let dir = std::env::temp_dir().join(format!("studio-health-{id}"));
        let store = store(&dir).await;
        let health = Health::default();
        let term = Arc::new(Term::default());
        let _serving = health.serving(Arc::new(store.clone()), term.clone());
        assert!(!health.is_ready().await, "there was no lease yet");
        term.extend(boot_clock() + Duration::from_millis(200));
        assert!(health.is_ready().await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!health.is_ready().await);
        term.extend(boot_clock() + FRESH);
        assert!(health.is_ready().await, "it was renewed");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A lease that does not end during a test.
    fn long() -> Arc<Term> {
        let term = Term::default();
        term.extend(boot_clock() + Duration::from_secs(60));
        Arc::new(term)
    }

    /// AT-ADMN-03-4: many probes at once are one question to the store.
    #[tokio::test]
    async fn at_admn_03_4_a_hundred_probes_ask_the_store_once() {
        let id = openseat_studio_types::id::RequestId::new();
        let dir = std::env::temp_dir().join(format!("studio-health-{id}"));
        let store = store(&dir).await;
        let health = Health::default();
        let _serving = health.serving(Arc::new(store.clone()), long());
        let began = Instant::now();
        assert!(health.is_ready().await);
        // A second question would be answered with a no.
        store.close().await;
        for _ in 0..100 {
            let ready = health.is_ready().await;
            assert!(ready || began.elapsed() >= FRESH);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Clients that say nothing do not keep a probe from its answer for
    /// longer than a connection may last.
    #[tokio::test]
    async fn silent_clients_do_not_make_a_server_look_dead() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let answers = tokio::spawn(serve(listener, Arc::default()));
        let mut silent = Vec::new();
        for _ in 0..MOST_CONNECTIONS {
            silent.push(TcpStream::connect(address).await.unwrap());
        }
        let mut probe = TcpStream::connect(address).await.unwrap();
        let request = b"GET /health/live HTTP/1.1\r\nHost: probe\r\n\r\n";
        probe.write_all(request).await.unwrap();
        let mut answer = String::new();
        let read = probe.read_to_string(&mut answer);
        tokio::time::timeout(CONNECTION_LIMIT * 2, read)
            .await
            .expect("an answer")
            .unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        answers.abort();
    }
}
