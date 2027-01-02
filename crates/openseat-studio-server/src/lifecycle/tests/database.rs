//! The lease and the readiness over a real Postgres, and over a network that
//! loses connections and answers.
//!
//! They need a server: see `host/database.rs`. The address that a store gets
//! here is that of a small proxy, which a test tells what to lose.

#[path = "../../../../openseat-studio-cli/tests/host/database.rs"]
mod server;

use super::*;
use crate::health::Health;
use openseat_studio_store::{Address, PostgresStore};
use server::Database;
use sqlx::postgres::PgConnectOptions;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};

/// What the network loses.
#[derive(Default)]
struct Losses {
    /// Connections from before the last one of these pass nothing more, and
    /// do not end: what was at the other end is gone without a word.
    gone: AtomicUsize,
    /// The next commit reaches the database, and its answer nobody.
    answer: AtomicBool,
}

struct Network {
    url: String,
    losses: Arc<Losses>,
}

impl Network {
    async fn before(database: &Database) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "postgres://{name}:{}@{}/{name}?sslmode=disable",
            database.password,
            listener.local_addr().unwrap(),
            name = database.name,
        );
        let server: PgConnectOptions = database.url().parse().unwrap();
        let losses = Arc::new(Losses::default());
        tokio::spawn(accept(listener, server, losses.clone()));
        Self { url, losses }
    }

    async fn store(&self, connections: u32) -> Arc<PostgresStore> {
        let address = Address::parse(&self.url).unwrap();
        Arc::new(PostgresStore::connect(&address, connections).await.unwrap())
    }
}

async fn accept(listener: TcpListener, server: PgConnectOptions, losses: Arc<Losses>) {
    while let Ok((near, _)) = listener.accept().await {
        let losses = losses.clone();
        let port = server.get_port();
        match server.get_socket() {
            Some(dir) => {
                let far = UnixStream::connect(dir.join(format!(".s.PGSQL.{port}"))).await;
                tokio::spawn(pass(near, far.unwrap(), losses));
            }
            None => {
                let far = TcpStream::connect((server.get_host(), port)).await;
                tokio::spawn(pass(near, far.unwrap(), losses));
            }
        }
    }
}

/// Passes one connection on until one end closes it.
async fn pass(near: TcpStream, far: impl AsyncRead + AsyncWrite, losses: Arc<Losses>) {
    let of = losses.gone.load(Ordering::SeqCst);
    let (mut from_near, mut to_near) = near.into_split();
    let (mut from_far, mut to_far) = tokio::io::split(far);
    let deaf = AtomicBool::new(false);
    let lost = || losses.gone.load(Ordering::SeqCst) != of;
    let there = async {
        let mut bytes = [0; 16 * 1024];
        while let Ok(count @ 1..) = from_near.read(&mut bytes).await {
            if lost() {
                std::future::pending::<()>().await;
            }
            // With its end: `BEGIN` names a level that begins with this word.
            let commit = bytes[..count].windows(7).any(|word| word == b"COMMIT\0");
            if commit && losses.answer.swap(false, Ordering::SeqCst) {
                deaf.store(true, Ordering::SeqCst);
            }
            if to_far.write_all(&bytes[..count]).await.is_err() {
                return;
            }
        }
    };
    let back = async {
        let mut bytes = [0; 16 * 1024];
        while let Ok(count @ 1..) = from_far.read(&mut bytes).await {
            if lost() || deaf.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if to_near.write_all(&bytes[..count]).await.is_err() {
                return;
            }
        }
    };
    tokio::select! {
        () = there => {}
        () = back => {}
    }
}

const START: Timestamp = Timestamp::from_millis(1_000_000);

fn keeper(store: &Arc<PostgresStore>, ttl: Duration) -> Keeper {
    Keeper::new(store.clone(), Arc::new(FakeClock::at(START)), ttl)
}

/// RECN-02 rule 4: every connection goes dead without a word after the first
/// renewal, as after a failover behind one address, and new ones work. The
/// holder keeps its lease past the moment where it would stop.
async fn survives_dead_connections(ttl: Duration) {
    let Some(database) = Database::new().await else {
        return;
    };
    let network = Network::before(&database).await;
    let store = network.store(10).await;
    let keeper = keeper(&store, ttl);
    let held = keeper.begin(std::future::pending()).await.unwrap().unwrap();
    // More than one connection is open.
    let all = tokio::join!(store.facts(), store.facts(), store.facts());
    all.0.unwrap();
    let nobody = Notify::new();
    let hold = keeper.hold(&held, &nobody);
    tokio::pin!(hold);
    let began = Instant::now();
    let early = tokio::time::timeout(ttl * 2 / 5, &mut hold).await;
    assert!(early.is_err(), "the lease was lost before anything was");
    network.losses.gone.fetch_add(1, Ordering::SeqCst);
    let lost = tokio::time::timeout(ttl, &mut hold).await;
    assert!(lost.is_err(), "lost after {:?}", began.elapsed());
    // The readers have connections that work again too.
    let facts = tokio::time::timeout(seconds(1), store.facts()).await;
    assert!(facts.expect("a read hangs").unwrap().lease_is_own);
    store.close().await;
}

#[tokio::test]
async fn the_shortest_lease_survives_connections_that_go_dead() {
    survives_dead_connections(seconds(6)).await;
}

#[tokio::test]
async fn the_usual_lease_survives_connections_that_go_dead() {
    survives_dead_connections(seconds(30)).await;
}

/// RECN-02 rule 1: the first question of a start gives the lease, and its
/// answer is lost. The start asks again and has it, and does not leave it to
/// nobody until it ends.
#[tokio::test]
async fn a_start_whose_first_answer_is_lost_has_its_lease() {
    let Some(database) = Database::new().await else {
        return;
    };
    let network = Network::before(&database).await;
    let first = network.store(10).await;
    let before = keeper(&first, seconds(30));
    let held = before.begin(std::future::pending()).await.unwrap().unwrap();
    before.release(held).await.unwrap();

    let store = network.store(10).await;
    let keeper = keeper(&store, seconds(30));
    network.losses.answer.store(true, Ordering::SeqCst);
    let began = Instant::now();
    let held = keeper.begin(std::future::pending()).await;
    assert!(!network.losses.answer.load(Ordering::SeqCst), "none lost");
    let held = held.expect("the start has ended").unwrap();
    assert!(began.elapsed() < seconds(15), "{:?}", began.elapsed());
    // One for the start before, one that was lost, and this one.
    assert_eq!(held.lease.epoch, 3);
    assert!(store.facts().await.unwrap().lease_is_own);
    first.close().await;
    store.close().await;
}

/// An account of the database that may have only one connection is told so at
/// the start, and does not get a server whose reads fail. Two are enough for a
/// store that shares them.
#[tokio::test]
async fn an_account_with_one_connection_is_refused_at_the_start() {
    let Some(database) = Database::new().await else {
        return;
    };
    let address = Address::parse(&database.url()).unwrap();
    let limit = async |most: u32| {
        // What was open before counts until the server has seen its end.
        database.cut(true).await;
        let role = &database.name;
        database
            .run(&format!("ALTER ROLE {role} CONNECTION LIMIT {most}"))
            .await;
    };
    limit(1).await;
    let refused = PostgresStore::connect(&address, 1).await;
    let error = refused.err().expect("the start goes on");
    assert_eq!(error.code, ErrorCode::StoreUnavailable);
    assert!(error.message.contains("two connections"), "{error}");

    limit(2).await;
    let store = Arc::new(PostgresStore::connect(&address, 1).await.unwrap());
    let keeper = keeper(&store, seconds(6));
    let held = keeper.begin(std::future::pending()).await.unwrap().unwrap();
    let nobody = Notify::new();
    let reads = async {
        for _ in 0..8 {
            assert!(store.facts().await.unwrap().lease_is_own);
            tokio::time::sleep(seconds(1)).await;
        }
    };
    tokio::select! {
        () = reads => {}
        () = keeper.hold(&held, &nobody) => panic!("the lease was lost"),
    }
    store.close().await;
}

/// OPS-05: with three connections, the smallest number that the configuration
/// takes, a change that takes long keeps no probe waiting.
#[tokio::test]
async fn three_connections_answer_a_probe_during_a_long_change() {
    let Some(database) = Database::new().await else {
        return;
    };
    let address = Address::parse(&database.url()).unwrap();
    let store = Arc::new(PostgresStore::connect(&address, 3).await.unwrap());
    let keeper = keeper(&store, seconds(30));
    keeper.begin(std::future::pending()).await.unwrap().unwrap();
    let health = Health::default();
    keeper.term.extend((keeper.boot)() + seconds(30));
    let _serving = health.serving(store.clone(), keeper.term.clone());
    let change = store.seed("SELECT pg_sleep(4)");
    let probe = async {
        tokio::time::sleep(seconds(2)).await;
        health.is_ready().await
    };
    let (changed, ready) = tokio::join!(change, probe);
    changed.unwrap();
    assert!(ready);
    store.close().await;
}
