//! The load of experiment X-28.
//!
//! `bench products DIR`                      the services behind the agent
//! `bench hop LISTEN TO [MBIT DELAY_MS]`     an HTTP reverse proxy, which can
//!                                           also act as a slow network path
//! `bench load LISTEN SECRET_FILE DIR DIRECTION SECONDS [WINDOW_GROWTH]`
//!                                           the Studio's end and the load
//!
//! DIRECTION is `down` (from the session), `up` or `idle` (no transfer).

use std::convert::Infallible;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use agent_channel::{ChannelStream, DataStream, Session, WindowLimit, accept};
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy, copy_bidirectional, split,
};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::Mutex;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until};

const TRANSFER: u64 = 1024 * 1024 * 1024;
const REQUEST_STREAMS: usize = 200;
const REQUEST_SIZE: usize = 2048;
const KEY_INTERVAL: Duration = Duration::from_millis(50);
const COPY_BUFFER: usize = 64 * 1024;

type AnyError = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> Result<(), AnyError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["products", dir] => products(Path::new(dir)).await,
        ["hop", listen, to] => hop(listen, to, None).await,
        ["hop", listen, to, mbit, delay_ms] => {
            let path = SlowPath {
                bytes_per_second: mbit.parse::<u64>()? * 1_000_000 / 8,
                delay: Duration::from_millis(delay_ms.parse()?),
            };
            hop(listen, to, Some(path)).await
        }
        ["load", listen, secret, dir, direction, seconds] => {
            let run = Run::new(dir, direction, seconds, WindowLimit::CrateDefault)?;
            load(listen, secret, run).await
        }
        ["load", listen, secret, dir, direction, seconds, growth] => {
            let window = WindowLimit::Growth(growth.parse()?);
            load(listen, secret, Run::new(dir, direction, seconds, window)?).await
        }
        _ => Err("see the head of bench.rs for the arguments".into()),
    }
}

// ---- the services behind the agent ----

async fn products(dir: &Path) -> Result<(), AnyError> {
    let echo = UnixListener::bind(dir.join("echo.sock"))?;
    let request = UnixListener::bind(dir.join("request.sock"))?;
    let bulk = UnixListener::bind(dir.join("bulk.sock"))?;
    tokio::select! {
        error = serve(echo, serve_echo) => Err(error.into()),
        error = serve(request, serve_request) => Err(error.into()),
        error = serve(bulk, serve_bulk) => Err(error.into()),
    }
}

async fn serve<F>(listener: UnixListener, handle: fn(UnixStream) -> F) -> io::Error
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    loop {
        match listener.accept().await {
            Ok((io, _)) => tokio::spawn(handle(io)),
            Err(error) => return error,
        };
    }
}

async fn serve_echo(mut io: UnixStream) -> io::Result<()> {
    let (mut reader, mut writer) = io.split();
    copy(&mut reader, &mut writer).await.map(drop)
}

async fn serve_request(mut io: UnixStream) -> io::Result<()> {
    let mut body = [0; REQUEST_SIZE];
    io.read_exact(&mut body).await?;
    io.write_all(&body).await
}

/// `D` and a length asks for bytes; `U` and a length announces them, and one
/// byte comes back when all have arrived.
async fn serve_bulk(mut io: UnixStream) -> io::Result<()> {
    let direction = io.read_u8().await?;
    let length = io.read_u64().await?;
    if direction == b'D' {
        write_zeros(&mut io, length).await
    } else {
        read_exactly(&mut io, length).await?;
        io.write_u8(1).await
    }
}

async fn write_zeros<W: AsyncWrite + Unpin>(io: &mut W, mut length: u64) -> io::Result<()> {
    let zeros = vec![0; COPY_BUFFER];
    while length > 0 {
        let n = length.min(COPY_BUFFER as u64) as usize;
        io.write_all(&zeros[..n]).await?;
        length -= n as u64;
    }
    io.flush().await
}

async fn read_exactly<R: AsyncRead + Unpin>(io: &mut R, mut length: u64) -> io::Result<()> {
    let mut buffer = vec![0; COPY_BUFFER];
    while length > 0 {
        let wanted = length.min(COPY_BUFFER as u64) as usize;
        let n = io.read(&mut buffer[..wanted]).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        length -= n as u64;
    }
    Ok(())
}

// ---- the HTTP reverse proxy ----

#[derive(Clone, Copy)]
struct SlowPath {
    bytes_per_second: u64,
    delay: Duration,
}

async fn hop(listen: &str, to: &str, path: Option<SlowPath>) -> Result<(), AnyError> {
    let listener = TcpListener::bind(listen).await?;
    let to: Arc<str> = to.into();
    loop {
        let (io, _) = listener.accept().await?;
        io.set_nodelay(true)?;
        let to = Arc::clone(&to);
        tokio::spawn(async move {
            let service = hyper::service::service_fn(|request| forward(request, &to, path));
            let connection = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(io), service)
                .with_upgrades();
            if let Err(error) = connection.await {
                eprintln!("hop: {error}");
            }
        });
    }
}

async fn forward(
    request: Request<Incoming>,
    to: &str,
    path: Option<SlowPath>,
) -> Result<Response<http_body_util::Empty<bytes::Bytes>>, Infallible> {
    Ok(upgrade(request, to, path).await.unwrap_or_else(|error| {
        eprintln!("hop: {error}");
        let mut response = Response::new(http_body_util::Empty::new());
        *response.status_mut() = StatusCode::BAD_GATEWAY;
        response
    }))
}

async fn upgrade(
    mut request: Request<Incoming>,
    to: &str,
    path: Option<SlowPath>,
) -> Result<Response<http_body_util::Empty<bytes::Bytes>>, AnyError> {
    let near = hyper::upgrade::on(&mut request);
    let io = TcpStream::connect(to).await?;
    io.set_nodelay(true)?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(connection.with_upgrades());
    let mut answer = sender.send_request(request).await?;
    if answer.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Err(format!("the server answered {}", answer.status()).into());
    }
    let far = hyper::upgrade::on(&mut answer);
    tokio::spawn(async move {
        let (Ok(near), Ok(far)) = tokio::join!(near, far) else {
            return;
        };
        let (mut near, mut far) = (TokioIo::new(near), TokioIo::new(far));
        match path {
            None => drop(copy_bidirectional(&mut near, &mut far).await),
            Some(path) => {
                let (near_reader, near_writer) = split(near);
                let (far_reader, far_writer) = split(far);
                tokio::select! {
                    _ = path.carry(near_reader, far_writer) => {}
                    _ = path.carry(far_reader, near_writer) => {}
                }
            }
        }
    });
    let mut response = Response::new(http_body_util::Empty::new());
    *response.status_mut() = answer.status();
    *response.headers_mut() = std::mem::take(answer.headers_mut());
    Ok(response)
}

impl SlowPath {
    /// Carries one direction at the rate, each byte later by the delay.
    ///
    /// What waits for the rate stays in the socket of the sender, as it does
    /// in front of a slow link. The path itself holds what is in flight.
    async fn carry<R, W>(self, mut from: R, mut to: W) -> io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        const PIECE: usize = 4096;
        let (sender, mut in_flight) = tokio::sync::mpsc::unbounded_channel();
        let read = async move {
            let mut free_at = Instant::now();
            loop {
                let mut piece = vec![0; PIECE];
                let n = from.read(&mut piece).await?;
                if n == 0 {
                    return io::Result::Ok(());
                }
                piece.truncate(n);
                let on_the_wire = n as u64 * 1_000_000_000 / self.bytes_per_second;
                free_at = free_at.max(Instant::now()) + Duration::from_nanos(on_the_wire);
                // The timer of tokio has steps of 1 ms, so sleep only when a
                // whole step is due.
                if free_at > Instant::now() + Duration::from_millis(1) {
                    sleep_until(free_at).await;
                }
                if sender.send((free_at + self.delay, piece)).is_err() {
                    return Ok(());
                }
            }
        };
        let write = async move {
            while let Some((arrives_at, piece)) = in_flight.recv().await {
                sleep_until(arrives_at).await;
                to.write_all(&piece).await?;
                to.flush().await?;
            }
            io::Result::Ok(())
        };
        tokio::try_join!(read, write).map(drop)
    }
}

// ---- the load ----

#[derive(Clone, Copy, PartialEq)]
enum Direction {
    Down,
    Up,
    Idle,
}

struct Run {
    dir: Arc<Path>,
    direction: Direction,
    time: Duration,
    window: WindowLimit,
}

impl Run {
    fn new(
        dir: &str,
        direction: &str,
        seconds: &str,
        window: WindowLimit,
    ) -> Result<Self, AnyError> {
        Ok(Self {
            dir: Path::new(dir).into(),
            direction: match direction {
                "down" => Direction::Down,
                "up" => Direction::Up,
                "idle" => Direction::Idle,
                _ => return Err("the direction is down, up or idle".into()),
            },
            time: Duration::from_secs(seconds.parse()?),
            window,
        })
    }
}

#[derive(Default)]
struct Samples(Mutex<Vec<Duration>>);

impl Samples {
    async fn add(&self, sample: Duration) {
        self.0.lock().await.push(sample);
    }

    /// Count, p50, p99 and maximum, in milliseconds.
    async fn summary(&self) -> serde_json::Value {
        let mut samples = self.0.lock().await;
        samples.sort_unstable();
        let at = |share: f64| {
            let rank = (samples.len() as f64 * share).ceil() as usize;
            samples
                .get(rank.saturating_sub(1))
                .map_or(f64::NAN, |sample| sample.as_secs_f64() * 1000.0)
        };
        serde_json::json!({
            "n": samples.len(), "p50": at(0.5), "p99": at(0.99), "max": at(1.0),
        })
    }
}

struct Load {
    session: Session,
    dir: Arc<Path>,
    over: AtomicBool,
    first_byte: Samples,
    echo: Samples,
    request: Samples,
    transferred: AtomicU64,
}

impl Load {
    async fn open(&self, socket: &str) -> Result<DataStream, AnyError> {
        let target = serde_json::json!({ "path": self.dir.join(socket) });
        let asked = Instant::now();
        let stream = self.session.open("unix", target, socket.to_owned()).await?;
        self.first_byte.add(asked.elapsed()).await;
        Ok(stream)
    }

    fn is_over(&self) -> bool {
        self.over.load(Ordering::Relaxed)
    }

    /// One byte every 50 ms; the time until each returns.
    async fn type_keys(&self) -> Result<(), AnyError> {
        let mut stream = self.open("echo.sock").await?;
        let mut ticks = interval(KEY_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        while !self.is_over() {
            ticks.tick().await;
            let pressed = Instant::now();
            send(&mut stream.io, b"k").await?;
            stream.io.read_u8().await?;
            self.echo.add(pressed.elapsed()).await;
        }
        Ok(())
    }

    /// One request stream after the other; the time from the opening of each
    /// to the end of its answer.
    async fn make_requests(&self) -> Result<(), AnyError> {
        let mut body = [0; REQUEST_SIZE];
        while !self.is_over() {
            let asked = Instant::now();
            let mut stream = self.open("request.sock").await?;
            send(&mut stream.io, &body).await?;
            stream.io.read_exact(&mut body).await?;
            self.request.add(asked.elapsed()).await;
            // The stream counts against the limit until both ends have closed.
            stream.io.shutdown().await?;
            stream.io.read_to_end(&mut Vec::new()).await?;
        }
        Ok(())
    }

    async fn transfer(&self, direction: Direction) -> Result<(), AnyError> {
        let mut stream = self.open("bulk.sock").await?;
        let letter = if direction == Direction::Down {
            b'D'
        } else {
            b'U'
        };
        stream.io.write_u8(letter).await?;
        stream.io.write_u64(TRANSFER).await?;
        stream.io.flush().await?;
        if direction == Direction::Down {
            let mut buffer = vec![0; COPY_BUFFER];
            while !self.is_over() {
                let n = stream.io.read(&mut buffer).await?;
                if n == 0 {
                    break;
                }
                self.transferred.fetch_add(n as u64, Ordering::Relaxed);
            }
        } else {
            let zeros = vec![0; COPY_BUFFER];
            let mut left = TRANSFER;
            while left > 0 && !self.is_over() {
                stream.io.write_all(&zeros).await?;
                left -= COPY_BUFFER as u64;
                self.transferred
                    .fetch_add(COPY_BUFFER as u64, Ordering::Relaxed);
            }
            if left == 0 {
                stream.io.flush().await?;
                stream.io.read_u8().await?;
            }
        }
        Ok(())
    }
}

async fn send(io: &mut ChannelStream, bytes: &[u8]) -> io::Result<()> {
    io.write_all(bytes).await?;
    io.flush().await
}

async fn load(listen: &str, secret_file: &str, run: Run) -> Result<(), AnyError> {
    let secret = std::fs::read_to_string(secret_file)?.trim().to_owned();
    let session = if let Some(path) = listen.strip_prefix("unix:") {
        let (io, _) = UnixListener::bind(path)?.accept().await?;
        Session::start(accept(io, |given| given == secret).await?, run.window).await?
    } else {
        let (io, _) = TcpListener::bind(listen).await?.accept().await?;
        io.set_nodelay(true)?;
        Session::start(accept(io, |given| given == secret).await?, run.window).await?
    };
    let load = Arc::new(Load {
        session,
        dir: run.dir,
        over: AtomicBool::new(false),
        first_byte: Samples::default(),
        echo: Samples::default(),
        request: Samples::default(),
        transferred: AtomicU64::new(0),
    });

    // The transfer starts first, so that every sample is taken beside it.
    let direction = run.direction;
    let transfers = tokio::spawn({
        let load = Arc::clone(&load);
        async move {
            let mut times = Vec::new();
            while direction != Direction::Idle && !load.is_over() {
                let started = Instant::now();
                load.transfer(direction).await?;
                if !load.is_over() {
                    times.push(started.elapsed().as_secs_f64());
                }
            }
            Ok::<_, AnyError>(times)
        }
    });
    let started = Instant::now();
    let mut workers = tokio::task::JoinSet::new();
    let typist = Arc::clone(&load);
    workers.spawn(async move { typist.type_keys().await });
    if direction != Direction::Idle {
        for _ in 0..REQUEST_STREAMS {
            let load = Arc::clone(&load);
            workers.spawn(async move { load.make_requests().await });
        }
    }
    tokio::time::sleep(run.time).await;
    load.over.store(true, Ordering::Relaxed);
    let elapsed = started.elapsed().as_secs_f64();
    let mut errors = std::collections::BTreeMap::<String, u32>::new();
    while let Some(worker) = workers.join_next().await {
        if let Err(error) = worker? {
            *errors.entry(error.to_string()).or_insert(0) += 1;
        }
    }
    let transfer_seconds = transfers.await??;
    let megabytes = load.transferred.load(Ordering::Relaxed) as f64 / 1e6;
    println!(
        "{}",
        serde_json::json!({
            "echo_ms": load.echo.summary().await,
            "request_ms": load.request.summary().await,
            "first_byte_ms": load.first_byte.summary().await,
            "transfer_mb_per_s": megabytes / elapsed,
            "transfer_1gib_s": transfer_seconds,
            "errors": errors,
        })
    );
    Ok(())
}
