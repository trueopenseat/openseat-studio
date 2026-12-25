//! A whole server on a port of its own, with the fake launcher.
#![allow(dead_code)] // Each test file uses a part of it.

use openseat_studio_auth::identity::{Accounts, Lookup};
use openseat_studio_launch::Backends;
use openseat_studio_launch::fake::FakeHost;
use openseat_studio_server::{App, serve};
use openseat_studio_store::{SqliteStore, Store};
use openseat_studio_types::config::{Config, Tls};
use openseat_studio_types::error::Result;
use openseat_studio_types::id::RequestId;
use openseat_studio_types::identity::LookupAnswer;
use openseat_studio_types::launcher::BoxFuture;
use openseat_studio_types::time::{Clock, FakeClock, SystemClock};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub struct Studio {
    pub app: App,
    pub store: SqliteStore,
    pub time: Arc<FakeClock>,
    pub dir: PathBuf,
    pub address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    server: Option<JoinHandle<Result<()>>>,
}

/// Accounts of a host that has every name.
struct Everybody;

impl Lookup for Everybody {
    fn lookup(&self, _: String) -> BoxFuture<'_, Result<LookupAnswer>> {
        Box::pin(async { Ok(LookupAnswer::Failed) })
    }
}

impl Studio {
    /// Joins the parts and starts nothing.
    pub async fn prepare(change: impl FnOnce(&mut Config)) -> Self {
        let dir = std::env::temp_dir().join(format!("studio-{}", RequestId::new()));
        std::fs::create_dir(&dir).unwrap();
        let mut config = Config::parse(
            "[server]\nhost = \"studio.example.org\"\nlisten = \"127.0.0.1:0\"\n\
             [[backends]]\nname = \"host\"\nkind = \"systemd\"\ndefault = true\n\
             [content]\ndomain = \"sessions.example.net\"\n",
        )
        .unwrap();
        config.server.data_dir = dir.clone();
        config.server.keys_dir = dir.join("keys");
        config.store.path = dir.join("studio.db");
        config.agent.unix_socket = dir.join("agent.sock");
        change(&mut config);
        let config = Arc::new(config);
        let time = Arc::new(FakeClock::at(SystemClock.now()));
        let clock: Arc<dyn Clock> = time.clone();
        let store = SqliteStore::open(&config.store.path, Duration::from_secs(5), clock.now())
            .await
            .unwrap();
        let shared: Arc<dyn Store> = Arc::new(store.clone());
        let installation = shared.installation_id().await.unwrap();
        let mut backends = Backends::default();
        backends.insert(
            "host",
            Arc::new(FakeHost::new(time.clone()).launcher("host", installation)),
        );
        let accounts = Accounts::new(
            config.clone(),
            shared.clone(),
            clock.clone(),
            Arc::new(Everybody),
        );
        Self {
            app: App::new(config, shared, clock, accounts, backends),
            store,
            time,
            dir,
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            stop: None,
            server: None,
        }
    }

    /// Starts the server and waits until it listens.
    pub async fn start(change: impl FnOnce(&mut Config)) -> Self {
        let mut studio = Self::prepare(change).await;
        let (stop, stopped) = oneshot::channel::<()>();
        let (listening, listens) = oneshot::channel();
        let app = studio.app.clone();
        let stopped = async {
            let _ = stopped.await;
        };
        studio.server = Some(tokio::spawn(async move {
            serve::drive(app, stopped, Some(listening)).await
        }));
        studio.stop = Some(stop);
        studio.address = listens.await.unwrap();
        studio
    }

    /// Stops the server as a signal does, and waits for its end.
    pub async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        self.server.take().unwrap().await.unwrap().unwrap();
        self.store.close().await;
    }

    /// Sends bytes and reads until the server closes.
    pub async fn raw(&self, request: &str) -> String {
        exchange(TcpStream::connect(self.address).await.unwrap(), request).await
    }

    /// The same over TLS for a server name, with which certificate answered.
    pub async fn tls(&self, name: &str, request: &str) -> (&'static str, String) {
        use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
        let read = |file: &str| CertificateDer::from_pem_file(self.dir.join(file)).unwrap();
        let (studio, content) = (read("studio.pem"), read("content.pem"));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(studio.clone()).unwrap();
        roots.add(content.clone()).unwrap();
        #[allow(deprecated)] // As the server.
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let stream = TcpStream::connect(self.address).await.unwrap();
        let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(name.to_owned()).unwrap(), stream)
            .await
            .unwrap();
        let shown = &stream.get_ref().1.peer_certificates().unwrap()[0];
        let shown = if *shown == studio {
            "studio"
        } else {
            "content"
        };
        (shown, exchange(stream, request).await)
    }
}

impl Drop for Studio {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin, request: &str) -> String {
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut answer));
    let _ = read.await.expect("the server closes the connection");
    String::from_utf8_lossy(&answer).into_owned()
}

/// Makes the two certificates and names them.
pub fn with_tls(config: &mut Config) {
    let dir = config.server.data_dir.clone();
    let made = |file: &str, name: &str| certificate(&dir, file, name);
    config.server.tls = Some(made("studio", "studio.example.org"));
    config.content.tls = Some(made("content", "*.sessions.example.net"));
}

fn certificate(dir: &Path, file: &str, name: &str) -> Tls {
    let made = rcgen::generate_simple_self_signed([name.to_owned()]).unwrap();
    let tls = Tls {
        cert: dir.join(format!("{file}.pem")),
        key_file: dir.join(format!("{file}.key")),
    };
    std::fs::write(&tls.cert, made.cert.pem()).unwrap();
    std::fs::write(&tls.key_file, made.key_pair.serialize_pem()).unwrap();
    tls
}
