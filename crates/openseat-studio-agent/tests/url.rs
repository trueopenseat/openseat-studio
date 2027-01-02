//! The agent that dials a URL (AGNT-01, DL-433), and the one whose bootstrap
//! file is a Secret (DL-421), as a process.

mod common;

use common::*;
use openseat_studio_types::agent::{AgentFrame, BootstrapFile, ServerFrame};
use openseat_studio_types::api::PROBLEM_JSON;
use openseat_studio_types::kubernetes::pod::{Probe, session_command};
use openseat_studio_types::names::{AGENT_PATH, BOOTSTRAP_ENV, BOOTSTRAP_FILE};
use openseat_studio_types::secret::AgentSecretKind;
use rcgen::{BasicConstraints, CertificateParams, CertifiedKey, IsCa, KeyPair};
use rustix::process::Signal;
use rustls::pki_types::PrivateKeyDer;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// The product, when a plan of these tests starts this program.
#[test]
fn product() {
    run_product();
}

/// An authority that signs certificates of servers.
struct Authority(CertifiedKey);

impl Authority {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key_pair = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        Self(CertifiedKey { cert, key_pair })
    }

    fn pem(&self) -> String {
        self.0.cert.pem()
    }

    fn acceptor(&self, name: &str) -> TlsAcceptor {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .signed_by(&key, &self.0.cert, &self.0.key_pair)
            .unwrap();
        let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        #[allow(deprecated)] // As the agent.
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        TlsAcceptor::from(Arc::new(config))
    }
}

/// The endpoint behind a URL.
struct Endpoint {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    port: u16,
}

impl Endpoint {
    async fn new(authority: &Authority, name: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self {
            port: listener.local_addr().unwrap().port(),
            acceptor: authority.acceptor(name),
            listener,
        }
    }

    fn url(&self) -> String {
        format!("https://localhost:{}{AGENT_PATH}", self.port)
    }

    /// Takes a dial and its TLS.
    async fn tls(&self) -> std::io::Result<TlsStream<TcpStream>> {
        let (io, _) = within("a dial", self.listener.accept()).await.unwrap();
        within("TLS", self.acceptor.accept(io)).await
    }

    async fn accept(&self) -> Greeting {
        let io = self.tls().await.unwrap();
        // It offers nothing but what it speaks.
        assert_eq!(io.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
        greet(io, &format!("localhost:{}", self.port)).await
    }

    /// Answers a dial before the upgrade and gives the secret of it.
    async fn answer(&self, head: &str) -> String {
        let mut io = self.tls().await.unwrap();
        let mut asked = Vec::new();
        while !asked.ends_with(b"\r\n\r\n") {
            asked.push(within("a request", io.read_u8()).await.unwrap());
        }
        let answer = format!("HTTP/1.1 {head}\r\nContent-Length: 0\r\n\r\n");
        io.write_all(answer.as_bytes()).await.unwrap();
        io.flush().await.unwrap();
        let asked = String::from_utf8(asked).unwrap();
        asked.split("Bearer ").nth(1).unwrap()[..51].to_owned()
    }
}

/// The head of a refusal by the Studio itself.
fn refusal(status: u16) -> String {
    format!("{status} No\r\nContent-Type: {PROBLEM_JSON}")
}

/// The material of a host for a URL.
fn material(host: &Host, url: &str, anchor: &str) -> BootstrapFile {
    BootstrapFile {
        url: Some(url.to_owned()),
        unix_socket: None,
        trust_anchor: anchor.to_owned(),
        ..BootstrapFile::from(&host.material)
    }
}

/// Whether nobody came to a listener until now.
async fn is_untouched(listener: &TcpListener) -> bool {
    let came = tokio::time::timeout(Duration::from_millis(200), listener.accept());
    came.await.is_err()
}

/// AT-SESS-11-10 and AT-SESS-11-1 by a URL: from the dial over a cut to the
/// stop, with the authority of the image and a proxy in the environment.
#[tokio::test]
async fn a_session_over_a_url_from_its_start_to_its_stop() {
    let host = Host::new();
    let authority = Authority::new();
    let endpoint = Endpoint::new(&authority, "localhost").await;
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to_proxy = format!("http://{}", proxy.local_addr().unwrap());
    host.place(&material(&host, &endpoint.url(), &authority.pem()));
    let mut command = host.command();
    for name in ["https_proxy", "HTTPS_PROXY", "ALL_PROXY", "wss_proxy"] {
        command.env(name, &to_proxy);
    }
    let mut agent = host.watch(command);

    let greeting = endpoint.accept().await;
    assert_eq!(greeting.bearer, host.material.launch_token.expose());
    let mut channel = greeting.welcome(&welcome(true)).await;
    let plan = host.plan(&[]);
    channel.send(ServerFrame::Plan(Box::new(plan))).await;
    channel.ready().await;
    let answer = channel.get(unix(&host.product_socket()), "/x").await;
    let secret = channel.credential.clone().unwrap();
    for pid in [agent.pid(), pid_of(&answer)] {
        for file in ["cmdline", "environ"] {
            let bytes = std::fs::read(format!("/proc/{pid}/{file}"));
            // The agent lets nobody of its account read its environment.
            let text = String::from_utf8_lossy(&bytes.unwrap_or_default()).into_owned();
            assert!(!text.contains("oss_ag"), "{file}: {text}");
            assert!(pid == agent.pid() || !text.contains(BOOTSTRAP_ENV));
        }
    }
    drop(channel);

    let greeting = endpoint.accept().await;
    assert_eq!(greeting.bearer, secret.expose());
    let mut channel = greeting.welcome(&welcome(false)).await;
    channel.ready().await;
    channel.stop().await;
    let ended = channel.ended().await;
    assert!(
        matches!(ended.last(), Some(AgentFrame::Close(c)) if c.code == "normal"),
        "{ended:?}"
    );
    assert_eq!(agent.exit().await.code(), Some(0));
    assert!(!agent.log().contains("oss_ag"), "{}", agent.log());
    assert!(is_untouched(&proxy).await, "the proxy was asked");
}

/// AT-SESS-11-10: a certificate of an authority that only the image trusts,
/// and one with another name.
#[tokio::test]
async fn no_server_with_another_certificate_hears_the_secret() {
    let case = async |signs_itself: bool| {
        let host = Host::new();
        let (given, other) = (Authority::new(), Authority::new());
        let (signs, name) = if signs_itself {
            (&other, "localhost")
        } else {
            (&given, "studio.example.com")
        };
        let endpoint = Endpoint::new(signs, name).await;
        host.place(&material(&host, &endpoint.url(), &given.pem()));
        let roots = host.home.join("roots.pem");
        std::fs::write(&roots, other.pem()).unwrap();
        let mut command = host.command();
        command.env("SSL_CERT_FILE", &roots);
        let agent = host.watch(command);
        // It goes on to try, and never comes through its own check.
        for _ in 0..2 {
            assert!(endpoint.tls().await.is_err());
        }
        assert!(agent.log().contains("certificate"), "{}", agent.log());
    };
    tokio::join!(case(true), case(false));
}

/// AT-SESS-11-10: a redirect is an answer like another, and nobody follows.
#[tokio::test]
async fn a_redirect_is_not_followed() {
    let host = Host::new();
    let authority = Authority::new();
    let endpoint = Endpoint::new(&authority, "localhost").await;
    let elsewhere = Endpoint::new(&authority, "localhost").await;
    host.place(&material(&host, &endpoint.url(), &authority.pem()));
    let _agent = host.start();
    let head = format!("307 Go\r\nLocation: {}", elsewhere.url());
    let first = endpoint.answer(&head).await;
    assert_eq!(first, host.material.launch_token.expose());
    assert_eq!(endpoint.accept().await.bearer, first);
    assert!(is_untouched(&elsewhere.listener).await);
}

/// AT-SESS-11-10, the broken materials.
#[tokio::test]
async fn a_broken_material_ends_the_agent_and_names_the_member() {
    let good = Authority::new().pem();
    // It is one DER sequence, and no certificate.
    let empty = "-----BEGIN CERTIFICATE-----\nMGQ".to_owned()
        + &"A".repeat(133)
        + "\n-----END CERTIFICATE-----\n";
    let https = format!("https://localhost:1{AGENT_PATH}");
    let http = format!("http://localhost:1{AGENT_PATH}");
    for (url, anchor, member) in [
        (&https, "", "trust_anchor"),
        (&https, &*empty, "trust_anchor"),
        (&http, &good, "url"),
    ] {
        let host = Host::new();
        host.place(&material(&host, url, anchor));
        let mut agent = host.start();
        assert_eq!(agent.exit().await.code(), Some(1));
        until("the last line", || agent.log().contains(member)).await;
        assert!(!agent.log().contains("oss_ag"), "{}", agent.log());
    }
}

/// A hop on the way can refuse for reasons of its own, which can pass. Only
/// the Studio itself refuses for good.
#[tokio::test]
async fn only_an_answer_of_the_studio_ends_the_agent() {
    let host = Host::new();
    let authority = Authority::new();
    let endpoint = Endpoint::new(&authority, "localhost").await;
    host.place(&material(&host, &endpoint.url(), &authority.pem()));
    let mut agent = host.start();
    endpoint.answer("403 No\r\nContent-Type: text/html").await;
    endpoint.answer(&refusal(403)).await;
    assert_eq!(agent.exit().await.code(), Some(1));
}

/// AT-SESS-11-2: the material that takes the place of a void one counts as a
/// whole, and one that cannot be read does not end the attempts.
#[tokio::test]
async fn a_replaced_material_is_read_before_each_attempt() {
    let host = Host::new();
    let (first, second) = (Authority::new(), Authority::new());
    let old = Endpoint::new(&first, "localhost").await;
    let new = Endpoint::new(&second, "localhost").await;
    host.place(&material(&host, &old.url(), &first.pem()));
    let _agent = host.start();
    old.answer(&refusal(401)).await;
    std::fs::write(host.dir.join(BOOTSTRAP_FILE), "{").unwrap();
    old.answer(&refusal(401)).await;
    let mut next = material(&host, &new.url(), &second.pem());
    next.launch_token = AgentSecretKind::Launch.random().unwrap();
    host.place(&next);
    assert_eq!(new.accept().await.bearer, next.launch_token.expose());
}

/// X-13: the end of a session while the agent dials. The server takes the
/// connection and says nothing.
#[tokio::test]
async fn an_agent_that_dials_ends_at_once() {
    let host = Host::new();
    let authority = Authority::new();
    let endpoint = Endpoint::new(&authority, "localhost").await;
    host.place(&material(&host, &endpoint.url(), &authority.pem()));
    let mut agent = host.start();
    let _silent = within("a dial", endpoint.listener.accept()).await.unwrap();
    let asked = Instant::now();
    agent.signal(Signal::TERM);
    assert_eq!(agent.exit().await.code(), Some(0));
    let took = asked.elapsed();
    assert!(took < Duration::from_secs(1), "{took:?}");
}

/// DL-421: the file as a kubelet lays it out, with the command of the pod.
#[tokio::test]
async fn a_file_from_a_secret_is_taken_with_the_argument_alone() {
    if !is_root() {
        eprintln!("skipped: only root can make the files of root");
        return;
    }
    let host = Host::new();
    let authority = Authority::new();
    let endpoint = Endpoint::new(&authority, "localhost").await;
    let secret = SecretVolume::new(&host);
    let mut file = material(&host, &endpoint.url(), &authority.pem());
    secret.place("..1", &file);
    let with = |args: &[String]| {
        let mut command = host.command();
        command
            .args(args)
            .env(BOOTSTRAP_ENV, secret.0.join(BOOTSTRAP_FILE));
        host.watch(command)
    };

    let mut strict = with(&[]);
    assert_eq!(strict.exit().await.code(), Some(1));

    let probe = async |asked: Probe| {
        let mut command = host.command();
        command
            .args(&asked.command()[1..])
            .env(BOOTSTRAP_ENV, secret.0.join(BOOTSTRAP_FILE));
        host.watch(command).exit().await.success()
    };
    assert!(!probe(Probe::Startup).await);
    let agent = with(&session_command(Some(700))[1..]);
    endpoint.answer(&refusal(401)).await;
    assert!(probe(Probe::Startup).await);
    assert!(!probe(Probe::Readiness).await);
    let limits = std::fs::read_to_string(format!("/proc/{}/limits", agent.pid())).unwrap();
    let limit = limits.lines().find(|l| l.starts_with("Max processes"));
    let limit: Vec<_> = limit.unwrap().split_whitespace().collect();
    assert_eq!(limit[2..4], ["700", "700"]);
    // The kubelet moves the link to a new directory.
    file.launch_token = AgentSecretKind::Launch.random().unwrap();
    secret.place("..2", &file);
    // The agent can have read the old one just before.
    endpoint.answer(&refusal(401)).await;
    let greeting = endpoint.accept().await;
    assert_eq!(greeting.bearer, file.launch_token.expose());
    let mut channel = greeting.welcome(&welcome(true)).await;
    channel
        .frame("a heartbeat", |f| {
            matches!(f, AgentFrame::Heartbeat(_)).then_some(())
        })
        .await;
    assert!(probe(Probe::Readiness).await);
}

/// A volume as the kubelet writes it.
struct SecretVolume(PathBuf);

impl SecretVolume {
    fn new(host: &Host) -> Self {
        let dir = host.home.parent().unwrap().join("secret");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink("..data/bootstrap.json", dir.join(BOOTSTRAP_FILE)).unwrap();
        Self(dir)
    }

    fn place(&self, version: &str, file: &BootstrapFile) {
        let dir = self.0.join(version);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.join(BOOTSTRAP_FILE);
        std::fs::write(&path, serde_json::to_vec(file).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        let link = self.0.join("..data_tmp");
        symlink(version, &link).unwrap();
        std::fs::rename(link, self.0.join("..data")).unwrap();
    }
}
