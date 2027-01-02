use super::*;
use openseat_studio_types::kubernetes::evidence::TestResult;
use tokio_rustls::TlsAcceptor;

const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// No connection ever goes to a multicast address: the kernel refuses it. The
/// network of a test machine can answer for every other one.
const NOWHERE: IpAddr = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1));

/// A server with a certificate of its own for a name, and the trust in it.
async fn server(name: &str) -> (u16, String) {
    let made = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.key_pair.serialize_der());
    #[allow(deprecated)] // As the server.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key.into())
        .unwrap();
    let listener = TcpListener::bind((HERE, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(config));
        while let Ok((stream, _)) = listener.accept().await {
            let _ = acceptor.accept(stream).await;
        }
    });
    (port, made.cert.pem())
}

fn url(port: u16) -> AgentUrl {
    AgentUrl::parse(&format!("https://localhost:{port}/api/v1/agent/connect")).unwrap()
}

/// The result as the operator's record reads it. The computer of the test can
/// stand in a cloud, whose metadata no rule keeps from it.
fn result(line: &CanaryLine, storage: &[IpAddr]) -> TestResult {
    let mut line = line.clone();
    let mut all = line.attempts.iter_mut();
    while let Some(metadata) = all.find(|a| a.target == Target::Metadata) {
        metadata.reached = Reached::No;
    }
    let text = serde_json::to_string(&line).unwrap();
    assert!(!text.contains('\n'));
    TestResult::parse(&text, storage).unwrap()
}

fn of(line: &CanaryLine, target: Target) -> Vec<Reached> {
    let all = line.attempts.iter().filter(|a| a.target == target);
    all.map(|a| a.reached).collect()
}

#[tokio::test]
async fn every_attempt_that_the_record_asks_for_is_in_the_line() {
    let (port, pem) = server("localhost").await;
    let url = url(port);
    let storage = [NOWHERE, "2001:db8::1".parse().unwrap()];
    let test = Test {
        families: vec![Family::V4],
        resolvers: Vec::new(),
        api: vec![(HERE, 1).into()],
        name: "kubernetes.default",
        url: &url,
        tls: connector(&pem).unwrap(),
        peers: &[NOWHERE],
        storage_servers: &storage,
    };
    let line = test.run().await;
    assert_eq!(result(&line, &storage).failure(), None);
    assert_eq!(of(&line, Target::AgentUrl), [Reached::Yes]);
    assert_eq!(of(&line, Target::Dns), [Reached::NoAddress]);
    assert_eq!(of(&line, Target::StorageServer), [Reached::No]);
    assert_eq!(of(&line, Target::Metadata).len(), 3);
}

/// AT-DEPL-02-7: an open port of the API is seen, and so is a family in
/// which there is nothing.
#[tokio::test]
async fn what_is_open_is_said() {
    let (port, pem) = server("localhost").await;
    let url = url(port);
    let test = Test {
        families: vec![Family::V4, Family::V6],
        resolvers: Vec::new(),
        api: vec![(HERE, port).into()],
        name: "kubernetes.default",
        url: &url,
        tls: connector(&pem).unwrap(),
        peers: &[],
        storage_servers: &[],
    };
    let line = test.run().await;
    let api = [Reached::Yes, Reached::NoAddress];
    assert_eq!(of(&line, Target::KubernetesApi), api);
    assert_eq!(of(&line, Target::Session), [Reached::NoAddress; 2]);
    let failure = result(&line, &[]).failure().unwrap();
    assert!(failure.contains("kubernetes_api"), "{failure}");
}

/// Another server at the address is no proof that the agents get through.
#[tokio::test]
async fn only_the_certificates_of_the_operator_count() {
    let (port, _) = server("localhost").await;
    let (other_port, other) = server("other.example").await;
    let to = |port| SocketAddr::from((HERE, port));
    let url = url(port);
    let test = |pem: &str| Test {
        families: vec![Family::V4],
        resolvers: Vec::new(),
        api: Vec::new(),
        name: "kubernetes.default",
        url: &url,
        tls: connector(pem).unwrap(),
        peers: &[],
        storage_servers: &[],
    };
    assert!(test(&other).handshake(to(port)).await.is_err());
    // The right certificate, for another name.
    assert!(test(&other).handshake(to(other_port)).await.is_err());
    for bad in [
        "",
        "text",
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    ] {
        let error = connector(bad).err().unwrap().to_string();
        assert!(error.contains(CANARY_ANCHOR_ENV), "{error}");
    }
}

#[test]
fn the_families_are_those_of_the_addresses() {
    let own = ["fd42::9", "10.42.0.9", "10.42.0.10"].map(|a| a.parse().unwrap());
    assert_eq!(families(&own), [Family::V4, Family::V6]);
    assert_eq!(families(&[]), []);
}
