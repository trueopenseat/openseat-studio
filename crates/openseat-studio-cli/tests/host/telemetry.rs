//! The built program with a collector beside it, and without one: what it
//! sends, what its log says, and how it ends (OPS-05, ADMN-03).

use super::*;
use collector::{Collector, Mood};

#[path = "../../../openseat-studio-server/tests/common/collector.rs"]
#[allow(dead_code)]
mod collector;

/// A word that somebody presents and that nothing may repeat.
const MARKER: &str = "marker-7f3a";

/// Reads a path of the server with a token that nobody has: the status and
/// the id of the request.
fn refused(address: &str, path: &str) -> (u16, String) {
    use std::io::{Read, Write};
    let mut server = std::net::TcpStream::connect(address).unwrap();
    write!(
        server,
        "GET {path}?{MARKER} HTTP/1.1\r\nhost: studio.localhost\r\n\
         authorization: Bearer {MARKER}\r\nconnection: close\r\n\r\n"
    )
    .unwrap();
    let mut answer = String::new();
    server.read_to_string(&mut answer).unwrap();
    let id = answer.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("x-openseat-studio-request-id")
            .then(|| value.trim().to_owned())
    });
    (answer[9..12].parse().unwrap(), id.unwrap())
}

/// Ends the server as an operator does, and gives how long that took.
fn end(host: &mut Host) -> Duration {
    let mut server = host.server.take().unwrap();
    let began = Instant::now();
    let pid = rustix::process::Pid::from_child(&server);
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    assert!(server.wait().unwrap().success());
    began.elapsed()
}

fn log(host: &Host) -> String {
    std::fs::read_to_string(host.dir.join("log")).unwrap()
}

/// AT-ADMN-03-1: without the key nothing goes out, whatever the protocol and
/// the environment say.
#[tokio::test(flavor = "multi_thread")]
async fn at_admn_03_1_the_environment_names_no_collector() {
    for protocol in ["grpc", "http"] {
        let collector = Collector::start(protocol, Mood::Takes).await;
        let mut host = Host::new();
        host.configure(&format!("[telemetry]\nprotocol = \"{protocol}\"\n"));
        host.environment = vec![
            ("OTEL_EXPORTER_OTLP_ENDPOINT", collector.endpoint()),
            ("OTEL_EXPORTER_OTLP_PROTOCOL", protocol.to_owned()),
        ];
        let address = host.serve();
        assert_eq!(refused(&address, "/api/v1/me").0, 401);
        end(&mut host);
        assert_eq!(collector.connections(), 0);
    }
}

/// AT-ADMN-03-3: a line of the log leads to the request and to its trace,
/// unless the operator does not want that. No line and nothing that is sent
/// holds what somebody presented.
#[tokio::test(flavor = "multi_thread")]
async fn at_admn_03_3_the_log_leads_to_the_trace() {
    for (protocol, joined) in [("grpc", true), ("http", true), ("http", false)] {
        let collector = Collector::start(protocol, Mood::Takes).await;
        let mut host = Host::new();
        // With `trace` the crates of the connections talk too. That they are
        // about the collector must not make more to send.
        host.configure(&format!(
            "[telemetry]\nprotocol = \"{protocol}\"\notlp_endpoint = \"{}\"\n\
             [log]\nlevel = \"trace\"\nformat = \"json\"\nrequest_id = {joined}\n",
            collector.endpoint()
        ));
        let address = host.serve();
        let (code, id) = refused(&address, "/api/v1/me");
        assert_eq!(code, 401);
        end(&mut host);

        let spans = collector.spans();
        let server = spans.iter().find(|s| s.name == "GET /api/v1/me").unwrap();
        assert_eq!(server.attributes["request_id"], id);
        let trace: String = server.trace.iter().map(|b| format!("{b:02x}")).collect();

        let log = log(&host);
        let answered = log.lines().find(|l| l.contains("answered")).unwrap();
        let answered: Value = serde_json::from_str(answered).unwrap();
        let sent = collector.lines();
        let line = sent.iter().find(|l| l.body == "answered").unwrap();
        if joined {
            assert_eq!(answered["span"]["request_id"], id);
            assert_eq!(answered["span"]["trace_id"], trace);
            assert_eq!(line.attributes["request_id"], id);
            assert_eq!(line.trace, server.trace);
        } else {
            assert!(!log.contains(&id) && !log.contains(&trace), "{log}");
            // The statements for the store name a column of this name.
            assert!(!log.contains("\"request_id\":") && !log.contains("trace_id"));
            assert_eq!(answered["fields"]["status"], 401);
            assert!(!line.attributes.contains_key("request_id"));
            assert!(line.trace.is_empty());
        }
        let port = collector.address.port().to_string();
        assert!(!log.contains(MARKER) && !log.contains(&port), "{log}");
        let everything = collector.everything();
        let marker = MARKER.as_bytes();
        assert!(!everything.windows(marker.len()).any(|w| w == marker));
        assert!(sent.len() < 2000, "{} lines", sent.len());
    }
}

/// AT-ADMN-03-3: a collector that is away or never answers is told once in
/// the log and in the status, and holds up neither an answer nor the end.
#[tokio::test(flavor = "multi_thread")]
async fn at_admn_03_3_a_bad_collector_is_told_and_waits_for_nobody() {
    for hangs in [false, true] {
        let collector = Collector::start("grpc", Mood::Hangs).await;
        let endpoint = if hangs {
            collector.endpoint()
        } else {
            "http://127.0.0.1:1/hidden".into()
        };
        let section = format!("[telemetry]\notlp_endpoint = \"{endpoint}\"\n");
        let (mut beside, [ana, bob]) = Beside::new(&section).await;
        let asked = ["admin", "telemetry", "status"];
        let limit = Instant::now() + Duration::from_secs(40);
        let status = loop {
            let began = Instant::now();
            let (code, status, error) = beside.ask(&ana, &asked);
            assert_eq!(code, 0, "{error}");
            assert!(began.elapsed() < Duration::from_secs(4));
            // Each signal has its own time to be sent, the log the shortest.
            let told = status["last_export_error"].as_str().unwrap_or_default();
            if told.contains("traces: ") && told.contains("logs: ") {
                break status;
            }
            assert!(Instant::now() < limit, "{status}");
            std::thread::sleep(Duration::from_millis(200));
        };
        assert_eq!(status["endpoint_set"], true);
        assert_eq!(status["protocol"], "grpc");
        assert_eq!(status["last_export_at"], Value::Null);
        assert_eq!(beside.ask(&bob, &asked).0, 3);
        let took = end(&mut beside.host);
        assert!(took < Duration::from_secs(8), "{took:?}");
        let log = log(&beside.host);
        // The metrics go out at the end, which does not wait for their failure.
        let told = |signal: &str| {
            let of = |l: &&str| l.contains("telemetry is lost") && l.contains(signal);
            log.lines().filter(of).count()
        };
        assert_eq!((told("Logs"), told("Traces")), (1, 1), "{log}");
        assert!(told("Metrics") <= 1, "{log}");
        assert!(!log.contains("hidden"), "{log}");
        assert!(!log.contains("panicked"), "{log}");
    }
}

/// Runs `serve` with a configuration that it refuses, and gives its words.
fn refusal(host: &mut Host) -> String {
    host.begin();
    let mut server = host.server.take().unwrap();
    let limit = Instant::now() + Duration::from_secs(20);
    while server.try_wait().unwrap().is_none() {
        if Instant::now() > limit {
            server.kill().unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(server.wait().unwrap().code(), Some(1));
    log(host)
}

/// The export goes to the address of the operator, and a proxy that the host
/// has for other things gets neither the log nor the credential.
#[tokio::test(flavor = "multi_thread")]
async fn no_proxy_gets_what_is_for_the_collector() {
    for protocol in ["grpc", "http"] {
        let collector = Collector::start(protocol, Mood::Takes).await;
        let proxy = Collector::start(protocol, Mood::Takes).await;
        let mut host = Host::new();
        host.configure(&format!(
            "[telemetry]\nprotocol = \"{protocol}\"\notlp_endpoint = \"{}\"\n",
            collector.endpoint()
        ));
        let names = ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"];
        host.environment = names.map(|name| (name, proxy.endpoint())).into();
        let address = host.serve();
        assert_eq!(refused(&address, "/api/v1/me").0, 401);
        end(&mut host);
        assert_eq!(proxy.connections(), 0, "{protocol}");
        assert_eq!(collector.spans().len(), 2, "{protocol}");
    }
}

/// OPS-05: what is sent does not hang on variables that are for other
/// programs of the host.
#[tokio::test(flavor = "multi_thread")]
async fn no_variable_changes_what_is_sent() {
    let collector = Collector::start("grpc", Mood::Takes).await;
    let mut host = Host::new();
    let endpoint = collector.endpoint();
    host.configure(&format!(
        "[telemetry]\notlp_endpoint = \"{endpoint}\"\n[log]\nlevel = \"debug\"\n"
    ));
    host.environment = [
        ("OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT", "0"),
        ("OTEL_TRACES_SAMPLER", "always_off"),
        ("OTEL_BSP_MAX_QUEUE_SIZE", "1"),
        ("OTEL_BLRP_MAX_QUEUE_SIZE", "1"),
        ("OTEL_BSP_SCHEDULE_DELAY", "0"),
        ("OTEL_BLRP_SCHEDULE_DELAY", "0"),
        ("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip"),
        ("OTEL_EXPORTER_OTLP_INSECURE", "true"),
        ("OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE", "delta"),
        ("OTEL_RESOURCE_ATTRIBUTES", "host.name=hidden"),
    ]
    .map(|(name, value)| (name, value.to_owned()))
    .into();
    let address = host.serve();
    for _ in 0..10 {
        assert_eq!(refused(&address, "/api/v1/me").0, 401);
    }
    end(&mut host);
    let spans = collector.spans();
    assert_eq!(spans.len(), 20);
    for span in spans {
        let keys: Vec<_> = span.attributes.keys().map(String::as_str).collect();
        assert!(keys.contains(&"http.route") && keys.contains(&"request_id"));
    }
    let answered = collector.lines().into_iter();
    assert_eq!(answered.filter(|l| l.body == "answered").count(), 10);
    // Two is a sum since the start and not since the last export.
    assert!(collector.temporalities().iter().all(|t| *t == 2));
    let everything = collector.everything();
    assert!(!everything.windows(6).any(|w| w == b"hidden"));
}

/// A host without certificate authorities, as a small image is, can use a
/// collector without TLS, and is told what is missing for one with it.
#[tokio::test(flavor = "multi_thread")]
async fn only_tls_needs_the_authorities_of_the_host() {
    for protocol in ["grpc", "http"] {
        let collector = Collector::start(protocol, Mood::Takes).await;
        let mut host = Host::new();
        host.environment = vec![
            ("SSL_CERT_FILE", "/dev/null".into()),
            ("SSL_CERT_DIR", "/nonexistent".into()),
        ];
        let section = |endpoint: &str| {
            format!("[telemetry]\nprotocol = \"{protocol}\"\notlp_endpoint = \"{endpoint}\"\n")
        };
        host.configure(&section(&collector.endpoint()));
        let address = host.serve();
        assert_eq!(refused(&address, "/api/v1/me").0, 401);
        end(&mut host);
        assert_eq!(collector.spans().len(), 2, "{protocol}");

        host.configure(&section("https://127.0.0.1:1/hidden"));
        let told = refusal(&mut host);
        assert!(told.contains("certificate authorities"), "{told}");
        assert!(!told.contains("hidden"), "{told}");
        let mut check = host.command(&["check"]);
        check.envs(host.environment.iter().map(|(k, v)| (k, v)));
        let report = check.output().unwrap();
        let report = String::from_utf8(report.stdout).unwrap();
        assert!(report.contains("PROBLEM: CHK-OPS-04"), "{report}");
        assert!(report.contains("certificate authorities"), "{report}");
    }
}

/// `check` refuses every address with which `serve` does not start, and
/// neither repeats it.
#[test]
fn check_and_serve_agree_on_the_address() {
    for endpoint in [
        "http://[::1",
        "http://ho_st%zz",
        "http://ho\\\\st",
        "http://host:99999",
        "http://:4317",
        "http://host:",
        "http://999.1.1.1",
    ] {
        for protocol in ["grpc", "http"] {
            let mut host = Host::new();
            host.configure(&format!(
                "[telemetry]\nprotocol = \"{protocol}\"\notlp_endpoint = \"{endpoint}\"\n"
            ));
            let told = refusal(&mut host);
            assert!(told.contains("telemetry.otlp_endpoint"), "{told}");
            assert!(!told.contains(endpoint), "{told}");
            let report = host.command(&["check"]).output().unwrap();
            let report = String::from_utf8(report.stdout).unwrap();
            assert!(report.contains("telemetry.otlp_endpoint"), "{report}");
            assert!(!report.contains(endpoint), "{report}");
        }
    }
}
