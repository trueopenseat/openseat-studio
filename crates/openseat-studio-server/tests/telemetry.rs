//! Metrics, traces and the state of the export on the whole server, with a
//! small collector beside it (OPS-05, ADMN-03).

#[allow(dead_code)] // The tests of the program read the log too.
#[path = "common/collector.rs"]
mod collector;
mod common;

use collector::{Collector, Mood, Span};
use common::running::{SESSIONS, run, state, until};
use common::{Person, Studio, browser};
use openseat_studio_auth::Browser;
use openseat_studio_server::catalogue::Catalogue;
use openseat_studio_types::config::{Config, OtlpProtocol};
use openseat_studio_types::launcher::BackendKind;
use openseat_studio_types::policy::{Effect, Policy, Rule};
use openseat_studio_types::secret::Secret;
use openseat_studio_types::time::{Clock, SystemClock};
use serde_json::{Value, json};
use sqlx::sqlite::SqliteConnectOptions;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

const STATUS: &str = "/api/v1/admin/telemetry";
const PROTOCOLS: [OtlpProtocol; 2] = [OtlpProtocol::Grpc, OtlpProtocol::Http];

/// A word that somebody presents and that nothing may repeat.
const MARKER: &str = "marker-7f3a";

fn exports(config: &mut Config, collector: &Collector, protocol: OtlpProtocol) {
    config.telemetry.otlp_endpoint = Some(collector.endpoint());
    config.telemetry.protocol = protocol;
}

/// Sends a request over the port of the server and gives its status.
async fn send(studio: &Studio, method: &str, path: &str, more: &str, body: &str) -> u16 {
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: studio.example.org\r\nConnection: close\r\n\
         Origin: https://studio.example.org\r\n{more}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let answer = studio.raw(&request).await;
    answer.split(' ').nth(1).unwrap().parse().unwrap()
}

/// The end of the process, which sends what is left.
async fn end(studio: Studio) {
    let telemetry = studio.app.telemetry.clone();
    studio.stop().await;
    telemetry.stop().await;
}

fn cookie(who: &Person) -> String {
    format!("Cookie: {}\r\n", who.cookie)
}

async fn status(studio: &Studio, adm: &Person) -> Value {
    let reply = studio.ask(browser(adm, "GET", STATUS)).await;
    assert_eq!(reply.status, 200, "{}", reply.text);
    reply.json()
}

fn pairs(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    let pairs = pairs.iter();
    pairs.map(|(k, v)| ((*k).into(), (*v).into())).collect()
}

/// AT-ADMN-03-1: without an endpoint there is nothing, whatever the protocol.
#[tokio::test]
async fn at_admn_03_1_nothing_is_exported_without_an_endpoint() {
    for protocol in PROTOCOLS {
        let studio = Studio::start(|c| c.telemetry.protocol = protocol).await;
        assert!(!studio.app.telemetry.is_on());
        let adm = studio.person("adm", true).await;
        assert_eq!(
            status(&studio, &adm).await,
            json!({
                "endpoint_set": false,
                "protocol": protocol.as_str(),
                "semantic_conventions": "1.42.0",
                "last_export_at": null,
                "last_export_error": null,
            })
        );
        let ana = studio.person("ana", false).await;
        let reply = studio.ask(browser(&ana, "GET", STATUS)).await;
        assert_eq!(reply.status, 403);
        studio.stop().await;
    }
}

/// AT-ADMN-03-2: the metrics are those of the catalogue, and their attributes
/// say nothing about anybody.
#[tokio::test]
async fn at_admn_03_2_metrics_are_closed_and_name_nobody() {
    for protocol in PROTOCOLS {
        let collector = Collector::start(protocol.as_str(), Mood::Takes).await;
        let studio = Studio::start(|c| exports(c, &collector, protocol)).await;
        let ana = studio.person("ana", false).await;
        let me = cookie(&ana);
        let session = run(&studio, &ana).await;
        studio.running(&ana).await;
        let path = session.path("");
        for _ in 0..3 {
            assert_eq!(send(&studio, "GET", &path, &me, "").await, 200);
        }
        assert_eq!(send(&studio, "GET", "/api/v1/nothing", &me, "").await, 400);
        assert_eq!(send(&studio, "BREW", "/launch", &me, "").await, 404);
        assert_eq!(send(&studio, "GET", STATUS, &me, "").await, 403);
        assert_eq!(send(&studio, "GET", "/launch", &me, "").await, 200);
        assert_eq!(
            send(&studio, "POST", &session.path("/stop"), &me, "").await,
            202
        );
        until("stopped", async || {
            state(&studio, &ana, session.id).await == "stopped"
        })
        .await;
        // After a while they are refused without a look at the password, and
        // more of those than are written one by one end in a summary.
        for _ in 0..40 {
            let none = Browser {
                previous: None,
                next: None,
            };
            let word = Secret::new("x");
            let auth = &studio.app.auth;
            let refused = auth.sign_in_local("nobody", word, none, common::origin());
            refused.await.err().unwrap();
        }
        studio.app.telemetry.measure(&studio.app).await;
        studio.app.telemetry.flush().await;

        let metrics = collector.metrics();
        let names: Vec<_> = metrics.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "http.server.active_requests",
                "http.server.request.duration",
                "studio.audit.events",
                "studio.lease.held",
                "studio.offline.missing_artefacts",
                "studio.orphans",
                "studio.session.operation.duration",
                "studio.sessions",
                "studio.store.operation.duration",
            ]
        );
        let value = |name: &str, attributes: &[(&str, &str)]| {
            let wanted = pairs(attributes);
            let mut points = metrics[name].iter();
            points.find(|p| p.attributes == wanted).map(|p| p.value)
        };
        let requests = |route, method, class| {
            let mut attributes = vec![
                ("http.request.method", method),
                ("http.response.status_class", class),
            ];
            attributes.extend(route);
            value("http.server.request.duration", &attributes)
        };
        let route = |route| Some(("http.route", route));
        let detail = "/api/v1/sessions/{id}";
        assert_eq!(requests(route(detail), "GET", "2xx"), Some(3.0));
        assert_eq!(requests(route(STATUS), "GET", "4xx"), Some(1.0));
        assert_eq!(requests(route("/launch"), "GET", "2xx"), Some(1.0));
        assert_eq!(requests(None, "GET", "4xx"), Some(1.0));
        let other = metrics["http.server.request.duration"].iter();
        let other = other.filter(|p| p.attributes["http.request.method"] == "_OTHER");
        assert_eq!(other.count(), 1);
        for point in &metrics["http.server.active_requests"] {
            assert_eq!(point.value, 0.0, "{point:?}");
            assert_eq!(point.attributes.len(), 1);
        }
        let sessions = &metrics["studio.sessions"];
        assert_eq!(sessions.len(), 9);
        let of = |state| {
            let wanted = [("state", state), ("backend_kind", "systemd")];
            value("studio.sessions", &wanted)
        };
        assert_eq!(of("stopped"), Some(1.0));
        assert_eq!(of("running"), Some(1.0));
        assert_eq!(of("lost"), Some(0.0));
        assert_eq!(value("studio.lease.held", &[]), Some(1.0));
        assert_eq!(
            value("studio.orphans", &[("backend_kind", "systemd")]),
            Some(0.0)
        );
        // Nothing is needed from a mirror here, and that is a measured zero.
        for kind in ["image", "extension"] {
            let wanted = [("artefact_kind", kind)];
            assert_eq!(
                value("studio.offline.missing_artefacts", &wanted),
                Some(0.0)
            );
        }
        let operation = |id, outcome| {
            let wanted = [("operation_id", id), ("outcome", outcome)];
            value("studio.session.operation.duration", &wanted)
        };
        assert_eq!(operation("session.get", "success"), Some(3.0));
        assert_eq!(operation("telemetry.status", "denied"), Some(1.0));
        assert_eq!(operation("session.stop", "success"), Some(1.0));
        for point in &metrics["studio.store.operation.duration"] {
            assert_eq!(point.attributes["store_kind"], "sqlite");
            assert_eq!(point.attributes.len(), 2);
        }

        // Every event of the log is counted, a summary among them.
        studio.time.advance(Duration::from_secs(61));
        studio.app.auth.write_summaries().await.unwrap();
        studio.app.telemetry.flush().await;
        let mut written: BTreeMap<_, f64> = BTreeMap::new();
        let events = studio.events(&[]).await;
        let summary = events.iter().find(|e| e.detail.contains_key("suppressed"));
        assert!(summary.is_some(), "{events:?}");
        for event in events {
            let outcome = event.outcome.as_str();
            let wanted = pairs(&[("kind", event.kind.as_str()), ("outcome", outcome)]);
            *written.entry(wanted).or_default() += 1.0;
        }
        let counted = &collector.metrics()["studio.audit.events"];
        let counted = counted.iter();
        let counted: BTreeMap<_, f64> = counted.map(|p| (p.attributes.clone(), p.value)).collect();
        assert_eq!(counted, written);

        for secret in [&session.id.to_string(), &ana.id.to_string(), "nobody"] {
            let found = metrics.values().flatten().any(|p| {
                let mut values = p.attributes.values();
                values.any(|v| v.contains(secret))
            });
            assert!(!found, "{secret}");
        }
        end(studio).await;
    }
}

/// AT-ADMN-03-3: a span for each request and one in it for each operation,
/// with nothing in them but the template and the two ids.
#[tokio::test]
async fn at_admn_03_3_spans_carry_ids_and_no_facts() {
    for protocol in PROTOCOLS {
        let collector = Collector::start(protocol.as_str(), Mood::Takes).await;
        let studio = Studio::start(|c| {
            exports(c, &collector, protocol);
            let rule = Rule {
                id: "the-rule".into(),
                effect: Effect::Forbid,
                reason: "why the-rule".into(),
                matches: BTreeMap::new(),
                stated: json!({}),
            };
            c.policy = Some(Policy::new(1, vec![rule]));
        })
        .await;
        let ana = studio.person("ana", false).await;
        let me = cookie(&ana);
        let start = common::running::start_body().to_string();
        let kind = "Content-Type: application/json\r\n";
        let refused = send(&studio, "POST", SESSIONS, &format!("{me}{kind}"), &start).await;
        assert_eq!(refused, 403);
        let bearer = format!("Authorization: Bearer {MARKER}\r\n");
        let path = format!("/api/v1/me?{MARKER}");
        assert_eq!(send(&studio, "GET", &path, &bearer, "").await, 401);
        // A trace that somebody outside began is not gone on with.
        let foreign = format!(
            "{me}traceparent: 00-{}-{}-01\r\n",
            "ab".repeat(16),
            "cd".repeat(8)
        );
        assert_eq!(send(&studio, "GET", "/", &foreign, "").await, 200);
        studio.app.telemetry.flush().await;

        let spans = collector.spans();
        let (servers, children): (Vec<Span>, Vec<Span>) =
            spans.into_iter().partition(|s| s.parent.is_empty());
        let names: BTreeSet<_> = servers.iter().map(|s| s.name.as_str()).collect();
        let expected = ["POST /api/v1/sessions", "GET /api/v1/me", "GET /"];
        assert_eq!(names, expected.into());
        assert_eq!(servers.len(), 3);
        let mut ids = BTreeSet::new();
        for span in &servers {
            // The kind of a server.
            assert_eq!((span.kind, span.events), (2, 0), "{span:?}");
            assert_ne!(span.trace, [0xab; 16]);
            let keys: Vec<_> = span.attributes.keys().map(String::as_str).collect();
            assert_eq!(keys, ["http.route", "request_id"]);
            ids.insert(span.attributes["request_id"].clone());
            let within: Vec<_> = children.iter().filter(|c| c.parent == span.id).collect();
            assert!(!within.is_empty(), "{span:?}");
            if span.name != "GET /" {
                assert_eq!(within.len(), 1);
            }
            for child in within {
                assert_eq!((child.kind, child.events), (1, 0), "{child:?}");
                assert_eq!(child.trace, span.trace);
                assert_eq!(child.name, child.attributes["operation_id"]);
                let keys: Vec<_> = child.attributes.keys().map(String::as_str).collect();
                assert_eq!(keys, ["http.route", "operation_id", "request_id"]);
                assert_eq!(
                    child.attributes["request_id"],
                    span.attributes["request_id"]
                );
            }
        }
        assert_eq!(ids.len(), 3);
        let everything = collector.everything();
        for secret in [MARKER, "the-rule", &ana.id.to_string(), "\u{8}ana"] {
            let found = everything
                .windows(secret.len())
                .any(|w| w == secret.as_bytes());
            assert!(!found, "{secret}");
        }
        for schema in collector.schemas() {
            assert_eq!(schema, "https://opentelemetry.io/schemas/1.42.0");
        }
        let adm = studio.person("adm", true).await;
        let status = status(&studio, &adm).await;
        assert_eq!(status["endpoint_set"], true);
        assert_eq!(status["protocol"], protocol.as_str());
        assert_eq!(status["semantic_conventions"], "1.42.0");
        assert!(status["last_export_at"].is_string(), "{status}");
        assert_eq!(status["last_export_error"], Value::Null);
        assert!(!status.to_string().contains("127.0.0.1"));
        end(studio).await;
    }
}

/// AT-ADMN-03-3: a collector that is away, refuses or never answers changes
/// nothing but the status.
#[tokio::test]
async fn at_admn_03_3_a_bad_collector_changes_no_answer_and_no_end() {
    for protocol in PROTOCOLS {
        for mood in [None, Some(Mood::Refuses), Some(Mood::Hangs)] {
            let collector = Collector::start(protocol.as_str(), Mood::Takes).await;
            collector.set(mood.unwrap_or(Mood::Takes));
            let studio = Studio::start(|c| {
                exports(c, &collector, protocol);
                if mood.is_none() {
                    // Nothing listens on this port.
                    c.telemetry.otlp_endpoint = Some("http://127.0.0.1:1".into());
                }
            })
            .await;
            let telemetry = studio.app.telemetry.clone();
            let adm = studio.person("adm", true).await;
            // It exports while the requests come.
            let flushing = tokio::spawn({
                let telemetry = telemetry.clone();
                async move { telemetry.flush().await }
            });
            let began = Instant::now();
            for _ in 0..50 {
                assert_eq!(
                    send(&studio, "GET", "/api/v1/me", &cookie(&adm), "").await,
                    200
                );
            }
            let session = run(&studio, &adm).await;
            let stop = session.path("/stop");
            assert_eq!(send(&studio, "POST", &stop, &cookie(&adm), "").await, 202);
            assert!(
                began.elapsed() < Duration::from_secs(5),
                "{:?}",
                began.elapsed()
            );
            flushing.await.unwrap();
            telemetry.flush().await;
            let told = status(&studio, &adm).await;
            assert_eq!(told["last_export_at"], Value::Null, "{told}");
            let error = told["last_export_error"].as_str().unwrap();
            assert!(error.contains("traces: "), "{error}");
            assert!(!error.contains("127.0.0.1"), "{error}");

            if mood == Some(Mood::Refuses) {
                collector.set(Mood::Takes);
                assert_eq!(send(&studio, "GET", "/", "", "").await, 401);
                telemetry.flush().await;
                let told = status(&studio, &adm).await;
                assert!(told["last_export_at"].is_string(), "{told}");
                assert_eq!(told["last_export_error"], Value::Null);
                collector.set(Mood::Hangs);
            }
            studio.stop().await;
            let began = Instant::now();
            telemetry.stop().await;
            assert!(
                began.elapsed() < Duration::from_secs(4),
                "{:?}",
                began.elapsed()
            );
        }
    }
}

/// What was measured last is not lost with the process.
#[tokio::test]
async fn the_end_of_the_server_sends_what_is_left() {
    let collector = Collector::start("grpc", Mood::Takes).await;
    let studio = Studio::start(|c| exports(c, &collector, OtlpProtocol::Grpc)).await;
    assert_eq!(send(&studio, "GET", "/api/v1/me", "", "").await, 401);
    end(studio).await;
    assert_eq!(collector.spans().len(), 2);
    let held = &collector.metrics()["studio.lease.held"];
    assert_eq!(held[0].value, 0.0);
}

/// OPS-05: a collector that answers and takes nothing does not count as one
/// that works.
#[tokio::test]
async fn what_the_collector_rejects_is_told() {
    for protocol in PROTOCOLS {
        let collector = Collector::start(protocol.as_str(), Mood::Rejects).await;
        let studio = Studio::start(|c| exports(c, &collector, protocol)).await;
        let adm = studio.person("adm", true).await;
        assert_eq!(send(&studio, "GET", "/", "", "").await, 401);
        studio.app.telemetry.flush().await;
        let told = status(&studio, &adm).await;
        let error = told["last_export_error"].as_str().unwrap_or_default();
        for signal in ["traces", "metrics"] {
            let wanted = format!("{signal}: the collector rejects what it gets");
            assert!(error.contains(&wanted), "{told}");
        }
        assert_eq!(told["last_export_at"], Value::Null, "{told}");
        assert!(!error.contains("all rejected"), "{error}");

        collector.set(Mood::Takes);
        assert_eq!(send(&studio, "GET", "/", "", "").await, 401);
        studio.app.telemetry.flush().await;
        let told = status(&studio, &adm).await;
        assert_eq!(told["last_export_error"], Value::Null);
        end(studio).await;
    }
}

/// OPS-05: what does not fit into the queues is lost too, and that is told,
/// also after the collector has taken the rest.
#[tokio::test(flavor = "multi_thread")]
async fn what_does_not_fit_into_the_queue_is_told() {
    let collector = Collector::start("http", Mood::Slow).await;
    let studio = Studio::start(|c| exports(c, &collector, OtlpProtocol::Http)).await;
    let adm = studio.person("adm", true).await;
    let error = "traces: more came than the collector took in time";
    for sent in 1..=12_000 {
        assert_eq!(send(&studio, "GET", "/api/v1/me", "", "").await, 401);
        if sent % 500 == 0 && status(&studio, &adm).await["last_export_error"] == error {
            break;
        }
    }
    collector.set(Mood::Takes);
    for _ in 0..2 {
        studio.app.telemetry.flush().await;
        let told = status(&studio, &adm).await;
        assert!(told["last_export_at"].is_string(), "{told}");
        assert_eq!(told["last_export_error"], error);
    }
    end(studio).await;
}

/// A connection on which nothing comes back any more is given up, so that a
/// collector that is well again is reached.
#[tokio::test]
async fn a_silent_connection_is_replaced() {
    for protocol in PROTOCOLS {
        let collector = Collector::start(protocol.as_str(), Mood::Silent).await;
        let studio = Studio::start(|c| exports(c, &collector, protocol)).await;
        assert_eq!(send(&studio, "GET", "/api/v1/me", "", "").await, 401);
        studio.app.telemetry.flush().await;
        assert!(collector.spans().is_empty());
        collector.set(Mood::Takes);
        assert_eq!(send(&studio, "GET", "/api/v1/me", "", "").await, 401);
        studio.app.telemetry.flush().await;
        assert_eq!(collector.spans().len(), 2, "{protocol:?}");
        end(studio).await;
    }
}

/// The paths of the signals are put behind the path of the address, and what
/// stands behind that stays there.
#[tokio::test]
async fn an_address_can_have_a_path_and_a_query() {
    for (more, paths) in [
        ("/?key=sec", ["/v1/metrics?key=sec", "/v1/traces?key=sec"]),
        ("/x/#f", ["/x/v1/metrics", "/x/v1/traces"]),
        ("/x", ["/x/v1/metrics", "/x/v1/traces"]),
    ] {
        let collector = Collector::start("http", Mood::Takes).await;
        let studio = Studio::start(|c| {
            exports(c, &collector, OtlpProtocol::Http);
            c.telemetry.otlp_endpoint = Some(collector.endpoint() + more);
        })
        .await;
        assert_eq!(send(&studio, "GET", "/", "", "").await, 401);
        studio.app.telemetry.flush().await;
        assert_eq!(collector.paths(), paths.map(str::to_owned).into(), "{more}");
        end(studio).await;
    }
}

/// OPS-05: `ssh.connect` is an operation of the table too, although it has a
/// handler of its own.
#[tokio::test]
async fn ssh_connect_is_an_operation_like_the_others() {
    let collector = Collector::start("grpc", Mood::Takes).await;
    let studio = Studio::start(|c| {
        exports(c, &collector, OtlpProtocol::Grpc);
        c.ssh.enabled = true;
    })
    .await;
    let path = "/api/v1/sessions/x/ssh/stream";
    assert_eq!(send(&studio, "GET", path, "", "").await, 400);
    studio.app.telemetry.flush().await;
    let spans = collector.spans();
    let server = spans.iter().find(|s| s.parent.is_empty()).unwrap();
    assert_eq!(server.name, "GET /api/v1/sessions/{id}/ssh/stream");
    let child = spans.iter().find(|s| s.parent == server.id).unwrap();
    assert_eq!(child.name, "ssh.connect");
    let point = &collector.metrics()["studio.session.operation.duration"][0];
    let wanted = [("operation_id", "ssh.connect"), ("outcome", "denied")];
    assert_eq!(point.attributes, pairs(&wanted));
    end(studio).await;
}

/// AT-ADMN-03-2: the age of a backup that the store records.
#[tokio::test]
async fn the_age_of_the_last_backup_is_sent() {
    let collector = Collector::start("grpc", Mood::Takes).await;
    let studio = Studio::start(|c| exports(c, &collector, OtlpProtocol::Grpc)).await;
    let hour = Duration::from_secs(3600);
    let file = SqliteConnectOptions::new().filename(&studio.app.config.store.path);
    let pool = sqlx::SqlitePool::connect_with(file).await.unwrap();
    let made = "INSERT INTO backups VALUES (1, '/b', ?, 'sqlite', 1, 'x')";
    let made = sqlx::query(made).bind(SystemClock.now().minus(hour).millis());
    made.execute(&pool).await.unwrap();
    pool.close().await;
    studio.app.telemetry.measure(&studio.app).await;
    studio.app.telemetry.flush().await;
    let age = &collector.metrics()["studio.backup.age"][0];
    assert_eq!(age.attributes, pairs(&[("store_kind", "sqlite")]));
    assert!((3600.0..3660.0).contains(&age.value), "{age:?}");
    end(studio).await;
}

/// AT-DEPL-07-3, AT-ADMN-03-2: the metric counts what `offline.status` lists.
/// A count that nobody could make is absent, and a zero was measured.
#[tokio::test]
async fn what_the_mirrors_lack_is_counted_by_kind() {
    let collector = Collector::start("grpc", Mood::Takes).await;
    let [one, two] = ["1", "2"].map(|d| format!("sha256:{}", d.repeat(64)));
    let mut studio = Studio::prepare(|c| {
        exports(c, &collector, OtlpProtocol::Grpc);
        let mut boxes = c.backends[0].clone();
        boxes.name = "boxes".into();
        boxes.kind = BackendKind::Container;
        boxes.default = false;
        c.backends.push(boxes);
        for (name, digest) in [("one", &one), ("two", &two)] {
            let mut preset = c.presets[0].clone();
            preset.name = name.into();
            preset.base = format!("registry.example/ide@{digest}");
            c.presets.push(preset);
        }
    })
    .await;
    let list = studio.dir.join("artefacts.toml");
    let catalogue = Catalogue::new(studio.app.config.clone()).with_artefacts(list.clone());
    studio.app.catalogue = catalogue.into();
    let studio = studio.begin().await;
    let counted = async || {
        studio.app.telemetry.measure(&studio.app).await;
        studio.app.telemetry.flush().await;
        let points = collector
            .metrics()
            .remove("studio.offline.missing_artefacts");
        let points = points.unwrap_or_default().into_iter();
        points
            .map(|p| (p.attributes["artefact_kind"].clone(), p.value))
            .collect::<BTreeMap<_, _>>()
    };
    let entry = |digest: &str| {
        format!(
            "[[artefacts]]\nkind = \"image\"\nartefact = \"registry.example/ide\"\ndigest = \"{digest}\"\n"
        )
    };
    // No extension is needed, and that is known without the list.
    assert_eq!(counted().await, [("extension".into(), 0.0)].into());
    let both = |images| [("extension".into(), 0.0), ("image".into(), images)].into();
    std::fs::write(&list, entry(&one)).unwrap();
    assert_eq!(counted().await, both(1.0));
    std::fs::write(&list, entry(&one) + &entry(&two)).unwrap();
    assert_eq!(counted().await, both(0.0));
    end(studio).await;
}
