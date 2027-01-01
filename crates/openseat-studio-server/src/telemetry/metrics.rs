//! The metrics of OPS-05. Every attribute has a closed set of values.

use crate::App;
use openseat_studio_types::audit::{AuditKind, Outcome};
use openseat_studio_types::offline::{Artefact, ArtefactKind, Present};
use openseat_studio_types::session::SessionState;
use openseat_studio_types::time::{Clock, SystemClock, Timestamp};
use opentelemetry::metrics::{Counter, Histogram, MeterProvider, UpDownCounter};
use opentelemetry::{InstrumentationScope, KeyValue};
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_semantic_conventions::attribute::{HTTP_REQUEST_METHOD, HTTP_ROUTE};
use opentelemetry_semantic_conventions::metric::HTTP_SERVER_REQUEST_DURATION;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// The limits of the buckets, in seconds, as the conventions advise them.
const SECONDS: [f64; 14] = [
    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
];

pub(super) struct Metrics {
    requests: Histogram<f64>,
    active: UpDownCounter<i64>,
    operations: Histogram<f64>,
    events: Counter<u64>,
    store: Histogram<f64>,
    store_kind: &'static str,
    shown: Arc<Mutex<Shown>>,
}

/// What the gauges show. The threads of the export only read it, so none of
/// them ever waits for the store.
#[derive(Default)]
struct Shown {
    held: bool,
    readings: Option<Readings>,
}

/// The values of a gauge, each with its attributes.
type Points = Vec<(u64, Vec<KeyValue>)>;

/// What was read from the store and the parts of the server.
#[derive(Default)]
pub(super) struct Readings {
    sessions: BTreeMap<(&'static str, SessionState), u64>,
    orphans: BTreeMap<&'static str, u64>,
    /// When the last backup that succeeded was made.
    backup: Option<Timestamp>,
    /// How many artefacts of each kind the mirrors lack.
    missing: BTreeMap<&'static str, u64>,
}

impl Readings {
    /// Every state of every kind that is configured is there, also with zero.
    /// What cannot be read is absent and takes nothing from the rest; the
    /// store says why in the log.
    pub(super) async fn of(app: &App) -> Self {
        let backends = &app.config.backends;
        // A backend whose section was taken away can still have sessions.
        let kind = |name: &str| {
            let backend = backends.iter().find(|b| b.name == name);
            backend.map_or("unknown", |b| b.kind.as_str())
        };
        let mut readings = Self::default();
        if let Ok(counts) = app.store.session_counts().await {
            for backend in backends {
                for state in SessionState::ALL {
                    readings.sessions.insert((backend.kind.as_str(), *state), 0);
                }
            }
            for (backend, state, count) in counts {
                *readings
                    .sessions
                    .entry((kind(&backend), state))
                    .or_default() += count;
            }
        }
        if let Ok(orphans) = app.lifecycle.orphans().await {
            for backend in backends {
                readings.orphans.insert(backend.kind.as_str(), 0);
            }
            for orphan in orphans.items {
                *readings.orphans.entry(kind(&orphan.backend)).or_default() += 1;
            }
        }
        let backup = app.store.last_backup().await.ok().flatten();
        readings.backup = backup.map(|b| b.created_at);
        readings.missing = missing(&app.catalogue.offline(app.clock.now()).items);
        readings
    }
}

/// How many of each kind would need the network. A kind of which nobody can
/// tell is absent, and so is one that this build does not look at.
fn missing(needed: &[Artefact]) -> BTreeMap<&'static str, u64> {
    let mut missing = BTreeMap::new();
    for kind in [ArtefactKind::Image, ArtefactKind::Extension] {
        let of_kind = || needed.iter().filter(|a| a.kind == kind);
        if of_kind().all(|a| a.present != Present::Unknown) {
            let lacking = of_kind().filter(|a| a.present == Present::False);
            missing.insert(kind.as_str(), lacking.count() as u64);
        }
    }
    missing
}

impl Metrics {
    pub(super) fn new(
        meters: &SdkMeterProvider,
        scope: InstrumentationScope,
        store_kind: &'static str,
    ) -> Self {
        let meter = meters.meter_with_scope(scope);
        let seconds = |name, what| {
            meter
                .f64_histogram(name)
                .with_description(what)
                .with_unit("s")
                .with_boundaries(SECONDS.to_vec())
                .build()
        };
        let shown: Arc<Mutex<Shown>> = Arc::default();
        // Each gauge gives a value for each of its attributes, or none.
        let gauge = |name, what, read: fn(&Shown) -> Points| {
            let shown = shown.clone();
            meter
                .u64_observable_gauge(name)
                .with_description(what)
                .with_callback(move |observer| {
                    let values = read(&shown.lock().unwrap_or_else(PoisonError::into_inner));
                    for (value, attributes) in values {
                        observer.observe(value, &attributes);
                    }
                })
                .build();
        };
        gauge("studio.lease.held", "Whether this server is active.", |s| {
            vec![(s.held.into(), Vec::new())]
        });
        gauge("studio.sessions", "The sessions by their state.", |s| {
            let readings = s.readings.iter().flat_map(|r| &r.sessions);
            readings
                .map(|((kind, state), count)| {
                    let state = KeyValue::new("state", state.as_str());
                    (*count, vec![state, KeyValue::new("backend_kind", *kind)])
                })
                .collect()
        });
        gauge("studio.orphans", "The objects without a session.", |s| {
            let readings = s.readings.iter().flat_map(|r| &r.orphans);
            readings
                .map(|(kind, count)| (*count, vec![KeyValue::new("backend_kind", *kind)]))
                .collect()
        });
        gauge(
            "studio.offline.missing_artefacts",
            "What the mirror of the operator lacks.",
            |s| {
                let readings = s.readings.iter().flat_map(|r| &r.missing);
                readings
                    .map(|(kind, count)| (*count, vec![KeyValue::new("artefact_kind", *kind)]))
                    .collect()
            },
        );
        let backup = shown.clone();
        meter
            .f64_observable_gauge("studio.backup.age")
            .with_description("The time since the last backup that succeeded.")
            .with_unit("s")
            .with_callback(move |observer| {
                let shown = backup.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(at) = shown.readings.as_ref().and_then(|r| r.backup) {
                    let age = SystemClock.now().since(at);
                    let kind = KeyValue::new("store_kind", store_kind);
                    observer.observe(age.as_secs_f64(), &[kind]);
                }
            })
            .build();
        Self {
            requests: seconds(HTTP_SERVER_REQUEST_DURATION, "The time until an answer."),
            active: meter
                .i64_up_down_counter("http.server.active_requests")
                .with_description("The requests that have no answer yet.")
                .with_unit("{request}")
                .build(),
            operations: seconds(
                "studio.session.operation.duration",
                "The time of an operation of the table until its answer.",
            ),
            events: meter
                .u64_counter("studio.audit.events")
                .with_description("The audit events that were written.")
                .with_unit("{event}")
                .build(),
            store: seconds("studio.store.operation.duration", "The time of a call."),
            store_kind,
            shown,
        }
    }

    pub(super) fn show(&self, held: bool, readings: Option<Readings>) {
        let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        *shown = Shown { held, readings };
    }

    pub(super) fn request(
        &self,
        took: Duration,
        route: Option<&Arc<str>>,
        method: &'static str,
        status: u16,
    ) {
        let class = match status / 100 {
            1 => "1xx",
            2 => "2xx",
            3 => "3xx",
            4 => "4xx",
            _ => "5xx",
        };
        let mut attributes = vec![
            KeyValue::new(HTTP_REQUEST_METHOD, method),
            KeyValue::new("http.response.status_class", class),
        ];
        attributes.extend(route.map(|route| KeyValue::new(HTTP_ROUTE, route.clone())));
        self.requests.record(took.as_secs_f64(), &attributes);
    }

    /// One more request of a route, or one less.
    pub(super) fn active(&self, change: i64, route: &Arc<str>) {
        let route = KeyValue::new(HTTP_ROUTE, route.clone());
        self.active.add(change, &[route]);
    }

    pub(super) fn operation(&self, took: Duration, id: &'static str, status: u16) {
        let outcome = match status {
            0..400 => Outcome::Success,
            400..500 => Outcome::Denied,
            _ => Outcome::Failed,
        };
        let id = KeyValue::new("operation_id", id);
        let attributes = [id, KeyValue::new("outcome", outcome.as_str())];
        self.operations.record(took.as_secs_f64(), &attributes);
    }

    pub(super) fn audit(&self, kind: AuditKind, outcome: Outcome) {
        let kind = KeyValue::new("kind", kind.as_str());
        self.events
            .add(1, &[kind, KeyValue::new("outcome", outcome.as_str())]);
    }

    pub(super) fn store(&self, took: Duration, outcome: Outcome) {
        let kind = KeyValue::new("store_kind", self.store_kind);
        let attributes = [kind, KeyValue::new("outcome", outcome.as_str())];
        self.store.record(took.as_secs_f64(), &attributes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry_sdk::error::OTelSdkResult;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
    use opentelemetry_sdk::metrics::exporter::PushMetricExporter;
    use opentelemetry_sdk::metrics::{PeriodicReader, Temporality};

    /// Keeps the last points of the gauges as `name attribute` and value.
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<BTreeMap<String, f64>>>);

    impl PushMetricExporter for Kept {
        async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
            let mut kept = self.0.lock().unwrap();
            kept.clear();
            for metric in metrics.scope_metrics().flat_map(|s| s.metrics()) {
                let mut keep = |mut attributes: Vec<String>, value| {
                    attributes.insert(0, metric.name().to_owned());
                    kept.insert(attributes.join(" "), value);
                };
                let shown = |kv: &KeyValue| kv.value.to_string();
                match metric.data() {
                    AggregatedMetrics::U64(MetricData::Gauge(gauge)) => {
                        for point in gauge.data_points() {
                            let value = u32::try_from(point.value()).unwrap();
                            keep(point.attributes().map(shown).collect(), value.into());
                        }
                    }
                    AggregatedMetrics::F64(MetricData::Gauge(gauge)) => {
                        for point in gauge.data_points() {
                            keep(point.attributes().map(shown).collect(), point.value());
                        }
                    }
                    _ => {}
                }
            }
            Ok(())
        }
        fn force_flush(&self) -> OTelSdkResult {
            Ok(())
        }
        fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
            Ok(())
        }
        fn temporality(&self) -> Temporality {
            Temporality::Cumulative
        }
    }

    /// AT-ADMN-03-2: no backup is not one of this moment, and nothing missing
    /// is not the same as nobody having looked.
    #[test]
    fn what_is_not_known_is_absent_and_not_zero() {
        let kept = Kept::default();
        let meters = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(kept.clone()).build())
            .build();
        let scope = InstrumentationScope::builder("test").build();
        let metrics = Metrics::new(&meters, scope, "sqlite");
        let shown = |held, readings| {
            metrics.show(held, readings);
            meters.force_flush().unwrap();
            kept.0.lock().unwrap().clone()
        };
        let lease = |value| ("studio.lease.held".to_owned(), value);
        assert_eq!(shown(false, None), [lease(0.0)].into());
        assert_eq!(shown(true, Some(Readings::default())), [lease(1.0)].into());

        let hour = Duration::from_secs(3600);
        let readings = Readings {
            backup: Some(SystemClock.now().minus(hour)),
            missing: [("image", 0), ("extension", 2)].into(),
            ..Readings::default()
        };
        let shown = shown(true, Some(readings));
        assert_eq!(shown["studio.offline.missing_artefacts image"], 0.0);
        assert_eq!(shown["studio.offline.missing_artefacts extension"], 2.0);
        let age = shown["studio.backup.age sqlite"];
        assert!((3600.0..3660.0).contains(&age), "{age}");
    }
}
