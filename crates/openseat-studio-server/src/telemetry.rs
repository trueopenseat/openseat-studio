//! Metrics, traces and the log for a collector of the operator (OPS-05).
//!
//! It is off until `telemetry.otlp_endpoint` names a collector, and then
//! there is no thread, no connection and nothing to count. When it is on,
//! whoever serves a request only writes into bounded queues: what the
//! collector does not take in time is dropped, and no answer, no launch and
//! no write waits for it.
//!
//! Nothing here names anybody. A metric has the closed attributes of its
//! table, and a span has the template of its route, the operation and the id
//! of the request.

mod export;
mod exports;
mod metrics;
mod queue;
mod request;

pub(crate) use request::{join_lines, logged, operation, route, serves, trace_id};

use crate::App;
use exports::Exports;
use metrics::{Metrics, Readings};
use openseat_studio_store::{Store, Watch, Watched};
use openseat_studio_types::api::TelemetryStatus;
use openseat_studio_types::audit::{AuditKind, Outcome};
use openseat_studio_types::config::Config;
use openseat_studio_types::error::Result;
use openseat_studio_types::id::RequestId;
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::trace::{SdkTracer, SdkTracerProvider};
use opentelemetry_semantic_conventions::SCHEMA_URL;
use request::Asked;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::Layer;
use tracing_subscriber::registry::LookupSpan;

/// How often the store is asked for what the gauges show.
const MEASURE_EVERY: Duration = Duration::from_secs(30);

/// How long that may take.
const MEASURE_LIMIT: Duration = Duration::from_secs(5);

/// How long the end of the server waits for the last export.
const STOP_LIMIT: Duration = Duration::from_secs(2);

/// The version of the semantic conventions that the names follow.
#[must_use]
pub fn conventions() -> &'static str {
    SCHEMA_URL.rsplit('/').next().unwrap_or(SCHEMA_URL)
}

/// Whether the server would start with this section. It makes no connection.
pub(crate) fn usable(config: &Config) -> Result<()> {
    let Some(endpoint) = &config.telemetry.otlp_endpoint else {
        return Ok(());
    };
    // With gRPC the authorities of the host are read only here.
    export::Way::new(endpoint, config.telemetry.protocol)?.spans()?;
    Ok(())
}

/// The export to the collector, or nothing. It is cheap to clone.
#[derive(Clone, Default)]
pub struct Telemetry(Option<Arc<On>>);

struct On {
    tracer: SdkTracer,
    traces: SdkTracerProvider,
    meters: SdkMeterProvider,
    logs: SdkLoggerProvider,
    metrics: Metrics,
    exports: Arc<Exports>,
}

impl Telemetry {
    /// Prepares the export. No connection is made before there is something
    /// to send, so a collector that is away does not stop the start.
    pub fn start(config: &Config) -> Result<Self> {
        let Some(endpoint) = &config.telemetry.otlp_endpoint else {
            return Ok(Self::default());
        };
        let on = export::start(endpoint, config.telemetry.protocol, config.store.kind())?;
        Ok(Self(Some(Arc::new(on))))
    }

    /// Whether there is a collector.
    #[must_use]
    pub fn is_on(&self) -> bool {
        self.0.is_some()
    }

    /// The answer of `telemetry.status`.
    #[must_use]
    pub fn status(&self, config: &Config) -> TelemetryStatus {
        let (last_export_at, last_export_error) = match &self.0 {
            Some(on) => on.exports.last(),
            None => (None, None),
        };
        TelemetryStatus {
            endpoint_set: config.telemetry.otlp_endpoint.is_some(),
            protocol: config.telemetry.protocol.as_str().to_owned(),
            semantic_conventions: conventions().to_owned(),
            last_export_at,
            last_export_error,
        }
    }

    /// The store, with its calls and events counted.
    #[must_use]
    pub fn watched(&self, store: Arc<dyn Store>) -> Arc<dyn Store> {
        match &self.0 {
            Some(on) => Arc::new(Watched::new(store, on.clone())),
            None => store,
        }
    }

    /// The part of the log that goes to the collector.
    pub(crate) fn log<S>(&self) -> Option<impl Layer<S>>
    where
        S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    {
        let on = self.0.as_ref()?;
        Some(OpenTelemetryTracingBridge::new(&on.logs))
    }

    /// A request that has just come.
    pub(crate) fn request(&self, id: RequestId, method: &http::Method) -> Asked {
        Asked::new(self.0.as_ref(), id, method)
    }

    /// Keeps what the gauges show up to date while the server runs.
    pub(crate) async fn watch(&self, app: &App) {
        let mut active = app.lifecycle.active();
        loop {
            active.mark_unchanged();
            self.measure(app).await;
            tokio::select! {
                () = tokio::time::sleep(MEASURE_EVERY) => {}
                Ok(()) = active.changed() => {}
            }
        }
    }

    /// Reads once what the gauges show. A standby knows only that it is one,
    /// and what cannot be read is absent and not zero.
    pub async fn measure(&self, app: &App) {
        let Some(on) = &self.0 else { return };
        let held = *app.lifecycle.active().borrow();
        let readings = if held {
            let read = tokio::time::timeout(MEASURE_LIMIT, Readings::of(app));
            read.await.ok()
        } else {
            None
        };
        on.metrics.show(held, readings);
    }

    /// Sends what is waiting, for a test.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn flush(&self) {
        let Some(on) = &self.0 else { return };
        on.each(Duration::from_secs(30), |on, part| match part {
            Part::Traces => on.traces.force_flush(),
            Part::Metrics => on.meters.force_flush(),
            Part::Logs => on.logs.force_flush(),
        })
        .await;
    }

    /// Sends what is left, for as long as the end of the server may wait.
    pub async fn stop(&self) {
        let Some(on) = &self.0 else { return };
        on.metrics.show(false, None);
        // A little less, so that there is time to tell what was left.
        const LIMIT: Duration = Duration::from_millis(1800);
        on.each(STOP_LIMIT, |on, part| match part {
            Part::Traces => on.traces.shutdown_with_timeout(LIMIT),
            Part::Metrics => on.meters.shutdown_with_timeout(LIMIT),
            Part::Logs => on.logs.shutdown_with_timeout(LIMIT),
        })
        .await;
    }
}

#[derive(Clone, Copy)]
enum Part {
    Traces,
    Metrics,
    Logs,
}

impl On {
    /// Does something to the three parts at once, and waits no longer than
    /// `limit`. The crate blocks its caller, so each part has a thread of its
    /// own: one of the runtime would keep the process from its end.
    async fn each(self: &Arc<Self>, limit: Duration, act: fn(&Self, Part) -> OTelSdkResult) {
        let (done, mut all) = tokio::sync::mpsc::channel::<()>(1);
        for part in [Part::Traces, Part::Metrics, Part::Logs] {
            let (on, done) = (self.clone(), done.clone());
            std::thread::spawn(move || {
                // How it went is noted where it is sent.
                let _ = act(&on, part);
                drop(done);
            });
        }
        drop(done);
        let _ = tokio::time::timeout(limit, all.recv()).await;
    }
}

impl Watch for On {
    fn called(&self, took: Duration, outcome: Outcome) {
        self.metrics.store(took, outcome);
    }
    fn recorded(&self, kind: AuditKind, outcome: Outcome) {
        self.metrics.audit(kind, outcome);
    }
}
