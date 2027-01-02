//! The way to the collector: OTLP over gRPC or HTTP, on threads of its own.

use super::exports::{Exports, Signal};
use super::metrics::Metrics;
use super::request::Correlated;
use super::{On, SCHEMA_URL, queue};
use openseat_studio_types::config::OtlpProtocol;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use opentelemetry::trace::TracerProvider;
use opentelemetry::{InstrumentationScope, KeyValue};
use opentelemetry_otlp::tonic_types::transport::ClientTlsConfig;
use opentelemetry_otlp::{
    LogExporter, MetricExporter, Protocol, SpanExporter, WithExportConfig, WithHttpConfig,
    WithTonicConfig,
};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::{OTelSdkError, OTelSdkResult};
use opentelemetry_sdk::logs::{self, LogBatch, SdkLoggerProvider};
use opentelemetry_sdk::metrics::data::ResourceMetrics;
use opentelemetry_sdk::metrics::exporter::PushMetricExporter;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider, Temporality};
use opentelemetry_sdk::trace::{self, Sampler, SdkTracerProvider, SpanData, SpanLimits};
use opentelemetry_semantic_conventions::resource::{
    SERVICE_INSTANCE_ID, SERVICE_NAME, SERVICE_VERSION,
};
use reqwest::Url;
use std::future::poll_fn;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::runtime::Handle;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::subscriber::NoSubscriber;
use tracing::{Dispatch, Event, Metadata, Subscriber, span};

/// How long the collector may take for one export.
const EXPORT_LIMIT: Duration = Duration::from_secs(5);

/// What the crate is given for it. It is longer, so that [`Watched`] always
/// ends an export and knows why.
const CRATE_LIMIT: Duration = Duration::from_secs(10);

/// How often the metrics are sent.
const METRICS_EVERY: Duration = Duration::from_secs(60);

const NAME: &str = "openseat-studio";
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Joins the parts of the export.
pub(super) fn start(
    endpoint: &str,
    protocol: OtlpProtocol,
    store_kind: &'static str,
) -> Result<On> {
    let handle = runtime()?;
    let way = Arc::new(Way::new(endpoint, protocol)?);
    let exports = Arc::new(Exports::default());

    // Nothing is taken from the host or from the environment.
    let resource = Resource::builder_empty()
        .with_schema_url(
            [
                KeyValue::new(SERVICE_NAME, NAME),
                KeyValue::new(SERVICE_VERSION, VERSION),
                // Tells two servers of one store apart, and one start from
                // the next. It says nothing about the host.
                KeyValue::new(
                    SERVICE_INSTANCE_ID,
                    openseat_studio_types::id::InstanceId::new().to_string(),
                ),
            ],
            SCHEMA_URL,
        )
        .build();
    let scope = InstrumentationScope::builder(NAME)
        .with_version(VERSION)
        .with_schema_url(SCHEMA_URL)
        .build();
    let watch = Watch {
        exports: exports.clone(),
        handle,
    };
    // Each is made again where its connection hangs.
    let (spans, metrics, lines) = (way.clone(), way.clone(), way);
    let of_spans = resource.clone();
    let spans = Watched::new(Signal::Traces, &watch, move || {
        let mut spans = spans.spans()?;
        trace::SpanExporter::set_resource(&mut spans, &of_spans);
        Ok(spans)
    })?;
    let metrics = Watched::new(Signal::Metrics, &watch, move || metrics.metrics())?;
    let of_lines = resource.clone();
    let lines = Watched::new(Signal::Logs, &watch, move || {
        let mut lines = lines.lines()?;
        logs::LogExporter::set_resource(&mut lines, &of_lines);
        Ok(lines)
    })?;
    let traces = SdkTracerProvider::builder()
        .with_resource(resource.clone())
        .with_sampler(Sampler::AlwaysOn)
        .with_span_limits(SpanLimits::default())
        .with_span_processor(queue::spans(spans, exports.clone()).map_err(no_thread)?)
        .build();
    let reader = PeriodicReader::builder(metrics).with_interval(METRICS_EVERY);
    let meters = SdkMeterProvider::builder()
        .with_resource(resource.clone())
        .with_reader(reader.build())
        .build();
    let logs = SdkLoggerProvider::builder()
        .with_resource(resource)
        .with_log_processor(Correlated(
            queue::lines(lines, exports.clone()).map_err(no_thread)?,
        ))
        .build();
    Ok(On {
        tracer: traces.tracer_with_scope(scope.clone()),
        metrics: Metrics::new(&meters, scope, store_kind),
        traces,
        meters,
        logs,
        exports,
    })
}

fn unusable() -> Error {
    Error::new(
        ErrorCode::ConfigBadValue,
        "Nothing can be sent to the address of telemetry.otlp_endpoint.",
    )
    .with("key", "telemetry.otlp_endpoint")
}

/// A host without the authorities can still be right for a collector without
/// TLS, so this is not a word about the address.
fn no_authorities() -> Error {
    Error::new(
        ErrorCode::ConfigBadValue,
        "The certificate of the collector cannot be checked: no certificate authorities \
         of this host can be read, and telemetry.otlp_endpoint has https.",
    )
    .with("key", "telemetry.otlp_endpoint")
}

#[allow(clippy::needless_pass_by_value)] // For `map_err`.
fn no_thread(error: std::io::Error) -> Error {
    Error::new(
        ErrorCode::InternalUnexpected,
        format!("The export of telemetry cannot start: {error}."),
    )
}

/// The runtime of the connections. It is apart from that of the server, so
/// that neither waits for the other, and it is never taken down: an export
/// that hangs may still need it when the process ends.
fn runtime() -> Result<Handle> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("telemetry")
        // The log of the connections would name the collector, and it would
        // go to the collector over the connections that it is about.
        .on_thread_start(|| {
            let nobody = tracing::subscriber::set_default(NoSubscriber::default());
            std::mem::forget(nobody);
        })
        .enable_all()
        .build()
        .map_err(no_thread)?;
    let handle = runtime.handle().clone();
    std::mem::forget(runtime);
    Ok(handle)
}

/// Where the signals go, and how.
pub(super) struct Way {
    url: Url,
    by: By,
}

enum By {
    Http(reqwest::Client),
    Grpc(Option<ClientTlsConfig>),
}

/// Makes the exporter of a signal. The builders have no common type.
macro_rules! exporter {
    ($way:expr, $builder:expr, $path:literal) => {
        match &$way.by {
            By::Http(client) => $builder
                .with_http()
                .with_http_client(client.clone())
                .with_protocol(Protocol::HttpBinary)
                .with_endpoint($way.behind($path))
                .with_timeout(CRATE_LIMIT)
                .build(),
            By::Grpc(tls) => {
                let builder = $builder
                    .with_tonic()
                    .with_endpoint($way.url.as_str())
                    .with_timeout(CRATE_LIMIT);
                match tls {
                    Some(tls) => builder.with_tls_config(tls.clone()).build(),
                    None => builder.build(),
                }
            }
        }
        // The address was read already, so with TLS only that is left.
        .map_err(|_| match $way.url.scheme() {
            "https" => no_authorities(),
            _ => unusable(),
        })
    };
}

impl Way {
    /// Makes no connection. Everything with which the server does not start
    /// is refused here, and `check` asks here too.
    pub(super) fn new(endpoint: &str, protocol: OtlpProtocol) -> Result<Self> {
        let url = Url::parse(endpoint).map_err(|_| unusable())?;
        let tls = url.scheme() == "https";
        // Whoever installs it first wins, and another call changes nothing.
        #[allow(deprecated)] // As the server.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let by = match protocol {
            OtlpProtocol::Grpc => {
                By::Grpc(tls.then(|| ClientTlsConfig::new().with_enabled_roots()))
            }
            OtlpProtocol::Http => {
                // It goes to the address of the operator and nowhere else: a
                // proxy of the host would get the log and the credential.
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none());
                let client = if tls {
                    client
                } else {
                    // Without TLS the host needs no authorities.
                    client.tls_certs_only([])
                };
                let failed = if tls { no_authorities } else { unusable };
                By::Http(client.build().map_err(|_| failed())?)
            }
        };
        Ok(Self { url, by })
    }

    /// The address of a signal over HTTP: its path is put behind the one of
    /// the operator, and the query stays at the end.
    fn behind(&self, path: &str) -> String {
        let mut url = self.url.clone();
        let path = format!("{}{path}", url.path().trim_end_matches('/'));
        url.set_path(&path);
        url.set_fragment(None);
        url.into()
    }

    pub(super) fn spans(&self) -> Result<SpanExporter> {
        exporter!(self, SpanExporter::builder(), "/v1/traces")
    }

    fn metrics(&self) -> Result<MetricExporter> {
        let builder = MetricExporter::builder().with_temporality(Temporality::Cumulative);
        exporter!(self, builder, "/v1/metrics")
    }

    fn lines(&self) -> Result<LogExporter> {
        exporter!(self, LogExporter::builder(), "/v1/logs")
    }
}

/// Hears what the crate says of an answer that rejects a part of an export.
/// To its caller the crate calls that a success.
struct Hears(Arc<AtomicBool>);

impl Subscriber for Hears {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.name().ends_with(".PartialSuccess")
    }
    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::WARN)
    }
    fn event(&self, event: &Event<'_>) {
        event.record(&mut Rejected(&self.0));
    }
    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}
    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}
    fn enter(&self, _span: &span::Id) {}
    fn exit(&self, _span: &span::Id) {}
}

struct Rejected<'a>(&'a AtomicBool);

impl Visit for Rejected<'_> {
    fn record_i64(&mut self, field: &Field, value: i64) {
        // Without a number it is only advice of the collector.
        if field.name().starts_with("rejected_") && value > 0 {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    fn record_debug(&mut self, _field: &Field, _value: &dyn std::fmt::Debug) {}
}

/// What the exporters have in common.
#[derive(Clone)]
struct Watch {
    exports: Arc<Exports>,
    handle: Handle,
}

/// An exporter whose exports have an end and are noted.
struct Watched<E> {
    signal: Signal,
    watch: Watch,
    make: Box<dyn Fn() -> Result<E> + Send + Sync>,
    exporter: Mutex<Arc<E>>,
    rejected: Arc<AtomicBool>,
    hears: Dispatch,
}

impl<E> std::fmt::Debug for Watched<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Watched").field(&self.signal).finish()
    }
}

impl<E> Watched<E> {
    fn new(
        signal: Signal,
        watch: &Watch,
        make: impl Fn() -> Result<E> + Send + Sync + 'static,
    ) -> Result<Self> {
        let rejected = Arc::new(AtomicBool::new(false));
        // The channel of gRPC wants the runtime that it will run on.
        let first = {
            let _entered = watch.handle.enter();
            make()?
        };
        Ok(Self {
            signal,
            watch: watch.clone(),
            make: Box::new(make),
            exporter: Mutex::new(Arc::new(first)),
            hears: Dispatch::new(Hears(rejected.clone())),
            rejected,
        })
    }

    fn exporter(&self) -> Arc<E> {
        let exporter = self.exporter.lock();
        exporter.unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Takes a new exporter, with a new connection. gRPC keeps one for
    /// everything and would go on with it for as long as the kernel believes
    /// in it, also where nothing comes back any more.
    fn renew(&self) {
        let _entered = self.watch.handle.enter();
        if let Ok(exporter) = (self.make)() {
            let mut old = self.exporter.lock().unwrap_or_else(PoisonError::into_inner);
            *old = Arc::new(exporter);
        }
    }

    async fn send(&self, export: impl Future<Output = OTelSdkResult> + Send) -> OTelSdkResult {
        self.rejected.store(false, Ordering::Relaxed);
        let mut export = pin!(async {
            let limited = tokio::time::timeout(EXPORT_LIMIT, export);
            limited
                .await
                .unwrap_or(Err(OTelSdkError::Timeout(EXPORT_LIMIT)))
        });
        // The thread belongs to the crate and to no runtime.
        let sent = poll_fn(|context| {
            let _entered = self.watch.handle.enter();
            tracing::dispatcher::with_default(&self.hears, || export.as_mut().poll(context))
        })
        .await;
        // The words of the crate can hold the address with its query, and
        // those of the collector anything.
        let failed = match &sent {
            Ok(()) if self.rejected.load(Ordering::Relaxed) => {
                Some("the collector rejects what it gets")
            }
            Ok(()) => None,
            Err(OTelSdkError::Timeout(_)) => {
                self.renew();
                Some("the collector did not answer in time")
            }
            Err(_) => Some("the collector cannot be reached or refuses it"),
        };
        self.watch.exports.note(self.signal, failed);
        sent
    }
}

impl<E: trace::SpanExporter> trace::SpanExporter for Watched<E> {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        self.send(self.exporter().export(batch)).await
    }
    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.exporter().shutdown_with_timeout(timeout)
    }
}

impl<E: logs::LogExporter> logs::LogExporter for Watched<E> {
    async fn export(&self, batch: LogBatch<'_>) -> OTelSdkResult {
        self.send(self.exporter().export(batch)).await
    }
    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.exporter().shutdown_with_timeout(timeout)
    }
}

impl<E: PushMetricExporter> PushMetricExporter for Watched<E> {
    async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        self.send(self.exporter().export(metrics)).await
    }
    fn force_flush(&self) -> OTelSdkResult {
        self.exporter().force_flush()
    }
    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.exporter().shutdown_with_timeout(timeout)
    }
    fn temporality(&self) -> Temporality {
        self.exporter().temporality()
    }
}
