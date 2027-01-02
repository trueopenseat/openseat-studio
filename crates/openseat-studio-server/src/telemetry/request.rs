//! One request: its span with a child for each operation, its metrics, and
//! the two ids that join its lines in the log.

use super::On;
use axum::response::Response;
use openseat_studio_types::id::RequestId;
use opentelemetry::logs::{LogRecord, Severity};
use opentelemetry::trace::{
    Span as _, SpanBuilder, SpanContext, SpanKind, Status, TraceContextExt, Tracer,
};
use opentelemetry::{Context, InstrumentationScope, KeyValue};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::{LogProcessor, SdkLogRecord};
use opentelemetry_sdk::trace::Span;
use opentelemetry_semantic_conventions::attribute::HTTP_ROUTE;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tracing::field::{DisplayValue, display};

const REQUEST_ID: &str = "request_id";

/// `log.request_id`. The log belongs to the process, and so does this.
static JOINED: AtomicBool = AtomicBool::new(true);

/// Sets `log.request_id`.
pub(crate) fn join_lines(join: bool) {
    JOINED.store(join, Ordering::Relaxed);
}

/// The id of a request for a line of the log, or nothing where the operator
/// does not want it there.
pub(crate) fn logged(id: RequestId) -> Option<DisplayValue<RequestId>> {
    JOINED.load(Ordering::Relaxed).then(|| display(id))
}

tokio::task_local! {
    static CURRENT: Arc<Request>;
}

struct Request {
    on: Arc<On>,
    id: RequestId,
    method: &'static str,
    started: Instant,
    served: Mutex<Served>,
}

/// What is known once the Studio host answers. A request to a session host
/// has none of it: that traffic belongs to its session.
#[derive(Default)]
struct Served {
    span: Option<Span>,
    route: Option<Arc<str>>,
}

/// A request that is to be answered.
pub(crate) struct Asked(Option<Arc<Request>>);

impl Asked {
    pub(super) fn new(on: Option<&Arc<On>>, id: RequestId, method: &http::Method) -> Self {
        Self(on.map(|on| {
            Arc::new(Request {
                on: on.clone(),
                id,
                method: known(method),
                started: Instant::now(),
                served: Mutex::default(),
            })
        }))
    }

    /// Waits for the answer. Its body can go on for hours, so the request
    /// counts until the head of the answer is there.
    pub(crate) async fn answer<B>(
        self,
        answer: impl Future<Output = http::Response<B>>,
    ) -> http::Response<B> {
        let Some(request) = self.0 else {
            return answer.await;
        };
        let response = CURRENT.scope(request.clone(), answer).await;
        request.answered(response.status().as_u16());
        response
    }
}

/// The current request is for the Studio host, which begins its span.
pub(crate) fn serves() {
    let _ = CURRENT.try_with(|request| {
        let span = SpanBuilder::from_name(request.method)
            .with_kind(SpanKind::Server)
            .with_attributes([request.attribute()]);
        // Whatever trace the client names is that of somebody unknown.
        let span = request.on.tracer.build_with_context(span, &Context::new());
        request.served().span = Some(span);
    });
}

/// The current request goes to the route of this template. A page asks the
/// operations through their routes; the first one is that of the request.
pub(crate) fn route(template: &str) {
    let _ = CURRENT.try_with(|request| {
        let mut served = request.served();
        let Served { span, route } = &mut *served;
        let (Some(span), None) = (span, &route) else {
            return;
        };
        let template: Arc<str> = template.into();
        span.update_name(format!("{} {template}", request.method));
        span.set_attribute(KeyValue::new(HTTP_ROUTE, template.clone()));
        request.on.metrics.active(1, &template);
        *route = Some(template);
    });
}

/// Answers an operation of the table within the current request.
pub(crate) async fn operation(
    id: &'static str,
    template: &'static str,
    answer: impl Future<Output = Response>,
) -> Response {
    let Ok(request) = CURRENT.try_with(Arc::clone) else {
        return answer.await;
    };
    route(template);
    let started = Instant::now();
    let span = request.child(id);
    let response = answer.await;
    let status = response.status().as_u16();
    request.on.metrics.operation(started.elapsed(), id, status);
    if let Some(mut span) = span {
        end(&mut span, status);
    }
    response
}

/// The trace of the current request for its lines in the log.
pub(crate) fn trace_id() -> Option<DisplayValue<opentelemetry::TraceId>> {
    if !JOINED.load(Ordering::Relaxed) {
        return None;
    }
    let trace = CURRENT.try_with(|request| request.context()).ok()??;
    Some(display(trace.trace_id()))
}

impl Request {
    fn served(&self) -> std::sync::MutexGuard<'_, Served> {
        self.served.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn attribute(&self) -> KeyValue {
        KeyValue::new(REQUEST_ID, self.id.to_string())
    }

    fn context(&self) -> Option<SpanContext> {
        let served = self.served();
        served.span.as_ref().map(|s| s.span_context().clone())
    }

    fn child(&self, id: &'static str) -> Option<Span> {
        let parent = Context::new().with_remote_span_context(self.context()?);
        let mut attributes = vec![self.attribute(), KeyValue::new("operation_id", id)];
        let route = self.served().route.clone();
        attributes.extend(route.map(|route| KeyValue::new(HTTP_ROUTE, route)));
        let span = SpanBuilder::from_name(id)
            .with_kind(SpanKind::Internal)
            .with_attributes(attributes);
        Some(self.on.tracer.build_with_context(span, &parent))
    }

    fn answered(&self, status: u16) {
        let mut served = self.served();
        let Served { span, route } = &mut *served;
        let Some(span) = span else { return };
        let metrics = &self.on.metrics;
        metrics.request(self.started.elapsed(), route.as_ref(), self.method, status);
        end(span, status);
    }
}

/// Also for a client that goes away before its answer.
impl Drop for Request {
    fn drop(&mut self) {
        if let Some(route) = self.served().route.take() {
            self.on.metrics.active(-1, &route);
        }
    }
}

/// The status says only that the Studio failed, and not why.
fn end(span: &mut Span, status: u16) {
    if status >= 500 {
        span.set_status(Status::error(""));
    }
    span.end();
}

/// A method that everybody knows, so that nobody can invent more of them.
fn known(method: &http::Method) -> &'static str {
    match method.as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "OPTIONS" => "OPTIONS",
        "CONNECT" => "CONNECT",
        "TRACE" => "TRACE",
        _ => "_OTHER",
    }
}

/// Puts the two ids into the lines of a request before they are sent.
#[derive(Debug)]
pub(super) struct Correlated<P>(pub(super) P);

impl<P: LogProcessor> LogProcessor for Correlated<P> {
    fn emit(&self, line: &mut SdkLogRecord, scope: &InstrumentationScope) {
        if JOINED.load(Ordering::Relaxed) {
            let _ = CURRENT.try_with(|request| {
                if let Some(trace) = request.context() {
                    let flags = Some(trace.trace_flags());
                    line.set_trace_context(trace.trace_id(), trace.span_id(), flags);
                }
                let has = line
                    .attributes_iter()
                    .any(|(k, _)| k.as_str() == REQUEST_ID);
                if !has {
                    line.add_attribute(REQUEST_ID, request.id.to_string());
                }
            });
        }
        self.0.emit(line, scope);
    }
    fn force_flush(&self) -> OTelSdkResult {
        self.0.force_flush()
    }
    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.0.shutdown_with_timeout(timeout)
    }
    fn event_enabled(&self, level: Severity, target: &str, name: Option<&str>) -> bool {
        self.0.event_enabled(level, target, name)
    }
}
