# Metrics, traces and the log at a collector

The Studio can send what an operator watches to an OpenTelemetry collector.
It is off until you name one. Until then nothing is counted, no connection is
made, and no variable of the environment switches it on.

```toml
[telemetry]
otlp_endpoint = "http://localhost:4317"
protocol = "grpc"
```

`protocol = "http"` sends OTLP over HTTP; the paths `/v1/traces`,
`/v1/metrics` and `/v1/logs` are put behind the path of the address, and a
query stays at its end. Use `https://` for a collector on another host. Its
certificate is checked with the authorities of this host, and where the host
has none, as in a small container image, the server does not start with such an
address. Without TLS none are needed. The address may hold no name and
password. For a collector that wants a credential, run one of your own on this
host and let it pass on.

The export goes to this address and nowhere else. No proxy is used, also where
`HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` is set for the server. Of the
variables that OpenTelemetry names, those for queues, limits, sampling,
intervals, temporality and resources change nothing. Only
`OTEL_EXPORTER_OTLP_HEADERS` and its three forms for one signal are read, by
the library: what they hold is sent to the collector, so leave them unset for
the server.

The keys are read at the start. `openseat-studio check` shows what is set and
refuses what the server would refuse, and
`openseat-studio check --probe-external` also asks for a connection.

## What is sent

| Metric | Attributes |
| --- | --- |
| `http.server.request.duration` | `http.route`, `http.request.method`, `http.response.status_class` |
| `http.server.active_requests` | `http.route` |
| `studio.sessions` | `state`, `backend_kind` |
| `studio.session.operation.duration` | `operation_id`, `outcome` |
| `studio.audit.events` | `kind`, `outcome` |
| `studio.store.operation.duration` | `store_kind`, `outcome` |
| `studio.lease.held` | none; 1 on the active server and 0 on one that waits |
| `studio.orphans` | `backend_kind` |
| `studio.backup.age` | `store_kind`; absent while no backup is known |
| `studio.offline.missing_artefacts` | `artefact_kind`; absent while the list of `docs/offline.md` is needed and cannot be used |

`studio.audit.events` counts what this server wrote since its start. What the
commands on the server host write, such as `openseat-studio user add`, is in
the audit log and not in this count. Use the audit log where you need every
event.

Durations are in seconds. The metrics go out once in a minute, and what is
read from the store for them is at most half a minute older.

A trace has one span for a request to the Studio and one in it for each
operation. They carry the template of the route, such as
`/api/v1/sessions/{id}`, the id of the operation and the id of the request.
There is no path, no query, no address, no name and no id of a user or a
session in a metric or a span.

The log is the same as on the standard error, line by line, with
`log.level`. As there, a line can name a file of the host or a backend, and
none holds a password or a token. Each line of a request has the id of the
request and of its trace, so that you find the one from the other.
`log.request_id = false` leaves both out of the lines.

## When the collector is away

The Studio waits for it nowhere. What it does not take within five seconds is
dropped, and so is what does not fit into the queues, which hold 4096 spans and
4096 lines. The first failure of each kind is in the log, and its end too. A
collector that answers and rejects what it gets counts as a failure. That a
queue was full is in the log at most once in a minute, with the number of what
was lost. After an answer that does not come the next export uses a new
connection. An administrator sees the state:

```sh
openseat-studio admin telemetry status
```

`last_export_error` is empty again once all signals are taken. That a queue was
full stays there for ten minutes, because the next export already succeeds.

At its end the Studio takes at most two seconds for what is left.
