# Published OBI telemetry schema

This directory is the source for OBI's published [OpenTelemetry Telemetry
Schema](https://opentelemetry.io/docs/specs/otel/schemas/) files. It is deployed
verbatim to GitHub Pages by `.github/workflows/publish-schemas.yml`, so the file

```text
site/schemas/obi/<version>
```

is served at

```text
https://open-telemetry.github.io/opentelemetry-ebpf-instrumentation/schemas/obi/<version>
```

which is the `schema_url` OBI stamps onto its OTLP telemetry (see
`pkg/export/attributes/names/schema_version.go`, `OBISchemaURL`).

## Rules

- **One file per stable release**, named by the OBI release version, no extension.
  Prereleases retain the previous published stable schema. Schema consumers
  require `MAJOR.MINOR.PATCH` identifiers in schema URLs and version keys.
- Build metadata in release tags is omitted from the schema identity:
  `v1.0.0+build.123` uses the `1.0.0` schema, and `v1.0.0-rc.1+build.123`
  retains the previous published stable schema.
- **Files are immutable once released** — a published `schema_url` is a
  permanent identity. Never edit a released file; add a new version instead.
- The `versions:` block records the transformations (attribute/metric renames)
  between versions, newest first. The first release is an empty baseline.
- The `schema_url:` inside each file MUST equal its served URL. `make
  check-schema-files` enforces this.

## Releasing a new version

Version management is release-driven. The version comes from `versions.yaml`
(the OBI release version), and `make prerelease` runs `make generate-schema-next`
automatically. For stable releases, it:

- cuts `site/schemas/obi/<version>` (previous file plus a new, empty `<version>:`
  entry on top),
- regenerates the reference docs under `site/docs/`, and
- bumps `OBISchemaURL` in `pkg/export/attributes/names/schema_version.go` and the
  `schema_url` in `schemas/obi/manifest.yaml` to `<version>`.

These changes are part of the release-prep commit; on merge to `main` the file is
deployed by `publish-schemas.yml`. `make check-schema-files` (run in CI) enforces
that the emitted `OBISchemaURL` and the manifest both name the `versions.yaml`
version and that a schema file for that version is actually published. For
prereleases, generation leaves the published schemas and both URLs unchanged;
validation requires the URLs to agree and identify a published stable schema.
Reference docs are still regenerated for prereleases.

Keep pending transformations through the RC phase and apply them when preparing
the stable release. RC telemetry must remain compatible with the retained schema;
if an RC needs telemetry renames, its schema identity must be decided before
publication.

**If telemetry changed this release** (an attribute or metric was renamed), add
the transformation entries by hand under the new `<version>:` block before
committing, draining "Pending transformations" below. Drain "Pending release
notes" into the release notes at the same time: those are telemetry changes the
schema format cannot express, so nothing else will surface them. E.g.:

```yaml
versions:
  <version>:
    all:
      changes:
        - rename_attributes:
            attribute_map:
              old.attribute.name: new.attribute.name
    metrics:
      changes:
        - rename_metrics:
            old_metric_name: new_metric_name
```

Released files are immutable — never edit a `<version>` file once it has shipped;
only add new ones.

### Pending transformations

A change that renames emitted telemetry lands before the version that ships it
exists, so it records the transformation here and the release owner drains this list
into the new `<version>:` block at release prep. Leave the section empty once drained.

A removal goes under "Pending release notes" below instead: the format has
`rename_attributes` and `rename_metrics` and no operation for dropping something.

```yaml
metrics:
  changes:
    - rename_attributes:
        attribute_map:
          http.route: url.template
        apply_to_metrics:
          - http.client.request.duration
          - http.client.request.body.size
          - http.client.response.body.size
```

### Pending release notes

Breaking changes the schema cannot express: the format describes the OTLP output only, has
no operation for dropping something, and says nothing about the published reference docs.
Keep them out of the block above — copying them into a `<version>` file would corrupt a
published, immutable schema.
The release owner drains this list into the release notes at release prep, and leaves the
section empty once drained.

- OBI uses the core semantic conventions v1.45.0 and GenAI conventions v0.1.0.
  The RPC client and server call-duration histograms and `rpc.system.name` are now stable.
  Existing queries can keep using `rpc.response.status_code`, `messaging.system` and
  the existing GenAI token attributes. The Go SDK reports `telemetry.sdk.version=v1.48.0`.
- **Security fix in the OBI v1 minor release.** The Go SDK v1.48.0 update changes
  how OTLP trace and metric exporters resolve conflicting environment settings.
  Previously, `OTEL_EXPORTER_OTLP_INSECURE=true` could send telemetry and
  authentication headers in plaintext even with an `https://` endpoint.
  Now the scheme in `OTEL_EXPORTER_OTLP_ENDPOINT` selects the transport.
  An `https://` endpoint uses TLS and an `http://` endpoint uses plaintext.
  The same rule applies to signal-specific `OTEL_EXPORTER_OTLP_{TRACES,METRICS}_{ENDPOINT,INSECURE}`
  variables. Explicit SDK options still take precedence.
  Before upgrading, change any `http://` endpoint that relied on `INSECURE=false`
  to `https://` to keep using TLS. An `https://` endpoint pointing to a
  plaintext-only collector will stop exporting. Enable TLS on the collector or
  set an explicit `http://` URL if plaintext is intentional. With plaintext,
  telemetry and headers are unencrypted in transit.
  The OBI SIG accepted this breaking transport fix for a minor release under
  the [OpenTelemetry security exception](https://opentelemetry.io/docs/specs/otel/versioning-and-stability/#security-related-changes).
  See the [versioning decision](https://github.com/open-telemetry/opentelemetry-specification/pull/5357)
  and [Go exporter fix](https://github.com/open-telemetry/opentelemetry-go/pull/9273).

- Parsed HTTP spans accept `http` and `https` from the full-parser URL; other or missing
  schemes fall back to the captured TLS flag. `url.scheme` on HTTP client and server spans
  and their corresponding HTTP metrics changes when the parsed URL has a non-HTTP(S) scheme;
  missing schemes retain the existing TLS-flag fallback. URL path rendering is unchanged.
  For forward proxies, the parsed URL scheme can describe the upstream request rather than
  the client-to-proxy transport.

- Echo versions >= v4.13.4 (v4) and >= v5.0.0 (v5) now supply declared route templates from their built-in
  routers, including group prefixes and wildcard syntax, when Go route harvesting
  is enabled.
  Server span names and `http.route` values (including Prometheus `http_route`
  labels) can change from inferred paths or outer ServeMux matches to Echo
  templates, aggregating IDs under the same route. Raw `url.path` is unchanged.
  Explicit route configuration and disabled-harvesting behavior are unchanged.
  This adds instrumentation coverage in a v1 minor release under `VERSIONING.md`
  and the correctness-fix allowance in `TELEMETRY.md`; no telemetry identifiers
  are renamed, so no schema transformation is required. Custom v5 routers are not
  included.
  Route harvesting requires the Echo context to reference the captured incoming
  request. Replacing that request before routing retains the outer-router or
  unmatched-route fallback instead of harvesting Echo's template. Auxiliary
  lookups on separate requests, before or after routing, do not replace its route.
  Offsets are tracked through v4.16.6 and v5.4.7; runtime integration coverage is
  currently at v4.13.4 and v5.0.0.

- HTTP metrics support `network.protocol.version` (`network_protocol_version` in
  Prometheus). It is opt-in on the stable duration metrics to preserve existing series,
  and enabled by default on the development body-size metrics. Select it through
  `attributes.select` to split duration series by HTTP version. When selected, unknown
  versions are omitted from OTLP attributes and use an empty Prometheus label.

- HTTP metric data points for requests without a known route (for example with
  `routes.incoming.unmatched: unset` or `routes.outgoing.unmatched: unset`) omit `http.route` (server) and `url.template` (client) in OTLP
  instead of carrying an empty string, matching the spans. Prometheus labels are unchanged.

- A SQL++ span from a server other than Couchbase (`db.system.name` `other_sql`) that names no
  collection or bucket is named `{db.operation.name}`, like other SQL spans, instead of
  `{db.operation.name} {server.address}:{server.port}`. Couchbase SQL++ spans are unchanged.
- The HTTP client metrics (`http.client.request.duration`, `http.client.request.body.size`,
  `http.client.response.body.size`) carry the route as `url.template` instead of `http.route`,
  with the same value; the transformation above records it for OTLP. The Prometheus exporter
  label changes from `http_route` to `url_template` on `http_client_request_duration_seconds`,
  `http_client_request_body_size_bytes` and `http_client_response_body_size_bytes`, and an
  `attributes.select` entry naming `http.route` for these metrics must name `url.template`.
  As in semconv, `url.template` is on by default on the two body-size metrics but opt-in on
  `http.client.request.duration`, so client duration series no longer split by route unless
  `url.template` is selected.
- The development HTTP body-size metrics no longer offer `url.path`, and the HTTP server
  body-size metrics and release-candidate `rpc.server.call.duration` no longer offer
  `client.address`. These attributes remain available on the stable HTTP duration metrics.
  They were opt-in, so only selections including them change. Attribute filters and spans
  retain these attributes.
- The opt-in `url.path` dimension on both stable HTTP duration metrics and `client.address`
  on `http.server.request.duration` are deprecated as high-cardinality OBI extensions
  outside the HTTP metric semantic conventions. They remain supported throughout OBI v1,
  with removal planned for OBI v2. The notice also applies to the Prometheus labels
  `url_path` and `client_address`. Use `http.route` on server duration metrics or opt into
  `url.template` on client duration metrics for route aggregation, and spans for raw paths
  or client addresses. See the [migration guidance](../TELEMETRY.md#deprecated-http-metric-dimensions).
- The span reference (`site/docs/spans.md`) documents every span's name. The emitted
  telemetry is unchanged.
- The trace resource no longer carries `otel.scope.name`. Spans now carry the instrumentation
  scope itself (`go.opentelemetry.io/obi`, the OBI version and the schema URL), so resource
  filters on `otel.scope.name` must use the instrumentation scope name instead. Exporters to
  formats without a scope (Jaeger, Zipkin) still report `otel.scope.name` on each span. All
  OBI metric scopes now carry the OBI version and the schema URL.
- PostgreSQL `db.namespace` is `{database}|{schema}` when the connection's schema is known
  (the first `search_path` entry from the startup message, then `SET search_path`/`SET SCHEMA`),
  and the database alone otherwise. Spans and `db.client.operation.duration` series change
  value accordingly, splitting metric series per schema, and span names that fall back to the
  namespace change with it.
- Go MongoDB spans from mongo-driver v2 use the driver's command name for a few `Collection`
  methods, as with mongo-driver v1 1.13.1 and later: `db.operation.name` `updateOrReplace`
  becomes `update`, `countDocuments` becomes `aggregate` and `estimatedDocumentCount` becomes
  `count`. This changes the span names and `db.operation.name` on `db.client.operation.duration`,
  and `span.name` on the span metrics. Commands that don't go through a probed `Collection`
  method, such as `BulkWrite`, are now reported as well, which adds spans and metric series.
- `server.address` and `server.port` are now opt-in on `http.server.request.duration`,
  `http.server.request.body.size`, and `http.server.response.body.size`. By default, OTLP
  aggregates these histograms across server addresses and ports, and Prometheus omits the
  `server_address` and `server_port` labels. To restore the previous dimensions in both
  exporters, include `server.address` and `server.port` for `"http.server.*"` under
   `attributes.select` (`extensions.obi.capture.attributes.select` in Config v2).
   When creating an `include` list, also list every default dimension you want to retain:
   an include-only selection replaces the defaults rather than extending them.
- HTTP server spans and metrics now derive `server.address` from the captured HTTP request
  host, without its port, instead of the resolved service name. When the request host is
  unavailable, the OTLP attribute is omitted and the Prometheus label is empty.
- With a GenAI provider enabled (`ebpf.payload_extraction.http.genai.<provider>.enabled` for
  OpenAI, Anthropic, Gemini or Bedrock), HTTP/1.1 client requests to that provider's API paths
  whose payload matches are now classified as GenAI. Their spans use GenAI names and attributes
  instead of `url.full`, `http.request.method` and `http.response.status_code`. When `genai` is
  in the exporter's metrics instrumentations (`otel_metrics_export.instrumentations` or
  `prometheus_export.instrumentations`, included by the default `*`), they also move from
  `http.client.request.duration` and the HTTP client body-size metrics to
  `gen_ai.client.operation.duration`, plus `gen_ai.client.token.usage` when the response reports
  token counts. If `genai` is not selected, these calls keep their HTTP metrics. Update
  dashboards that counted these calls as HTTP. Deployments with no GenAI provider enabled are
  unchanged.
- The Prometheus `bpf_probe_latency_seconds` histogram (`ebpf` metrics feature) exposes
  cumulative `le` bucket counts for every bound, including empty buckets, instead of
  per-bucket counts for the bounds that received executions only. Bucket values grow and new
  `le` series appear, and `histogram_quantile` over this metric now returns correct values.
  The OTLP `obi.bpf.probe.latency` histogram is unchanged.
- MySQL and MariaDB spans and the database operation duration metrics carry `db.namespace` once
  OBI has seen the connection's handshake or a database change, so their metric series split by
  database.
- MySQL and MariaDB spans for statements that name no table are named
  `{db.operation.name} {db.namespace}` when the database is known (`SELECT sakila` instead of
  `SELECT`). This changes `span.name` on the span metrics as well.
- The Prometheus `bpf_probe_latency_seconds` histogram (`ebpf` metrics feature) reports
  programs of every type on the node instead of only kprobe, socket filter, TC, `sk_msg` and
  `sockops` programs, so tracepoint, raw tracepoint, XDP, cgroup and `Tracing` programs add
  series. On cgroup v2 nodes, container runtimes load one cgroup device program per
  container, so the histogram gains one set of series per container, under a new
  `bpf_probe_id` after each container restart. The internal BPF probe metrics (`obi.bpf.probe.latency`,
  `obi_bpf_probe_executions_total`, `obi_bpf_probe_latency_seconds_total`) cover only the
  programs OBI loaded, of every type: series of other eBPF tools on the node disappear, and
  series of OBI's tracepoint, raw tracepoint, XDP and `Tracing` programs appear. In a
  Collector receiver with a v1 configuration, programs of other components in the same
  Collector, such as the eBPF profiler, are not reported either; when one Collector runs
  several OBI receivers, each reports the programs of all of them.
- `obi.stat.tcp.io` (`obi_stat_tcp_io_bytes_total` in Prometheus) counts the bytes sent by
  sockets that context propagation tracks, which it missed before. Transmit values grow on
  hosts with context propagation enabled, in both OTLP and Prometheus. Kernel TLS sends are
  counted too, and on kernels before 6.5 every sendpage path: `sendfile()`, splice, and
  in-kernel senders such as NFS, NVMe/TCP, iSCSI, Ceph and ESP-in-TCP.
- `obi.stat.tcp.io` (`obi_stat_tcp_io_bytes_total` in Prometheus) reports the bytes of every
  open connection every 10 seconds. Before, a socket's bytes were exported every 10 send or
  receive calls or when it closed: an idle keep-alive connection reported nothing until it
  closed, and a busy one within a few seconds. Idle connections now report earlier, busy ones
  up to about 10 seconds later. For connections that close normally, totals are unchanged, in
  both OTLP and Prometheus.
- A worker that takes jobs off a Redis queue outside a request gets one trace per job, rooted
  at the fetch that took it, instead of a trace per call. Spans and metrics are unchanged; the
  client spans of a job gain a parent. A Config v2 rule turns it off with
  `refine.group_job_spans: false`. See [Queue Job Traces](queue-job-traces.md).
- With `stats.cidrs` configured, the stat metrics (`obi.stat.tcp.*`, `obi_stat_tcp_*` in
  Prometheus) carry `src.cidr` and `dst.cidr` (`src_cidr`, `dst_cidr`) by default, as the
  stats configuration documents. Deployments that set `stats.cidrs` only for `filter.stats`
  get the attributes too, and their series split by range when more than one range is
  exported. `attributes.select` can exclude them.
- AWS S3 `ListObjectsV2` requests now report `S3.ListObjectsV2` and
  `rpc.method=S3/ListObjectsV2` instead of `S3.ListObjects` and
  `rpc.method=S3/ListObjects`. Span metrics using `span.name` change accordingly;
  update queries that grouped V2 calls under `S3.ListObjects`. Legacy
  `ListObjects` calls are unchanged.
- Go module namespace inference is off by default. To infer a missing `service.namespace` from
  the main Go module, set `capture.runtimes.go.infer_service_namespace: true` in standalone
  Config v2 or `runtimes.go.infer_service_namespace: true` in the Collector receiver.
  Explicit and Kubernetes namespaces take precedence.
- Java namespace inference is off by default. To infer a missing `service.namespace` from
  `spring.application.group`, the Spring Boot build-info group, the Maven groupId, or the main
  class package, set `capture.runtimes.java.infer_service_namespace: true` in standalone
  Config v2 or `runtimes.java.infer_service_namespace: true` in the Collector receiver.
  Explicit and Kubernetes namespaces take precedence.
- Java services built with Spring Boot build info report `service.version` from
  `build.version` in `META-INF/build-info.properties` instead of the manifest
  `Implementation-Version`, matching the OpenTelemetry Java agent. Services whose two values
  differ report a different `service.version`; explicit versions are unchanged.
- Docker preserves automatically detected service namespaces, including Node.js and Deno package scopes,
  when it assigns a container or Compose service name.
- With a stats GeoIP database configured, the stat metrics carry `src.country`, `dst.country`,
  `src.asn` and `dst.asn` (`src_country`, `dst_country`, `src_asn`, `dst_asn` in Prometheus)
  by default. Deployments that configured it only for `filter.stats` get the attributes too.
  `attributes.select` can exclude them.
- `obi.network.inter.zone.bytes` (`obi_network_inter_zone_bytes_total`) no longer counts
  flows where either peer has no known zone, such as traffic to external addresses. Those
  series, with an empty `src.zone` or `dst.zone`, disappear; their bytes are still in
  `obi.network.flow.bytes`.
- On Kubernetes, `obi.stat.tcp.io` (`obi_stat_tcp_io_bytes_total` in Prometheus) from pods with
  `hostNetwork: true`, OBI included, carries the pod's `k8s.src.*` and `service.*` values
  instead of the node's, or instead of none when the socket's source address matches no object:
  a CNI gateway address towards a pod on the same node, a loopback address (kube-apiserver to
  etcd) or a link-local one (node-local DNS). Those series move to the pod, and with
  `drop_external` the ones that had no labels are now exported; attribute keys are
  unchanged, and the other stat metrics and network flows still report the node. See "Kubernetes
  source of hostNetwork pods" in [metrics.md](metrics.md). With an external `k8s-cache`, it
  needs a `k8s-cache` of the same release.
- Tool call responses in the opt-in `gen_ai.input.messages` attribute carry the tool output
  under `response`, as the GenAI semantic conventions define, instead of `result`. Update
  consumers that read `result` from `tool_call_response` parts.
- A service detected as exporting OTLP metrics (`exclude_otel_instrumented_services`) keeps
  `dns.lookup.duration` (`dns_lookup_duration_seconds` in Prometheus) instead of losing it
  with its other RED metrics. Services detected as .NET still drop it: .NET records it when
  HttpClient instrumentation or the `System.Net.NameResolution` meter is enabled. Go programs
  on the Go tracer produce no DNS lookup metrics, so nothing changes for them. See "DNS lookup
  metrics are kept" in [exclude-otel-instrumented-services.md](exclude-otel-instrumented-services.md).
- SQL `SHOW CREATE ...` statements report `db.operation.name` `SHOW` instead of `CREATE`. The
  semantic conventions define the attribute as the operation being executed, and these
  statements create nothing. `db.query.summary` and the span name change with it
  (`SHOW orders` instead of `CREATE orders`), as do `db.operation.name` on
  `db.client.operation.duration` and `span.name` on the span metrics, and `db.query.text`
  carries the whole statement. Update queries that match these statements as `CREATE`.
- SQL `CALL` statements are now reported, which adds spans and `db.client.operation.duration`
  series with `db.operation.name` `CALL`. The spans carry `db.stored_procedure.name`.

## Hosting notes

`site/` is published as static files with no markdown processing, so the generated
pages under `site/docs/` are served as markdown, not HTML. They are meant to be
read rendered: on GitHub, or on the OpenTelemetry website, where OBI has a docs
section (`/docs/zero-code/obi/`) that is where these generated pages belong. The
published copies exist so the reference is fetchable at a stable URL alongside the
schema files.
