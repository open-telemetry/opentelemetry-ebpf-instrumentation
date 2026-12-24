# OBI Support Matrix

This document defines the environments and artifact platforms that OBI documents as supported.

The supported environments and artifact platforms documented here are part of
the `v1` compatibility contract in [VERSIONING.md](./VERSIONING.md), subject to
their stated limitations and explicit development or experimental classifications.
Telemetry stability is defined separately in [TELEMETRY.md](./TELEMETRY.md).

## Release Artifacts

OBI publishes the following release artifacts for supported runtime platforms:

| Artifact | Supported platforms |
|:---------|:--------------------|
| `obi` binary archive | Linux `amd64`, Linux `arm64` |
| `otel/ebpf-instrument` container image | Linux `amd64`, Linux `arm64` |
| `otel/ebpf-instrument-k8s-cache` container image | Linux `amd64`, Linux `arm64` |

`k8s-cache` is an optional Kubernetes service distributed as a container image.
It is not included in the OBI binary archives or host system packages.

Other operating systems and architectures may compile selected packages or stub implementations, but are not part
of the supported runtime matrix for OBI.

## Runtime Requirements

OBI supports Linux environments that meet all of the following requirements:

| Requirement | Supported |
|:------------|:----------|
| Kernel | Linux `5.8+` |
| RHEL-based kernel exception | Linux `4.18+` for RHEL-based distributions with required eBPF backports |
| BTF | Kernel must expose BTF information |
| CPU architecture | `amd64`, `arm64` |
| Privileges | Root, or the Linux capabilities required by the enabled OBI features |

RHEL-based distributions in scope for the `4.18+` exception include RHEL 8, CentOS 8, Rocky Linux 8, AlmaLinux 8,
and compatible derivatives that provide the required eBPF backports and BTF support.

When `OTEL_EBPF_ENFORCE_SYS_CAPS` is `false` (the default), missing capabilities
produce a warning and OBI continues loading eBPF programs. A later load failure
may therefore include a verbose kernel verifier log. Set it to `true` to fail
before loading with the required capability names.

The documented kernel minimum does not make BPF debug logging compatible with
Linux 5.8, 5.9, and early or unpatched 5.10 kernels. Those kernels may reject
eBPF programs when `ebpf.bpf_debug` enables debug logging paths. Leave it
disabled (the production default), or use a kernel containing the verifier fix
for spilled `PTR_TO_MEM` values. Production instrumentation with debug disabled
is unaffected.

OBI can run in the host PID namespace or in another PID namespace: a sidecar sharing the pod's process namespace,
a container started with `--pid=container:<app>`, or a `hostPID` pod on a node that is itself a container, such as
a kind node. It instruments the processes of its PID namespace and of the PID namespaces nested below it.

## Validation Coverage

The support contract is broader than CI coverage, but the following environments are explicitly validated in
repository automation today:

| Area | Validation currently present in repo |
|:-----|:------------------------------------|
| Release artifacts | Linux `amd64` and Linux `arm64` archives and container images |
| Cross-compilation | Full OBI support path compiled for Linux `amd64` and Linux `arm64` |
| BPF verifier coverage (`x86_64`) | Kernels `5.10`, `5.15`, `6.1`, `6.6`, `6.12`, `6.18`, `7.2`, rolling `bpf` / `bpf-next`, RHEL `8.9` / `8.10` / `9.7`, and Amazon Linux 2023 `6.1` / `6.12` |
| BPF verifier coverage (`arm64`) | `arm64` runner coverage |
| VM integration tests | Kernels `5.15`, `6.18`, and `7.2` (`x86_64`) |

This document should only claim support beyond these validation points when there is an explicit maintainer decision
to do so.

## Protocol Instrumentation

OBI currently documents the following protocol-level instrumentation support:

This section describes language-agnostic protocol instrumentation. Some context propagation support is only available
through language-specific library instrumentation documented later in this file.

| Protocol | Versions | Methods or operations | Secure | Context propagation | Limitations |
|:---------|:---------|:----------------------|:------:|:-------------------:|:------------|
| HTTP | `1.0/1.1` | All | Yes | Yes | Without a runtime-specific injector, generic TLS inject uses TCP option kind 25 only between OBI instances. L7 proxies may drop it. Header inject works for plaintext. Java 11+ `HttpClient.send()` and `sendAsync()` support HTTPS HTTP/1.1 header injection through the OBI Java agent on compatible JDKs. Apache HttpClient 4.3 and later 4.x releases support synchronous `execute()` with JSSE HTTPS HTTP/1.1 on the tested JDK 8/11/17/21 builds through the same agent and reservation gates. See [Java HttpClient propagation](devdocs/java-httpclient-propagation.md). On kernels with `bpf_loop` support, incoming request headers are scanned up to 16 KiB across fragments. An application `traceparent` beyond the first 1 to 4 KiB of an outgoing request is not detected, so OBI adds a second one. See [HTTP/1 header scan window](devdocs/context-propagation.md#http1-header-scan-window). |
| HTTP | `2.0` | All | Yes | Yes | Network-level HPACK inject/extract on plaintext HTTP/2. Generic TLS cannot inject; extract still works if a peer injected. Huffman-encoded `traceparent` extract requires kernel `5.17+`. Go library instrumentation covers TLS inject via uprobes. On the generic path, about six streams that share one read or write are captured; extra streams are dropped instead of being reported with wrong values. See [devdocs/grpc-context-propagation.md](devdocs/grpc-context-propagation.md). |
| gRPC | `1.0+` | All | Yes | Yes | Same HPACK path as HTTP/2. Long-lived connections started before OBI may use `*` for method names. Generic TLS cannot inject. Huffman extract requires kernel `5.17+`. Message body capture is not supported. |
| MySQL | All | All | Yes | No | Prepared statements created before OBI started may miss query text. Connections opened before OBI started have no `db.namespace` until they next change database, and Go `database/sql` spans have none |
| PostgreSQL | All | All | Yes | No | Prepared statements created before OBI started may miss query text; connections opened before OBI started miss `db.namespace` |
| MSSQL | All | All | Yes | No | Prepared statements created before OBI started may miss query text. Node.js/TDS requests that yield no parseable operation or table may produce no database span even when TLS probes attach and OBI recognizes MSSQL |
| Redis | All | All | Yes | No | Existing connections may miss database number and `db.namespace`; tracing can materially increase Redis CPU usage at high request rates, so benchmark before production rollout |
| MongoDB | `5.0+` | `insert`, `update`, `find`, `delete`, `findAndModify`, `aggregate`, `count`, `distinct`, `mapReduce` | Yes | No | No support for compressed payloads; failures of authentication and user-management commands (`saslStart`, `saslContinue`, `authenticate`, `getnonce`, `createUser`, `updateUser`, `copydb*`) keep only the error code and code name, as the driver command monitoring specification requires |
| Couchbase | All | All | Yes | No | Bucket or collection may be unknown if negotiation happened before OBI started |
| Memcached | All | ASCII text subset excluding `quit` and meta commands | Yes | No | Only the first key is recorded for multi-key retrieval; payload bytes are not captured |
| Aerospike | All | `GET`, `EXISTS`, `PUT`, `TOUCH`, `OPERATE`, `DELETE`, `SCAN`, `QUERY`, `BATCH`, `UDF` | No | No | Compressed (type-4) payloads are not parsed; only operation metadata (namespace, set, key) is captured, not record/bin values; scan/query duration is measured to the first response frame; `db.query.text` requires the client's `sendKey` policy and explicit attribute selection |
| Kafka | All | `produce`, `fetch` | Yes | No | Topic name lookup may fail for newer fetch API versions (`>= 13`) |
| MQTT | `3.1.1/5.0` | `publish`, `subscribe` | No | No | Only the first topic filter is used for subscribe; payload not captured |
| NATS | All | `publish`, `process` | No | No | Only `PUB`/`HPUB` and delivered `MSG`/`HMSG` frames are traced; control traffic is ignored; TLS is not parsed |
| AMQP | `1.0` | `publish`, `process` | No | No | Userspace heuristic only; only transfer performatives create spans |
| ISO 8583 | 1987, 1993, 2003 MTIs | Multiplexed request/response timing, asynchronous response timing, authorization outcomes | Plaintext tested | No | ASCII and packed-BCD profiles with length prefixes. Spans expose the systems trace audit number (DE11) and, for 1987/1993 profiles, the retrieval reference number (DE37) when captured. Field 11 correlates outstanding requests. Field 7 enables timing of standalone responses. Field 39 supplies outcomes for the 1987 and 1993 profiles. See [ISO 8583](devdocs/protocols/tcp/iso8583.md). |
| SunRPC (ONC RPC) | All | TCP CALL on common programs (portmapper, mount, nfs, …) | Yes | No | TCP only; kernel + userspace fallback; RPCSEC_GSS hides arguments; procedure names not mapped yet |
| DNS | All | Lookups | No | No | Not enabled by default for traces; DNS-over-TLS/HTTPS is not parsed |
| GraphQL | All | All | Yes | No | Requires HTTP payload capture and `ebpf.payload_extraction.http.graphql.enabled` |
| JSON-RPC | `2.0` | All | Yes | No | Requires HTTP payload capture and `ebpf.payload_extraction.http.jsonrpc.enabled` |
| Elasticsearch | `7.14+` | `/_search`, `/_msearch`, `/_bulk`, `/_doc` | Yes | No | Requires HTTP payload capture and `ebpf.payload_extraction.http.elasticsearch.enabled` |
| Opensearch | `3.0.0+` | `/_search`, `/_msearch`, `/_bulk`, `/_doc` | Yes | No | Requires HTTP payload capture and `ebpf.payload_extraction.http.elasticsearch.enabled` |
| AWS S3 | All | `CreateBucket`, `DeleteBucket`, `PutObject`, `DeleteObject`, `ListBuckets`, `ListObjects`, `GetObject` | Yes | No | Requires HTTP payload capture and `ebpf.payload_extraction.http.aws.enabled` |
| AWS SQS | All | All | Yes | No | Requires HTTP payload capture and `ebpf.payload_extraction.http.aws.enabled` |
| AWS SNS | All | [Supported operations](devdocs/protocols/aws.md#supported-sns-operations) | Yes | No | Requires HTTP payload capture and `ebpf.payload_extraction.http.aws.enabled` |
| SQL++ | All | All | Yes | No | Requires HTTP payload capture and `ebpf.payload_extraction.http.sqlpp.enabled` |
| GenAI | All | All | Yes | No | Supported vendors are OpenAI, Anthropic, Google AI Studio (Gemini), AWS Bedrock, Qwen (DashScope), generic embedding providers (Voyage AI, Cohere, Jina AI), Cohere (Rerank), Jina AI (Rerank), Voyage AI (Rerank), Qwen (DashScope) (Rerank), Ollama (native /api/chat, /api/generate, /api/embed and /api/embeddings), Cohere (native /v2/chat), OpenAI-compatible gateways (LiteLLM, vLLM, LocalAI, OpenRouter, Ollama /v1/), vector retrieval providers (Pinecone, Qdrant, Milvus, Zilliz, Chroma, Weaviate), and MCP. Requires HTTP payload capture and the corresponding `ebpf.payload_extraction.http.genai.*.enabled` option. |

## Runtime, Server, And Library Instrumentation

OBI supports two different compatibility categories for application observability:

- Network-level protocol instrumentation, which is language-agnostic.
- Runtime, server, library, and statistical instrumentation for selected environments and features.

### Runtime And Server Baselines

The following runtime and server baselines are currently documented or enforced in the repository:

| Runtime or server | Baseline |
|:------------------|:---------|
| Go applications | Go `1.17+` for library-level instrumentation |
| Java applications | JDK `8+`; a JVM started with `-Xrs` or `-XX:+DisableAttachMechanism` is not instrumented by the injected agent unless it also sets `-XX:+StartAttachListener` (see [devdocs/runtimes/jvm.md](devdocs/runtimes/jvm.md)) |
| .NET applications | ASP.NET Core and HttpClient on Linux `amd64`, .NET `7.0` through `11.0` for HTTP/1.1 tracing and HTTP/1.1 RED metrics over HTTP and HTTPS; runtime metrics require .NET `8+`. See [.NET instrumentation](#net-instrumentation) for scope and validation coverage. |
| Node.js async-hooks context propagation | Node.js `12.17+`, excluding `13.0`–`13.9` |
| Node.js manual span capture | Opt-in; Node.js `14.0+` because the span bridge uses nullish coalescing; Node.js inspector must be reachable; the application must not register an OpenTelemetry SDK. See [devdocs/nodejs-manual-spans.md](devdocs/nodejs-manual-spans.md) |
| Python asyncio context propagation | GIL-enabled, 64-bit CPython `3.9` through `3.14`, using the default asyncio loop or `uvloop`; free-threaded builds are unsupported |
| Ruby applications | Ruby `3.0.2+` when served by Puma `5.0+` |
| nginx | HTTP server and reverse-proxy tracing validated on nginx `>= 1.27.3` |

Container-level language attribution can depend on process discovery order when
a shell entrypoint launches Java as a descendant. A generic shell process can
win attribution over the later Java process; OBI does not currently define a
deterministic container-level precedence rule for that process tree.

Additional language families may be instrumented through network-level tracing, but are not listed here unless the
repository documents a concrete runtime or library compatibility baseline.

### .NET Instrumentation

OBI supports ASP.NET Core (Kestrel) and HttpClient applications on Linux `amd64`
with .NET `7.0` through `11.0` for the features below.

| Feature | .NET versions | Validated scope |
|:--------|:--------------|:--------------------|
| HTTP/1.1 RED metrics over HTTP and HTTPS | `7.0`, `8.0`, `9.0`, `10.0`, `11.0` | Successful requests and HTTP 500 counts and duration; HTTP route templates for plaintext requests |
| HTTP/1.1 request tracing and context propagation | `7.0`, `8.0`, `9.0`, `10.0`, `11.0` | Server/client parentage across asynchronous calls, concurrent requests, and retries, with header injection enabled and disabled |
| Runtime metrics (experimental) | `8.0`, `9.0`, `10.0`, `11.0` | Prometheus and OTLP output compared with managed reference values |

Request tracing and RED metrics use the generic tracer. The
[runtime requirements](#runtime-requirements) and
[protocol limitations](#protocol-instrumentation) apply, including TLS capture
and context propagation restrictions. The qualified asynchronous propagation
path requires an incoming `traceparent` that ASP.NET Core propagates through
HttpClient. Validation supplied this header on plaintext HTTP/1.1 requests and
verified a single outgoing `traceparent` with correct server/client span parentage.
This does not establish asynchronous correlation without an incoming
context, HTTPS header injection, or HTTP/2 propagation support for .NET.

Application validation used ASP.NET runtime versions `7.0.20`, `8.0.27`,
`9.0.23`, `10.0.16`, and `11.0.1` on Linux `amd64`. It does not establish a
.NET-specific version guarantee for other runtime versions,
architectures, networking libraries, or Mono. .NET Framework applications
running on Windows are outside OBI's Linux-only platform support.

Runtime metrics have separate requirements: the collector accepts .NET `8+`
on Linux with diagnostic IPC enabled and accessible to OBI. Versions below 8
are skipped, and compatibility with versions after 11 is not guaranteed.
See the [.NET runtime metrics reference](devdocs/runtimes/dotnet.md#requirements-and-limitations).

### Go Library Instrumentation

OBI currently documents the following Go library compatibility baselines:

| Library | Baseline |
|:--------|:---------|
| `net/http` | `>= 1.17` |
| `golang.org/x/net/http2` | `>= 0.12.0` |
| `github.com/gorilla/mux` | `>= v1.5.0` |
| `github.com/gin-gonic/gin` | `>= v1.6.0`, `!= v1.7.5` |
| `github.com/emicklei/go-restful/v3` | `>= v3.0.0` |
| `github.com/labstack/echo/v4` | `>= v4.13.4`, built-in router route templates; offsets tracked through `v4.16.6`, runtime-tested at `v4.13.4` |
| `github.com/labstack/echo/v5` | `>= v5.0.0`, built-in `DefaultRouter` route templates only; offsets tracked through `v5.4.7`, runtime-tested at `v5.0.0`; custom routers are not covered |
| `google.golang.org/grpc` | `>= 1.40` |
| `net/rpc/jsonrpc` | `>= 1.17` |
| `database/sql` | `>= 1.17` |
| `github.com/go-sql-driver/mysql` | `>= v1.5.0` |
| `github.com/lib/pq` | all versions |
| `github.com/redis/go-redis/v9` | `>= v9.0.0` |
| `github.com/segmentio/kafka-go` | `>= v0.4.11` |
| `github.com/IBM/sarama` | `>= 1.37` |
| `go.mongodb.org/mongo-driver` | `v1: >= v1.10.1; v2: >= v2.0.1` |

### Go Global Trace API And Auto SDK Activation

OBI v0.11.0 can automatically activate the OpenTelemetry Go Auto SDK for spans created through the global
`otel.Tracer` API when the application has not registered a `TracerProvider`. See the
[runnable Go Trace API example](examples/go-trace-api/README.md).

All three canonical, unreplaced modules must be present in the inspected executable:

| Module | Compatibility baseline |
|:-------|:-----------------------|
| `go.opentelemetry.io/auto/sdk` | `>= v1.1.0` |
| `go.opentelemetry.io/otel` | `>= v1.33.0` |
| `go.opentelemetry.io/otel/trace` | `>= v1.33.0` |

Each OBI release recognizes module versions that were available and validated when that release was built. The current
allowlist recognizes `go.opentelemetry.io/auto/sdk` `v1.1.0`, `v1.2.0`, `v1.2.1`, and `v1.2.2`, plus the exact `.0` releases of
`go.opentelemetry.io/otel` and `go.opentelemetry.io/otel/trace` from `v1.33.0` through `v1.48.0`. A module version
released later requires a newer OBI release that recognizes its canonical checksum.

OBI checks the modules independently. A missing module or checksum, a noncanonical checksum, any replacement of one
of these module paths, invalid build information, or a version not recognized by that OBI release prevents Auto SDK
activation.

Activation also requires all of the following:

- A 64-bit Linux `amd64` (`ELF64`/`EM_X86_64`) or `arm64` (`ELF64`/`EM_AARCH64`) executable.
- OpenTelemetry API and Auto SDK data layouts that the running OBI release recognizes.
- Every global Trace API and Auto SDK symbol that OBI needs to be present in the executable.
- Permission for OBI to use `bpf_probe_write_user`.

If OBI cannot determine the required field offsets, find a required symbol, attach all required instrumentation,
support the executable's ABI or architecture, or use `bpf_probe_write_user`, it does not activate the Auto SDK. When
OBI can observe calls to the global Trace API, it may still construct a synthetic span. A synthetic span may contain
the span name, parent relationship, status, and some primitive attributes, but it does not contain the instrumentation
scope, events, or requested span kind. If an SDK `TracerProvider` is already registered, OBI defers to that provider
rather than activating the Auto SDK or creating a competing synthetic span.

On Linux 5.10 and later, OBI requires effective `CAP_SYS_ADMIN` and kernel lockdown mode `[none]` to use
`bpf_probe_write_user`. On earlier supported or backported kernels, support depends on whether the kernel permits the
helper. These permission conditions are additional to the general OBI kernel, BTF, Linux, and architecture
requirements above.

Each application-authored span must fit within a 16 KiB encoded payload. Spans whose payloads exceed this limit are
not exported, and OBI does not currently report this condition with a metric or warning.

The general Go `1.17+` library-instrumentation baseline elsewhere in this matrix does not widen this Auto SDK
allowlist.

### Go Trace API Embedded Auto SDK

OBI also activates the Auto SDK embedded in `go.opentelemetry.io/otel/trace` for
provider lookups from empty contexts and non-recording local or remote span contexts.
It accepts canonical, unreplaced `otel` and `otel/trace` modules at the exact `.0`
releases from `v1.35.0` through `v1.47.0`. The external `auto/sdk` module is optional.
In `otel/trace` v1.48.0 the embedded SDK changed its hook order, so OBI skips embedded activation for that version.
Activation requires the embedded capture symbols and offsets, `amd64` or `arm64`,
and the same user-memory write permissions and payload limits described above.
CI covers Go `1.26` and `1.27`, both architectures, and both SDK activation orders.
Arbitrary remote-parent extraction and context handoff remain tracked in
[#2794](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation/issues/2794).

### Statistical Metrics

OBI currently documents the following statistical instrumentation support:

| Metric | Scope | Description | Limitations |
|:-------|:------|:------------|:------------|
| TCP RTT | Node-wide statistical metric collection | Calculated from the kernel TCP `srtt_us` field | Not reported when the kernel closed the connection, for example on a reset, before the application did and the local endpoint never sent data |
| TCP Failed Connections | Node-wide statistical metric collection | Counts TCP failed connections between two endpoints | `src.port` is `0` when the attempt fails before sending its SYN, for example when no ephemeral port is free; see [devdocs/metrics.md](devdocs/metrics.md) |
| TCP Successful Connections | Node-wide statistical metric collection | Counts completed TCP handshakes between two endpoints | Reports separate client and server observations identified by `network.tcp.handshake.role` |
| TCP Retransmits | Node-wide statistical metric collection | Counts data-segment and client-SYN retransmits | Server-side SYN-ACK retransmits are a separate event and not counted |
| TCP IO | Node-wide statistical metric collection | Count bytes transferred at the socket layer. When enabled, the eBPF probes fire on every `tcp_sendmsg_locked` (and `do_tcp_sendpages` before kernel 6.5) and `tcp_cleanup_rbuf` call, so consider enabling it standalone with `stats_tcp_io` if overhead is a concern. | The internal accumulation map size can be increased via the `ebpf.*` configuration knobs on nodes with many concurrent connections. |
| TCP Resets | Node-wide statistical metric collection | Counts RST segments sent or received after the handshake; selectable only from Config v2 (`tcp_resets`) | Resets a listener sends in reply to an unexpected ACK and resets for ports with no listener are not counted; the inferred cause follows the kernel code path, so `tcp_abort()` (`ss -K`) is reported as `timeout`; see [devdocs/metrics.md](devdocs/metrics.md) |

## Runtime Metrics

When the `application_runtime` metrics feature is enabled, OBI collects
language-runtime metrics for the following environments:

| Runtime | Metrics | Mechanism | Requirements | Limitations | Status |
|:--------|:--------|:----------|:-------------|:------------|:-------|
| .NET | `dotnet.process.cpu.count`, `dotnet.process.cpu.time`, `dotnet.gc.collections`, `dotnet.process.memory.working_set`, `dotnet.gc.last_collection.memory.committed_size`, `dotnet.gc.last_collection.heap.size`, `dotnet.thread_pool.thread.count`, `dotnet.thread_pool.queue.length`, `dotnet.timer.count`, `dotnet.assembly.count`, `dotnet.exceptions` | CLR exception events, `System.Diagnostics.Metrics` Meter events, and `System.Runtime` events and EventCounters through diagnostic IPC and EventPipe; CPU time through the stable process stat handle | .NET `8+` on Linux; diagnostic IPC enabled and accessible to OBI; integration coverage validates .NET 8 through 11 | Exclusive gen0, gen1, and gen2 counts since attachment; collections during reconnect gaps are unavailable; exception counts require .NET 8+ and use bounded `error.type` labels; current values refresh each sampling interval; details in [devdocs/runtimes/dotnet.md](devdocs/runtimes/dotnet.md) | Experimental |
| Go | `go.memory.*`, `go.cpu.time`, `go.goroutine.count`, `go.processor.limit`, `go.config.gogc`, `go.schedule.duration` | GC-cadence entry or return probes reading runtime structures; Linux `amd64` can recover required globals from stripped binaries | Go `1.17+`; ELF symbols on `amd64` or `arm64`, or a supported stripped Linux `amd64` binary; individual metrics have higher version floors | Values refresh once per GC cycle; metric availability depends on the Go version and resolved runtime fields; `go.goroutine.count` currently requires Go `1.25+`; details in [devdocs/runtimes/go.md](devdocs/runtimes/go.md) | Experimental |
| Java (HotSpot) | `jvm.memory.used`, `jvm.memory.committed`, `jvm.memory.limit`, `jvm.memory.used_after_last_gc` | USDT probes on the HotSpot DTrace probes in `libjvm.so` | HotSpot-based JVM with compiled-in DTrace probes | Values refresh on GC events, throttled by `jvm_runtime_metrics.sampling_interval` | Experimental |
| Java (agent-backed) | `jvm.gc.duration`, `jvm.class.loaded`, `jvm.class.unloaded`, `jvm.class.count`, `jvm.thread.count`, `jvm.cpu.time`, `jvm.cpu.count`, `jvm.cpu.recent_utilization` | Java management beans and GC notifications read by the injected OBI agent | JDK `8+`; `javaagent.enabled` must be `true` | Class, thread, and CPU values refresh according to `jvm_runtime_metrics.sampling_interval`; GC duration emits one observation per collection; CPU metrics are omitted when the JVM does not expose them; a JVM started with `-Xrs` is not instrumented, because the attach handshake's `SIGQUIT` would terminate it, and one with `-XX:+DisableAttachMechanism` is not instrumented because it never answers the handshake; either becomes instrumentable again with `-XX:+StartAttachListener`, which needs no signal | Experimental |
| Node.js | `nodejs.eventloop.time`, `nodejs.eventloop.utilization`, `nodejs.eventloop.delay.*`, `v8js.gc.duration`, `v8js.memory.heap.*`, `v8js.resource.active` | in-process readings (`perf_hooks`, `v8`) from the injected OBI agent, delivered over a `uv_fs_access` side channel decoded in eBPF | `application_runtime` (traces not required); `nodejs.enabled: false` disables the injection entirely; Node.js `14.10+`, delay and active-resource gauges `16.14+` | Main-thread event loop only; inspector must be reachable; heap spaces and resource types limited to the well-known semconv values; details in [devdocs/runtimes/nodejs.md](devdocs/runtimes/nodejs.md) | Experimental |
| Python (CPython) | `cpython.gc.collections`, `cpython.gc.collected_objects`, `cpython.gc.uncollectable_objects` | PID-scoped USDT probe or internal GC uretprobe, reading cumulative runtime counters | Non-free-threaded CPython `3.9` through `3.14`; `amd64` supports USDT, recognized internal GC symbols, and validated stripped-ELF derivation; `arm64` requires USDT | Main interpreter only; details in [devdocs/runtimes/python.md](devdocs/runtimes/python.md) | Experimental |

## Process lifecycle events

Process lifecycle events are an opt-in Config v2 feature using the existing `capture.rules` workload matches. Set
`capture.process_events.enabled: true` to capture `obi.process.exec` and `obi.process.exit` for selected workloads as
structured OTel logs. Request instrumentation is skipped automatically when only process events and a logs exporter are
configured; existing request-related exporters and capture settings remain effective. Capture does not depend on
application traces or metrics and never enforces or blocks operations. Both `enabled` and `include_arguments` default to
`false`. In Collector receiver mode, configure `process_events` directly under `receivers.obi` and connect it to the
Collector logs pipeline for processing and export.

The initial implementation targets Linux `5.8+` with BTF on amd64/arm64. Executions before selection are not replayed,
and root processes that exit before discovery may be missed. Rule exclusions and `min_process_age` apply to root
selection; descendants inherit selection on subsequent forks. Their individual exclusion rules cannot be guaranteed to
apply before discovery. Caches and buffers are bounded, so events may be dropped; increasing BPF drop counts produce
warnings. Command arguments are not captured by default. File and standard-stream events are out of scope. A readable
tracefs mount is required; nonzero time namespace offsets are not supported. This feature and both events have
Development status.

## Context Propagation Frameworks

OBI currently documents the following asynchronous or runtime-specific context propagation support:

| Framework | Runtime | Baseline | Limitations | Status |
|:----------|:--------|:---------|:------------|:-------|
| Go goroutines | Go | Go `1.18+` | Up to 6 nested levels of goroutines | Stable |
| Go channel span links | Go | Go `1.17+` | Receiver-side links only; supports `runtime.chansend1`, `runtime.chanrecv1`, and `runtime.chanrecv2`; `select` paths are not supported; requires `runtime.hchan` offsets; skipped when traces are neither exported nor printed | Experimental |
| Node.js async hooks | Node.js | Node.js `12.17+`, excluding `13.0`–`13.9` | The injected agent uses `AsyncLocalStorage`, added in `13.10.0` and backported to `12.17.0`, so the 13.x releases below `13.10` are unsupported; the injector reads the runtime version from the executable and skips anything older without signalling it. Custom handling of `SIGUSR1` might interfere | Stable |
| Ruby Puma server | Ruby | Ruby applications served by Puma | Only works with Puma server | Stable |
| Java thread pool | Java | JDK `8+` | Parent lookup walks up to 3 thread-nesting levels | Stable |
| Java virtual threads | Java | JDK `21+` | Log enrichment is skipped for requests handled on virtual threads | Stable |
| Python asyncio | Python | GIL-enabled, 64-bit CPython `3.9` through `3.14` | Free-threaded builds are unsupported; `asyncio.start_server()` is not correlated under uvloop; mutated contexts and cancelled `to_thread` tasks may lose correlation | Stable |
| Tokio tasks and Hyper HTTP handoff | Rust | rustc `1.97+`; Tokio `1.51`–`1.54`; Hyper `1.10`–`1.13` | Off by default; enable with `capture.runtimes.rust.enabled` (Config v2). Requires retained task symbols. See [Rust runtime](devdocs/rust.md) | Experimental |
| Rustls plaintext | Rust | rustc `1.97+`; recorded Rustls `0.20`–`0.23` layouts | Uses the same Rust opt-in. Requires retained Rustls symbols and unambiguous library layouts. HTTP/1 and HTTP/2 capture; no HTTPS header insertion. See [Rustls capture](devdocs/rust.md#rustls-plaintext-capture) | Experimental |

## Payload Capture

Payload capture is disabled by default (`OTEL_EBPF_BPF_BUFFER_SIZE_*=0`). When enabled, OBI streams request and
response bytes to userspace for protocol enrichment (GenAI, GraphQL, JSON-RPC, SQL bodies, Kafka metadata).

| Protocol | Generic tracer | Go tracer | Notes |
|:---------|:--------------:|:---------:|:------|
| HTTP/1 (plaintext and TLS) | Yes | Yes | Up to 256 KiB per direction |
| HTTP/2 | No | Client only | Generic `protocol_http2` never emits large buffers. Go server I/O runs on a shared connection goroutine with no server-conn map. |
| gRPC | No | No | Message bodies are protobuf; parsing would need a `.proto` OBI does not have |
| MySQL, PostgreSQL, MSSQL, Kafka | Yes | N/A | Up to 64 KiB per direction |

Equivalent YAML keys live under `ebpf.buffer_sizes.{http,mysql,kafka,postgres,mssql}`. Details are in [devdocs/features.md](devdocs/features.md#payload-capture).

## GPU Instrumentation

OBI currently documents the following GPU execution instrumentation support:

| Library | Baseline | Instrumented primitives | Limitations |
|:--------|:---------|:------------------------|:------------|
| `libcudart` | `>= 7.0` | `cudaLaunchKernel`, `cudaGraphLaunch`, `cudaMalloc`, `cudaFree`, `cudaMemset`, `cudaMemcpy`, `cudaMemcpyAsync`, `cudaStreamCreate`, `cudaStreamCreateWithFlags`, `cudaStreamCreateWithPriority`, `cudaStreamDestroy`, `cudaEventRecord`, `cudaEventRecordWithFlags`, `cudaEventSynchronize`, `cudaStreamSynchronize`, `cudaDeviceSynchronize`, `cudaHostRegister`, and the per-thread default stream variants `cudaLaunchKernel_ptsz`, `cudaGraphLaunch_ptsz`, `cudaMemcpy_ptds`, `cudaMemcpyAsync_ptsz`, `cudaMemset_ptds`, `cudaEventRecord_ptsz`, `cudaEventRecordWithFlags_ptsz`, `cudaStreamSynchronize_ptsz` | Device UUID and model attribution through `cudaGetDeviceProperties` require CUDA 10+, because `cudaDeviceProp.uuid` was added at the offset OBI reads in that release. |
| `libcuda` | `>= 7.0` | `cuLaunchKernel`, `cuLaunchKernelEx`, `cuGraphLaunch`, and the per-thread default stream variants `cuLaunchKernel_ptsz`, `cuLaunchKernelEx_ptsz`, `cuGraphLaunch_ptsz` | None documented |

Since the CUDA runtime implements the driver API, launches in a process that maps both libraries would be observed twice; OBI deduplicates them in the eBPF programs by suppressing the driver API call that a runtime API call on the same thread is still executing.

### GPU device metrics

The opt-in GPU device metrics are `development` stability:

| Requirement | Supported |
|:------------|:----------|
| GPU vendor | NVIDIA, through the `libnvidia-ml.so.1` (NVML) that the driver installs on the host; AMD, through the sysfs files of the `amdgpu` driver; Intel, through the sysfs files of the `i915` and `xe` drivers |
| Host C library (NVIDIA only) | GNU C library |
| Deployment (NVIDIA only) | OBI runs as root, shares the PID namespace of the host, and has the `SYS_CHROOT` and `SYS_PTRACE` capabilities; on hosts that use AppArmor, it runs with the `unconfined` profile |
| Deployment (AMD and Intel) | Read access to `/sys` |
| Configuration | Config v2 only, `capture.instrumentation.gpu.device_metrics` |

See [devdocs/gpu-monitoring.md](devdocs/gpu-monitoring.md#device-metrics) for the metrics and their limitations.

## Explicitly Out Of Scope

The following environments are outside the documented OBI support matrix:

- Non-Linux operating systems
- Linux architectures other than `amd64` and `arm64`
- Linux environments without BTF support
- Kernel versions earlier than Linux `5.8`, except for the documented RHEL-based `4.18+` exception
- Any distro- or runtime-specific compatibility claim that is not explicitly documented in this file
