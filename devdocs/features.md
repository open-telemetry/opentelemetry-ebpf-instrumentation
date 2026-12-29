# Supported Protocols

This section describes language-agnostic protocol instrumentation. Some context propagation support is only available
through language-specific library instrumentation documented later in this file.

For supported .NET runtime versions and feature-specific requirements, see
[.NET instrumentation](../SUPPORT_MATRIX.md#net-instrumentation).

| Protocol      | Languages |    Versions | Methods                                                                                  | Secure | Propagates Context |                                                                                                                     Limitations
|:--------------|:---------:|------------:|------------------------------------------------------------------------------------------|:------:|-------------------:|--------------------------------------------------------------------------------------------------------------------------------:
| HTTP          |    All    |     1.0/1.1 | All                                                                                      |  Yes   |                Yes | Without a runtime-specific injector, generic TLS inject uses TCP option kind 25 only between OBI instances. L7 proxies may drop it. Header inject works for plaintext. Java 11+ `HttpClient.send()` and `sendAsync()` support HTTPS HTTP/1.1 header injection through the OBI Java agent on compatible JDKs. Apache HttpClient 4.3 and later 4.x releases support synchronous `execute()` with JSSE HTTPS HTTP/1.1 through the same agent and reservation gates. See [Java HttpClient propagation](java-httpclient-propagation.md).
| HTTP          |    All    |         2.0 | All                                                                                      |  Yes   |                Yes | Network-level HPACK inject/extract on plaintext HTTP/2. Generic TLS cannot inject (`sk_msg` sees ciphertext); extract still works if a peer injected. Huffman-encoded `traceparent` extract requires kernel 5.17+. Go library instrumentation covers TLS inject via uprobes. On the generic path, about six streams that share one read or write are captured; extra streams are dropped instead of being reported with wrong values. See [grpc-context-propagation.md](grpc-context-propagation.md).
| gRPC          |    All    |        1.0+ | All                                                                                      |  Yes   |                Yes | Same HPACK path as HTTP/2. Can't get method for long living connections before OBI started, will mark method with `*`. Generic TLS cannot inject. Huffman extract requires kernel 5.17+. Message body capture is not supported (needs a `.proto` OBI does not have).
| MySQL         |    All    |         All | All                                                                                      |  Yes   |                 No |             In the case of prepared statements, if the statement was prepared before OBI started then the query might be missed. Connections opened before OBI started have no `db.namespace` until they next change database, and Go `database/sql` spans have none
| PostgreSQL    |    All    |         All | All                                                                                      |  Yes   |                 No |             In the case of prepared statements, if the statement was prepared before OBI started then the query might be missed
| MSSQL         |    All    |         All | All                                                                                      |  Yes   |                 No |             In the case of prepared statements, if the statement was prepared before OBI started then the query might be missed
| Redis         |    All    |         All | All                                                                                      |  Yes   |                 No |             For already started connections, can't infer the number of the database, and won't add the `db.namespace` attribute. A worker gets one trace per job it takes off a queue, rooted at the fetch; see [Queue Job Traces](queue-job-traces.md)
| MongoDB       |    All    |        5.0+ | insert, update, find, delete, findAndModify, aggregate, count, distinct, mapReduce       |  Yes   |                 No | no support for compressed payloads; failures of authentication and user-management commands (saslStart, saslContinue, authenticate, getnonce, createUser, updateUser, copydb*) keep only the error code and code name
| Couchbase     |    All    |         All | All                                                                                      |  Yes   |                 No | Bucket unknown if SELECT_BUCKET occurred before OBI started; Collection unknown if GET_COLLECTION_ID occurred before OBI started
| Memcached     |    All    |         All | ASCII text subset (excludes quit and meta commands)                                      |  Yes   |                 No |                     Only the first key is recorded for multi-key retrieval commands; payload bytes are not captured
| Aerospike     |    All    |         All | GET, EXISTS, PUT, TOUCH, OPERATE, DELETE, SCAN, QUERY, BATCH, UDF                         |   No   |                 No |     Native client protocol (port 3000); compressed (type-4) payloads not parsed; only operation metadata captured, not record/bin values; `db.query.text` requires the client's `sendKey` write policy (otherwise only the key digest is on the wire)
| Kafka         |    All    |         All | produce, fetch                                                                           |  Yes   |                 No |                     Might fail getting topic name for fetch requests in newer versions of kafka (where Fetch api version >= 13). `messaging.consumer.group.name` on consumer (`process`) spans and metrics is learned from the membership requests (JoinGroup, SyncGroup, Heartbeat, KIP-848 ConsumerGroupHeartbeat) of the same process, per member (a process may run several consumers of one group, e.g. Kafka Streams threads), and each member is forgotten on its LeaveGroup or `ebpf.kafka_consumer_group_ttl` (2m) after its last one; OffsetCommit/OffsetFetch only add topics to a member already known, since the admin client sends them for any group, so consumers that `assign()` partitions and commit under a `group.id` without joining get no group, while an `assign()` consumer sharing its process with a subscribed one (Kafka Streams restore and global consumers) inherits that group. Kafka Connect and Schema Registry coordination groups (`protocol_type` other than `consumer`) are ignored once their JoinGroup or SyncGroup is seen. Fetches in the first `ebpf.kafka_consumer_group_ttl` after OBI first sees a membership request from a process, and again after a ttl without any, carry no group, so that a process with several groups is not labelled with the one that heartbeated first (a process whose consumer runs are shorter than the ttl therefore never gets the attribute); a consumer that heartbeats less often than that ttl, or a classic consumer whose rebalance outlasts it, can be reported with another group of its process; a process consuming the same topic in two groups gets no group for that topic; broker-side (server) spans never carry it. The attribute is a default label of `messaging_process_duration`: clients that mint a group id per run (e.g. `console-consumer-<n>`) create one time series each; exclude it with `attributes.select` if that matters.
| MQTT          |    All    |   3.1.1/5.0 | publish, subscribe                                                                       |   No   |                 No |                                                            For subscribe, only first topic filter is used; payload not captured
| NATS          |    All    |         All | publish, process                                                                         |   No   |                 No |                                  Only `PUB`/`HPUB` and delivered `MSG`/`HMSG` frames are traced; control traffic is ignored; TLS is not parsed
| AMQP          |    All    |       1.0   | publish, process                                                                         |   No   |                 No |                  Userspace heuristic only; transfer frames are traced while handshake and flow-control performatives are ignored
| ISO 8583      |    All    | 1987, 1993, 2003 MTIs | Request/response and asynchronous response timing, authorization outcomes | Plaintext tested | No | Detects length-prefixed ASCII and packed-BCD messages. Outcomes cover the 1987 and 1993 profiles. See [ISO 8583 over TCP](protocols/tcp/iso8583.md).
| SunRPC (ONC RPC) | All    |         All | CALL procedures on known TCP programs (for example portmapper, mount, nfs)               |  Yes   |                 No | TCP only; kernel + userspace fallback; RPCSEC_GSS hides arguments; procedure names not mapped yet
| DNS           |    All    |         All | lookups                                                                                  |   No   |                 No | Not enabled by default for traces; DNS-over-TLS/HTTPS is not parsed
| GraphQL       |    All    |         All | All                                                                                      |  Yes   |                 No | Requires HTTP payload capture (`OTEL_EBPF_BPF_BUFFER_SIZE_HTTP`)
| JSON-RPC      |    All    |         2.0 | All                                                                                      |  Yes   |                 No |                          Requires HTTP payload capture enabled (`OTEL_EBPF_BPF_BUFFER_SIZE_HTTP`) and `OTEL_EBPF_HTTP_JSONRPC_ENABLED=true`
| Elasticsearch |    All    |       7.14+ | /_search, /_msearch, /_bulk, /_doc                                                       |  Yes   |                 No | Requires HTTP payload capture (`OTEL_EBPF_BPF_BUFFER_SIZE_HTTP`)
| Opensearch    |    All    |      3.0.0+ | /_search, /_msearch, /_bulk, /_doc                                                       |  Yes   |                 No | Requires HTTP payload capture (`OTEL_EBPF_BPF_BUFFER_SIZE_HTTP`)
| AWS S3        |    All    |         All | CreateBucket, DeleteBucket, PutObject, DeleteObject, ListBuckets, ListObjects, GetObject |  Yes   |                 No | Requires HTTP payload capture (`OTEL_EBPF_BPF_BUFFER_SIZE_HTTP`)
| AWS SQS       |    All    |         All | All                                                                                      |  Yes   |                 No | Requires HTTP payload capture (`OTEL_EBPF_BPF_BUFFER_SIZE_HTTP`)
| AWS SNS       |    All    |         All | [Supported operations](protocols/aws.md#supported-sns-operations)                          |  Yes   |                 No | Requires HTTP payload capture (`OTEL_EBPF_BPF_BUFFER_SIZE_HTTP`)
| SQL++         |    All    |         All | All                                                                                      |  Yes   |                 No | Requires HTTP payload capture (`OTEL_EBPF_BPF_BUFFER_SIZE_HTTP`)
| GenAI         |    All    |         All | All                                                                                      |  Yes   |                 No |                                                   Supported vendors: OpenAI, Anthropic, Google AI Studio (Gemini), AWS Bedrock, Qwen (DashScope), generic embedding providers (Voyage AI, Cohere, Jina AI), Cohere (Rerank), Jina AI (Rerank), Voyage AI (Rerank), Qwen (DashScope) (Rerank), Ollama (native /api/chat, /api/generate, /api/embed and /api/embeddings), Cohere (native /v2/chat), OpenAI-compatible gateways (LiteLLM, vLLM, LocalAI, OpenRouter, Ollama /v1/), vector retrieval (Pinecone, Qdrant, Milvus, Zilliz, Chroma, Weaviate), MCP. Requires HTTP payload capture.

## GenAI token usage availability

OBI exports GenAI token usage only when the provider response reports the
corresponding count. A reported value of zero is preserved; a missing count is
omitted from traces and metrics. Streaming responses expose token usage only
when the captured stream includes the provider's usage event or final usage
chunk.

| Provider or operation | Input token source | Output token source | Availability notes |
|:----------------------|:-------------------|:--------------------|:-------------------|
| OpenAI and OpenAI-compatible APIs | `input_tokens` or `prompt_tokens` | `output_tokens`, `completion_tokens`, or `total_tokens` minus the reported input count | Streaming APIs must return a usage chunk; for OpenAI this commonly requires usage-inclusive stream options. |
| Qwen (DashScope) | `input_tokens` or `prompt_tokens` | `output_tokens`, `completion_tokens`, or `total_tokens` minus the reported input count | Supports native and OpenAI-compatible response field names. |
| Anthropic | `input_tokens` plus reported cache read and cache creation tokens | `output_tokens` | Supports buffered responses and usage fields in SSE message events. |
| Google AI Studio (Gemini) | `promptTokenCount` plus `toolUsePromptTokenCount` | `candidatesTokenCount` plus `thoughtsTokenCount` | Read from `usageMetadata` in buffered responses or stream chunks. |
| AWS Bedrock | Response header, body usage, or model-specific input count, plus cache read and write counts | Response header, body usage, or model-specific output count | Response headers take precedence when present; buffered Converse and model-family response bodies provide fallbacks. |
| Ollama native API | `prompt_eval_count` | `eval_count` | For NDJSON streams, counts are normally present only on the final `done` object. `prompt_eval_cached_count` (Ollama v0.33.3 and later) is exported as `gen_ai.usage.cache_read.input_tokens`. `/api/embed` returns no `eval_count` and sends `prompt_eval_count` after the vectors, so the HTTP buffer must fit the whole response. `/api/embeddings` returns no counts. |
| Embeddings | `prompt_tokens`, `total_tokens`, or Cohere `meta.billed_units.input_tokens` | Not reported | Only input token usage is exported. |
| Rerank | `usage.total_tokens`, `usage.prompt_tokens`, or `meta.tokens.input_tokens` | Not reported | Only input token usage is exported. |
| Vector retrieval | `usage.prompt_tokens` or `usage.total_tokens` | Not reported | Most vector stores do not return token usage; it is exported when present. |
| MCP | Not reported | Not reported | MCP spans do not currently expose token usage. |

## GenAI provider error messages

OBI does not export raw GenAI provider error messages by default. To copy them
verbatim into the OTLP span `status.message`, explicitly select the
`gen_ai.response.error` control:

```yaml
attributes:
  select:
    traces:
      include:
        - gen_ai.response.error
```

The control applies to OpenAI, OpenAI-compatible APIs, Anthropic, Google AI
Studio (Gemini), Qwen, AWS Bedrock, and Rerank responses. It only affects spans
whose resulting status is `Error`; it does not change status classification or
the `error.type` attribute. `gen_ai.response.error` is not exported as a span
attribute, and OBI does not use the deprecated `error.message` attribute.

This sensitive control requires an exact include. Wildcards such as
`gen_ai.*` and `*` do not enable it. OBI does not additionally redact or
truncate selected messages. Provider error text can contain credentials,
account or request identifiers, prompts or completions, tenant metadata,
request details, customer usage data, account or billing details, and other
sensitive data. Review backend access, retention, and downstream processing
before enabling it.

## Attribute selection

Config v2 supports optional span attributes and metric dimensions in both
standalone and Collector receiver deployments. See the
[attribute selection configuration](config/version-2.0/config-v2.md#captureattributesselect-section)
for examples and compatibility with existing standalone settings.

## HTTP query-parameter redaction

Config v2 supports a complete selection of query-parameter names whose values
are redacted in HTTP span URL attributes, in both standalone and Collector
receiver deployments. Omitted settings preserve the built-in protection.
See [HTTP query-parameter redaction](config/version-2.0/config-v2.md#http-query-parameter-redaction)
for replacement semantics and migration from Config v1.

## Process lifecycle events

Config v2 can capture `obi.process.exec` and `obi.process.exit` as structured
OTel logs for workloads selected by existing capture rules and descendants
forked after selection. Capture and argument collection are disabled by default.

Enable `capture.process_events.enabled` in standalone mode or
`process_events.enabled` in receiver mode. Standalone export uses a
`logger_provider`; receiver export uses the Collector logs pipeline. This
feature is Development and observe-only. See the
[process event configuration](config/version-2.0/config-v2.md#process-events-captureprocess_events)
and [support matrix](../SUPPORT_MATRIX.md#process-lifecycle-events) for selection,
argument privacy, and capture limitations.

## Go Instrumentation

Specifically for Go applications, OBI chooses to instrument libraries directly using Uprobes, instead of instrumenting
at the network level. This allows for more accurate tracing and context propagation.
This set of instrumentations currently replaces all the network level instrumentation for Go applications.
To turn this off and fallback to the normal network based instrumentation for Go processes, you set
`discovery.skip_go_specific_tracers` to `true` in the config, or set the environment variable
`OTEL_EBPF_SKIP_GO_SPECIFIC_TRACERS=true`.

| Library                        |  Protocol  |              Versions | Methods | Secure | Propagates Context | Limitations
|:-------------------------------|:----------:|----------------------:|---------|:------:|-------------------:|------------:
| net/http                       |    HTTP    |               >= 1.17 | All     |  Yes   |                Yes |         N/A
| golang.org/x/net/http2         |    HTTP    |             >= 0.12.0 | All     |  Yes   |                Yes |         N/A
| github.com/gorilla/mux         |    HTTP    |             >= v1.5.0 | All     |  Yes   |                Yes |         N/A
| github.com/gin-gonic/gin       |    HTTP    |   >= v1.6.0,!= v1.7.5 | All     |  Yes   |                Yes |         N/A
| github.com/emicklei/go-restful/v3 |    HTTP    |             >= v3.0.0 | All     |  Yes   |                Yes |         N/A
| github.com/labstack/echo/v4 | HTTP | >= v4.13.4 | All | Yes | Yes | Built-in router templates; offsets tracked through v4.16.6, runtime-tested at v4.13.4 |
| github.com/labstack/echo/v5 | HTTP | >= v5.0.0 | All | Yes | Yes | Built-in `DefaultRouter` templates; offsets tracked through v5.4.7, runtime-tested at v5.0.0; custom routers are not covered |
| google.golang.org/grpc         |    gRPC    |               >= 1.40 | All     |  Yes   |                Yes |         N/A
| net/rpc/jsonrpc                |  JsonRPC   |               >= 1.17 | All     |  Yes   |                 No |         N/A
| database/sql                   |    SQL     |               >= 1.17 | All     |  Yes   |                 No |         N/A
| github.com/go-sql-driver/mysql |   MySQL    |             >= v1.5.0 | All     |  Yes   |                 No |         N/A
| github.com/lib/pq              | PostgreSQL |                   All | All     |  Yes   |                 No |         N/A
| github.com/redis/go-redis/v9   |   Redis    |             >= v9.0.0 | All     |  Yes   |                 No |         N/A
| github.com/segmentio/kafka-go  |   Kafka    |            >= v0.4.11 | All     |  Yes   |                 No | `messaging.consumer.group.name` not reported (group requests are not captured by the Go uprobes)
| github.com/IBM/sarama          |   Kafka    |               >= 1.37 | All     |  Yes   |                 No | `messaging.consumer.group.name` not reported (group requests are not captured by the Go uprobes)
| go.mongodb.org/mongo-driver    |  MongoDB   | >= v1.10.1, >= v2.0.1 | All     |  Yes   |                 No |         N/A

### Go Trace API Embedded Auto SDK

OBI captures manual spans created through `trace.SpanFromContext(ctx).TracerProvider()`
from empty or non-recording contexts, without requiring the external Auto SDK.
Both SDKs activate independently when their probes, offsets, canonical module checksums,
and user-memory write permissions are available. See the
[support matrix](../SUPPORT_MATRIX.md#go-trace-api-embedded-auto-sdk) for compatibility and limitations.

### Go Channel Span Links

OBI can emit experimental receiver-side span links for work handed off between
goroutines through Go channels. When both sides of a supported channel handoff
have active OBI-generated spans, the receiver span gets an OpenTelemetry span
link to the sender span. OBI does not add a reciprocal link to the sender span,
does not rewrite trace IDs, and does not change parent-child relationships.

The channel-link probes are registered only when Go-specific tracers are active
and OBI can resolve the `runtime.hchan` offsets required for the target binary.
If those offsets are unavailable, OBI skips the channel-link probes for that
binary instead of failing instrumentation. The feature is enabled by default
and can be turned off with `capture.runtimes.go.channel_links: false` (Config
v2 only). OBI also skips the probes when traces are neither exported nor
printed, unless spans are read from an overridden export queue (vendored mode).

For implementation details, supported runtime functions, and current
limitations, see [Go channel span links](go-channel-span-links.md).

## Rustls Plaintext Capture

| Library | Languages | Versions | Limitations | Status |
|:--------|:---------:|:---------|:------------|:-------|
| Rustls plaintext | Rust | rustc `1.97+`, Rustls `0.20`–`0.23` | Off by default; enable with `capture.runtimes.rust.enabled` (Config v2). Requires retained Rustls symbols and unambiguous library layouts on Linux amd64 or arm64. See [Rustls capture](rust.md#rustls-plaintext-capture). | Experimental |

## Payload Capture

OBI can capture full request and response payloads for some protocols and forward them to userspace for richer analysis
(e.g. SQL body extraction, Kafka Metadata parsing). This feature is disabled by default.

Each limit is applied **per request and per direction independently**: the configured value caps the total bytes captured
for the request direction and, separately, the total bytes captured for the response direction. For example,
`OTEL_EBPF_BPF_BUFFER_SIZE_HTTP=4096` captures up to 4096 bytes of request body and up to 4096 bytes of response body.
Large payloads are streamed to userspace across multiple ring-buffer events and reassembled there.

The HTTP buffer size currently covers **HTTP/1** (plaintext and TLS) on both the generic and Go tracers. HTTP/2 payload
capture exists only for **Go clients** (`go_http2_client_connections`). Generic HTTP/2 never emits large buffers, and
Go HTTP/2 **servers** do not. gRPC message bodies are not captured: they are protobuf, and OBI has no access to the
application's `.proto`.

| Environment variable               | Protocol   | Maximum | Default      |
|:-----------------------------------|:----------:|--------:|:------------:|
| `OTEL_EBPF_BPF_BUFFER_SIZE_HTTP`   | HTTP/1     | 262144  | 0 (disabled) |
| `OTEL_EBPF_BPF_BUFFER_SIZE_MYSQL`  | MySQL      | 65535   | 0 (disabled) |
| `OTEL_EBPF_BPF_BUFFER_SIZE_KAFKA`  | Kafka      | 65535   | 0 (disabled) |
| `OTEL_EBPF_BPF_BUFFER_SIZE_POSTGRES` | PostgreSQL | 65535 | 0 (disabled) |
| `OTEL_EBPF_BPF_BUFFER_SIZE_MSSQL`  | MSSQL      | 65535   | 0 (disabled) |

Equivalent YAML keys live under `ebpf.buffer_sizes.{http,mysql,kafka,postgres,mssql}`.

## Node.js Manual Spans

Since OBI v0.12.1, OBI can capture spans that a Node.js application creates through `@opentelemetry/api` when no
OpenTelemetry SDK is registered. Opt-in: `nodejs.manual_spans: true` or `OTEL_EBPF_NODEJS_MANUAL_SPANS=true`.
Needs Node.js 14.0 or newer: the span bridge uses nullish coalescing, and it is evaluated together with the
rest of the agent, so an older runtime rejects the whole payload and the injection is refused. The
Node.js inspector must be reachable, and OBI must be able to open it: it withholds `SIGUSR1` unless the process is
provably a Node.js runtime, recent enough to run the agent, that the signal cannot terminate and that registers no
handler of its own (see [runtimes/nodejs.md](runtimes/nodejs.md) for the full list of refusal reasons). If the application registers an SDK,
OBI leaves span creation to that SDK.

See [nodejs-manual-spans.md](nodejs-manual-spans.md).

## GPU Instrumentation

Specifically for instrumenting GPU execution primitives, like NVIDIA CUDA kernel launches and memory copies. This
instrumentation support differs from traditional GPU metrics, such as GPU utilization and GPU temperature.

OBI instruments the CUDA Runtime API through `libcudart` and the CUDA Driver API through `libcuda`. Since the runtime
implements the driver API, launches in a process that maps both libraries would be observed twice; OBI deduplicates
them in the eBPF programs by suppressing the driver API call that a runtime API call on the same thread is still
executing.

| Library   | Primitives | Versions | Limitations
|:----------|:-----------|---------:|------------:
| libcudart | cudaLaunchKernel, cudaGraphLaunch, cudaMalloc, cudaFree, cudaMemset, cudaMemcpy, cudaMemcpyAsync, cudaStreamCreate, cudaStreamCreateWithFlags, cudaStreamCreateWithPriority, cudaStreamDestroy, cudaEventRecord, cudaEventRecordWithFlags, cudaEventSynchronize, cudaStreamSynchronize, cudaDeviceSynchronize, cudaHostRegister, cudaSetDevice, cudaGetDevice, cudaGetDeviceProperties, cudaGetDeviceProperties_v2, cudaLaunchKernel_ptsz, cudaGraphLaunch_ptsz, cudaMemcpy_ptds, cudaMemcpyAsync_ptsz, cudaMemset_ptds, cudaEventRecord_ptsz, cudaEventRecordWithFlags_ptsz, cudaStreamSynchronize_ptsz | >= 7.0 | N/A
| libcuda   | cuLaunchKernel, cuLaunchKernelEx, cuGraphLaunch, cuLaunchKernel_ptsz, cuLaunchKernelEx_ptsz, cuGraphLaunch_ptsz, cuDeviceGetUuid, cuDeviceGetUuid_v2, cuDeviceGetName | >= 7.0 | N/A

Enablement is controlled by `ebpf.instrument_cuda` (`OTEL_EBPF_INSTRUMENT_CUDA`); the default `auto` enables the
instrumentation when `nvidia-smi` is on the `PATH` of the OBI process. Spans and metrics are labelled with the device
index, UUID, and model. See [gpu-monitoring.md](gpu-monitoring.md) for the emitted metrics and the full design.

GPU device metrics, such as utilization, memory, power and temperature, are a separate opt-in feature that reads the
NVIDIA Management Library (NVML) for NVIDIA GPUs and sysfs for AMD and Intel GPUs. It is enabled through
`capture.instrumentation.gpu.device_metrics` in Config v2 only.
See [gpu-monitoring.md](gpu-monitoring.md#device-metrics).

# Supported Context propagation frameworks

For Inter-process context propagation, OBI by default assumes actions happening the same thread are part of the same
trace.
but in many cases, especially in asynchronous programming models, the context might be propagated across threads or even
processes.
OBI has support for several asynchronous frameworks that allow it to propagate context in these scenarios.

| Framework           | Languages |         Versions | Limitations                                       | Status
|:--------------------|:---------:|-----------------:|:--------------------------------------------------|:-------------
| Go Routines         |    Go     |       Go >= 1.18 | up to 6 nested levels of goroutines               | Stable
| Go channel span links |  Go     |       Go >= 1.17 | `select` paths are not supported                  | Experimental
| Node.js Async Hooks |  Node.js  | Node.js >= 12.17, excluding 13.0-13.9 | The injected agent needs `AsyncLocalStorage`; custom handling of SIGUSR1 might interfere | Stable
| Ruby Puma Server    |   Ruby    |              N/A | Only works with Puma server                       | Stable
| Java Thread pool    |   Java    |           JDK 8+ | Parent lookup walks up to 3 thread-nesting levels; `-Xrs` or `-XX:+DisableAttachMechanism` prevents agent attachment | Stable
| Java Virtual Threads |  Java    |          JDK 21+ | Log enrichment is skipped on virtual threads; `-Xrs` or `-XX:+DisableAttachMechanism` prevents agent attachment | Stable
| Python asyncio      |  Python   | GIL-enabled, 64-bit CPython 3.9 through 3.14 | Free-threaded builds are unsupported; `asyncio.start_server()` is not correlated under uvloop; mutated contexts and cancelled `to_thread` tasks may lose correlation | Stable
| Tokio tasks and Hyper HTTP handoff | Rust | rustc `1.97+`, Tokio `1.51`–`1.54`, Hyper `1.10`–`1.13` | Off by default; enable with `capture.runtimes.rust.enabled` (Config v2). Requires retained Tokio task symbols on Linux amd64 or arm64. Tracks up to 8 nested task polls. See [Rust runtime](rust.md). | Experimental
