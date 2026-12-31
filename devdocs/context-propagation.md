# Context Propagation Architecture

This document explains how OpenTelemetry context propagation works in the eBPF instrumentation, including the coordination between different injection layers and the mutual exclusion mechanism.

## Table Of Contents

- [Overview](#overview)
- [Configuration](#configuration)
- [HTTP/1 header scan window](#http1-header-scan-window)
- [Egress (Sending) Flow](#egress-sending-flow)
  - [Execution Order](#execution-order)
    - [Scenario A: Go HTTP or SSL/TLS (uprobes involved)](#scenario-a-go-http-or-ssltls-uprobes-involved)
    - [Scenario B: Plain HTTP (no uprobes, kprobes only)](#scenario-b-plain-http-no-uprobes-kprobes-only)
    - [Scenario C: Non-HTTP TCP (no uprobes, socket not in sockmap)](#scenario-c-non-http-tcp-no-uprobes-socket-not-in-sockmap)
  - [Mutual Exclusion Mechanism](#mutual-exclusion-mechanism)
    - [Case 1: Traffic in sockmap with Go/SSL uprobes](#case-1-traffic-in-sockmap-with-gossl-uprobes)
    - [Case 2: Traffic in sockmap without uprobes (plain HTTP via kprobes)](#case-2-traffic-in-sockmap-without-uprobes-plain-http-via-kprobes)
    - [Case 3: Traffic NOT in sockmap (tpinjector doesn't run)](#case-3-traffic-not-in-sockmap-tpinjector-doesnt-run)
- [Ingress (Receiving) Flow](#ingress-receiving-flow)
  - [Execution Order](#execution-order-1)
  - ["Last One Wins" Strategy](#last-one-wins-strategy)
  - [Why "Last One Wins" on Ingress?](#why-last-one-wins-on-ingress)
- [The outgoing_trace_map](#the-outgoing_trace_map)
  - [tp_info_pid_t::valid (u8)](#tp_info_pid_tvalid-u8)
  - [tp_info_pid_t::written (u8)](#tp_info_pid_twritten-u8)
- [The server_traces Map](#the-server_traces-map)
- [The incoming_trace_map](#the-incoming_trace_map)
- [Black-box correlation](#black-box-correlation)
- [The sock_dir sockmap](#the-sock_dir-sockmap)
  - [How a connection gets in](#how-a-connection-gets-in)
  - [Who counts as instrumented](#who-counts-as-instrumented)
  - [Connections opened before instrumentation](#connections-opened-before-instrumentation)
  - [Fallbacks](#fallbacks)
  - [TCP options](#tcp-options)
  - [Containers](#containers)
- [Sampling](#sampling)
- [Summary](#summary)

For trace-log correlation (log enricher / `traces_ctx_v1` map), see [trace-log-correlation.md](trace-log-correlation.md).

## Overview

Context propagation allows distributed tracing by injecting trace context (trace ID, span ID) into outgoing requests. The eBPF instrumentation supports three injection methods:

1. **HTTP/1 headers** (L7) - `Traceparent:` header in plaintext HTTP requests
2. **HTTP/2 / gRPC HPACK** (L7) - per-stream `traceparent` field in HEADERS frames. This is the only network mechanism for multiplexed HTTP/2. See [gRPC/HTTP2 Context Propagation](grpc-context-propagation.md).
3. **TCP options** (L4) - Custom TCP option (kind 25) for HTTP/1 and non-multiplexed TCP. **Not used for HTTP/2 or gRPC** — a connection-scoped option cannot represent N concurrent stream contexts.

## Configuration

Context propagation is controlled via `OTEL_EBPF_BPF_CONTEXT_PROPAGATION` which accepts a comma-separated list:

- `headers` - Inject HTTP headers
- `tcp` - Inject TCP options
- `all` - Enable all methods
- `disabled` - Disable context propagation (default)

Examples:

- `headers,tcp` - HTTP headers for plaintext HTTP, TCP options otherwise
- `tcp` - TCP options only
- `headers` - HTTP headers only

When `OTEL_EBPF_EXCLUDE_OTEL_INSTRUMENTED_SERVICES` is enabled (the default),
tpinjector stops adding HTTP/1 and HTTP/2 headers for a process as soon as OBI
detects that it exports OTLP traces. Existing connections are included. TCP
option injection and runtime-specific header injectors are unchanged. See
[excluding instrumented services](exclude-otel-instrumented-services.md) for
detection and PID filter behavior.

> **⚠️ TCP options and middleboxes.** TCP-option propagation writes an unknown
> TCP option (kind 25) onto the connection's segments. On SSL/TLS connections
> this is the *only* channel, since the payload is ciphertext (see Case 1). An
> unknown TCP option on an established connection is not preserved end-to-end
> across many network paths: L7 proxies and load balancers discard and replay
> the original packets, and some middleboxes and managed endpoints drop or reset
> the segment that carries it. The client then sees `connection reset by peer`,
> typically on the first request after connect. The effect is path-dependent, so
> it appears intermittently.
>
> If your instrumented services talk through such intermediaries, use
> `headers` and do not enable `tcp`. HTTP-header propagation is unaffected;
> only cross-service linking over paths that require the TCP-option channel
> (chiefly non-Go SSL/TLS clients) is lost. TCP options are safe only when OBI
> is on both ends and the path preserves them (typically a direct L2/L3 network
> with no option-stripping middlebox).

## HTTP/1 header scan window

On kernels with `bpf_loop` support (normally Linux 5.17+), OBI looks for a
`traceparent` in up to 16 KiB of the headers of every incoming HTTP/1 request,
cumulatively across fragments. The generic tracer counts from the request line;
the Go tracer counts from the start of the header block. The header name and the
complete traceparent value must fit within that window. Splits inside the name,
value, or header terminator are supported after OBI has recognized HTTP. A
malformed traceparent is not adopted. These scans use the existing
header-tracking and context-propagation controls. Without either, Go servers
scan only the request headers already buffered when header parsing starts,
4 KiB by default for `net/http`.

Outgoing requests are not scanned that far. Before injecting its own header,
OBI looks for one the application already wrote only within these windows:

- The plaintext socket injector looks in the first 4 KiB of the request.
- The generic tracer uses an application traceparent for the client span only
  from the first 1 KiB of the request.
- The Go tracer looks in the first 1 KiB of the headers that `net/http` writes,
  as long as they are still buffered when it finishes writing them.

An application traceparent beyond these windows is a known limitation: OBI does
not see it and injects its own header too, so the request carries two.

## Egress (Sending) Flow

### Execution Order

The order in which BPF programs execute varies depending on whether Go uprobes or SSL detection is involved:

#### Scenario A: Go HTTP or SSL/TLS (uprobes involved)

1. **uprobes** (Go HTTP client or SSL detection)
   - Populate `outgoing_trace_map` with initial trace context
   - Set `valid=1` for non-SSL, `valid=0` for SSL

2. **sk_msg (tpinjector)**
   - Runs for packets in sockmap
   - Can inject HTTP headers and/or schedule TCP options
   - Sets `written=1` when injection succeeds

3. **kprobe (tcp_sendmsg / protocol_http)**
   - Protocol detection and trace setup
   - Checks `written` flag to reuse trace info
   - Deletes from `outgoing_trace_map` if tpinjector handled it

#### Scenario B: Plain HTTP (no uprobes, kprobes only)

1. **sk_msg (tpinjector)**
   - Runs first for packets in sockmap
   - Protocol detector checks if HTTP
   - Can inject HTTP headers and/or schedule TCP options
   - Creates new trace info and sets `written=1`

2. **kprobe (tcp_sendmsg / protocol_http)**
   - Protocol detection and trace setup
   - Checks `written` flag - if set, reuses trace from tpinjector
   - Deletes from `outgoing_trace_map` if tpinjector handled it

#### Scenario C: Non-HTTP TCP (no uprobes, socket not in sockmap)

1. **kprobe (tcp_sendmsg)**
   - Creates trace info in `outgoing_trace_map`
   - Sets `valid=1, written=0`

Note: tpinjector does not run for this traffic because the socket is not in `sock_dir`. See [The sock_dir sockmap](#the-sock_dir-sockmap) for which connections are.

### Mutual Exclusion Mechanism

The `written` flag implements mutual exclusion through the natural execution order. The key principle: **only inject via one method per connection**.

#### Case 1: Traffic in sockmap with Go/SSL uprobes

**For SSL/TLS:**

```text
1. Uprobe sets valid=0, written=0 in outgoing_trace_map
2. tpinjector (sk_msg) runs:
   - Schedules TCP options
   - Sees valid=0 (SSL), deletes outgoing_trace_map entry
3. protocol_http runs:
   - Lookup fails (entry deleted), skips
Result: TCP options only ✓
```

TCP options are the only channel here, and they only reach the peer on paths
that preserve the option (see the middlebox warning under
[Configuration](#configuration)). Where they do not, prefer `headers`.

**For Go HTTP (plaintext):**

Go supports two approaches for HTTP header injection:

- **Approach 1 (uprobe)**: Use `bpf_probe_write_user` to inject directly into Go's HTTP buffer
- **Approach 2 (sk_msg)**: Use tpinjector to extend the packet

The uprobe attempts approach 1 first. If successful, it deletes the `outgoing_trace_map` entry to prevent approach 2 from running:

```text
1. uprobe_persistConnRoundTrip sets valid=1, written=0 in outgoing_trace_map
2. uprobe_writeSubset attempts bpf_probe_write_user:
   - If successful: deletes outgoing_trace_map entry
   - If failed: entry remains for tpinjector
3. tpinjector runs (only if entry still exists):
   - Schedules TCP options
   - Injects HTTP headers via sk_msg, sets written=1
4. protocol_http runs:
   - If written=1: reuses trace, deletes outgoing_trace_map
   - If written=0: creates new trace
Result: HTTP headers (via uprobe OR sk_msg) + TCP options ✓
```

#### Case 2: Traffic in sockmap without uprobes (plain HTTP via kprobes)

**For plaintext HTTP with headers+tcp:**

```text
1. tpinjector runs first:
   - Protocol detector identifies HTTP
   - Schedules TCP options
   - Injects HTTP headers
   - Creates trace, sets written=1, stores in outgoing_trace_map
2. protocol_http (kprobe) runs:
   - Sees written=1, reuses trace from tpinjector
   - Deletes outgoing_trace_map
Result: HTTP headers + TCP options ✓
```

**For plaintext HTTP with tcp only:**

```text
1. tpinjector runs first:
   - Protocol detector identifies HTTP
   - Schedules TCP options, sets written=1
   - Skips HTTP headers (inject_flags check)
   - Creates trace, stores in outgoing_trace_map
2. protocol_http (kprobe) runs:
   - Sees written=1, reuses trace from tpinjector
   - Deletes outgoing_trace_map
Result: TCP options only ✓
```

#### Case 3: Traffic NOT in sockmap (tpinjector doesn't run)

```text
1. Kprobe sets valid=1, written=0 in outgoing_trace_map
2. tpinjector doesn't run (socket not in sockmap)
3. protocol_http runs:
   - Sees written=0, creates new trace
Result: no context propagation for this connection ✓
```

## Ingress (Receiving) Flow

### Execution Order

On ingress, the execution order is:

1. **BPF_SOCK_OPS (tpinjector)** - Parses TCP options
2. **kprobe (tcp_recvmsg / protocol_http)** - Parses HTTP headers

### "Last One Wins" Strategy

Unlike egress (which uses mutual exclusion), ingress uses a **"last one wins"** approach:

1. **BPF_SOCK_OPS** parses TCP options (if present)
   - Extracts trace_id and span_id from TCP option
   - Stores in `incoming_trace_map`

2. **protocol_http** parses HTTP headers (if present)
   - Extracts trace_id, span_id, flags from `Traceparent:` header
   - **Overwrites** previous values

This creates a natural priority hierarchy:

- **TCP options**: Lower priority
- **HTTP headers**: Highest priority (W3C standard, most reliable)

### Why "Last One Wins" on Ingress?

1. **Unknown sender behavior**: We don't control what the sender injected
2. **Natural priority**: Execution order matches reliability (most reliable parsed last)
3. **Handles redundancy**: If sender sent multiple methods, we automatically use the best one
4. **Simplicity**: No coordination logic needed between layers

## The outgoing_trace_map

`outgoing_trace_map` is a BPF map (type: `BPF_MAP_TYPE_HASH`) that coordinates context propagation between egress layers. It stores `tp_info_pid_t` structs keyed by connection info.

### tp_info_pid_t::valid (u8)

Boolean indicating whether the trace context can be used:

- **0**: Invalid/SSL (don't inject)
- **1**: Valid

**Set to 0:**

- Go uprobes: SSL connections (`go_nethttp.c`)
- Kprobes: SSL connections (`trace_lifecycle.h`)

**Set to 1:**

- tpinjector: Creating new trace (`tpinjector.c::create_trace_info`)
- protocol_http: Creating new trace (`protocol_http.h::protocol_http`)
- protocol_tcp: Creating new trace (`protocol_tcp.h`)

**Checked:**

- tpinjector: Skip protocol detection for SSL (`tpinjector.c::handle_existing_tp_pid`)

### tp_info_pid_t::written (u8)

Coordination flag for mutual exclusion between egress injection layers:

- **0**: Not yet handled by tpinjector (sk_msg layer)
- **1**: Already handled by tpinjector (TCP options or HTTP headers injected)

**Purpose**: Implements the fallback hierarchy by preventing lower layers from injecting when higher layers already succeeded.

**Set to 0:**

- tpinjector: Initializing new trace (`tpinjector.c::create_trace_info`)
- protocol_http: Initializing new trace (`protocol_http.h::protocol_http`)
- Go uprobes: Creating client requests (`go_nethttp.c`)

**Set to 1:**

- tpinjector: After scheduling TCP options (`tpinjector.c::schedule_write_tcp_option`)
- tpinjector: After injecting HTTP headers (`tpinjector.c::write_http_traceparent`, `tpinjector.c::obi_packet_extender`)

**Checked:**

- protocol_http: Skip processing if tpinjector handled it (`protocol_http.h::protocol_http`)

## The server_traces Map

`server_traces` stores the server trace associated with a thread. Its `valid`
field remains boolean: invalid entries cannot parent children, while valid
entries can.

For delayed plaintext HTTP responses, `response_sent` separates trace validity
from slot ownership:

- **0**: The request is active. Another HTTP request on the same thread is a
  conflict, so the existing entry is invalidated.
- **1**: Response headers were observed. The entry remains valid for late
  same-thread children, but the next request can replace it.

The entry is deleted when the request finishes. Invalid and response-sent
entries can be replaced immediately.

## The incoming_trace_map

`incoming_trace_map` is a BPF map (type: `BPF_MAP_TYPE_HASH`) that stores parsed trace context from incoming packets. It stores `tp_info_pid_t` structs keyed by connection info.

Unlike `outgoing_trace_map`, there is no coordination between layers - each layer independently parses and overwrites the map entry if context is found, implementing the "last one wins" strategy.

## Black-box correlation

When OBI instruments both ends of a connection on one host, a server request can continue the client's trace without any context on the wire. The client request stores its trace in `trace_map` under its connection, and the server request looks it up when `incoming_trace_map` has nothing (`find_trace_for_server_request` in `bpf/common/trace_lifecycle.h`). The key keeps only the client `ip:port`: the destination is zeroed because NAT, such as a Service's DNAT, changes it between the two ends. On TLS a match is final, and the request's `traceparent` header is not read.

Because the key has no destination, two connections on the same IP that use the same local port at the same time share it:

- A client request of the server's own process is used only on the same connection, when an HTTP/1 request of a process reaches its own listener (`self_referencing_request` in `bpf/generictracer/protocol_http.h`). Any other client request of that process is another of its connections that got the same local port, and is ignored. The exception covers HTTP/1 only: for generic TCP and HTTP/2 server requests, a client request of the server's own process is always ignored.
- A process that calls itself through a destination NAT that keeps the source, such as an iptables `REDIRECT` on loopback, has different connections on the two ends, so it is not recognized as a self-call and its server request starts a new trace. NAT that also rewrites the source, such as kube-proxy's masquerade of traffic that loops back to the same pod, never matches black-box correlation.
- Between two different processes on the same IP (loopback, the same pod, `hostNetwork`), a server request that starts while another process's client request on the same local port is in flight continues that unrelated trace.

`ebpf.disable_black_box_cp` (Config v2: `extensions.obi.capture.engine.propagation.disable_black_box_cp`) turns black-box correlation off.

## The sock_dir sockmap

`sock_dir` (`BPF_MAP_TYPE_SOCKHASH`, keyed by socket cookie) lists the connections tpinjector works on: its `sk_msg` program runs on every send of a listed socket. Only outgoing connections of instrumented processes are listed, and every other connection on the host is left alone, unless one of the [fallbacks](#fallbacks) applies.

### How a connection gets in

A connection is listed only once it carries a mark: an entry in the `socket_cookie` socket storage. The established callback (`ACTIVE_ESTABLISHED_CB`) adds marked connections and skips the rest.

| The process opened the connection | Marked by | Added by |
|---|---|---|
| after OBI instrumented it | `TCP_CONNECT_CB`, inside `connect()` | `ACTIVE_ESTABLISHED_CB` |
| before OBI instrumented it | `AllowPID`, in user space | `AllowPID`, or `ACTIVE_ESTABLISHED_CB` if the handshake is still running |

### Who counts as instrumented

The mark is set in `connect()` because it runs in the owner process. The established callback usually runs later, from the network stack, where the owner is unknown.

`TCP_CONNECT_CB` checks the connecting process against `instrumented_pids`, with the same check as `valid_pid()`, so a child forked by an instrumented process counts too. `valid_pids` can't be reused: it holds only what the generic tracer instruments, never the processes of the Go tracer. `instrumented_pids` is rebuilt from the shared PID filter on every `AllowPID` and `BlockPID`, so it holds every instrumented process.

### Connections opened before instrumentation

When a rebuild of `instrumented_pids` adds a process, tpinjector copies the process's open sockets with `pidfd_getfd`, marks them, adds them, and closes the copies. It copies only TCP sockets that the network namespace's TCP table shows as outgoing, connected or connecting.

Copying needs ptrace access to the process. It also moves the socket into OBI's cgroup v1 `net_cls` and `net_prio` groups, which would change how its traffic is classified, so nothing is copied while cgroup v1 `net_cls` or `net_prio` is in use.

### Fallbacks

The load-time constant `enroll_instrumented_only` turns all of the above on.

| Situation | What happens |
|---|---|
| `pidfd_getfd` unusable for every process (no `CAP_SYS_PTRACE`, Yama `ptrace_scope=3`, missing from the kernel), cgroup v1 `net_cls`/`net_prio` in use, or OBI's `/proc` from a pid namespace other than its own | `enroll_instrumented_only` is off: every outgoing connection on the host is added, and the `iter/tcp` iterator (`bpf/tpinjector/sock_iter.c`, kernels 6.4 to 7.3) adds the existing ones |
| One process's sockets can't be copied (ptrace denied, other `net_cls`/`net_prio` groups) | The iterator adds every outgoing connection of that process's network namespace (kernels 6.4 to 7.3) |

Linux 7.4 lets only `iter/sockmap` programs update a sockhash, so OBI does not load the iterator there. In both situations above, connections opened before instrumentation then stay untracked. OBI probes for this instead of checking the version, because a stable kernel can backport the restriction.

### TCP options

`WRITE_HDR_OPT_CB` is armed only when TCP option injection is on, and then on every outgoing connection: a connection added later by `AllowPID` has already passed the established callback. Connections that existed before OBI started never carry the option.

### Containers

`BPF_SOCK_OPS` only sees connections from the cgroups below the one OBI attaches to: by default, the root of its own cgroup namespace. Run in a container, OBI needs the host's cgroup namespace (Docker `--cgroupns=host`), or it never sees new connections of other containers.

Where the container can't share the host's cgroup namespace, such as an unprivileged Kubernetes pod, mount the host cgroup v2 hierarchy at a separate path and point `capture.engine.cgroup_filesystem.path` to it. Mounting it over `/sys/fs/cgroup` instead also hides the container's own cgroup from other code in the same container, such as the Collector's `cgroup_runtime` extension.

## Sampling

The `sampled` flag OBI writes to `traceparent` and to the TCP option is its own sampling decision, made in eBPF by the sampler the exporter applies (`bpf/common/sampling.h`):

- A trace that OBI starts takes its sampler's decision (`sample_new_trace`), the OpenTelemetry Go SDK `TraceIDRatioBased` test on the trace id.
- A span continuing a trace from another process, through a header, the TCP option or black-box correlation, keeps the parent's decision under a `parentbased_*` sampler, and decides by the trace id otherwise (`sample_remote_child`).
- A span whose parent runs in the same process inherits the parent's flags.

The sampler comes from the `pid_samplers` map, keyed by the pid OBI's `/proc` numbers a process with. The generic and Go tracers write a process's entry in `AllowPID`, from its service's `sampler` or the global `otel_traces_export.sampler`, and remove it in `BlockPID`. Processes sampled as `parentbased_always_on`, the default, have no entry and keep every trace.

The exporter applies the same sampler, with the span's flags standing for its parent's decision (`samplingParentContext` in `pkg/export/otel/tracesgen`). `TestPIDSamplerMatchesSDKSampler` checks that eBPF and the OpenTelemetry Go SDK samplers agree.

Limitations:

- A sampler that a collector embedding OBI passes to `tracesgen.GroupSpans` has no eBPF form. eBPF applies the configured sampler, so the propagated decision can differ from the exported one.
- OBI propagates `traceparent` only: samplers cannot read or write `tracestate`.
- `obi_ctx_info_t` (`bpf/shared/obi_ctx.h`) carries no flags, so the contexts read from it default to sampled: Node.js manual spans outside a request the bridge names by fd, and Go channel handoff links.
- The generic tracer reads an incoming `traceparent` header only when context propagation or `track_request_headers` is enabled. Otherwise only OBI-to-OBI propagation carries an upstream decision.

## Summary

1. **Egress uses mutual exclusion**:
   - Upper layers (tpinjector, protocol_http) delete the `outgoing_trace_map` entry
   - Lower layers can't inject if entry is already deleted
   - Result: Only one injection method per connection

2. **Ingress uses "last one wins"**:
   - Each layer independently parses if context is present
   - Later layers overwrite earlier layers
   - Result: Most reliable method takes precedence

3. **HTTP/1 TLS uses TCP options, not HTTP headers**:
   - Can't inject into encrypted payload
   - TCP options work before TLS handshake
   - tpinjector deletes entry early to skip HTTP detection
   - HTTP/2 / gRPC TLS never uses TCP options (multiplexing). Generic TLS HTTP/2 cannot splice HPACK into ciphertext. Go TLS injects via uprobe before encrypt.

4. **Execution order varies by scenario**:
   - Go/SSL: uprobes → tpinjector → kprobe
   - Plain HTTP (sockmap): tpinjector → kprobe
   - Non-sockmap: kprobe only
