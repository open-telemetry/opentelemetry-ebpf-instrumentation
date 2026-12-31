# OBI metrics

> The full list of metrics OBI exports — names in OTel and Prometheus form, types, units, descriptions, and per-metric attribute defaults — lives in the user-facing OBI docs: <https://opentelemetry.io/docs/zero-code/obi/metrics/>.
>
> This document is the **developer-internal companion** to that page: it explains how each component's pipeline turns eBPF events into the metrics listed there, where to edit when adding a new one, and the attribute-group composition behind each metric's label set.

## Table Of Contents

- [NetO11y](#neto11y)
- [AppO11y](#appo11y)
- [StatsO11y](#statso11y)
- [GPU device metrics](#gpu-device-metrics)
- [General notes](#general-notes)

Each component has its own pipeline, described in the [pipeline-map doc](pipeline-map.md). In short, each component has its own maps, events, and a set of userspace nodes that add, modify, and export the data obtained from eBPF probes.

## NetO11y

**NetO11y** uses eBPF probes attached at the [TC level in ingress and egress](../bpf/netolly/flows.c) as well as a [socket/filter](../bpf/netolly/flows_sock.c).

The event we're interested in on the kernel side is called `flow_record_t` and on the userspace side is called `NetFlowRecordT`, which is read by a dedicated ringbuffer (exclusive to **NetO11y**) and will be treated as an `ebpf.Record` (defined in [pkg/internal/netolly/ebpf/record.go](../pkg/internal/netolly/ebpf/record.go)) field from there on.

The `ebpf.Record` contains accumulated metrics from a flow, with additional metadata added from the user space. It is the structure that passes all the pipeline nodes to the metric exporters.

The `Attrs` field contains various attributes that can be added to the flow record. In particular, any attributes here must also be added to the `RecordGetters` functions in [pkg/internal/netolly/ebpf/record_getters.go](../pkg/internal/netolly/ebpf/record_getters.go) and `getDefinitions` in [pkg/export/attributes/attr_defs.go](../pkg/export/attributes/attr_defs.go). For each metric, other ad hoc attributes are defined (such as `networkCIDR` or `networkInterZoneCIDR`).

In [pkg/export/attributes/attr_defs.go](../pkg/export/attributes/attr_defs.go), `networkAttributes` and `networkKubeAttributes` are defined. These are `AttrReportGroup` structures that define groups of attributes allowed by a given metric, whether we're in a k8s environment or not. Note that not all attributes are set to true by default and if you want to enable them, you can do so during configuration using the `attributes` field, which allows you to configure the decoration of some extra attributes that will be added to each metric. Example:

```yaml
attributes:
  select:
    obi_network_flow_bytes:
      include:
      - obi.ip
      - src.address
      - dst.address
      ...
```

In the following methods:

- `newMetricsExporter` in [pkg/export/otel/metrics_net.go](../pkg/export/otel/metrics_net.go) for OTEL
- `newNetReporter` in [pkg/export/prom/prom_net.go](../pkg/export/prom/prom_net.go) for Prometheus

the actual metrics are created using the names defined in [pkg/export/attributes/metric.go](../pkg/export/attributes/metric.go) with the attributes defined and added in [pkg/export/attributes/attr_defs.go](../pkg/export/attributes/attr_defs.go).

### Add a new network metric

To add a new network metric, follow these guidelines:

1. If new fields are needed on the flow record, extend `flow_record_t` on the eBPF side and the `NetFlowRecordT` / `ebpf.Record` structs on the userspace side.
2. Define the metric `Name` in [pkg/export/attributes/metric.go](../pkg/export/attributes/metric.go), wrapping it in `metric(...)` and setting its `Section`, `OTEL`, `Unit` and `Type`. Never set `Prom` by hand: it is derived from the other three.
3. Register the metric in `getDefinitions` in [pkg/export/attributes/attr_defs.go](../pkg/export/attributes/attr_defs.go), wiring it to the relevant `AttrReportGroup`s (e.g. `networkAttributes`, `networkKubeAttributes`) and any ad-hoc attributes it needs.
4. If new attributes are introduced, add the matching getters in [pkg/internal/netolly/ebpf/record_getters.go](../pkg/internal/netolly/ebpf/record_getters.go).
5. If the metric is gated by its own feature flag, add the feature bit and its accessor in [pkg/export/feature.go](../pkg/export/feature.go), register the flag name in `FeatureMapper`, and include it in `AnyNetwork()` so it activates the network pipeline. Then run `make generate-config-schema` to refresh the config JSON schema and docs.
6. Wire up the metric in the exporters, gating it behind the feature predicate added in step 5 where applicable: `newMetricsExporter` in [pkg/export/otel/metrics_net.go](../pkg/export/otel/metrics_net.go) for OTEL, and `newNetReporter` in [pkg/export/prom/prom_net.go](../pkg/export/prom/prom_net.go) for Prometheus.
7. Register the metric in the schema registry: add the metric to the `metrics:` list in [schemas/obi/groups/network/metrics.yaml](../schemas/obi/groups/network/metrics.yaml).

## AppO11y

**AppO11y** is the component that handles all application-level tasks and generates traces and metrics. Unlike NetO11y, it uses different types of eBPF probes (such as `uprobe`, `kprobe/kretprobe`) and introduces the concept of a `tracer`, which is the component responsible for tracing a given type of application. Specifically, we can divide tracers into two categories: `gotracer` and `generictracer`.

It also has three common tracers:

- `tpinjector`: handles context propagation via both HTTP headers (sk_msg) and TCP options (BPF_SOCK_OPS)
- `logenricher`: handles trace-log correlation
- `gputracer`: handles GPU (CUDA) instrumentation

These tracers are loaded for any tracer group.

That said, let's focus on the metrics.

In **AppO11y**, the `request.Span` (defined in [pkg/appolly/app/request/span.go](../pkg/appolly/app/request/span.go)) struct is populated with all the necessary information and passes through all the nodes of the pipeline, from reading the necessary data from the eBPF maps to exporting the metrics/traces.

In particular, any attribute here must also be added to the functions `SpanOTELGetters`, `SpanPromGetters` in [pkg/appolly/app/request/span_getters_providers.go](../pkg/appolly/app/request/span_getters_providers.go) and `getDefinitions` in [pkg/export/attributes/attr_defs.go](../pkg/export/attributes/attr_defs.go).

In [pkg/export/attributes/attr_defs.go](../pkg/export/attributes/attr_defs.go) some `AttrReportGroup` type structures are defined for application metrics in both the k8s and non-k8s environment: `appAttributes` and `appKubeAttributes`. Here too, ad hoc attributes such as `httpCommon`, `httpClientInfo`, and so on are added for each metric. There are attributes that default to true and others to false, but which can be enabled by the user during configuration.

In the following methods:

- `setupOtelMeters` in [pkg/export/otel/metrics.go](../pkg/export/otel/metrics.go) for OTEL
- `newReporter` in [pkg/export/prom/prom.go](../pkg/export/prom/prom.go) for Prometheus

the actual metrics are created using the names defined in [pkg/export/attributes/metric.go](../pkg/export/attributes/metric.go) with the attributes defined and added in [pkg/export/attributes/attr_defs.go](../pkg/export/attributes/attr_defs.go).

### Add a new application metric

To add a new application metric, follow these guidelines:

1. If new fields are needed on the span, extend `request.Span` in [pkg/appolly/app/request/span.go](../pkg/appolly/app/request/span.go) and populate them in the relevant tracer.
2. Define the metric `Name` in [pkg/export/attributes/metric.go](../pkg/export/attributes/metric.go), wrapping it in `metric(...)` and setting its `Section`, `OTEL`, `Unit` and `Type`. Never set `Prom` by hand: it is derived from the other three.
3. Register the metric in `getDefinitions` in [pkg/export/attributes/attr_defs.go](../pkg/export/attributes/attr_defs.go), wiring it to the relevant `AttrReportGroup`s (e.g. `appAttributes`, `appKubeAttributes`, `httpCommon`, `httpClientInfo`) and any ad-hoc attributes.
4. If new attributes are introduced, add them to `SpanOTELGetters` and `SpanPromGetters` in [pkg/appolly/app/request/span_getters_providers.go](../pkg/appolly/app/request/span_getters_providers.go).
5. Wire up the metric in the exporters: `setupOtelMeters` in [pkg/export/otel/metrics.go](../pkg/export/otel/metrics.go) for OTEL, and `newReporter` in [pkg/export/prom/prom.go](../pkg/export/prom/prom.go) for Prometheus.
6. Don't forget to clean each `Expirer` in [`cleanupAllMetricsInstances()`](../pkg/export/otel/metrics.go).
7. Declare the metric and any new attribute in the schema registry, following [Adding telemetry](../schemas/obi/README.md#adding-telemetry): import an upstream metric OBI emits unchanged, or add it to the `metrics:` list of the domain's `metrics.yaml` with every attribute from step 3. Run `make lint-schema` and `make generate-schema-docs`.
8. Cover the metric in an integration suite whose compose file runs weaver, so live-check validates what is emitted.

## StatsO11y

**StatsO11y** is the component responsible for calculating statistical metrics — for example, TCP RTT or failed-connection counts — across all applications running on a node, regardless of which PID triggered the event. The probes live in [bpf/statsolly](../bpf/statsolly/).

In [pkg/export/attributes/attr_defs.go](../pkg/export/attributes/attr_defs.go) some `AttrReportGroup` type structures are defined for stat metrics in both the k8s and non-k8s environment: `statsAttributes` and `statsKubeAttributes`, plus `statsCIDR`, enabled when `stats.cidrs` is configured, and `statsGeoIP`, enabled when the stats GeoIP database is configured. Here too, ad hoc attributes can be added for each metric. There are attributes that default to true and others to false, but which can be enabled by the user during configuration.

### BPF program naming convention

Every statsolly BPF program follows the pattern `obi_stats_{probe_type}_{kernel_func}[_{purpose}]`, where `purpose` is only appended when two or more probes share the same hook point (e.g. `tcp_destroy_sock_seg_rst` vs `tcp_destroy_sock_io_flush`).

### Add a new stat metric

To add a new metric, follow these guidelines:

1. Decide on the hook point where you want to attach the eBPF probe. For example, you can use a kprobe on the `tcp_close` function to retrieve `srtt_us`.
2. Add a unique flag that indicates an event related to the metric you want to calculate in [bpf/statsolly/types.h](../bpf/statsolly/types.h) and the corresponding Go constant in [stat.go](../pkg/internal/statsolly/ebpf/stat.go), for example, `k_event_stat_tcp_rtt` and `StatTypeTCPRtt`.
3. Add the eBPF probe to the [bpf/statsolly](../bpf/statsolly/) folder, following the naming convention above. The metric will be calculated and sent to userspace using the `stats_events` ringbuffer.
4. Add the metric's feature bit and accessor in [pkg/export/feature.go](../pkg/export/feature.go), register the flag name in `FeatureMapper`, and include it in the `FeatureStats` aggregate if it should be part of the umbrella `stats` feature. Then run `make generate-config-schema` to refresh the config JSON schema and docs.
5. Wire the probe into [stats_tracer.go](../pkg/internal/statsolly/ebpf/stats_tracer.go):
    - add a program name constant (e.g. `progObiStatsKprobeTCPCloseSrtt`) matching the C symbol;
    - add a hook-point constant (kernel function name for kprobes, `group/name` for tracepoints);
    - add an entry to the appropriate `kprobes`/`kretprobes`/`tracepoints`/`raw tracepoints` slice inside `NewStatsFetcher`, with `enabled` driven by the `features.StatsXxx()` predicate added in step 4. Disabled probes are replaced with a no-op stub before loading, preventing unused eBPF code from being loaded into the kernel.
6. In the [tracer_ringbuf.go](../pkg/internal/statsolly/stats/tracer_ringbuf.go), simply add a function that handles that metric. This function will convert the event to a `ebpf.Stat`.
7. Then, modify the `Stat` struct accordingly, by adding a data structure containing all the necessary fields. For example `TCPRtt` struct.
8. Define the metric `Name` in [pkg/export/attributes/metric.go](../pkg/export/attributes/metric.go), wrapping it in `metric(...)` and setting its `Section`, `OTEL`, `Unit` and `Type`. Never set `Prom` by hand: it is derived from the other three.
9. Register the metric in `getDefinitions` in [pkg/export/attributes/attr_defs.go](../pkg/export/attributes/attr_defs.go), wiring it to the relevant `AttrReportGroup`s (e.g. `statsAttributes`, `statsKubeAttributes`) and any ad-hoc attributes it needs.
10. If new attributes are introduced, add the matching getters to `StatGetters` in [pkg/internal/statsolly/ebpf/stat_getters.go](../pkg/internal/statsolly/ebpf/stat_getters.go).
11. Wire up the metric in the exporters. Each exporter owns one observe-method per stat type (e.g. `observeTCPRtt`, `observeTCPFailedConnections`) that translates the `ebpf.Stat` into a given observation, with its attribute set resolved through the attribute selector's `For` method:

    - `newStatsReporter` in [pkg/export/prom/prom_stats.go](../pkg/export/prom/prom_stats.go) for Prometheus
    - `newStatMetricsExporter` in [pkg/export/otel/metrics_stats.go](../pkg/export/otel/metrics_stats.go) for OTEL

12. Register the metric in the schema registry: add the metric to the `metrics:` list in [schemas/obi/groups/stats/metrics.yaml](../schemas/obi/groups/stats/metrics.yaml).

### `obi_stat_tcp_io_bytes_total` transmit scope

Transmit counts the bytes handed to TCP for sending, at `tcp_sendmsg_locked` and, before kernel 6.5, `do_tcp_sendpages`. These cover sockets in a sockmap with an `sk_msg` program, such as those context propagation tracks, which send through `tcp_bpf_sendmsg` and never reach `tcp_sendmsg`. Kernel TLS records are counted after encryption. Before 6.5 every sendpage path is counted too: `sendfile()`, splice, and in-kernel senders such as NFS, NVMe/TCP, iSCSI, Ceph and ESP-in-TCP, which often send from a kernel worker thread.

### `obi_stat_tcp_io_bytes_total` export timing

The kernel keeps a running transmit and receive total per socket in the `tcp_io_accum` map, together with the connection and the role read at the first send or receive. User space reads the map every 10 seconds and exports what each total grew since the previous read. When the kernel destroys the socket, the `tcp_destroy_sock` raw tracepoint deletes the entry and sends the final totals through the `stats_events` ring buffer, and user space exports the bytes that no read covered yet. A `tcp_disconnect` kprobe does the same for a socket that is disconnected and kept, for example with `connect(AF_UNSPEC)`: when it connects again, its bytes go to a new entry with the addresses and ports of the new connection. The bytes of a connection therefore appear at most about 10 seconds after they were sent or received, whether or not the connection is still open.

### Known limitations

#### `obi_stat_tcp_io_bytes_total` bytes that are never exported

- Bytes a socket sent or received since the last read of `tcp_io_accum` are lost when its entry is evicted. The map is an LRU of 16,384 sockets by default, scaled by `ebpf.maps_config.global_scale_factor`, and holds every open socket that sent or received data. Eviction can start before the map is full, because each CPU keeps up to 128 free entries of its own: on a 64-CPU node, from about 8,192 sockets. The least recently used entries go first, so the sockets that lose bytes are mostly idle ones.
- The same bytes are lost when the `stats_events` ring buffer is full at close. When OBI stops, user space reads the map a last time once the probes are detached, so the bytes of sockets still open are exported. Detaching can take longer than the send budget of the other stats, a quarter of `shutdown_timeout` and at most 2 seconds. The last read waits for it only as long as the read and the final flush of the exporters still fit afterwards: three quarters of `shutdown_timeout` minus two send budgets, 3.5 seconds by default and one send budget when `shutdown_timeout` is 8 seconds or less. When the probes are attached through tracefs, `shutdown_timeout` counts three times in the three quarters and the two send budgets stay the same: 18.5 seconds by default. Then it runs even if the probes are still attached, without the bytes they add after it. The probes that delete entries detach first: a socket destroyed or disconnected after the ring buffer reader stopped and before they detach loses the bytes since the previous read.
- User space records the totals of a read before it sends them. When OBI stops while the stats pipeline is blocked, a read that cannot send before the last read has to be over, one send budget after the wait for the probes, is dropped with the bytes it covered. That is 5.5 seconds after the shutdown signal by default.
- User space remembers a socket that left the map for six reads, 50 to 60 seconds, so its close event can still arrive. A close event delivered later than that is exported in full, counting again the bytes earlier reads exported.
- A send that blocked in the kernel returns the bytes it had queued when another thread disconnects the socket, for example with `connect(AF_UNSPEC)`. Those bytes are not counted: the socket has no destination port at that moment, and an entry created then would report the next connection of the socket without one.

#### `src.port` of sockets that are already closed

Moving a TCP socket to `TCP_CLOSE` releases its local port: `tcp_set_state()` calls `inet_put_port()`, which zeroes `skc_num`. This happens for every socket that was not explicitly bound to a port, accepted server sockets included, whether the application closed it or a reset did.

```text
tcp_set_state(sk, TCP_CLOSE)
  └── inet_put_port()             <-- zeroes skc_num (the source port)
  └── inet_sk_state_store()
        └── trace_inet_sock_set_state()
```

Probes that can run at or after this transition read the port with `parse_full_sock_info` in [bpf/common/sockaddr.h](../bpf/common/sockaddr.h), which falls back to `inet_sport` when `skc_num` is `0`. `inet_sport` is not cleared on close and holds the port the connection used on the wire. These probes are the `inet_sock_set_state` tracepoint (`obi_stat_tcp_failed_connections_total`), the `tcp_close` kprobe of `obi_stat_tcp_rtt_seconds`, which sees a closed socket when a reset arrived before the application called `close()`, and the `tcp_send_reset` tracepoint (`obi_stat_tcp_resets_total`), which sees a closed socket when the application aborts the connection.

`src.port` is still `0` for a connection attempt that fails before sending its SYN, for example when no ephemeral port is free. The failed-connections probe does not fall back to `inet_sport` for these attempts, because on a socket reused with `connect(AF_UNSPEC)` it still holds the port of the previous connection. `tcp_disconnect()` resets `segs_out` and the SYN increments it, so `segs_out == 0` identifies them.

#### `network.tcp.handshake.role` of connections OBI did not see open

The `inet_sock_set_state` tracepoint writes the role to the `sock_role` map when a socket reaches `ESTABLISHED`: `client` from `SYN_SENT`, `server` from `SYN_RECV`. A `tcp_destroy_sock` tracepoint deletes it. `obi_stat_tcp_rtt_seconds` reads it at close, `obi_stat_tcp_io_bytes_total` at the first send or receive of the connection, `obi_stat_tcp_retransmits_total` at each retransmission, and `obi_stat_tcp_resets_total` at each reset. A TCP Fast Open socket can read data before it is established; the tracepoint then also writes the role into its io entry, and bytes a read of the map exported before that keep `unknown`. The role is `unknown` when the socket has no entry:

- The connection was established before OBI started, for example a long-lived connection pool after an OBI restart. The handshake is over, so the role cannot be recovered.
- The entry was evicted. `sock_role` is an LRU map of 65,536 sockets by default, scaled by `ebpf.maps_config.global_scale_factor`, and shared by all these metrics.
- The reset was sent by a socket the application already closed, in reply to a segment that arrived after `close()`. Before it sends the reset, the kernel has destroyed the socket, which deletes its entry, or replaced it with a timewait socket, which never has one. Only kernel 6.10 and newer trace resets sent by timewait sockets.
- The socket left `SYN_RECV` without reaching `ESTABLISHED`, for example a TCP Fast Open server socket closed before the final ACK of the handshake, or one whose SYN also carried a FIN.

`obi_stat_tcp_successful_connections_total` takes the role from the transition itself, and `obi_stat_tcp_failed_connections_total` does the same for attempts that fail during the handshake, so neither depends on the map for those. `obi_stat_tcp_retransmits_total` reports a SYN resent in `SYN_SENT` as `client`, because the map has no entry for the socket yet.

OBI reads the role from `sock_role` only for the metrics that select `network.tcp.handshake.role`, or for every enabled role metric when `filter.stats` filters on it. Otherwise the probes skip the lookup, and the role writer is not loaded when no metric reads the role.

A simultaneous open, including a socket that connects to itself, moves from `SYN_SENT` to `SYN_RECV` before it is established, so all these metrics report it as `server`, except a SYN resent before the crossing SYN arrives, which is `client`.

#### `obi_stat_tcp_retransmits_total` scope

The metric counts the resends that `tcp_retransmit_skb` makes from the retransmit queue: data, FIN, and the SYN of a client. The retransmission timer and a tail loss probe resend one segment, but the resends that follow, in fast recovery or in loss recovery after a timeout, can carry several segments each, so the metric counts resends, not segments. On kernel 6.17 and newer the tracepoint also fires when a resend fails, for example while the original packet is still in the host queue, and these attempts are counted too. A server resends its SYN-ACK from a request socket through `tcp_rtx_synack`, which fires the `tcp_retransmit_synack` tracepoint instead, so these resends are not counted. Pure ACKs are never retransmitted.

#### `obi_stat_tcp_resets_total` scope and cause

The metric counts RST segments that the TCP stack sends (`tcp_send_reset`) or accepts (`tcp_receive_reset`) on connections past the handshake. It is enabled only from Config v2 (`capture.network.stats.features: [tcp_resets]`) and is not part of the default stats families.

- Resets seen while the socket is in `SYN_SENT`, `SYN_RECV` or `NEW_SYN_RECV` are skipped, because they make the connection attempt fail and are counted by `obi_stat_tcp_failed_connections_total`.
- Resets a `LISTEN` socket sends in reply to an unexpected ACK are skipped too, and no other metric counts them. This happens, for example, when a failover moves established clients to a host that only has the listener.
- Resets that abort an established connection with a socket error are counted by both metrics: a received reset, keepalive expiry and `tcp_abort()` also move the socket to `TCP_CLOSE` with an error, which `obi_stat_tcp_failed_connections_total` counts. Application aborts (`close()` with unread data, `SO_LINGER{0}`) leave no error and are counted only here. Do not add the two metrics together.
- Only resets the stack accepts are counted as received: resets that fail sequence validation, and resets that reach a `TIME_WAIT` socket, are dropped before `tcp_reset()`.
- Resets sent for ports with no listener are not counted on any kernel, because there is no socket to attribute them to: kernel 6.10 and newer fire `tcp_send_reset` without a socket, and older kernels do not fire it. Older kernels also do not trace resets sent by timewait sockets, which 6.10 and newer count.
- When data arrives on a closing socket whose application already shut down reading, the kernel calls `tcp_reset()` on itself and then sends a reset. A `kprobe` on `tcp_rcv_state_process()` records whether the segment carried an RST, so this abort is counted only as `transmit`. The kernel skips that kprobe while another kprobe handler, a `kprobe`, `uprobe`, `tracepoint` or `perf_event` eBPF program, or a `bpf()` map call runs on the same CPU. If it skips the segment of a real RST, and an earlier segment of that socket left a record without RST, that reset is not counted as `receive`. A `tcp_destroy_sock` raw tracepoint removes the record, so a new socket at the same address does not inherit it.
- `network.tcp.reset.cause` is inferred only for sent resets, from the code path that sends them, not from what triggered it. An active reset on a socket already moved to `TCP_CLOSE` is `application`: `close()` with unread data, `SO_LINGER{0}`, `TCP_LINGER2 < 0`, or an orphan or memory limit hit inside `close()`. An active reset with the state unchanged is `timeout`: keepalive and user timeout, orphan timers, the same orphan or memory limit hit by the retransmit timer, and `tcp_abort()` (`ss -K`, `bpf_sock_destroy`), which no timer triggers. Resets answering an incoming segment, and all received resets, carry no cause: the attribute is omitted on OTLP and the Prometheus label is empty.

##### Abort on data: alternatives considered

The `tcp_rcv_state_process()` kprobe fixes every supported kernel without state in user space, at about three probe hits per connection on each side. Two alternatives were considered:

- A `kprobe` on `tcp_reset()`. It fires only on resets and reads the RST bit from its `skb` argument, but `tcp_reset()` takes the `skb` only since kernel 5.11, so 5.8 to 5.10 would keep the false `receive`. Falling back to the `tcp_rcv_state_process()` kprobe on older kernels means two mechanisms to maintain and test.
- Pairing the two tracepoints in user space. The abort is the only case where `tcp_send_reset` answers a segment on the same socket right after `tcp_receive_reset`, so a pipeline node could hold received resets of closing sockets and drop the ones followed by that reset. It adds no kernel hook and works from 5.8, but it delays those received resets by a hold window and adds a stateful node with a timer to the stats pipeline.

#### CIDR attributes on stat metrics

With `stats.cidrs` configured, every stat metric carries `src.cidr` and `dst.cidr`: the name of the narrowest configured CIDR that contains each address. The configuration only names ranges; dropping traffic is the job of `filter.stats`.

- The attributes name the IP range of a peer, not the path the bytes took. Whether traffic labeled as an external range went through a NAT gateway depends on the route tables, which OBI does not read. Ranges with a different route, such as VPC endpoints, need their own entries.
- The peer is the address the socket is connected to. Traffic sent through a forward proxy, an egress gateway or a sidecar is classified by the address of that proxy.
- An address that matches no entry gets an empty value. Add `0.0.0.0/0` and `::/0` entries for a complete split.

#### GeoIP attributes on stat metrics

With a stats GeoIP database configured (`stats.geo_ip` in Config v1, `capture.network.stats.enrichment.geo_ip` in Config v2), every stat metric carries `src.country`, `dst.country`, `src.asn` and `dst.asn`, looked up the same way as for network flows. Addresses the database does not know, such as private ranges, get empty values.

#### Kubernetes source of hostNetwork pods in `obi_stat_tcp_io_bytes_total`

The Kubernetes decorator finds the object of each side by IP. A pod with `hostNetwork: true` has the IP of its node, so by IP alone its traffic is labeled as the Node. For `obi_stat_tcp_io_bytes_total`, the first send or receive of a socket records the cgroup id and the pid of the current task, the pid as OBI's `/proc` numbers it ([bpf/pid/pid_ns.h](../bpf/pid/pid_ns.h)). User space maps them to a container with `/proc/<pid>/cgroup`, unless `/proc/<pid>/stat` shows a process started after that first send or receive, which only reused the pid. The start time counts the time the host spent suspended and the socket's timestamp doesn't, so user space adds the current difference between the two clocks. A suspend after the socket's first send or receive makes the socket look later than it is: a process that took its pid before that suspend ended could pass the check, and on cgroup v2 hosts its pod is then kept for every socket of that cgroup. It caches the container by cgroup id on cgroup v2 hosts, where a cgroup id is never reused, and by pid for one minute on v1 and hybrid hosts, and takes the pod from the informer. When the IP gives a Node and the process is in a pod with `hostNetwork: true`, that pod is the source ([pkg/internal/pipe/transform/k8s/process.go](../pkg/internal/pipe/transform/k8s/process.go)). The same holds when the IP matches nothing: a hostNetwork pod's socket can have an address no object has, such as a CNI gateway address the kernel picks towards a pod on the same node, a loopback address (kube-apiserver to etcd on `127.0.0.1`) or a link-local one (node-local DNS). With `drop_external`, those items are now exported. Any other source IP that matches nothing, such as the loopback address of a pod without `hostNetwork`, stays unlabeled as before. In these cases the source keeps what its IP gives, as before: the Node, or no labels for an address no object has:

- Other metrics: the other `obi.stat.tcp.*` metrics and the network flow metrics record no process, so they still label hostNetwork traffic as the Node.
- The remote side: the process is the one that owns the local socket, so a hostNetwork pod on the other end of a connection (`k8s.dst.*`) is still its node.
- Short-lived processes: the process has to exist when user space first sees the socket, unless another process of its container was resolved before. On cgroup v1 and hybrid hosts processes of different containers can share a cgroup id, so the cache is by pid, and each item checks that the process still has it: once the process is gone, later bytes of its socket are labeled as the Node.
- Processes that change cgroup: on cgroup v2 hosts the container comes from the process's `/proc/<pid>/cgroup` when user space first sees the socket. A process that did its first send or receive in one cgroup and moved to another before that gives the second cgroup's container, kept for every socket of the first cgroup. Container runtimes place a process in its cgroup before it runs, so this needs a manual move.
- External `k8s-cache`: the pod's `hostNetwork` flag comes from the informer, so with a `k8s-cache` from an earlier release the source stays the Node.
- Processes OBI cannot see: OBI resolves the pid in its own `/proc`. With `hostPID` it sees every process on the node; without it, or as a sidecar, only the processes in its pid namespace and below, and a socket of any other process records pid `0`. When OBI can't read `/proc/1/ns/pid`, the BPF programs may record host pids that its `/proc` numbers as other processes, so no process is looked up.

The first send or receive can also run in kernel context, for example a receive from `tcp_read_sock()` in a kernel worker (sunrpc, iSCSI) or in softirq. The task recorded then is not the owner of the socket: a kernel thread, whose source stays the Node, or the task the softirq interrupted, which labels the socket with its pod when that is a hostNetwork pod. A sockmap redirect is similar: an `sk_msg` redirect sends on the target socket in the sender's syscall and records the sender, and an `sk_skb` redirect sends from a kernel worker.

### Performance considerations

Some stat metrics attach to kernel functions that are called very frequently (e.g. `tcp_sendmsg_locked`, `tcp_cleanup_rbuf` for TCP IO). These probes add a small overhead on every call, so the aggregate cost is proportional to the rate of TCP sends/receives on the node. Consider:

- If you need RTT, failed connections, or retransmits **without** TCP IO overhead, enable those individually (`stats_tcp_rtt`, `stats_tcp_failed_connections`, `stats_tcp_successful_connections`, `stats_tcp_retransmits`) instead of using the `stats` aggregate feature — `stats` includes `stats_tcp_io`, which fires on every `tcp_sendmsg_locked` (and `do_tcp_sendpages` before kernel 6.5) and `tcp_cleanup_rbuf` call.
- `tcp_resets` attaches a `kprobe` to `tcp_rcv_state_process()`, which runs for every segment of a socket that is not `ESTABLISHED`: about three per connection on each side, during the handshake and the close. It writes its map only for segments that carry an RST, a FIN or data on a closing socket, and a `tcp_destroy_sock` raw tracepoint deletes the entry once per socket.
- `stats_tcp_io` reads the whole `tcp_io_accum` map every 10 seconds, in batches of 1,024 entries: about 16 `bpf()` calls for a full map of 16,384 sockets. Kernels without batch lookup on this map type read one entry at a time, with two calls per entry: about 32,000 calls every 10 seconds for a full map. A read whose batch lookup fails for another reason is done again the same way. The stats ring buffer is still parsed while the map is read. User space keeps the last exported total per socket and direction, and a socket that left the map for six reads: under heavy eviction churn up to 6 × 2 × 16,384 entries, about 10 to 20 MB. Its ring buffer events come only from closing sockets, one per direction.
- The `stats_events` ring buffer and the per-metric eBPF maps (e.g. `tcp_io_accum`) have default size limits; on nodes with a very large number of concurrent connections these can be resized via the `ebpf.*` configuration knobs if events start being dropped.

### Final notes

We decided to create a component separate from **AppO11y** and **NetO11y**, focusing only on **statistical metrics** calculated for all applications running on the node. This is because statistical metrics are important if correlated to all applications, and also because some hook points can cause unreliable PID calculations and lead to false positives.

The user can then filter the metrics in userspace using appropriate filters or even the collector.

## GPU device metrics

The GPU device metrics do not come from eBPF: a helper process reads the
NVIDIA GPUs through NVML, and OBI reads the AMD and Intel GPUs from sysfs.
[gpu-monitoring.md](gpu-monitoring.md#device-metrics) describes how. To add
one:

1. Define its `Name` in `pkg/export/attributes/metric.go`, add it to the table
   in `addGPUDefinitions` in `attr_defs.go`, and to `gpuolly.Metrics`. Both
   exporters report every metric in that list.
2. For NVIDIA, write its value in `sampleDevice` or `processes` in
   `pkg/internal/nvml/helper/collector.go`, in the unit of the metric. Add any
   NVML function it needs to the `library` struct in `library.go`.
3. For AMD and Intel, add its value in the `Sample` method of the device in
   `pkg/internal/gpuolly/sysfs/`, in the unit of the metric.
4. Declare it in `schemas/obi/groups/gpu/`.

## General notes

Span Metrics, Service Graph Metrics and the info metrics carry no `Section`, because user-provided attribute selection is disabled for them: they are very specific metrics with an opinionated format. They are still declared once — span metrics in [metric_spanmetrics.go](../pkg/export/attributes/metric_spanmetrics.go), service graph in [metric_service_graph.go](../pkg/export/attributes/metric_service_graph.go), the `target.info` family in [metric_internal.go](../pkg/export/attributes/metric_internal.go) — so that both exporters read the same definition — the `OTEL` exporter takes `.OTEL` and `.Unit`, the `Prometheus` exporter takes the `.Prom` name derived from them. Do not add a new metric of this kind as a literal in either exporter.

Resource attributes exported through Prometheus `target_info` / `traces_target_info` (named `target.info` / `traces.target.info` on the OTLP path) and the corresponding OTLP resources can be filtered with `attributes.select.resource`. By default, detected resource attributes are preserved. For example:

```yaml
attributes:
  select:
    resource:
      exclude:
        - cloud.account.id
        - cloud.resource_id
        - host.image.id
        - host.type
        - k8s.pod.name
```

To turn off the info metrics themselves, set the Config v2 option `capture.metrics.target_info.enabled: false`. The OTLP resources and the labels of other metrics, including runtime metrics, do not change. This is meant for pipelines that build `target_info` from the OTLP resource; keep the default when Prometheus scrapes OBI directly, because the info metrics are then the only series carrying the resource attributes.

**Note**: a metric is defined using the `Name` type, which carries the metric's `Section`, its `OTEL` name, `Unit` and instrument `Type`, plus the `Prom` name derived from those. Subsequently, that metric can be a counter, gauge, or other type.
