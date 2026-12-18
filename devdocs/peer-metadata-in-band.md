# In-band peer metadata

Status: in progress. Plain HTTP messages are implemented in
`pkg/metadata/peer/inband.go` and `pkg/metadata/peer/inband_sender.go`. The
next step is to [answer messages in eBPF](#planned-redesign-answer-messages-in-ebpf),
which also covers HTTPS.

[Peer metadata](peer-metadata.md) needs the client agent to reach the server
agent on the metadata port (`8998`), or both agents to reach the central
metadata service. When only the application port is reachable, for example
because a firewall only opens service ports, the server agent cannot name its
callers and service graph edges show the caller host instead of the caller
service.

In-band peer metadata lets the client agent send a recognizable request to the
server application itself. The server agent captures that request with its
existing HTTP instrumentation and learns the caller's identity.

## Scope

- Only the caller's `service.name` and `service.namespace` are exchanged. They
  fill `client` and `client_service_namespace` in service graph metrics, and the
  peer name on server spans.
- One direction only: the server agent learns about the client. The client
  agent learns nothing about the server.
- HTTP/1.1 and HTTPS only.
- Trusted environments only, such as private networks of non-Kubernetes hosts
  running a few services. Messages are not authenticated.
- Opt-in and disabled by default.

## Example

Host A runs `Client_A` and agent A. Host B runs `Service_B` and agent B.

1. Agent A sees an HTTP or HTTPS client span from `Client_A` to `10.0.0.2:8443`.
2. Agent A sends its own request to `10.0.0.2:8443`:

   ```
   GET /obi-exchange/v1/client-a/shop HTTP/1.1
   Host: 10.0.0.2:8443
   User-Agent: obi-peer-metadata/<version>
   Connection: close
   ```

3. `Service_B` most likely answers `404`. Agent A ignores the response.
4. Agent B captures the request as a server span of `Service_B`. It records that
   `client-a` in namespace `shop` recently called its local `8443` port from the
   source IP it observed. It then drops the span so it is not exported.
5. Later server spans of `Service_B` from the same source IP to the same port
   name `client-a` / `shop` as the caller.

## Sender (agent A)

- Candidates are HTTP client spans whose destination is not local and is within
  `peer_cidrs`, using the same eligibility as the existing exchange. Agent A keeps
  one entry per (caller service, destination endpoint), bounded by
  `max_caller_entries`.
- Agent A sends one message per entry every `in_band.interval`. The interval must
  stay below agent B's `caller_ttl`, so the observation is refreshed before it
  expires while traffic continues. Entries expire like caller observations.
- Each message is a new connection from a plain Go HTTP client: `GET`, no body,
  HTTP/1.1 only, `Connection: close`, with `request_timeout` and `max_concurrent`
  applied. Agent A doesn't reuse or rewrite `Client_A`'s connection.
- Messages ignore proxy environment variables, so they follow the network path of
  the caller, and don't follow redirects.
- For HTTPS, agent A skips certificate verification, since it only sends public
  identity data and doesn't trust the answer. `Host` and SNI use the destination
  address. This is enough for directly reachable hosts. It isn't enough for
  name-based virtual hosts.
- Agent A must know whether to use TLS. The eBPF HTTP event has an `ssl` flag
  (`bpf/common/http_info.h`) that isn't exposed on `request.Span` yet.
  Alternatively, try TLS first and retry in plaintext when the handshake fails.
  Until HTTPS is implemented, agent A sends plain HTTP messages to every HTTP
  destination, so messages to HTTPS servers fail.

### Message format

```
/obi-exchange/v1/<service.name>[/<service.namespace>]
```

Segments may only contain URL unreserved characters (`A-Z`, `a-z`, `0-9`, `-`,
`.`, `_`, `~`), so they are never percent-encoded. Go servers report the decoded
path and other servers the raw one, so an encoded identity would be read
differently depending on the server. The namespace segment is omitted when it is
empty. The whole path must fit the server-side capture limits:

- Go servers capture up to `k_path_max_len` (100) bytes of path
  (`bpf/common/common.h`), leaving about 80 bytes for name and namespace.
- Other servers parse the path from the first `FULL_BUF_SIZE` (256) bytes of the
  request (`bpf/common/http_info.h`).

Agent A skips services with other characters or whose path doesn't fit, and logs
this at debug level once per caller and destination while calls continue. A host with several services sends one message per service and
destination.

## Receiver (agent B)

- In `Agent.Decorate`, an HTTP server span whose path starts with
  `/obi-exchange/v1/` is a message. Agent B parses it and records the service
  under (span peer IP, local endpoint), with a lifetime of `caller_ttl`. It then
  marks the span with `SetIgnoreMetrics` and `SetIgnoreTraces`. Malformed
  messages, and messages from local addresses or from outside `peer_cidrs`, are
  dropped the same way without recording anything. With in-band messages
  disabled, the request is handled as an ordinary request.
- Agent B keys on the source IP and local port it observes, not on values sent
  by agent A. A source NAT applies the same translation to the message and to
  `Client_A`'s requests, so the key matches what later server spans report.
- For other server spans, `resolveCaller` keeps the current order: a snapshot from
  the peer or central exchange wins. Without a snapshot, the in-band observations
  for (peer IP, local endpoint) are used with the same uniqueness rule as
  `uniqueCaller`. One service names the caller. Zero or several services leave the
  span unchanged. No hostname fallback is available.
- Observations are bounded by `max_caller_entries` and expire with the existing
  caller expiry loop.

## Configuration

Config v2 only, under `extensions.obi.enrich.enrichers.peer_metadata`:

```yaml
peer_metadata:
  enabled: true
  in_band:
    enabled: true
    interval: 30s
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `in_band.enabled` | `false` | Send and accept in-band messages. |
| `in_band.interval` | `30s` | Resend interval per caller service and destination; must be lower than `caller_ttl`. |

In-band messages work in both `peer` and `central` modes. Agents on both sides
must enable it.

## Testing

Unit tests are in `pkg/metadata/peer/inband_test.go`. The integration suite
`TestSuite_PeerMetadataInBand` (`internal/test/integration/peer_metadata_in_band_test.go`)
simulates two nodes with Docker Compose. Each node shares a network and PID
namespace between a service, a client calling the other node's service, and an
agent. Both agents bind the metadata port to loopback, so caller identities only
travel in-band. The agents can't reach the Docker API and have peer name
resolution disabled, so no caller name can come from container metadata or
Docker's DNS. Both agents send traces to Jaeger and push metrics over OTLP to
one collector that Prometheus scrapes. The suite checks the caller on server
spans; in Prometheus, it checks the service graph edge with both service names
and namespaces, that no other caller of that server is named, and that messages
are not exported.

Both agents share one kernel: kprobes fire for every process, and each agent
drops the other node's events in its PID namespace filter. The bridge network
has no NAT, so the suite doesn't cover NAT between nodes or different kernels;
those need separate VMs.

## Service graph effect

Agent B always counts `traces_service_graph_request_total` from server spans.
With in-band metadata, that edge becomes `Client_A` → `Service_B` instead of
host A → `Service_B`.

Agent A doesn't learn that `Service_B` is instrumented, so it never suppresses
its own client count. When agent A resolved a DNS name for host B, it still
counts a `virtual_node` edge from `Client_A` to that name. Those requests then
appear twice from `Client_A`: once towards `Service_B` and once towards the
virtual node. Without in-band metadata the same requests are already counted
twice, but on edges with different clients.

## Restrictions

- Initially, HTTP/1.1 and HTTPS only. We will add more protocols later.
- Caller names and namespaces with characters other than URL unreserved ones are
  not sent.
- Messages are not authenticated. Any host that can reach the service can set
  caller names, so use it only in trusted environments.
- Servers that require client certificates, including strict mTLS service
  meshes, reject the connection before any request is captured.
- Behind a load balancer, each message reaches one backend. Other backends learn
  the caller only when later messages land on them.
- Behind an L7 proxy, many callers share the proxy's source IP. Their messages
  make the caller ambiguous, so spans keep their current peer name.
- `Service_B` must be selected for instrumentation by agent B, and its server
  spans must carry the request path.
- Name-based virtual hosts may route the message to a different application,
  since `Host` and SNI use the destination address.

## Planned redesign: answer messages in eBPF

Status: agreed as the next step, not started. It replaces the HTTPS milestone.

Agent B intercepts the message in eBPF before the application reads it, passes
the message to user space, and answers the sender itself. The message never
reaches the application.

- **No noise.** The application never sees the message, so there are no `404`
  responses, access log entries, or spans from other instrumentation.
- **Any port and protocol.** Agent B answers before the application parses
  anything, so agent A can always send plain HTTP: to HTTP, HTTPS, or gRPC
  ports alike. Agent A needs no client for each protocol and no TLS or client
  certificates. It only needs the port to be reachable.
- **Reply channel.** Agent B's answer carries its own metadata, so agent A can
  name the server too. That fixes the client-side edge, which currently shows
  `outgoing` as a `virtual_node`.
- **Message format.**
  - A clearly recognizable marker in the URL, so eBPF can match it cheaply.
  - `OPTIONS` (or `HEAD`) instead of `GET`, because most servers don't log
    those methods.
  - A self-explanatory body for whoever finds the message, for example: "If you
    intercepted this, this is OBI on `<host>` trying to exchange metadata with
    your local OBI. Disable it with `peer_metadata.in_band.enabled: false`. Read
    more at `<link>`."
- **No agent B.** The message reaches the application. A plain HTTP request
  should get a clean rejection: an HTTP error, or a closed TLS handshake.
  Avoid malformed payloads that could crash a server. When no answer comes back,
  agent A must back off so it doesn't keep sending to that destination.
- **Fallback order.** Messages are a last resort:
  1. The peer exchange on `8998`.
  2. Identity in headers that OBI adds to the client's real requests.
  3. In-band messages.

Questions to investigate:

- Which hook can drop a TCP payload before the application reads it and answer
  on the same connection, within the minimum supported kernel. A Linux Plumbers
  talk shows a server answered entirely from eBPF; it is linked in the
  discussion.
- How agent B writes the answer: from eBPF or from user space on the
  application's connection.
- How the sender detects that no agent answered, and the backoff policy.

Several open issues below change if this works: noise, client certificates, the
reply channel, and more protocols.

## Open issues

- **Noise on the target service.** Messages appear as `404` responses in the
  target's access logs and in other instrumentation, can trigger WAF, IDS, or
  rate limits, and can reach catch-all handlers. Without agent B they are pure
  noise. Options: send only after the peer or central exchange failed for that
  host, cap the rate per destination, and document the `User-Agent` so operators
  can filter it.
- **Authentication.** A shared token can't be sent, because it would end up in
  application logs. An HMAC over (name, namespace, timestamp) with a shared
  secret would make messages verifiable without revealing the secret, but it
  costs path bytes.
- **Client certificates.** Agent A could present the caller's own credentials
  to servers that require client certificates. Options:
  - Per-service certificate and key paths in the agent configuration. Agent A
    runs as root and can read the caller's files, but it then holds the
    workload's private key and acts with its identity. Server authorization
    rules for that identity also apply to the message.
  - In service meshes, send the message from the caller's network namespace, so
    the caller's sidecar adds mTLS with the caller's identity. Agent A never sees
    a key.
  - Carry the identity in the caller's real requests (see
    [context propagation](#possible-later-combinations)). No new connection is
    needed, so client certificates don't matter. This only works where OBI
    already writes into outgoing requests before encryption.

  Extracting keys from process memory or through the TLS uprobes OBI already
  attaches is technically possible, but it would make OBI a credential
  extraction tool, so it is out of scope.
- **Response as a reply channel.** The body or headers of the error response
  could carry agent B's metadata back to agent A. That would let agent A name the
  server and suppress its own client count, which would remove the duplicate edge
  described above. Service B writes that response, so agent B would have to
  modify it on the way out. For HTTPS that means changing data before encryption,
  for example from TLS write uprobes. This needs a feasibility study.
- **Several callers on one host.** When two services on host A call the same
  endpoint, agent B can't tell their connections apart: both come from the same
  IP and from ephemeral ports. The caller's listening port doesn't help, because
  connections don't leave from it. Messages could list the source ports of the
  caller's recent connections (`PeerPort` on client spans). However, source NAT
  rewrites those ports, the message usually arrives after short connections end,
  and agent B would need state for each connection.
- **Caller listeners.** If the caller also listens on a port, the message could
  include it. Agent B could then name `Client_A` in its own client spans towards
  that port, the other direction of the graph.
- **More protocols.** HTTP/2 and gRPC (for example an `Unimplemented` call to a
  reserved method), and protocol-specific messages for others.
- **Virtual hosts.** Use the `Host` header or SNI observed on `Client_A`'s
  request when available.

## Possible later combinations

- **With the central metadata service.** Instead of names, the message carries
  only agent A's `host.id`. Agent B then looks up agent A's full snapshot in the
  central service. The source IP that agent B observes tells it which address
  that host is using, even behind NAT. The central service can't learn that
  address today, because hosts only publish their own local addresses. This
  needs a central lookup by `host.id`.
- **With context propagation.** Where OBI already adds `traceparent` to
  `Client_A`'s real requests, it could also add the caller identity in
  `tracestate`. Every request would then carry its own caller, and the identity
  would survive L7 proxies, without separate messages. Separate messages remain
  useful where OBI can't modify the outgoing request.

## Compatibility

New opt-in configuration fields, disabled by default; no change when disabled.
When enabled, existing attributes (`client`, `client_service_namespace`, the
server span peer name) get more precise values, and no attributes or metrics are
renamed or removed. Expected release level: minor.
