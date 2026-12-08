# Peer metadata

Peer metadata exchanges service identities between OBI agents on directly
routable hosts. It is disabled by default and bypassed when
Kubernetes enrichment is enabled. Run one agent per host and use the same
metadata port, authentication, and TLS settings across peers.

Enable it in a standalone Config v2 document:

```yaml
extensions:
  obi:
    version: "2.0"
    enrich:
      enrichers:
        peer_metadata:
          enabled: true
          caller_ttl: 60s
          peer_cidrs: ["10.0.0.0/8"]
          token: ${env:OBI_PEER_METADATA_TOKEN}
          tls:
            enabled: true
            cert_file: /etc/obi/peer/cert.pem
            key_file: /etc/obi/peer/key.pem
            ca_file: /etc/obi/peer/ca.pem
```

This is a configuration fragment, retain the capture rules and exporters from your existing
configuration. Omit `peer_cidrs` to use automatic private blocks. Reference
environment variables explicitly using `${env:VARIABLE}` in the corresponding
setting. The bearer token is optional. Peer metadata settings are omitted when
OBI logs its runtime configuration.

To exchange metadata through the [central metadata service](#central-metadata-service)
instead of directly between agents, set `mode: central` and the service address:

```yaml
peer_metadata:
  enabled: true
  mode: central
  central:
    address: metadata-service.example.com:8999
  token: ${env:OBI_PEER_METADATA_TOKEN}
  tls:
    enabled: true
    ca_file: /etc/obi/peer/ca.pem
```

## Resolution

Each agent inventories all selected, instrumented services, including services
with no recent requests. It polls live processes for TCP listening sockets and
removes terminated or reused process IDs. Inventory refreshes at startup, after
process events, and periodically using `refresh_interval`. Event bursts are
coalesced. Listeners opened later are discovered by periodic refreshes. UDP
listener attribution is not supported.

For a client span, the destination IP and listening port identify the remote
service. Multiple processes sharing the same service name and namespace count
as one service. Zero or multiple matching service identities use the remote
hostname. For IPv4 destinations, IPv4 listeners take precedence. If none match,
`::` listeners are tried as possible dual-stack sockets. The inventory does not
distinguish IPv6-only sockets.

For a server span, the remote agent supplies services recently observed calling
that server's destination IP and port. One service identity supplies its name
and namespace. Zero or multiple identities use the caller host's hostname with
an empty service namespace. Observations expire after `caller_ttl`. No ephemeral
ports or per-connection identities are stored. This deliberately permits
occasional incorrect attribution when observations or inventories are stale.

Enrichment runs after name resolution and before filtering and export. Known
peer service identities and hostname fallbacks replace the corresponding
resolved peer name. A cached hostname does not prevent later service resolution.
Cold or expired caches keep the existing DNS or unresolved name and schedule a
background request.

For a resolved service that exports graph metrics, the client agent leaves the
request-total increment to the server agent only after that agent acknowledges
cached caller observations matching the client service and destination. Until
then, including when metadata exchange works in only one direction, the client
keeps its request count. Participation also requires the server's protocol metrics
selection to include the request's protocol. Disabling HTTP metrics while keeping
HTTP traces enabled therefore retains the client count and trace enrichment.
For eligible protocols, both agents report their own latency histograms.
Participation respects per-service export settings and dynamic app-metrics PID
selection. When only the hostname can be resolved and the protocol is eligible,
the client request total remains suppressed conservatively until a listener
matches. A matched service with graph metrics disabled retains normal client
counting. Failed connection attempts are excluded from this suppression. Selection
changes take effect as inventories and peer caches refresh.

## Network and lifecycle

An empty `peer_cidrs` list enables automatic eligibility. For each active local
private address, the agent allows its entire private block: `10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16`, or `fc00::/7`. Explicit CIDRs replace automatic
eligibility. The same CIDRs restrict incoming requests using the TCP source IP;
requests outside them fail with `PERMISSION_DENIED`. Only peers seen in spans
are queried. Loopback and local addresses resolve from the local inventory
without a network request.
Link-local, multicast, and unspecified remote addresses are excluded.

Only active peers refresh. Requests are coalesced per peer, use jitter, and back
off on failure. Responsive peers take refresh priority. When both refreshes and
probes are due, one discovery or failed-peer probe is scheduled after at most
`max_concurrent` prioritized refreshes. Each group keeps fetch-deadline order, so
silent peers cannot monopolize refreshes and new peers still make progress.
Each peer keeps one connection, which is reused across refreshes and closed when
the peer leaves the cache. Remote failures leave telemetry running. Local bind
errors or invalid TLS files abort pipeline startup. Cancellation closes the
listener, connections, and background workers.

A configured bearer `token` requires TLS; configurations with a token and without
TLS fail validation. Peer certificates are verified before the token is sent.
Configure a CA trusted to issue certificates to peer agents, with certificate IP
SANs or a common `server_name`. Without a token, plaintext connections are
allowed and permitted source IPs can read inventory without authentication. CIDRs
restrict incoming requests and outgoing queries; they do not authenticate peers.
This protocol assumes trusted peers and does not account for NAT, proxies, or load
balancers. Local diagnostics, such as querying the agent with `grpcurl`, require
an explicit loopback CIDR when it is outside the permitted ranges.

## Settings

All settings are under `extensions.obi.enrich.enrichers.peer_metadata`.

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Enable serving and querying peer metadata. |
| `mode` | `peer` | `peer` exchanges metadata directly between agents; `central` uses the metadata service. |
| `central.address` | `""` | Metadata service `host:port`; required in central mode. |
| `listen_address` | `""` | Bind IP; empty binds all local interfaces. Peer mode only. |
| `port` | `8998` | Shared metadata port. Peer mode only. |
| `peer_cidrs` | `[]` | Allowed incoming and outgoing peer networks; empty selects private blocks. |
| `refresh_interval` | `10s` | Peer and listener inventory refresh interval. |
| `caller_ttl` | `60s` | Observation retention. |
| `cache_ttl` | `60s` | Remote metadata expiry and peer inactivity retention. |
| `request_timeout` | `2s` | Request, connection, and TLS handshake timeout. |
| `max_peers` | `1024` | Maximum cached hosts. |
| `max_concurrent` | `8` | Maximum concurrent outgoing metadata requests. |
| `max_caller_entries` | `16384` | Maximum service-to-destination observations. |
| `max_response_bytes` | `1048576` | Encoded response limit in both directions. |
| `max_cache_bytes` | `67108864` | Cached encoded response byte budget. |
| `token` | `""` | Shared bearer token; requires TLS and supports declarative substitution. |
| `tls.enabled` | `false` | Serve and query over TLS. |
| `tls.cert_file` | `""` | Server certificate PEM file; required with TLS in peer mode. |
| `tls.key_file` | `""` | Server private key PEM file; required with TLS in peer mode. |
| `tls.ca_file` | `""` | Peer or metadata service CA PEM file; empty uses system roots. |
| `tls.server_name` | `""` | Override the certificate name verified for peers. |

Durations must be at least 1ms and size limits must be positive.
`max_cache_bytes` must be at least `max_response_bytes`. When local caller
observations overflow, caller attribution falls back to hostnames until the
potentially missing observations expire. Responses over the configured size
limit fail instead of returning a partial inventory.

## Protocol

Agents serve the `PeerMetadataService` gRPC API in
[`proto/metadata.proto`](../proto/metadata.proto). `GetSnapshot` takes no
parameters and returns the agent's `hostname`, all instrumented `services`
(including services without listeners), TCP `listeners`, and recent `callers`.
Services contain `name`, `namespace`, and a `service_graph` flag indicating
per-service graph participation; listeners contain an `endpoint` with `ip` and
`port`, plus `service`. Versions before the gRPC protocol served JSON over HTTP
and cannot exchange metadata with newer agents.

`metric_protocols` carries the agent-wide unsigned 64-bit
[`InstrumentationSelection`](../pkg/export/instrumentations/instr_options.go)
mask. Config v1 advertises all legacy protocols and includes ISO 8583 when an
enabled OTLP or Prometheus metrics exporter explicitly selects it. Config v2
advertises its configured protocol metrics mask. A zero mask disables all mapped
protocols.
Agents without a metrics exporter omit this eligibility, retaining client-side
request counts even for hostname fallbacks. Missing eligibility on older peers
also retains client-side request counts.

Caller observations are limited to the TCP source IP of the requester. On
multihomed hosts, observations for other local IPs are not returned by that
connection.

Each caller record has a `destination` and a list of services with
`remaining_ms`. Optional `known_callers` records acknowledge the requester's
observations already cached by the responding agent. They expire with those
observations or the cache, whichever comes first. They are omitted when the
cached caller set is globally ambiguous. Older peers without acknowledgements
retain client-side request counts for matched services.

Lifetimes are relative to the snapshot, avoiding a requirement
for synchronized host clocks. Receivers subtract time since the request began
and cap remote lifetimes to their own `caller_ttl`. `caller_ambiguity_ms` marks
observation overflow conservatively.

## Central metadata service

The `metadata-service` binary (`cmd/metadata-service`) is an alternative to the
direct agent-to-agent exchange. Agents in `central` mode do not serve metadata
or open the metadata port: they only connect to the service as clients.

Each agent publishes its snapshot at startup and then every `refresh_interval`,
together with its local addresses within `peer_cidrs`, excluding loopback.
The service expires hosts after its `host_ttl`, so keep `refresh_interval` well
below it. An agent without such addresses logs a warning and does not publish,
so other agents cannot resolve it, but it still looks up other hosts.

Agents look up hosts as they appear in spans, with the same caching, refresh and
backoff as direct exchange. Hosts that have not published are retried with the
failure backoff. Publishing requires the `host.id` of the agent, which OBI
detects or takes from the `host.id` resource attribute; startup fails in central
mode without it. `max_response_bytes` limits both published and looked up
snapshots, so it must not exceed the service's `max_message_bytes`. TLS only
needs `ca_file` and `server_name`, since agents do not serve metadata.

The service implements the `MetadataService` gRPC API in
[`proto/metadata.proto`](../proto/metadata.proto). Regenerate its Go code with
`make protoc-gen`.

- `Publish` stores the snapshot of the publishing host, together with the
  addresses other agents use to reach it. Each publish replaces the previous
  snapshot with the same `host_id`, the agent's unique host identifier (the
  `host.id` it reports in its telemetry). Hosts are not keyed by hostname, since
  distinct hosts may share one. When two hosts publish the same address, the
  latest one to publish owns it. Hosts that stop publishing expire after
  `host_ttl`.
- `Lookup` returns the snapshot published for an address, or no snapshot when the
  address is unknown. Caller observations are limited to destinations in the
  requester's addresses, and lifetimes are aged from the publish time. Agents only
  look up hosts seen in their spans.
- `known_callers` acknowledge the requester's observations that the looked up
  host received in its own lookups of the requester, aged from those lookups. The
  service derives them from lookups, so it cannot see when the looked up host
  evicts the requester from its cache. Keep the agents' `caller_ttl` at or below
  their `cache_ttl`, as the defaults do, so acknowledgements expire no later than
  the cached observations.

Published addresses must fall within `peer_cidrs`, or within the private blocks
when it is empty. A bearer `token` requires TLS. Like the peer-to-peer protocol,
the service assumes trusted agents: it does not verify that a host owns the
addresses it publishes.

Configure the service with a YAML file passed through `-config` or
`OTEL_EBPF_METADATA_SERVICE_CONFIG_PATH`. Environment variables override the file.

| Setting | Environment variable | Default |
| --- | --- | --- |
| `log_level` | `OTEL_EBPF_METADATA_SERVICE_LOG_LEVEL` | `info` |
| `listen_address` | `OTEL_EBPF_METADATA_SERVICE_LISTEN_ADDRESS` | `""` (all interfaces) |
| `port` | `OTEL_EBPF_METADATA_SERVICE_PORT` | `8999` |
| `peer_cidrs` | `OTEL_EBPF_METADATA_SERVICE_PEER_CIDRS` | `[]` |
| `host_ttl` | `OTEL_EBPF_METADATA_SERVICE_HOST_TTL` | `60s` |
| `caller_ttl` | `OTEL_EBPF_METADATA_SERVICE_CALLER_TTL` | `60s` |
| `max_hosts` | `OTEL_EBPF_METADATA_SERVICE_MAX_HOSTS` | `4096` |
| `max_message_bytes` | `OTEL_EBPF_METADATA_SERVICE_MAX_MESSAGE_BYTES` | `1048576` |
| `token` | `OTEL_EBPF_METADATA_SERVICE_TOKEN` | `""` |
| `tls` | — | Same fields as the agent `tls` settings; only the server certificate is used. |
