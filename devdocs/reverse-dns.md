# eBPF reverse DNS

How the `ebpf` reverse DNS mode names the endpoints of network flows and stat metrics, and where it
cannot.

## Design

The mode is set with `network.reverse_dns.type` and `stats.reverse_dns.type` in Config v1, or
`extensions.obi.capture.network.capture.enrichment.reverse_dns.mode` and
`extensions.obi.capture.network.stats.enrichment.reverse_dns.mode` in Config v2. Each pipeline picks
its mode independently; in Config v1 the `OTEL_EBPF_REVERSE_DNS_TYPE` environment variable sets
both. When both use `ebpf`, they share one eBPF program and one name store per OBI run.

At start, OBI attaches the `cgroup_skb/ingress` program in `bpf/rdns/rdns_cgroup_skb.c` to the root
of the cgroup v2 hierarchy, the same one its `BPF_SOCK_OPS` program uses (see
[context propagation](context-propagation.md)). The program runs for every packet a socket below
that cgroup receives. It passes UDP answers from port 53 to user space, with the cgroup of the
receiving socket and the address it was received on. To avoid waking user space for every answer,
it reads them in batches, at most 100 ms after they arrive. User space stores the A and AAAA records
of each answer twice: once for that cgroup and once for that address. If the attach fails, OBI exits
with an error, which also stops the features that do not use reverse DNS.

An endpoint is named as the other endpoint of the flow or connection resolved it:

- The destination is looked up in the cgroup of the process that owns the local socket first, when
  the tracer knows it, and then for the source address. Only the `obi.stat.tcp.io` metric carries a cgroup; flows and
  the other stats use the address.
- The source is looked up for the destination address.

So two clients that resolved different names to one address, such as two virtual hosts behind one
load balancer, keep their own names.

When the node translates the addresses of a flow, for example when it masquerades a pod's traffic,
the copy of the flow captured on the node interface reports the node address, while the pod received
the answer on its own address. The network pipeline then reads the node's conntrack table and looks
the names up for the real ends of the connection. It is the same read that
`capture.network.capture.flow_lifecycle.deduplication.follow_nat` uses, so enabling both does not
read the table twice.

## Application spans

The `rdns` source of the name resolver (`name_resolver.sources`) uses the same store, whatever the
mode of the network and stats pipelines. DNS spans add their answers for the cgroup of the process
that queried and the address it queried from. The endpoints of a span are named in the same way as
flows: the remote endpoint as the process of the span resolved it, looked up in its cgroup first and
then for its address, and the local endpoint for the remote address. The cgroup is what stub
resolvers on loopback, such as `systemd-resolved` or the Docker embedded DNS server, need: every
process receives their answers on `127.0.0.1`. The cgroup is read from `/proc` when the span is
processed, so a process that already exited, or any process when OBI can't tell the PID namespace of
its `/proc`, is looked up by address only.

Flows and stats in the `ebpf` mode also get the names of DNS spans, and spans get the names of the
answers that the capture stores. Without the capture, the store holds only the answers of DNS spans.

## Known limits

- **Cgroup namespace.** Only sockets in cgroups below the attach point are seen. In a container
  with its own cgroup namespace, that is the container's own cgroup: the attach succeeds, but only
  OBI's own sockets are seen. OBI logs a warning when the root it attaches to is not the host's,
  for this program and for the context propagation one. OBI needs the host's cgroup namespace or
  `capture.engine.cgroup_filesystem.path`. The name resolver finds the cgroup of a process in
  `/proc/<pid>/cgroup`, which shows only the processes of OBI's cgroup namespace, so it looks the
  others up by address only, also when `capture.engine.cgroup_filesystem.path` is set.
- **Sockets without a cgroup v2 cgroup.** On hosts with cgroup v1 only, every socket is in the
  cgroup v2 root. Upstream kernels before 5.15 also put new sockets there once the cgroup v1
  `net_cls` or `net_prio` controller is configured. Answers to those sockets are stored only for the
  address that received them.
- **Address translation outside conntrack.** Translated flows are named only when the node's
  conntrack table has the translation. Reading it needs `CAP_NET_ADMIN`; OBI reads the table of the
  network namespace of PID 1 each time it collects flows, which costs CPU on nodes with large
  tables. Translation done in eBPF, such as by Cilium's kube-proxy replacement, is not followed.
  The destination is still looked up by the address the flow reports, so a flow whose destination
  the node translated, such as a Service address to a pod, is not named after the Service.
- **Shared addresses.** Processes that share an address and have no cgroup in the record, such as
  host-network pods seen in flows, share one name per destination address: the latest answer wins.
- **Fixed store size.** The store keeps 16384 entries and drops the least recently used. Each
  address of an answer takes one entry for the receiving address and one for the receiving cgroup,
  and DNS servers and forwarders on the node fill entries with the answers they receive. DNS record
  TTLs are ignored: a name stays until it is dropped or replaced by a newer answer, also when the
  address is reused, for example by a new pod. The
  `cache_len` and `cache_expiry` settings (`cache.size` and `cache.ttl` in Config v2) apply only to
  the `local` mode.
- **UDP only.** Answers over TCP, DNS over TLS and DNS over HTTPS are not parsed.
- **DNS messages up to 1232 bytes.** Longer messages are not parsed, for example answers with many
  records or a long CNAME chain.
