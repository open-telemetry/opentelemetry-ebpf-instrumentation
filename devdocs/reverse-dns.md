# eBPF reverse DNS

How the `ebpf` reverse DNS mode names the endpoints of network flows and stat metrics, and where it
cannot.

## Design

The mode is set with `network.reverse_dns.type` and `stats.reverse_dns.type` in Config v1, or
`extensions.obi.capture.network.capture.enrichment.reverse_dns.mode` and
`extensions.obi.capture.network.stats.enrichment.reverse_dns.mode` in Config v2. Each pipeline picks
its mode independently; in Config v1 the `OTEL_EBPF_REVERSE_DNS_TYPE` environment variable sets
both. When both use `ebpf`, they share one XDP program and one name store per OBI run.

At start, OBI attaches the XDP program in `bpf/rdns/rdns_xdp.c` to every network interface whose
name does not start with `br-`, `veth`, `docker` or `lo`. The program passes UDP packets from port
53 to user space, which stores the A records of each DNS answer in an IP-to-name cache. Flows and
stats look up endpoint IPs in that cache.

OBI logs a warning for each interface that refuses the program, with the interface MTU (for veth,
the limit depends on the peer's MTU) and the error (DNS answers received on that interface are
missed), and one debug line with the interfaces that accepted it. If no interface accepts it, OBI
exits with an error, which also stops the features that do not use reverse DNS.

## Known limits

- **Drivers that refuse driver-mode XDP.** OBI attaches without a mode flag, so the kernel uses
  driver mode on drivers that support XDP. The limits below hold on kernels with 4 KiB pages. veth
  refuses driver-mode XDP when the peer MTU is above 3506 bytes (`numerical result out of range`).
  The ENA driver in the Linux tree refuses it when the MTU is above 3498 bytes, and also while the
  interface uses more than half of its maximum number of queues, which is its default
  (`invalid argument` in both cases, with the reason in the kernel log; `ethtool -L` lowers the
  queue count). Amazon's out-of-tree ENA driver (amzn-drivers, checked at release
  `ena_linux_2.17.4`) has no queue rule. The EKS VPC CNI default MTU is 9001 for node and pod
  interfaces, so on such nodes the program can end up only on dummy interfaces, and endpoints keep
  their IPs. The kernel's own message goes to the `xdp:bpf_xdp_link_attach_failed` tracepoint (Linux
  6.6 and later). Drivers without native XDP (dummy, VLAN, vxlan, geneve, WireGuard) already get
  generic mode. OBI does not retry in generic mode where a driver refuses driver mode: generic mode
  runs after the kernel builds the socket buffer and copies large GRO packets into one buffer, which
  costs throughput on every received packet.
- **Side effects on the interfaces.** A successful driver-mode attach changes the interface while
  OBI runs. ENA stops and restarts an interface that is up (a short traffic gap when OBI starts and
  again when it stops) and caps its maximum MTU at the XDP limit; veth caps the peer's maximum MTU.
  Raising the MTU above the cap fails until OBI stops.
- **Another XDP program on the interface.** An interface holds one XDP program at a time, in driver
  or generic mode. If another one is already attached, OBI's attach to that interface fails
  (`device or resource busy`, or `file exists` when the other program runs in the other mode) and is
  not retried while OBI runs.
- **Answers sent by the node itself.** XDP sees only received packets. An answer that a DNS server
  in the host network namespace sends to a local pod, such as NodeLocal DNSCache or the node-local
  CoreDNS of EKS Auto Mode, is only transmitted and is not parsed. A DNS server pod on the same node
  is different: its answers arrive on its host-side interface, and are parsed when that interface
  has the program (not when its name starts with `veth`, or when it refused the program).
- **Interfaces created after start.** The interface list is read once. A pod interface or network
  card added later never gets the program, so its answers are missed, for example when a DNS server
  pod starts on the node after OBI.
- **UDP and A records only.** Answers over TCP, DNS over TLS and DNS over HTTPS are not parsed, and
  AAAA records are ignored, so IPv6 endpoints are not named. On interfaces without an Ethernet
  header (WireGuard, tun) nothing is parsed: the program expects one.
- **Upstream Linux 5.9 or later.** OBI attaches the program through a BPF link (`BPF_LINK_CREATE`),
  which XDP supports from Linux 5.9. On upstream kernels before 5.9 every attach fails
  (`invalid argument` on 5.8, `bpf_link not supported` without BPF links), and OBI exits.
- **DNS messages up to 256 bytes.** Longer messages are not parsed, for example answers with many A
  records, a long CNAME chain or EDNS options.
