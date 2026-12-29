// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package transform // import "go.opentelemetry.io/obi/pkg/transform"

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/cloud"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/cgroupv2"
	"go.opentelemetry.io/obi/pkg/internal/helpers/maps"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	memorystore "go.opentelemetry.io/obi/pkg/internal/rdns/store"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/pipe/swarm/swarms"
)

func nrlog() *slog.Logger {
	return slog.With("component", "transform.NameResolver")
}

const (
	pidCgroupCacheLen = 4096
	// bounds how long a process that moved to another cgroup keeps the previous one
	pidCgroupCacheTTL = time.Minute
)

// overridden in tests
var (
	cgroupIDForPID   = cgroupv2.IDForPID
	processStartTime = procs.StartTime
)

type Source string

const (
	SourceDNS        Source = "dns"
	SourceK8s        Source = "k8s"
	SourceKube       Source = "kube"
	SourceKubernetes Source = "kubernetes"
	SourceRDNS       Source = "rdns"
	SourceECS        Source = "ecs"
	SourceRoute53    Source = "route53"
	SourceGCE        Source = "gce"
	SourceAzure      Source = "azure"
)

const (
	ResolverDNS = maps.Bits(1 << iota)
	ResolverK8s
	ResolverRDNS
	ResolverECS
	ResolverRoute53
	ResolverGCE
	ResolverAzure
)

func resolverSources(src []Source) maps.Bits {
	return maps.MappedBits(src, map[Source]maps.Bits{
		SourceDNS:        ResolverDNS,
		SourceK8s:        ResolverK8s,
		SourceKube:       ResolverK8s,
		SourceKubernetes: ResolverK8s,
		SourceRDNS:       ResolverRDNS,
		SourceECS:        ResolverECS,
		SourceRoute53:    ResolverRoute53,
		SourceGCE:        ResolverGCE,
		SourceAzure:      ResolverAzure,
	}, maps.WithTransform(func(s Source) Source {
		return Source(strings.ToLower(string(s)))
	}))
}

type NameResolverConfig struct {
	// UseV2CloudSources allows configured scopes without detected platform metadata.
	UseV2CloudSources bool `yaml:"-" env:"-" jsonschema:"-" validate:"-"`
	// Sources specifies the backends used for name resolving. Accepted values: dns, ecs, k8s, rdns, route53.
	// The "ecs" source requires ecs:ListTasks and ecs:DescribeTasks permissions.
	// The "route53" source requires route53:ListResourceRecordSets on the configured hosted zones.
	Sources []Source `yaml:"sources" env:"OTEL_EBPF_NAME_RESOLVER_SOURCES" envSeparator:","`
	// GCE holds service name enrichment settings loaded from Config v2.
	GCE GCENameResolverConfig `yaml:"-" env:"-"`
	// CacheLen specifies the max size of the LRU cache that is checked before
	// performing the name lookup. Default: 256
	CacheLen int `yaml:"cache_len" env:"OTEL_EBPF_NAME_RESOLVER_CACHE_LEN" validate:"gt=0"`
	// CacheTTL specifies the time-to-live of a cached IP->hostname entry. After the
	// cached entry becomes older than this time, the IP->hostname entry will be looked
	// up again.
	CacheTTL time.Duration `yaml:"cache_expiry" env:"OTEL_EBPF_NAME_RESOLVER_CACHE_TTL" validate:"gt=0"`
	// Azure holds service name enrichment settings loaded from Config v2.
	Azure AzureNameResolverConfig `yaml:"-" env:"-"`
}

// AzureNameResolverConfig configures the discovery scope for Uniform and Flexible scale sets.
type AzureNameResolverConfig struct {
	SubscriptionID string
	ResourceGroup  string
}

type CloudMetadataConfig = metadata.CloudMetadataConfig

// GCENameResolverConfig configures service resolution for zonal managed instance groups.
type GCENameResolverConfig struct {
	// ProjectID defaults to the project detected from cloud metadata.
	ProjectID string `yaml:"project_id"`
	// Zone defaults to the availability zone detected from cloud metadata.
	Zone string `yaml:"zone"`
	// Endpoint overrides the Compute API base URL for an emulator or API proxy.
	// Empty uses the Google Compute API endpoint.
	Endpoint string `yaml:"endpoint"`
}

type NameResolver struct {
	cache      *expirable.LRU[string, string]
	cfg        *NameResolverConfig
	store      *kube.Store
	dnsAnswers *memorystore.Answers
	cgroups    *expirable.LRU[app.PID, processCgroup]
	// false when the pids of spans may number other processes in /proc
	pidNamespaceKnown bool
	cloudInventory    *cloud.Inventory
	instanceID        string
	logger            *slog.Logger

	sources maps.Bits
}

func NameResolutionProvider(ctxInfo *global.ContextInfo, cfg *NameResolverConfig,
	input, output *msg.Queue[[]request.Span],
) swarm.InstanceFunc {
	return func(ctx context.Context) (swarm.RunFunc, error) {
		if cfg == nil {
			// if no config is passed, we just bypass the node
			return swarm.Bypass(input, output)
		}

		return nameResolver(ctx, ctxInfo, cfg, input, output)
	}
}

func nameResolver(ctx context.Context, ctxInfo *global.ContextInfo, cfg *NameResolverConfig,
	input, output *msg.Queue[[]request.Span],
) (swarm.RunFunc, error) {
	sources := resolverSources(cfg.Sources)

	var store *kube.Store
	if ctxInfo.K8sInformer.IsKubeEnabled() {
		var err error
		store, err = ctxInfo.K8sInformer.Get(ctx)
		if err != nil {
			return nil, fmt.Errorf("initializing NameResolutionProvider: %w", err)
		}
	} else {
		sources &= ^ResolverK8s
	}

	nr := NameResolver{
		cfg:               cfg,
		store:             store,
		dnsAnswers:        dnsAnswers(ctxInfo),
		cgroups:           expirable.NewLRU[app.PID, processCgroup](pidCgroupCacheLen, nil, pidCgroupCacheTTL),
		pidNamespaceKnown: ebpfcommon.PIDNamespaceKnown(),
		cloudInventory:    ctxInfo.CloudMetaInventory,
		instanceID:        localCloudInstanceID(&ctxInfo.NodeMeta, cfg),
		cache:             expirable.NewLRU[string, string](cfg.CacheLen, nil, cfg.CacheTTL),
		sources:           sources,
		logger:            nrlog(),
	}

	in := input.Subscribe(msg.SubscriberName("transform.NameResolver"))
	return func(ctx context.Context) {
		// output channel must be closed so later stages in the pipeline can finish in cascade
		defer output.Close()
		swarms.ForEachInput(ctx, in, nrlog().Debug, func(spans []request.Span) {
			for i := range spans {
				nr.resolveNames(&spans[i])
			}
			output.SendCtx(ctx, spans)
		})
	}, nil
}

// dnsAnswers shares the answers of the run, so that application spans and network flows get the same names.
func dnsAnswers(ctxInfo *global.ContextInfo) *memorystore.Answers {
	if ctxInfo.EBPFReverseDNS != nil {
		return ctxInfo.EBPFReverseDNS.Answers()
	}
	return memorystore.NewAnswers()
}

type processCgroup struct {
	id uint64
	// start time of the process the id was read from, to tell it from a process that reused the pid
	startTicks uint64
}

// resolvedBy is the endpoint whose DNS answers name the other: the process of the span, or the
// remote endpoint, whose process is unknown.
type resolvedBy struct {
	pid  app.PID
	addr string
}

func trimSuffixIgnoreCase(s, suffix string) string {
	if len(s) >= len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix) {
		return s[:len(s)-len(suffix)]
	}
	return s
}

func trimPrefixIgnoreCase(s, prefix string) string {
	if len(s) >= len(prefix) && strings.EqualFold(s[0:len(prefix)], prefix) {
		return s[len(prefix):]
	}
	return s
}

func isValidRDNS(ip string) bool {
	return ip != "" &&
		ip != "0.0.0.0" &&
		ip != "::"
}

// parseK8sFQDN returns the service name and namespace from a Kubernetes FQDN.
func parseK8sFQDN(fqdn string) (string, string) {
	fqdn = strings.TrimSuffix(fqdn, ".")
	base := trimSuffixIgnoreCase(fqdn, ".svc.cluster.local")
	if base == fqdn {
		return fqdn, "" // not a K8s FQDN
	}
	if parts := strings.SplitN(base, ".", 2); len(parts) == 2 {
		return parts[0], parts[1]
	}
	return base, ""
}

func (nr *NameResolver) resolveNames(span *request.Span) {
	var hn, pn, ns string
	nr.resolveLocalCloudInventory(span)

	if span.Type == request.EventTypeDNS && nr.sources.Has(ResolverRDNS) && nr.dnsAnswers != nil {
		nr.handleRDNS(span)
	}

	if span.IsClientSpan() {
		self, other := resolvedBy{pid: span.Pid.HostPID, addr: span.Peer}, resolvedBy{addr: span.Host}
		hn, span.OtherNamespace, span.OtherK8SNamespace = nr.resolve(&span.Service, span.Host, span.HostName, self)
		if hn == "" || hn == span.Host {
			hostHeader := request.HostFromSchemeHost(span)
			if hostHeader != "" {
				hn, span.OtherNamespace = parseK8sFQDN(request.HostWithoutPort(hostHeader))
			}
		}
		pn, ns, _ = nr.resolve(&span.Service, span.Peer, span.PeerName, other)
		if pn == "" || pn == span.Peer {
			pn = span.Service.UID.Name
			if ns == "" {
				ns = span.Service.UID.Namespace
			}
		}
	} else {
		self, other := resolvedBy{pid: span.Pid.HostPID, addr: span.Host}, resolvedBy{addr: span.Peer}
		pn, span.OtherNamespace, span.OtherK8SNamespace = nr.resolve(&span.Service, span.Peer, span.PeerName, self)
		hn, ns, _ = nr.resolve(&span.Service, span.Host, span.HostName, other)
		if hn == "" || hn == span.Host {
			hn = span.Service.UID.Name
			if ns == "" {
				ns = span.Service.UID.Namespace
			}
		}
	}
	if span.Service.UID.Namespace == "" && ns != "" {
		span.Service.UID.Namespace = ns
	}
	// don't set names if the peer and host names have been already decorated
	// in a previous stage (e.g. Kubernetes decorator)
	if pn != "" {
		span.PeerName = pn
	}
	if hn != "" {
		span.HostName = hn
	}

	nr.logger.Debug("resolved peer names",
		"type", span.Type,
		"host_ip", span.Host,
		"host_name", span.HostName,
		"peer_ip", span.Peer,
		"peer_name", span.PeerName,
		"other_namespace", span.OtherNamespace,
		"other_k8s_namespace", span.OtherK8SNamespace,
	)
}

func (nr *NameResolver) resolveLocalCloudInventory(span *request.Span) {
	if nr.cloudInventory == nil || !span.Service.AutoName() {
		return
	}
	if name, ok := nr.cloudInventory.ServiceNameForContainerID(span.Service.RuntimeContainerID); ok {
		span.Service.UID.Name = name
		return
	}
	if nr.instanceID != "" {
		if name, ok := nr.cloudInventory.ServiceNameForInstanceID(nr.instanceID); ok {
			span.Service.UID.Name = name
		}
	}
}

// resolve attempts to resolve an IP address to a hostname using available resolution methods.
// If resolution fails (no K8s metadata, no DNS/RDNS entry), it returns the fallback value if provided,
// otherwise it returns the IP itself.
func (nr *NameResolver) resolve(svc *svc.Attrs, ip string, fallback string, by resolvedBy) (string, string, string) {
	var name, ns, k8sNs string

	if len(ip) > 0 {
		var peer string
		peer, ns, k8sNs = nr.dnsResolve(svc, ip, by)
		name = ip
		if fallback != "" {
			name = fallback
		}
		if len(peer) > 0 && peer != ip {
			name = peer
		}
	} else if fallback != "" {
		name = fallback
	}

	return name, ns, k8sNs
}

func (nr *NameResolver) cleanName(svc *svc.Attrs, ip, n string) string {
	n = strings.TrimSuffix(n, ".")
	n = trimSuffixIgnoreCase(n, ".svc.cluster.local")
	n = trimSuffixIgnoreCase(n, "."+svc.UID.Namespace)

	kubeNamespace, ok := svc.Metadata[attr.K8sNamespaceName]
	if ok && kubeNamespace != "" && kubeNamespace != svc.UID.Namespace {
		n = trimSuffixIgnoreCase(n, "."+kubeNamespace)
	}

	dashIP := strings.ReplaceAll(ip, ".", "-") + "."
	n = trimPrefixIgnoreCase(n, dashIP)

	return n
}

func (nr *NameResolver) dnsResolve(svc *svc.Attrs, ip string, by resolvedBy) (string, string, string) {
	if ip == "" {
		return "", "", ""
	}

	if nr.sources.Has(ResolverK8s) && nr.store != nil {
		ipAddr := net.ParseIP(ip)

		if ipAddr != nil && !ipAddr.IsLoopback() {
			n, ns, k8sNs := nr.resolveFromK8s(ip)

			if n != "" {
				return n, ns, k8sNs
			}
		}
	}

	if nr.cloudInventory != nil {
		if name, ok := nr.cloudInventory.ServiceNameForIP(ip); ok {
			return name, "", ""
		}
	}

	if nr.sources.Has(ResolverRDNS) && nr.dnsAnswers != nil {
		if n := nr.resolveRDNS(ip, by); n != "" {
			return nr.cleanName(svc, ip, n), svc.UID.Namespace, ""
		}
	}

	if nr.sources.Has(ResolverDNS) {
		n := nr.resolveIP(ip)
		if n == ip {
			return n, svc.UID.Namespace, ""
		}
		n = nr.cleanName(svc, ip, n)
		return n, svc.UID.Namespace, ""
	}
	return "", "", ""
}

func (nr *NameResolver) resolveFromK8s(ip string) (string, string, string) {
	name, ns, k8sNs := nr.store.ServiceNameNamespaceForIP(ip)
	nr.logger.Debug("k8s resolve result", "ip", ip, "name", name, "namespace", ns, "k8s_namespace", k8sNs)
	return name, ns, k8sNs
}

func (nr *NameResolver) resolveIP(ip string) string {
	if host, ok := nr.cache.Get(ip); ok {
		return host
	}

	var r *net.Resolver
	addr, err := r.LookupAddr(context.Background(), ip)
	if err != nil {
		nr.cache.Add(ip, ip)
		return ip
	}

	for _, a := range addr {
		nr.cache.Add(ip, a)
		return a
	}

	nr.cache.Add(ip, ip)
	return ip
}

// handleRDNS stores the answer for the process and the address that queried, the span's peer.
func (nr *NameResolver) handleRDNS(span *request.Span) {
	var addrs []memorystore.IP
	for _, ip := range span.DNSAnswerList() {
		if isValidRDNS(ip) {
			if addr, ok := parseIP(ip); ok {
				addrs = append(addrs, addr)
			}
		}
	}
	if len(addrs) == 0 {
		return
	}

	name := strings.TrimSuffix(span.Path, ".")
	nr.logger.Debug("storing reverse DNS record", "ips", len(addrs), "name", name, "client", span.Peer)

	client, _ := parseIP(span.Peer)
	nr.dnsAnswers.Store(nr.cgroupOf(span.Pid.HostPID), client, name, addrs)
}

func (nr *NameResolver) resolveRDNS(ip string, by resolvedBy) string {
	addr, ok := parseIP(ip)
	if !ok {
		return ""
	}
	client, _ := parseIP(by.addr)
	name := nr.dnsAnswers.Name(nr.cgroupOf(by.pid), client, addr)

	nr.logger.Debug("reverse DNS lookup", "ip", ip, "name", name)

	return name
}

// cgroupOf returns 0 for an unknown process, whose answers are looked up by address only.
func (nr *NameResolver) cgroupOf(pid app.PID) uint64 {
	if pid == 0 || nr.cgroups == nil || !nr.pidNamespaceKnown {
		return 0
	}
	ticks, err := processStartTime(pid)
	if err != nil {
		return 0
	}
	if cached, ok := nr.cgroups.Get(pid); ok && cached.startTicks == ticks {
		return cached.id
	}
	id, err := cgroupIDForPID(pid)
	if err != nil {
		nr.logger.Debug("can't find the cgroup of the process", "pid", pid, "error", err)
	}
	nr.cgroups.Add(pid, processCgroup{id: id, startTicks: ticks})
	return id
}

func parseIP(s string) (memorystore.IP, bool) {
	ip := net.ParseIP(s)
	if ip == nil {
		return memorystore.IP{}, false
	}
	return memorystore.IP(ip.To16()), true
}
