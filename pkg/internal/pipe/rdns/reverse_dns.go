// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package rdns // import "go.opentelemetry.io/obi/pkg/internal/pipe/rdns"

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/rdns/ebpf/cgroupskb"
	"go.opentelemetry.io/obi/pkg/internal/rdns/store"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

const (
	ReverseDNSNone        = "none"
	ReverseDNSLocalLookup = "local"
	ReverseDNSEBPF        = "ebpf"
)

func rdlog() *slog.Logger {
	return slog.With("component", "rdns.ReverseDNS")
}

var netLookupAddr = net.LookupAddr

var startDNSPacketInspector = cgroupskb.StartDNSPacketInspector

// EBPFLookup holds the DNS answers of an OBI run, shared by its pipelines, and the eBPF
// capture that adds the answers every socket receives, which the first pipeline in the
// ebpf mode starts.
type EBPFLookup struct {
	ctx     context.Context
	cancel  context.CancelFunc
	ebpfCfg *config.EBPFTracer
	answers *store.Answers

	once    sync.Once
	stopped <-chan struct{}
	err     error
}

func NewEBPFLookup(ctx context.Context, ebpfCfg *config.EBPFTracer) *EBPFLookup {
	ctx, cancel := context.WithCancel(ctx)
	return &EBPFLookup{ctx: ctx, cancel: cancel, ebpfCfg: ebpfCfg, answers: store.NewAnswers()}
}

// Answers also holds the answers of DNS spans, which the name resolver of application spans adds.
func (l *EBPFLookup) Answers() *store.Answers {
	return l.answers
}

func (l *EBPFLookup) start() error {
	l.once.Do(func() {
		var err error
		l.stopped, err = startDNSPacketInspector(l.ctx, l.answers, l.ebpfCfg)
		if err != nil {
			l.err = fmt.Errorf("starting eBPF-based reverse DNS: %w", err)
		}
	})
	return l.err
}

// Close stops the DNS packet inspector and waits until it is detached, or until timeout.
func (l *EBPFLookup) Close(timeout time.Duration) {
	l.cancel()
	if l.stopped == nil {
		return
	}
	select {
	case <-l.stopped:
	case <-time.After(timeout):
		rdlog().Warn("timed out waiting for the eBPF-based reverse DNS to stop")
	}
}

// ReverseDNS is currently experimental. It is kept disabled by default and will be hidden
// from the documentation. This means that it does not impact in the overall OBI performance.
type ReverseDNS struct {
	// Type specifies the ReverseDNS method. Values are "none" (default), "local" and "ebpf"
	// It also accepts OTEL_EBPF_NETWORK_REVERSE_DNS_TYPE for backwards-compatibility
	Type string `yaml:"type" env:"OTEL_EBPF_REVERSE_DNS_TYPE,expand" envDefault:"${OTEL_EBPF_NETWORK_REVERSE_DNS_TYPE}" validate:"oneof=none local ebpf" jsonschema:"type=string,enum=none,enum=local,enum=ebpf"`

	// CacheLen only applies to the "local" ReverseDNS type. It
	// specifies the max size of the LRU cache that is checked before
	// performing the name lookup. Default: 256
	// It also accepts OTEL_EBPF_NETWORK_REVERSE_DNS_CACHE_LEN for backwards-compatibility
	CacheLen int `yaml:"cache_len" env:"OTEL_EBPF_REVERSE_DNS_CACHE_LEN,expand" envDefault:"${OTEL_EBPF_NETWORK_REVERSE_DNS_CACHE_LEN}" validate:"gte=0"`

	// CacheTTL only applies to the "local" ReverseDNS type. It
	// specifies the time-to-live of a cached IP->hostname entry. After the
	// cached entry becomes older than this time, the IP->hostname entry will be looked
	// up again.
	// It also accepts OTEL_EBPF_NETWORK_REVERSE_DNS_CACHE_TTL for backwards-compatibility
	CacheTTL time.Duration `yaml:"cache_expiry" env:"OTEL_EBPF_REVERSE_DNS_CACHE_TTL,expand" envDefault:"${OTEL_EBPF_NETWORK_REVERSE_DNS_CACHE_TTL}" validate:"gte=0"`
}

func (r ReverseDNS) Enabled() bool {
	rdType := strings.ToLower(r.Type)
	return rdType == ReverseDNSLocalLookup || rdType == ReverseDNSEBPF
}

func ReverseDNSProvider[T any](cfg *ReverseDNS, attrs func(T) *pipe.CommonAttrs, ebpfLookup *EBPFLookup, input, output *msg.Queue[[]T]) swarm.InstanceFunc {
	return func(_ context.Context) (swarm.RunFunc, error) {
		if !cfg.Enabled() {
			return swarm.Bypass(input, output)
		}

		log := rdlog()
		resolve, err := resolverFor(log, cfg, ebpfLookup)
		if err != nil {
			return nil, err
		}

		in := input.Subscribe(msg.SubscriberName("rdns.ReverseDNS"))
		return func(_ context.Context) {
			defer output.Close()
			log.Debug("starting reverse DNS node")
			for items := range in {
				for _, item := range items {
					a := attrs(item)
					// each endpoint is named as the other endpoint resolved it, before translation
					srcClient, dstClient := realEnds(a)
					if a.SrcName == "" {
						a.SrcName = resolve(dstClient, 0, a.SrcAddr)
					}
					if a.DstName == "" {
						a.DstName = resolve(srcClient, a.SrcCgroupID, a.DstAddr)
					}
				}
				output.Send(items)
			}
		}, nil
	}
}

func realEnds(a *pipe.CommonAttrs) (pipe.IPAddr, pipe.IPAddr) {
	if a.SrcRealAddr == (pipe.IPAddr{}) {
		return a.SrcAddr, a.DstAddr
	}
	return a.SrcRealAddr, a.DstRealAddr
}

// resolver returns the name of addr as known by the endpoint at client, in cgroupID when not zero.
type resolver func(client pipe.IPAddr, cgroupID uint64, addr pipe.IPAddr) string

func resolverFor(log *slog.Logger, cfg *ReverseDNS, ebpfLookup *EBPFLookup) (resolver, error) {
	if cfg.Type != ReverseDNSEBPF {
		// TODO: replace by a cache with fuzzy expiration time to avoid cache stampede
		cache := expirable.NewLRU[pipe.IPAddr, string](cfg.CacheLen, nil, cfg.CacheTTL)
		return func(_ pipe.IPAddr, _ uint64, addr pipe.IPAddr) string {
			return optGetName(log, cache, netLookupAddr, addr)
		}, nil
	}
	if ebpfLookup == nil {
		return nil, errors.New("eBPF-based reverse DNS is not available")
	}
	if err := ebpfLookup.start(); err != nil {
		return nil, err
	}
	answers := ebpfLookup.Answers()
	return func(client pipe.IPAddr, cgroupID uint64, addr pipe.IPAddr) string {
		return answers.Name(cgroupID, client, addr)
	}, nil
}

func optGetName(
	log *slog.Logger,
	cache *expirable.LRU[pipe.IPAddr, string],
	lookupAddr func(string) ([]string, error),
	ip pipe.IPAddr,
) string {
	if host, ok := cache.Get(ip); ok {
		return host
	}
	ipStr := ip.IP().String()
	if names, err := lookupAddr(ipStr); err == nil && len(names) > 0 {
		cache.Add(ip, names[0])
		return names[0]
	} else if err != nil {
		log.Debug("error trying to lookup by IP address", "ip", ipStr, "error", err)
	}
	// return empty string. In a later pipeline stage it will be decorated with
	// the actual IP
	return ""
}
