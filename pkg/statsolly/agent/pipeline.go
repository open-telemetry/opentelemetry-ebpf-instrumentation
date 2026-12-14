// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent // import "go.opentelemetry.io/obi/pkg/statsolly/agent"

import (
	"context"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/filter"
	"go.opentelemetry.io/obi/pkg/internal/export/otel"
	"go.opentelemetry.io/obi/pkg/internal/export/prom"
	msgh "go.opentelemetry.io/obi/pkg/internal/helpers/msg"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/pipe/cidr"
	"go.opentelemetry.io/obi/pkg/internal/pipe/decorate"
	"go.opentelemetry.io/obi/pkg/internal/pipe/geoip"
	"go.opentelemetry.io/obi/pkg/internal/pipe/rdns"
	"go.opentelemetry.io/obi/pkg/internal/pipe/transform/dynamicpid"
	"go.opentelemetry.io/obi/pkg/internal/pipe/transform/k8s"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/export"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/selection"
)

func statAttrs(s *ebpf.Record) *pipe.CommonAttrs { return &s.CommonAttrs }

// mockable functions for testing
var newRingBufTracer = func(s *Stats, out *msg.Queue[[]*ebpf.Record]) swarm.RunFunc {
	return s.rbTracer.TraceLoop(out)
}

// buildPipeline defines the different nodes in the OBI's StatsO11y module,
// as well as how they are interconnected (in its Connect() method)
func (s *Stats) buildPipeline(ctx, readerCtx context.Context) (*swarm.Runner, error) {
	alog := alog()

	alog.Debug("creating stats processing graph")

	selectorCfg := &attributes.SelectorConfig{
		SelectionCfg:            s.cfg.Attributes.Select,
		UseV2Selection:          s.cfg.Attributes.UseV2Selection,
		ExtraGroupAttributesCfg: s.cfg.Attributes.ExtraGroupAttributes,
	}

	swi := &swarm.Instancer{}
	// Start nodes: those generating stats (reading them from eBPF)
	// The ring buffer tracer and the tcp io sweeper both send to ebpfStats, which is closed after
	// both of them have marked it closeable, hence ClosingAttempts(2).
	ebpfStats := msgh.QueueFromConfig[[]*ebpf.Record](s.cfg, s.ctxInfo.Metrics, "ebpfStats", msg.ClosingAttempts(2))
	readRingBuf := newRingBufTracer(s, ebpfStats)
	swi.Add(swarm.DirectInstance(func(_ context.Context) { readRingBuf(readerCtx) }), swarm.WithID("RingBufTracer"))
	sweepTCPIo := s.ioSweeper.Loop(ebpfStats)
	swi.Add(swarm.DirectInstance(func(_ context.Context) { sweepTCPIo(readerCtx) }), swarm.WithID("TCPIoSweeper"))

	// Middle nodes: transforming stats and passing them to the next stage in the pipeline.
	// Many of the nodes here are not mandatory. It's decision of each InstanceFunc to decide
	// whether the node needs to be instantiated or just bypass their input/output channels.
	kubeDecoratedStats := msgh.QueueFromConfig[[]*ebpf.Record](s.cfg, s.ctxInfo.Metrics, "kubeDecoratedStats")
	swi.Add(k8s.MetadataDecoratorProvider(ctx, &s.cfg.Attributes.Kubernetes,
		s.ctxInfo, s.cfg.ResourceDetectors,
		statAttrs, ebpfStats, kubeDecoratedStats), swarm.WithID("K8sMetadataDecorator"))

	dnsDecoratedStats := msgh.QueueFromConfig[[]*ebpf.Record](s.cfg, s.ctxInfo.Metrics, "dnsDecoratedStats")
	swi.Add(rdns.ReverseDNSProvider(&s.cfg.Stats.ReverseDNS, statAttrs, s.ctxInfo.EBPFReverseDNS, kubeDecoratedStats, dnsDecoratedStats),
		swarm.WithID("ReverseDNS"))

	geoIPDecoratedStats := msgh.QueueFromConfig[[]*ebpf.Record](s.cfg, s.ctxInfo.Metrics, "geoIPDecoratedStats")
	swi.Add(geoip.GeoIPProvider(&s.cfg.Stats.GeoIP, statAttrs,
		dnsDecoratedStats, geoIPDecoratedStats), swarm.WithID("GeoIPDecorator"))

	cidrDecoratedStats := msgh.QueueFromConfig[[]*ebpf.Record](s.cfg, s.ctxInfo.Metrics, "cidrDecoratedStats")
	swi.Add(cidr.DecoratorProvider(s.cfg.Stats.CIDRs, statAttrs, geoIPDecoratedStats, cidrDecoratedStats),
		swarm.WithID("CIDRDecorator"))

	decoratedStats := msgh.QueueFromConfig[[]*ebpf.Record](s.cfg, s.ctxInfo.Metrics, "decoratedStats")
	swi.Add(decorate.Decorate(s.agentIP, statAttrs, cidrDecoratedStats, decoratedStats),
		swarm.WithID("StatsDecorator"))

	dynamicFilteredStats := msgh.QueueFromConfig[[]*ebpf.Record](s.cfg, s.ctxInfo.Metrics, "dynamicFilteredStats")
	var dynamicSelector selection.PIDSelector
	if s.ctxInfo.DynamicSelector != nil {
		dynamicSelector = s.ctxInfo.DynamicSelector.StatsMetrics()
	}
	dynamicDecoratedStats := msgh.QueueFromConfig[[]*ebpf.Record](s.cfg, s.ctxInfo.Metrics, "dynamicDecoratedStats")
	swi.Add(dynamicpid.MetadataDecoratorProvider(s.ctxInfo.DynamicSelector, dynamicSelector,
		s.ctxInfo.K8sInformer, statAttrs, decoratedStats, dynamicDecoratedStats),
		swarm.WithID("DynamicPIDMetadataDecorator"))
	swi.Add(filter.ByDynamicPID("stats", dynamicSelector, s.ctxInfo.K8sInformer,
		statAttrs, dynamicDecoratedStats, dynamicFilteredStats),
		swarm.WithID("DynamicPIDFilter"))

	filteredStats := msgh.QueueFromConfig[[]*ebpf.Record](s.cfg, s.ctxInfo.Metrics, "filteredStats")
	swi.Add(filter.ByAttribute(s.cfg.Filters.Stats, nil, selectorCfg.ExtraGroupAttributesCfg, ebpf.RecordStringGetters, dynamicFilteredStats, filteredStats),
		swarm.WithID("AttributeFilter"))
	if legacy := s.ctxInfo.OverrideStatsExportQueue; legacy != nil {
		swi.Add(swarm.DirectInstance(forwardLegacyStats(readerCtx, s.cfg.ShutdownTimeout,
			s.cfg.EBPF.BatchLength, filteredStats, legacy)), swarm.WithID("LegacyStatsExport"))
	}

	// Terminal nodes export the stats record information out of the pipeline: OTEL, Prom and printer.
	// Not all the nodes are mandatory here. Is the responsibility of each Provider function to decide
	// whether each node is going to be instantiated or just ignored.
	swi.Add(otel.StatMetricsExporterProvider(s.ctxInfo, &otel.StatMetricsConfig{
		Metrics:           &s.cfg.OTELMetrics,
		SelectorCfg:       selectorCfg,
		CommonCfg:         &s.cfg.Metrics,
		DstNamesPerSource: s.cfg.Attributes.DstNamesPerSource,
	}, filteredStats), swarm.WithID("OTelExporter"))

	swi.Add(prom.StatsPrometheusEndpoint(s.ctxInfo, &prom.StatsPrometheusConfig{
		Config: &prom.PrometheusConfig{
			Port:            s.cfg.Prometheus.Port,
			Path:            s.cfg.Prometheus.Path,
			TTL:             s.cfg.Prometheus.TTL,
			Buckets:         s.cfg.Prometheus.Buckets,
			NativeHistogram: prom.NativeHistogramConfig(s.cfg.Prometheus.NativeHistogram),
		},
		SelectorCfg:       selectorCfg,
		CommonCfg:         &s.cfg.Metrics,
		DstNamesPerSource: s.cfg.Attributes.DstNamesPerSource,
	}, filteredStats), swarm.WithID("PrometheusExporter"))

	swi.Add(swarm.DirectInstance(export.StatPrinterProvider(s.cfg.Stats.Print, filteredStats)),
		swarm.WithID("StatPrinter"))

	return swi.Instance(ctx)
}
