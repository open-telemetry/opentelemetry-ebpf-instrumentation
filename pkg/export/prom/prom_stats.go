// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package prom // import "go.opentelemetry.io/obi/pkg/export/prom"

import (
	"context"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	prominternal "go.opentelemetry.io/obi/pkg/internal/export/prom"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

// StatsPrometheusConfig configures the stats endpoint and its metric attributes.
type StatsPrometheusConfig struct {
	Config      *PrometheusConfig
	SelectorCfg *attributes.SelectorConfig
	CommonCfg   *perapp.GlobalMetricsConfig
	// DstNamesPerSource bounds the dst.name values of each source. Zero means no limit.
	DstNamesPerSource int
}

// Enabled reports whether stats metrics and the endpoint are configured.
func (p StatsPrometheusConfig) Enabled() bool {
	return p.Config != nil && p.Config.EndpointEnabled() && p.CommonCfg.Features.StatMetrics()
}

// StatsPrometheusEndpoint exports stats through Prometheus. TCP IO counts are
// widened internally so the exporter can also serve the 64-bit stats pipeline.
func StatsPrometheusEndpoint(ctxInfo *global.ContextInfo, cfg *StatsPrometheusConfig, input *msg.Queue[[]*ebpf.Stat]) swarm.InstanceFunc {
	return func(_ context.Context) (swarm.RunFunc, error) {
		if !cfg.Enabled() {
			return swarm.EmptyRunFunc()
		}
		internalCfg := &prominternal.StatsPrometheusConfig{
			Config: &prominternal.PrometheusConfig{
				Port:            cfg.Config.Port,
				Path:            cfg.Config.Path,
				TTL:             cfg.Config.TTL,
				Buckets:         cfg.Config.Buckets,
				NativeHistogram: prominternal.NativeHistogramConfig(cfg.Config.NativeHistogram),
			},
			SelectorCfg:       cfg.SelectorCfg,
			CommonCfg:         cfg.CommonCfg,
			DstNamesPerSource: cfg.DstNamesPerSource,
		}
		reporter, err := prominternal.NewStatsReporter(ctxInfo, internalCfg, ebpf.LegacyRecordBatches(input.Subscribe(msg.SubscriberName("prom.StatsReporterInput"))))
		if err != nil {
			return nil, err
		}
		return reporter.ReportMetrics, nil
	}
}
