// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel // import "go.opentelemetry.io/obi/pkg/export/otel"

import (
	"context"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	otelinternal "go.opentelemetry.io/obi/pkg/internal/export/otel"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

// StatMetricsConfig configures stats metrics and their attribute selection.
type StatMetricsConfig struct {
	Metrics     *otelcfg.MetricsConfig
	CommonCfg   *perapp.GlobalMetricsConfig
	SelectorCfg *attributes.SelectorConfig
	// DstNamesPerSource bounds the dst.name values of each source. Zero means no limit.
	DstNamesPerSource int
}

func (mc *StatMetricsConfig) Enabled() bool { return (*otelinternal.StatMetricsConfig)(mc).Enabled() }

// StatMetricsExporterProvider exports stats through OTLP. TCP IO counts are
// widened internally so the exporter can also serve the 64-bit stats pipeline.
func StatMetricsExporterProvider(ctxInfo *global.ContextInfo, cfg *StatMetricsConfig, input *msg.Queue[[]*ebpf.Stat]) swarm.InstanceFunc {
	return func(ctx context.Context) (swarm.RunFunc, error) {
		if !cfg.Enabled() {
			return swarm.EmptyRunFunc()
		}
		if cfg.SelectorCfg.SelectionCfg == nil {
			cfg.SelectorCfg.SelectionCfg = make(attributes.Selection)
		}
		exporter, err := newStatMetricsExporter(ctx, ctxInfo, cfg, input)
		if err != nil {
			return nil, err
		}
		return exporter.Do, nil
	}
}

func newStatMetricsExporter(ctx context.Context, ctxInfo *global.ContextInfo, cfg *StatMetricsConfig, input *msg.Queue[[]*ebpf.Stat]) (*otelinternal.StatMetricsExporter, error) {
	return otelinternal.NewStatMetricsExporter(ctx, ctxInfo, (*otelinternal.StatMetricsConfig)(cfg), ebpf.LegacyRecordBatches(input.Subscribe(msg.SubscriberName("otel.StatMetricsExporter"))))
}

func baseResourceAttrs() []attribute.KeyValue { return otelinternal.BaseResourceAttrs() }
