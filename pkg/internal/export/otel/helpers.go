// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/sdk/instrumentation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/otel/metric"
	instrument "go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/internal/shutdown"
)

// Match the SDK PeriodicReader's default timeout for the final export.
const shutdownTimeout = 30 * time.Second

func ShutdownContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return shutdown.Bounded(ctx, shutdownTimeout)
}

func MeterOptions() []instrument.MeterOption {
	return []instrument.MeterOption{
		instrument.WithInstrumentationVersion(attr.TelemetryDistroVersion()),
		instrument.WithSchemaURL(attr.OBISchemaURL),
	}
}

func ReleaseExporterOnError(ctx context.Context, exporter sdkmetric.Exporter, err *error) {
	if *err != nil {
		_ = exporter.Shutdown(ctx)
	}
}

func InstrumentMetricsExporter(internalMetrics imetrics.Reporter, in sdkmetric.Exporter) sdkmetric.Exporter {
	// avoid wrapping the instrumented exporter if we don't have
	// internal instrumentation (NoopReporter)
	if internalMetrics == nil || imetrics.IsBuiltinNoopReporter(internalMetrics) {
		return in
	}
	return &instrumentedMetricsExporter{
		Exporter: in,
		internal: internalMetrics,
	}
}

func NewHistogramView(metricName, scopeName string, buckets []float64, isExponential bool, expCfg otelcfg.ExponentialHistogramConfig) metric.View {
	if isExponential {
		return metric.NewView(
			metric.Instrument{
				Name:  metricName,
				Scope: instrumentation.Scope{Name: scopeName},
			},
			metric.Stream{
				Name: metricName,
				Aggregation: sdkmetric.AggregationBase2ExponentialHistogram{
					MaxScale: expCfg.MaxScale,
					MaxSize:  expCfg.MaxSize,
				},
			})
	}
	return metric.NewView(
		metric.Instrument{
			Name:  metricName,
			Scope: instrumentation.Scope{Name: scopeName},
		},
		metric.Stream{
			Name: metricName,
			Aggregation: sdkmetric.AggregationExplicitBucketHistogram{
				Boundaries: buckets,
			},
		})
}
