// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/collector/pdata/pmetric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/export/otel/metric"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

func TestAppMetrics_ExemplarFilterOverridesEnvironment(t *testing.T) {
	tests := []struct {
		configured    string
		env           string
		wantExemplars bool
	}{
		{configured: "always_off", env: "always_on"},
		{configured: "always_on", env: "always_off", wantExemplars: true},
	}

	for _, test := range tests {
		t.Run(test.configured, func(t *testing.T) {
			t.Setenv("OTEL_METRICS_EXEMPLAR_FILTER", test.env)

			ctx := t.Context()
			exemplarCounts := make(chan int, 100)
			metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
			processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10))
			mcfg := &otelcfg.MetricsConfig{
				Interval:          50 * time.Millisecond,
				TTL:               30 * time.Minute,
				ReportersCacheLen: 10,
				Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
				ExemplarFilter:    test.configured,
				MetricsExport:     testHistogramExemplarsConsumer(attributes.HTTPServerDuration.OTEL, exemplarCounts),
			}

			reporter, err := newMetricsReporter(
				ctx,
				&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
				mcfg,
				&perapp.GlobalMetricsConfig{Features: export.FeatureApplicationRED},
				&attributes.SelectorConfig{},
				request.UnresolvedNames{},
				metrics,
				processEvents,
			)
			require.NoError(t, err)
			go reporter.reportMetrics(ctx)

			metrics.Send([]request.Span{{
				Service:      svc.Attrs{Features: export.FeatureApplicationRED, UID: svc.UID{Instance: "foo"}},
				Type:         request.EventTypeHTTP,
				Method:       "GET",
				Status:       200,
				RequestStart: 100,
				End:          200,
				TraceID:      trace.TraceID{1},
				SpanID:       trace.SpanID{1},
				TraceFlags:   uint8(trace.FlagsSampled),
			}})

			select {
			case count := <-exemplarCounts:
				require.Equal(t, test.wantExemplars, count > 0)
			case <-time.After(timeout):
				require.Fail(t, "timeout waiting for the HTTP server duration histogram")
			}
		})
	}
}

func TestSpanContextHistograms_KeepTraceBasedExemplars(t *testing.T) {
	tests := []struct {
		name     string
		metric   string
		features export.Features
		reporter func(context.Context, *otelcfg.MetricsConfig, *perapp.GlobalMetricsConfig, *msg.Queue[[]request.Span]) (swarm.RunFunc, error)
	}{
		{name: "application", metric: attributes.HTTPServerDuration.OTEL, features: export.FeatureApplicationRED, reporter: runAppMetricsReporter},
		{name: "span metrics", metric: attributes.SpanMetricsDurationOTel.OTEL, features: export.FeatureSpanOTel, reporter: runAppMetricsReporter},
		{name: "service graph", metric: attributes.ServiceGraphServer.OTEL, features: export.FeatureGraph, reporter: runSvcGraphMetricsReporter},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("OTEL_METRICS_EXEMPLAR_FILTER", "trace_based")

			ctx := t.Context()
			exemplarCounts := make(chan int, 100)
			metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
			mcfg := &otelcfg.MetricsConfig{
				Interval:          50 * time.Millisecond,
				TTL:               30 * time.Minute,
				ReportersCacheLen: 10,
				Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
				MetricsExport:     testHistogramExemplarsConsumer(test.metric, exemplarCounts),
			}

			run, err := test.reporter(ctx, mcfg, &perapp.GlobalMetricsConfig{Features: test.features}, metrics)
			require.NoError(t, err)
			go run(ctx)

			metrics.Send([]request.Span{{
				Service:      svc.Attrs{Features: test.features, UID: svc.UID{Instance: "foo"}},
				Type:         request.EventTypeHTTP,
				Method:       "GET",
				Status:       200,
				Peer:         "client-host",
				Host:         "server-host",
				RequestStart: 100,
				End:          200,
				TraceID:      trace.TraceID{1},
				SpanID:       trace.SpanID{1},
				TraceFlags:   uint8(trace.FlagsSampled),
			}})

			select {
			case count := <-exemplarCounts:
				require.Positive(t, count)
			case <-time.After(timeout):
				require.Fail(t, "timeout waiting for the histogram", test.metric)
			}
		})
	}
}

func TestProvidersWithoutSpanContext_DropTraceBasedExemplars(t *testing.T) {
	t.Setenv("OTEL_METRICS_EXEMPLAR_FILTER", "trace_based")
	cfg := &otelcfg.MetricsConfig{Interval: time.Hour}

	tests := []struct {
		name          string
		provider      func(sdkmetric.Exporter) *metric.MeterProvider
		wantExemplars bool
	}{
		{
			name: "span-aware provider",
			provider: func(exporter sdkmetric.Exporter) *metric.MeterProvider {
				return metric.NewMeterProvider(metric.WithReader(metric.NewPeriodicReader(exporter)))
			},
			wantExemplars: true,
		},
		{
			name: "network",
			provider: func(exporter sdkmetric.Exporter) *metric.MeterProvider {
				return newMeterProvider(resource.Empty(), &exporter, cfg)
			},
		},
		{
			name: "stats",
			provider: func(exporter sdkmetric.Exporter) *metric.MeterProvider {
				return newStatMeterProvider(resource.Empty(), &exporter, cfg.Interval, cfg)
			},
		},
		{
			name: "runtime",
			provider: func(exporter sdkmetric.Exporter) *metric.MeterProvider {
				reporter := &RuntimeMetricsReporter{exporter: exporter, cfg: cfg, log: slog.Default()}
				return reporter.newMetricsInstance(nil).provider
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			exporter := &exemplarCountingExporter{}
			provider := test.provider(exporter)
			histogram, err := provider.Meter("exemplars").Float64Histogram("duration")
			require.NoError(t, err)

			histogram.Record(sampledSpanContext(t.Context()), 1)

			require.NoError(t, provider.ForceFlush(t.Context()))
			require.Equal(t, test.wantExemplars, exporter.exemplars > 0)
		})
	}
}

func sampledSpanContext(ctx context.Context) context.Context {
	return trace.ContextWithSpanContext(ctx, trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    trace.TraceID{1},
		SpanID:     trace.SpanID{1},
		TraceFlags: trace.FlagsSampled,
	}))
}

type exemplarCountingExporter struct {
	exemplars int
}

func (e *exemplarCountingExporter) Temporality(sdkmetric.InstrumentKind) metricdata.Temporality {
	return metricdata.CumulativeTemporality
}

func (e *exemplarCountingExporter) Aggregation(kind sdkmetric.InstrumentKind) sdkmetric.Aggregation {
	return sdkmetric.DefaultAggregationSelector(kind)
}

func (e *exemplarCountingExporter) Export(_ context.Context, rm *metricdata.ResourceMetrics) error {
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if hist, ok := m.Data.(metricdata.Histogram[float64]); ok {
				for _, point := range hist.DataPoints {
					e.exemplars += len(point.Exemplars)
				}
			}
		}
	}
	return nil
}

func (e *exemplarCountingExporter) ForceFlush(context.Context) error { return nil }

func (e *exemplarCountingExporter) Shutdown(context.Context) error { return nil }

func runAppMetricsReporter(
	ctx context.Context, mcfg *otelcfg.MetricsConfig, jointCfg *perapp.GlobalMetricsConfig, metrics *msg.Queue[[]request.Span],
) (swarm.RunFunc, error) {
	reporter, err := newMetricsReporter(
		ctx,
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
		mcfg,
		jointCfg,
		&attributes.SelectorConfig{},
		request.UnresolvedNames{},
		metrics,
		msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10)),
	)
	if err != nil {
		return nil, err
	}
	return reporter.reportMetrics, nil
}

func runSvcGraphMetricsReporter(
	ctx context.Context, mcfg *otelcfg.MetricsConfig, jointCfg *perapp.GlobalMetricsConfig, metrics *msg.Queue[[]request.Span],
) (swarm.RunFunc, error) {
	return ReportSvcGraphMetrics(
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
		mcfg, jointCfg, &attributes.SelectorConfig{}, request.UnresolvedNames{},
		metrics, msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10)))(ctx)
}

func testHistogramExemplarsConsumer(name string, out chan<- int) otelcfg.MetricsExportFunc {
	return testOTLPMetricsExport(func(_ context.Context, md pmetric.Metrics) error {
		for _, rm := range md.ResourceMetrics().All() {
			for _, sm := range rm.ScopeMetrics().All() {
				for _, m := range sm.Metrics().All() {
					if m.Name() != name || m.Type() != pmetric.MetricTypeHistogram {
						continue
					}
					for _, point := range m.Histogram().DataPoints().All() {
						out <- point.Exemplars().Len()
					}
				}
			}
		}
		return nil
	})
}
