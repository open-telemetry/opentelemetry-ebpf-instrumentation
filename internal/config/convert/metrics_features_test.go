// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert // import "go.opentelemetry.io/obi/internal/config/convert"

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestV2MetricFeatures(t *testing.T) {
	t.Parallel()

	for name, feature := range export.FeatureMapper {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			body := fmt.Sprintf("metrics:\n  features: [%q]\n", name)
			receiver, err := schema.ParseReceiverYAML([]byte("version: '2.0'\n" + body))
			require.NoError(t, err)
			got, err := V2ToRuntime(receiver)
			require.NoError(t, err)
			require.Equal(t, feature, got.Metrics.Features)

			cfg := obi.DefaultConfig
			cfg.Metrics.Features = feature
			doc, _ := RuntimeToV2(&cfg)
			data, err := yaml.Marshal(doc)
			require.NoError(t, err)
			parsed, _, err := schema.ParseStandaloneYAML(data)
			require.NoError(t, err)
			got, err = DocumentToRuntime(parsed)
			require.NoError(t, err)
			require.Equal(t, feature, got.Metrics.Features)
		})
	}
}

func TestV2ConnectionInfoFeatureRoundTrip(t *testing.T) {
	const name = "application_service_graph_connection_info"
	ext, err := schema.ParseReceiverYAML([]byte("version: '2.0'\nmetrics:\n  features: [" + name + "]\n"))
	require.NoError(t, err)

	got, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.True(t, got.Metrics.Features.ConnectionInfo())

	_, doc := RuntimeToV2(got)
	require.Equal(t, []string{name}, doc.Capture.Metrics.Features)

	roundTrip, err := V2ToRuntime(doc)
	require.NoError(t, err)
	require.True(t, roundTrip.Metrics.Features.ConnectionInfo())
}

func TestV2StatsTCPResetsFeatureRoundTrip(t *testing.T) {
	const name = "stats_tcp_resets"
	ext, err := schema.ParseReceiverYAML([]byte("version: '2.0'\nmetrics:\n  features: [" + name + "]\n"))
	require.NoError(t, err)

	got, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.True(t, got.Metrics.Features.StatsTCPResets())

	_, doc := RuntimeToV2(got)
	require.Equal(t, []string{name}, doc.Capture.Metrics.Features)
	require.Equal(t, []string{"tcp_resets"}, doc.Capture.Network.Stats.Features)

	roundTrip, err := V2ToRuntime(doc)
	require.NoError(t, err)
	require.True(t, roundTrip.Metrics.Features.StatsTCPResets())
}

func TestV2MetricFeaturesOverrideEnablement(t *testing.T) {
	t.Parallel()

	for _, features := range []string{"[]", "[application_service_graph, application_span_otel]"} {
		t.Run(features, func(t *testing.T) {
			t.Parallel()

			ext, err := schema.ParseReceiverYAML([]byte(`
version: '2.0'
network:
  capture:
    enabled: true
  stats:
    enabled: true
    features: [tcp_rtt]
metrics:
  features: ` + features + "\n"))
			require.NoError(t, err)
			got, err := V2ToRuntime(ext)
			require.NoError(t, err)
			require.False(t, got.Metrics.Features.AppRED())
			require.False(t, got.Metrics.Features.AnyNetwork())
			require.False(t, got.Metrics.Features.StatMetrics())
			require.True(t, got.NetworkFlows.Enable)
			if features == "[]" {
				require.True(t, got.Metrics.Features.Empty())
			} else {
				require.True(t, got.Metrics.Features.ServiceGraph())
				require.True(t, got.Metrics.Features.SpanMetrics())
			}
		})
	}
}

func TestV2MetricFeaturesOmitted(t *testing.T) {
	t.Parallel()

	ext, err := schema.ParseReceiverYAML([]byte(`
version: '2.0'
instrumentation:
  http:
    enabled:
      body_size_metrics: false
network:
  capture:
    enabled: true
  stats:
    features: [tcp_rtt]
`))
	require.NoError(t, err)
	got, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.Equal(t, export.FeatureApplicationRED|export.FeatureNetwork|export.FeatureStatsTCPRtt, got.Metrics.Features)
}

func TestV2ISO8583MetricsWithAllOtherProtocolsDisabled(t *testing.T) {
	const legacy = `version: '2.0'
instrumentation:
  http: {enabled: {metrics: false}}
  grpc: {enabled: {metrics: false}}
  sql: {enabled: {metrics: false}}
  redis: {enabled: {metrics: false}}
  kafka: {enabled: {metrics: false}}
  mongo: {enabled: {metrics: false}}
  couchbase: {enabled: {metrics: false}}
  dns: {enabled: {metrics: false}}
  gpu: {enabled: {metrics: false}}
  aerospike: {enabled: {metrics: false}}
`
	for _, tc := range []struct {
		name    string
		extra   string
		wantRED bool
	}{
		{name: "legacy config"},
		{name: "ISO traces only", extra: "  iso8583: {enabled: {traces: true}}"},
		{name: "ISO timezone only", extra: "  iso8583: {transmission_timezone: UTC}"},
		{name: "ISO metrics enabled", extra: "  iso8583: {enabled: {metrics: true}}", wantRED: true},
		{name: "ISO metrics disabled", extra: "  iso8583: {enabled: {metrics: false}}"},
		{name: "application feature enabled", extra: "metrics: {features: [application]}", wantRED: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ext, err := schema.ParseReceiverYAML([]byte(legacy + tc.extra))
			require.NoError(t, err)
			cfg, err := V2ToRuntime(ext)
			require.NoError(t, err)
			require.Equal(t, tc.wantRED, cfg.Metrics.Features.AppRED())
		})
	}
}

func TestV2MetricFeaturesRejectUnknown(t *testing.T) {
	t.Parallel()

	ext, err := schema.ParseReceiverYAML([]byte(`
version: '2.0'
metrics:
  features: [service_graph]
`))
	require.NoError(t, err)
	_, err = V2ToRuntime(ext)
	require.ErrorContains(t, err, `capture.metrics.features: unknown metrics feature "service_graph"`)
}

func TestV2MetricFeaturesPreserveProtocolEnablement(t *testing.T) {
	t.Parallel()

	ext, err := schema.ParseReceiverYAML([]byte(`
version: '2.0'
metrics:
  features: [application_span_otel, application_service_graph]
instrumentation:
  http:
    enabled:
      traces: true
      metrics: false
`))
	require.NoError(t, err)
	got, err := V2ToRuntime(ext)
	require.NoError(t, err)
	require.True(t, got.Metrics.Features.SpanMetrics())
	require.True(t, got.Metrics.Features.ServiceGraph())
	selection := instrumentations.NewMetricInstrumentationSelection(got.OTELMetrics.Instrumentations)
	require.False(t, selection.HTTPEnabled())
	require.True(t, selection.GRPCEnabled())
	require.Equal(t, got.OTELMetrics.Instrumentations, got.Prometheus.Instrumentations)
	require.True(t, instrumentations.NewInstrumentationSelection(got.Traces.Instrumentations).HTTPEnabled())

	_, docExt := RuntimeToV2(got)
	got, err = V2ToRuntime(docExt)
	require.NoError(t, err)
	require.False(t, instrumentations.NewMetricInstrumentationSelection(got.OTELMetrics.Instrumentations).HTTPEnabled())
}

func TestV2TargetInfo(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		body string
		want bool
	}{
		{name: "omitted", body: "metrics:\n  features: [application]\n", want: true},
		{name: "enabled", body: "metrics:\n  target_info:\n    enabled: true\n", want: true},
		{name: "disabled", body: "metrics:\n  target_info:\n    enabled: false\n", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			receiver, err := schema.ParseReceiverYAML([]byte("version: '2.0'\n" + tc.body))
			require.NoError(t, err)
			got, err := V2ToRuntime(receiver)
			require.NoError(t, err)
			require.Equal(t, tc.want, !got.Metrics.DisableTargetInfo)

			doc, _ := RuntimeToV2(got)
			data, err := yaml.Marshal(doc)
			require.NoError(t, err)
			parsed, ext, err := schema.ParseStandaloneYAML(data)
			require.NoError(t, err)
			require.NotNil(t, ext.Capture.Metrics.TargetInfo.Enabled)
			require.Equal(t, tc.want, *ext.Capture.Metrics.TargetInfo.Enabled)
			got, err = DocumentToRuntime(parsed)
			require.NoError(t, err)
			require.Equal(t, tc.want, !got.Metrics.DisableTargetInfo)
		})
	}
}

func TestV2TargetInfoProgrammaticPartialKeepsDefault(t *testing.T) {
	t.Parallel()

	got, err := V2ToRuntime(&schema.Extension{Version: schema.SupportedVersion})
	require.NoError(t, err)
	require.False(t, got.Metrics.DisableTargetInfo)
}
