// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package appolly

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/collector/pdata/pmetric"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/metadata/peer"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func TestPeerMetadataServiceGraphEligibility(t *testing.T) {
	for _, exporter := range []string{"otel", "prometheus", "both"} {
		for _, test := range []struct {
			name             string
			features         export.Features
			ruleGraph        bool
			wantGraph        bool
			otelISO, promISO bool
			v2               bool
			wantISO          bool
		}{
			{name: "application metrics only", features: export.FeatureApplicationRED},
			{name: "global service graph", features: export.FeatureApplicationRED | export.FeatureGraph, wantGraph: true},
			{name: "per-service graph", features: export.FeatureApplicationRED, ruleGraph: true, wantGraph: true},
			{name: "ISO selected by OTLP", features: export.FeatureGraph, wantGraph: true, otelISO: true, wantISO: exporter != "prometheus"},
			{name: "ISO selected by Prometheus", features: export.FeatureGraph, wantGraph: true, promISO: true, wantISO: exporter != "otel"},
			{name: "v2 gRPC only", features: export.FeatureGraph, wantGraph: true, otelISO: true, promISO: true, v2: true},
		} {
			t.Run(exporter+"/"+test.name, func(t *testing.T) {
				cfg := obi.DefaultConfig
				cfg.NameResolver = nil
				cfg.Metrics.Features = test.features
				cfg.PeerMetadata = peer.DefaultConfig()
				cfg.PeerMetadata.Enabled = true
				cfg.PeerMetadata.ListenAddress = "127.0.0.1"
				cfg.PeerMetadata.PeerCIDRs = []string{"127.0.0.0/8"}
				cfg.PeerMetadata.Port = testutil.FreeTCPPort(t)
				cfg.Attributes.InstanceID.OverrideHostname = "peer-host"
				if test.ruleGraph {
					cfg.Discovery.Instrument = services.GlobDefinitionCriteria{{
						Path:    services.NewGlob("service"),
						Metrics: perapp.SvcMetricsConfig{Features: export.FeatureGraph},
					}}
				}
				iso := []instrumentations.Instrumentation{instrumentations.InstrumentationISO8583}
				cfg.Traces.Instrumentations = iso
				if test.otelISO {
					cfg.OTELMetrics.Instrumentations = iso
				}
				if test.promISO {
					cfg.Prometheus.Instrumentations = iso
				}
				info := gctx(0, &cfg.OTELMetrics)
				if exporter != "prometheus" {
					cfg.OTELMetrics.MetricsExport = func(context.Context, pmetric.Metrics) error { return nil }
				}
				if exporter != "otel" {
					server := testutil.NewPrometheusServer(t)
					cfg.Prometheus.Port = server.Port
					info.Prometheus = server.Manager
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				input := msg.NewQueue[[]request.Span]()
				events := msg.NewQueue[exec.ProcessEvent]()
				var pipeline *Instrumenter
				var err error
				if test.v2 {
					selection := instrumentations.NewMetricInstrumentationSelection([]instrumentations.Instrumentation{instrumentations.InstrumentationGRPC})
					pipeline, err = BuildWithProtocolMetricSelection(ctx, &cfg, info, input, events, nil, &selection)
				} else {
					pipeline, err = Build(ctx, &cfg, info, input, events, nil)
				}
				require.NoError(t, err)
				done := pipeline.Start(ctx)
				defer func() { cancel(); require.NoError(t, <-done) }()

				snapshot, err := testutil.PeerMetadataSnapshot(t.Context(), cfg.PeerMetadata.Port)
				require.NoError(t, err)
				require.Equal(t, "peer-host", snapshot.GetHostname())
				require.Empty(t, snapshot.GetListeners())
				if test.wantGraph {
					require.NotNil(t, snapshot.MetricProtocols)
					protocols := instrumentations.InstrumentationSelection(snapshot.GetMetricProtocols())
					require.Equal(t, !test.v2, protocols.HTTPEnabled())
					require.True(t, protocols.GRPCEnabled())
					require.Equal(t, test.wantISO, protocols.ISO8583Enabled())
				} else {
					require.Nil(t, snapshot.MetricProtocols, "application metrics alone must not suppress remote client graph counts")
				}
			})
		}
	}
}
