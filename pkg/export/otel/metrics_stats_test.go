// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/collector"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	statsebpf "go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func TestStatMetricsExporterPreservesLegacyInput(t *testing.T) {
	records := make(chan collector.MetricRecord, 10)
	mcfg := shutdownTestConfig(records, 10)
	input := msg.NewQueue[[]*statsebpf.Stat](msg.ChannelBufferLen(1))
	run, err := StatMetricsExporterProvider(
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
		&StatMetricsConfig{Metrics: mcfg, SelectorCfg: &attributes.SelectorConfig{}, CommonCfg: &perapp.GlobalMetricsConfig{Features: export.FeatureStatsTCPIo}}, input,
	)(t.Context())
	require.NoError(t, err)
	runUntilInputCloses(t, run, func() {
		input.Send([]*statsebpf.Stat{{Type: statsebpf.StatTypeTCPIo, TCPIo: &statsebpf.TCPIo{Bytes: math.MaxUint32}}})
		input.Close()
	})
	exported := readMetricsByName(t, records, time.Second, attributes.StatTCPIo.OTEL)
	require.Len(t, exported, 1)
	assert.Equal(t, int64(math.MaxUint32), exported[0].IntVal)
}
