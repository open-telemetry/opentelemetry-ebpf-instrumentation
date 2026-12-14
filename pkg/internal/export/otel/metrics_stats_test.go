// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/instrumentation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	otelmetric "go.opentelemetry.io/obi/pkg/export/otel/metric"
	metricapi "go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/pipe/dstlimit"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

var defaultStatRttInstrument = otelmetric.Instrument{
	Name:  attributes.StatTCPRtt.OTEL,
	Scope: instrumentation.Scope{Name: statScopeName},
}

var defaultExpCfg = otelcfg.ExponentialHistogramConfig{MaxSize: 64, MaxScale: 12}

type tcpByteCounter struct {
	metricapi.Int64Counter
	increments []int64
}

func (c *tcpByteCounter) Add(_ context.Context, increment int64, _ ...metricapi.AddOption) {
	c.increments = append(c.increments, increment)
}

func TestTCPByteIncrementsPreserveUnsignedDelta(t *testing.T) {
	for _, bytes := range []uint64{0, math.MaxUint32 + 1, math.MaxInt64, math.MaxInt64 + 1, math.MaxUint64} {
		counter := &tcpByteCounter{}
		addTCPBytes(t.Context(), counter, bytes, attribute.NewSet())
		var total uint64
		for _, increment := range counter.increments {
			require.GreaterOrEqual(t, increment, int64(0))
			total += uint64(increment)
		}
		assert.Equal(t, bytes, total)
		require.NotEmpty(t, counter.increments)
		assert.LessOrEqual(t, len(counter.increments), 3)
	}
}

func TestStatHistogramView_ExponentialUsesConfiguredMaxSizeAndScale(t *testing.T) {
	buckets := []float64{0.001, 0.010, 0.100, 1.0}
	view := statHistogramView(attributes.StatTCPRtt.OTEL, buckets, true, defaultExpCfg)

	stream, ok := view(defaultStatRttInstrument)
	require.True(t, ok)

	aggregation, ok := stream.Aggregation.(sdkmetric.AggregationBase2ExponentialHistogram)
	require.True(t, ok)
	assert.Equal(t, int32(64), aggregation.MaxSize)
	assert.Equal(t, int32(12), aggregation.MaxScale)
}

func TestStatHistogramView_ExplicitUsesBuckets(t *testing.T) {
	buckets := []float64{0.001, 0.010, 0.100, 1.0}
	view := statHistogramView(attributes.StatTCPRtt.OTEL, buckets, false, otelcfg.ExponentialHistogramConfig{})

	stream, ok := view(defaultStatRttInstrument)
	require.True(t, ok)

	aggregation, ok := stream.Aggregation.(sdkmetric.AggregationExplicitBucketHistogram)
	require.True(t, ok)
	assert.Equal(t, buckets, aggregation.Boundaries)
}

func TestStatMetricsLimitDstNames(t *testing.T) {
	me, input := startLimitedStatExporter(t)

	input.Send([]*ebpf.Stat{
		{CommonAttrs: pipe.CommonAttrs{SrcName: "svc-a", DstName: "svc-b"}, TCPRtt: &ebpf.TCPRtt{SrttUs: 100}},
		{CommonAttrs: pipe.CommonAttrs{SrcName: "svc-a", DstName: "svc-c"}, TCPRtt: &ebpf.TCPRtt{SrttUs: 200}},
	})

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		assert.ElementsMatch(ct, []string{"svc-b", dstlimit.OtherName}, dstNames(me.tcpRtt.entries.All()))
	}, 5*time.Second, 10*time.Millisecond)
}

func TestStatMetricsCountOnlyReportedDstNames(t *testing.T) {
	me, input := startLimitedStatExporter(t)

	input.Send([]*ebpf.Stat{
		// tcp io does not report dst.name, so its destinations take no name slot
		{CommonAttrs: pipe.CommonAttrs{SrcName: "svc-a", DstName: "svc-x"}, TCPIo: &ebpf.TCPIo{Bytes: 100}},
		{CommonAttrs: pipe.CommonAttrs{SrcName: "svc-a", DstName: "svc-b"}, TCPRtt: &ebpf.TCPRtt{SrttUs: 200}},
	})

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		assert.ElementsMatch(ct, []string{"svc-b"}, dstNames(me.tcpRtt.entries.All()))
		assert.Len(ct, me.tcpIo.entries.All(), 1)
	}, 5*time.Second, 10*time.Millisecond)
}

// startLimitedStatExporter runs a stat exporter that reports one destination name per source,
// with dst.name selected for tcp rtt but not for tcp io.
func startLimitedStatExporter(t *testing.T) (*StatMetricsExporter, *msg.Queue[[]*ebpf.Stat]) {
	t.Cleanup(otelcfg.RestoreEnvAfterExecution())
	mcfg := &otelcfg.MetricsConfig{
		MetricsEndpoint:   "http://foo",
		Interval:          10 * time.Millisecond,
		ReportersCacheLen: 100,
		TTL:               5 * time.Minute,
	}
	input := msg.NewQueue[[]*ebpf.Stat](msg.ChannelBufferLen(10))
	me, err := NewStatMetricsExporter(t.Context(), &global.ContextInfo{
		OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg},
	}, &StatMetricsConfig{
		SelectorCfg: &attributes.SelectorConfig{
			SelectionCfg: map[attributes.Section]attributes.InclusionLists{
				attributes.StatTCPRtt.Section: {Include: []string{"src.name", "dst.name"}},
				attributes.StatTCPIo.Section:  {Include: []string{"src.name"}},
			},
		},
		Metrics:           mcfg,
		CommonCfg:         &perapp.GlobalMetricsConfig{Features: export.FeatureStatsTCPRtt | export.FeatureStatsTCPIo},
		DstNamesPerSource: 1,
	}, ebpf.LegacyRecordBatches(input.Subscribe()))
	require.NoError(t, err)
	go me.Do(t.Context())
	return me, input
}

func dstNames(series []attribute.Set) []string {
	names := make([]string, 0, len(series))
	for _, set := range series {
		name, _ := set.Value(attr.DstName.OTEL())
		names = append(names, name.AsString())
	}
	return names
}
