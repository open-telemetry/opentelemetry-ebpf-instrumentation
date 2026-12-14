// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	metric2 "go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/pipe/dstlimit"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func TestMetricAttributes(t *testing.T) {
	defer otelcfg.RestoreEnvAfterExecution()()
	in := &ebpf.Record{
		CommonAttrs: pipe.CommonAttrs{
			DstPort: 3210,
			SrcPort: 12345,
			SrcName: "srcname",
			DstName: "dstname",
			Metadata: map[attr.Name]string{
				"k8s.src.name":      "srcname",
				"k8s.src.namespace": "srcnamespace",
				"k8s.dst.name":      "dstname",
				"k8s.dst.namespace": "dstnamespace",
			},
		},
	}
	in.CommonAttrs.SrcAddr = pipe.IPAddr{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 12, 34, 56, 78}
	in.CommonAttrs.DstAddr = pipe.IPAddr{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 33, 22, 11, 1}

	mcfg := &otelcfg.MetricsConfig{
		MetricsEndpoint:   "http://foo",
		Interval:          10 * time.Millisecond,
		ReportersCacheLen: 100,
		TTL:               5 * time.Minute,
	}
	me, err := newMetricsExporter(t.Context(), &global.ContextInfo{
		MetricAttributeGroups: attributes.GroupKubernetes,
		OTELMetricsExporter:   &otelcfg.MetricsExporterInstancer{Cfg: mcfg},
	}, &NetMetricsConfig{
		SelectorCfg: &attributes.SelectorConfig{
			SelectionCfg: map[attributes.Section]attributes.InclusionLists{
				attributes.NetworkFlow.Section:        {Include: []string{"*"}},
				attributes.NetworkFlowPackets.Section: {Include: []string{"*"}},
			},
		},
		Metrics:   mcfg,
		CommonCfg: &mpConfig,
	}, msg.NewQueue[[]*ebpf.Record]())
	require.NoError(t, err)

	for _, expirer := range []*Expirer[*ebpf.Record, metric2.Int64Counter, float64]{me.flowBytes, me.flowPackets} {
		_, reportedAttributes := expirer.ForRecord(in)
		for _, mustContain := range []attribute.KeyValue{
			attribute.String("src.address", "12.34.56.78"),
			attribute.String("dst.address", "33.22.11.1"),
			attribute.String("src.name", "srcname"),
			attribute.String("dst.name", "dstname"),
			attribute.Int("src.port", 12345),
			attribute.Int("dst.port", 3210),

			attribute.String("k8s.src.name", "srcname"),
			attribute.String("k8s.src.namespace", "srcnamespace"),
			attribute.String("k8s.dst.name", "dstname"),
			attribute.String("k8s.dst.namespace", "dstnamespace"),
		} {
			val, ok := reportedAttributes.Value(mustContain.Key)
			assert.Truef(t, ok, "expected %+v in %v", mustContain.Key, reportedAttributes)
			assert.Equal(t, mustContain.Value, val)
		}
	}
}

func TestMetricAttributes_Filter(t *testing.T) {
	defer otelcfg.RestoreEnvAfterExecution()()
	in := &ebpf.Record{
		CommonAttrs: pipe.CommonAttrs{
			DstPort: 3210,
			SrcPort: 12345,
			SrcName: "srcname",
			DstName: "dstname",
			Metadata: map[attr.Name]string{
				"k8s.src.name":      "srcname",
				"k8s.src.namespace": "srcnamespace",
				"k8s.dst.name":      "dstname",
				"k8s.dst.namespace": "dstnamespace",
			},
		},
	}
	in.CommonAttrs.SrcAddr = pipe.IPAddr{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 12, 34, 56, 78}
	in.CommonAttrs.DstAddr = pipe.IPAddr{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 33, 22, 11, 1}

	mcfg := &otelcfg.MetricsConfig{
		MetricsEndpoint:   "http://foo",
		Interval:          10 * time.Millisecond,
		ReportersCacheLen: 100,
	}
	me, err := newMetricsExporter(t.Context(), &global.ContextInfo{
		MetricAttributeGroups: attributes.GroupKubernetes,
		OTELMetricsExporter:   &otelcfg.MetricsExporterInstancer{Cfg: mcfg},
	},
		&NetMetricsConfig{
			SelectorCfg: &attributes.SelectorConfig{
				SelectionCfg: map[attributes.Section]attributes.InclusionLists{
					attributes.NetworkFlow.Section: {Include: []string{
						"src.address",
						"k8s.src.name",
						"k8s.dst.name",
					}},
					attributes.NetworkFlowPackets.Section: {Include: []string{
						"src.address",
						"k8s.src.name",
						"k8s.dst.name",
					}},
				},
			},
			Metrics:   mcfg,
			CommonCfg: &mpConfig,
		}, msg.NewQueue[[]*ebpf.Record]())
	require.NoError(t, err)

	for _, expirer := range []*Expirer[*ebpf.Record, metric2.Int64Counter, float64]{me.flowBytes, me.flowPackets} {
		_, reportedAttributes := expirer.ForRecord(in)
		for _, mustContain := range []attribute.KeyValue{
			attribute.String("src.address", "12.34.56.78"),
			attribute.String("k8s.src.name", "srcname"),
			attribute.String("k8s.dst.name", "dstname"),
		} {
			val, ok := reportedAttributes.Value(mustContain.Key)
			assert.True(t, ok)
			assert.Equal(t, mustContain.Value, val)
		}
		for _, mustNotContain := range []attribute.Key{
			"dst.address",
			"src.name",
			"dst.name",
			"k8s.src.namespace",
			"k8s.dst.namespace",
		} {
			assert.False(t, reportedAttributes.HasValue(mustNotContain))
		}
	}
}

func TestMetricsConfig_Enabled(t *testing.T) {
	endpointCfg := &otelcfg.MetricsConfig{MetricsEndpoint: "http://foo"}
	noEndpointCfg := &otelcfg.MetricsConfig{}
	networkFeatures := &perapp.GlobalMetricsConfig{Features: export.FeatureNetwork}
	noFeatures := &perapp.GlobalMetricsConfig{}

	for _, tt := range []struct {
		name    string
		cfg     NetMetricsConfig
		enabled bool
	}{
		{
			name:    "enabled with endpoint and network features",
			cfg:     NetMetricsConfig{Metrics: endpointCfg, CommonCfg: networkFeatures},
			enabled: true,
		},
		{
			name:    "disabled with nil metrics",
			cfg:     NetMetricsConfig{Metrics: nil, CommonCfg: networkFeatures},
			enabled: false,
		},
		{
			name:    "disabled with no endpoint",
			cfg:     NetMetricsConfig{Metrics: noEndpointCfg, CommonCfg: networkFeatures},
			enabled: false,
		},
		{
			name:    "disabled with no network features",
			cfg:     NetMetricsConfig{Metrics: endpointCfg, CommonCfg: noFeatures},
			enabled: false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.enabled, tt.cfg.Enabled())
		})
	}
}

func TestDo(t *testing.T) {
	defer otelcfg.RestoreEnvAfterExecution()()
	mcfg := &otelcfg.MetricsConfig{
		MetricsEndpoint:   "http://foo",
		Interval:          10 * time.Millisecond,
		ReportersCacheLen: 100,
		TTL:               5 * time.Minute,
	}
	input := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	me, err := newMetricsExporter(t.Context(), &global.ContextInfo{
		OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg},
	}, &NetMetricsConfig{
		SelectorCfg: &attributes.SelectorConfig{
			SelectionCfg: map[attributes.Section]attributes.InclusionLists{
				attributes.NetworkFlow.Section:        {Include: []string{"*"}},
				attributes.NetworkFlowPackets.Section: {Include: []string{"*"}},
				attributes.NetworkInterZone.Section:   {Include: []string{"*"}},
			},
		},
		Metrics:   mcfg,
		CommonCfg: &mpConfig,
	}, input)
	require.NoError(t, err)
	require.NotNil(t, me.flowBytes)
	require.NotNil(t, me.flowPackets)
	require.NotNil(t, me.interZoneBytes)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go me.Do(ctx)

	input.Send([]*ebpf.Record{
		// cross-zone record: should be tracked by flowBytes, flowPackets and interZoneBytes
		{
			CommonAttrs: pipe.CommonAttrs{
				SrcName: "svc-a", DstName: "svc-b",
				SrcZone: "us-east-1a", DstZone: "us-east-1b",
			},
			Metrics: ebpf.NetFlowMetrics{Bytes: 100, Packets: 5},
		},
		// same-zone record: should be tracked by flowBytes and flowPackets only
		{
			CommonAttrs: pipe.CommonAttrs{
				SrcName: "svc-c", DstName: "svc-d",
				SrcZone: "us-east-1a", DstZone: "us-east-1a",
			},
			Metrics: ebpf.NetFlowMetrics{Bytes: 200, Packets: 7},
		},
		// unknown-zone peer: not a zone crossing
		{
			CommonAttrs: pipe.CommonAttrs{
				SrcName: "svc-e", DstName: "203.0.113.7",
				SrcZone: "us-east-1a",
			},
			Metrics: ebpf.NetFlowMetrics{Bytes: 300, Packets: 9},
		},
	})

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		assert.Len(ct, me.flowBytes.cache().AttributeSets(), 3,
			"expected 3 flow entries (all records)")
		assert.Len(ct, me.flowPackets.cache().AttributeSets(), 3,
			"expected 3 flow packets entries (all records)")
		assert.Len(ct, me.interZoneBytes.cache().AttributeSets(), 1,
			"expected 1 inter-zone entry (only cross-zone record)")
	}, 5*time.Second, 10*time.Millisecond)
}

func TestDoLimitsDstNames(t *testing.T) {
	me, input := startLimitedNetExporter(t, export.FeatureNetwork, attributes.Selection{
		attributes.NetworkFlow.Section: {Include: []string{"src.name", "dst.name"}},
	})

	batch := []*ebpf.Record{
		{CommonAttrs: pipe.CommonAttrs{SrcName: "svc-a", DstName: "svc-b"}, Metrics: ebpf.NetFlowMetrics{Bytes: 100}},
		{CommonAttrs: pipe.CommonAttrs{SrcName: "svc-a", DstName: "svc-c"}, Metrics: ebpf.NetFlowMetrics{Bytes: 200}},
	}
	input.Send(batch)

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		assert.ElementsMatch(ct, []string{"svc-b", dstlimit.OtherName}, dstNames(me.flowBytes.cache().AttributeSets()))
	}, 5*time.Second, 10*time.Millisecond)
	// other exporters read the same records
	assert.Equal(t, "svc-c", batch[1].CommonAttrs.DstName)
}

func TestDoLimitsInterZoneDstNames(t *testing.T) {
	me, input := startLimitedNetExporter(t, export.FeatureNetworkInterZone, attributes.Selection{
		attributes.NetworkInterZone.Section: {Include: []string{"src.name", "dst.name"}},
	})

	input.Send([]*ebpf.Record{
		// the inter-zone metric does not report a same-zone flow, so it takes no name slot
		{
			CommonAttrs: pipe.CommonAttrs{SrcName: "svc-a", DstName: "svc-x", SrcZone: "us-east-1a", DstZone: "us-east-1a"},
			Metrics:     ebpf.NetFlowMetrics{Bytes: 100},
		},
		{
			CommonAttrs: pipe.CommonAttrs{SrcName: "svc-a", DstName: "svc-b", SrcZone: "us-east-1a", DstZone: "us-east-1b"},
			Metrics:     ebpf.NetFlowMetrics{Bytes: 200},
		},
	})

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		assert.ElementsMatch(ct, []string{"svc-b"}, dstNames(me.interZoneBytes.cache().AttributeSets()))
	}, 5*time.Second, 10*time.Millisecond)
}

// startLimitedNetExporter runs a network exporter that reports one destination name per source.
func startLimitedNetExporter(
	t *testing.T, features export.Features, selection attributes.Selection,
) (*netMetricsExporter, *msg.Queue[[]*ebpf.Record]) {
	t.Cleanup(otelcfg.RestoreEnvAfterExecution())
	mcfg := &otelcfg.MetricsConfig{
		MetricsEndpoint:   "http://foo",
		Interval:          10 * time.Millisecond,
		ReportersCacheLen: 100,
		TTL:               5 * time.Minute,
	}
	input := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	me, err := newMetricsExporter(t.Context(), &global.ContextInfo{
		OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg},
	}, &NetMetricsConfig{
		SelectorCfg:       &attributes.SelectorConfig{SelectionCfg: selection},
		Metrics:           mcfg,
		CommonCfg:         &perapp.GlobalMetricsConfig{Features: features},
		DstNamesPerSource: 1,
	}, input)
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

func TestGetFilteredNetworkResourceAttrs(t *testing.T) {
	hostID := "test-host-id"
	attrSelector := attributes.Selection{
		attributes.NetworkFlow.Section: attributes.InclusionLists{
			Include: []string{"*"},
			Exclude: []string{"host.*"},
		},
	}

	attrs := getFilteredNetworkResourceAttrs(hostID, attrSelector)

	expectedAttrs := []string{
		"obi.version",
		"obi.revision",
		"telemetry.distro.name",
		"telemetry.distro.version",
	}

	attrMap := make(map[string]string)
	for _, attr := range attrs {
		attrMap[string(attr.Key)] = attr.Value.AsString()
	}

	for _, key := range expectedAttrs {
		v, exists := attrMap[key]
		assert.True(t, exists, "Expected attribute %s not found", key)
		assert.NotEmpty(t, v, "Expected attribute %s to have a value", key)
	}

	_, hostIDExists := attrMap["host.id"]
	assert.False(t, hostIDExists, "Host ID should be filtered out")
}
