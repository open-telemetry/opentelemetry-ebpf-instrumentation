// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/promtest"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/export/prom"
	"go.opentelemetry.io/obi/pkg/filter"
	"go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	"go.opentelemetry.io/obi/pkg/internal/netolly/flow/transport"
	"go.opentelemetry.io/obi/pkg/internal/pipe/dstlimit"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

const timeout = 5 * time.Second

func TestFilter(t *testing.T) {
	ctx := t.Context()

	promServer := testutil.NewPrometheusServer(t)

	// Flows pipeline that will discard any network flow not matching the "TCP" transport attribute
	flows := Flows{
		agentIP: net.ParseIP("1.2.3.4"),
		ctxInfo: &global.ContextInfo{
			Prometheus: promServer.Manager,
		},
		cfg: &obi.Config{
			Prometheus: prom.PrometheusConfig{
				Port: promServer.Port,
				Path: "/metrics",
				TTL:  time.Hour,
			},
			Metrics: perapp.GlobalMetricsConfig{Features: export.FeatureNetwork},
			Filters: filter.AttributesConfig{
				Network: map[string]filter.MatchDefinition{"transport": {Match: "TCP"}},
			},
			Attributes: obi.Attributes{Select: attributes.Selection{
				attributes.NetworkFlow.Section: attributes.InclusionLists{
					Include: []string{"obi_ip", "iface.direction", "dst_port", "iface", "src_port", "transport"},
				},
			}},
		},
		interfaceNamer: func(_ int) string { return "fakeiface" },
	}

	ringBuf := make(chan []*ebpf.Record, 10)
	// override eBPF flow fetchers
	newMapTracer = func(_ *Flows, _ *msg.Queue[[]*ebpf.Record]) swarm.RunFunc {
		return func(_ context.Context) {}
	}
	newRingBufTracer = func(_ *Flows, out *msg.Queue[[]*ebpf.Record]) swarm.RunFunc {
		return func(_ context.Context) {
			for i := range ringBuf {
				out.Send(i)
			}
		}
	}

	runner, err := flows.buildPipeline(ctx)
	require.NoError(t, err)

	go runner.Start(ctx)

	ringBuf <- []*ebpf.Record{
		fakeRecord(transport.UDP, 123, 456),
		fakeRecord(transport.TCP, 789, 1011),
		fakeRecord(transport.UDP, 333, 444),
	}
	ringBuf <- []*ebpf.Record{
		fakeRecord(transport.TCP, 1213, 1415),
		fakeRecord(transport.UDP, 3333, 8080),
	}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metrics, err := promtest.Scrape(promServer.URL)
		require.NoError(ct, err)

		// assuming metrics returned alphabetically ordered
		assert.Equal(ct, []promtest.ScrapedMetric{
			{Name: "obi_network_flow_bytes_total", Labels: map[string]string{
				"obi_ip": "1.2.3.4", "iface_direction": "ingress", "dst_port": "1011", "iface": "fakeiface", "src_port": "789", "transport": "TCP",
			}},
			{Name: "obi_network_flow_bytes_total", Labels: map[string]string{
				"obi_ip": "1.2.3.4", "iface_direction": "ingress", "dst_port": "1415", "iface": "fakeiface", "src_port": "1213", "transport": "TCP",
			}},
			// standard prometheus metrics. Leaving them here to simplify test verification
			{Name: "promhttp_metric_handler_errors_total", Labels: map[string]string{"cause": "encoding"}},
			{Name: "promhttp_metric_handler_errors_total", Labels: map[string]string{"cause": "gathering"}},
		}, metrics)
	}, timeout, 100*time.Millisecond)
}

func TestDstNamesLimit(t *testing.T) {
	ctx := t.Context()
	promServer := testutil.NewPrometheusServer(t)

	flows := Flows{
		agentIP: net.ParseIP("1.2.3.4"),
		ctxInfo: &global.ContextInfo{Prometheus: promServer.Manager},
		cfg: &obi.Config{
			Prometheus: prom.PrometheusConfig{
				Port: promServer.Port,
				Path: "/metrics",
				TTL:  time.Hour,
			},
			Metrics: perapp.GlobalMetricsConfig{Features: export.FeatureNetwork},
			Attributes: obi.Attributes{
				DstNamesPerSource: 1,
				Select: attributes.Selection{
					attributes.NetworkFlow.Section: attributes.InclusionLists{Include: []string{"src.name", "dst.name"}},
				},
			},
		},
		interfaceNamer: func(_ int) string { return "fakeiface" },
	}

	ringBuf := make(chan []*ebpf.Record, 10)
	origMapTracer, origRingBufTracer := newMapTracer, newRingBufTracer
	t.Cleanup(func() { newMapTracer, newRingBufTracer = origMapTracer, origRingBufTracer })
	newMapTracer = func(_ *Flows, _ *msg.Queue[[]*ebpf.Record]) swarm.RunFunc {
		return func(_ context.Context) {}
	}
	newRingBufTracer = func(_ *Flows, out *msg.Queue[[]*ebpf.Record]) swarm.RunFunc {
		return func(_ context.Context) {
			for i := range ringBuf {
				out.Send(i)
			}
		}
	}

	runner, err := flows.buildPipeline(ctx)
	require.NoError(t, err)
	go runner.Start(ctx)

	ringBuf <- []*ebpf.Record{
		fakeRecordWithAddrs("10.0.0.5", "10.0.0.9", 700),
		fakeRecordWithAddrs("10.0.0.5", "140.82.112.3", 1500),
		fakeRecordWithAddrs("10.0.0.6", "140.82.112.3", 300),
	}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metrics, err := promtest.Scrape(promServer.URL)
		require.NoError(ct, err)

		var bytes []promtest.ScrapedMetric
		for _, m := range metrics {
			if m.Name == "obi_network_flow_bytes_total" {
				bytes = append(bytes, m)
			}
		}
		assert.ElementsMatch(ct, []promtest.ScrapedMetric{
			{Name: "obi_network_flow_bytes_total", Value: 700, Labels: map[string]string{"src_name": "10.0.0.5", "dst_name": "10.0.0.9"}},
			{Name: "obi_network_flow_bytes_total", Value: 1500, Labels: map[string]string{"src_name": "10.0.0.5", "dst_name": dstlimit.OtherName}},
			{Name: "obi_network_flow_bytes_total", Value: 300, Labels: map[string]string{"src_name": "10.0.0.6", "dst_name": "140.82.112.3"}},
		}, bytes)
	}, timeout, 100*time.Millisecond)
}

func fakeRecordWithAddrs(src, dst string, bytes uint64) *ebpf.Record {
	record := fakeRecord(transport.TCP, 40000, 443)
	record.Metrics.Bytes = bytes
	copy(record.CommonAttrs.SrcAddr[:], net.ParseIP(src).To16())
	copy(record.CommonAttrs.DstAddr[:], net.ParseIP(dst).To16())
	return record
}

func fakeRecord(protocol transport.Protocol, srcPort, dstPort uint16) *ebpf.Record {
	return ebpf.NewRecord(
		ebpf.NetFlowId{TransportProtocol: uint8(protocol), SrcPort: srcPort, DstPort: dstPort},
		ebpf.NetFlowMetrics{},
	)
}
