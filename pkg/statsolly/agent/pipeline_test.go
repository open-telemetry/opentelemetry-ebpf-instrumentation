// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"math"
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
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/pipe/cidr"
	"go.opentelemetry.io/obi/pkg/internal/pipe/dstlimit"
	"go.opentelemetry.io/obi/pkg/internal/pipe/geoip"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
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

	stats := Stats{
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
			Metrics: perapp.GlobalMetricsConfig{Features: export.FeatureStatsTCPRtt | export.FeatureStatsTCPFailedConnections | export.FeatureStatsTCPRetransmits | export.FeatureStatsTCPIo | export.FeatureStatsTCPSuccessfulConnections | export.FeatureStatsTCPResets},
			Attributes: obi.Attributes{Select: attributes.Selection{
				attributes.StatTCPRtt.Section: attributes.InclusionLists{
					Include: []string{"obi_ip", "dst_port", "src_port"},
				},
				attributes.StatTCPFailedConnections.Section: attributes.InclusionLists{
					Include: []string{"obi_ip", "dst_port", "src_port", "reason"},
				},
				attributes.StatTCPSuccessfulConnections.Section: attributes.InclusionLists{
					Include: []string{"obi_ip", "dst_port", "src_port", "network_tcp_handshake_role"},
				},
				attributes.StatTCPRetransmits.Section: attributes.InclusionLists{
					Include: []string{"obi_ip", "dst_port", "src_port"},
				},
				attributes.StatTCPIo.Section: attributes.InclusionLists{
					Include: []string{"obi_ip", "dst_port", "src_port", "network_io_direction"},
				},
				attributes.StatTCPResets.Section: attributes.InclusionLists{
					Include: []string{"obi_ip", "dst_port", "src_port", "network_io_direction", "network_tcp_reset_cause"},
				},
			}},
		},
	}

	ringBuf := make(chan []*ebpf.Record, 10)
	// override eBPF stat fetchers
	newRingBufTracer = func(_ *Stats, out *msg.Queue[[]*ebpf.Record]) swarm.RunFunc {
		return func(ctx context.Context) {
			for i := range ringBuf {
				out.SendCtx(ctx, i)
			}
		}
	}

	runner, err := stats.buildPipeline(ctx, ctx)
	require.NoError(t, err)

	go runner.Start(ctx)

	ringBuf <- []*ebpf.Record{
		fakeRecord(123, 456),
		fakeRecord(789, 1011),
		fakeRecord(333, 444),
	}
	ringBuf <- []*ebpf.Record{
		fakeRecord(1213, 1415),
		fakeRecord(3333, 8080),
	}

	ringBuf <- []*ebpf.Record{
		fakeFailedConnRecord(555, 666, uint8(ebpf.CodeConnectionRefused)),
		fakeFailedConnRecord(777, 888, uint8(ebpf.CodeTimedOut)),
	}

	ringBuf <- []*ebpf.Record{
		fakeSuccessfulConnRecord(444, 999, uint8(ebpf.CodeRoleClient)),
	}

	ringBuf <- []*ebpf.Record{
		fakeRetransmitRecord(777, 888),
	}

	ringBuf <- []*ebpf.Record{
		fakeIoRecord(100, 200, uint8(ebpf.CodeDirectionTransmit), 1500),
		fakeIoRecord(100, 200, uint8(ebpf.CodeDirectionReceive), 2000),
	}

	ringBuf <- []*ebpf.Record{
		fakeResetRecord(8082, 40000, uint8(ebpf.CodeDirectionTransmit), uint8(ebpf.CodeResetCauseApplication)),
		fakeResetRecord(40000, 8082, uint8(ebpf.CodeDirectionReceive), uint8(ebpf.CodeResetCauseUnknown)),
	}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		allMetrics, err := promtest.Scrape(promServer.URL)
		require.NoError(ct, err)

		// Filter for only the metrics you want to verify
		var filtered []promtest.ScrapedMetric
		for _, m := range allMetrics {
			switch m.Name {
			case "obi_stat_tcp_rtt_seconds_count",
				"obi_stat_tcp_failed_connections_total",
				"obi_stat_tcp_successful_connections_total",
				"obi_stat_tcp_retransmits_total",
				"obi_stat_tcp_io_bytes_total",
				"obi_stat_tcp_resets_total",
				"promhttp_metric_handler_errors_total":
				// Reset values to 0 if you don't care about the specific count,
				// or keep them if you want to verify the Value: 1 seen in your logs.
				filtered = append(filtered, m)
			}
		}

		assert.ElementsMatch(ct, []promtest.ScrapedMetric{
			{Name: "obi_stat_tcp_rtt_seconds_count", Value: 1, Labels: map[string]string{"obi_ip": "1.2.3.4", "dst_port": "1011", "src_port": "789"}},
			{Name: "obi_stat_tcp_rtt_seconds_count", Value: 1, Labels: map[string]string{"obi_ip": "1.2.3.4", "dst_port": "1415", "src_port": "1213"}},
			{Name: "obi_stat_tcp_rtt_seconds_count", Value: 1, Labels: map[string]string{"obi_ip": "1.2.3.4", "dst_port": "444", "src_port": "333"}},
			{Name: "obi_stat_tcp_rtt_seconds_count", Value: 1, Labels: map[string]string{"obi_ip": "1.2.3.4", "dst_port": "456", "src_port": "123"}},
			{Name: "obi_stat_tcp_rtt_seconds_count", Value: 1, Labels: map[string]string{"obi_ip": "1.2.3.4", "dst_port": "8080", "src_port": "3333"}},
			{Name: "obi_stat_tcp_failed_connections_total", Value: 1, Labels: map[string]string{"obi_ip": "1.2.3.4", "dst_port": "666", "src_port": "555", "reason": "refused"}},
			{Name: "obi_stat_tcp_failed_connections_total", Value: 1, Labels: map[string]string{"obi_ip": "1.2.3.4", "dst_port": "888", "src_port": "777", "reason": "timed-out"}},
			{Name: "obi_stat_tcp_successful_connections_total", Value: 1, Labels: map[string]string{"obi_ip": "1.2.3.4", "dst_port": "999", "src_port": "444", "network_tcp_handshake_role": "client"}},
			{Name: "obi_stat_tcp_retransmits_total", Value: 1, Labels: map[string]string{"obi_ip": "1.2.3.4", "dst_port": "888", "src_port": "777"}},
			{Name: "obi_stat_tcp_io_bytes_total", Value: 1500, Labels: map[string]string{"obi_ip": "1.2.3.4", "dst_port": "200", "src_port": "100", "network_io_direction": "transmit"}},
			{Name: "obi_stat_tcp_io_bytes_total", Value: 2000, Labels: map[string]string{"obi_ip": "1.2.3.4", "dst_port": "200", "src_port": "100", "network_io_direction": "receive"}},
			{Name: "obi_stat_tcp_resets_total", Value: 1, Labels: map[string]string{"obi_ip": "1.2.3.4", "dst_port": "40000", "src_port": "8082", "network_io_direction": "transmit", "network_tcp_reset_cause": "application"}},
			{Name: "obi_stat_tcp_resets_total", Value: 1, Labels: map[string]string{"obi_ip": "1.2.3.4", "dst_port": "8082", "src_port": "40000", "network_io_direction": "receive", "network_tcp_reset_cause": ""}},
			{Name: "promhttp_metric_handler_errors_total", Value: 0, Labels: map[string]string{"cause": "encoding"}},
			{Name: "promhttp_metric_handler_errors_total", Value: 0, Labels: map[string]string{"cause": "gathering"}},
		}, filtered)
	}, timeout, 100*time.Millisecond)
}

func TestCIDRAttributes(t *testing.T) {
	ringBuf, promURL := startIoPipeline(t, attributes.GroupStatsCIDR, &obi.Config{Stats: obi.StatsConfig{CIDRs: cidr.Definitions{
		{CIDR: "0.0.0.0/0", Name: "external"},
		{CIDR: "10.0.0.0/8", Name: "internal"},
	}}}, nil)

	ringBuf <- []*ebpf.Record{
		fakeIoRecordWithAddrs("10.0.0.5", "140.82.112.3", 1500),
		fakeIoRecordWithAddrs("10.0.0.5", "10.0.0.9", 700),
	}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		assert.ElementsMatch(ct, []promtest.ScrapedMetric{
			{Name: "obi_stat_tcp_io_bytes_total", Value: 1500, Labels: map[string]string{
				"src_address": "10.0.0.5", "dst_address": "140.82.112.3", "network_io_direction": "transmit",
				"src_cidr": "internal", "dst_cidr": "external",
			}},
			{Name: "obi_stat_tcp_io_bytes_total", Value: 700, Labels: map[string]string{
				"src_address": "10.0.0.5", "dst_address": "10.0.0.9", "network_io_direction": "transmit",
				"src_cidr": "internal", "dst_cidr": "internal",
			}},
		}, scrapeIo(ct, promURL))
	}, timeout, 100*time.Millisecond)
}

func TestGeoIPAttributes(t *testing.T) {
	ringBuf, promURL := startIoPipeline(t, attributes.GroupStatsGeoIP, &obi.Config{Stats: obi.StatsConfig{GeoIP: geoip.GeoIP{
		MaxMindInfo: geoip.MaxMindConfig{
			ASNPath:     "../../../internal/test/geoip/GeoLite2-ASN-Test.mmdb",
			CountryPath: "../../../internal/test/geoip/GeoIP2-Country-Test.mmdb",
		},
		CacheLen: 16,
		CacheTTL: time.Hour,
	}}}, nil)

	ringBuf <- []*ebpf.Record{
		fakeIoRecordWithAddrs("10.0.0.5", "216.160.83.57", 5<<30),
	}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		assert.ElementsMatch(ct, []promtest.ScrapedMetric{
			{Name: "obi_stat_tcp_io_bytes_total", Value: 5 << 30, Labels: map[string]string{
				"src_address": "10.0.0.5", "dst_address": "216.160.83.57", "network_io_direction": "transmit",
				"src_country": "", "dst_country": "US", "src_asn": "", "dst_asn": "AS209",
			}},
		}, scrapeIo(ct, promURL))
	}, timeout, 100*time.Millisecond)
}

func TestDstNamesLimit(t *testing.T) {
	ringBuf, promURL := startIoPipeline(t, 0, &obi.Config{Attributes: obi.Attributes{
		DstNamesPerSource: 1,
		Select: attributes.Selection{
			attributes.StatTCPIo.Section: attributes.InclusionLists{Include: []string{"src.name", "dst.name"}},
		},
	}}, nil)

	ringBuf <- []*ebpf.Record{
		fakeIoRecordWithAddrs("10.0.0.5", "10.0.0.9", 700),
		fakeIoRecordWithAddrs("10.0.0.5", "140.82.112.3", 1500),
		fakeIoRecordWithAddrs("10.0.0.6", "140.82.112.3", 300),
	}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		assert.ElementsMatch(ct, []promtest.ScrapedMetric{
			{Name: "obi_stat_tcp_io_bytes_total", Value: 700, Labels: map[string]string{"src_name": "10.0.0.5", "dst_name": "10.0.0.9"}},
			{Name: "obi_stat_tcp_io_bytes_total", Value: 1500, Labels: map[string]string{"src_name": "10.0.0.5", "dst_name": dstlimit.OtherName}},
			{Name: "obi_stat_tcp_io_bytes_total", Value: 300, Labels: map[string]string{"src_name": "10.0.0.6", "dst_name": "140.82.112.3"}},
		}, scrapeIo(ct, promURL))
	}, timeout, 100*time.Millisecond)
}

func TestSharedStatsExportQueuePreservesLargeDelta(t *testing.T) {
	for _, name := range []string{"default", "override"} {
		t.Run(name, func(t *testing.T) {
			var queue *msg.Queue[[]*ebpf.Stat]
			var exported <-chan []*ebpf.Stat
			if name == "override" {
				queue = msg.NewQueue[[]*ebpf.Stat](msg.ChannelBufferLen(3))
				exported = queue.Subscribe()
			}
			ringBuf, promURL := startIoPipeline(t, 0, &obi.Config{}, queue)
			defer close(ringBuf)
			record := fakeIoRecordWithAddrs("10.0.0.5", "10.0.0.9", 5<<30)
			record.TCPIo.Role = uint8(ebpf.CodeRoleClient)
			ringBuf <- []*ebpf.Record{record}

			want := float64(5 << 30)
			if exported != nil {
				var chunks []*ebpf.Stat
				for range 2 {
					chunks = append(chunks, testutil.ReadChannel(t, exported, timeout)...)
				}
				require.Len(t, chunks, 2)
				assert.Equal(t, uint32(math.MaxUint32), chunks[0].TCPIo.Bytes)
				assert.Equal(t, uint32((5<<30)-math.MaxUint32), chunks[1].TCPIo.Bytes)
				for _, chunk := range chunks {
					assert.Equal(t, record.CommonAttrs, chunk.CommonAttrs)
					assert.Equal(t, record.TCPIo.Role, chunk.TCPIo.Role)
					assert.Equal(t, record.TCPIo.Direction, chunk.TCPIo.Direction)
				}

				// The supplied queue remains the input to the built-in exporters.
				injected := *chunks[0]
				io := *injected.TCPIo
				io.Bytes = 7
				injected.TCPIo = &io
				queue.SendCtx(t.Context(), []*ebpf.Stat{&injected})
				want += float64(io.Bytes)
			}
			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				metrics := scrapeIo(ct, promURL)
				require.Len(ct, metrics, 1)
				assert.InDelta(ct, want, metrics[0].Value, 0.001)
			}, timeout, 10*time.Millisecond)
		})
	}
}

func startIoPipeline(t *testing.T, groups attributes.AttrGroups, cfg *obi.Config,
	override *msg.Queue[[]*ebpf.Stat],
) (chan<- []*ebpf.Record, string) {
	ctx := t.Context()
	promServer := testutil.NewPrometheusServer(t)

	cfg.Prometheus = prom.PrometheusConfig{
		Port: promServer.Port,
		Path: "/metrics",
		TTL:  time.Hour,
	}
	cfg.Metrics = perapp.GlobalMetricsConfig{Features: export.FeatureStatsTCPIo}
	stats := Stats{
		agentIP: net.ParseIP("1.2.3.4"),
		ctxInfo: &global.ContextInfo{
			Prometheus:               promServer.Manager,
			MetricAttributeGroups:    groups,
			OverrideStatsExportQueue: override,
		},
		cfg: cfg,
	}

	ringBuf := make(chan []*ebpf.Record, 10)
	origRingBufTracer := newRingBufTracer
	t.Cleanup(func() { newRingBufTracer = origRingBufTracer })
	newRingBufTracer = func(_ *Stats, out *msg.Queue[[]*ebpf.Record]) swarm.RunFunc {
		return func(ctx context.Context) {
			defer out.MarkCloseable()
			for i := range ringBuf {
				out.SendCtx(ctx, i)
			}
		}
	}

	runner, err := stats.buildPipeline(ctx, ctx)
	require.NoError(t, err)

	go runner.Start(ctx)

	return ringBuf, promServer.URL
}

func scrapeIo(ct *assert.CollectT, url string) []promtest.ScrapedMetric {
	allMetrics, err := promtest.Scrape(url)
	require.NoError(ct, err)

	var io []promtest.ScrapedMetric
	for _, m := range allMetrics {
		if m.Name == "obi_stat_tcp_io_bytes_total" {
			io = append(io, m)
		}
	}
	return io
}

func fakeIoRecordWithAddrs(src, dst string, bytes uint64) *ebpf.Record {
	record := fakeIoRecord(40000, 443, uint8(ebpf.CodeDirectionTransmit), bytes)
	copy(record.CommonAttrs.SrcAddr[:], net.ParseIP(src).To16())
	copy(record.CommonAttrs.DstAddr[:], net.ParseIP(dst).To16())
	return record
}

func fakeRecord(srcPort, dstPort uint16) *ebpf.Record {
	return &ebpf.Record{
		TCPRtt: &ebpf.TCPRtt{
			SrttUs: 100,
		},
		CommonAttrs: pipe.CommonAttrs{
			SrcPort: srcPort,
			DstPort: dstPort,
		},
	}
}

func fakeFailedConnRecord(srcPort, dstPort uint16, reason uint8) *ebpf.Record {
	return &ebpf.Record{
		TCPFailedConnection: &ebpf.TCPFailedConnection{
			Reason: reason,
		},
		CommonAttrs: pipe.CommonAttrs{
			SrcPort: srcPort,
			DstPort: dstPort,
		},
	}
}

func fakeSuccessfulConnRecord(srcPort, dstPort uint16, role uint8) *ebpf.Record {
	return &ebpf.Record{
		Type: ebpf.StatTypeTCPSuccessfulConnection,
		TCPSuccessfulConnection: &ebpf.TCPSuccessfulConnection{
			Role: role,
		},
		CommonAttrs: pipe.CommonAttrs{
			SrcPort: srcPort,
			DstPort: dstPort,
		},
	}
}

func fakeRetransmitRecord(srcPort, dstPort uint16) *ebpf.Record {
	return &ebpf.Record{
		TCPRetransmit: true,
		CommonAttrs: pipe.CommonAttrs{
			SrcPort: srcPort,
			DstPort: dstPort,
		},
	}
}

func fakeIoRecord(srcPort, dstPort uint16, direction uint8, bytes uint64) *ebpf.Record {
	return &ebpf.Record{
		TCPIo: &ebpf.TCPIo64{
			Direction: direction,
			Bytes:     bytes,
		},
		CommonAttrs: pipe.CommonAttrs{
			SrcPort: srcPort,
			DstPort: dstPort,
		},
	}
}

func fakeResetRecord(srcPort, dstPort uint16, direction, cause uint8) *ebpf.Record {
	return &ebpf.Record{
		Type: ebpf.StatTypeTCPReset,
		TCPReset: &ebpf.TCPReset{
			Direction: direction,
			Cause:     cause,
		},
		CommonAttrs: pipe.CommonAttrs{
			SrcPort: srcPort,
			DstPort: dstPort,
		},
	}
}
