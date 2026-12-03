// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package prom

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func TestStatMetricsCountOnlyReportedDstNames(t *testing.T) {
	registry, promURL := newPrometheusTestServer(t)
	stats := msg.NewQueue[[]*ebpf.Stat](msg.ChannelBufferLen(20))
	exporter, err := StatsPrometheusEndpoint(
		&global.ContextInfo{Prometheus: registry.Manager},
		&StatsPrometheusConfig{
			Config: &PrometheusConfig{
				Port: registry.Port,
				Path: "/metrics",
				TTL:  3 * time.Minute,
			},
			SelectorCfg: &attributes.SelectorConfig{SelectionCfg: attributes.Selection{
				attributes.StatTCPRtt.Section: attributes.InclusionLists{Include: []string{"src_name", "dst_name"}},
				attributes.StatTCPIo.Section:  attributes.InclusionLists{Include: []string{"src_name"}},
			}},
			CommonCfg:         &perapp.GlobalMetricsConfig{Features: export.FeatureStatsTCPRtt | export.FeatureStatsTCPIo},
			DstNamesPerSource: 1,
		}, stats)(t.Context())
	require.NoError(t, err)
	go exporter(t.Context())

	stats.Send([]*ebpf.Stat{
		// tcp io does not report dst_name, so its destinations take no name slot
		{CommonAttrs: pipe.CommonAttrs{SrcName: "foo", DstName: "bar"}, TCPIo: &ebpf.TCPIo{Bytes: 123}},
		{CommonAttrs: pipe.CommonAttrs{SrcName: "foo", DstName: "baz"}, TCPRtt: &ebpf.TCPRtt{SrttUs: 100}},
		{CommonAttrs: pipe.CommonAttrs{SrcName: "foo", DstName: "qux"}, TCPRtt: &ebpf.TCPRtt{SrttUs: 100}},
	})

	var exported string
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		exported = getMetrics(ct, promURL)
		assert.Contains(ct, exported, `dst_name="baz"`)
		assert.Contains(ct, exported, `dst_name="~other"`)
	}, timeout, 100*time.Millisecond)
	assert.NotContains(t, exported, `dst_name="qux"`)
}
