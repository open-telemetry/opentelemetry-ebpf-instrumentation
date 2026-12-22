// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/internal/test/collector"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	"go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

const timeout = 20 * time.Second

var mpConfig = perapp.GlobalMetricsConfig{Features: export.FeatureAll}

type removedMetric struct{ removals int }

func (m *removedMetric) Remove(_ context.Context, _ ...metric.RemoveOption) {
	m.removals++
}

func TestExpirerForRecordRemovesExpiredMetrics(t *testing.T) {
	now := time.Unix(100, 0)
	clock := func() time.Time { return now }
	metric := &removedMetric{}
	exp := NewExpirer[map[string]string, *removedMetric, int64](
		t.Context(), metric, []attributes.Field[map[string]string, attribute.KeyValue]{
			{Get: func(record map[string]string) attribute.KeyValue { return attribute.String("edge", record["edge"]) }},
		}, clock, time.Minute,
	)
	_, attrs := exp.ForRecord(map[string]string{"edge": "frontend-catalog"})
	value, ok := attrs.Value(attribute.Key("edge"))
	require.True(t, ok)
	assert.Equal(t, "frontend-catalog", value.AsString())

	now = now.Add(2 * time.Minute)
	_, attrs = exp.ForRecord(map[string]string{"edge": "frontend-orders"})
	value, ok = attrs.Value(attribute.Key("edge"))
	require.True(t, ok)
	assert.Equal(t, "frontend-orders", value.AsString())
	require.Equal(t, 1, metric.removals)
}

func TestExpirerExpireRemovesMetricsWithoutAnotherRecord(t *testing.T) {
	now := time.Unix(100, 0)
	metric := &removedMetric{}
	exp := NewExpirer[map[string]string, *removedMetric, int64](
		t.Context(), metric, []attributes.Field[map[string]string, attribute.KeyValue]{
			{Get: func(record map[string]string) attribute.KeyValue { return attribute.String("edge", record["edge"]) }},
		}, func() time.Time { return now }, time.Minute,
	)
	exp.ForRecord(map[string]string{"edge": "frontend-catalog"})

	now = now.Add(time.Minute + time.Second)
	exp.Expire()

	assert.Equal(t, 1, metric.removals)
	assert.Equal(t, exp.lastExpiration, now)
}

func TestNetMetricsExpiration(t *testing.T) {
	defer otelcfg.RestoreEnvAfterExecution()()
	ctx := t.Context()

	otlp, err := collector.Start(ctx)
	require.NoError(t, err)

	now := syncedClock{now: time.Now()}
	timeNow = now.Now

	metrics := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(20))
	cfg := &otelcfg.MetricsConfig{
		Interval:        50 * time.Millisecond,
		CommonEndpoint:  otlp.ServerEndpoint,
		MetricsProtocol: otelcfg.ProtocolHTTPProtobuf,
		TTL:             3 * time.Minute,
		Instrumentations: []instrumentations.Instrumentation{
			instrumentations.InstrumentationALL,
		},
	}
	otelExporter, err := NetMetricsExporterProvider(
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{
			Cfg: cfg,
		}}, &NetMetricsConfig{
			Metrics: cfg, SelectorCfg: &attributes.SelectorConfig{
				SelectionCfg: attributes.Selection{
					attributes.NetworkFlow.Section: attributes.InclusionLists{
						Include: []string{"src.name", "dst.name"},
					},
				},
			},
			CommonCfg: &perapp.GlobalMetricsConfig{Features: export.FeatureNetwork},
		}, metrics)(ctx)
	require.NoError(t, err)

	go otelExporter(ctx)

	// WHEN it receives metrics
	metrics.Send([]*ebpf.Record{
		{
			CommonAttrs: pipe.CommonAttrs{DstName: "bar", SrcName: "foo"},
			Metrics:     ebpf.NetFlowMetrics{Bytes: 123},
		},
		{
			CommonAttrs: pipe.CommonAttrs{DstName: "bae", SrcName: "baz"},
			Metrics:     ebpf.NetFlowMetrics{Bytes: 456},
		},
	})

	// THEN the metrics are exported
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		assert.Equal(ct, map[string]string{"src.name": "foo", "dst.name": "bar"}, metric.Attributes)
		assert.InEpsilon(ct, 123, metric.IntVal, 0.001)
	}, timeout, 100*time.Millisecond)
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		assert.Equal(ct, map[string]string{"src.name": "baz", "dst.name": "bae"}, metric.Attributes)
		assert.InEpsilon(ct, 456, metric.IntVal, 0.001)
	}, timeout, 100*time.Millisecond)
	// AND WHEN it keeps receiving a subset of the initial metrics during the TTL
	now.Advance(2 * time.Minute)
	metrics.Send([]*ebpf.Record{
		{
			CommonAttrs: pipe.CommonAttrs{DstName: "bar", SrcName: "foo"},
			Metrics:     ebpf.NetFlowMetrics{Bytes: 123},
		},
	})

	// THEN THE metrics that have been received during the TTL period are still visible
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		assert.Equal(ct, map[string]string{"src.name": "foo", "dst.name": "bar"}, metric.Attributes)
		assert.InEpsilon(ct, 246, metric.IntVal, 0.001)
	}, timeout, 100*time.Millisecond)

	now.Advance(2 * time.Minute)
	metrics.Send([]*ebpf.Record{
		{
			CommonAttrs: pipe.CommonAttrs{DstName: "bar", SrcName: "foo"},
			Metrics:     ebpf.NetFlowMetrics{Bytes: 123},
		},
	})

	// makes sure that the records channel is emptied and any remaining
	// old metric is sent and then the channel is re-emptied
	otlp.ResetRecords()
	readChan(t, otlp.Records())
	otlp.ResetRecords()

	// BUT not the metrics that haven't been received during that time.
	// We just know it because OTEL will only sends foo/bar metric.
	// If this test is flaky: it means it is actually failing
	// repeating 10 times to make sure that only this metric is forwarded
	for range 10 {
		metric := readChan(t, otlp.Records())
		require.Equal(t, map[string]string{"src.name": "foo", "dst.name": "bar"}, metric.Attributes)
		require.InEpsilon(t, 369, metric.IntVal, 0.001)
	}

	// AND WHEN the metrics labels that disappeared are received again
	now.Advance(2 * time.Minute)
	metrics.Send([]*ebpf.Record{
		{
			CommonAttrs: pipe.CommonAttrs{DstName: "bae", SrcName: "baz"},
			Metrics:     ebpf.NetFlowMetrics{Bytes: 456},
		},
	})

	// THEN they are reported again, starting from zero in the case of counters
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		assert.Equal(ct, map[string]string{"src.name": "baz", "dst.name": "bae"}, metric.Attributes)
		assert.InEpsilon(ct, 456, metric.IntVal, 0.001)
	}, timeout, 100*time.Millisecond)
}

// the expiration logic is held at two levels:
// (1) by group of attributes within the same service Attrs,
// (2) by metric set of a given service Attrs
// this test verifies case 1
func TestAppMetricsExpiration_ByMetricAttrs(t *testing.T) {
	defer otelcfg.RestoreEnvAfterExecution()()
	ctx := t.Context()

	otlp, err := collector.Start(ctx)
	require.NoError(t, err)

	now := syncedClock{now: time.Now()}
	timeNow = now.Now

	var g attributes.AttrGroups
	g.Add(attributes.GroupKubernetes)
	g.Add(attributes.GroupHTTPRoutes)

	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(20))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(20))
	cfg := &otelcfg.MetricsConfig{
		Interval:          50 * time.Millisecond,
		CommonEndpoint:    otlp.ServerEndpoint,
		MetricsProtocol:   otelcfg.ProtocolHTTPProtobuf,
		TTL:               3 * time.Minute,
		ReportersCacheLen: 100,
		Instrumentations: []instrumentations.Instrumentation{
			instrumentations.InstrumentationALL,
		},
	}
	otelExporter, err := ReportMetrics(
		&global.ContextInfo{
			MetricAttributeGroups: g,
			OTELMetricsExporter:   &otelcfg.MetricsExporterInstancer{Cfg: cfg},
		}, cfg, &mpConfig, &attributes.SelectorConfig{
			SelectionCfg: attributes.Selection{
				attributes.HTTPServerDuration.Section: attributes.InclusionLists{
					Include: []string{"http.route", "k8s.app.version"},
				},
			},
			ExtraGroupAttributesCfg: map[string][]attr.Name{
				"k8s_app_meta": {"k8s.app.version"},
			},
		}, request.UnresolvedNames{}, metrics, processEvents)(ctx)
	require.NoError(t, err)

	go otelExporter(ctx)

	// WHEN it receives metrics
	metrics.Send([]request.Span{
		{
			Service: svc.Attrs{
				Features: export.FeatureAll,
				UID:      svc.UID{Instance: "foo"},
				Metadata: map[attr.Name]string{
					"k8s.app.version": "v0.0.1",
				},
			},
			Type:         request.EventTypeHTTP,
			Route:        "/foo",
			RequestStart: 100,
			End:          200,
		},
		{Service: svc.Attrs{Features: export.FeatureAll, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeHTTP, Route: "/bar", RequestStart: 150, End: 175},
	})

	// THEN the metrics are exported
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		assert.Equal(ct, "http.server.request.duration", metric.Name)
		// k8s.app.version attribute is missing because the otel exporter
		// does not read values from span metadata
		assert.Equal(ct, map[string]string{"http.route": "/foo"}, metric.Attributes)
		assert.InEpsilon(ct, 100/float64(time.Second), metric.FloatVal, 0.001)
		assert.Equal(ct, 1, metric.Count)
	}, timeout, 100*time.Millisecond)

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		require.Equal(ct, "http.server.request.duration", metric.Name)
		assert.Equal(ct, map[string]string{"http.route": "/bar"}, metric.Attributes)
		assert.InEpsilon(ct, 25/float64(time.Second), metric.FloatVal, 0.001)
		assert.Equal(ct, 1, metric.Count)
	}, timeout, 100*time.Millisecond)

	// AND WHEN it keeps receiving a subset of the initial metrics during the TTL
	now.Advance(2 * time.Minute)
	metrics.Send([]request.Span{
		{Service: svc.Attrs{Features: export.FeatureAll, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeHTTP, Route: "/foo", RequestStart: 250, End: 280},
	})

	// THEN THE metrics that have been received during the TTL period are still visible
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		require.Equal(ct, "http.server.request.duration", metric.Name)
		assert.Equal(ct, map[string]string{"http.route": "/foo"}, metric.Attributes)
		assert.InEpsilon(ct, 130/float64(time.Second), metric.FloatVal, 0.001)
		assert.Equal(ct, 2, metric.Count)
	}, timeout, 100*time.Millisecond)

	now.Advance(2 * time.Minute)
	metrics.Send([]request.Span{
		{Service: svc.Attrs{Features: export.FeatureAll, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeHTTP, Route: "/foo", RequestStart: 300, End: 310},
	})

	// Wait until the third /foo span is processed (count=3 confirms it).
	// At that point removeOutdated has already run and /bar is no longer
	// registered with the OTEL SDK, so subsequent reports will omit it.
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		require.Equal(ct, "http.server.request.duration", metric.Name)
		assert.Equal(ct, map[string]string{"http.route": "/foo"}, metric.Attributes)
		assert.Equal(ct, 3, metric.Count)
	}, timeout, 100*time.Millisecond)
	// Discard any records that arrived in the same batch as the count=3 record
	// (e.g. a trailing /bar before it was removed from the SDK).
	otlp.ResetRecords()

	// BUT not the metrics that haven't been received during that time.
	// We just know it because OTEL will only sends foo/bar metric.
	// If this test is flaky: it means it is actually failing
	// repeating 10 times to make sure that only this metric is forwarded
	for i := 0; i < 10; i++ {
		metric := readChan(t, otlp.Records())
		if metric.Name != "http.server.request.duration" {
			// ignore other HTTP metrics (e.g. request size)
			i--
			continue
		}
		require.Equal(t, map[string]string{"http.route": "/foo"}, metric.Attributes)
		require.InEpsilon(t, 140/float64(time.Second), metric.FloatVal, 0.001)
		assert.Equal(t, 3, metric.Count)
	}

	// AND WHEN the metrics labels that disappeared are received again
	now.Advance(2 * time.Minute)
	metrics.Send([]request.Span{
		{Service: svc.Attrs{Features: export.FeatureAll, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeHTTP, Route: "/bar", RequestStart: 450, End: 520},
	})

	// THEN they are reported again, starting from zero in the case of counters
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		require.Equal(ct, "http.server.request.duration", metric.Name)
		assert.Equal(ct, map[string]string{"http.route": "/bar"}, metric.Attributes)
		assert.InEpsilon(ct, 70/float64(time.Second), metric.FloatVal, 0.001)
		assert.Equal(ct, 1, metric.Count)
	}, timeout, 100*time.Millisecond)
}

// the expiration logic is held at two levels:
// (1) by group of attributes within the same service Attrs,
// (2) by metric set of a given service Attrs
// this test verifies case 2
func TestAppMetricsExpiration_BySvcID(t *testing.T) {
	defer otelcfg.RestoreEnvAfterExecution()()
	ctx := t.Context()

	otlp, err := collector.Start(ctx)
	require.NoError(t, err)

	now := syncedClock{now: time.Now()}
	timeNow = now.Now

	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(20))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(20))
	cfg := &otelcfg.MetricsConfig{
		Interval:          50 * time.Millisecond,
		CommonEndpoint:    otlp.ServerEndpoint,
		MetricsProtocol:   otelcfg.ProtocolHTTPProtobuf,
		TTL:               3 * time.Minute,
		ReportersCacheLen: 100,
		Instrumentations: []instrumentations.Instrumentation{
			instrumentations.InstrumentationALL,
		},
	}
	otelExporter, err := ReportMetrics(
		&global.ContextInfo{
			MetricAttributeGroups: attributes.GroupHTTPRoutes,
			OTELMetricsExporter:   &otelcfg.MetricsExporterInstancer{Cfg: cfg},
		},
		cfg, &mpConfig,
		&attributes.SelectorConfig{
			SelectionCfg: attributes.Selection{
				attributes.HTTPServerDuration.Section: attributes.InclusionLists{
					Include: []string{"http.route"},
				},
			},
		}, request.UnresolvedNames{}, metrics, processEvents)(ctx)
	require.NoError(t, err)

	go otelExporter(ctx)

	// WHEN it receives metrics
	metrics.Send([]request.Span{
		{Service: svc.Attrs{Features: export.FeatureAll, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeHTTP, Route: "/foo", RequestStart: 100, End: 200},
		{Service: svc.Attrs{Features: export.FeatureAll, UID: svc.UID{Instance: "bar"}}, Type: request.EventTypeHTTP, Route: "/bar", RequestStart: 150, End: 175},
	})

	// THEN the metrics are exported
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		assert.Equal(ct, "http.server.request.duration", metric.Name)
		assert.Equal(ct, map[string]string{"http.route": "/foo"}, metric.Attributes)
		assert.InEpsilon(ct, 100/float64(time.Second), metric.FloatVal, 0.001)
		assert.Equal(ct, 1, metric.Count)
	}, timeout, 100*time.Millisecond)

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		require.Equal(ct, "http.server.request.duration", metric.Name)
		assert.Equal(ct, map[string]string{"http.route": "/bar"}, metric.Attributes)
		assert.InEpsilon(ct, 25/float64(time.Second), metric.FloatVal, 0.001)
		assert.Equal(ct, 1, metric.Count)
	}, timeout, 100*time.Millisecond)

	// AND WHEN it keeps receiving a subset of the initial metrics during the TTL
	now.Advance(2 * time.Minute)
	metrics.Send([]request.Span{
		{Service: svc.Attrs{Features: export.FeatureAll, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeHTTP, Route: "/foo", RequestStart: 250, End: 280},
	})

	// THEN THE metrics that have been received during the TTL period are still visible
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		require.Equal(ct, "http.server.request.duration", metric.Name)
		require.Equal(ct, map[string]string{"http.route": "/foo"}, metric.Attributes)
		assert.InEpsilon(ct, 130/float64(time.Second), metric.FloatVal, 0.001)
		assert.Equal(ct, 2, metric.Count)
	}, timeout, 100*time.Millisecond)

	now.Advance(2 * time.Minute)
	metrics.Send([]request.Span{
		{Service: svc.Attrs{Features: export.FeatureAll, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeHTTP, Route: "/foo", RequestStart: 300, End: 310},
	})

	// BUT not the metrics that haven't been received during that time.
	// We just know it because OTEL will only sends foo/bar metric.
	// If this test is flaky: it means it is actually failing
	// repeating 10 times to make sure that only this metric is forwarded
	// need to wait until expireCache internal goroutine removes all the expired entries
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		// makes sure that the records channel is emptied and any remaining
		// old metric is sent and then the channel is re-emptied
		otlp.ResetRecords()
		readChan(ct, otlp.Records())
		otlp.ResetRecords()
		for i := 0; i < 10; i++ {
			metric := readChan(ct, otlp.Records())
			if metric.Name != "http.server.request.duration" {
				// ignore other HTTP metrics (e.g. request size)
				i--
				continue
			}
			require.Equal(ct, map[string]string{"http.route": "/foo"}, metric.Attributes)
			require.InEpsilon(ct, 140/float64(time.Second), metric.FloatVal, 0.001)
			assert.Equal(ct, 3, metric.Count)
		}
	}, timeout, 100*time.Millisecond)
	// AND WHEN the metrics labels that disappeared are received again
	now.Advance(2 * time.Minute)
	metrics.Send([]request.Span{
		{Service: svc.Attrs{Features: export.FeatureAll, UID: svc.UID{Instance: "bar"}}, Type: request.EventTypeHTTP, Route: "/bar", RequestStart: 450, End: 520},
	})

	// THEN they are reported again, starting from zero in the case of counters
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		require.Equal(ct, "http.server.request.duration", metric.Name)
		assert.Equal(ct, map[string]string{"http.route": "/bar"}, metric.Attributes)
		assert.InEpsilon(ct, 70/float64(time.Second), metric.FloatVal, 0.0001)
		assert.Equal(ct, 1, metric.Count)
	}, timeout, 100*time.Millisecond)
}

// Invalid UTF-8 in an attribute value makes protobuf marshaling of the whole
// OTLP request fail, which drops every datapoint in the batch and not just the
// offending one. Sanitizing on the OTLP path keeps the batch exportable.
func TestAppMetrics_InvalidUTF8AttributeDoesNotDropBatch(t *testing.T) {
	defer otelcfg.RestoreEnvAfterExecution()()
	ctx := t.Context()

	otlp, err := collector.Start(ctx)
	require.NoError(t, err)

	now := syncedClock{now: time.Now()}
	timeNow = now.Now

	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(20))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(20))
	cfg := &otelcfg.MetricsConfig{
		Interval:          50 * time.Millisecond,
		CommonEndpoint:    otlp.ServerEndpoint,
		MetricsProtocol:   otelcfg.ProtocolHTTPProtobuf,
		TTL:               3 * time.Minute,
		ReportersCacheLen: 100,
		Instrumentations: []instrumentations.Instrumentation{
			instrumentations.InstrumentationALL,
		},
	}
	otelExporter, err := ReportMetrics(
		&global.ContextInfo{
			MetricAttributeGroups: attributes.GroupHTTPRoutes,
			OTELMetricsExporter:   &otelcfg.MetricsExporterInstancer{Cfg: cfg},
		},
		cfg, &mpConfig,
		&attributes.SelectorConfig{
			SelectionCfg: attributes.Selection{
				attributes.HTTPServerDuration.Section: attributes.InclusionLists{
					Include: []string{"http.route"},
				},
			},
		}, request.UnresolvedNames{}, metrics, processEvents)(ctx)
	require.NoError(t, err)

	go otelExporter(ctx)

	metrics.Send([]request.Span{
		{
			Service:      svc.Attrs{Features: export.FeatureAll, UID: svc.UID{Instance: "foo"}},
			Type:         request.EventTypeHTTP,
			Route:        "/valid\xff\xfe",
			RequestStart: 100,
			End:          200,
		},
	})

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		metric := readChan(ct, otlp.Records())
		require.Equal(ct, "http.server.request.duration", metric.Name)
		assert.Equal(ct, map[string]string{"http.route": "/valid"}, metric.Attributes)
		assert.InEpsilon(ct, 100/float64(time.Second), metric.FloatVal, 0.001)
	}, timeout, 100*time.Millisecond)
}

type syncedClock struct {
	mt  sync.Mutex
	now time.Time
}

func (c *syncedClock) Now() time.Time {
	c.mt.Lock()
	defer c.mt.Unlock()
	return c.now
}

func (c *syncedClock) Advance(t time.Duration) {
	c.mt.Lock()
	defer c.mt.Unlock()
	c.now = c.now.Add(t)
}

func readChan(t require.TestingT, inCh <-chan collector.MetricRecord) collector.MetricRecord {
	select {
	case item := <-inCh:
		return item
	case <-time.After(timeout):
		require.Failf(t, "timeout while waiting for event in input channel", "timeout: %s", timeout)
	}
	return collector.MetricRecord{}
}

type noopRemovable struct{}

func (noopRemovable) Remove(context.Context, ...metric.RemoveOption) {}

func TestExpirer_ForRecordKeepsOmittedAttributesApart(t *testing.T) {
	field := func(key string) attributes.Field[map[string]string, attribute.KeyValue] {
		return attributes.Field[map[string]string, attribute.KeyValue]{
			ExposedName: key,
			Get: func(r map[string]string) attribute.KeyValue {
				if v, ok := r[key]; ok {
					return attribute.String(key, v)
				}
				return attribute.KeyValue{}
			},
		}
	}
	exp := NewExpirer[map[string]string, noopRemovable, float64](
		t.Context(), noopRemovable{},
		[]attributes.Field[map[string]string, attribute.KeyValue]{field("db.collection.name"), field("db.namespace")},
		time.Now, time.Minute)

	_, collection := exp.ForRecord(map[string]string{"db.collection.name": "customers"})
	_, namespace := exp.ForRecord(map[string]string{"db.namespace": "customers"})

	assert.True(t, collection.HasValue("db.collection.name"))
	assert.True(t, namespace.HasValue("db.namespace"))
	assert.False(t, namespace.HasValue("db.collection.name"))
}

func BenchmarkExpirerForRecordCached(b *testing.B) {
	field := func(key, value string) attributes.Field[struct{}, attribute.KeyValue] {
		return attributes.Field[struct{}, attribute.KeyValue]{
			ExposedName: key,
			Get:         func(struct{}) attribute.KeyValue { return attribute.String(key, value) },
		}
	}
	exp := NewExpirer[struct{}, noopRemovable, float64](
		b.Context(), noopRemovable{},
		[]attributes.Field[struct{}, attribute.KeyValue]{
			field("http.request.method", "GET"),
			field("http.response.status_code", "200"),
			field("http.route", "/products/{id}"),
			field("server.address", "catalog"),
			field("server.port", "8080"),
			field("url.scheme", "http"),
		},
		time.Now, time.Minute)

	b.ReportAllocs()
	for b.Loop() {
		exp.ForRecord(struct{}{})
	}
}
