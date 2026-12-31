// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/instrumentation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"go.opentelemetry.io/obi/internal/test/collector"
	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
	otelmetric "go.opentelemetry.io/obi/pkg/export/otel/metric"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

var fakeMux = sync.Mutex{}

func TestOtelHistogramConfig_ExponentialHistogramUsesConfiguredMaxSizeAndScale(t *testing.T) {
	const metricName = "test.histogram"

	reporter := MetricsReporter{
		cfg: &otelcfg.MetricsConfig{
			HistogramAggregation: otelcfg.HistogramAggregationExponential,
			ExponentialHistogram: otelcfg.ExponentialHistogramConfig{
				MaxSize:  64,
				MaxScale: 12,
			},
		},
		log: mlog(),
	}

	view := reporter.otelHistogramConfig(metricName, nil)

	stream, ok := view(otelmetric.Instrument{
		Name:  metricName,
		Scope: instrumentation.Scope{Name: reporterName},
	})
	require.True(t, ok)

	aggregation, ok := stream.Aggregation.(sdkmetric.AggregationBase2ExponentialHistogram)
	require.True(t, ok)
	assert.Equal(t, int32(64), aggregation.MaxSize)
	assert.Equal(t, int32(12), aggregation.MaxScale)
}

func TestOtelHistogramConfig_ExplicitHistogramUsesBuckets(t *testing.T) {
	const metricName = "test.histogram"
	buckets := []float64{1, 2, 4}

	reporter := MetricsReporter{
		cfg: &otelcfg.MetricsConfig{
			HistogramAggregation: otelcfg.HistogramAggregationExplicit,
			ExponentialHistogram: otelcfg.ExponentialHistogramConfig{
				MaxSize:  160,
				MaxScale: 20,
			},
		},
		log: mlog(),
	}

	view := reporter.otelHistogramConfig(metricName, buckets)

	stream, ok := view(otelmetric.Instrument{
		Name:  metricName,
		Scope: instrumentation.Scope{Name: reporterName},
	})
	require.True(t, ok)

	aggregation, ok := stream.Aggregation.(sdkmetric.AggregationExplicitBucketHistogram)
	require.True(t, ok)
	assert.Equal(t, buckets, aggregation.Boundaries)
}

func TestMetrics_InternalInstrumentation(t *testing.T) {
	defer otelcfg.RestoreEnvAfterExecution()()
	// fake OTEL collector server
	coll := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	defer coll.Close()
	// Wait for the HTTP server to be alive
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := coll.Client().Get(coll.URL + "/foo")
		require.NoError(ct, err)
		assert.Equal(ct, http.StatusOK, resp.StatusCode)
	}, timeout, 100*time.Millisecond)

	// Run the metrics reporter node standalone
	exportMetrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(20))
	internalMetrics := &fakeInternalMetrics{}
	mcfg := &otelcfg.MetricsConfig{
		CommonEndpoint: coll.URL, Interval: 10 * time.Millisecond, ReportersCacheLen: 16,
		Instrumentations: []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
	}
	reporter, err := ReportMetrics(&global.ContextInfo{
		Metrics:             internalMetrics,
		OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg},
	}, mcfg, &mpConfig, &attributes.SelectorConfig{}, request.UnresolvedNames{}, exportMetrics, processEvents,
	)(t.Context())
	require.NoError(t, err)
	go reporter(t.Context())

	// send some dummy traces
	exportMetrics.Send([]request.Span{{Service: svc.Attrs{Features: export.FeatureAll}, Type: request.EventTypeHTTP}})

	var previousSum, previousCount int
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		// we can't guarantee the number of calls at test time, but they must be at least 1
		previousSum, previousCount = internalMetrics.SumCount()
		assert.LessOrEqual(ct, 1, previousSum)
		assert.LessOrEqual(ct, 1, previousCount)
		// the count of metrics should be larger than the number of calls (1 call : n metrics)
		assert.Less(ct, previousCount, previousSum)
		// no call should return error
		assert.Zero(ct, internalMetrics.Errors())
	}, timeout, 100*time.Millisecond)

	// send another trace
	exportMetrics.Send([]request.Span{{Service: svc.Attrs{Features: export.FeatureAll}, Type: request.EventTypeHTTP}})

	// after some time, the number of calls should be higher than before
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		sum, cnt := internalMetrics.SumCount()
		assert.LessOrEqual(ct, previousSum, sum)
		assert.LessOrEqual(ct, previousCount, cnt)
		assert.Less(ct, cnt, sum)
		// no call should return error
		assert.Zero(ct, internalMetrics.Errors())
	}, timeout, 100*time.Millisecond)

	// collector starts failing, so errors should be received
	coll.CloseClientConnections()
	coll.Close()
	// Wait for the HTTP server to be stopped
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		_, err := coll.Client().Get(coll.URL + "/foo")
		require.Error(ct, err)
	}, timeout, 100*time.Millisecond)

	var previousErrCount int
	exportMetrics.Send([]request.Span{{Service: svc.Attrs{Features: export.FeatureAll}, Type: request.EventTypeHTTP}})
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		previousSum, previousCount = internalMetrics.SumCount()
		// calls should start returning errors
		previousErrCount = internalMetrics.Errors()
		assert.NotZero(ct, previousErrCount)
	}, timeout, 100*time.Millisecond)

	// after a while, metrics count should not increase but errors do
	exportMetrics.Send([]request.Span{{Service: svc.Attrs{Features: export.FeatureAll}, Type: request.EventTypeHTTP}})
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		sum, cnt := internalMetrics.SumCount()
		assert.Equal(ct, previousSum, sum)
		assert.Equal(ct, previousCount, cnt)
		// calls should start returning errors
		assert.Less(ct, previousErrCount, internalMetrics.Errors())
	}, timeout, 100*time.Millisecond)
}

type fakeInternalMetrics struct {
	imetrics.NoopReporter
	sum  atomic.Int32
	cnt  atomic.Int32
	errs atomic.Int32
}

type InstrTest struct {
	name                 string
	instr                []instrumentations.Instrumentation
	expected             []string
	unexpected           []string
	expectedOperations   []string
	unexpectedOperations []string
	extraColl            int
}

// The HTTP body size histograms are Opt-In in the semantic conventions, so
// application_red must set up the RED views without them.
func TestOtelMetricOptions_BodySizeFeature(t *testing.T) {
	views := func(features export.Features) int {
		mr := MetricsReporter{
			cfg: &otelcfg.MetricsConfig{
				Buckets:              export.DefaultBuckets,
				HistogramAggregation: otelcfg.HistogramAggregationExplicit,
			},
			jointMetricsCfg: &perapp.GlobalMetricsConfig{Features: features},
			is: instrumentations.NewInstrumentationSelection(
				[]instrumentations.Instrumentation{instrumentations.InstrumentationHTTP}),
		}
		return len(mr.otelMetricOptions())
	}

	// the four body size histograms, server and client, request and response, are the
	// only thing the sizes feature adds on top of the RED views
	red := views(export.FeatureApplicationRED)
	assert.Positive(t, red)
	assert.Equal(t, red+4, views(export.FeatureApplicationRED|export.FeatureApplicationSizes))
	assert.Equal(t, red+4, views(export.FeatureAll))
	// sizes without the RED metrics set up nothing, which config validation rejects
	assert.Equal(t, 0, views(export.FeatureApplicationSizes))
	assert.Equal(t, 0, views(export.FeatureNetwork))
}

// Counting views only covers the setup side. Drive real spans through the reporter so
// the record paths are exercised too: with application_red the size instruments are
// never created, and recording one anyway would dereference a nil expirer.
func TestAppMetrics_BodySizeFeature(t *testing.T) {
	sizeMetrics := []string{
		attributes.HTTPServerRequestSize.OTEL,
		attributes.HTTPServerResponseSize.OTEL,
		attributes.HTTPClientRequestSize.OTEL,
		attributes.HTTPClientResponseSize.OTEL,
	}

	for _, tc := range []struct {
		name     string
		features export.Features
		emitted  bool
	}{
		{name: "application bundle", features: export.FeatureApplicationRED | export.FeatureApplicationSizes, emitted: true},
		{name: "application_red only", features: export.FeatureApplicationRED, emitted: false},
		{name: "all features", features: export.FeatureAll, emitted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()

			otlp, err := collector.Start(ctx)
			require.NoError(t, err)

			metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(20))
			processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(20))
			go makeMetricsReporter(ctx, t,
				[]instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
				tc.features, otlp, metrics, processEvents).reportMetrics(ctx)

			svcAttrs := svc.Attrs{Features: tc.features, UID: svc.UID{Instance: "foo"}}
			metrics.Send([]request.Span{
				{Service: svcAttrs, Type: request.EventTypeHTTP, Path: "/foo", RequestStart: 100, End: 200, ContentLength: 512},
				{Service: svcAttrs, Type: request.EventTypeHTTPClient, Path: "/bar", RequestStart: 150, End: 175, ContentLength: 512},
			})

			// The durations always arrive, so wait for both and then drain briefly to give
			// an instrument that should have stayed out a chance to show up and fail.
			published := map[string]struct{}{}
			for _, r := range readNChan(t, otlp.Records(), 2, timeout) {
				published[r.Name] = struct{}{}
			}
			drain := time.After(500 * time.Millisecond)
			for draining := true; draining; {
				select {
				case r := <-otlp.Records():
					published[r.Name] = struct{}{}
				case <-drain:
					draining = false
				}
			}

			assert.Contains(t, published, attributes.HTTPServerDuration.OTEL)
			assert.Contains(t, published, attributes.HTTPClientDuration.OTEL)

			for _, name := range sizeMetrics {
				if tc.emitted {
					assert.Contains(t, published, name)
					continue
				}
				assert.NotContains(t, published, name)
			}
		})
	}
}

func TestAppMetrics_ByInstrumentation(t *testing.T) {
	defer otelcfg.RestoreEnvAfterExecution()()

	tests := []InstrTest{
		{
			name:      "all instrumentations",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationALL},
			extraColl: 4,
			expected: []string{
				"http.server.request.duration",
				"http.client.request.duration",
				"rpc.server.call.duration",
				"rpc.client.call.duration",
				"db.client.operation.duration",        // SQL client SELECT
				"db.server.operation.duration",        // SQL server SELECT
				"db.client.operation.duration",        // REDIS client SET
				"db.server.operation.duration",        // Redis server GET
				"db.client.operation.duration",        // Memcached client SET
				"db.server.operation.duration",        // Memcached server GET
				"db.client.operation.duration",        // MongoDB client find
				"db.client.operation.duration",        // Aerospike client get
				"messaging.client.operation.duration", // Kafka client
				"messaging.client.operation.duration", // MQTT client
				"messaging.client.operation.duration", // NATS client
				"messaging.client.operation.duration", // AMQP client publish
				"messaging.client.operation.duration", // AMQP client process
				"messaging.process.duration",          // NATS server (ordering within aggregated metrics)
				"messaging.process.duration",          // MQTT server (ordering within aggregated metrics)
				"messaging.process.duration",          // Kafka server
				"gpu.cuda.kernel.launch.calls",        // Cuda events
				"gpu.cuda.graph.launch.calls",         // Cuda events
				"gpu.cuda.kernel.grid.size",           // Cuda events
				"gpu.cuda.kernel.block.size",          // Cuda events
				"gpu.cuda.memory.allocations",         // Cuda events
				"gpu.cuda.memory.copies",              // Cuda events
			},
		},
		{
			name:      "http only",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
			extraColl: 2,
			expected: []string{
				"http.server.request.duration",
				"http.client.request.duration",
			},
			unexpected: []string{
				"gpu.cuda.kernel.launch.calls",
				"gpu.cuda.graph.launch.calls",
				"gpu.cuda.kernel.grid.size",
				"gpu.cuda.kernel.block.size",
				"gpu.cuda.memory.allocations",
				"gpu.cuda.memory.copies",
			},
		},
		{
			name:      "grpc only",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationGRPC},
			extraColl: 0,
			expected: []string{
				"rpc.server.call.duration",
				"rpc.client.call.duration",
			},
		},
		{
			name:      "redis only",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationRedis},
			extraColl: 0,
			expected: []string{
				"db.client.operation.duration",
				"db.server.operation.duration",
			},
		},
		{
			name:      "memcached only",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationMemcached},
			extraColl: 0,
			expected: []string{
				"db.client.operation.duration",
				"db.server.operation.duration",
			},
		},
		{
			name:      "sql only",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationSQL},
			extraColl: 0,
			expected: []string{
				"db.client.operation.duration",
				"db.server.operation.duration",
			},
		},
		{
			name:      "kafka only",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationKafka},
			extraColl: 0,
			expected: []string{
				"messaging.client.operation.duration",
				"messaging.process.duration",
			},
		},
		{
			name:      "mqtt only",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationMQTT},
			extraColl: 0,
			expected: []string{
				"messaging.client.operation.duration",
				"messaging.process.duration",
			},
		},
		{
			name:      "nats only",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationNATS},
			extraColl: 0,
			expected: []string{
				"messaging.client.operation.duration",
				"messaging.process.duration",
			},
		},
		{
			name:      "amqp only",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationAMQP},
			extraColl: 0,
			expected: []string{
				"messaging.client.operation.duration",
				"messaging.process.duration",
			},
		},
		{
			name:     "ISO 8583 only",
			instr:    []instrumentations.Instrumentation{instrumentations.InstrumentationISO8583},
			expected: []string{"iso8583.request.duration", "iso8583.request.duration"},
		},
		{
			name:      "sunrpc only",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationSunRPC},
			extraColl: 0,
			expected: []string{
				"rpc.client.call.duration",
				"rpc.server.call.duration",
			},
		},
		{
			name:      "aerospike only",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationAerospike},
			extraColl: 0,
			expected: []string{
				"db.client.operation.duration",
			},
			expectedOperations:   []string{"aerospike_get"},
			unexpectedOperations: []string{"SELECT", "SET", "GET", "find"},
		},
		{
			name:      "none",
			instr:     nil,
			extraColl: 0,
			expected:  []string{},
		},
		{
			name:      "sql and redis",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationSQL, instrumentations.InstrumentationRedis},
			extraColl: 0,
			expected: []string{
				"db.client.operation.duration",
				"db.client.operation.duration",
				"db.server.operation.duration",
				"db.server.operation.duration",
			},
			unexpectedOperations: []string{"aerospike_get"},
		},
		{
			name:      "kafka and grpc",
			instr:     []instrumentations.Instrumentation{instrumentations.InstrumentationGRPC, instrumentations.InstrumentationKafka},
			extraColl: 0,
			expected: []string{
				"rpc.server.call.duration",
				"rpc.client.call.duration",
				"messaging.client.operation.duration",
				"messaging.process.duration",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()

			otlp, err := collector.Start(ctx)
			require.NoError(t, err)

			metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(20))
			processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(20))
			otelExporter := makeMetricsReporter(ctx, t, tt.instr, export.FeatureApplicationRED|export.FeatureApplicationSizes, otlp, metrics, processEvents).reportMetrics
			require.NoError(t, err)

			go otelExporter(ctx)

			/* Available event types (defined in span.go):
			EventTypeHTTP
			EventTypeGRPC
			EventTypeHTTPClient
			EventTypeGRPCClient
			EventTypeSQLClient
			EventTypeRedisClient
			EventTypeRedisServer
			EventTypeKafkaClient
			EventTypeKafkaServer
			EventTypeMQTTClient
			EventTypeMQTTServer
			*/
			// WHEN it receives metrics
			metrics.Send([]request.Span{
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeHTTP, Path: "/foo", RequestStart: 100, End: 200},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeHTTPClient, Path: "/bar", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeGRPC, Path: "/foo", RequestStart: 100, End: 200},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeGRPCClient, Path: "/bar", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeSQLClient, Method: "SELECT", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeSQLServer, Method: "SELECT", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeRedisClient, Method: "SET", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeRedisServer, Method: "GET", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeMemcachedClient, Method: "SET", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeMemcachedServer, Method: "GET", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeMongoClient, Method: "find", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeAerospikeClient, Method: "aerospike_get", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeKafkaClient, Method: request.MessagingSend, RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeKafkaServer, Method: "process", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeMQTTClient, Method: "publish", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeMQTTServer, Method: "process", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeNATSClient, Method: "publish", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeNATSServer, Method: "process", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeAMQPClient, Method: "publish", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeAMQPClient, Method: "process", RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeSunRPCClient, Path: "portmapper", Route: "0", Method: "0", SubType: 2, HostPort: 111, RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeSunRPCServer, Path: "portmapper", Route: "0", Method: "0", SubType: 2, HostPort: 111, RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeISO8583Client, Method: "0200", ISO8583References: &request.ISO8583References{STAN: "000123", RRN: "00ABC1234567"}, ISO8583Field7Timing: true, ISO8583Outcome: request.ISO8583Approved, RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeISO8583Server, Method: "0200", ISO8583Outcome: request.ISO8583Declined, RequestStart: 150, End: 175},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeGPUCudaKernelLaunch, ContentLength: 100, SubType: 200},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeGPUCudaMemcpy, ContentLength: 100, SubType: 1},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeGPUCudaMalloc, ContentLength: 100},
				{Service: svc.Attrs{Features: export.FeatureApplicationRED | export.FeatureApplicationSizes, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeGPUCudaGraphLaunch},
			})

			// Read the exported metrics, add +extraColl for HTTP size metrics
			res := readNChan(t, otlp.Records(), len(tt.expected)+tt.extraColl, timeout)
			m := []collector.MetricRecord{}
			// skip over the byte size metrics
			for _, r := range res {
				if strings.HasSuffix(r.Name, ".duration") || strings.HasPrefix(r.Name, "gpu.") {
					m = append(m, r)
				}
			}
			assert.Len(t, m, len(tt.expected))

			operations := make([]string, 0, len(m))
			iso8583SourcesByType := map[string]string{}
			for _, record := range m {
				operations = append(operations, record.Attributes["db.operation.name"])
				if record.Name == "iso8583.request.duration" {
					assert.NotContains(t, record.Attributes, "stan")
					assert.NotContains(t, record.Attributes, "rrn")
					assert.Equal(t, "0200", record.Attributes["mti"])
					iso8583SourcesByType[record.Attributes["request.type"]] = record.Attributes["duration.source"]
					assert.Equal(t, map[string]string{"client": "approved", "server": "declined"}[record.Attributes["request.type"]], record.Attributes["auth.outcome"])
					assert.NotContains(t, record.Attributes, "span.kind")
				}
			}
			if slices.Contains(tt.instr, instrumentations.InstrumentationISO8583) {
				assert.Equal(t, map[string]string{"client": "field_7", "server": "capture"}, iso8583SourcesByType)
			}
			for _, operation := range tt.expectedOperations {
				assert.Contains(t, operations, operation)
			}
			for _, operation := range tt.unexpectedOperations {
				assert.NotContains(t, operations, operation)
			}
			for i := 0; i < len(m); i++ {
				assert.Contains(t, tt.expected, m[i].Name)
			}

			for i := 0; i < len(m); i++ {
				assert.NotContains(t, tt.unexpected, m[i].Name)
			}
			otelcfg.RestoreEnvAfterExecution()
		})
	}
}

func TestAppMetrics_ResourceAttributes(t *testing.T) {
	defer otelcfg.RestoreEnvAfterExecution()()

	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment=production,source=upstream.obi")

	ctx := t.Context()

	otlp, err := collector.Start(ctx)
	require.NoError(t, err)

	now := syncedClock{now: time.Now()}
	timeNow = now.Now

	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(20))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(20))
	otelExporter := makeMetricsReporter(ctx, t, []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP}, export.FeatureApplicationRED, otlp, metrics, processEvents).reportMetrics
	go otelExporter(ctx)

	metrics.Send([]request.Span{
		{Service: svc.Attrs{Features: export.FeatureApplicationRED, UID: svc.UID{Instance: "foo"}}, Type: request.EventTypeHTTP, Path: "/foo", RequestStart: 100, End: 200},
	})

	res := readNChan(t, otlp.Records(), 1, timeout)
	assert.Len(t, res, 1)
	attributes := res[0].ResourceAttributes
	assert.Equal(t, "production", attributes["deployment.environment"])
	assert.Equal(t, "upstream.obi", attributes["source"])
}

func TestAppMetrics_GenAITokenAvailability(t *testing.T) {
	for _, tc := range []struct {
		name      string
		usageJSON string
		reported  bool
	}{
		{name: "explicit zero", usageJSON: `{"prompt_tokens":0,"completion_tokens":0}`, reported: true},
		{name: "missing", usageJSON: `{}`, reported: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			metricRecords := make(chan collector.MetricRecord, 100)
			metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
			processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10))
			mcfg := &otelcfg.MetricsConfig{
				Interval:          20 * time.Millisecond,
				TTL:               30 * time.Minute,
				ReportersCacheLen: 10,
				Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationGenAI},
				MetricsExport:     testMetricsConsumer(metricRecords),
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

			var usage request.OpenAIUsage
			require.NoError(t, json.Unmarshal([]byte(tc.usageJSON), &usage))
			metrics.Send([]request.Span{{
				Service:      svc.Attrs{Features: export.FeatureApplicationRED, UID: svc.UID{Instance: "genai"}},
				Type:         request.EventTypeHTTPClient,
				SubType:      request.HTTPSubtypeOpenAI,
				RequestStart: 100,
				End:          200,
				GenAI:        &request.GenAI{OpenAI: &request.VendorOpenAI{Usage: usage}},
			}})

			seenDuration := false
			seenTokens := map[string]collector.MetricRecord{}
			deadline := time.NewTimer(time.Second)
			defer deadline.Stop()
			for !seenDuration || (tc.reported && len(seenTokens) < 2) {
				select {
				case record := <-metricRecords:
					switch record.Name {
					case attributes.GenAIClientOperationDuration.OTEL:
						seenDuration = true
					case attributes.GenAIClientInputTokenUsage.OTEL:
						seenTokens[record.Attributes["gen_ai.token.type"]] = record
					}
				case <-deadline.C:
					require.FailNow(t, "timed out waiting for GenAI metrics")
				}
			}

			if !tc.reported {
				quiet := time.NewTimer(100 * time.Millisecond)
				defer quiet.Stop()
			quietLoop:
				for {
					select {
					case record := <-metricRecords:
						if record.Name == attributes.GenAIClientInputTokenUsage.OTEL {
							seenTokens[record.Attributes["gen_ai.token.type"]] = record
						}
					case <-quiet.C:
						break quietLoop
					}
				}
				assert.Empty(t, seenTokens)
				return
			}
			for _, tokenType := range []string{"input", "output"} {
				record, ok := seenTokens[tokenType]
				require.True(t, ok)
				assert.Equal(t, 1, record.Count)
				assert.Zero(t, record.FloatVal)
			}
		})
	}
}

func TestAppMetrics_MCPOperationDuration(t *testing.T) {
	for _, tc := range []struct {
		name       string
		eventType  request.EventType
		wantMetric string
	}{
		{"client side", request.EventTypeHTTPClient, attributes.MCPClientOperationDuration.OTEL},
		{"server side", request.EventTypeHTTP, attributes.MCPServerOperationDuration.OTEL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			metricRecords := make(chan collector.MetricRecord, 100)
			metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
			processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10))
			mcfg := &otelcfg.MetricsConfig{
				Interval:          20 * time.Millisecond,
				TTL:               30 * time.Minute,
				ReportersCacheLen: 10,
				Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP, instrumentations.InstrumentationGenAI},
				MetricsExport:     testMetricsConsumer(metricRecords),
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
				Service:      svc.Attrs{Features: export.FeatureApplicationRED, UID: svc.UID{Instance: "mcp"}},
				Type:         tc.eventType,
				SubType:      request.HTTPSubtypeMCP,
				Method:       "POST",
				RequestStart: 100,
				End:          200,
				GenAI: &request.GenAI{MCP: &request.MCPCall{
					Method:      "tools/call",
					ToolName:    "get_weather",
					SessionID:   "session-1",
					ProtocolVer: "2025-06-18",
					ErrorCode:   -32602,
				}},
			}})

			seen := map[string]collector.MetricRecord{}

			deadline := time.NewTimer(2 * time.Second)
			defer deadline.Stop()
		wait:
			for {
				select {
				case record := <-metricRecords:
					seen[record.Name] = record
					if _, ok := seen[tc.wantMetric]; ok {
						break wait
					}
				case <-deadline.C:
					require.FailNow(t, "timed out waiting for "+tc.wantMetric)
				}
			}

			// Keep draining past the first match: the HTTP duration record the
			// span would otherwise fall through to may arrive in any order
			// within a cycle, so asserting on it before the queue is quiet
			// would pass whether or not it was recorded.
			quiet := time.NewTimer(200 * time.Millisecond)
			defer quiet.Stop()
		drain:
			for {
				select {
				case record := <-metricRecords:
					seen[record.Name] = record
				case <-quiet.C:
					break drain
				}
			}

			record := seen[tc.wantMetric]
			assert.Equal(t, "tools/call", record.Attributes["mcp.method.name"])
			assert.Equal(t, "get_weather", record.Attributes["gen_ai.tool.name"])
			assert.Equal(t, "2025-06-18", record.Attributes["mcp.protocol.version"])
			assert.Equal(t, "-32602", record.Attributes["rpc.response.status_code"])
			assert.Equal(t, "-32602", record.Attributes["error.type"])
			// High-cardinality identifiers stay off the metric.
			assert.NotContains(t, record.Attributes, "mcp.session.id")
			assert.NotContains(t, record.Attributes, "mcp.resource.uri")
			assert.NotContains(t, seen, attributes.HTTPServerDuration.OTEL)
			assert.NotContains(t, seen, attributes.HTTPClientDuration.OTEL)
		})
	}
}

func TestAppMetrics_MCPSessionDurationExportsDuringShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	metricRecords := make(chan collector.MetricRecord, 100)
	metricsInput := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(1))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(1))
	mcfg := &otelcfg.MetricsConfig{
		Interval:          10 * time.Millisecond,
		TTL:               time.Hour,
		ReportersCacheLen: 1,
		Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationGenAI},
		MetricsExport:     testMetricsConsumer(metricRecords),
	}
	reporter, err := newMetricsReporter(
		ctx,
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
		mcfg,
		&perapp.GlobalMetricsConfig{Features: export.FeatureApplicationRED},
		&attributes.SelectorConfig{},
		request.UnresolvedNames{},
		metricsInput,
		processEvents,
	)
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		reporter.reportMetrics(ctx)
		close(done)
	}()

	metricsInput.Send([]request.Span{{
		Service:      svc.Attrs{Features: export.FeatureApplicationRED, UID: svc.UID{Instance: "mcp"}},
		Type:         request.EventTypeHTTPClient,
		SubType:      request.HTTPSubtypeMCP,
		RequestStart: 100,
		End:          200,
		GenAI: &request.GenAI{MCP: &request.MCPCall{
			SessionID: "session-1",
		}},
	}})

	// The per-operation metric is exported periodically, so seeing it proves the span
	// was processed before the context is canceled.
	readMetricsByName(t, metricRecords, 5*time.Second, attributes.MCPClientOperationDuration.OTEL)

	// Canceling the reporter context is the normal process-shutdown path: ctx.Done()
	// exits reportMetrics, so the final collection/export runs with mr.ctx canceled.
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "reportMetrics did not finish")
	}

	records := readMetricsByName(t, metricRecords, time.Second, attributes.MCPClientSessionDuration.OTEL)
	require.Len(t, records, 1)
	assert.Equal(t, 1, records[0].Count)
}

func TestAppMetrics_DBClientAttributes(t *testing.T) {
	ctx := t.Context()
	metricRecords := make(chan collector.MetricRecord, 10)
	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10))
	mcfg := &otelcfg.MetricsConfig{
		Interval:          50 * time.Millisecond,
		TTL:               30 * time.Minute,
		ReportersCacheLen: 10,
		Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationSQL},
		MetricsExport:     testMetricsConsumer(metricRecords),
	}

	reporter, err := newMetricsReporter(
		ctx,
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
		mcfg,
		&perapp.GlobalMetricsConfig{Features: export.FeatureApplicationRED},
		&attributes.SelectorConfig{
			SelectionCfg: attributes.Selection{
				attributes.DBClientDuration.Section: attributes.InclusionLists{
					Include: []string{string(attr.DBCollectionName), string(attr.ServerPort), string(attr.DBNamespace)},
				},
			},
		},
		request.UnresolvedNames{},
		metrics,
		processEvents,
	)
	require.NoError(t, err)
	go reporter.reportMetrics(ctx)

	metrics.Send([]request.Span{{
		Service:      svc.Attrs{Features: export.FeatureApplicationRED, UID: svc.UID{Instance: "foo"}},
		Type:         request.EventTypeSQLClient,
		SubType:      int(request.DBPostgres),
		Path:         "customers",
		Method:       "SELECT",
		HostPort:     5432,
		DBNamespace:  "testdb",
		RequestStart: 100,
		End:          200,
	}})

	records := readMetricsByName(t, metricRecords, timeout, attributes.DBClientDuration.OTEL)
	require.Len(t, records, 1)
	assert.Equal(t, "customers", records[0].Attributes[string(attr.DBCollectionName)])
	assert.Equal(t, "testdb", records[0].Attributes[string(attr.DBNamespace)])
	// the DBMS default port is still reported because the user explicitly
	// included server.port in the selection
	assert.Equal(t, "5432", records[0].Attributes[string(attr.ServerPort)])
}

func TestAppMetrics_HTTPProtocolVersion(t *testing.T) {
	for _, tc := range []struct {
		name            string
		selection       attributes.Selection
		durationVersion bool
		bodySizeVersion bool
	}{
		{name: "default", bodySizeVersion: true},
		{
			name: "included",
			selection: attributes.Selection{
				"http.*": {Include: []string{string(attr.NetworkProtocolVersion)}},
			},
			durationVersion: true,
			bodySizeVersion: true,
		},
		{
			name: "excluded",
			selection: attributes.Selection{
				"http.*": {Exclude: []string{string(attr.NetworkProtocolVersion)}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			features := export.FeatureApplicationRED | export.FeatureApplicationSizes
			ctx := t.Context()
			metricRecords := make(chan collector.MetricRecord, 256)
			metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
			processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10))
			mcfg := &otelcfg.MetricsConfig{
				Interval:          50 * time.Millisecond,
				TTL:               30 * time.Minute,
				ReportersCacheLen: 10,
				Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
				MetricsExport:     testMetricsConsumer(metricRecords),
			}
			tc.selection.Normalize()
			reporter, err := newMetricsReporter(
				ctx,
				&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
				mcfg,
				&perapp.GlobalMetricsConfig{Features: features},
				&attributes.SelectorConfig{SelectionCfg: tc.selection, UseV2Selection: true},
				request.UnresolvedNames{}, metrics, processEvents,
			)
			require.NoError(t, err)
			go reporter.reportMetrics(ctx)

			versions := []request.ProtoVersion{
				request.ProtoVersionHTTP10, request.ProtoVersionHTTP11, request.ProtoVersionHTTP2, request.ProtoVersionUnknown,
			}
			var spans []request.Span
			for _, version := range versions {
				for _, event := range []request.EventType{request.EventTypeHTTP, request.EventTypeHTTPClient} {
					spans = append(spans, request.Span{
						Service: svc.Attrs{Features: features, UID: svc.UID{Instance: "foo"}},
						Type:    event, ProtoVersion: version, Method: "GET", Status: 200,
						RequestStart: 100, End: 200, ContentLength: 512,
					})
				}
			}
			metrics.Send(spans)

			pending := map[string]int{}
			for _, name := range []attributes.Name{
				attributes.HTTPServerDuration, attributes.HTTPServerRequestSize, attributes.HTTPServerResponseSize,
				attributes.HTTPClientDuration, attributes.HTTPClientRequestSize, attributes.HTTPClientResponseSize,
			} {
				versionEnabled := tc.bodySizeVersion
				if name == attributes.HTTPServerDuration || name == attributes.HTTPClientDuration {
					versionEnabled = tc.durationVersion
				}
				if !versionEnabled {
					pending[name.OTEL+"/"] = len(versions)
					continue
				}
				for _, version := range versions {
					pending[name.OTEL+"/"+version.String()] = 1
				}
			}
			deadline := time.After(timeout)
			for len(pending) > 0 {
				select {
				case record := <-metricRecords:
					version := record.Attributes[string(attr.NetworkProtocolVersion)]
					key := record.Name + "/" + version
					want, ok := pending[key]
					if !ok || record.Count < want {
						continue
					}
					assert.Equal(t, want, record.Count, key)
					if version == "" {
						assert.NotContains(t, record.Attributes, string(attr.NetworkProtocolVersion), key)
					}
					delete(pending, key)
				case <-deadline:
					require.Failf(t, "timeout while waiting for metric records", "missing: %v", pending)
				}
			}
		})
	}
}

func TestAppMetrics_HTTPErrorType(t *testing.T) {
	features := export.FeatureApplicationRED | export.FeatureApplicationSizes
	ctx := t.Context()
	metricRecords := make(chan collector.MetricRecord, 20)
	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10))
	mcfg := &otelcfg.MetricsConfig{
		Interval:          50 * time.Millisecond,
		TTL:               30 * time.Minute,
		ReportersCacheLen: 10,
		Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
		MetricsExport:     testMetricsConsumer(metricRecords),
	}

	reporter, err := newMetricsReporter(
		ctx,
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
		mcfg,
		&perapp.GlobalMetricsConfig{Features: features},
		&attributes.SelectorConfig{},
		request.UnresolvedNames{},
		metrics,
		processEvents,
	)
	require.NoError(t, err)
	go reporter.reportMetrics(ctx)

	svcAttrs := svc.Attrs{Features: features, UID: svc.UID{Instance: "foo"}}
	metrics.Send([]request.Span{
		{Service: svcAttrs, Type: request.EventTypeHTTP, Method: "GET", Status: 500, RequestStart: 100, End: 200},
		{Service: svcAttrs, Type: request.EventTypeHTTP, SubType: request.HTTPSubtypeJSONRPC, Method: "POST", Status: 200, RequestStart: 100, End: 200, JSONRPC: &request.JSONRPC{Method: "missing", Version: "2.0", ErrorCode: -32601}},
		{Service: svcAttrs, Type: request.EventTypeHTTPClient, Method: "GET", Status: 200, RequestStart: 100, End: 200},
		{Service: svcAttrs, Type: request.EventTypeHTTPClient, Method: "GET", Status: 404, RequestStart: 100, End: 200},
	})

	serverMetrics := []string{attributes.HTTPServerDuration.OTEL, attributes.HTTPServerRequestSize.OTEL, attributes.HTTPServerResponseSize.OTEL}
	clientMetrics := []string{attributes.HTTPClientDuration.OTEL, attributes.HTTPClientRequestSize.OTEL, attributes.HTTPClientResponseSize.OTEL}
	pending := map[string]string{}
	for _, name := range serverMetrics {
		pending[name+"/500"] = "500"
		pending[name+"/200"] = ""
	}
	for _, name := range clientMetrics {
		pending[name+"/404"] = "404"
		pending[name+"/200"] = ""
	}

	deadline := time.After(timeout)
	for len(pending) > 0 {
		select {
		case record := <-metricRecords:
			key := record.Name + "/" + record.Attributes[string(attr.HTTPResponseStatusCode)]
			want, ok := pending[key]
			if !ok {
				continue
			}
			if want == "" {
				assert.NotContains(t, record.Attributes, string(attr.ErrorType), key)
			} else {
				assert.Equal(t, want, record.Attributes[string(attr.ErrorType)], key)
			}
			delete(pending, key)
		case <-deadline:
			require.Failf(t, "timeout while waiting for metric records", "missing: %v", pending)
		}
	}
}

func TestAppMetrics_HTTPServerEndpoints(t *testing.T) {
	const features = export.FeatureApplicationRED | export.FeatureApplicationSizes
	const hostCount = 8
	for _, tc := range []struct {
		name    string
		include []string
	}{
		{name: "default"},
		{name: "address", include: []string{"server.address"}},
		{name: "port", include: []string{"server.port"}},
		{name: "both", include: []string{"server.address", "server.port"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selector := &attributes.SelectorConfig{UseV2Selection: true}
			if tc.include != nil {
				selector.SelectionCfg = attributes.Selection{"http.server.*": {Include: tc.include}}
				selector.SelectionCfg.Normalize()
			}
			points := map[string][]collector.MetricRecord{}
			cfg := &otelcfg.MetricsConfig{
				Interval: noPeriodicExport, TTL: time.Hour, ReportersCacheLen: 1,
				Instrumentations: []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
				MetricsExport: func(_ context.Context, md pmetric.Metrics) error {
					collector.VisitMetricRecords(md, func(r collector.MetricRecord) {
						points[r.Name] = append(points[r.Name], r)
					})
					return nil
				},
			}
			reporter, err := newMetricsReporter(t.Context(),
				&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: cfg}},
				cfg, &perapp.GlobalMetricsConfig{Features: features}, selector, request.UnresolvedNames{},
				msg.NewQueue[[]request.Span](), msg.NewQueue[exec.ProcessEvent]())
			require.NoError(t, err)

			withAddress := slices.Contains(tc.include, "server.address")
			withPort := slices.Contains(tc.include, "server.port")
			wantCounts := map[string]int{}
			var spans []request.Span
			for i := range hostCount {
				host := fmt.Sprintf("api-%d.example.com", i)
				spans = append(spans, request.Span{
					Service: svc.Attrs{Features: features, UID: svc.UID{Instance: "foo"}},
					Type:    request.EventTypeHTTP, Method: "GET", Path: "/users", Status: 200,
					ProtoVersion: request.ProtoVersionHTTP2, RequestStart: 100, End: 200,
					Host: "10.0.0.1", HostName: "service-name", HostPort: 8080, RequestAuthority: host + ":8443",
				})
				if withAddress {
					wantCounts[host] = 1
				} else {
					wantCounts[""]++
				}
			}

			reporter.onSpan(spans)
			reporter.close() // Flush a single collection for this service.
			for _, metric := range []attributes.Name{attributes.HTTPServerDuration, attributes.HTTPServerRequestSize, attributes.HTTPServerResponseSize} {
				counts := map[string]int{}
				for _, point := range points[metric.OTEL] {
					host, ok := point.Attributes["server.address"]
					assert.Equal(t, withAddress, ok, metric.OTEL)
					port, ok := point.Attributes["server.port"]
					assert.Equal(t, withPort, ok, metric.OTEL)
					if withPort {
						assert.Equal(t, "8080", port, metric.OTEL)
					}
					require.NotContains(t, counts, host, metric.OTEL)
					counts[host] = point.Count
				}
				assert.Equal(t, wantCounts, counts, metric.OTEL)
			}
		})
	}
}

func TestAppMetrics_HTTPRouteAttributes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		serverRoute string
		clientRoute string
	}{
		{name: "known route", serverRoute: "/server/{id}", clientRoute: "/client/{id}"},
		{name: "unknown route"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testHTTPRouteAttributes(t, tc.serverRoute, tc.clientRoute)
		})
	}
}

func testHTTPRouteAttributes(t *testing.T, serverRoute, clientRoute string) {
	features := export.FeatureApplicationRED | export.FeatureApplicationSizes
	ctx := t.Context()
	metricRecords := make(chan collector.MetricRecord, 20)
	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10))
	mcfg := &otelcfg.MetricsConfig{
		Interval:          50 * time.Millisecond,
		TTL:               30 * time.Minute,
		ReportersCacheLen: 10,
		Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
		MetricsExport:     testMetricsConsumer(metricRecords),
	}

	reporter, err := newMetricsReporter(
		ctx,
		&global.ContextInfo{
			MetricAttributeGroups: attributes.GroupHTTPRoutes,
			OTELMetricsExporter:   &otelcfg.MetricsExporterInstancer{Cfg: mcfg},
		},
		mcfg,
		&perapp.GlobalMetricsConfig{Features: features},
		&attributes.SelectorConfig{},
		request.UnresolvedNames{},
		metrics,
		processEvents,
	)
	require.NoError(t, err)
	go reporter.reportMetrics(ctx)

	svcAttrs := svc.Attrs{Features: features, UID: svc.UID{Instance: "foo"}}
	metrics.Send([]request.Span{
		{Service: svcAttrs, Type: request.EventTypeHTTP, Method: "GET", Route: serverRoute, Path: "/server/1", Status: 200, RequestStart: 100, End: 200},
		{Service: svcAttrs, Type: request.EventTypeHTTPClient, Method: "GET", Route: clientRoute, Path: "/client/1", Status: 200, RequestStart: 100, End: 200},
	})

	pending := map[string]bool{}
	for _, name := range []string{
		attributes.HTTPServerDuration.OTEL, attributes.HTTPServerRequestSize.OTEL, attributes.HTTPServerResponseSize.OTEL,
		attributes.HTTPClientDuration.OTEL, attributes.HTTPClientRequestSize.OTEL, attributes.HTTPClientResponseSize.OTEL,
	} {
		pending[name] = true
	}

	assertRoute := func(record collector.MetricRecord, key attr.Name, want string) {
		if want == "" {
			assert.NotContains(t, record.Attributes, string(key), record.Name)
			return
		}
		assert.Equal(t, want, record.Attributes[string(key)], record.Name)
	}

	deadline := time.After(timeout)
	for len(pending) > 0 {
		select {
		case record := <-metricRecords:
			if !pending[record.Name] {
				continue
			}
			assert.NotContains(t, record.Attributes, string(attr.HTTPUrlPath), record.Name)
			switch {
			case record.Name == attributes.HTTPClientDuration.OTEL:
				// opt-in on the stable duration metric, as semconv defines it
				assert.NotContains(t, record.Attributes, string(attr.HTTPUrlTemplate), record.Name)
				assert.NotContains(t, record.Attributes, string(attr.HTTPRoute), record.Name)
			case strings.HasPrefix(record.Name, "http.client."):
				assertRoute(record, attr.HTTPUrlTemplate, clientRoute)
				assert.NotContains(t, record.Attributes, string(attr.HTTPRoute), record.Name)
			default:
				assertRoute(record, attr.HTTPRoute, serverRoute)
				assert.NotContains(t, record.Attributes, string(attr.HTTPUrlTemplate), record.Name)
			}
			delete(pending, record.Name)
		case <-deadline:
			require.Failf(t, "timeout while waiting for metric records", "missing: %v", pending)
		}
	}
}

func TestAppMetrics_REDHistogramBucketBoundaries(t *testing.T) {
	features := export.FeatureApplicationRED | export.FeatureApplicationSizes
	// non-default and distinct per field, so a histogram that ignores cfg.Buckets or uses
	// another field's buckets fails the bounds assertion
	buckets := export.Buckets{
		DurationHistogram:     []float64{0.002, 0.2, 2},
		RequestSizeHistogram:  []float64{3, 300, 3000},
		ResponseSizeHistogram: []float64{7, 700, 7000},
	}
	ctx := t.Context()
	records := make(chan histogramBoundsRecord, 100)
	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10))
	mcfg := &otelcfg.MetricsConfig{
		Interval:          50 * time.Millisecond,
		TTL:               30 * time.Minute,
		ReportersCacheLen: 10,
		Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
		Buckets:           buckets,
		MetricsExport:     testHistogramBoundsConsumer(records),
	}

	reporter, err := newMetricsReporter(
		ctx,
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
		mcfg,
		&perapp.GlobalMetricsConfig{Features: features},
		&attributes.SelectorConfig{},
		request.UnresolvedNames{},
		metrics,
		processEvents,
	)
	require.NoError(t, err)
	go reporter.reportMetrics(ctx)

	svcAttrs := svc.Attrs{Features: features, UID: svc.UID{Instance: "foo"}}
	metrics.Send([]request.Span{
		{Service: svcAttrs, Type: request.EventTypeHTTP, Method: "GET", Status: 200, RequestStart: 100, End: 200},
		{Service: svcAttrs, Type: request.EventTypeHTTPClient, Method: "GET", Status: 200, RequestStart: 100, End: 200},
	})

	expected := map[string][]float64{
		attributes.HTTPServerDuration.OTEL:     buckets.DurationHistogram,
		attributes.HTTPClientDuration.OTEL:     buckets.DurationHistogram,
		attributes.HTTPServerRequestSize.OTEL:  buckets.RequestSizeHistogram,
		attributes.HTTPClientRequestSize.OTEL:  buckets.RequestSizeHistogram,
		attributes.HTTPServerResponseSize.OTEL: buckets.ResponseSizeHistogram,
		attributes.HTTPClientResponseSize.OTEL: buckets.ResponseSizeHistogram,
	}
	assert.Equal(t, expected, readHistogramBounds(t, records, slices.Collect(maps.Keys(expected))...))
}

func TestAppMetrics_InstrumentationScope(t *testing.T) {
	ctx := t.Context()
	type exportedScope struct {
		resourceSchemaURL string
		scope             pmetric.ScopeMetrics
	}
	scopes := make(chan exportedScope, 100)
	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10))
	mcfg := &otelcfg.MetricsConfig{
		Interval:          50 * time.Millisecond,
		TTL:               30 * time.Minute,
		ReportersCacheLen: 10,
		Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
		MetricsExport: testOTLPMetricsExport(func(_ context.Context, md pmetric.Metrics) error {
			for _, rm := range md.ResourceMetrics().All() {
				for _, sm := range rm.ScopeMetrics().All() {
					for _, m := range sm.Metrics().All() {
						if m.Name() == attributes.HTTPServerDuration.OTEL {
							scopes <- exportedScope{resourceSchemaURL: rm.SchemaUrl(), scope: sm}
						}
					}
				}
			}
			return nil
		}),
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

	svcAttrs := svc.Attrs{Features: export.FeatureApplicationRED, UID: svc.UID{Instance: "foo"}}
	metrics.Send([]request.Span{
		{Service: svcAttrs, Type: request.EventTypeHTTP, Method: "GET", Status: 200, RequestStart: 100, End: 200},
	})

	select {
	case exported := <-scopes:
		assert.Equal(t, attr.OBISchemaURL, exported.resourceSchemaURL)
		assert.Equal(t, reporterName, exported.scope.Scope().Name())
		assert.Equal(t, attr.TelemetryDistroVersion(), exported.scope.Scope().Version())
		assert.Equal(t, attr.OBISchemaURL, exported.scope.SchemaUrl())
	case <-time.After(timeout):
		require.Fail(t, "timeout while waiting for http.server.request.duration")
	}
}

func TestAppMetrics_GenAIHistogramBucketBoundaries(t *testing.T) {
	// non-default and distinct per field, so a histogram that ignores cfg.Buckets or uses
	// another field's buckets fails the bounds assertion
	buckets := export.Buckets{
		GenAIClientDurationHistogram: []float64{0.004, 0.4, 4},
		GenAITokenUsageHistogram:     []float64{5, 500, 5000},
	}
	ctx := t.Context()
	records := make(chan histogramBoundsRecord, 100)
	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10))
	mcfg := &otelcfg.MetricsConfig{
		Interval:          50 * time.Millisecond,
		TTL:               30 * time.Minute,
		ReportersCacheLen: 10,
		Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationGenAI},
		Buckets:           buckets,
		MetricsExport:     testHistogramBoundsConsumer(records),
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

	var usage request.OpenAIUsage
	require.NoError(t, json.Unmarshal([]byte(`{"prompt_tokens":10,"completion_tokens":20}`), &usage))
	metrics.Send([]request.Span{{
		Service:      svc.Attrs{Features: export.FeatureApplicationRED, UID: svc.UID{Instance: "genai"}},
		Type:         request.EventTypeHTTPClient,
		SubType:      request.HTTPSubtypeOpenAI,
		RequestStart: 100,
		End:          200,
		GenAI:        &request.GenAI{OpenAI: &request.VendorOpenAI{Usage: usage}},
	}})

	expected := map[string][]float64{
		attributes.GenAIClientOperationDuration.OTEL: buckets.GenAIClientDurationHistogram,
		attributes.GenAIClientInputTokenUsage.OTEL:   buckets.GenAITokenUsageHistogram,
	}
	assert.Equal(t, expected, readHistogramBounds(t, records, slices.Collect(maps.Keys(expected))...))
}

func TestAppMetrics_GRPCServerErrorType(t *testing.T) {
	ctx := t.Context()
	metricRecords := make(chan collector.MetricRecord, 10)
	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10))
	mcfg := &otelcfg.MetricsConfig{
		Interval:          50 * time.Millisecond,
		TTL:               30 * time.Minute,
		ReportersCacheLen: 10,
		Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationGRPC},
		MetricsExport:     testMetricsConsumer(metricRecords),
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

	svcAttrs := svc.Attrs{Features: export.FeatureApplicationRED, UID: svc.UID{Instance: "foo"}}
	metrics.Send([]request.Span{
		{Service: svcAttrs, Type: request.EventTypeGRPC, Path: "/pkg.Service/Method", Status: 0, RequestStart: 100, End: 200},
		{Service: svcAttrs, Type: request.EventTypeGRPC, Path: "/pkg.Service/Method", Status: 2, RequestStart: 100, End: 200},
	})

	pending := map[string]string{"OK": "", "UNKNOWN": "UNKNOWN"}
	deadline := time.After(timeout)
	for len(pending) > 0 {
		select {
		case record := <-metricRecords:
			if record.Name != attributes.RPCServerDuration.OTEL {
				continue
			}
			status := record.Attributes[string(attr.RPCResponseStatusCode)]
			want, ok := pending[status]
			if !ok {
				continue
			}
			if want == "" {
				assert.NotContains(t, record.Attributes, string(attr.ErrorType), status)
			} else {
				assert.Equal(t, want, record.Attributes[string(attr.ErrorType)], status)
			}
			delete(pending, status)
		case <-deadline:
			require.Failf(t, "timeout while waiting for metric records", "missing: %v", pending)
		}
	}
}

func TestAppMetrics_DBClientServerPortDefaultSelection(t *testing.T) {
	ctx := t.Context()
	metricRecords := make(chan collector.MetricRecord, 10)
	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10))
	mcfg := &otelcfg.MetricsConfig{
		Interval:          50 * time.Millisecond,
		TTL:               30 * time.Minute,
		ReportersCacheLen: 10,
		Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationSQL},
		MetricsExport:     testMetricsConsumer(metricRecords),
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

	postgresSpan := func(operation string, port int, host string) request.Span {
		return request.Span{
			Service:      svc.Attrs{Features: export.FeatureApplicationRED, UID: svc.UID{Instance: "foo"}},
			Type:         request.EventTypeSQLClient,
			SubType:      int(request.DBPostgres),
			Method:       operation,
			Host:         host,
			HostPort:     port,
			RequestStart: 100,
			End:          200,
		}
	}
	failedSpan := postgresSpan("FAILED", 5433, "dbhost")
	failedSpan.Status = 1
	failedSpan.SQLError = &request.SQLError{Code: 1146}
	metrics.Send([]request.Span{
		postgresSpan("NONDEFAULT", 5433, "dbhost"),
		postgresSpan("DEFAULTPORT", 5432, "dbhost"),
		postgresSpan("NOADDRESS", 5433, ""),
		postgresSpan("UNKNOWNPORT", 0, "dbhost"),
		failedSpan,
	})

	records := map[string]collector.MetricRecord{}
	deadline := time.After(timeout)
	for len(records) < 5 {
		select {
		case item := <-metricRecords:
			if item.Name != attributes.DBClientDuration.OTEL {
				continue
			}
			records[item.Attributes[string(attr.DBOperation)]] = item
		case <-deadline:
			t.Fatalf("timeout waiting for db.client datapoints, got %v", records)
		}
	}

	assert.Equal(t, "5433", records["NONDEFAULT"].Attributes[string(attr.ServerPort)])
	assert.NotContains(t, records["DEFAULTPORT"].Attributes, string(attr.ServerPort))
	assert.NotContains(t, records["NOADDRESS"].Attributes, string(attr.ServerPort))
	assert.NotContains(t, records["UNKNOWNPORT"].Attributes, string(attr.ServerPort))

	// db.response.status_code is reported only for failed operations
	assert.Equal(t, "1146", records["FAILED"].Attributes[string(attr.DBResponseStatusCode)])
	assert.NotContains(t, records["NONDEFAULT"].Attributes, string(attr.DBResponseStatusCode))
}

func TestSpanMetrics_ExtraResourceAttributes(t *testing.T) {
	defer otelcfg.RestoreEnvAfterExecution()()

	ctx := t.Context()
	metricRecords := make(chan collector.MetricRecord, 100)

	now := syncedClock{now: time.Now()}
	timeNow = now.Now

	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(20))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(20))
	mcfg := &otelcfg.MetricsConfig{
		Interval:                50 * time.Millisecond,
		MetricsProtocol:         otelcfg.ProtocolHTTPProtobuf,
		TTL:                     30 * time.Minute,
		ReportersCacheLen:       100,
		Instrumentations:        []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
		ExtraSpanResourceLabels: []string{"deployment.environment"},
		MetricsExport:           testMetricsConsumer(metricRecords),
	}

	reporter, err := newMetricsReporter(
		ctx,
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
		mcfg,
		&perapp.GlobalMetricsConfig{Features: export.FeatureSpanOTel},
		&attributes.SelectorConfig{},
		request.UnresolvedNames{},
		metrics,
		processEvents,
	)
	require.NoError(t, err)

	go reporter.reportMetrics(ctx)

	span := request.Span{
		Service: svc.Attrs{
			Features: export.FeatureSpanOTel,
			UID:      svc.UID{Instance: "foo"},
			Metadata: map[attr.Name]string{
				attr.Name("deployment.environment"): "production",
			},
		},
		Type:         request.EventTypeHTTPClient,
		Method:       "GET",
		Route:        "/v1/traces",
		RequestStart: 100,
		End:          200,
	}

	metrics.Send([]request.Span{span})

	res := readMetricsByName(t, metricRecords, timeout,
		reporter.spanMetricsLatencyName(),
		reporter.spanMetricsCallsName(),
	)
	assert.Len(t, res, 2)

	expected := map[string]struct{}{
		reporter.spanMetricsLatencyName(): {},
		reporter.spanMetricsCallsName():   {},
	}

	for _, record := range res {
		_, ok := expected[record.Name]
		require.Truef(t, ok, "unexpected metric %q", record.Name)
		assert.Equal(t, "production", record.Attributes["deployment.environment"])
		delete(expected, record.Name)
	}

	assert.Empty(t, expected)
}

func TestSpanMetrics_V2AttributeSelection(t *testing.T) {
	defer otelcfg.RestoreEnvAfterExecution()()

	ctx := t.Context()
	metricRecords := make(chan collector.MetricRecord, 100)

	now := syncedClock{now: time.Now()}
	timeNow = now.Now

	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(20))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(20))
	mcfg := &otelcfg.MetricsConfig{
		Interval:          50 * time.Millisecond,
		MetricsProtocol:   otelcfg.ProtocolHTTPProtobuf,
		TTL:               30 * time.Minute,
		ReportersCacheLen: 100,
		Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
		MetricsExport:     testMetricsConsumer(metricRecords),
	}
	selection := attributes.Selection{
		"traces.span.metrics.duration": {Include: []string{"deployment.environment"}},
	}
	selection.Normalize()

	reporter, err := newMetricsReporter(
		ctx,
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
		mcfg,
		&perapp.GlobalMetricsConfig{Features: export.FeatureSpanOTel},
		&attributes.SelectorConfig{SelectionCfg: selection, UseV2Selection: true},
		request.UnresolvedNames{},
		metrics,
		processEvents,
	)
	require.NoError(t, err)

	go reporter.reportMetrics(ctx)

	metrics.Send([]request.Span{{
		Service: svc.Attrs{
			Features: export.FeatureSpanOTel,
			UID:      svc.UID{Instance: "foo"},
			Metadata: map[attr.Name]string{
				attr.Name("deployment.environment"): "production",
				attr.Name("service.version"):        "1.2.3",
			},
		},
		Type:         request.EventTypeHTTPClient,
		Method:       "GET",
		Route:        "/v1/traces",
		RequestStart: 100,
		End:          200,
	}})

	res := readMetricsByName(t, metricRecords, timeout,
		reporter.spanMetricsLatencyName(),
		reporter.spanMetricsCallsName(),
	)
	require.Len(t, res, 2)
	for _, record := range res {
		assert.NotContains(t, record.Attributes, "service.version", record.Name)
		assert.Equal(t, "production", record.Attributes["deployment.environment"], record.Name)
	}
}

// Span metrics are the highest-cardinality family OBI emits, so the base attribute set that
// spanMetricAttributes builds is pinned here: one added multiplies every series, one removed
// silently breaks consumers grouping by it. (A user can still append to it through
// ExtraSpanResourceLabels, which TestSpanMetrics_ExtraResourceAttributes covers; this test
// constructs the reporter with an empty config so it sees the base set alone.)
//
// host.id is deliberately not among them, and the resource assertion below is the other half of
// that: dropping it from the data points is only correct while the resource still carries it.
func TestSpanMetrics_EmittedAttributes(t *testing.T) {
	for _, tc := range []struct {
		name             string
		features         export.Features
		wantDurationUnit string
	}{
		{name: "otel naming", features: export.FeatureSpanOTel, wantDurationUnit: "s"},
		{name: "legacy naming", features: export.FeatureSpanLegacy, wantDurationUnit: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer otelcfg.RestoreEnvAfterExecution()()

			ctx := t.Context()
			metricRecords := make(chan collector.MetricRecord, 100)

			now := syncedClock{now: time.Now()}
			timeNow = now.Now

			metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(20))
			processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(20))
			mcfg := &otelcfg.MetricsConfig{
				Interval:          50 * time.Millisecond,
				MetricsProtocol:   otelcfg.ProtocolHTTPProtobuf,
				TTL:               30 * time.Minute,
				ReportersCacheLen: 100,
				Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
				MetricsExport:     testMetricsConsumer(metricRecords),
			}

			reporter, err := newMetricsReporter(
				ctx,
				&global.ContextInfo{
					OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg},
					NodeMeta:            metadata.NodeMeta{HostID: "the-host"},
				},
				mcfg,
				&perapp.GlobalMetricsConfig{Features: tc.features},
				&attributes.SelectorConfig{},
				request.UnresolvedNames{},
				metrics,
				processEvents,
			)
			require.NoError(t, err)

			go reporter.reportMetrics(ctx)

			metrics.Send([]request.Span{{
				Service: svc.Attrs{
					Features: tc.features,
					UID:      svc.UID{Name: "the-service", Namespace: "the-namespace", Instance: "the-instance"},
				},
				Type:         request.EventTypeHTTPClient,
				Method:       "GET",
				Route:        "/v1/traces",
				RequestStart: 100,
				End:          200,
			}})

			res := readMetricsByName(t, metricRecords, timeout,
				reporter.spanMetricsLatencyName(),
				reporter.spanMetricsCallsName(),
			)
			require.Len(t, res, 2)

			wantAttrs := []string{
				string(attr.ServiceName.OTEL()),
				string(attr.ServiceInstanceID.OTEL()),
				string(attr.ServiceNamespace.OTEL()),
				string(attr.SpanKind.OTEL()),
				string(attr.SpanName.OTEL()),
				string(attr.StatusCode.OTEL()),
				string(attr.Source.OTEL()),
				string(attr.TelemetrySDKLanguage.OTEL()),
			}

			wantUnits := map[string]string{
				reporter.spanMetricsLatencyName(): tc.wantDurationUnit,
				reporter.spanMetricsCallsName():   "",
			}

			for _, record := range res {
				got := slices.Collect(maps.Keys(record.Attributes))
				assert.ElementsMatchf(t, wantAttrs, got, "unexpected attribute set on %q", record.Name)
				assert.NotContainsf(t, record.Attributes, string(attr.HostID.OTEL()),
					"%q must not carry the host id per data point", record.Name)
				assert.Equalf(t, "the-host", record.ResourceAttributes[string(attr.HostID.OTEL())],
					"%q must still carry the host id on its resource", record.Name)
				assert.Equalf(t, wantUnits[record.Name], record.Unit, "unexpected unit on %q", record.Name)
			}
		})
	}
}

func TestSpanMetricsNames(t *testing.T) {
	for _, tc := range []struct {
		name            string
		features        export.Features
		expectedLatency string
		expectedCalls   string
		expectedUnit    string
	}{
		{
			name:            "otel naming",
			features:        export.FeatureSpanOTel,
			expectedLatency: "traces.span.metrics.duration",
			expectedCalls:   "traces.span.metrics.calls",
			expectedUnit:    "s",
		},
		{
			name:            "legacy naming",
			features:        export.FeatureSpanLegacy,
			expectedLatency: "traces_spanmetrics_latency",
			expectedCalls:   "traces_spanmetrics_calls_total",
			expectedUnit:    "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mr := &MetricsReporter{jointMetricsCfg: &perapp.GlobalMetricsConfig{Features: tc.features}}
			assert.Equal(t, tc.expectedLatency, mr.spanMetricsLatencyName())
			assert.Equal(t, tc.expectedCalls, mr.spanMetricsCallsName())
			assert.Equal(t, tc.expectedUnit, mr.spanMetricsDuration().Unit)
		})
	}
}

func TestSpanSizeMetrics_ExtraResourceAttributes(t *testing.T) {
	defer otelcfg.RestoreEnvAfterExecution()()

	ctx := t.Context()
	metricRecords := make(chan collector.MetricRecord, 100)

	now := syncedClock{now: time.Now()}
	timeNow = now.Now

	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(20))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(20))
	mcfg := &otelcfg.MetricsConfig{
		Interval:                50 * time.Millisecond,
		MetricsProtocol:         otelcfg.ProtocolHTTPProtobuf,
		TTL:                     30 * time.Minute,
		ReportersCacheLen:       100,
		Instrumentations:        []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
		ExtraSpanResourceLabels: []string{"deployment.environment"},
		MetricsExport:           testMetricsConsumer(metricRecords),
	}

	reporter, err := newMetricsReporter(
		ctx,
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
		mcfg,
		&perapp.GlobalMetricsConfig{Features: export.FeatureSpanSizes},
		&attributes.SelectorConfig{},
		request.UnresolvedNames{},
		metrics,
		processEvents,
	)
	require.NoError(t, err)

	go reporter.reportMetrics(ctx)

	span := request.Span{
		Service: svc.Attrs{
			Features: export.FeatureSpanSizes,
			UID:      svc.UID{Instance: "foo"},
			Metadata: map[attr.Name]string{
				attr.Name("deployment.environment"): "production",
			},
		},
		Type:           request.EventTypeHTTPClient,
		Method:         "GET",
		Route:          "/v1/traces",
		RequestStart:   100,
		End:            200,
		ContentLength:  123,
		ResponseLength: 456,
		Status:         200,
	}

	metrics.Send([]request.Span{span})

	res := readMetricsByName(t, metricRecords, timeout,
		SpanMetricsRequestSizes,
		SpanMetricsResponseSizes,
	)
	assert.Len(t, res, 2)

	expected := map[string]struct{}{
		SpanMetricsRequestSizes:  {},
		SpanMetricsResponseSizes: {},
	}

	for _, record := range res {
		_, ok := expected[record.Name]
		require.Truef(t, ok, "unexpected metric %q", record.Name)
		assert.Equal(t, "production", record.Attributes["deployment.environment"])
		delete(expected, record.Name)
	}

	assert.Empty(t, expected)
}

func TestMetricsDiscarded(t *testing.T) {
	svcNoExport := svc.Attrs{Features: export.FeatureAll}

	svcExportMetrics := svc.Attrs{Features: export.FeatureAll}
	svcExportMetrics.SetExportsOTelMetrics()

	svcExportMetricsDotnet := svc.Attrs{Features: export.FeatureAll, SDKLanguage: svc.InstrumentableDotnet}
	svcExportMetricsDotnet.SetExportsOTelMetrics()

	svcExportTraces := svc.Attrs{Features: export.FeatureAll}
	svcExportTraces.SetExportsOTelTraces()

	tests := []struct {
		name      string
		span      request.Span
		discarded bool
	}{
		{
			name:      "Foo span is not filtered",
			span:      request.Span{Service: svcNoExport, Type: request.EventTypeHTTPClient, Method: "GET", Route: "/foo", RequestStart: 100, End: 200},
			discarded: false,
		},
		{
			name:      "/v1/metrics span is filtered",
			span:      request.Span{Service: svcExportMetrics, Type: request.EventTypeHTTPClient, Method: "GET", Route: "/v1/metrics", RequestStart: 100, End: 200},
			discarded: true,
		},
		{
			name:      "/v1/traces span is not filtered",
			span:      request.Span{Service: svcExportTraces, Type: request.EventTypeHTTPClient, Method: "GET", Route: "/v1/traces", RequestStart: 100, End: 200},
			discarded: false,
		},
		{
			name:      "DNS span of a service exporting metrics is not filtered",
			span:      request.Span{Service: svcExportMetrics, Type: request.EventTypeDNS, RequestStart: 100, End: 200},
			discarded: false,
		},
		{
			name:      "DNS span of a .NET service exporting metrics is filtered",
			span:      request.Span{Service: svcExportMetricsDotnet, Type: request.EventTypeDNS, RequestStart: 100, End: 200},
			discarded: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.discarded, !otelMetricsAccepted(&tt.span), tt.name)
		})
	}
}

func TestSpanMetricsDiscarded(t *testing.T) {
	svcNoExport := svc.Attrs{Features: export.FeatureAll}

	svcExportMetrics := svc.Attrs{Features: export.FeatureAll}
	svcExportMetrics.SetExportsOTelMetrics()

	svcExportSpanMetrics := svc.Attrs{Features: export.FeatureAll}
	svcExportSpanMetrics.SetExportsOTelMetricsSpan()

	tests := []struct {
		name      string
		span      request.Span
		discarded bool
	}{
		{
			name:      "Foo span is not filtered",
			span:      request.Span{Service: svcNoExport, Type: request.EventTypeHTTPClient, Method: "GET", Route: "/foo", RequestStart: 100, End: 200},
			discarded: false,
		},
		{
			name:      "/v1/metrics span is not filtered",
			span:      request.Span{Service: svcExportMetrics, Type: request.EventTypeHTTPClient, Method: "GET", Route: "/v1/metrics", RequestStart: 100, End: 200},
			discarded: false,
		},
		{
			name:      "/v1/traces span is filtered",
			span:      request.Span{Service: svcExportSpanMetrics, Type: request.EventTypeHTTPClient, Method: "GET", Route: "/v1/traces", RequestStart: 100, End: 200},
			discarded: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.discarded, !otelSpanMetricsAccepted(&tt.span), tt.name)
		})
	}
}

func TestSpanMetricsDiscardedGraph(t *testing.T) {
	svcNoExport := svc.Attrs{Features: export.FeatureAll}

	svcExportMetrics := svc.Attrs{Features: export.FeatureAll}
	svcExportMetrics.SetExportsOTelMetrics()

	svcExportSpanMetrics := svc.Attrs{Features: export.FeatureAll}
	svcExportSpanMetrics.SetExportsOTelMetricsSpan()

	tests := []struct {
		name      string
		span      request.Span
		discarded bool
	}{
		{
			name:      "Foo span is not filtered",
			span:      request.Span{Service: svcNoExport, Type: request.EventTypeHTTPClient, Method: "GET", Route: "/foo", RequestStart: 100, End: 200},
			discarded: false,
		},
		{
			name:      "/v1/metrics span is not filtered",
			span:      request.Span{Service: svcExportMetrics, Type: request.EventTypeHTTPClient, Method: "GET", Route: "/v1/metrics", RequestStart: 100, End: 200},
			discarded: false,
		},
		{
			name:      "/v1/traces span is filtered",
			span:      request.Span{Service: svcExportSpanMetrics, Type: request.EventTypeHTTPClient, Method: "GET", Route: "/v1/traces", RequestStart: 100, End: 200},
			discarded: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.discarded, !otelSpanMetricsAccepted(&tt.span), tt.name)
		})
	}
}

func TestProcessPIDEvents(t *testing.T) {
	mr := MetricsReporter{
		cfg:             &otelcfg.MetricsConfig{},
		jointMetricsCfg: &perapp.GlobalMetricsConfig{Features: export.FeatureApplicationRED},
		pidTracker:      NewPidServiceTracker(),
	}

	svcA := svc.Attrs{
		Features: export.FeatureAll,
		UID:      svc.UID{Name: "A", Instance: "A"},
	}
	svcB := svc.Attrs{
		Features: export.FeatureAll,
		UID:      svc.UID{Name: "B", Instance: "B"},
	}

	mr.setupPIDToServiceRelationship(1, svcA.UID)
	mr.setupPIDToServiceRelationship(2, svcA.UID)
	mr.setupPIDToServiceRelationship(3, svcB.UID)
	mr.setupPIDToServiceRelationship(4, svcB.UID)

	deleted, uid := mr.disassociatePIDFromService(1)
	assert.Equal(t, false, deleted)
	assert.Equal(t, svc.UID{}, uid)

	deleted, uid = mr.disassociatePIDFromService(1)
	assert.Equal(t, false, deleted)
	assert.Equal(t, svc.UID{}, uid)

	deleted, uid = mr.disassociatePIDFromService(2)
	assert.Equal(t, true, deleted)
	assert.Equal(t, svcA.UID, uid)

	deleted, uid = mr.disassociatePIDFromService(3)
	assert.Equal(t, false, deleted)
	assert.Equal(t, svc.UID{}, uid)

	deleted, uid = mr.disassociatePIDFromService(4)
	assert.Equal(t, true, deleted)
	assert.Equal(t, svcB.UID, uid)
}

func (f *fakeInternalMetrics) OTELMetricExport(length int) {
	fakeMux.Lock()
	defer fakeMux.Unlock()
	f.cnt.Add(1)
	f.sum.Add(int32(length))
}

func (f *fakeInternalMetrics) OTELMetricExportError(_ error) {
	fakeMux.Lock()
	defer fakeMux.Unlock()
	f.errs.Add(1)
}

func (f *fakeInternalMetrics) Errors() int {
	fakeMux.Lock()
	defer fakeMux.Unlock()
	return int(f.errs.Load())
}

func (f *fakeInternalMetrics) SumCount() (sum, count int) {
	fakeMux.Lock()
	defer fakeMux.Unlock()
	return int(f.sum.Load()), int(f.cnt.Load())
}

func readNChan(t require.TestingT, inCh <-chan collector.MetricRecord, numRecords int, timeout time.Duration) []collector.MetricRecord {
	records := []collector.MetricRecord{}
	for range numRecords {
		select {
		case item := <-inCh:
			records = append(records, item)
		case <-time.After(timeout):
			require.Failf(t, "timeout while waiting for event in input channel", "timeout: %s", timeout)
			return records
		}
	}
	return records
}

func testMetricsConsumer(out chan<- collector.MetricRecord) otelcfg.MetricsExportFunc {
	return testOTLPMetricsExport(func(_ context.Context, md pmetric.Metrics) error {
		collector.VisitMetricRecords(md, func(record collector.MetricRecord) {
			out <- record
		})
		return nil
	})
}

type histogramBoundsRecord struct {
	Name   string
	Bounds []float64
}

func testHistogramBoundsConsumer(out chan<- histogramBoundsRecord) otelcfg.MetricsExportFunc {
	return testOTLPMetricsExport(func(_ context.Context, md pmetric.Metrics) error {
		for _, rm := range md.ResourceMetrics().All() {
			for _, sm := range rm.ScopeMetrics().All() {
				for _, m := range sm.Metrics().All() {
					if m.Type() != pmetric.MetricTypeHistogram {
						continue
					}
					for _, point := range m.Histogram().DataPoints().All() {
						out <- histogramBoundsRecord{Name: m.Name(), Bounds: point.ExplicitBounds().AsRaw()}
					}
				}
			}
		}
		return nil
	})
}

// readHistogramBounds returns the explicit bucket bounds of the first data point received for each named histogram
func readHistogramBounds(t *testing.T, inCh <-chan histogramBoundsRecord, names ...string) map[string][]float64 {
	t.Helper()
	bounds := map[string][]float64{}
	deadline := time.After(timeout)
	for len(bounds) < len(names) {
		select {
		case record := <-inCh:
			if _, seen := bounds[record.Name]; !seen && slices.Contains(names, record.Name) {
				bounds[record.Name] = record.Bounds
			}
		case <-deadline:
			require.Failf(t, "timeout while waiting for histograms", "got: %v, want: %v", bounds, names)
		}
	}

	return bounds
}

func readMetricsByName(t require.TestingT, inCh <-chan collector.MetricRecord, timeout time.Duration, names ...string) []collector.MetricRecord {
	expected := map[string]struct{}{}
	for _, name := range names {
		expected[name] = struct{}{}
	}

	records := make([]collector.MetricRecord, 0, len(expected))
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()

	for len(expected) > 0 {
		select {
		case item := <-inCh:
			if _, ok := expected[item.Name]; !ok {
				continue
			}
			records = append(records, item)
			delete(expected, item.Name)
		case <-deadline.C:
			require.Failf(t, "timeout while waiting for metric records", "missing metrics: %v", names)
			return records
		}
	}

	return records
}

func makeMetricsReporter(
	ctx context.Context, t *testing.T, instrumentations []instrumentations.Instrumentation, features export.Features, otlp *collector.TestCollector,
	input *msg.Queue[[]request.Span], processEvents *msg.Queue[exec.ProcessEvent],
) *MetricsReporter {
	mcfg := &otelcfg.MetricsConfig{
		Interval:          50 * time.Millisecond,
		CommonEndpoint:    otlp.ServerEndpoint,
		MetricsProtocol:   otelcfg.ProtocolHTTPProtobuf,
		TTL:               30 * time.Minute,
		ReportersCacheLen: 100,
		Instrumentations:  instrumentations,
	}
	mr, err := newMetricsReporter(
		ctx,
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
		mcfg, &perapp.GlobalMetricsConfig{Features: features},
		&attributes.SelectorConfig{
			SelectionCfg: attributes.Selection{
				attributes.HTTPServerDuration.Section: attributes.InclusionLists{
					Include: []string{"url.path"},
				},
			},
		},
		request.UnresolvedNames{},
		input,
		processEvents)

	require.NoError(t, err)
	return mr
}

func TestMetricResourceAttributes(t *testing.T) {
	// Test different filtering scenarios
	testCases := []struct {
		name            string
		service         *svc.Attrs
		attributeSelect attributes.Selection
		expectedAttrs   []string
		unexpectedAttrs []string
	}{
		{
			name: "No filtering configuration",
			service: &svc.Attrs{
				Features: export.FeatureAll,
				UID: svc.UID{
					Name:      "test-service",
					Instance:  "test-instance",
					Namespace: "test-namespace",
				},
				HostName:    "test-host",
				SDKLanguage: svc.InstrumentableGolang,
				Metadata: map[attr.Name]string{
					attr.K8sNamespaceName:  "k8s-namespace",
					attr.K8sPodName:        "pod-name",
					attr.K8sDeploymentName: "deployment-name",
					attr.K8sClusterName:    "cluster-name",
				},
			},
			attributeSelect: attributes.Selection{},
			expectedAttrs: []string{
				"service.name",
				"service.instance.id",
				"service.namespace",
				"telemetry.sdk.language",
				"telemetry.sdk.name",
				"host.id",
				"k8s.namespace.name",
				"k8s.pod.name",
				"k8s.deployment.name",
				"k8s.cluster.name",
				"source",
			},
			unexpectedAttrs: []string{},
		},
		{
			name: "Filter out host attributes",
			service: &svc.Attrs{
				Features: export.FeatureAll,
				UID: svc.UID{
					Name:      "test-service",
					Instance:  "test-instance",
					Namespace: "test-namespace",
				},
				HostName:    "test-host",
				SDKLanguage: svc.InstrumentableGolang,
				Metadata: map[attr.Name]string{
					attr.K8sNamespaceName:  "k8s-namespace",
					attr.K8sPodName:        "pod-name",
					attr.K8sDeploymentName: "deployment-name",
					attr.K8sClusterName:    "cluster-name",
				},
			},
			attributeSelect: attributes.Selection{
				"http.server.request.duration": attributes.InclusionLists{
					Include: []string{"*"},
					Exclude: []string{"host.*"},
				},
			},
			expectedAttrs: []string{
				"service.name",
				"service.instance.id",
				"service.namespace",
				"telemetry.sdk.language",
				"telemetry.sdk.name",
				"k8s.namespace.name",
				"k8s.pod.name",
				"k8s.deployment.name",
				"k8s.cluster.name",
				"source",
			},
			unexpectedAttrs: []string{
				"host.id",
			},
		},
		{
			name: "Filter out k8s attributes",
			service: &svc.Attrs{
				Features: export.FeatureAll,
				UID: svc.UID{
					Name:      "test-service",
					Instance:  "test-instance",
					Namespace: "test-namespace",
				},
				HostName:    "test-host",
				SDKLanguage: svc.InstrumentableGolang,
				Metadata: map[attr.Name]string{
					attr.K8sNamespaceName:  "k8s-namespace",
					attr.K8sPodName:        "pod-name",
					attr.K8sDeploymentName: "deployment-name",
					attr.K8sClusterName:    "cluster-name",
				},
			},
			attributeSelect: attributes.Selection{
				"http.server.request.duration": attributes.InclusionLists{
					Include: []string{"*"},
					Exclude: []string{"k8s.*"},
				},
			},
			expectedAttrs: []string{
				"service.name",
				"service.instance.id",
				"service.namespace",
				"telemetry.sdk.language",
				"telemetry.sdk.name",
				"host.id",
				"source",
			},
			unexpectedAttrs: []string{
				"k8s.namespace.name",
				"k8s.pod.name",
				"k8s.deployment.name",
				"k8s.cluster.name",
			},
		},
		{
			name: "Only include specific attributes",
			service: &svc.Attrs{
				Features: export.FeatureAll,
				UID: svc.UID{
					Name:      "test-service",
					Instance:  "test-instance",
					Namespace: "test-namespace",
				},
				HostName:    "test-host",
				SDKLanguage: svc.InstrumentableGolang,
				Metadata: map[attr.Name]string{
					attr.K8sNamespaceName:  "k8s-namespace",
					attr.K8sPodName:        "pod-name",
					attr.K8sDeploymentName: "deployment-name",
					attr.K8sClusterName:    "cluster-name",
				},
			},
			attributeSelect: attributes.Selection{
				"http.server.request.duration": attributes.InclusionLists{
					Include: []string{"service.*", "telemetry.*"},
					Exclude: []string{},
				},
			},
			expectedAttrs: []string{
				"service.name",
				"service.instance.id",
				"service.namespace",
				"telemetry.sdk.language",
				"telemetry.sdk.name",
				"source",
			},
			unexpectedAttrs: []string{
				"host.id",
				"k8s.namespace.name",
				"k8s.pod.name",
				"k8s.deployment.name",
				"k8s.cluster.name",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			mr := &MetricsReporter{
				nodeMeta:            metadata.NodeMeta{HostID: "test-host-id"},
				userAttribSelection: tc.attributeSelect,
			}

			attrSet := mr.tracesResourceAttributes(tc.service)

			attrs := attrSet.ToSlice()
			attrMap := make(map[string]string)

			t.Logf("Attributes in test %s:", tc.name)
			for _, a := range attrs {
				keyStr := string(a.Key)
				t.Logf("   - %s = %s", keyStr, a.Value.Emit())
				attrMap[keyStr] = a.Value.Emit()
			}

			for _, attrName := range tc.expectedAttrs {
				_, exists := attrMap[attrName]
				assert.True(t, exists, "Expected attribute %s not found. Available keys: %v", attrName, getKeys(attrMap))
			}

			for _, attrName := range tc.unexpectedAttrs {
				_, exists := attrMap[attrName]
				assert.False(t, exists, "Unexpected attribute %s found", attrName)
			}
		})
	}
}

func getKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func TestClientSpanToUninstrumentedService(t *testing.T) {
	tracker := NewPidServiceTracker()
	uid := svc.UID{Name: "foo", Namespace: "bar"}
	tracker.AddPID(1, uid)

	spanInstrumented := &request.Span{
		HostName:       "foo",
		OtherNamespace: "bar",
	}
	if ClientSpanToUninstrumentedService(&tracker, spanInstrumented) {
		t.Errorf("Expected false for instrumented service, got true")
	}

	spanUninstrumented := &request.Span{
		HostName:       "baz",
		OtherNamespace: "qux",
	}
	if !ClientSpanToUninstrumentedService(&tracker, spanUninstrumented) {
		t.Errorf("Expected true for uninstrumented service, got false")
	}

	spanNoHost := &request.Span{
		HostName:       "",
		OtherNamespace: "bar",
	}
	if ClientSpanToUninstrumentedService(&tracker, spanNoHost) {
		t.Errorf("Expected false for span with no HostName, got true")
	}
}

func TestConnectionTypeForSpan(t *testing.T) {
	tracker := NewPidServiceTracker()
	tracker.AddPID(1, svc.UID{Name: "instrumented-svc", Namespace: "ns"})

	tests := []struct {
		name     string
		span     *request.Span
		expected string
	}{
		{
			name:     "SQL client to database",
			span:     &request.Span{Type: request.EventTypeSQLClient, HostName: "postgres-db"},
			expected: "database",
		},
		{
			name:     "Redis client to database",
			span:     &request.Span{Type: request.EventTypeRedisClient, HostName: "redis-cache"},
			expected: "database",
		},
		{
			name:     "Kafka producer",
			span:     &request.Span{Type: request.EventTypeKafkaClient, Method: request.MessagingSend, HostName: "kafka-broker"},
			expected: "messaging_system",
		},
		{
			name:     "NATS producer",
			span:     &request.Span{Type: request.EventTypeNATSClient, Method: request.MessagingPublish, HostName: "nats-server"},
			expected: "messaging_system",
		},
		{
			name:     "AMQP producer",
			span:     &request.Span{Type: request.EventTypeAMQPClient, Method: request.MessagingPublish, HostName: "amqp-broker"},
			expected: "messaging_system",
		},
		{
			name:     "HTTP client to uninstrumented service (virtual_node)",
			span:     &request.Span{Type: request.EventTypeHTTPClient, HostName: "external-api", OtherNamespace: "external"},
			expected: "virtual_node",
		},
		{
			name:     "HTTP client to instrumented service",
			span:     &request.Span{Type: request.EventTypeHTTPClient, HostName: "instrumented-svc", OtherNamespace: "ns"},
			expected: "",
		},
		{
			name:     "HTTP server",
			span:     &request.Span{Type: request.EventTypeHTTP, HostName: "my-service"},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ConnectionTypeForSpan(tt.span, &tracker)
			if result != tt.expected {
				t.Errorf("ConnectionTypeForSpan() = %q, want %q", result, tt.expected)
			}
		})
	}
}

type mockEventMetrics struct {
	createCalls []*TargetMetrics
	deleteCalls []*TargetMetrics
}

func newMockEventMetrics() *mockEventMetrics {
	return &mockEventMetrics{
		createCalls: make([]*TargetMetrics, 0),
		deleteCalls: make([]*TargetMetrics, 0),
	}
}

func (m *mockEventMetrics) createEventMetrics(_ *svc.Attrs, targetMetrics *TargetMetrics) {
	m.createCalls = append(m.createCalls, targetMetrics)
}

func (m *mockEventMetrics) deleteEventMetrics(targetMetrics *TargetMetrics) {
	m.deleteCalls = append(m.deleteCalls, targetMetrics)
}

func TestHandleProcessEventCreated(t *testing.T) {
	tests := []struct {
		name           string
		setup          func(*MetricsReporter, *mockEventMetrics)
		event          exec.ProcessEvent
		expectedCreate []svc.Attrs
		expectedDelete []svc.Attrs
		expectedMap    map[svc.UID]svc.Attrs
	}{
		{
			name: "new service - fresh start",
			setup: func(r *MetricsReporter, m *mockEventMetrics) {
				// No setup needed for fresh start
			},
			event: exec.ProcessEvent{
				Type: exec.ProcessEventCreated,
				File: exec.New(exec.Init{
					Pid: 1234,
					Service: svc.Attrs{
						Features: export.FeatureApplicationRED,
						UID: svc.UID{
							Name:      "test-service",
							Namespace: "default",
							Instance:  "instance-1",
						},
						HostName: "test-host",
					},
				}),
			},
			expectedCreate: []svc.Attrs{
				{
					Features: export.FeatureApplicationRED,
					UID: svc.UID{
						Name:      "test-service",
						Namespace: "default",
						Instance:  "instance-1",
					},
					HostName: "test-host",
				},
			},
			expectedDelete: nil,
			expectedMap: map[svc.UID]svc.Attrs{
				{
					Name:      "test-service",
					Namespace: "default",
					Instance:  "instance-1",
				}: {
					Features: export.FeatureApplicationRED,
					UID: svc.UID{
						Name:      "test-service",
						Namespace: "default",
						Instance:  "instance-1",
					},
					HostName: "test-host",
				},
			},
		},
		{
			name: "same service UID with updated attributes",
			setup: func(r *MetricsReporter, m *mockEventMetrics) {
				// Pre-populate service map with existing service
				uid := svc.UID{
					Name:      "test-service",
					Namespace: "default",
					Instance:  "instance-1",
				}
				r.targetMetrics[uid] = attrsToTargetMetrics(r, &svc.Attrs{
					Features: export.FeatureApplicationRED,
					UID:      uid,
					HostName: "old-host",
				})
			},
			event: exec.ProcessEvent{
				Type: exec.ProcessEventCreated,
				File: exec.New(exec.Init{
					Pid: 1234,
					Service: svc.Attrs{
						Features: export.FeatureApplicationRED,
						UID: svc.UID{
							Name:      "test-service",
							Namespace: "default",
							Instance:  "instance-1",
						},
						HostName: "new-host",
					},
				}),
			},
			expectedCreate: []svc.Attrs{
				{
					Features: export.FeatureApplicationRED,
					UID: svc.UID{
						Name:      "test-service",
						Namespace: "default",
						Instance:  "instance-1",
					},
					HostName: "new-host",
				},
			},
			expectedDelete: []svc.Attrs{
				{
					Features: export.FeatureApplicationRED,
					UID: svc.UID{
						Name:      "test-service",
						Namespace: "default",
						Instance:  "instance-1",
					},
					HostName: "old-host",
				},
			},
			expectedMap: map[svc.UID]svc.Attrs{
				{
					Name:      "test-service",
					Namespace: "default",
					Instance:  "instance-1",
				}: {
					Features: export.FeatureApplicationRED,
					UID: svc.UID{
						Name:      "test-service",
						Namespace: "default",
						Instance:  "instance-1",
					},
					HostName: "new-host",
				},
			},
		},
		{
			name: "PID changing service (stale UID with existing attributes)",
			setup: func(r *MetricsReporter, m *mockEventMetrics) {
				// Setup: PID 1234 is already tracked with stale UID
				staleUID := svc.UID{
					Name:      "old-service",
					Namespace: "default",
					Instance:  "instance-1",
				}
				r.pidTracker.AddPID(1234, staleUID)

				// Add stale service to service map
				r.targetMetrics[staleUID] = attrsToTargetMetrics(r, &svc.Attrs{
					Features: export.FeatureApplicationRED,
					UID:      staleUID,
					HostName: "test-host",
				})
			},
			event: exec.ProcessEvent{
				Type: exec.ProcessEventCreated,
				File: exec.New(exec.Init{
					Pid: 1234,
					Service: svc.Attrs{
						Features: export.FeatureApplicationRED,
						UID: svc.UID{
							Name:      "new-service",
							Namespace: "default",
							Instance:  "instance-1",
						},
						HostName: "test-host",
					},
				}),
			},
			expectedCreate: []svc.Attrs{
				{
					Features: export.FeatureApplicationRED,
					UID: svc.UID{
						Name:      "new-service",
						Namespace: "default",
						Instance:  "instance-1",
					},
					HostName: "test-host",
				},
			},
			expectedDelete: []svc.Attrs{
				{
					Features: export.FeatureApplicationRED,
					UID: svc.UID{
						Name:      "old-service",
						Namespace: "default",
						Instance:  "instance-1",
					},
					HostName: "test-host",
				},
			},
			expectedMap: map[svc.UID]svc.Attrs{
				{
					Name:      "new-service",
					Namespace: "default",
					Instance:  "instance-1",
				}: {
					Features: export.FeatureApplicationRED,
					UID: svc.UID{
						Name:      "new-service",
						Namespace: "default",
						Instance:  "instance-1",
					},
					HostName: "test-host",
				},
			},
		},
		{
			name: "PID changing service (stale UID without existing attributes)",
			setup: func(r *MetricsReporter, m *mockEventMetrics) {
				// Setup: PID 1234 is already tracked with stale UID, but no service map entry
				staleUID := svc.UID{
					Name:      "old-service",
					Namespace: "default",
					Instance:  "instance-1",
				}
				r.pidTracker.AddPID(1234, staleUID)
				// Note: deliberately NOT adding to serviceMap to test this edge case
			},
			event: exec.ProcessEvent{
				Type: exec.ProcessEventCreated,
				File: exec.New(exec.Init{
					Pid: 1234,
					Service: svc.Attrs{
						Features: export.FeatureApplicationRED,
						UID: svc.UID{
							Name:      "new-service",
							Namespace: "default",
							Instance:  "instance-1",
						},
						HostName: "test-host",
					},
				}),
			},
			expectedCreate: nil,
			expectedDelete: nil,
			expectedMap: map[svc.UID]svc.Attrs{
				{
					Name:      "new-service",
					Namespace: "default",
					Instance:  "instance-1",
				}: {
					Features: export.FeatureApplicationRED,
					UID: svc.UID{
						Name:      "new-service",
						Namespace: "default",
						Instance:  "instance-1",
					},
					HostName: "test-host",
				},
			},
		},
		{
			name: "PID changing to a service already reported by other PIDs",
			setup: func(r *MetricsReporter, m *mockEventMetrics) {
				staleUID := svc.UID{
					Name:      "old-service",
					Namespace: "default",
					Instance:  "instance-1",
				}
				r.pidTracker.AddPID(1234, staleUID)
				r.targetMetrics[staleUID] = attrsToTargetMetrics(r, &svc.Attrs{
					Features: export.FeatureApplicationRED,
					UID:      staleUID,
					HostName: "test-host",
				})

				sharedUID := svc.UID{
					Name:      "new-service",
					Namespace: "default",
					Instance:  "instance-1",
				}
				r.pidTracker.AddPID(5678, sharedUID)
				r.targetMetrics[sharedUID] = attrsToTargetMetrics(r, &svc.Attrs{
					Features: export.FeatureApplicationRED,
					UID:      sharedUID,
					HostName: "test-host",
				})
			},
			event: exec.ProcessEvent{
				Type: exec.ProcessEventCreated,
				File: exec.New(exec.Init{
					Pid: 1234,
					Service: svc.Attrs{
						Features: export.FeatureApplicationRED,
						UID: svc.UID{
							Name:      "new-service",
							Namespace: "default",
							Instance:  "instance-1",
						},
						HostName: "test-host",
					},
				}),
			},
			expectedCreate: []svc.Attrs{
				{
					Features: export.FeatureApplicationRED,
					UID: svc.UID{
						Name:      "new-service",
						Namespace: "default",
						Instance:  "instance-1",
					},
					HostName: "test-host",
				},
			},
			expectedDelete: []svc.Attrs{
				{
					Features: export.FeatureApplicationRED,
					UID: svc.UID{
						Name:      "old-service",
						Namespace: "default",
						Instance:  "instance-1",
					},
					HostName: "test-host",
				},
				{
					Features: export.FeatureApplicationRED,
					UID: svc.UID{
						Name:      "new-service",
						Namespace: "default",
						Instance:  "instance-1",
					},
					HostName: "test-host",
				},
			},
			expectedMap: map[svc.UID]svc.Attrs{
				{
					Name:      "new-service",
					Namespace: "default",
					Instance:  "instance-1",
				}: {
					Features: export.FeatureApplicationRED,
					UID: svc.UID{
						Name:      "new-service",
						Namespace: "default",
						Instance:  "instance-1",
					},
					HostName: "test-host",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockEventsStore := mockEventMetrics{}

			// Create a minimal metricsReporter with mocks
			reporter := &MetricsReporter{
				cfg:                &otelcfg.MetricsConfig{},
				log:                slog.Default(),
				jointMetricsCfg:    &perapp.GlobalMetricsConfig{Features: export.FeatureApplicationRED},
				targetMetrics:      make(map[svc.UID]*TargetMetrics),
				pidTracker:         NewPidServiceTracker(),
				createEventMetrics: mockEventsStore.createEventMetrics,
				deleteEventMetrics: mockEventsStore.deleteEventMetrics,
			}

			// Setup any initial state
			tt.setup(reporter, &mockEventsStore)

			// Execute the function under test
			reporter.onProcessEvent(&tt.event)

			// Verify create calls
			for i, cc := range tt.expectedCreate {
				c := attrsToTargetMetrics(reporter, &cc)
				resourcesMatch(t, c, mockEventsStore.createCalls[i])
			}

			// Verify delete calls
			require.Len(t, mockEventsStore.deleteCalls, len(tt.expectedDelete))
			for i, cc := range tt.expectedDelete {
				c := attrsToTargetMetrics(reporter, &cc)
				resourcesMatch(t, c, mockEventsStore.deleteCalls[i])
			}

			tm := map[svc.UID]*TargetMetrics{}

			for uid, attrs := range tt.expectedMap {
				tm[uid] = attrsToTargetMetrics(reporter, &attrs)
			}

			// Verify service map state
			assert.Equal(t, tm, reporter.targetMetrics,
				"Service map should match expected state")
		})
	}
}

func TestHandleProcessEventCreatedMetricsExportDisabled(t *testing.T) {
	exportsEmpty := services.NewExportModes()
	tracesOnly := services.NewExportModes()
	tracesOnly.AllowTraces()

	for _, tt := range []struct {
		name        string
		exportModes services.ExportModes
	}{
		{
			name:        "exports empty",
			exportModes: exportsEmpty,
		},
		{
			name:        "traces only",
			exportModes: tracesOnly,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mockEventsStore := newMockEventMetrics()
			reporter := &MetricsReporter{
				cfg:                &otelcfg.MetricsConfig{},
				log:                slog.Default(),
				jointMetricsCfg:    &perapp.GlobalMetricsConfig{Features: export.FeatureApplicationRED},
				targetMetrics:      make(map[svc.UID]*TargetMetrics),
				pidTracker:         NewPidServiceTracker(),
				createEventMetrics: mockEventsStore.createEventMetrics,
				deleteEventMetrics: mockEventsStore.deleteEventMetrics,
			}

			uid := svc.UID{Name: "metrics-disabled-service-" + tt.name, Namespace: "default", Instance: "instance-1"}
			event := exec.ProcessEvent{
				Type: exec.ProcessEventCreated,
				File: exec.New(exec.Init{
					Pid: 1234,
					Service: svc.Attrs{
						Features:    export.FeatureApplicationRED,
						ExportModes: tt.exportModes,
						UID:         uid,
						HostName:    "test-host",
					},
				}),
			}

			reporter.onProcessEvent(&event)

			assert.Empty(t, mockEventsStore.createCalls)
			assert.Empty(t, mockEventsStore.deleteCalls)
			assert.Empty(t, reporter.targetMetrics)
			assert.True(t, reporter.pidTracker.ServiceLive(uid))

			terminated := exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: event.File}
			reporter.onProcessEvent(&terminated)

			assert.Empty(t, mockEventsStore.createCalls)
			assert.Empty(t, mockEventsStore.deleteCalls)
			assert.Empty(t, reporter.targetMetrics)
			assert.False(t, reporter.pidTracker.ServiceLive(uid))
		})
	}
}

func TestHandleProcessEventCreated_EdgeCases(t *testing.T) {
	t.Run("multiple PIDs for same service", func(t *testing.T) {
		mockEventsStore := newMockEventMetrics()

		reporter := &MetricsReporter{
			cfg:                &otelcfg.MetricsConfig{},
			log:                slog.Default(),
			jointMetricsCfg:    &perapp.GlobalMetricsConfig{},
			targetMetrics:      make(map[svc.UID]*TargetMetrics),
			pidTracker:         NewPidServiceTracker(),
			createEventMetrics: mockEventsStore.createEventMetrics,
			deleteEventMetrics: mockEventsStore.deleteEventMetrics,
		}

		uid := svc.UID{Name: "multi-pid-service", Namespace: "default", Instance: "instance-1"}
		service := svc.Attrs{Features: export.FeatureAll, UID: uid, HostName: "test-host"}

		// Add first PID
		event1 := exec.ProcessEvent{
			Type: exec.ProcessEventCreated,
			File: exec.New(exec.Init{Pid: 1111, Service: service}),
		}
		reporter.onProcessEvent(&event1)

		// Add second PID for same service
		event2 := exec.ProcessEvent{
			Type: exec.ProcessEventCreated,
			File: exec.New(exec.Init{Pid: 2222, Service: service}),
		}
		reporter.onProcessEvent(&event2)

		// Service should only be created once initially, then updated once for the same UID
		assert.Len(t, mockEventsStore.createCalls, 2) // One for each PID event
		assert.Len(t, mockEventsStore.deleteCalls, 1) // One delete when second event updates existing service
	})

	t.Run("concurrent service updates", func(t *testing.T) {
		mockEventsStore := newMockEventMetrics()

		reporter := &MetricsReporter{
			cfg:                &otelcfg.MetricsConfig{},
			log:                slog.Default(),
			jointMetricsCfg:    &perapp.GlobalMetricsConfig{},
			targetMetrics:      make(map[svc.UID]*TargetMetrics),
			pidTracker:         NewPidServiceTracker(),
			createEventMetrics: mockEventsStore.createEventMetrics,
			deleteEventMetrics: mockEventsStore.deleteEventMetrics,
		}

		uid := svc.UID{Name: "concurrent-service", Namespace: "default", Instance: "instance-1"}

		// Simulate rapid updates to same service with different metadata
		for i := range 5 {
			service := svc.Attrs{
				Features: export.FeatureAll,
				UID:      uid,
				HostName: fmt.Sprintf("host-%d", i),
			}

			event := exec.ProcessEvent{
				Type: exec.ProcessEventCreated,
				File: exec.New(exec.Init{Pid: app.PID(1000 + i), Service: service}),
			}
			reporter.onProcessEvent(&event)
		}

		hostKey := attribute.Key(attr.HostName)
		// Should end up with latest service attributes
		finalService := reporter.targetMetrics[uid]
		hostName, ok := finalService.resourceAttributes.Value(hostKey)
		assert.True(t, ok)
		assert.Equal(t, "host-4", hostName.AsString())

		// Should have created 5 times and deleted 4 times (each update after first deletes previous)
		assert.Len(t, mockEventsStore.createCalls, 5)
		assert.Len(t, mockEventsStore.deleteCalls, 4)
	})

	t.Run("PID moved to a shared service terminates before the other PIDs", func(t *testing.T) {
		mockEventsStore := newMockEventMetrics()

		reporter := &MetricsReporter{
			cfg:                &otelcfg.MetricsConfig{},
			log:                slog.Default(),
			jointMetricsCfg:    &perapp.GlobalMetricsConfig{},
			targetMetrics:      make(map[svc.UID]*TargetMetrics),
			pidTracker:         NewPidServiceTracker(),
			createEventMetrics: mockEventsStore.createEventMetrics,
			deleteEventMetrics: mockEventsStore.deleteEventMetrics,
		}

		oldService := svc.Attrs{
			Features: export.FeatureAll,
			UID:      svc.UID{Name: "old-service", Namespace: "default", Instance: "instance-1"},
			HostName: "test-host",
		}
		sharedService := svc.Attrs{
			Features: export.FeatureAll,
			UID:      svc.UID{Name: "shared-service", Namespace: "default", Instance: "instance-1"},
			HostName: "test-host",
		}

		created := func(pid app.PID, service svc.Attrs) *exec.ProcessEvent {
			return &exec.ProcessEvent{Type: exec.ProcessEventCreated, File: exec.New(exec.Init{Pid: pid, Service: service})}
		}
		terminated := func(pid app.PID, service svc.Attrs) *exec.ProcessEvent {
			return &exec.ProcessEvent{Type: exec.ProcessEventTerminated, File: exec.New(exec.Init{Pid: pid, Service: service})}
		}

		reporter.onProcessEvent(created(2222, sharedService))
		reporter.onProcessEvent(created(1111, oldService))
		reporter.onProcessEvent(created(1111, sharedService))

		assert.Len(t, mockEventsStore.deleteCalls, 2) // old-service, then shared-service before recreating it

		reporter.onProcessEvent(terminated(1111, sharedService))

		assert.Len(t, mockEventsStore.deleteCalls, 2, "target metrics must stay while PID 2222 runs")
		assert.Contains(t, reporter.targetMetrics, sharedService.UID)

		reporter.onProcessEvent(terminated(2222, sharedService))

		assert.Len(t, mockEventsStore.deleteCalls, 3)
		assert.Empty(t, reporter.targetMetrics)
	})
}

func attrsToTargetMetrics(mr *MetricsReporter, attrs *svc.Attrs) *TargetMetrics {
	targetMetrics := &TargetMetrics{}

	targetMetrics.resourceAttributes = attribute.NewSet(mr.resourceAttrsForService(attrs)...)

	targetMetrics.tracesResourceAttributes = *attribute.EmptySet()

	return targetMetrics
}

func resourcesMatch(t *testing.T, one *TargetMetrics, two *TargetMetrics) {
	assert.Equal(t, one.resourceAttributes.Len(), two.resourceAttributes.Len())

	for i := 0; i < one.resourceAttributes.Len(); i++ {
		a, ok := one.resourceAttributes.Get(i)
		assert.True(t, ok)

		other, ok := two.resourceAttributes.Value(a.Key)
		assert.True(t, ok)
		assert.Equal(t, a.Value.AsString(), other.AsString())
	}
}

// The OTel counterpart of the Prometheus case: a call whose response was never observed
// publishes the size of the request it sent, and neither a duration nor a response size,
// which it does not know.
func TestAppMetrics_UnmeasuredSpanPublishesRequestSizeOnly(t *testing.T) {
	ctx := t.Context()

	otlp, err := collector.Start(ctx)
	require.NoError(t, err)

	metrics := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(20))
	processEvents := msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(20))
	feats := export.FeatureApplicationRED | export.FeatureApplicationSizes
	go makeMetricsReporter(ctx, t,
		[]instrumentations.Instrumentation{instrumentations.InstrumentationALL},
		feats, otlp, metrics, processEvents).reportMetrics(ctx)

	unmeasured := request.Span{
		Service:             svc.Attrs{Features: feats, UID: svc.UID{Instance: "foo"}},
		Type:                request.EventTypeHTTPClient,
		Method:              "GET",
		Route:               "/unmeasured",
		RequestStart:        100,
		End:                 6 * time.Second.Nanoseconds(),
		ContentLength:       512,
		ResponseObservation: request.ResponseReceived,
	}
	request.SetIgnoreDurations(&unmeasured)

	metrics.Send([]request.Span{unmeasured})

	// One record is expected. Drain briefly afterwards so an instrument that should
	// have stayed out has a chance to show up and fail the assertion.
	published := map[string]struct{}{}
	for _, r := range readNChan(t, otlp.Records(), 1, timeout) {
		published[r.Name] = struct{}{}
	}
	drain := time.After(500 * time.Millisecond)
	for draining := true; draining; {
		select {
		case r := <-otlp.Records():
			published[r.Name] = struct{}{}
		case <-drain:
			draining = false
		}
	}

	assert.Contains(t, published, "http.client.request.body.size",
		"the size of the request that was sent is known and must be reported")
	assert.NotContains(t, published, "http.client.request.duration",
		"a duration that runs past the request it describes was published")
	assert.NotContains(t, published, "http.client.response.body.size",
		"a response nobody saw was reported as having a size")
}

func BenchmarkOnSpanHTTP(b *testing.B) {
	const features = export.FeatureApplicationRED | export.FeatureApplicationSizes
	mcfg := &otelcfg.MetricsConfig{
		Interval:          time.Minute,
		TTL:               time.Minute,
		ReportersCacheLen: 10,
		Instrumentations:  []instrumentations.Instrumentation{instrumentations.InstrumentationHTTP},
		MetricsExport: testOTLPMetricsExport(func(context.Context, pmetric.Metrics) error {
			return nil
		}),
	}
	reporter, err := newMetricsReporter(
		b.Context(),
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: mcfg}},
		mcfg,
		&perapp.GlobalMetricsConfig{Features: features},
		&attributes.SelectorConfig{},
		request.UnresolvedNames{},
		msg.NewQueue[[]request.Span](msg.ChannelBufferLen(10)),
		msg.NewQueue[exec.ProcessEvent](msg.ChannelBufferLen(10)),
	)
	require.NoError(b, err)
	b.Cleanup(reporter.close)

	spans := []request.Span{{
		Service: svc.Attrs{Features: features, UID: svc.UID{Instance: "foo"}},
		Type:    request.EventTypeHTTP, Method: "GET", Path: "/users", Status: 200,
		RequestStart: 100, Start: 150, End: 200,
		Host: "10.0.0.1", HostName: "service-name", HostPort: 8080,
	}}
	for b.Loop() {
		reporter.onSpan(spans)
	}
}
