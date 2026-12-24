// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package request

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/export/instrumentations"
)

func TestEventTypeInstrumentation(t *testing.T) {
	tests := map[instrumentations.Instrumentation][]EventType{
		instrumentations.InstrumentationISO8583:   {EventTypeISO8583Client, EventTypeISO8583Server},
		instrumentations.InstrumentationHTTP:      {EventTypeHTTP, EventTypeHTTPClient},
		instrumentations.InstrumentationGRPC:      {EventTypeGRPC, EventTypeGRPCClient},
		instrumentations.InstrumentationSQL:       {EventTypeSQLClient, EventTypeSQLServer},
		instrumentations.InstrumentationRedis:     {EventTypeRedisClient, EventTypeRedisServer, EventTypeRedisPubSub},
		instrumentations.InstrumentationKafka:     {EventTypeKafkaClient, EventTypeKafkaServer},
		instrumentations.InstrumentationMQTT:      {EventTypeMQTTClient, EventTypeMQTTServer},
		instrumentations.InstrumentationNATS:      {EventTypeNATSClient, EventTypeNATSServer},
		instrumentations.InstrumentationAMQP:      {EventTypeAMQPClient},
		instrumentations.InstrumentationGPU:       {EventTypeGPUCudaKernelLaunch, EventTypeGPUCudaGraphLaunch, EventTypeGPUCudaMalloc, EventTypeGPUCudaMemcpy},
		instrumentations.InstrumentationMongo:     {EventTypeMongoClient},
		instrumentations.InstrumentationDNS:       {EventTypeDNS},
		instrumentations.InstrumentationCouchbase: {EventTypeCouchbaseClient},
		instrumentations.InstrumentationMemcached: {EventTypeMemcachedClient, EventTypeMemcachedServer},
		instrumentations.InstrumentationSunRPC:    {EventTypeSunRPCClient, EventTypeSunRPCServer},
		instrumentations.InstrumentationAerospike: {EventTypeAerospikeClient, EventTypeAerospikeServer},
	}

	for want, eventTypes := range tests {
		for _, eventType := range eventTypes {
			got, ok := eventType.Instrumentation()
			assert.True(t, ok, eventType)
			assert.Equal(t, want, got, eventType)
		}
	}

	for _, eventType := range []EventType{
		EventTypeProcessAlive,
		EventTypeManualSpan,
		EventTypeFailedConnect,
		EventType(255),
	} {
		_, ok := eventType.Instrumentation()
		assert.False(t, ok, eventType)
	}
}

func TestISO8583MetricSelection(t *testing.T) {
	iso := instrumentations.NewInstrumentationSelection([]instrumentations.Instrumentation{instrumentations.InstrumentationISO8583})
	http := instrumentations.NewInstrumentationSelection([]instrumentations.Instrumentation{instrumentations.InstrumentationHTTP})
	for _, event := range []EventType{EventTypeISO8583Client, EventTypeISO8583Server} {
		span := &Span{Type: event}
		assert.False(t, IgnoreMetricsFor(span, iso))
		assert.True(t, IgnoreMetricsFor(span, http))
		SetIgnoreMetrics(span)
		assert.True(t, IgnoreMetricsFor(span, iso))
	}
	assert.False(t, IgnoreMetricsFor(&Span{Type: EventTypeHTTP}, iso))
}

func TestIgnoreAppRED(t *testing.T) {
	exporting := svc.Attrs{}
	exporting.SetExportsOTelMetrics()

	assert.True(t, IgnoreAppRED(&Span{Service: exporting, Type: EventTypeHTTP}))
	assert.False(t, IgnoreAppRED(&Span{Service: exporting, Type: EventTypeDNS}))
	assert.True(t, IgnoreAppRED(&Span{Service: exporting, Type: EventTypeManualSpan}))

	assert.False(t, IgnoreAppRED(&Span{Service: svc.Attrs{}, Type: EventTypeHTTP}))
	assert.False(t, IgnoreAppRED(&Span{Service: svc.Attrs{}, Type: EventTypeManualSpan}))
}
