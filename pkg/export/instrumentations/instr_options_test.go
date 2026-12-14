// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package instrumentations

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestInstrumentationSelection(t *testing.T) {
	is := NewInstrumentationSelection([]Instrumentation{InstrumentationHTTP, InstrumentationSQL, InstrumentationRedis, InstrumentationMemcached})
	assert.True(t, is.Enabled(InstrumentationHTTP))
	assert.False(t, is.Enabled(InstrumentationGRPC))
	assert.False(t, is.Enabled(InstrumentationALL))
	assert.False(t, is.Enabled(Instrumentation("unknown")))
	assert.True(t, is.HTTPEnabled())
	assert.True(t, is.SQLEnabled())
	assert.True(t, is.DBEnabled())
	assert.True(t, is.RedisEnabled())
	assert.True(t, is.MemcachedEnabled())
	assert.False(t, is.GRPCEnabled())
	assert.False(t, is.KafkaEnabled())
	assert.False(t, is.MQTTEnabled())
	assert.False(t, is.NATSEnabled())
	assert.False(t, is.AMQPEnabled())
	assert.False(t, is.MQEnabled())

	is = NewInstrumentationSelection([]Instrumentation{InstrumentationGRPC, InstrumentationKafka})
	assert.False(t, is.HTTPEnabled())
	assert.False(t, is.SQLEnabled())
	assert.False(t, is.DBEnabled())
	assert.False(t, is.RedisEnabled())
	assert.True(t, is.GRPCEnabled())
	assert.True(t, is.KafkaEnabled())
	assert.False(t, is.MQTTEnabled())
	assert.False(t, is.NATSEnabled())
	assert.False(t, is.AMQPEnabled())
	assert.True(t, is.MQEnabled())

	// MQTT only - MQEnabled should be true
	is = NewInstrumentationSelection([]Instrumentation{InstrumentationMQTT})
	assert.False(t, is.KafkaEnabled())
	assert.True(t, is.MQTTEnabled())
	assert.False(t, is.NATSEnabled())
	assert.False(t, is.AMQPEnabled())
	assert.True(t, is.MQEnabled())

	is = NewInstrumentationSelection([]Instrumentation{InstrumentationAMQP})
	assert.False(t, is.KafkaEnabled())
	assert.False(t, is.MQTTEnabled())
	assert.False(t, is.NATSEnabled())
	assert.True(t, is.AMQPEnabled())
	assert.True(t, is.MQEnabled())

	is = NewInstrumentationSelection([]Instrumentation{InstrumentationNATS})
	assert.False(t, is.KafkaEnabled())
	assert.False(t, is.MQTTEnabled())
	assert.True(t, is.NATSEnabled())
	assert.False(t, is.AMQPEnabled())
	assert.True(t, is.MQEnabled())
	assert.False(t, is.GenAIEnabled())

	is = NewInstrumentationSelection([]Instrumentation{InstrumentationSunRPC})
	assert.False(t, is.KafkaEnabled())
	assert.False(t, is.MQTTEnabled())
	assert.False(t, is.NATSEnabled())
	assert.False(t, is.AMQPEnabled())
	assert.False(t, is.MQEnabled())
	assert.True(t, is.SunRPCEnabled())
	assert.False(t, is.ISO8583Enabled())

	is = NewInstrumentationSelection([]Instrumentation{InstrumentationISO8583})
	assert.True(t, is.ISO8583Enabled())
	assert.False(t, is.SunRPCEnabled())
}

func TestInstrumentationSelection_All(t *testing.T) {
	is := NewInstrumentationSelection([]Instrumentation{InstrumentationALL})
	assert.True(t, is.Enabled(InstrumentationALL))
	assert.True(t, is.Enabled(InstrumentationAerospike))
	assert.True(t, is.HTTPEnabled())
	assert.True(t, is.SQLEnabled())
	assert.True(t, is.DBEnabled())
	assert.True(t, is.RedisEnabled())
	assert.True(t, is.MemcachedEnabled())
	assert.True(t, is.GRPCEnabled())
	assert.True(t, is.KafkaEnabled())
	assert.True(t, is.MQTTEnabled())
	assert.True(t, is.NATSEnabled())
	assert.True(t, is.AMQPEnabled())
	assert.True(t, is.MQEnabled())
	assert.True(t, is.SunRPCEnabled())
	assert.True(t, is.DNSEnabled())
	assert.True(t, is.GenAIEnabled())
	assert.True(t, is.ISO8583Enabled())
}

func TestMetricInstrumentationSelection(t *testing.T) {
	metrics := NewMetricInstrumentationSelection([]Instrumentation{InstrumentationALL})
	assert.True(t, metrics.HTTPEnabled())
	assert.False(t, metrics.ISO8583Enabled())

	metrics = NewMetricInstrumentationSelection([]Instrumentation{InstrumentationALL, InstrumentationISO8583})
	assert.True(t, metrics.HTTPEnabled())
	assert.True(t, metrics.ISO8583Enabled())
}

func TestInstrumentationSelection_None(t *testing.T) {
	is := NewInstrumentationSelection(nil)
	assert.False(t, is.HTTPEnabled())
	assert.False(t, is.SQLEnabled())
	assert.False(t, is.DBEnabled())
	assert.False(t, is.RedisEnabled())
	assert.False(t, is.MemcachedEnabled())
	assert.False(t, is.GRPCEnabled())
	assert.False(t, is.KafkaEnabled())
	assert.False(t, is.MQTTEnabled())
	assert.False(t, is.NATSEnabled())
	assert.False(t, is.AMQPEnabled())
	assert.False(t, is.MQEnabled())
	assert.False(t, is.SunRPCEnabled())
	assert.False(t, is.ISO8583Enabled())
}
