// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dstlimit

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/prom"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func attrs(namespace, src, dst string) *pipe.CommonAttrs {
	return &pipe.CommonAttrs{
		SrcName:  src,
		DstName:  dst,
		Metadata: map[attr.Name]string{attr.K8sSrcNamespace: namespace},
	}
}

func dstName(l *limiter, namespace, src, dst string, now time.Time) string {
	a := attrs(namespace, src, dst)
	l.apply(a, now)
	return a.DstName
}

func TestLimiter(t *testing.T) {
	now := time.Now()
	l := newLimiter(2, time.Minute, now)

	assert.Equal(t, "db", dstName(l, "shop", "cart", "db", now))
	assert.Equal(t, "cache", dstName(l, "shop", "cart", "cache", now))
	assert.Equal(t, OtherName, dstName(l, "shop", "cart", "api.example.com", now))
	// names seen before the limit was reached keep their value
	assert.Equal(t, "db", dstName(l, "shop", "cart", "db", now))

	// each source has its own limit, and the namespace is part of the source
	assert.Equal(t, "api.example.com", dstName(l, "shop", "checkout", "api.example.com", now))
	assert.Equal(t, "api.example.com", dstName(l, "test", "cart", "api.example.com", now))

	// an empty name is not counted
	assert.Empty(t, dstName(l, "shop", "checkout", "", now))
	assert.Equal(t, "db", dstName(l, "shop", "checkout", "db", now))
	assert.Equal(t, OtherName, dstName(l, "shop", "checkout", "cache", now))
}

func TestLimiterExpiry(t *testing.T) {
	start := time.Now()
	l := newLimiter(1, time.Minute, start)

	assert.Equal(t, "db", dstName(l, "shop", "cart", "db", start))
	assert.Equal(t, OtherName, dstName(l, "shop", "cart", "cache", start))

	// before the TTL, nothing expires
	l.expire(start.Add(30 * time.Second))
	assert.Equal(t, OtherName, dstName(l, "shop", "cart", "cache", start.Add(30*time.Second)))

	// a name not seen for the TTL frees its slot, and sources without names are dropped
	l.expire(start.Add(time.Minute))
	assert.Empty(t, l.sources)
	assert.Equal(t, "cache", dstName(l, "shop", "cart", "cache", start.Add(time.Minute)))
}

func TestLimiterWithoutTTL(t *testing.T) {
	start := time.Now()
	l := newLimiter(1, 0, start)

	assert.Equal(t, "db", dstName(l, "shop", "cart", "db", start))
	l.expire(start.Add(24 * time.Hour))
	assert.Equal(t, OtherName, dstName(l, "shop", "cart", "cache", start.Add(24*time.Hour)))
}

func TestSeriesTTL(t *testing.T) {
	otelEnabled := func(ttl time.Duration) *otelcfg.MetricsConfig {
		return &otelcfg.MetricsConfig{CommonEndpoint: "http://collector:4318", TTL: ttl}
	}
	promEnabled := func(ttl time.Duration) *prom.PrometheusConfig {
		return &prom.PrometheusConfig{Port: 9090, TTL: ttl}
	}

	tests := []struct {
		name string
		otel *otelcfg.MetricsConfig
		prom *prom.PrometheusConfig
		want time.Duration
	}{
		{"only OTLP counts", otelEnabled(time.Minute), &prom.PrometheusConfig{TTL: time.Hour}, time.Minute},
		{"only Prometheus counts", &otelcfg.MetricsConfig{TTL: time.Hour}, promEnabled(time.Minute), time.Minute},
		{"both keep the longer", otelEnabled(time.Minute), promEnabled(time.Hour), time.Hour},
		{"never expiring wins", otelEnabled(0), promEnabled(time.Hour), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, SeriesTTL(tt.otel, tt.prom))
		})
	}
}

func TestLimiterProvider(t *testing.T) {
	input := msg.NewQueue[[]*pipe.CommonAttrs](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]*pipe.CommonAttrs](msg.ChannelBufferLen(10))
	identity := func(a *pipe.CommonAttrs) *pipe.CommonAttrs { return a }

	run, err := LimiterProvider(1, time.Minute, identity, input, output)(t.Context())
	require.NoError(t, err)
	out := output.Subscribe()
	go run(t.Context())

	input.Send([]*pipe.CommonAttrs{attrs("shop", "cart", "db"), attrs("shop", "cart", "cache")})
	limited := testutil.ReadChannel(t, out, time.Second)
	require.Len(t, limited, 2)
	assert.Equal(t, "db", limited[0].DstName)
	assert.Equal(t, OtherName, limited[1].DstName)
}
