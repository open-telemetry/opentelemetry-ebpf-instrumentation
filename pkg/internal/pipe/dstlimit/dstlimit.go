// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package dstlimit bounds the number of distinct dst.name values reported for each source.
package dstlimit // import "go.opentelemetry.io/obi/pkg/internal/pipe/dstlimit"

import (
	"context"
	"log/slog"
	"time"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/export/prom"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/pipe/swarm/swarms"
)

// OtherName replaces the destination names of a source above the limit.
const OtherName = "~other"

func dlog() *slog.Logger {
	return slog.With("component", "dstlimit.Limiter")
}

// SeriesTTL returns how long the enabled metrics exporters keep a series that stops updating.
// Zero means they never expire one, so it wins over any duration.
func SeriesTTL(otelMetrics *otelcfg.MetricsConfig, promMetrics *prom.PrometheusConfig) time.Duration {
	otelEnabled, promEnabled := otelMetrics.EndpointEnabled(), promMetrics.EndpointEnabled()
	switch {
	case otelEnabled && !promEnabled:
		return otelMetrics.TTL
	case promEnabled && !otelEnabled:
		return promMetrics.TTL
	case otelMetrics.TTL == 0 || promMetrics.TTL == 0:
		return 0
	}
	return max(otelMetrics.TTL, promMetrics.TTL)
}

// LimiterProvider keeps up to limit destination names per source and reports the rest as OtherName.
// A name stops counting when it is not seen for ttl, which should match SeriesTTL.
func LimiterProvider[T any](limit int, ttl time.Duration, attrs func(T) *pipe.CommonAttrs,
	input, output *msg.Queue[[]T],
) swarm.InstanceFunc {
	return func(_ context.Context) (swarm.RunFunc, error) {
		if limit <= 0 {
			return swarm.Bypass(input, output)
		}
		l := newLimiter(limit, ttl, time.Now())
		in := input.Subscribe(msg.SubscriberName("dstlimit.Limiter"))
		return func(ctx context.Context) {
			defer output.Close()
			swarms.ForEachInput(ctx, in, dlog().Debug, func(items []T) {
				now := time.Now()
				l.expire(now)
				for _, item := range items {
					l.apply(attrs(item), now)
				}
				output.Send(items)
			})
		}, nil
	}
}

type source struct {
	namespace string
	name      string
}

type limiter struct {
	limit      int
	ttl        time.Duration
	lastExpiry time.Time
	// last time each destination name was seen, per source
	sources map[source]map[string]time.Time
}

func newLimiter(limit int, ttl time.Duration, now time.Time) *limiter {
	return &limiter{
		limit:      limit,
		ttl:        ttl,
		lastExpiry: now,
		sources:    map[source]map[string]time.Time{},
	}
}

func (l *limiter) apply(a *pipe.CommonAttrs, now time.Time) {
	if a.DstName == "" {
		return
	}

	src := source{namespace: a.Metadata[attr.K8sSrcNamespace], name: a.SrcName}
	names, ok := l.sources[src]
	if !ok {
		names = map[string]time.Time{}
		l.sources[src] = names
	}

	if _, seen := names[a.DstName]; seen || len(names) < l.limit {
		names[a.DstName] = now
		return
	}
	a.DstName = OtherName
}

func (l *limiter) expire(now time.Time) {
	// a zero TTL means that metrics never expire, so neither do the names
	if l.ttl <= 0 || now.Sub(l.lastExpiry) < l.ttl {
		return
	}
	l.lastExpiry = now

	for src, names := range l.sources {
		for name, seen := range names {
			if now.Sub(seen) >= l.ttl {
				delete(names, name)
			}
		}
		if len(names) == 0 {
			delete(l.sources, src)
		}
	}
}
