// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package dstlimit bounds the number of distinct dst.name values that a metrics exporter reports for each source.
package dstlimit // import "go.opentelemetry.io/obi/pkg/internal/pipe/dstlimit"

import (
	"time"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

// OtherName replaces the destination names of a source above the limit.
const OtherName = "~other"

// Limiter keeps up to limit destination names per source and reports the rest as OtherName.
// An exporter must run it from the goroutine that updates its series, with the clock and TTL of
// its expirers, so that a name is only released after the exporter has removed its series.
type Limiter[R any] struct {
	limit      int
	ttl        time.Duration
	attrs      func(*R) *pipe.CommonAttrs
	clock      func() time.Time
	lastExpiry time.Time
	// last time the exporter reported each destination name, per source
	sources map[source]map[string]time.Time
}

type source struct {
	namespace string
	name      string
}

// New returns nil, which exports every record unchanged, when limit is not positive.
func New[R any](limit int, ttl time.Duration, attrs func(*R) *pipe.CommonAttrs, clock func() time.Time) *Limiter[R] {
	if limit <= 0 {
		return nil
	}
	return &Limiter[R]{
		limit:      limit,
		ttl:        ttl,
		attrs:      attrs,
		clock:      clock,
		lastExpiry: clock(),
		sources:    map[source]map[string]time.Time{},
	}
}

// Export passes every record of the batch to export. A record whose source is above the limit
// is passed as a copy reporting OtherName, because the batch is shared with other exporters.
func (l *Limiter[R]) Export(batch []*R, export func(*R)) {
	if l == nil {
		for _, record := range batch {
			export(record)
		}
		return
	}

	now := l.clock()
	l.expire(now)
	for _, record := range batch {
		export(l.apply(record, now))
	}

	// read after the exporter updated the series, so that a name never expires before them
	exported := l.clock()
	for _, record := range batch {
		l.reported(l.attrs(record), exported)
	}
}

func (l *Limiter[R]) apply(record *R, now time.Time) *R {
	a := l.attrs(record)
	if a.DstName == "" {
		return record
	}

	src := sourceOf(a)
	names, ok := l.sources[src]
	if !ok {
		names = map[string]time.Time{}
		l.sources[src] = names
	}

	if _, seen := names[a.DstName]; seen || len(names) < l.limit {
		names[a.DstName] = now
		return record
	}

	limited := *record
	l.attrs(&limited).DstName = OtherName
	return &limited
}

func (l *Limiter[R]) reported(a *pipe.CommonAttrs, at time.Time) {
	names := l.sources[sourceOf(a)]
	if _, ok := names[a.DstName]; ok {
		names[a.DstName] = at
	}
}

func (l *Limiter[R]) expire(now time.Time) {
	// a zero TTL means that metrics never expire, so neither do the names
	if l.ttl <= 0 || now.Sub(l.lastExpiry) < l.ttl {
		return
	}
	l.lastExpiry = now

	for src, names := range l.sources {
		for name, reported := range names {
			// an OTLP expirer sweeps at most once per TTL, so it removes a series within twice the TTL
			if now.Sub(reported) >= 2*l.ttl {
				delete(names, name)
			}
		}
		if len(names) == 0 {
			delete(l.sources, src)
		}
	}
}

func sourceOf(a *pipe.CommonAttrs) source {
	return source{namespace: a.Metadata[attr.K8sSrcNamespace], name: a.SrcName}
}
