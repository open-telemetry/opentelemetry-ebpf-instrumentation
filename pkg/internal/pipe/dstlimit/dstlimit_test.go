// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dstlimit

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

func identity(a *pipe.CommonAttrs) *pipe.CommonAttrs { return a }

func flow(namespace, src, dst string) *pipe.CommonAttrs {
	return &pipe.CommonAttrs{
		SrcName:  src,
		DstName:  dst,
		Metadata: map[attr.Name]string{attr.K8sSrcNamespace: namespace},
	}
}

// exportedNames returns the destination names that the limiter passes to the exporter.
func exportedNames(l *Limiter[pipe.CommonAttrs], batch ...*pipe.CommonAttrs) []string {
	var names []string
	l.Export(batch, func(a *pipe.CommonAttrs) bool {
		names = append(names, a.DstName)
		return true
	})
	return names
}

func TestLimiter(t *testing.T) {
	clock := &fakeClock{now: time.Now()}
	l := New(2, time.Minute, identity, clock.Now)

	assert.Equal(t,
		[]string{"db", "cache", OtherName, "db"},
		exportedNames(l,
			flow("shop", "cart", "db"),
			flow("shop", "cart", "cache"),
			flow("shop", "cart", "api.example.com"),
			// names seen before the limit was reached keep their value
			flow("shop", "cart", "db"),
		))

	// each source has its own limit, and the namespace is part of the source
	assert.Equal(t,
		[]string{"api.example.com", "api.example.com"},
		exportedNames(l, flow("shop", "checkout", "api.example.com"), flow("test", "cart", "api.example.com")))

	// an empty name is not counted
	assert.Equal(t,
		[]string{"", "db", OtherName},
		exportedNames(l, flow("shop", "checkout", ""), flow("shop", "checkout", "db"), flow("shop", "checkout", "cache")))
}

func TestLimiterCopiesLimitedRecords(t *testing.T) {
	clock := &fakeClock{now: time.Now()}
	l := New(1, time.Minute, identity, clock.Now)

	// other exporters read the same batch, so the limiter must not modify it
	batch := []*pipe.CommonAttrs{flow("shop", "cart", "db"), flow("shop", "cart", "cache")}
	var exported []*pipe.CommonAttrs
	l.Export(batch, func(a *pipe.CommonAttrs) bool {
		exported = append(exported, a)
		return true
	})

	assert.Same(t, batch[0], exported[0])
	assert.NotSame(t, batch[1], exported[1])
	assert.Equal(t, "cache", batch[1].DstName)
	assert.Equal(t, OtherName, exported[1].DstName)
	assert.Equal(t, "cart", exported[1].SrcName)
}

func TestLimiterExpiry(t *testing.T) {
	start := time.Now()
	clock := &fakeClock{now: start}
	l := New(1, time.Minute, identity, clock.Now)
	at := func(d time.Duration) { clock.now = start.Add(d) }

	// the exporter takes 10 s to report db, and the name counts from then
	l.Export([]*pipe.CommonAttrs{flow("shop", "cart", "db")}, func(*pipe.CommonAttrs) bool {
		at(10 * time.Second)
		return true
	})

	// the exporter can still keep the series of db up to twice the TTL after reporting it
	for _, d := range []time.Duration{time.Minute, 2 * time.Minute} {
		at(d)
		assert.Equal(t, []string{OtherName}, exportedNames(l, flow("shop", "cart", "cache")), d)
	}

	// expiry runs once per TTL, and sources without names are dropped
	at(3 * time.Minute)
	assert.Equal(t, []string{"cache"}, exportedNames(l, flow("shop", "cart", "cache")))
	assert.Len(t, l.sources, 1)
	assert.NotContains(t, l.sources[source{namespace: "shop", name: "cart"}], "db")
}

func TestLimiterCountsReportedNames(t *testing.T) {
	start := time.Now()
	clock := &fakeClock{now: start}
	l := New(1, time.Minute, identity, clock.Now)

	// the exporter reports the destination name of the flows towards db only
	export := func(a *pipe.CommonAttrs) bool { return a.DstName == "db" }
	exported := func(batch ...*pipe.CommonAttrs) []string {
		var names []string
		l.Export(batch, func(a *pipe.CommonAttrs) bool {
			names = append(names, a.DstName)
			return export(a)
		})
		return names
	}

	// unreported names take no slot
	assert.Equal(t, []string{"cache", "cache", "db", OtherName},
		exported(flow("shop", "cart", "cache"), flow("shop", "cart", "cache"), flow("shop", "cart", "db"), flow("shop", "cart", "cache")))

	// unreported records of a counted name do not keep its slot
	export = func(*pipe.CommonAttrs) bool { return false }
	for _, d := range []time.Duration{time.Minute, 2 * time.Minute} {
		clock.now = start.Add(d)
		assert.Equal(t, []string{"db"}, exported(flow("shop", "cart", "db")), d)
	}
	assert.Empty(t, l.sources)
}

func TestLimiterWithoutTTL(t *testing.T) {
	start := time.Now()
	clock := &fakeClock{now: start}
	l := New(1, 0, identity, clock.Now)

	assert.Equal(t, []string{"db"}, exportedNames(l, flow("shop", "cart", "db")))
	clock.now = start.Add(24 * time.Hour)
	assert.Equal(t, []string{OtherName}, exportedNames(l, flow("shop", "cart", "cache")))
}

func TestLimiterDisabled(t *testing.T) {
	l := New(0, time.Minute, identity, time.Now)
	assert.Nil(t, l)

	batch := []*pipe.CommonAttrs{flow("shop", "cart", "db"), flow("shop", "cart", "cache")}
	var exported []*pipe.CommonAttrs
	l.Export(batch, func(a *pipe.CommonAttrs) bool {
		exported = append(exported, a)
		return true
	})
	assert.Equal(t, batch, exported)
}
