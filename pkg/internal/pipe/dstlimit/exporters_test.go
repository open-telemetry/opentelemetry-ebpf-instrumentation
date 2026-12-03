// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dstlimit_test

import (
	"context"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/otel"
	"go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"
	"go.opentelemetry.io/obi/pkg/export/prom"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/pipe/dstlimit"
)

const (
	limit = 2
	ttl   = time.Minute
)

// record updates one of two metrics, like the stat records of an exporter
type record struct {
	attrs pipe.CommonAttrs
	rtt   bool
}

func recordAttrs(r *record) *pipe.CommonAttrs { return &r.attrs }

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

// otlpMetric is one metric of the OTLP exporter: its expirer and the series the SDK keeps.
type otlpMetric struct {
	expirer *otel.Expirer[*record, *otlpMetric, int64]
	live    map[attribute.Distinct]attribute.Set
}

func newOTLPMetric(clock *fakeClock) *otlpMetric {
	m := &otlpMetric{live: map[attribute.Distinct]attribute.Set{}}
	fields := []attributes.Field[*record, attribute.KeyValue]{
		{Get: func(r *record) attribute.KeyValue { return attribute.String("src.name", r.attrs.SrcName) }},
		{Get: func(r *record) attribute.KeyValue { return attribute.String("dst.name", r.attrs.DstName) }},
	}
	m.expirer = otel.NewExpirer[*record, *otlpMetric, int64](context.Background(), m, fields, clock.Now, ttl)
	return m
}

func (m *otlpMetric) Remove(_ context.Context, opts ...metric.RemoveOption) {
	removed := metric.NewRemoveConfig(opts).Attributes()
	delete(m.live, removed.Equivalent())
}

func (m *otlpMetric) report(r *record) bool {
	_, set := m.expirer.ForRecord(r)
	m.live[set.Equivalent()] = set
	return true
}

// limitedNames returns, per source, the destination names that count towards the limit.
func (m *otlpMetric) limitedNames() map[string][]string {
	names := map[string][]string{}
	for _, set := range m.live {
		src, _ := set.Value("src.name")
		dst, _ := set.Value("dst.name")
		if dst.AsString() != dstlimit.OtherName {
			names[src.AsString()] = append(names[src.AsString()], dst.AsString())
		}
	}
	return names
}

// promMetric is one metric of the Prometheus exporter.
type promMetric struct {
	expirer *prom.Expirer[prometheus.Counter]
}

func newPromMetric(clock *fakeClock) *promMetric {
	vec := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "bytes"}, []string{"src_name", "dst_name"})
	return &promMetric{expirer: prom.NewExpirer[prometheus.Counter](vec.MetricVec, clock.Now, ttl)}
}

func (m *promMetric) report(r *record) bool {
	m.expirer.WithLabelValues(r.attrs.SrcName, r.attrs.DstName).Metric.Inc()
	return true
}

// scrape returns, per source, the scraped destination names that count towards the limit.
func (m *promMetric) scrape(t *testing.T) map[string][]string {
	metrics := make(chan prometheus.Metric)
	go func() {
		m.expirer.Collect(metrics)
		close(metrics)
	}()

	names := map[string][]string{}
	for scraped := range metrics {
		var out dto.Metric
		require.NoError(t, scraped.Write(&out))
		labels := map[string]string{}
		for _, label := range out.GetLabel() {
			labels[label.GetName()] = label.GetValue()
		}
		if labels["dst_name"] != dstlimit.OtherName {
			names[labels["src_name"]] = append(names[labels["src_name"]], labels["dst_name"])
		}
	}
	return names
}

func assertWithinLimit(t *testing.T, step int, names map[string][]string) {
	for src, dsts := range names {
		require.LessOrEqualf(t, len(dsts), limit, "step %d: source %s reports %v", step, src, dsts)
	}
}

// The limiter runs in each exporter with the exporter's clock, so the exporters never report
// more names than the limit, however late the records reach them and however idle a metric is.
func TestExportersStayWithinLimit(t *testing.T) {
	clock := &fakeClock{now: time.Now()}
	rnd := rand.New(rand.NewPCG(1, 2))
	sources := []string{"cart", "checkout"}
	destinations := []string{"db", "cache", "api", "auth", "queue"}

	otlpLimiter := dstlimit.New(limit, ttl, recordAttrs, clock.Now)
	otlpRtt, otlpIo := newOTLPMetric(clock), newOTLPMetric(clock)
	promLimiter := dstlimit.New(limit, ttl, recordAttrs, clock.Now)
	promRtt, promIo := newPromMetric(clock), newPromMetric(clock)

	// time passes while the exporters update their series
	elapse := func(upTo time.Duration) { clock.now = clock.now.Add(time.Duration(rnd.Int64N(int64(upTo)))) }

	for step := range 20000 {
		elapse(ttl)
		if rnd.IntN(10) == 0 {
			elapse(3 * ttl)
		}

		batch := make([]*record, 1+rnd.IntN(4))
		for i := range batch {
			batch[i] = &record{
				attrs: pipe.CommonAttrs{
					SrcName: sources[rnd.IntN(len(sources))],
					DstName: destinations[rnd.IntN(len(destinations))],
				},
				// rtt is mostly idle while io keeps reporting
				rtt: rnd.IntN(10) == 0,
			}
		}

		otlpLimiter.Export(batch, func(r *record) bool {
			elapse(time.Second)
			if r.rtt {
				return otlpRtt.report(r)
			}
			return otlpIo.report(r)
		})
		assertWithinLimit(t, step, otlpRtt.limitedNames())
		assertWithinLimit(t, step, otlpIo.limitedNames())

		promLimiter.Export(batch, func(r *record) bool {
			elapse(time.Second)
			if r.rtt {
				return promRtt.report(r)
			}
			return promIo.report(r)
		})
		if rnd.IntN(3) == 0 {
			assertWithinLimit(t, step, promRtt.scrape(t))
			assertWithinLimit(t, step, promIo.scrape(t))
		}
	}
}

// An OTLP expirer can keep a series for just under twice the TTL, so releasing a name any earlier
// would let a source report two names with a limit of one.
func TestLimiterReleaseMatchesSeriesExpiry(t *testing.T) {
	start := time.Now()
	clock := &fakeClock{now: start.Add(-time.Second)}
	at := func(ms int) { clock.now = start.Add(time.Duration(ms) * time.Millisecond) }
	l := dstlimit.New(1, ttl, recordAttrs, clock.Now)
	at(0)
	rtt, io := newOTLPMetric(clock), newOTLPMetric(clock)

	export := func(m *otlpMetric, src, dst string) {
		l.Export([]*record{{attrs: pipe.CommonAttrs{SrcName: src, DstName: dst}}}, m.report)
	}

	export(rtt, "cart", "db")
	// the limiter checks its names at 59.5 s and 119.5 s, the rtt expirer sweeps at 60 s
	at(59_500)
	export(io, "checkout", "api")
	at(60_000)
	export(rtt, "checkout", "api")

	// db is 119.5 s old, and the rtt expirer does not sweep again before 120 s
	at(119_500)
	export(rtt, "cart", "cache")
	assert.ElementsMatch(t, []string{"db"}, rtt.limitedNames()["cart"])
}

// A record that reaches the exporter late keeps its name's slot from the time the exporter reports it.
func TestLimiterCountsFromExport(t *testing.T) {
	start := time.Now()
	clock := &fakeClock{now: start}
	at := func(seconds int) { clock.now = start.Add(time.Duration(seconds) * time.Second) }
	l := dstlimit.New(1, ttl, recordAttrs, clock.Now)
	io := newOTLPMetric(clock)

	export := func(src, dst string) {
		l.Export([]*record{{attrs: pipe.CommonAttrs{SrcName: src, DstName: dst}}}, io.report)
	}

	// db was produced at 0 s but waited 150 s in the exporter's queue
	at(150)
	export("cart", "db")
	at(180)
	export("cart", "cache")
	at(210)
	export("checkout", "api")
	assert.ElementsMatch(t, []string{"db"}, io.limitedNames()["cart"])

	// the series of db may stay until twice the TTL after 150 s, and only then cache gets its slot
	at(269)
	export("cart", "cache")
	assert.ElementsMatch(t, []string{"db"}, io.limitedNames()["cart"])
	at(270)
	export("cart", "cache")
	assert.ElementsMatch(t, []string{"cache"}, io.limitedNames()["cart"])
}
