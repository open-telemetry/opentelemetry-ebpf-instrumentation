// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package aggregate // import "go.opentelemetry.io/obi/pkg/export/otel/metric/components/aggregate"

import (
	"context"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdkmetricdata "go.opentelemetry.io/otel/sdk/metric/metricdata"

	"go.opentelemetry.io/obi/pkg/export/otel/metric/components/exemplar"
)

// datapoint is timestamped measurement data.
type datapoint[N int64 | float64] struct {
	attrs attribute.Set
	value N
	res   exemplar.FilteredReservoir[N]
	start int64
}

func newLastValue[N int64 | float64](recordStart bool, limit int, r func() exemplar.FilteredReservoir[N]) *lastValue[N] {
	return &lastValue[N]{
		recordStart: recordStart,
		newRes:      r,
		limit:       newLimiter[datapoint[N]](limit),
		values:      make(map[attribute.Distinct]datapoint[N]),
		start:       now(),
	}
}

// lastValue summarizes a set of measurements as the last one made.
type lastValue[N int64 | float64] struct {
	sync.Mutex

	recordStart bool
	newRes      func() exemplar.FilteredReservoir[N]
	limit       limiter[datapoint[N]]
	values      map[attribute.Distinct]datapoint[N]
	start       time.Time
}

func (s *lastValue[N]) measure(ctx context.Context, value N, fltrAttr attribute.Set, droppedAttr []attribute.KeyValue) {
	s.Lock()
	defer s.Unlock()

	attr := s.limit.Attributes(fltrAttr, s.values)
	d, ok := s.values[attr.Equivalent()]
	if !ok {
		d.res = s.newRes()
		if s.recordStart {
			d.start = now().UnixNano()
		}
	}

	d.attrs = attr
	d.value = value
	d.res.Offer(ctx, value, droppedAttr)

	s.values[attr.Equivalent()] = d
}

func (s *lastValue[N]) remove(_ context.Context, fltrAttr attribute.Set) {
	s.Lock()
	defer s.Unlock()

	key := fltrAttr.Equivalent()

	delete(s.values, key)
}

func (s *lastValue[N]) delta(dest *sdkmetricdata.Aggregation) int {
	t := now()
	// Ignore if dest is not a metricdata.Gauge. The chance for memory reuse of
	// the DataPoints is missed (better luck next time).
	gData, _ := (*dest).(sdkmetricdata.Gauge[N])

	s.Lock()
	defer s.Unlock()

	n := s.copyDpts(&gData.DataPoints, t, nil)
	clear(s.values)
	// Update start time for delta temporality.
	s.start = t

	*dest = gData

	return n
}

func (s *lastValue[N]) cumulative(dest *sdkmetricdata.Aggregation) int {
	// Ignore if dest is not a metricdata.Gauge. The chance for memory reuse of
	// the DataPoints is missed (better luck next time).
	gData, _ := (*dest).(sdkmetricdata.Gauge[N])

	s.Lock()
	defer s.Unlock()

	t := now()
	n := s.copyDpts(&gData.DataPoints, t, func(_ attribute.Distinct, v datapoint[N]) time.Time {
		return time.Unix(0, v.start)
	})
	// TODO (#3006): This will use an unbounded amount of memory if there
	// are unbounded number of attribute sets being aggregated. Attribute
	// sets that become "stale" need to be forgotten so this will not
	// overload the system.
	*dest = gData

	return n
}

// copyDpts copies the datapoints held by s into dest. The number of datapoints
// copied is returned.
func (s *lastValue[N]) copyDpts(dest *[]sdkmetricdata.DataPoint[N], t time.Time, startFor func(attribute.Distinct, datapoint[N]) time.Time) int {
	n := len(s.values)

	*dest = reset(*dest, n, n)

	var i int
	for key, v := range s.values {
		startTime := s.start
		if startFor != nil {
			startTime = startFor(key, v)
		}
		(*dest)[i].Attributes = v.attrs
		(*dest)[i].StartTime = startTime
		(*dest)[i].Time = t
		(*dest)[i].Value = v.value
		collectExemplars(&(*dest)[i].Exemplars, v.res.Collect)
		i++
	}

	return n
}

// newPrecomputedLastValue returns an aggregator that summarizes a set of
// observations as the last one made.
func newPrecomputedLastValue[N int64 | float64](temporality sdkmetricdata.Temporality, limit int, r func() exemplar.FilteredReservoir[N]) *precomputedLastValue[N] {
	var starts, nextStarts map[attribute.Distinct]int64
	if temporality != sdkmetricdata.DeltaTemporality {
		starts = make(map[attribute.Distinct]int64)
		nextStarts = make(map[attribute.Distinct]int64)
	}
	return &precomputedLastValue[N]{
		lastValue:  newLastValue[N](false, limit, r),
		starts:     starts,
		nextStarts: nextStarts,
	}
}

// precomputedLastValue summarizes a set of observations as the last one made.
type precomputedLastValue[N int64 | float64] struct {
	*lastValue[N]

	starts     map[attribute.Distinct]int64
	nextStarts map[attribute.Distinct]int64
}

func (s *precomputedLastValue[N]) remove(_ context.Context, fltrAttr attribute.Set) {
	s.Lock()
	defer s.Unlock()

	key := fltrAttr.Equivalent()
	delete(s.values, key)
	delete(s.starts, key)
}

func (s *precomputedLastValue[N]) delta(dest *sdkmetricdata.Aggregation) int {
	t := now()
	// Ignore if dest is not a metricdata.Gauge. The chance for memory reuse of
	// the DataPoints is missed (better luck next time).
	gData, _ := (*dest).(sdkmetricdata.Gauge[N])

	s.Lock()
	defer s.Unlock()

	n := s.copyDpts(&gData.DataPoints, t, nil)
	clear(s.values)
	// Update start time for delta temporality.
	s.start = t

	*dest = gData

	return n
}

func (s *precomputedLastValue[N]) cumulative(dest *sdkmetricdata.Aggregation) int {
	// Ignore if dest is not a metricdata.Gauge. The chance for memory reuse of
	// the DataPoints is missed (better luck next time).
	gData, _ := (*dest).(sdkmetricdata.Gauge[N])

	s.Lock()
	defer s.Unlock()

	t := now()
	defaultStart := s.start.UnixNano()
	n := s.copyDpts(&gData.DataPoints, t, func(key attribute.Distinct, _ datapoint[N]) time.Time {
		start, ok := s.starts[key]
		if !ok {
			start = defaultStart
		}
		s.nextStarts[key] = start
		return time.Unix(0, start)
	})
	clear(s.values)
	s.starts, s.nextStarts = s.nextStarts, s.starts
	clear(s.nextStarts)
	s.start = t
	*dest = gData

	return n
}
