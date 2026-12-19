// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package aggregate

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdkmetricdata "go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func withFakeClock(t *testing.T, initial time.Time) func(time.Duration) time.Time {
	t.Helper()
	origNow := now
	current := initial
	now = func() time.Time { return current }
	t.Cleanup(func() { now = origNow })
	return func(d time.Duration) time.Time {
		current = current.Add(d)
		return current
	}
}

func findSumPoint[N int64 | float64](t *testing.T, agg sdkmetricdata.Aggregation, route string) (sdkmetricdata.DataPoint[N], bool) {
	t.Helper()
	s, ok := agg.(sdkmetricdata.Sum[N])
	if !ok {
		t.Fatalf("expected Sum aggregation, got %T", agg)
	}
	for _, dp := range s.DataPoints {
		if val, exists := dp.Attributes.Value("route"); exists && val.AsString() == route {
			return dp, true
		}
	}
	return sdkmetricdata.DataPoint[N]{}, false
}

func findHistPoint[N int64 | float64](t *testing.T, agg sdkmetricdata.Aggregation, route string) (sdkmetricdata.HistogramDataPoint[N], bool) {
	t.Helper()
	h, ok := agg.(sdkmetricdata.Histogram[N])
	if !ok {
		t.Fatalf("expected Histogram aggregation, got %T", agg)
	}
	for _, dp := range h.DataPoints {
		if val, exists := dp.Attributes.Value("route"); exists && val.AsString() == route {
			return dp, true
		}
	}
	return sdkmetricdata.HistogramDataPoint[N]{}, false
}

func findExpoHistPoint[N int64 | float64](t *testing.T, agg sdkmetricdata.Aggregation, route string) (sdkmetricdata.ExponentialHistogramDataPoint[N], bool) {
	t.Helper()
	h, ok := agg.(sdkmetricdata.ExponentialHistogram[N])
	if !ok {
		t.Fatalf("expected ExponentialHistogram aggregation, got %T", agg)
	}
	for _, dp := range h.DataPoints {
		if val, exists := dp.Attributes.Value("route"); exists && val.AsString() == route {
			return dp, true
		}
	}
	return sdkmetricdata.ExponentialHistogramDataPoint[N]{}, false
}

func findGaugePoint[N int64 | float64](t *testing.T, agg sdkmetricdata.Aggregation, route string) (sdkmetricdata.DataPoint[N], bool) {
	t.Helper()
	g, ok := agg.(sdkmetricdata.Gauge[N])
	if !ok {
		t.Fatalf("expected Gauge aggregation, got %T", agg)
	}
	for _, dp := range g.DataPoints {
		if val, exists := dp.Attributes.Value("route"); exists && val.AsString() == route {
			return dp, true
		}
	}
	return sdkmetricdata.DataPoint[N]{}, false
}

func TestCumulativeStartTimeResetsAfterRemove(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0).UTC()
	attrsA := attribute.NewSet(attribute.String("route", "/a"))
	attrsB := attribute.NewSet(attribute.String("route", "/b"))
	ctx := context.Background()

	t.Run("Sum", func(t *testing.T) {
		advance := withFakeClock(t, t0)
		measure, remove, collect := Builder[int64]{
			Temporality: sdkmetricdata.CumulativeTemporality,
		}.Sum(true)

		t1 := advance(time.Minute)
		measure(ctx, 2, attrsA)

		t2 := advance(time.Minute)
		measure(ctx, 1, attrsA)
		measure(ctx, 5, attrsB)

		var agg sdkmetricdata.Aggregation
		collect(&agg)
		dpA, ok := findSumPoint[int64](t, agg, "/a")
		if !ok || dpA.Value != 3 || !dpA.StartTime.Equal(t1) {
			t.Fatalf("initial /a = (%+v, ok=%v), want value=3 start=%v", dpA, ok, t1)
		}
		dpB, ok := findSumPoint[int64](t, agg, "/b")
		if !ok || dpB.Value != 5 || !dpB.StartTime.Equal(t2) {
			t.Fatalf("initial /b = (%+v, ok=%v), want value=5 start=%v", dpB, ok, t2)
		}

		advance(time.Minute)
		remove(ctx, attrsA)
		t5 := advance(5 * time.Minute)
		measure(ctx, 4, attrsA)

		advance(time.Minute)
		collect(&agg)
		dpA2, ok := findSumPoint[int64](t, agg, "/a")
		if !ok || dpA2.Value != 4 || !dpA2.StartTime.Equal(t5) {
			t.Fatalf("recreated /a = (%+v, ok=%v), want value=4 start=%v", dpA2, ok, t5)
		}
		dpB2, ok := findSumPoint[int64](t, agg, "/b")
		if !ok || dpB2.Value != 5 || !dpB2.StartTime.Equal(t2) {
			t.Fatalf("retained /b = (%+v, ok=%v), want value=5 start=%v", dpB2, ok, t2)
		}
	})

	t.Run("PrecomputedSum", func(t *testing.T) {
		advance := withFakeClock(t, t0)
		measure, remove, collect := Builder[int64]{
			Temporality: sdkmetricdata.CumulativeTemporality,
		}.PrecomputedSum(true)

		// First interval starts at instrument creation (t0), not the callback time (t1).
		advance(time.Minute)
		measure(ctx, 2, attrsA)

		var agg sdkmetricdata.Aggregation
		c1 := advance(time.Millisecond)
		collect(&agg)
		dp1, ok := findSumPoint[int64](t, agg, "/a")
		if !ok || !dp1.StartTime.Equal(t0) || !dp1.Time.Equal(c1) {
			t.Fatalf("first /a = (%+v, ok=%v), want start=%v time=%v", dp1, ok, t0, c1)
		}

		// Subsequent collection without remove preserves t0 despite clear(values).
		advance(time.Minute)
		measure(ctx, 4, attrsA)
		c2 := advance(time.Millisecond)
		collect(&agg)
		dp2, ok := findSumPoint[int64](t, agg, "/a")
		if !ok || !dp2.StartTime.Equal(t0) || dp2.Value != 4 {
			t.Fatalf("second /a = (%+v, ok=%v), want value=4 start=%v", dp2, ok, t0)
		}

		// A brand new series observed on a later cycle uses the previous collection timestamp (c2).
		advance(time.Minute)
		measure(ctx, 5, attrsA)
		measure(ctx, 7, attrsB)
		c3 := advance(time.Millisecond)
		collect(&agg)
		dpA3, ok := findSumPoint[int64](t, agg, "/a")
		if !ok || !dpA3.StartTime.Equal(t0) || dpA3.Value != 5 {
			t.Fatalf("third /a = (%+v, ok=%v), want value=5 start=%v", dpA3, ok, t0)
		}
		dpB3, ok := findSumPoint[int64](t, agg, "/b")
		if !ok || !dpB3.StartTime.Equal(c2) || dpB3.Value != 7 {
			t.Fatalf("new /b = (%+v, ok=%v), want value=7 start=%v", dpB3, ok, c2)
		}

		// Recreated series after remove also uses the previous collection timestamp (c3).
		remove(ctx, attrsA)
		advance(5 * time.Minute)
		measure(ctx, 1, attrsA)
		advance(time.Millisecond)
		collect(&agg)
		dpA4, ok := findSumPoint[int64](t, agg, "/a")
		if !ok || !dpA4.StartTime.Equal(c3) || dpA4.Value != 1 {
			t.Fatalf("recreated /a = (%+v, ok=%v), want value=1 start=%v", dpA4, ok, c3)
		}
	})

	t.Run("ExplicitBucketHistogram", func(t *testing.T) {
		advance := withFakeClock(t, t0)
		measure, remove, collect := Builder[float64]{
			Temporality: sdkmetricdata.CumulativeTemporality,
		}.ExplicitBucketHistogram([]float64{0.005, 0.01, 0.1}, false, false)

		t1 := advance(time.Minute)
		measure(ctx, 0.05, attrsA)
		t2 := advance(time.Minute)
		measure(ctx, 0.05, attrsA)
		measure(ctx, 0.001, attrsB)

		var agg sdkmetricdata.Aggregation
		collect(&agg)
		dpA, ok := findHistPoint[float64](t, agg, "/a")
		if !ok || dpA.Count != 2 || !dpA.StartTime.Equal(t1) {
			t.Fatalf("initial /a = (%+v, ok=%v), want count=2 start=%v", dpA, ok, t1)
		}

		remove(ctx, attrsA)
		t4 := advance(5 * time.Minute)
		measure(ctx, 0.001, attrsA)
		collect(&agg)

		dpA2, ok := findHistPoint[float64](t, agg, "/a")
		if !ok || dpA2.Count != 1 || !dpA2.StartTime.Equal(t4) {
			t.Fatalf("recreated /a = (%+v, ok=%v), want count=1 start=%v", dpA2, ok, t4)
		}
		dpB2, ok := findHistPoint[float64](t, agg, "/b")
		if !ok || dpB2.Count != 1 || !dpB2.StartTime.Equal(t2) {
			t.Fatalf("retained /b = (%+v, ok=%v), want count=1 start=%v", dpB2, ok, t2)
		}
	})

	t.Run("ExponentialBucketHistogram", func(t *testing.T) {
		advance := withFakeClock(t, t0)
		measure, remove, collect := Builder[float64]{
			Temporality: sdkmetricdata.CumulativeTemporality,
		}.ExponentialBucketHistogram(160, 20, false, false)

		t1 := advance(time.Minute)
		measure(ctx, 1.5, attrsA)
		advance(time.Minute)
		measure(ctx, 2.5, attrsA)

		var agg sdkmetricdata.Aggregation
		collect(&agg)
		dp1, ok := findExpoHistPoint[float64](t, agg, "/a")
		if !ok || dp1.Count != 2 || !dp1.StartTime.Equal(t1) {
			t.Fatalf("initial /a = (%+v, ok=%v), want count=2 start=%v", dp1, ok, t1)
		}

		remove(ctx, attrsA)
		t4 := advance(5 * time.Minute)
		measure(ctx, 3.0, attrsA)
		collect(&agg)

		dp2, ok := findExpoHistPoint[float64](t, agg, "/a")
		if !ok || dp2.Count != 1 || !dp2.StartTime.Equal(t4) {
			t.Fatalf("recreated /a = (%+v, ok=%v), want count=1 start=%v", dp2, ok, t4)
		}
	})

	t.Run("LastValue", func(t *testing.T) {
		advance := withFakeClock(t, t0)
		measure, remove, collect := Builder[int64]{
			Temporality: sdkmetricdata.CumulativeTemporality,
		}.LastValue()

		t1 := advance(time.Minute)
		measure(ctx, 10, attrsA)
		advance(time.Minute)
		measure(ctx, 20, attrsA)

		var agg sdkmetricdata.Aggregation
		collect(&agg)
		dp1, ok := findGaugePoint[int64](t, agg, "/a")
		if !ok || dp1.Value != 20 || !dp1.StartTime.Equal(t1) {
			t.Fatalf("initial /a = (%+v, ok=%v), want value=20 start=%v", dp1, ok, t1)
		}

		remove(ctx, attrsA)
		t4 := advance(5 * time.Minute)
		measure(ctx, 30, attrsA)
		collect(&agg)

		dp2, ok := findGaugePoint[int64](t, agg, "/a")
		if !ok || dp2.Value != 30 || !dp2.StartTime.Equal(t4) {
			t.Fatalf("recreated /a = (%+v, ok=%v), want value=30 start=%v", dp2, ok, t4)
		}
	})

	t.Run("PrecomputedLastValue", func(t *testing.T) {
		advance := withFakeClock(t, t0)
		measure, remove, collect := Builder[int64]{
			Temporality: sdkmetricdata.CumulativeTemporality,
		}.PrecomputedLastValue()

		// First interval starts at instrument creation (t0), not the callback time (t1).
		advance(time.Minute)
		measure(ctx, 10, attrsA)

		var agg sdkmetricdata.Aggregation
		c1 := advance(time.Millisecond)
		collect(&agg)
		dp1, ok := findGaugePoint[int64](t, agg, "/a")
		if !ok || !dp1.StartTime.Equal(t0) || !dp1.Time.Equal(c1) || dp1.Value != 10 {
			t.Fatalf("first /a = (%+v, ok=%v), want value=10 start=%v time=%v", dp1, ok, t0, c1)
		}

		// Subsequent collection without remove preserves t0 despite clear(values).
		advance(time.Minute)
		measure(ctx, 20, attrsA)
		c2 := advance(time.Millisecond)
		collect(&agg)
		dp2, ok := findGaugePoint[int64](t, agg, "/a")
		if !ok || !dp2.StartTime.Equal(t0) || dp2.Value != 20 {
			t.Fatalf("second /a = (%+v, ok=%v), want value=20 start=%v", dp2, ok, t0)
		}

		// A brand new series observed on a later cycle uses the previous collection timestamp (c2).
		advance(time.Minute)
		measure(ctx, 25, attrsA)
		measure(ctx, 7, attrsB)
		c3 := advance(time.Millisecond)
		collect(&agg)
		dpA3, ok := findGaugePoint[int64](t, agg, "/a")
		if !ok || !dpA3.StartTime.Equal(t0) || dpA3.Value != 25 {
			t.Fatalf("third /a = (%+v, ok=%v), want value=25 start=%v", dpA3, ok, t0)
		}
		dpB3, ok := findGaugePoint[int64](t, agg, "/b")
		if !ok || !dpB3.StartTime.Equal(c2) || dpB3.Value != 7 {
			t.Fatalf("new /b = (%+v, ok=%v), want value=7 start=%v", dpB3, ok, c2)
		}

		// Recreated series after remove also uses the previous collection timestamp (c3).
		remove(ctx, attrsA)
		advance(5 * time.Minute)
		measure(ctx, 30, attrsA)
		advance(time.Millisecond)
		collect(&agg)
		dpA4, ok := findGaugePoint[int64](t, agg, "/a")
		if !ok || !dpA4.StartTime.Equal(c3) || dpA4.Value != 30 {
			t.Fatalf("recreated /a = (%+v, ok=%v), want value=30 start=%v", dpA4, ok, c3)
		}
	})
}

func TestDeltaStartTimeAdvancesPerCycle(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0).UTC()
	advance := withFakeClock(t, t0)
	attrs := attribute.NewSet(attribute.String("route", "/a"))
	ctx := context.Background()

	measure, _, collect := Builder[int64]{
		Temporality: sdkmetricdata.DeltaTemporality,
	}.Sum(true)

	advance(time.Second)
	measure(ctx, 1, attrs)
	t1 := advance(time.Minute)

	var agg sdkmetricdata.Aggregation
	collect(&agg)
	dp1, ok := findSumPoint[int64](t, agg, "/a")
	if !ok || !dp1.StartTime.Equal(t0) || !dp1.Time.Equal(t1) {
		t.Fatalf("cycle 1 = (%+v, ok=%v), want start=%v time=%v", dp1, ok, t0, t1)
	}

	advance(time.Second)
	measure(ctx, 2, attrs)
	t2 := advance(time.Minute)
	collect(&agg)
	dp2, ok := findSumPoint[int64](t, agg, "/a")
	if !ok || !dp2.StartTime.Equal(t1) || !dp2.Time.Equal(t2) {
		t.Fatalf("cycle 2 = (%+v, ok=%v), want start=%v time=%v", dp2, ok, t1, t2)
	}
}

func TestPrecomputedSumChurnBoundsState(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0).UTC()
	ctx := context.Background()
	steady := attribute.NewSet(attribute.String("route", "/steady"))

	t.Run("Cumulative", func(t *testing.T) {
		advance := withFakeClock(t, t0)
		s := newPrecomputedSum[int64](sdkmetricdata.CumulativeTemporality, true, 0, Builder[int64]{}.resFunc())

		advance(time.Minute)
		var agg sdkmetricdata.Aggregation
		for i := range 50 {
			churn := attribute.NewSet(attribute.String("route", fmt.Sprintf("/churn-%d", i)))
			s.measure(ctx, int64(i+1), steady, nil)
			s.measure(ctx, 1, churn, nil)

			advance(time.Minute)
			s.cumulative(&agg)

			if got := len(s.starts); got != 2 {
				t.Fatalf("cycle %d: len(starts) = %d, want 2", i, got)
			}
			dp, ok := findSumPoint[int64](t, agg, "/steady")
			if !ok || !dp.StartTime.Equal(t0) {
				t.Fatalf("cycle %d: /steady = (%+v, ok=%v), want start=%v", i, dp, ok, t0)
			}
		}

		// Omitting transient attribute sets drops them cleanly; re-observing gets the previous collection timestamp.
		advance(time.Minute)
		s.measure(ctx, 99, steady, nil)
		omittedCollect := advance(time.Millisecond)
		s.cumulative(&agg)
		if got := len(s.starts); got != 1 {
			t.Fatalf("after omitting churn: len(starts) = %d, want 1", got)
		}

		advance(time.Minute)
		reobserved := attribute.NewSet(attribute.String("route", "/churn-0"))
		s.measure(ctx, 7, steady, nil)
		s.measure(ctx, 3, reobserved, nil)
		advance(time.Millisecond)
		s.cumulative(&agg)
		dp, ok := findSumPoint[int64](t, agg, "/churn-0")
		if !ok || !dp.StartTime.Equal(omittedCollect) {
			t.Fatalf("reobserved /churn-0 = (%+v, ok=%v), want start=%v", dp, ok, omittedCollect)
		}
	})

	t.Run("Delta", func(t *testing.T) {
		advance := withFakeClock(t, t0)
		s := newPrecomputedSum[int64](sdkmetricdata.DeltaTemporality, true, 0, Builder[int64]{}.resFunc())
		if s.starts != nil {
			t.Fatalf("delta precomputedSum allocated starts map")
		}

		prevEnd := t0
		var agg sdkmetricdata.Aggregation
		for i := range 50 {
			churn := attribute.NewSet(attribute.String("route", fmt.Sprintf("/churn-%d", i)))
			s.measure(ctx, int64(i+1), steady, nil)
			s.measure(ctx, 1, churn, nil)

			cycleEnd := advance(time.Minute)
			s.delta(&agg)

			if s.starts != nil {
				t.Fatalf("cycle %d: delta precomputedSum retains starts map", i)
			}
			if got := len(s.reported); got != 2 {
				t.Fatalf("cycle %d: len(reported) = %d, want 2", i, got)
			}
			dp, ok := findSumPoint[int64](t, agg, "/steady")
			if !ok || dp.Value != 1 || !dp.StartTime.Equal(prevEnd) || !dp.Time.Equal(cycleEnd) {
				t.Fatalf("cycle %d: /steady = (%+v, ok=%v), want value=1 start=%v time=%v", i, dp, ok, prevEnd, cycleEnd)
			}
			prevEnd = cycleEnd
		}
	})
}

func TestPrecomputedLastValueChurnBoundsState(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0).UTC()
	ctx := context.Background()
	steady := attribute.NewSet(attribute.String("route", "/steady"))

	t.Run("Cumulative", func(t *testing.T) {
		advance := withFakeClock(t, t0)
		s := newPrecomputedLastValue[int64](sdkmetricdata.CumulativeTemporality, 0, Builder[int64]{}.resFunc())

		prevCollect := t0
		var agg sdkmetricdata.Aggregation
		for i := range 50 {
			advance(time.Minute)
			churn := attribute.NewSet(attribute.String("route", fmt.Sprintf("/churn-%d", i)))
			s.measure(ctx, int64(i+1), steady, nil)
			s.measure(ctx, 1, churn, nil)

			collectTime := advance(time.Minute)
			s.cumulative(&agg)

			if got := len(s.starts); got != 2 {
				t.Fatalf("cycle %d: len(starts) = %d, want 2", i, got)
			}
			dpSteady, ok := findGaugePoint[int64](t, agg, "/steady")
			if !ok || !dpSteady.StartTime.Equal(t0) {
				t.Fatalf("cycle %d: /steady = (%+v, ok=%v), want start=%v", i, dpSteady, ok, t0)
			}
			dpChurn, ok := findGaugePoint[int64](t, agg, fmt.Sprintf("/churn-%d", i))
			if !ok || !dpChurn.StartTime.Equal(prevCollect) {
				t.Fatalf("cycle %d: /churn-%d = (%+v, ok=%v), want start=%v", i, i, dpChurn, ok, prevCollect)
			}
			prevCollect = collectTime
		}

		// Omitting transient attribute sets drops them cleanly; re-observing gets the previous collection timestamp.
		advance(time.Minute)
		s.measure(ctx, 99, steady, nil)
		omittedCollect := advance(time.Millisecond)
		s.cumulative(&agg)
		if got := len(s.starts); got != 1 {
			t.Fatalf("after omitting churn: len(starts) = %d, want 1", got)
		}

		advance(time.Minute)
		reobserved := attribute.NewSet(attribute.String("route", "/churn-0"))
		s.measure(ctx, 7, steady, nil)
		s.measure(ctx, 3, reobserved, nil)
		advance(time.Millisecond)
		s.cumulative(&agg)
		dpReobs, ok := findGaugePoint[int64](t, agg, "/churn-0")
		if !ok || !dpReobs.StartTime.Equal(omittedCollect) {
			t.Fatalf("reobserved /churn-0 = (%+v, ok=%v), want start=%v", dpReobs, ok, omittedCollect)
		}

		// An empty collection cycle clears starts and advances s.start so later series start at emptyCollect.
		advance(time.Minute)
		emptyCollect := advance(time.Millisecond)
		if n := s.cumulative(&agg); n != 0 {
			t.Fatalf("empty cycle collected %d points, want 0", n)
		}
		if got := len(s.starts); got != 0 {
			t.Fatalf("after empty cycle: len(starts) = %d, want 0", got)
		}

		advance(time.Minute)
		s.measure(ctx, 42, steady, nil)
		advance(time.Millisecond)
		s.cumulative(&agg)
		dpAfterEmpty, ok := findGaugePoint[int64](t, agg, "/steady")
		if !ok || !dpAfterEmpty.StartTime.Equal(emptyCollect) || dpAfterEmpty.Value != 42 {
			t.Fatalf("after empty cycle /steady = (%+v, ok=%v), want value=42 start=%v", dpAfterEmpty, ok, emptyCollect)
		}
	})

	t.Run("Delta", func(t *testing.T) {
		advance := withFakeClock(t, t0)
		s := newPrecomputedLastValue[int64](sdkmetricdata.DeltaTemporality, 0, Builder[int64]{}.resFunc())
		if s.starts != nil {
			t.Fatalf("delta precomputedLastValue allocated starts map")
		}

		prevEnd := t0
		var agg sdkmetricdata.Aggregation
		for i := range 50 {
			churn := attribute.NewSet(attribute.String("route", fmt.Sprintf("/churn-%d", i)))
			s.measure(ctx, int64(i+1), steady, nil)
			s.measure(ctx, 1, churn, nil)

			cycleEnd := advance(time.Minute)
			s.delta(&agg)

			if s.starts != nil {
				t.Fatalf("cycle %d: delta precomputedLastValue retains starts map", i)
			}
			dpSteady, ok := findGaugePoint[int64](t, agg, "/steady")
			if !ok || dpSteady.Value != int64(i+1) || !dpSteady.StartTime.Equal(prevEnd) || !dpSteady.Time.Equal(cycleEnd) {
				t.Fatalf("cycle %d: /steady = (%+v, ok=%v), want value=%d start=%v time=%v", i, dpSteady, ok, i+1, prevEnd, cycleEnd)
			}
			dpChurn, ok := findGaugePoint[int64](t, agg, fmt.Sprintf("/churn-%d", i))
			if !ok || dpChurn.Value != 1 || !dpChurn.StartTime.Equal(prevEnd) || !dpChurn.Time.Equal(cycleEnd) {
				t.Fatalf("cycle %d: /churn-%d = (%+v, ok=%v), want value=1 start=%v time=%v", i, i, dpChurn, ok, prevEnd, cycleEnd)
			}
			prevEnd = cycleEnd
		}

		// Omit transient series in one cycle, then re-observe it in the next; delta uses [prevEnd, cycleEnd].
		s.measure(ctx, 99, steady, nil)
		omittedEnd := advance(time.Minute)
		s.delta(&agg)
		dpOmitted, ok := findGaugePoint[int64](t, agg, "/steady")
		if !ok || !dpOmitted.StartTime.Equal(prevEnd) || !dpOmitted.Time.Equal(omittedEnd) {
			t.Fatalf("omitted cycle /steady = (%+v, ok=%v), want start=%v time=%v", dpOmitted, ok, prevEnd, omittedEnd)
		}

		reobserved := attribute.NewSet(attribute.String("route", "/churn-0"))
		s.measure(ctx, 7, steady, nil)
		s.measure(ctx, 3, reobserved, nil)
		reobsEnd := advance(time.Minute)
		s.delta(&agg)
		dpReobs, ok := findGaugePoint[int64](t, agg, "/churn-0")
		if !ok || dpReobs.Value != 3 || !dpReobs.StartTime.Equal(omittedEnd) || !dpReobs.Time.Equal(reobsEnd) {
			t.Fatalf("reobserved /churn-0 = (%+v, ok=%v), want value=3 start=%v time=%v", dpReobs, ok, omittedEnd, reobsEnd)
		}
	})
}

func TestMeasureSkipsClockWhenStartNotTracked(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0).UTC()
	ctx := context.Background()
	attrs := makeAttrSets(5)

	cases := []struct {
		name      string
		wantCalls int
		build     func() (Measure[int64], ComputeAggregation)
	}{
		{
			name:      "Sum/Cumulative",
			wantCalls: len(attrs),
			build: func() (Measure[int64], ComputeAggregation) {
				m, _, c := Builder[int64]{Temporality: sdkmetricdata.CumulativeTemporality}.Sum(true)
				return m, c
			},
		},
		{
			name:      "Sum/Delta",
			wantCalls: 0,
			build: func() (Measure[int64], ComputeAggregation) {
				m, _, c := Builder[int64]{Temporality: sdkmetricdata.DeltaTemporality}.Sum(true)
				return m, c
			},
		},
		{
			name:      "PrecomputedSum/Cumulative",
			wantCalls: 0,
			build: func() (Measure[int64], ComputeAggregation) {
				m, _, c := Builder[int64]{Temporality: sdkmetricdata.CumulativeTemporality}.PrecomputedSum(true)
				return m, c
			},
		},
		{
			name:      "PrecomputedSum/Delta",
			wantCalls: 0,
			build: func() (Measure[int64], ComputeAggregation) {
				m, _, c := Builder[int64]{Temporality: sdkmetricdata.DeltaTemporality}.PrecomputedSum(true)
				return m, c
			},
		},
		{
			name:      "LastValue/Cumulative",
			wantCalls: len(attrs),
			build: func() (Measure[int64], ComputeAggregation) {
				m, _, c := Builder[int64]{Temporality: sdkmetricdata.CumulativeTemporality}.LastValue()
				return m, c
			},
		},
		{
			name:      "LastValue/Delta",
			wantCalls: 0,
			build: func() (Measure[int64], ComputeAggregation) {
				m, _, c := Builder[int64]{Temporality: sdkmetricdata.DeltaTemporality}.LastValue()
				return m, c
			},
		},
		{
			name:      "PrecomputedLastValue/Cumulative",
			wantCalls: 0,
			build: func() (Measure[int64], ComputeAggregation) {
				m, _, c := Builder[int64]{Temporality: sdkmetricdata.CumulativeTemporality}.PrecomputedLastValue()
				return m, c
			},
		},
		{
			name:      "PrecomputedLastValue/Delta",
			wantCalls: 0,
			build: func() (Measure[int64], ComputeAggregation) {
				m, _, c := Builder[int64]{Temporality: sdkmetricdata.DeltaTemporality}.PrecomputedLastValue()
				return m, c
			},
		},
		{
			name:      "ExplicitBucketHistogram/Cumulative",
			wantCalls: len(attrs),
			build: func() (Measure[int64], ComputeAggregation) {
				m, _, c := Builder[int64]{Temporality: sdkmetricdata.CumulativeTemporality}.ExplicitBucketHistogram([]float64{1, 5, 10}, false, false)
				return m, c
			},
		},
		{
			name:      "ExplicitBucketHistogram/Delta",
			wantCalls: 0,
			build: func() (Measure[int64], ComputeAggregation) {
				m, _, c := Builder[int64]{Temporality: sdkmetricdata.DeltaTemporality}.ExplicitBucketHistogram([]float64{1, 5, 10}, false, false)
				return m, c
			},
		},
		{
			name:      "ExponentialBucketHistogram/Cumulative",
			wantCalls: len(attrs),
			build: func() (Measure[int64], ComputeAggregation) {
				m, _, c := Builder[int64]{Temporality: sdkmetricdata.CumulativeTemporality}.ExponentialBucketHistogram(160, 20, false, false)
				return m, c
			},
		},
		{
			name:      "ExponentialBucketHistogram/Delta",
			wantCalls: 0,
			build: func() (Measure[int64], ComputeAggregation) {
				m, _, c := Builder[int64]{Temporality: sdkmetricdata.DeltaTemporality}.ExponentialBucketHistogram(160, 20, false, false)
				return m, c
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origNow := now
			var calls int
			now = func() time.Time {
				calls++
				return t0
			}
			t.Cleanup(func() { now = origNow })

			measure, collect := tc.build()
			calls = 0
			for _, a := range attrs {
				measure(ctx, 1, a)
			}
			if calls != tc.wantCalls {
				t.Fatalf("measure called now() %d times, want %d", calls, tc.wantCalls)
			}
			var agg sdkmetricdata.Aggregation
			collect(&agg)
		})
	}
}

func TestPrecomputedCumulativeReusesStartMaps(t *testing.T) {
	ctx := context.Background()
	attrs := makeAttrSets(10)

	checkSwap := func(t *testing.T, name string, measure func(), collect ComputeAggregation, ptrs func() (uintptr, uintptr, int)) {
		t.Helper()
		var agg sdkmetricdata.Aggregation
		p0, p1, nextLen := ptrs()
		if p0 == 0 || p1 == 0 || p0 == p1 {
			t.Fatalf("%s: expected two distinct start maps, got p0=%#x p1=%#x", name, p0, p1)
		}
		if nextLen != 0 {
			t.Fatalf("%s: initial len(nextStarts) = %d, want 0", name, nextLen)
		}

		for cycle := range 4 {
			measure()
			collect(&agg)

			cur, nxt, nextLen := ptrs()
			if nextLen != 0 {
				t.Fatalf("%s cycle %d: len(nextStarts) = %d, want 0", name, cycle, nextLen)
			}
			wantCur, wantNxt := p1, p0
			if cycle%2 == 1 {
				wantCur, wantNxt = p0, p1
			}
			if cur != wantCur || nxt != wantNxt {
				t.Fatalf("%s cycle %d: maps = (%#x, %#x), want (%#x, %#x)", name, cycle, cur, nxt, wantCur, wantNxt)
			}
		}
	}

	t.Run("PrecomputedSum", func(t *testing.T) {
		s := newPrecomputedSum[int64](sdkmetricdata.CumulativeTemporality, true, 0, Builder[int64]{}.resFunc())
		checkSwap(
			t,
			"PrecomputedSum",
			func() {
				for _, a := range attrs {
					s.measure(ctx, 1, a, nil)
				}
			},
			s.cumulative,
			func() (uintptr, uintptr, int) {
				return reflect.ValueOf(s.starts).Pointer(), reflect.ValueOf(s.nextStarts).Pointer(), len(s.nextStarts)
			},
		)
	})

	t.Run("PrecomputedLastValue", func(t *testing.T) {
		s := newPrecomputedLastValue[int64](sdkmetricdata.CumulativeTemporality, 0, Builder[int64]{}.resFunc())
		checkSwap(
			t,
			"PrecomputedLastValue",
			func() {
				for _, a := range attrs {
					s.measure(ctx, 1, a, nil)
				}
			},
			s.cumulative,
			func() (uintptr, uintptr, int) {
				return reflect.ValueOf(s.starts).Pointer(), reflect.ValueOf(s.nextStarts).Pointer(), len(s.nextStarts)
			},
		)
	})
}
