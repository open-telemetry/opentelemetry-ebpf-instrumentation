// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package aggregate

import (
	"context"
	"fmt"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	sdkmetricdata "go.opentelemetry.io/otel/sdk/metric/metricdata"
)

type benchAggCase struct {
	name        string
	temporality sdkmetricdata.Temporality
	build       func(sdkmetricdata.Temporality) (Measure[int64], Remove, ComputeAggregation)
}

var benchAggCases = []benchAggCase{
	{
		name:        "Sum/Cumulative",
		temporality: sdkmetricdata.CumulativeTemporality,
		build: func(t sdkmetricdata.Temporality) (Measure[int64], Remove, ComputeAggregation) {
			return Builder[int64]{Temporality: t}.Sum(true)
		},
	},
	{
		name:        "Sum/Delta",
		temporality: sdkmetricdata.DeltaTemporality,
		build: func(t sdkmetricdata.Temporality) (Measure[int64], Remove, ComputeAggregation) {
			return Builder[int64]{Temporality: t}.Sum(true)
		},
	},
	{
		name:        "PrecomputedSum/Cumulative",
		temporality: sdkmetricdata.CumulativeTemporality,
		build: func(t sdkmetricdata.Temporality) (Measure[int64], Remove, ComputeAggregation) {
			return Builder[int64]{Temporality: t}.PrecomputedSum(true)
		},
	},
	{
		name:        "PrecomputedSum/Delta",
		temporality: sdkmetricdata.DeltaTemporality,
		build: func(t sdkmetricdata.Temporality) (Measure[int64], Remove, ComputeAggregation) {
			return Builder[int64]{Temporality: t}.PrecomputedSum(true)
		},
	},
	{
		name:        "LastValue/Cumulative",
		temporality: sdkmetricdata.CumulativeTemporality,
		build: func(t sdkmetricdata.Temporality) (Measure[int64], Remove, ComputeAggregation) {
			return Builder[int64]{Temporality: t}.LastValue()
		},
	},
	{
		name:        "LastValue/Delta",
		temporality: sdkmetricdata.DeltaTemporality,
		build: func(t sdkmetricdata.Temporality) (Measure[int64], Remove, ComputeAggregation) {
			return Builder[int64]{Temporality: t}.LastValue()
		},
	},
	{
		name:        "PrecomputedLastValue/Cumulative",
		temporality: sdkmetricdata.CumulativeTemporality,
		build: func(t sdkmetricdata.Temporality) (Measure[int64], Remove, ComputeAggregation) {
			return Builder[int64]{Temporality: t}.PrecomputedLastValue()
		},
	},
	{
		name:        "PrecomputedLastValue/Delta",
		temporality: sdkmetricdata.DeltaTemporality,
		build: func(t sdkmetricdata.Temporality) (Measure[int64], Remove, ComputeAggregation) {
			return Builder[int64]{Temporality: t}.PrecomputedLastValue()
		},
	},
	{
		name:        "ExplicitBucketHistogram/Cumulative",
		temporality: sdkmetricdata.CumulativeTemporality,
		build: func(t sdkmetricdata.Temporality) (Measure[int64], Remove, ComputeAggregation) {
			return Builder[int64]{Temporality: t}.ExplicitBucketHistogram([]float64{1, 5, 10, 50, 100}, false, false)
		},
	},
	{
		name:        "ExplicitBucketHistogram/Delta",
		temporality: sdkmetricdata.DeltaTemporality,
		build: func(t sdkmetricdata.Temporality) (Measure[int64], Remove, ComputeAggregation) {
			return Builder[int64]{Temporality: t}.ExplicitBucketHistogram([]float64{1, 5, 10, 50, 100}, false, false)
		},
	},
	{
		name:        "ExponentialBucketHistogram/Cumulative",
		temporality: sdkmetricdata.CumulativeTemporality,
		build: func(t sdkmetricdata.Temporality) (Measure[int64], Remove, ComputeAggregation) {
			return Builder[int64]{Temporality: t}.ExponentialBucketHistogram(160, 20, false, false)
		},
	},
	{
		name:        "ExponentialBucketHistogram/Delta",
		temporality: sdkmetricdata.DeltaTemporality,
		build: func(t sdkmetricdata.Temporality) (Measure[int64], Remove, ComputeAggregation) {
			return Builder[int64]{Temporality: t}.ExponentialBucketHistogram(160, 20, false, false)
		},
	},
}

func makeAttrSets(n int) []attribute.Set {
	sets := make([]attribute.Set, n)
	for i := range sets {
		sets[i] = attribute.NewSet(attribute.String("route", fmt.Sprintf("/route/%d", i)))
	}
	return sets
}

func BenchmarkMeasure(b *testing.B) {
	ctx := context.Background()
	cardinalities := []int{10, 100, 1000}

	for _, card := range cardinalities {
		attrs := makeAttrSets(card)
		for _, tc := range benchAggCases {
			b.Run(fmt.Sprintf("%s/card=%d", tc.name, card), func(b *testing.B) {
				measure, _, collect := tc.build(tc.temporality)
				var agg sdkmetricdata.Aggregation
				// Warm up maps so measurement benchmarks isolate per-cycle insertion/update costs.
				for range 2 {
					for _, a := range attrs {
						measure(ctx, 1, a)
					}
					collect(&agg)
				}

				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					for _, a := range attrs {
						measure(ctx, 1, a)
					}
					b.StopTimer()
					collect(&agg)
					b.StartTimer()
				}
			})
		}
	}
}

func BenchmarkCollect(b *testing.B) {
	ctx := context.Background()
	cardinalities := []int{10, 100, 1000}

	for _, card := range cardinalities {
		attrs := makeAttrSets(card)
		for _, tc := range benchAggCases {
			b.Run(fmt.Sprintf("%s/card=%d", tc.name, card), func(b *testing.B) {
				measure, _, collect := tc.build(tc.temporality)
				var agg sdkmetricdata.Aggregation
				// Warm up both swapped start maps and the DataPoints slice before timing steady-state collection.
				for range 2 {
					for _, a := range attrs {
						measure(ctx, 1, a)
					}
					collect(&agg)
				}

				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					b.StopTimer()
					for _, a := range attrs {
						measure(ctx, 1, a)
					}
					b.StartTimer()
					collect(&agg)
				}
			})
		}
	}
}
