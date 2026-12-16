// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otelcfg

import (
	"context"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/export/otel/metric/components/exemplar"
)

func TestMetricsConfigGetExemplarFilter(t *testing.T) {
	sampled := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    trace.TraceID{1},
		SpanID:     trace.SpanID{1},
		TraceFlags: trace.FlagsSampled,
	}))
	unsampled := context.Background()

	tests := []struct {
		name           string
		want           exemplar.Filter
		wantSampled    bool
		wantUnsampled  bool
		wantUnfiltered bool
	}{
		{name: "always_on", want: exemplar.AlwaysOnFilter, wantSampled: true, wantUnsampled: true},
		{name: "always_off", want: exemplar.AlwaysOffFilter},
		{name: "trace_based", want: exemplar.SampledFilter, wantSampled: true},
		{name: "", wantUnfiltered: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			filter := (&MetricsConfig{ExemplarFilter: test.name}).GetExemplarFilter()
			if test.wantUnfiltered {
				require.Nil(t, filter)
				return
			}
			require.NotNil(t, filter)
			// The meter provider recognizes these filters by identity to skip
			// reservoirs that can never hold an exemplar.
			require.Equal(t, reflect.ValueOf(test.want).Pointer(), reflect.ValueOf(filter).Pointer())
			require.Equal(t, test.wantSampled, filter(sampled))
			require.Equal(t, test.wantUnsampled, filter(unsampled))
		})
	}
}
