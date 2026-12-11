// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
)

func TestResetHelperCounters(t *testing.T) {
	for _, tc := range []struct {
		metric attributes.Name
		want   float64
	}{
		{attributes.HWGPUIO, 300},
		{attributes.HWGPUInterconnectIO, 300},
		{attributes.HWEnergy, 200},
	} {
		t.Run(tc.metric.OTEL, func(t *testing.T) {
			m := gpuolly.NewMonotonic()
			r := gpuolly.Reading{Device: &gpuolly.Device{ID: "GPU-1"}, Metric: tc.metric, Value: 100}
			m.Apply([]gpuolly.Reading{r})
			resetHelperCounters(m)

			missing := m.Apply(nil)
			require.Len(t, missing, 1)
			require.InDelta(t, 100.0, missing[0].Value, 0)

			r.Value = 200
			got := m.Apply([]gpuolly.Reading{r})
			require.InDelta(t, tc.want, got[0].Value, 0)
		})
	}
}
