// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpuolly

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/obi/pkg/export/attributes"
)

func monotonicReadings(device *Device, energy, xid float64) []Reading {
	return []Reading{
		{Metric: attributes.HWEnergy, Value: energy, Device: device},
		{Metric: attributes.HWGPUXidErrors, Kind: "79", Value: xid, Device: device},
		{Metric: attributes.HWPower, Value: 70, Device: device},
	}
}

func valuesOf(readings []Reading) []float64 {
	values := make([]float64, 0, len(readings))
	for _, r := range readings {
		values = append(values, r.Value)
	}

	return values
}

func TestMonotonicAddsUpWhatACounterReportedBeforeItStartedOver(t *testing.T) {
	device := &Device{ID: "GPU-aaaa"}
	m := NewMonotonic()

	assert.Equal(t, []float64{100, 3, 70}, valuesOf(m.Apply(monotonicReadings(device, 100, 3))))
	assert.Equal(t, []float64{150, 4, 70}, valuesOf(m.Apply(monotonicReadings(device, 150, 4))))

	// The helper restarted: it reports no reading, and then starts over.
	assert.Empty(t, m.Apply(nil))
	assert.Equal(t, []float64{160, 5, 70}, valuesOf(m.Apply(monotonicReadings(device, 10, 1))))
	assert.Equal(t, []float64{170, 6, 70}, valuesOf(m.Apply(monotonicReadings(device, 20, 2))))

	// A gauge follows what the GPU reports now.
	readings := m.Apply([]Reading{{Metric: attributes.HWPower, Value: 5, Device: device}})
	assert.Equal(t, []float64{5}, valuesOf(readings))
}

func TestMonotonicKeepsTheCountersOfEachGPUApart(t *testing.T) {
	first, second := &Device{ID: "GPU-aaaa"}, &Device{ID: "GPU-bbbb"}
	m := NewMonotonic()

	m.Apply(monotonicReadings(first, 100, 3))
	assert.Equal(t, []float64{10, 1, 70}, valuesOf(m.Apply(monotonicReadings(second, 10, 1))))
	assert.Equal(t, []float64{110, 4, 70}, valuesOf(m.Apply(monotonicReadings(first, 110, 4))))
}

// The counters of a process are reported as they are, as none of its metrics is a counter.
func TestMonotonicLeavesTheReadingsOfAProcessAlone(t *testing.T) {
	device := &Device{ID: "GPU-aaaa"}
	process := &Process{PID: 4242}
	m := NewMonotonic()

	m.Apply([]Reading{{Metric: attributes.HWEnergy, Value: 100, Device: device, Process: process}})
	readings := m.Apply([]Reading{{Metric: attributes.HWEnergy, Value: 1, Device: device, Process: process}})
	assert.Equal(t, []float64{1}, valuesOf(readings))
}
