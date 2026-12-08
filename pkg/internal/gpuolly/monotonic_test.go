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

// valuesOf indexes the readings by the GPU and the metric they belong to, as
// the repeated readings of a GPU that stops reporting come in no fixed order.
func valuesOf(readings []Reading) map[string]float64 {
	values := make(map[string]float64, len(readings))
	for _, r := range readings {
		key := r.Device.ID + " " + r.Metric.OTEL
		if r.Kind != "" {
			key += " " + r.Kind
		}
		values[key] = r.Value
	}

	return values
}

func TestMonotonicAddsUpWhatACounterReportedBeforeItStartedOver(t *testing.T) {
	device := &Device{ID: "GPU-aaaa"}
	m := NewMonotonic()

	assert.Equal(t, map[string]float64{
		"GPU-aaaa hw.energy": 100, "GPU-aaaa hw.gpu.xid.errors 79": 3, "GPU-aaaa hw.power": 70,
	}, valuesOf(m.Apply(monotonicReadings(device, 100, 3))))
	assert.Equal(t, map[string]float64{
		"GPU-aaaa hw.energy": 150, "GPU-aaaa hw.gpu.xid.errors 79": 4, "GPU-aaaa hw.power": 70,
	}, valuesOf(m.Apply(monotonicReadings(device, 150, 4))))

	// The helper restarted: it reports nothing, and then starts over.
	assert.Equal(t, map[string]float64{
		"GPU-aaaa hw.energy": 150, "GPU-aaaa hw.gpu.xid.errors 79": 4,
	}, valuesOf(m.Apply(nil)))
	assert.Equal(t, map[string]float64{
		"GPU-aaaa hw.energy": 160, "GPU-aaaa hw.gpu.xid.errors 79": 5, "GPU-aaaa hw.power": 70,
	}, valuesOf(m.Apply(monotonicReadings(device, 10, 1))))
	assert.Equal(t, map[string]float64{
		"GPU-aaaa hw.energy": 170, "GPU-aaaa hw.gpu.xid.errors 79": 6, "GPU-aaaa hw.power": 70,
	}, valuesOf(m.Apply(monotonicReadings(device, 20, 2))))

	// A gauge follows what the GPU reports now.
	readings := m.Apply([]Reading{{Metric: attributes.HWPower, Value: 5, Device: device}})
	assert.InDelta(t, 5, valuesOf(readings)["GPU-aaaa hw.power"], 0)
}

// The helper counts the Xid errors from zero after it restarts, so its first
// count can equal or exceed the last one before, while the driver keeps
// counting the energy.
func TestMonotonicAddsUpACounterThatStartsOver(t *testing.T) {
	for _, tc := range []struct {
		afterRestart, total float64
	}{
		{afterRestart: 1, total: 2},
		{afterRestart: 2, total: 3},
	} {
		device := &Device{ID: "GPU-aaaa"}
		m := NewMonotonic()
		m.Apply(monotonicReadings(device, 100, 1))

		m.StartOver(attributes.HWGPUXidErrors.Section)
		assert.Equal(t, map[string]float64{
			"GPU-aaaa hw.energy": 100, "GPU-aaaa hw.gpu.xid.errors 79": 1,
		}, valuesOf(m.Apply(nil)))
		assert.Equal(t, map[string]float64{
			"GPU-aaaa hw.energy": 110, "GPU-aaaa hw.gpu.xid.errors 79": tc.total, "GPU-aaaa hw.power": 70,
		}, valuesOf(m.Apply(monotonicReadings(device, 110, tc.afterRestart))))
	}
}

func TestMonotonicKeepsTheCountersOfEachGPUApart(t *testing.T) {
	first, second := &Device{ID: "GPU-aaaa"}, &Device{ID: "GPU-bbbb"}
	m := NewMonotonic()

	m.Apply(monotonicReadings(first, 100, 3))
	assert.Equal(t, map[string]float64{
		"GPU-bbbb hw.energy": 10, "GPU-bbbb hw.gpu.xid.errors 79": 1, "GPU-bbbb hw.power": 70,
		"GPU-aaaa hw.energy": 100, "GPU-aaaa hw.gpu.xid.errors 79": 3,
	}, valuesOf(m.Apply(monotonicReadings(second, 10, 1))))
	assert.Equal(t, map[string]float64{
		"GPU-aaaa hw.energy": 110, "GPU-aaaa hw.gpu.xid.errors 79": 4, "GPU-aaaa hw.power": 70,
		"GPU-bbbb hw.energy": 10, "GPU-bbbb hw.gpu.xid.errors 79": 1,
	}, valuesOf(m.Apply(monotonicReadings(first, 110, 4))))
}

// A total that merges the GPUs of the host would go backwards when one of them
// stops answering, which an exporter reports as a counter that started over.
func TestMonotonicRepeatsTheCountersOfAGPUThatStopsReporting(t *testing.T) {
	first, second := &Device{ID: "GPU-aaaa"}, &Device{ID: "GPU-bbbb"}
	m := NewMonotonic()

	m.Apply(append(monotonicReadings(first, 100, 3), monotonicReadings(second, 50, 1)...))

	values := valuesOf(m.Apply(monotonicReadings(first, 110, 4)))
	assert.InDelta(t, 110, values["GPU-aaaa hw.energy"], 0)
	assert.InDelta(t, 50, values["GPU-bbbb hw.energy"], 0)
	assert.InDelta(t, 1, values["GPU-bbbb hw.gpu.xid.errors 79"], 0)

	// The power of the GPU that stopped answering is not reported any more.
	assert.NotContains(t, values, "GPU-bbbb hw.power")
}

// The counters of a process are reported as they are, as none of its metrics is a counter.
func TestMonotonicLeavesTheReadingsOfAProcessAlone(t *testing.T) {
	device := &Device{ID: "GPU-aaaa"}
	process := &Process{PID: 4242}
	m := NewMonotonic()

	m.Apply([]Reading{{Metric: attributes.HWEnergy, Value: 100, Device: device, Process: process}})
	readings := m.Apply([]Reading{{Metric: attributes.HWEnergy, Value: 1, Device: device, Process: process}})
	assert.Len(t, readings, 1)
	assert.InDelta(t, 1, readings[0].Value, 0)
}
