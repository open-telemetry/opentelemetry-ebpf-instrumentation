// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpuolly

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/nvml/sample"
)

func testSample() *sample.Sample {
	return &sample.Sample{
		DriverVersion: "570.86.15",
		Devices: []sample.Device{{
			UUID: "GPU-aaaa",
			Name: "Tesla T4",
			Values: []sample.Value{
				{Metric: "hw.power", Value: 68.5},
				{Metric: "hw.gpu.utilization", Kind: "general", Value: 0.75},
				{Metric: "some.future.metric", Value: 1},
			},
			Processes: []sample.Process{
				{PID: 4242, Values: []sample.Value{{Metric: "process.gpu.memory.usage", Value: 1024}}},
				{PID: notInstrumentedPID, Values: []sample.Value{{Metric: "process.gpu.memory.usage", Value: 2048}}},
			},
		}},
	}
}

const notInstrumentedPID = 5000

func testResolve(pid uint32) *Process {
	if pid == notInstrumentedPID {
		return nil
	}

	return &Process{
		PID:            pid,
		ExecutableName: "trainer",
		Service:        svc.UID{Name: "training", Namespace: "ml", Instance: "trainer-0:4242"},
		Metadata:       map[attr.Name]string{attr.K8sPodName: "trainer-0"},
	}
}

func TestConvert(t *testing.T) {
	readings := Convert(testSample(), testResolve)

	// A metric that OBI does not know is dropped, and a process that OBI does
	// not instrument is only reported added up with the others like it.
	require.Len(t, readings, 4)

	device := &Device{ID: "GPU-aaaa", Name: "Tesla T4", Vendor: VendorNVIDIA, DriverVersion: "570.86.15"}
	assert.Equal(t, Reading{Metric: attributes.HWPower, Value: 68.5, Device: device}, readings[0])
	assert.Equal(t, Reading{Metric: attributes.HWGPUUtilization, Value: 0.75, Device: device, Kind: "general"}, readings[1])
	assert.Equal(t, Reading{Metric: attributes.ProcessGPUMemoryUsage, Value: 1024, Device: device, Process: testResolve(4242)}, readings[2])
	assert.Equal(t, Reading{Metric: attributes.HWGPUUninstrumentedMemoryUsage, Value: 2048, Device: device}, readings[3])

	assert.Empty(t, Convert(&sample.Sample{}, testResolve))
}

// The GPU usage of the uninstrumented processes adds up per GPU and task, and
// is 0 on a GPU whose processes are all instrumented. A GPU without processes
// reports none.
func TestConvertAddsUpTheUninstrumentedProcesses(t *testing.T) {
	utilization := func(pid uint32, kind string, value float64) sample.Process {
		return sample.Process{PID: pid, Values: []sample.Value{{Metric: "process.gpu.utilization", Kind: kind, Value: value}}}
	}
	s := &sample.Sample{Devices: []sample.Device{
		{UUID: "GPU-shared", Processes: []sample.Process{
			utilization(4242, "general", 0.5),
			utilization(notInstrumentedPID, "general", 0.2),
			utilization(notInstrumentedPID+1, "general", 0.1),
			utilization(notInstrumentedPID+1, "encoder", 0.3),
		}},
		{UUID: "GPU-instrumented", Processes: []sample.Process{utilization(4242, "general", 0.9)}},
		{UUID: "GPU-idle"},
	}}

	uninstrumented := map[string]float64{}
	for _, r := range Convert(s, func(pid uint32) *Process {
		if pid >= notInstrumentedPID {
			return nil
		}
		return testResolve(pid)
	}) {
		if r.Metric == attributes.HWGPUUninstrumentedUtilization {
			uninstrumented[r.Device.ID+" "+r.Kind] = r.Value
		}
	}

	assert.InDeltaMapValues(t, map[string]float64{
		"GPU-shared general":       0.3,
		"GPU-shared encoder":       0.3,
		"GPU-instrumented general": 0,
	}, uninstrumented, 1e-9)
}

func TestGroup(t *testing.T) {
	readings := []Reading{
		{Metric: attributes.HWGPUUtilization, Value: 0.2},
		{Metric: attributes.HWEnergy, Value: 100},
		{Metric: attributes.HWGPUUtilization, Value: 0.8},
		{Metric: attributes.HWEnergy, Value: 50},
		{Metric: attributes.HWEnergy, Value: 7, Kind: "other"},
	}

	points := Group(readings, func(r *Reading) string { return r.Kind })
	require.Len(t, points, 3)

	// Gauges keep the highest value, the other instruments add up, and the
	// readings of different metrics or keys stay apart.
	assert.InDelta(t, 0.8, points[0].Value, 1e-9)
	assert.InDelta(t, 150.0, points[1].Value, 1e-9)
	assert.InDelta(t, 7.0, points[2].Value, 1e-9)
	assert.Same(t, &readings[0], points[0].Reading)
}

func TestSnapshot(t *testing.T) {
	snapshot := &Snapshot{}
	assert.Empty(t, snapshot.Load())

	snapshot.Store(SourceNVML, []Reading{{Metric: attributes.HWPower, Value: 1}})
	snapshot.Store(SourceSysfs, []Reading{{Metric: attributes.HWPower, Value: 2}, {Metric: attributes.HWEnergy, Value: 3}})
	assert.Len(t, snapshot.Load(), 3)

	// Each source replaces only its own readings.
	snapshot.Store(SourceNVML, nil)
	assert.Len(t, snapshot.Load(), 2)

	snapshot.Store(SourceSysfs, nil)
	assert.Empty(t, snapshot.Load())
}

func TestGetters(t *testing.T) {
	readings := Convert(testSample(), testResolve)
	device, process := &readings[1], &readings[2]

	for name, expected := range map[attr.Name]string{
		attr.HWID:                  "GPU-aaaa",
		attr.HWType:                "gpu",
		attr.HWName:                "Tesla T4",
		attr.HWModel:               "Tesla T4",
		attr.HWVendor:              "nvidia",
		attr.HWDriverVersion:       "570.86.15",
		attr.HWGPUTask:             "general",
		attr.ProcessExecutableName: "",
		attr.K8sPodName:            "",
	} {
		get, ok := StringGetters(name)
		require.True(t, ok)
		assert.Equal(t, expected, get(device), "attribute %s of a device reading", name)
	}

	for name, expected := range map[attr.Name]string{
		attr.ProcessPID:            "4242",
		attr.ProcessExecutableName: "trainer",
		attr.ServiceName:           "training",
		attr.ServiceNamespace:      "ml",
		attr.ServiceInstanceID:     "trainer-0:4242",
		attr.K8sPodName:            "trainer-0",
	} {
		get, ok := StringGetters(name)
		require.True(t, ok)
		assert.Equal(t, expected, get(process), "attribute %s of a process reading", name)
	}

	// Neither exporter accepts text that is not valid UTF-8.
	name, _ := StringGetters(attr.HWName)
	assert.Equal(t, "Radeon", name(&Reading{Device: &Device{Name: "Radeon\xff"}}))

	pid, ok := Getters(attr.ProcessPID)
	require.True(t, ok)
	assert.Equal(t, int64(4242), pid(process).Value.AsInt64())

	// Only a MIG device has a parent: the others omit it in OpenTelemetry.
	parent, ok := Getters(attr.HWParent)
	require.True(t, ok)
	assert.False(t, parent(device).Valid())
	mig := &Reading{Device: &Device{ID: "MIG-bbbb", Parent: "GPU-aaaa"}}
	assert.Equal(t, "GPU-aaaa", parent(mig).Value.AsString())
}
