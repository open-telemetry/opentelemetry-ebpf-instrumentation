// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
	"go.opentelemetry.io/obi/pkg/internal/nvml/sample"
)

const gib = 1 << 30

func write(buf *byte, length uint32, text string) {
	copy(unsafe.Slice(buf, length), text+"\x00")
}

// requiredOnly is an NVML library that has none of the optional functions.
func requiredOnly() *library {
	lib := &library{
		Init:         func() int32 { return nvmlSuccess },
		Shutdown:     func() int32 { return nvmlSuccess },
		ErrorString:  func(int32) string { return "fake error" },
		DeviceCount:  func(count *uint32) int32 { *count = 1; return nvmlSuccess },
		DeviceHandle: func(index uint32, device *uintptr) int32 { *device = uintptr(index) + 1; return nvmlSuccess },
		DeviceUUID: func(_ uintptr, buf *byte, length uint32) int32 {
			write(buf, length, "GPU-fake")
			return nvmlSuccess
		},
	}
	stubMissing(lib)
	return lib
}

// fakeLibrary is an NVML library with one GPU and two processes, one of
// which hides its memory usage.
func fakeLibrary() *library {
	lib := requiredOnly()

	lib.DriverVersion = func(buf *byte, length uint32) int32 { write(buf, length, "570.86.15"); return nvmlSuccess }
	lib.DeviceName = func(_ uintptr, buf *byte, length uint32) int32 { write(buf, length, "Tesla T4"); return nvmlSuccess }
	lib.UtilizationRates = func(_ uintptr, u *nvmlUtilization) int32 { u.gpu, u.memory = 75, 33; return nvmlSuccess }
	lib.EncoderUtilization = func(_ uintptr, u, _ *uint32) int32 { *u = 10; return nvmlSuccess }
	lib.DecoderUtilization = func(_ uintptr, u, _ *uint32) int32 { *u = 5; return nvmlSuccess }
	lib.MemoryInfoV2 = func(_ uintptr, m *nvmlMemoryV2) int32 {
		m.used, m.reserved, m.total = 4*gib, gib, 16*gib
		return nvmlSuccess
	}
	lib.PCIeReplays = func(_ uintptr, count *uint32) int32 { *count = 4; return nvmlSuccess }
	lib.FieldValues = func(_ uintptr, count int32, values *nvmlFieldValue) int32 {
		fields := unsafe.Slice(values, count)
		for i := range fields {
			fields[i].valueType = valueTypeUnsignedInt
			fields[i].value = map[uint32]uint64{
				fieldMemoryTemperature: 70,
				fieldRetiredSingleBit:  5,
				fieldRetiredDoubleBit:  2,
				fieldRetiredPending:    0,
			}[fields[i].fieldID]
		}
		return nvmlSuccess
	}
	lib.PowerUsage = func(_ uintptr, mw *uint32) int32 { *mw = 68500; return nvmlSuccess }
	lib.EnforcedPowerLimit = func(_ uintptr, mw *uint32) int32 { *mw = 70000; return nvmlSuccess }
	lib.FanSpeed = func(_ uintptr, percent *uint32) int32 { *percent = 35; return nvmlSuccess }
	lib.TotalEnergy = func(_ uintptr, mj *uint64) int32 { *mj = 1234500; return nvmlSuccess }
	lib.Temperature = func(_ uintptr, _ int32, c *uint32) int32 { *c = 61; return nvmlSuccess }
	lib.TemperatureThreshold = func(_ uintptr, threshold int32, c *uint32) int32 {
		*c = map[int32]uint32{temperatureThresholdSlowdown: 85, temperatureThresholdShutdown: 96}[threshold]
		return nvmlSuccess
	}
	lib.ClockInfo = func(_ uintptr, clock int32, mhz *uint32) int32 {
		*mhz = map[int32]uint32{clockGraphics: 1500, clockSM: 1590, clockMemory: 5001}[clock]
		return nvmlSuccess
	}
	lib.ThrottleReasons = func(_ uintptr, reasons *uint64) int32 { *reasons = 0x20; return nvmlSuccess }
	lib.ECCErrors = func(_ uintptr, errorType, _ int32, count *uint64) int32 {
		*count = map[int32]uint64{memoryErrorCorrected: 3, memoryErrorUncorrected: 1}[errorType]
		return nvmlSuccess
	}
	lib.RemappedRows = func(_ uintptr, corrected, uncorrected, pending, _ *uint32) int32 {
		*corrected, *uncorrected, *pending = 2, 1, 1
		return nvmlSuccess
	}
	lib.ComputeProcesses = func(_ uintptr, count *uint32, infos *nvmlProcessInfo) int32 {
		if *count < 2 {
			*count = 2
			return nvmlInsufficientSize
		}
		processes := unsafe.Slice(infos, *count)
		processes[0] = nvmlProcessInfo{pid: 4242, usedGPUMemory: gib}
		processes[1] = nvmlProcessInfo{pid: 4243, usedGPUMemory: valueNotAvailable}
		*count = 2
		return nvmlSuccess
	}
	lib.ProcessUtilization = func(_ uintptr, samples *nvmlProcessUtilization, count *uint32, _ uint64) int32 {
		if samples == nil {
			*count = 1
			return nvmlInsufficientSize
		}
		*samples = nvmlProcessUtilization{pid: 4242, smUtil: 50, encUtil: 7, decUtil: 9}
		*count = 1
		return nvmlSuccess
	}
	// The driver took one sample since each read, unlike the current utilizations.
	lib.DeviceSamples = func(_ uintptr, samplingType int32, since uint64, valueType, count *uint32, samples *nvmlSample) int32 {
		*valueType = valueTypeUnsignedInt
		if samples == nil {
			*count = 1
			return nvmlSuccess
		}
		percent := map[int32]uint64{
			samplingGPUUtilization:     80,
			samplingMemoryUtilization:  40,
			samplingEncoderUtilization: 20,
			samplingDecoderUtilization: 10,
		}[samplingType]
		*samples = nvmlSample{timeStamp: since + 1, value: percent}
		*count = 1
		return nvmlSuccess
	}
	lib.EventSetCreate = func(set *uintptr) int32 { *set = 1; return nvmlSuccess }
	lib.RegisterEvents = func(uintptr, uint64, uintptr) int32 { return nvmlSuccess }

	pending := 2
	lib.EventSetWait = func(_ uintptr, data *nvmlEventData, _ uint32) int32 {
		if pending == 0 {
			return nvmlNotFound
		}
		pending--
		*data = nvmlEventData{device: 1, eventType: eventTypeXidCriticalError, eventData: 79}
		return nvmlSuccess
	}

	return lib
}

func valuesOf(values []sample.Value) map[string]float64 {
	out := map[string]float64{}
	for _, v := range values {
		out[v.Metric+"/"+v.Kind] = v.Value
	}
	return out
}

func TestSample(t *testing.T) {
	c, err := newCollector(fakeLibrary())
	require.NoError(t, err)

	s := c.sample()
	assert.Equal(t, "570.86.15", s.DriverVersion)
	require.Len(t, s.Devices, 1)

	dev := s.Devices[0]
	assert.Equal(t, "GPU-fake", dev.UUID)
	assert.Equal(t, "Tesla T4", dev.Name)

	values := valuesOf(dev.Values)
	for metric, expected := range map[string]float64{
		"hw.gpu.utilization/general":                 0.80,
		"hw.gpu.utilization/encoder":                 0.20,
		"hw.gpu.utilization/decoder":                 0.10,
		"hw.gpu.memory.usage/":                       4 * gib,
		"hw.gpu.memory.limit/":                       16 * gib,
		"hw.gpu.memory.utilization/":                 0.25,
		"hw.gpu.memory.controller.utilization/":      0.40,
		"hw.gpu.memory.reserved/":                    gib,
		"hw.power/":                                  68.5,
		"hw.power.limit/max":                         70,
		"hw.energy/":                                 1234.5,
		"hw.fan.speed_ratio/":                        0.35,
		"hw.temperature/die":                         61,
		"hw.temperature/mem":                         70,
		"hw.temperature.limit/high.degraded":         85,
		"hw.temperature.limit/high.critical":         96,
		"hw.gpu.speed/graphics":                      1.5e9,
		"hw.gpu.speed/sm":                            1.59e9,
		"hw.gpu.speed/memory":                        5.001e9,
		"hw.gpu.clock.throttled/sw_thermal_slowdown": 1,
		"hw.gpu.clock.throttled/hw_slowdown":         0,
		"hw.errors/corrected":                        3,
		"hw.errors/uncorrected":                      1,
		"hw.errors/pcie_replay":                      4,
		"hw.gpu.memory.remapped_rows/corrected":      2,
		"hw.gpu.memory.remapped_rows/uncorrected":    1,
		"hw.gpu.memory.retired_pages/corrected":      5,
		"hw.gpu.memory.retired_pages/uncorrected":    2,
		"hw.status/ok":                               0,
		"hw.status/predicted_failure":                1,
		"hw.status/failed":                           0,
		"hw.gpu.xid.errors/79":                       2,
	} {
		assert.InDelta(t, expected, values[metric], 1e-3, metric)
	}

	require.Len(t, dev.Processes, 2)
	assert.InDeltaMapValues(t, map[string]float64{
		"process.gpu.memory.usage/":       gib,
		"process.gpu.utilization/general": 0.5,
		"process.gpu.utilization/encoder": 0.07,
		"process.gpu.utilization/decoder": 0.09,
	}, valuesOf(dev.Processes[0].Values), 1e-9)

	// A process without memory usage or utilization samples did not use the GPU since the previous sample.
	assert.Equal(t, map[string]float64{
		"process.gpu.utilization/general": 0,
		"process.gpu.utilization/encoder": 0,
		"process.gpu.utilization/decoder": 0,
	}, valuesOf(dev.Processes[1].Values))

	// The Xid errors are counted since the helper started.
	assert.InDelta(t, 2.0, valuesOf(c.sample().Devices[0].Values)["hw.gpu.xid.errors/79"], 1e-9)
}

// Every metric that the helper writes is one that OBI reports. The other way
// around, OBI reports a metric that NVML lacks: the fan speed in revolutions
// per minute, which the AMD and Intel drivers report, and the metrics that OBI
// adds up from the process metrics.
func TestSampleWritesEveryMetric(t *testing.T) {
	c, err := newCollector(fakeLibrary())
	require.NoError(t, err)

	s := c.sample()
	written := map[string]bool{}
	for _, v := range s.Devices[0].Values {
		written[v.Metric] = true
	}
	for _, v := range s.Devices[0].Processes[0].Values {
		written[v.Metric] = true
	}

	reported := map[string]bool{}
	for _, m := range gpuolly.Metrics {
		reported[m.Name.OTEL] = true
	}
	delete(reported, attributes.HWFanSpeed.OTEL)
	delete(reported, attributes.HWGPUUninstrumentedUtilization.OTEL)
	delete(reported, attributes.HWGPUUninstrumentedMemoryUsage.OTEL)
	assert.Equal(t, reported, written)
}

// A GPU older than Ampere retires memory pages instead of remapping rows, and
// is predicted to fail while a page waits for a reset to be retired.
func TestSampleReportsThePendingPageRetirements(t *testing.T) {
	for _, pending := range []uint64{0, 1} {
		lib := requiredOnly()
		lib.PowerUsage = func(_ uintptr, mw *uint32) int32 { *mw = 68500; return nvmlSuccess }
		lib.FieldValues = func(_ uintptr, count int32, values *nvmlFieldValue) int32 {
			fields := unsafe.Slice(values, count)
			for i := range fields {
				fields[i].valueType = valueTypeUnsignedLongLong
				fields[i].value = map[uint32]uint64{fieldRetiredSingleBit: 3, fieldRetiredDoubleBit: 1, fieldRetiredPending: pending}[fields[i].fieldID]
			}
			return nvmlSuccess
		}

		c, err := newCollector(lib)
		require.NoError(t, err)

		values := valuesOf(c.sample().Devices[0].Values)
		for metric, expected := range map[string]float64{
			"hw.gpu.memory.retired_pages/corrected":   3,
			"hw.gpu.memory.retired_pages/uncorrected": 1,
			"hw.status/ok":                float64(1 - pending),
			"hw.status/predicted_failure": float64(pending),
			"hw.status/failed":            0,
		} {
			assert.InDelta(t, expected, values[metric], 1e-9, "%s with %d pending", metric, pending)
		}
		assert.NotContains(t, values, "hw.gpu.memory.remapped_rows/corrected")
	}
}

// A GPU in MIG mode reports its MIG devices as GPUs of their own, with their
// memory, their processes and their Xid errors.
func TestSampleReportsTheMIGDevices(t *testing.T) {
	const gpu, first, second = uintptr(1), uintptr(101), uintptr(102)
	const xidGPU, xidMIG, xidGPUInstance = 79, 43, 31

	lib := requiredOnly()
	lib.DeviceUUID = func(device uintptr, buf *byte, length uint32) int32 {
		write(buf, length, map[uintptr]string{gpu: "GPU-a100", first: "MIG-first", second: "MIG-second"}[device])
		return nvmlSuccess
	}
	lib.DeviceName = func(device uintptr, buf *byte, length uint32) int32 {
		write(buf, length, map[uintptr]string{gpu: "A100", first: "A100 MIG 1g.10gb", second: "A100 MIG 2g.20gb"}[device])
		return nvmlSuccess
	}
	lib.MIGMode = func(_ uintptr, current, _ *uint32) int32 { *current = migModeEnabled; return nvmlSuccess }
	lib.MaxMIGDeviceCount = func(_ uintptr, count *uint32) int32 { *count = 3; return nvmlSuccess }
	lib.MIGDeviceHandle = func(_ uintptr, index uint32, migDevice *uintptr) int32 {
		const notFound = 6 // the index has no MIG device
		handle, ok := map[uint32]uintptr{0: first, 2: second}[index]
		if !ok {
			return notFound
		}
		*migDevice = handle
		return nvmlSuccess
	}
	lib.GPUInstanceID = func(migDevice uintptr, id *uint32) int32 {
		*id = map[uintptr]uint32{first: 3, second: 5}[migDevice]
		return nvmlSuccess
	}
	lib.ComputeInstanceID = func(_ uintptr, id *uint32) int32 { *id = 0; return nvmlSuccess }
	lib.PowerUsage = func(_ uintptr, milliwatts *uint32) int32 { *milliwatts = 100000; return nvmlSuccess }
	lib.RemappedRows = func(uintptr, *uint32, *uint32, *uint32, *uint32) int32 { return nvmlNotSupported }
	memory := map[uintptr]struct{ used, total uint64 }{gpu: {3 * gib, 40 * gib}, first: {gib, 10 * gib}, second: {2 * gib, 20 * gib}}
	lib.MemoryInfoV2 = func(device uintptr, m *nvmlMemoryV2) int32 {
		m.used, m.total = memory[device].used, memory[device].total
		return nvmlSuccess
	}
	lib.ComputeProcesses = func(device uintptr, count *uint32, infos *nvmlProcessInfo) int32 {
		listed := map[uintptr][]nvmlProcessInfo{
			gpu:    {{pid: 10, usedGPUMemory: gib}, {pid: 20, usedGPUMemory: 2 * gib}},
			first:  {{pid: 10, usedGPUMemory: gib}},
			second: {{pid: 20, usedGPUMemory: 2 * gib}},
		}[device]
		if infos == nil || int(*count) < len(listed) {
			*count = uint32(len(listed))
			return nvmlInsufficientSize
		}
		copy(unsafe.Slice(infos, *count), listed)
		*count = uint32(len(listed))
		return nvmlSuccess
	}
	events := []nvmlEventData{
		{device: gpu, eventType: eventTypeXidCriticalError, eventData: xidGPU, instance: migInstance{gpu: math.MaxUint32, compute: math.MaxUint32}},
		{device: gpu, eventType: eventTypeXidCriticalError, eventData: xidMIG, instance: migInstance{gpu: 5, compute: 0}},
		{device: gpu, eventType: eventTypeXidCriticalError, eventData: xidGPUInstance, instance: migInstance{gpu: 3, compute: math.MaxUint32}},
	}
	lib.EventSetCreate = func(set *uintptr) int32 { *set = 1; return nvmlSuccess }
	lib.RegisterEvents = func(uintptr, uint64, uintptr) int32 { return nvmlSuccess }
	lib.EventSetWait = func(_ uintptr, data *nvmlEventData, _ uint32) int32 {
		if len(events) == 0 {
			return nvmlNotFound
		}
		*data, events = events[0], events[1:]
		return nvmlSuccess
	}

	c, err := newCollector(lib)
	require.NoError(t, err)

	s := c.sample()
	require.Len(t, s.Devices, 3)
	parent, one, two := s.Devices[0], s.Devices[1], s.Devices[2]

	assert.Equal(t, "GPU-a100", parent.UUID)
	assert.Empty(t, parent.Parent)
	// The processes are reported on the MIG devices they run on.
	assert.Empty(t, parent.Processes)
	assert.Equal(t, map[string]float64{
		"hw.gpu.memory.usage/":       3 * gib,
		"hw.gpu.memory.limit/":       40 * gib,
		"hw.gpu.memory.reserved/":    0,
		"hw.gpu.memory.utilization/": 0.075,
		"hw.power/":                  100,
		"hw.gpu.xid.errors/79":       1,
	}, valuesOf(parent.Values), "a GPU in MIG mode reports no health, as NVML hides its remapped rows")

	assert.Equal(t, sample.Device{
		UUID: "MIG-first", Parent: "GPU-a100", Name: "A100 MIG 1g.10gb",
		Values: []sample.Value{
			{Metric: "hw.gpu.memory.usage", Value: gib},
			{Metric: "hw.gpu.memory.reserved", Value: 0},
			{Metric: "hw.gpu.memory.limit", Value: 10 * gib},
			{Metric: "hw.gpu.memory.utilization", Value: 0.1},
			{Metric: "hw.gpu.xid.errors", Kind: "31", Value: 1},
		},
		Processes: []sample.Process{{PID: 10, Values: []sample.Value{{Metric: "process.gpu.memory.usage", Value: gib}}}},
	}, one)

	assert.Equal(t, "MIG-second", two.UUID)
	assert.Equal(t, "GPU-a100", two.Parent)
	assert.InDelta(t, 1.0, valuesOf(two.Values)["hw.gpu.xid.errors/43"], 1e-9)
	require.Len(t, two.Processes, 1)
	assert.Equal(t, uint32(20), two.Processes[0].PID)

	// The errors of a destroyed MIG device do not move to its GPU.
	lib.MaxMIGDeviceCount = func(_ uintptr, count *uint32) int32 { *count = 1; return nvmlSuccess }
	s = c.sample()
	require.Len(t, s.Devices, 2)
	assert.NotContains(t, valuesOf(s.Devices[0].Values), "hw.gpu.xid.errors/43")
}

func TestEventMIGDevice(t *testing.T) {
	const gpu, first, second, third = uintptr(1), uintptr(101), uintptr(102), uintptr(103)
	dev := device{handle: gpu, migDevices: []migDevice{
		{handle: first, uuid: "MIG-first", instance: migInstance{gpu: 1, compute: 0}},
		{handle: second, uuid: "MIG-second", instance: migInstance{gpu: 2, compute: 0}},
		{handle: third, uuid: "MIG-third", instance: migInstance{gpu: 2, compute: 1}},
	}}

	for _, tc := range []struct {
		name string
		data nvmlEventData
		uuid string
	}{
		{name: "compute instance", data: nvmlEventData{device: gpu, instance: migInstance{gpu: 2, compute: 1}}, uuid: "MIG-third"},
		{name: "GPU instance of one MIG device", data: nvmlEventData{device: gpu, instance: migInstance{gpu: 1, compute: math.MaxUint32}}, uuid: "MIG-first"},
		{name: "GPU instance of two MIG devices", data: nvmlEventData{device: gpu, instance: migInstance{gpu: 2, compute: math.MaxUint32}}},
		{name: "no instance", data: nvmlEventData{device: gpu, instance: migInstance{gpu: math.MaxUint32, compute: math.MaxUint32}}},
		{name: "another GPU", data: nvmlEventData{device: 2, instance: migInstance{gpu: 1, compute: 0}}},
	} {
		assert.Equal(t, tc.uuid, eventMIGDevice(dev, &tc.data), tc.name)
	}
}

func TestSampleWithoutOptionalFunctions(t *testing.T) {
	c, err := newCollector(requiredOnly())
	require.NoError(t, err)

	s := c.sample()
	require.Len(t, s.Devices, 1)
	assert.Empty(t, s.Devices[0].Processes)

	// A GPU that reports nothing else is still listed, but not as healthy: nothing confirms it is.
	assert.Empty(t, s.Devices[0].Values)
}

// A GPU that cannot answer is not reported as healthy: nothing confirms it is.
func TestSampleOmitsTheHealthOfAGPUThatFailsToAnswer(t *testing.T) {
	for _, tc := range []struct {
		rows     int32
		answered bool
		limit    bool
		health   int
	}{
		{rows: nvmlSuccess, health: 3},
		{rows: nvmlNotSupported, answered: true, health: 3},
		// NVML reports that a GPU does not remap rows without asking it.
		{rows: nvmlNotSupported, health: 0},
		// The driver can report a limit of a GPU that is gone.
		{rows: nvmlNotSupported, limit: true, health: 0},
		{rows: nvmlNotFound, answered: true, health: 0},
	} {
		lib := requiredOnly()
		lib.RemappedRows = func(_ uintptr, _, _, _, _ *uint32) int32 { return tc.rows }
		if tc.answered {
			lib.PowerUsage = func(_ uintptr, mw *uint32) int32 { *mw = 68500; return nvmlSuccess }
		}
		if tc.limit {
			lib.EnforcedPowerLimit = func(_ uintptr, mw *uint32) int32 { *mw = 70000; return nvmlSuccess }
		}

		c, err := newCollector(lib)
		require.NoError(t, err)

		states := 0
		for _, v := range c.sample().Devices[0].Values {
			if v.Metric == "hw.status" {
				states++
			}
		}
		assert.Equal(t, tc.health, states, "NVML returned %d, the GPU answered: %t, limit: %t", tc.rows, tc.answered, tc.limit)
	}
}

// One GPU that fell off the bus, or that NVML cannot identify, does not keep
// the others from being read, and it is read again once it answers.
func TestSampleSkipsTheGPUsThatCannotBeOpened(t *testing.T) {
	const gpuIsLost = 15 // NVML_ERROR_GPU_IS_LOST

	lost := true
	lib := requiredOnly()
	lib.DeviceCount = func(count *uint32) int32 { *count = 3; return nvmlSuccess }
	lib.DeviceHandle = func(index uint32, device *uintptr) int32 {
		if index == 1 && lost {
			return gpuIsLost
		}
		*device = uintptr(index) + 1
		return nvmlSuccess
	}
	lib.DeviceUUID = func(device uintptr, buf *byte, length uint32) int32 {
		if device == 3 {
			return nvmlNotSupported
		}
		write(buf, length, fmt.Sprintf("GPU-%d", device))
		return nvmlSuccess
	}
	var registered []uintptr
	lib.EventSetCreate = func(set *uintptr) int32 { *set = 1; return nvmlSuccess }
	lib.RegisterEvents = func(device uintptr, _ uint64, _ uintptr) int32 {
		registered = append(registered, device)
		return nvmlSuccess
	}

	uuids := func(s sample.Sample) []string {
		var out []string
		for _, dev := range s.Devices {
			out = append(out, dev.UUID)
		}
		return out
	}

	c, err := newCollector(lib)
	require.NoError(t, err)

	s := c.sample()
	assert.Equal(t, []string{"GPU-1"}, uuids(s))
	assert.Equal(t, []string{"GPU 1: opening the device: fake error", "GPU 2: reading its UUID failed"}, s.DeviceErrors)

	// A GPU that answers again is opened after the next sample, and reported
	// from the one after, which covers a whole interval.
	lost = false
	assert.Equal(t, []string{"GPU-1"}, uuids(c.sample()))
	s = c.sample()
	assert.Equal(t, []string{"GPU-1", "GPU-2"}, uuids(s))
	assert.Equal(t, []string{"GPU 2: reading its UUID failed"}, s.DeviceErrors)
	// Its Xid errors are counted from when it is opened.
	assert.Equal(t, []uintptr{1, 2}, registered)
}

func TestBindLibrary(t *testing.T) {
	_, err := bindLibrary(func(string) uintptr { return 0 })
	require.ErrorContains(t, err, "nvmlInit_v2")

	required := map[string]bool{
		"nvmlInit_v2": true, "nvmlShutdown": true, "nvmlErrorString": true,
		"nvmlDeviceGetCount_v2": true, "nvmlDeviceGetHandleByIndex_v2": true, "nvmlDeviceGetUUID": true,
	}
	lib, err := bindLibrary(func(symbol string) uintptr {
		if required[symbol] {
			return 1
		}
		return 0
	})
	require.NoError(t, err)

	// The library is never called here: the required functions point to a fake address.
	var power uint32
	assert.Equal(t, int32(nvmlNotSupported), lib.PowerUsage(1, &power))
	assert.Equal(t, int32(nvmlNotSupported), lib.ComputeProcesses(1, &power, nil))
}

func TestMemoryTemperatureValueTypes(t *testing.T) {
	for _, test := range []struct {
		field    nvmlFieldValue
		expected *float64
	}{
		{nvmlFieldValue{valueType: valueTypeUnsignedInt, value: 70}, new(70.0)},
		{nvmlFieldValue{valueType: valueTypeSignedInt, value: uint64(uint32(0xFFFFFFFF))}, new(-1.0)},
		{nvmlFieldValue{valueType: valueTypeUnsignedLongLong, value: 71}, new(71.0)},
		{nvmlFieldValue{valueType: valueTypeDouble, value: math.Float64bits(72.5)}, new(72.5)},
		{nvmlFieldValue{valueType: valueTypeUnsignedLong, value: 73}, new(73.0)},
		{nvmlFieldValue{valueType: valueTypeSignedLongLong, value: math.MaxUint64 - 1}, new(-2.0)},
		{nvmlFieldValue{valueType: valueTypeUnsignedShort, value: 0xFFFF004A}, new(74.0)},
		{nvmlFieldValue{valueType: valueTypeUnsignedInt, nvmlReturn: nvmlNotSupported}, nil},
		// A value type that NVML added later is not read.
		{nvmlFieldValue{valueType: valueTypeUnsignedShort + 1, value: 75}, nil},
	} {
		lib := requiredOnly()
		lib.FieldValues = func(_ uintptr, _ int32, field *nvmlFieldValue) int32 {
			*field = test.field
			return nvmlSuccess
		}

		c := &collector{lib: lib}
		assert.Equal(t, test.expected, c.memoryTemperature(1))
	}
}

func TestLibraryPaths(t *testing.T) {
	// Without a driver root, the loader search path comes first, then the known roots.
	paths := libraryPaths("")
	assert.Equal(t, libraryName, paths[0])
	assert.Contains(t, paths, "/run/nvidia/driver/usr/lib64/"+libraryName)
	assert.Contains(t, paths, "/home/kubernetes/bin/nvidia/lib64/"+libraryName)
	assert.Contains(t, paths, "/opt/nvidia/lib64/"+libraryName)
	assert.Contains(t, paths, "/usr/local/nvidia/lib64/"+libraryName)

	// A driver root replaces every other location.
	paths = libraryPaths("/opt/nvidia")
	assert.Len(t, paths, 3)
	for _, path := range paths {
		assert.True(t, strings.HasPrefix(path, "/opt/nvidia/"), path)
	}
}

const (
	second = uint64(time.Second / time.Microsecond)

	// The samples that the driver keeps on a Tesla T4.
	keptSamples = 72

	unknownError = 999 // NVML_ERROR_UNKNOWN
)

// fakeDriver samples a GPU that only process 4242 uses, once per period, idle
// or not, and keeps the last keptSamples. Like NVML, it reports the
// utilization of the process averaged over all the samples after the
// timestamp it is given. The memory controller is busy half as much.
type fakeDriver struct {
	period, now uint64
	// busy returns the utilization, in percent, of the nth sample.
	busy func(n uint64) uint64
	// processesError and memoryError are returned instead of the utilization
	// of the processes and of the memory samples, unless they are nvmlSuccess.
	processesError, memoryError int32
	// afterGPURead runs after each read of the GPU samples, unless it is nil.
	afterGPURead func()
}

// kept returns the numbers of the first and the last sample after since that the driver keeps.
func (d *fakeDriver) kept(since uint64) (first, last uint64) {
	first, last = since/d.period+1, d.now/d.period
	if last >= keptSamples {
		first = max(first, last-keptSamples+1)
	}
	return first, last
}

func (d *fakeDriver) deviceSamples(_ uintptr, samplingType int32, since uint64, valueType, count *uint32, samples *nvmlSample) int32 {
	divisor := map[int32]uint64{samplingGPUUtilization: 1, samplingMemoryUtilization: 2}[samplingType]
	first, last := d.kept(since)
	switch {
	case divisor == 0:
		return nvmlNotSupported
	case samplingType == samplingMemoryUtilization && d.memoryError != nvmlSuccess:
		return d.memoryError
	case first > last:
		return nvmlNotFound
	}

	*valueType = valueTypeUnsignedInt
	n := uint32(last - first + 1)
	switch {
	case samples == nil:
		*count = n
		return nvmlSuccess
	case *count < n:
		*count = n
		return nvmlInsufficientSize
	}

	out := unsafe.Slice(samples, n)
	for i := range out {
		number := first + uint64(i)
		out[i] = nvmlSample{timeStamp: number * d.period, value: d.busy(number) / divisor}
	}
	*count = n

	if samplingType == samplingGPUUtilization && d.afterGPURead != nil {
		d.afterGPURead()
	}
	return nvmlSuccess
}

func (d *fakeDriver) processUtilization(_ uintptr, samples *nvmlProcessUtilization, count *uint32, since uint64) int32 {
	first, last := d.kept(since)
	switch {
	case d.processesError != nvmlSuccess:
		return d.processesError
	case first > last:
		return nvmlNotFound
	case samples == nil:
		*count = 1
		return nvmlInsufficientSize
	}

	var sum uint64
	for n := first; n <= last; n++ {
		sum += d.busy(n)
	}
	*samples = nvmlProcessUtilization{pid: 4242, smUtil: uint32(sum / (last - first + 1))}
	*count = 1
	return nvmlSuccess
}

func newDriverCollector(t *testing.T, d *fakeDriver) *collector {
	t.Helper()

	lib := fakeLibrary()
	lib.DeviceSamples = d.deviceSamples
	lib.ProcessUtilization = d.processUtilization
	c, err := newCollector(lib)
	require.NoError(t, err)

	return c
}

// generalUtilization returns the utilization of the GPU and of the process that uses it, if any.
func generalUtilization(s sample.Sample) map[string]float64 {
	dev := s.Devices[0]
	out := map[string]float64{"gpu": valuesOf(dev.Values)["hw.gpu.utilization/general"]}
	if v, ok := valuesOf(dev.Processes[0].Values)["process.gpu.utilization/general"]; ok {
		out["process"] = v
	}
	return out
}

func every(period, until uint64) []uint64 {
	var polls []uint64
	for at := period; at <= until; at += period {
		polls = append(polls, at)
	}
	return polls
}

// The utilization is the average of the samples that the driver took since
// the previous sample, however the reads line up with them.
func TestUtilizationIsTheAverageOfTheDriverSamples(t *testing.T) {
	busy := func(uint64) uint64 { return 100 }
	burstAt := func(sample uint64) func(n uint64) uint64 {
		return func(n uint64) uint64 {
			if n == sample {
				return 90
			}
			return 0
		}
	}

	for _, tc := range []struct {
		name          string
		period, until uint64
		busy          func(n uint64) uint64
		polls         []uint64
		expected      float64
	}{
		{name: "reads faster than the driver samples", period: second, until: 10 * second, busy: busy, polls: every(second/10, 10*second), expected: 1},
		{name: "reads that miss a sample and get two", period: second, until: 10 * second, busy: busy, polls: []uint64{9 * second / 10, 21 * second / 10, 29 * second / 10, 41 * second / 10}, expected: 1},
		{name: "a burst read by fast reads", period: second, until: 10 * second, busy: burstAt(3), polls: every(second/10, 10*second), expected: 0.09},
		{name: "a burst read late", period: second, until: 10 * second, busy: burstAt(3), expected: 0.09},
		{name: "a burst after more idle time than the driver keeps", period: second / 5, until: 100 * second, busy: burstAt(400), polls: every(second, 100*second), expected: 0.0018},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &fakeDriver{period: tc.period, busy: tc.busy}
			c := newDriverCollector(t, d)
			c.sample()

			for _, at := range tc.polls {
				d.now = at
				c.pollUtilization()
			}
			d.now = tc.until

			assert.InDeltaMapValues(t, map[string]float64{"gpu": tc.expected, "process": tc.expected}, generalUtilization(c.sample()), 1e-9)
		})
	}
}

// Without a new sample of the driver, such as with an interval shorter than
// its sample period, the utilization of the processes is not measured, and
// the GPU reports its current value.
func TestUtilizationWithoutNewDriverSamples(t *testing.T) {
	d := &fakeDriver{period: second, busy: func(uint64) uint64 { return 100 }}
	c := newDriverCollector(t, d)

	d.now = second / 2
	assert.Equal(t, map[string]float64{"gpu": 0.75}, generalUtilization(c.sample()))

	d.now = second
	assert.Equal(t, map[string]float64{"gpu": 1, "process": 1}, generalUtilization(c.sample()))
}

// The samples whose processes cannot be read before the sample are left out of
// the utilization of the processes, which a sample without any omits, and the
// GPU still averages them.
func TestUtilizationOfProcessesThatCannotBeRead(t *testing.T) {
	d := &fakeDriver{period: second, busy: func(n uint64) uint64 { return 10 * n }}
	c := newDriverCollector(t, d)
	c.sample()

	d.now = second
	c.pollUtilization()
	d.now, d.processesError = 2*second, unknownError
	c.pollUtilization()
	d.now = 3 * second
	assert.InDeltaMapValues(t, map[string]float64{"gpu": 0.2, "process": 0.1}, generalUtilization(c.sample()), 1e-9)

	d.now, d.processesError = 4*second, nvmlSuccess
	assert.InDeltaMapValues(t, map[string]float64{"gpu": 0.4, "process": 0.4}, generalUtilization(c.sample()), 1e-9)

	d.now, d.processesError = 5*second, unknownError
	assert.Equal(t, map[string]float64{"gpu": 0.5}, generalUtilization(c.sample()))
}

// A read that fails is tried again by the next poll, which still counts the
// samples that it missed.
func TestUtilizationAfterAFailedRead(t *testing.T) {
	d := &fakeDriver{period: second, busy: func(n uint64) uint64 { return 10 * n }}
	c := newDriverCollector(t, d)
	c.sample()

	d.now, d.processesError, d.memoryError = second, unknownError, unknownError
	c.pollUtilization()
	d.now, d.processesError, d.memoryError = 2*second, nvmlSuccess, nvmlSuccess

	s := c.sample()
	assert.InDeltaMapValues(t, map[string]float64{"gpu": 0.15, "process": 0.15}, generalUtilization(s), 1e-9)
	assert.InDelta(t, 0.075, valuesOf(s.Devices[0].Values)["hw.gpu.memory.controller.utilization/"], 1e-9)
}

// A sample that the driver takes after the GPU samples were read makes the
// entries of the processes cover more samples than were read, so the next
// poll reads the processes again. The other utilizations leave it to the next
// poll too.
func TestUtilizationOfASampleTakenDuringAPoll(t *testing.T) {
	d := &fakeDriver{period: second, busy: func(n uint64) uint64 { return 10 * n }}
	c := newDriverCollector(t, d)
	c.sample()

	d.now = second
	d.afterGPURead = func() {
		d.now, d.afterGPURead = 2*second, nil
	}
	c.pollUtilization()

	s := c.sample()
	assert.InDeltaMapValues(t, map[string]float64{"gpu": 0.15, "process": 0.15}, generalUtilization(s), 1e-9)
	assert.InDelta(t, 0.075, valuesOf(s.Devices[0].Values)["hw.gpu.memory.controller.utilization/"], 1e-9)
}

// When the driver keeps as many samples as it can, a sample that it takes
// during a poll pushes the oldest one out, so the number of samples stays the
// same while the entries of the processes cover other samples. The new sample
// is counted once, and only the GPU counts the one pushed out.
func TestUtilizationOfASampleTakenDuringAPollWhenTheBufferIsFull(t *testing.T) {
	d := &fakeDriver{period: second, busy: func(n uint64) uint64 {
		if n == keptSamples+1 {
			return keptSamples
		}
		return 0
	}}
	c := newDriverCollector(t, d)

	d.now = keptSamples * second
	d.afterGPURead = func() {
		d.now, d.afterGPURead = d.now+second, nil
	}
	c.pollUtilization()

	assert.InDeltaMapValues(t, map[string]float64{"gpu": 0.72 / 73, "process": 0.01}, generalUtilization(c.sample()), 1e-9)
}

// A process that starts to use the GPU between the two calls of a read does not make it fail.
func TestUtilizationOfAProcessThatStartsDuringARead(t *testing.T) {
	lib := fakeLibrary()
	lib.ProcessUtilization = func(_ uintptr, samples *nvmlProcessUtilization, count *uint32, _ uint64) int32 {
		if samples == nil {
			*count = 1
			return nvmlInsufficientSize
		}
		if *count < 2 {
			*count = 2
			return nvmlInsufficientSize
		}

		entries := unsafe.Slice(samples, *count)
		entries[0] = nvmlProcessUtilization{pid: 4242, smUtil: 50}
		entries[1] = nvmlProcessUtilization{pid: 4243, smUtil: 20}
		*count = 2
		return nvmlSuccess
	}

	c, err := newCollector(lib)
	require.NoError(t, err)

	processes := c.sample().Devices[0].Processes
	require.Len(t, processes, 2)
	assert.InDelta(t, 0.5, valuesOf(processes[0].Values)["process.gpu.utilization/general"], 1e-9)
	assert.InDelta(t, 0.2, valuesOf(processes[1].Values)["process.gpu.utilization/general"], 1e-9)
}

// The utilization of a process that NVML reports more than once stays a fraction.
func TestUtilizationOfAProcessThatIsReportedTwice(t *testing.T) {
	lib := fakeLibrary()
	lib.ProcessUtilization = func(_ uintptr, samples *nvmlProcessUtilization, count *uint32, _ uint64) int32 {
		if samples == nil {
			*count = 3
			return nvmlInsufficientSize
		}

		entries := unsafe.Slice(samples, *count)
		entries[0] = nvmlProcessUtilization{pid: 4242, smUtil: 60, encUtil: 10, decUtil: 4}
		entries[1] = nvmlProcessUtilization{pid: 4243, smUtil: 20}
		entries[2] = nvmlProcessUtilization{pid: 4242, smUtil: 80, encUtil: 20, decUtil: 8}
		*count = 3
		return nvmlSuccess
	}

	c, err := newCollector(lib)
	require.NoError(t, err)

	processes := c.sample().Devices[0].Processes
	require.Len(t, processes, 2)
	assert.InDeltaMapValues(t, map[string]float64{
		"process.gpu.memory.usage/":       gib,
		"process.gpu.utilization/general": 0.7,
		"process.gpu.utilization/encoder": 0.15,
		"process.gpu.utilization/decoder": 0.06,
	}, valuesOf(processes[0].Values), 1e-9)
	assert.InDelta(t, 0.2, valuesOf(processes[1].Values)["process.gpu.utilization/general"], 1e-9)
}

func TestUtilizationOfProcessesOmitsTheEnginesThatTheGPULacks(t *testing.T) {
	lib := fakeLibrary()
	driverSamples := lib.DeviceSamples
	lib.DeviceSamples = func(device uintptr, samplingType int32, since uint64, valueType, count *uint32, samples *nvmlSample) int32 {
		if samplingType == samplingEncoderUtilization {
			return nvmlNotSupported
		}
		return driverSamples(device, samplingType, since, valueType, count, samples)
	}
	lib.EncoderUtilization = func(uintptr, *uint32, *uint32) int32 { return nvmlNotSupported }

	c, err := newCollector(lib)
	require.NoError(t, err)

	dev := c.sample().Devices[0]
	assert.NotContains(t, valuesOf(dev.Values), "hw.gpu.utilization/encoder")
	require.Len(t, dev.Processes, 2)
	assert.Equal(t, map[string]float64{
		"process.gpu.utilization/general": 0,
		"process.gpu.utilization/decoder": 0,
	}, valuesOf(dev.Processes[1].Values))
}

func TestReadListBoundsItsBuffer(t *testing.T) {
	_, code := readList(func(count *uint32, entries *nvmlSample) int32 {
		if entries != nil {
			assert.Equal(t, uint32(maxListEntries), *count)
		}
		*count = math.MaxUint32
		return nvmlInsufficientSize
	})
	assert.Equal(t, int32(nvmlInsufficientSize), code)
}

func TestNextSampleTime(t *testing.T) {
	const interval = 30 * time.Second
	due := time.Now()

	for _, tc := range []struct {
		late, expected time.Duration
	}{
		{late: 0, expected: interval},
		{late: time.Second, expected: interval},
		{late: interval, expected: 2 * interval},
		{late: 3*interval + time.Second, expected: 4 * interval},
	} {
		assert.Equal(t, tc.expected, nextSampleTime(due, due.Add(tc.late), interval).Sub(due), "%s late", tc.late)
	}
}

// A process that used the GPU and released its context before the sample is
// still reported, without memory usage, although NVML no longer lists it.
func TestUtilizationOfAProcessThatReleasedTheGPU(t *testing.T) {
	lib := fakeLibrary()
	lib.ComputeProcesses = func(_ uintptr, count *uint32, _ *nvmlProcessInfo) int32 {
		*count = 0
		return nvmlSuccess
	}

	c, err := newCollector(lib)
	require.NoError(t, err)

	processes := c.sample().Devices[0].Processes
	require.Len(t, processes, 1)
	assert.Equal(t, uint32(4242), processes[0].PID)
	assert.InDeltaMapValues(t, map[string]float64{
		"process.gpu.utilization/general": 0.5,
		"process.gpu.utilization/encoder": 0.07,
		"process.gpu.utilization/decoder": 0.09,
	}, valuesOf(processes[0].Values), 1e-9)
}

// Without the samples of the driver, the GPU reports its current utilization,
// and the utilization of its processes is unknown.
func TestUtilizationWithoutDriverSamples(t *testing.T) {
	lib := fakeLibrary()
	lib.DeviceSamples = func(uintptr, int32, uint64, *uint32, *uint32, *nvmlSample) int32 { return nvmlNotSupported }

	c, err := newCollector(lib)
	require.NoError(t, err)

	dev := c.sample().Devices[0]
	assert.InDelta(t, 0.75, valuesOf(dev.Values)["hw.gpu.utilization/general"], 1e-9)
	assert.Equal(t, map[string]float64{"process.gpu.memory.usage/": gib}, valuesOf(dev.Processes[0].Values))
}

func TestSampleListsGraphicsProcesses(t *testing.T) {
	lib := fakeLibrary()
	lib.GraphicsProcesses = func(_ uintptr, count *uint32, infos *nvmlProcessInfo) int32 {
		if *count < 2 {
			*count = 2
			return nvmlInsufficientSize
		}
		processes := unsafe.Slice(infos, *count)
		processes[0] = nvmlProcessInfo{pid: 4242, usedGPUMemory: gib}
		processes[1] = nvmlProcessInfo{pid: 4244, usedGPUMemory: 2 * gib}
		*count = 2
		return nvmlSuccess
	}

	c, err := newCollector(lib)
	require.NoError(t, err)

	var pids []uint32
	processes := c.sample().Devices[0].Processes
	for _, process := range processes {
		pids = append(pids, process.PID)
	}

	// A process that computes and renders is listed once.
	assert.Equal(t, []uint32{4242, 4243, 4244}, pids)
	assert.InDelta(t, 2.0*gib, valuesOf(processes[2].Values)["process.gpu.memory.usage/"], 1e-9)
}
