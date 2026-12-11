// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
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
	lib.GpmQueryDeviceSupport = func(_ uintptr, support *nvmlGpmSupport) int32 {
		support.isSupportedDevice = 1
		return nvmlSuccess
	}
	var handle uintptr
	lib.GpmSampleAlloc = func(out *uintptr) int32 {
		handle++
		*out = handle
		return nvmlSuccess
	}
	lib.GpmSampleFree = func(uintptr) int32 { return nvmlSuccess }
	lib.GpmSampleGet = func(uintptr, uintptr) int32 { return nvmlSuccess }
	lib.GpmMetricsGet = func(req *nvmlGpmMetricsGet) int32 {
		for i := range req.numMetrics {
			if req.metrics[i].metricID == gpmGR0CtxswActivePct {
				req.metrics[i].value = 12.5
			} else {
				req.metrics[i].value = float64(req.metrics[i].metricID)
			}
		}
		return nvmlSuccess
	}
	lib.FieldValues = func(_ uintptr, count int32, first *nvmlFieldValue) int32 {
		fields := unsafe.Slice(first, count)
		for i := range fields {
			f := &fields[i]
			f.valueType = valueTypeUnsignedLongLong
			switch f.fieldID {
			case fieldMemoryTemperature:
				f.value = 70
			case fieldNVLinkCount:
				f.value = 2
			case fieldNVLinkTX, fieldNVLinkRX:
				if f.scopeID != allLinks {
					return nvmlNotSupported
				}
				f.value = uint64(f.fieldID)
			}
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

	c.now = func() time.Time { return c.devices[0].sampled.Add(time.Second) }
	s := c.sample()
	assert.Equal(t, "570.86.15", s.DriverVersion)
	require.Len(t, s.Devices, 1)

	dev := s.Devices[0]
	assert.Equal(t, "GPU-fake", dev.UUID)
	assert.Equal(t, "Tesla T4", dev.Name)

	values := valuesOf(dev.Values)
	for metric, expected := range map[string]float64{
		"hw.gpu.utilization/general":                 0.75,
		"hw.gpu.sm.utilization/":                     0.02,
		"hw.gpu.context_switch.utilization/":         0.125,
		"hw.gpu.sm.occupancy/":                       0.03,
		"hw.gpu.pipe.utilization/tensor":             0.05,
		"hw.gpu.pipe.utilization/fp64":               0.11,
		"hw.gpu.pipe.utilization/fp32":               0.12,
		"hw.gpu.pipe.utilization/fp16":               0.13,
		"hw.gpu.memory.bandwidth.utilization/":       0.10,
		"hw.gpu.io/transmit":                         gpmPCIeTX * bytesPerMiB,
		"hw.gpu.io/receive":                          gpmPCIeRX * bytesPerMiB,
		"hw.gpu.interconnect.io/transmit":            0,
		"hw.gpu.interconnect.io/receive":             0,
		"hw.gpu.utilization/encoder":                 0.10,
		"hw.gpu.utilization/decoder":                 0.05,
		"hw.gpu.memory.usage/":                       4 * gib,
		"hw.gpu.memory.limit/":                       16 * gib,
		"hw.gpu.memory.utilization/":                 0.25,
		"hw.gpu.memory.controller.utilization/":      0.33,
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
		"hw.status/ok":                               0,
		"hw.status/predicted_failure":                1,
		"hw.status/failed":                           0,
		"hw.gpu.xid.errors/79":                       2,
	} {
		assert.InDelta(t, expected, values[metric], 1e-3, metric)
	}

	// The utilization is weighted by the time since the collector started, so it is not exact.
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
// per minute, which the AMD and Intel drivers report.
func TestSampleWritesEveryMetric(t *testing.T) {
	c, err := newCollector(fakeLibrary())
	require.NoError(t, err)

	c.now = func() time.Time { return c.devices[0].sampled.Add(time.Second) }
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
	assert.Equal(t, reported, written)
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
		{nvmlFieldValue{valueType: valueTypeUnsignedLong, value: 1 << 40}, new(float64(1 << 40))},
		{nvmlFieldValue{valueType: valueTypeDouble, value: math.Float64bits(72.5)}, new(72.5)},
		{nvmlFieldValue{valueType: valueTypeDouble, value: math.Float64bits(math.NaN())}, nil},
		{nvmlFieldValue{valueType: valueTypeDouble, value: math.Float64bits(math.Inf(1))}, nil},
		{nvmlFieldValue{valueType: valueTypeDouble, value: math.Float64bits(math.Inf(-1))}, nil},
		{nvmlFieldValue{valueType: valueTypeUnsignedInt, nvmlReturn: nvmlNotSupported}, nil},
	} {
		assert.Equal(t, test.expected, test.field.number())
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

// The utilization of a process is the average over the time between two
// samples, not what NVML reports when the sample is taken.
func TestProcessUtilizationIsAveragedBetweenSamples(t *testing.T) {
	lib := fakeLibrary()

	// NVML reports the process twice in the first poll and not at all afterwards.
	polls := 0
	lib.ProcessUtilization = func(_ uintptr, samples *nvmlProcessUtilization, count *uint32, _ uint64) int32 {
		if samples == nil {
			polls++
			if polls > 1 {
				return nvmlNotFound
			}
			*count = 2
			return nvmlInsufficientSize
		}

		entries := unsafe.Slice(samples, *count)
		entries[0] = nvmlProcessUtilization{pid: 4242, smUtil: 100, encUtil: 20}
		entries[1] = nvmlProcessUtilization{pid: 4242, smUtil: 60}
		*count = 2
		return nvmlSuccess
	}

	c, err := newCollector(lib)
	require.NoError(t, err)

	now := c.usageStart
	c.now = func() time.Time { return now }

	// 80% during the first second, and nothing during the next one.
	now = now.Add(time.Second)
	c.pollUtilization()
	now = now.Add(time.Second)
	values := valuesOf(c.sample().Devices[0].Processes[0].Values)
	assert.InDelta(t, 0.4, values["process.gpu.utilization/general"], 1e-9)
	assert.InDelta(t, 0.05, values["process.gpu.utilization/encoder"], 1e-9)
	assert.InDelta(t, 0.0, values["process.gpu.utilization/decoder"], 1e-9)

	// The next sample starts over.
	now = now.Add(time.Second)
	values = valuesOf(c.sample().Devices[0].Processes[0].Values)
	assert.InDelta(t, 0.0, values["process.gpu.utilization/general"], 1e-9)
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

func TestGPMLayout(t *testing.T) {
	var support nvmlGpmSupport
	var metric nvmlGpmMetric
	var req nvmlGpmMetricsGet
	assert.EqualValues(t, 8, unsafe.Sizeof(support))
	assert.EqualValues(t, 4, unsafe.Offsetof(support.isSupportedDevice))
	assert.EqualValues(t, 40, unsafe.Sizeof(metric))
	assert.EqualValues(t, 4, unsafe.Offsetof(metric.nvmlReturn))
	assert.EqualValues(t, 8, unsafe.Offsetof(metric.value))
	assert.EqualValues(t, 16, unsafe.Offsetof(metric.shortName))
	assert.EqualValues(t, 24, unsafe.Offsetof(metric.longName))
	assert.EqualValues(t, 32, unsafe.Offsetof(metric.unit))
	assert.EqualValues(t, 19104, unsafe.Sizeof(req))
	assert.EqualValues(t, 4, unsafe.Offsetof(req.numMetrics))
	assert.EqualValues(t, 8, unsafe.Offsetof(req.sample1))
	assert.EqualValues(t, 16, unsafe.Offsetof(req.sample2))
	assert.EqualValues(t, 24, unsafe.Offsetof(req.metrics))
}

func TestGPMSamplingWindow(t *testing.T) {
	lib := fakeLibrary()
	c, err := newCollector(lib)
	require.NoError(t, err)
	d := &c.devices[0]
	now := d.sampled.Add(gpmMinInterval)
	c.now = func() time.Time { return now }
	calls := 0
	lib.GpmMetricsGet = func(req *nvmlGpmMetricsGet) int32 {
		calls++
		assert.EqualValues(t, gpmVersion, req.version)
		if req.metrics[0].metricID == gpmGR0CtxswActivePct {
			assert.EqualValues(t, 1, req.numMetrics)
		} else {
			assert.EqualValues(t, len(gpmMetrics)+2, req.numMetrics)
		}
		for i := range req.numMetrics {
			if req.metrics[i].metricID == gpmGR0CtxswActivePct {
				req.metrics[i].nvmlReturn = nvmlNotSupported
			}
		}
		return nvmlSuccess
	}
	values := valuesOf(c.sampleDevice(d).Values)
	assert.NotContains(t, values, "hw.gpu.sm.occupancy/")
	assert.Zero(t, calls)
	now = now.Add(time.Nanosecond)
	values = valuesOf(c.sampleDevice(d).Values)
	assert.Contains(t, values, "hw.gpu.sm.occupancy/")
	assert.NotContains(t, values, "hw.gpu.context_switch.utilization/")
	assert.Equal(t, 2, calls)
}

func TestGPMGaugeRetention(t *testing.T) {
	lib := fakeLibrary()
	c, err := newCollector(lib)
	require.NoError(t, err)
	d := &c.devices[0]
	now := d.sampled.Add(time.Second)
	c.now = func() time.Time { return now }
	first := valuesOf(c.sampleDevice(d).Values)

	calls := 0
	lib.GpmSampleGet = func(uintptr, uintptr) int32 {
		calls++
		return nvmlNotSupported
	}
	now = now.Add(99 * time.Millisecond)
	early := valuesOf(c.sampleDevice(d).Values)
	assert.Zero(t, calls)
	for _, key := range []string{"hw.gpu.sm.utilization/", "hw.gpu.context_switch.utilization/", "hw.gpu.io/receive", "hw.gpu.io/transmit"} {
		require.Contains(t, first, key)
		require.Contains(t, early, key)
		assert.InDelta(t, first[key], early[key], 0)
	}

	now = now.Add(time.Second)
	failed := valuesOf(c.sampleDevice(d).Values)
	assert.Equal(t, 1, calls)
	assert.NotContains(t, failed, "hw.gpu.sm.utilization/")
	assert.NotContains(t, failed, "hw.gpu.context_switch.utilization/")
}

func TestGPMDriverRejectsContextSwitchMetric(t *testing.T) {
	lib := fakeLibrary()
	read := lib.GpmMetricsGet
	lib.GpmMetricsGet = func(req *nvmlGpmMetricsGet) int32 {
		for i := range req.numMetrics {
			if req.metrics[i].metricID == gpmGR0CtxswActivePct {
				return nvmlNotSupported
			}
		}
		return read(req)
	}
	c, err := newCollector(lib)
	require.NoError(t, err)
	now := c.devices[0].sampled.Add(time.Second)
	c.now = func() time.Time { return now }
	values := valuesOf(c.sample().Devices[0].Values)
	assert.NotContains(t, values, "hw.gpu.context_switch.utilization/")
	assert.InDelta(t, float64(gpmSMUtil)*fromPercent, values["hw.gpu.sm.utilization/"], 1e-9)
	assert.InDelta(t, float64(gpmPCIeTX*bytesPerMiB), values["hw.gpu.io/transmit"], 0)
	assert.InDelta(t, float64(gpmPCIeRX*bytesPerMiB), values["hw.gpu.io/receive"], 0)
}

func TestGPMUnsupportedDevice(t *testing.T) {
	lib := fakeLibrary()
	lib.GpmQueryDeviceSupport = func(uintptr, *nvmlGpmSupport) int32 { return nvmlSuccess }
	lib.GpmSampleAlloc = func(*uintptr) int32 { t.Fatal("allocated unsupported GPM sample"); return nvmlNotSupported }
	c, err := newCollector(lib)
	require.NoError(t, err)
	values := valuesOf(c.sample().Devices[0].Values)
	assert.NotContains(t, values, "hw.gpu.sm.utilization/")
	assert.NotContains(t, values, "hw.gpu.io/transmit")
	assert.NotContains(t, values, "hw.gpu.io/receive")
}

func TestNVLinkRequiresLinks(t *testing.T) {
	for _, code := range []int32{nvmlSuccess, nvmlNotSupported} {
		linkReads := 0
		lib := fakeLibrary()
		read := lib.FieldValues
		lib.FieldValues = func(h uintptr, count int32, first *nvmlFieldValue) int32 {
			result := read(h, count, first)
			fields := unsafe.Slice(first, count)
			for i := range fields {
				if fields[i].fieldID == fieldNVLinkCount {
					linkReads++
					fields[i].nvmlReturn = code
					fields[i].value = 0
				}
			}
			return result
		}
		c, err := newCollector(lib)
		require.NoError(t, err)
		c.now = func() time.Time { return c.devices[0].sampled.Add(time.Second) }
		values := valuesOf(c.sample().Devices[0].Values)
		assert.NotContains(t, values, "hw.gpu.interconnect.io/transmit")
		assert.NotContains(t, values, "hw.gpu.interconnect.io/receive")
		assert.Contains(t, values, "hw.gpu.io/transmit")
		if code == nvmlSuccess {
			assert.Equal(t, 1, linkReads)
		} else {
			assert.Greater(t, linkReads, 1)
		}
	}
}

func TestNVLinkTrafficAfterLinkCountReadFails(t *testing.T) {
	lib := fakeLibrary()
	c, err := newCollector(lib)
	require.NoError(t, err)

	read := lib.FieldValues
	lib.FieldValues = func(h uintptr, count int32, first *nvmlFieldValue) int32 {
		result := read(h, count, first)
		fields := unsafe.Slice(first, count)
		for i := range fields {
			switch fields[i].fieldID {
			case fieldNVLinkCount:
				fields[i].nvmlReturn = nvmlNotSupported
			case fieldNVLinkTX, fieldNVLinkRX:
				fields[i].value++
			}
		}
		return result
	}
	values := valuesOf(c.sample().Devices[0].Values)
	assert.InDelta(t, float64(bytesPerKiB), values["hw.gpu.interconnect.io/transmit"], 0)
	assert.InDelta(t, float64(bytesPerKiB), values["hw.gpu.interconnect.io/receive"], 0)
}

func TestInvalidGPMReadings(t *testing.T) {
	for _, invalid := range []float64{-1, math.NaN(), math.Inf(1), math.Inf(-1)} {
		t.Run(fmt.Sprint(invalid), func(t *testing.T) {
			lib := fakeLibrary()
			reading := invalid
			lib.GpmMetricsGet = func(req *nvmlGpmMetricsGet) int32 {
				for i := range req.numMetrics {
					m := &req.metrics[i]
					switch m.metricID {
					case gpmSMUtil, gpmPCIeTX:
						m.value = reading
					case gpmPCIeRX:
						m.value = 1
					}
				}
				return nvmlSuccess
			}
			c, err := newCollector(lib)
			require.NoError(t, err)
			now := c.devices[0].sampled.Add(time.Second)
			c.now = func() time.Time { return now }

			s := c.sample()
			_, err = json.Marshal(s)
			require.NoError(t, err)
			values := valuesOf(s.Devices[0].Values)
			assert.NotContains(t, values, "hw.gpu.sm.utilization/")
			assert.NotContains(t, values, "hw.gpu.io/transmit")
			assert.InDelta(t, bytesPerMiB, values["hw.gpu.io/receive"], 0)

			reading = 25
			now = now.Add(time.Second)
			values = valuesOf(c.sample().Devices[0].Values)
			assert.InDelta(t, 0.25, values["hw.gpu.sm.utilization/"], 0)
			assert.InDelta(t, 25*bytesPerMiB, values["hw.gpu.io/transmit"], 0)

			reading = invalid
			now = now.Add(time.Second)
			values = valuesOf(c.sample().Devices[0].Values)
			assert.NotContains(t, values, "hw.gpu.sm.utilization/")
			assert.InDelta(t, 25*bytesPerMiB, values["hw.gpu.io/transmit"], 0)
			assert.InDelta(t, 3*bytesPerMiB, values["hw.gpu.io/receive"], 0)
		})
	}
}

func TestGPMWindowEndsWhenSampleReadCompletes(t *testing.T) {
	lib := fakeLibrary()
	c, err := newCollector(lib)
	require.NoError(t, err)
	d := &c.devices[0]
	now := d.sampled.Add(time.Second)
	c.now = func() time.Time { return now }
	lib.GpmSampleGet = func(uintptr, uintptr) int32 {
		now = now.Add(10 * time.Millisecond)
		return nvmlSuccess
	}

	values := valuesOf(c.sampleDevice(d).Values)
	assert.Equal(t, now, d.sampled)
	assert.InDelta(t, gpmPCIeTX*bytesPerMiB*1.010, values["hw.gpu.io/transmit"], 1)
}

// GPM reports the PCIe traffic as average rates, which add up to the bytes moved over each window.
func TestPCIeTrafficFromGPMRates(t *testing.T) {
	lib := fakeLibrary()
	fail := false
	lib.GpmMetricsGet = func(req *nvmlGpmMetricsGet) int32 {
		if fail {
			return nvmlNotSupported
		}
		for i := range req.numMetrics {
			m := &req.metrics[i]
			m.value = map[uint32]float64{gpmPCIeTX: 1000, gpmPCIeRX: 500}[m.metricID]
		}
		return nvmlSuccess
	}

	c, err := newCollector(lib)
	require.NoError(t, err)
	now := c.devices[0].sampled
	c.now = func() time.Time { return now }

	// The window that GPM fails to measure is not counted.
	for _, window := range []struct {
		length time.Duration
		fail   bool
	}{{2 * time.Second, false}, {time.Second, true}, {3 * time.Second, false}} {
		now = now.Add(window.length)
		fail = window.fail
		c.sample()
	}

	fail = false
	values := valuesOf(c.sampleDevice(&c.devices[0]).Values)
	assert.InDelta(t, 1000*bytesPerMiB*5.0, values["hw.gpu.io/transmit"], 1)
	assert.InDelta(t, 500*bytesPerMiB*5.0, values["hw.gpu.io/receive"], 1)
}

// The NVLink totals are read at every poll, so a 32-bit one that wraps around between two samples still adds up.
func TestNVLinkCounterWraps(t *testing.T) {
	lib := fakeLibrary()
	readings := []uint64{0xFFFF_FF00, 0x100, 0x300}
	lib.FieldValues = func(_ uintptr, count int32, first *nvmlFieldValue) int32 {
		for i := range unsafe.Slice(first, count) {
			f := &unsafe.Slice(first, count)[i]
			f.valueType = valueTypeUnsignedInt
			switch f.fieldID {
			case fieldNVLinkCount:
				f.value = 18
			case fieldNVLinkTX:
				f.value, readings = readings[0], readings[1:]
			default:
				f.nvmlReturn = nvmlNotSupported
			}
		}
		return nvmlSuccess
	}

	c, err := newCollector(lib)
	require.NoError(t, err)
	c.poll()

	values := valuesOf(c.sample().Devices[0].Values)
	assert.InDelta(t, 0x400*bytesPerKiB, values["hw.gpu.interconnect.io/transmit"], 1e-9)
	assert.NotContains(t, values, "hw.gpu.interconnect.io/receive")
}

func TestCounterUpdate(t *testing.T) {
	read := func(valueType uint32, value uint64) nvmlFieldValue {
		return nvmlFieldValue{valueType: valueType, value: value}
	}
	for name, test := range map[string]struct {
		readings []nvmlFieldValue
		expected *float64
	}{
		"no reading":               {nil, nil},
		"first reading":            {[]nvmlFieldValue{read(valueTypeUnsignedLongLong, 1<<40)}, new(0.0)},
		"64-bit grows":             {[]nvmlFieldValue{read(valueTypeUnsignedLongLong, 10), read(valueTypeUnsignedLongLong, 25)}, new(15.0)},
		"unsigned long grows":      {[]nvmlFieldValue{read(valueTypeUnsignedLong, 10), read(valueTypeUnsignedLong, 1<<40+10)}, new(float64(1 << 40))},
		"64-bit starts over":       {[]nvmlFieldValue{read(valueTypeUnsignedLongLong, 10), read(valueTypeUnsignedLongLong, 4)}, new(4.0)},
		"32-bit wraps":             {[]nvmlFieldValue{read(valueTypeUnsignedInt, math.MaxUint32-1), read(valueTypeUnsignedInt, 3)}, new(5.0)},
		"32-bit ignores high bits": {[]nvmlFieldValue{read(valueTypeUnsignedInt, 1<<32|7), read(valueTypeUnsignedInt, 9)}, new(2.0)},
		"failed reading":           {[]nvmlFieldValue{read(valueTypeUnsignedLongLong, 10), {nvmlReturn: nvmlNotSupported}, read(valueTypeUnsignedLongLong, 12)}, new(2.0)},
		"not a counter":            {[]nvmlFieldValue{read(valueTypeDouble, 10), read(valueTypeDouble, 20)}, nil},
	} {
		var c counter
		for _, r := range test.readings {
			c.update(r, 1)
		}
		assert.Equal(t, test.expected, c.total(), name)
	}
}
