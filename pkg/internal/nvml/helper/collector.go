// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"
	"unsafe"

	"go.opentelemetry.io/obi/pkg/internal/nvml/sample"
)

const (
	// Sizes of NVML_DEVICE_UUID_V2_BUFFER_SIZE and NVML_SYSTEM_DRIVER_VERSION_BUFFER_SIZE.
	identityBufferSize      = 96
	driverVersionBufferSize = 80

	// Bounds the Xid events read per sample, so an error storm cannot stall it.
	maxEventsPerSample = 1024

	// NVML reports this instead of a size when the value is not available.
	valueNotAvailable = math.MaxUint64

	memoryInfoV2Version = 2
	structVersionShift  = 24

	// NVML_FI_DEV_MEMORY_TEMP, read through the field values call.
	fieldMemoryTemperature = 82
	fieldNVLinkCount       = 91
	fieldNVLinkTX          = 138
	fieldNVLinkRX          = 139
	allLinks               = math.MaxUint32

	eventTypeXidCriticalError = 0x8
)

// NVML enumeration values used as call arguments, and the nvmlValueType_t values the helper reads.
const (
	valueTypeDouble           = 0
	valueTypeUnsignedInt      = 1
	valueTypeUnsignedLong     = 2
	valueTypeUnsignedLongLong = 3
	valueTypeSignedInt        = 5

	temperatureSensorGPU         = 0
	temperatureThresholdShutdown = 0
	temperatureThresholdSlowdown = 1
	clockGraphics                = 0
	clockSM                      = 1
	clockMemory                  = 2
	memoryErrorCorrected         = 0
	memoryErrorUncorrected       = 1
	eccCounterAggregate          = 1
)

// Factors that convert NVML values to the units of the metrics.
const (
	fromPercent = 0.01
	fromMilli   = 0.001
	fromMHz     = 1e6
	unchanged   = 1
)

// throttleReasons names the NVML clock event reasons that slow a GPU down.
var throttleReasons = []struct {
	mask uint64
	name string
}{
	{0x4, "sw_power_cap"},
	{0x8, "hw_slowdown"},
	{0x10, "sync_boost"},
	{0x20, "sw_thermal_slowdown"},
	{0x40, "hw_thermal_slowdown"},
	{0x80, "hw_power_brake_slowdown"},
}

type device struct {
	previous, current uintptr
	sampled           time.Time
	gpmGauges         []sample.Value
	handle            uintptr
	uuid              string
	name              string

	// The bytes moved since the helper opened the GPU.
	pcieTX, pcieRX     transfer
	nvlinkTX, nvlinkRX counter
	links              bool
	noNVLinks          bool
}

type xidKey struct {
	device uintptr
	code   uint64
}

type processKey struct {
	device uintptr
	pid    uint32
}

// usage is the utilization of a process as fractions, or these fractions
// added up over time, in seconds.
type usage struct {
	general, encoder, decoder float64
}

type collector struct {
	lib           *library
	driverVersion string
	devices       []device
	// missing holds the indexes of the GPUs that NVML lists but that could not
	// be opened or identified, and deviceErrors why. Each sample tries them again.
	missing      []uint32
	deviceErrors []string
	eventSet     uintptr
	// NVML reports Xid errors as events, so the helper counts them.
	xidErrors map[xidKey]uint64

	// NVML only keeps the utilization of the processes for a few seconds, about
	// 16 on a Tesla T4, so the helper reads it more often than it samples, and
	// adds it up over the time between usageStart and usageEnd.
	usage                map[processKey]usage
	usageStart, usageEnd time.Time
	// reportsUtilization is false for the GPUs that do not report the utilization of their processes.
	reportsUtilization map[uintptr]bool
	now                func() time.Time
}

func newCollector(lib *library) (*collector, error) {
	var count uint32
	if err := lib.check("counting devices", lib.DeviceCount(&count)); err != nil {
		return nil, err
	}

	start := time.Now()
	c := &collector{
		lib:                lib,
		driverVersion:      readString(driverVersionBufferSize, lib.DriverVersion),
		xidErrors:          map[xidKey]uint64{},
		usage:              map[processKey]usage{},
		usageStart:         start,
		usageEnd:           start,
		reportsUtilization: map[uintptr]bool{},
		now:                time.Now,
	}
	for index := range count {
		c.missing = append(c.missing, index)
	}

	// Without a subscription, no Xid error is counted.
	if lib.EventSetCreate(&c.eventSet) != nvmlSuccess {
		c.eventSet = 0
	}
	c.openMissing()

	return c, nil
}

// openMissing opens the GPUs that could not be opened yet. A GPU that fails,
// such as one that fell off the bus, does not keep the others from being read.
func (c *collector) openMissing() {
	c.deviceErrors = c.deviceErrors[:0]
	missing := c.missing[:0]
	for _, index := range c.missing {
		dev, err := c.openDevice(index)
		if err != nil {
			missing = append(missing, index)
			c.deviceErrors = append(c.deviceErrors, err.Error())
			continue
		}

		if c.eventSet != 0 {
			c.lib.RegisterEvents(dev.handle, eventTypeXidCriticalError, c.eventSet)
		}
		c.initGPM(&dev)
		c.readTransfers(&dev)
		c.devices = append(c.devices, dev)
	}
	c.missing = missing
}

func (c *collector) openDevice(index uint32) (device, error) {
	lib := c.lib

	var handle uintptr
	if err := lib.check("opening the device", lib.DeviceHandle(index, &handle)); err != nil {
		return device{}, fmt.Errorf("GPU %d: %w", index, err)
	}

	dev := device{
		handle: handle,
		uuid:   readString(identityBufferSize, func(b *byte, n uint32) int32 { return lib.DeviceUUID(handle, b, n) }),
		name:   readString(identityBufferSize, func(b *byte, n uint32) int32 { return lib.DeviceName(handle, b, n) }),
	}
	if dev.uuid == "" {
		return device{}, fmt.Errorf("GPU %d: reading its UUID failed", index)
	}

	return dev, nil
}

// poll reads what NVML does not keep until the next sample.
func (c *collector) poll() {
	c.pollUtilization()
	c.pollTransfers()
}

func (c *collector) sample() sample.Sample {
	c.poll()
	c.countXidErrors()

	out := sample.Sample{DriverVersion: c.driverVersion, DeviceErrors: slices.Clone(c.deviceErrors)}
	for i := range c.devices {
		out.Devices = append(out.Devices, c.sampleDevice(&c.devices[i]))
	}

	clear(c.usage)
	c.usageStart = c.usageEnd

	// After the sample, so that the first one of a GPU covers a whole interval of utilization polls.
	if len(c.missing) > 0 {
		c.openMissing()
	}

	return out
}

func (c *collector) sampleDevice(dev *device) sample.Device {
	lib, h := c.lib, dev.handle
	out := sample.Device{UUID: dev.uuid, Name: dev.name, Processes: c.processes(h)}
	add := appender(&out.Values)

	var (
		utilization                         nvmlUtilization
		encoder, decoder, period            uint32
		power, powerLimit, fan              uint32
		temperature, slowdown, shutdown     uint32
		replays                             uint32
		graphicsClock, smClock, memoryClock uint32
		energy, reasons, corrected, uncorr  uint64
	)
	rates := lib.UtilizationRates(h, &utilization)
	add("hw.gpu.utilization", "general", scaled(rates, &utilization.gpu, fromPercent))
	add("hw.gpu.memory.controller.utilization", "", scaled(rates, &utilization.memory, fromPercent))
	add("hw.gpu.utilization", "encoder", scaled(lib.EncoderUtilization(h, &encoder, &period), &encoder, fromPercent))
	add("hw.gpu.utilization", "decoder", scaled(lib.DecoderUtilization(h, &decoder, &period), &decoder, fromPercent))

	used, reserved, total := c.memory(h)
	add("hw.gpu.memory.usage", "", used)
	add("hw.gpu.memory.reserved", "", reserved)
	add("hw.gpu.memory.limit", "", total)
	if used != nil && total != nil && *total > 0 {
		add("hw.gpu.memory.utilization", "", new(*used / *total))
	}

	powerCode := lib.PowerUsage(h, &power)
	add("hw.power", "", scaled(powerCode, &power, fromMilli))
	add("hw.power.limit", "max", scaled(lib.EnforcedPowerLimit(h, &powerLimit), &powerLimit, fromMilli))
	add("hw.energy", "", scaled(lib.TotalEnergy(h, &energy), &energy, fromMilli))
	// NVML reports the fan speed as a fraction of its maximum, not in revolutions per minute.
	add("hw.fan.speed_ratio", "", scaled(lib.FanSpeed(h, &fan), &fan, fromPercent))
	temperatureCode := lib.Temperature(h, temperatureSensorGPU, &temperature)
	add("hw.temperature", "die", scaled(temperatureCode, &temperature, unchanged))
	add("hw.temperature", "mem", c.memoryTemperature(h))
	c.sampleGPM(dev)
	out.Values = append(out.Values, dev.gpmGauges...)
	add("hw.gpu.io", "transmit", dev.pcieTX.total())
	add("hw.gpu.io", "receive", dev.pcieRX.total())
	if dev.links {
		add("hw.gpu.interconnect.io", "transmit", dev.nvlinkTX.total())
		add("hw.gpu.interconnect.io", "receive", dev.nvlinkRX.total())
	}
	add("hw.temperature.limit", "high.degraded", scaled(lib.TemperatureThreshold(h, temperatureThresholdSlowdown, &slowdown), &slowdown, unchanged))
	add("hw.temperature.limit", "high.critical", scaled(lib.TemperatureThreshold(h, temperatureThresholdShutdown, &shutdown), &shutdown, unchanged))
	add("hw.gpu.speed", "graphics", scaled(lib.ClockInfo(h, clockGraphics, &graphicsClock), &graphicsClock, fromMHz))
	add("hw.gpu.speed", "sm", scaled(lib.ClockInfo(h, clockSM, &smClock), &smClock, fromMHz))
	add("hw.gpu.speed", "memory", scaled(lib.ClockInfo(h, clockMemory, &memoryClock), &memoryClock, fromMHz))

	if lib.ThrottleReasons(h, &reasons) == nvmlSuccess {
		for _, reason := range throttleReasons {
			add("hw.gpu.clock.throttled", reason.name, state(reasons&reason.mask != 0))
		}
	}

	add("hw.errors", "corrected", scaled(lib.ECCErrors(h, memoryErrorCorrected, eccCounterAggregate, &corrected), &corrected, unchanged))
	add("hw.errors", "uncorrected", scaled(lib.ECCErrors(h, memoryErrorUncorrected, eccCounterAggregate, &uncorr), &uncorr, unchanged))
	add("hw.errors", "pcie_replay", scaled(lib.PCIeReplays(h, &replays), &replays, unchanged))

	// Unlike limits and totals, which the driver may still hold for a GPU that
	// is gone, these are read from the GPU.
	answered := rates == nvmlSuccess || powerCode == nvmlSuccess || temperatureCode == nvmlSuccess

	var rowsCorrected, rowsUncorrected, pending, failed uint32
	rows := lib.RemappedRows(h, &rowsCorrected, &rowsUncorrected, &pending, &failed)
	add("hw.gpu.memory.remapped_rows", "corrected", scaled(rows, &rowsCorrected, unchanged))
	add("hw.gpu.memory.remapped_rows", "uncorrected", scaled(rows, &rowsUncorrected, unchanged))

	// A GPU that does not remap rows has no known memory fault, so it is
	// reported as healthy. One that failed to answer reports no health at all,
	// rather than a healthy state that nothing confirms. NVML reports that a
	// GPU does not remap rows without asking it, on GPUs older than Ampere and
	// with drivers that lack the call, so only one that answered is healthy.
	if rows == nvmlSuccess || (rows == nvmlNotSupported && answered) {
		add("hw.status", "failed", state(failed != 0))
		add("hw.status", "predicted_failure", state(pending != 0 && failed == 0))
		add("hw.status", "ok", state(pending == 0 && failed == 0))
	}

	for key, count := range c.xidErrors {
		if key.device == h {
			add("hw.gpu.xid.errors", strconv.FormatUint(key.code, 10), new(float64(count)))
		}
	}

	return out
}

// memory prefers the newer call because the older one counts the memory the
// driver reserves for itself as used, and does not report the reserved memory.
func (c *collector) memory(h uintptr) (used, reserved, total *float64) {
	v2 := nvmlMemoryV2{version: uint32(unsafe.Sizeof(nvmlMemoryV2{})) | memoryInfoV2Version<<structVersionShift}
	if code := c.lib.MemoryInfoV2(h, &v2); code == nvmlSuccess {
		return scaled(code, &v2.used, unchanged), scaled(code, &v2.reserved, unchanged), scaled(code, &v2.total, unchanged)
	}

	var v1 nvmlMemory
	code := c.lib.MemoryInfo(h, &v1)

	return scaled(code, &v1.used, unchanged), nil, scaled(code, &v1.total, unchanged)
}

// memoryTemperature returns nil for GPUs that do not report it, such as most GPUs with GDDR memory.
func (c *collector) memoryTemperature(h uintptr) *float64 {
	field := nvmlFieldValue{fieldID: fieldMemoryTemperature}
	if c.lib.FieldValues(h, 1, &field) != nvmlSuccess {
		return nil
	}

	return field.number()
}

func (field nvmlFieldValue) number() *float64 {
	if field.nvmlReturn != nvmlSuccess {
		return nil
	}
	// nvmlValue_t is a union whose member the value type selects.
	switch field.valueType {
	case valueTypeUnsignedInt:
		return new(float64(uint32(field.value)))
	case valueTypeSignedInt:
		return new(float64(int32(uint32(field.value))))
	case valueTypeUnsignedLong, valueTypeUnsignedLongLong:
		return new(float64(field.value))
	case valueTypeDouble:
		value := math.Float64frombits(field.value)
		if math.IsNaN(value) || math.IsInf(value, 0) {
			return nil
		}
		return &value
	default:
		return nil
	}
}

func (c *collector) processes(h uintptr) []sample.Process {
	elapsed := c.usageEnd.Sub(c.usageStart).Seconds()

	var out []sample.Process
	for _, info := range c.processInfos(h) {
		process := sample.Process{PID: info.pid}
		add := appender(&process.Values)

		if info.usedGPUMemory != valueNotAvailable {
			add("process.gpu.memory.usage", "", new(float64(info.usedGPUMemory)))
		}

		// A process without usage did not use the GPU since the previous sample.
		if c.reportsUtilization[h] && elapsed > 0 {
			u := c.usage[processKey{device: h, pid: info.pid}]
			add("process.gpu.utilization", "general", new(u.general/elapsed))
			add("process.gpu.utilization", "encoder", new(u.encoder/elapsed))
			add("process.gpu.utilization", "decoder", new(u.decoder/elapsed))
		}

		out = append(out, process)
	}

	return out
}

// processInfos lists the processes that compute or render on the GPU. NVML
// lists a process that does both twice, and it is returned once.
func (c *collector) processInfos(h uintptr) []nvmlProcessInfo {
	infos := runningProcesses(h, c.lib.ComputeProcesses)

	listed := make(map[uint32]bool, len(infos))
	for _, info := range infos {
		listed[info.pid] = true
	}

	for _, info := range runningProcesses(h, c.lib.GraphicsProcesses) {
		if !listed[info.pid] {
			infos = append(infos, info)
		}
	}

	return infos
}

func runningProcesses(h uintptr, list func(device uintptr, count *uint32, infos *nvmlProcessInfo) int32) []nvmlProcessInfo {
	var count uint32
	// NVML reports the number of processes as the size that is missing, and
	// that the call succeeded when the GPU has none.
	if list(h, &count, nil) != nvmlInsufficientSize || count == 0 {
		return nil
	}

	// Leaves room for the processes that start between the two calls. The
	// wider type keeps a count that NVML reports close to its maximum from
	// wrapping around to an empty slice.
	infos := make([]nvmlProcessInfo, 2*uint64(count))
	count = uint32(len(infos))
	if list(h, &count, &infos[0]) != nvmlSuccess {
		return nil
	}

	return infos[:min(count, uint32(len(infos)))]
}

// pollUtilization adds up the utilization that the processes had since the previous poll.
func (c *collector) pollUtilization() {
	now := c.now()
	since := uint64(c.usageEnd.UnixMicro())
	elapsed := now.Sub(c.usageEnd).Seconds()
	c.usageEnd = now

	for _, dev := range c.devices {
		for pid, recent := range c.recentUtilization(dev.handle, since) {
			key := processKey{device: dev.handle, pid: pid}
			total := c.usage[key]
			total.general += recent.general * elapsed
			total.encoder += recent.encoder * elapsed
			total.decoder += recent.decoder * elapsed
			c.usage[key] = total
		}
	}
}

// recentUtilization returns the utilization that NVML reports for each
// process after the since timestamp. A process that NVML reports more than
// once gets the average of its entries.
func (c *collector) recentUtilization(h uintptr, since uint64) map[uint32]usage {
	var count uint32
	code := c.lib.ProcessUtilization(h, nil, &count, since)

	var samples []nvmlProcessUtilization
	if code == nvmlInsufficientSize && count > 0 {
		samples = make([]nvmlProcessUtilization, count)
		code = c.lib.ProcessUtilization(h, &samples[0], &count, since)
		samples = samples[:min(count, uint32(len(samples)))]
	}

	// No process used the GPU after the since timestamp.
	if code == nvmlNotFound {
		samples, code = nil, nvmlSuccess
	}

	c.reportsUtilization[h] = code == nvmlSuccess
	if code != nvmlSuccess {
		return nil
	}

	sums := make(map[uint32]usage, len(samples))
	entries := make(map[uint32]float64, len(samples))
	for _, s := range samples {
		sum := sums[s.pid]
		sum.general += float64(s.smUtil) * fromPercent
		sum.encoder += float64(s.encUtil) * fromPercent
		sum.decoder += float64(s.decUtil) * fromPercent
		sums[s.pid] = sum
		entries[s.pid]++
	}

	for pid, sum := range sums {
		n := entries[pid]
		sums[pid] = usage{general: sum.general / n, encoder: sum.encoder / n, decoder: sum.decoder / n}
	}

	return sums
}

func (c *collector) countXidErrors() {
	// NVML reports no event without a set, which it only creates on the GPUs that support them.
	if c.eventSet == 0 {
		return
	}

	for range maxEventsPerSample {
		var data nvmlEventData
		if c.lib.EventSetWait(c.eventSet, &data, 0) != nvmlSuccess {
			return
		}

		if data.eventType&eventTypeXidCriticalError != 0 {
			c.xidErrors[xidKey{device: data.device, code: data.eventData}]++
		}
	}
}

// appender returns a function that adds a value to values, unless it is nil.
func appender(values *[]sample.Value) func(metric, kind string, value *float64) {
	return func(metric, kind string, value *float64) {
		if value != nil {
			*values = append(*values, sample.Value{Metric: metric, Kind: kind, Value: *value})
		}
	}
}

// scaled returns the value that an NVML call wrote, converted to the unit of
// its metric, or nil for a failed call, a negative result, or a non-finite result.
func scaled[T uint32 | uint64 | float64](code int32, value *T, factor float64) *float64 {
	if code != nvmlSuccess {
		return nil
	}

	v := float64(*value) * factor
	if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return nil
	}
	return &v
}

// state reports whether a condition holds as 1 or 0.
func state(active bool) *float64 {
	if active {
		return new(1.0)
	}

	return new(0.0)
}

// readString returns the text that an NVML call wrote, or "" when the call failed.
func readString(size uint32, call func(buf *byte, length uint32) int32) string {
	buf := make([]byte, size)
	if call(&buf[0], size) != nvmlSuccess {
		return ""
	}

	text, _, _ := bytes.Cut(buf, []byte{0})

	return string(text)
}
