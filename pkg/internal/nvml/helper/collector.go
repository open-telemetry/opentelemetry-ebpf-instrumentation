// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"cmp"
	"fmt"
	"math"
	"slices"
	"strconv"
	"unsafe"

	"go.opentelemetry.io/obi/pkg/internal/nvml/sample"
)

const (
	// Sizes of NVML_DEVICE_UUID_V2_BUFFER_SIZE and NVML_SYSTEM_DRIVER_VERSION_BUFFER_SIZE.
	identityBufferSize      = 96
	driverVersionBufferSize = 80

	// Bounds the Xid events read per sample, so an error storm cannot stall it.
	maxEventsPerSample = 1024

	// Bounds the buffer of a list, so a wrong count from NVML cannot exhaust the memory.
	maxListEntries = 1 << 16

	// NVML reports this instead of a size when the value is not available.
	valueNotAvailable = math.MaxUint64

	memoryInfoV2Version = 2
	structVersionShift  = 24

	// NVML_FI_DEV_MEMORY_TEMP, NVML_FI_DEV_RETIRED_SBE, NVML_FI_DEV_RETIRED_DBE
	// and NVML_FI_DEV_RETIRED_PENDING, read through the field values call.
	fieldMemoryTemperature = 82
	fieldRetiredSingleBit  = 29
	fieldRetiredDoubleBit  = 30
	fieldRetiredPending    = 31

	eventTypeXidCriticalError = 0x8

	// NVML_DEVICE_MIG_ENABLE
	migModeEnabled = 1
	// The instance ID of an event that NVML cannot attribute to an instance.
	instanceNotAttributable = 0xFFFFFFFF
)

// NVML enumeration values used as call arguments, and the nvmlValueType_t values the helper reads.
const (
	valueTypeDouble           = 0
	valueTypeUnsignedInt      = 1
	valueTypeUnsignedLong     = 2
	valueTypeUnsignedLongLong = 3
	valueTypeSignedLongLong   = 4
	valueTypeSignedInt        = 5
	valueTypeUnsignedShort    = 6

	temperatureSensorGPU         = 0
	temperatureThresholdShutdown = 0
	temperatureThresholdSlowdown = 1
	clockGraphics                = 0
	clockSM                      = 1
	clockMemory                  = 2
	memoryErrorCorrected         = 0
	memoryErrorUncorrected       = 1
	eccCounterAggregate          = 1

	samplingGPUUtilization     = 1
	samplingMemoryUtilization  = 2
	samplingEncoderUtilization = 3
	samplingDecoderUtilization = 4
)

// sampledUtilizations are the utilizations that the driver samples periodically,
// so the helper reports their average since the previous sample.
var sampledUtilizations = []int32{
	samplingGPUUtilization,
	samplingMemoryUtilization,
	samplingEncoderUtilization,
	samplingDecoderUtilization,
}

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
	handle uintptr
	uuid   string
	name   string

	// MIG devices can be created and destroyed while the GPU runs, so every
	// sample lists them again.
	migMode    bool
	migDevices []migDevice
}

// migDevice is a MIG device of a GPU in MIG mode, which NVML treats as a GPU of its own.
type migDevice struct {
	handle   uintptr
	uuid     string
	name     string
	instance migInstance
}

// xidKey holds the UUID of the device rather than its handle, so that the
// errors of a destroyed MIG device do not move to its GPU.
type xidKey struct {
	device string
	code   uint64
}

type processKey struct {
	device uintptr
	pid    uint32
}

// usage is the utilization of a process as fractions, added up over the samples of the driver.
type usage struct {
	general, encoder, decoder float64
}

type timedValue struct {
	timeStamp uint64
	value     float64
}

// window adds up the samples that the driver took of a GPU since the previous sample.
type window struct {
	// since holds the NVML timestamp where the next read of each of
	// sampledUtilizations starts, after the samples added or left out.
	since map[int32]uint64
	// processesSince is where the next read of the utilization of the
	// processes starts. It stays behind the GPU samples when a read fails.
	processesSince uint64
	// sums and counts add up the samples of each of sampledUtilizations, in percent.
	sums   map[int32]float64
	counts map[int32]uint64
	// processSamples counts the samples that the utilization of the processes was read for.
	processSamples uint64
}

func newWindow() *window {
	return &window{since: map[int32]uint64{}, sums: map[int32]float64{}, counts: map[int32]uint64{}}
}

// add adds up the samples that are newer than the ones added before, up to
// newest. A newer one is read again by the next poll.
func (w *window) add(samplingType int32, samples []timedValue, newest uint64) {
	since := w.since[samplingType]
	for _, s := range samples {
		if s.timeStamp > since && s.timeStamp <= newest {
			w.sums[samplingType] += s.value
			w.counts[samplingType]++
			w.since[samplingType] = max(w.since[samplingType], s.timeStamp)
		}
	}
}

// average returns the average of the samples as a fraction, or nil without samples.
func (w *window) average(samplingType int32) *float64 {
	count := w.counts[samplingType]
	if count == 0 {
		return nil
	}

	return new(w.sums[samplingType] / float64(count) * fromPercent)
}

// reset starts the next sample after the GPU samples added so far. The samples
// that a failed read left behind are left out rather than added to the next
// sample: an entry of a process averages over every sample after where its
// read starts, so it cannot be split between two samples, and all the
// averages of a sample start at the same GPU sample.
func (w *window) reset() {
	clear(w.sums)
	clear(w.counts)
	w.processSamples = 0

	start := w.since[samplingGPUUtilization]
	for _, samplingType := range sampledUtilizations {
		w.since[samplingType] = start
	}
	w.processesSince = start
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

	// NVML only keeps the samples of the driver for a few seconds, about 14 on
	// a Tesla T4, so the helper reads them more often than it samples, and
	// adds them up until the next sample.
	windows map[uintptr]*window
	usage   map[processKey]usage
}

func newCollector(lib *library) (*collector, error) {
	var count uint32
	if err := lib.check("counting devices", lib.DeviceCount(&count)); err != nil {
		return nil, err
	}

	c := &collector{
		lib:           lib,
		driverVersion: readString(driverVersionBufferSize, lib.DriverVersion),
		xidErrors:     map[xidKey]uint64{},
		windows:       map[uintptr]*window{},
		usage:         map[processKey]usage{},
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
		// Its first window holds the samples that the driver kept before it was opened.
		c.windows[dev.handle] = newWindow()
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

func (c *collector) sample() sample.Sample {
	c.pollUtilization()
	for i := range c.devices {
		c.devices[i].migDevices, c.devices[i].migMode = c.migDevices(c.devices[i].handle)
	}
	c.countXidErrors()

	out := sample.Sample{DriverVersion: c.driverVersion, DeviceErrors: slices.Clone(c.deviceErrors)}
	for _, dev := range c.devices {
		out.Devices = append(out.Devices, c.sampleDevice(dev))
		for _, mig := range dev.migDevices {
			out.Devices = append(out.Devices, c.sampleMIGDevice(dev, mig))
		}
	}

	clear(c.usage)
	for _, w := range c.windows {
		w.reset()
	}

	// After the sample, so that the first one of a GPU covers a whole interval of utilization polls.
	if len(c.missing) > 0 {
		c.openMissing()
	}

	return out
}

// sampleDevice reports a GPU. In MIG mode, its processes are reported on the
// MIG devices they run on instead.
func (c *collector) sampleDevice(dev device) sample.Device {
	lib, h := c.lib, dev.handle
	out := sample.Device{UUID: dev.uuid, Name: dev.name}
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
	// The average of the samples since the previous sample, or the current
	// value when NVML returned none.
	w := c.windows[h]
	rates := lib.UtilizationRates(h, &utilization)
	add("hw.gpu.utilization", "general", cmp.Or(w.average(samplingGPUUtilization), scaled(rates, &utilization.gpu, fromPercent)))
	add("hw.gpu.memory.controller.utilization", "", cmp.Or(w.average(samplingMemoryUtilization), scaled(rates, &utilization.memory, fromPercent)))
	encoderUtilization := cmp.Or(w.average(samplingEncoderUtilization), scaled(lib.EncoderUtilization(h, &encoder, &period), &encoder, fromPercent))
	add("hw.gpu.utilization", "encoder", encoderUtilization)
	decoderUtilization := cmp.Or(w.average(samplingDecoderUtilization), scaled(lib.DecoderUtilization(h, &decoder, &period), &decoder, fromPercent))
	add("hw.gpu.utilization", "decoder", decoderUtilization)

	if !dev.migMode {
		out.Processes = c.processes(h, encoderUtilization != nil, decoderUtilization != nil)
	}

	c.addMemory(add, h)

	powerCode := lib.PowerUsage(h, &power)
	add("hw.power", "", scaled(powerCode, &power, fromMilli))
	add("hw.power.limit", "max", scaled(lib.EnforcedPowerLimit(h, &powerLimit), &powerLimit, fromMilli))
	add("hw.energy", "", scaled(lib.TotalEnergy(h, &energy), &energy, fromMilli))
	// NVML reports the fan speed as a fraction of its maximum, not in revolutions per minute.
	add("hw.fan.speed_ratio", "", scaled(lib.FanSpeed(h, &fan), &fan, fromPercent))
	temperatureCode := lib.Temperature(h, temperatureSensorGPU, &temperature)
	add("hw.temperature", "die", scaled(temperatureCode, &temperature, unchanged))
	add("hw.temperature", "mem", c.memoryTemperature(h))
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

	// GPUs older than Ampere retire memory pages instead of remapping rows.
	retiredSingleBit, retiredDoubleBit, retirementPending := c.retiredPages(h)
	add("hw.gpu.memory.retired_pages", "corrected", retiredSingleBit)
	add("hw.gpu.memory.retired_pages", "uncorrected", retiredDoubleBit)

	// A GPU that does not remap rows has no known memory fault, so it is
	// reported as healthy. One that failed to answer reports no health at all,
	// rather than a healthy state that nothing confirms. NVML reports that a
	// GPU does not remap rows without asking it, on GPUs older than Ampere and
	// with drivers that lack the call, so only one that answered is healthy.
	// In MIG mode, NVML reports that a GPU that remaps rows does not, so it
	// reports no health either.
	// A row remapping or a page retirement takes effect when the GPU is reset.
	if rows == nvmlSuccess || (rows == nvmlNotSupported && answered && !dev.migMode) {
		pending := pending != 0 || (retirementPending != nil && *retirementPending != 0)
		add("hw.status", "failed", state(failed != 0))
		add("hw.status", "predicted_failure", state(pending && failed == 0))
		add("hw.status", "ok", state(!pending && failed == 0))
	}

	c.addXidErrors(add, dev.uuid)

	return out
}

// sampleMIGDevice reports a MIG device as a GPU of its own, with its parent
// GPU. NVML reports no utilization in MIG mode, neither for the device nor
// for its processes.
func (c *collector) sampleMIGDevice(parent device, mig migDevice) sample.Device {
	out := sample.Device{UUID: mig.uuid, Name: mig.name, Parent: parent.uuid}
	add := appender(&out.Values)

	c.addMemory(add, mig.handle)

	for _, info := range c.processInfos(mig.handle) {
		process := sample.Process{PID: info.pid}
		if info.usedGPUMemory != valueNotAvailable {
			appender(&process.Values)("process.gpu.memory.usage", "", new(float64(info.usedGPUMemory)))
		}
		out.Processes = append(out.Processes, process)
	}

	c.addXidErrors(add, mig.uuid)

	return out
}

func (c *collector) migDevices(h uintptr) (devices []migDevice, migMode bool) {
	lib := c.lib

	var current, pending uint32
	if lib.MIGMode(h, &current, &pending) != nvmlSuccess || current != migModeEnabled {
		return nil, false
	}

	var count uint32
	if lib.MaxMIGDeviceCount(h, &count) != nvmlSuccess {
		return nil, true
	}

	for index := range count {
		// The indexes without a MIG device fail.
		var handle uintptr
		if lib.MIGDeviceHandle(h, index, &handle) != nvmlSuccess {
			continue
		}

		mig := migDevice{
			handle: handle,
			uuid:   readString(identityBufferSize, func(b *byte, n uint32) int32 { return lib.DeviceUUID(handle, b, n) }),
			name:   readString(identityBufferSize, func(b *byte, n uint32) int32 { return lib.DeviceName(handle, b, n) }),
		}
		if mig.uuid == "" ||
			lib.GPUInstanceID(handle, &mig.instance.gpu) != nvmlSuccess ||
			lib.ComputeInstanceID(handle, &mig.instance.compute) != nvmlSuccess {
			continue
		}
		devices = append(devices, mig)
	}

	return devices, true
}

func (c *collector) addMemory(add func(metric, kind string, value *float64), h uintptr) {
	used, reserved, total := c.memory(h)
	add("hw.gpu.memory.usage", "", used)
	add("hw.gpu.memory.reserved", "", reserved)
	add("hw.gpu.memory.limit", "", total)
	if used != nil && total != nil && *total > 0 {
		add("hw.gpu.memory.utilization", "", new(*used / *total))
	}
}

func (c *collector) addXidErrors(add func(metric, kind string, value *float64), uuid string) {
	for key, count := range c.xidErrors {
		if key.device == uuid {
			add("hw.gpu.xid.errors", strconv.FormatUint(key.code, 10), new(float64(count)))
		}
	}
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

	return fieldValue(&field)
}

// retiredPages returns the memory pages that a GPU retired because of single
// and double bit errors, and whether a page waits for the GPU to be reset to
// be retired.
func (c *collector) retiredPages(h uintptr) (singleBit, doubleBit, pending *float64) {
	fields := [...]nvmlFieldValue{{fieldID: fieldRetiredSingleBit}, {fieldID: fieldRetiredDoubleBit}, {fieldID: fieldRetiredPending}}
	if c.lib.FieldValues(h, int32(len(fields)), &fields[0]) != nvmlSuccess {
		return nil, nil, nil
	}

	return fieldValue(&fields[0]), fieldValue(&fields[1]), fieldValue(&fields[2])
}

// fieldValue returns nil for a field that the GPU does not report.
func fieldValue(field *nvmlFieldValue) *float64 {
	if field.nvmlReturn != nvmlSuccess {
		return nil
	}

	return decodeValue(field.valueType, field.value)
}

// decodeValue reads an nvmlValue_t, a union whose member the value type selects.
func decodeValue(valueType uint32, value uint64) *float64 {
	switch valueType {
	case valueTypeUnsignedShort:
		return new(float64(uint16(value)))
	case valueTypeUnsignedInt:
		return new(float64(uint32(value)))
	case valueTypeSignedInt:
		return new(float64(int32(uint32(value))))
	// The helper only runs on 64-bit Linux, where an unsigned long has 64 bits.
	case valueTypeUnsignedLong, valueTypeUnsignedLongLong:
		return new(float64(value))
	case valueTypeSignedLongLong:
		return new(float64(int64(value)))
	case valueTypeDouble:
		return new(math.Float64frombits(value))
	default:
		return nil
	}
}

// processes returns the usage of each process. The entries of NVML have an
// encoder and a decoder utilization on any GPU, so the caller tells which it reports.
func (c *collector) processes(h uintptr, hasEncoder, hasDecoder bool) []sample.Process {
	samples := float64(c.windows[h].processSamples)
	infos := c.processInfos(h)
	memory := make(map[uint32]uint64, len(infos))
	pids := make([]uint32, 0, len(infos))
	for _, info := range infos {
		memory[info.pid] = info.usedGPUMemory
		pids = append(pids, info.pid)
	}
	pids = append(pids, c.releasedProcesses(h, memory)...)

	var out []sample.Process
	for _, pid := range pids {
		process := sample.Process{PID: pid}
		add := appender(&process.Values)

		if used, listed := memory[pid]; listed && used != valueNotAvailable {
			add("process.gpu.memory.usage", "", new(float64(used)))
		}

		// A process without usage did not use the GPU since the previous
		// sample. Without samples, nothing was measured.
		if samples > 0 {
			u := c.usage[processKey{device: h, pid: pid}]
			add("process.gpu.utilization", "general", new(u.general/samples))
			if hasEncoder {
				add("process.gpu.utilization", "encoder", new(u.encoder/samples))
			}
			if hasDecoder {
				add("process.gpu.utilization", "decoder", new(u.decoder/samples))
			}
		}

		out = append(out, process)
	}

	return out
}

// releasedProcesses returns the processes that used the GPU since the previous
// sample, but released their context since then, so NVML no longer lists them.
func (c *collector) releasedProcesses(h uintptr, listed map[uint32]uint64) []uint32 {
	var pids []uint32
	for key := range c.usage {
		if _, ok := listed[key.pid]; key.device == h && !ok {
			pids = append(pids, key.pid)
		}
	}
	slices.Sort(pids)

	return pids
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
	// NVML reports that the call succeeded when the GPU has no process.
	infos, _ := readList(func(count *uint32, infos *nvmlProcessInfo) int32 { return list(h, count, infos) })
	return infos
}

// readList reads the entries of an NVML call that reports their number when it
// is given no buffer, as the size that is missing or as a success.
func readList[T any](call func(count *uint32, entries *T) int32) ([]T, int32) {
	var count uint32
	if code := call(&count, nil); (code != nvmlInsufficientSize && code != nvmlSuccess) || count == 0 {
		return nil, code
	}

	// Leaves room for the entries added between the two calls. The wider type
	// keeps a count that NVML reports close to its maximum from wrapping around.
	entries := make([]T, min(2*uint64(count), maxListEntries))
	count = uint32(len(entries))
	if code := call(&count, &entries[0]); code != nvmlSuccess {
		return nil, code
	}

	return entries[:min(count, uint32(len(entries)))], nvmlSuccess
}

// pollUtilization adds up the samples that the driver took since the previous poll.
func (c *collector) pollUtilization() {
	for _, dev := range c.devices {
		c.pollDevice(dev.handle)
	}
}

func (c *collector) pollDevice(h uintptr) {
	w := c.windows[h]

	// The driver samples the GPU periodically, also when it is idle. Without
	// these samples the helper cannot tell what the utilization of the
	// processes is averaged over. They are read from where the processes
	// start, which is never after where the GPU starts.
	gpu, code := c.deviceSamples(h, samplingGPUUtilization, w.processesSince)
	if code != nvmlSuccess || len(gpu) == 0 {
		return
	}

	newest := w.processesSince
	for _, s := range gpu {
		newest = max(newest, s.timeStamp)
	}

	c.addProcessUtilization(h, w, gpu, newest)

	for _, samplingType := range sampledUtilizations {
		samples := gpu
		if samplingType != samplingGPUUtilization {
			// A read that fails is tried again by the next poll.
			if samples, code = c.deviceSamples(h, samplingType, w.since[samplingType]); code != nvmlSuccess {
				continue
			}
		}
		w.add(samplingType, samples, newest)
	}
}

// addProcessUtilization adds up the utilization of the processes over the GPU
// samples, which the driver took after w.processesSince. When it fails, the
// next poll reads these samples again.
func (c *collector) addProcessUtilization(h uintptr, w *window, gpu []timedValue, newest uint64) {
	processes, code := readList(func(count *uint32, entries *nvmlProcessUtilization) int32 {
		return c.lib.ProcessUtilization(h, entries, count, w.processesSince)
	})
	if code != nvmlSuccess && code != nvmlNotFound {
		return
	}

	// Each entry averages over all the samples up to the read. A sample taken
	// after the GPU samples were read makes the entries cover other samples
	// than these, also when it pushes the oldest one out of a full buffer.
	again, code := c.deviceSamples(h, samplingGPUUtilization, w.processesSince)
	if code != nvmlSuccess || !slices.EqualFunc(again, gpu, sameTimeStamp) {
		return
	}

	entries := make(map[uint32]float64, len(processes))
	for _, p := range processes {
		entries[p.pid]++
	}

	// The driver attributes each sample to one process. A process that NVML
	// reports more than once gets the average of its entries.
	for _, p := range processes {
		weight := float64(len(gpu)) / entries[p.pid]
		key := processKey{device: h, pid: p.pid}
		total := c.usage[key]
		total.general += float64(p.smUtil) * fromPercent * weight
		total.encoder += float64(p.encUtil) * fromPercent * weight
		total.decoder += float64(p.decUtil) * fromPercent * weight
		c.usage[key] = total
	}
	w.processSamples += uint64(len(gpu))
	w.processesSince = newest
}

func sameTimeStamp(a, b timedValue) bool {
	return a.timeStamp == b.timeStamp
}

// deviceSamples returns the samples that the driver took of the GPU after since.
func (c *collector) deviceSamples(h uintptr, samplingType int32, since uint64) ([]timedValue, int32) {
	var valueType uint32
	samples, code := readList(func(count *uint32, samples *nvmlSample) int32 {
		return c.lib.DeviceSamples(h, samplingType, since, &valueType, count, samples)
	})

	values := make([]timedValue, 0, len(samples))
	for _, s := range samples {
		if v := decodeValue(valueType, s.value); v != nil {
			values = append(values, timedValue{timeStamp: s.timeStamp, value: *v})
		}
	}

	return values, code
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

		if data.eventType&eventTypeXidCriticalError == 0 {
			continue
		}
		if uuid := c.eventDevice(&data); uuid != "" {
			c.xidErrors[xidKey{device: uuid, code: data.eventData}]++
		}
	}
}

// eventDevice returns the UUID of the GPU or MIG device that an event belongs to.
func (c *collector) eventDevice(data *nvmlEventData) string {
	for _, dev := range c.devices {
		if uuid := eventMIGDevice(dev, data); uuid != "" {
			return uuid
		}

		if data.device == dev.handle {
			return dev.uuid
		}
	}

	return ""
}

// eventMIGDevice returns the MIG device of a GPU that an event belongs to, or
// "" for none. NVML gives the events of a MIG device the handle of its GPU and
// the instance IDs of the MIG device.
func eventMIGDevice(dev device, data *nvmlEventData) string {
	if data.device != dev.handle {
		return ""
	}

	var inGPUInstance []migDevice
	for _, mig := range dev.migDevices {
		if data.instance == mig.instance {
			return mig.uuid
		}

		if data.instance.gpu == mig.instance.gpu {
			inGPUInstance = append(inGPUInstance, mig)
		}
	}

	// An event of a GPU instance that holds several MIG devices stays on the GPU.
	if data.instance.compute == instanceNotAttributable && len(inGPUInstance) == 1 {
		return inGPUInstance[0].uuid
	}

	return ""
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
// its metric, or nil when the call failed.
func scaled[T uint32 | uint64](code int32, value *T, factor float64) *float64 {
	if code != nvmlSuccess {
		return nil
	}

	return new(float64(*value) * factor)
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
