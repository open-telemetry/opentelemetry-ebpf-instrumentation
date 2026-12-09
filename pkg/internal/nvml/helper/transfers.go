// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import "time"

const (
	bytesPerKB  = 1000
	bytesPerKiB = 1024
	bytesPerMiB = 1 << 20
)

// transfer is the number of bytes that a GPU moved in one direction since the helper opened it.
type transfer struct {
	bytes float64
	read  bool
}

func (t *transfer) add(bytes float64) {
	t.bytes += bytes
	t.read = true
}

// total returns nil until a reading succeeded.
func (t *transfer) total() *float64 {
	if !t.read {
		return nil
	}

	return new(t.bytes)
}

// counter adds up how much a total that NVML keeps grew between readings. A
// total in a 32-bit field wraps around, so it is read more often than it can wrap.
type counter struct {
	transfer
	last uint64
}

func (c *counter) update(field nvmlFieldValue, unit float64) {
	if field.nvmlReturn != nvmlSuccess {
		return
	}

	value := field.value
	switch field.valueType {
	case valueTypeUnsignedInt:
		value = uint64(uint32(value))
	case valueTypeUnsignedLongLong:
	default:
		return
	}

	// The first reading is where the total starts.
	if c.read {
		c.add(float64(c.increment(value, field.valueType)) * unit)
	}
	c.last, c.read = value, true
}

// increment is how much the total grew since the previous reading. A 32-bit
// total that went down wrapped around, and a 64-bit one started over.
func (c *counter) increment(value uint64, valueType uint32) uint64 {
	if valueType == valueTypeUnsignedInt {
		return uint64(uint32(value) - uint32(c.last))
	}
	if value < c.last {
		return value
	}

	return value - c.last
}

// pollTransfers reads the bytes that the GPUs moved since the previous poll.
func (c *collector) pollTransfers() {
	now := c.now()
	for i := range c.devices {
		c.readTransfers(&c.devices[i], now)
	}
}

func (c *collector) readTransfers(d *device, now time.Time) {
	fields := [...]nvmlFieldValue{
		{fieldID: fieldNVLinkCount},
		{fieldID: fieldNVLinkTX, scopeID: allLinks},
		{fieldID: fieldNVLinkRX, scopeID: allLinks},
	}
	if c.lib.FieldValues(d.handle, int32(len(fields)), &fields[0]) == nvmlSuccess {
		links := fields[0].number()
		d.links = links != nil && *links > 0
		d.nvlinkTX.update(fields[1], bytesPerKiB)
		d.nvlinkRX.update(fields[2], bytesPerKiB)
	}

	// GPM measures the PCIe traffic of the GPUs that support it over whole sample windows.
	if d.previous == 0 {
		c.readPCIeThroughput(d, now)
	}
}

// readPCIeThroughput adds the PCIe traffic since the previous poll, at the rate
// that NVML measures now over 20 ms. NVML also keeps PCIe byte totals, but in
// 32-bit fields that wrap around several times a second under load.
func (c *collector) readPCIeThroughput(d *device, now time.Time) {
	elapsed := now.Sub(d.polled).Seconds()
	d.polled = now

	var kbPerSecond uint32
	if c.lib.PcieThroughput(d.handle, pcieCounterTX, &kbPerSecond) == nvmlSuccess {
		d.pcieTX.add(float64(kbPerSecond) * bytesPerKB * elapsed)
	}
	if c.lib.PcieThroughput(d.handle, pcieCounterRX, &kbPerSecond) == nvmlSuccess {
		d.pcieRX.add(float64(kbPerSecond) * bytesPerKB * elapsed)
	}
}
