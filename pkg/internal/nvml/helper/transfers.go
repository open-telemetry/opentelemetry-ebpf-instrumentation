// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

const (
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
	case valueTypeUnsignedLong, valueTypeUnsignedLongLong:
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

// pollTransfers reads the NVLink bytes that the GPUs moved since the previous poll.
func (c *collector) pollTransfers() {
	for i := range c.devices {
		c.readTransfers(&c.devices[i])
	}
}

func (c *collector) readTransfers(d *device) {
	if d.noNVLinks {
		return
	}

	fields := [...]nvmlFieldValue{
		{fieldID: fieldNVLinkCount},
		{fieldID: fieldNVLinkTX, scopeID: allLinks},
		{fieldID: fieldNVLinkRX, scopeID: allLinks},
	}
	if c.lib.FieldValues(d.handle, int32(len(fields)), &fields[0]) == nvmlSuccess {
		if links := fields[0].number(); links != nil {
			d.links = *links > 0
			d.noNVLinks = *links == 0
		}
		d.nvlinkTX.update(fields[1], bytesPerKiB)
		d.nvlinkRX.update(fields[2], bytesPerKiB)
	}
}
