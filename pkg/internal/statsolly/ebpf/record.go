// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf

import (
	"iter"
	"math"
)

// RecordBatches preserves batches and ownership from the pipeline queue.
func RecordBatches(input <-chan []*Record) iter.Seq[[]*Record] {
	return func(yield func([]*Record) bool) {
		for batch := range input {
			if !yield(batch) {
				return
			}
		}
	}
}

// LegacyRecordBatches widens records supplied to the existing exporter APIs.
// Conversion happens as batches are consumed, without another queue or goroutine.
func LegacyRecordBatches(input <-chan []*Stat) iter.Seq[[]*Record] {
	return func(yield func([]*Record) bool) {
		for batch := range input {
			records := make([]*Record, 0, len(batch))
			for _, stat := range batch {
				record := &Record{
					Type:                    stat.Type,
					TCPRtt:                  stat.TCPRtt,
					TCPFailedConnection:     stat.TCPFailedConnection,
					TCPSuccessfulConnection: stat.TCPSuccessfulConnection,
					TCPRetransmit:           stat.TCPRetransmit,
					TCPReset:                stat.TCPReset,
					CommonAttrs:             stat.CommonAttrs,
				}
				if stat.TCPIo != nil {
					record.TCPIo = &TCPIo64{
						Direction: stat.TCPIo.Direction,
						Role:      stat.TCPIo.Role,
						Bytes:     uint64(stat.TCPIo.Bytes),
					}
				}
				records = append(records, record)
			}
			if !yield(records) {
				return
			}
		}
	}
}

// LegacyStats splits a record only when the existing export API needs uint32
// byte counts. Each yielded stat owns its payload because queues retain pointers.
// Consumers can stop a large expansion by returning false from yield.
func LegacyStats(record *Record) iter.Seq[*Stat] {
	return func(yield func(*Stat) bool) {
		var remaining uint64
		if record.TCPIo != nil {
			remaining = record.TCPIo.Bytes
		}
		for {
			chunk := &struct {
				stat Stat
				io   TCPIo
			}{stat: Stat{
				Type:                    record.Type,
				TCPRtt:                  record.TCPRtt,
				TCPFailedConnection:     record.TCPFailedConnection,
				TCPSuccessfulConnection: record.TCPSuccessfulConnection,
				TCPRetransmit:           record.TCPRetransmit,
				TCPReset:                record.TCPReset,
				CommonAttrs:             record.CommonAttrs,
			}}
			bytes := uint32(min(remaining, uint64(math.MaxUint32)))
			if record.TCPIo != nil {
				chunk.io = TCPIo{Direction: record.TCPIo.Direction, Role: record.TCPIo.Role, Bytes: bytes}
				chunk.stat.TCPIo = &chunk.io
			}
			if !yield(&chunk.stat) {
				return
			}
			remaining -= uint64(bytes)
			if remaining == 0 {
				return
			}
		}
	}
}
