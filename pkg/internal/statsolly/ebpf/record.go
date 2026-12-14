// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"

import (
	"iter"
	"math"
)

// LegacyStats splits a record only when the existing export API needs uint32
// byte counts. Each chunk owns its TCP IO payload because queues retain pointers.
// Breaking iteration stops conversion without expanding the rest of a large delta.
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
