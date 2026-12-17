// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf

import (
	"math"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

func TestLegacyStatsPreservesBytesAndMetadata(t *testing.T) {
	for _, bytes := range []uint64{0, 1, math.MaxUint32 - 1, math.MaxUint32, math.MaxUint32 + 1, 5 << 30, 2*math.MaxUint32 + 1} {
		record := &Record{
			Type:  StatTypeTCPIo,
			TCPIo: &TCPIo64{Direction: uint8(CodeDirectionTransmit), Role: uint8(CodeRoleClient), Bytes: bytes},
			CommonAttrs: pipe.CommonAttrs{
				SrcPID: 123, SrcCgroupID: 456, SrcStartNs: 789,
				SrcPort: 1234, DstPort: 443, SrcName: "client", DstName: "server",
			},
		}
		stats := slices.Collect(LegacyStats(record))
		var total uint64
		for _, stat := range stats {
			total += uint64(stat.TCPIo.Bytes)
			assert.Equal(t, record.Type, stat.Type)
			assert.Equal(t, record.CommonAttrs, stat.CommonAttrs)
			assert.Equal(t, record.TCPIo.Direction, stat.TCPIo.Direction)
			assert.Equal(t, record.TCPIo.Role, stat.TCPIo.Role)
		}
		assert.Equal(t, bytes, total)
		assert.Equal(t, bytes, record.TCPIo.Bytes)
		if len(stats) > 1 {
			assert.NotSame(t, stats[0], stats[1])
			assert.NotSame(t, stats[0].TCPIo, stats[1].TCPIo)
		}
	}
}

func TestLegacyStatsStopsLargeExpansion(t *testing.T) {
	record := &Record{Type: StatTypeTCPIo, TCPIo: &TCPIo64{Bytes: math.MaxUint64}}
	for stat := range LegacyStats(record) {
		assert.Equal(t, uint32(math.MaxUint32), stat.TCPIo.Bytes)
		return
	}
	t.Fatal("missing TCP IO record")
}

func TestLegacyStatsPreservesOtherPayloads(t *testing.T) {
	records := []*Record{
		{Type: StatTypeTCPRtt, TCPRtt: &TCPRtt{SrttUs: 123, Role: uint8(CodeRoleClient)}},
		{Type: StatTypeTCPFailedConnection, TCPFailedConnection: &TCPFailedConnection{Reason: uint8(CodeTimedOut)}},
		{Type: StatTypeTCPSuccessfulConnection, TCPSuccessfulConnection: &TCPSuccessfulConnection{Role: uint8(CodeRoleServer)}},
		{Type: StatTypeTCPRetransmit, TCPRetransmit: true},
		{Type: StatTypeTCPReset, TCPReset: &TCPReset{Direction: uint8(CodeDirectionReceive), Cause: uint8(CodeResetCauseTimeout)}},
	}
	for _, record := range records {
		stats := slices.Collect(LegacyStats(record))
		require.Len(t, stats, 1)
		assert.Equal(t, record.Type, stats[0].Type)
		assert.Equal(t, record.TCPRtt, stats[0].TCPRtt)
		assert.Equal(t, record.TCPFailedConnection, stats[0].TCPFailedConnection)
		assert.Equal(t, record.TCPSuccessfulConnection, stats[0].TCPSuccessfulConnection)
		assert.Equal(t, record.TCPRetransmit, stats[0].TCPRetransmit)
		assert.Equal(t, record.TCPReset, stats[0].TCPReset)
		assert.Nil(t, stats[0].TCPIo)
	}
}
