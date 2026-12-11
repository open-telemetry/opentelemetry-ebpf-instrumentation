// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package stats

import (
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

const (
	testSockPtr  = 0xffff888012345678
	testStartNs  = 1000
	testCgroupID = 7
	testPID      = 100
)

var (
	testTransmit = uint8(ebpf.CodeDirectionTransmit)
	testReceive  = uint8(ebpf.CodeDirectionReceive)
)

func TestCloseWithoutSweepExportsTheTotal(t *testing.T) {
	totals := NewTCPIoTotals()

	assert.Equal(t, uint64(300), totals.closeDelta(ioKey(testTransmit), 300))
}

func TestCloseAfterSweepExportsOnlyTheRest(t *testing.T) {
	totals := NewTCPIoTotals()
	sweepEntries(t, totals, ioEntry(testStartNs, 300, 600))

	assert.Equal(t, uint64(50), totals.closeDelta(ioKey(testTransmit), 350))
	assert.Equal(t, uint64(0), totals.closeDelta(ioKey(testReceive), 600))
}

func TestCloseBelowTheSweptTotalExportsNothing(t *testing.T) {
	totals := NewTCPIoTotals()
	sweepEntries(t, totals, ioEntry(testStartNs, 300, 0))

	// cannot happen while only the flush probes delete; a bad event must not wrap the subtraction
	assert.Equal(t, uint64(0), totals.closeDelta(ioKey(testTransmit), 280))
}

func TestCloseIsExportedOnce(t *testing.T) {
	totals := NewTCPIoTotals()
	key := ioKey(testTransmit)

	assert.Equal(t, uint64(300), totals.closeDelta(key, 300))
	sweepEntries(t, totals)
	assert.Empty(t, totals.exported)
}

func TestSweepExportsBothDirectionsWithTheirAttributes(t *testing.T) {
	totals := NewTCPIoTotals()
	entry := ioEntry(testStartNs, 300, 600)
	entry.accum.Role = uint8(ebpf.CodeRoleClient)
	entry.accum.CgroupID = testCgroupID
	entry.accum.PID = testPID
	entry.accum.Conn = ebpf.Conn{
		S_addr: testIP("192.0.2.1"),
		D_addr: testIP("198.51.100.2"),
		S_port: 43123,
		D_port: 443,
	}

	got := sweepEntries(t, totals, entry)

	require.Len(t, got, 2)
	assert.Equal(t, &ebpf.Stat{
		Type:        ebpf.StatTypeTCPIo,
		TCPIo:       &ebpf.TCPIo{Direction: testTransmit, Role: uint8(ebpf.CodeRoleClient), Bytes: 300},
		CommonAttrs: withProcess(commonAttrs(entry.accum.Conn)),
	}, got[0])
	assert.Equal(t, &ebpf.Stat{
		Type:        ebpf.StatTypeTCPIo,
		TCPIo:       &ebpf.TCPIo{Direction: testReceive, Role: uint8(ebpf.CodeRoleClient), Bytes: 600},
		CommonAttrs: withProcess(commonAttrs(entry.accum.Conn)),
	}, got[1])
}

func TestSweepExportsOnlyTheGrowth(t *testing.T) {
	totals := NewTCPIoTotals()
	sweepEntries(t, totals, ioEntry(testStartNs, 300, 600))

	got := sweepEntries(t, totals, ioEntry(testStartNs, 450, 600))
	require.Len(t, got, 1)
	assert.Equal(t, testTransmit, got[0].TCPIo.Direction)
	assert.Equal(t, uint32(150), got[0].TCPIo.Bytes)

	assert.Empty(t, sweepEntries(t, totals, ioEntry(testStartNs, 450, 600)))
}

func TestTCPIoLargeDeltasPreserveEveryByte(t *testing.T) {
	for _, bytes := range []uint64{0, math.MaxUint32, math.MaxUint32 + 1, 5 << 30, 2 * math.MaxUint32} {
		t.Run(strconv.FormatUint(bytes, 10), func(t *testing.T) {
			totals := NewTCPIoTotals()
			entry := ioEntry(testStartNs, bytes, bytes)
			entry.accum.Role = uint8(ebpf.CodeRoleClient)
			entry.accum.CgroupID = testCgroupID
			entry.accum.PID = testPID

			stats := sweepEntries(t, totals, entry)
			assertTCPIoBytes(t, stats, bytes, bytes)
			for _, stat := range stats {
				assert.Equal(t, entry.accum.Role, stat.TCPIo.Role)
				assert.Equal(t, tcpIoCommonAttrs(entry.accum.Conn, testCgroupID, testPID, testStartNs), stat.CommonAttrs)
			}
			assert.Empty(t, sweepEntries(t, totals, entry))

			for _, direction := range []uint8{testTransmit, testReceive} {
				raw := newWireStat(ebpf.StatTypeTCPIo, wireSizeTCPIo, wireTCPIoConnOffset, entry.accum.Conn)
				raw[wireTCPIoDirectionOffset] = direction
				raw[wireTCPIoRoleOffset] = entry.accum.Role
				binary.NativeEndian.PutUint64(raw[wireTCPIoSockPtrOffset:], testSockPtr)
				binary.NativeEndian.PutUint64(raw[wireTCPIoStartNsOffset:], testStartNs)
				binary.NativeEndian.PutUint64(raw[wireTCPIoBytesOffset:], 2*bytes)
				binary.NativeEndian.PutUint64(raw[wireTCPIoCgroupIDOffset:], testCgroupID)
				binary.NativeEndian.PutUint32(raw[wireTCPIoPIDOffset:], testPID)

				chunks, ignore, err := parseStat(totals, &ringbuf.Record{RawSample: raw})
				require.NoError(t, err)
				assert.Equal(t, bytes == 0, ignore)
				var closed []*ebpf.Stat
				if !ignore {
					closed = slices.Collect(chunks)
				}
				if direction == testTransmit {
					assertTCPIoBytes(t, closed, bytes, 0)
				} else {
					assertTCPIoBytes(t, closed, 0, bytes)
				}
				for _, stat := range closed {
					assert.Equal(t, entry.accum.Role, stat.TCPIo.Role)
					assert.Equal(t, tcpIoCommonAttrs(entry.accum.Conn, testCgroupID, testPID, testStartNs), stat.CommonAttrs)
				}
			}
		})
	}
}

func assertTCPIoBytes(t *testing.T, stats []*ebpf.Stat, transmit, receive uint64) {
	t.Helper()
	var gotTransmit, gotReceive uint64
	for _, stat := range stats {
		require.NotZero(t, stat.TCPIo.Bytes)
		if stat.TCPIo.Direction == testTransmit {
			gotTransmit += uint64(stat.TCPIo.Bytes)
		} else {
			require.Equal(t, testReceive, stat.TCPIo.Direction)
			gotReceive += uint64(stat.TCPIo.Bytes)
		}
	}
	assert.Equal(t, transmit, gotTransmit)
	assert.Equal(t, receive, gotReceive)
}

func TestParseStatStreamsLargeCloseDelta(t *testing.T) {
	raw := newWireStat(ebpf.StatTypeTCPIo, wireSizeTCPIo, wireTCPIoConnOffset, ebpf.Conn{})
	binary.NativeEndian.PutUint64(raw[wireTCPIoBytesOffset:], math.MaxUint64)

	stats, ignore, err := parseStat(NewTCPIoTotals(), &ringbuf.Record{RawSample: raw})
	require.NoError(t, err)
	require.False(t, ignore)
	for stat := range stats {
		assert.Equal(t, uint32(math.MaxUint32), stat.TCPIo.Bytes)
		return
	}
	t.Fatal("missing TCP IO delta")
}

func TestSweepSkipsDirectionsWithoutBytes(t *testing.T) {
	totals := NewTCPIoTotals()

	got := sweepEntries(t, totals, ioEntry(testStartNs, 0, 600))

	require.Len(t, got, 1)
	assert.Equal(t, testReceive, got[0].TCPIo.Direction)
}

func TestSweepTellsASocketAtAReusedAddressApart(t *testing.T) {
	totals := NewTCPIoTotals()
	sweepEntries(t, totals, ioEntry(testStartNs, 300, 0))

	got := sweepEntries(t, totals, ioEntry(testStartNs+1, 50, 0))

	require.Len(t, got, 1)
	assert.Equal(t, uint32(50), got[0].TCPIo.Bytes)
}

func TestSweepExportsAKeyReadTwiceOnce(t *testing.T) {
	totals := NewTCPIoTotals()

	got := sweepEntries(t, totals,
		ioEntry(testStartNs, 300, 0),
		ioEntry(testStartNs, 320, 0))

	require.Len(t, got, 2)
	assert.Equal(t, uint32(300), got[0].TCPIo.Bytes)
	assert.Equal(t, uint32(20), got[1].TCPIo.Bytes)
}

func TestSweepKeepsAMissingSocketUntilItsCloseEventCanArrive(t *testing.T) {
	totals := NewTCPIoTotals()
	key := ioKey(testTransmit)
	sweepEntries(t, totals, ioEntry(testStartNs, 300, 0))

	// the kernel deleted the entry, its close event is still in the ring buffer
	sweepEntries(t, totals)
	assert.Equal(t, uint64(0), totals.closeDelta(key, 300))
}

func TestSweepDropsASocketAfterTheGracePeriod(t *testing.T) {
	totals := NewTCPIoTotals()
	sweepEntries(t, totals, ioEntry(testStartNs, 300, 0))

	for range tcpIoMissedSweepsBeforeDrop - 1 {
		sweepEntries(t, totals)
		assert.Contains(t, totals.exported, ioKey(testTransmit))
	}
	sweepEntries(t, totals)
	assert.Empty(t, totals.exported)
}

func TestSweepReadErrorKeepsTheTotals(t *testing.T) {
	totals := NewTCPIoTotals()
	sweepEntries(t, totals, ioEntry(testStartNs, 300, 0))

	got, err := totals.sweep(func() (tcpIoSnapshot, error) { return tcpIoSnapshot{}, errors.New("read failed") })

	require.Error(t, err)
	assert.Nil(t, got)
	assert.Equal(t, uint64(50), totals.closeDelta(ioKey(testTransmit), 350))
}

func TestCloseDuringTheMapReadIsNotExportedAgain(t *testing.T) {
	totals := NewTCPIoTotals()
	key := ioKey(testTransmit)
	sweepEntries(t, totals, ioEntry(testStartNs, 50, 0))

	var closed uint64
	got, err := totals.sweep(func() (tcpIoSnapshot, error) {
		// the read copied the entry at 100, then the socket sent 20 more bytes and closed
		closed = totals.closeDelta(key, 120)
		return tcpIoSnapshot{entries: []tcpIoEntry{ioEntry(testStartNs, 100, 0)}}, nil
	})

	require.NoError(t, err)
	assert.Equal(t, uint64(70), closed)
	assert.Empty(t, got)
	assert.Empty(t, totals.exported)
}

func TestCloseDuringAFailedMapReadDoesNotHideTheNextSweep(t *testing.T) {
	totals := NewTCPIoTotals()
	key := ioKey(testTransmit)

	_, err := totals.sweep(func() (tcpIoSnapshot, error) {
		totals.closeDelta(key, 120)
		return tcpIoSnapshot{}, errors.New("read failed")
	})
	require.Error(t, err)

	got := sweepEntries(t, totals, ioEntry(testStartNs, 300, 0))
	require.Len(t, got, 1)
	assert.Equal(t, uint32(300), got[0].TCPIo.Bytes)
}

func TestPartialSweepExportsWhatItReadAndKeepsTheRest(t *testing.T) {
	totals := NewTCPIoTotals()
	notReached := ioEntry(testStartNs, 100, 0)
	notReached.sockPtr = testSockPtr + 64
	notReachedKey := tcpIoKey{sockPtr: notReached.sockPtr, startNs: testStartNs, direction: testTransmit}
	sweepEntries(t, totals, ioEntry(testStartNs, 300, 0), notReached)

	// more partial reads than the grace period: the socket they do not reach is still open
	for i := range uint64(tcpIoMissedSweepsBeforeDrop + 1) {
		got := sweepSnapshot(t, totals, tcpIoSnapshot{
			entries: []tcpIoEntry{ioEntry(testStartNs, 310+10*i, 0)},
			partial: true,
		})

		require.Len(t, got, 1)
		assert.Equal(t, uint32(10), got[0].TCPIo.Bytes)
	}

	assert.Equal(t, uint64(30), totals.closeDelta(notReachedKey, 130))
}

func TestParseStatIgnoresACloseAlreadyExportedBySweeps(t *testing.T) {
	totals := NewTCPIoTotals()
	sweepEntries(t, totals, ioEntry(testStartNs, 300, 0))
	raw := newWireStat(ebpf.StatTypeTCPIo, wireSizeTCPIo, wireTCPIoConnOffset, ebpf.Conn{})
	raw[wireTCPIoDirectionOffset] = testTransmit
	binary.NativeEndian.PutUint64(raw[wireTCPIoSockPtrOffset:], testSockPtr)
	binary.NativeEndian.PutUint64(raw[wireTCPIoStartNsOffset:], testStartNs)
	binary.NativeEndian.PutUint64(raw[wireTCPIoBytesOffset:], 300)

	got, ignore, err := parseStat(totals, &ringbuf.Record{RawSample: raw})

	require.NoError(t, err)
	assert.True(t, ignore)
	assert.Nil(t, got)
}

func TestNilSweeperMarksTheQueueCloseable(t *testing.T) {
	var sweeper *TCPIoSweeper
	out := msg.NewQueue[[]*ebpf.Stat](msg.ChannelBufferLen(1))
	output := out.Subscribe()

	sweeper.Loop(out)(t.Context())

	_, ok := <-output
	assert.False(t, ok)
}

func ioKey(direction uint8) tcpIoKey {
	return tcpIoKey{sockPtr: testSockPtr, startNs: testStartNs, direction: direction}
}

func ioEntry(startNs, transmit, receive uint64) tcpIoEntry {
	return tcpIoEntry{sockPtr: testSockPtr, accum: ebpf.TCPIoAccum{
		TransmitBytes: transmit,
		ReceiveBytes:  receive,
		StartNs:       startNs,
	}}
}

func sweepEntries(t *testing.T, totals *TCPIoTotals, entries ...tcpIoEntry) []*ebpf.Stat {
	t.Helper()
	return sweepSnapshot(t, totals, tcpIoSnapshot{entries: entries})
}

func sweepSnapshot(t *testing.T, totals *TCPIoTotals, snapshot tcpIoSnapshot) []*ebpf.Stat {
	t.Helper()
	got, err := totals.sweep(func() (tcpIoSnapshot, error) { return snapshot, nil })
	require.NoError(t, err)
	return got
}
