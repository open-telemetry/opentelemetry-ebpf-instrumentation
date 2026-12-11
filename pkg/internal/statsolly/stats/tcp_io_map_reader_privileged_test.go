// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64) && privileged_tests

package stats

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/shutdown"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func TestTCPIoMapReaderReadsEveryEntry(t *testing.T) {
	accum := newTCPIoAccumMap(t)
	// more than one batch, so the batch reader follows its cursor
	want := putTCPIoEntries(t, accum, tcpIoReadBatchLen+10)

	for _, iterate := range []bool{false, true} {
		t.Run(fmt.Sprintf("iterate=%t", iterate), func(t *testing.T) {
			reader := newTCPIoMapReader(accum)
			reader.iterate = iterate

			got, err := reader.read(t.Context())

			require.NoError(t, err)
			assert.Equal(t, want, tcpIoEntriesByKey(got.entries))
			assert.False(t, got.partial)
		})
	}
}

func TestTCPIoMapReaderIteratesWhenABatchLookupFails(t *testing.T) {
	accum := newTCPIoAccumMap(t)
	// enough sockets for two of them to share a hash bucket, which a batch of one entry cannot hold
	want := putTCPIoEntries(t, accum, tcpIoReadBatchLen)
	reader := newTCPIoMapReader(accum)
	reader.keys = reader.keys[:1]
	reader.values = reader.values[:1]
	require.ErrorIs(t, reader.readBatches(t.Context()), unix.ENOSPC)

	got, err := reader.read(t.Context())

	require.NoError(t, err)
	assert.Equal(t, want, tcpIoEntriesByKey(got.entries))
	assert.False(t, reader.iterate, "only a missing batch API switches to iteration for good")
}

func TestTCPIoMapReaderStopsWhenItsContextIsDone(t *testing.T) {
	accum := newTCPIoAccumMap(t)
	require.NoError(t, accum.Put(uint64(testSockPtr), ebpf.TCPIoAccum{TransmitBytes: 300, StartNs: testStartNs}))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	for _, iterate := range []bool{false, true} {
		t.Run(fmt.Sprintf("iterate=%t", iterate), func(t *testing.T) {
			reader := newTCPIoMapReader(accum)
			reader.iterate = iterate

			got, err := reader.read(ctx)

			require.ErrorIs(t, err, context.Canceled)
			assert.Empty(t, got.entries)
		})
	}
}

func TestSweeperExportsTheLastSweepWhenShutdownStarts(t *testing.T) {
	accum := newTCPIoAccumMap(t)
	require.NoError(t, accum.Put(uint64(testSockPtr), ebpf.TCPIoAccum{TransmitBytes: 300, StartNs: testStartNs}))
	out := msg.NewQueue[[]*ebpf.Stat](msg.ChannelBufferLen(1))
	output := out.Subscribe()
	// a full queue makes the last send wait: on the cancelled context it would be dropped
	pending := []*ebpf.Stat{{Type: ebpf.StatTypeTCPRetransmit, TCPRetransmit: &ebpf.TCPRetransmit{}}}
	out.SendCtx(t.Context(), pending)
	ctx, signal := context.WithCancel(t.Context())
	signal()

	probesDetached := make(chan struct{})
	close(probesDetached)

	done := make(chan struct{})
	go func() {
		defer close(done)
		NewTCPIoSweeper(NewTCPIoTotals(), accum, time.Minute, probesDetached).Loop(out)(ctx)
	}()
	// lets the last send find the queue full
	time.Sleep(100 * time.Millisecond)

	assert.Equal(t, pending, <-output)
	got := <-output
	require.Len(t, got, 1)
	assert.Equal(t, uint64(300), got[0].TCPIo.Bytes)
	<-done
	_, ok := <-output
	assert.False(t, ok)
}

func TestSweeperWaitsForTheProbesToDetachBeforeTheLastSweep(t *testing.T) {
	accum := newTCPIoAccumMap(t)
	require.NoError(t, accum.Put(uint64(testSockPtr), ebpf.TCPIoAccum{TransmitBytes: 300, StartNs: testStartNs}))
	out := msg.NewQueue[[]*ebpf.Stat](msg.ChannelBufferLen(1))
	output := out.Subscribe()
	ctx, signal := context.WithCancel(t.Context())
	signal()

	probesDetached := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		NewTCPIoSweeper(NewTCPIoTotals(), accum, time.Minute, probesDetached).Loop(out)(ctx)
	}()
	// a probe still adds after the signal: a sweep that does not wait reads 300 by now
	time.Sleep(100 * time.Millisecond)
	require.NoError(t, accum.Put(uint64(testSockPtr), ebpf.TCPIoAccum{TransmitBytes: 450, StartNs: testStartNs}))
	close(probesDetached)

	got := <-output
	require.Len(t, got, 1)
	assert.Equal(t, uint64(450), got[0].TCPIo.Bytes)
	<-done
}

func TestSweeperWaitsForAProbeDetachLongerThanTheDrainBudget(t *testing.T) {
	accum := newTCPIoAccumMap(t)
	require.NoError(t, accum.Put(uint64(testSockPtr), ebpf.TCPIoAccum{TransmitBytes: 300, StartNs: testStartNs}))
	out := msg.NewQueue[[]*ebpf.Stat](msg.ChannelBufferLen(1))
	output := out.Subscribe()
	ctx, signal := context.WithCancel(t.Context())
	signal()

	// up to 8 s the wait for the probes is no longer than a send budget
	const shutdownTimeout = time.Minute
	probesDetached := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		NewTCPIoSweeper(NewTCPIoTotals(), accum, shutdownTimeout, probesDetached).Loop(out)(ctx)
	}()
	// the probes detach after a send budget counted from the signal has ended
	time.Sleep(shutdown.DrainTimeout(shutdownTimeout) + 200*time.Millisecond)
	require.NoError(t, accum.Put(uint64(testSockPtr), ebpf.TCPIoAccum{TransmitBytes: 450, StartNs: testStartNs}))
	close(probesDetached)

	got := <-output
	require.Len(t, got, 1)
	assert.Equal(t, uint64(450), got[0].TCPIo.Bytes)
	<-done
}

func TestSweeperRunsTheLastSweepWhenTheProbesDoNotDetach(t *testing.T) {
	accum := newTCPIoAccumMap(t)
	require.NoError(t, accum.Put(uint64(testSockPtr), ebpf.TCPIoAccum{TransmitBytes: 300, StartNs: testStartNs}))
	out := msg.NewQueue[[]*ebpf.Stat](msg.ChannelBufferLen(1))
	output := out.Subscribe()
	ctx, signal := context.WithCancel(t.Context())
	signal()

	// the wait and the send budget are half a second each
	NewTCPIoSweeper(NewTCPIoTotals(), accum, 2*time.Second, make(chan struct{})).Loop(out)(ctx)

	got := <-output
	require.Len(t, got, 1)
	assert.Equal(t, uint64(300), got[0].TCPIo.Bytes)
}

func TestSweeperSkipsTheLastSweepWithoutAShutdownTimeout(t *testing.T) {
	accum := newTCPIoAccumMap(t)
	require.NoError(t, accum.Put(uint64(testSockPtr), ebpf.TCPIoAccum{TransmitBytes: 300, StartNs: testStartNs}))
	out := msg.NewQueue[[]*ebpf.Stat](msg.ChannelBufferLen(1))
	output := out.Subscribe()
	ctx, signal := context.WithCancel(t.Context())
	signal()

	NewTCPIoSweeper(NewTCPIoTotals(), accum, 0, make(chan struct{})).Loop(out)(ctx)

	_, ok := <-output
	assert.False(t, ok)
}

func TestSweeperDeliversASweepBlockedWhenShutdownStarts(t *testing.T) {
	accum := newTCPIoAccumMap(t)
	require.NoError(t, accum.Put(uint64(testSockPtr), ebpf.TCPIoAccum{TransmitBytes: 300, StartNs: testStartNs}))
	out := msg.NewQueue[[]*ebpf.Stat](msg.ChannelBufferLen(1))
	output := out.Subscribe()
	// a full queue blocks the send of the periodic sweep, after it recorded its totals
	pending := []*ebpf.Stat{{Type: ebpf.StatTypeTCPRetransmit, TCPRetransmit: &ebpf.TCPRetransmit{}}}
	out.SendCtx(t.Context(), pending)
	ctx, signal := context.WithCancel(t.Context())

	// the drain budget is 1 s, and a send can wait 2 s after the signal
	const shutdownTimeout = 4 * time.Second
	sweeper := NewTCPIoSweeper(NewTCPIoTotals(), accum, shutdownTimeout, make(chan struct{}))
	sweeper.interval = 10 * time.Millisecond
	done := make(chan struct{})
	go func() {
		defer close(done)
		sweeper.Loop(out)(ctx)
	}()
	// lets the periodic sweep reach its send
	time.Sleep(200 * time.Millisecond)
	signal()
	// the queue frees after a drain budget counted from the signal has ended
	time.Sleep(shutdown.DrainTimeout(shutdownTimeout) + 200*time.Millisecond)

	assert.Equal(t, pending, <-output)
	// the last sweep reads the same total, so only the blocked send can deliver these bytes
	got := <-output
	require.Len(t, got, 1)
	assert.Equal(t, uint64(300), got[0].TCPIo.Bytes)
	<-done
}

func putTCPIoEntries(t *testing.T, accum *cebpf.Map, entries uint64) map[uint64]ebpf.TCPIoAccum {
	t.Helper()
	want := map[uint64]ebpf.TCPIoAccum{}
	for i := range entries {
		sockPtr := 0xffff888000000000 + i*64
		value := ebpf.TCPIoAccum{
			TransmitBytes: i + 1,
			ReceiveBytes:  2 * (i + 1),
			StartNs:       i,
			Conn:          ebpf.Conn{S_port: 40000, D_port: 443},
			Role:          uint8(ebpf.CodeRoleClient),
		}
		require.NoError(t, accum.Put(sockPtr, value))
		want[sockPtr] = value
	}
	return want
}

func tcpIoEntriesByKey(entries []tcpIoEntry) map[uint64]ebpf.TCPIoAccum {
	byKey := map[uint64]ebpf.TCPIoAccum{}
	for _, entry := range entries {
		byKey[entry.sockPtr] = entry.accum
	}
	return byKey
}

// newTCPIoAccumMap creates a map like tcp_io_accum: an LRU hash keyed by struct sock *, far from
// full, so nothing is evicted.
func newTCPIoAccumMap(t *testing.T) *cebpf.Map {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires BPF privileges; run in an isolated privileged container")
	}
	require.NoError(t, rlimit.RemoveMemlock())

	accum, err := cebpf.NewMap(&cebpf.MapSpec{
		Type:       cebpf.LRUHash,
		KeySize:    uint32(unsafe.Sizeof(uint64(0))),
		ValueSize:  uint32(unsafe.Sizeof(ebpf.TCPIoAccum{})),
		MaxEntries: 4 * tcpIoReadBatchLen,
	})
	require.NoError(t, err)
	t.Cleanup(func() { accum.Close() })
	return accum
}
