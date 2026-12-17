// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"math"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
	"go.opentelemetry.io/obi/pkg/internal/shutdown"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func TestLegacyExportBoundsBatchesAndPreservesRecords(t *testing.T) {
	input := msg.NewQueue[[]*ebpf.Record]()
	output := msg.NewQueue[[]*ebpf.Stat](msg.ChannelBufferLen(3))
	exported := output.Subscribe()
	run := forwardLegacyStats(t.Context(), time.Second, 2, input, output)
	record := fakeIoRecord(1234, 443, uint8(ebpf.CodeDirectionTransmit), 2*math.MaxUint32+1)
	input.SendCtx(t.Context(), []*ebpf.Record{record, fakeRetransmitRecord(1234, 443)})
	input.MarkCloseable()
	run(t.Context())
	var stats []*ebpf.Stat
	for batch := range exported {
		assert.LessOrEqual(t, len(batch), 2)
		stats = append(stats, batch...)
	}
	require.Len(t, stats, 4)
	assert.Equal(t, uint32(math.MaxUint32), stats[0].TCPIo.Bytes)
	assert.Equal(t, uint32(math.MaxUint32), stats[1].TCPIo.Bytes)
	assert.Equal(t, uint32(1), stats[2].TCPIo.Bytes)
	assert.True(t, stats[3].TCPRetransmit)
	for _, stat := range stats[:3] {
		assert.Equal(t, record.CommonAttrs, stat.CommonAttrs)
	}
	assert.Equal(t, uint64(2*math.MaxUint32+1), record.TCPIo.Bytes)
}

func TestLegacyExportReservesFlushTimeAndDrainsInputOnShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		input := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(2))
		output := msg.NewQueue[[]*ebpf.Stat](msg.ChannelBufferLen(0))
		exported := output.Subscribe()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		const shutdownTimeout = 8 * time.Second
		run := forwardLegacyStats(ctx, shutdownTimeout, 2, input, output)
		input.SendCtx(t.Context(), []*ebpf.Record{fakeIoRecord(1234, 443, 0, math.MaxUint64)})
		input.SendCtx(t.Context(), []*ebpf.Record{fakeRetransmitRecord(1234, 443)})
		input.MarkCloseable()
		done := make(chan struct{})
		go func() {
			defer close(done)
			run(t.Context())
		}()
		synctest.Wait()
		start := time.Now()
		cancel()
		<-done
		remaining := shutdown.ExportBudget(tracefs.EffectiveShutdownTimeout(shutdownTimeout)) - time.Since(start)
		assert.Equal(t, shutdown.DrainTimeout(shutdownTimeout), remaining)
		_, open := <-exported
		assert.False(t, open, "the shared export queue must close after input is drained")
	})
}
