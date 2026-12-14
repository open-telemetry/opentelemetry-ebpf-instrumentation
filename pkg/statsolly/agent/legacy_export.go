// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent // import "go.opentelemetry.io/obi/pkg/statsolly/agent"

import (
	"context"
	"time"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
	"go.opentelemetry.io/obi/pkg/internal/shutdown"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

// forwardLegacyStats converts filtered records for the shared export queue.
// It bounds large TCP IO deltas by the batch size and shutdown drain deadline.
func forwardLegacyStats(readerCtx context.Context, shutdownTimeout time.Duration, batchLength int,
	input *msg.Queue[[]*ebpf.Record], output *msg.Queue[[]*ebpf.Stat],
) swarm.RunFunc {
	in := input.Subscribe(msg.SubscriberName("StatsExportAdapter"))
	return func(ctx context.Context) {
		defer output.MarkCloseable()
		// Leave one drain interval for exporters to flush after conversion stops.
		drainTimeout := shutdown.ExportBudget(tracefs.EffectiveShutdownTimeout(shutdownTimeout)) -
			shutdown.DrainTimeout(shutdownTimeout)
		drainCtx, cancel := shutdown.DrainContext(readerCtx, drainTimeout)
		defer cancel()
		stop := context.AfterFunc(ctx, cancel)
		defer stop()

		batchLength := max(1, batchLength)
		batch := make([]*ebpf.Stat, 0, batchLength)
		flush := func() {
			if len(batch) == 0 {
				return
			}
			output.SendCtx(drainCtx, batch)
			batch = make([]*ebpf.Stat, 0, batchLength)
		}
		for records := range in {
			for _, record := range records {
				// Keep draining input after the deadline so this subscriber cannot
				// prevent the upstream pipeline from closing its queues.
				if drainCtx.Err() != nil {
					continue
				}
				for stat := range ebpf.LegacyStats(record) {
					if drainCtx.Err() != nil {
						break
					}
					batch = append(batch, stat)
					if len(batch) == batchLength {
						flush()
					}
				}
			}
			flush()
		}
	}
}
