// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"time"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
	"go.opentelemetry.io/obi/pkg/internal/shutdown"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

// forwardLegacyStats narrows only the external queue's copy of each filtered
// record. Expansion is bounded by the batch size and the shutdown export budget.
func forwardLegacyStats(readerCtx context.Context, shutdownTimeout time.Duration, batchLength int,
	input *msg.Queue[[]*ebpf.Record], output *msg.Queue[[]*ebpf.Stat],
) swarm.RunFunc {
	in := input.Subscribe(msg.SubscriberName("LegacyStatsExport"))
	return func(ctx context.Context) {
		defer output.MarkCloseable()
		drainCtx, cancel := shutdown.DrainContext(readerCtx,
			shutdown.ExportBudget(tracefs.EffectiveShutdownTimeout(shutdownTimeout)))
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
