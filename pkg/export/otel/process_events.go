// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel // import "go.opentelemetry.io/obi/pkg/export/otel"

import (
	"context"
	"log/slog"
	"syscall"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	semconv "go.opentelemetry.io/otel/semconv/v1.41.0"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/pipe/swarm/swarms"
	"go.opentelemetry.io/obi/pkg/processevents"
)

// ProcessEventsReceiver exports process lifecycle observations as structured OTel logs.
func ProcessEventsReceiver(info *global.ContextInfo, cfg otelcfg.LogsConfig, selection attributes.Selection, input *msg.Queue[[]processevents.Event]) swarm.InstanceFunc {
	return func(ctx context.Context) (swarm.RunFunc, error) {
		if input == nil || !cfg.Enabled() {
			return swarm.EmptyRunFunc()
		}
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		exporter, err := newLogsExporter(ctx, cfg)
		if err != nil {
			return nil, err
		}
		exportCtx, cancelExport := context.WithCancel(context.WithoutCancel(ctx))
		processor := sdklog.NewBatchProcessor(&logsExporterLifetime{Exporter: exporter, ctx: exportCtx},
			sdklog.WithMaxQueueSize(cfg.QueueSize),
			sdklog.WithExportMaxBatchSize(cfg.BatchMaxSize),
			sdklog.WithExportInterval(cfg.BatchTimeout),
			sdklog.WithExportTimeout(logsExportTimeout),
		)
		emitter := newExceptionLogEmitter(processor)
		subscription := input.Subscribe(msg.SubscriberName("otel.ProcessEventsReceiver"))
		return func(ctx context.Context) {
			defer cancelExport()
			defer func() {
				shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), logsShutdownTimeout)
				defer cancel()
				if err := processor.Shutdown(shutdownCtx); err != nil {
					slog.Warn("process event logs shutdown failed", "error", err)
				}
			}()
			swarms.ForEachInput(ctx, subscription, slog.Debug, func(events []processevents.Event) {
				for i := range events {
					emitter.emitProcess(ctx, info, selection, &events[i])
				}
			})
		}, nil
	}
}

func (e *exceptionLogEmitter) emitProcess(ctx context.Context, info *global.ContextInfo, selection attributes.Selection, event *processevents.Event) {
	if !event.Service.ExportModes.CanExportLogs() || (event.Name != processevents.Exec && event.Name != processevents.Exit) {
		return
	}
	logger := e.loggerForService(info, selection, &event.Service)
	var record otellog.Record
	record.SetEventName(event.Name)
	record.SetTimestamp(event.Timestamp)
	record.SetObservedTimestamp(event.ObservedTimestamp)
	record.SetSeverity(otellog.SeverityInfo)
	record.SetSeverityText("INFO")
	record.AddAttributes(
		attribute.Int64("process.pid", int64(event.PID)),
		attribute.Int64("obi.process.start_time", int64(event.StartTime)),
		attribute.String("process.command", event.Command),
		semconv.ProcessUserID(int(event.OwnerID)),
	)
	if event.ParentPID != 0 {
		record.AddAttributes(attribute.Int64("process.parent_pid", int64(event.ParentPID)))
	}
	if event.Executable != "" {
		record.AddAttributes(semconv.ProcessExecutablePath(event.Executable))
	}
	if event.ExecutableTruncated {
		record.AddAttributes(attribute.Bool("obi.process.executable.truncated", true))
	}
	if event.Flags != "" {
		record.AddAttributes(attribute.String("obi.process.flags", event.Flags))
	}
	if len(event.Arguments) > 0 {
		record.AddAttributes(attribute.StringSlice("process.command_args", event.Arguments))
	}
	if event.ArgumentsTruncated {
		record.AddAttributes(attribute.Bool("obi.process.arguments.truncated", true))
	}
	if event.Name == processevents.Exit {
		status := syscall.WaitStatus(event.RawExitStatus)
		if status.Exited() {
			record.AddAttributes(attribute.Int("process.exit.code", status.ExitStatus()))
		}
		if status.Signaled() {
			record.AddAttributes(attribute.Int("obi.process.exit.signal", int(status.Signal())))
		}
	}
	logger.Emit(ctx, record)
}
