// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	logdata "go.opentelemetry.io/collector/pdata/plog"
	sdklog "go.opentelemetry.io/otel/sdk/log"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/processevents"
)

func processLogs(t *testing.T, events ...processevents.Event) logdata.Logs {
	t.Helper()
	logs := logdata.NewLogs()
	exporter := &consumerLogsExporter{send: func(_ context.Context, batch logdata.Logs) error { batch.CopyTo(logs); return nil }}
	processor := sdklog.NewSimpleProcessor(exporter)
	emitter := newExceptionLogEmitter(processor)
	for i := range events {
		emitter.emitProcess(t.Context(), &global.ContextInfo{}, nil, &events[i])
	}
	require.NoError(t, processor.Shutdown(t.Context()))
	return logs
}

func processFixture() processevents.Event {
	return processevents.Event{Name: processevents.Exec, Timestamp: time.Unix(100, 0), ObservedTimestamp: time.Unix(101, 0), PID: 42, ParentPID: 40, StartTime: 123, OwnerID: 1000, Command: "worker", Executable: "/usr/bin/worker", Arguments: []string{"worker", "run"}, Service: svc.Attrs{UID: svc.UID{Name: "audit-only"}}}
}

func TestProcessEventsReceiverFlushesOnShutdown(t *testing.T) {
	cfg := logsTestConfig()
	cfg.BatchMaxSize, cfg.QueueSize, cfg.BatchTimeout = 8, 16, time.Hour
	received := make(chan logdata.Logs, 1)
	cfg.LogsExport = func(_ context.Context, logs logdata.Logs) error { received <- logs; return nil }
	input := msg.NewQueue[[]processevents.Event]()
	run, err := ProcessEventsReceiver(&global.ContextInfo{}, cfg, nil, input)(t.Context())
	require.NoError(t, err)
	first := processFixture()
	second := first
	second.Name, second.RawExitStatus = processevents.Exit, 7<<8
	input.Send([]processevents.Event{first, second})
	input.Close()
	run(t.Context())
	select {
	case logs := <-received:
		require.Equal(t, 2, logs.LogRecordCount())
		require.Equal(t, processevents.Exec, logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).EventName())
		require.Equal(t, processevents.Exit, logs.ResourceLogs().At(1).ScopeLogs().At(0).LogRecords().At(0).EventName())
	default:
		t.Fatal("process event logs were not flushed on shutdown")
	}
}

func TestProcessEventsLogsIndependentOfApplicationExport(t *testing.T) {
	event := processFixture()
	logs := processLogs(t, event)
	require.Equal(t, 1, logs.LogRecordCount())
	resource := logs.ResourceLogs().At(0)
	name, ok := resource.Resource().Attributes().Get("service.name")
	require.True(t, ok)
	require.Equal(t, "audit-only", name.Str())
	record := resource.ScopeLogs().At(0).LogRecords().At(0)
	require.Equal(t, processevents.Exec, record.EventName())
	require.Equal(t, event.Timestamp.UnixNano(), record.Timestamp().AsTime().UnixNano())
	require.True(t, record.TraceID().IsEmpty())
	pid, ok := record.Attributes().Get("process.pid")
	require.True(t, ok)
	require.EqualValues(t, 42, pid.Int())
	args, ok := record.Attributes().Get("process.command_args")
	require.True(t, ok)
	require.Equal(t, []any{"worker", "run"}, args.Slice().AsRaw())
}

func TestProcessEventsExitStatus(t *testing.T) {
	for _, tc := range []struct {
		raw       int32
		attribute string
		value     int64
	}{
		{7 << 8, "process.exit.code", 7},
		{9, "obi.process.exit.signal", 9},
	} {
		event := processFixture()
		event.Name, event.RawExitStatus = processevents.Exit, tc.raw
		event.Arguments = nil
		logs := processLogs(t, event)
		record := logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
		value, ok := record.Attributes().Get(tc.attribute)
		require.True(t, ok)
		require.Equal(t, tc.value, value.Int())
		_, hasArgs := record.Attributes().Get("process.command_args")
		require.False(t, hasArgs)
	}
}

func TestProcessEventsLogsRespectExports(t *testing.T) {
	event := processFixture()
	event.Service.ExportModes = services.NewExportModes()
	event.Service.ExportModes.AllowTraces()
	require.Zero(t, processLogs(t, event).LogRecordCount())
	event.Service.ExportModes.AllowLogs()
	require.Equal(t, 1, processLogs(t, event).LogRecordCount())
}

func TestProcessEventsLogsRejectUnknownEvent(t *testing.T) {
	event := processFixture()
	event.Name = "unknown"
	require.Zero(t, processLogs(t, event).LogRecordCount())
}
