// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package processevents

import (
	"os"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/obi"
	process "go.opentelemetry.io/obi/pkg/processevents"
)

func rawRecord(event BpfAuditEventT) *ringbuf.Record {
	data := unsafe.Slice((*byte)(unsafe.Pointer(&event)), int(unsafe.Sizeof(event)))
	return &ringbuf.Record{RawSample: append([]byte(nil), data...)}
}

func testTracer() (*Tracer, BpfAuditIdentityT) {
	cfg := obi.DefaultConfig
	tracer := New(&cfg, imetrics.NoopReporter{})
	file := exec.New(exec.Init{Pid: 100, StartTime: 123, CmdExePath: "/bin/worker", Service: svc.Attrs{UID: svc.UID{Name: "selected"}}})
	key := identity(file)
	tracer.roots.Add(key, file)
	return tracer, key
}

func TestProcessEventsParser(t *testing.T) {
	tracer, root := testTracer()
	key := BpfAuditIdentityT{Pid: 101, StartTime: 456}
	raw := BpfAuditEventT{Process: key, Root: root, Kind: 1, ParentPid: 100, ArgsCount: 1, Truncated: 1}
	copy(raw.Executable[:], "/bin/true")
	copy(raw.Args[0][:], "secret")
	event, ignored, err := tracer.Parse(t.Context(), rawRecord(raw))
	require.NoError(t, err)
	require.False(t, ignored)
	require.Equal(t, process.Exec, event.Name)
	require.EqualValues(t, 101, event.PID)
	require.Equal(t, "selected", event.Service.UID.Name)
	require.Empty(t, event.Arguments)
	require.False(t, event.ArgumentsTruncated)
	tracer.cfg.ProcessEvents.IncludeArguments = true
	event, ignored, err = tracer.Parse(t.Context(), rawRecord(raw))
	require.NoError(t, err)
	require.False(t, ignored)
	require.Equal(t, []string{"secret"}, event.Arguments)
	require.True(t, event.ArgumentsTruncated)
	raw.Kind, raw.ExitStatus = 2, 7<<8
	raw.Executable = [256]uint8{}
	event, ignored, err = tracer.Parse(t.Context(), rawRecord(raw))
	require.NoError(t, err)
	require.False(t, ignored)
	require.Equal(t, process.Exit, event.Name)
	require.Equal(t, "/bin/true", event.Executable)
	require.Empty(t, event.Arguments)
}

func TestProcessEventsRejectPIDReuse(t *testing.T) {
	tracer, root := testTracer()
	root.StartTime++
	_, ignored, err := tracer.Parse(t.Context(), rawRecord(BpfAuditEventT{Root: root, Kind: 1}))
	require.NoError(t, err)
	require.True(t, ignored)
}

func TestProcessEventsRootCapacityPreservesExistingFamily(t *testing.T) {
	tracer, root := testTracer()
	file, ok := tracer.roots.Peek(root)
	require.True(t, ok)
	for i := 1; i < processCapacity; i++ {
		tracer.roots.Add(BpfAuditIdentityT{Pid: uint32(i), StartTime: uint64(i) + root.StartTime}, file)
	}

	pid := app.PID(os.Getpid())
	start, err := procs.StartTime(pid)
	require.NoError(t, err)
	candidate := exec.New(exec.Init{Pid: pid, StartTime: start})
	require.ErrorContains(t, tracer.Select(candidate), "process event root capacity reached")
	require.Equal(t, processCapacity, tracer.roots.Len())
	require.False(t, tracer.roots.Contains(identity(candidate)))

	for _, raw := range []BpfAuditEventT{
		{Process: root, Root: root, Kind: BpfAuditKindAuditExit},
		{Process: BpfAuditIdentityT{Pid: 101, StartTime: 456}, Root: root, Kind: BpfAuditKindAuditExec},
		{Process: BpfAuditIdentityT{Pid: 101, StartTime: 456}, Root: root, Kind: BpfAuditKindAuditExit},
	} {
		event, ignored, err := tracer.Parse(t.Context(), rawRecord(raw))
		require.NoError(t, err)
		require.False(t, ignored)
		require.Equal(t, "selected", event.Service.UID.Name)
	}
}

func TestProcessEventsRejectMalformedRecord(t *testing.T) {
	tracer, root := testTracer()
	_, _, err := tracer.Parse(t.Context(), &ringbuf.Record{RawSample: []byte{1}})
	require.Error(t, err)
	_, _, err = tracer.Parse(t.Context(), rawRecord(BpfAuditEventT{Root: root, Kind: 99}))
	require.Error(t, err)
	_, _, err = tracer.Parse(t.Context(), rawRecord(BpfAuditEventT{Root: root, Kind: 1, ArgsCount: 17}))
	require.Error(t, err)
}
