// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package discover

import (
	"log/slog"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	execpkg "go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/ebpf"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/helpers/maps"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

// TestReconcileStaleInstances covers the sweep that removes PIDs whose process no longer runs
// the tracked executable:
//   - a dead PID that was the last instance of its key drops the key and emits EventDeleted
//   - a live PID whose inode no longer matches the key (PID reuse) is dropped the same way
//   - a dead PID sharing a key with a live PID is dropped, but the key and its tracer stay
//   - the live PID of a key is left untouched
func TestReconcileStaleInstances(t *testing.T) {
	// the running test binary is the live executable
	livePid := app.PID(os.Getpid())
	liveDev, liveIno, err := FindINodeForPID(livePid)
	require.NoError(t, err)

	liveKey := ebpf.ExecutableKey{Dev: liveDev, Ino: liveIno}
	deadKey := ebpf.ExecutableKey{Dev: 1, Ino: 999999999}
	reusedKey := ebpf.ExecutableKey{Dev: liveDev, Ino: liveIno + 1}

	liveFile := execpkg.New(execpkg.Init{Pid: livePid, Dev: liveKey.Dev, Ino: liveKey.Ino, Ns: 1})
	// PIDs far above any pid_max: /proc/<pid>/exe does not resolve
	deadFile := execpkg.New(execpkg.Init{Pid: 1 << 29, Dev: deadKey.Dev, Ino: deadKey.Ino, Ns: 2})
	partialDead := execpkg.New(execpkg.Init{Pid: 1<<29 + 1, Dev: liveKey.Dev, Ino: liveKey.Ino, Ns: 3})
	// the live PID under a key whose inode it does not run: PID reuse
	reusedFile := execpkg.New(execpkg.Init{Pid: livePid, Dev: reusedKey.Dev, Ino: reusedKey.Ino, Ns: 4})

	tracerEventsQu := msg.NewQueue[Event[*ebpf.Instrumentable]](msg.ChannelBufferLen(10))
	tracerEvents := tracerEventsQu.Subscribe()

	ta := &traceAttacher{
		log:                slog.Default(),
		Metrics:            imetrics.NoopReporter{},
		OutputTracerEvents: tracerEventsQu,
		existingTracers:    map[ebpf.ExecutableKey]executableTracer{},
		processInstances:   maps.Map2[ebpf.ExecutableKey, app.PID, *execpkg.FileInfo]{},
	}

	prog := &recordingTracer{}
	tracer := &ebpf.ProcessTracer{Type: ebpf.Generic, Programs: []ebpf.Tracer{prog}}

	ta.existingTracers[deadKey] = executableTracer{tracer: tracer, generation: 5, instType: svc.InstrumentableGeneric}
	ta.processInstances.Put(deadKey, deadFile.Pid(), deadFile)

	ta.existingTracers[reusedKey] = executableTracer{tracer: tracer, generation: 7, instType: svc.InstrumentableGeneric}
	ta.processInstances.Put(reusedKey, reusedFile.Pid(), reusedFile)

	ta.existingTracers[liveKey] = executableTracer{tracer: tracer, generation: 6, instType: svc.InstrumentableGeneric}
	ta.processInstances.Put(liveKey, liveFile.Pid(), liveFile)
	ta.processInstances.Put(liveKey, partialDead.Pid(), partialDead)

	ta.reconcileStaleInstances(t.Context())

	// dead and reused keys are gone and their tracers released
	for _, key := range []ebpf.ExecutableKey{deadKey, reusedKey} {
		_, exists := ta.existingTracers[key]
		assert.False(t, exists, "key %v should be released", key)
		assert.Empty(t, ta.processInstances[key])
	}
	// the live key keeps its live instance
	_, exists := ta.existingTracers[liveKey]
	assert.True(t, exists)
	assert.Len(t, ta.processInstances[liveKey], 1)

	// every dropped PID was blocked, and the two emptied keys sent EventDeleted
	blocked := make(map[app.PID]bool, len(prog.blockedLifecycles))
	for _, b := range prog.blockedLifecycles {
		blocked[b.pid] = true
	}
	assert.True(t, blocked[deadFile.Pid()])
	assert.True(t, blocked[partialDead.Pid()])
	assert.True(t, blocked[livePid])

	events := make(map[uint64]*ebpf.Instrumentable)
	for i := 0; i < 2; i++ {
		ev := testutil.ReadChannel(t, tracerEvents, testTimeout)
		require.Equal(t, EventDeleted, ev.Type)
		require.NotNil(t, ev.Obj)
		events[ev.Obj.FileInfo.Ino()] = ev.Obj
	}
	require.Len(t, events, 2)

	ev := events[deadKey.Ino]
	require.NotNil(t, ev)
	assert.Same(t, deadFile, ev.FileInfo)
	assert.Same(t, tracer, ev.Tracer)
	assert.Equal(t, uint64(5), ev.ExecutableGeneration)

	ev = events[reusedKey.Ino]
	require.NotNil(t, ev)
	assert.Same(t, reusedFile, ev.FileInfo)
	assert.Equal(t, uint64(7), ev.ExecutableGeneration)
}
