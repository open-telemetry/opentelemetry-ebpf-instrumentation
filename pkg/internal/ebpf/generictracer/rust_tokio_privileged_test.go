// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"bufio"
	"context"
	"debug/elf"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/ianlancetaylor/demangle"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	ebpftracer "go.opentelemetry.io/obi/pkg/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func TestRustTokioTaskInheritance(t *testing.T) {
	binary := os.Getenv("OBI_RUST_TOKIO_BINARY")
	if binary == "" {
		t.Skip("requires the rusttokio fixture")
	}
	require.NoError(t, rlimit.RemoveMemlock())
	for _, shape := range []struct {
		name string
		env  []string
		// The creation hook the child is there for, and a part of the name of the function
		// it attaches to for the child.
		hook     rustProbeKind
		function string
	}{
		{name: "current_thread", env: []string{"OBI_RUST_CURRENT_THREAD=1"}},
		{name: "multi_thread"},
		{
			name: "spawn_local",
			env:  []string{"OBI_RUST_CURRENT_THREAD=1", "OBI_RUST_CHILD=spawn_local"},
			// bind is emitted once per future type: the request task's copy says nothing about the child
			hook: rustTaskBindLocal, function: ">>::bind::<rusttokio::child_task::",
		},
		{
			name: "spawn_blocking",
			env:  []string{"OBI_RUST_CHILD=spawn_blocking"},
			hook: rustTaskSpawnBlocking, function: "::spawn_task",
		},
	} {
		t.Run(shape.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary)
			cmd.Env = append(os.Environ(), shape.env...)
			stdout, err := cmd.StdoutPipe()
			require.NoError(t, err)
			// The child blocks on stdin inside its poll until it is killed.
			_, err = cmd.StdinPipe()
			require.NoError(t, err)
			cmd.Stderr = os.Stderr
			require.NoError(t, cmd.Start())
			defer func() { cancel(); _ = cmd.Wait() }()
			output := bufio.NewScanner(stdout)
			require.True(t, output.Scan())
			address, ok := strings.CutPrefix(output.Text(), "READY ")
			require.True(t, ok)

			cfg := obi.DefaultConfig
			cfg.Rust.Enabled = true
			cfg.EBPF.BPFFSPath = privateBPFFSPath(t, cfg.EBPF.BPFFSPath)
			cfg.EBPF.TrackRequestHeaders = true
			cfg.EBPF.PopulateTraceContext = true
			pids := ebpfcommon.NewPIDsFilter(&cfg.Discovery, slog.Default(), rustTestReporter{})
			tracer := New(pids, &cfg, rustTestReporter{})
			process := ebpftracer.NewProcessTracer(ebpftracer.Generic, []ebpftracer.Tracer{tracer}, &cfg, rustTestReporter{})
			events := ebpfcommon.NewEBPFEventContext()
			events.CommonPIDsFilter = pids
			require.NoError(t, process.Init(events, &cfg))
			pid := app.PID(cmd.Process.Pid)
			fi := rustProcessFileInfo(t, pid)
			executable, err := fi.OpenExecutable()
			require.NoError(t, err)
			defer executable.Close()
			if shape.function != "" {
				require.True(t, rustFixtureHasHook(t, executable, shape.hook, shape.function),
					"the fixture has no symbol for the function of the child's creation hook")
				// Where the compiler keeps the allocation out of line, its probe gives the child the
				// same context and hides a hook that is not attached or that reads no address.
				analysis := analyzeRustExecutable(tracer.rustRuntime.executables, executable)
				require.NoError(t, analysis.err)
				analysis.probes.addresses[rustTaskNew] = nil
				analysis.probes.addresses[rustTaskRawNew] = nil
			}
			process.AllowPID(pid, fi.Ns(), fi)
			require.NoError(t, process.NewExecutableFile(executable, &ebpftracer.Instrumentable{Type: svc.InstrumentableRust, FileInfo: fi}))
			var capabilities BpfRustCapabilitiesT
			require.NoError(t, tracer.bpfObjects.RustCapabilities.Lookup(uint32(pid), &capabilities))
			require.EqualValues(t, 1, capabilities.TaskContext)

			runCtx, stop := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() {
				defer close(done)
				process.Run(runCtx, events, msg.NewQueue[[]request.Span](msg.ChannelBufferLen(100)))
			}()
			defer func() { stop(); <-done }()

			conn, err := net.DialTimeout("tcp", address, 5*time.Second)
			require.NoError(t, err)
			defer conn.Close()
			const traceID = "00000000000000000000000000000042"
			_, err = io.WriteString(conn, "GET /spawn HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-"+traceID+"-1111111111111111-01\r\n\r\n")
			require.NoError(t, err)
			require.True(t, output.Scan())
			childTID, ok := strings.CutPrefix(output.Text(), "CHILD ")
			require.True(t, ok, output.Text())
			tid, err := strconv.ParseUint(childTID, 10, 32)
			require.NoError(t, err)
			var parent, child BpfTpInfoPidT
			var key BpfRustTaskKeyT
			var value BpfTpInfoPidT
			copies := 0
			tasks := tracer.bpfObjects.RustTaskContext.Iterate()
			for tasks.Next(&key, &value) {
				if key.Pid != uint32(pid) || fmt.Sprintf("%x", value.Tp.TraceId) != traceID {
					continue
				}
				if value.ResponseSent != 0 {
					child = value
					copies++
				} else {
					parent = value
				}
			}
			require.NoError(t, tasks.Err())
			require.NotZero(t, parent.Valid, "server task must own the incoming trace")
			require.NotZero(t, child.Valid, "spawned task must inherit the server context")
			require.Equal(t, parent.Tp.SpanId, child.Tp.SpanId)
			// A creation probe that misreads its argument stores a second copy under another address.
			require.Equal(t, 1, copies, "creation probes must agree on the child's address")

			// The loop matched entries by trace ID, not by key; the poll probe publishes this
			// entry only when its own key finds one of them.
			var polled BpfObiCtxInfoT
			worker := uint64(pid)<<32 | tid
			require.NoError(t, tracer.bpfObjects.TracesCtxV1.Lookup(worker, &polled),
				"the polled child must publish its inherited context")
			require.Equal(t, traceID, fmt.Sprintf("%x", polled.TraceId))
			require.Equal(t, parent.Tp.SpanId, polled.SpanId)

			// The server context has the same trace and span: the poll key must hold the copy.
			var thread BpfRustThreadStateT
			require.NoError(t, tracer.bpfObjects.RustThreads.Lookup(worker, &thread), "the child's worker must have a poll stack")
			require.NotZero(t, thread.Depth)
			require.LessOrEqual(t, int(thread.Depth), len(thread.Tasks))
			childKey := BpfRustTaskKeyT{Pid: uint32(pid), Addr: thread.Tasks[thread.Depth-1]}
			var polledTask BpfTpInfoPidT
			require.NoError(t, tracer.bpfObjects.RustTaskContext.Lookup(childKey, &polledTask), "the child's poll key must have a context")
			require.NotZero(t, polledTask.ResponseSent, "the child's poll key must hold its copy")
		})
	}
}

func rustFixtureHasHook(t *testing.T, executable *os.File, hook rustProbeKind, function string) bool {
	f, err := elf.NewFile(executable)
	require.NoError(t, err)
	symbols, err := procs.FindExeSymbolsMatching(f, func(name string) bool {
		decoded, err := demangle.ToString(name, demangle.NoClones, demangle.MaxLength(16))
		if err != nil {
			return false
		}
		kind, ok := rustSymbolKind(decoded)
		return ok && kind == hook && strings.Contains(decoded, function)
	})
	require.NoError(t, err)
	return len(symbols) > 0
}
