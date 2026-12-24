// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package processevents

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	processfile "go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestProcessEventsConcurrentExitHelper(t *testing.T) {
	if os.Getenv("OBI_PROCESS_EVENTS_EXIT_HELPER") != "1" {
		return
	}
	ready := make(chan struct{})
	blocked := make(chan struct{})
	const threads = 32
	for range threads {
		go func() {
			runtime.LockOSThread()
			ready <- struct{}{}
			<-blocked
		}()
	}
	for range threads {
		<-ready
	}
	os.Exit(7)
}

func TestProcessEventsConcurrentExitReportedOnce(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	cfg := obi.DefaultConfig
	tracer := New(&cfg, imetrics.NoopReporter{})
	require.NoError(t, tracer.Load())
	t.Cleanup(tracer.Close)
	pid := app.PID(os.Getpid())
	start, err := procs.StartTime(pid)
	require.NoError(t, err)
	require.NoError(t, tracer.Select(processfile.New(processfile.Init{Pid: pid, StartTime: start})))
	reader, err := ringbuf.NewReader(tracer.objects.AuditEvents)
	require.NoError(t, err)
	t.Cleanup(func() { reader.Close() })

	executable, err := os.Executable()
	require.NoError(t, err)
	const attempts = 16
	exits := make(map[uint32]int, attempts)
	for range attempts {
		cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestProcessEventsConcurrentExitHelper$")
		cmd.Env = append(os.Environ(), "OBI_PROCESS_EVENTS_EXIT_HELPER=1")
		var exit *exec.ExitError
		require.ErrorAs(t, cmd.Run(), &exit)
		require.Equal(t, 7, exit.ExitCode())
		exits[uint32(cmd.Process.Pid)] = 0
	}
	require.NoError(t, reader.Flush())
	reader.SetDeadline(time.Now().Add(5 * time.Second))
	for {
		record, err := reader.Read()
		if errors.Is(err, ringbuf.ErrFlushed) {
			break
		}
		require.NoError(t, err)
		event, ignored, err := tracer.Parse(t.Context(), &record)
		require.NoError(t, err)
		if ignored || event.Name != "obi.process.exit" {
			continue
		}
		if _, ok := exits[event.PID]; ok {
			exits[event.PID]++
			require.EqualValues(t, 7<<8, event.RawExitStatus)
		}
	}
	for pid, count := range exits {
		require.Equal(t, 1, count, "pid %d", pid)
	}
	key := BpfAuditIdentityT{Pid: uint32(pid), StartTime: start}
	var emitted uint64
	require.NoError(t, tracer.objects.AuditRootEvents.Lookup(key, &emitted))
	require.Equal(t, emitted, tracer.processed[key], "discarded reservations must not retain root metadata")
}

func TestProcessEventsIndividualThreadExit(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("the individual-thread SYS_exit test requires python3")
	}
	require.NoError(t, rlimit.RemoveMemlock())
	cfg := obi.DefaultConfig
	tracer := New(&cfg, imetrics.NoopReporter{})
	require.NoError(t, tracer.Load())
	t.Cleanup(tracer.Close)
	pid := app.PID(os.Getpid())
	start, err := procs.StartTime(pid)
	require.NoError(t, err)
	require.NoError(t, tracer.Select(processfile.New(processfile.Init{Pid: pid, StartTime: start})))
	reader, err := ringbuf.NewReader(tracer.objects.AuditEvents)
	require.NoError(t, err)
	t.Cleanup(func() { reader.Close() })

	const script = `
import ctypes
import sys
import threading
import time

libc = ctypes.CDLL(None)
exit_syscall = int(sys.argv[1])
leader_code = int(sys.argv[2])
order = sys.argv[3]
barrier = threading.Barrier(2)
PR_SET_NAME = 15

def finish(code, delay, name):
    if libc.prctl(PR_SET_NAME, ctypes.c_char_p(name), 0, 0, 0) != 0:
        raise RuntimeError("prctl(PR_SET_NAME) failed")
    barrier.wait()
    time.sleep(delay)
    libc.syscall(ctypes.c_long(exit_syscall), ctypes.c_long(code))

worker_delay = 0.05 if order == "leader-first" else 0
leader_delay = 0.05 if order == "worker-first" else 0
threading.Thread(target=finish, args=(3, worker_delay, b"obi-worker")).start()
finish(leader_code, leader_delay, b"obi-leader")
`
	const attempts = 8
	exits := make(map[uint32]int)
	codes := make(map[uint32]int32)
	for _, order := range []string{"leader-first", "worker-first", "concurrent"} {
		for _, code := range []int{0, 7} {
			for range attempts {
				cmd := exec.CommandContext(t.Context(), python, "-c", script, strconv.Itoa(syscall.SYS_EXIT), strconv.Itoa(code), order)
				output, err := cmd.CombinedOutput()
				if code == 0 {
					require.NoError(t, err, "%s", output)
				} else {
					var exit *exec.ExitError
					require.ErrorAs(t, err, &exit, "%s", output)
					require.Equal(t, code, exit.ExitCode())
				}
				child := uint32(cmd.Process.Pid)
				exits[child] = 0
				codes[child] = int32(code << 8)
			}
		}
	}
	require.NoError(t, reader.Flush())
	reader.SetDeadline(time.Now().Add(5 * time.Second))
	for {
		record, err := reader.Read()
		if errors.Is(err, ringbuf.ErrFlushed) {
			break
		}
		require.NoError(t, err)
		event, ignored, err := tracer.Parse(t.Context(), &record)
		require.NoError(t, err)
		if ignored || event.Name != "obi.process.exit" {
			continue
		}
		if code, ok := codes[event.PID]; ok {
			exits[event.PID]++
			require.Equal(t, code, event.RawExitStatus, "pid %d", event.PID)
			require.Equal(t, "obi-leader", event.Command, "pid %d", event.PID)
		}
	}
	for pid, count := range exits {
		require.Equal(t, 1, count, "pid %d", pid)
	}
	var key BpfAuditIdentityT
	var code int32
	iter := tracer.objects.AuditExitCodes.Iterate()
	require.False(t, iter.Next(&key, &code), "exit-code cache was not cleared: pid %d", key.Pid)
	require.NoError(t, iter.Err())
}

func TestProcessEventsForgetClearsExitCode(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	cfg := obi.DefaultConfig
	tracer := New(&cfg, imetrics.NoopReporter{})
	require.NoError(t, tracer.Load())
	t.Cleanup(tracer.Close)
	pid := app.PID(os.Getpid())
	start, err := procs.StartTime(pid)
	require.NoError(t, err)
	file := processfile.New(processfile.Init{Pid: pid, StartTime: start})
	require.NoError(t, tracer.Select(file))
	key := identity(file)
	require.NoError(t, tracer.objects.AuditExitCodes.Update(key, int32(0), ebpf.UpdateAny))
	require.NoError(t, tracer.Forget(file))
	var entry BpfAuditProcessStateT
	require.ErrorIs(t, tracer.objects.AuditProcesses.Lookup(key, &entry), ebpf.ErrKeyNotExist)
	var code int32
	require.ErrorIs(t, tracer.objects.AuditExitCodes.Lookup(key, &code), ebpf.ErrKeyNotExist)
	require.NoError(t, tracer.Forget(file))
}

func TestProcessEventsSelectionFailurePreservesRoot(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	identitySize := uint32(unsafe.Sizeof(BpfAuditIdentityT{}))
	stateSize := uint32(unsafe.Sizeof(BpfAuditProcessStateT{}))
	processes, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: identitySize, ValueSize: stateSize, MaxEntries: processCapacity})
	require.NoError(t, err)
	t.Cleanup(func() { processes.Close() })
	cfg := obi.DefaultConfig
	tracer := New(&cfg, imetrics.NoopReporter{})
	tracer.objects.AuditProcesses = processes
	rootEvents, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: identitySize, ValueSize: 8, MaxEntries: processCapacity})
	require.NoError(t, err)
	t.Cleanup(func() { rootEvents.Close() })
	tracer.objects.AuditRootEvents = rootEvents
	pid := app.PID(os.Getpid())
	start, err := procs.StartTime(pid)
	require.NoError(t, err)
	file := processfile.New(processfile.Init{Pid: pid, StartTime: start, CmdExePath: "/original"})
	require.NoError(t, tracer.Select(file))
	key := identity(file)
	for i := 1; i < processCapacity; i++ {
		tracer.roots.Add(BpfAuditIdentityT{Pid: uint32(i), StartTime: uint64(i) + key.StartTime}, file)
	}
	require.NoError(t, tracer.Select(file))
	require.NoError(t, processes.Close())
	replacement := processfile.New(processfile.Init{Pid: pid, StartTime: start, CmdExePath: "/replacement"})
	require.Error(t, tracer.Select(replacement))
	retained, ok := tracer.roots.Peek(key)
	require.True(t, ok)
	require.Same(t, file, retained)
	tracer.roots.Remove(key)
	require.Error(t, tracer.Select(replacement))
	require.False(t, tracer.roots.Contains(key))
}

func TestProcessEventsReclaimWaitsForDescendantsAndPendingEvents(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	cfg := obi.DefaultConfig
	tracer := New(&cfg, imetrics.NoopReporter{})
	require.NoError(t, tracer.Load())
	t.Cleanup(tracer.Close)
	root := BpfAuditIdentityT{Pid: 1 << 23, StartTime: 123}
	child := BpfAuditIdentityT{Pid: root.Pid + 1, StartTime: 456}
	tracer.roots.Add(root, processfile.New(processfile.Init{}))
	require.NoError(t, tracer.objects.AuditRootEvents.Update(root, uint64(2), ebpf.UpdateAny))
	require.NoError(t, tracer.objects.AuditProcesses.Update(child, BpfAuditProcessStateT{Root: root}, ebpf.UpdateAny))
	_, ignored, err := tracer.Parse(t.Context(), rawRecord(BpfAuditEventT{Process: root, Root: root, Kind: BpfAuditKindAuditExit}))
	require.NoError(t, err)
	require.False(t, ignored)
	require.NoError(t, tracer.reclaimRootsLocked())
	require.True(t, tracer.roots.Contains(root), "a descendant still references the root")
	require.NoError(t, tracer.objects.AuditProcesses.Delete(child))
	require.NoError(t, tracer.reclaimRootsLocked())
	require.True(t, tracer.roots.Contains(root), "a descendant exit has not been parsed")
	_, ignored, err = tracer.Parse(t.Context(), rawRecord(BpfAuditEventT{Process: child, Root: root, Kind: BpfAuditKindAuditExit}))
	require.NoError(t, err)
	require.False(t, ignored)
	require.NoError(t, tracer.reclaimRootsLocked())
	require.False(t, tracer.roots.Contains(root))
	require.Empty(t, tracer.processed)
	var emitted uint64
	require.ErrorIs(t, tracer.objects.AuditRootEvents.Lookup(root, &emitted), ebpf.ErrKeyNotExist)
}

func TestProcessEventsReclaimRestoresSelectionCapacity(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	cfg := obi.DefaultConfig
	tracer := New(&cfg, imetrics.NoopReporter{})
	require.NoError(t, tracer.Load())
	t.Cleanup(tracer.Close)
	for i := range processCapacity {
		key := BpfAuditIdentityT{Pid: 1<<23 + uint32(i), StartTime: uint64(i + 1)}
		tracer.roots.Add(key, processfile.New(processfile.Init{}))
		require.NoError(t, tracer.objects.AuditRootEvents.Update(key, uint64(0), ebpf.UpdateAny))
	}
	pid := app.PID(os.Getpid())
	start, err := procs.StartTime(pid)
	require.NoError(t, err)
	file := processfile.New(processfile.Init{Pid: pid, StartTime: start})
	require.NoError(t, tracer.Select(file))
	require.Equal(t, 1, tracer.roots.Len())
	require.NoError(t, tracer.Forget(file))
	require.NoError(t, tracer.reclaimRootsLocked())
	require.True(t, tracer.roots.Contains(identity(file)), "a live root may be selected again")
	require.NoError(t, tracer.Select(file))
}

func TestProcessEventsCaptureExecAndExit(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	for _, captureArgs := range []bool{false, true} {
		t.Run(map[bool]string{false: "private", true: "arguments"}[captureArgs], func(t *testing.T) {
			cfg := obi.DefaultConfig
			cfg.ProcessEvents.IncludeArguments = captureArgs
			tracer := New(&cfg, imetrics.NoopReporter{})
			require.NoError(t, tracer.Load())
			t.Cleanup(tracer.Close)
			pid := app.PID(os.Getpid())
			start, err := procs.StartTime(pid)
			require.NoError(t, err)
			file := processfile.New(processfile.Init{Pid: pid, StartTime: start})
			require.NoError(t, tracer.Select(file))
			reader, err := ringbuf.NewReader(tracer.objects.AuditEvents)
			require.NoError(t, err)
			t.Cleanup(func() { reader.Close() })
			reader.SetDeadline(time.Now().Add(5 * time.Second))
			cmd := exec.Command("/bin/sh", "-c", "exit 7")
			err = cmd.Run()
			var exited *exec.ExitError
			require.ErrorAs(t, err, &exited)
			child := uint32(cmd.Process.Pid)
			var seenExec, seenExit bool
			for !seenExec || !seenExit {
				record, err := reader.Read()
				require.NoError(t, err)
				event, ignored, err := tracer.Parse(context.Background(), &record)
				require.NoError(t, err)
				if ignored || event.PID != child {
					continue
				}
				require.Equal(t, uint32(pid), event.ParentPID)
				require.NotZero(t, event.StartTime)
				require.Equal(t, uint32(os.Geteuid()), event.OwnerID)
				require.Equal(t, "sh", event.Command)
				require.False(t, event.Timestamp.IsZero())
				if event.Name == "obi.process.exec" {
					seenExec = true
					if captureArgs {
						require.Equal(t, []string{"/bin/sh", "-c", "exit 7"}, event.Arguments)
					} else {
						require.Empty(t, event.Arguments)
					}
				} else {
					seenExit = true
					require.EqualValues(t, 7<<8, event.RawExitStatus)
				}
			}
		})
	}
}
