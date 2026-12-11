// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/ebpf/timing"
	"go.opentelemetry.io/obi/pkg/internal/dotnet"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

// Allow ten startup attempts for a diagnostic socket to appear. An absent
// socket can also mean diagnostics were disabled for the process lifetime.
const maximumDotnetMissingSockets = 10

type dotnetSessionRetry struct {
	missingSockets int
}

func (r *dotnetSessionRetry) retry(err error) bool {
	if errors.Is(err, dotnet.ErrUnsupportedTracing) {
		return false
	}
	if errors.Is(err, os.ErrNotExist) {
		r.missingSockets++
		return r.missingSockets < maximumDotnetMissingSockets
	}
	r.missingSockets = 0
	return true
}

type dotnetTarget struct {
	file    *exec.FileInfo
	cancel  context.CancelFunc
	done    chan struct{}
	blocked bool
}

type dotnetController struct {
	tracer  *Tracer
	ctx     context.Context
	cancel  context.CancelFunc
	ready   chan struct{}
	queue   *msg.Queue[[]request.Span]
	mu      sync.Mutex
	targets map[app.PID]*dotnetTarget
	closed  bool
	workers sync.WaitGroup
}

func newDotnetController(tracer *Tracer) *dotnetController {
	if !tracer.cfg.Dotnet.Enabled || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &dotnetController{
		tracer: tracer, ctx: ctx, cancel: cancel,
		ready: make(chan struct{}), targets: make(map[app.PID]*dotnetTarget),
	}
}

func (c *dotnetController) start(ctx context.Context, queue *msg.Queue[[]request.Span]) {
	c.queue = queue
	context.AfterFunc(ctx, c.cancel)
	close(c.ready)
}

func (c *dotnetController) allow(pid app.PID, ns uint32, file *exec.FileInfo) {
	if file == nil || file.SDKLanguage() != svc.InstrumentableDotnet || file.Pid() != pid || file.StartTime() == 0 {
		return
	}
	service := file.ServiceAttrs()
	if !service.ExportModes.CanExportTraces() || service.ExportsOTelTraces() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	previous := c.targets[pid]
	if previous != nil {
		if previous.file == file && !previous.blocked {
			return
		}
		previous.cancel()
	}
	ctx, cancel := context.WithCancel(c.ctx)
	target := &dotnetTarget{file: file, cancel: cancel, done: make(chan struct{})}
	c.targets[pid] = target
	c.workers.Go(func() {
		defer cancel()
		defer func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			// Keep completed setup failures so duplicate discovery notifications
			// cannot restart an unsupported or unavailable attachment.
			if c.targets[pid] == target && ctx.Err() != nil {
				delete(c.targets, pid)
			}
			close(target.done)
		}()
		if previous != nil {
			select {
			case <-previous.done:
			case <-ctx.Done():
				return
			}
		}
		select {
		case <-c.ready:
		case <-ctx.Done():
			return
		}
		c.collect(ctx, pid, ns, file)
	})
}

func (c *dotnetController) collect(ctx context.Context, pid app.PID, ns uint32, file *exec.FileInfo) {
	process, err := procs.OpenProcessHandle(pid, file.StartTime())
	if err != nil {
		c.tracer.log.Warn("unable to pin .NET tracing process", "pid", pid, "error", err)
		return
	}
	defer process.Close()
	warned := false
	var retry dotnetSessionRetry
	for ctx.Err() == nil && process.Alive() == nil {
		err = c.collectSession(ctx, process, ns, file)
		if ctx.Err() != nil {
			return
		}
		if !warned {
			c.tracer.log.Warn(".NET async tracing unavailable; using generic tracing", "pid", pid, "error", err)
			warned = true
		}
		if !retry.retry(err) {
			return
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (c *dotnetController) collectSession(ctx context.Context, process *procs.ProcessHandle, ns uint32, file *exec.FileInfo) error {
	executableFile, err := file.OpenExecutable()
	if err != nil {
		return errors.Join(dotnet.ErrUnsupportedTracing, err)
	}
	defer executableFile.Close()
	library, err := openDotnetLibrary(process)
	if err != nil {
		return err
	}
	defer library.Close()
	object, err := elf.NewFile(library)
	if err != nil {
		return err
	}
	probes, err := dotnet.ResolveTraceProbes(object)
	if err != nil {
		return errors.Join(dotnet.ErrUnsupportedTracing, err)
	}
	path := fmt.Sprintf("/proc/self/fd/%d", library.Fd())
	executable, err := link.OpenExecutable(path)
	if err != nil {
		return err
	}
	var links []io.Closer
	defer func() {
		for _, closer := range links {
			_ = closer.Close()
		}
	}()
	for _, probe := range []struct {
		offset  uint64
		program *ebpf.Program
	}{
		{probes.ActivityControl, c.tracer.bpfObjects.ObiUprobeDotnetActivityControl},
		{probes.WriteEventData, c.tracer.bpfObjects.ObiUprobeDotnetWriteEvent},
	} {
		attached, err := uprobe.Attach(executable, path, probe.program, uprobe.Options{Addresses: []uint64{probe.offset}, PID: uint32(process.PID())})
		if err != nil {
			return err
		}
		links = append(links, attached)
	}
	if err := process.Alive(); err != nil {
		return err
	}
	pid := uint32(process.PID())
	generation := ebpfcommon.NewRuntimeMetricGeneration()
	activated := false
	defer func() {
		// Detach first, then clear shared entries while generic writers are still
		// excluded by dotnet_processes. Only then enable the generic fallback.
		for _, closer := range links {
			_ = closer.Close()
		}
		links = nil
		if activated && c.tracer.traceCtxMapEnabled {
			if err := clearDotnetTraceContext(c.tracer.bpfObjects.DotnetThreads, c.tracer.bpfObjects.TracesCtxV1, generation); err != nil {
				c.tracer.log.Warn("unable to clear .NET trace context", "pid", pid, "error", err)
			}
		}
		_ = c.tracer.bpfObjects.DotnetProcesses.Delete(pid)
	}()
	return dotnet.CollectTraces(ctx, process, file.ServiceAttrs().EnvVars["TMPDIR"], 10*time.Second, func(reader io.Reader, namespacePID uint64) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		activation := int64(timing.MonoTimeNow())
		if err := c.tracer.bpfObjects.DotnetProcesses.Put(pid, generation); err != nil {
			return err
		}
		activated = true
		c.tracer.log.Info("enabled .NET async tracing", "pid", pid)
		return dotnet.ReadHTTPSpans(reader, namespacePID, func(span request.Span) error {
			if span.RequestStart < activation {
				return nil
			}
			span.Pid = request.PidInfo{HostPID: process.PID(), UserPID: app.PID(namespacePID), Namespace: ns}
			span.Service = file.ServiceAttrs()
			c.queue.SendCtx(ctx, []request.Span{span})
			return ctx.Err()
		})
	})
}

func clearDotnetTraceContext(threads, contexts *ebpf.Map, generation uint64) error {
	// Thread keys use host PIDs, which may differ from the PID visible to OBI.
	var id uint64
	var thread BpfDotnetThreadActivityT
	var hostPID uint32
	activity := threads.Iterate()
	for activity.Next(&id, &thread) {
		if thread.Generation == generation {
			hostPID = uint32(id >> 32)
			break
		}
	}
	if err := activity.Err(); err != nil || hostPID == 0 {
		return err
	}
	var keys []uint64
	var value BpfObiCtxInfoT
	entries := contexts.Iterate()
	for entries.Next(&id, &value) {
		if uint32(id>>32) == hostPID {
			keys = append(keys, id)
		}
	}
	if err := entries.Err(); err != nil {
		return err
	}
	var firstError error
	for _, key := range keys {
		if err := contexts.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) && firstError == nil {
			firstError = err
		}
	}
	return firstError
}

func openDotnetLibrary(process *procs.ProcessHandle) (*os.File, error) {
	maps, err := procs.FindLibMaps(process.PID())
	if err != nil {
		return nil, err
	}
	mapping := procs.LibPath("libcoreclr.so", maps)
	if mapping == nil || filepath.Base(strings.TrimSuffix(mapping.Pathname, " (deleted)")) != "libcoreclr.so" {
		return nil, errors.New("CoreCLR executable mapping not found")
	}
	library, err := process.Open(fmt.Sprintf("map_files/%x-%x", mapping.StartAddr, mapping.EndAddr), unix.O_RDONLY)
	if err != nil {
		library, err = process.Open("root/"+strings.TrimPrefix(mapping.Pathname, "/"), unix.O_RDONLY)
	}
	if err != nil {
		return nil, err
	}
	info, err := library.Stat()
	if err == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Ino != mapping.Inode || stat.Dev != mapping.Dev {
			err = errors.New("CoreCLR mapping no longer matches opened library")
		}
	}
	if err == nil {
		err = process.Alive()
	}
	if err != nil {
		_ = library.Close()
		return nil, err
	}
	return library, nil
}

func (c *dotnetController) block(pid app.PID, file *exec.FileInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if target := c.targets[pid]; target != nil && (file == nil || target.file == file) {
		target.cancel()
		target.blocked = true
		select {
		case <-target.done:
			delete(c.targets, pid)
		default:
		}
	}
}

func (c *dotnetController) close() {
	c.mu.Lock()
	c.closed = true
	c.cancel()
	c.mu.Unlock()
	c.workers.Wait()
	c.mu.Lock()
	clear(c.targets)
	c.mu.Unlock()
}
