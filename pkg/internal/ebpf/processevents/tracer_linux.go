// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package processevents

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/hashicorp/golang-lru/v2/simplelru"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/ebpf/timing"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	process "go.opentelemetry.io/obi/pkg/processevents"
)

//go:generate $BPF2GO -cc $BPF_CLANG -cflags $BPF_CFLAGS -type audit_event_t -type audit_identity_t -type audit_process_state_t -type audit_kind -type audit_truncation -type audit_flags -target $BPF_TARGETS Bpf ../../../../bpf/pid/process_events.c -- -I../../../../bpf

const processCapacity = 16384

type executableImage struct {
	path      string
	truncated bool
}

type Tracer struct {
	cfg         *obi.Config
	objects     BpfObjects
	closers     []io.Closer
	mu          sync.Mutex
	roots       *simplelru.LRU[BpfAuditIdentityT, *exec.FileInfo]
	executables *simplelru.LRU[BpfAuditIdentityT, executableImage]
	processed   map[BpfAuditIdentityT]uint64
	log         *slog.Logger
	metrics     imetrics.Reporter
	Done        chan struct{}
}

func New(cfg *obi.Config, metrics imetrics.Reporter) *Tracer {
	roots, _ := simplelru.NewLRU[BpfAuditIdentityT, *exec.FileInfo](processCapacity, nil)
	executables, _ := simplelru.NewLRU[BpfAuditIdentityT, executableImage](processCapacity, nil)
	return &Tracer{cfg: cfg, roots: roots, executables: executables, processed: map[BpfAuditIdentityT]uint64{}, log: slog.With("component", "process.events"), metrics: metrics, Done: make(chan struct{})}
}

func (p *Tracer) Load() (err error) {
	defer func() {
		if err != nil {
			p.Close()
		}
	}()
	if err := validateTimeNamespace(); err != nil {
		return err
	}
	spec, err := LoadBpf()
	if err != nil {
		return err
	}
	if m := spec.Maps["valid_pids"]; m != nil {
		m.MaxEntries = 1
	}
	initStart, err := procs.StartTime(1)
	if err != nil {
		return fmt.Errorf("reading procfs clock origin: %w", err)
	}
	constants := ebpfcommon.PIDFilterConstants()
	constants["namespace_relative_start_time"] = initStart == 0
	constants["capture_arguments"] = p.cfg.ProcessEvents.IncludeArguments
	maps := map[string]*ebpf.Map{}
	var lock sync.Mutex
	err = ebpfconvenience.LoadSpec(spec, &p.objects, constants, maps, &lock, "", nil)
	p.closers = append(p.closers, &p.objects)
	for _, m := range maps {
		p.closers = append(p.closers, m)
	}
	if err != nil {
		return err
	}
	fork, err := link.Kprobe("wake_up_new_task", p.objects.ObiAuditFork, nil)
	if err != nil {
		return fmt.Errorf("attaching process fork tracking: %w", err)
	}
	p.closers = append(p.closers, fork)
	for _, probe := range []struct {
		name    string
		program *ebpf.Program
	}{
		{"sched_process_exec", p.objects.ObiAuditExec},
		{"sched_process_exit", p.objects.ObiAuditExit},
	} {
		l, err := link.Tracepoint("sched", probe.name, probe.program, nil)
		if err != nil {
			return fmt.Errorf("attaching %s: %w", probe.name, err)
		}
		p.closers = append(p.closers, l)
	}
	return nil
}

func validateTimeNamespace() error {
	data, err := os.ReadFile("/proc/self/timens_offsets")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading time namespace offsets: %w", err)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[1] != "0" || fields[2] != "0" {
			return errors.New("nonzero time namespace offsets are not supported by process event capture")
		}
	}
	return nil
}

func identity(file *exec.FileInfo) BpfAuditIdentityT {
	return BpfAuditIdentityT{Pid: uint32(file.Pid()), StartTime: file.StartTime()}
}

// state builds the map entry for a selected process: its own identity as the root
// of the family, the parent read from /proc, and the image its descendants
// inherit until they exec.
func state(file *exec.FileInfo, key BpfAuditIdentityT) BpfAuditProcessStateT {
	entry := BpfAuditProcessStateT{Root: key, Flags: BpfAuditFlagsAuditProcfs}
	if ppid := file.Ppid(); ppid != 0 {
		if start, err := procs.StartTime(ppid); err == nil {
			entry.Parent = BpfAuditIdentityT{Pid: uint32(ppid), StartTime: start}
		}
	}
	entry.Truncated = fillExecutable(entry.Executable[:], file.CmdExePath())
	return entry
}

func flagsString(flags BpfAuditFlags) string {
	var names []string
	for _, flag := range []struct {
		bit  BpfAuditFlags
		name string
	}{
		{BpfAuditFlagsAuditClone, "clone"},
		{BpfAuditFlagsAuditExecve, "execve"},
		{BpfAuditFlagsAuditProcfs, "procFS"},
	} {
		if flags&flag.bit != 0 {
			names = append(names, flag.name)
		}
	}
	return strings.Join(names, " ")
}

func fillExecutable(buf []uint8, path string) BpfAuditTruncation {
	if path == "" {
		return 0
	}
	if len(path) >= len(buf) {
		copy(buf, path[:len(buf)-1])
		return BpfAuditTruncationAuditExecutableTruncated
	}
	copy(buf, path)
	return 0
}

func (p *Tracer) Select(file *exec.FileInfo) error {
	key := identity(file)
	if key.StartTime == 0 && key.Pid != 1 {
		return errors.New("process start time is missing")
	}
	current, err := procs.StartTime(file.Pid())
	if err != nil {
		return err
	}
	if current != key.StartTime {
		return errors.New("selected process identity changed")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.roots.Contains(key) && p.roots.Len() == processCapacity {
		if err := p.reclaimRootsLocked(); err != nil {
			return err
		}
	}
	if !p.roots.Contains(key) && p.roots.Len() == processCapacity {
		p.log.Warn("process event root capacity reached", "pid", key.Pid, "capacity", processCapacity)
		return errors.New("process event root capacity reached")
	}
	created := false
	if !p.roots.Contains(key) {
		err := p.objects.AuditRootEvents.Update(key, uint64(0), ebpf.UpdateNoExist)
		if err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
			return err
		}
		created = err == nil
	}
	if err := p.objects.AuditProcesses.Update(key, state(file, key), ebpf.UpdateAny); err != nil {
		if created {
			_ = p.objects.AuditRootEvents.Delete(key)
		}
		return err
	}
	p.roots.Add(key, file)
	current, err = procs.StartTime(file.Pid())
	if err != nil || current != key.StartTime {
		_ = p.forget(key)
		return errors.New("selected process exited or its PID was reused")
	}
	return nil
}

func (p *Tracer) Forget(file *exec.FileInfo) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.forget(identity(file))
}

func (p *Tracer) forget(key BpfAuditIdentityT) error {
	if err := p.objects.AuditProcesses.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	err := p.objects.AuditExitCodes.Delete(key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (p *Tracer) reclaimRootsLocked() error {
	if p.objects.AuditProcesses == nil || p.objects.AuditRootEvents == nil {
		return nil
	}
	active := map[BpfAuditIdentityT]bool{}
	var process BpfAuditIdentityT
	var entry BpfAuditProcessStateT
	iter := p.objects.AuditProcesses.Iterate()
	for iter.Next(&process, &entry) {
		active[entry.Root] = true
	}
	if err := iter.Err(); err != nil {
		return err
	}
	for _, key := range p.roots.Keys() {
		if active[key] {
			continue
		}
		start, err := procs.StartTime(app.PID(key.Pid))
		if err == nil && start == key.StartTime || err != nil && !errors.Is(err, os.ErrNotExist) {
			continue
		}
		var emitted uint64
		if err := p.objects.AuditRootEvents.Lookup(key, &emitted); err != nil {
			return err
		}
		if emitted != p.processed[key] {
			continue
		}
		if err := p.objects.AuditRootEvents.Delete(key); err != nil {
			return err
		}
		p.roots.Remove(key)
		delete(p.processed, key)
	}
	return nil
}

func cstring(data []uint8) string {
	for i, b := range data {
		if b == 0 {
			data = data[:i]
			break
		}
	}
	return strings.ToValidUTF8(string(data), "\ufffd")
}

func (p *Tracer) Parse(_ context.Context, record *ringbuf.Record) (process.Event, bool, error) {
	raw, err := ebpfcommon.ReinterpretCast[BpfAuditEventT](record.RawSample)
	if err != nil {
		return process.Event{}, true, err
	}
	if raw.Kind != BpfAuditKindAuditExec && raw.Kind != BpfAuditKindAuditExit {
		return process.Event{}, true, errors.New("unknown process event")
	}
	if raw.ArgsCount > uint32(len(raw.Args)) {
		return process.Event{}, true, errors.New("invalid process argument count")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	file, ok := p.roots.Peek(raw.Root)
	if !ok {
		return process.Event{}, true, nil
	}
	p.processed[raw.Root]++
	observed := time.Now()
	event := process.Event{
		Name: process.Exec, Timestamp: timing.KernelTime(raw.Timestamp), ObservedTimestamp: observed,
		PID: raw.Process.Pid, StartTime: raw.Process.StartTime, ParentPID: raw.ParentPid,
		OwnerID: raw.Uid, Command: cstring(raw.Comm[:]), Executable: cstring(raw.Executable[:]),
		RawExitStatus: raw.ExitStatus, Service: file.ServiceAttrs(),
		ExecutableTruncated: raw.Truncated&BpfAuditTruncationAuditExecutableTruncated != 0,
		Flags:               flagsString(raw.Flags),
	}
	if raw.Kind == BpfAuditKindAuditExit {
		event.Name = process.Exit
		if image, ok := p.executables.Peek(raw.Process); ok {
			event.Executable = image.path
			event.ExecutableTruncated = image.truncated
		}
		if event.Executable == "" && raw.Process == raw.Root {
			event.Executable = file.CmdExePath()
		}
		p.executables.Remove(raw.Process)
	} else {
		p.executables.Add(raw.Process, executableImage{path: event.Executable, truncated: event.ExecutableTruncated})
		if p.cfg.ProcessEvents.IncludeArguments {
			for i := uint32(0); i < raw.ArgsCount; i++ {
				event.Arguments = append(event.Arguments, cstring(raw.Args[i][:]))
			}
			event.ArgumentsTruncated = raw.Truncated&BpfAuditTruncationAuditArgumentsTruncated != 0
		}
	}
	return event, false, nil
}

func (p *Tracer) Run(ctx context.Context, output *msg.Queue[[]process.Event]) {
	defer close(p.Done)
	defer output.Close()
	go p.reportDrops(ctx)
	ebpfcommon.ForwardRingbufWithDrainContext(&p.cfg.EBPF, p.cfg.ShutdownTimeout, p.objects.AuditEvents, p.Parse, nil, p.log, p.metrics, p.closers...)(ctx, output)
}

func (p *Tracer) reportDrops(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var previous uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.mu.Lock()
			err := p.reclaimRootsLocked()
			p.mu.Unlock()
			if err != nil {
				p.log.Debug("reclaiming process event metadata", "error", err)
			}
			var values []uint64
			if err := p.objects.AuditDrops.Lookup(uint32(0), &values); err != nil {
				continue
			}
			var total uint64
			for _, value := range values {
				total += value
			}
			if total > previous {
				p.log.Warn("process audit events were dropped", "dropped", total-previous)
				previous = total
			}
		}
	}
}

func (p *Tracer) Close() {
	for _, closer := range slices.Backward(p.closers) {
		_ = closer.Close()
	}
	p.closers = nil
}
