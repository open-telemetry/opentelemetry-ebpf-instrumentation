// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package pythontracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/pythontracer"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	appruntime "go.opentelemetry.io/obi/pkg/appolly/app/runtime"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	cpythonruntime "go.opentelemetry.io/obi/pkg/internal/cpython/runtime"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
	"go.opentelemetry.io/obi/pkg/internal/procs"
)

var nextPythonRuntimeGeneration atomic.Uint64

// pythonRuntimeTargetResolver isolates process-specific ELF analysis for tests.
type pythonRuntimeTargetResolver interface {
	Resolve(context.Context, app.PID, uint64) (*cpythonruntime.MetricTarget, error)
}

// pythonRuntimeMap lets tests replace the BPF target and snapshot maps.
type pythonRuntimeMap interface {
	Put(key, value any) error
	Lookup(key, valueOut any) error
	Delete(key any) error
}

// pythonRuntimeLifecycle tracks one exact lifetime of one Python PID.
type pythonRuntimeLifecycle struct {
	pid           app.PID
	ns            uint32
	startTime     uint64
	generation    uint64
	lifecycle     *exec.FileInfo
	serviceSource *exec.FileInfo
	key           BpfPidInfoT
	link          io.Closer
	cancel        context.CancelFunc
}

// newPythonRuntimeGeneration returns a nonzero identity for stale-data checks.
func newPythonRuntimeGeneration() uint64 {
	for {
		if generation := nextPythonRuntimeGeneration.Add(1); generation != 0 {
			return generation
		}
	}
}

// AllowPID starts one asynchronous setup for an exact process lifecycle.
func (p *Tracer) AllowPID(pid app.PID, ns uint32, lifecycle *exec.FileInfo) {
	serviceSource := lifecycle
	if source := lifecycle.RuntimeMetricServiceSource(); source != nil {
		serviceSource = source
	}
	if !pythonRuntimeEligible(pid, lifecycle, serviceSource) {
		return
	}
	startTime := lifecycle.StartTime()
	if startTime == 0 {
		return
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	if existing := p.targets[pid]; existing != nil {
		if existing.lifecycle == lifecycle && existing.startTime == startTime {
			p.mu.Unlock()
			return
		}
		p.cleanupLocked(existing)
		delete(p.targets, pid)
	}

	generation := newPythonRuntimeGeneration()
	ctx, cancel := context.WithCancel(context.Background())
	target := &pythonRuntimeLifecycle{
		pid:           pid,
		ns:            ns,
		startTime:     startTime,
		generation:    generation,
		lifecycle:     lifecycle,
		serviceSource: serviceSource,
		cancel:        cancel,
	}
	lifecycle.SetRuntimeMetricServiceSource(serviceSource)
	lifecycle.SetRuntimeMetricGeneration(pid, generation)
	if serviceSource != lifecycle {
		serviceSource.SetRuntimeMetricGeneration(pid, generation)
	}
	p.targets[pid] = target
	p.mu.Unlock()

	go p.resolveAndAttach(ctx, target)
}

func pythonRuntimeEligible(pid app.PID, lifecycle, serviceSource *exec.FileInfo) bool {
	if pid <= 0 || lifecycle == nil || serviceSource == nil ||
		serviceSource.SDKLanguage() != svc.InstrumentablePython {
		return false
	}
	service := serviceSource.ServiceAttrs()
	return service.Features.AppRuntime() && service.ExportModes.CanExportMetrics()
}

func (p *Tracer) resolveAndAttach(ctx context.Context, target *pythonRuntimeLifecycle) {
	metricTarget, err := p.resolver.Resolve(ctx, target.pid, target.startTime)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			p.log.Debug("Python runtime metrics target resolution failed",
				"pid", target.pid, "error", err)
		}
		p.removeUnattached(target)
		return
	}
	defer metricTarget.Close()

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || ctx.Err() != nil || p.targets[target.pid] != target {
		return
	}
	key, err := pythonRuntimePIDInfo(target.pid, target.ns)
	if err != nil {
		p.log.Debug("Python runtime metrics PID key lookup failed",
			"pid", target.pid, "error", err)
		delete(p.targets, target.pid)
		return
	}
	target.key = key
	targets, snapshots := p.maps()
	_ = targets.Delete(key)
	_ = snapshots.Delete(key)
	value := BpfPythonRuntimeMetricTarget{
		RuntimeAddr:             metricTarget.RuntimeAddress,
		Generation:              target.generation,
		RuntimeFinalizing:       metricTarget.RuntimeFinalizing,
		RuntimeInterpretersMain: metricTarget.RuntimeInterpretersMain,
		InterpreterGc:           metricTarget.InterpreterGC,
		GcGenerationStats:       metricTarget.GCGenerationStats,
	}
	if err := targets.Put(key, value); err != nil {
		p.log.Warn("Python runtime metrics target map update failed",
			"pid", target.pid, "error", err)
		delete(p.targets, target.pid)
		return
	}

	attached, probe, err := p.attach(
		metricTarget, p.bpfObjects.ObiUprobePythonGcDone, int(target.pid))
	if err != nil {
		_ = targets.Delete(key)
		_ = snapshots.Delete(key)
		delete(p.targets, target.pid)
		p.log.Warn("Python runtime metrics probe attachment failed",
			"pid", target.pid, "probe", metricTarget.PrimaryProbe.Kind.String(), "error", err)
		return
	}
	currentStartTime, err := p.startTime(target.pid)
	if err != nil || currentStartTime != target.startTime {
		_ = attached.Close()
		_ = targets.Delete(key)
		_ = snapshots.Delete(key)
		delete(p.targets, target.pid)
		return
	}
	target.link = attached
	p.log.Debug("Python runtime metrics attached",
		"pid", target.pid,
		"probe", probe.Kind.String(),
		"source", probe.Source,
		"offset", fmt.Sprintf("%#x", probe.FileOffset))
}

// attachPythonRuntimeTarget attaches to the stable mapped object and safe fallback.
func attachPythonRuntimeTarget(target *cpythonruntime.MetricTarget, program *ebpf.Program, pid int) (io.Closer, cpythonruntime.GCCompletionProbe, error) {
	if target == nil || program == nil || target.AttachmentPath() == "" {
		return nil, cpythonruntime.GCCompletionProbe{}, errors.New("incomplete Python runtime metric target")
	}
	executable, err := link.OpenExecutable(target.AttachmentPath())
	if err != nil {
		return nil, cpythonruntime.GCCompletionProbe{}, err
	}
	attached, err := attachPythonRuntimeProbe(executable, target.AttachmentPath(), program, pid, target.PrimaryProbe)
	if err == nil {
		return attached, target.PrimaryProbe, nil
	}
	if target.FallbackProbe == nil {
		return nil, cpythonruntime.GCCompletionProbe{}, err
	}
	fallback, fallbackErr := attachPythonRuntimeProbe(executable, target.AttachmentPath(), program, pid, *target.FallbackProbe)
	if fallbackErr != nil {
		return nil, cpythonruntime.GCCompletionProbe{}, errors.Join(err, fallbackErr)
	}
	return fallback, *target.FallbackProbe, nil
}

func attachPythonRuntimeProbe(
	executable *link.Executable,
	executablePath string,
	program *ebpf.Program,
	pid int,
	probe cpythonruntime.GCCompletionProbe,
) (io.Closer, error) {
	options, err := pythonRuntimeUprobeOptions(pid, probe)
	if err != nil {
		return nil, err
	}
	return uprobe.Attach(executable, executablePath, program, options)
}

func pythonRuntimeUprobeOptions(
	pid int,
	probe cpythonruntime.GCCompletionProbe,
) (uprobe.Options, error) {
	options := uprobe.Options{Addresses: []uint64{probe.FileOffset}, PID: uint32(pid)}
	switch probe.Kind {
	case cpythonruntime.GCCompletionProbeUSDT:
		options.RefCtrOffset = probe.SemaphoreOffset
		return options, nil
	case cpythonruntime.GCCompletionProbePrivateReturn:
		options.Return = true
		return options, nil
	default:
		return uprobe.Options{}, errors.New("unknown Python runtime GC completion probe")
	}
}

// removeUnattached removes only the lifecycle that failed asynchronous setup.
func (p *Tracer) removeUnattached(target *pythonRuntimeLifecycle) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.targets[target.pid] == target && target.link == nil {
		delete(p.targets, target.pid)
	}
}

// BlockPIDLifecycle drains the final snapshot before it removes one lifecycle.
func (p *Tracer) BlockPIDLifecycle(pid app.PID, ns uint32, lifecycle *exec.FileInfo) {
	if lifecycle == nil {
		return
	}
	p.mu.Lock()
	target := p.targets[pid]
	if target == nil || target.ns != ns || target.lifecycle != lifecycle ||
		target.startTime != lifecycle.StartTime() ||
		target.generation != lifecycle.RuntimeMetricGeneration(pid) {
		p.mu.Unlock()
		return
	}
	target.cancel()
	if target.link != nil {
		_ = target.link.Close()
		target.link = nil
	}

	final := appruntime.PythonRuntimeMetricFinal{
		PID: pid, Generation: target.generation, Time: time.Now(),
	}
	targets, snapshots := p.maps()
	if snapshots != nil {
		var raw BpfPythonRuntimeMetricSnapshot
		if err := snapshots.Lookup(target.key, &raw); err == nil && raw.Generation == target.generation {
			final.HasValue = true
			for generation := range final.Generations {
				final.Generations[generation] = appruntime.PythonGCGenerationMetrics{
					Collections:          raw.Generations[generation].Collections,
					CollectedObjects:     raw.Generations[generation].Collected,
					UncollectableObjects: raw.Generations[generation].Uncollectable,
				}
			}
		}
	}
	deletePythonRuntimeMapEntries(targets, snapshots, target.key)
	delete(p.targets, pid)
	p.mu.Unlock()

	if target.serviceSource != nil {
		target.serviceSource.SetPythonRuntimeMetricFinal(final)
	}
}

// Close cancels pending setup and releases every probe link before the BPF
// objects the links reference, whether Run started or not.
func (p *Tracer) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	for pid, target := range p.targets {
		p.cleanupLocked(target)
		delete(p.targets, pid)
	}
	p.mu.Unlock()

	return ebpfcommon.CloseResources(append(p.closers, &p.bpfObjects)...)
}

func (p *Tracer) cleanupLocked(target *pythonRuntimeLifecycle) {
	if target == nil {
		return
	}
	target.cancel()
	if target.link != nil {
		_ = target.link.Close()
		target.link = nil
	}
	targets, snapshots := p.maps()
	deletePythonRuntimeMapEntries(targets, snapshots, target.key)
}

func deletePythonRuntimeMapEntries(targets, snapshots pythonRuntimeMap, key BpfPidInfoT) {
	if targets != nil {
		_ = targets.Delete(key)
	}
	if snapshots != nil {
		_ = snapshots.Delete(key)
	}
}

func (p *Tracer) maps() (pythonRuntimeMap, pythonRuntimeMap) {
	if p.targetMap != nil || p.snapshotMap != nil {
		return p.targetMap, p.snapshotMap
	}
	return p.bpfObjects.PythonRuntimeMetricTargets,
		p.bpfObjects.PythonRuntimeMetricSnapshots
}

// pythonRuntimePIDInfo builds the same namespace-aware key as task_pid in BPF.
func pythonRuntimePIDInfo(pid app.PID, ns uint32) (BpfPidInfoT, error) {
	key := BpfPidInfoT{HostPid: uint32(pid), UserPid: uint32(pid), Ns: ns}
	pids, err := procs.FindNamespacedPids(pid)
	if err != nil {
		return BpfPidInfoT{}, fmt.Errorf("reading namespaced PIDs: %w", err)
	}
	if len(pids) != 0 {
		key.HostPid = uint32(pids[0])
		key.UserPid = uint32(pids[len(pids)-1])
	}
	return key, nil
}
