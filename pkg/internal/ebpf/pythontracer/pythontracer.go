// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package pythontracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/pythontracer"

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	cpythonruntime "go.opentelemetry.io/obi/pkg/internal/cpython/runtime"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/internal/goexec"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

//go:generate $BPF2GO -cc $BPF_CLANG -cflags $BPF_CFLAGS -target $BPF_TARGETS Bpf ../../../../bpf/pythontracer/pythontracer.c -- -I../../../../bpf

// Tracer collects CPython GC metrics and captures Python exceptions. It reads
// no ring buffer of its own: GC events go to the shared events ring buffer,
// whose reader forwards them to the runtime metrics queue, and captured
// exceptions wait in a shared map for the HTTP response path to emit them.
type Tracer struct {
	cfg        *obi.Config
	metrics    imetrics.Reporter
	log        *slog.Logger
	bpfObjects BpfObjects
	closers    []io.Closer

	resolver    pythonRuntimeTargetResolver
	targetMap   pythonRuntimeMap
	snapshotMap pythonRuntimeMap
	attach      func(*cpythonruntime.MetricTarget, *ebpf.Program, int) (io.Closer, cpythonruntime.GCCompletionProbe, error)
	startTime   func(app.PID) (uint64, error)

	mu      sync.Mutex
	targets map[app.PID]*pythonRuntimeLifecycle
	closed  bool

	resolveException func(app.PID) (*cpythonruntime.ExceptionTarget, error)
	exceptionsMu     sync.Mutex
	// nil while exception capture is off or after Close
	exceptionProcesses map[app.PID]pythonExceptionProcess
}

func New(cfg *obi.Config, metrics imetrics.Reporter) *Tracer {
	tracer := &Tracer{
		cfg:              cfg,
		metrics:          metrics,
		log:              slog.With("component", "python.Tracer"),
		resolver:         cpythonruntime.NewResolver(),
		attach:           attachPythonRuntimeTarget,
		startTime:        cpythonruntime.ProcessStartTime,
		targets:          map[app.PID]*pythonRuntimeLifecycle{},
		resolveException: cpythonruntime.ResolveExceptionTarget,
	}
	if tracer.exceptionsEnabled() {
		tracer.exceptionProcesses = map[app.PID]pythonExceptionProcess{}
	}
	return tracer
}

func (p *Tracer) LoadSpecs() ([]*ebpfcommon.SpecBundle, error) {
	spec, err := LoadBpf()
	if err != nil {
		return nil, fmt.Errorf("can't load bpf collection from reader: %w", err)
	}
	if !p.exceptionsEnabled() {
		ebpfcommon.ShrinkPythonExceptionMaps(spec)
	}

	return []*ebpfcommon.SpecBundle{{
		Spec:      spec,
		Objects:   &p.bpfObjects,
		Constants: p.constants(ebpfconvenience.ScaledMaxEntries(spec.Maps[BpfMapEvents], p.cfg.EBPF.MapsConfig.GlobalScaleFactor)),
	}}, nil
}

// constants match the generic tracer's values, so GC events wake the shared
// events ring buffer reader as they did when both shared one collection, and
// captured exceptions are keyed by the PIDs the response path looks up.
func (p *Tracer) constants(eventsRingBufSize uint32) map[string]any {
	m := map[string]any{
		"wakeup_data_bytes":       ebpfcommon.WakeupDataBytes(p.cfg.EBPF.WakeupLen, unsafe.Sizeof(ebpfcommon.BPFHTTPInfo{}), eventsRingBufSize),
		"ringbuf_metrics_enabled": p.metrics != nil && !imetrics.IsBuiltinNoopReporter(p.metrics) && p.metrics.BpfInternalMetricsScrapeInterval() > 0,
		"g_bpf_debug":             p.cfg.EBPF.BpfDebug,
		"g_exceptions_enabled":    p.exceptionsEnabled(),
	}
	maps.Copy(m, ebpfcommon.PIDFilterConstants())
	return m
}

// Run holds the BPF objects until shutdown.
func (p *Tracer) Run(ctx context.Context, _ *ebpfcommon.EBPFEventContext, _ *msg.Queue[[]request.Span]) {
	<-ctx.Done()
	if err := p.Close(); err != nil {
		p.log.Debug("closing Python runtime metrics resources", "error", err)
	}
}

func (p *Tracer) AllowPID(pid app.PID, ns uint32, lifecycle *exec.FileInfo) {
	serviceSource := lifecycle
	if source := lifecycle.RuntimeMetricServiceSource(); source != nil {
		serviceSource = source
	}
	p.allowRuntimeMetrics(pid, ns, lifecycle, serviceSource)
	p.allowExceptions(pid, serviceSource)
}

// BlockPID detaches exception capture but leaves the runtime state alone: only
// BlockPIDLifecycle can tell the tracked process from a later one that reuses its PID.
func (p *Tracer) BlockPID(pid app.PID, _ uint32) {
	p.detachExceptions(pid)
}

func (p *Tracer) BlockPIDLifecycle(pid app.PID, ns uint32, lifecycle *exec.FileInfo) {
	p.blockRuntimeMetrics(pid, ns, lifecycle)
	p.BlockPID(pid, ns)
}

func (p *Tracer) AddCloser(c ...io.Closer) {
	p.closers = append(p.closers, c...)
}

func (p *Tracer) GoProbes() map[string][]*ebpfcommon.ProbeDesc { return nil }

func (p *Tracer) KProbes() map[string]ebpfcommon.ProbeDesc { return nil }

func (p *Tracer) Tracepoints() map[string]ebpfcommon.ProbeDesc { return nil }

func (p *Tracer) UProbes() map[string]map[string][]*ebpfcommon.ProbeDesc { return nil }

func (p *Tracer) USDTProbes() map[string][]*ebpfcommon.USDTProbeDesc { return nil }

func (p *Tracer) SocketFilters() []*ebpf.Program { return nil }

func (p *Tracer) SockMsgs() []ebpfcommon.SockMsg { return nil }

func (p *Tracer) SockOps() []ebpfcommon.SockOps { return nil }

func (p *Tracer) Iters() []*ebpfcommon.Iter { return nil }

func (p *Tracer) Tracing() []*ebpfcommon.Tracing { return nil }

func (p *Tracer) RecordInstrumentedLib(uint64, []io.Closer) {}

func (p *Tracer) AddInstrumentedLibRef(uint64) {}

func (p *Tracer) UnlinkInstrumentedLib(uint64) {}

func (p *Tracer) AlreadyInstrumentedLib(uint64) bool { return false }

func (p *Tracer) RegisterOffsets(*exec.FileInfo, *goexec.Offsets) {}

func (p *Tracer) ProcessBinary(*exec.FileInfo) {}

func (p *Tracer) SetEventContext(*ebpfcommon.EBPFEventContext) {}

func (p *Tracer) Capabilities() ebpfcommon.TracerCapability { return 0 }

func (p *Tracer) Required() bool { return false }
