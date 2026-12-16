// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	common "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
	"go.opentelemetry.io/obi/pkg/internal/goexec"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/internal/shutdown"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func ptlog() *slog.Logger { return slog.With("component", "ebpf.ProcessTracer") }

type instrumenter struct {
	key                   ExecutableKey
	uprobeKey             ExecutableKey
	backingIdentity       procs.FileIdentity
	offsets               *goexec.Offsets
	closables             []io.Closer
	processScopedGoProbes []processScopedGoProbeRegistration
	modules               map[uint64]struct{}
	targetResolver        uprobe.TargetResolver
	attachUprobeFn        func(*link.Executable, string, *ebpf.Program, uprobe.Options) (io.Closer, error)
	metrics               imetrics.Reporter
	processName           string
}

const goUprobeTargetProbeSymbol = "runtime.newproc1"

var errTracerStopped = errors.New("the process tracer is shutting down")

func loadSpec(eventContext *common.EBPFEventContext, bundle *common.SpecBundle, otelBPFFSPath string, idx int, cache *btf.Cache) error {
	if !runtimeAllocatedHashMapsAllowed(common.KernelVersion()) {
		preallocateHashMaps(bundle.Spec)
	}

	if err := ebpfconvenience.LoadSpec(
		bundle.Spec,
		bundle.Objects,
		bundle.Constants,
		eventContext.EBPFMaps,
		&eventContext.MapsLock,
		otelBPFFSPath,
		cache,
	); err != nil {
		return fmt.Errorf("loading spec %d: %w", idx, err)
	}

	return nil
}

func closeLoadedSpecs(bundles []*common.SpecBundle) {
	for _, bundle := range bundles {
		if c, ok := bundle.Objects.(io.Closer); ok {
			c.Close()
		}
	}
}

func unloadInternalMaps(eventContext *common.EBPFEventContext) {
	if eventContext == nil {
		return
	}
	eventContext.MapsLock.Lock()
	defer eventContext.MapsLock.Unlock()

	for _, v := range eventContext.EBPFMaps {
		v.Close()
	}

	eventContext.EBPFMaps = make(map[string]*ebpf.Map)
}

func NewProcessTracer(tracerType ProcessTracerType, programs []Tracer, cfg *obi.Config, metrics imetrics.Reporter) *ProcessTracer {
	return &ProcessTracer{
		log:                       ptlog().With("type", tracerType),
		Programs:                  programs,
		Type:                      tracerType,
		Instrumentables:           map[ExecutableKey]*instrumenter{},
		instrumentableGenerations: map[ExecutableKey]uint64{},
		shutdownTimeout:           cfg.ShutdownTimeout,
		metrics:                   metrics,
		bpffsPath:                 cfg.EBPF.BPFFSPath,
		cgroupFSPath:              cfg.EBPF.CgroupFSPath,
	}
}

type tracerInstance struct {
	implType string
	done     atomic.Bool
}

func unfinishedTracerTypes(tracers []tracerInstance) []string {
	unfinished := make([]string, 0, len(tracers))
	for i := range tracers {
		if !tracers[i].done.Load() {
			unfinished = append(unfinished, tracers[i].implType)
		}
	}
	return unfinished
}

func (pt *ProcessTracer) Run(
	ctx context.Context,
	ebpfEventContext *common.EBPFEventContext,
	out *msg.Queue[[]request.Span],
) {
	pt.log.Debug("starting process tracer")

	// Start child tracers with the parent cancellation context so ring-buffer
	// draining begins immediately on shutdown, while holding tracer-owned BPF
	// resource destruction behind probesReleasedCh until closeInstrumenters()
	// drains any in-flight executable attachment (NewExecutable /
	// NewExecutableFile / NewExecutableInstance).
	probesReleasedCh := make(chan struct{})
	tracerCtx := shutdown.WithResourceCloseBarrier(ctx, probesReleasedCh)

	// Searches for traceable functions
	trcrs := pt.Programs
	wg := sync.WaitGroup{}
	runningTracers := make([]tracerInstance, 0, len(trcrs))
	for i := range trcrs {
		idx := i
		t := trcrs[idx]
		wg.Add(1)
		runningTracers = append(runningTracers, tracerInstance{
			implType: reflect.TypeOf(t).String(),
		})
		go func() {
			defer wg.Done()
			t.Run(tracerCtx, ebpfEventContext, out)
			runningTracers[idx].done.Store(true)
		}()
	}

	<-ctx.Done()

	var probesReleased atomic.Bool
	tracersEnded := make(chan struct{})
	go func() {
		pt.closeInstrumenters()
		probesReleased.Store(true)
		close(probesReleasedCh)
		wg.Wait()
		unloadInternalMaps(ebpfEventContext)
		close(tracersEnded)
	}()

	hasWarned := false
	for {
		select {
		// notifying before OBI times out on finish
		case <-time.After(3 * tracefs.EffectiveShutdownTimeout(pt.shutdownTimeout) / 4):
			pt.log.Warn("some process tracers did not finish",
				"tracers", unfinishedTracerTypes(runningTracers), "probes_released", probesReleased.Load())
			hasWarned = true
		case <-tracersEnded:
			if hasWarned {
				pt.log.Info("all process tracers finished")
			}
			return
		}
	}
}

func (pt *ProcessTracer) makeOtelBPFFSPath() (string, error) {
	otelPath := path.Join(pt.bpffsPath, "otel")

	if err := os.MkdirAll(otelPath, 0o1700); err != nil {
		return "", fmt.Errorf("creating bpffs otel path: %w", err)
	}
	if err := unix.Faccessat(
		unix.AT_FDCWD,
		otelPath,
		unix.R_OK|unix.W_OK|unix.X_OK,
		unix.AT_EACCESS,
	); err != nil {
		return "", fmt.Errorf("accessing bpffs otel path: %w", err)
	}

	return otelPath, nil
}

func (pt *ProcessTracer) setupOtelBPFFSPath(bundles []*common.SpecBundle) string {
	// Set up BPF FS path once for all specs
	otelBPFFSPath, err := pt.makeOtelBPFFSPath()

	if err == nil {
		return otelBPFFSPath
	}

	log := ptlog()

	log.Warn("creating or accessing OTEL namespace in bpffs failed (is bpffs mounted and accessible?)",
		"bpffs_path", pt.bpffsPath, "err", err)

	log.Warn("OBI will use process-internal maps; external features depending on pinned maps (e.g., profile correlation) will be disabled")

	// disable pinning for ALL specs
	for _, bundle := range bundles {
		for _, v := range bundle.Spec.Maps {
			if v.Pinning == ebpf.PinByName {
				v.Pinning = ebpfconvenience.PinInternal
			}
		}
	}

	return ""
}

func setupBPFMapSizes(spec *ebpf.CollectionSpec, cfg *obi.Config) {
	cookiesDeclared := trackedSockCookiesSize(spec)

	ebpfconvenience.SetupMapSizes(spec, cfg.EBPF.MapsConfig.GlobalScaleFactor)

	keepTrackedSockCookiesAtLeast(spec, cookiesDeclared)
}

// tracked_sock_cookies mirrors sock_dir membership and sockhashes are not
// resizable: a shadow map smaller than the sockhash would evict cookies of
// live sockets, silently disarming the FIONREAD compensation
func trackedSockCookiesSize(spec *ebpf.CollectionSpec) uint32 {
	if cookies := spec.Maps["tracked_sock_cookies"]; cookies != nil {
		return cookies.MaxEntries
	}
	return 0
}

func keepTrackedSockCookiesAtLeast(spec *ebpf.CollectionSpec, declared uint32) {
	if cookies := spec.Maps["tracked_sock_cookies"]; cookies != nil && cookies.MaxEntries < declared {
		cookies.MaxEntries = declared
	}
}

// before 6.1 the verifier WARNs (or rejects, on PREEMPT_RT) tracing programs using non-preallocated hash maps
func runtimeAllocatedHashMapsAllowed(major, minor int) bool {
	return major > 6 || (major == 6 && minor >= 1)
}

func preallocateHashMaps(spec *ebpf.CollectionSpec) {
	for _, m := range spec.Maps {
		switch m.Type {
		case ebpf.Hash, ebpf.PerCPUHash, ebpf.HashOfMaps:
			m.Flags &^= unix.BPF_F_NO_PREALLOC
		}
	}
}

func (pt *ProcessTracer) loadAndAssign(eventContext *common.EBPFEventContext, p Tracer, cfg *obi.Config, cache *btf.Cache) error {
	uprobe.ConfigureMulti(cfg.EBPF.DisableUprobeMulti)
	p.SetEventContext(eventContext)

	bundles, err := p.LoadSpecs()
	if err != nil {
		return fmt.Errorf("loading eBPF program specs: %w", err)
	}

	otelBPFFSPath := pt.setupOtelBPFFSPath(bundles)

	for i, bundle := range bundles {
		// set max entries map using user defined values
		setupBPFMapSizes(bundle.Spec, cfg)
		uprobe.PrepareSpecs(bundle.Spec)

		if err := loadSpec(eventContext, bundle, otelBPFFSPath, i, cache); err != nil {
			closeLoadedSpecs(bundles[:i])
			return err
		}
	}

	return nil
}

func (pt *ProcessTracer) loadTracer(eventContext *common.EBPFEventContext, p Tracer, log *slog.Logger, cfg *obi.Config, cache *btf.Cache) (retErr error) {
	plog := log.With("program", reflect.TypeOf(p))
	plog.Debug("loading eBPF program", "type", pt.Type)

	i := instrumenter{} // dummy instrumenter to setup the kprobes, socket filters and tracepoint probes

	defer func() {
		if retErr == nil {
			return
		}

		closeAll(i.closables)
		retErr = errors.Join(retErr, p.Close())
	}()

	err := pt.loadAndAssign(eventContext, p, cfg, cache)

	if err != nil && (strings.Contains(err.Error(), "unknown func bpf_probe_write_user") ||
		strings.Contains(err.Error(), "cannot use helper bpf_probe_write_user")) {
		plog.Warn("Failed to enable Go write memory distributed tracing context-propagation " +
			"and/or log enricher on a Linux Kernel without write memory support. " +
			"To avoid seeing this message, please ensure you have correctly mounted /sys/kernel/security " +
			"and ensure OBI has the SYS_ADMIN linux capability. " +
			"For more details set OTEL_EBPF_LOG_LEVEL=DEBUG.")

		common.IntegrityModeOverride = true
		err = pt.loadAndAssign(eventContext, p, cfg, cache)
	}

	if err != nil {
		printVerifierErrorInfo(err)
		return fmt.Errorf("loading and assigning BPF objects: %w", err)
	}

	// Kprobes to be used for native instrumentation points
	if err := i.kprobes(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	// Tracepoints support
	if err := i.tracepoints(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}
	p.AddCloser(i.closables...)
	i.closables = nil

	// Sock filters support
	if err := i.sockfilters(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	// Sock_msg support
	if err := i.sockmsgs(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	// Sockops support
	if err := i.sockops(p, pt.cgroupFSPath); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	if err := i.iters(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	if err := i.tracing(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	return nil
}

func (pt *ProcessTracer) loadTracers(eventContext *common.EBPFEventContext, cfg *obi.Config) error {
	eventContext.LoadLock.Lock()
	defer eventContext.LoadLock.Unlock()

	log := ptlog()

	loadedPrograms := make([]Tracer, 0, len(pt.Programs))

	cache := btf.NewCache()

	for idx, p := range pt.Programs {
		if err := pt.loadTracer(eventContext, p, log, cfg, cache); err != nil {
			log.Warn("couldn't load tracer", "error", err, "required", p.Required())
			if p.Required() {
				pt.Programs = append(loadedPrograms, pt.Programs[idx+1:]...)
				return err
			}
		} else {
			loadedPrograms = append(loadedPrograms, p)
			eventContext.Capabilities |= p.Capabilities()
		}
	}

	pt.Programs = loadedPrograms

	return nil
}

func (pt *ProcessTracer) Init(eventContext *common.EBPFEventContext, cfg *obi.Config) error {
	return pt.loadTracers(eventContext, cfg)
}

// Close releases a loaded process tracer that will not be started.
func (pt *ProcessTracer) Close() error {
	pt.closeOnce.Do(func() {
		pt.closeInstrumenters()
		for _, program := range pt.Programs {
			pt.closeErr = errors.Join(pt.closeErr, program.Close())
		}
	})
	return pt.closeErr
}

func (pt *ProcessTracer) NewExecutableInstance(ie *Instrumentable) error {
	key := ExecutableKey{Dev: ie.FileInfo.Dev(), Ino: ie.FileInfo.Ino()}
	pt.instrumentablesMu.Lock()
	defer pt.instrumentablesMu.Unlock()

	if pt.stopped {
		return errTracerStopped
	}

	if i, ok := pt.Instrumentables[key]; ok {
		maps, err := processMaps(ie.FileInfo.Pid())
		if err != nil {
			return err
		}
		for _, p := range pt.Programs {
			p.ProcessBinary(ie.FileInfo)
			// Uprobes to be used for native module instrumentation points
			if err := i.uprobes(ie.FileInfo.Pid(), p, maps); err != nil {
				printVerifierErrorInfo(err)
				return err
			}
			if err := i.usdtProbes(ie.FileInfo.Pid(), ie.FileInfo.Ns(), p, maps); err != nil {
				printVerifierErrorInfo(err)
				return err
			}
		}
	} else {
		pt.log.Warn("Attempted to update non-existent tracer", "path", ie.FileInfo.CmdExePath(), "pid", ie.FileInfo.Pid())
	}

	return nil
}

// NewExecutable attaches probes to exe.
//
// Compatibility v1: Use [ProcessTracer.NewExecutableFile] to pin the attachment target instead.
// link.Executable is unstable for processes that replace the binary with exec.
func (pt *ProcessTracer) NewExecutable(exe *link.Executable, ie *Instrumentable) error {
	pt.instrumentablesMu.Lock()
	defer pt.instrumentablesMu.Unlock()

	if pt.stopped {
		return errTracerStopped
	}

	return pt.attachExecutable(exe, ie.FileInfo.ProExeLinkPath(), nil, ie)
}

// NewExecutableFile attaches to a pinned executable. The caller owns file and must
// keep it open until this method returns.
//
// Like NewExecutable, instrumentablesMu serializes executable attachment
// (including any OverlayFS backing-file resolution) against unlink and Close.
func (pt *ProcessTracer) NewExecutableFile(file *os.File, ie *Instrumentable) error {
	// held for the whole attachment so shutdown either waits for it or rejects it
	pt.instrumentablesMu.Lock()
	defer pt.instrumentablesMu.Unlock()

	if pt.stopped {
		return errTracerStopped
	}

	exe, exePath, err := uprobe.OpenExecutableFile(file)
	if err != nil {
		return err
	}

	return pt.attachExecutable(exe, exePath, file, ie)
}

// The caller holds instrumentablesMu for the entire attachment and commit.
func (pt *ProcessTracer) attachExecutable(exe *link.Executable, exePath string, file *os.File, ie *Instrumentable) error {
	resolver := pt.findUprobeTargetResolver()
	i := instrumenter{
		key:            ExecutableKey{Dev: ie.FileInfo.Dev(), Ino: ie.FileInfo.Ino()},
		offsets:        ie.Offsets, // this is needed for the function offsets, not fields
		modules:        map[uint64]struct{}{},
		targetResolver: resolver,
		metrics:        pt.metrics,
		processName:    ie.FileInfo.ExecutableName(),
	}
	committed := false
	offsetsRegistered := false
	defer func() {
		// an uncommitted instrumenter owns probes nobody else will ever close
		if !committed {
			pt.unlinkInstrumenter(&i)
			if offsetsRegistered {
				keepExecutable := pt.Instrumentables[i.key] != nil
				for _, p := range pt.Programs {
					if rb, ok := p.(uncommittedOffsetsRollbacker); ok {
						rb.RollbackUncommittedOffsets(ie.FileInfo, keepExecutable)
					}
				}
			}
		}
	}()

	maps, err := processMaps(ie.FileInfo.Pid())
	if err != nil {
		return err
	}

	for _, p := range pt.Programs {
		p.RegisterOffsets(ie.FileInfo, ie.Offsets)
	}
	offsetsRegistered = true

	// Resolve kernel target identity on the original pinned FD before any
	// backing-file substitution so reuse checks and verification stay anchored
	// to the real executable.
	uprobeKey, hasUprobeKey := pt.resolveUprobeTarget(exe, exePath, ie.Offsets)
	triedSecondary := false
	if !hasUprobeKey && pt.Type == Go && resolver != nil {
		if secondaryOff, ok := firstGoProbeOffsetExcluding(ie.Offsets, primaryGoUprobeTargetOffset(ie.Offsets)); ok {
			triedSecondary = true
			if dev, ino, err := resolver.ResolveUprobeTarget(exe, exePath, secondaryOff); err == nil && ino != 0 {
				uprobeKey = ExecutableKey{Dev: dev, Ino: ino}
				hasUprobeKey = true
			} else if err != nil {
				ptlog().Debug("resolving secondary kernel uprobe target failed", "error", err)
			}
		}
	}
	if hasUprobeKey {
		i.uprobeKey = uprobeKey
		if existing := pt.instrumenterForUprobeTarget(uprobeKey); existing != nil {
			for _, p := range pt.Programs {
				if err := existing.uprobes(ie.FileInfo.Pid(), p, maps); err != nil {
					printVerifierErrorInfo(err)
					return err
				}

				if err := existing.usdtProbes(ie.FileInfo.Pid(), ie.FileInfo.Ns(), p, maps); err != nil {
					printVerifierErrorInfo(err)
					return err
				}
			}

			pt.commitInstrumenterForKey(i.key, existing, ie)
			committed = true
			return nil
		}
	}

	var (
		backingFile *os.File
		backingExe  *link.Executable
		backingPath string
	)
	if file != nil && procs.IsOverlayFile(file) && hasAnyGoProbes(pt.Programs) {
		var knownIdentity procs.FileIdentity
		var probeOffset uint64
		var hasOffset bool
		if hasUprobeKey {
			knownIdentity = procs.FileIdentityFromKernel(uprobeKey.Dev, uprobeKey.Ino)
		} else if !triedSecondary {
			var excludeOffset uint64
			if pt.Type == Go {
				excludeOffset = primaryGoUprobeTargetOffset(ie.Offsets)
			}
			probeOffset, hasOffset = firstGoProbeOffsetExcluding(ie.Offsets, excludeOffset)
		}
		if backing, resolvedID := uprobe.ResolveBackingFile(uprobe.BackingTargetInput{
			PID:           ie.FileInfo.Pid(),
			Original:      file,
			OriginalExe:   exe,
			OriginalPath:  exePath,
			Resolver:      resolver,
			ProbeOffset:   probeOffset,
			HasOffset:     hasOffset,
			KnownIdentity: knownIdentity,
		}, pt.log); resolvedID.Ino != 0 {
			i.backingIdentity = resolvedID
			if backing != nil {
				backingFile = backing
				defer backingFile.Close()
				if openedExe, openedPath, openErr := uprobe.OpenExecutableFile(backingFile); openErr == nil {
					backingExe = openedExe
					backingPath = openedPath
				} else {
					pt.log.Debug("opening resolved backing executable failed, using original fd",
						"pid", ie.FileInfo.Pid(), "error", openErr)
				}
			}
		}
	}

	for _, p := range pt.Programs {
		// Go style Uprobes
		if err := i.attachGoProbesWithFallback(backingExe, backingPath, exe, exePath, p, pt.log); err != nil {
			printVerifierErrorInfo(err)
			return err
		}

		// Uprobes to be used for native module instrumentation points
		if err := i.uprobes(ie.FileInfo.Pid(), p, maps); err != nil {
			printVerifierErrorInfo(err)
			return err
		}

		if err := i.usdtProbes(ie.FileInfo.Pid(), ie.FileInfo.Ns(), p, maps); err != nil {
			printVerifierErrorInfo(err)
			return err
		}
	}

	pt.commitInstrumenter(&i, ie)
	committed = true

	return nil
}

func (i *instrumenter) attachGoProbesWithFallback(
	backingExe *link.Executable,
	backingPath string,
	origExe *link.Executable,
	origPath string,
	p Tracer,
	log *slog.Logger,
) error {
	if backingExe == nil {
		return i.goprobes(origExe, origPath, p)
	}

	prevClosables := len(i.closables)
	prevProcessScoped := len(i.processScopedGoProbes)
	hadAttachErr, err := i.goprobesDetailed(backingExe, backingPath, p)
	if err == nil && !hadAttachErr {
		return nil
	}

	closeAllReverse(i.closables[prevClosables:])
	i.closables = i.closables[:prevClosables]
	i.processScopedGoProbes = i.processScopedGoProbes[:prevProcessScoped]
	if err != nil && !hadAttachErr {
		return err
	}
	if log != nil {
		log.Debug("Go uprobe attachment via backing file failed, retrying original fd",
			"process", i.processName, "had_attach_error", hadAttachErr, "error", err)
	}

	return i.goprobes(origExe, origPath, p)
}

func hasAnyGoProbes(programs []Tracer) bool {
	for _, p := range programs {
		if len(p.GoProbes()) > 0 {
			return true
		}
	}
	return false
}

func firstGoProbeOffsetExcluding(offsets *goexec.Offsets, excludeOffset uint64) (uint64, bool) {
	if offsets == nil {
		return 0, false
	}
	if probes := offsets.Funcs[goUprobeTargetProbeSymbol]; len(probes) > 0 &&
		probes[0].Start != 0 && probes[0].Start != excludeOffset {
		return probes[0].Start, true
	}

	symbols := make([]string, 0, len(offsets.Funcs))
	for sym := range offsets.Funcs {
		symbols = append(symbols, sym)
	}
	slices.Sort(symbols)

	for _, sym := range symbols {
		for _, off := range offsets.Funcs[sym] {
			if off.Start != 0 && off.Start != excludeOffset {
				return off.Start, true
			}
		}
	}
	return 0, false
}

func (pt *ProcessTracer) findUprobeTargetResolver() uprobe.TargetResolver {
	for _, p := range pt.Programs {
		if resolver, ok := p.(uprobe.TargetResolver); ok {
			return resolver
		}
	}
	return nil
}

func primaryGoUprobeTargetOffset(offsets *goexec.Offsets) uint64 {
	if offsets == nil {
		return 0
	}
	if probes := offsets.Funcs[goUprobeTargetProbeSymbol]; len(probes) > 0 {
		return probes[0].Start
	}
	return 0
}

func (pt *ProcessTracer) resolveUprobeTarget(
	exe *link.Executable,
	exePath string,
	offsets *goexec.Offsets,
) (ExecutableKey, bool) {
	if pt.Type != Go || offsets == nil {
		return ExecutableKey{}, false
	}

	probes, ok := offsets.Funcs[goUprobeTargetProbeSymbol]
	if !ok || len(probes) == 0 {
		return ExecutableKey{}, false
	}

	resolver := pt.findUprobeTargetResolver()
	if resolver == nil {
		return ExecutableKey{}, false
	}

	dev, ino, err := resolver.ResolveUprobeTarget(exe, exePath, probes[0].Start)
	if err != nil {
		ptlog().Debug("resolving kernel uprobe target failed", "error", err)
		return ExecutableKey{}, false
	}

	return ExecutableKey{Dev: dev, Ino: ino}, true
}

// the instrumentable maps below are read and written with instrumentablesMu held by the caller
func (pt *ProcessTracer) instrumenterForUprobeTarget(key ExecutableKey) *instrumenter {
	for _, i := range pt.Instrumentables {
		if i.uprobeKey == key {
			return i
		}
	}

	return nil
}

func (pt *ProcessTracer) commitInstrumenter(i *instrumenter, ie *Instrumentable) {
	pt.commitInstrumenterForKey(i.key, i, ie)
}

func (pt *ProcessTracer) commitInstrumenterForKey(key ExecutableKey, i *instrumenter, ie *Instrumentable) {
	if previous := pt.Instrumentables[key]; previous != nil && previous != i {
		pt.removeInstrumenter(key, previous)
	}
	if pt.Instrumentables == nil {
		pt.Instrumentables = map[ExecutableKey]*instrumenter{}
	}
	pt.Instrumentables[key] = i
	ie.ExecutableGeneration = pt.recordExecutableGeneration(key)
	i.registerProcessScopedGoProbes(key)
	var releaseBackingIdentity func()
	if ie != nil && ie.FileInfo != nil {
		backingID := i.backingIdentity
		if i.uprobeKey.Ino != 0 {
			backingID = procs.FileIdentityFromKernel(i.uprobeKey.Dev, i.uprobeKey.Ino)
		}
		if backingID.Ino != 0 {
			releaseBackingIdentity = procs.ProvideBackingIdentity(
				ie.FileInfo.Pid(),
				ie.FileInfo.Dev(),
				ie.FileInfo.Ino(),
				backingID,
			)
			defer releaseBackingIdentity()
		}
	}
	for _, p := range pt.Programs {
		if executableTracer, ok := p.(executableScopedTracer); ok {
			executableTracer.RegisterExecutable(ie.FileInfo)
		}
	}
}

func (pt *ProcessTracer) recordExecutableGeneration(key ExecutableKey) uint64 {
	pt.nextExecutableGeneration++
	if pt.nextExecutableGeneration == 0 {
		pt.nextExecutableGeneration++
	}
	if pt.instrumentableGenerations == nil {
		pt.instrumentableGenerations = map[ExecutableKey]uint64{}
	}
	pt.instrumentableGenerations[key] = pt.nextExecutableGeneration

	return pt.nextExecutableGeneration
}

func (pt *ProcessTracer) UnlinkExecutable(info *exec.FileInfo, generation uint64) {
	key := ExecutableKey{Dev: info.Dev(), Ino: info.Ino()}
	pt.instrumentablesMu.Lock()
	defer pt.instrumentablesMu.Unlock()

	i, ok := pt.Instrumentables[key]
	if !ok {
		pt.log.Warn("Unable to find executable to unlink",
			"path", info.CmdExePath(),
			"pid", info.Pid(),
			"inode", info.Ino())
		return
	}
	currentGeneration := pt.instrumentableGenerations[key]
	if currentGeneration != generation {
		pt.log.Debug("Ignoring stale executable unlink",
			"path", info.CmdExePath(),
			"pid", info.Pid(),
			"inode", info.Ino(),
			"generation", generation,
			"current_generation", currentGeneration)
		return
	}

	pt.removeInstrumenter(key, i)
}

// executableScopedTracer keeps state shared by all processes of an executable
// while the executable is instrumented.
type executableScopedTracer interface {
	RegisterExecutable(*exec.FileInfo)
	UnregisterExecutable(dev, ino uint64)
}

// uncommittedOffsetsRollbacker cleans up BPF map state written during
// RegisterOffsets if probe attachment fails before the executable is committed.
type uncommittedOffsetsRollbacker interface {
	RollbackUncommittedOffsets(fileInfo *exec.FileInfo, keepExecutable bool)
}

func (pt *ProcessTracer) removeInstrumenter(key ExecutableKey, i *instrumenter) {
	pt.unregisterExecutable(key)
	delete(pt.Instrumentables, key)
	delete(pt.instrumentableGenerations, key)
	for _, remaining := range pt.Instrumentables {
		if remaining == i {
			return
		}
	}
	pt.unlinkInstrumenter(i)
}

func (pt *ProcessTracer) unregisterExecutable(key ExecutableKey) {
	for _, p := range pt.Programs {
		if processScopedTracer, ok := p.(processScopedGoProbeTracer); ok {
			processScopedTracer.UnregisterProcessScopedGoProbes(key.Dev, key.Ino)
		}
		if executableTracer, ok := p.(executableScopedTracer); ok {
			executableTracer.UnregisterExecutable(key.Dev, key.Ino)
		}
	}
}

// closes in parallel: the kernel waits several RCU grace periods per probe
func (pt *ProcessTracer) unlinkInstrumenter(i *instrumenter) {
	var wg sync.WaitGroup
	for _, c := range i.closables {
		wg.Go(func() {
			if err := c.Close(); err != nil {
				pt.log.Debug("Unable to close on unlink", "closable", c)
			}
		})
	}
	for ino := range i.modules {
		for _, p := range pt.Programs {
			wg.Go(func() { p.UnlinkInstrumentedLib(ino) })
		}
	}
	wg.Wait()
}

// probes still open at exit are released one by one by the kernel. Waits for an
// attachment that already started and rejects the ones that have not
func (pt *ProcessTracer) closeInstrumenters() {
	pt.instrumentablesMu.Lock()
	defer pt.instrumentablesMu.Unlock()

	pt.stopped = true

	for key := range pt.Instrumentables {
		pt.unregisterExecutable(key)
	}

	var wg sync.WaitGroup
	for _, i := range pt.distinctInstrumenters() {
		wg.Go(func() { pt.unlinkInstrumenter(i) })
	}
	wg.Wait()
	clear(pt.Instrumentables)
	clear(pt.instrumentableGenerations)
}

// executables sharing a uprobe target share one instrumenter
func (pt *ProcessTracer) distinctInstrumenters() []*instrumenter {
	seen := make(map[*instrumenter]struct{}, len(pt.Instrumentables))
	distinct := make([]*instrumenter, 0, len(pt.Instrumentables))
	for _, i := range pt.Instrumentables {
		if _, ok := seen[i]; ok {
			continue
		}
		seen[i] = struct{}{}
		distinct = append(distinct, i)
	}
	return distinct
}

func printVerifierErrorInfo(err error) {
	if ve, ok := errors.AsType[*ebpf.VerifierError](err); ok {
		_, _ = fmt.Fprintf(os.Stderr, "Error Log:\n %v\n", strings.Join(ve.Log, "\n"))
	}
}

func RunUtilityTracer(ctx context.Context, eventContext *common.EBPFEventContext, p UtilityTracer, cfg *obi.Config) error {
	uprobe.ConfigureMulti(cfg.EBPF.DisableUprobeMulti)
	i := instrumenter{}
	plog := ptlog()
	plog.Debug("loading independent eBPF program")

	bundles, err := p.LoadSpecs()
	if err != nil {
		return fmt.Errorf("loading eBPF program specs: %w", err)
	}

	for idx, bundle := range bundles {
		// Utility tracers don't pin maps (empty pin path), so no pinned
		// map conflicts are possible — the empty path is intentional.
		setupBPFMapSizes(bundle.Spec, cfg)
		uprobe.PrepareSpecs(bundle.Spec)
		if err := loadSpec(eventContext, bundle, "", idx, nil); err != nil {
			closeLoadedSpecs(bundles[:idx])
			printVerifierErrorInfo(err)
			return err
		}
	}

	if err := i.kprobes(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}

	if err := i.tracepoints(p); err != nil {
		printVerifierErrorInfo(err)
		return err
	}
	p.AddCloser(i.closables...)

	go p.Run(ctx)

	return nil
}
