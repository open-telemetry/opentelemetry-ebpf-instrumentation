// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
	"go.opentelemetry.io/obi/pkg/internal/goexec"
	"go.opentelemetry.io/obi/pkg/obi"
)

type libUnlinkingTracer struct {
	Tracer
	mu       sync.Mutex
	unlinked []uint64
}

type closeTrackingTracer struct {
	stubTracer
	closes int
}

type shutdownScopedTracer struct {
	stubTracer
	processScopedGoProbeRecorder
	executables []ExecutableKey
}

func (*shutdownScopedTracer) RegisterExecutable(*exec.FileInfo) {}

func (t *shutdownScopedTracer) UnregisterExecutable(dev, ino uint64) {
	t.executables = append(t.executables, ExecutableKey{Dev: dev, Ino: ino})
}

func TestCloseInstrumentersUnregistersScopedResources(t *testing.T) {
	tracer := &shutdownScopedTracer{}
	closer := &countingCloser{}
	shared := &instrumenter{closables: []io.Closer{closer}}
	keys := []ExecutableKey{{Dev: 7, Ino: 11}, {Dev: 7, Ino: 12}}
	pt := &ProcessTracer{
		log:      slog.Default(),
		Programs: []Tracer{tracer},
		Instrumentables: map[ExecutableKey]*instrumenter{
			keys[0]: shared,
			keys[1]: shared,
		},
	}

	pt.closeInstrumenters()
	pt.closeInstrumenters()

	assert.ElementsMatch(t, keys, tracer.unregistered, "detach process-scoped probes once per executable")
	assert.ElementsMatch(t, keys, tracer.executables, "release symbols once per executable")
	assert.Equal(t, int32(1), closer.closes.Load(), "close the shared instrumenter once")
}

func (t *closeTrackingTracer) Close() error {
	t.closes++
	return nil
}

type initProbeTracer struct {
	closeTrackingTracer
	probes map[string]ebpfcommon.ProbeDesc
}

func (t *initProbeTracer) KProbes() map[string]ebpfcommon.ProbeDesc {
	return t.probes
}

func (t *initProbeTracer) Required() bool { return true }

func (t *libUnlinkingTracer) UnlinkInstrumentedLib(id uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.unlinked = append(t.unlinked, id)
}

func TestCloseInstrumentersReleasesEveryExecutableOnce(t *testing.T) {
	shared := &instrumenter{
		closables: []io.Closer{&countingCloser{}, &countingCloser{}},
		modules:   map[uint64]struct{}{7: {}},
	}
	single := &instrumenter{
		closables: []io.Closer{&countingCloser{}},
	}
	tracer := &libUnlinkingTracer{}
	pt := &ProcessTracer{
		log:      slog.Default(),
		Programs: []Tracer{tracer},
		Instrumentables: map[ExecutableKey]*instrumenter{
			{Dev: 1, Ino: 1}: shared,
			{Dev: 1, Ino: 2}: shared,
			{Dev: 1, Ino: 3}: single,
		},
		instrumentableGenerations: map[ExecutableKey]uint64{
			{Dev: 1, Ino: 1}: 1,
			{Dev: 1, Ino: 2}: 2,
			{Dev: 1, Ino: 3}: 3,
		},
	}

	pt.closeInstrumenters()

	for _, i := range []*instrumenter{shared, single} {
		for _, c := range i.closables {
			assert.Equal(t, int32(1), c.(*countingCloser).closes.Load())
		}
	}
	assert.Equal(t, []uint64{7}, tracer.unlinked)
	assert.Empty(t, pt.Instrumentables)
	assert.Empty(t, pt.instrumentableGenerations)
}

func TestCloseInstrumentersWithoutExecutables(t *testing.T) {
	pt := &ProcessTracer{log: slog.Default()}

	pt.closeInstrumenters()

	assert.Empty(t, pt.Instrumentables)
}

func TestCloseReleasesProgramsBeforeRun(t *testing.T) {
	program := &closeTrackingTracer{}
	pt := &ProcessTracer{log: slog.Default(), Programs: []Tracer{program}}

	require.NoError(t, pt.Close())
	assert.Equal(t, 1, program.closes)
	require.ErrorIs(t, pt.NewExecutable(nil, nil), errTracerStopped)

	require.NoError(t, pt.Close())
	assert.Equal(t, 1, program.closes)
}

func TestInitClosesPartialInitProbesOnRequiredProbeFailure(t *testing.T) {
	originalKprobe := attachKprobe
	originalKretprobe := attachKretprobe
	t.Cleanup(func() {
		attachKprobe = originalKprobe
		attachKretprobe = originalKretprobe
	})

	attached := &countingCloser{}
	attachKprobe = func(string, *cebpf.Program) (io.Closer, error) {
		return attached, nil
	}
	attachKretprobe = func(string, *cebpf.Program) (io.Closer, error) {
		return nil, errors.New("required probe failed")
	}

	program := &initProbeTracer{
		probes: map[string]ebpfcommon.ProbeDesc{
			"required_probe": {
				Start:    &cebpf.Program{},
				End:      &cebpf.Program{},
				Required: true,
			},
		},
	}
	unattemptedProgram := &closeTrackingTracer{}
	cfg := &obi.Config{}
	cfg.EBPF.BPFFSPath = t.TempDir()
	pt := NewProcessTracer(Generic, []Tracer{program, unattemptedProgram}, cfg, imetrics.NoopReporter{})

	err := pt.Init(&ebpfcommon.EBPFEventContext{}, cfg)

	require.Error(t, err)
	require.NoError(t, pt.Close())
	assert.Equal(t, int32(1), attached.closes.Load())
	assert.Equal(t, 1, program.closes)
	assert.Equal(t, 1, unattemptedProgram.closes)
}

// an executable that fails to attach is never committed, so its probes and its
// shared library references are only ever released here
func TestUnlinkInstrumenterReleasesProbesAndModules(t *testing.T) {
	baseline := &countingCloser{}
	group := &reverseCloser{closers: []io.Closer{&countingCloser{}}}
	tracer := &libUnlinkingTracer{}
	pt := &ProcessTracer{log: slog.Default(), Programs: []Tracer{tracer}}
	i := &instrumenter{
		closables: []io.Closer{baseline, group},
		modules:   map[uint64]struct{}{11: {}},
	}

	pt.unlinkInstrumenter(i)

	assert.Equal(t, int32(1), baseline.closes.Load())
	assert.Equal(t, int32(1), group.closers[0].(*countingCloser).closes.Load())
	assert.Equal(t, []uint64{11}, tracer.unlinked)
}

// blocks every library unlink until all of them are running at once
type gatedLibTracer struct {
	Tracer
	entered sync.WaitGroup
	release chan struct{}
}

func (t *gatedLibTracer) UnlinkInstrumentedLib(uint64) {
	t.entered.Done()
	<-t.release
}

// each released library waits for kernel grace periods, so an executable's libraries are
// unlinked in parallel with each other and with its own probes
func TestUnlinkInstrumenterReleasesModulesInParallel(t *testing.T) {
	modules := map[uint64]struct{}{1: {}, 2: {}, 3: {}}
	tracer := &gatedLibTracer{release: make(chan struct{})}
	tracer.entered.Add(len(modules))
	pt := &ProcessTracer{log: slog.Default(), Programs: []Tracer{tracer}}

	unlinked := make(chan struct{})
	go func() {
		pt.unlinkInstrumenter(&instrumenter{closables: []io.Closer{&countingCloser{}}, modules: modules})
		close(unlinked)
	}()

	allEntered := make(chan struct{})
	go func() {
		tracer.entered.Wait()
		close(allEntered)
	}()
	select {
	case <-allEntered:
	case <-time.After(5 * time.Second):
		close(tracer.release)
		require.Fail(t, "the libraries of one executable were unlinked one at a time")
	}

	close(tracer.release)
	<-unlinked
}

// shutdown may not clear the committed set while an attachment is between its
// probe setup and its commit, or those probes are left to the kernel
func TestCloseInstrumentersWaitsForInFlightAttachment(t *testing.T) {
	pt := &ProcessTracer{
		log:                       slog.Default(),
		Instrumentables:           map[ExecutableKey]*instrumenter{},
		instrumentableGenerations: map[ExecutableKey]uint64{},
	}
	attached := &countingCloser{}
	holdsLock := make(chan struct{})
	commitDone := make(chan struct{})

	// mirrors NewExecutable: the mutex is held from before the probes are
	// attached until after the instrumenter is committed
	go func() {
		defer close(commitDone)
		pt.instrumentablesMu.Lock()
		defer pt.instrumentablesMu.Unlock()
		close(holdsLock)
		time.Sleep(20 * time.Millisecond)
		pt.commitInstrumenter(&instrumenter{
			key:       ExecutableKey{Dev: 1, Ino: 1},
			closables: []io.Closer{attached},
			modules:   map[uint64]struct{}{},
		}, &Instrumentable{})
	}()

	<-holdsLock
	pt.closeInstrumenters()
	<-commitDone

	assert.Equal(t, int32(1), attached.closes.Load())
	assert.Empty(t, pt.Instrumentables)
}

func TestNewExecutableDoesNotRetainAttachmentTarget(t *testing.T) {
	testExecutableAttachment(t, false)
}

func TestNewExecutableFileDoesNotRetainAttachmentTarget(t *testing.T) {
	testExecutableAttachment(t, true)
}

func testExecutableAttachment(t *testing.T, pinned bool) {
	t.Helper()
	file, err := os.Open("/proc/self/exe")
	require.NoError(t, err)
	t.Cleanup(func() { _ = file.Close() })
	var stat unix.Stat_t
	require.NoError(t, unix.Fstat(int(file.Fd()), &stat))
	key := ExecutableKey{Dev: stat.Dev, Ino: stat.Ino}
	offsets := &goexec.Offsets{}
	ie := &Instrumentable{
		FileInfo: exec.New(exec.Init{
			Pid:            app.PID(os.Getpid()),
			CmdExePath:     "/proc/self/exe",
			ProExeLinkPath: "/proc/self/exe",
			Dev:            key.Dev,
			Ino:            key.Ino,
		}),
		Offsets: offsets,
	}
	pt := NewProcessTracer(Go, []Tracer{&stubTracer{}}, &obi.Config{}, imetrics.NoopReporter{})
	t.Cleanup(func() { require.NoError(t, pt.Close()) })

	if pinned {
		require.NoError(t, pt.NewExecutableFile(file, ie))
	} else {
		executable, err := link.OpenExecutable(file.Name())
		require.NoError(t, err)
		require.NoError(t, pt.NewExecutable(executable, ie))
	}
	require.NoError(t, file.Close())

	// Compare all retained state so a borrowed executable or FD path cannot survive attachment.
	require.Equal(t, &instrumenter{
		key:         key,
		offsets:     offsets,
		modules:     map[uint64]struct{}{},
		metrics:     imetrics.NoopReporter{},
		processName: "exe",
	}, pt.Instrumentables[key])
	require.NoError(t, pt.NewExecutableInstance(ie))
}

func TestNewExecutableRejectedAfterShutdown(t *testing.T) {
	pt := &ProcessTracer{log: slog.Default(), Instrumentables: map[ExecutableKey]*instrumenter{}}

	pt.closeInstrumenters()

	// nothing is dereferenced because no probe is attached after shutdown
	require.ErrorIs(t, pt.NewExecutable(nil, &Instrumentable{}), errTracerStopped)
	require.ErrorIs(t, pt.NewExecutableFile(nil, &Instrumentable{}), errTracerStopped)
	require.ErrorIs(t, pt.NewExecutableInstance(&Instrumentable{
		FileInfo: exec.New(exec.Init{Dev: 1, Ino: 2}),
	}), errTracerStopped)
	assert.Empty(t, pt.Instrumentables)
}

type rollbackRecorderTracer struct {
	stubTracer
	rollbacks []bool
}

func (r *rollbackRecorderTracer) RollbackUncommittedOffsets(_ *exec.FileInfo, keepExecutable bool) {
	r.rollbacks = append(r.rollbacks, keepExecutable)
}

func TestAttachExecutableRollsBackUncommittedOffsetsOnFailure(t *testing.T) {
	originalUprobeAttach := uprobeAttach
	t.Cleanup(func() { uprobeAttach = originalUprobeAttach })
	attachCalls := 0
	uprobeAttach = func(*link.Executable, string, *cebpf.Program, uprobe.Options) (io.Closer, error) {
		attachCalls++
		return nil, errors.New("required uprobe failed")
	}

	file, err := os.Open("/proc/self/exe")
	require.NoError(t, err)
	t.Cleanup(func() { _ = file.Close() })

	var stat unix.Stat_t
	require.NoError(t, unix.Fstat(int(file.Fd()), &stat))
	key := ExecutableKey{Dev: stat.Dev, Ino: stat.Ino}

	recorder := &rollbackRecorderTracer{
		stubTracer: stubTracer{
			goProbes: map[string][]*ebpfcommon.ProbeDesc{
				"test.failingSymbol": {{Start: &cebpf.Program{}, Required: true}},
			},
		},
	}
	ie := &Instrumentable{
		FileInfo: exec.New(exec.Init{
			Pid:            app.PID(os.Getpid()),
			CmdExePath:     "/proc/self/exe",
			ProExeLinkPath: "/proc/self/exe",
			Dev:            key.Dev,
			Ino:            key.Ino,
		}),
		Offsets: &goexec.Offsets{
			Funcs: map[string][]goexec.FuncOffsets{
				"test.failingSymbol": {{Start: 0x1000}},
			},
		},
	}

	pt := NewProcessTracer(Go, []Tracer{recorder}, &obi.Config{}, imetrics.NoopReporter{})
	t.Cleanup(func() { require.NoError(t, pt.Close()) })

	require.Error(t, pt.NewExecutableFile(file, ie))
	assert.Equal(t, 1, attachCalls)
	assert.Equal(t, []bool{false}, recorder.rollbacks)

	// When an existing instrumenter already owns the key, rollback must keep executable-scoped offsets.
	pt.Instrumentables[key] = &instrumenter{key: key, modules: map[uint64]struct{}{}}
	require.Error(t, pt.NewExecutableFile(file, ie))
	assert.Equal(t, 2, attachCalls)
	assert.Equal(t, []bool{false, true}, recorder.rollbacks)
}
