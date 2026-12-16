// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf

import (
	"context"
	"debug/elf"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync/atomic"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
	"go.opentelemetry.io/obi/pkg/internal/goexec"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/internal/shutdown"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

type trackingCloser struct {
	closed bool
}

func (c *trackingCloser) Close() error {
	c.closed = true
	return nil
}

func TestFindSafeELFFunctionOffsetSkipsBlockedSites(t *testing.T) {
	exePath, err := os.Executable()
	require.NoError(t, err)

	elfFile, err := elf.Open(exePath)
	require.NoError(t, err)
	defer elfFile.Close()

	first, ok := findSafeELFFunctionOffset(elfFile, nil)
	require.True(t, ok)
	require.NotZero(t, first)

	second, ok := findSafeELFFunctionOffset(elfFile, map[uint64]struct{}{first: {}})
	require.True(t, ok)
	require.NotZero(t, second)
	require.NotEqual(t, first, second)
}

func TestInstrumentProbesDetailedDistinguishesUnusableFromBackendError(t *testing.T) {
	t.Run("unresolved optional symbol does not report attach error", func(t *testing.T) {
		attachCalls := 0
		inst := &instrumenter{
			attachUprobeFn: func(*link.Executable, string, *cebpf.Program, uprobe.Options) (io.Closer, error) {
				attachCalls++
				return &trackingCloser{}, nil
			},
		}
		closers, attached, hadAttachErr, err := inst.instrumentProbesDetailed(nil, "backing", map[string][]*ebpfcommon.ProbeDesc{
			"missing_symbol": {{Skip: true, Required: false}},
		})
		require.NoError(t, err)
		require.Empty(t, closers)
		require.False(t, attached["missing_symbol"])
		require.False(t, hadAttachErr)
		require.Zero(t, attachCalls)
	})

	t.Run("optional missing return offsets is not a backend attach error and skips Start attach", func(t *testing.T) {
		attachCalls := 0
		inst := &instrumenter{
			attachUprobeFn: func(*link.Executable, string, *cebpf.Program, uprobe.Options) (io.Closer, error) {
				attachCalls++
				return &trackingCloser{}, nil
			},
		}
		closers, attached, hadAttachErr, err := inst.instrumentProbesDetailed(nil, "backing", map[string][]*ebpfcommon.ProbeDesc{
			"noreturn_optional": {{
				Start:       &cebpf.Program{},
				StartOffset: 0x100,
				End:         &cebpf.Program{},
				Required:    false,
			}},
		})
		require.NoError(t, err)
		require.Empty(t, closers)
		require.False(t, attached["noreturn_optional"])
		require.False(t, hadAttachErr, "missing return offsets cannot be fixed by changing the target fd")
		require.Zero(t, attachCalls, "Start must not be attached when End has no return offsets")
	})

	t.Run("required missing return offsets still fails without marking backend attach error", func(t *testing.T) {
		attachCalls := 0
		inst := &instrumenter{
			attachUprobeFn: func(*link.Executable, string, *cebpf.Program, uprobe.Options) (io.Closer, error) {
				attachCalls++
				return &trackingCloser{}, nil
			},
		}
		closers, _, hadAttachErr, err := inst.instrumentProbesDetailed(nil, "backing", map[string][]*ebpfcommon.ProbeDesc{
			"noreturn_required": {{
				End:      &cebpf.Program{},
				Required: true,
			}},
		})
		require.ErrorIs(t, err, errMissingReturnOffsets)
		require.Empty(t, closers)
		require.False(t, hadAttachErr)
		require.Zero(t, attachCalls)
	})

	t.Run("optional backend attach failure sets hadAttachErr without failing call", func(t *testing.T) {
		inst := &instrumenter{
			attachUprobeFn: func(*link.Executable, string, *cebpf.Program, uprobe.Options) (io.Closer, error) {
				return nil, errors.New("injected backend attach failure")
			},
		}
		closers, attached, hadAttachErr, err := inst.instrumentProbesDetailed(nil, "backing", map[string][]*ebpfcommon.ProbeDesc{
			"backend_failing_optional": {{
				Start:       &cebpf.Program{},
				StartOffset: 0x100,
				Required:    false,
			}},
		})
		require.NoError(t, err)
		require.Empty(t, closers)
		require.False(t, attached["backend_failing_optional"])
		require.True(t, hadAttachErr)
	})
}

type countingGoProbeTracer struct {
	stubTracer
	calls  int
	probes func() map[string][]*ebpfcommon.ProbeDesc
}

func (t *countingGoProbeTracer) GoProbes() map[string][]*ebpfcommon.ProbeDesc {
	t.calls++
	return t.probes()
}

func TestAttachGoProbesWithFallback(t *testing.T) {
	exePath, err := os.Executable()
	require.NoError(t, err)
	exe, err := link.OpenExecutable(exePath)
	require.NoError(t, err)

	t.Run("optional missing return offsets does not roll back to original fd", func(t *testing.T) {
		backingCloser := &trackingCloser{}
		inst := &instrumenter{
			offsets: &goexec.Offsets{
				Funcs: map[string][]goexec.FuncOffsets{
					"working_opt":  {{Start: 0x100}},
					"noreturn_opt": {{Start: 0x200}},
				},
			},
			attachUprobeFn: func(_ *link.Executable, path string, _ *cebpf.Program, _ uprobe.Options) (io.Closer, error) {
				require.Equal(t, "backing", path)
				return backingCloser, nil
			},
		}
		tracer := &countingGoProbeTracer{
			probes: func() map[string][]*ebpfcommon.ProbeDesc {
				return map[string][]*ebpfcommon.ProbeDesc{
					"working_opt":  {{Start: &cebpf.Program{}, Required: false}},
					"noreturn_opt": {{End: &cebpf.Program{}, Required: false}},
				}
			},
		}

		require.NoError(t, inst.attachGoProbesWithFallback(exe, "backing", exe, "orig", tracer, nil))
		require.Equal(t, 1, tracer.calls, "unusable optional return probe must not trigger fallback to original fd")
		require.False(t, backingCloser.closed, "working backing probe must remain attached")
	})

	t.Run("required missing return offsets fails without retrying original fd", func(t *testing.T) {
		inst := &instrumenter{
			offsets: &goexec.Offsets{
				Funcs: map[string][]goexec.FuncOffsets{
					"noreturn_req": {{Start: 0x100}},
				},
			},
			attachUprobeFn: func(*link.Executable, string, *cebpf.Program, uprobe.Options) (io.Closer, error) {
				t.Fatal("attachUprobeFn must not be called for missing return offsets")
				return nil, nil
			},
		}
		tracer := &countingGoProbeTracer{
			probes: func() map[string][]*ebpfcommon.ProbeDesc {
				return map[string][]*ebpfcommon.ProbeDesc{
					"noreturn_req": {{End: &cebpf.Program{}, Required: true}},
				}
			},
		}

		err := inst.attachGoProbesWithFallback(exe, "backing", exe, "orig", tracer, nil)
		require.ErrorIs(t, err, errMissingReturnOffsets)
		require.Equal(t, 1, tracer.calls)
	})

	t.Run("real optional backend attach failure rolls back backing links and retries original fd", func(t *testing.T) {
		backingCloser := &trackingCloser{}
		origClosers := []*trackingCloser{}
		inst := &instrumenter{
			offsets: &goexec.Offsets{
				Funcs: map[string][]goexec.FuncOffsets{
					"ok_sym":   {{Start: 0x100}},
					"fail_sym": {{Start: 0x200}},
				},
			},
			attachUprobeFn: func(_ *link.Executable, path string, _ *cebpf.Program, opts uprobe.Options) (io.Closer, error) {
				if path == "backing" {
					if opts.Addresses[0] == 0x200 {
						return nil, errors.New("injected backing backend failure")
					}
					return backingCloser, nil
				}
				c := &trackingCloser{}
				origClosers = append(origClosers, c)
				return c, nil
			},
		}
		tracer := &countingGoProbeTracer{
			probes: func() map[string][]*ebpfcommon.ProbeDesc {
				return map[string][]*ebpfcommon.ProbeDesc{
					"ok_sym":   {{Start: &cebpf.Program{}, Required: false}},
					"fail_sym": {{Start: &cebpf.Program{}, Required: false}},
				}
			},
		}

		require.NoError(t, inst.attachGoProbesWithFallback(exe, "backing", exe, "orig", tracer, nil))
		require.Equal(t, 2, tracer.calls, "backend attach error on backing file must trigger retry on original fd")
		require.True(t, backingCloser.closed, "partial backing link must be closed on rollback")
		require.Len(t, origClosers, 2, "original fd retry must attach both probes")
	})
}

func TestAttachUSDTLibraryClassifiesPreparationVsBackendErrors(t *testing.T) {
	exePath, err := os.Executable()
	require.NoError(t, err)
	elfFile, err := elf.Open(exePath)
	require.NoError(t, err)
	defer elfFile.Close()

	inst := &instrumenter{}

	t.Run("optional USDT preparation failure does not report backend attach error", func(t *testing.T) {
		closers, hadAttachErr, err := inst.attachUSDTLibrary(
			nil, "backing", elfFile, 123, 0, "libtest.so", nil, "",
			[]*ebpfcommon.USDTProbeDesc{
				// Missing Program/SpecsMap/IPMap/SpecManager fails preparation before uprobe.Attach.
				{Provider: "test", Name: "bad_prep", Required: false},
			},
		)
		require.NoError(t, err)
		require.Empty(t, closers)
		require.False(t, hadAttachErr, "USDT preparation errors cannot be repaired by changing target fd")
	})

	t.Run("required USDT preparation failure returns error without marking backend attach error", func(t *testing.T) {
		closers, hadAttachErr, err := inst.attachUSDTLibrary(
			nil, "backing", elfFile, 123, 0, "libtest.so", nil, "",
			[]*ebpfcommon.USDTProbeDesc{
				{Provider: "test", Name: "bad_prep_req", Required: true},
			},
		)
		require.Error(t, err)
		require.Empty(t, closers)
		require.False(t, hadAttachErr)
	})

	t.Run("USDT fallback backend attach failure sets hadAttachErr", func(t *testing.T) {
		fixtureELF := instrumenterFixtureELF(t)

		failingInst := &instrumenter{
			attachUprobeFn: func(*link.Executable, string, *cebpf.Program, uprobe.Options) (io.Closer, error) {
				return nil, errors.New("injected USDT backend attach failure")
			},
		}
		fb := &ebpfcommon.USDTFallback{
			Probes: []ebpfcommon.USDTFallbackProbe{
				{Symbols: []string{"setprogname"}, Start: &cebpf.Program{}},
			},
		}
		closers, hadAttachErr, err := failingInst.attachUSDTLibrary(
			nil, "backing", fixtureELF, 123, 0, "libbsd.so", nil, "",
			[]*ebpfcommon.USDTProbeDesc{
				{
					Provider:    "nonexistent_provider",
					Name:        "nonexistent_probe",
					Required:    false,
					Program:     &cebpf.Program{},
					SpecsMap:    &cebpf.Map{},
					IPMap:       &cebpf.Map{},
					SpecManager: &ebpfcommon.USDTSpecManager{},
					Fallback:    fb,
				},
			},
		)
		require.NoError(t, err)
		require.Empty(t, closers)
		require.True(t, hadAttachErr, "genuine USDT backend attach error must set hadAttachErr for original-fd retry")
	})
}

func TestOffsetResolutionSkipsOptionalProbesWithoutReturns(t *testing.T) {
	t.Run("native applyResolvedSymbolOffsets skips optional End probe without returns", func(t *testing.T) {
		optDecodeErr := &ebpfcommon.ProbeDesc{End: &cebpf.Program{}, Required: false}
		applyResolvedSymbolOffsets(optDecodeErr, procs.Sym{Name: "fn", Off: 0x1234}, nil, errors.New("decode"), "fn", "lib.so", slog.Default())
		require.True(t, optDecodeErr.Skip)
		require.Empty(t, optDecodeErr.ReturnOffsets)

		optNoRet := &ebpfcommon.ProbeDesc{End: &cebpf.Program{}, Required: false}
		applyResolvedSymbolOffsets(optNoRet, procs.Sym{Name: "fn", Off: 0x1234}, nil, nil, "fn", "lib.so", slog.Default())
		require.True(t, optNoRet.Skip)
		require.Empty(t, optNoRet.ReturnOffsets)

		reqNoRet := &ebpfcommon.ProbeDesc{End: &cebpf.Program{}, Required: true}
		applyResolvedSymbolOffsets(reqNoRet, procs.Sym{Name: "fn", Off: 0x1234}, nil, nil, "fn", "lib.so", slog.Default())
		require.False(t, reqNoRet.Skip)
		require.Empty(t, reqNoRet.ReturnOffsets)
	})

	t.Run("gatherGoOffsets skips optional End probe without returns but preserves required failure", func(t *testing.T) {
		inst := &instrumenter{
			offsets: &goexec.Offsets{
				Funcs: map[string][]goexec.FuncOffsets{
					"no_ret_fn": {{Start: 0x200}},
				},
			},
		}
		probes := map[string][]*ebpfcommon.ProbeDesc{
			"no_ret_fn": {
				{End: &cebpf.Program{}, Required: false},
				{End: &cebpf.Program{}, Required: true},
			},
		}
		inst.gatherGoOffsets(probes)
		require.Len(t, probes["no_ret_fn"], 2)
		require.True(t, probes["no_ret_fn"][0].Skip)
		require.False(t, probes["no_ret_fn"][1].Skip)
		require.Empty(t, probes["no_ret_fn"][1].ReturnOffsets)
	})
}

func TestHasViableUprobeCandidate(t *testing.T) {
	require.False(t, hasViableUprobeCandidate(
		[]map[string][]*ebpfcommon.ProbeDesc{
			{
				"skipped": {{Skip: true, Start: &cebpf.Program{}, StartOffset: 0x10}},
				"empty":   {{StartOffset: 0x20}},
				"no_ret":  {{End: &cebpf.Program{}, StartOffset: 0x30}},
				"errored": {{Start: &cebpf.Program{}, StartOffset: 0x40}},
			},
		},
		[]error{errors.New("gather failed")},
	))
	require.False(t, hasViableUprobeCandidate(
		[]map[string][]*ebpfcommon.ProbeDesc{
			{
				"skipped": {{Skip: true, Start: &cebpf.Program{}, StartOffset: 0x10}},
				"no_ret":  {{End: &cebpf.Program{}, StartOffset: 0x30}},
			},
		},
		[]error{nil},
	))
	require.True(t, hasViableUprobeCandidate(
		[]map[string][]*ebpfcommon.ProbeDesc{
			{
				"valid": {{Start: &cebpf.Program{}, StartOffset: 0x10}},
			},
		},
		[]error{nil},
	))
}

func TestFirstGoProbeOffsetExcludesFailedPrimaryOffset(t *testing.T) {
	offsets := &goexec.Offsets{
		Funcs: map[string][]goexec.FuncOffsets{
			goUprobeTargetProbeSymbol: {{Start: 0x1000}},
			"a.first":                 {{Start: 0x2000}},
			"b.second":                {{Start: 0x3000}},
		},
	}

	got, ok := firstGoProbeOffsetExcluding(offsets, 0)
	require.True(t, ok)
	require.Equal(t, uint64(0x1000), got)

	got, ok = firstGoProbeOffsetExcluding(offsets, 0x1000)
	require.True(t, ok)
	require.Equal(t, uint64(0x2000), got, "must skip failed primary offset and choose distinct secondary offset")

	got, ok = firstGoProbeOffsetExcluding(&goexec.Offsets{
		Funcs: map[string][]goexec.FuncOffsets{
			goUprobeTargetProbeSymbol: {{Start: 0x1000}},
		},
	}, 0x1000)
	require.False(t, ok)
	require.Zero(t, got)
}

type orderedShutdownStubTracer struct {
	stubTracer
	tracerStarted     chan struct{}
	cancelObserved    chan struct{}
	attachEntered     chan struct{}
	attachRelease     chan struct{}
	unlinkEntered     chan struct{}
	unlinkRelease     chan struct{}
	attachFinished    atomic.Bool
	unlinkFinished    atomic.Bool
	resourcesClosed   atomic.Bool
	closedBeforeDrain atomic.Bool
	blockOnProcess    bool
	slowUnlink        bool
}

func (t *orderedShutdownStubTracer) Run(ctx context.Context, _ *ebpfcommon.EBPFEventContext, _ *msg.Queue[[]request.Span]) {
	close(t.tracerStarted)
	<-ctx.Done()
	close(t.cancelObserved)
	shutdown.WaitResourceCloseBarrier(ctx)
	if !t.slowUnlink && !t.attachFinished.Load() {
		t.closedBeforeDrain.Store(true)
	}
	if t.slowUnlink && !t.unlinkFinished.Load() {
		t.closedBeforeDrain.Store(true)
	}
	t.resourcesClosed.Store(true)
}

func (t *orderedShutdownStubTracer) RegisterOffsets(*exec.FileInfo, *goexec.Offsets) {
	if t.blockOnProcess || t.slowUnlink {
		return
	}
	close(t.attachEntered)
	<-t.attachRelease
	t.attachFinished.Store(true)
}

func (t *orderedShutdownStubTracer) ProcessBinary(*exec.FileInfo) {
	if !t.blockOnProcess {
		return
	}
	close(t.attachEntered)
	<-t.attachRelease
	t.attachFinished.Store(true)
}

func (t *orderedShutdownStubTracer) UnlinkInstrumentedLib(uint64) {
	if !t.slowUnlink {
		return
	}
	close(t.unlinkEntered)
	<-t.unlinkRelease
	t.unlinkFinished.Store(true)
}

func TestProcessTracerRunSeparatesDrainFromResourceCloseBarrier(t *testing.T) {
	const waitTimeout = 5 * time.Second

	exePath, err := os.Executable()
	require.NoError(t, err)

	for _, tc := range []struct {
		name           string
		blockOnProcess bool
	}{
		{name: "NewExecutableFile", blockOnProcess: false},
		{name: "NewExecutableInstance", blockOnProcess: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tracer := &orderedShutdownStubTracer{
				tracerStarted:  make(chan struct{}),
				cancelObserved: make(chan struct{}),
				attachEntered:  make(chan struct{}),
				attachRelease:  make(chan struct{}),
				blockOnProcess: tc.blockOnProcess,
			}
			pt := NewProcessTracer(Generic, []Tracer{tracer}, &obi.Config{ShutdownTimeout: time.Second}, imetrics.NoopReporter{})

			key := ExecutableKey{Dev: 77, Ino: 88}
			ie := &Instrumentable{
				FileInfo: exec.New(exec.Init{
					Pid:            app.PID(os.Getpid()),
					CmdExePath:     exePath,
					ProExeLinkPath: exePath,
					Dev:            key.Dev,
					Ino:            key.Ino,
				}),
			}
			if tc.blockOnProcess {
				pt.Instrumentables[key] = &instrumenter{key: key, modules: map[uint64]struct{}{}}
			}

			ctx, cancel := context.WithCancel(t.Context())
			runDone := make(chan struct{})
			go func() {
				defer close(runDone)
				pt.Run(ctx, ebpfcommon.NewEBPFEventContext(), msg.NewQueue[[]request.Span]())
			}()

			select {
			case <-tracer.tracerStarted:
			case <-time.After(waitTimeout):
				t.Fatal("timed out waiting for child tracer to start")
			}

			attachDone := make(chan error, 1)
			go func() {
				if tc.blockOnProcess {
					attachDone <- pt.NewExecutableInstance(ie)
					return
				}
				f, openErr := os.Open(exePath)
				if openErr != nil {
					attachDone <- openErr
					return
				}
				defer f.Close()
				attachDone <- pt.NewExecutableFile(f, ie)
			}()

			select {
			case <-tracer.attachEntered:
			case <-time.After(waitTimeout):
				t.Fatal("timed out waiting for executable attachment to start")
			}

			cancel()

			// Reader cancellation MUST arrive immediately so ring-buffer draining starts on time.
			select {
			case <-tracer.cancelObserved:
			case <-time.After(waitTimeout):
				t.Fatal("child tracer ctx.Done() must fire immediately upon parent cancellation")
			}

			// Resource destruction MUST wait behind the barrier while attachment holds instrumentablesMu.
			require.Never(t, func() bool {
				return tracer.resourcesClosed.Load()
			}, 40*time.Millisecond, 5*time.Millisecond,
				"BPF resource close must wait while executable attachment is in flight")

			close(tracer.attachRelease)

			select {
			case attachErr := <-attachDone:
				require.NoError(t, attachErr)
			case <-time.After(waitTimeout):
				t.Fatal("timed out waiting for executable attachment to complete")
			}
			select {
			case <-runDone:
			case <-time.After(waitTimeout):
				t.Fatal("timed out waiting for ProcessTracer.Run to finish")
			}

			require.True(t, tracer.resourcesClosed.Load())
			require.False(t, tracer.closedBeforeDrain.Load(),
				"BPF objects must only close after closeInstrumenters drains attachment")
		})
	}

	t.Run("slow UnlinkInstrumentedLib does not delay reader cancellation", func(t *testing.T) {
		tracer := &orderedShutdownStubTracer{
			tracerStarted:  make(chan struct{}),
			cancelObserved: make(chan struct{}),
			unlinkEntered:  make(chan struct{}),
			unlinkRelease:  make(chan struct{}),
			slowUnlink:     true,
		}
		pt := NewProcessTracer(Generic, []Tracer{tracer}, &obi.Config{ShutdownTimeout: time.Second}, imetrics.NoopReporter{})
		pt.Instrumentables[ExecutableKey{Dev: 1, Ino: 2}] = &instrumenter{
			key:     ExecutableKey{Dev: 1, Ino: 2},
			modules: map[uint64]struct{}{99: {}},
		}

		ctx, cancel := context.WithCancel(t.Context())
		runDone := make(chan struct{})
		go func() {
			defer close(runDone)
			pt.Run(ctx, ebpfcommon.NewEBPFEventContext(), msg.NewQueue[[]request.Span]())
		}()

		select {
		case <-tracer.tracerStarted:
		case <-time.After(waitTimeout):
			t.Fatal("timed out waiting for child tracer to start")
		}

		cancel()

		// Both reader cancellation and slow unlink must run concurrently; reader cancellation
		// must NOT wait for UnlinkInstrumentedLib to complete.
		select {
		case <-tracer.cancelObserved:
		case <-time.After(waitTimeout):
			t.Fatal("reader cancellation was blocked by slow UnlinkInstrumentedLib")
		}
		select {
		case <-tracer.unlinkEntered:
		case <-time.After(waitTimeout):
			t.Fatal("timed out waiting for UnlinkInstrumentedLib to start")
		}
		require.Never(t, func() bool {
			return tracer.resourcesClosed.Load()
		}, 40*time.Millisecond, 5*time.Millisecond,
			"BPF resource close must still wait for slow UnlinkInstrumentedLib")

		close(tracer.unlinkRelease)
		select {
		case <-runDone:
		case <-time.After(waitTimeout):
			t.Fatal("timed out waiting for ProcessTracer.Run to finish")
		}
		require.True(t, tracer.resourcesClosed.Load())
		require.False(t, tracer.closedBeforeDrain.Load())
	})
}
