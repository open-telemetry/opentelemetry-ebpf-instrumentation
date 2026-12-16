// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64) && privileged_tests

package ebpf_test

import (
	"bufio"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	osexec "os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/config"
	ebpftracer "go.opentelemetry.io/obi/pkg/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/gotracer"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/kprobe"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
	"go.opentelemetry.io/obi/pkg/internal/goexec"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/internal/shutdown"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

const (
	lifecycleProbeSymbol    = "main.triggerLifecycleProbe"
	lifecycleAltProbeSymbol = "main.altLifecycleFunc"
	lifecycleSyncTimeout    = 5 * time.Second
)

func TestProcessTracerOverlaySharedGoLifecycle(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and BPF privileges; run in an isolated privileged container")
	}
	require.NoError(t, rlimit.RemoveMemlock())

	uprobe.ConfigureMulti(false)
	t.Cleanup(func() { uprobe.ConfigureMulti(false) })

	targetBin := buildLifecycleProbeBinary(t)
	probeOffset := lifecycleSymbolOffset(t, targetBin, lifecycleProbeSymbol)
	altOffset := lifecycleSymbolOffset(t, targetBin, lifecycleAltProbeSymbol)

	goSpec, err := gotracer.LoadBpf()
	require.NoError(t, err)
	reqMap, capProg, kpCloser := loadIdentityKprobe(
		t,
		goSpec,
		gotracer.BpfMapGoExecutableIdentityRequests,
		gotracer.BpfProgObiCaptureGoExecutableIdentity,
	)
	t.Cleanup(func() { _ = kpCloser.Close() })

	countProg, hits := loadLifecycleCountingUprobe(t, true)
	symbols := ebpfcommon.NewGoSymbolRegistry()
	t.Cleanup(func() { _ = symbols.Close() })

	fakeGo := &overlayGoTracer{
		t:         t,
		program:   countProg,
		requests:  reqMap,
		capProg:   capProg,
		goSymbols: symbols,
	}

	mounts := setupLifecycleOverlayPair(t, targetBin)
	procA := startLifecycleProc(t, filepath.Join(mounts.mergedA, "bin", "target"), nil)
	procB := startLifecycleProc(t, filepath.Join(mounts.mergedB, "bin", "target"), nil)

	infoA := makeFileInfo(t, procA.pid(), filepath.Join(mounts.mergedA, "bin", "target"))
	infoB := makeFileInfo(t, procB.pid(), filepath.Join(mounts.mergedB, "bin", "target"))

	offsets := &goexec.Offsets{
		Funcs: map[string][]goexec.FuncOffsets{
			"runtime.newproc1":      {{Start: altOffset}},
			lifecycleProbeSymbol:    {{Start: probeOffset}},
			lifecycleAltProbeSymbol: {{Start: altOffset}}, // intentionally no Returns
		},
	}
	fakeGo.optionalNoRetSymbol = lifecycleAltProbeSymbol
	instA := ebpftracer.Instrumentable{FileInfo: infoA, Offsets: offsets}
	instB := ebpftracer.Instrumentable{FileInfo: infoB, Offsets: offsets}

	pt := ebpftracer.NewProcessTracer(ebpftracer.Go, []ebpftracer.Tracer{fakeGo}, &obi.Config{}, imetrics.NoopReporter{})
	t.Cleanup(func() { _ = pt.Close() })

	exeA, err := infoA.OpenExecutable()
	require.NoError(t, err)
	require.True(t, procs.IsOverlayFile(exeA))
	require.NoError(t, pt.NewExecutableFile(exeA, &instA))
	require.NoError(t, exeA.Close())

	require.Equal(t, 1, fakeGo.resolvedCount, "gotracer ResolveUprobeTarget must succeed in current PID namespace")

	exeB, err := infoB.OpenExecutable()
	require.NoError(t, err)
	require.True(t, procs.IsOverlayFile(exeB))
	require.NoError(t, pt.NewExecutableFile(exeB, &instB))
	require.NoError(t, exeB.Close())

	keyA := ebpftracer.ExecutableKey{Dev: infoA.Dev(), Ino: infoA.Ino()}
	keyB := ebpftracer.ExecutableKey{Dev: infoB.Dev(), Ino: infoB.Ino()}
	require.NotEqual(t, keyA, keyB)
	require.Same(t, pt.Instrumentables[keyA], pt.Instrumentables[keyB],
		"containers sharing a lowerdir Go binary must share one instrumenter")

	procA.exitWithoutTrigger(t)
	pt.UnlinkExecutable(infoA, instA.ExecutableGeneration)

	// Non-lazy unmount of A must succeed immediately while B holds the shared uprobe open.
	requireLifecycleUnmountSucceeds(t, mounts.mergedA)
	mounts.mergedAUnmounted = true

	procB.triggerAndWait(t)
	var count uint64
	require.NoError(t, hits.Lookup(uint32(0), &count))
	require.Equal(t, uint64(1), count)

	pt.UnlinkExecutable(infoB, instB.ExecutableGeneration)
}

func TestProcessTracerOverlaySecondaryGoResolutionSkipsFailedPrimary(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and BPF privileges; run in an isolated privileged container")
	}
	require.NoError(t, rlimit.RemoveMemlock())

	uprobe.ConfigureMulti(false)
	t.Cleanup(func() { uprobe.ConfigureMulti(false) })

	targetBin := buildLifecycleProbeBinary(t)
	probeOffset := lifecycleSymbolOffset(t, targetBin, lifecycleProbeSymbol)
	altOffset := lifecycleSymbolOffset(t, targetBin, lifecycleAltProbeSymbol)
	require.NotEqual(t, probeOffset, altOffset)

	goSpec, err := gotracer.LoadBpf()
	require.NoError(t, err)
	reqMap, capProg, kpCloser := loadIdentityKprobe(
		t,
		goSpec,
		gotracer.BpfMapGoExecutableIdentityRequests,
		gotracer.BpfProgObiCaptureGoExecutableIdentity,
	)
	t.Cleanup(func() { _ = kpCloser.Close() })

	countProg, hits := loadLifecycleCountingUprobe(t, true)
	symbols := ebpfcommon.NewGoSymbolRegistry()
	t.Cleanup(func() { _ = symbols.Close() })

	fakeGo := &overlayGoTracer{
		t:          t,
		program:    countProg,
		requests:   reqMap,
		capProg:    capProg,
		goSymbols:  symbols,
		failOffset: altOffset, // primary runtime.newproc1 offset fails deterministically
	}

	mounts := setupLifecycleOverlayPair(t, targetBin)
	procA := startLifecycleProc(t, filepath.Join(mounts.mergedA, "bin", "target"), nil)
	procB := startLifecycleProc(t, filepath.Join(mounts.mergedB, "bin", "target"), nil)

	infoA := makeFileInfo(t, procA.pid(), filepath.Join(mounts.mergedA, "bin", "target"))
	infoB := makeFileInfo(t, procB.pid(), filepath.Join(mounts.mergedB, "bin", "target"))

	offsets := &goexec.Offsets{
		Funcs: map[string][]goexec.FuncOffsets{
			"runtime.newproc1":   {{Start: altOffset}},
			lifecycleProbeSymbol: {{Start: probeOffset}},
		},
	}
	instA := ebpftracer.Instrumentable{FileInfo: infoA, Offsets: offsets}
	instB := ebpftracer.Instrumentable{FileInfo: infoB, Offsets: offsets}

	pt := ebpftracer.NewProcessTracer(ebpftracer.Go, []ebpftracer.Tracer{fakeGo}, &obi.Config{}, imetrics.NoopReporter{})
	t.Cleanup(func() { _ = pt.Close() })

	exeA, err := infoA.OpenExecutable()
	require.NoError(t, err)
	require.NoError(t, pt.NewExecutableFile(exeA, &instA))
	require.NoError(t, exeA.Close())

	exeB, err := infoB.OpenExecutable()
	require.NoError(t, err)
	require.NoError(t, pt.NewExecutableFile(exeB, &instB))
	require.NoError(t, exeB.Close())

	// Primary offset must be attempted once per container and excluded from the secondary lookup;
	// the promoted secondary uprobeKey must cause B to reuse A's instrumenter without double-attaching.
	require.Equal(t, []uint64{altOffset, probeOffset, altOffset, probeOffset}, fakeGo.attemptedOffsets)
	require.Equal(t, 2, fakeGo.resolvedCount)

	keyA := ebpftracer.ExecutableKey{Dev: infoA.Dev(), Ino: infoA.Ino()}
	keyB := ebpftracer.ExecutableKey{Dev: infoB.Dev(), Ino: infoB.Ino()}
	require.NotEqual(t, keyA, keyB)
	require.Same(t, pt.Instrumentables[keyA], pt.Instrumentables[keyB],
		"secondary Go identity must promote to uprobeKey and share one instrumenter across containers")

	procA.exitWithoutTrigger(t)
	pt.UnlinkExecutable(infoA, instA.ExecutableGeneration)

	// Non-lazy unmount of A must succeed immediately while B holds the shared uprobe open.
	requireLifecycleUnmountSucceeds(t, mounts.mergedA)
	mounts.mergedAUnmounted = true

	// Triggering B must produce exactly 1 hit (not 2 from unshared duplicate attachments).
	procB.triggerAndWait(t)
	var count uint64
	require.NoError(t, hits.Lookup(uint32(0), &count))
	require.Equal(t, uint64(1), count)

	pt.UnlinkExecutable(infoB, instB.ExecutableGeneration)
}

func TestGoSymbolRegistryOverlayDoesNotPinMount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and BPF privileges; run in an isolated privileged container")
	}
	require.NoError(t, rlimit.RemoveMemlock())

	targetBin := buildLifecycleProbeBinary(t)
	altOffset := lifecycleSymbolOffset(t, targetBin, lifecycleAltProbeSymbol)

	goSpec, err := gotracer.LoadBpf()
	require.NoError(t, err)
	reqMap, capProg, kpCloser := loadIdentityKprobe(
		t,
		goSpec,
		gotracer.BpfMapGoExecutableIdentityRequests,
		gotracer.BpfProgObiCaptureGoExecutableIdentity,
	)
	t.Cleanup(func() { _ = kpCloser.Close() })

	mounts := setupLifecycleOverlayPair(t, targetBin)
	procA := startLifecycleProc(t, filepath.Join(mounts.mergedA, "bin", "target"), nil)
	infoA := makeFileInfo(t, procA.pid(), filepath.Join(mounts.mergedA, "bin", "target"))

	exeA, err := infoA.OpenExecutable()
	require.NoError(t, err)
	origExe, origPath, err := uprobe.OpenExecutableFile(exeA)
	require.NoError(t, err)
	dev, ino, err := resolveGoTargetIdentity(reqMap, capProg, origExe, origPath, altOffset)
	require.NoError(t, err)
	require.NoError(t, exeA.Close())

	symbols := ebpfcommon.NewGoSymbolRegistry()
	t.Cleanup(func() { _ = symbols.Close() })

	release := procs.ProvideBackingIdentity(infoA.Pid(), infoA.Dev(), infoA.Ino(), procs.FileIdentityFromKernel(dev, ino))
	require.NoError(t, symbols.AddExecutable(infoA))
	release()

	procA.exitWithoutTrigger(t)

	// Unmount A WHILE GoSymbolRegistry still retains infoA's open executable FD.
	// Without backing-file substitution in AddExecutable, this fails with EBUSY.
	requireLifecycleUnmountSucceeds(t, mounts.mergedA)
	mounts.mergedAUnmounted = true

	symbols.RemoveExecutable(infoA.Dev(), infoA.Ino())
}

func TestProcessTracerOverlaySharedUprobesAndFallback(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and BPF privileges; run in an isolated privileged container")
	}
	require.NoError(t, rlimit.RemoveMemlock())

	uprobe.ConfigureMulti(false)
	t.Cleanup(func() { uprobe.ConfigureMulti(false) })

	targetBin := buildLifecycleProbeBinary(t)

	genericSpec, err := generictracer.LoadBpf()
	require.NoError(t, err)
	reqMap, capProg, kpCloser := loadIdentityKprobe(
		t,
		genericSpec,
		generictracer.BpfMapGenericExecutableIdentityRequests,
		generictracer.BpfProgObiCaptureGenericExecutableIdentity,
	)
	t.Cleanup(func() { _ = kpCloser.Close() })

	t.Run("shared mapped shared library via map_files with optional noreturn End probe unmounts A cleanly", func(t *testing.T) {
		if _, err := osexec.LookPath("gcc"); err != nil {
			t.Skip("gcc unavailable to build shared library fixture")
		}

		loaderBin, libSo := buildSharedLibFixture(t, "")
		mounts := setupLifecycleOverlayPairWithLib(t, loaderBin, libSo)

		countProg, hits := loadLifecycleCountingUprobe(t, true)
		fakeGeneric := &overlayGenericTracer{
			lib:              "libovlprobe.so",
			symbol:           "trigger_shared_probe",
			noRetEndSymbol:   "trigger_noreturn_probe",
			program:          countProg,
			requests:         reqMap,
			capProg:          capProg,
			instrumentedLibs: make(ebpfcommon.InstrumentedLibsT),
		}

		envA := []string{"LD_LIBRARY_PATH=" + filepath.Join(mounts.mergedA, "lib")}
		envB := []string{"LD_LIBRARY_PATH=" + filepath.Join(mounts.mergedB, "lib")}
		procA := startLifecycleProc(t, filepath.Join(mounts.mergedA, "bin", "target"), envA)
		procB := startLifecycleProc(t, filepath.Join(mounts.mergedB, "bin", "target"), envB)

		infoA := makeFileInfo(t, procA.pid(), filepath.Join(mounts.mergedA, "bin", "target"))
		infoB := makeFileInfo(t, procB.pid(), filepath.Join(mounts.mergedB, "bin", "target"))
		instA := ebpftracer.Instrumentable{FileInfo: infoA}
		instB := ebpftracer.Instrumentable{FileInfo: infoB}

		pt := ebpftracer.NewProcessTracer(ebpftracer.Generic, []ebpftracer.Tracer{fakeGeneric}, &obi.Config{}, imetrics.NoopReporter{})
		t.Cleanup(func() { _ = pt.Close() })

		exeA, err := infoA.OpenExecutable()
		require.NoError(t, err)
		require.NoError(t, pt.NewExecutableFile(exeA, &instA))
		require.NoError(t, exeA.Close())
		require.Equal(t, 1, fakeGeneric.resolvedCount, "mapped shared library must resolve via kernel identity once")

		exeB, err := infoB.OpenExecutable()
		require.NoError(t, err)
		require.NoError(t, pt.NewExecutableFile(exeB, &instB))
		require.NoError(t, exeB.Close())
		require.Equal(t, 1, fakeGeneric.resolvedCount, "already-instrumented shared library must reuse without re-resolving")

		procA.exitWithoutTrigger(t)
		pt.UnlinkExecutable(infoA, instA.ExecutableGeneration)

		// Mount A must unmount immediately even while shared library refcount is still 1 (for B),
		// and the optional noreturn End probe must not trigger fallback repinning.
		requireLifecycleUnmountSucceeds(t, mounts.mergedA)
		mounts.mergedAUnmounted = true

		procB.triggerAndWait(t)
		var count uint64
		require.NoError(t, hits.Lookup(uint32(0), &count))
		require.Equal(t, uint64(1), count)

		pt.UnlinkExecutable(infoB, instB.ExecutableGeneration)
	})

	t.Run("skipped module with no matching symbols installs zero temporary identity probes", func(t *testing.T) {
		if _, err := osexec.LookPath("gcc"); err != nil {
			t.Skip("gcc unavailable to build shared library fixture")
		}

		loaderBin, libSo := buildSharedLibFixture(t, "")
		mounts := setupLifecycleOverlayPairWithLib(t, loaderBin, libSo)

		countProg, _ := loadLifecycleCountingUprobe(t, true)
		fakeGeneric := &overlayGenericTracer{
			lib:              "libovlprobe.so",
			symbol:           "nonexistent_symbol_xyz",
			program:          countProg,
			requests:         reqMap,
			capProg:          capProg,
			instrumentedLibs: make(ebpfcommon.InstrumentedLibsT),
		}

		envA := []string{"LD_LIBRARY_PATH=" + filepath.Join(mounts.mergedA, "lib")}
		procA := startLifecycleProc(t, filepath.Join(mounts.mergedA, "bin", "target"), envA)
		infoA := makeFileInfo(t, procA.pid(), filepath.Join(mounts.mergedA, "bin", "target"))
		instA := ebpftracer.Instrumentable{FileInfo: infoA}

		pt := ebpftracer.NewProcessTracer(ebpftracer.Generic, []ebpftracer.Tracer{fakeGeneric}, &obi.Config{}, imetrics.NoopReporter{})
		t.Cleanup(func() { _ = pt.Close() })

		exeA, err := infoA.OpenExecutable()
		require.NoError(t, err)
		require.NoError(t, pt.NewExecutableFile(exeA, &instA))
		require.NoError(t, exeA.Close())

		require.Zero(t, fakeGeneric.resolveAttempts, "modules with no viable probes must not install temporary identity probes")
		pt.UnlinkExecutable(infoA, instA.ExecutableGeneration)
	})

	t.Run("failed optional attachment does not poison shared library cache", func(t *testing.T) {
		if _, err := osexec.LookPath("gcc"); err != nil {
			t.Skip("gcc unavailable to build shared library fixture")
		}

		loaderBin, libSo := buildSharedLibFixture(t, "")
		mounts := setupLifecycleOverlayPairWithLib(t, loaderBin, libSo)

		closedProg, _ := loadLifecycleCountingUprobe(t, true)
		require.NoError(t, closedProg.Close())

		validProg, hits := loadLifecycleCountingUprobe(t, true)
		fakeGeneric := &overlayGenericTracer{
			lib:              "libovlprobe.so",
			symbol:           "trigger_shared_probe",
			program:          closedProg,
			requests:         reqMap,
			capProg:          capProg,
			instrumentedLibs: make(ebpfcommon.InstrumentedLibsT),
		}

		envA := []string{"LD_LIBRARY_PATH=" + filepath.Join(mounts.mergedA, "lib")}
		envB := []string{"LD_LIBRARY_PATH=" + filepath.Join(mounts.mergedB, "lib")}
		procA := startLifecycleProc(t, filepath.Join(mounts.mergedA, "bin", "target"), envA)
		procB := startLifecycleProc(t, filepath.Join(mounts.mergedB, "bin", "target"), envB)

		infoA := makeFileInfo(t, procA.pid(), filepath.Join(mounts.mergedA, "bin", "target"))
		infoB := makeFileInfo(t, procB.pid(), filepath.Join(mounts.mergedB, "bin", "target"))
		instA := ebpftracer.Instrumentable{FileInfo: infoA}
		instB := ebpftracer.Instrumentable{FileInfo: infoB}

		pt := ebpftracer.NewProcessTracer(ebpftracer.Generic, []ebpftracer.Tracer{fakeGeneric}, &obi.Config{}, imetrics.NoopReporter{})
		t.Cleanup(func() { _ = pt.Close() })

		// Process A fails optional attachment with the closed program; it must NOT poison InstrumentedLibsT.
		exeA, err := infoA.OpenExecutable()
		require.NoError(t, err)
		require.NoError(t, pt.NewExecutableFile(exeA, &instA))
		require.NoError(t, exeA.Close())
		require.Empty(t, fakeGeneric.instrumentedLibs, "failed optional attachment producing zero links must not cache an empty module")

		// Process B arrives with a valid program and must attach cleanly and fire.
		fakeGeneric.program = validProg
		exeB, err := infoB.OpenExecutable()
		require.NoError(t, err)
		require.NoError(t, pt.NewExecutableFile(exeB, &instB))
		require.NoError(t, exeB.Close())
		require.Len(t, fakeGeneric.instrumentedLibs, 1)

		procA.exitWithoutTrigger(t)
		pt.UnlinkExecutable(infoA, instA.ExecutableGeneration)
		requireLifecycleUnmountSucceeds(t, mounts.mergedA)
		mounts.mergedAUnmounted = true

		procB.triggerAndWait(t)
		var count uint64
		require.NoError(t, hits.Lookup(uint32(0), &count))
		require.Equal(t, uint64(1), count)

		pt.UnlinkExecutable(infoB, instB.ExecutableGeneration)
	})

	t.Run("modified copy-up of mapped shared library resolves upper backing file matching analyzed offsets", func(t *testing.T) {
		if _, err := osexec.LookPath("gcc"); err != nil {
			t.Skip("gcc unavailable to build shared library fixture")
		}

		loaderBin, libV1 := buildSharedLibFixture(t, "")
		_, libV2 := buildSharedLibFixture(t, "padding")
		offsetV1 := lifecycleSymbolOffset(t, libV1, "trigger_shared_probe")
		offsetV2 := lifecycleSymbolOffset(t, libV2, "trigger_shared_probe")
		require.NotEqual(t, offsetV1, offsetV2, "v1 and v2 shared libraries must have distinct symbol offsets")

		mounts := setupLifecycleOverlayPairWithLib(t, loaderBin, libV1)
		envA := []string{"LD_LIBRARY_PATH=" + filepath.Join(mounts.mergedA, "lib")}

		// Process A maps lowerdir libovlprobe.so (v1) BEFORE copy-up occurs.
		procA := startLifecycleProc(t, filepath.Join(mounts.mergedA, "bin", "target"), envA)
		infoA := makeFileInfo(t, procA.pid(), filepath.Join(mounts.mergedA, "bin", "target"))

		// Trigger real in-place OverlayFS copy-up while procA still holds lowerdir v1 mapped.
		v2Bytes, err := os.ReadFile(libV2)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(mounts.mergedA, "lib", "libovlprobe.so"), v2Bytes, 0o755))

		var lowerSt, upperSt unix.Stat_t
		require.NoError(t, unix.Stat(filepath.Join(mounts.lower, "lib", "libovlprobe.so"), &lowerSt))
		require.NoError(t, unix.Stat(filepath.Join(mounts.upperA, "lib", "libovlprobe.so"), &upperSt))
		lowerID := procs.FileIdentity{Dev: lowerSt.Dev, Ino: lowerSt.Ino}
		upperID := procs.FileIdentity{Dev: upperSt.Dev, Ino: upperSt.Ino}
		require.NotEqual(t, lowerID, upperID)

		countProg, hits := loadLifecycleCountingUprobe(t, true)
		fakeGeneric := &overlayGenericTracer{
			lib:              "libovlprobe.so",
			symbol:           "trigger_shared_probe",
			program:          countProg,
			requests:         reqMap,
			capProg:          capProg,
			instrumentedLibs: make(ebpfcommon.InstrumentedLibsT),
		}
		pt := ebpftracer.NewProcessTracer(ebpftracer.Generic, []ebpftracer.Tracer{fakeGeneric}, &obi.Config{}, imetrics.NoopReporter{})
		t.Cleanup(func() { _ = pt.Close() })

		exeA, err := infoA.OpenExecutable()
		require.NoError(t, err)
		instA := ebpftracer.Instrumentable{FileInfo: infoA}
		require.NoError(t, pt.NewExecutableFile(exeA, &instA))
		require.NoError(t, exeA.Close())

		// map_files analyzes copied-up v2 offsets, so kernel identity MUST resolve to upperID (never lowerID).
		require.Equal(t, 1, fakeGeneric.resolvedCount)
		require.Equal(t, upperID, fakeGeneric.lastResolved)
		require.NotEqual(t, lowerID, fakeGeneric.lastResolved)

		// Process A continues executing its old lowerdir v1 mapping: 0 hits confirms v2 offsets
		// were NOT mis-attached onto lowerdir v1.
		procA.triggerAndWait(t)
		var count uint64
		require.NoError(t, hits.Lookup(uint32(0), &count))
		require.Zero(t, count, "v2 offsets must not attach to stale lowerdir v1 mapping")

		// A new process loading copied-up v2 from mergedA triggers the attached upperdir uprobe.
		procV2 := startLifecycleProc(t, filepath.Join(mounts.mergedA, "bin", "target"), envA)
		procV2.triggerAndWait(t)
		require.NoError(t, hits.Lookup(uint32(0), &count))
		require.Equal(t, uint64(1), count, "copied-up v2 process must hit the upper backing uprobe")

		// Non-lazy unmount of mergedA must succeed while the upperdir uprobe is still attached.
		requireLifecycleUnmountSucceeds(t, mounts.mergedA)
		mounts.mergedAUnmounted = true

		pt.UnlinkExecutable(infoA, instA.ExecutableGeneration)
	})

	t.Run("forced resolver failure falls back to original fd and still instruments", func(t *testing.T) {
		countProg, hits := loadLifecycleCountingUprobe(t, true)
		fakeGeneric := &overlayGenericTracer{
			lib:              "",
			symbol:           lifecycleProbeSymbol,
			program:          countProg,
			failResolve:      true,
			instrumentedLibs: make(ebpfcommon.InstrumentedLibsT),
		}

		mounts := setupLifecycleOverlayPair(t, targetBin)
		procA := startLifecycleProc(t, filepath.Join(mounts.mergedA, "bin", "target"), nil)
		infoA := makeFileInfo(t, procA.pid(), filepath.Join(mounts.mergedA, "bin", "target"))
		instA := ebpftracer.Instrumentable{FileInfo: infoA}

		pt := ebpftracer.NewProcessTracer(ebpftracer.Generic, []ebpftracer.Tracer{fakeGeneric}, &obi.Config{}, imetrics.NoopReporter{})
		t.Cleanup(func() { _ = pt.Close() })

		exeA, err := infoA.OpenExecutable()
		require.NoError(t, err)
		require.NoError(t, pt.NewExecutableFile(exeA, &instA))
		require.NoError(t, exeA.Close())
		require.Positive(t, fakeGeneric.resolveAttempts, "resolver must be invoked before falling back")

		procA.triggerAndWait(t)
		var count uint64
		require.NoError(t, hits.Lookup(uint32(0), &count))
		require.Equal(t, uint64(1), count)

		// Original-FD fallback must pin mergedA with EBUSY until UnlinkExecutable closes the uprobe.
		require.ErrorIs(t, unix.Unmount(mounts.mergedA, 0), unix.EBUSY,
			"forced resolver failure must fall back to original overlay fd (pinning mount until unlink)")

		pt.UnlinkExecutable(infoA, instA.ExecutableGeneration)
		requireLifecycleUnmountSucceeds(t, mounts.mergedA)
		mounts.mergedAUnmounted = true
	})

	t.Run("USDT optional unsupported arg does not roll back backing attachment or repin mount", func(t *testing.T) {
		if _, err := osexec.LookPath("gcc"); err != nil {
			t.Skip("gcc unavailable to build USDT shared library fixture")
		}

		loaderBin, libSo := buildUSDTSharedLibFixture(t)
		mounts := setupLifecycleOverlayPairWithLib(t, loaderBin, libSo)

		specsMapSpec := genericSpec.Maps[generictracer.BpfMapObiUsdtSpecs].Copy()
		specsMapSpec.Pinning = cebpf.PinNone
		specsMapSpec.Flags &^= unix.BPF_F_NO_PREALLOC
		specsMapSpec.MaxEntries = 16
		specsMap, err := cebpf.NewMap(specsMapSpec)
		require.NoError(t, err)
		t.Cleanup(func() { _ = specsMap.Close() })

		ipMapSpec := genericSpec.Maps[generictracer.BpfMapObiUsdtIpToSpecId].Copy()
		ipMapSpec.Pinning = cebpf.PinNone
		ipMapSpec.Flags &^= unix.BPF_F_NO_PREALLOC
		ipMapSpec.MaxEntries = 16
		ipMap, err := cebpf.NewMap(ipMapSpec)
		require.NoError(t, err)
		t.Cleanup(func() { _ = ipMap.Close() })

		specMgr := &ebpfcommon.USDTSpecManager{}
		countProg, hits := loadLifecycleCountingUprobe(t, true)
		fakeGeneric := &overlayGenericTracer{
			requests:         reqMap,
			capProg:          capProg,
			instrumentedLibs: make(ebpfcommon.InstrumentedLibsT),
			usdtProbes: map[string][]*ebpfcommon.USDTProbeDesc{
				"libovlprobe.so": {
					{
						Required:    false,
						Provider:    "ovltest",
						Name:        "valid_probe",
						Program:     countProg,
						SpecsMap:    specsMap,
						IPMap:       ipMap,
						SpecManager: specMgr,
					},
					{
						Required:    false,
						Provider:    "ovltest",
						Name:        "bad_arg_probe",
						Program:     countProg,
						SpecsMap:    specsMap,
						IPMap:       ipMap,
						SpecManager: specMgr,
					},
				},
			},
		}

		envA := []string{"LD_LIBRARY_PATH=" + filepath.Join(mounts.mergedA, "lib")}
		procA := startLifecycleProc(t, filepath.Join(mounts.mergedA, "bin", "target"), envA)
		infoA := makeFileInfo(t, procA.pid(), filepath.Join(mounts.mergedA, "bin", "target"))
		instA := ebpftracer.Instrumentable{FileInfo: infoA}

		pt := ebpftracer.NewProcessTracer(ebpftracer.Generic, []ebpftracer.Tracer{fakeGeneric}, &obi.Config{}, imetrics.NoopReporter{})
		t.Cleanup(func() { _ = pt.Close() })

		exeA, err := infoA.OpenExecutable()
		require.NoError(t, err)
		require.NoError(t, pt.NewExecutableFile(exeA, &instA))
		require.NoError(t, exeA.Close())
		require.Equal(t, 1, fakeGeneric.resolvedCount)

		procA.triggerAndWait(t)
		var count uint64
		require.NoError(t, hits.Lookup(uint32(0), &count))
		require.Equal(t, uint64(1), count, "valid USDT probe must fire even when a sibling optional USDT site fails arg parsing")

		// Non-lazy unmount of mergedA MUST succeed while the USDT probe is still attached
		// (before UnlinkExecutable), proving the optional parsing failure did not repin OverlayFS.
		requireLifecycleUnmountSucceeds(t, mounts.mergedA)
		mounts.mergedAUnmounted = true

		pt.UnlinkExecutable(infoA, instA.ExecutableGeneration)
	})

	t.Run("semaphore conflict rejected at same offset while distinct non-semaphore offset resolves", func(t *testing.T) {
		mounts := setupLifecycleOverlayPair(t, targetBin)
		backingBin := filepath.Join(mounts.lower, "bin", "target")
		probeOffset := lifecycleSymbolOffset(t, backingBin, lifecycleProbeSymbol)
		altOffset := lifecycleSymbolOffset(t, backingBin, lifecycleAltProbeSymbol)
		semaOff := writableFileOffset(t, backingBin)

		f, err := os.Open(backingBin)
		require.NoError(t, err)
		defer f.Close()

		exe, exePath, err := uprobe.OpenExecutableFile(f)
		require.NoError(t, err)

		// Dedicated legacy program (PrepareSpecs=false) so Linux 6.12 never rejects
		// an AttachTraceUprobeMulti program passed to AttachLegacy.
		legacyProg, _ := loadLifecycleCountingUprobe(t, false)
		semaLink, err := uprobe.AttachLegacy(exe, exePath, legacyProg, uprobe.Options{
			Addresses:    []uint64{probeOffset},
			RefCtrOffset: semaOff,
		})
		require.NoError(t, err)
		defer semaLink.Close()

		// Probing the same semaphore-bearing offset with RefCtrOffset=0 must fail cleanly.
		_, _, err = resolveGenericTargetIdentity(reqMap, capProg, exe, exePath, probeOffset)
		require.Error(t, err)

		// Probing a distinct non-semaphore instruction offset succeeds and returns the backing inode.
		dev, ino, err := resolveGenericTargetIdentity(reqMap, capProg, exe, exePath, altOffset)
		require.NoError(t, err)

		var st unix.Stat_t
		require.NoError(t, unix.Stat(backingBin, &st))
		require.Equal(t, procs.FileIdentity{Dev: st.Dev, Ino: st.Ino}, procs.FileIdentityFromKernel(dev, ino))
	})

	t.Run("ProcessTracer.Run drains in-flight native identity resolution before closing shared ringbuf tracer BPF objects", func(t *testing.T) {
		if _, err := osexec.LookPath("gcc"); err != nil {
			t.Skip("gcc unavailable to build shared library fixture")
		}

		loaderBin, libSo := buildSharedLibFixture(t, "")
		mounts := setupLifecycleOverlayPairWithLib(t, loaderBin, libSo)

		// Dedicated BPF objects owned by the child tracer and closed via SharedRingBuffer reuse on cancellation.
		localReqMap, localCapProg, localKpCloser := loadIdentityKprobe(
			t,
			genericSpec,
			generictracer.BpfMapGenericExecutableIdentityRequests,
			generictracer.BpfProgObiCaptureGenericExecutableIdentity,
		)
		localCountProg, _ := loadLifecycleCountingUprobe(t, true)

		rbMap, err := cebpf.NewMap(&cebpf.MapSpec{
			Type:       cebpf.RingBuf,
			MaxEntries: uint32(os.Getpagesize()),
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = rbMap.Close() })

		eventCtx := ebpfcommon.NewEBPFEventContext()
		ownerCtx, cancelOwner := context.WithCancel(t.Context())
		defer cancelOwner()

		ownerQueue := msg.NewQueue[[]request.Span]()
		ownerForwarder := ebpfcommon.SharedRingbufWithDrainContext(
			eventCtx,
			&config.EBPFTracer{BatchLength: 1},
			time.Second,
			rbMap,
			func(context.Context, *ringbuf.Record) (request.Span, bool, error) { return request.Span{}, true, nil },
			nil,
			slog.Default(),
			imetrics.NoopReporter{},
		)
		ownerDone := make(chan struct{})
		go func() {
			defer close(ownerDone)
			ownerForwarder(ownerCtx, nil, ownerQueue)
		}()
		t.Cleanup(func() {
			cancelOwner()
			select {
			case <-ownerDone:
			case <-time.After(lifecycleSyncTimeout):
				t.Error("timed out waiting for ringbuf owner forwarder cleanup")
			}
		})

		inResolve := make(chan struct{})
		releaseResolve := make(chan struct{})
		tracerStarted := make(chan struct{})
		tracerCtxDone := make(chan struct{})
		var resourcesClosedEarly atomic.Bool
		var resolveCompleted atomic.Bool
		var closerCalls atomic.Int32
		fakeGeneric := &overlayGenericTracer{
			lib:              "libovlprobe.so",
			symbol:           "trigger_shared_probe",
			program:          localCountProg,
			requests:         localReqMap,
			capProg:          localCapProg,
			instrumentedLibs: make(ebpfcommon.InstrumentedLibsT),
			onResolveStart: func() {
				close(inResolve)
				<-releaseResolve
			},
			onRecordLib: func() {
				// Runs inside NewExecutableFile under instrumentablesMu before closeInstrumenters can proceed.
				resolveCompleted.Store(true)
			},
			runFunc: func(ctx context.Context, ec *ebpfcommon.EBPFEventContext, out *msg.Queue[[]request.Span]) {
				close(tracerStarted)
				go func() {
					<-ctx.Done()
					close(tracerCtxDone)
				}()
				checkOrderCloser := closeHookFunc(func() error {
					closerCalls.Add(1)
					if !resolveCompleted.Load() {
						resourcesClosedEarly.Store(true)
					}
					return nil
				})
				ebpfcommon.SharedRingbufWithDrainContext(
					ec,
					&config.EBPFTracer{BatchLength: 1},
					time.Second,
					rbMap,
					func(context.Context, *ringbuf.Record) (request.Span, bool, error) { return request.Span{}, true, nil },
					nil,
					slog.Default(),
					imetrics.NoopReporter{},
				)(ctx, []io.Closer{checkOrderCloser, localKpCloser, localReqMap, localCapProg, localCountProg}, out)
			},
		}

		envA := []string{"LD_LIBRARY_PATH=" + filepath.Join(mounts.mergedA, "lib")}
		procA := startLifecycleProc(t, filepath.Join(mounts.mergedA, "bin", "target"), envA)
		infoA := makeFileInfo(t, procA.pid(), filepath.Join(mounts.mergedA, "bin", "target"))
		instA := ebpftracer.Instrumentable{FileInfo: infoA}

		pt := ebpftracer.NewProcessTracer(ebpftracer.Generic, []ebpftracer.Tracer{fakeGeneric}, &obi.Config{ShutdownTimeout: time.Second}, imetrics.NoopReporter{})
		runCtx, cancelRun := context.WithCancel(t.Context())
		runDone := make(chan struct{})
		go func() {
			defer close(runDone)
			pt.Run(runCtx, eventCtx, msg.NewQueue[[]request.Span]())
		}()

		select {
		case <-tracerStarted:
		case <-time.After(lifecycleSyncTimeout):
			t.Fatal("timed out waiting for generic tracer Run to start")
		}

		attachDone := make(chan error, 1)
		go func() {
			exeA, openErr := infoA.OpenExecutable()
			if openErr != nil {
				attachDone <- openErr
				return
			}
			defer exeA.Close()
			attachDone <- pt.NewExecutableFile(exeA, &instA)
		}()

		select {
		case <-inResolve:
		case <-time.After(lifecycleSyncTimeout):
			t.Fatal("timed out waiting for in-flight native identity resolution")
		}

		// Cancel ProcessTracer.Run mid-resolution and wait deterministically for the
		// child tracer's cancellation signal before releasing ResolveTargetIdentity.
		// Without the resource-close barrier, SharedRingbuf AlreadyForwarded would
		// immediately close BPF objects here and fail/race during attachment.
		cancelRun()
		select {
		case <-tracerCtxDone:
		case <-time.After(lifecycleSyncTimeout):
			t.Fatal("timed out waiting for child tracer cancellation")
		}
		close(releaseResolve)

		select {
		case err := <-attachDone:
			require.NoError(t, err)
		case <-time.After(lifecycleSyncTimeout):
			t.Fatal("timed out waiting for NewExecutableFile to finish")
		}
		select {
		case <-runDone:
		case <-time.After(lifecycleSyncTimeout):
			t.Fatal("timed out waiting for ProcessTracer.Run to finish")
		}
		require.Equal(t, 1, fakeGeneric.resolvedCount)
		require.Equal(t, int32(1), closerCalls.Load(), "shared-ringbuf closer must run exactly once")
		require.False(t, resourcesClosedEarly.Load(),
			"BPF resources must not close before in-flight NewExecutableFile completes")
	})

	t.Run("ProcessTracer.Run drains real ringbuf immediately during slow unlink before closing BPF objects", func(t *testing.T) {
		if _, err := osexec.LookPath("gcc"); err != nil {
			t.Skip("gcc unavailable to build shared library fixture")
		}

		loaderBin, libSo := buildSharedLibFixture(t, "")
		mounts := setupLifecycleOverlayPairWithLib(t, loaderBin, libSo)

		rbMap, err := cebpf.NewMap(&cebpf.MapSpec{
			Type:       cebpf.RingBuf,
			MaxEntries: uint32(os.Getpagesize()),
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = rbMap.Close() })

		countProg, _ := loadLifecycleCountingUprobe(t, true)
		unlinkEntered := make(chan struct{})
		releaseUnlink := make(chan struct{})
		tracerStarted := make(chan struct{})
		var unlinkFinished atomic.Bool
		var bpfClosedBeforeUnlink atomic.Bool
		var closerCalls atomic.Int32

		fakeGeneric := &overlayGenericTracer{
			lib:              "libovlprobe.so",
			symbol:           "trigger_shared_probe",
			program:          countProg,
			requests:         reqMap,
			capProg:          capProg,
			instrumentedLibs: make(ebpfcommon.InstrumentedLibsT),
			onUnlinkLib: func() {
				close(unlinkEntered)
				<-releaseUnlink
				unlinkFinished.Store(true)
			},
			runFunc: func(ctx context.Context, ec *ebpfcommon.EBPFEventContext, out *msg.Queue[[]request.Span]) {
				close(tracerStarted)
				orderCloser := closeHookFunc(func() error {
					closerCalls.Add(1)
					if !unlinkFinished.Load() {
						bpfClosedBeforeUnlink.Store(true)
					}
					return nil
				})
				ebpfcommon.SharedRingbufWithDrainContext(
					ec,
					&config.EBPFTracer{BatchLength: 1},
					time.Second,
					rbMap,
					func(context.Context, *ringbuf.Record) (request.Span, bool, error) { return request.Span{}, true, nil },
					nil,
					slog.Default(),
					imetrics.NoopReporter{},
				)(ctx, []io.Closer{orderCloser}, out)
			},
		}

		envA := []string{"LD_LIBRARY_PATH=" + filepath.Join(mounts.mergedA, "lib")}
		procA := startLifecycleProc(t, filepath.Join(mounts.mergedA, "bin", "target"), envA)
		infoA := makeFileInfo(t, procA.pid(), filepath.Join(mounts.mergedA, "bin", "target"))
		instA := ebpftracer.Instrumentable{FileInfo: infoA}

		pt := ebpftracer.NewProcessTracer(ebpftracer.Generic, []ebpftracer.Tracer{fakeGeneric}, &obi.Config{ShutdownTimeout: time.Second}, imetrics.NoopReporter{})
		exeA, err := infoA.OpenExecutable()
		require.NoError(t, err)
		require.NoError(t, pt.NewExecutableFile(exeA, &instA))
		require.NoError(t, exeA.Close())

		drains := shutdown.NewDrains()
		runCtx, cancelRun := context.WithCancel(shutdown.WithDrains(t.Context(), drains))
		runDone := make(chan struct{})
		go func() {
			defer close(runDone)
			pt.Run(runCtx, ebpfcommon.NewEBPFEventContext(), msg.NewQueue[[]request.Span]())
		}()

		select {
		case <-tracerStarted:
		case <-time.After(lifecycleSyncTimeout):
			t.Fatal("timed out waiting for ringbuf tracer to start")
		}
		// Wait until SharedRingbufWithDrainContext registers its reader on drains.
		require.Eventually(t, func() bool {
			select {
			case <-drains.Idle():
				return false
			default:
				return true
			}
		}, lifecycleSyncTimeout, 5*time.Millisecond)

		cancelRun()

		// Ring-buffer reader MUST drain and mark drains idle BEFORE slow UnlinkInstrumentedLib finishes.
		select {
		case <-unlinkEntered:
		case <-time.After(lifecycleSyncTimeout):
			t.Fatal("timed out waiting for slow UnlinkInstrumentedLib to start")
		}
		select {
		case <-drains.Idle():
		case <-time.After(lifecycleSyncTimeout):
			t.Fatal("ring-buffer drain was blocked by slow UnlinkInstrumentedLib")
		}
		require.False(t, bpfClosedBeforeUnlink.Load(),
			"BPF objects must remain open until slow UnlinkInstrumentedLib completes")

		close(releaseUnlink)
		select {
		case <-runDone:
		case <-time.After(lifecycleSyncTimeout):
			t.Fatal("timed out waiting for ProcessTracer.Run to finish")
		}
		require.Equal(t, int32(1), closerCalls.Load(), "ringbuf owner closer must run exactly once")
		require.False(t, bpfClosedBeforeUnlink.Load())
	})
}

type noopBaseTracer struct{}

func (*noopBaseTracer) AllowPID(app.PID, uint32, *exec.FileInfo)               {}
func (*noopBaseTracer) BlockPID(app.PID, uint32)                               {}
func (*noopBaseTracer) LoadSpecs() ([]*ebpfcommon.SpecBundle, error)           { return nil, nil }
func (*noopBaseTracer) AddCloser(...io.Closer)                                 {}
func (*noopBaseTracer) KProbes() map[string]ebpfcommon.ProbeDesc               { return nil }
func (*noopBaseTracer) Tracepoints() map[string]ebpfcommon.ProbeDesc           { return nil }
func (*noopBaseTracer) GoProbes() map[string][]*ebpfcommon.ProbeDesc           { return nil }
func (*noopBaseTracer) UProbes() map[string]map[string][]*ebpfcommon.ProbeDesc { return nil }
func (*noopBaseTracer) USDTProbes() map[string][]*ebpfcommon.USDTProbeDesc     { return nil }
func (*noopBaseTracer) SocketFilters() []*cebpf.Program                        { return nil }
func (*noopBaseTracer) SockMsgs() []ebpfcommon.SockMsg                         { return nil }
func (*noopBaseTracer) SockOps() []ebpfcommon.SockOps                          { return nil }
func (*noopBaseTracer) Iters() []*ebpfcommon.Iter                              { return nil }
func (*noopBaseTracer) Tracing() []*ebpfcommon.Tracing                         { return nil }
func (*noopBaseTracer) RecordInstrumentedLib(uint64, []io.Closer)              {}
func (*noopBaseTracer) AddInstrumentedLibRef(uint64)                           {}
func (*noopBaseTracer) AlreadyInstrumentedLib(uint64) bool                     { return false }
func (*noopBaseTracer) UnlinkInstrumentedLib(uint64)                           {}
func (*noopBaseTracer) RegisterOffsets(*exec.FileInfo, *goexec.Offsets)        {}
func (*noopBaseTracer) ProcessBinary(*exec.FileInfo)                           {}
func (*noopBaseTracer) SetEventContext(*ebpfcommon.EBPFEventContext)           {}
func (*noopBaseTracer) Required() bool                                         { return false }
func (*noopBaseTracer) Capabilities() ebpfcommon.TracerCapability              { return 0 }
func (*noopBaseTracer) Close() error                                           { return nil }
func (*noopBaseTracer) Run(context.Context, *ebpfcommon.EBPFEventContext, *msg.Queue[[]request.Span]) {
}

type overlayGoTracer struct {
	noopBaseTracer
	t                   *testing.T
	program             *cebpf.Program
	requests            *cebpf.Map
	capProg             *cebpf.Program
	goSymbols           *ebpfcommon.GoSymbolRegistry
	optionalNoRetSymbol string
	failOffset          uint64
	attemptedOffsets    []uint64
	resolvedCount       int
}

func (t *overlayGoTracer) GoProbes() map[string][]*ebpfcommon.ProbeDesc {
	probes := map[string][]*ebpfcommon.ProbeDesc{
		// Optional like production gotracer probes.
		lifecycleProbeSymbol: {{Start: t.program, Required: false}},
	}
	if t.optionalNoRetSymbol != "" {
		probes[t.optionalNoRetSymbol] = []*ebpfcommon.ProbeDesc{
			{End: t.program, Required: false},
		}
	}
	return probes
}

func (t *overlayGoTracer) ResolveUprobeTarget(exe *link.Executable, exePath string, offset uint64) (uint64, uint64, error) {
	t.attemptedOffsets = append(t.attemptedOffsets, offset)
	if t.failOffset != 0 && offset == t.failOffset {
		return 0, 0, fmt.Errorf("injected resolver error for offset %#x", offset)
	}
	dev, ino, err := resolveGoTargetIdentity(t.requests, t.capProg, exe, exePath, offset)
	if err == nil {
		t.resolvedCount++
	}
	return dev, ino, err
}

func (t *overlayGoTracer) RegisterExecutable(info *exec.FileInfo) {
	if t.goSymbols != nil {
		require.NoError(t.t, t.goSymbols.AddExecutable(info))
	}
}

func (t *overlayGoTracer) UnregisterExecutable(dev, ino uint64) {
	if t.goSymbols != nil {
		t.goSymbols.RemoveExecutable(dev, ino)
	}
}

type closeHookFunc func() error

func (f closeHookFunc) Close() error { return f() }

type overlayGenericTracer struct {
	noopBaseTracer
	lib              string
	symbol           string
	noRetEndSymbol   string
	program          *cebpf.Program
	usdtProbes       map[string][]*ebpfcommon.USDTProbeDesc
	requests         *cebpf.Map
	capProg          *cebpf.Program
	failResolve      bool
	onResolveStart   func()
	onRecordLib      func()
	onUnlinkLib      func()
	runFunc          func(context.Context, *ebpfcommon.EBPFEventContext, *msg.Queue[[]request.Span])
	resolveAttempts  int
	resolvedCount    int
	lastResolved     procs.FileIdentity
	libsMu           sync.Mutex
	instrumentedLibs ebpfcommon.InstrumentedLibsT
}

func (t *overlayGenericTracer) Run(ctx context.Context, ec *ebpfcommon.EBPFEventContext, out *msg.Queue[[]request.Span]) {
	if t.runFunc != nil {
		t.runFunc(ctx, ec, out)
	}
}

func (t *overlayGenericTracer) UProbes() map[string]map[string][]*ebpfcommon.ProbeDesc {
	if t.symbol == "" && t.noRetEndSymbol == "" {
		return nil
	}
	probes := map[string][]*ebpfcommon.ProbeDesc{
		// Optional like production generictracer shared-library probes.
		t.symbol: {{Start: t.program, Required: false}},
	}
	if t.noRetEndSymbol != "" {
		probes[t.noRetEndSymbol] = []*ebpfcommon.ProbeDesc{
			{End: t.program, Required: false},
		}
	}
	return map[string]map[string][]*ebpfcommon.ProbeDesc{
		t.lib: probes,
	}
}

func (t *overlayGenericTracer) USDTProbes() map[string][]*ebpfcommon.USDTProbeDesc {
	return t.usdtProbes
}

func (t *overlayGenericTracer) ResolveUprobeTarget(exe *link.Executable, exePath string, offset uint64) (uint64, uint64, error) {
	t.resolveAttempts++
	if t.onResolveStart != nil {
		t.onResolveStart()
	}
	if t.failResolve {
		return 0, 0, errors.New("forced identity resolver failure")
	}
	dev, ino, err := resolveGenericTargetIdentity(t.requests, t.capProg, exe, exePath, offset)
	if err == nil {
		t.resolvedCount++
		t.lastResolved = procs.FileIdentityFromKernel(dev, ino)
	}
	return dev, ino, err
}

func (t *overlayGenericTracer) RecordInstrumentedLib(id uint64, closers []io.Closer) {
	t.libsMu.Lock()
	defer t.libsMu.Unlock()
	mod := t.instrumentedLibs.AddRef(id)
	if len(closers) > 0 {
		mod.Closers = append(mod.Closers, closers...)
	}
	if t.onRecordLib != nil {
		t.onRecordLib()
	}
}

func (t *overlayGenericTracer) AddInstrumentedLibRef(id uint64) {
	t.RecordInstrumentedLib(id, nil)
}

func (t *overlayGenericTracer) AlreadyInstrumentedLib(id uint64) bool {
	t.libsMu.Lock()
	defer t.libsMu.Unlock()
	return t.instrumentedLibs.Find(id) != nil
}

func (t *overlayGenericTracer) UnlinkInstrumentedLib(id uint64) {
	if t.onUnlinkLib != nil {
		t.onUnlinkLib()
	}
	t.libsMu.Lock()
	mod, released, err := t.instrumentedLibs.RemoveRef(id)
	t.libsMu.Unlock()
	if err == nil && released {
		_ = ebpfcommon.CloseResources(mod.Closers...)
	}
}

func loadIdentityKprobe(
	t *testing.T,
	spec *cebpf.CollectionSpec,
	mapName string,
	progName string,
) (*cebpf.Map, *cebpf.Program, io.Closer) {
	t.Helper()

	mapSpec := spec.Maps[mapName].Copy()
	mapSpec.Pinning = cebpf.PinNone
	mapSpec.Flags &^= unix.BPF_F_NO_PREALLOC
	progSpec := spec.Programs[progName].Copy()

	collSpec := &cebpf.CollectionSpec{
		Maps:     map[string]*cebpf.MapSpec{mapName: mapSpec},
		Programs: map[string]*cebpf.ProgramSpec{progName: progSpec},
	}
	coll, err := cebpf.NewCollection(collSpec)
	require.NoError(t, err)
	t.Cleanup(func() { coll.Close() })

	kp, err := kprobe.Attach("uprobe_register", coll.Programs[progName], false)
	require.NoError(t, err)

	return coll.Maps[mapName], coll.Programs[progName], kp
}

func resolveGoTargetIdentity(
	requests *cebpf.Map,
	program *cebpf.Program,
	executable *link.Executable,
	executablePath string,
	offset uint64,
) (uint64, uint64, error) {
	var identity gotracer.BpfExecutableKeyT
	if err := uprobe.ResolveTargetIdentity(
		requests,
		program,
		executable,
		executablePath,
		offset,
		func(pidNsInum, tid uint32) gotracer.BpfUprobeIdentityKeyT {
			return gotracer.BpfUprobeIdentityKeyT{PidNsInum: pidNsInum, Tid: tid}
		},
		&identity,
	); err != nil {
		return 0, 0, err
	}
	if identity.Ino == 0 {
		return 0, 0, errors.New("the kernel did not report the executable identity")
	}
	return identity.Dev, identity.Ino, nil
}

func resolveGenericTargetIdentity(
	requests *cebpf.Map,
	program *cebpf.Program,
	executable *link.Executable,
	executablePath string,
	offset uint64,
) (uint64, uint64, error) {
	var identity generictracer.BpfExecutableKeyT
	if err := uprobe.ResolveTargetIdentity(
		requests,
		program,
		executable,
		executablePath,
		offset,
		func(pidNsInum, tid uint32) generictracer.BpfUprobeIdentityKeyT {
			return generictracer.BpfUprobeIdentityKeyT{PidNsInum: pidNsInum, Tid: tid}
		},
		&identity,
	); err != nil {
		return 0, 0, err
	}
	if identity.Ino == 0 {
		return 0, 0, errors.New("the kernel did not report the executable identity")
	}
	return identity.Dev, identity.Ino, nil
}

func loadLifecycleCountingUprobe(t *testing.T, prepareMulti bool) (*cebpf.Program, *cebpf.Map) {
	t.Helper()

	hits, err := cebpf.NewMap(&cebpf.MapSpec{
		Type:       cebpf.Array,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: 1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = hits.Close() })

	spec := &cebpf.CollectionSpec{
		Programs: map[string]*cebpf.ProgramSpec{
			"count": {
				Name:        "obi_ovl_lc",
				Type:        cebpf.Kprobe,
				SectionName: "uprobe/obi_ovl_lc",
				Instructions: asm.Instructions{
					asm.StoreImm(asm.RFP, -4, 0, asm.Word),
					asm.LoadMapPtr(asm.R1, hits.FD()),
					asm.Mov.Reg(asm.R2, asm.RFP),
					asm.Add.Imm(asm.R2, -4),
					asm.FnMapLookupElem.Call(),
					asm.JEq.Imm(asm.R0, 0, "exit"),
					asm.Mov.Imm(asm.R1, 1),
					asm.StoreXAdd(asm.R0, asm.R1, asm.DWord),
					asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
					asm.Return(),
				},
				License: "Dual MIT/GPL",
			},
		},
	}

	if prepareMulti {
		uprobe.PrepareSpecs(spec)
	}
	prog, err := cebpf.NewProgram(spec.Programs["count"])
	require.NoError(t, err)
	t.Cleanup(func() { _ = prog.Close() })

	return prog, hits
}

type lifecycleOverlayPair struct {
	base             string
	lower            string
	upperA           string
	mergedA          string
	mergedB          string
	mergedAUnmounted bool
}

func setupLifecycleOverlayPair(t *testing.T, targetBin string) *lifecycleOverlayPair {
	t.Helper()
	return setupLifecycleOverlayPairWithLib(t, targetBin, "")
}

func setupLifecycleOverlayPairWithLib(t *testing.T, targetBin, libSo string) *lifecycleOverlayPair {
	t.Helper()

	base := t.TempDir()
	if err := unix.Mount("tmpfs", base, "tmpfs", 0, "size=64m"); err != nil {
		t.Skipf("cannot mount tmpfs backing layer: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(base, unix.MNT_DETACH) })

	pair := &lifecycleOverlayPair{
		base:    base,
		lower:   filepath.Join(base, "lower"),
		upperA:  filepath.Join(base, "upperA"),
		mergedA: filepath.Join(base, "mergedA"),
		mergedB: filepath.Join(base, "mergedB"),
	}
	workA := filepath.Join(base, "workA")
	upperB := filepath.Join(base, "upperB")
	workB := filepath.Join(base, "workB")

	for _, dir := range []string{
		filepath.Join(pair.lower, "bin"),
		filepath.Join(pair.lower, "lib"),
		pair.upperA, workA, pair.mergedA,
		upperB, workB, pair.mergedB,
	} {
		require.NoError(t, os.MkdirAll(dir, 0o755))
	}

	data, err := os.ReadFile(targetBin)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(pair.lower, "bin", "target"), data, 0o755))

	if libSo != "" {
		libData, err := os.ReadFile(libSo)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(pair.lower, "lib", "libovlprobe.so"), libData, 0o755))
	}

	optsA := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", pair.lower, pair.upperA, workA)
	if err := unix.Mount("overlay", pair.mergedA, "overlay", 0, optsA); err != nil {
		t.Skipf("cannot mount overlay A: %v", err)
	}
	t.Cleanup(func() {
		if !pair.mergedAUnmounted {
			_ = unix.Unmount(pair.mergedA, unix.MNT_DETACH)
		}
	})

	optsB := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", pair.lower, upperB, workB)
	if err := unix.Mount("overlay", pair.mergedB, "overlay", 0, optsB); err != nil {
		t.Skipf("cannot mount overlay B: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(pair.mergedB, unix.MNT_DETACH) })

	return pair
}

func requireLifecycleUnmountSucceeds(t *testing.T, target string) {
	t.Helper()

	var lastErr error
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		lastErr = unix.Unmount(target, 0)
		if lastErr == nil {
			return
		}
		if !errors.Is(lastErr, unix.EBUSY) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	require.NoError(t, lastErr, "non-lazy unmount of %s failed", target)
}

func makeFileInfo(t *testing.T, pid int, cmdExePath string) *exec.FileInfo {
	t.Helper()
	exeLink := fmt.Sprintf("/proc/%d/exe", pid)
	info, err := os.Stat(exeLink)
	require.NoError(t, err)
	stat := info.Sys().(*syscall.Stat_t)

	return exec.New(exec.Init{
		Pid:            app.PID(pid),
		CmdExePath:     cmdExePath,
		ProExeLinkPath: exeLink,
		Dev:            stat.Dev,
		Ino:            stat.Ino,
	})
}

func buildLifecycleProbeBinary(t *testing.T) string {
	t.Helper()

	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "main.go")
	const src = `package main

import (
	"bufio"
	"os"
)

//go:noinline
func triggerLifecycleProbe() int {
	return 7
}

//go:noinline
func altLifecycleFunc() int {
	return 11
}

func main() {
	_, _ = os.Stdout.Write([]byte{'R'})
	reader := bufio.NewReader(os.Stdin)
	b, err := reader.ReadByte()
	if err == nil && b == 'T' {
		_ = triggerLifecycleProbe() + altLifecycleFunc()
		_, _ = os.Stdout.Write([]byte{'D'})
	}
}
`
	require.NoError(t, os.WriteFile(srcFile, []byte(src), 0o600))

	outBin := filepath.Join(srcDir, "target")
	cmd := osexec.Command("go", "build", "-o", outBin, srcFile)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "building lifecycle probe binary: %s", string(out))
	return outBin
}

func buildSharedLibFixture(t *testing.T, variant string) (string, string) {
	t.Helper()

	srcDir := t.TempDir()
	libSrc := filepath.Join(srcDir, "libovlprobe.c")
	mainSrc := filepath.Join(srcDir, "main.c")
	libOut := filepath.Join(srcDir, "libovlprobe.so")
	binOut := filepath.Join(srcDir, "target")

	paddingCode := ""
	if variant != "" {
		paddingCode = `
__attribute__((noinline,used))
int shift_shared_offsets_padding(int x) {
    volatile int sum = x;
    for (int i = 0; i < 64; i++) {
        sum = (sum * 33 + i) ^ (sum >> 3);
    }
    return sum;
}
`
	}

	libCode := fmt.Sprintf(`
#include <unistd.h>
%s
__attribute__((noinline))
int trigger_shared_probe(void) {
    volatile int x = 42;
    return x;
}

__attribute__((noreturn,noinline))
void trigger_noreturn_probe(void) {
    _exit(0);
}
`, paddingCode)
	const mainCode = `
#include <unistd.h>
extern int trigger_shared_probe(void);
int main(void) {
    char ready = 'R';
    if (write(1, &ready, 1) != 1) return 1;
    char cmd = 0;
    if (read(0, &cmd, 1) == 1 && cmd == 'T') {
        (void)trigger_shared_probe();
        char done = 'D';
        if (write(1, &done, 1) != 1) return 1;
    }
    return 0;
}
`
	require.NoError(t, os.WriteFile(libSrc, []byte(libCode), 0o600))
	require.NoError(t, os.WriteFile(mainSrc, []byte(mainCode), 0o600))

	cmd := osexec.Command("gcc", "-shared", "-fPIC", "-O0", "-o", libOut, libSrc)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "building shared lib: %s", string(out))

	cmd = osexec.Command("gcc", "-O0", "-o", binOut, mainSrc, "-L"+srcDir, "-lovlprobe")
	out, err = cmd.CombinedOutput()
	require.NoError(t, err, "building shared lib loader: %s", string(out))

	return binOut, libOut
}

func buildUSDTSharedLibFixture(t *testing.T) (string, string) {
	t.Helper()

	srcDir := t.TempDir()
	libSrc := filepath.Join(srcDir, "libovlprobe.c")
	mainSrc := filepath.Join(srcDir, "main.c")
	libOut := filepath.Join(srcDir, "libovlprobe.so")
	binOut := filepath.Join(srcDir, "target")

	const libCode = `
__attribute__((noinline))
int trigger_shared_probe(void) {
    __asm__ volatile (
        "990: nop\n"
        ".pushsection .note.stapsdt,\"?\",\"note\"\n"
        ".balign 4\n"
        ".4byte 992f-991f, 994f-993f, 3\n"
        "991: .asciz \"stapsdt\"\n"
        "992: .balign 4\n"
        "993: .8byte 990b\n"
        ".8byte _.stapsdt.base\n"
        ".8byte 0\n"
        ".asciz \"ovltest\"\n"
        ".asciz \"valid_probe\"\n"
        ".asciz \"\"\n"
        "994: .balign 4\n"
        ".popsection\n"
        ".ifndef _.stapsdt.base\n"
        ".pushsection .stapsdt.base,\"aG\",\"progbits\",.stapsdt.base,comdat\n"
        ".weak _.stapsdt.base\n"
        ".hidden _.stapsdt.base\n"
        "_.stapsdt.base: .space 1\n"
        ".size _.stapsdt.base, 1\n"
        ".popsection\n"
        ".endif\n"
    );
    volatile int x = 42;
    return x;
}

__attribute__((noinline))
int trigger_bad_usdt_arg(void) {
    __asm__ volatile (
        "995: nop\n"
        ".pushsection .note.stapsdt,\"?\",\"note\"\n"
        ".balign 4\n"
        ".4byte 997f-996f, 999f-998f, 3\n"
        "996: .asciz \"stapsdt\"\n"
        "997: .balign 4\n"
        "998: .8byte 995b\n"
        ".8byte _.stapsdt.base\n"
        ".8byte 0\n"
        ".asciz \"ovltest\"\n"
        ".asciz \"bad_arg_probe\"\n"
        ".asciz \"8@%%bogus_reg\"\n"
        "999: .balign 4\n"
        ".popsection\n"
    );
    return 0;
}
`
	const mainCode = `
#include <unistd.h>
extern int trigger_shared_probe(void);
int main(void) {
    char ready = 'R';
    if (write(1, &ready, 1) != 1) return 1;
    char cmd = 0;
    if (read(0, &cmd, 1) == 1 && cmd == 'T') {
        (void)trigger_shared_probe();
        char done = 'D';
        if (write(1, &done, 1) != 1) return 1;
    }
    return 0;
}
`
	require.NoError(t, os.WriteFile(libSrc, []byte(libCode), 0o600))
	require.NoError(t, os.WriteFile(mainSrc, []byte(mainCode), 0o600))

	cmd := osexec.Command("gcc", "-shared", "-fPIC", "-O0", "-o", libOut, libSrc)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "building USDT shared lib: %s", string(out))

	cmd = osexec.Command("gcc", "-O0", "-o", binOut, mainSrc, "-L"+srcDir, "-lovlprobe")
	out, err = cmd.CombinedOutput()
	require.NoError(t, err, "building USDT shared lib loader: %s", string(out))

	return binOut, libOut
}

func lifecycleSymbolOffset(t *testing.T, binPath, symbolName string) uint64 {
	t.Helper()
	f, err := elf.Open(binPath)
	require.NoError(t, err)
	defer f.Close()

	syms, err := f.Symbols()
	require.NoError(t, err)
	for _, sym := range syms {
		if sym.Name != symbolName {
			continue
		}
		for _, prog := range f.Progs {
			if prog.Type == elf.PT_LOAD && sym.Value >= prog.Vaddr && sym.Value < prog.Vaddr+prog.Filesz {
				return sym.Value - prog.Vaddr + prog.Off
			}
		}
	}
	t.Fatalf("symbol %s not found in %s", symbolName, binPath)
	return 0
}

func writableFileOffset(t *testing.T, binPath string) uint64 {
	t.Helper()
	f, err := elf.Open(binPath)
	require.NoError(t, err)
	defer f.Close()

	for _, prog := range f.Progs {
		if prog.Type == elf.PT_LOAD && prog.Flags&elf.PF_W != 0 && prog.Filesz >= 8 {
			return prog.Off
		}
	}
	t.Fatalf("no writable PT_LOAD segment found in %s", binPath)
	return 0
}

type lifecycleProc struct {
	cmd    *osexec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	done   bool
}

func startLifecycleProc(t *testing.T, binPath string, extraEnv []string) *lifecycleProc {
	t.Helper()

	cmd := osexec.Command(binPath)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())

	proc := &lifecycleProc{
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewReader(stdout),
	}
	t.Cleanup(func() {
		if !proc.done {
			_ = proc.stdin.Close()
			_ = proc.cmd.Process.Kill()
			_ = proc.cmd.Wait()
		}
	})

	require.Equal(t, byte('R'), readLifecycleByteBounded(t, proc.stdout))
	return proc
}

func readLifecycleByteBounded(t *testing.T, r *bufio.Reader) byte {
	t.Helper()
	type result struct {
		b   byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		b, err := r.ReadByte()
		ch <- result{b: b, err: err}
	}()
	select {
	case res := <-ch:
		require.NoError(t, res.err)
		return res.b
	case <-time.After(lifecycleSyncTimeout):
		t.Fatalf("timed out waiting for lifecycle process synchronization")
		return 0
	}
}

func (p *lifecycleProc) pid() int {
	return p.cmd.Process.Pid
}

func (p *lifecycleProc) triggerAndWait(t *testing.T) {
	t.Helper()
	_, err := p.stdin.Write([]byte{'T'})
	require.NoError(t, err)
	require.NoError(t, p.stdin.Close())
	require.Equal(t, byte('D'), readLifecycleByteBounded(t, p.stdout))
	require.NoError(t, p.cmd.Wait())
	p.done = true
}

func (p *lifecycleProc) exitWithoutTrigger(t *testing.T) {
	t.Helper()
	_, err := p.stdin.Write([]byte{'Q'})
	require.NoError(t, err)
	require.NoError(t, p.stdin.Close())
	require.NoError(t, p.cmd.Wait())
	p.done = true
}
