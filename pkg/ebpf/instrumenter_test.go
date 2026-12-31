// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/prometheus/procfs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/internal/goexec"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

type probeDescMap map[string][]*ebpfcommon.ProbeDesc

type testCase struct {
	startOffset   uint64
	returnOffsets []uint64
}

func makeProbeDescMap(cases map[string]testCase) probeDescMap {
	m := make(probeDescMap)

	for probe := range cases {
		m[probe] = []*ebpfcommon.ProbeDesc{{}}
	}

	return m
}

func TestGatherOffsets(t *testing.T) {
	testCases := expectedValues()
	probes := makeProbeDescMap(testCases)

	elfFile := instrumenterFixtureELF(t)
	errs, err := gatherOffsetsImpl(elfFile, []map[string][]*ebpfcommon.ProbeDesc{probes}, "libbsd.so", slog.Default())
	require.NoError(t, err)
	require.NoError(t, errs[0])

	for probeName, probeArr := range probes {
		assert.NotEmpty(t, probeArr)
		desc := probeArr[0]
		expected := testCases[probeName]

		assert.Equal(t, expected.startOffset, desc.StartOffset)
		assert.Equal(t, expected.returnOffsets, desc.ReturnOffsets)
	}
}

func TestApplyResolvedSymbolOffsetsKeepsStartOffsetWhenReturnScanFails(t *testing.T) {
	probe := &ebpfcommon.ProbeDesc{}
	sym := procs.Sym{Name: "jvm", Off: 0x1234}

	applyResolvedSymbolOffsets(probe, sym, nil, errors.New("decode failed"), "jvm", "libjvm.so", slog.Default())

	assert.Equal(t, uint64(0x1234), probe.StartOffset)
	assert.Empty(t, probe.ReturnOffsets)
}

func TestHandleSymbolDataReadFailureSkipsOptionalReturnProbe(t *testing.T) {
	probe := &ebpfcommon.ProbeDesc{
		StartOffset: 0x1234,
		End:         &ebpf.Program{},
	}

	err := handleSymbolDataReadFailure(probe, "jvm", "libjvm.so", slog.Default())
	require.NoError(t, err)

	assert.True(t, probe.Skip)
	assert.Equal(t, uint64(0x1234), probe.StartOffset)
	assert.Empty(t, probe.ReturnOffsets)
}

func TestHandleSymbolDataReadFailureFailsRequiredReturnProbe(t *testing.T) {
	probe := &ebpfcommon.ProbeDesc{
		Required:    true,
		StartOffset: 0x1234,
		End:         &ebpf.Program{},
	}

	err := handleSymbolDataReadFailure(probe, "jvm", "libjvm.so", slog.Default())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "required symbol jvm needs return offsets")

	assert.False(t, probe.Skip)
	assert.Equal(t, uint64(0x1234), probe.StartOffset)
	assert.Empty(t, probe.ReturnOffsets)
}

func TestHandleSymbolDataReadFailureKeepsStartOnlyProbeResolved(t *testing.T) {
	probe := &ebpfcommon.ProbeDesc{
		StartOffset: 0x1234,
	}

	err := handleSymbolDataReadFailure(probe, "jvm", "libjvm.so", slog.Default())
	require.NoError(t, err)

	assert.False(t, probe.Skip)
	assert.Equal(t, uint64(0x1234), probe.StartOffset)
	assert.Empty(t, probe.ReturnOffsets)
}

func TestGatherOffsetsIsolatesProbeMaps(t *testing.T) {
	testCases := expectedValues()
	resolvable := makeProbeDescMap(testCases)
	failing := probeDescMap{
		"missing_required_symbol": {{Required: true}},
	}

	elfFile := instrumenterFixtureELF(t)
	errs, err := gatherOffsetsImpl(
		elfFile,
		[]map[string][]*ebpfcommon.ProbeDesc{failing, resolvable},
		"libbsd.so",
		slog.Default(),
	)
	require.NoError(t, err)
	require.Len(t, errs, 2)
	require.Error(t, errs[0])
	require.NoError(t, errs[1])

	for probeName, probeArr := range resolvable {
		assert.Equal(t, testCases[probeName].startOffset, probeArr[0].StartOffset, probeName)
	}
}

func TestGatherOffsetsSkipsMissingOptionalSymbol(t *testing.T) {
	probes := probeDescMap{
		"missing_optional_symbol": {{
			Required: false,
		}},
	}

	elfFile := instrumenterFixtureELF(t)
	errs, err := gatherOffsetsImpl(elfFile, []map[string][]*ebpfcommon.ProbeDesc{probes}, "libbsd.so", slog.Default())
	require.NoError(t, err)
	require.NoError(t, errs[0])

	desc := probes["missing_optional_symbol"][0]
	assert.True(t, desc.Skip)
	assert.Zero(t, desc.StartOffset)
	assert.Empty(t, desc.ReturnOffsets)
}

func TestGatherOffsetsFailsMissingRequiredSymbol(t *testing.T) {
	probes := probeDescMap{
		"missing_required_symbol": {{
			Required: true,
		}},
	}

	elfFile := instrumenterFixtureELF(t)
	errs, err := gatherOffsetsImpl(elfFile, []map[string][]*ebpfcommon.ProbeDesc{probes}, "libbsd.so", slog.Default())
	require.NoError(t, err)
	require.Error(t, errs[0])
	assert.Contains(t, errs[0].Error(), "required symbol missing_required_symbol not found")

	desc := probes["missing_required_symbol"][0]
	assert.True(t, desc.Skip)
	assert.Zero(t, desc.StartOffset)
	assert.Empty(t, desc.ReturnOffsets)
}

func TestGatherGoOffsetsMarksMissingSymbolAsSkip(t *testing.T) {
	// Regression for the retention bug fixed alongside this test: when
	// gatherGoOffsets does not find an offset for a probe symbol it must
	// mark the probe as Skip. Otherwise instrumentProbes attaches with
	// probe.StartOffset == 0, which reaches cilium/ebpf as
	// UprobeOptions{Address: 0} and forces a full ELF symbol table parse
	// retained on Executable.cachedSymbols for the tracer's lifetime.
	// The skip path must also emit an InstrumentationError with the
	// symbol_not_found label so operators can observe when expected Go
	// probe symbols are missing from a binary.
	reporter := &countingReporter{}
	i := &instrumenter{
		offsets: &goexec.Offsets{
			Funcs: map[string][]goexec.FuncOffsets{},
		},
		metrics:     reporter,
		processName: "testproc",
	}
	probes := probeDescMap{
		"net/rpc/jsonrpc.(*serverCodec).ReadRequestHeader": {{}},
	}

	i.gatherGoOffsets(probes)

	desc := probes["net/rpc/jsonrpc.(*serverCodec).ReadRequestHeader"][0]
	assert.True(t, desc.Skip)
	assert.Zero(t, desc.StartOffset)
	assert.Empty(t, desc.ReturnOffsets)
	assert.Equal(t, 1, reporter.errors[imetrics.InstrumentationErrorSymbolNotFound])
}

func TestGatherGoOffsetsAppliesResolvedOffsetsAndClearsSkip(t *testing.T) {
	reporter := &countingReporter{}
	i := &instrumenter{
		offsets: &goexec.Offsets{
			Funcs: map[string][]goexec.FuncOffsets{
				"net/http.serverHandler.ServeHTTP": {{
					Symbol:  "net/http.serverHandler.ServeHTTP",
					Start:   0x1234,
					Returns: []uint64{0x1250, 0x1260},
				}},
			},
		},
		metrics:     reporter,
		processName: "testproc",
	}
	// Seed Skip = true to ensure the resolved branch clears stale state on reuse.
	probes := probeDescMap{
		"net/http.serverHandler.ServeHTTP": {{Skip: true}},
	}

	i.gatherGoOffsets(probes)

	desc := probes["net/http.serverHandler.ServeHTTP"][0]
	assert.False(t, desc.Skip)
	assert.Equal(t, uint64(0x1234), desc.StartOffset)
	assert.Equal(t, []uint64{0x1250, 0x1260}, desc.ReturnOffsets)
	assert.Empty(t, reporter.errors, "no InstrumentationError should be emitted when the symbol resolves")
}

func TestApplyGoProbeOffsetUsesStackCheckBranch(t *testing.T) {
	offs := goexec.FuncOffsets{
		Start:            0x1234,
		StackCheckBranch: 0x123c,
		PadStart:         0x1248,
		PadOffset:        0x10,
		Returns:          []uint64{0x1250},
	}

	entry := ebpfcommon.ProbeDesc{}
	require.True(t, applyGoProbeOffset(&entry, offs))
	assert.Equal(t, uint64(0x123c), entry.StartOffset)
	assert.Equal(t, []uint64{0x1250}, entry.ReturnOffsets)

	padStart := ebpfcommon.ProbeDesc{UsePadStart: true}
	require.True(t, applyGoProbeOffset(&padStart, offs))
	assert.Equal(t, uint64(0x1248), padStart.StartOffset)
}

func TestGatherGoOffsetsExpandsEveryResolvedCopy(t *testing.T) {
	const symbol = "example.com/library.Function"
	original := &ebpfcommon.ProbeDesc{Skip: true}
	probes := probeDescMap{symbol: {original}}
	i := &instrumenter{offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
		symbol: {
			{Symbol: symbol, Start: 0x10, Returns: []uint64{0x11}},
			{Symbol: "one/vendor/" + symbol, Start: 0x20, Returns: []uint64{0x21}},
		},
	}}}

	i.gatherGoOffsets(probes)

	require.Len(t, probes[symbol], 2)
	assert.Equal(t, uint64(0x10), probes[symbol][0].StartOffset)
	assert.Equal(t, []uint64{0x11}, probes[symbol][0].ReturnOffsets)
	assert.Equal(t, uint64(0x20), probes[symbol][1].StartOffset)
	assert.Equal(t, []uint64{0x21}, probes[symbol][1].ReturnOffsets)
	assert.True(t, original.Skip)
	assert.Zero(t, original.StartOffset)
}

func TestGatherGoOffsetsKeepsCompatibleCopy(t *testing.T) {
	const symbol = "example.com/library.Function"
	probes := probeDescMap{symbol: {{End: &ebpf.Program{}}}}
	i := &instrumenter{offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
		symbol: {
			{Symbol: symbol, Start: 0x10},
			{Symbol: "one/vendor/" + symbol, Start: 0x20, Returns: []uint64{0x21}},
		},
	}}}

	i.gatherGoOffsets(probes)

	require.Len(t, probes[symbol], 1)
	assert.Equal(t, uint64(0x20), probes[symbol][0].StartOffset)
	assert.Equal(t, []uint64{0x21}, probes[symbol][0].ReturnOffsets)
}

func TestInstrumentProbesSkipsMarkedOptionalProbe(t *testing.T) {
	i := &instrumenter{}
	probes := probeDescMap{
		"skipped_optional_symbol": {{
			Skip:  true,
			Start: &ebpf.Program{},
		}},
	}

	closers, attached, err := i.instrumentProbesWithResults(nil, "", probes)
	require.NoError(t, err)
	assert.Empty(t, closers)
	assert.False(t, attached["skipped_optional_symbol"])
}

func TestNoGoProbeAttached(t *testing.T) {
	assert.False(t, noGoProbeAttached(nil))
	assert.False(t, noGoProbeAttached(map[string]bool{"a": false, "b": true}))
	assert.True(t, noGoProbeAttached(map[string]bool{"a": false, "b": false}))
}

func captureLogs(t *testing.T) *bytes.Buffer {
	var logs bytes.Buffer
	oldLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(oldLogger) })
	return &logs
}

func TestGoProbesWarnsWhenNoSymbolAttached(t *testing.T) {
	logs := captureLogs(t)
	i := &instrumenter{offsets: &goexec.Offsets{}, processName: "svc"}
	tracer := &stubTracer{goProbes: map[string][]*ebpfcommon.ProbeDesc{
		"net/http.serverHandler.ServeHTTP": {{Start: &ebpf.Program{}}},
	}}

	require.NoError(t, i.goprobes(nil, "", tracer))

	assert.Contains(t, logs.String(), "no Go probes attached to executable")
	assert.Contains(t, logs.String(), "process=svc")
}

func TestGoProbesDoesNotWarnWithoutProbes(t *testing.T) {
	logs := captureLogs(t)
	i := &instrumenter{offsets: &goexec.Offsets{}}

	require.NoError(t, i.goprobes(nil, "", &stubTracer{}))

	assert.NotContains(t, logs.String(), "no Go probes attached")
}

func TestGoProbeGroupRequiresAllSymbols(t *testing.T) {
	group := ebpfcommon.GoProbeGroup{
		Name:        "activation",
		RequiresAll: []string{"synthetic-start", "synthetic-end"},
	}

	assert.False(t, goProbeGroupPrerequisitesAttached(group, map[string]bool{
		"synthetic-start": true,
		"synthetic-end":   false,
	}))
	assert.True(t, goProbeGroupPrerequisitesAttached(group, map[string]bool{
		"synthetic-start": true,
		"synthetic-end":   true,
	}))
}

func TestGoProbeGroupRequiresAnySymbol(t *testing.T) {
	group := ebpfcommon.GoProbeGroup{
		Name:        "versioned-layout",
		RequiresAll: []string{"required"},
		RequiresAny: []string{"RoundTrip", "roundTrip"},
	}

	assert.False(t, goProbeGroupPrerequisitesAttached(group, map[string]bool{}))
	assert.False(t, goProbeGroupPrerequisitesAttached(group, map[string]bool{
		"required": true,
	}))
	assert.False(t, goProbeGroupPrerequisitesAttached(group, map[string]bool{
		"RoundTrip": true,
	}))
	assert.True(t, goProbeGroupPrerequisitesAttached(group, map[string]bool{
		"required":  true,
		"RoundTrip": true,
	}))
	assert.True(t, goProbeGroupPrerequisitesAttached(group, map[string]bool{
		"required":  true,
		"roundTrip": true,
	}))
}

func TestGoProbeGroupRejectsAnyConflict(t *testing.T) {
	group := resolvedGoProbeGroup{
		group: ebpfcommon.GoProbeGroup{
			Name:         "legacy-layout",
			ConflictsAny: []string{"modern-layout"},
		},
	}

	assert.False(t, goProbeGroupConflictsWithAttached(group, map[goProbeGroupSymbol]struct{}{}))
	assert.True(t, goProbeGroupConflictsWithAttached(group, map[goProbeGroupSymbol]struct{}{
		{symbol: "modern-layout"}: {},
	}))
}

func TestGoProbeGroupRecordsSymbolsForLaterConflicts(t *testing.T) {
	modern := resolvedGoProbeGroup{group: ebpfcommon.GoProbeGroup{Probes: []ebpfcommon.GoProbe{
		{Symbol: "modern-layout"},
		{Symbol: "shared-helper"},
	}}}
	legacy := resolvedGoProbeGroup{group: ebpfcommon.GoProbeGroup{
		ConflictsAny: []string{"modern-layout"},
	}}
	attachedSymbols := map[goProbeGroupSymbol]struct{}{}

	assert.False(t, goProbeGroupConflictsWithAttached(legacy, attachedSymbols))
	recordGoProbeGroupSymbols(modern, attachedSymbols)

	assert.Contains(t, attachedSymbols, goProbeGroupSymbol{symbol: "modern-layout"})
	assert.Contains(t, attachedSymbols, goProbeGroupSymbol{symbol: "shared-helper"})
	assert.True(t, goProbeGroupConflictsWithAttached(legacy, attachedSymbols))
}

func TestGoProbeGroupConflictsAreScopedToCopy(t *testing.T) {
	const (
		modernSymbol = "example.com/library.Modern"
		legacySymbol = "example.com/library.Legacy"
	)
	i := &instrumenter{offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
		modernSymbol: {{Symbol: "one/vendor/" + modernSymbol, Start: 0x10}},
		legacySymbol: {
			{Symbol: "one/vendor/" + legacySymbol, Start: 0x20},
			{Symbol: "two/vendor/" + legacySymbol, Start: 0x30},
		},
	}}}
	modern := i.gatherGoProbeGroupOffsets(ebpfcommon.GoProbeGroup{
		Probes: []ebpfcommon.GoProbe{{
			Symbol: modernSymbol,
			Probe:  &ebpfcommon.ProbeDesc{},
		}},
	})
	legacy := i.gatherGoProbeGroupOffsets(ebpfcommon.GoProbeGroup{
		ConflictsAny: []string{modernSymbol},
		Probes: []ebpfcommon.GoProbe{{
			Symbol: legacySymbol,
			Probe:  &ebpfcommon.ProbeDesc{},
		}},
	})
	require.Len(t, modern, 1)
	require.Len(t, legacy, 2)
	assert.Equal(t, "one/vendor/", legacy[0].copyID)
	assert.Equal(t, "two/vendor/", legacy[1].copyID)

	attachedSymbols := map[goProbeGroupSymbol]struct{}{}
	recordGoProbeGroupSymbols(modern[0], attachedSymbols)

	assert.True(t, goProbeGroupConflictsWithAttached(legacy[0], attachedSymbols))
	assert.False(t, goProbeGroupConflictsWithAttached(legacy[1], attachedSymbols))
}

func TestOptionalProbeAttachmentFailureDoesNotSatisfyGroupPrerequisite(t *testing.T) {
	i := &instrumenter{}
	probes := probeDescMap{
		"synthetic-end": {{
			End: &ebpf.Program{},
		}},
	}

	closers, attached, err := i.instrumentProbesWithResults(nil, "", probes)

	require.NoError(t, err)
	assert.Empty(t, closers)
	assert.False(t, attached["synthetic-end"])
	assert.False(t, goProbeGroupPrerequisitesAttached(ebpfcommon.GoProbeGroup{
		RequiresAll: []string{"synthetic-end"},
	}, attached))
}

func TestZeroLinkProbeDoesNotSatisfyGroupPrerequisite(t *testing.T) {
	i := &instrumenter{}
	probes := probeDescMap{
		"synthetic-start": {{}},
	}

	closers, attached, err := i.instrumentProbesWithResults(nil, "", probes)

	require.NoError(t, err)
	assert.Empty(t, closers)
	assert.False(t, attached["synthetic-start"])
}

func TestInstrumentOptionalGoProbeGroupPreflightsEverySymbol(t *testing.T) {
	group := ebpfcommon.GoProbeGroup{
		Name: "activation",
		Probes: []ebpfcommon.GoProbe{
			{Symbol: "start", Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
			{Symbol: "ended", Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
			{
				Symbol:        "newSpan",
				Probe:         &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}, Skip: true},
				ProcessScoped: true,
			},
		},
	}

	var attached []string
	closers := instrumentOptionalGoProbeGroup(group,
		func(symbol string, _ *ebpfcommon.ProbeDesc) ([]io.Closer, error) {
			attached = append(attached, symbol)
			return nil, nil
		})

	assert.Empty(t, closers)
	assert.Empty(t, attached)
}

func TestInstrumentOptionalGoProbeGroupRejectsEmptyProbe(t *testing.T) {
	group := ebpfcommon.GoProbeGroup{
		Name: "activation",
		Probes: []ebpfcommon.GoProbe{
			{Symbol: "start", Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
			{Symbol: "ended", Probe: &ebpfcommon.ProbeDesc{}},
			{Symbol: "newSpan", Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
		},
	}

	var attached []string
	closers := instrumentOptionalGoProbeGroup(group,
		func(symbol string, _ *ebpfcommon.ProbeDesc) ([]io.Closer, error) {
			attached = append(attached, symbol)
			return nil, nil
		})

	assert.Empty(t, closers)
	assert.Empty(t, attached)
}

func TestInstrumentOptionalGoProbeGroupRejectsZeroLinkAttachment(t *testing.T) {
	startCloser := &countingCloser{}
	group := ebpfcommon.GoProbeGroup{
		Name: "activation",
		Probes: []ebpfcommon.GoProbe{
			{Symbol: "start", Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
			{Symbol: "ended", Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
			{Symbol: "newSpan", Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
		},
	}

	closers := instrumentOptionalGoProbeGroup(group,
		func(symbol string, _ *ebpfcommon.ProbeDesc) ([]io.Closer, error) {
			if symbol == "start" {
				return []io.Closer{startCloser}, nil
			}
			return nil, nil
		})

	assert.Empty(t, closers)
	assert.Equal(t, int32(1), startCloser.closes.Load())
}

func TestInstrumentOptionalGoProbeGroupLeavesProcessScopedProbeDetached(t *testing.T) {
	group := ebpfcommon.GoProbeGroup{
		Name: "activation",
		Probes: []ebpfcommon.GoProbe{
			{Symbol: "start", Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
			{Symbol: "ended", Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
			{
				Symbol:        "newSpan",
				Probe:         &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}},
				ProcessScoped: true,
			},
		},
	}

	var attached []string
	closers := instrumentOptionalGoProbeGroup(group,
		func(symbol string, _ *ebpfcommon.ProbeDesc) ([]io.Closer, error) {
			attached = append(attached, symbol)
			return []io.Closer{&countingCloser{}}, nil
		})

	assert.Equal(t, []string{"start", "ended"}, attached)
	assert.Len(t, closers, 2)
}

func TestGoProbeGroupOnlyProcessScoped(t *testing.T) {
	scoped := ebpfcommon.GoProbe{Symbol: "fmt.errorf", ProcessScoped: true}
	unscoped := ebpfcommon.GoProbe{Symbol: "start"}

	assert.True(t, goProbeGroupOnlyProcessScoped(ebpfcommon.GoProbeGroup{Probes: []ebpfcommon.GoProbe{scoped}}),
		"registered although nothing is attached to the executable")
	assert.False(t, goProbeGroupOnlyProcessScoped(ebpfcommon.GoProbeGroup{Probes: []ebpfcommon.GoProbe{unscoped, scoped}}))
	assert.False(t, goProbeGroupOnlyProcessScoped(ebpfcommon.GoProbeGroup{}))
}

func TestInstrumentOptionalGoProbeGroupRollsBackOnFailure(t *testing.T) {
	startCloser := &countingCloser{}
	endedCloser := &countingCloser{}
	partialCloser := &countingCloser{}
	group := ebpfcommon.GoProbeGroup{
		Name: "activation",
		Probes: []ebpfcommon.GoProbe{
			{Symbol: "start", Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
			{Symbol: "ended", Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
			{Symbol: "newSpan", Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
		},
	}

	var attached []string
	closers := instrumentOptionalGoProbeGroup(group,
		func(symbol string, _ *ebpfcommon.ProbeDesc) ([]io.Closer, error) {
			attached = append(attached, symbol)
			switch symbol {
			case "start":
				return []io.Closer{startCloser}, nil
			case "ended":
				return []io.Closer{endedCloser}, nil
			default:
				return []io.Closer{partialCloser}, errors.New("attach failed")
			}
		})

	assert.Empty(t, closers)
	assert.Equal(t, []string{"start", "ended", "newSpan"}, attached)
	assert.Equal(t, int32(1), startCloser.closes.Load())
	assert.Equal(t, int32(1), endedCloser.closes.Load())
	assert.Equal(t, int32(1), partialCloser.closes.Load())
}

func TestGatherGoProbeGroupOffsetsSkipsIncompleteCopy(t *testing.T) {
	group := ebpfcommon.GoProbeGroup{
		Name: "activation",
		Probes: []ebpfcommon.GoProbe{
			{Symbol: "start", Probe: &ebpfcommon.ProbeDesc{}},
			{Symbol: "ended", Probe: &ebpfcommon.ProbeDesc{}},
			{Symbol: "newSpan", Probe: &ebpfcommon.ProbeDesc{}},
		},
	}
	i := &instrumenter{
		offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
			"start":   {{Symbol: "start", Start: 0x10}},
			"newSpan": {{Symbol: "newSpan", Start: 0x30}},
		}},
	}

	assert.Empty(t, i.gatherGoProbeGroupOffsets(group))
}

func TestGatherGoProbeGroupOffsetsRejectsIncompleteHTTP2OwnershipLayout(t *testing.T) {
	const (
		encodeHeaders = "net/http.(*http2ClientConn).encodeHeaders"
		writeHeader   = "net/http.(*http2ClientConn).writeHeader"
	)
	group := ebpfcommon.GoProbeGroup{
		Name: "go_http2_stdlib_legacy_ownership",
		Probes: []ebpfcommon.GoProbe{
			{Symbol: encodeHeaders, Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
			{Symbol: writeHeader, Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
		},
	}
	i := &instrumenter{offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
		encodeHeaders: {{Symbol: encodeHeaders, Start: 0x10}},
	}}}

	assert.Empty(t, i.gatherGoProbeGroupOffsets(group))

	i.offsets.Funcs[writeHeader] = []goexec.FuncOffsets{{Symbol: writeHeader, Start: 0x20}}
	resolved := i.gatherGoProbeGroupOffsets(group)
	require.Len(t, resolved, 1)
	require.Len(t, resolved[0].group.Probes, 2)
}

func TestGatherGoProbeGroupOffsetsRejectsUnknownPaddingBoundary(t *testing.T) {
	const (
		writeHeaders = "golang.org/x/net/http2.(*Framer).WriteHeaders"
		endWrite     = "golang.org/x/net/http2.(*Framer).endWrite"
	)
	group := ebpfcommon.GoProbeGroup{
		Name: "http2-preflush",
		Probes: []ebpfcommon.GoProbe{
			{
				Symbol: writeHeaders,
				Probe:  &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}, UsePadStart: true},
			},
			{Symbol: endWrite, Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
		},
	}
	i := &instrumenter{offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
		writeHeaders: {{Symbol: writeHeaders, Start: 0x10}},
		endWrite:     {{Symbol: endWrite, Start: 0x30}},
	}}}

	assert.Empty(t, i.gatherGoProbeGroupOffsets(group))

	i.offsets.Funcs[writeHeaders][0].PadStart = 0x20
	i.offsets.Funcs[writeHeaders][0].PadOffset = 0x80
	resolved := i.gatherGoProbeGroupOffsets(group)
	require.Len(t, resolved, 1)
	require.Len(t, resolved[0].group.Probes, 2)
	assert.Equal(t, uint64(0x20), resolved[0].group.Probes[0].Probe.StartOffset)
	assert.Equal(t, uint64(0x30), resolved[0].group.Probes[1].Probe.StartOffset)
}

func TestGatherGoProbeGroupOffsetsSetsCookie(t *testing.T) {
	const target = 0xffff000012345678
	shared := &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}
	i := &instrumenter{
		uprobeTarget: target,
		offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
			"fmt.errorf": {{Symbol: "fmt.errorf", Start: 0x10}},
		}},
	}

	resolved := i.gatherGoProbeGroupOffsets(ebpfcommon.GoProbeGroup{
		Probes: []ebpfcommon.GoProbe{{Symbol: "fmt.errorf", Probe: shared, ProcessScoped: true}},
	})

	require.Len(t, resolved, 1)
	assert.Equal(t, uint64(target), resolved[0].group.Probes[0].Probe.Cookie)
	assert.Zero(t, shared.Cookie)
}

func TestGatherGoProbeGroupOffsetsRequiresDirectCall(t *testing.T) {
	const (
		writeHeaders = "golang.org/x/net/http2.(*Framer).WriteHeaders"
		endWrite     = "golang.org/x/net/http2.(*Framer).endWrite"
	)
	group := ebpfcommon.GoProbeGroup{
		Name: "http2-preflush",
		Probes: []ebpfcommon.GoProbe{
			{Symbol: writeHeaders, Probe: &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}}},
			{
				Symbol:     endWrite,
				CalledFrom: writeHeaders,
				Probe:      &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}},
			},
		},
	}
	i := &instrumenter{offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
		writeHeaders: {{Symbol: writeHeaders, Start: 0x10}},
		endWrite:     {{Symbol: endWrite, Start: 0x30}},
	}}}

	assert.Empty(t, i.gatherGoProbeGroupOffsets(group))

	i.offsets.Funcs[writeHeaders][0].CallTargets = []uint64{0x30}
	resolved := i.gatherGoProbeGroupOffsets(group)
	require.Len(t, resolved, 1)
	require.Len(t, resolved[0].group.Probes, 2)
}

func TestGoProbeGroupCompatibilityIsAppliedPerCopy(t *testing.T) {
	const symbol = "example.com/library.Function"
	group := ebpfcommon.GoProbeGroup{
		Name: "compatible-copy",
		Probes: []ebpfcommon.GoProbe{{
			Symbol: symbol,
			Probe:  &ebpfcommon.ProbeDesc{End: &ebpf.Program{}},
		}},
	}
	i := &instrumenter{offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
		symbol: {
			{Symbol: symbol, Start: 0x10},
			{Symbol: "one/vendor/" + symbol, Start: 0x20, Returns: []uint64{0x21}},
		},
	}}}

	resolved := i.gatherGoProbeGroupOffsets(group)
	require.Len(t, resolved, 2)
	assert.Empty(t, resolved[0].copyID)
	assert.Equal(t, "one/vendor/", resolved[1].copyID)
	assert.Empty(t, instrumentOptionalGoProbeGroup(resolved[0].group, func(string, *ebpfcommon.ProbeDesc) ([]io.Closer, error) {
		return []io.Closer{&countingCloser{}}, nil
	}))

	var attached []uint64
	closers := instrumentOptionalGoProbeGroup(resolved[1].group, func(_ string, probe *ebpfcommon.ProbeDesc) ([]io.Closer, error) {
		attached = append(attached, probe.StartOffset)
		return []io.Closer{&countingCloser{}}, nil
	})
	require.Len(t, closers, 1)
	assert.Equal(t, []uint64{0x20}, attached)
}

func TestGatherGoProbeGroupOffsetsDoesNotMixCopies(t *testing.T) {
	group := ebpfcommon.GoProbeGroup{
		Name: "separate-copies",
		Probes: []ebpfcommon.GoProbe{
			{Symbol: "library.Start", Probe: &ebpfcommon.ProbeDesc{}},
			{Symbol: "library.End", Probe: &ebpfcommon.ProbeDesc{}},
		},
	}
	i := &instrumenter{offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
		"library.Start": {{Symbol: "library.Start", Start: 0x10}},
		"library.End":   {{Symbol: "one/vendor/library.End", Start: 0x20}},
	}}}

	assert.Empty(t, i.gatherGoProbeGroupOffsets(group))
}

func TestGatherGoProbeGroupOffsetsPreservesSelectionRules(t *testing.T) {
	group := ebpfcommon.GoProbeGroup{
		Name:         "versioned-layout",
		RequiresAll:  []string{"required"},
		RequiresAny:  []string{"alternative-a", "alternative-b"},
		ConflictsAny: []string{"newer-layout"},
		Probes: []ebpfcommon.GoProbe{{
			Symbol: "library.Start",
			Probe:  &ebpfcommon.ProbeDesc{Start: &ebpf.Program{}},
		}},
	}
	i := &instrumenter{offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
		"library.Start": {{Symbol: "library.Start", Start: 0x10}},
	}}}

	resolved := i.gatherGoProbeGroupOffsets(group)
	require.Len(t, resolved, 1)
	assert.Equal(t, group.RequiresAll, resolved[0].group.RequiresAll)
	assert.Equal(t, group.RequiresAny, resolved[0].group.RequiresAny)
	assert.Equal(t, group.ConflictsAny, resolved[0].group.ConflictsAny)
	assert.Empty(t, resolved[0].copyID)
}

func TestGoFunctionCopyID(t *testing.T) {
	const symbol = "example.com/library.Function"

	copyID, ok := goFunctionCopyID(symbol, symbol)
	require.True(t, ok)
	assert.Empty(t, copyID)

	copyID, ok = goFunctionCopyID(symbol, "one/vendor/"+symbol)
	require.True(t, ok)
	assert.Equal(t, "one/vendor/", copyID)

	_, ok = goFunctionCopyID(symbol, "unrelated."+symbol)
	assert.False(t, ok)
}

// The libruby probes only correlate on Puma's own threads, so a Ruby process
// that is not running Puma must not be probed at all.
func TestMissingUprobeLibraryPrerequisite(t *testing.T) {
	puma := makeProcMaps(
		"/usr/local/lib/libruby.so.3.4.10",
		"/usr/local/bundle/gems/puma-6.6.1/lib/puma/puma_http11.so",
	)
	plainRuby := makeProcMaps("/usr/local/lib/libruby.so.3.4.10")

	missing, ok := missingUprobeLibraryPrerequisite("libruby", puma)
	assert.True(t, ok, "libruby is probed when puma_http11 is mapped")
	assert.Empty(t, missing)

	missing, ok = missingUprobeLibraryPrerequisite("libruby", plainRuby)
	assert.False(t, ok, "libruby is skipped when puma_http11 is absent")
	assert.Equal(t, "puma_http11", missing)

	missing, ok = missingUprobeLibraryPrerequisite("libssl.so", plainRuby)
	assert.True(t, ok, "libraries without a prerequisite are unaffected")
	assert.Empty(t, missing)
}

// Ruby 4.0 no longer routes the common Class#new path through
// rb_obj_call_init_kw, so the Puma correlation cannot succeed there. The
// generic tracer declares the library as "libruby[< 4.0]"; this covers how
// that annotation resolves. The tracer side is asserted in its own package.
func TestRubyUprobeLibraryIsGatedBelowRuby4(t *testing.T) {
	for _, tc := range []struct {
		name     string
		path     string
		selected bool
	}{
		{name: "ruby 3.3 is probed", path: "/usr/local/lib/libruby.so.3.3.12", selected: true},
		{name: "ruby 3.4 is probed", path: "/usr/local/lib/libruby.so.3.4.10", selected: true},
		{name: "ruby 4.0 is skipped", path: "/usr/local/lib/libruby.so.4.0.1", selected: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, selected, err := matchVersionedUprobeLibrary("libruby[< 4.0]", makeProcMaps(tc.path))
			require.NoError(t, err)
			assert.Equal(t, "libruby", base)
			assert.Equal(t, tc.selected, selected)
		})
	}
}

func TestMatchVersionedUprobeLibrary(t *testing.T) {
	maps := makeProcMaps(
		"/usr/local/lib/python3.11/lib-dynload/_asyncio.cpython-311-x86_64-linux-gnu.so",
		"/usr/lib/libpython3.14.so.1.0",
	)

	for _, tc := range []struct {
		name     string
		lib      string
		selected bool
		baseLib  string
		wantErr  string
	}{
		{
			name:     "unannotated library",
			lib:      "_asyncio",
			selected: true,
			baseLib:  "_asyncio",
		},
		{
			name:     "matching asyncio constraint",
			lib:      "_asyncio[< 3.12]",
			selected: true,
			baseLib:  "_asyncio",
		},
		{
			name:     "mismatching asyncio constraint",
			lib:      "_asyncio[>= 3.12]",
			selected: false,
			baseLib:  "_asyncio",
		},
		{
			name:     "matching libpython constraint",
			lib:      "libpython3.[>= 3.14]",
			selected: true,
			baseLib:  "libpython3.",
		},
		{
			name:    "invalid constraint",
			lib:     "_asyncio[>= version]",
			wantErr: "malformed constraint",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baseLib, selected, err := matchVersionedUprobeLibrary(tc.lib, maps)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.baseLib, baseLib)
			assert.Equal(t, tc.selected, selected)
		})
	}
}

func TestUprobeModulesRespectsVersionedLibraryAnnotations(t *testing.T) {
	i := &instrumenter{}
	maps := makeProcMaps("/usr/local/lib/python3.11/lib-dynload/_asyncio.cpython-311-x86_64-linux-gnu.so")
	tracer := stubTracer{
		uprobes: map[string]map[string][]*ebpfcommon.ProbeDesc{
			"_asyncio": {
				"_asyncio_Task___init__": {{}},
			},
			"_asyncio[< 3.12]": {
				"task_step_legacy": {{}},
			},
			"_asyncio[>= 3.12]": {
				"task_step": {{}},
			},
		},
	}

	modules := i.uprobeModules(&tracer, 123, maps, "/proc/123/exe", 42, slog.Default())

	require.Len(t, modules, 1)
	module := modules[42]
	require.NotNil(t, module)
	require.Len(t, module.probes, 2)

	selectedSymbols := map[string]struct{}{}
	for _, probeMap := range module.probes {
		for symbol := range probeMap {
			selectedSymbols[symbol] = struct{}{}
		}
	}

	assert.Contains(t, selectedSymbols, "_asyncio_Task___init__")
	assert.Contains(t, selectedSymbols, "task_step_legacy")
	assert.NotContains(t, selectedSymbols, "task_step")
}

func TestUprobesRecordsFallbackExecutableOnceForMultipleProbeMaps(t *testing.T) {
	pid := app.PID(os.Getpid())
	tracer := recordingStubTracer{
		stubTracer: stubTracer{uprobes: map[string]map[string][]*ebpfcommon.ProbeDesc{
			"missing-library-one": {
				"missing_symbol_one": {{}},
			},
			"missing-library-two": {
				"missing_symbol_two": {{}},
			},
		}},
	}
	i := instrumenter{modules: map[tracerModule]struct{}{}}

	require.NoError(t, i.uprobes(pid, &tracer, makeProcMaps("/irrelevant")))

	require.Len(t, tracer.recordedLibs, 1)
	assert.Contains(t, i.modules, tracerModule{tracer: &tracer, ino: tracer.recordedLibs[0]})
}

// a module that falls back to the executable can carry probes of several
// tracers: each of them must still attach its own, but only once
func TestUprobesInstrumentsSharedModuleForEveryTracer(t *testing.T) {
	pid := app.PID(os.Getpid())
	missingLibraryProbes := map[string]map[string][]*ebpfcommon.ProbeDesc{
		"missing-library": {
			"missing_symbol": {{}},
		},
	}
	first := recordingStubTracer{stubTracer: stubTracer{uprobes: missingLibraryProbes}}
	second := recordingStubTracer{stubTracer: stubTracer{uprobes: missingLibraryProbes}}
	i := instrumenter{modules: map[tracerModule]struct{}{}}

	require.NoError(t, i.uprobes(pid, &first, makeProcMaps("/irrelevant")))
	require.NoError(t, i.uprobes(pid, &second, makeProcMaps("/irrelevant")))
	require.NoError(t, i.uprobes(pid, &first, makeProcMaps("/irrelevant")))

	require.Len(t, first.recordedLibs, 1)
	assert.Equal(t, first.recordedLibs, second.recordedLibs)
}

type recordingStubTracer struct {
	stubTracer
	recordedLibs []uint64
}

func (s *recordingStubTracer) RecordInstrumentedLib(id uint64, _ []io.Closer) {
	s.recordedLibs = append(s.recordedLibs, id)
}

func TestResolveInstrPathFallsBackToExecutableWhenLibraryMissing(t *testing.T) {
	instrPath, ino, mappedPath, found := resolveInstrPath(123, "libmissing.so", nil, "/proc/123/exe", 42)

	assert.False(t, found)
	assert.Equal(t, "/proc/123/exe", instrPath)
	assert.Equal(t, uint64(42), ino)
	assert.Empty(t, mappedPath)
}

func TestResolveInstrPathUsesMappedPathWhenLibraryIsMapped(t *testing.T) {
	instrPath, ino, mappedPath, found := resolveInstrPath(123, "libjvm.so", makeProcMaps("/usr/lib/libjvm.so"), "/proc/123/exe", 42)

	assert.True(t, found)
	assert.Equal(t, "/usr/lib/libjvm.so", instrPath)
	assert.Equal(t, uint64(42), ino)
	assert.Equal(t, "/usr/lib/libjvm.so", mappedPath)
}

func TestUSDTIPMapPIDsIncludesNamespacedAliases(t *testing.T) {
	original := findNamespacedPids
	defer func() { findNamespacedPids = original }()

	findNamespacedPids = func(pid app.PID) ([]app.PID, error) {
		assert.Equal(t, app.PID(123), pid)
		return []app.PID{123, 1, 17}, nil
	}

	assert.Equal(t, []app.PID{123, 1, 17}, usdtIPMapPIDs(123))
}

func TestUSDTIPMapPIDsFallsBackToHostPID(t *testing.T) {
	original := findNamespacedPids
	defer func() { findNamespacedPids = original }()

	findNamespacedPids = func(pid app.PID) ([]app.PID, error) {
		assert.Equal(t, app.PID(123), pid)
		return nil, errors.New("can't read status")
	}

	assert.Equal(t, []app.PID{123}, usdtIPMapPIDs(123))
}

func TestUSDTLinkCloserDeletesIPMapEntriesAfterClosingLink(t *testing.T) {
	var calls []string
	linkCloser := closerFunc(func() error {
		calls = append(calls, "close-link")
		return nil
	})
	ipMap := &recordingUSDTIPMap{calls: &calls}
	keys := []obiUSDTIPKey{
		{PID: 123, IP: 0xabc},
		{PID: 1, IP: 0xabc},
	}

	closer := &usdtLinkCloser{
		link: linkCloser,
		cleanup: usdtIPMapCleanup{
			ipMap: ipMap,
			keys:  keys,
		},
	}

	require.NoError(t, closer.Close())
	require.NoError(t, closer.Close())

	assert.Equal(t, []string{"close-link", "delete-ip", "delete-ip"}, calls)
	assert.Equal(t, keys, ipMap.deleted)
}

func TestUSDTLinkCloserCloseIsConcurrentSafe(t *testing.T) {
	linkCloser := &countingCloser{}
	ipMap := &countingUSDTIPMap{}
	keys := []obiUSDTIPKey{
		{PID: 123, IP: 0xabc},
		{PID: 1, IP: 0xabc},
	}
	closer := &usdtLinkCloser{
		link: linkCloser,
		cleanup: usdtIPMapCleanup{
			ipMap: ipMap,
			keys:  keys,
		},
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range cap(errs) {
		wg.Go(func() {
			errs <- closer.Close()
		})
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}
	assert.Equal(t, int32(1), linkCloser.closes.Load())
	assert.Equal(t, int32(len(keys)), ipMap.deletes.Load())
}

type closerFunc func() error

func (f closerFunc) Close() error {
	return f()
}

type recordingUSDTIPMap struct {
	calls   *[]string
	deleted []obiUSDTIPKey
}

func (m *recordingUSDTIPMap) Delete(key any) error {
	ipKey, ok := key.(obiUSDTIPKey)
	if !ok {
		panic("unexpected USDT IP key type")
	}
	*m.calls = append(*m.calls, "delete-ip")
	m.deleted = append(m.deleted, ipKey)
	return nil
}

type countingCloser struct {
	closes atomic.Int32
}

func (c *countingCloser) Close() error {
	c.closes.Add(1)
	return nil
}

type orderedCloser struct {
	name   string
	closes *[]string
}

func (c orderedCloser) Close() error {
	*c.closes = append(*c.closes, c.name)
	return nil
}

func TestReverseCloserClosesLinksOnceInReverseOrderConcurrently(t *testing.T) {
	var closes []string
	closer := &reverseCloser{closers: []io.Closer{
		orderedCloser{name: "start", closes: &closes},
		orderedCloser{name: "ended", closes: &closes},
		orderedCloser{name: "activation", closes: &closes},
	}}

	const workers = 16
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			errs <- closer.Close()
		})
	}
	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}

	assert.Equal(t, []string{"activation", "ended", "start"}, closes)
}

type processScopedGoProbeRecorder struct {
	registeredKeys []ExecutableKey
	unregistered   []ExecutableKey
}

func (r *processScopedGoProbeRecorder) RegisterProcessScopedGoProbe(
	dev uint64,
	ino uint64,
	_ ebpfcommon.GoProbe,
) {
	r.registeredKeys = append(r.registeredKeys, ExecutableKey{Dev: dev, Ino: ino})
}

func (r *processScopedGoProbeRecorder) UnregisterProcessScopedGoProbes(dev, ino uint64) {
	r.unregistered = append(r.unregistered, ExecutableKey{Dev: dev, Ino: ino})
}

func TestProcessScopedGoProbeRegistrationIsDeferred(t *testing.T) {
	key := ExecutableKey{Dev: 5, Ino: 10}
	recorder := &processScopedGoProbeRecorder{}
	i := &instrumenter{
		key: key,
		processScopedGoProbes: []processScopedGoProbeRegistration{{
			tracer: recorder,
			probe: ebpfcommon.GoProbe{
				Symbol:        "newSpan",
				ProcessScoped: true,
			},
		}},
	}

	assert.Empty(t, recorder.registeredKeys)

	i.registerProcessScopedGoProbes(key)

	assert.Equal(t, []ExecutableKey{key}, recorder.registeredKeys)
}

func TestOptionalGoProbeGroupsRollBackOnce(t *testing.T) {
	linkCloser := &countingCloser{}
	groupCloser := &reverseCloser{closers: []io.Closer{linkCloser}}
	pt := &ProcessTracer{log: slog.Default()}
	i := &instrumenter{closables: []io.Closer{groupCloser, groupCloser}}

	pt.unlinkInstrumenter(i)
	pt.unlinkInstrumenter(i)

	assert.Equal(t, int32(1), linkCloser.closes.Load())
}

func TestProcessTracerCanLogBeforeRun(t *testing.T) {
	pt := NewProcessTracer(Generic, nil, &obi.Config{}, imetrics.NoopReporter{})
	fileInfo := exec.New(exec.Init{Dev: 5, Ino: 10})

	assert.NotPanics(t, func() {
		pt.UnlinkExecutable(fileInfo, 1)
	})
}

func TestStaleExecutableUnlinkPreservesReplacement(t *testing.T) {
	key := ExecutableKey{Dev: 5, Ino: 10}
	fileInfo := exec.New(exec.Init{Dev: key.Dev, Ino: key.Ino})
	oldCloser := &countingCloser{}
	newCloser := &countingCloser{}
	pt := &ProcessTracer{
		log:             slog.Default(),
		Instrumentables: map[ExecutableKey]*instrumenter{},
	}
	oldInstrumenter := &instrumenter{
		key:       key,
		closables: []io.Closer{oldCloser},
		modules:   map[tracerModule]struct{}{},
	}
	newInstrumenter := &instrumenter{
		key:       key,
		closables: []io.Closer{newCloser},
		modules:   map[tracerModule]struct{}{},
	}
	oldExecutable := &Instrumentable{FileInfo: fileInfo}
	newExecutable := &Instrumentable{FileInfo: fileInfo}

	pt.commitInstrumenter(oldInstrumenter, oldExecutable)
	pt.commitInstrumenter(newInstrumenter, newExecutable)

	assert.Equal(t, int32(1), oldCloser.closes.Load())
	assert.Equal(t, int32(0), newCloser.closes.Load())
	assert.NotEqual(t, oldExecutable.ExecutableGeneration, newExecutable.ExecutableGeneration)

	pt.UnlinkExecutable(fileInfo, oldExecutable.ExecutableGeneration)

	assert.Same(t, newInstrumenter, pt.Instrumentables[key])
	assert.Equal(t, int32(0), newCloser.closes.Load())

	pt.UnlinkExecutable(fileInfo, newExecutable.ExecutableGeneration)

	assert.NotContains(t, pt.Instrumentables, key)
	assert.Equal(t, int32(1), newCloser.closes.Load())
}

type executableScopedRecorder struct {
	stubTracer
	events []string
}

func (r *executableScopedRecorder) RegisterExecutable(*exec.FileInfo) {
	r.events = append(r.events, "register")
}

func (r *executableScopedRecorder) UnregisterExecutable(uint64, uint64) {
	r.events = append(r.events, "unregister")
}

func TestExecutableScopedStateFollowsReplacement(t *testing.T) {
	key := ExecutableKey{Dev: 5, Ino: 10}
	fileInfo := exec.New(exec.Init{Dev: key.Dev, Ino: key.Ino})
	recorder := &executableScopedRecorder{}
	pt := &ProcessTracer{
		log:             slog.Default(),
		Programs:        []Tracer{recorder},
		Instrumentables: map[ExecutableKey]*instrumenter{},
	}
	oldExecutable := &Instrumentable{FileInfo: fileInfo}
	newExecutable := &Instrumentable{FileInfo: fileInfo}

	pt.commitInstrumenter(&instrumenter{key: key, modules: map[tracerModule]struct{}{}}, oldExecutable)
	pt.commitInstrumenter(&instrumenter{key: key, modules: map[tracerModule]struct{}{}}, newExecutable)
	pt.UnlinkExecutable(fileInfo, oldExecutable.ExecutableGeneration)
	assert.Equal(t, []string{"register", "unregister", "register"}, recorder.events)

	pt.UnlinkExecutable(fileInfo, newExecutable.ExecutableGeneration)
	assert.Equal(t, []string{"register", "unregister", "register", "unregister"}, recorder.events)
}

func TestUprobeTargetSharesInstrumenterUntilLastExecutableUnlinks(t *testing.T) {
	firstKey := ExecutableKey{Dev: 5, Ino: 10}
	secondKey := ExecutableKey{Dev: 6, Ino: 20}
	const target = 0xffff000012345678
	resolver := &stubUprobeTargetResolver{targets: map[uint64]*goexec.Offsets{target: {}}}
	closer := &countingCloser{}
	shared := &instrumenter{
		key:          firstKey,
		uprobeTarget: target,
		closables:    []io.Closer{closer},
		modules:      map[tracerModule]struct{}{},
	}
	pt := &ProcessTracer{
		log:             slog.Default(),
		Programs:        []Tracer{resolver},
		Instrumentables: map[ExecutableKey]*instrumenter{},
	}
	first := &Instrumentable{FileInfo: exec.New(exec.Init{Dev: firstKey.Dev, Ino: firstKey.Ino})}
	second := &Instrumentable{FileInfo: exec.New(exec.Init{Dev: secondKey.Dev, Ino: secondKey.Ino})}

	pt.commitInstrumenter(shared, first)
	assert.Same(t, shared, pt.instrumenterForUprobeTarget(target))
	pt.commitInstrumenterForKey(secondKey, shared, second)

	pt.UnlinkExecutable(first.FileInfo, first.ExecutableGeneration)
	assert.Equal(t, int32(0), closer.closes.Load())
	assert.Same(t, shared, pt.Instrumentables[secondKey])
	assert.Contains(t, resolver.targets, uint64(target))

	pt.UnlinkExecutable(second.FileInfo, second.ExecutableGeneration)
	assert.Equal(t, int32(1), closer.closes.Load())
	assert.Empty(t, resolver.targets)
}

func TestDifferentUprobeTargetsDoNotShareInstrumenters(t *testing.T) {
	const firstTarget, secondTarget = uint64(0xffff000000000100), uint64(0xffff000000000200)
	first := &instrumenter{uprobeTarget: firstTarget}
	second := &instrumenter{uprobeTarget: secondTarget}
	pt := &ProcessTracer{
		Instrumentables: map[ExecutableKey]*instrumenter{
			{Dev: 1, Ino: 10}: first,
			{Dev: 2, Ino: 10}: second,
		},
	}

	assert.Same(t, first, pt.instrumenterForUprobeTarget(firstTarget))
	assert.Same(t, second, pt.instrumenterForUprobeTarget(secondTarget))
	assert.NotSame(t,
		pt.instrumenterForUprobeTarget(firstTarget),
		pt.instrumenterForUprobeTarget(secondTarget),
	)
}

func TestResolveUprobeTarget(t *testing.T) {
	resolver := &stubUprobeTargetResolver{target: 11}
	pt := &ProcessTracer{log: slog.Default(), Type: Go, Programs: []Tracer{resolver}}
	offsets := &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
		goUprobeTargetProbeSymbol: {{Start: 123}},
	}}

	target, err := pt.resolveUprobeTarget(nil, "/proc/123/exe", offsets)

	require.NoError(t, err)
	assert.Equal(t, uint64(11), target)
	assert.Equal(t, uint64(123), resolver.offset)
	assert.Equal(t, []string{"/proc/123/exe"}, resolver.paths)
}

func TestResolveUprobeTargetWithoutNewproc1(t *testing.T) {
	resolver := &stubUprobeTargetResolver{target: 11}
	pt := &ProcessTracer{log: slog.Default(), Type: Go, Programs: []Tracer{resolver}}
	offsets := &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
		"net/http.serverHandler.ServeHTTP": {{Start: 456}},
	}}

	_, err := pt.resolveUprobeTarget(nil, "/proc/123/exe", offsets)

	require.NoError(t, err)
	assert.Equal(t, uint64(456), resolver.offset)
}

func TestUprobeTargetIsRemovedWhenNoGoProbeAttaches(t *testing.T) {
	const target = 0xffff000012345678
	pt, resolver := newUprobeTargetTestTracer(t, target)
	file, ie := startUprobeTargetTestProcess(t, resolver)

	require.NoError(t, pt.NewExecutableFile(file, ie))

	assert.Equal(t, 1, resolver.sets)
	assert.Empty(t, resolver.targets)
	assert.Nil(t, pt.instrumenterForUprobeTarget(target))
}

func TestFailedAttachmentKeepsUprobeTargetOfSharedInstrumenter(t *testing.T) {
	const target = 0xffff000012345678
	ownerKey := ExecutableKey{Dev: 5, Ino: 10}
	pt, resolver := newUprobeTargetTestTracer(t, target)
	owner := &instrumenter{key: ownerKey, uprobeTarget: target}
	pt.Instrumentables[ownerKey] = owner
	ownerOffsets := &goexec.Offsets{}
	resolver.targets[target] = ownerOffsets
	file, ie := startUprobeTargetTestProcess(t, resolver)
	// the process is gone when its libraries are inspected
	resolver.onResolve = resolver.stopProcess

	require.Error(t, pt.NewExecutableFile(file, ie))

	assert.Len(t, resolver.targets, 1)
	assert.Same(t, ownerOffsets, resolver.targets[target])
	assert.Equal(t, map[ExecutableKey]*instrumenter{ownerKey: owner}, pt.Instrumentables)
}

func newUprobeTargetTestTracer(t *testing.T, target uint64) (*ProcessTracer, *stubUprobeTargetResolver) {
	t.Helper()
	resolver := &stubUprobeTargetResolver{target: target, targets: map[uint64]*goexec.Offsets{}}
	pt := NewProcessTracer(Go, []Tracer{resolver}, &obi.Config{}, imetrics.NoopReporter{})
	pt.Instrumentables = map[ExecutableKey]*instrumenter{}
	t.Cleanup(func() { require.NoError(t, pt.Close()) })
	return pt, resolver
}

func startUprobeTargetTestProcess(t *testing.T, resolver *stubUprobeTargetResolver) (*os.File, *Instrumentable) {
	t.Helper()
	cmd := osexec.Command("sleep", "60")
	require.NoError(t, cmd.Start())
	resolver.stopProcess = sync.OnceFunc(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	t.Cleanup(resolver.stopProcess)

	path := fmt.Sprintf("/proc/%d/exe", cmd.Process.Pid)
	file, err := os.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = file.Close() })
	return file, &Instrumentable{
		FileInfo: exec.New(exec.Init{Pid: app.PID(cmd.Process.Pid), ProExeLinkPath: path, Dev: 6, Ino: 20}),
		Offsets: &goexec.Offsets{Funcs: map[string][]goexec.FuncOffsets{
			goUprobeTargetProbeSymbol: {{Start: 123}},
		}},
	}
}

func TestNewExecutableFileFailsWithoutUprobeTarget(t *testing.T) {
	pt, resolver := newUprobeTargetTestTracer(t, 0)
	resolver.err = errors.New("resolver unavailable")
	file, ie := startUprobeTargetTestProcess(t, resolver)

	require.ErrorIs(t, pt.NewExecutableFile(file, ie), resolver.err)

	assert.Zero(t, resolver.sets)
	assert.Empty(t, pt.Instrumentables)
}

func TestNewExecutableFileRetriesFailedOffsets(t *testing.T) {
	pt, resolver := newUprobeTargetTestTracer(t, 0xffff000012345678)
	resolver.setErr = errors.New("map is full")
	file, ie := startUprobeTargetTestProcess(t, resolver)

	require.ErrorIs(t, pt.NewExecutableFile(file, ie), resolver.setErr)
	assert.Empty(t, pt.Instrumentables)

	resolver.setErr = nil
	require.NoError(t, pt.NewExecutableFile(file, ie))
	assert.Equal(t, 2, resolver.sets)
}

type countingUSDTIPMap struct {
	deletes atomic.Int32
}

func (m *countingUSDTIPMap) Delete(any) error {
	m.deletes.Add(1)
	return nil
}

func TestVersionFromPath(t *testing.T) {
	for _, tc := range []struct {
		path    string
		version string
		found   bool
	}{
		{
			path:    "/usr/local/lib/python3.11/lib-dynload/_asyncio.cpython-311-x86_64-linux-gnu.so",
			version: "3.11.0",
			found:   true,
		},
		{
			path:    "/usr/lib/libpython3.14.so.1.0",
			version: "3.14.0",
			found:   true,
		},
		{
			path:    "/usr/lib64/libssl.so.3",
			version: "3.0.0",
			found:   true,
		},
		{
			path:    "/usr/lib/libssl.so.3",
			version: "3.0.0",
			found:   true,
		},
		{
			path:  "/opt/runtime/current/module.so",
			found: false,
		},
	} {
		t.Run(tc.path, func(t *testing.T) {
			v, found := versionFromPath(tc.path)
			assert.Equal(t, tc.found, found)
			if tc.found {
				require.NotNil(t, v)
				assert.Equal(t, tc.version, v.String())
			}
		})
	}
}

func makeProcMaps(paths ...string) []*procfs.ProcMap {
	maps := make([]*procfs.ProcMap, 0, len(paths))
	for _, path := range paths {
		maps = append(maps, &procfs.ProcMap{
			Pathname: path,
			Perms:    &procfs.ProcMapPermissions{Execute: true},
		})
	}

	return maps
}

// countingReporter is a minimal imetrics.Reporter test double that only
// records InstrumentationError calls, sufficient for gatherGoOffsets tests.
// It embeds imetrics.NoopReporter so the rest of the Reporter surface stays a no-op.
type countingReporter struct {
	imetrics.NoopReporter
	errors map[string]int
}

func (r *countingReporter) InstrumentationError(_ string, errorType string) {
	if r.errors == nil {
		r.errors = map[string]int{}
	}
	r.errors[errorType]++
}

type stubTracer struct {
	uprobes  map[string]map[string][]*ebpfcommon.ProbeDesc
	goProbes map[string][]*ebpfcommon.ProbeDesc
}

type stubUprobeTargetResolver struct {
	stubTracer
	target      uint64
	paths       []string
	offset      uint64
	err         error
	setErr      error
	onResolve   func()
	stopProcess func()
	targets     map[uint64]*goexec.Offsets
	sets        int
}

func (s *stubUprobeTargetResolver) ResolveUprobeTarget(
	_ *link.Executable,
	path string,
	offset uint64,
) (uint64, error) {
	s.paths = append(s.paths, path)
	s.offset = offset
	if s.onResolve != nil {
		s.onResolve()
	}
	return s.target, s.err
}

func (s *stubUprobeTargetResolver) SetUprobeTargetOffsets(target uint64, offsets *goexec.Offsets) error {
	s.sets++
	if s.setErr != nil {
		return s.setErr
	}
	s.targets[target] = offsets
	return nil
}

func (s *stubUprobeTargetResolver) RemoveUprobeTargetOffsets(target uint64) {
	delete(s.targets, target)
}

func (s *stubTracer) AllowPID(app.PID, uint32, *exec.FileInfo)               {}
func (s *stubTracer) BlockPID(app.PID, uint32)                               {}
func (s *stubTracer) LoadSpecs() ([]*ebpfcommon.SpecBundle, error)           { return nil, nil }
func (s *stubTracer) AddCloser(...io.Closer)                                 {}
func (s *stubTracer) KProbes() map[string]ebpfcommon.ProbeDesc               { return nil }
func (s *stubTracer) Tracepoints() map[string]ebpfcommon.ProbeDesc           { return nil }
func (s *stubTracer) GoProbes() map[string][]*ebpfcommon.ProbeDesc           { return s.goProbes }
func (s *stubTracer) UProbes() map[string]map[string][]*ebpfcommon.ProbeDesc { return s.uprobes }
func (s *stubTracer) USDTProbes() map[string][]*ebpfcommon.USDTProbeDesc     { return nil }
func (s *stubTracer) SocketFilters() []*ebpf.Program                         { return nil }
func (s *stubTracer) SockMsgs() []ebpfcommon.SockMsg                         { return nil }
func (s *stubTracer) SockOps() []ebpfcommon.SockOps                          { return nil }
func (s *stubTracer) Iters() []*ebpfcommon.Iter                              { return nil }
func (s *stubTracer) Tracing() []*ebpfcommon.Tracing                         { return nil }
func (s *stubTracer) RecordInstrumentedLib(uint64, []io.Closer)              {}
func (s *stubTracer) AddInstrumentedLibRef(uint64)                           {}
func (s *stubTracer) AlreadyInstrumentedLib(uint64) bool                     { return false }
func (s *stubTracer) UnlinkInstrumentedLib(uint64)                           {}
func (s *stubTracer) RegisterOffsets(*exec.FileInfo, *goexec.Offsets)        {}
func (s *stubTracer) ProcessBinary(*exec.FileInfo)                           {}
func (s *stubTracer) Required() bool                                         { return false }
func (s *stubTracer) SetEventContext(*ebpfcommon.EBPFEventContext)           {}
func (s *stubTracer) Capabilities() ebpfcommon.TracerCapability              { return 0 }
func (s *stubTracer) Close() error                                           { return nil }
func (s *stubTracer) Run(context.Context, *ebpfcommon.EBPFEventContext, *msg.Queue[[]request.Span]) {
}

func TestDedupModuleProbes(t *testing.T) {
	// Distinct programs act as identities; dedup compares pointer equality.
	pA := &ebpf.Program{}
	pB := &ebpf.Program{}
	pC := &ebpf.Program{}

	descA := &ebpfcommon.ProbeDesc{Start: pA}
	descB := &ebpfcommon.ProbeDesc{Start: pB}
	descC := &ebpfcommon.ProbeDesc{Start: pC}

	t.Run("no existing modules keeps everything", func(t *testing.T) {
		pMap := map[string][]*ebpfcommon.ProbeDesc{"uv_fs_access": {descA}}
		got := dedupModuleProbes(nil, pMap)
		require.Len(t, got, 1)
		assert.Equal(t, []*ebpfcommon.ProbeDesc{descA}, got["uv_fs_access"])
	})

	t.Run("same symbol and program is dropped", func(t *testing.T) {
		// "node" and "libuv.so" both resolve to the executable and carry the
		// same probe on the same symbol: the second must be filtered out.
		existing := []map[string][]*ebpfcommon.ProbeDesc{
			{"uv_fs_access": {descA}},
		}
		pMap := map[string][]*ebpfcommon.ProbeDesc{"uv_fs_access": {descA}}
		got := dedupModuleProbes(existing, pMap)
		assert.Empty(t, got)
	})

	t.Run("same substring and program is dropped", func(t *testing.T) {
		desc := &ebpfcommon.ProbeDesc{Start: pA, SymbolMatcher: ebpfcommon.SymbolMatcherContains}
		existing := []map[string][]*ebpfcommon.ProbeDesc{
			{"uv_fs": {desc}},
		}
		pMap := map[string][]*ebpfcommon.ProbeDesc{"uv_fs": {desc}}
		assert.Empty(t, dedupModuleProbes(existing, pMap))
	})

	t.Run("same symbol but different program is kept", func(t *testing.T) {
		existing := []map[string][]*ebpfcommon.ProbeDesc{
			{"uv_fs_access": {descA}},
		}
		pMap := map[string][]*ebpfcommon.ProbeDesc{"uv_fs_access": {descB}}
		got := dedupModuleProbes(existing, pMap)
		require.Len(t, got, 1)
		assert.Equal(t, []*ebpfcommon.ProbeDesc{descB}, got["uv_fs_access"])
	})

	t.Run("different symbol is kept", func(t *testing.T) {
		existing := []map[string][]*ebpfcommon.ProbeDesc{
			{"uv_fs_access": {descA}},
		}
		pMap := map[string][]*ebpfcommon.ProbeDesc{"SSL_read": {descA}}
		got := dedupModuleProbes(existing, pMap)
		require.Len(t, got, 1)
		assert.Equal(t, []*ebpfcommon.ProbeDesc{descA}, got["SSL_read"])
	})

	t.Run("partial overlap keeps only the new descriptors", func(t *testing.T) {
		existing := []map[string][]*ebpfcommon.ProbeDesc{
			{"uv_fs_access": {descA}},
		}
		// descA is a duplicate, descC is new for the same symbol.
		pMap := map[string][]*ebpfcommon.ProbeDesc{"uv_fs_access": {descA, descC}}
		got := dedupModuleProbes(existing, pMap)
		require.Len(t, got, 1)
		assert.Equal(t, []*ebpfcommon.ProbeDesc{descC}, got["uv_fs_access"])
	})
}

func TestUprobeModulesPreservesDifferentSymbolMatchers(t *testing.T) {
	elfFile := instrumenterFixtureELF(t)

	start, end := &ebpf.Program{}, &ebpf.Program{}
	exact := &ebpfcommon.ProbeDesc{Start: start, End: end, SymbolMatcher: ebpfcommon.SymbolMatcherExact}
	substring := &ebpfcommon.ProbeDesc{
		Start: start, End: end, SymbolMatcher: ebpfcommon.SymbolMatcherContains, Required: true,
	}
	tracer := stubTracer{
		uprobes: map[string]map[string][]*ebpfcommon.ProbeDesc{
			"exact-library":     {"setprogna": {exact}},
			"substring-library": {"setprogna": {substring}},
		},
	}
	i := &instrumenter{}
	const exeIno = 42
	modules := i.uprobeModules(&tracer, 123, nil, "libbsd.so", exeIno, slog.Default())
	require.Len(t, modules, 1)
	module := modules[exeIno]
	require.NotNil(t, module)
	require.Len(t, module.probes, 2)

	errs, err := gatherOffsetsImpl(elfFile, module.probes, module.instrPath, slog.Default())
	require.NoError(t, err)
	require.Len(t, errs, len(module.probes))
	for _, probeErr := range errs {
		require.NoError(t, probeErr)
	}
	assert.True(t, exact.Skip)
	assert.False(t, substring.Skip)
	expected := expectedValues()["setprogname"]
	assert.Equal(t, expected.startOffset, substring.StartOffset)
	assert.Equal(t, expected.returnOffsets, substring.ReturnOffsets)
}

func TestSetupOtelBPFFSPathFallsBackToInternalMaps(t *testing.T) {
	bpffsPath := filepath.Join(t.TempDir(), "not-a-directory")
	require.NoError(t, os.WriteFile(bpffsPath, nil, 0o600))

	const maxEntries = 1 << 14
	spec := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{
		"traces_ctx_v1": {
			Type:       ebpf.LRUHash,
			MaxEntries: maxEntries,
			Pinning:    ebpf.PinByName,
		},
	}}
	pt := &ProcessTracer{bpffsPath: bpffsPath}

	assert.Empty(t, pt.setupOtelBPFFSPath([]*ebpfcommon.SpecBundle{{Spec: spec}}))
	assert.Equal(t, ebpfconvenience.PinInternal, spec.Maps["traces_ctx_v1"].Pinning)
	assert.Equal(t, uint32(maxEntries), spec.Maps["traces_ctx_v1"].MaxEntries)
}

func TestMakeOtelBPFFSPathRejectsInaccessibleExistingDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permission checks")
	}

	bpffsPath := t.TempDir()
	otelPath := filepath.Join(bpffsPath, "otel")
	require.NoError(t, os.Mkdir(otelPath, 0o000))

	pt := &ProcessTracer{bpffsPath: bpffsPath}
	_, err := pt.makeOtelBPFFSPath()

	require.ErrorContains(t, err, "accessing bpffs otel path")
}

func TestGatherOffsetsWithExactAndSubstringMatchers(t *testing.T) {
	elfFile := instrumenterFixtureELF(t)

	probes := probeDescMap{
		"setprogname": {{SymbolMatcher: ebpfcommon.SymbolMatcherExact, Required: true}},
		"setprogna": {
			{SymbolMatcher: ebpfcommon.SymbolMatcherExact},
			{SymbolMatcher: ebpfcommon.SymbolMatcherContains, Required: true},
		},
		"setprognam":        {{SymbolMatcher: ebpfcommon.SymbolMatcherContains, Required: true}},
		"missing_substring": {{SymbolMatcher: ebpfcommon.SymbolMatcherContains}},
	}
	errs, err := gatherOffsetsImpl(elfFile, []map[string][]*ebpfcommon.ProbeDesc{probes}, "libbsd.so", slog.Default())
	require.NoError(t, err)
	require.Equal(t, []error{nil}, errs)
	assert.True(t, probes["setprogna"][0].Skip)
	assert.True(t, probes["missing_substring"][0].Skip)
	expected := expectedValues()["setprogname"]
	for _, probe := range []*ebpfcommon.ProbeDesc{probes["setprogname"][0], probes["setprogna"][1], probes["setprognam"][0]} {
		assert.False(t, probe.Skip)
		assert.Equal(t, expected.startOffset, probe.StartOffset)
		assert.Equal(t, expected.returnOffsets, probe.ReturnOffsets)
	}
}

func TestGatherOffsetsReusesSubstringMatch(t *testing.T) {
	elfFile := instrumenterFixtureELF(t)
	const substring = "setpro"

	var matchedName string
	matchedNames := map[string]struct{}{}
	for _, symbols := range []func() ([]elf.Symbol, error){elfFile.Symbols, elfFile.DynamicSymbols} {
		syms, err := symbols()
		if errors.Is(err, elf.ErrNoSymbols) {
			continue
		}
		require.NoError(t, err)
		for _, sym := range syms {
			if elf.ST_TYPE(sym.Info) == elf.STT_FUNC && strings.Contains(sym.Name, substring) {
				matchedName = sym.Name
				matchedNames[sym.Name] = struct{}{}
			}
		}
	}
	require.GreaterOrEqual(t, len(matchedNames), 2)

	exact := &ebpfcommon.ProbeDesc{Required: true}
	entry := &ebpfcommon.ProbeDesc{
		Start: &ebpf.Program{}, SymbolMatcher: ebpfcommon.SymbolMatcherContains, Required: true,
	}
	exit := &ebpfcommon.ProbeDesc{
		End: &ebpf.Program{}, SymbolMatcher: ebpfcommon.SymbolMatcherContains, Required: true,
	}
	another := &ebpfcommon.ProbeDesc{SymbolMatcher: ebpfcommon.SymbolMatcherContains, Required: true}
	missingExact := &ebpfcommon.ProbeDesc{}
	probeMaps := []map[string][]*ebpfcommon.ProbeDesc{
		{matchedName: {exact}, substring: {missingExact, entry, exit}},
		{substring: {another}},
	}
	for range 20 {
		errs, err := gatherOffsetsImpl(elfFile, probeMaps, "libbsd.so", slog.Default())
		require.NoError(t, err)
		require.Equal(t, []error{nil, nil}, errs)
		require.True(t, missingExact.Skip)
		for _, probe := range []*ebpfcommon.ProbeDesc{entry, exit, another} {
			require.False(t, probe.Skip)
			require.Equal(t, exact.StartOffset, probe.StartOffset)
			require.Equal(t, exact.ReturnOffsets, probe.ReturnOffsets)
		}
	}
}

func instrumenterFixtureELF(t *testing.T) *elf.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "libbsd.so")
	require.NoError(t, os.WriteFile(path, testData(), 0o600))
	f, err := elf.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.Close()) })
	return f
}

func TestInstrumentUSDTProbeDistinguishesAbsenceFromErrors(t *testing.T) {
	probe := &ebpfcommon.USDTProbeDesc{
		Provider:    "hotspot",
		Name:        "mem__pool__gc__begin",
		Program:     &ebpf.Program{},
		SpecsMap:    &ebpf.Map{},
		IPMap:       &ebpf.Map{},
		SpecManager: &ebpfcommon.USDTSpecManager{},
	}
	malformedELF := &elf.File{Sections: []*elf.Section{{
		SectionHeader: elf.SectionHeader{Name: ".note.stapsdt", Type: elf.SHT_PROGBITS},
	}}}

	for _, tc := range []struct {
		name   string
		file   *elf.File
		probe  *ebpfcommon.USDTProbeDesc
		absent bool
	}{
		{"absent", instrumenterFixtureELF(t), probe, true},
		{"malformed notes", malformedELF, probe, false},
		{"missing setup", nil, &ebpfcommon.USDTProbeDesc{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := &instrumenter{}
			closers, err := i.instrumentUSDTProbe(nil, "", tc.file, 0, 0, nil, "", tc.probe)
			require.Error(t, err)
			assert.Empty(t, closers)
			assert.Equal(t, tc.absent, errors.Is(err, errUSDTProbeNotFound))
		})
	}
}

func TestUSDTFallbackAddressesResolvesEveryPresentSymbol(t *testing.T) {
	values := expectedValues()
	fallback := &ebpfcommon.USDTFallback{Probes: []ebpfcommon.USDTFallbackProbe{
		{Symbols: []string{"setprogname", "missing_symbol", "fparseln"}},
		{Symbols: []string{"missing_symbol", "strunvis"}},
	}}

	addresses, err := usdtFallbackAddresses(instrumenterFixtureELF(t), fallback)
	require.NoError(t, err)

	assert.Equal(t, [][]uint64{
		{values["fparseln"].startOffset, values["setprogname"].startOffset},
		{values["strunvis"].startOffset},
	}, addresses)
}

func TestUSDTFallbackAddressesMatchesSymbolSuffix(t *testing.T) {
	values := expectedValues()
	fallback := &ebpfcommon.USDTFallback{Probes: []ebpfcommon.USDTFallbackProbe{
		{Symbols: []string{"fparseln"}, SymbolSuffix: "proctitle_init"},
		{Symbols: []string{"setprogname"}, SymbolSuffix: "setprogname"},
	}}

	addresses, err := usdtFallbackAddresses(instrumenterFixtureELF(t), fallback)
	require.NoError(t, err)

	assert.Equal(t, [][]uint64{
		{values["fparseln"].startOffset, values["setproctitle_init"].startOffset},
		{values["setprogname"].startOffset},
	}, addresses)
}

func TestUSDTFallbackAddressesMatchesSymbolPrefix(t *testing.T) {
	values := expectedValues()
	fallback := &ebpfcommon.USDTFallback{Probes: []ebpfcommon.USDTFallbackProbe{
		{SymbolPrefix: "setprog"},
		{Symbols: []string{"fparseln"}, SymbolPrefix: "setproctitle_init"},
	}}

	addresses, err := usdtFallbackAddresses(instrumenterFixtureELF(t), fallback)
	require.NoError(t, err)
	assert.Equal(t, [][]uint64{
		{values["setprogname"].startOffset},
		{values["fparseln"].startOffset, values["setproctitle_init"].startOffset},
	}, addresses)
}

func TestUSDTFallbackProbeMatchesGCSignatures(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		name   string
		want   bool
	}{
		{"_ZN15GCMemoryManager8gc_beginE", "_ZN15GCMemoryManager8gc_beginEbbb", true},
		{"_ZN15GCMemoryManager8gc_beginE", "_ZN15GCMemoryManager8gc_beginEbbbb", true},
		{"_ZN15GCMemoryManager6gc_endE", "_ZN15GCMemoryManager6gc_endEbbbbN7GCCause5CauseEb", true},
		{"_ZN15GCMemoryManager6gc_endE", "_ZN15GCMemoryManager6gc_endEbbbbN7GCCause5CauseEbPKc", true},
		{"_ZN15GCMemoryManager6gc_endE", "_ZN15GCMemoryManager6gc_endEv", true},
		{"_ZN15GCMemoryManager8gc_beginE", "_ZN15GCMemoryManager14gc_begin_extraEv", false},
		{"_ZN15GCMemoryManager6gc_endE", "_ZN15GCMemoryManager12gc_end_extraEv", false},
		{"_ZN15GCMemoryManager6gc_endE", "_ZN15GCMemoryManager8gc_beginEbbb", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := ebpfcommon.USDTFallbackProbe{SymbolPrefix: tc.prefix}
			assert.Equal(t, tc.want, usdtFallbackProbeMatches(probe, tc.name))
		})
	}
}

func TestUSDTFallbackAddressesFailsWhenAProbeResolvesNoSymbol(t *testing.T) {
	fallback := &ebpfcommon.USDTFallback{Probes: []ebpfcommon.USDTFallbackProbe{
		{Symbols: []string{"setprogname"}},
		{Symbols: []string{"missing_symbol"}},
	}}

	_, err := usdtFallbackAddresses(instrumenterFixtureELF(t), fallback)
	require.ErrorContains(t, err, "missing_symbol")
}
