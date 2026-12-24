// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package kprobe

import (
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
)

func TestExtractTrampolineTemplates(t *testing.T) {
	keep := map[string]*ebpf.ProgramSpec{
		"entry":               {Type: ebpf.Kprobe},
		"exit":                {Type: ebpf.Kprobe},
		"plain":               {Type: ebpf.Kprobe},
		"bound":               {Type: ebpf.Kprobe},
		"bound_tracing":       {Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry, AttachTo: "tcp_sendmsg"},
		"other":               {Type: ebpf.Kprobe},
		"other_tracing":       {Type: ebpf.Tracing, AttachType: ebpf.AttachTraceRawTp},
		"wrong":               {Type: ebpf.Kprobe},
		"wrong_tracing":       {Type: ebpf.Kprobe, AttachType: ebpf.AttachTraceFExit},
		"orphan_tracing":      {Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry},
		"socket":              {Type: ebpf.SocketFilter},
		"socket_tracing":      {Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry},
		"plain_tracing_extra": {Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry},
	}
	spec := &ebpf.CollectionSpec{Programs: maps.Clone(keep)}
	entry := &ebpf.ProgramSpec{Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry}
	exit := &ebpf.ProgramSpec{Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFExit}
	spec.Programs["entry_tracing"] = entry
	spec.Programs["exit_tracing"] = exit

	templates := ExtractTrampolineTemplates(spec)
	require.Len(t, templates, 2)
	require.Same(t, entry, templates["entry"])
	require.Same(t, exit, templates["exit"])
	require.Equal(t, keep, spec.Programs)
	require.Empty(t, ExtractTrampolineTemplates(spec))
}

func testTrampolines(prog *ebpf.Program, attach func(string) (io.Closer, error)) Trampolines {
	return Trampolines{probes: map[*ebpf.Program]func(string) (io.Closer, error){prog: attach}}
}

func TestTrampolinesAttach(t *testing.T) {
	useTestMonitor(t)
	prog := &ebpf.Program{}
	prefixed := syscallPrefix() + "sys_connect"
	tracingLink, fallbackLink := &countedLink{}, &countedLink{}
	for _, tc := range []struct {
		name, symbol            string
		tracingErr, fallbackErr error
		wantCalls               []string
		wantLink                *countedLink
	}{
		{name: "ordinary function", symbol: "tcp_sendmsg", wantCalls: []string{"tcp_sendmsg"}, wantLink: tracingLink},
		{name: "syscall", symbol: "sys_connect", wantCalls: []string{prefixed}, wantLink: tracingLink},
		{name: "already prefixed", symbol: prefixed, wantCalls: []string{prefixed}, wantLink: tracingLink},
		{name: "unsupported", symbol: "sys_connect", tracingErr: ebpf.ErrNotSupported, wantCalls: []string{prefixed, "kprobe"}, wantLink: fallbackLink},
		{name: "attach denied", symbol: "sys_connect", tracingErr: unix.EPERM, wantCalls: []string{prefixed, "kprobe"}, wantLink: fallbackLink},
		{name: "both fail", symbol: "sys_connect", tracingErr: unix.EINVAL, fallbackErr: unix.ENOENT, wantCalls: []string{prefixed, "kprobe"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			tr := testTrampolines(prog, func(target string) (io.Closer, error) {
				calls = append(calls, target)
				if tc.tracingErr != nil {
					return nil, tc.tracingErr
				}
				return tracingLink, nil
			})
			got, err := tr.Attach(tc.symbol, prog, func(symbol string, p *ebpf.Program) (io.Closer, error) {
				require.Same(t, prog, p)
				require.Equal(t, tc.symbol, symbol)
				calls = append(calls, "kprobe")
				if tc.fallbackErr != nil {
					return nil, tc.fallbackErr
				}
				return fallbackLink, nil
			})
			require.ErrorIs(t, err, tc.fallbackErr)
			require.Equal(t, tc.wantCalls, calls)
			if tc.wantLink == nil {
				require.Nil(t, got)
			} else {
				require.Same(t, tc.wantLink, got)
			}
		})
	}
}

func TestTrampolinesUnregisteredProgram(t *testing.T) {
	useTestMonitor(t)
	other := testTrampolines(&ebpf.Program{}, func(string) (io.Closer, error) {
		t.Fatal("tried another program's trampoline")
		return nil, nil
	})
	for _, tr := range []Trampolines{{}, other} {
		prog := &ebpf.Program{}
		want := &countedLink{}
		got, err := tr.Attach("sys_connect", prog, func(symbol string, p *ebpf.Program) (io.Closer, error) {
			require.Equal(t, "sys_connect", symbol)
			require.Same(t, prog, p)
			return want, nil
		})
		require.NoError(t, err)
		require.Same(t, want, got)
	}
}

func TestTrampolinesSharedProgram(t *testing.T) {
	useTestMonitor(t)
	prog := &ebpf.Program{}
	tr := testTrampolines(prog, func(target string) (io.Closer, error) {
		if target == syscallPrefix()+"sys_accept" {
			return nil, unix.EINVAL
		}
		require.Equal(t, syscallPrefix()+"sys_accept4", target)
		return nopCloser{}, nil
	})
	var fallbacks []string
	for _, symbol := range []string{"sys_accept", "sys_accept4"} {
		_, err := tr.Attach(symbol, prog, func(name string, _ *ebpf.Program) (io.Closer, error) {
			fallbacks = append(fallbacks, name)
			return nopCloser{}, nil
		})
		require.NoError(t, err)
	}
	require.Equal(t, []string{"sys_accept"}, fallbacks)
}

func TestTrampolinesLivepatch(t *testing.T) {
	const symbol = "sys_connect"
	target := syscallPrefix() + symbol
	for _, tc := range []struct {
		name, patchedSymbol, enabled, transition string
		wantFallback                             bool
	}{
		{name: "no livepatch directory"},
		{name: "unrelated patch", patchedSymbol: "tcp_sendmsg", enabled: "1", transition: "0"},
		{name: "disabled", patchedSymbol: target, enabled: "0", transition: "0"},
		{name: "transitioning", patchedSymbol: target, enabled: "1", transition: "1"},
		{name: "active", patchedSymbol: target, enabled: "1", transition: "0", wantFallback: true},
		{name: "invalid status", patchedSymbol: target, enabled: "invalid", transition: "0", wantFallback: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := useTestMonitor(t)
			if tc.patchedSymbol == "" {
				m.patchDir = filepath.Join(m.patchDir, "absent")
			} else {
				dir := addTestLivepatch(t, m.patchDir, "patch", tc.patchedSymbol)
				writePatchAttribute(t, dir, "enabled", tc.enabled)
				writePatchAttribute(t, dir, "transition", tc.transition)
			}
			prog := &ebpf.Program{}
			tr := testTrampolines(prog, func(name string) (io.Closer, error) {
				require.False(t, tc.wantFallback)
				require.Equal(t, target, name)
				return nopCloser{}, nil
			})
			got, err := tr.Attach(symbol, prog, func(name string, p *ebpf.Program) (io.Closer, error) {
				require.True(t, tc.wantFallback)
				require.Equal(t, symbol, name)
				require.Same(t, prog, p)
				return nopCloser{}, nil
			})
			require.NoError(t, err)
			require.NotNil(t, got)
		})
	}
}

func TestTrampolinesTraceFSFallback(t *testing.T) {
	useTestMonitor(t)
	for _, ret := range []bool{false, true} {
		t.Run(fmt.Sprintf("return=%t", ret), func(t *testing.T) {
			restoreAttachments(t)
			prog := &ebpf.Program{}
			var calls []string
			tr := testTrampolines(prog, func(target string) (io.Closer, error) {
				calls = append(calls, "trampoline")
				require.Equal(t, syscallPrefix()+"sys_connect", target)
				return nil, unix.EINVAL
			})
			attachPMU = func(symbol string, p *ebpf.Program, gotRet bool) (io.Closer, error) {
				calls = append(calls, "pmu")
				require.Equal(t, "sys_connect", symbol)
				require.Same(t, prog, p)
				require.Equal(t, ret, gotRet)
				return nil, unix.EACCES
			}
			want := &countedLink{}
			attachTraceFSEvent = func(p *ebpf.Program, opts tracefs.Options) (io.Closer, error) {
				calls = append(calls, "tracefs")
				require.Same(t, prog, p)
				require.Equal(t, tracefs.Options{Type: tracefs.Kprobe, Targets: []string{"sys_connect"}, Return: ret}, opts)
				return want, nil
			}
			got, err := tr.Attach("sys_connect", prog, func(symbol string, p *ebpf.Program) (io.Closer, error) {
				return Attach(symbol, p, ret)
			})
			require.NoError(t, err)
			require.Same(t, want, got)
			require.Equal(t, []string{"trampoline", "pmu", "tracefs"}, calls)
		})
	}
}

func TestTracingSpecTailCalls(t *testing.T) {
	loadMap := func(name string) asm.Instruction {
		return asm.LoadMapPtr(asm.R1, 0).WithReference(name)
	}
	spec := &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{
			"root":           {Type: ebpf.Kprobe},
			"root_tracing":   {Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFExit, Instructions: asm.Instructions{loadMap("dispatch"), asm.Return()}},
			"parser":         {Type: ebpf.Kprobe, Instructions: asm.Instructions{loadMap("dispatch"), loadMap("next")}},
			"finish":         {Type: ebpf.Kprobe, Instructions: asm.Instructions{loadMap("unused")}},
			"finish_tracing": {Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry, Instructions: asm.Instructions{loadMap("data")}},
			"unrelated":      {Type: ebpf.Kprobe},
		},
		Maps: map[string]*ebpf.MapSpec{
			"dispatch": {Type: ebpf.ProgramArray, Pinning: ebpf.PinByName, Contents: []ebpf.MapKV{{Key: 0, Value: "parser"}}},
			"next": {Type: ebpf.ProgramArray, Pinning: ebpf.PinByName, Contents: []ebpf.MapKV{
				{Key: 0, Value: "root"}, // Cycle back to the same hook.
				{Key: 1, Value: "finish"},
			}},
			"data":   {Type: ebpf.Hash},
			"unused": {Type: ebpf.Array},
		},
	}
	templates := ExtractTrampolineTemplates(spec)
	send, err := tracingSpec(spec, templates, "root", "tcp_sendmsg")
	require.NoError(t, err)
	recv, err := tracingSpec(spec, templates, "root", "tcp_recvmsg")
	require.NoError(t, err)

	for symbol, hook := range map[string]*ebpf.CollectionSpec{"tcp_sendmsg": send, "tcp_recvmsg": recv} {
		require.Len(t, hook.Programs, 3)
		for _, name := range []string{"root", "parser", "finish"} {
			prog := hook.Programs[name]
			require.NotNil(t, prog)
			require.Equal(t, ebpf.Tracing, prog.Type)
			require.Equal(t, ebpf.AttachTraceFExit, prog.AttachType)
			require.Equal(t, symbol, prog.AttachTo)
		}
		require.Len(t, hook.Maps, 3)
		require.Same(t, spec.Maps["data"], hook.Maps["data"])
		for _, name := range []string{"dispatch", "next"} {
			table := hook.Maps[name]
			require.NotNil(t, table)
			require.Equal(t, ebpf.PinNone, table.Pinning)
			require.Equal(t, spec.Maps[name].Contents, table.Contents)
		}
	}
	for _, name := range []string{"dispatch", "next"} {
		require.NotSame(t, send.Maps[name], recv.Maps[name])
		require.Equal(t, ebpf.PinByName, spec.Maps[name].Pinning)
	}
	require.Equal(t, ebpf.Kprobe, spec.Programs["parser"].Type)
	require.Empty(t, templates["root"].AttachTo)
	require.Equal(t, ebpf.AttachTraceFEntry, templates["finish"].AttachType)
}

func TestTracingSpecInvalidTailCall(t *testing.T) {
	templates := map[string]*ebpf.ProgramSpec{
		"root": {
			Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry,
			Instructions: asm.Instructions{asm.LoadMapPtr(asm.R1, 0).WithReference("dispatch")},
		},
	}
	for _, tc := range []struct {
		target  any
		wantErr string
	}{
		{target: "missing", wantErr: `missing tail call program "missing"`},
		{target: 42, wantErr: "unexpected target in dispatch[3]"},
	} {
		spec := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{
			"dispatch": {Type: ebpf.ProgramArray, Contents: []ebpf.MapKV{{Key: 3, Value: tc.target}}},
		}}
		hook, err := tracingSpec(spec, templates, "root", "tcp_sendmsg")
		require.ErrorContains(t, err, tc.wantErr)
		require.Nil(t, hook)
	}
}
