// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package kprobe

import (
	"fmt"
	"io"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestTrampolinesLoadAndAssign(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	useTestMonitor(t)
	original := haveProgramType
	t.Cleanup(func() { haveProgramType = original })

	probe := &ebpf.ProgramSpec{
		Type: ebpf.Kprobe, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
	}
	t.Run("no templates", func(t *testing.T) {
		haveProgramType = func(ebpf.ProgramType) error {
			t.Fatal("unexpected feature check without tracing templates")
			return nil
		}
		spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{"probe": probe.Copy()}}
		var objects struct {
			Probe *ebpf.Program `ebpf:"probe"`
		}
		var tr Trampolines
		defer tr.Close()
		require.NoError(t, tr.LoadAndAssign(spec, &objects, &ebpf.CollectionOptions{}))
		defer objects.Probe.Close()
		require.Equal(t, ebpf.Kprobe, objects.Probe.Type())
		require.Empty(t, tr.probes)
	})

	for _, tc := range []struct {
		name        string
		featureErr  error
		wantAttempt bool
	}{
		{name: "supported", wantAttempt: true},
		{name: "unsupported", featureErr: ebpf.ErrNotSupported},
		{name: "wrapped unsupported", featureErr: fmt.Errorf("tracing: %w", ebpf.ErrNotSupported)},
		{name: "inconclusive", featureErr: unix.EPERM, wantAttempt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var checks []ebpf.ProgramType
			haveProgramType = func(typ ebpf.ProgramType) error {
				checks = append(checks, typ)
				return tc.featureErr
			}
			spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{
				"probe": probe.Copy(),
				"probe_tracing": {
					Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry, License: "GPL",
					// Omit the exit instruction so verification fails at attachment.
					Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0)},
				},
			}}
			var objects struct {
				Probe   *ebpf.Program `ebpf:"probe"`
				Tracing *ebpf.Program `ebpf:"probe_tracing"`
			}
			var tr Trampolines
			defer tr.Close()
			require.NoError(t, tr.LoadAndAssign(spec, &objects, &ebpf.CollectionOptions{}))
			defer objects.Probe.Close()
			require.Equal(t, []ebpf.ProgramType{ebpf.Tracing}, checks)
			require.Same(t, objects.Probe, objects.Tracing)
			require.Equal(t, ebpf.Kprobe, objects.Probe.Type())

			var attempted, fellBack bool
			if attach := tr.probes[objects.Probe]; attach != nil {
				tr.probes[objects.Probe] = func(target string) (io.Closer, error) {
					attempted = true
					return attach(target)
				}
			}
			link, err := tr.Attach("sys_getpid", objects.Probe, func(symbol string, p *ebpf.Program) (io.Closer, error) {
				fellBack = true
				require.Equal(t, "sys_getpid", symbol)
				require.Same(t, objects.Probe, p)
				return Attach(symbol, p, false)
			})
			require.NoError(t, err)
			require.NoError(t, link.Close())
			require.Equal(t, tc.wantAttempt, attempted)
			require.True(t, fellBack)
		})
	}
}
